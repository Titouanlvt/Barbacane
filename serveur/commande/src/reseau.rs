//! Adresses des bornes (`docs/suite/reseau-bornes.md`) : DHCP de systemd-networkd, réglé d'après ce que
//! la Console a écrit. Éteint par défaut. Fichiers dans /run : rien ne reste si le réglage est retiré.

use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use barbacane_passerelle::outils::{aleatoire, ecrire_atomique, maintenant};
use barbacane_passerelle::reseau::{
    Bail, EtatReseau, INCONNUE_S, INCONNUES_MAX, Inconnue, Plage, Reseau, normaliser_mac,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::outils::{DONNEES, incorrect, lancer, refus, registre, registre_entree, reglages};

const GLISSIERE: &str = "/run/systemd/network/10-bornes.network.d";
const BAUX: &str = "/var/lib/systemd/network/dhcp-server-lease";
const MINUTERIE: &str = "barbacane-reseau-suivi.timer";
/// Recherche d'un autre serveur DHCP, pendant le suivi.
const ECART_SONDES_S: u64 = 600;
/// La Console sait ainsi que le suivi tourne encore.
const TRANSMETTRE_S: u64 = 600;
const ATTENTE_SONDE: Duration = Duration::from_secs(3);

/// Tenue par root : ce qui est en place, et le dernier état transmis.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Memoire {
    /// Réglage déjà refusé (`regle_le`) : pas de nouvel essai sans une demande, même au démarrage.
    refuse_le: u64,
    sonde_le: u64,
    etat: EtatReseau,
}

impl Memoire {
    fn chemin() -> PathBuf {
        Path::new(DONNEES).join("reseau.json")
    }
    fn lire() -> Memoire {
        // Abîmée : on repart de zéro, donc avec la recherche d'un autre serveur DHCP.
        std::fs::read(Memoire::chemin())
            .ok()
            .and_then(|o| serde_json::from_slice(&o).ok())
            .unwrap_or_default()
    }
    fn ecrire(&self) -> Result<()> {
        ecrire_atomique(&Memoire::chemin(), &serde_json::to_vec_pretty(self)?)
    }
    /// Garde l'état et le transmet à la Console.
    fn transmettre(&mut self, t: u64) -> Result<()> {
        self.etat.le = t;
        self.ecrire()?;
        registre_entree(&["reseau-etat"], Some(&serde_json::to_vec(&self.etat)?)).map(drop)
    }
}

fn verrou() -> Result<std::fs::File> {
    std::fs::create_dir_all("/run/barbacane")?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open("/run/barbacane/reseau.verrou")?;
    f.lock()?;
    Ok(f)
}

struct Interface {
    nom: String,
    /// `a.b.c.d/n`
    adresse: String,
}

fn interface() -> Result<Interface> {
    let mut r = reglages()?;
    let mut lire = |k: &str| r.remove(k).with_context(|| format!("{k} absent"));
    Ok(Interface {
        nom: lire("IF_BORNES")?,
        adresse: lire("IP_BORNES")?,
    })
}

// ───────────────────────────── recherche d'un autre serveur DHCP ─────────────────────────────

fn somme(o: &[u8]) -> u16 {
    let mut s: u32 = o
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
        .sum();
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// Trame Ethernet d'une demande DHCPDISCOVER, réponse demandée en diffusion.
fn demande(mac: [u8; 6], xid: [u8; 4]) -> Vec<u8> {
    let mut b = vec![1, 1, 6, 0];
    b.extend(xid);
    b.extend([0, 0, 0x80, 0]);
    b.extend([0; 16]);
    b.extend(mac);
    b.extend([0; 10 + 64 + 128]);
    b.extend([0x63, 0x82, 0x53, 0x63, 53, 1, 1, 255]);
    b.resize(300, 0);
    let udp = (8 + b.len()) as u16;
    let mut ip = vec![0x45, 0];
    ip.extend((20 + udp).to_be_bytes());
    ip.extend([0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255]);
    let s = somme(&ip);
    ip[10..12].copy_from_slice(&s.to_be_bytes());
    let mut t = vec![0xff; 6];
    t.extend(mac);
    t.extend([8, 0]);
    t.extend(ip);
    t.extend([0, 68, 0, 67]);
    t.extend(udp.to_be_bytes());
    t.extend([0, 0]);
    t.extend(b);
    t
}

/// Adresse du serveur qui répond à `xid`, si la trame est bien une offre DHCP.
fn offre(t: &[u8], xid: [u8; 4]) -> Option<Ipv4Addr> {
    if t.get(12..14)? != [8, 0] || *t.get(23)? != 17 {
        return None;
    }
    let udp = 14 + usize::from(t.get(14)? & 15) * 4;
    let b = t.get(udp + 8..)?;
    let bon = t.get(udp..udp + 4)? == [0, 67, 0, 68]
        && *b.first()? == 2
        && b.get(4..8)? == xid
        && b.get(236..240)? == [0x63, 0x82, 0x53, 0x63];
    bon.then(|| <[u8; 4]>::try_from(t.get(26..30)?).ok().map(Ipv4Addr::from))?
}

/// Demande une adresse sur l'interface et attend trois secondes : adresse du premier autre serveur DHCP.
fn sonder(i: &Interface) -> Result<Option<Ipv4Addr>> {
    let mac = std::fs::read_to_string(format!("/sys/class/net/{}/address", i.nom))
        .with_context(|| format!("interface {}", i.nom))?;
    let octets: Vec<u8> = mac
        .trim()
        .split(':')
        .filter_map(|x| u8::from_str_radix(x, 16).ok())
        .collect();
    let mac = <[u8; 6]>::try_from(octets).ok().context("adresse MAC")?;
    let moi = i.adresse.split('/').next().and_then(|a| a.parse().ok());
    let nom = std::ffi::CString::new(i.nom.as_str())?;
    let erreur = || std::io::Error::last_os_error();
    // SAFETY : `nom` finit par un zéro ; 0 est l'échec.
    let index = unsafe { libc::if_nametoindex(nom.as_ptr()) };
    if index == 0 {
        return Err(erreur()).context("interface des bornes");
    }
    let protocole = (libc::ETH_P_IP as u16).to_be();
    // SAFETY : arguments constants ; le descripteur est contrôlé puis possédé.
    let prise = unsafe {
        let f = libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            i32::from(protocole),
        );
        if f < 0 {
            return Err(erreur()).context("recherche d'un autre serveur DHCP");
        }
        OwnedFd::from_raw_fd(f)
    };
    // SAFETY : une sockaddr_ll nulle est valide ; ses champs utiles sont remplis ensuite.
    let mut a: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    a.sll_family = libc::AF_PACKET as u16;
    a.sll_protocol = protocole;
    a.sll_ifindex = index as i32;
    // SAFETY : adresse et taille de la même structure initialisée.
    let r = unsafe {
        libc::bind(
            prise.as_raw_fd(),
            (&raw const a).cast(),
            size_of_val(&a) as u32,
        )
    };
    if r != 0 {
        return Err(erreur()).context("interface des bornes");
    }
    let xid = aleatoire::<4>();
    let fin = Instant::now() + ATTENTE_SONDE;
    let mut envoyees = 0;
    let mut o = [0u8; 2048];
    loop {
        let reste = fin.saturating_duration_since(Instant::now());
        if reste.is_zero() {
            return Ok(None);
        }
        // Deux demandes : une trame perdue ne doit pas cacher un serveur.
        if envoyees == 0 || (envoyees == 1 && reste < ATTENTE_SONDE / 2) {
            let t = demande(mac, xid);
            // SAFETY : tampon et longueur de `t`.
            let n = unsafe { libc::send(prise.as_raw_fd(), t.as_ptr().cast(), t.len(), 0) };
            if n < 0 {
                return Err(erreur()).context("interface des bornes (câble branché ?)");
            }
            envoyees += 1;
        }
        let mut p = libc::pollfd {
            fd: prise.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY : une seule structure, sur un descripteur ouvert.
        if unsafe { libc::poll(&raw mut p, 1, 100) } <= 0 {
            continue;
        }
        // SAFETY : écrit au plus la taille du tampon.
        let n = unsafe { libc::recv(prise.as_raw_fd(), o.as_mut_ptr().cast(), o.len(), 0) };
        let Ok(n) = usize::try_from(n) else {
            return Err(erreur()).context("interface des bornes (câble branché ?)");
        };
        if let Some(a) = offre(&o[..n], xid)
            && Some(a) != moi
        {
            return Ok(Some(a));
        }
    }
}

// ───────────────────────────── mise en place ─────────────────────────────

/// Réglage de networkd : une adresse fixe par équipement déclaré. La réserve dynamique, obligatoire, tient
/// dans une adresse déjà attribuée : aucune autre n'est jamais donnée. Bail d'une heure : networkd refuse
/// l'adresse à la même machine revenue avec un autre identifiant client (réinstallée) tant que l'ancien court.
fn reglage_networkd(r: &Reseau, serveur: &str) -> Result<String> {
    let mut s = String::from(
        "# Écrit par « barbacane » d'après la Console, page Serveur (docs/suite/reseau-bornes.md).\n",
    );
    let (ip, n) = serveur.split_once('/').context("IP_BORNES")?;
    let masque = u32::MAX << (32 - n.parse::<u32>()?);
    let reseau = u32::from(ip.parse::<Ipv4Addr>()?) & masque;
    let Some(premiere) = r.bornes.first().and_then(|b| b.adresse) else {
        s.push_str("# Aucun équipement déclaré : aucune adresse donnée.\n");
        return Ok(s);
    };
    s.push_str(&format!(
        "[Network]\nDHCPServer=yes\n\n[DHCPServer]\nPoolOffset={}\nPoolSize=1\nDefaultLeaseTimeSec=1h\nMaxLeaseTimeSec=1h\nEmitDNS=no\nEmitNTP=no\nEmitSIP=no\nEmitPOP3=no\nEmitSMTP=no\nEmitLPR=no\nEmitRouter=no\nEmitTimezone=no\n",
        u32::from(premiere) - reseau
    ));
    for b in &r.bornes {
        let a = b.adresse.context("équipement sans adresse")?;
        s.push_str(&format!(
            "\n[DHCPServerStaticLease]\nMACAddress={}\nAddress={a}\n",
            b.mac
        ));
    }
    Ok(s)
}

/// Pare-feu : seuls les équipements déclarés atteignent le serveur DHCP ; les autres sont notés.
fn regles(r: Option<&Reseau>) -> String {
    let t = "inet barbacane";
    let mut s = format!(
        "flush chain {t} dhcp\nflush chain {t} dhcp_sortie\nflush set {t} dhcp_bornes\nflush set {t} dhcp_inconnus\n"
    );
    let Some(r) = r else { return s };
    if !r.bornes.is_empty() {
        let l: Vec<&str> = r.bornes.iter().map(|b| b.mac.as_str()).collect();
        s.push_str(&format!(
            "add element {t} dhcp_bornes {{ {} }}\n",
            l.join(", ")
        ));
    }
    s.push_str(&format!(
        "add rule {t} dhcp ether saddr @dhcp_bornes accept\n\
         add rule {t} dhcp update @dhcp_inconnus {{ ether saddr }}\n\
         add rule {t} dhcp drop\n\
         add rule {t} dhcp_sortie meta skuid \"systemd-network\" accept\n"
    ));
    s
}

fn glissiere() -> PathBuf {
    Path::new(GLISSIERE).join("50-dhcp.conf")
}

fn dossier_lisible(d: &str) -> Result<()> {
    std::fs::create_dir_all(d)?;
    Ok(std::fs::set_permissions(
        d,
        std::fs::Permissions::from_mode(0o755),
    )?)
}

/// networkd écoute-t-il sur le port DHCP (67) ?
fn ecoute() -> bool {
    std::fs::read_to_string("/proc/net/udp").is_ok_and(|t| {
        t.lines().any(|l| {
            l.split_whitespace()
                .nth(1)
                .is_some_and(|a| a.ends_with(":0043"))
        })
    })
}

fn pare_feu(r: Option<&Reseau>) -> Result<()> {
    lancer(&["nft", "-f", "-"], Some(regles(r).as_bytes())).map(drop)
}

fn pare_feu_en_place() -> bool {
    lancer(&["nft", "list", "chain", "inet", "barbacane", "dhcp"], None)
        .is_ok_and(|t| t.contains("@dhcp_bornes"))
}

fn installer(r: &Reseau, i: &Interface) -> Result<()> {
    let neuf = reglage_networkd(r, &i.adresse)?;
    if std::fs::read_to_string(glissiere()).ok().as_deref() != Some(&neuf) {
        // Lus par networkd, qui n'est pas root.
        dossier_lisible("/run/systemd/network")?;
        dossier_lisible(GLISSIERE)?;
        ecrire_atomique(&glissiere(), neuf.as_bytes())?;
        std::fs::set_permissions(glissiere(), std::fs::Permissions::from_mode(0o644))?;
        lancer(&["networkctl", "reload"], None)?;
    }
    pare_feu(Some(r))?;
    let fin = Instant::now() + Duration::from_secs(10);
    while !r.bornes.is_empty() && !ecoute() {
        if Instant::now() > fin {
            bail!("le service DHCP n'a pas démarré (câble du réseau des bornes branché ?)");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    lancer(&["systemctl", "start", MINUTERIE], None)?;
    Ok(())
}

fn retirer_tout() -> Result<()> {
    let ferme = pare_feu(None);
    if glissiere().exists() {
        std::fs::remove_file(glissiere())?;
        lancer(&["networkctl", "reload"], None)?;
    }
    lancer(&["systemctl", "stop", MINUTERIE], None)?;
    ferme
}

fn lire_reglage() -> Result<Reseau> {
    let r: Reseau = serde_json::from_value(registre(&["reseau"])?["reglage"].clone())?;
    // Relu ici : rien de la Console n'entre dans networkd ni nftables sans ce contrôle.
    r.valider()?;
    Ok(r)
}

/// (root) Met en place le réglage de la Console : au démarrage, à chaque changement, après une mise à jour.
pub fn appliquer() -> Result<Value> {
    let _v = verrou()?;
    let t = maintenant();
    let i = interface()?;
    let mut m = Memoire::lire();
    m.etat.serveur.clone_from(&i.adresse);
    if let Err(e) = regler(&mut m, &i, t) {
        // Ce qui tournait continue : une borne en service ne perd pas son adresse pour un réglage refusé.
        m.etat.refus = Some(format!("{e:#}"));
        m.etat.actif = m.etat.actif && glissiere().exists() && ecoute();
    }
    m.transmettre(t)?;
    Ok(json!({"actif": m.etat.actif, "refus": m.etat.refus}))
}

fn regler(m: &mut Memoire, i: &Interface, t: u64) -> Result<()> {
    let r = lire_reglage()?;
    if !r.gere {
        retirer_tout()?;
        m.refuse_le = 0;
        m.etat = EtatReseau {
            serveur: i.adresse.clone(),
            ..Default::default()
        };
        return Ok(());
    }
    if !m.etat.actif && m.refuse_le == r.regle_le {
        // Déjà refusé : au démarrage, l'autre serveur DHCP est peut-être seulement en retard.
        bail!(
            "{}",
            m.etat
                .refus
                .clone()
                .unwrap_or_else(|| "réglage déjà refusé".into())
        );
    }
    let essai = (|| {
        r.plage.context("plage d'adresses")?.controler(&i.adresse)?;
        if !m.etat.actif {
            m.sonde_le = t;
            m.etat.etranger = sonder(i)?;
            if let Some(a) = m.etat.etranger {
                bail!("un autre serveur DHCP répond déjà sur le réseau des bornes ({a})");
            }
        }
        installer(&r, i)
    })();
    if essai.is_err() && !m.etat.actif {
        m.refuse_le = r.regle_le;
        let _ = retirer_tout();
    }
    essai?;
    m.etat.actif = true;
    m.etat.refus = None;
    Ok(())
}

// ───────────────────────────── suivi ─────────────────────────────

/// Équipements non déclarés notés par le pare-feu (`nft -j list set`), avec leur dernière demande.
fn lire_inconnues(json: &str, t: u64) -> Vec<Inconnue> {
    let v: Value = serde_json::from_str(json).unwrap_or_default();
    let vide = Vec::new();
    v["nftables"]
        .as_array()
        .unwrap_or(&vide)
        .iter()
        .flat_map(|x| {
            let duree = x["set"]["timeout"].as_u64();
            let l = x["set"]["elem"].as_array().unwrap_or(&vide);
            l.iter().map(move |e| (duree, &e["elem"]))
        })
        .filter_map(|(duree, e)| {
            // nft tait la durée d'un élément quand c'est celle de l'ensemble.
            let ecoule = e["timeout"]
                .as_u64()
                .or(duree)?
                .saturating_sub(e["expires"].as_u64()?);
            Some(Inconnue {
                mac: normaliser_mac(e["val"].as_str()?)?,
                vue_le: t.saturating_sub(ecoule),
                signalee: false,
            })
        })
        .collect()
}

/// Ajoute les nouvelles aux connues : les plus récentes d'abord, en nombre borné, un jour au plus.
fn reunir(connues: &[Inconnue], vues: Vec<Inconnue>, r: &Reseau, t: u64) -> Vec<Inconnue> {
    let mut v = vues;
    for c in connues {
        if !v.iter().any(|x| x.mac == c.mac) {
            v.push(c.clone());
        }
    }
    v.retain(|x| x.vue_le + INCONNUE_S > t && r.borne(&x.mac).is_none());
    v.sort_by(|a, b| b.vue_le.cmp(&a.vue_le).then_with(|| a.mac.cmp(&b.mac)));
    v.truncate(INCONNUES_MAX);
    v
}

/// Baux écrits par networkd, limités aux équipements déclarés.
fn lire_baux(json: &str, r: &Reseau, t: u64) -> Vec<Bail> {
    let v: Value = serde_json::from_str(json).unwrap_or_default();
    let vide = Vec::new();
    let octets = |x: &Value, n: usize| -> Option<Vec<u8>> {
        let l = x.as_array()?.iter().take(n);
        let o: Vec<u8> = l.filter_map(|y| u8::try_from(y.as_u64()?).ok()).collect();
        (o.len() == n).then_some(o)
    };
    let mut l: Vec<Bail> = v["Leases"]
        .as_array()
        .unwrap_or(&vide)
        .iter()
        .filter_map(|b| {
            let m = octets(&b["HardwareAddress"], 6)?;
            let mac = m
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<Vec<_>>()
                .join(":");
            let a = <[u8; 4]>::try_from(octets(&b["Address"], 4)?).ok()?;
            Some(Bail {
                mac,
                adresse: Ipv4Addr::from(a),
                expire_le: b["ExpirationRealtimeUSec"].as_u64()? / 1_000_000,
            })
        })
        .filter(|b| {
            b.expire_le > t
                && r.borne(&b.mac)
                    .is_some_and(|x| x.adresse == Some(b.adresse))
        })
        .collect();
    l.sort_by_key(|b| b.adresse);
    l
}

/// (root) Chaque minute tant que le serveur donne les adresses.
pub fn suivre() -> Result<Value> {
    let v = verrou()?;
    let t = maintenant();
    let mut m = Memoire::lire();
    let r = lire_reglage()?;
    if !m.etat.actif || !r.gere {
        return Ok(json!({"actif": false}));
    }
    if !pare_feu_en_place() || !glissiere().exists() || (!r.bornes.is_empty() && !ecoute()) {
        // Pare-feu ou réseau rechargé à la main : remis en place.
        drop(v);
        return appliquer();
    }
    let i = interface()?;
    let avant = m.etat.clone();
    let vues = lancer(
        &[
            "nft",
            "-j",
            "list",
            "set",
            "inet",
            "barbacane",
            "dhcp_inconnus",
        ],
        None,
    )?;
    m.etat.inconnues = reunir(&avant.inconnues, lire_inconnues(&vues, t), &r, t);
    let baux = std::fs::read_to_string(Path::new(BAUX).join(&i.nom)).unwrap_or_default();
    m.etat.baux = lire_baux(&baux, &r, t);
    if m.sonde_le + ECART_SONDES_S <= t || m.sonde_le > t {
        m.sonde_le = t;
        // Câble débranché : l'essai suivant le dira ; les bornes ne sont pas coupées pour autant.
        if let Ok(a) = sonder(&i) {
            m.etat.etranger = a;
        }
        m.ecrire()?;
    }
    let macs = |e: &EtatReseau| {
        e.inconnues
            .iter()
            .map(|x| x.mac.clone())
            .collect::<Vec<_>>()
    };
    if macs(&m.etat) != macs(&avant)
        || (&m.etat.baux, m.etat.etranger) != (&avant.baux, avant.etranger)
        || avant.le + TRANSMETTRE_S <= t
        || avant.le > t
    {
        m.transmettre(t)?;
    }
    Ok(json!({"actif": true, "inconnus": m.etat.inconnues.len()}))
}

// ───────────────────────────── commandes ─────────────────────────────

pub fn configurer(
    mode: &str,
    premiere: Option<&str>,
    nombre: Option<&str>,
    simuler: bool,
) -> Result<Value> {
    let i = interface()?;
    let plage = match (mode, premiere, nombre) {
        ("si", None, None) => None,
        ("si", ..) => {
            return Err(incorrect(
                "--premiere et --nombre vont avec --mode barbacane",
            ));
        }
        (_, Some(p), Some(n)) => {
            let p = Plage::nouvelle(p, n).map_err(|e| incorrect(format!("{e:#}")))?;
            p.controler(&i.adresse)
                .map_err(|e| refus(format!("{e:#}")))?;
            Some(p)
        }
        _ => return Err(incorrect("--mode barbacane demande --premiere et --nombre")),
    };
    if simuler {
        let Some(p) = plage else {
            return Ok(json!(
                "laisser le SI donner les adresses ; le DHCP du serveur s'arrête"
            ));
        };
        let actif = Memoire::lire().etat.actif;
        if !actif && let Some(a) = sonder(&i)? {
            return Err(refus(format!(
                "un autre serveur DHCP répond déjà sur le réseau des bornes ({a})"
            )));
        }
        return Ok(json!(format!(
            "donner aux équipements déclarés les adresses {} à {}, sur {} seulement",
            p.premiere,
            p.derniere(),
            i.nom
        )));
    }
    let r = match plage {
        None => registre(&["reseau-regler", "si"]),
        Some(p) => registre(&[
            "reseau-regler",
            "barbacane",
            &p.premiere.to_string(),
            &p.nombre.to_string(),
        ]),
    };
    r.map_err(|e| refus(e.to_string()))?;
    let r = appliquer()?;
    if let Some(x) = r["refus"].as_str() {
        return Err(refus(format!("réglage noté, mais pas en place : {x}")));
    }
    etat()
}

/// Ce que voit une personne : tout sauf la copie du réglage, réservée à `appliquer`.
pub fn etat() -> Result<Value> {
    let mut v = registre(&["reseau"])?;
    if let Some(o) = v.as_object_mut() {
        o.remove("reglage");
    }
    Ok(v)
}

/// Applique tout de suite un changement de la liste, sans attendre l'unité `.path`.
pub fn apres_liste(r: &Value) -> Result<Value> {
    appliquer()?;
    let mut v = etat()?;
    v["ajoutes"] = r["ajoutes"].clone();
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use barbacane_passerelle::reseau::Borne;

    fn reseau(n: u8) -> Reseau {
        Reseau {
            gere: true,
            regle_le: 1,
            plage: Some(Plage::nouvelle("10.20.0.100", "50").unwrap()),
            bornes: (1..=n)
                .map(|i| Borne {
                    mac: format!("02:00:00:00:00:{i:02x}"),
                    nom: String::new(),
                    adresse: Some(Ipv4Addr::new(10, 20, 0, 99 + i)),
                })
                .collect(),
        }
    }

    #[test]
    fn networkd_et_pare_feu() {
        let t = reglage_networkd(&reseau(2), "10.20.0.5/24").unwrap();
        assert!(t.contains("PoolOffset=100\nPoolSize=1\n"), "{t}");
        assert!(t.contains("MACAddress=02:00:00:00:00:02\nAddress=10.20.0.101\n"));
        assert!(
            !reglage_networkd(&reseau(0), "10.20.0.5/24")
                .unwrap()
                .contains("DHCPServer=yes")
        );
        assert!(regles(Some(&reseau(2))).contains("{ 02:00:00:00:00:01, 02:00:00:00:00:02 }"));
        assert!(!regles(None).contains("add"));
        assert!(!regles(Some(&reseau(0))).contains("add element"));
    }

    #[test]
    fn offre_reconnue() {
        let xid = [1, 2, 3, 4];
        let mut t = demande([2, 0, 0, 0, 0, 1], xid);
        assert_eq!(somme(&t[14..34]), 0, "somme de contrôle IP");
        assert_eq!(offre(&t, xid), None, "une demande n'est pas une offre");
        t[26..30].copy_from_slice(&[10, 20, 0, 1]);
        t[34..38].copy_from_slice(&[0, 67, 0, 68]);
        t[42] = 2;
        assert_eq!(offre(&t, xid), Some(Ipv4Addr::new(10, 20, 0, 1)));
        assert_eq!(offre(&t, [0; 4]), None);
        for n in 0..t.len() {
            offre(&t[..n], xid);
        }
    }

    #[test]
    fn inconnues_bornees_et_oubliees() {
        let j = r#"{"nftables":[{"metainfo":{}},{"set":{"timeout":3600,"elem":[{"elem":{"val":"02:00:00:00:00:09","expires":3590}},{"elem":{"val":"02:00:00:00:00:01","timeout":3600,"expires":3600}}]}}]}"#;
        let v = lire_inconnues(j, 1000);
        assert_eq!((v.len(), v[0].vue_le), (2, 990));
        assert!(lire_inconnues("x", 1).is_empty());
        let r = reseau(1);
        let l = reunir(&[], v.clone(), &r, 1000);
        assert_eq!(l.len(), 1, "un équipement déclaré n'est plus inconnu");
        assert!(reunir(&l, vec![], &r, 990 + INCONNUE_S).is_empty());
        let flot: Vec<Inconnue> = (0..200)
            .map(|i| Inconnue {
                mac: format!("06:00:00:00:00:{i:02x}"),
                vue_le: 1000,
                signalee: false,
            })
            .collect();
        assert_eq!(reunir(&l, flot, &r, 1000).len(), INCONNUES_MAX);
    }

    #[test]
    fn baux_de_networkd() {
        let j = r#"{"Leases":[{"Address":[10,20,0,100],"HardwareAddress":[2,0,0,0,0,1,0,0],"ExpirationRealtimeUSec":2000000000},{"Address":[10,20,0,7],"HardwareAddress":[2,0,0,0,0,9],"ExpirationRealtimeUSec":2000000000},{"Address":[1]}]}"#;
        let l = lire_baux(j, &reseau(1), 1000);
        assert_eq!(l.len(), 1);
        assert_eq!(
            (l[0].mac.as_str(), l[0].expire_le),
            ("02:00:00:00:00:01", 2000)
        );
        assert!(lire_baux(j, &reseau(1), 2000).is_empty(), "bail fini");
    }
}
