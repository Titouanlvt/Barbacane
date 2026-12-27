//! Installation des bornes connectées par le réseau, en HTTPS Boot (`docs/suite/installation-reseau.md`).
//! Éteinte par défaut. Pendant une fenêtre seulement : pare-feu ouvert aux adresses MAC choisies, et un
//! serveur HTTPS à part (stunnel, OpenSSL : les micrologiciels ne parlent que TLS 1.2 et RSA), sous un
//! compte jetable, qui ne sait servir que l'ISO générique des bornes, sans aucun secret.
//!
//! La clé RSA est scellée par le TPM (`systemd-creds`) ; systemd l'ouvre pour ce service seul.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use barbacane_passerelle::installation::{
    EtatInstallation, Fenetre, HEURES_MAX, Installation, RISQUE, Telechargement,
};
use barbacane_passerelle::outils::{ecrire_atomique, ecrire_atomique_mode, maintenant, sha256_hex};
use barbacane_passerelle::reseau::normaliser_mac;
use serde_json::{Value, json};

use crate::outils::{CONF, DONNEES, incorrect, lancer, lire, refus, registre, registre_entree};
use crate::{outils, usb};

const SERVICE: &str = "barbacane-installation-https.service";
const MINUTERIE: &str = "barbacane-installation.timer";
const STUNNEL: &str = "/run/barbacane/installation-stunnel.conf";
/// Écrits par le service, relus ici sans suivre de lien.
const EVENEMENTS: &str = "/run/barbacane-installation/evenements";
const EVENEMENTS_MAX: u64 = 65536;
const ISO: &str = "/var/lib/barbacane-serveur/iso-bornes/barbacane-borne-en-ligne.iso";
const CHEMIN: &str = "/borne.iso";
/// La Console sait ainsi que le suivi tourne encore.
const TRANSMETTRE_S: u64 = 600;

fn dossier() -> PathBuf {
    Path::new(DONNEES).join("installation")
}
fn cle() -> PathBuf {
    dossier().join("cle.cred")
}
fn certificat() -> PathBuf {
    dossier().join("certificat.pem")
}

fn verrou() -> Result<std::fs::File> {
    std::fs::create_dir_all("/run/barbacane")?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open("/run/barbacane/installation.verrou")?;
    f.lock()?;
    Ok(f)
}

fn adresse() -> Result<String> {
    let ip = outils::reglages()?
        .remove("IP_BORNES")
        .context("IP_BORNES absent")?;
    let ip = ip.split('/').next().unwrap_or_default();
    ip.parse::<std::net::Ipv4Addr>().context("IP_BORNES")?;
    Ok(ip.to_owned())
}

// ───────────────────────────── clé et certificat ─────────────────────────────

/// Clé RSA propre à l'installation, créée à l'activation, scellée par le TPM, jamais écrite en clair. Le
/// certificat, public, est à mettre dans le BIOS des postes ; désactiver détruit la clé.
fn creer_cle(ip: &str) -> Result<()> {
    // Sans PCR, comme les autres clés du serveur : une mise à jour du BIOS ne doit pas la perdre.
    let scellement: &[&str] = if Path::new("/dev/tpmrm0").exists() {
        &["--with-key=tpm2", "--tpm2-pcrs="]
    } else if std::fs::read_to_string(format!("{CONF}/mode")).is_ok_and(|m| m.trim() == "test") {
        &["--with-key=host"]
    } else {
        bail!("aucun TPM 2.0 : la clé d'installation ne peut pas être protégée");
    };
    std::fs::create_dir_all(dossier())?;
    let _ = std::fs::remove_file(certificat());
    let secret = lancer(
        &[
            "openssl",
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:3072",
        ],
        None,
    )?;
    let nom = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
    let nom: String = nom
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(40)
        .collect();
    // Autosigné, une seule machine : ni autorité, ni autre usage. Dix ans : un micrologiciel ne contrôle pas
    // toujours l'heure ; ce qui compte est de retirer ce certificat du BIOS (docs/suite/installation-reseau.md).
    let pem = lancer(
        &[
            "openssl",
            "req",
            "-x509",
            "-sha256",
            "-key",
            "/dev/stdin",
            "-days",
            "3650",
            "-subj",
            &format!("/CN=Barbacane installation {nom}"),
            "-addext",
            &format!("subjectAltName=IP:{ip}"),
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-addext",
            "keyUsage=critical,digitalSignature,keyEncipherment",
            "-addext",
            "extendedKeyUsage=serverAuth",
        ],
        Some(secret.as_bytes()),
    )?;
    let mut c = vec!["systemd-creds", "encrypt", "--name=cle.pem"];
    c.extend(scellement);
    c.extend(["-", "-"]);
    let scellee = lancer(&c, Some(secret.as_bytes()))?;
    ecrire_atomique(&cle(), scellee.as_bytes())?;
    // En dernier : sa présence dit que la clé est complète.
    ecrire_atomique(&certificat(), pem.as_bytes())
}

/// Certificat en place et son empreinte ; créé s'il manque.
fn certificat_en_place(ip: &str) -> Result<(String, String)> {
    if !cle().is_file() || !certificat().is_file() {
        creer_cle(ip)?;
    }
    let pem = std::fs::read_to_string(certificat())?;
    let e = EtatInstallation {
        certificat: pem.clone(),
        ..Default::default()
    };
    let empreinte = sha256_hex(&barbacane_passerelle::installation::certificat_der(&e)?);
    let c = lancer(
        &["openssl", "x509", "-noout", "-checkip", ip],
        Some(pem.as_bytes()),
    )?;
    if !c.contains("does match certificate") {
        bail!(
            "l'adresse du serveur a changé depuis la création du certificat : désactivez puis réactivez l'option, et changez le certificat dans le BIOS des postes"
        );
    }
    Ok((pem, empreinte))
}

// ───────────────────────────── image ─────────────────────────────

/// L'image livrée, et elle seule : empreinte relue avant chaque ouverture.
fn controler_iso() -> Result<()> {
    let iso = Path::new(ISO);
    if !iso.is_file() {
        bail!("l'ISO générique des bornes connectées n'est pas embarquée sur ce serveur");
    }
    let nom = iso.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let liste = std::fs::read_to_string(iso.with_file_name("SHA256SUMS"))
        .context("empreintes des ISO des bornes")?;
    let attendue = liste
        .lines()
        .filter_map(|l| l.split_once(char::is_whitespace))
        .find(|(_, n)| n.trim().trim_start_matches(['*', '.', '/']) == nom)
        .map(|(h, _)| h.to_owned())
        .context("empreinte de l'ISO des bornes absente")?;
    let lue = lancer(&["sha256sum", "--", ISO], None)?;
    if lue.split_whitespace().next() != Some(&attendue) {
        bail!("l'ISO des bornes a changé (empreinte fausse) : rien n'est servi");
    }
    Ok(())
}

// ───────────────────────────── mise en place ─────────────────────────────

/// Pare-feu : l'ensemble se vide tout seul à la fin, dans le noyau, même si plus rien d'autre ne tourne.
fn regles(ouverte: Option<(&Fenetre, u64)>) -> String {
    let e = "inet barbacane installation";
    let mut s = format!("flush set {e}\n");
    if let Some((f, t)) = ouverte {
        let l: Vec<String> = f
            .macs
            .iter()
            .map(|m| format!("{m} timeout {}s", f.fin - t))
            .collect();
        s.push_str(&format!("add element {e} {{ {} }}\n", l.join(", ")));
    }
    s
}

fn pare_feu(ouverte: Option<(&Fenetre, u64)>) -> Result<()> {
    lancer(&["nft", "-f", "-"], Some(regles(ouverte).as_bytes())).map(drop)
}

fn reglage_stunnel(ip: &str) -> String {
    let c = format!("/run/credentials/{SERVICE}");
    // TLS 1.2 et RSA : ce que parlent les micrologiciels. Suites sans secret persistant d'abord ; les deux
    // dernières, pour ceux qui n'ont rien d'autre.
    format!(
        "; Écrit par « barbacane » (docs/suite/installation-reseau.md).\n\
foreground = yes\nsyslog = no\ndebug = warning\npid =\n\
sslVersionMin = TLSv1.2\noptions = CIPHER_SERVER_PREFERENCE\noptions = NO_RENEGOTIATION\n\
ciphers = ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-SHA256:DHE-RSA-AES128-SHA256:AES256-SHA256:AES128-SHA256\n\
\n[installation]\naccept = {ip}:443\ncert = {c}/certificat.pem\nkey = {c}/cle.pem\n\
exec = /usr/local/sbin/barbacane\nexecArgs = barbacane service installation-http\n\
TIMEOUTbusy = 30\nTIMEOUTidle = 60\nTIMEOUTclose = 5\n"
    )
}

fn en_service() -> bool {
    lire(&["systemctl", "is-active", "-q", SERVICE], None).is_ok_and(|s| s.code == 0)
}

fn demarrer(ip: &str) -> Result<()> {
    if en_service() {
        return Ok(());
    }
    controler_iso()?;
    ecrire_atomique(Path::new(STUNNEL), reglage_stunnel(ip).as_bytes())?;
    // systemd ne dit pas si stunnel a tenu : attendre qu'il réponde vraiment.
    let a = std::net::SocketAddr::new(ip.parse()?, 443);
    let pret = lire(&["systemctl", "restart", SERVICE], None)?.code == 0
        && (0..50).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            TcpStream::connect_timeout(&a, Duration::from_secs(1)).is_ok()
        });
    if !pret {
        bail!(
            "le serveur d'installation n'a pas démarré (journalctl -u {SERVICE}) ; si le TPM ou la carte mère a changé, désactivez puis réactivez l'option"
        );
    }
    Ok(())
}

fn arreter() -> Result<()> {
    let ferme = pare_feu(None);
    lancer(&["systemctl", "stop", MINUTERIE, SERVICE], None)?;
    ferme
}

/// (root) Met en place le réglage de la Console : au démarrage, à chaque changement, chaque minute pendant
/// une fenêtre.
pub fn appliquer() -> Result<Value> {
    let _v = verrou()?;
    let t = maintenant();
    let v = registre(&["installation"]);
    let avant: EtatInstallation = v
        .as_ref()
        .ok()
        .and_then(|v| serde_json::from_value(v["etat"].clone()).ok())
        .unwrap_or_default();
    let mut e = EtatInstallation {
        le: t,
        telechargements: telechargements()?,
        ..Default::default()
    };
    // Relu ici : rien de la Console n'entre dans nftables ni stunnel sans ce contrôle.
    let essai = v
        .and_then(|v| {
            Ok(serde_json::from_value::<Installation>(
                v["reglage"].clone(),
            )?)
        })
        .and_then(|r| r.valider().map(|()| r))
        .and_then(|r| regler(&r, &mut e, t));
    if let Err(x) = essai {
        // Dans le doute, fermé.
        let _ = arreter();
        e.ouverte = false;
        e.refus = Some(format!("{x:#}"));
    }
    let neuf = !e.telechargements.is_empty()
        || EtatInstallation {
            le: 0,
            telechargements: vec![],
            ..avant.clone()
        } != EtatInstallation {
            le: 0,
            telechargements: vec![],
            ..e.clone()
        };
    if neuf || !e.ouverte || avant.le + TRANSMETTRE_S <= t || avant.le > t {
        registre_entree(&["installation-etat"], Some(&serde_json::to_vec(&e)?))?;
        let _ = std::fs::remove_file(format!("{EVENEMENTS}.lu"));
    }
    Ok(json!({"ouverte": e.ouverte, "refus": e.refus}))
}

fn regler(r: &Installation, e: &mut EtatInstallation, t: u64) -> Result<()> {
    if !r.active {
        arreter()?;
        if dossier().exists() {
            std::fs::remove_dir_all(dossier())?;
        }
        return Ok(());
    }
    let ip = adresse()?;
    e.url = format!("https://{ip}{CHEMIN}");
    (e.certificat, e.empreinte) = certificat_en_place(&ip)?;
    let Some(f) = r.ouverte(t) else {
        return arreter();
    };
    demarrer(&ip)?;
    // Serveur prêt d'abord, pare-feu ensuite.
    pare_feu(Some((f, t)))?;
    lancer(&["systemctl", "start", MINUTERIE], None)?;
    e.ouverte = true;
    Ok(())
}

// ───────────────────────────── ce que le service a vu ─────────────────────────────

fn arp(texte: &str, ip: &str) -> Option<String> {
    texte
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .find(|c| c.first() == Some(&ip))
        .and_then(|c| normaliser_mac(c.get(3)?))
}

fn lire_evenements(texte: &str, table: &str, t: u64) -> Vec<Telechargement> {
    texte
        .lines()
        .filter_map(|l| {
            let mut m = l.split(' ');
            let (le, ip, quoi) = (m.next()?.parse().ok()?, m.next()?, m.next()?);
            Some(Telechargement {
                le: t.min(le),
                adresse: ip.parse().ok()?,
                mac: arp(table, ip),
                complet: quoi == "complet",
            })
        })
        .take(100)
        .collect()
}

/// Nouveaux téléchargements. Le dossier est au compte du service : jamais de lien suivi, taille bornée.
fn telechargements() -> Result<Vec<Telechargement>> {
    let lu = format!("{EVENEMENTS}.lu");
    if !Path::new(&lu).exists() && std::fs::rename(EVENEMENTS, &lu).is_err() {
        return Ok(vec![]);
    }
    let Ok(f) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&lu)
    else {
        let _ = std::fs::remove_file(&lu);
        return Ok(vec![]);
    };
    let mut o = Vec::new();
    let m = f.metadata()?;
    if m.is_file() && m.nlink() == 1 {
        f.take(EVENEMENTS_MAX).read_to_end(&mut o)?;
    }
    let table = std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
    Ok(lire_evenements(
        &String::from_utf8_lossy(&o),
        &table,
        maintenant(),
    ))
}

// ───────────────────────────── réponse HTTP (compte du service) ─────────────────────────────

/// Ce que demande le poste : `Some(corps attendu)`, ou `None` pour toute autre demande.
fn demande(o: &[u8]) -> Option<bool> {
    let l = std::str::from_utf8(o).ok()?.lines().next()?;
    match l.split(' ').collect::<Vec<_>>().as_slice() {
        ["GET", CHEMIN, "HTTP/1.1" | "HTTP/1.0"] => Some(true),
        ["HEAD", CHEMIN, "HTTP/1.1" | "HTTP/1.0"] => Some(false),
        _ => None,
    }
}

fn noter(quoi: &str) {
    let ip = std::env::var("REMOTE_HOST").unwrap_or_default();
    if ip.parse::<std::net::Ipv4Addr>().is_err() {
        return;
    }
    let f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(EVENEMENTS);
    if let Ok(mut f) = f
        && f.metadata().is_ok_and(|m| m.len() < EVENEMENTS_MAX)
    {
        let _ = f.write_all(format!("{} {ip} {quoi}\n", maintenant()).as_bytes());
    }
}

/// Lancé par stunnel pour chaque connexion : une demande, une réponse, sur l'entrée et la sortie standard.
/// Aucune option, aucun chemin venu du réseau : une seule adresse, un seul fichier.
pub fn repondre() -> Result<()> {
    let (mut e, mut s) = (std::io::stdin().lock(), std::io::stdout().lock());
    // Deux demandes au plus (HEAD puis GET sur la même connexion), puis fermeture.
    for _ in 0..2 {
        let mut o = Vec::new();
        while !o.ends_with(b"\r\n\r\n") {
            let mut c = [0u8];
            if o.len() >= 8192 || e.read(&mut c)? == 0 {
                return Ok(());
            }
            o.push(c[0]);
        }
        let Some(corps) = demande(&o) else {
            s.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )?;
            return Ok(());
        };
        let mut f = std::fs::File::open(ISO)?;
        let n = f.metadata()?.len();
        write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {n}\r\nConnection: {}\r\n\r\n",
            if corps { "close" } else { "keep-alive" }
        )?;
        s.flush()?;
        if corps {
            noter("commence");
            std::io::copy(&mut f, &mut s)?;
            s.flush()?;
            noter("complet");
            return Ok(());
        }
    }
    Ok(())
}

// ───────────────────────────── commandes ─────────────────────────────

/// Ce que voit une personne : tout sauf les copies réservées à `appliquer`.
pub fn etat() -> Result<Value> {
    let mut v = registre(&["installation"])?;
    if let Some(o) = v.as_object_mut() {
        for k in ["reglage", "etat", "certificat"] {
            o.remove(k);
        }
    }
    Ok(v)
}

fn changer(args: &[&str]) -> Result<Value> {
    registre(args).map_err(|e| refus(e.to_string()))?;
    let r = appliquer()?;
    if let Some(x) = r["refus"].as_str() {
        return Err(refus(format!("réglage noté, mais pas en place : {x}")));
    }
    etat()
}

pub fn activer(risque_accepte: bool, simuler: bool) -> Result<Value> {
    if !risque_accepte {
        return Err(refus(format!(
            "{RISQUE} Pour l'accepter : ajouter --accepter-risque"
        )));
    }
    if simuler {
        return Ok(
            json!({"ferait": "créer la clé et le certificat d'installation ; rien n'est ouvert sans installation.ouvrir",
            "risque": RISQUE}),
        );
    }
    changer(&["installation-activer", "--accepter-risque"])
}

pub fn desactiver(simuler: bool) -> Result<Value> {
    if simuler {
        return Ok(json!(
            "fermer l'installation par le réseau et détruire sa clé ; le certificat mis dans le BIOS des postes ne servira plus"
        ));
    }
    changer(&["installation-desactiver"])
}

pub fn ouvrir(macs: &str, heures: &str, simuler: bool) -> Result<Value> {
    let l: Vec<&str> = macs.split(',').map(str::trim).collect();
    if let Some(m) = l.iter().find(|m| normaliser_mac(m).is_none()) {
        return Err(incorrect(format!("adresse MAC invalide : {m}")));
    }
    if !heures.parse().is_ok_and(|h| (1..=HEURES_MAX).contains(&h)) {
        return Err(incorrect(format!("--heures : de 1 à {HEURES_MAX}")));
    }
    if simuler {
        return Ok(json!(format!(
            "servir l'ISO des bornes pendant {heures} h à {}",
            l.join(", ")
        )));
    }
    let mut a = vec!["installation-ouvrir", heures];
    a.extend(l);
    changer(&a)
}

pub fn fermer(simuler: bool) -> Result<Value> {
    if simuler {
        return Ok(json!("fermer l'installation par le réseau"));
    }
    changer(&["installation-fermer"])
}

/// Copie le certificat, public, à mettre dans le BIOS des postes.
pub fn copier_certificat(dossier: &str, volume: Option<&str>, simuler: bool) -> Result<Value> {
    let v = registre(&["installation"])?;
    let e: EtatInstallation = serde_json::from_value(v["etat"].clone())?;
    let der = barbacane_passerelle::installation::certificat_der(&e)
        .map_err(|_| refus("aucun certificat : activer d'abord l'installation par le réseau"))?;
    if simuler {
        return Ok(json!(format!(
            "copier le certificat d'installation dans {dossier}"
        )));
    }
    let d = usb::destination(dossier, volume)?;
    ecrire_atomique_mode(&d.chemin.join("barbacane-installation.cer"), &der, 0o644)?;
    d.fermer()?;
    Ok(json!({"fichier": "barbacane-installation.cer", "empreinte": e.empreinte, "url": e.url}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn une_seule_adresse_un_seul_fichier() {
        let d = |x: &str| demande(format!("{x}\r\nHost: a\r\n\r\n").as_bytes());
        assert_eq!(d("GET /borne.iso HTTP/1.1"), Some(true));
        assert_eq!(d("HEAD /borne.iso HTTP/1.1"), Some(false));
        for x in [
            "GET / HTTP/1.1",
            "GET /../etc/passwd HTTP/1.1",
            "GET /borne.iso?x HTTP/1.1",
            "GET //borne.iso HTTP/1.1",
            "POST /borne.iso HTTP/1.1",
            "GET  /borne.iso HTTP/1.1",
            "GET /borne.iso",
            "",
        ] {
            assert_eq!(d(x), None, "{x}");
        }
        assert_eq!(demande(&[0xff, 0xfe]), None);
    }

    #[test]
    fn pare_feu_vide_ou_borne_dans_le_temps() {
        assert_eq!(regles(None), "flush set inet barbacane installation\n");
        let f = Fenetre {
            fin: 1600,
            macs: vec!["02:00:00:00:00:01".into(), "02:00:00:00:00:02".into()],
        };
        let r = regles(Some((&f, 1000)));
        assert!(r.starts_with("flush set"));
        assert!(
            r.contains("{ 02:00:00:00:00:01 timeout 600s, 02:00:00:00:00:02 timeout 600s }"),
            "{r}"
        );
    }

    #[test]
    fn evenements_douteux_ignores() {
        let arp = "IP address HW type Flags HW address Mask Device\n10.20.0.100 0x1 0x2 02:00:00:00:00:01 * brn\n";
        let l = lire_evenements(
            "50 10.20.0.100 commence\nx\n99 ../../x complet\n60 10.20.0.7 complet\n999 10.20.0.7 complet\n",
            arp,
            100,
        );
        assert_eq!(l.len(), 3);
        assert_eq!(l[0].mac.as_deref(), Some("02:00:00:00:00:01"));
        assert!(!l[0].complet && l[1].complet && l[1].mac.is_none());
        assert_eq!(l[2].le, 100, "jamais dans le futur");
    }
}
