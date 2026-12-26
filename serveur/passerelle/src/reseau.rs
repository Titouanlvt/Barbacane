//! Réseau des bornes (v2.15.0, `docs/suite/reseau-bornes.md`) : adresses données par le SI (par défaut)
//! ou par le serveur (DHCP de systemd-networkd, IPv4, interface « bornes » seulement).
//!
//! La Console écrit le réglage dans `serveur/reseau.json` ; root le relit (`barbacane service reseau`),
//! l'applique et répond dans `serveur/reseau-etat.json`. Seules les adresses MAC déclarées reçoivent
//! une adresse, toujours la même. Une MAC se copie : c'est un garde-fou, pas une authentification.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail};
use barbacane_audit::Evenement;
use serde::{Deserialize, Serialize};

use crate::outils::ecrire_atomique;
use crate::registre::Stockage;
use crate::sauvegarde::{dossier, lire_fichier};

const FICHIER: &str = "reseau.json";
const ETAT: &str = "reseau-etat.json";
const VERROU: &str = "reseau.verrou";
pub const BORNES_MAX: usize = 500;
/// Équipements inconnus retenus : un flot de fausses MAC ne remplit ni la Console ni le disque.
pub const INCONNUES_MAX: usize = 64;
/// Un équipement inconnu qui ne demande plus rien est oublié après un jour.
pub const INCONNUE_S: u64 = 86400;
/// Une ligne d'alerte au journal toutes les dix minutes au plus.
const ECART_ALERTES_S: u64 = 600;
/// Le suivi transmet son état toutes les dix minutes au moins.
const SUIVI_MAX_S: u64 = 1800;
const TAILLE_MAX: u64 = 262_144;

/// Adresse MAC d'un équipement : `aa:bb:cc:dd:ee:ff`, ni nulle ni de groupe. Tirets et majuscules admis.
pub fn normaliser_mac(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_lowercase().replace('-', ":");
    let octets: Option<Vec<u8>> = s
        .split(':')
        .map(|x| {
            (x.len() == 2 && x.bytes().all(|c| c.is_ascii_hexdigit()))
                .then(|| u8::from_str_radix(x, 16).ok())?
        })
        .collect();
    let o = octets.filter(|o| o.len() == 6)?;
    (o[0] & 1 == 0 && o.iter().any(|x| *x != 0)).then_some(s)
}

/// Adresses données aux bornes : `nombre` adresses à partir de `premiere`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plage {
    pub premiere: Ipv4Addr,
    pub nombre: u16,
}

impl Plage {
    pub fn nouvelle(premiere: &str, nombre: &str) -> Result<Plage> {
        let p = Plage {
            premiere: premiere
                .trim()
                .parse()
                .context("première adresse : IPv4 attendue, par exemple 10.20.0.100")?,
            nombre: nombre
                .trim()
                .parse()
                .context("nombre d'adresses : nombre attendu")?,
        };
        p.valider()?;
        Ok(p)
    }

    pub fn valider(&self) -> Result<()> {
        if !(1..=BORNES_MAX as u16).contains(&self.nombre) {
            bail!("nombre d'adresses : de 1 à {BORNES_MAX}");
        }
        if u32::from(self.premiere)
            .checked_add(u32::from(self.nombre))
            .is_none()
        {
            bail!("plage d'adresses impossible");
        }
        Ok(())
    }

    pub fn adresses(&self) -> impl Iterator<Item = Ipv4Addr> + use<> {
        let d = u32::from(self.premiere);
        (d..d.saturating_add(u32::from(self.nombre))).map(Ipv4Addr::from)
    }

    pub fn derniere(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.premiere).saturating_add(u32::from(self.nombre) - 1))
    }

    /// La plage tient dans le réseau du serveur (`a.b.c.d/n`), sans son adresse, celle du réseau ni celle de diffusion.
    pub fn controler(&self, serveur: &str) -> Result<()> {
        self.valider()?;
        let (ip, n) = serveur
            .split_once('/')
            .and_then(|(a, n)| Some((a.parse::<Ipv4Addr>().ok()?, n.parse::<u32>().ok()?)))
            .filter(|(_, n)| (1..=30).contains(n))
            .with_context(|| format!("adresse du serveur illisible : {serveur}"))?;
        let masque = u32::MAX << (32 - n);
        let reseau = u32::from(ip) & masque;
        let (a, z) = (u32::from(self.premiere), u32::from(self.derniere()));
        if a <= reseau || z >= (reseau | !masque) {
            bail!(
                "la plage sort du réseau des bornes : de {} à {}",
                Ipv4Addr::from(reseau + 1),
                Ipv4Addr::from((reseau | !masque) - 1)
            );
        }
        if (a..=z).contains(&u32::from(ip)) {
            bail!("la plage contient l'adresse du serveur ({ip})");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Borne {
    pub mac: String,
    #[serde(default)]
    pub nom: String,
    /// Attribuée une fois pour toutes, dès qu'une plage est réglée.
    #[serde(default)]
    pub adresse: Option<Ipv4Addr>,
}

/// Réglage écrit par la Console, relu en entier par root.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reseau {
    /// Vrai : le serveur donne les adresses. Faux : c'est le SI.
    pub gere: bool,
    /// Dernier changement de mode ou de plage : root n'essaie qu'une fois un réglage refusé.
    #[serde(default)]
    pub regle_le: u64,
    #[serde(default)]
    pub plage: Option<Plage>,
    #[serde(default)]
    pub bornes: Vec<Borne>,
}

impl Reseau {
    pub fn valider(&self) -> Result<()> {
        if self.gere && self.plage.is_none() {
            bail!("plage d'adresses à indiquer");
        }
        if let Some(p) = &self.plage {
            p.valider()?;
        }
        if self.bornes.len() > BORNES_MAX {
            bail!("{BORNES_MAX} équipements au plus");
        }
        let (mut macs, mut adresses) = (BTreeSet::new(), BTreeSet::new());
        for b in &self.bornes {
            if normaliser_mac(&b.mac).as_deref() != Some(&b.mac) || !macs.insert(&b.mac) {
                bail!("adresse MAC invalide ou en double : {:?}", b.mac);
            }
            nom_valide(&b.nom)?;
            match (&self.plage, b.adresse) {
                (Some(p), Some(a)) if p.adresses().any(|x| x == a) && adresses.insert(a) => {}
                (None, None) => {}
                _ => bail!("adresse de {} hors de la plage ou en double", b.mac),
            }
        }
        Ok(())
    }

    /// Donne une adresse libre à qui n'en a pas, ou plus dans la plage. Les autres gardent la leur.
    fn attribuer(&mut self) -> Result<()> {
        let Some(p) = self.plage else { return Ok(()) };
        let toutes: BTreeSet<Ipv4Addr> = p.adresses().collect();
        for b in &mut self.bornes {
            b.adresse = b.adresse.filter(|a| toutes.contains(a));
        }
        let prises: BTreeSet<Ipv4Addr> = self.bornes.iter().filter_map(|b| b.adresse).collect();
        let mut libres = toutes.difference(&prises);
        for b in self.bornes.iter_mut().filter(|b| b.adresse.is_none()) {
            b.adresse = Some(*libres.next().with_context(|| {
                format!("plage pleine : {} adresses pour plus d'équipements déclarés. Agrandissez la plage ou retirez un équipement", p.nombre)
            })?);
        }
        Ok(())
    }

    pub fn borne(&self, mac: &str) -> Option<&Borne> {
        self.bornes.iter().find(|b| b.mac == mac)
    }
}

fn nom_valide(n: &str) -> Result<()> {
    if n.chars().count() > 40 || n.chars().any(char::is_control) || n.trim() != n {
        bail!("nom d'équipement : 40 caractères au plus, sur une ligne");
    }
    Ok(())
}

/// Liste saisie à l'avance : une ligne par équipement, `MAC nom` (nom facultatif, séparé par une
/// espace, une virgule ou un point-virgule). Une ligne fausse refuse tout, avec son numéro.
pub fn analyser_liste(texte: &str) -> Result<Vec<(String, String)>> {
    let mut v = Vec::new();
    for (i, l) in texte.lines().enumerate() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let (m, nom) = l
            .split_once(|c: char| c.is_whitespace() || c == ',' || c == ';')
            .unwrap_or((l, ""));
        let mac = normaliser_mac(m).with_context(|| {
            format!(
                "ligne {} : adresse MAC attendue, par exemple 0c:9d:92:12:34:56",
                i + 1
            )
        })?;
        let nom = nom.trim_matches(|c: char| c.is_whitespace() || c == ',' || c == ';');
        nom_valide(nom).with_context(|| format!("ligne {}", i + 1))?;
        v.push((mac, nom.to_owned()));
        if v.len() > BORNES_MAX {
            bail!("{BORNES_MAX} équipements au plus");
        }
    }
    if v.is_empty() {
        bail!("aucune adresse MAC donnée");
    }
    Ok(v)
}

/// Réglage en place ; un fichier abîmé est une erreur, jamais un réglage par défaut.
pub fn lire(s: &Stockage) -> Result<Reseau> {
    let Some(o) = lire_fichier(s, FICHIER, TAILLE_MAX)? else {
        return Ok(Reseau::default());
    };
    let r: Reseau = serde_json::from_slice(&o).context("réglage du réseau des bornes illisible")?;
    r.valider()
        .context("réglage du réseau des bornes illisible")?;
    Ok(r)
}

/// Une modification à la fois (Console et commande `barbacane`) ; trace d'abord, puis écriture.
fn modifier(
    s: &Stockage,
    acteur: &str,
    reparer: bool,
    f: impl FnOnce(&mut Reseau) -> Result<Vec<String>>,
) -> Result<()> {
    let v = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dossier(s)?.join(VERROU))?;
    v.lock()?;
    let (avant, abime) = match lire(s) {
        Err(_) if reparer => (Reseau::default(), true),
        r => (r?, false),
    };
    let mut r = avant.clone();
    let actions = f(&mut r)?;
    r.attribuer()?;
    r.valider()?;
    if r == avant && !abime {
        return Ok(());
    }
    for action in actions {
        s.auditer(acteur, Evenement::Administration { action })?;
    }
    ecrire_atomique(&dossier(s)?.join(FICHIER), &serde_json::to_vec_pretty(&r)?)
}

/// Choisit qui donne les adresses. Revenir au SI garde la plage et la liste, et répare un réglage illisible
/// (la liste est alors perdue).
pub fn regler(s: &Stockage, plage: Option<Plage>, acteur: &str, t: u64) -> Result<()> {
    controler(s, plage)?;
    modifier(s, acteur, plage.is_none(), |r| {
        r.gere = plage.is_some();
        r.plage = plage.or(r.plage);
        // Même réglage redemandé : c'est un nouvel essai, après un refus.
        r.regle_le = t.max(r.regle_le + 1);
        Ok(vec![match plage {
            None => "reseau-bornes:si".into(),
            Some(p) => format!("reseau-bornes:barbacane:{}:{}", p.premiere, p.nombre),
        }])
    })
}

/// Ce qui peut être vérifié avant d'écrire (à la demande, puis à l'application).
pub fn controler(s: &Stockage, plage: Option<Plage>) -> Result<()> {
    let Some(p) = plage else { return Ok(()) };
    let e = lire_etat(s)?
        .context("le serveur n'a pas encore transmis son adresse : réessayez dans une minute")?;
    p.controler(&e.serveur)?;
    Reseau {
        plage: Some(p),
        ..lire(s)?
    }
    .attribuer()
}

/// Déclare des équipements ; un équipement déjà là prend le nouveau nom, s'il y en a un. Renvoie les MAC ajoutées.
pub fn autoriser(s: &Stockage, liste: &[(String, String)], acteur: &str) -> Result<Vec<String>> {
    let mut ajoutees = Vec::new();
    modifier(s, acteur, false, |r| {
        let mut actions = Vec::new();
        for (mac, nom) in liste {
            let mac = normaliser_mac(mac).context("adresse MAC invalide")?;
            match r.bornes.iter_mut().find(|b| b.mac == mac) {
                Some(b) => {
                    if !nom.is_empty() && b.nom != *nom {
                        b.nom.clone_from(nom);
                        actions.push(format!("equipement-renomme:{mac}"));
                    }
                }
                None => {
                    r.bornes.push(Borne {
                        mac: mac.clone(),
                        nom: nom.clone(),
                        adresse: None,
                    });
                    actions.push(format!("equipement-autorise:{mac}"));
                    ajoutees.push(mac);
                }
            }
        }
        Ok(actions)
    })?;
    Ok(ajoutees)
}

pub fn retirer(s: &Stockage, mac: &str, acteur: &str) -> Result<()> {
    let mac = normaliser_mac(mac).context("adresse MAC invalide")?;
    modifier(s, acteur, false, |r| {
        if r.borne(&mac).is_none() {
            bail!("{mac} n'est pas dans la liste");
        }
        r.bornes.retain(|b| b.mac != mac);
        Ok(vec![format!("equipement-retire:{mac}")])
    })
}

// ───────────────────────────── ce que root a constaté ─────────────────────────────

/// Adresse prise par un équipement déclaré.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bail {
    pub mac: String,
    pub adresse: Ipv4Addr,
    pub expire_le: u64,
}

/// Équipement non déclaré qui a demandé une adresse, sans en recevoir.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inconnue {
    pub mac: String,
    pub vue_le: u64,
    /// Déjà inscrite au journal.
    #[serde(default)]
    pub signalee: bool,
}

/// Écrit par root. Champs inconnus tolérés : un retour à une version précédente reste lisible.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EtatReseau {
    pub le: u64,
    /// Adresse du serveur sur le réseau des bornes, `a.b.c.d/n`.
    pub serveur: String,
    /// Le serveur donne vraiment des adresses.
    pub actif: bool,
    /// Pourquoi le réglage demandé n'est pas en place.
    pub refus: Option<String>,
    /// Autre serveur DHCP entendu sur le réseau des bornes, au dernier essai.
    pub etranger: Option<Ipv4Addr>,
    pub baux: Vec<Bail>,
    pub inconnues: Vec<Inconnue>,
    /// Dernière alerte « équipement inconnu » inscrite au journal.
    pub alerte_le: u64,
}

pub fn lire_etat(s: &Stockage) -> Result<Option<EtatReseau>> {
    lire_fichier(s, ETAT, TAILLE_MAX)?
        .map(|o| serde_json::from_slice(&o).context("état du réseau des bornes illisible"))
        .transpose()
}

/// Reçoit l'état écrit par root ; les nouveautés vont au journal chaîné, donc aussi à l'export Syslog.
pub fn ecrire_etat(s: &Stockage, json: &[u8]) -> Result<()> {
    let mut e: EtatReseau =
        serde_json::from_slice(json).context("état du réseau des bornes illisible")?;
    if e.inconnues.len() > INCONNUES_MAX || e.baux.len() > BORNES_MAX {
        bail!("état du réseau des bornes trop long");
    }
    // Un ancien état abîmé ne doit pas bloquer le nouveau.
    let avant = lire_etat(s).ok().flatten().unwrap_or_default();
    let acteur = crate::admin::acteur_local();
    let consigner = |action: String| s.auditer(&acteur, Evenement::Administration { action });
    e.alerte_le = avant.alerte_le.min(e.le);
    for i in &mut e.inconnues {
        i.mac = normaliser_mac(&i.mac).context("adresse MAC invalide")?;
        i.signalee = avant.inconnues.iter().any(|a| a.mac == i.mac && a.signalee);
    }
    let neuves: Vec<&str> = e
        .inconnues
        .iter()
        .filter(|i| !i.signalee)
        .map(|i| i.mac.as_str())
        .collect();
    if !neuves.is_empty() && (e.alerte_le == 0 || e.alerte_le + ECART_ALERTES_S <= e.le) {
        let mut a = format!(
            "equipement-inconnu:{}",
            neuves.iter().take(5).copied().collect::<Vec<_>>().join("+")
        );
        if neuves.len() > 5 {
            a.push_str(&format!("+{}", neuves.len() - 5));
        }
        consigner(a)?;
        e.inconnues.iter_mut().for_each(|i| i.signalee = true);
        e.alerte_le = e.le;
    }
    if e.etranger != avant.etranger
        && let Some(a) = e.etranger
    {
        consigner(format!("dhcp-etranger:{a}"))?;
    }
    if e.actif != avant.actif {
        consigner(format!(
            "dhcp-bornes:{}",
            if e.actif { "en-service" } else { "arrete" }
        ))?;
    }
    if e.refus != avant.refus && e.refus.is_some() {
        consigner("dhcp-bornes:refuse".into())?;
    }
    ecrire_atomique(&dossier(s)?.join(ETAT), &serde_json::to_vec(&e)?)
}

/// Équipements inconnus et pas encore déclarés depuis.
pub fn inconnues<'a>(r: &Reseau, e: &'a EtatReseau) -> Vec<&'a Inconnue> {
    e.inconnues
        .iter()
        .filter(|i| r.borne(&i.mac).is_none())
        .collect()
}

/// Alertes sur le réseau des bornes (Console, `reseau.etat`).
pub fn alertes(s: &Stockage, t: u64) -> Vec<String> {
    let (r, e) = match (lire(s), lire_etat(s)) {
        (Ok(r), Ok(e)) => (r, e.unwrap_or_default()),
        (Err(x), _) => {
            return vec![format!(
                "{x:#}. Rendez les adresses au SI, puis réglez de nouveau (page Serveur, Réseau des bornes)."
            )];
        }
        (_, Err(x)) => return vec![format!("{x:#}")],
    };
    let mut v = Vec::new();
    if r.gere
        && r.regle_le <= e.le
        && let Some(x) = &e.refus
    {
        v.push(format!(
            "Le serveur ne donne pas d'adresses aux bornes : {x}."
        ));
    }
    if !r.gere {
        return v;
    }
    let l = inconnues(&r, &e);
    if let Some(i) = l.first() {
        v.push(if l.len() == 1 {
            format!(
                "Nouvel équipement sur le réseau des bornes : {}. Aucune adresse ne lui a été donnée. À autoriser ou à débrancher, page Serveur, Réseau des bornes.",
                i.mac
            )
        } else {
            format!(
                "{} nouveaux équipements sur le réseau des bornes{}. Aucune adresse ne leur a été donnée. À autoriser ou à débrancher, page Serveur, Réseau des bornes.",
                l.len(),
                if e.inconnues.len() >= INCONNUES_MAX { ", ou plus" } else { "" }
            )
        });
    }
    if e.actif {
        if let Some(a) = e.etranger {
            v.push(format!(
                "Un autre serveur DHCP répond sur le réseau des bornes ({a}) : débranchez-le, ou rendez les adresses au SI, page Serveur, Réseau des bornes."
            ));
        }
        if e.le + SUIVI_MAX_S < t {
            v.push(format!(
                "Le réseau des bornes n'est plus suivi depuis le {}.",
                crate::outils::date_utc(e.le)
            ));
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0c:9d:92:00:00:01";

    #[test]
    fn mac_normalisee_ou_refusee() {
        assert_eq!(normaliser_mac(" 0C-9D-92-00-00-01 ").as_deref(), Some(A));
        for x in [
            "",
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "01:00:5e:00:00:01",
            "0c:9d:92:00:00",
            "0c:9d:92:00:00:01:02",
            "0c:9d:92:00:00:+1",
            "0c:9d:92:00:00:1",
            "0c:9d:92:00:00:01 }",
        ] {
            assert_eq!(normaliser_mac(x), None, "{x}");
        }
    }

    #[test]
    fn plage_dans_le_reseau_du_serveur() {
        let c = |p, n: &str| Plage::nouvelle(p, n).and_then(|p| p.controler("10.20.0.5/24"));
        assert!(c("10.20.0.100", "50").is_ok());
        assert!(c("10.20.0.6", "249").is_ok());
        for (p, n) in [
            ("10.20.0.0", "2"),
            ("10.20.0.1", "5"),
            ("10.20.0.250", "6"),
            ("10.21.0.10", "5"),
            ("10.20.0.100", "0"),
            ("10.20.0.100", "501"),
            ("255.255.255.255", "1"),
            ("10.20.0", "1"),
        ] {
            assert!(c(p, n).is_err(), "{p} {n}");
        }
    }

    #[test]
    fn liste_saisie() {
        let l = analyser_liste(
            "# hall\n0C:9D:92:00:00:01 Hall nord\n\n0c-9d-92-00-00-02;Accueil\n0c:9d:92:00:00:03\n",
        )
        .unwrap();
        assert_eq!(l.len(), 3);
        assert_eq!(l[0], (A.into(), "Hall nord".into()));
        assert_eq!(l[1].1, "Accueil");
        let e = analyser_liste("0c:9d:92:00:00:01\nborne 2").unwrap_err();
        assert!(e.to_string().starts_with("ligne 2"), "{e}");
        assert!(analyser_liste("\n").is_err());
        assert!(analyser_liste(&format!("{A} {}", "x".repeat(41))).is_err());
    }

    fn banc() -> (tempfile::TempDir, Stockage) {
        let d = tempfile::tempdir().unwrap();
        let s = Stockage::ouvrir(d.path()).unwrap();
        (d, s)
    }

    fn etat(le: u64, inconnues: &[String]) -> Vec<u8> {
        serde_json::to_vec(&EtatReseau {
            le,
            serveur: "10.20.0.5/24".into(),
            actif: true,
            inconnues: inconnues
                .iter()
                .map(|m| Inconnue {
                    mac: m.clone(),
                    vue_le: le,
                    signalee: false,
                })
                .collect(),
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn adresses_stables_et_plage_pleine() {
        let (_d, s) = banc();
        let p = |a: &str, n: &str| Some(Plage::nouvelle(a, n).unwrap());
        assert!(!lire(&s).unwrap().gere, "le SI par défaut");
        assert!(
            regler(&s, p("10.20.0.100", "2"), "x", 1).is_err(),
            "adresse du serveur inconnue"
        );
        ecrire_etat(&s, &etat(1, &[])).unwrap();
        // Déclarée à l'avance, avant toute plage.
        let l = |m: &str| vec![(m.to_owned(), String::new())];
        autoriser(&s, &l(A), "x").unwrap();
        assert_eq!(lire(&s).unwrap().bornes[0].adresse, None);
        regler(&s, p("10.20.0.100", "2"), "x", 2).unwrap();
        autoriser(&s, &l("0c:9d:92:00:00:02"), "x").unwrap();
        let r = lire(&s).unwrap();
        assert_eq!(r.bornes[0].adresse, Some(Ipv4Addr::new(10, 20, 0, 100)));
        let e = autoriser(&s, &l("0c:9d:92:00:00:03"), "x").unwrap_err();
        assert!(e.to_string().contains("plage pleine"), "{e}");
        assert_eq!(lire(&s).unwrap(), r, "rien d'écrit");
        assert!(regler(&s, p("10.20.0.100", "1"), "x", 3).is_err());
        // Retirer puis ajouter ne déplace pas les autres.
        retirer(&s, A, "x").unwrap();
        autoriser(&s, &l("0c:9d:92:00:00:03"), "x").unwrap();
        let r = lire(&s).unwrap();
        assert_eq!(
            r.borne("0c:9d:92:00:00:02").unwrap().adresse,
            Some(Ipv4Addr::new(10, 20, 0, 101))
        );
        assert_eq!(
            r.borne("0c:9d:92:00:00:03").unwrap().adresse,
            Some(Ipv4Addr::new(10, 20, 0, 100))
        );
        // Retour au SI : la liste reste.
        regler(&s, None, "x", 4).unwrap();
        let r = lire(&s).unwrap();
        assert!(!r.gere && r.bornes.len() == 2 && r.plage.is_some());
        assert!(retirer(&s, A, "x").is_err());
    }

    #[test]
    fn reglage_abime_ou_piege_refuse() {
        let (_d, s) = banc();
        for x in [
            "",
            "{}",
            r#"{"gere":true}"#,
            r#"{"gere":false,"x":1}"#,
            r#"{"gere":false,"bornes":[{"mac":"0C:9D:92:00:00:01"}]}"#,
            r#"{"gere":false,"bornes":[{"mac":"0c:9d:92:00:00:01","nom":"a\nb"}]}"#,
            r#"{"gere":true,"plage":{"premiere":"10.20.0.100","nombre":2},"bornes":[{"mac":"0c:9d:92:00:00:01","adresse":"10.20.0.5"}]}"#,
        ] {
            std::fs::write(dossier(&s).unwrap().join(FICHIER), x).unwrap();
            assert!(lire(&s).is_err(), "{x}");
            assert_eq!(alertes(&s, 1).len(), 1, "{x}");
        }
        assert!(autoriser(&s, &[(A.into(), String::new())], "x").is_err());
        regler(&s, None, "x", 1).unwrap();
        assert!(alertes(&s, 1).is_empty(), "réparé");
    }

    #[test]
    fn alertes_groupees_au_journal() {
        let (_d, s) = banc();
        let lignes = || {
            std::fs::read_to_string(s.dossier().join("audit.jsonl"))
                .unwrap()
                .matches("equipement-inconnu")
                .count()
        };
        let m: Vec<String> = (0..INCONNUES_MAX)
            .map(|i| format!("02:00:00:00:00:{i:02x}"))
            .collect();
        ecrire_etat(&s, &etat(1000, &m[1..2])).unwrap();
        assert_eq!(lignes(), 1);
        // Un flot de MAC : une ligne toutes les dix minutes, pas une par équipement.
        ecrire_etat(&s, &etat(1060, &m)).unwrap();
        assert_eq!(lignes(), 1);
        ecrire_etat(&s, &etat(1600, &m)).unwrap();
        ecrire_etat(&s, &etat(2300, &m)).unwrap();
        assert_eq!(lignes(), 2);
        let mut trop = m.clone();
        trop.push(A.into());
        assert!(ecrire_etat(&s, &etat(3000, &trop)).is_err());

        regler(
            &s,
            Some(Plage::nouvelle("10.20.0.100", "9").unwrap()),
            "x",
            1,
        )
        .unwrap();
        ecrire_etat(&s, &etat(4000, &m[1..2])).unwrap();
        assert!(alertes(&s, 4000)[0].starts_with("Nouvel équipement"));
        assert_eq!(alertes(&s, 9000).len(), 2, "suivi arrêté");
        autoriser(&s, &[(m[1].clone(), String::new())], "x").unwrap();
        assert!(alertes(&s, 4000).is_empty(), "autorisé : plus d'alerte");
    }
}
