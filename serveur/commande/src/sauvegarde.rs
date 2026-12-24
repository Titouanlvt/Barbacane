//! Sauvegarde planifiée (`docs/suite/sauvegarde-planifiee.md`) : supports préparés à la console,
//! plan relu strictement, exécution par systemd. L'archive elle-même est faite par
//! `barbacane-sauvegarde` : chiffrée pour une clé hors du serveur, signée par le TPM.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use barbacane_passerelle::outils::{ecrire_atomique, maintenant};
use barbacane_passerelle::sauvegarde::{
    ECART_DEMANDES_S, Echec, GARDER_DEFAUT, Plan, Reussite, Support,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::outils::{CONF, DONNEES, incorrect, lancer, lire, occupe, refus, registre};
use crate::usb::{self, Bloc, Montage};

const ETIQUETTE: &str = "BARBACANE-SAUV";
const DOSSIER: &str = "barbacane";
const GLISSIERE: &str = "/etc/systemd/system/barbacane-sauvegarde.timer.d";
const MINUTERIE: &str = "barbacane-sauvegarde.timer";

pub fn destinataire() -> PathBuf {
    Path::new(CONF).join("sauvegarde/destinataire.pem")
}

/// Supports connus et dernier résultat : écrit par root seulement.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Memoire {
    pub supports: Vec<Support>,
    pub echec: Option<Echec>,
}

impl Memoire {
    fn chemin() -> PathBuf {
        Path::new(DONNEES).join("sauvegardes.json")
    }

    pub fn lire() -> Result<Memoire> {
        match std::fs::read(Memoire::chemin()) {
            Ok(o) => serde_json::from_slice(&o).context("sauvegardes.json illisible"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Memoire::default()),
            Err(e) => Err(e).context("sauvegardes.json"),
        }
    }

    fn ecrire(&self) -> Result<()> {
        ecrire_atomique(&Memoire::chemin(), &serde_json::to_vec_pretty(self)?)
    }

    pub fn uuids(&self) -> Vec<String> {
        self.supports.iter().map(|s| s.uuid.clone()).collect()
    }
}

/// Une opération à la fois sur les supports.
fn verrou() -> Result<std::fs::File> {
    std::fs::create_dir_all("/run/barbacane")?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open("/run/barbacane/sauvegarde.verrou")?;
    f.try_lock()
        .map_err(|_| occupe("une sauvegarde est en cours"))?;
    Ok(f)
}

pub fn nom_support_valide(n: &str) -> bool {
    (1..=32).contains(&n.len())
        && n.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

// ───────────────────────────── supports ─────────────────────────────

fn disque_usb(chemin: &str) -> Result<Bloc> {
    let d = usb::disques()?
        .into_iter()
        .find(|d| d.path == chemin)
        .ok_or_else(|| refus(format!("{chemin} n'est pas un disque ou une clé USB")))?;
    if d.monte() {
        return Err(refus(format!("{chemin} est en cours d'utilisation")));
    }
    Ok(d)
}

fn nouveau_nom(m: &Memoire, nom: &str) -> Result<()> {
    if !nom_support_valide(nom) {
        return Err(incorrect(
            "nom du support : 1 à 32 caractères parmi a-z, 0-9 et « - »",
        ));
    }
    if m.supports.iter().any(|s| s.nom == nom) {
        return Err(refus(format!("un support s'appelle déjà {nom}")));
    }
    Ok(())
}

/// Efface un disque USB et l'inscrit comme support. Renvoie ce qui serait fait si `simuler`.
pub fn preparer(disque: &str, nom: &str, confirmer: Option<&str>, simuler: bool) -> Result<Value> {
    let _v = verrou()?;
    let mut m = Memoire::lire()?;
    nouveau_nom(&m, nom)?;
    let d = disque_usb(disque)?;
    if simuler {
        return Ok(json!(format!(
            "EFFACER {}, puis l'inscrire comme support « {nom} »",
            d.libelle()
        )));
    }
    if confirmer != Some(disque) {
        return Err(refus(format!(
            "tout le contenu de {} sera effacé : ajouter --confirmer {disque}",
            d.libelle()
        )));
    }
    lancer(&["wipefs", "--all", "--quiet", disque], None)?;
    lancer(
        &["mkfs.ext4", "-q", "-F", "-m", "0", "-L", ETIQUETTE, disque],
        None,
    )?;
    let uuid = lancer(&["blkid", "-p", "-s", "UUID", "-o", "value", disque], None)?;
    inscrire(&mut m, uuid.trim(), nom)
}

/// Inscrit un volume ext4 déjà formaté (support d'un ancien serveur) sans l'effacer.
pub fn ajouter(volume: &str, nom: &str, simuler: bool) -> Result<Value> {
    let _v = verrou()?;
    let mut m = Memoire::lire()?;
    nouveau_nom(&m, nom)?;
    let v = usb::volumes(&usb::disques()?, &[])
        .into_iter()
        .find(|b| b.path == volume)
        .ok_or_else(|| refus(format!("{volume} n'est pas un volume d'un disque USB")))?;
    if v.fstype.as_deref() != Some("ext4") {
        return Err(refus(format!(
            "{volume} n'est pas en ext4 : le préparer (sauvegarde.preparer-support)"
        )));
    }
    let uuid = v.uuid.context("volume sans identifiant")?;
    if m.uuids().contains(&uuid) {
        return Err(refus("ce support est déjà inscrit"));
    }
    if simuler {
        return Ok(json!(format!("inscrire {volume} comme support « {nom} »")));
    }
    inscrire(&mut m, &uuid, nom)
}

fn inscrire(m: &mut Memoire, uuid: &str, nom: &str) -> Result<Value> {
    m.supports.push(Support {
        uuid: uuid.into(),
        nom: nom.into(),
        derniere: None,
    });
    m.ecrire()?;
    registre(&["noter", &format!("sauvegarde-support-ajoute:{nom}")])?;
    Ok(json!({"support": nom, "uuid": uuid}))
}

pub fn retirer(nom: &str, simuler: bool) -> Result<Value> {
    let _v = verrou()?;
    let mut m = Memoire::lire()?;
    let avant = m.supports.len();
    m.supports.retain(|s| s.nom != nom);
    if m.supports.len() == avant {
        return Err(incorrect(format!("support inconnu : {nom}")));
    }
    if simuler {
        return Ok(json!(format!(
            "ne plus utiliser le support « {nom} » (son contenu reste)"
        )));
    }
    m.ecrire()?;
    registre(&["noter", &format!("sauvegarde-support-retire:{nom}")])?;
    Ok(json!({"retire": nom}))
}

// ───────────────────────────── certificat de la clé de sauvegarde ─────────────────────────────

/// Contrôle le certificat et rend son empreinte SHA-256.
fn controler_certificat(pem: &str) -> Result<String> {
    if pem.contains("PRIVATE KEY") {
        return Err(refus(
            "ce fichier contient une clé privée : elle ne doit jamais venir sur le serveur",
        ));
    }
    let t = lancer(
        &[
            "openssl",
            "x509",
            "-noout",
            "-fingerprint",
            "-sha256",
            "-ext",
            "keyUsage",
        ],
        Some(pem.as_bytes()),
    )
    .map_err(|_| incorrect("certificat PEM attendu (destinataire.pem)"))?;
    if !t.contains("Key Agreement") {
        return Err(incorrect(
            "ce certificat n'est pas celui d'une clé de sauvegarde (barbacane-sauvegarde cles-destinataire)",
        ));
    }
    let e = t
        .lines()
        .find_map(|l| l.split_once('=').map(|(_, e)| e.replace(':', "")))
        .context("empreinte du certificat illisible")?;
    Ok(e.to_lowercase())
}

/// Dépose le certificat ; en remplacer un exige `confirmer` = 16 premiers caractères du nouveau.
pub fn deposer_destinataire(pem: &str, confirmer: Option<&str>, simuler: bool) -> Result<Value> {
    let neuf = controler_certificat(pem)?;
    let ancien = std::fs::read_to_string(destinataire())
        .ok()
        .map(|p| controler_certificat(&p))
        .transpose()?;
    if ancien.as_ref() == Some(&neuf) {
        return Ok(json!({"empreinte": neuf, "change": false}));
    }
    if simuler {
        return Ok(json!(format!("déposer le certificat d'empreinte {neuf}")));
    }
    if ancien.is_some() && confirmer != neuf.get(..16) {
        return Err(refus(format!(
            "une autre clé de sauvegarde est en place : ajouter --confirmer {}",
            &neuf[..16]
        )));
    }
    ecrire_atomique(&destinataire(), pem.as_bytes())?;
    std::fs::set_permissions(destinataire(), std::fs::Permissions::from_mode(0o644))?;
    registre(&["noter", &format!("sauvegarde-cle:{}", &neuf[..16])])?;
    Ok(json!({"empreinte": neuf, "change": true}))
}

// ───────────────────────────── plan ─────────────────────────────

pub fn planifier(
    frequence: &str,
    heure: &str,
    garder: Option<&str>,
    simuler: bool,
) -> Result<Value> {
    let garder = match garder {
        None => GARDER_DEFAUT,
        Some(g) => g
            .parse()
            .map_err(|_| incorrect("--garder : nombre attendu"))?,
    };
    let p = Plan::nouveau(frequence, heure, garder).map_err(|e| incorrect(e.to_string()))?;
    if simuler {
        return Ok(json!(format!(
            "sauvegarde {}, {} gardées par support",
            p.calendrier(),
            p.garder
        )));
    }
    registre(&[
        "sauvegarde-plan",
        &p.frequence,
        &p.heure,
        &p.garder.to_string(),
    ])
    .map_err(|e| refus(e.to_string()))?;
    appliquer_plan()
}

fn plan() -> Result<Option<Plan>> {
    let v = registre(&["sauvegarde-plan"])?;
    match v["etat"].as_str() {
        Some("actif") => {}
        Some("absent" | "arrete") => return Ok(None),
        // La minuterie garde le dernier plan valable.
        _ => bail!("plan de sauvegarde illisible"),
    }
    // Relu et contrôlé ici : la Console n'écrit que cette ligne, rien d'autre n'entre dans systemd.
    let p: Plan = serde_json::from_value(v["plan"].clone())?;
    p.valider()?;
    Ok(Some(p))
}

/// (root) Règle la minuterie de systemd d'après le plan en vigueur.
pub fn appliquer_plan() -> Result<Value> {
    let p = plan()?;
    let fichier = Path::new(GLISSIERE).join("plan.conf");
    match &p {
        Some(p) => {
            std::fs::create_dir_all(GLISSIERE)?;
            let t = format!(
                "# Écrit par « barbacane » d'après le plan réglé (sauvegarde.planifier ou Console).\n[Timer]\nOnCalendar=\nOnCalendar={}\n",
                p.calendrier()
            );
            ecrire_atomique(&fichier, t.as_bytes())?;
            std::fs::set_permissions(&fichier, std::fs::Permissions::from_mode(0o644))?;
            lancer(&["systemctl", "daemon-reload"], None)?;
            lancer(&["systemctl", "enable", "--quiet", MINUTERIE], None)?;
            lancer(&["systemctl", "restart", MINUTERIE], None)?;
        }
        None => {
            lancer(
                &["systemctl", "disable", "--quiet", "--now", MINUTERIE],
                None,
            )?;
        }
    }
    Ok(json!({"plan": p.as_ref().map(Plan::ligne), "prochaine": prochaine()}))
}

pub fn prochaine() -> Option<String> {
    let s = lire(
        &[
            "systemctl",
            "show",
            "-p",
            "NextElapseUSecRealtime",
            "--value",
            MINUTERIE,
        ],
        None,
    )
    .ok()?;
    Some(s.texte.trim().to_owned()).filter(|t| !t.is_empty())
}

// ───────────────────────────── exécution ─────────────────────────────

/// Sauvegarde sur chaque support inscrit et branché ; une réussite au moins est exigée.
pub fn executer(demande_console: bool) -> Result<Value> {
    let _v = verrou()?;
    let mut m = Memoire::lire()?;
    let t = maintenant();
    let recente = m
        .supports
        .iter()
        .filter_map(|s| s.derniere.as_ref())
        .map(|r| r.le)
        .max();
    if demande_console && recente.is_some_and(|le| le <= t && t - le < ECART_DEMANDES_S) {
        bail!("une sauvegarde a réussi il y a moins d'une heure : demande ignorée");
    }
    let garder = plan()?.map_or(GARDER_DEFAUT, |p| p.garder);
    let (faites, raisons) = tout_sauvegarder(&mut m, garder);
    let issue = if faites.is_empty() {
        let raison = raisons.join(" ; ");
        m.echec = Some(Echec {
            le: t,
            raison: raison.clone(),
        });
        Err(anyhow::anyhow!("{raison}"))
    } else {
        m.echec = None;
        Ok(json!({"sauvegardes": faites, "avertissements": raisons}))
    };
    m.ecrire()?;
    let action = if issue.is_ok() {
        "sauvegarde-reussie"
    } else {
        "sauvegarde-echouee"
    };
    registre(&["noter", action])?;
    issue
}

fn tout_sauvegarder(m: &mut Memoire, garder: u16) -> (Vec<Reussite>, Vec<String>) {
    let (mut faites, mut raisons) = (Vec::new(), Vec::new());
    if !destinataire().is_file() {
        raisons.push("certificat de la clé de sauvegarde absent (sauvegarde.destinataire)".into());
    } else if m.supports.is_empty() {
        raisons.push("aucun support préparé (sauvegarde.preparer-support)".into());
    } else {
        for s in &mut m.supports {
            let volume = format!("/dev/disk/by-uuid/{}", s.uuid);
            if !Path::new(&volume).exists() {
                continue;
            }
            match sauvegarder(&volume, &s.nom, garder) {
                Ok(r) => {
                    s.derniere = Some(r.clone());
                    faites.push(r);
                }
                Err(e) => raisons.push(format!("{} : {e:#}", s.nom)),
            }
        }
        if faites.is_empty() && raisons.is_empty() {
            raisons.push("aucun support de sauvegarde branché".into());
        }
    }
    (faites, raisons)
}

fn sauvegarder(volume: &str, nom: &str, garder: u16) -> Result<Reussite> {
    let montage = Montage::nouveau(volume, "ext4", true, "sauvegarde")?;
    let d = montage.point().join(DOSSIER);
    std::fs::create_dir_all(&d)?;
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))?;
    let ds = d.to_string_lossy().into_owned();
    let t = lancer(
        &[
            "barbacane-sauvegarde",
            "creer",
            "--destination",
            &ds,
            "--garder",
            &garder.to_string(),
        ],
        None,
    )?;
    let fichier = t
        .lines()
        .find_map(|l| l.strip_prefix("sauvegarde : créée : "))
        .and_then(|l| l.split(' ').next())
        .and_then(|c| Path::new(c).file_name())
        .context("nom de la sauvegarde illisible")?
        .to_string_lossy()
        .into_owned();
    let octets = std::fs::metadata(d.join(&fichier))?.len();
    montage.fermer()?;
    Ok(Reussite {
        le: maintenant(),
        fichier,
        octets,
        support: nom.into(),
    })
}

/// Vérifie ou restaure une archive avec la clé privée sortie du coffre.
pub fn ouvrir_archive(
    restaurer: bool,
    archive: &Path,
    cle_privee: &Path,
    signataire: &Path,
    phrase: &str,
) -> Result<Value> {
    let (a, c, s) = (
        archive.to_string_lossy(),
        cle_privee.to_string_lossy(),
        signataire.to_string_lossy(),
    );
    // Phrase en mémoire seulement, jamais dans les arguments (visibles de tous) : fichier 0600 en tmpfs.
    let f = format!("/run/barbacane/phrase-{}", std::process::id());
    std::fs::create_dir_all("/run/barbacane")?;
    let mut h = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&f)?;
    let r = writeln!(h, "{phrase}")
        .map_err(anyhow::Error::from)
        .and_then(|()| {
            lancer(
                &[
                    "barbacane-sauvegarde",
                    if restaurer { "restaurer" } else { "verifier" },
                    "--archive",
                    &a,
                    "--cle-privee",
                    &c,
                    "--signataire",
                    &s,
                    "--passin",
                    &format!("file:{f}"),
                ],
                None,
            )
        });
    std::fs::remove_file(&f)?;
    Ok(json!({"resultat": r?.trim()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noms_de_supports() {
        assert!(nom_support_valide("coffre-1"));
        for x in ["", "Coffre", "a b", "a/b", "é", &"a".repeat(33)] {
            assert!(!nom_support_valide(x), "{x}");
        }
    }

    #[test]
    fn cle_privee_refusee() {
        let e = controler_certificat("-----BEGIN PRIVATE KEY-----").unwrap_err();
        assert!(e.to_string().contains("jamais venir sur le serveur"));
        assert!(controler_certificat("rien").is_err());
    }
}
