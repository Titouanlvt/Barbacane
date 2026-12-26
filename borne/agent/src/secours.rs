//! Clé de secours du disque de la borne (v2.5.0, `docs/suite/chiffrement-bornes.md`).
//!
//! Partage des rôles :
//! - l'**agent** (compte sans privilège, seul processus réseau) demande au serveur sa clé
//!   publique d'échange et son attestation, la dépose dans `secours-demande.json`, puis transmet
//!   au serveur le dépôt préparé (`secours.json`) ; il ne voit jamais la clé de secours en clair ;
//! - le service root **`barbacane-secours`** (déclenché par la présence de la demande, sans
//!   réseau) vérifie l'attestation ([`verifier_cle`] : chaîne du serveur contre la CA
//!   épinglée de l'ISO, nom du serveur, signature de la clé d'échange par la clé TLS du serveur),
//!   crée une nouvelle clé de secours LUKS (`systemd-cryptenroll`, déverrouillage par le TPM,
//!   anciennes effacées une fois le dépôt reçu par le serveur), la chiffre pour le serveur ([`sceller_depot`]) et
//!   écrit le dépôt pour l'agent. La clé en clair ne quitte pas la mémoire de ces processus.
//!
//! Un agent compromis ne peut donc pas faire chiffrer la clé de secours pour une clé de son
//! choix : la vérification se fait dans le processus root, avec l'ancre épinglée en lecture
//! seule pour l'agent.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use barbacane_protocole::secours::{
    CleSecoursServeur, DepotSecours, cle_secours_valide, enonce_attestation, point_p256, sceller,
};
use barbacane_protocole::{VERSION, decoder};
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

use crate::config::Config;
use crate::transport::{charger_ca, fournisseur};

/// Demande déposée par l'agent pour le service root.
pub const DEMANDE: &str = "secours-demande.json";
/// Dépôt préparé par le service root pour l'agent.
pub const DEPOT: &str = "secours.json";
/// Dernier dépôt accepté par le serveur (empreinte du dépôt et du certificat de la borne).
pub const DEPOSE: &str = "secours-depose";
/// Empreinte du dépôt reçu par le serveur, pour le service root : il efface les anciennes clés.
pub const CONFIRME: &str = "secours-confirme";
/// Dépôt représenté au serveur (sans effet s'il l'a déjà) : un serveur restauré d'une sauvegarde
/// n'a plus la dernière clé.
pub const PERIODE_DEPOT: Duration = Duration::from_secs(3600);
/// Entre deux demandes de clé restées sans dépôt (TPM qui n'ouvre plus le disque).
pub const PERIODE_DEMANDE: Duration = Duration::from_secs(600);
/// Taille maximale lue pour ces fichiers.
pub const TAILLE_MAX: u64 = 16 * 1024;

/// Vérifie la clé d'échange remise par le serveur (fichier de demande, octets) : chaîne du
/// serveur valide pour `nom_serveur` sous la CA épinglée de la configuration, signature de
/// l'énoncé par la clé de tête. Renvoie la clé publique d'échange (SubjectPublicKeyInfo DER).
pub fn verifier_cle(config: &Config, demande: &[u8], maintenant: UnixTime) -> Result<Vec<u8>> {
    let m: CleSecoursServeur =
        decoder(demande).map_err(|c| anyhow::anyhow!("demande de secours refusée ({c})"))?;
    let ca = charger_ca(&config.ca_serveur, &config.empreinte_ca_serveur)?;
    let chaine = CertificateDer::pem_slice_iter(m.chaine_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .context("chaîne du serveur illisible")?;
    let (tete, inter) = chaine.split_first().context("chaîne du serveur vide")?;
    let mut ancres = RootCertStore::empty();
    ancres.add(ca)?;
    let verif =
        WebPkiServerVerifier::builder_with_provider(Arc::new(ancres), Arc::new(fournisseur()))
            .build()
            .context("vérificateur")?;
    let nom = ServerName::try_from(config.nom_serveur.clone()).context("nom du serveur")?;
    verif
        .verify_server_cert(tete, inter, &nom, &[], maintenant)
        .map_err(|e| anyhow::anyhow!("chaîne du serveur NON authentifiée : {e}"))?;
    let spki = hex::decode(&m.spki).context("clé d'échange")?;
    if point_p256(&spki).is_none() {
        bail!("clé d'échange : P-256 attendue");
    }
    let (_, c) = x509_parser::parse_x509_certificate(tete)
        .map_err(|e| anyhow::anyhow!("certificat du serveur : {e}"))?;
    let cle_tls = c.public_key().subject_public_key.data.to_vec();
    let sig = hex::decode(&m.attestation).context("attestation")?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, &cle_tls)
        .verify(&enonce_attestation(&spki), &sig)
        .map_err(|_| anyhow::anyhow!("attestation de la clé d'échange FAUSSE : refusée"))?;
    Ok(spki)
}

/// Dépôt d'une clé de secours fraîchement créée : `sortie` est la sortie standard de
/// `systemd-cryptenroll --recovery-key` (la clé y est cherchée), chiffrée pour `spki`.
pub fn sceller_depot(
    spki: &[u8],
    luks_uuid: &str,
    sortie: &str,
    cree_le: u64,
) -> Result<DepotSecours> {
    let cle = zeroize::Zeroizing::new(
        sortie
            .split_whitespace()
            .find(|m| cle_secours_valide(m))
            .context("aucune clé de secours dans la sortie de systemd-cryptenroll")?
            .to_owned(),
    );
    let c = sceller(spki, luks_uuid, cle.as_bytes()).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(DepotSecours {
        version: VERSION,
        disque_chiffre: true,
        luks_uuid: Some(luks_uuid.to_owned()),
        cle: Some(c),
        cree_le,
    })
}

/// Dépôt d'une borne au disque NON chiffré (installée avant la 2.5.0) : signalée au serveur.
pub fn depot_non_chiffre(cree_le: u64) -> DepotSecours {
    DepotSecours {
        version: VERSION,
        disque_chiffre: false,
        luks_uuid: None,
        cle: None,
        cree_le,
    }
}
