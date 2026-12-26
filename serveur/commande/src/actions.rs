//! Actions du serveur : une table (nom, options, exemple) et ce que chacune fait.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use barbacane_passerelle::outils::ecrire_atomique;
use serde_json::{Value, json};

use crate::outils::{
    CONF, INTEGRITE, MAISON, REGISTRE, SERVICES, SVC, WEB, demander, exiger_terminal, incorrect,
    lancer, lire, montrer, refus, registre, registre_entree, secret, suivre,
};
use crate::{configuration, etat, installation, reseau, sauvegarde, usb};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Nature {
    /// Ne change rien.
    Lecture,
    Change,
    /// Efface, révoque ou remplace : `--confirmer` obligatoire.
    Efface,
    /// Demande une personne devant l'écran (secret affiché ou saisi).
    Personne,
}

pub struct Opt {
    pub nom: &'static str,
    /// Vide : option sans valeur.
    pub valeur: &'static str,
    pub obligatoire: bool,
    pub choix: &'static [&'static str],
    pub aide: &'static str,
}

const fn o(nom: &'static str, valeur: &'static str, aide: &'static str) -> Opt {
    Opt {
        nom,
        valeur,
        obligatoire: false,
        choix: &[],
        aide,
    }
}
const fn ob(nom: &'static str, valeur: &'static str, aide: &'static str) -> Opt {
    Opt {
        obligatoire: true,
        ..o(nom, valeur, aide)
    }
}
const fn choix(nom: &'static str, choix: &'static [&'static str], aide: &'static str) -> Opt {
    Opt {
        choix,
        ..ob(nom, "VALEUR", aide)
    }
}

pub struct Action {
    pub nom: &'static str,
    pub but: &'static str,
    pub options: &'static [Opt],
    pub exemple: &'static str,
    /// Mots de recherche en plus.
    pub mots: &'static str,
    pub nature: Nature,
    pub faire: fn(&Options) -> Result<Value>,
}

/// Options données, déjà contrôlées d'après la table.
#[derive(Default)]
pub struct Options {
    pub valeurs: BTreeMap<String, String>,
    pub simuler: bool,
}

impl Options {
    pub fn lire(&self, nom: &str) -> Option<&str> {
        self.valeurs.get(nom).map(String::as_str)
    }
    fn exiger(&self, nom: &str) -> Result<&str> {
        self.lire(nom)
            .ok_or_else(|| incorrect(format!("--{nom} est obligatoire")))
    }
    fn a(&self, nom: &str) -> bool {
        self.valeurs.contains_key(nom)
    }
    fn cle(&self) -> Option<&str> {
        self.lire("cle")
    }
    /// Exige `--confirmer` avec la cible exacte.
    fn confirmer(&self, cible: &str, effet: &str) -> Result<()> {
        if self.lire("confirmer") == Some(cible) {
            Ok(())
        } else {
            Err(refus(format!("{effet} : ajouter --confirmer {cible}")))
        }
    }
}

const CLE: Opt = o(
    "cle",
    "/dev/sdX1",
    "volume de la clé USB, s'il y en a plusieurs",
);
const FICHIER: Opt = ob("fichier", "FICHIER", "usb:DOSSIER/FICHIER ou chemin absolu");
const DOSSIER: Opt = ob("dossier", "DOSSIER", "usb:DOSSIER ou chemin absolu");
const PROFILS: &[&str] = &["standard", "nis2", "dr"];
const MODULES: &[&str] = &["quarantaine", "syslog", "iso-bornes"];
const JOURS: &[&str] = &[
    "quotidien",
    "lundi",
    "mardi",
    "mercredi",
    "jeudi",
    "vendredi",
    "samedi",
    "dimanche",
];
use Nature::{Change, Efface, Lecture, Personne};

macro_rules! action {
    ($nom:literal, $nature:expr, $but:literal, [$($opt:expr),* $(,)?], $exemple:literal, $mots:literal, $faire:expr) => {
        Action { nom: $nom, nature: $nature, but: $but, options: &[$($opt),*], exemple: $exemple, mots: $mots, faire: $faire }
    };
}

pub static ACTIONS: &[Action] = &[
    // ── serveur
    action!(
        "serveur.etat",
        Lecture,
        "État du serveur : étapes restantes, sauvegardes, services",
        [o("complet", "", "avec le rapport technique complet")],
        "serveur.etat",
        "voir santé mise en service",
        |x| etat::rapport(x.a("complet"))
    ),
    action!(
        "serveur.cle-secours",
        Personne,
        "Afficher la clé de secours du disque, contrôler sa copie, puis l'effacer du serveur",
        [],
        "serveur.cle-secours",
        "luks chiffrement coffre tpm",
        cle_secours
    ),
    action!(
        "serveur.heure",
        Change,
        "Régler l'horloge, ou dire qu'elle est juste",
        [
            o(
                "regler",
                "\"AAAA-MM-JJ HH:MM:SS\"",
                "nouvelle date et heure du serveur"
            ),
            o("verifiee", "", "l'heure affichée est juste"),
            o(
                "confirmer",
                "AAAA-MM-JJ",
                "date visée, si l'écart dépasse un jour"
            )
        ],
        "serveur.heure --regler \"2026-12-24 09:30:00\"",
        "date horloge",
        heure
    ),
    action!(
        "serveur.source-heure",
        Change,
        "Choisir le serveur d'heure du réseau d'administration",
        [ob("adresse", "IPV4|aucune", "serveur NTP interne")],
        "serveur.source-heure --adresse 10.99.0.5",
        "ntp chrony horloge",
        |x| {
            let a = x.exiger("adresse")?;
            configuration::ipv4_ou_aucune(a)?;
            if x.simuler {
                return Ok(json!(format!("prendre l'heure de : {a}")));
            }
            crate::outils::source_heure(a)?;
            Ok(json!({"source_heure": a}))
        }
    ),
    action!(
        "serveur.integrite",
        Lecture,
        "Comparer maintenant les fichiers du système à leur référence",
        [],
        "serveur.integrite",
        "aide contrôle modification altération",
        |_| {
            let s = crate::outils::lire(&[INTEGRITE, "verifier"], None)?;
            if s.code != 0 && s.code != 3 {
                anyhow::bail!("{}", s.erreur);
            }
            etat::publier()?;
            Ok(json!({"intact": s.code == 0, "rapport": lignes(&s.texte)}))
        }
    ),
    action!(
        "serveur.integrite-accepter",
        Change,
        "Accepter l'état actuel des fichiers comme nouvelle référence, une fois chaque écart expliqué",
        [],
        "serveur.integrite-accepter",
        "aide contrôle référence",
        |x| {
            if x.simuler {
                return Ok(json!("enregistrer une nouvelle référence d'intégrité"));
            }
            Ok(json!({"resultat": lancer(&[INTEGRITE, "reference"], None)?.trim()}))
        }
    ),
    action!(
        "serveur.maj-etat",
        Lecture,
        "Version du serveur et retour arrière possible",
        [],
        "serveur.maj-etat",
        "version logiciel",
        |_| Ok(json!({"etat": lignes(&lancer(&[MAJ, "etat"], None)?)}))
    ),
    action!(
        "serveur.maj-cle",
        Change,
        "Poser la clé publique des mises à jour du serveur",
        [FICHIER, CLE],
        "serveur.maj-cle --fichier usb:maj-serveur.pub",
        "signature minisign",
        |x| {
            let s = usb::source(x.exiger("fichier")?, x.cle())?;
            if x.simuler {
                return Ok(json!("poser la clé publique des mises à jour du serveur"));
            }
            Ok(
                json!({"resultat": lancer(&[MAJ, "cle", &s.chemin.to_string_lossy()], None)?.trim()}),
            )
        }
    ),
    action!(
        "serveur.maj-verifier",
        Lecture,
        "Contrôler un paquet de mise à jour du serveur, sans rien changer",
        [FICHIER, CLE],
        "serveur.maj-verifier --fichier usb:barbacane-serveur.bms",
        "signature paquet",
        |x| {
            let s = usb::source(x.exiger("fichier")?, x.cle())?;
            manifeste(&s.chemin)
        }
    ),
    action!(
        "serveur.maj-appliquer",
        Efface,
        "Mettre le serveur à jour ; retour automatique si un contrôle échoue",
        [
            FICHIER,
            CLE,
            o(
                "confirmer",
                "VERSION",
                "version donnée par serveur.maj-verifier"
            )
        ],
        "serveur.maj-appliquer --fichier usb:barbacane-serveur.bms --confirmer 2.11.0",
        "installer version logiciel",
        maj_appliquer
    ),
    action!(
        "serveur.maj-revenir",
        Efface,
        "Revenir à la version précédente du serveur",
        [
            o(
                "restaurer-donnees",
                "",
                "remet aussi les données du jour de la mise à jour"
            ),
            o("confirmer", "VERSION", "version quittée")
        ],
        "serveur.maj-revenir --confirmer 2.11.0",
        "retour arrière annuler",
        maj_revenir
    ),
    // ── préréglage et textes
    action!(
        "prereglage.apercu",
        Lecture,
        "Montrer ce qu'un préréglage changerait",
        [choix(
            "profil",
            PROFILS,
            "standard, nis2 (NIS 2 et ISO 27001) ou dr (Diffusion Restreinte)"
        )],
        "prereglage.apercu --profil dr",
        "conformité anssi ii901",
        |x| registre(&["profil", "apercu", x.exiger("profil")?])
    ),
    action!(
        "prereglage.appliquer",
        Change,
        "Appliquer un préréglage avant l'ouverture de la Console",
        [choix("profil", PROFILS, "standard, nis2 ou dr")],
        "prereglage.appliquer --profil dr",
        "conformité anssi ii901 nis iso",
        |x| {
            let p = x.exiger("profil")?;
            if x.simuler {
                return Ok(registre(&["profil", "apercu", p])?["changements"].clone());
            }
            let r = registre(&["profil", "appliquer", p]).map_err(|e| refus(e.to_string()))?;
            sauvegarde::appliquer_plan()?;
            Ok(r)
        }
    ),
    action!(
        "prereglage.comparer",
        Lecture,
        "Comparer les réglages réels à un texte, avec un état daté pour un dossier d'homologation",
        [
            Opt {
                choix: PROFILS,
                ..o("profil", "VALEUR", "par défaut celui du serveur")
            },
            o(
                "dossier",
                "DOSSIER",
                "y écrit l'état daté : usb:DOSSIER ou chemin absolu"
            ),
            CLE
        ],
        "prereglage.comparer --profil dr --dossier usb:homologation",
        "conformité écarts audit export",
        comparer
    ),
    // ── réseau des bornes
    action!(
        "reseau.etat",
        Lecture,
        "Réseau des bornes : qui donne les adresses, équipements déclarés, inconnus et alertes",
        [],
        "reseau.etat",
        "dhcp ip adresse mac réseau équipement inconnu liste blanche",
        |_| reseau::etat()
    ),
    action!(
        "reseau.regler",
        Change,
        "Choisir qui donne les adresses des bornes : le SI, ou ce serveur (DHCP), avant l'ouverture de la Console (ensuite : page Serveur)",
        [
            choix(
                "mode",
                &["si", "barbacane"],
                "si : DHCP ou adresses fixes de l'organisme ; barbacane : DHCP de ce serveur"
            ),
            o(
                "premiere",
                "IPV4",
                "première adresse donnée (mode barbacane)"
            ),
            o("nombre", "NOMBRE", "nombre d'adresses (mode barbacane)")
        ],
        "reseau.regler --mode barbacane --premiere 10.20.0.100 --nombre 50",
        "dhcp ip adresse plage réseau",
        |x| reseau::configurer(
            x.exiger("mode")?,
            x.lire("premiere"),
            x.lire("nombre"),
            x.simuler
        )
    ),
    action!(
        "reseau.autoriser",
        Change,
        "Déclarer un équipement du réseau des bornes, ou une liste, même à l'avance",
        [
            o("mac", "MAC", "adresse MAC, par exemple 0c:9d:92:12:34:56"),
            o("nom", "NOM", "nom de l'équipement (40 caractères au plus)"),
            o(
                "fichier",
                "FICHIER",
                "liste, une ligne par équipement « MAC nom » : usb:DOSSIER/FICHIER ou chemin absolu"
            ),
            CLE
        ],
        "reseau.autoriser --mac 0c:9d:92:12:34:56 --nom hall-nord",
        "dhcp mac adresse équipement liste blanche ajouter borne",
        autoriser_equipement
    ),
    action!(
        "reseau.retirer",
        Change,
        "Retirer un équipement déclaré : il ne reçoit plus d'adresse",
        [ob("mac", "MAC", "adresse MAC, voir reseau.etat")],
        "reseau.retirer --mac 0c:9d:92:12:34:56",
        "dhcp mac adresse équipement liste blanche supprimer borne",
        |x| {
            let mac = x.exiger("mac")?;
            if x.simuler {
                return Ok(json!(format!("ne plus donner d'adresse à {mac}")));
            }
            reseau::apres_liste(&registre(&["reseau-retirer", mac])?)
        }
    ),
    // ── installation par le réseau
    action!(
        "installation.etat",
        Lecture,
        "Installation des bornes par le réseau (HTTPS Boot) : activée ou non, fenêtre, téléchargements",
        [],
        "installation.etat",
        "pxe https boot réseau amorçage fenêtre",
        |_| installation::etat()
    ),
    action!(
        "installation.activer",
        Change,
        "Permettre l'installation des bornes par le réseau (HTTPS Boot), avant l'ouverture de la Console (ensuite : page Serveur). Risque à lire et à accepter",
        [o(
            "accepter-risque",
            "",
            "un serveur piraté, ou sa clé copiée, peut installer une fausse borne, et Secure Boot ne l'empêche pas"
        )],
        "installation.activer --accepter-risque",
        "pxe https boot réseau amorçage",
        |x| installation::activer(x.a("accepter-risque"), x.simuler)
    ),
    action!(
        "installation.desactiver",
        Change,
        "Interdire l'installation des bornes par le réseau et détruire sa clé (réglage par défaut)",
        [],
        "installation.desactiver",
        "pxe https boot réseau amorçage",
        |x| installation::desactiver(x.simuler)
    ),
    action!(
        "installation.ouvrir",
        Change,
        "Servir l'ISO des bornes quelques heures à des postes choisis, avant l'ouverture de la Console (ensuite : page Serveur)",
        [
            ob(
                "mac",
                "MAC[,MAC…]",
                "adresses MAC des postes à installer, 20 au plus"
            ),
            ob("heures", "NOMBRE", "durée, de 1 à 8 heures")
        ],
        "installation.ouvrir --mac 0c:9d:92:12:34:56 --heures 2",
        "pxe https boot réseau fenêtre poste",
        |x| installation::ouvrir(x.exiger("mac")?, x.exiger("heures")?, x.simuler)
    ),
    action!(
        "installation.fermer",
        Change,
        "Refermer tout de suite l'installation par le réseau",
        [],
        "installation.fermer",
        "pxe https boot réseau fenêtre",
        |x| installation::fermer(x.simuler)
    ),
    action!(
        "installation.certificat",
        Lecture,
        "Copier le certificat d'installation, à mettre dans le BIOS de chaque poste",
        [DOSSIER, CLE],
        "installation.certificat --dossier usb:bios",
        "pxe https boot réseau bios uefi",
        |x| installation::copier_certificat(x.exiger("dossier")?, x.cle(), x.simuler)
    ),
    // ── modules
    action!(
        "module.lister",
        Lecture,
        "Modules du serveur : présents ou retirés",
        [],
        "module.lister",
        "installation modulaire quarantaine syslog iso options",
        |_| registre(&["modules"])
    ),
    action!(
        "module.ajouter",
        Change,
        "Ajouter un module, avant l'ouverture de la Console (ensuite : page Serveur)",
        [choix("module", MODULES, "nom du module")],
        "module.ajouter --module syslog",
        "installation modulaire quarantaine syslog iso options",
        |x| changer_module(x, "ajouter")
    ),
    action!(
        "module.retirer",
        Change,
        "Retirer un module inutile, avant l'ouverture de la Console (ensuite : page Serveur)",
        [choix("module", MODULES, "nom du module")],
        "module.retirer --module quarantaine",
        "installation modulaire quarantaine syslog iso options supprimer",
        |x| changer_module(x, "retirer")
    ),
    // ── certificats
    action!(
        "pki.demandes",
        Change,
        "Copier les demandes de certificat pour la cérémonie",
        [DOSSIER, CLE],
        "pki.demandes --dossier usb:demandes",
        "certificats autorité racine csr",
        |x| {
            let d = x.exiger("dossier")?;
            if x.simuler {
                return Ok(json!(format!("copier les demandes de certificat dans {d}")));
            }
            let s = usb::destination(d, x.cle())?;
            // Une seconde copie ajouterait ses empreintes à la suite des premières.
            let _ = std::fs::remove_file(s.chemin.join("empreintes-cles.txt"));
            let t = lancer(
                &["barbacane-pki", "demandes", &s.chemin.to_string_lossy()],
                None,
            )?;
            s.fermer()?;
            Ok(json!({"empreintes": lignes(&t).into_iter().skip(1).collect::<Vec<_>>()}))
        }
    ),
    action!(
        "pki.deposer",
        Change,
        "Déposer les certificats signés à la cérémonie",
        [DOSSIER, CLE],
        "pki.deposer --dossier usb:signes",
        "certificats autorité racine",
        |x| {
            let s = usb::source(x.exiger("dossier")?, x.cle()).context(
                "certificats signés introuvables. Lancer d'abord pki.demandes, puis signer hors ligne (cérémonie)",
            )?;
            if x.simuler {
                lancer(
                    &["barbacane-pki", "controler", &s.chemin.to_string_lossy()],
                    None,
                )?;
                return Ok(json!(
                    "installer ces certificats, déjà contrôlés, puis redémarrer la Liaison bornes et la Console"
                ));
            }
            Ok(
                json!({"resultat": lancer(&["barbacane-pki", "deposer", &s.chemin.to_string_lossy()], None)?.trim()}),
            )
        }
    ),
    action!(
        "pki.premier-administrateur",
        Personne,
        "Créer le premier compte de la Console et son certificat",
        [
            ob("identifiant", "NOM", "a-z, 0-9, « . _ - »"),
            DOSSIER,
            CLE
        ],
        "pki.premier-administrateur --identifiant a.martin --dossier usb:",
        "compte console p12 mot de passe",
        premier_administrateur
    ),
    action!(
        "compte.seul",
        Personne,
        "Confirmer qu'il ne reste qu'un administrateur de la Console",
        [],
        "compte.seul",
        "administrateur unique second départ perdu amorçage double validation",
        |x| {
            if x.simuler {
                return Ok(json!(
                    "permettre au seul administrateur restant de créer le second, ou de désactiver la double validation"
                ));
            }
            exiger_terminal()?;
            lancer(
                &[
                    "runuser",
                    "-u",
                    SVC,
                    "--",
                    WEB,
                    "reamorcer",
                    &format!("{MAISON}/registre.conf"),
                ],
                None,
            )?;
            Ok(json!(
                "enregistré : continuez dans la Console, page Comptes ou Serveur"
            ))
        }
    ),
    // ── fichier de configuration
    action!(
        "configuration.exemple",
        Lecture,
        "Afficher un fichier de configuration commenté",
        [],
        "configuration.exemple",
        "toml modèle",
        |_| Ok(json!({"fichier": configuration::EXEMPLE}))
    ),
    action!(
        "configuration.controler",
        Lecture,
        "Relire un fichier de configuration sans serveur, avant de créer l'ISO",
        [FICHIER, CLE],
        "configuration.controler --fichier /root/serveur.toml",
        "toml valider poste préparation",
        |x| {
            configuration::analyser(&usb::texte(
                x.exiger("fichier")?,
                x.cle(),
                configuration::TAILLE_MAX,
            )?)?;
            Ok(json!({"valide": true}))
        }
    ),
    action!(
        "configuration.verifier",
        Lecture,
        "Relire un fichier de configuration et montrer ce qui changerait",
        [FICHIER, CLE],
        "configuration.verifier --fichier usb:serveur.toml",
        "toml contrôler réglages",
        |x| configuration::verifier(&fichier_reglages(x)?)
    ),
    action!(
        "configuration.appliquer",
        Efface,
        "Appliquer un fichier de configuration vérifié",
        [
            FICHIER,
            CLE,
            o(
                "confirmer",
                "EMPREINTE",
                "8 premiers caractères donnés par configuration.verifier"
            )
        ],
        "configuration.appliquer --fichier usb:serveur.toml --confirmer 1a2b3c4d",
        "toml réglages",
        |x| {
            let t = fichier_reglages(x)?;
            if x.simuler {
                return Ok(configuration::verifier(&t)?["changements"].clone());
            }
            configuration::appliquer(&t, x.lire("confirmer"))
        }
    ),
    // ── sauvegardes
    action!(
        "sauvegarde.etat",
        Lecture,
        "Supports, plan, dernière et prochaine sauvegarde",
        [],
        "sauvegarde.etat",
        "backup copie",
        |_| {
            let e = etat::lire_etat()?;
            Ok(
                json!({"plan": registre(&["sauvegarde-plan"])?, "prochaine": sauvegarde::prochaine(), "supports": e.supports,
                "dernier_echec": e.echec, "certificat": e.destinataire}),
            )
        }
    ),
    action!(
        "sauvegarde.destinataire",
        Change,
        "Déposer le certificat de la clé de sauvegarde (la clé privée reste au coffre)",
        [
            FICHIER,
            CLE,
            o(
                "confirmer",
                "EMPREINTE",
                "16 premiers caractères, pour remplacer un certificat en place"
            )
        ],
        "sauvegarde.destinataire --fichier usb:destinataire.pem",
        "chiffrement certificat",
        |x| sauvegarde::deposer_destinataire(
            &usb::texte(x.exiger("fichier")?, x.cle(), 65536)?,
            x.lire("confirmer"),
            x.simuler
        )
    ),
    action!(
        "sauvegarde.exporter-signature",
        Change,
        "Copier hors du serveur la clé publique qui vérifie ses sauvegardes",
        [DOSSIER, CLE],
        "sauvegarde.exporter-signature --dossier usb:coffre",
        "signature pub",
        |x| {
            let d = x.exiger("dossier")?;
            if x.simuler {
                return Ok(json!(format!("copier signature.pub dans {d}")));
            }
            let s = usb::destination(d, x.cle())?;
            std::fs::copy(
                format!("{CONF}/sauvegarde/signature.pub"),
                s.chemin.join("signature.pub"),
            )?;
            std::fs::copy(
                format!("{CONF}/audit/cle-audit.pub"),
                s.chemin.join("cle-audit.pub"),
            )?;
            s.fermer()?;
            etat::marquer("signature")?;
            Ok(json!({"copies": ["signature.pub", "cle-audit.pub"]}))
        }
    ),
    action!(
        "sauvegarde.lister-disques",
        Lecture,
        "Lister les disques et clés USB branchés",
        [],
        "sauvegarde.lister-disques",
        "usb support",
        |_| {
            let d = usb::disques()?;
            Ok(
                json!({"disques": d.iter().map(|d| json!({"disque": d.path, "description": d.libelle(), "utilise": d.monte(),
                "volumes": usb::volumes(std::slice::from_ref(d), &[]).iter().map(|v| v.path.clone()).collect::<Vec<_>>()})).collect::<Vec<_>>()}),
            )
        }
    ),
    action!(
        "sauvegarde.preparer-support",
        Efface,
        "Effacer un disque USB et en faire un support de sauvegarde",
        [
            ob(
                "disque",
                "/dev/sdX",
                "disque donné par sauvegarde.lister-disques"
            ),
            ob("nom", "NOM", "a-z, 0-9 et « - »"),
            o(
                "confirmer",
                "/dev/sdX",
                "le même disque : tout son contenu est effacé"
            )
        ],
        "sauvegarde.preparer-support --disque /dev/sdb --nom coffre-1 --confirmer /dev/sdb",
        "formater usb",
        |x| sauvegarde::preparer(
            x.exiger("disque")?,
            x.exiger("nom")?,
            x.lire("confirmer"),
            x.simuler
        )
    ),
    action!(
        "sauvegarde.ajouter-support",
        Change,
        "Reprendre un support déjà préparé, sans l'effacer",
        [
            ob("volume", "/dev/sdX", "volume ext4"),
            ob("nom", "NOM", "a-z, 0-9 et « - »")
        ],
        "sauvegarde.ajouter-support --volume /dev/sdb --nom coffre-2",
        "usb ancien serveur",
        |x| sauvegarde::ajouter(x.exiger("volume")?, x.exiger("nom")?, x.simuler)
    ),
    action!(
        "sauvegarde.retirer-support",
        Change,
        "Ne plus utiliser un support (son contenu reste)",
        [ob("nom", "NOM", "nom du support")],
        "sauvegarde.retirer-support --nom coffre-1",
        "usb",
        |x| sauvegarde::retirer(x.exiger("nom")?, x.simuler)
    ),
    action!(
        "sauvegarde.planifier",
        Change,
        "Planifier les sauvegardes ; ensuite, le plan se change dans la Console",
        [
            choix("frequence", JOURS, "chaque jour, ou un jour de la semaine"),
            ob("heure", "HH:MM", "heure du serveur"),
            o("garder", "N", "sauvegardes gardées par support (14)")
        ],
        "sauvegarde.planifier --frequence quotidien --heure 02:30",
        "automatique minuterie",
        |x| sauvegarde::planifier(
            x.exiger("frequence")?,
            x.exiger("heure")?,
            x.lire("garder"),
            x.simuler
        )
    ),
    action!(
        "sauvegarde.lancer",
        Change,
        "Sauvegarder maintenant sur les supports branchés",
        [],
        "sauvegarde.lancer",
        "faire backup créer immédiatement",
        |x| if x.simuler {
            Ok(json!("sauvegarder sur chaque support branché"))
        } else {
            sauvegarde::executer(false)
        }
    ),
    action!(
        "sauvegarde.verifier",
        Personne,
        "Vérifier une sauvegarde avec la clé sortie du coffre",
        [ARCHIVE, CLE_PRIVEE, SIGNATAIRE],
        "sauvegarde.verifier --archive /mnt/s/barbacane/X.cms --cle-privee /mnt/c/destinataire.cle.pem --signataire /mnt/c/signature.pub",
        "contrôler relire",
        |x| archive(x, false)
    ),
    action!(
        "sauvegarde.restaurer",
        Personne,
        "Restaurer une sauvegarde sur ce serveur, puis redémarrer",
        [
            ARCHIVE,
            CLE_PRIVEE,
            SIGNATAIRE,
            o(
                "confirmer",
                "NOM",
                "nom du fichier de sauvegarde : les données actuelles sont remplacées"
            )
        ],
        "sauvegarde.restaurer --archive /mnt/s/barbacane/X.cms --cle-privee /mnt/c/destinataire.cle.pem --signataire /mnt/c/signature.pub --confirmer X.cms",
        "récupérer panne",
        |x| archive(x, true)
    ),
    // ── bornes
    action!(
        "borne.lister",
        Lecture,
        "Bornes enrôlées, dernier contact, alertes",
        [],
        "borne.lister",
        "parc supervision",
        |_| registre(&["supervision"])
    ),
    action!(
        "borne.jeton",
        Personne,
        "Créer un jeton d'enrôlement, affiché à l'écran seulement",
        [ob("site", "SITE", "a-z, 0-9 et « - »")],
        "borne.jeton --site accueil",
        "ajouter installer enrôler",
        |x| {
            exiger_terminal()?;
            let site = x.exiger("site")?;
            if x.simuler {
                return Ok(json!(format!("créer un jeton pour le site {site}")));
            }
            let r = registre(&["jeton", site])?;
            montrer(&format!(
                "\n  Jeton (une seule borne) : {}\n",
                r["jeton"].as_str().unwrap_or_default()
            ))?;
            Ok(json!({"site": site, "expire_le": r["expire_le"]}))
        }
    ),
    action!(
        "borne.demandes",
        Lecture,
        "Demandes d'enrôlement en attente",
        [],
        "borne.demandes",
        "valider enrôler",
        |_| registre(&["demandes"])
    ),
    action!(
        "borne.valider",
        Change,
        "Accepter une borne dont l'empreinte a été comparée",
        [
            ob("demande", "ID", "donnée par borne.demandes"),
            ob(
                "empreinte",
                "EMPREINTE",
                "celle affichée par la borne, espaces admis"
            ),
            o("nom", "NOM", "nom de la borne"),
            o(
                "remplace",
                "UUID",
                "borne réinstallée (meme_machine dans borne.demandes)"
            ),
            o(
                "machine-verifiee",
                "",
                "seulement après un refus : la machine a été vérifiée sur place"
            )
        ],
        "borne.valider --demande ID --empreinte \"abcd …\" --nom accueil-1",
        "enrôler accepter",
        |x| {
            let (d, e) = (
                x.exiger("demande")?,
                x.exiger("empreinte")?.replace(' ', ""),
            );
            if x.a("nom") && x.a("remplace") {
                return Err(incorrect("--nom ou --remplace, pas les deux"));
            }
            if x.simuler {
                return Ok(json!(format!("accepter la demande {d}")));
            }
            let mut a = vec!["valider", d, &e];
            if let Some(u) = x.lire("remplace") {
                a.extend(["--remplace", u]);
            }
            if let Some(n) = x.lire("nom") {
                a.push(n);
            }
            if x.a("machine-verifiee") {
                a.push("--machine-verifiee");
            }
            registre(&a)
        }
    ),
    action!(
        "borne.refuser",
        Change,
        "Refuser une demande d'enrôlement",
        [ob("demande", "ID", "donnée par borne.demandes")],
        "borne.refuser --demande ID",
        "enrôler rejeter",
        |x| {
            let d = x.exiger("demande")?;
            if x.simuler {
                return Ok(json!(format!("refuser la demande {d}")));
            }
            registre(&["refuser", d])
        }
    ),
    action!(
        "borne.revoquer",
        Efface,
        "Révoquer une borne : elle ne pourra plus se connecter",
        [
            ob("uuid", "UUID", "donné par borne.lister"),
            choix(
                "motif",
                &[
                    "volee",
                    "reformee",
                    "cle-suspecte",
                    "changement-site",
                    "fin-de-vie"
                ],
                "raison inscrite au journal"
            ),
            o("confirmer", "NOM", "nom exact de la borne")
        ],
        "borne.revoquer --uuid UUID --motif volee --confirmer accueil-1",
        "voler perdre bloquer",
        revoquer
    ),
    action!(
        "borne.maj-etat",
        Lecture,
        "Mises à jour des bornes : paquets, diffusion, état par borne",
        [],
        "borne.maj-etat",
        "version antivirus",
        |_| registre(&["maj-etat"])
    ),
    action!(
        "borne.maj-cle",
        Change,
        "Poser la première clé publique des mises à jour des bornes",
        [FICHIER, CLE],
        "borne.maj-cle --fichier usb:barbacane-maj.pub",
        "signature minisign",
        |x| {
            let t = usb::texte(x.exiger("fichier")?, x.cle(), 1024)?;
            let l = t
                .lines()
                .rfind(|l| !l.trim().is_empty())
                .unwrap_or_default();
            minisign_verify::PublicKey::from_base64(l.trim())
                .map_err(|_| incorrect("clé publique minisign attendue (.pub)"))?;
            if x.simuler {
                return Ok(json!("poser la clé publique des mises à jour des bornes"));
            }
            registre_entree(&["maj-cle"], Some(t.as_bytes()))
        }
    ),
    action!(
        "borne.maj-plancher",
        Change,
        "Déposer la version minimale signée",
        [FICHIER, CLE],
        "borne.maj-plancher --fichier usb:plancher.json",
        "retour arrière minimum",
        |x| deposer_borne(x, "maj-plancher")
    ),
    action!(
        "borne.maj-deposer",
        Change,
        "Déposer un paquet de mise à jour des bornes (.bcu et sa signature)",
        [FICHIER, CLE],
        "borne.maj-deposer --fichier usb:barbacane-202612240800.bcu",
        "antivirus version",
        |x| deposer_borne(x, "maj-deposer")
    ),
    action!(
        "borne.maj-diffuser",
        Change,
        "Proposer un paquet déposé à toutes les bornes",
        [ob("version", "N", "donnée par borne.maj-etat")],
        "borne.maj-diffuser --version 202612240800",
        "antivirus envoyer",
        |x| {
            let v = x.exiger("version")?;
            if x.simuler {
                return Ok(json!(format!("proposer le paquet {v} aux bornes")));
            }
            registre(&["maj-diffuser", v])
        }
    ),
    // ── sites, clés, utilisateurs
    action!(
        "site.lister",
        Lecture,
        "Réglages de chaque site",
        [],
        "site.lister",
        "mode",
        |_| registre(&["sites"])
    ),
    action!(
        "site.mode",
        Change,
        "Choisir comment l'utilisateur s'identifie sur les bornes d'un site",
        [
            ob("site", "SITE", "nom du site"),
            choix(
                "mode",
                &["aucun", "identification", "authentification"],
                "authentification : identifiant et PIN"
            )
        ],
        "site.mode --site accueil --mode identification",
        "pin utilisateur",
        |x| simple(x, "site-mode", &["site", "mode"])
    ),
    action!(
        "site.entree",
        Change,
        "Accepter ou refuser les clés USB non enrôlées sur un site",
        [
            ob("site", "SITE", "nom du site"),
            choix(
                "politique",
                &["autorisee", "interdite"],
                "clés USB non enrôlées"
            )
        ],
        "site.entree --site accueil --politique interdite",
        "clé usb enrôlée",
        |x| simple(x, "site-entree", &["site", "politique"])
    ),
    action!(
        "cle-usb.lister",
        Lecture,
        "Clés USB enrôlées",
        [],
        "cle-usb.lister",
        "support",
        |_| registre(&["cles-usb"])
    ),
    action!(
        "cle-usb.enroler",
        Change,
        "Enrôler une clé USB",
        [
            ob(
                "fabricant",
                "0781",
                "identifiant USB, 4 chiffres hexadécimaux"
            ),
            ob("serie", "SERIE", "numéro de série"),
            ob("libelle", "TEXTE", "nom courant"),
            ob("site", "SITE|tous", "site où elle est admise"),
            choix(
                "usages",
                &["entree", "sortie", "entree+sortie"],
                "sens admis"
            )
        ],
        "cle-usb.enroler --fabricant 0781 --serie ABC123 --libelle \"Courrier\" --site tous --usages entree+sortie",
        "ajouter support",
        |x| simple(
            x,
            "cle-usb-enroler",
            &["fabricant", "serie", "libelle", "site", "usages"]
        )
    ),
    action!(
        "cle-usb.retirer",
        Change,
        "Retirer une clé USB enrôlée",
        [ob("id", "ID", "donné par cle-usb.lister")],
        "cle-usb.retirer --id usb-1a2b3c4d",
        "supprimer",
        |x| simple(x, "cle-usb-retirer", &["id"])
    ),
    action!(
        "utilisateur.lister",
        Lecture,
        "Utilisateurs des bornes (consultation inscrite au journal)",
        [],
        "utilisateur.lister",
        "pin compte",
        |_| registre(&["utilisateurs"])
    ),
    action!(
        "utilisateur.creer",
        Change,
        "Créer un compte local, pour une personne absente de l'annuaire",
        [ob("identifiant", "NOM", "a-z, 0-9, « . _ - @ »")],
        "utilisateur.creer --identifiant visiteur.1",
        "ajouter compte local pin",
        |x| simple(x, "utilisateur-creer", &["identifiant"])
    ),
    action!(
        "utilisateur.renommer",
        Change,
        "Changer l'identifiant d'un compte local, PIN gardé",
        [
            ob("identifiant", "NOM", "compte local"),
            ob("nouveau", "NOM", "nouvel identifiant")
        ],
        "utilisateur.renommer --identifiant a.martin --nouveau a.durand",
        "compte local modifier",
        |x| simple(x, "utilisateur-renommer", &["identifiant", "nouveau"])
    ),
    action!(
        "utilisateur.supprimer",
        Efface,
        "Supprimer un compte local et son PIN (un compte de l'annuaire se retire dans l'annuaire)",
        [
            ob("identifiant", "NOM", "compte à supprimer"),
            o("confirmer", "NOM", "le même identifiant")
        ],
        "utilisateur.supprimer --identifiant visiteur.1 --confirmer visiteur.1",
        "compte local retirer départ",
        |x| {
            if !x.simuler {
                x.confirmer(x.exiger("identifiant")?, "compte supprimé, PIN effacé")?;
            }
            simple(x, "utilisateur-supprimer", &["identifiant"])
        }
    ),
    action!(
        "utilisateur.lier",
        Change,
        "Relier un compte local à la même personne dans l'annuaire, PIN gardé",
        [
            ob("identifiant", "NOM", "compte local"),
            ob("annuaire", "NOM", "identifiant dans l'annuaire")
        ],
        "utilisateur.lier --identifiant a.martin --annuaire a.martin",
        "active directory ldap ad",
        |x| simple(x, "utilisateur-lier", &["identifiant", "annuaire"])
    ),
    action!(
        "utilisateur.delier",
        Change,
        "Séparer un compte local de l'annuaire, PIN gardé",
        [ob("identifiant", "NOM", "compte local relié")],
        "utilisateur.delier --identifiant a.martin",
        "active directory ldap ad",
        |x| simple(x, "utilisateur-delier", &["identifiant"])
    ),
    // ── annuaire
    action!(
        "annuaire.etat",
        Lecture,
        "Réglage de l'annuaire, dernière synchronisation et alertes",
        [],
        "annuaire.etat",
        "active directory ldap ldaps ad utilisateurs",
        |_| annuaire(&["etat"], None)
    ),
    action!(
        "annuaire.configurer",
        Change,
        "Relier un annuaire, avant l'ouverture de la Console (ensuite : page Annuaire)",
        [
            choix(
                "type",
                &["active-directory", "autre"],
                "autre : annuaire LDAP"
            ),
            ob(
                "nom",
                "NOM",
                "nom du serveur, tel qu'il est dans son certificat"
            ),
            ob("adresse", "IPV4", "dans le réseau d'administration"),
            o("port", "PORT", "636 par défaut (LDAPS)"),
            ob(
                "autorite",
                "FICHIER",
                "certificat PEM de l'autorité qui a signé celui de l'annuaire"
            ),
            ob("compte", "DN", "compte de service, en lecture seule"),
            ob(
                "fichier-secret",
                "FICHIER",
                "contient le mot de passe de ce compte, seul"
            ),
            ob("base", "DN", "où chercher les utilisateurs"),
            o(
                "groupe",
                "DN",
                "groupe des utilisateurs des bornes ; conseillé"
            ),
            o("filtre", "FILTRE", "filtre LDAP, à la place du groupe"),
            o(
                "attribut",
                "NOM",
                "sAMAccountName (Active Directory) ou uid"
            ),
            o("tls12", "", "accepter TLS 1.2 (annuaire ancien)"),
            CLE
        ],
        "annuaire.configurer --type active-directory --nom dc1.exemple.fr --adresse 10.0.0.5 --autorite usb:ac.pem --compte CN=svc-barbacane,OU=Services,DC=exemple,DC=fr --fichier-secret usb:secret.txt --base DC=exemple,DC=fr --groupe CN=Barbacane,OU=Groupes,DC=exemple,DC=fr",
        "active directory ldap ldaps ad utilisateurs relier",
        configurer_annuaire
    ),
    action!(
        "annuaire.arreter",
        Change,
        "Ne plus suivre l'annuaire, comptes gardés, avant l'ouverture de la Console",
        [],
        "annuaire.arreter",
        "active directory ldap ad désactiver",
        |x| if x.simuler {
            Ok(json!("arrêter l'annuaire ; les comptes importés restent"))
        } else {
            annuaire(&["arreter"], None).map_err(|e| refus(e.to_string()))
        }
    ),
    action!(
        "annuaire.essayer",
        Lecture,
        "Lire l'annuaire et dire ce qu'une synchronisation changerait",
        [],
        "annuaire.essayer",
        "active directory ldap ad test connexion",
        |_| annuaire(&["essayer"], None)
    ),
    action!(
        "annuaire.synchroniser",
        Change,
        "Mettre les comptes en accord avec l'annuaire (sinon : toutes les heures)",
        [o(
            "confirmer-departs",
            "",
            "accepter le départ de plus de la moitié des comptes"
        )],
        "annuaire.synchroniser",
        "active directory ldap ad importer utilisateurs",
        |x| match (x.simuler, x.a("confirmer-departs")) {
            (true, _) => annuaire(&["essayer"], None),
            (_, true) => annuaire(&["synchroniser", "--confirmer-departs"], None),
            _ => annuaire(&["synchroniser"], None),
        }
    ),
    // ── supervision
    action!(
        "checkmk.etat",
        Lecture,
        "Lecture par Checkmk : ouverte ou non, adresse, certificat",
        [],
        "checkmk.etat",
        "supervision surveillance monitoring",
        |_| web("checkmk", &["etat"], None)
    ),
    action!(
        "checkmk.essayer",
        Lecture,
        "Montrer ce que Checkmk lit, service par service",
        [],
        "checkmk.essayer",
        "supervision surveillance monitoring test",
        |_| web("checkmk", &["essayer"], None)
    ),
    action!(
        "checkmk.configurer",
        Change,
        "Autoriser Checkmk à lire l'état du serveur, avant l'ouverture de la Console (ensuite : page Serveur, Supervision par Checkmk)",
        [
            ob(
                "adresse",
                "IPV4",
                "serveur Checkmk, dans le réseau d'administration"
            ),
            ob(
                "demande",
                "FICHIER",
                "demande de certificat (PEM) créée sur Checkmk"
            ),
            CLE
        ],
        "checkmk.configurer --adresse 10.0.0.5 --demande usb:checkmk.csr",
        "supervision surveillance monitoring",
        |x| {
            let demande = usb::texte(x.exiger("demande")?, x.cle(), 4096)?;
            let action = if x.simuler { "controler" } else { "configurer" };
            web(
                "checkmk",
                &[action, x.exiger("adresse")?],
                Some(demande.as_bytes()),
            )
            .map_err(|e| refus(e.to_string()))
        }
    ),
    action!(
        "checkmk.arreter",
        Change,
        "Fermer la lecture par Checkmk et révoquer son certificat, avant l'ouverture de la Console",
        [],
        "checkmk.arreter",
        "supervision surveillance monitoring désactiver",
        |x| if x.simuler {
            Ok(json!(
                "fermer la lecture par Checkmk et révoquer son certificat"
            ))
        } else {
            web("checkmk", &["arreter"], None).map_err(|e| refus(e.to_string()))
        }
    ),
    action!(
        "utilisateur.deverrouiller",
        Change,
        "Débloquer un utilisateur après trop de PIN faux",
        [ob("identifiant", "NOM", "identifiant de l'utilisateur")],
        "utilisateur.deverrouiller --identifiant a.martin",
        "pin bloqué",
        |x| simple(x, "utilisateur-deverrouiller", &["identifiant"])
    ),
    action!(
        "utilisateur.pin",
        Personne,
        "Donner un nouveau PIN provisoire, affiché à l'écran seulement",
        [ob("identifiant", "NOM", "identifiant de l'utilisateur")],
        "utilisateur.pin --identifiant a.martin",
        "réinitialiser oublié",
        |x| {
            exiger_terminal()?;
            let i = x.exiger("identifiant")?;
            if x.simuler {
                return Ok(json!(format!("remplacer le PIN de {i}")));
            }
            let r = registre(&["utilisateur-pin", i])?;
            montrer(&format!(
                "\n  PIN provisoire, à remettre en main propre : {}\n",
                r["pin"].as_str().unwrap_or_default()
            ))?;
            Ok(json!({"identifiant": r["identifiant"], "pin_a_changer": true}))
        }
    ),
    // ── journal
    action!(
        "journal.verifier",
        Lecture,
        "Contrôler que le journal n'a pas été modifié",
        [],
        "journal.verifier",
        "audit chaîne intégrité",
        verifier_journal
    ),
    action!(
        "conservation.etat",
        Lecture,
        "Durée de conservation des journaux et des passages",
        [],
        "conservation.etat",
        "jours purge",
        |_| registre(&["conservation-etat"])
    ),
];

const MAJ: &str = "barbacane-maj-serveur";
const ARCHIVE: Opt = ob("archive", "FICHIER", "fichier .cms, chemin absolu");
const CLE_PRIVEE: Opt = ob("cle-privee", "FICHIER", "clé de sauvegarde, chemin absolu");
const SIGNATAIRE: Opt = ob(
    "signataire",
    "FICHIER",
    "signature.pub gardé hors du serveur",
);

/// Texte du fichier de réglages ; s'il manque, dit où est celui de l'ISO.
fn fichier_reglages(x: &Options) -> Result<String> {
    let t = usb::texte(x.exiger("fichier")?, x.cle(), configuration::TAILLE_MAX);
    let iso = format!("{CONF}/configuration.toml");
    if Path::new(&iso).exists() {
        return t.with_context(|| format!("le fichier mis dans l'ISO est ici : --fichier {iso}"));
    }
    t
}

fn lignes(t: &str) -> Vec<&str> {
    t.lines().map(str::trim).filter(|l| !l.is_empty()).collect()
}

/// Commande du registre dont les arguments sont les options, dans l'ordre.
fn simple(x: &Options, commande: &str, noms: &[&str]) -> Result<Value> {
    let v = noms
        .iter()
        .map(|n| x.exiger(n))
        .collect::<Result<Vec<_>>>()?;
    if x.simuler {
        return Ok(json!(format!("{commande} : {}", v.join(", "))));
    }
    let mut a = vec![commande];
    a.extend(v);
    registre(&a)
}

fn cle_secours(x: &Options) -> Result<Value> {
    let Ok(t) = std::fs::read_to_string(etat::CLE_SECOURS) else {
        return Ok(json!({"deja_retiree": true}));
    };
    let secours = t.lines().next().unwrap_or_default().trim();
    if x.simuler {
        return Ok(json!(
            "afficher la clé de secours, contrôler sa copie, puis l'effacer du serveur"
        ));
    }
    exiger_terminal()?;
    montrer(&format!(
        "\n  Clé de secours du disque, à recopier sur papier puis à ranger au coffre :\n\n  {secours}\n"
    ))?;
    let copie = demander("Retaper la clé depuis le papier : ")?;
    if copie != secours {
        return Err(incorrect(
            "la copie est différente : la clé reste sur le serveur",
        ));
    }
    let table = std::fs::read_to_string("/etc/crypttab")?;
    let source = table
        .lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| l.split_whitespace().nth(1))
        .context("/etc/crypttab vide")?;
    let disque = match source.strip_prefix("UUID=") {
        Some(u) => format!("/dev/disk/by-uuid/{u}"),
        None => source.to_owned(),
    };
    lancer(
        &[
            "cryptsetup",
            "open",
            "--test-passphrase",
            "--key-file",
            "-",
            &disque,
        ],
        Some(secours.as_bytes()),
    )
    .context("la clé n'ouvre pas le disque : elle reste sur le serveur")?;
    lancer(&["shred", "-u", etat::CLE_SECOURS], None)?;
    registre(&["noter", "cle-secours-retiree"])?;
    Ok(json!({"ouvre_le_disque": true, "effacee_du_serveur": true}))
}

fn heure(x: &Options) -> Result<Value> {
    let actuelle = lancer(&["date", "+%Y-%m-%d %H:%M:%S %Z"], None)?;
    let Some(voulue) = x.lire("regler") else {
        if x.a("verifiee") && !x.simuler {
            etat::marquer("heure")?;
        }
        return Ok(json!({"heure": actuelle.trim(), "verifiee": x.a("verifiee")}));
    };
    let s = lancer(&["date", "-d", voulue, "+%s"], None)
        .map_err(|_| incorrect("--regler : \"AAAA-MM-JJ HH:MM:SS\""))?;
    let cible: u64 = s
        .trim()
        .parse()
        .map_err(|_| incorrect("--regler : date après 1970"))?;
    let jour = lancer(&["date", "-d", &format!("@{cible}"), "+%Y-%m-%d"], None)?;
    let ecart = cible.abs_diff(barbacane_passerelle::outils::maintenant());
    if x.simuler {
        return Ok(json!(format!("passer de {} à {voulue}", actuelle.trim())));
    }
    // Avancer l'horloge fait purger des journaux et expirer des certificats.
    if ecart > 86400 && etat::administrateurs() > 0 {
        x.confirmer(
            jour.trim(),
            "écart de plus d'un jour sur un serveur en service, les journaux trop anciens seraient purgés",
        )?;
    }
    registre(&["noter", &format!("heure-reglee:{cible}")])?;
    lancer(&["date", "-s", &format!("@{cible}")], None)?;
    lancer(&["hwclock", "-w"], None)?;
    etat::marquer("heure")?;
    Ok(json!({"heure": lancer(&["date", "+%Y-%m-%d %H:%M:%S %Z"], None)?.trim()}))
}

fn manifeste(p: &Path) -> Result<Value> {
    let t = lancer(&[MAJ, "manifeste", &p.to_string_lossy()], None)?;
    let v: Value = serde_json::from_str(t.trim()).context("compte rendu du paquet illisible")?;
    Ok(
        json!({"logiciel": v["logiciel"], "version": v["version"], "date": v["date"], "signature": "valide"}),
    )
}

fn maj_appliquer(x: &Options) -> Result<Value> {
    let s = usb::source(x.exiger("fichier")?, x.cle())?;
    let m = manifeste(&s.chemin)?;
    let v = m["logiciel"].as_str().unwrap_or_default().to_owned();
    if x.simuler {
        return Ok(json!(format!("mettre le serveur à jour en {v}")));
    }
    x.confirmer(
        &v,
        &format!("mise à jour en {v}, services coupés quelques minutes"),
    )?;
    suivre(&[MAJ, "appliquer", &s.chemin.to_string_lossy()])?;
    Ok(json!({"logiciel": v, "redemarrage_demande": Path::new("/run/reboot-required").exists()}))
}

fn maj_revenir(x: &Options) -> Result<Value> {
    let v = std::fs::read_to_string("/usr/share/barbacane-serveur/logiciel").unwrap_or_default();
    let v = v.trim();
    if x.simuler {
        return Ok(json!(lignes(&lancer(&[MAJ, "etat"], None)?)));
    }
    x.confirmer(v, &format!("le serveur quittera la {v}"))?;
    let mut a = vec![MAJ, "revenir", "--confirmer"];
    if x.a("restaurer-donnees") {
        a.push("--restaurer-donnees");
    }
    suivre(&a)?;
    Ok(json!({"quittee": v}))
}

fn autoriser_equipement(x: &Options) -> Result<Value> {
    let liste = match (x.lire("mac"), x.lire("fichier")) {
        (Some(m), None) => format!("{m} {}", x.lire("nom").unwrap_or_default()),
        (None, Some(f)) if !x.a("nom") => usb::texte(f, x.cle(), 65536)?,
        _ => {
            return Err(incorrect(
                "--mac (et --nom), ou --fichier : l'un des deux est obligatoire",
            ));
        }
    };
    let l = barbacane_passerelle::reseau::analyser_liste(&liste)
        .map_err(|e| incorrect(format!("{e:#}")))?;
    if x.simuler {
        return Ok(json!(
            l.iter()
                .map(|(m, n)| format!("déclarer {m} {n}").trim_end().to_owned())
                .collect::<Vec<_>>()
        ));
    }
    reseau::apres_liste(&registre_entree(
        &["reseau-autoriser"],
        Some(liste.as_bytes()),
    )?)
}

fn changer_module(x: &Options, action: &str) -> Result<Value> {
    let m = x.exiger("module")?;
    if x.simuler {
        return Ok(json!(format!("{action} le module {m}")));
    }
    registre(&["modules", action, m]).map_err(|e| refus(e.to_string()))
}

fn annuaire(args: &[&str], entree: Option<&[u8]>) -> Result<Value> {
    web("annuaire", args, entree)
}

/// `barbacane-web SUJET …` sous le compte de la Console, seul admis à ses clés.
fn web(sujet: &str, args: &[&str], entree: Option<&[u8]>) -> Result<Value> {
    let conf = format!("{MAISON}/registre.conf");
    let mut v = vec!["runuser", "-u", SVC, "--", WEB, sujet, &conf];
    v.extend(args);
    let s = lire(&v, entree)?;
    if s.code != 0 {
        let m = s.erreur.lines().last().unwrap_or("échec sans message");
        bail!("{}", m.strip_prefix("barbacane-web : ").unwrap_or(m));
    }
    serde_json::from_str(s.texte.trim()).context("réponse de barbacane-web illisible")
}

fn configurer_annuaire(x: &Options) -> Result<Value> {
    let texte = |nom: &str, max| usb::texte(x.exiger(nom)?, x.cle(), max);
    let port: u16 = x
        .lire("port")
        .unwrap_or("636")
        .parse()
        .map_err(|_| incorrect("--port : de 1 à 65535"))?;
    let v = |nom: &str| x.lire(nom).unwrap_or_default();
    let reglage = json!({"genre": v("type"), "nom": v("nom"), "adresse": v("adresse"), "port": port,
        "ac": texte("autorite", 8192)?, "compte": v("compte"),
        "mot_de_passe": texte("fichier-secret", 300)?.trim_end_matches(['\r', '\n']),
        "base": v("base"), "groupe": v("groupe"), "filtre": v("filtre"), "attribut": v("attribut"),
        "tls12": x.a("tls12")});
    if x.simuler {
        return Ok(json!(format!(
            "relier l'annuaire {} ({}:{port}) et ouvrir le pare-feu vers cette seule adresse",
            v("nom"),
            v("adresse")
        )));
    }
    annuaire(&["configurer"], Some(reglage.to_string().as_bytes()))
        .map_err(|e| refus(e.to_string()))
}

fn comparer(x: &Options) -> Result<Value> {
    etat::publier()?;
    let n = etat::administrateurs().to_string();
    let profil = match x.lire("profil") {
        Some(p) => p.to_owned(),
        None => registre(&["profil"])?["profil"]
            .as_str()
            .unwrap_or("standard")
            .to_owned(),
    };
    let mut r = registre(&["ecarts", &profil, &n])?;
    let document = r["document"].as_str().unwrap_or_default().to_owned();
    if let Some(d) = x.lire("dossier")
        && !x.simuler
    {
        let jour = lancer(&["date", "+%Y-%m-%d"], None)?;
        let nom = format!("etat-reglages-{profil}-{}.md", jour.trim());
        let s = usb::destination(d, x.cle())?;
        ecrire_atomique(&s.chemin.join(&nom), document.as_bytes())?;
        s.fermer()?;
        r["fichier"] = json!(nom);
    }
    if let Some(o) = r.as_object_mut() {
        o.remove("document");
    }
    Ok(r)
}

fn premier_administrateur(x: &Options) -> Result<Value> {
    let (i, d) = (x.exiger("identifiant")?, x.exiger("dossier")?);
    if etat::administrateurs() > 0 {
        return Err(refus(
            "un compte existe déjà : les suivants se créent dans la Console",
        ));
    }
    if x.simuler {
        return Ok(json!(format!(
            "créer le compte {i}, son certificat dans {d}"
        )));
    }
    exiger_terminal()?;
    let s = usb::destination(d, x.cle())?;
    let m = secret(
        "Mot de passe de la Console (12 caractères au moins)",
        12,
        true,
    )?;
    let t = lancer(
        &[
            "barbacane-pki",
            "premier-administrateur",
            i,
            &s.chemin.to_string_lossy(),
        ],
        Some(format!("{m}\n").as_bytes()),
    )?;
    let p12 = t.trim().rsplit(" : ").next().unwrap_or_default();
    s.fermer()?;
    montrer(&format!(
        "\n  Mot de passe du certificat {i}.p12, affiché une seule fois : {p12}\n"
    ))?;
    Ok(json!({"identifiant": i, "certificat": format!("{i}.p12")}))
}

fn archive(x: &Options, restaurer: bool) -> Result<Value> {
    let a = Path::new(x.exiger("archive")?);
    let nom = a.file_name().context("archive")?.to_string_lossy();
    if x.simuler {
        return Ok(json!(format!(
            "{} {nom}",
            if restaurer { "restaurer" } else { "vérifier" }
        )));
    }
    if restaurer {
        x.confirmer(&nom, "les données actuelles du serveur seront remplacées")?;
    }
    let phrase = secret("Phrase de passe de la clé de sauvegarde", 1, false)?;
    let (cle, signataire) = (x.exiger("cle-privee")?, x.exiger("signataire")?);
    let ouvrir = |restaurer| {
        sauvegarde::ouvrir_archive(restaurer, a, Path::new(cle), Path::new(signataire), &phrase)
    };
    // Archive et phrase contrôlées avant d'arrêter quoi que ce soit.
    let r = ouvrir(false)?;
    if !restaurer {
        return Ok(r);
    }
    let services = |action| suivre(&["bash", SERVICES, action]);
    services("arreter")?;
    let r = ouvrir(true);
    // Comptes et droits de cette version, quelle que soit celle de la sauvegarde (v2.11.0).
    let droits = services("droits");
    if r.is_err() {
        services("demarrer")?;
    }
    let r = r?;
    droits?;
    Ok(
        json!({"resultat": r["resultat"], "suite": "redémarrer le serveur : sudo reboot",
        "si_serveur_reinstalle": "anciens PIN refusés : utilisateur.lister montre ceux à refaire (utilisateur.pin) ; chaque administrateur choisit de nouveau son PIN de borne dans la Console (« Mon PIN de borne »), et le mot de passe de l'annuaire est à saisir de nouveau"}),
    )
}

fn revoquer(x: &Options) -> Result<Value> {
    let (u, m) = (x.exiger("uuid")?, x.exiger("motif")?);
    let r = registre(&["supervision"])?;
    let b = r["bornes"]
        .as_array()
        .and_then(|v| v.iter().find(|b| b["uuid"] == u))
        .ok_or_else(|| incorrect(format!("borne inconnue : {u}")))?;
    let nom = b["nom"].as_str().unwrap_or_default();
    if x.simuler {
        return Ok(json!(format!("révoquer la borne {nom} ({m})")));
    }
    x.confirmer(nom, &format!("la borne {nom} ne pourra plus se connecter"))?;
    registre(&["revoquer", u, m])
}

/// Fichier signé et sa signature, recopiés là où le compte des services peut les lire.
fn deposer_borne(x: &Options, commande: &str) -> Result<Value> {
    let s = usb::source(x.exiger("fichier")?, x.cle())?;
    let nom = s
        .chemin
        .file_name()
        .context("fichier")?
        .to_string_lossy()
        .into_owned();
    let mut signature = s.chemin.clone().into_os_string();
    signature.push(".minisig");
    if !Path::new(&signature).is_file() {
        return Err(incorrect(format!("{nom}.minisig absent à côté du fichier")));
    }
    if x.simuler {
        return Ok(json!(format!("déposer {nom}, signature contrôlée")));
    }
    let d = lancer(&["mktemp", "-d", "/var/tmp/barbacane-depot.XXXXXX"], None)?;
    let d = d.trim();
    let depot = || -> Result<Value> {
        for f in [s.chemin.as_os_str(), signature.as_os_str()] {
            lancer(
                &["install", "-m", "400", "-o", SVC, &f.to_string_lossy(), d],
                None,
            )?;
        }
        lancer(&["chown", SVC, d], None)?;
        registre(&[commande, &format!("{d}/{nom}")])
    };
    let r = depot();
    std::fs::remove_dir_all(d)?;
    r
}

fn verifier_journal(_: &Options) -> Result<Value> {
    let s = lire(
        &[
            "barbacane-audit",
            "verifier",
            &format!("{REGISTRE}/audit.jsonl"),
            &format!("{CONF}/audit/cle-audit.pub"),
        ],
        None,
    )?;
    match s.code {
        0 => Ok(json!({"integre": true, "detail": lignes(&s.texte)})),
        2 => bail!("JOURNAL ALTÉRÉ : {} {}", s.texte.trim(), s.erreur),
        _ => bail!("{} {}", s.texte.trim(), s.erreur),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_coherente() {
        let mut vus = std::collections::BTreeSet::new();
        for a in ACTIONS {
            assert!(vus.insert(a.nom), "{} en double", a.nom);
            assert!(a.exemple.starts_with(a.nom), "{}", a.nom);
            for op in a.options.iter().filter(|o| o.obligatoire) {
                assert!(
                    a.exemple.contains(&format!("--{} ", op.nom)),
                    "{} : --{}",
                    a.nom,
                    op.nom
                );
            }
            assert_eq!(
                a.nature == Nature::Efface,
                a.nature != Nature::Personne
                    && a.nature != Nature::Change
                    && a.options.iter().any(|o| o.nom == "confirmer"),
                "{}",
                a.nom
            );
            // Jamais de secret en argument.
            for mot in ["mot-de-passe", "phrase", "pin", "jeton"] {
                assert!(a.options.iter().all(|o| o.nom != mot));
            }
        }
    }
}
