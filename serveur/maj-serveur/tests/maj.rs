//! Mise à jour du serveur de bout en bout sur une racine d'essai : vrais paquets signés par
//! `minisign`, script de services factice qui note ses appels et échoue sur demande.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard};

use barbacane_maj_serveur::{Issue, Serveur};
use sha2::{Digest, Sha256};

/// Un essai à la fois : un programme lancé par un autre fil garde un instant (entre fork et exec) le
/// verrou de celui-ci, qui paraîtrait alors déjà pris.
static UN_SEUL: Mutex<()> = Mutex::new(());

struct Banc {
    _seul: MutexGuard<'static, ()>,
    _t: tempfile::TempDir,
    d: PathBuf,
}

/// Script factice : note l'action ; échoue si `echec-<action>` contient la version du logiciel en place.
const SCRIPT: &str = r#"#!/bin/bash
echo "$1 $(cat "$RACINE/usr/share/barbacane-serveur/logiciel")" >> "$RACINE/appels"
[ "$1" != configurer ] || echo "$2" > "$RACINE/etc/barbacane-serveur/version"
[ "$1" != demarrer ] || echo "ecrit par $(cat "$RACINE/usr/share/barbacane-serveur/logiciel")" >> "$RACINE/var/lib/barbacane-serveur/svc/etat/registre/audit.jsonl"
grep -qxF "$(cat "$RACINE/usr/share/barbacane-serveur/logiciel")" "$RACINE/echec-$1" 2>/dev/null && exit 1
exit 0
"#;

fn ecrire(p: impl AsRef<Path>, t: &str) {
    std::fs::create_dir_all(p.as_ref().parent().unwrap()).unwrap();
    std::fs::write(p, t).unwrap();
}

fn lire(p: impl AsRef<Path>) -> String {
    std::fs::read_to_string(p).unwrap()
}

#[derive(Clone)]
struct Options<'a> {
    cle: &'a str,
    commentaire: Option<&'a str>,
    logiciel: &'a str,
    depuis: &'a str,
    lisibles: &'a str,
    usage: &'a str,
    fichier_en_plus: Option<(&'a str, &'a str)>,
    entree_en_plus: Option<&'a str>,
    empreinte_fausse: bool,
    nouvelle_cle: Option<&'a str>,
    iso: bool,
}

const ORDINAIRE: Options = Options {
    cle: "serveur",
    commentaire: None,
    logiciel: "2.8.0",
    depuis: "2.7.0",
    lisibles: "2.7.0",
    usage: "barbacane-maj-serveur",
    fichier_en_plus: None,
    entree_en_plus: None,
    empreinte_fausse: false,
    nouvelle_cle: None,
    iso: false,
};

impl Banc {
    fn new() -> Banc {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().to_path_buf();
        let b = Banc {
            _seul: UN_SEUL.lock().unwrap_or_else(|e| e.into_inner()),
            _t: t,
            d,
        };
        for k in ["serveur", "autre", "bornes"] {
            let s = Command::new("minisign")
                .args(["-G", "-W", "-p"])
                .arg(b.d.join(format!("{k}.pub")))
                .arg("-s")
                .arg(b.d.join(format!("{k}.key")))
                .output()
                .expect("minisign (apt install minisign)");
            assert!(s.status.success());
        }
        let r = b.racine();
        b.poser_fichiers(&r, "2.7.0", &["usr/local/sbin/ancien-outil"]);
        ecrire(r.join("etc/barbacane-serveur/version"), "suite-270\n");
        ecrire(r.join("etc/barbacane-serveur/pki-depot"), "certificat 1\n");
        ecrire(
            r.join("var/lib/barbacane-serveur/svc/.config/unite"),
            "unité 2.7.0\n",
        );
        ecrire(
            r.join("var/lib/barbacane-serveur/svc/etat/registre/audit.jsonl"),
            "ligne 1\n",
        );
        ecrire(
            r.join("var/lib/barbacane-cles/magasin/cle"),
            "bloc du TPM\n",
        );
        ecrire(
            r.join("var/lib/barbacane-serveur/iso-bornes/borne.iso"),
            "ISO 2.7.0\n",
        );
        std::fs::copy(
            b.d.join("serveur.pub"),
            r.join("etc/barbacane-serveur/cle-maj-serveur.pub"),
        )
        .unwrap();
        b
    }

    fn racine(&self) -> PathBuf {
        self.d.join("racine")
    }

    fn serveur(&self) -> Serveur {
        Serveur::new(self.racine())
    }

    /// Fichiers posés par une version, `en_plus` compris.
    fn poser_fichiers(&self, r: &Path, logiciel: &str, en_plus: &[&str]) {
        let m = r.join("usr/share/barbacane-serveur");
        ecrire(
            r.join("usr/local/sbin/barbacane-cles"),
            &format!("binaire {logiciel}\n"),
        );
        ecrire(m.join("logiciel"), &format!("{logiciel}\n"));
        ecrire(m.join("maj-services.sh"), SCRIPT);
        for f in en_plus {
            ecrire(r.join(f), &format!("fichier de la {logiciel}\n"));
        }
        let mut liste: Vec<String> = [
            "usr/local/sbin/barbacane-cles",
            "usr/share/barbacane-serveur/fichiers.liste",
            "usr/share/barbacane-serveur/logiciel",
            "usr/share/barbacane-serveur/maj-services.sh",
        ]
        .iter()
        .chain(en_plus)
        .map(|s| s.to_string())
        .collect();
        liste.sort();
        ecrire(m.join("fichiers.liste"), &(liste.join("\n") + "\n"));
    }

    fn paquet(&self, version: u64, o: &Options) -> PathBuf {
        let p = self.d.join(format!("p{version}"));
        let _ = std::fs::remove_dir_all(&p);
        let f = p.join("arbre");
        self.poser_fichiers(&f, o.logiciel, &["usr/local/sbin/nouvel-outil"]);
        if let Some((n, t)) = o.fichier_en_plus {
            ecrire(f.join(n), t);
        }
        let c = p.join("contenu");
        std::fs::create_dir_all(&c).unwrap();
        tar(&f, &c.join("fichiers.tar"));
        if let Some(n) = o.nouvelle_cle {
            std::fs::create_dir_all(c.join("cles")).unwrap();
            std::fs::copy(
                self.d.join(format!("{n}.pub")),
                c.join("cles/maj-serveur.pub"),
            )
            .unwrap();
        }
        if o.iso {
            ecrire(c.join("iso-bornes/borne.iso"), "ISO 2.8.0\n");
        }
        let mut fichiers = serde_json::Map::new();
        for n in [
            "fichiers.tar",
            "cles/maj-serveur.pub",
            "iso-bornes/borne.iso",
        ] {
            if let Ok(o2) = std::fs::read(c.join(n)) {
                let h = if o.empreinte_fausse {
                    "0".repeat(64)
                } else {
                    hex::encode(Sha256::digest(&o2))
                };
                fichiers.insert(n.into(), h.into());
            }
        }
        let m = serde_json::json!({
            "format": 1, "usage": o.usage, "version": version, "logiciel": o.logiciel,
            "identifiant": "suite-280", "depuis_min": o.depuis, "donnees_lisibles_depuis": o.lisibles,
            "date": "2026-12-22", "fichiers": fichiers});
        ecrire(c.join("manifest.json"), &m.to_string());
        if let Some(n) = o.entree_en_plus {
            ecrire(c.join(n), "intrus");
        }
        let archive = p.join("contenu.tar");
        tar(&c, &archive);
        let bms = p.join("maj.bms");
        std::fs::write(
            &bms,
            zstd::encode_all(&std::fs::read(&archive).unwrap()[..], 1).unwrap(),
        )
        .unwrap();
        let commentaire = o.commentaire.map_or(
            format!("barbacane-maj-serveur version {version}"),
            str::to_string,
        );
        let s = Command::new("minisign")
            .args(["-S", "-s"])
            .arg(self.d.join(format!("{}.key", o.cle)))
            .arg("-m")
            .arg(&bms)
            .args(["-t", &commentaire])
            .output()
            .unwrap();
        assert!(s.status.success(), "{}", String::from_utf8_lossy(&s.stderr));
        bms
    }

    fn appels(&self) -> String {
        std::fs::read_to_string(self.racine().join("appels")).unwrap_or_default()
    }

    fn version_2_7_0_intacte(&self) {
        let r = self.racine();
        assert_eq!(
            lire(r.join("usr/local/sbin/barbacane-cles")),
            "binaire 2.7.0\n"
        );
        assert_eq!(
            lire(r.join("usr/share/barbacane-serveur/logiciel")),
            "2.7.0\n"
        );
        assert_eq!(lire(r.join("etc/barbacane-serveur/version")), "suite-270\n");
        assert_eq!(
            lire(r.join("var/lib/barbacane-serveur/svc/.config/unite")),
            "unité 2.7.0\n"
        );
        assert_eq!(
            lire(r.join("var/lib/barbacane-serveur/iso-bornes/borne.iso")),
            "ISO 2.7.0\n"
        );
        assert!(r.join("usr/local/sbin/ancien-outil").exists());
        assert!(!r.join("usr/local/sbin/nouvel-outil").exists());
        assert_eq!(
            lire(r.join("etc/barbacane-serveur/cle-maj-serveur.pub")),
            lire(self.d.join("serveur.pub"))
        );
        let e = self.serveur().etat().unwrap();
        assert_eq!((e.version, e.logiciel.as_str()), (0, "2.7.0"));
        assert!(!self.serveur().interrompue().unwrap());
    }
}

fn tar(dossier: &Path, archive: &Path) {
    let s = Command::new("tar")
        .args(["--sort=name", "--mode=go-w", "-cf"])
        .arg(archive)
        .arg("-C")
        .arg(dossier)
        .arg(".")
        .status()
        .unwrap();
    assert!(s.success());
}

#[test]
fn mise_a_jour_puis_retour_demande_en_gardant_les_donnees() {
    let b = Banc::new();
    let r = b.racine();
    let p = b.paquet(
        10,
        &Options {
            iso: true,
            nouvelle_cle: Some("autre"),
            ..ORDINAIRE
        },
    );
    let i = b.serveur().appliquer(&p).unwrap();
    assert_eq!(
        i,
        Issue::Appliquee {
            version: 10,
            redemarrer: false
        }
    );
    assert_eq!(
        lire(r.join("usr/local/sbin/barbacane-cles")),
        "binaire 2.8.0\n"
    );
    assert_eq!(lire(r.join("etc/barbacane-serveur/version")), "suite-280\n");
    assert_eq!(
        lire(r.join("var/lib/barbacane-serveur/iso-bornes/borne.iso")),
        "ISO 2.8.0\n"
    );
    assert!(
        !r.join("usr/local/sbin/ancien-outil").exists(),
        "fichier abandonné retiré"
    );
    assert!(r.join("usr/local/sbin/nouvel-outil").exists());
    assert_eq!(
        lire(r.join("etc/barbacane-serveur/cle-maj-serveur.pub")),
        lire(b.d.join("autre.pub"))
    );
    let e = b.serveur().etat().unwrap();
    assert_eq!((e.version, e.logiciel.as_str()), (10, "2.8.0"));
    assert_eq!(
        b.appels(),
        "arreter 2.7.0\nconfigurer 2.8.0\ndemarrer 2.8.0\ncontroler 2.8.0\nconsigner 2.8.0\n"
    );
    // Travail fait avec la 2.8.0 : une révocation inscrite, un certificat déposé.
    ecrire(
        r.join("var/lib/barbacane-serveur/svc/etat/registre/revocation"),
        "borne volée\n",
    );
    ecrire(r.join("etc/barbacane-serveur/pki-depot"), "certificat 2\n");
    ecrire(
        r.join("var/lib/barbacane-serveur/svc/.config/unite-2.8"),
        "x",
    );
    assert_eq!(b.serveur().revenir(false).unwrap(), "2.7.0");
    b.version_2_7_0_intacte();
    assert_eq!(
        lire(r.join("var/lib/barbacane-serveur/svc/etat/registre/revocation")),
        "borne volée\n"
    );
    assert_eq!(
        lire(r.join("etc/barbacane-serveur/pki-depot")),
        "certificat 2\n"
    );
    assert!(
        !r.join("var/lib/barbacane-serveur/svc/.config/unite-2.8")
            .exists()
    );
    assert!(b.serveur().revenir(false).is_err(), "un seul retour");
}

#[test]
fn donnees_illisibles_par_l_ancienne_version_restaurees_sur_accord() {
    let b = Banc::new();
    let r = b.racine();
    let audit = r.join("var/lib/barbacane-serveur/svc/etat/registre/audit.jsonl");
    b.serveur()
        .appliquer(&b.paquet(
            10,
            &Options {
                lisibles: "2.8.0",
                ..ORDINAIRE
            },
        ))
        .unwrap();
    assert_eq!(lire(&audit), "ligne 1\necrit par 2.8.0\n");
    let e = b.serveur().revenir(false).unwrap_err().to_string();
    assert!(e.contains("--restaurer-donnees"), "{e}");
    assert_eq!(
        lire(r.join("usr/share/barbacane-serveur/logiciel")),
        "2.8.0\n",
        "rien de changé"
    );
    b.serveur().revenir(true).unwrap();
    b.version_2_7_0_intacte();
    assert_eq!(lire(&audit), "ligne 1\necrit par 2.7.0\n");
    assert_eq!(
        lire(r.join("var/lib/barbacane-cles/magasin/cle")),
        "bloc du TPM\n"
    );
    assert!(
        r.join("var/lib/barbacane-serveur/maj-serveur/apres-10/donnees.tar")
            .is_file(),
        "données remplacées gardées à part"
    );
}

#[test]
fn echec_a_chaque_etape_version_precedente_restauree() {
    for etape in ["configurer", "demarrer", "controler"] {
        for lisibles in ["2.7.0", "2.8.0"] {
            let b = Banc::new();
            ecrire(b.racine().join(format!("echec-{etape}")), "2.8.0\n");
            let p = b.paquet(
                10,
                &Options {
                    iso: true,
                    nouvelle_cle: Some("autre"),
                    lisibles,
                    ..ORDINAIRE
                },
            );
            let e = b.serveur().appliquer(&p).unwrap_err().to_string();
            assert!(e.contains("version 2.7.0 restaurée"), "{etape} : {e}");
            b.version_2_7_0_intacte();
            let travail = b.racine().join("var/lib/barbacane-serveur/maj-serveur");
            assert!(
                !travail.join("avant-10").exists(),
                "sauvegarde consommée retirée"
            );
            assert!(
                b.appels()
                    .ends_with("demarrer 2.7.0\ncontroler 2.7.0\nconsigner 2.7.0\n")
            );
            // Le même paquet, une fois la cause corrigée.
            std::fs::remove_file(b.racine().join(format!("echec-{etape}"))).unwrap();
            b.serveur().appliquer(&p).unwrap();
        }
    }
}

#[test]
fn arret_ou_sauvegarde_impossible_rien_de_modifie() {
    let b = Banc::new();
    ecrire(b.racine().join("echec-arreter"), "2.7.0\n");
    let e = b
        .serveur()
        .appliquer(&b.paquet(10, &ORDINAIRE))
        .unwrap_err();
    assert!(format!("{e:#}").contains("rien n'a été modifié"), "{e:#}");
    b.version_2_7_0_intacte();
    assert_eq!(b.appels(), "arreter 2.7.0\ndemarrer 2.7.0\n");
}

/// Coupure de courant : le programme meurt au milieu de l'installation, puis pendant le retour.
#[test]
fn coupure_reprise_au_demarrage() {
    let b = Banc::new();
    let r = b.racine();
    // « Coupure » : le script tue le programme qui l'appelle.
    let couper = |action: &str| {
        SCRIPT.replace(
            "exit 0",
            &format!("[ \"$1\" = {action} ] && [ -e \"$RACINE/couper\" ] && kill -9 $PPID\nexit 0"),
        )
    };
    let p = b.paquet(
        10,
        &Options {
            iso: true,
            lisibles: "2.8.0",
            fichier_en_plus: Some((
                "usr/share/barbacane-serveur/maj-services.sh",
                &couper("demarrer"),
            )),
            ..ORDINAIRE
        },
    );
    // Le paquet d'essai n'est pas réécrit par poser_fichiers : l'arbre porte le script qui coupe.
    ecrire(r.join("couper"), "");
    let lancer = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_barbacane-maj-serveur"))
            .args(args)
            .env("BARBACANE_RACINE_ESSAI", &r)
            .output()
            .unwrap()
    };
    let s = lancer(&["appliquer", p.to_str().unwrap()]);
    assert_eq!(
        s.status.code(),
        None,
        "tué : {}",
        String::from_utf8_lossy(&s.stderr)
    );
    assert!(b.serveur().interrompue().unwrap());
    let e = b.serveur().appliquer(&p).unwrap_err().to_string();
    assert!(e.contains("reprendre"), "{e}");
    // Deuxième coupure, pendant le retour (script de la 2.7.0 remis, qui échoue au contrôle).
    ecrire(r.join("echec-controler"), "2.7.0\n");
    assert!(!lancer(&["reprendre"]).status.success());
    assert!(
        b.serveur().interrompue().unwrap(),
        "le retour reste à finir"
    );
    std::fs::remove_file(r.join("echec-controler")).unwrap();
    let s = lancer(&["reprendre"]);
    assert!(s.status.success(), "{}", String::from_utf8_lossy(&s.stderr));
    b.version_2_7_0_intacte();
    assert!(!b.serveur().reprendre().unwrap());
}

#[test]
fn paquets_refuses_sans_rien_changer() {
    let b = Banc::new();
    let refuse = |o: Options, attendu: &str| {
        let e = format!(
            "{:#}",
            b.serveur().appliquer(&b.paquet(10, &o)).unwrap_err()
        );
        assert!(e.contains(attendu), "attendu « {attendu} » : {e}");
        b.version_2_7_0_intacte();
        assert_eq!(b.appels(), "", "aucun service touché ({attendu})");
        assert!(
            !b.racine()
                .join("var/lib/barbacane-serveur/maj-serveur/travail")
                .exists()
        );
    };
    refuse(
        Options {
            cle: "autre",
            ..ORDINAIRE
        },
        "signature invalide",
    );
    refuse(
        Options {
            cle: "bornes",
            ..ORDINAIRE
        },
        "signature invalide",
    );
    refuse(
        Options {
            commentaire: Some("barbacane-maj version 10"),
            ..ORDINAIRE
        },
        "pas une mise à jour du serveur",
    );
    refuse(
        Options {
            commentaire: Some("barbacane-maj-serveur version 11"),
            ..ORDINAIRE
        },
        "différente de la version signée",
    );
    refuse(
        Options {
            usage: "barbacane-maj",
            ..ORDINAIRE
        },
        "usage",
    );
    refuse(
        Options {
            empreinte_fausse: true,
            ..ORDINAIRE
        },
        "empreinte incorrecte",
    );
    refuse(
        Options {
            entree_en_plus: Some("intrus.sh"),
            ..ORDINAIRE
        },
        "inattendu",
    );
    refuse(
        Options {
            entree_en_plus: Some("debs/x.deb"),
            ..ORDINAIRE
        },
        "non listé",
    );
    refuse(
        Options {
            depuis: "2.7.1",
            ..ORDINAIRE
        },
        "à partir de la 2.7.1",
    );
    refuse(
        Options {
            logiciel: "2.6.9",
            ..ORDINAIRE
        },
        "2.7.0 installé",
    );
    refuse(
        Options {
            fichier_en_plus: Some(("root/.bashrc", "x")),
            ..ORDINAIRE
        },
        "emplacement interdit",
    );
    refuse(
        Options {
            nouvelle_cle: Some("bornes"),
            ..ORDINAIRE_AVEC_BORNES(&b)
        },
        "celle des mises à jour des bornes",
    );

    // Un octet changé après la signature ; signature absente ; paquet tronqué.
    let p = b.paquet(10, &ORDINAIRE);
    let bon = std::fs::read(&p).unwrap();
    let mut mauvais = bon.clone();
    let i = mauvais.len() / 2;
    mauvais[i] ^= 1;
    std::fs::write(&p, &mauvais).unwrap();
    assert!(b.serveur().appliquer(&p).is_err());
    std::fs::write(&p, &bon[..bon.len() - 10]).unwrap();
    assert!(b.serveur().verifier(&p).is_err());
    std::fs::write(&p, &bon).unwrap();
    std::fs::remove_file(p.with_extension("bms.minisig")).unwrap();
    assert!(b.serveur().appliquer(&p).is_err());
    b.version_2_7_0_intacte();
}

#[allow(non_snake_case)]
fn ORDINAIRE_AVEC_BORNES(b: &Banc) -> Options<'static> {
    let d = b
        .racine()
        .join("var/lib/barbacane-serveur/svc/etat/registre/maj");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::copy(b.d.join("bornes.pub"), d.join("cle-bornes.pub")).unwrap();
    ORDINAIRE
}

#[test]
fn anciens_paquets_refuses_et_rotation_de_cle() {
    let b = Banc::new();
    let ancien = b.paquet(5, &ORDINAIRE);
    b.serveur()
        .appliquer(&b.paquet(
            10,
            &Options {
                nouvelle_cle: Some("autre"),
                ..ORDINAIRE
            },
        ))
        .unwrap();
    // L'ancienne clé ne signe plus rien d'acceptable ; la nouvelle ne permet pas de reculer.
    assert!(b.serveur().appliquer(&ancien).is_err());
    let e = b
        .serveur()
        .appliquer(&b.paquet(
            9,
            &Options {
                cle: "autre",
                ..ORDINAIRE
            },
        ))
        .unwrap_err();
    assert!(e.to_string().contains("version installée 10"), "{e}");
    b.serveur()
        .appliquer(&b.paquet(
            11,
            &Options {
                cle: "autre",
                ..ORDINAIRE
            },
        ))
        .unwrap();
    let t = b.racine().join("var/lib/barbacane-serveur/maj-serveur");
    assert!(
        !t.join("avant-10").exists() && t.join("avant-11").is_dir(),
        "une seule sauvegarde gardée"
    );
}

#[test]
fn premiere_cle_posee_une_seule_fois() {
    let b = Banc::new();
    let cle = b.racine().join("etc/barbacane-serveur/cle-maj-serveur.pub");
    assert!(b.serveur().deposer_cle(&b.d.join("autre.pub")).is_err());
    std::fs::remove_file(&cle).unwrap();
    let e = format!(
        "{:#}",
        b.serveur()
            .appliquer(&b.paquet(10, &ORDINAIRE))
            .unwrap_err()
    );
    assert!(e.contains("absente"), "{e}");
    ORDINAIRE_AVEC_BORNES(&b);
    assert!(b.serveur().deposer_cle(&b.d.join("bornes.pub")).is_err());
    assert!(b.serveur().deposer_cle(&b.d.join("serveur.key")).is_err());
    b.serveur().deposer_cle(&b.d.join("serveur.pub")).unwrap();
    assert!(cle.is_file());
}
