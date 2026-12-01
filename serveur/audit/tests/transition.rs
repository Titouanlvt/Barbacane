//! Preuves du remplacement de la clé d'audit (v2.4.0, migration vers le TPM) : la chaîne reste
//! vérifiable de bout en bout avec l'ancienne comme avec la nouvelle clé publique, à travers les
//! segments ; une clé étrangère, une transition falsifiée ou une chaîne de clés inventée sont
//! refusées.

use barbacane_audit::{CleAudit, ClePublique, Defaut, Enregistrement, Evenement, Journal};

const JOUR: u64 = 86400;
const T0: u64 = 1_795_000_000;

fn cle() -> CleAudit {
    CleAudit::depuis_pem(&CleAudit::generer().unwrap()).unwrap()
}

fn ev(i: u64) -> Evenement {
    Evenement::CrlPubliee { numero: i }
}

fn defaut(e: anyhow::Error) -> Defaut {
    e.downcast::<Defaut>().expect("défaut de la chaîne attendu")
}

/// Journal de deux jours (un segment rangé), clé remplacée, puis un jour de plus.
fn parcours() -> (tempfile::TempDir, Journal, CleAudit, CleAudit) {
    let d = tempfile::tempdir().unwrap();
    let j = Journal::new(d.path().join("audit.jsonl"));
    let (a, n) = (cle(), cle());
    for i in 0..3 {
        j.ajouter(T0 + i, "passerelle", ev(i)).unwrap();
    }
    j.sceller(&a, T0 + 10).unwrap();
    assert!(j.tourner(&a, T0 + JOUR, false).unwrap().is_some());
    j.ajouter(T0 + JOUR + 1, "passerelle", ev(10)).unwrap();
    let r = j.changer_cle(&a, &n, T0 + JOUR + 2).unwrap();
    let contenu = j.lire().unwrap();
    let lignes: Vec<_> = contenu
        .split(|o| *o == b'\n')
        .filter(|l| !l.is_empty())
        .collect();
    let trans = lignes
        .iter()
        .map(|l| Enregistrement::analyser(l).unwrap())
        .find(|e| e.n == r)
        .unwrap();
    assert!(matches!(
        trans.evenement,
        Evenement::CleAuditRemplacee { .. }
    ));
    assert!(trans.v >= 3, "schéma version 3 au moins");
    for i in 0..2 {
        j.ajouter(T0 + JOUR + 3 + i, "passerelle", ev(20 + i))
            .unwrap();
    }
    // Après le remplacement : rotation et scellement avec la NOUVELLE clé.
    assert!(j.tourner(&n, T0 + 2 * JOUR, false).unwrap().is_some());
    j.ajouter(T0 + 2 * JOUR + 1, "passerelle", ev(30)).unwrap();
    j.sceller(&n, T0 + 2 * JOUR + 2).unwrap();
    (d, j, a, n)
}

#[test]
fn verifiable_avec_l_ancienne_et_la_nouvelle_cle() {
    let (_d, j, a, n) = parcours();
    let b1 = j.verifier_tout(&a.publique(), &[]).unwrap();
    let b2 = j.verifier_tout(&n.publique(), &[]).unwrap();
    assert_eq!(b1, b2);
    assert_eq!(b1.segments, 3);
    assert_eq!(b1.non_scelles, 0);
    assert_eq!(b1.cle, n.publique().id(), "clé en vigueur : la nouvelle");
    // L'ancienne clé ne scelle plus et ne fait plus tourner le journal.
    let e = j.sceller(&a, T0 + 3 * JOUR).unwrap_err().to_string();
    assert!(e.contains("clé d'audit remplacée"), "{e}");
    assert!(j.tourner(&a, T0 + 3 * JOUR, true).is_err());
    j.verifier_tout(&n.publique(), &[]).unwrap();
}

#[test]
fn cle_etrangere_refusee() {
    let (_d, j, _a, _n) = parcours();
    let e = defaut(j.verifier_tout(&cle().publique(), &[]).unwrap_err());
    assert!(matches!(e, Defaut::Cle { .. }), "{e}");
}

#[test]
fn transition_falsifiee_refusee() {
    let (d, j, a, n) = parcours();
    // Remplace la nouvelle clé annoncée par une autre (signature de l'ancienne invalide).
    let segs: Vec<_> = std::fs::read_dir(d.path().join("audit-segments"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let autre = cle().publique().point_hex();
    let np = n.publique().point_hex();
    let mut touche = false;
    for s in segs {
        let t = std::fs::read_to_string(&s).unwrap();
        if t.contains(&np) && t.contains("cle_audit_remplacee") {
            std::fs::write(&s, t.replacen(&np, &autre, 1)).unwrap();
            touche = true;
        }
    }
    assert!(touche);
    assert!(j.verifier_tout(&a.publique(), &[]).is_err());
    assert!(j.verifier_tout(&n.publique(), &[]).is_err());
}

/// Un faussaire sans aucune des clés ne peut pas fabriquer un journal qui se vérifie avec la
/// nouvelle clé publique en y glissant sa propre chaîne de clés : la clé fournie par l'auditeur
/// doit avoir signé.
#[test]
fn chaine_de_cles_inventee_refusee() {
    let d = tempfile::tempdir().unwrap();
    let j = Journal::new(d.path().join("audit.jsonl"));
    let (f1, f2) = (cle(), cle());
    j.ajouter(T0, "passerelle", ev(1)).unwrap();
    j.sceller(&f1, T0 + 1).unwrap();
    j.changer_cle(&f1, &f2, T0 + 2).unwrap();
    // Le faussaire veut faire accepter son journal avec une clé publique légitime V qu'il ne
    // détient pas : V n'apparaît pas dans sa chaîne → refus.
    let v = cle().publique();
    assert!(matches!(
        defaut(j.verifier_tout(&v, &[]).unwrap_err()),
        Defaut::Cle { .. }
    ));
    // Avec ses propres clés, son journal se vérifie évidemment (rien d'anormal).
    j.verifier_tout(&f1.publique(), &[]).unwrap();
    j.verifier_tout(&f2.publique(), &[]).unwrap();
}

#[test]
fn ajout_direct_d_un_remplacement_refuse() {
    let d = tempfile::tempdir().unwrap();
    let j = Journal::new(d.path().join("audit.jsonl"));
    let a = cle();
    let e = Evenement::CleAuditRemplacee {
        precedent: 0,
        empreinte: "0".repeat(96),
        ancienne: a.publique().point_hex(),
        nouvelle: cle().publique().point_hex(),
        signature: "0".repeat(192),
    };
    assert!(j.ajouter(T0, "passerelle", e).is_err());
    assert!(ClePublique::depuis_point_hex("04").is_none());
    assert!(j.changer_cle(&a, &a, T0).is_err(), "clé identique refusée");
}
