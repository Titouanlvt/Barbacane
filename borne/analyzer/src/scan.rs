//! Moteur d'analyse d'un transfert : dépaquetage du tar usbsas, analyse de
//! chaque fichier, extraction récursive des conteneurs, verdicts.

use crate::av::{Detection, Engines};
use crate::config::Limits;
use crate::extract::{Extractor, Outcome, sniff};
use crate::job::{Answer, Job};
use crate::second::{Avis, Second};
use anyhow::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Clean,
    Dirty,
}

/// Une ligne du rapport détaillé.
#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    /// Chemin affiché : chemin sur la clé, suivi du chemin dans l'archive (`a.zip/b/c.txt`)
    pub path: String,
    /// Conteneur parent (chemin affiché), absent pour un fichier de la clé
    pub container: Option<String>,
    pub size: u64,
    pub sha256: String,
    /// Type réel (type MIME détecté sur le contenu)
    pub file_type: String,
    pub verdict: Verdict,
    /// Raison lisible (en français)
    pub reason: String,
    pub engine: Option<String>,
    pub signature: Option<String>,
    /// Chemin sur la clé de sortie si le fichier est copié
    pub output: Option<String>,
    #[serde(skip)]
    pub local: PathBuf,
}

struct Node {
    entry: Entry,
    children: Vec<Node>,
    /// Limite anti-bombe dépassée : tout le conteneur racine est refusé
    limit: bool,
}

/// En dessous de cette taille extraite, le taux de compression n'est pas un signe de bombe : un
/// petit fichier très compressible (journal, fichier de zéros) dépasse vite 100 pour 1 dans les
/// paquets d'une ISO d'installation. Les bombes restent bornées par `max_total_size`.
const PLANCHER_TAUX: u64 = 64 * 1024 * 1024;

/// Fils d'analyse au plus pour les fichiers simples d'un conteneur (clamd en sert 10 à la fois ;
/// l'analyseur est limité à 3 cœurs par systemd, clamd tourne à côté).
const TRAVAILLEURS: usize = 4;

/// Budget partagé par tout le transfert.
struct Budget {
    files: u64,
    size: u64,
}

pub struct Scanner<'a> {
    pub engines: &'a Engines,
    pub extractor: &'a Extractor,
    pub limits: &'a Limits,
    pub job: &'a Job,
    pub work: PathBuf,
    /// Lecture de la clé admin : les paquets `*.bcu` / `*.bcu.minisig` sont déposés ici, sans analyse
    /// (leur signature est vérifiée par barbacane-admind).
    pub import: Option<PathBuf>,
    /// Images officielles reconnues sans extraction (sha256 → nom), voir `charger_officielles`
    pub officielles: std::collections::HashMap<String, String>,
    /// Fichiers autorisés sans analyse (sha256 → nom), même format de liste
    pub autorises: std::collections::HashMap<String, String>,
    pub second: Option<&'a Second>,
}

/// Lit une liste signée (images officielles, fichiers autorisés) ; absente ou illisible : liste vide (rien n'est reconnu).
pub fn charger_officielles(p: Option<&Path>) -> std::collections::HashMap<String, String> {
    let Some(texte) = p.and_then(|p| std::fs::read_to_string(p).ok()) else {
        return Default::default();
    };
    texte
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let (h, nom) = l.split_once(char::is_whitespace)?;
            // « sha256 taille nom » (v2.1.0) ou « sha256  nom » : la taille n'est pas un nom
            let nom = nom.trim();
            let nom = match nom.split_once(char::is_whitespace) {
                Some((t, n)) if t.bytes().all(|b| b.is_ascii_digit()) => n.trim(),
                _ => nom,
            };
            (h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| (h.to_ascii_lowercase(), nom.to_string()))
        })
        .collect()
}

const TAR_DATA_DIR: &str = "data/";
/// `engine` d'un fichier reconnu par une liste signée : aucun moteur ne l'a lu.
pub const LISTE_BLANCHE: &str = "liste blanche";
const CLEAN_REASON: &str = "aucune menace détectée";

impl Scanner<'_> {
    /// Analyse le tar usbsas et renvoie le rapport à plat (ordre du tar, puis contenu des archives).
    pub fn run(&self, tar_path: &Path) -> Result<Vec<Entry>> {
        let src = self.work.join("src");
        std::fs::create_dir_all(&src)?;
        // Dépaquetage sous des noms internes : les noms de la clé ne touchent jamais le disque.
        let mut files = Vec::new();
        let mut ar = tar::Archive::new(std::fs::File::open(tar_path)?);
        for (i, e) in ar.entries()?.enumerate() {
            let mut e = e?;
            // Fichiers creux : tar les relit en clair.
            if !matches!(
                e.header().entry_type(),
                tar::EntryType::Regular | tar::EntryType::GNUSparse | tar::EntryType::Continuous
            ) {
                if e.header().entry_type() != tar::EntryType::Directory {
                    log::warn!(
                        "entrée tar ignorée ({:?}) : {}",
                        e.header().entry_type(),
                        String::from_utf8_lossy(&e.path_bytes())
                    );
                }
                continue;
            }
            // Comme usbsas-analyzer-server : seuls les fichiers sous `data/` sont à analyser
            // (usbsas ajoute `config.json` à côté).
            let raw = String::from_utf8_lossy(&e.path_bytes())
                .trim_start_matches('/')
                .to_string();
            let Some(path) = raw.strip_prefix(TAR_DATA_DIR).map(str::to_string) else {
                continue;
            };
            let local = src.join(i.to_string());
            std::io::copy(&mut e, &mut std::fs::File::create(&local)?)?;
            files.push((path, local));
        }
        self.job.set_progress(0, files.len());
        let mut noeuds: Vec<Node> = Vec::new();
        let mut vus = 0;
        for (i, (path, local)) in files.into_iter().enumerate() {
            // Limites par fichier racine (une ISO, une archive…) et non pour toute la clé : une
            // grosse ISO d'installation ne doit pas épuiser le budget des fichiers suivants.
            let mut budget = Budget { files: 0, size: 0 };
            if let Some(dir) = &self.import
                && !path.contains('/')
                && (path.ends_with(".bcu") || path.ends_with(".bcu.minisig"))
            {
                std::fs::create_dir_all(dir)?;
                std::fs::copy(&local, dir.join(&path))?;
                let (size, sha256) = hash(&local).unwrap_or((0, String::new()));
                let entry = Entry {
                    path,
                    container: None,
                    size,
                    sha256,
                    file_type: "paquet de mise à jour".into(),
                    verdict: Verdict::Dirty,
                    reason:
                        "paquet de mise à jour : transmis au service d'administration, non copié"
                            .into(),
                    engine: None,
                    signature: None,
                    output: None,
                    local,
                };
                noeuds.push(Node {
                    entry,
                    children: Vec::new(),
                    limit: false,
                });
                vus += 1;
                continue;
            }
            let node = self.node(&local, path, None, 0, &mut budget);
            vus += compter(&node);
            noeuds.push(node);
            self.job.set_progress(i + 1, vus);
        }
        if let Some(s) = self.second {
            self.second_avis(s, &mut noeuds)?;
        }
        let mut out = Vec::with_capacity(vus);
        for mut n in noeuds {
            let path = n.entry.path.clone();
            assign_output(&mut n, path);
            flatten(n, &mut out);
        }
        Ok(out)
    }

    /// Deuxième antivirus sur tout ce que le premier a jugé sain, contenu des archives compris.
    fn second_avis(&self, second: &Second, noeuds: &mut [Node]) -> Result<()> {
        let mut sains = Vec::new();
        for n in noeuds.iter_mut() {
            a_revoir(n, &mut sains);
        }
        if sains.is_empty() {
            return Ok(());
        }
        let total = sains.len();
        self.job.lock().second_avance = Some((0, total));
        let avis = {
            let fichiers: Vec<&Path> = sains.iter().map(|(e, _)| e.local.as_path()).collect();
            second.examiner(&self.work, &fichiers, |n| {
                self.job.lock().second_avance = Some((n, total));
            })?
        };
        let nom = &second.conf.nom;
        for ((e, ouvert), avis) in sains.into_iter().zip(avis) {
            match avis {
                Avis::Sain => (),
                Avis::Menace => {
                    e.verdict = Verdict::Dirty;
                    e.reason = format!("menace détectée par {nom}");
                    e.engine = Some(nom.clone());
                }
                // Archive à mot de passe ou format qu'il ne sait pas ouvrir : Barbacane l'a ouverte, et
                // chaque fichier qu'elle contient reçoit son propre avis.
                Avis::Impossible(why) if ouvert => {
                    log::info!("{nom} ne lit pas l'archive {} ({why})", e.path);
                }
                Avis::Impossible(why) => {
                    log::error!("analyse de {} par {nom} : {why}", e.path);
                    e.verdict = Verdict::Dirty;
                    e.reason = format!("analyse impossible par {nom} ({why})");
                }
            }
        }
        for n in noeuds {
            propager(n);
        }
        Ok(())
    }

    fn node(
        &self,
        local: &Path,
        path: String,
        container: Option<String>,
        depth: u32,
        budget: &mut Budget,
    ) -> Node {
        let (size, sha256) = hash(local).unwrap_or((0, String::new()));
        let file_type = infer::get_from_path(local)
            .ok()
            .flatten()
            .map(|t| t.mime_type().to_string())
            .unwrap_or_else(|| {
                if size == 0 {
                    "vide".into()
                } else {
                    "application/octet-stream".into()
                }
            });
        let mut entry = Entry {
            path,
            container,
            size,
            sha256,
            file_type,
            verdict: Verdict::Clean,
            reason: CLEAN_REASON.into(),
            engine: None,
            signature: None,
            output: None,
            local: local.to_path_buf(),
        };
        // Conteneur de 2 Go ou plus (install.wim, ISO d'installation) : ClamAV ne peut pas le lire
        // d'un bloc ; il est ouvert et chaque fichier qu'il contient est analysé. S'il est sain
        // fichier par fichier, il est copié intact (une clé Windows reste utilisable).
        // Image officielle de la liste de l'administrateur (mise à jour signée) : reconnue par son
        // empreinte, ni ouverte ni analysée (une ISO Windows contient plus d'un million de
        // fichiers dans install.wim : impossible à extraire dans l'espace de travail).
        let reconnu = match self.officielles.get(&entry.sha256) {
            Some(nom) => Some(format!(
                "image officielle reconnue (liste de l'administrateur : {nom})"
            )),
            None => self.autorises.get(&entry.sha256).map(|nom| {
                format!("fichier autorisé, non analysé (liste de l'administrateur : {nom})")
            }),
        };
        if let Some(raison) = reconnu {
            entry.reason = raison;
            entry.engine = Some(LISTE_BLANCHE.into());
            return Node {
                entry,
                children: Vec::new(),
                limit: false,
            };
        }
        let kind = sniff(local);
        let trop_gros = kind.is_some() && size >= crate::av::CLAMAV_TAILLE_MAX;
        let analyse = if trop_gros {
            Ok(Detection::Clean)
        } else {
            self.engines.scan(local)
        };
        self.job.compter_analyse();
        match analyse {
            Ok(Detection::Clean) => (),
            Ok(Detection::Found { engine, name }) => {
                entry.verdict = Verdict::Dirty;
                entry.reason = format!("menace détectée par {engine} : {name}");
                entry.engine = Some(engine.into());
                entry.signature = Some(name);
            }
            Ok(Detection::Incomplet(raison)) => {
                entry.verdict = Verdict::Dirty;
                entry.reason = raison;
            }
            Err(err) => {
                log::error!("analyse de {} : {err:#}", entry.path);
                entry.verdict = Verdict::Dirty;
                entry.reason = format!("analyse impossible ({err})");
            }
        }
        let mut node = Node {
            entry,
            children: Vec::new(),
            limit: false,
        };
        if let Some(kind) = kind {
            self.container(&mut node, kind, depth, budget);
        }
        if trop_gros && node.entry.verdict == Verdict::Clean {
            node.entry.reason = "conteneur de plus de 2 Go : chaque fichier qu'il contient a été \
                                 analysé, aucune menace"
                .into();
        }
        node
    }

    /// Analyse les fichiers simples de `found` (indices marqués dans `simples`) sur
    /// `TRAVAILLEURS` fils au plus ; renvoie un nœud par indice traité, `None` ailleurs.
    fn analyser_en_parallele(
        &self,
        found: &[Found],
        simples: &[bool],
        parent: &str,
        depth: u32,
    ) -> Vec<Option<Node>> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let indices: Vec<usize> = (0..found.len()).filter(|&i| simples[i]).collect();
        let resultats: std::sync::Mutex<Vec<Option<Node>>> =
            std::sync::Mutex::new((0..found.len()).map(|_| None).collect());
        let suivant = AtomicUsize::new(0);
        let fils = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, TRAVAILLEURS)
            .min(indices.len().max(1));
        std::thread::scope(|s| {
            for _ in 0..fils {
                s.spawn(|| {
                    loop {
                        let k = suivant.fetch_add(1, Ordering::Relaxed);
                        let Some(&i) = indices.get(k) else { break };
                        let f = &found[i];
                        // fichier simple : pas de conteneur, le budget n'est pas utilisé
                        let mut b = Budget { files: 0, size: 0 };
                        let n = self.node(
                            &f.local,
                            format!("{parent}/{}", f.rel),
                            Some(parent.to_string()),
                            depth,
                            &mut b,
                        );
                        resultats.lock().unwrap_or_else(|e| e.into_inner())[i] = Some(n);
                    }
                });
            }
        });
        resultats.into_inner().unwrap_or_else(|e| e.into_inner())
    }

    /// Ouvre un conteneur ; en cas de refus, tout le conteneur est refusé.
    fn container(&self, node: &mut Node, kind: &str, depth: u32, budget: &mut Budget) {
        let refuse = |node: &mut Node, reason: String| {
            node.entry.verdict = Verdict::Dirty;
            node.entry.reason = reason;
            node.children.clear();
        };
        let over_limit = |node: &mut Node, reason: String| {
            refuse(node, reason);
            node.limit = true;
        };
        if depth >= self.limits.max_depth {
            return over_limit(
                node,
                format!(
                    "archives imbriquées les unes dans les autres sur plus de {} niveaux : la borne \
                     n'ouvre pas au-delà, voir l'administrateur",
                    self.limits.max_depth
                ),
            );
        }
        let local = node.entry.local.clone();
        let (outcome, mut listing) = match self.extractor.list(&local, None) {
            Ok(r) => r,
            Err(err) => return refuse(node, format!("archive illisible : {err}")),
        };
        let mut password = None;
        match outcome {
            Outcome::Failed(why) => {
                // Signatures faibles : souvent un faux positif sur un fichier ordinaire.
                if !matches!(kind, "lzma" | "Z" | "arj" | "lzh" | "cpio" | "ext") {
                    refuse(
                        node,
                        format!("archive {kind} illisible ou corrompue ({why})"),
                    );
                }
                return;
            }
            Outcome::WrongPassword | Outcome::Ok if listing.encrypted => {
                match self.ask_password(&node.entry.path, &local) {
                    Ok((pw, l)) => {
                        password = Some(pw);
                        listing = l;
                    }
                    Err(reason) => return refuse(node, reason),
                }
            }
            Outcome::Ok | Outcome::WrongPassword => (),
        }
        let l = self.limits;
        if budget.files + listing.entries > l.max_files {
            return over_limit(
                node,
                format!(
                    "trop de fichiers dans les archives (maximum {})",
                    l.max_files
                ),
            );
        }
        if listing.unpacked_size > PLANCHER_TAUX
            && listing.unpacked_size / node.entry.size.max(1) > l.max_ratio
        {
            return over_limit(
                node,
                format!(
                    "taux de compression suspect (bombe de décompression, plus de {} pour 1) : {}",
                    l.max_ratio, node.entry.path
                ),
            );
        }
        if budget.size.saturating_add(listing.unpacked_size) > l.max_total_size {
            return over_limit(
                node,
                format!(
                    "taille décompressée trop grande (maximum {})",
                    human(l.max_total_size)
                ),
            );
        }
        let out = self.work.join("x").join(uuid::Uuid::new_v4().to_string());
        if let Err(err) = std::fs::create_dir_all(&out) {
            return refuse(node, format!("erreur interne : {err}"));
        }
        let remaining = l.max_total_size - budget.size;
        let dangerous_names = listing.dangerous_names;
        match self.extractor.extract(
            &local,
            &out,
            password.as_deref().map(|s| s.as_str()),
            remaining,
        ) {
            Ok(Outcome::Ok) => (),
            Ok(Outcome::WrongPassword) => {
                return refuse(node, "archive chiffrée : mot de passe incorrect".into());
            }
            Ok(Outcome::Failed(why)) => {
                // Espace de travail plein pendant l'extraction : le dire, c'est la vraie cause.
                if crate::espace_libre(&out).is_some_and(|l| l < 256 * 1024 * 1024) {
                    return refuse(
                        node,
                        "trop volumineux pour être ouvert sur cette borne (espace de travail \
                         plein pendant l'extraction)"
                            .into(),
                    );
                }
                return refuse(node, format!("extraction impossible ({why})"));
            }
            Err(err) => return over_limit(node, format!("extraction refusée : {err}")),
        }
        // Inventaire réel (les tailles annoncées peuvent mentir).
        let mut found = Vec::new();
        if let Err(err) = walk(&out, &out, &mut found) {
            return refuse(node, format!("extraction illisible : {err}"));
        }
        let real_size: u64 = found.iter().map(|f| f.size).sum();
        if budget.files + found.len() as u64 > l.max_files {
            return over_limit(
                node,
                format!(
                    "trop de fichiers dans les archives (maximum {})",
                    l.max_files
                ),
            );
        }
        if budget.size + real_size > l.max_total_size {
            return over_limit(
                node,
                format!(
                    "taille décompressée trop grande (maximum {})",
                    human(l.max_total_size)
                ),
            );
        }
        if real_size > PLANCHER_TAUX && real_size / node.entry.size.max(1) > l.max_ratio {
            return over_limit(
                node,
                format!(
                    "taux de compression suspect (bombe de décompression, plus de {} pour 1) : {}",
                    l.max_ratio, node.entry.path
                ),
            );
        }
        let liens =
            match self
                .extractor
                .liens(&local, password.as_deref().map(|s| s.as_str()), listing)
            {
                Ok(l) => l,
                Err(err) => return refuse(node, format!("archive illisible : {err}")),
            };
        budget.files += found.len() as u64;
        budget.size += real_size;
        let parent = node.entry.path.clone();
        // Fichiers simples (ni archive ni image) : analysés en parallèle sur plusieurs cœurs ; une
        // ISO Linux en contient des dizaines de milliers, analysés un par un jusqu'au 17/11/2026.
        // Les conteneurs restent traités un par un (budget, mot de passe, mémoire de 7-Zip).
        let simples: Vec<bool> = found
            .iter()
            .map(|f| f.problem.is_none() && sniff(&f.local).is_none())
            .collect();
        let mut prets = self.analyser_en_parallele(&found, &simples, &parent, depth + 1);
        for (i, f) in found.into_iter().enumerate() {
            if let Some(child) = prets[i].take() {
                node.children.push(child);
                continue;
            }
            let path = format!("{parent}/{}", f.rel);
            let child = match f.problem {
                Some(why) => Node {
                    entry: Entry {
                        path,
                        container: Some(parent.clone()),
                        size: f.size,
                        sha256: String::new(),
                        file_type: "spécial".into(),
                        verdict: Verdict::Dirty,
                        reason: why.into(),
                        engine: None,
                        signature: None,
                        output: None,
                        local: f.local,
                    },
                    children: Vec::new(),
                    limit: false,
                },
                None => self.node(&f.local, path, Some(parent.clone()), depth + 1, budget),
            };
            node.children.push(child);
        }
        node.children
            .extend(self.liens_refuses(liens, &parent, depth + 1, budget));
        if let Some(c) = node.children.iter().find(|c| c.limit) {
            let reason = c.entry.reason.clone();
            return over_limit(node, reason);
        }
        if dangerous_names && node.entry.verdict == Verdict::Clean {
            node.entry.verdict = Verdict::Dirty;
            node.entry.reason =
                "archive contenant des chemins dangereux (les fichiers sains sont extraits)".into();
        }
        refuser_selon_contenu(node);
    }

    /// Analyse le contenu brut des liens symboliques ; ne rend que les refusés : un lien sain n'a pas
    /// de ligne au rapport.
    fn liens_refuses(
        &self,
        liens: Vec<(String, Vec<u8>)>,
        parent: &str,
        depth: u32,
        budget: &mut Budget,
    ) -> Vec<Node> {
        let mut refuses = Vec::new();
        for (rel, contenu) in liens {
            let local = self.work.join("x").join(uuid::Uuid::new_v4().to_string());
            let ecrit = std::fs::write(&local, &contenu);
            let mut n = self.node(
                &local,
                format!("{parent}/{rel}"),
                Some(parent.to_string()),
                depth,
                budget,
            );
            let _ = std::fs::remove_file(&local);
            // Un chemin ne contient ni octet nul ni saut de ligne : ce sont des données.
            if n.entry.verdict == Verdict::Clean
                && (ecrit.is_err() || contenu.iter().any(u8::is_ascii_control))
            {
                n.entry.verdict = Verdict::Dirty;
                n.entry.reason = "lien symbolique contenant des données : non copié".into();
            }
            if n.entry.verdict == Verdict::Dirty {
                refuses.push(n);
            }
        }
        refuses
    }

    fn ask_password(
        &self,
        path: &str,
        local: &Path,
    ) -> std::result::Result<(zeroize::Zeroizing<String>, crate::extract::Listing), String> {
        for attempt in 1..=self.limits.password_attempts {
            match self.job.ask_password(
                path,
                attempt,
                self.limits.password_attempts,
                self.limits.password_timeout,
            ) {
                Answer::Password(pw) => match self.extractor.list(local, Some(&pw)) {
                    Ok((Outcome::Ok, l)) => return Ok((pw, l)),
                    Ok((Outcome::WrongPassword, _)) => continue,
                    Ok((Outcome::Failed(why), _)) => {
                        return Err(format!("archive chiffrée illisible ({why})"));
                    }
                    Err(err) => return Err(format!("archive chiffrée illisible : {err}")),
                },
                Answer::Abandon => {
                    return Err("archive chiffrée : saisie du mot de passe abandonnée".into());
                }
                Answer::Timeout => return Err("archive chiffrée : aucun mot de passe saisi".into()),
            }
        }
        Err("archive chiffrée : mot de passe incorrect".into())
    }
}

/// Une archive dont un fichier est refusé n'est pas copiée telle quelle.
fn refuser_selon_contenu(node: &mut Node) {
    if node
        .children
        .iter()
        .any(|c| c.entry.verdict == Verdict::Dirty)
    {
        node.entry.verdict = Verdict::Dirty;
        if node.entry.engine.is_none() {
            node.entry.reason =
                "archive contenant des fichiers refusés (les fichiers sains sont extraits)".into();
        }
    }
}

/// Même règle sur tout l'arbre, des fichiers vers la racine.
fn propager(node: &mut Node) {
    for c in &mut node.children {
        propager(c);
    }
    refuser_selon_contenu(node);
}

/// Fichiers jugés sains par un moteur (pas par une liste signée), avec « archive ouverte ou non ».
fn a_revoir<'n>(node: &'n mut Node, v: &mut Vec<(&'n mut Entry, bool)>) {
    let ouvert = !node.children.is_empty();
    if node.entry.verdict == Verdict::Clean && node.entry.engine.as_deref() != Some(LISTE_BLANCHE) {
        v.push((&mut node.entry, ouvert));
    }
    for c in &mut node.children {
        a_revoir(c, v);
    }
}

fn compter(node: &Node) -> usize {
    1 + node.children.iter().map(compter).sum::<usize>()
}

/// Décide où chaque fichier est écrit : un nœud sain est copié tel quel ;
/// le contenu sain d'une archive refusée va dans `<archive>.extrait/`.
fn assign_output(node: &mut Node, out: String) {
    if node.entry.verdict == Verdict::Clean {
        node.entry.output = Some(out);
        return;
    }
    let prefix = format!("{}/", node.entry.path);
    for c in &mut node.children {
        let rel = c
            .entry
            .path
            .strip_prefix(&prefix)
            .unwrap_or(&c.entry.path)
            .to_string();
        assign_output(c, format!("{out}.extrait/{rel}"));
    }
}

fn flatten(node: Node, out: &mut Vec<Entry>) {
    out.push(node.entry);
    for c in node.children {
        flatten(c, out);
    }
}

struct Found {
    rel: String,
    local: PathBuf,
    size: u64,
    problem: Option<&'static str>,
}

/// Parcourt une extraction sans jamais suivre de lien.
fn walk(root: &Path, dir: &Path, out: &mut Vec<Found>) -> std::io::Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<std::io::Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        let md = std::fs::symlink_metadata(&p)?;
        let rel_raw = p.strip_prefix(root).unwrap_or(&p);
        let rel = rel_raw.to_string_lossy().into_owned();
        if md.is_dir() {
            walk(root, &p, out)?;
            continue;
        }
        let problem = if md.file_type().is_symlink() {
            // Lien symbolique d'une archive (paquets Debian, initrd, micrologiciels) : jamais suivi
            // ni copié séparément ; l'archive conservée le garde tel quel, comme l'original. Ceux d'un
            // zip ou d'un 7z, qui peuvent porter des données, sont analysés par `liens_refuses`.
            log::debug!(
                "lien ignoré : {rel} → {}",
                std::fs::read_link(&p).unwrap_or_default().display()
            );
            continue;
        } else if !md.is_file() {
            Some("fichier spécial : non copié")
        } else if rel_raw.to_str().is_none() {
            Some("nom de fichier invalide (encodage) : non copié")
        } else if rel_raw.iter().any(|c| c.len() > 255) || rel.len() > 1024 {
            Some("nom de fichier trop long : non copié")
        } else if rel.chars().any(|c| c.is_control()) {
            Some("nom de fichier contenant des caractères de contrôle : non copié")
        } else {
            None
        };
        out.push(Found {
            rel,
            local: p,
            size: md.len(),
            problem,
        });
    }
    Ok(())
}

fn hash(p: &Path) -> std::io::Result<(u64, String)> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        h.update(&buf[..n]);
    }
    Ok((size, hex::encode(h.finalize())))
}

pub fn human(n: u64) -> String {
    const U: [&str; 5] = ["o", "Ko", "Mo", "Go", "To"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} o")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn liste_officielle_avec_ou_sans_taille() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("l");
        let h = "6F1E0C6B714F041EB55F852D2C8622EA57E4A20E67D086A1ECB6109D8E47DA4D";
        std::fs::write(
            &f,
            format!(
                "# c\n{h} 8945637376 Win11 26H2.iso\n{}  debian.iso\n",
                "ab".repeat(32)
            ),
        )
        .unwrap();
        let l = charger_officielles(Some(&f));
        assert_eq!(l[&h.to_ascii_lowercase()], "Win11 26H2.iso");
        assert_eq!(l[&"ab".repeat(32)], "debian.iso");
        assert!(charger_officielles(None).is_empty());
    }
}
