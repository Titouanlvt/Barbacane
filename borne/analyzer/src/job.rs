//! État partagé d'une analyse : progression, question de mot de passe en
//! attente, rapport final.

use crate::scan::Entry;
use serde::Serialize;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Processing,
    Scanned,
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct PasswordRequest {
    /// Archive concernée (chemin affiché)
    pub archive: String,
    pub attempt: u32,
    pub max_attempts: u32,
}

pub enum Answer {
    Password(Zeroizing<String>),
    Abandon,
    Timeout,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Antivirus {
    pub version: String,
    pub database_version: String,
    pub database_timestamp: String,
}

pub struct State {
    pub status: Status,
    pub error: Option<String>,
    /// Fichiers de la clé analysés / total
    pub done: usize,
    pub total: usize,
    /// Fichiers analysés au total (archives comprises)
    pub scanned: usize,
    pub pending: Option<PasswordRequest>,
    answer: Option<Answer>,
    pub entries: Vec<Entry>,
    pub antivirus: Antivirus,
    pub yara: bool,
    /// Deuxième antivirus : (nom, version)
    pub second: Option<(String, String)>,
    /// Fichiers vus par le deuxième antivirus / total, pendant son passage
    pub second_avance: Option<(usize, usize)>,
    pub started: jiff::ZonedDateTime,
    pub finished: Option<jiff::ZonedDateTime>,
}

pub struct Job {
    pub id: String,
    pub uid: String,
    pub state: Mutex<State>,
    cond: Condvar,
    pub work: tempfile::TempDir,
    /// Fichiers sains déjà préparés (nombre) : la copie de travail a alors été vidée ; une
    /// nouvelle préparation (« Réessayer l'écriture ») réutilise le dossier de préparation.
    pub staged: Mutex<Option<usize>>,
}

impl Job {
    pub fn new(uid: &str, work: tempfile::TempDir) -> Self {
        Job {
            id: uuid::Uuid::new_v4().to_string(),
            uid: uid.to_string(),
            state: Mutex::new(State {
                status: Status::Processing,
                error: None,
                done: 0,
                total: 0,
                scanned: 0,
                pending: None,
                answer: None,
                entries: Vec::new(),
                antivirus: Antivirus::default(),
                yara: false,
                second: None,
                second_avance: None,
                started: jiff::ZonedDateTime::now(),
                finished: None,
            }),
            cond: Condvar::new(),
            work,
            staged: Mutex::new(None),
        }
    }

    /// Vide la copie de travail (contenu reçu, archives extraites) une fois les fichiers sains
    /// préparés : l'écriture qui suit a besoin de cette place dans l'espace de travail.
    pub fn vider_travail(&self) {
        if let Ok(entrees) = std::fs::read_dir(self.work.path()) {
            for e in entrees.flatten() {
                let p = e.path();
                let r = if p.is_dir() && !p.is_symlink() {
                    std::fs::remove_dir_all(&p)
                } else {
                    std::fs::remove_file(&p)
                };
                if let Err(err) = r {
                    log::warn!("copie de travail : {} non supprimé : {err}", p.display());
                }
            }
        }
    }

    pub fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_progress(&self, done: usize, scanned: usize) {
        let mut s = self.lock();
        if done == 0 {
            s.total = scanned;
        } else {
            s.done = done;
            s.scanned = scanned;
        }
    }

    /// Un fichier de plus analysé (contenu des archives et des images compris) : le compteur
    /// « avec le contenu des archives » avance pendant l'analyse d'une grosse ISO, au lieu de
    /// rester figé jusqu'à la fin du fichier racine.
    pub fn compter_analyse(&self) {
        self.lock().scanned += 1;
    }

    /// Bloque le fil d'analyse jusqu'à la réponse de l'utilisateur ou l'expiration du délai.
    pub fn ask_password(
        &self,
        archive: &str,
        attempt: u32,
        max_attempts: u32,
        timeout: u64,
    ) -> Answer {
        let mut s = self.lock();
        s.answer = None;
        s.pending = Some(PasswordRequest {
            archive: archive.to_string(),
            attempt,
            max_attempts,
        });
        let deadline = Instant::now() + Duration::from_secs(timeout);
        while s.answer.is_none() {
            let now = Instant::now();
            if now >= deadline {
                s.pending = None;
                return Answer::Timeout;
            }
            s = self
                .cond
                .wait_timeout(s, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        s.pending = None;
        s.answer.take().unwrap_or(Answer::Timeout)
    }

    /// Réponse du client ; `false` si aucune question n'est en attente.
    pub fn answer(&self, a: Answer) -> bool {
        let mut s = self.lock();
        if s.pending.is_none() {
            return false;
        }
        s.answer = Some(a);
        self.cond.notify_all();
        true
    }
}
