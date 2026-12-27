//! Écrans et logique de l'interface Barbacane.
//!
//! Parcours : clé inconnue branchée → Copier / Blanchir → analyse (mots de
//! passe d'archives au clavier virtuel) → résumé → écriture → fin.

use crate::admin_ui::{self, AdminMsg, AdminUi};
use crate::anim;
use crate::barre;
use crate::config::Config;
use crate::dessin;
use crate::keyboard::{Input, Key};
use crate::mesure::{self, Mesure};
use crate::sequences;
use crate::style;
use crate::utilisateur::{self, Etape};
use crate::worker::{self, Cmd, Ev};
use barbacane_parcours::est_optique;
use barbacane_parcours::proto::common::FsType;
use barbacane_parcours::{
    Analysis, Analyzer, Devices, Event, PasswordRequest,
    proto::common::{Status, UsbDevice},
};
use barbacane_protocole::utilisateurs as protocole_u;
use iced::widget::{Column, Space, button, column, container, row, scrollable, text};
use iced::{Alignment, Element, Length, Subscription, Task};
use std::sync::Arc;
use std::sync::mpsc::Sender;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Copier,
    Blanchir,
    /// Graver les fichiers sains sur un disque optique réinscriptible
    Graver,
}

#[derive(Debug)]
pub enum Screen {
    Connexion,
    Accueil,
    Choix,
    Analyse,
    MotDePasse(PasswordRequest),
    Resume,
    Sortie,
    ConfirmBlanchir,
    Ecriture,
    Fin(u64),
    Erreur {
        message: String,
        retry: bool,
    },
    Admin,
    /// Borne en ligne, site en mode Identification ou Authentification : saisie de
    /// l'identifiant (et du PIN). Jamais atteint sans politique (borne hors ligne v1).
    Utilisateur(Etape),
}

#[derive(Debug, Clone)]
pub enum Msg {
    Worker(Ev),
    Choisir(Mode),
    /// Choix fait sur l'écran de résultat (copier, graver, blanchir)
    Action(Mode),
    /// Blanchir une clé Ventoy en la gardant démarrable
    ActionDemarrable,
    Key(Key),
    Valider,
    Ignorer,
    Repondu(Result<(), String>),
    VersSortie,
    Ecrire,
    Blanchir,
    Reessayer,
    Terminer,
    Etat(Result<serde_json::Value, String>),
    Tick,
    Admin(AdminMsg),
    /// Interrogation périodique du lecteur optique
    OptiqueTick,
    /// Ports désignés : une clé est-elle branchée ailleurs ?
    PortsTick,
    HorsPort(bool),
    Optique(Result<crate::optique::Etat, String>),
    Ejecter,
    Fait(Result<serde_json::Value, String>),
    /// Image suivante d'une animation (30 images/s au plus)
    Anim,
    /// Écran de veille : un appui ou un toucher réveille la borne
    Reveil,
    /// Bouton « Maintenir pour effacer » enfoncé (true) ou relâché (false)
    Maintien(bool),
    /// Format de la clé de sortie choisi sur l'écran « Clé de sortie »
    Format(FsType),
    /// Borne en ligne : rapport minimal de passage déposé par admind pour l'agent
    Passage(Result<serde_json::Value, String>),
    /// Écran d'identification : valider l'étape, abandonner, réponse du serveur
    UValider,
    UAnnuler,
    UReponse(Result<serde_json::Value, String>),
    /// Lecteur de badge : à interroger, réponse
    BadgeTick,
    BadgeLu(Result<serde_json::Value, String>),
    /// Résultat du renouvellement de l'espace de travail en fin de session (S-08)
    SessionRenouvelee(Result<(), String>),
}

pub struct App {
    pub cfg: Config,
    pub screen: Screen,
    pub cmd: Option<Sender<Cmd>>,
    pub devices: Devices,
    /// Clés de sortie candidates interrogées (`None` : réponse attendue), oubliées au retrait
    sorties: Vec<(UsbDevice, Option<bool>)>,
    /// Une opération manque au rapport depuis le démarrage : affiché jusqu'au redémarrage
    non_inscrite: bool,
    src: Option<UsbDevice>,
    dst: Option<UsbDevice>,
    mode: Mode,
    progress: Option<(Status, u64, u64)>,
    /// Vitesse et temps restant de l'étape en cours
    mesure: Mesure,
    analysis_progress: (u64, u64, u64),
    analysis_second: Option<barbacane_parcours::Second>,
    input: Input,
    analysis: Option<Arc<Analysis>>,
    pub analyzer: Analyzer,
    /// État renvoyé par barbacane-admind (clés enrôlées, âge des signatures…)
    pub etat: Option<serde_json::Value>,
    dst_refused: Option<String>,
    pub admin: AdminUi,
    /// Dernier état connu du lecteur optique (None : pas de lecteur ou service absent)
    optique: Option<crate::optique::Etat>,
    /// Avancement de l'opération en cours sur le disque
    optique_avance: Option<crate::optique::Avancement>,
    /// Disque → disque : le disque analysé a bien été retiré (échange effectué)
    echange_fait: bool,
    /// Disque écarté (« Abandonner », fin d'opération) : ignoré jusqu'à son retrait, pour ne pas
    /// le reprendre en boucle et laisser choisir une clé quand un disque reste dans le lecteur
    disque_ecarte: bool,
    /// Réponses « pas de disque » consécutives (deux avant de conclure au retrait : évite un
    /// clignotement si une interrogation du lecteur échoue)
    absent_n: u8,
    /// Dernière erreur du service optique journalisée (un message par changement)
    optique_err: Option<String>,
    /// Entrée dans l'écran courant (départ des animations de la charte)
    depuis: std::time::Instant,
    /// Accueil atteint depuis l'écran « Terminé » : animation de retrait des clés
    retour_fin: bool,
    /// Une analyse a eu lieu depuis le dernier retour à l'accueil : l'espace de travail chiffré
    /// sera recréé (clé neuve) au retour à l'accueil.
    session_sale: bool,
    /// Espace de travail de la session précédente NON recréé (S-08, v2.5.0) : aucune nouvelle
    /// analyse tant que le renouvellement n'a pas réussi (nouvel essai à chaque minute).
    travail_ko: bool,
    /// Une clé est branchée sur un port qui n'est ni celui d'entrée, ni celui de sortie
    hors_port: bool,
    /// Première réponse sans antivirus ; `None` : il répond
    antivirus_muet: Option<std::time::Instant>,
    /// Renouvellement de la session demandé, réponse attendue
    renouvellement: bool,
    /// Blanchiment « en gardant démarrable » choisi (clé Ventoy reconstruite)
    demarrable: bool,
    /// « Maintenir pour effacer » : début de l'appui
    maintien: Option<std::time::Instant>,
    /// Barre de progression : dernière valeur affichée (jamais en recul) et son heure
    barre_val: f32,
    barre_maj: std::time::Instant,
    /// Utilisateur reconnu pour ce passage (oublié au retour à l'accueil)
    utilisateur_ok: bool,
    /// Identifiant normalisé en cours de saisie
    identifiant: String,
    /// PIN saisi (gardé en mémoire seulement pour un changement de PIN ; effacé ensuite)
    pin_saisi: Option<zeroize::Zeroizing<String>>,
    nouveau_pin: Option<zeroize::Zeroizing<String>>,
    /// Message de l'écran d'identification
    msg_u: Option<String>,
    /// Vérification en cours (serveur, ou admind sur une borne autonome)
    attente_u: bool,
    /// Lecteur de badge détecté
    lecteur_badge: bool,
    /// Dernière pose de badge traitée : un badge resté sur le lecteur ne sert qu'une fois
    pose_badge: u64,
    /// Clé ignorée jusqu'à son retrait : refusée par la politique du site, ou passage
    /// terminé (« Arrêter ici », « Nouveau transfert », « Annuler ») alors qu'elle est branchée
    cle_ecartee: Option<UsbDevice>,
    /// Format de la clé de sortie (exFAT par défaut, choisi sur l'écran de destination)
    format: FsType,
    /// Estimation de durée de l'analyse, affichée avant la copie vers l'analyseur
    estimation: Option<String>,
    /// Format refusé pour le contenu (FAT32 et fichier de plus de 4 Go) : gardé jusqu'au choix
    /// d'un autre format (la liste des clés, relue chaque seconde, efface `dst_refused`)
    format_refus: Option<String>,
}

/// Clé à écarter au retour à l'accueil : la clé source USB du passage terminé si elle est
/// encore branchée (sinon l'accueil la redétecte aussitôt et l'écran repart sur « Clé
/// détectée », défaut du labo 21/11). Un disque optique a son propre suivi.
fn cle_a_ecarter(src: Option<&UsbDevice>, devices: &Devices) -> Option<UsbDevice> {
    let s = src.filter(|s| !est_optique(s))?;
    devices
        .sources()
        .any(|(_, u)| App::same(u, s))
        .then(|| s.clone())
}

/// Clé de sortie à l'écran « Insérez la clé de sortie ».
#[derive(Debug, PartialEq)]
enum Sortie {
    Aucune,
    /// À interroger avant de la proposer : un lecteur de CD peut s'annoncer comme une clé
    AVerifier(UsbDevice),
    EnCours,
    /// Seulement des supports où la borne ne peut pas écrire
    Refusee,
    Prete(UsbDevice),
}

fn choisir_sortie(
    devices: &Devices,
    src: Option<&UsbDevice>,
    sorties: &[(UsbDevice, Option<bool>)],
) -> Sortie {
    let candidats: Vec<_> = devices
        .destinations()
        .map(|(_, u)| u)
        .filter(|u| src.is_none_or(|s| !App::same(u, s)))
        .map(|u| (u, sorties.iter().find(|(d, _)| d == u).map(|(_, r)| *r)))
        .collect();
    let premier = |r| candidats.iter().find(|(_, x)| *x == r).map(|(u, _)| *u);
    if let Some(u) = premier(Some(Some(true))) {
        Sortie::Prete(u.clone())
    } else if premier(Some(None)).is_some() {
        Sortie::EnCours
    } else if let Some(u) = premier(None) {
        Sortie::AVerifier(u.clone())
    } else if candidats.is_empty() {
        Sortie::Aucune
    } else {
        Sortie::Refusee
    }
}

/// Source USB que la borne ne sait que lire : lecteur optique externe (jamais une destination pour
/// usbsas, ou reconnu à ses secteurs lors de l'analyse) ou port réservé à la lecture.
fn source_lecture_seule(src: Option<&UsbDevice>, a: Option<&Analysis>) -> bool {
    src.is_some_and(|s| !est_optique(s) && !s.is_dst) || a.is_some_and(|a| a.lecture_seule)
}

pub fn run(cfg: Config) -> iced::Result {
    iced::application(move || App::new(cfg.clone()), App::update, App::view)
        .title(|a: &App| a.cfg.title.clone())
        // Polices de la charte, embarquées : rien ne vient du réseau ni du système.
        .font(include_bytes!("../ressources/polices/AtkinsonHyperlegible-Regular.ttf").as_slice())
        .font(include_bytes!("../ressources/polices/AtkinsonHyperlegible-Bold.ttf").as_slice())
        .font(include_bytes!("../ressources/polices/BarlowCondensed-SemiBold.ttf").as_slice())
        .font(include_bytes!("../ressources/polices/BarlowCondensed-Bold.ttf").as_slice())
        .font(include_bytes!("../ressources/polices/JetBrainsMono.ttf").as_slice())
        .default_font(style::CORPS)
        .theme(|_: &App| style::theme_iced())
        .subscription(App::subscription)
        .run()
}

/// Libellé d'une étape usbsas.
fn etape(s: Status) -> &'static str {
    match s {
        Status::ReadSrc => "Lecture de la clé",
        Status::UploadAv => "Envoi des fichiers à l'analyseur",
        Status::Analyze => "Analyse des fichiers",
        Status::MkFs => "Préparation de la clé de sortie",
        Status::MkArchive | Status::ExecCmd => "Fin de la lecture",
        Status::WriteDst => "Écriture sur la clé",
        Status::Wipe => "Effacement complet de la clé",
        Status::AllDone => "Terminé",
        _ => "Traitement en cours",
    }
}

impl App {
    fn new(cfg: Config) -> (Self, Task<Msg>) {
        let analyzer = Analyzer::new(&cfg.analyzer_url);
        let admin = AdminUi::new(cfg.admin_socket.clone());
        let app = App {
            cfg,
            screen: Screen::Connexion,
            cmd: None,
            devices: Devices::default(),
            sorties: Vec::new(),
            non_inscrite: false,
            src: None,
            dst: None,
            mode: Mode::Copier,
            progress: None,
            mesure: Mesure::default(),
            analysis_progress: (0, 0, 0),
            analysis_second: None,
            input: Input::text(128),
            analysis: None,
            analyzer,
            etat: None,
            dst_refused: None,
            admin,
            optique: None,
            optique_avance: None,
            echange_fait: false,
            disque_ecarte: false,
            absent_n: 0,
            optique_err: None,
            depuis: std::time::Instant::now(),
            retour_fin: false,
            // Démarrage (ou redémarrage de l'interface après un arrêt brutal pendant une
            // session) : l'espace de travail est recréé au premier passage par l'accueil.
            session_sale: true,
            travail_ko: false,
            hors_port: false,
            antivirus_muet: None,
            renouvellement: false,
            demarrable: false,
            maintien: None,
            barre_val: 0.0,
            barre_maj: std::time::Instant::now(),
            utilisateur_ok: false,
            identifiant: String::new(),
            pin_saisi: None,
            nouveau_pin: None,
            msg_u: None,
            attente_u: false,
            lecteur_badge: false,
            pose_badge: 0,
            cle_ecartee: None,
            format: FsType::Exfat,
            estimation: None,
            format_refus: None,
        };
        let t = app.refresh_etat();
        (app, t)
    }

    /// Fin de session : l'espace de travail chiffré est recréé avec une clé neuve (l'ancienne
    /// est oubliée : rien de la session ne reste lisible). Échec → borne hors service.
    /// L'antivirus se recharge entre deux passages (réglage d'administration) : aucune clé acceptée.
    fn antivirus_en_attente(&self) -> bool {
        self.renouvellement
            && self
                .etat
                .as_ref()
                .is_some_and(|e| e["antivirus_neuf"].as_bool() == Some(true))
    }

    /// Aucun support accepté : antivirus en attente, ou réglages de la borne pas encore lus (elle
    /// peut être réservée à l'entrée).
    fn en_preparation(&self) -> bool {
        self.etat.is_none() || self.travail_ko || self.antivirus_en_attente()
    }

    /// Panne qui empêche tout transfert, annoncée dès l'accueil.
    fn hors_service(&self) -> Option<&'static str> {
        if self.travail_ko {
            Some(
                "La borne n'a pas pu se remettre à neuf après le passage précédent. Aucune analyse n'est possible : redémarrez la borne ou prévenez votre administrateur.",
            )
        } else if self.usage("ports_perdus") {
            Some(
                "Les ports USB désignés par l'administrateur sont introuvables. Aucun transfert n'est possible : prévenez votre administrateur.",
            )
        } else {
            None
        }
    }

    fn usage(&self, k: &str) -> bool {
        self.etat.as_ref().is_some_and(|e| e["usage"][k] == true)
    }

    /// Clé branchée ailleurs que sur les ports désignés : usbsas ne la voit pas, l'écran le dit.
    fn surveille_ports(&self) -> bool {
        matches!(self.screen, Screen::Accueil | Screen::Sortie)
            && (self.usage("port_entree") || self.usage("port_sortie"))
            && !self.usage("ports_perdus")
    }

    fn renouveler_travail(&mut self) -> Task<Msg> {
        self.renouvellement = true;
        let sock = self.cfg.admin_socket.clone();
        Task::perform(
            async move {
                let op = serde_json::json!({"op": "nouvelle_session"});
                crate::admin::call(sock, op).await.map(|_| ())
            },
            Msg::SessionRenouvelee,
        )
    }

    pub fn refresh_etat(&self) -> Task<Msg> {
        let sock = self.cfg.admin_socket.clone();
        Task::perform(
            crate::admin::call(sock, serde_json::json!({"op": "status"})),
            Msg::Etat,
        )
    }

    fn subscription(&self) -> Subscription<Msg> {
        let w = Subscription::run_with(
            (
                self.cfg.usbsas_socket.clone(),
                self.cfg.stage_dir.clone(),
                self.cfg.export_dir.clone(),
                self.cfg.analyzer_url.clone(),
                self.cfg.optique_socket.clone(),
                self.cfg.optique_entree.clone(),
                self.cfg.admin_socket.clone(),
            ),
            |(sock, stage, export, url, optique_socket, optique_entree, admin_socket)| {
                let admin_socket = admin_socket.clone();
                let (sock, stage, export, url) =
                    (sock.clone(), stage.clone(), export.clone(), url.clone());
                let (optique_socket, optique_entree) =
                    (optique_socket.clone(), optique_entree.clone());
                iced::stream::channel(
                    100,
                    move |mut out: iced::futures::channel::mpsc::Sender<Ev>| async move {
                        use iced::futures::{SinkExt, StreamExt};
                        let (tx, mut rx) = iced::futures::channel::mpsc::unbounded();
                        worker::spawn(
                            sock,
                            worker::Dirs {
                                stage,
                                export,
                                optique_socket,
                                optique_entree,
                                admin_socket,
                            },
                            Analyzer::new(&url),
                            tx,
                        );
                        while let Some(ev) = rx.next().await {
                            if out.send(ev).await.is_err() {
                                break;
                            }
                        }
                    },
                )
            },
        )
        .map(Msg::Worker);
        let tick = iced::time::every(std::time::Duration::from_secs(60)).map(|_| Msg::Tick);
        let mut subs = vec![w, tick];
        if let Some(d) = self.anime() {
            subs.push(iced::time::every(d).map(|_| Msg::Anim));
        }
        if self.en_veille() {
            subs.push(iced::event::listen_with(|e, _, _| match e {
                iced::Event::Mouse(iced::mouse::Event::ButtonPressed(_))
                | iced::Event::Touch(iced::touch::Event::FingerPressed { .. }) => Some(Msg::Reveil),
                _ => None,
            }));
        }
        if !self.cfg.optique_socket.is_empty() {
            subs.push(
                iced::time::every(std::time::Duration::from_secs(2)).map(|_| Msg::OptiqueTick),
            );
        }
        if self.surveille_ports() {
            subs.push(iced::time::every(std::time::Duration::from_secs(2)).map(|_| Msg::PortsTick));
        }
        if self.attend_badge() {
            subs.push(iced::time::every(std::time::Duration::from_secs(1)).map(|_| Msg::BadgeTick));
        }
        Subscription::batch(subs)
    }

    /// Écran de l'identifiant, sur une borne qui lit les badges.
    fn attend_badge(&self) -> bool {
        matches!(self.screen, Screen::Utilisateur(Etape::Identifiant))
            && !self.attente_u
            && utilisateur::badge(self.etat.as_ref())
    }

    /// Le badge remplit l'identifiant, rien de plus : le PIN reste demandé.
    fn badge_lu(&mut self, v: &serde_json::Value) {
        self.lecteur_badge = v["lecteur"] == true;
        let pose = v["pose"].as_u64().unwrap_or(0);
        if !self.attend_badge() || pose == self.pose_badge {
            return;
        }
        if let Some(id) = v["identifiant"].as_str() {
            self.pose_badge = pose;
            self.identifiant = id.into();
            self.aller_u(Etape::Pin, None);
        } else if v["inconnu"] == true {
            self.pose_badge = pose;
            self.msg_u = Some(
                "Badge inconnu ou mal lu : saisissez votre identifiant ou prévenez votre administrateur."
                    .into(),
            );
        }
    }

    fn send(&self, c: Cmd) {
        if let Some(tx) = &self.cmd {
            let _ = tx.send(c);
        }
    }

    /// Mode « clés enrôlées » : liste blanche des clés de sortie (None : toute clé acceptée).
    fn enrolled(&self) -> Option<Vec<serde_json::Value>> {
        let e = self.etat.as_ref()?;
        if e["enrolled_mode"].as_bool() != Some(true) {
            return None;
        }
        let cles = e["enrolled"].as_array().into_iter().flatten();
        // Une clé d'entrée n'est jamais une clé de sortie.
        Some(cles.filter(|k| k["sens"] != "entree").cloned().collect())
    }

    fn is_enrolled(&self, d: &UsbDevice) -> bool {
        // Borne en ligne : la politique du site s'ajoute (sortie vers une clé enrôlée
        // seulement) ; sans politique (v1) elle accepte tout.
        if !utilisateur::sortie_autorisee(self.etat.as_ref(), d) {
            return false;
        }
        match self.enrolled() {
            None => true,
            Some(list) => list.iter().any(|k| utilisateur::meme_cle(k, d)),
        }
    }

    fn same(a: &UsbDevice, b: &UsbDevice) -> bool {
        a.busnum == b.busnum && a.devnum == b.devnum
    }

    fn on_devices(&mut self, d: Devices) {
        self.devices = d;
        self.sorties
            .retain(|(s, _)| self.devices.usb.iter().any(|(_, u)| u == s));
        // Clé refusée par la politique : oubliée dès qu'elle est retirée.
        if let Some(c) = &self.cle_ecartee
            && !self.devices.sources().any(|(_, u)| Self::same(u, c))
        {
            self.cle_ecartee = None;
        }
        let ecartee = self.cle_ecartee.clone();
        let first_src = self
            .devices
            .sources()
            .map(|(_, u)| u.clone())
            .find(|u| ecartee.as_ref().is_none_or(|c| !Self::same(u, c)));
        match &self.screen {
            Screen::Connexion => self.screen = Screen::Accueil,
            Screen::Accueil => {
                if let Some(s) = first_src.filter(|_| !self.en_preparation()) {
                    self.src = Some(s);
                    self.entrer_source();
                }
            }
            Screen::Choix | Screen::Resume | Screen::Utilisateur(_) => {
                // Disque optique : sa présence est suivie par on_optique (pas une clé USB).
                let still = self.src.as_ref().is_some_and(|s| {
                    est_optique(s) || self.devices.sources().any(|(_, u)| Self::same(u, s))
                });
                if !still {
                    self.reset();
                }
            }
            Screen::Sortie if self.mode == Mode::Graver => (),
            Screen::Sortie => {
                self.dst_refused = None;
                self.dst = None;
                match choisir_sortie(&self.devices, self.src.as_ref(), &self.sorties) {
                    Sortie::Prete(c) if self.is_enrolled(&c) => self.dst = Some(c),
                    Sortie::Prete(c) => {
                        self.dst_refused = Some(format!(
                            "Cette clé ({}) n'est pas enrôlée : elle ne peut pas servir de clé de sortie.",
                            barbacane_parcours::describe(&c)
                        ));
                    }
                    Sortie::AVerifier(c) => {
                        self.sorties.push((c.clone(), None));
                        self.send(Cmd::Verifier(c));
                    }
                    Sortie::Refusee => {
                        self.dst_refused = Some(
                            "La borne ne peut pas écrire sur le support branché (lecteur de CD ou DVD, \
                             ou clé illisible) : branchez une clé USB de sortie."
                                .into(),
                        );
                    }
                    Sortie::EnCours | Sortie::Aucune => (),
                }
            }
            Screen::Fin(_) if self.devices.usb.is_empty() => {
                self.reset();
            }
            _ => (),
        }
    }

    /// Nouvel état du lecteur optique.
    fn on_optique(&mut self, e: Option<crate::optique::Etat>) {
        let Some(e) = e else {
            self.optique = None;
            return;
        };
        let occupe = e
            .travail
            .as_ref()
            .is_some_and(|t| t["fini"].as_bool() != Some(true));
        self.absent_n = if e.present {
            0
        } else {
            self.absent_n.saturating_add(1)
        };
        let retire = self.absent_n >= 2;
        if retire {
            self.disque_ecarte = false;
        }
        match &self.screen {
            // Un disque de données inséré est une source inconnue, comme une clé.
            Screen::Accueil
                if e.present
                    && e.donnees
                    && !occupe
                    && !self.disque_ecarte
                    && !self.en_preparation() =>
            {
                self.src = Some(barbacane_parcours::optique(&e.libelle));
                self.entrer_source();
            }
            // Disque retiré avant le choix : retour à l'accueil
            Screen::Choix | Screen::Utilisateur(_)
                if self.src.as_ref().is_some_and(est_optique) && retire =>
            {
                self.optique = Some(e);
                self.reset();
                return;
            }
            _ => (),
        }
        if self.screen_sortie_graver() {
            if self.src.as_ref().is_some_and(est_optique) && retire {
                self.echange_fait = true;
            }
            self.optique = Some(e);
            self.choisir_disque();
        } else {
            self.optique = Some(e);
        }
    }

    fn screen_sortie_graver(&self) -> bool {
        matches!(self.screen, Screen::Sortie) && self.mode == Mode::Graver
    }

    /// Destination « disque » : retenue seulement si elle est utilisable.
    fn choisir_disque(&mut self) {
        if !self.screen_sortie_graver() {
            return;
        }
        self.dst = None;
        self.dst_refused = None;
        if utilisateur::sortie_restreinte(self.etat.as_ref()) {
            self.dst_refused = Some(
                "La politique du site n'autorise la sortie que vers une clé enrôlée : \
                 la gravure sur disque n'est pas autorisée."
                    .into(),
            );
            return;
        }
        if self.enrolled().is_some() {
            self.dst_refused = Some(
                "Le mode « clés enrôlées » est actif : seules les clés enrôlées sont acceptées en sortie, \
                 la gravure sur disque n'est pas autorisée."
                    .into(),
            );
            return;
        }
        let Some(e) = &self.optique else { return };
        let attente = self.src.as_ref().is_some_and(est_optique) && !self.echange_fait;
        if attente || !e.present {
            return;
        }
        if !e.reinscriptible {
            self.dst_refused = Some(format!(
                "Ce disque ({}) n'est pas réinscriptible : utilisez un CD-RW, DVD-RW, DVD+RW ou BD-RE.",
                e.libelle
            ));
            return;
        }
        self.dst = Some(barbacane_parcours::optique(&e.libelle));
    }

    /// Borne en ligne seulement : demande à admind le rapport minimal de l'analyse `id` (il
    /// relit lui-même le rapport de l'analyseur ; seuls l'identifiant et le support source lui
    /// sont donnés). Hors ligne (aucun champ « serveur » dans l'état) : rien, comme la v1.
    fn rapport_passage(&self, id: &str) -> Task<Msg> {
        let en_ligne = self.etat.as_ref().is_some_and(|e| e["serveur"].is_object());
        let Some(src) = self.src.as_ref().filter(|_| en_ligne) else {
            return Task::none();
        };
        let req = serde_json::json!({
            "op": "serveur_passage",
            "id": id,
            "vendorid": src.vendorid,
            "productid": src.productid,
            "serial": src.serial,
        });
        Task::perform(
            crate::admin::call(self.cfg.admin_socket.clone(), req),
            Msg::Passage,
        )
    }

    /// Ordre simple au service optique (éjection…), sans bloquer l'interface.
    fn optique_op(&self, op: &'static str) -> Task<Msg> {
        let sock = self.cfg.optique_socket.clone();
        Task::perform(
            smol::unblock(move || crate::optique::requete(&sock, op)),
            Msg::Fait,
        )
    }

    /// Source détectée à l'accueil. Borne hors ligne (v1) : directement l'écran de choix.
    /// Clé refusée selon la politique du site (borne en ligne), ou identification demandée.
    fn entrer_source(&mut self) {
        let Some(src) = self.src.clone() else { return };
        let refus = if !utilisateur::entree_autorisee(self.etat.as_ref(), &src) {
            Some("Ce support n'est pas autorisé sur cette borne par la politique du site (clé non enrôlée). Retirez-le ; si besoin, prévenez votre administrateur.".into())
        } else if utilisateur::aucun_utilisateur(self.etat.as_ref()) {
            Some("Cette borne demande un identifiant et un PIN, mais aucun utilisateur n'est encore créé. Prévenez votre administrateur (Administration, Utilisateurs).".into())
        } else {
            utilisateur::refus_entree_seule(self.etat.as_ref(), &src)
        };
        if let Some(message) = refus {
            log::warn!("support refusé en entrée (fabricant {:04x})", src.vendorid);
            if est_optique(&src) {
                self.disque_ecarte = true;
            } else {
                self.cle_ecartee = Some(src);
            }
            self.src = None;
            self.screen = Screen::Erreur {
                message,
                retry: false,
            };
            return;
        }
        if utilisateur::identification(self.etat.as_ref()).is_some() && !self.utilisateur_ok {
            self.aller_u(Etape::Identifiant, None);
        } else {
            self.screen = Screen::Choix;
        }
    }

    /// Étape de l'écran d'identification (saisie vidée, message éventuel).
    fn aller_u(&mut self, e: Etape, msg: Option<String>) {
        self.input = match e {
            Etape::Identifiant => Input {
                visible: true,
                ..Input::text(protocole_u::IDENTIFIANT_MAX)
            },
            _ => Input::digits(protocole_u::PIN_MAX),
        };
        self.msg_u = msg;
        self.screen = Screen::Utilisateur(e);
    }

    fn oublier_pins(&mut self) {
        self.pin_saisi = None;
        self.nouveau_pin = None;
    }

    /// Envoi à admind (qui vérifie, ou relaie à l'agent) ; le PIN ne quitte jamais la mémoire.
    fn demander_u(&mut self, req: serde_json::Value) -> Task<Msg> {
        self.attente_u = true;
        self.msg_u = Some(
            if utilisateur::exigee_ici(self.etat.as_ref()) {
                "Vérification…"
            } else {
                "Vérification auprès du serveur…"
            }
            .into(),
        );
        Task::perform(
            crate::admin::call(self.cfg.admin_socket.clone(), req),
            Msg::UReponse,
        )
    }

    fn valider_u(&mut self) -> Task<Msg> {
        let Screen::Utilisateur(e) = self.screen else {
            return Task::none();
        };
        let Some(mode) = utilisateur::identification(self.etat.as_ref()) else {
            self.screen = Screen::Choix;
            return Task::none();
        };
        if self.attente_u {
            return Task::none();
        }
        let saisie = std::mem::take(&mut self.input.value);
        match e {
            Etape::Identifiant => match protocole_u::normaliser_identifiant(&saisie) {
                None => self.aller_u(
                    Etape::Identifiant,
                    Some(
                        "Identifiant invalide : lettres, chiffres, point, tiret ou souligné."
                            .into(),
                    ),
                ),
                Some(id) => {
                    self.identifiant = id;
                    if mode == protocole_u::ModeUtilisateurs::Authentification {
                        self.aller_u(Etape::Pin, None);
                    } else {
                        let req = serde_json::json!({"op": "utilisateur_verifier", "identifiant": self.identifiant});
                        return self.demander_u(req);
                    }
                }
            },
            Etape::Pin => {
                if !protocole_u::pin_valide(&saisie) {
                    self.aller_u(Etape::Pin, Some("Le PIN comporte 6 à 12 chiffres.".into()));
                } else {
                    let req = serde_json::json!({"op": "utilisateur_verifier", "identifiant": self.identifiant, "pin": saisie.as_str()});
                    self.pin_saisi = Some(saisie);
                    return self.demander_u(req);
                }
            }
            Etape::NouveauPin => {
                if !protocole_u::pin_acceptable(&saisie) {
                    self.aller_u(
                        Etape::NouveauPin,
                        Some(
                            "PIN refusé : 6 à 12 chiffres, ni suite (123456) ni chiffre répété."
                                .into(),
                        ),
                    );
                } else {
                    self.nouveau_pin = Some(saisie);
                    self.aller_u(Etape::Confirmation, None);
                }
            }
            Etape::Confirmation => {
                if self.nouveau_pin.as_deref().map(String::as_str) != Some(saisie.as_str()) {
                    self.nouveau_pin = None;
                    self.aller_u(
                        Etape::NouveauPin,
                        Some("Les deux saisies diffèrent : choisissez à nouveau votre PIN.".into()),
                    );
                } else if let (Some(a), Some(n)) = (&self.pin_saisi, &self.nouveau_pin) {
                    let req = serde_json::json!({"op": "utilisateur_pin", "identifiant": self.identifiant, "pin": a.as_str(), "nouveau_pin": n.as_str()});
                    return self.demander_u(req);
                } else {
                    self.aller_u(Etape::Identifiant, None);
                }
            }
        }
        Task::none()
    }

    fn reponse_u(&mut self, r: Result<serde_json::Value, String>) {
        self.attente_u = false;
        // Identifiant vide : réponse au passage précédent, abandonné entre-temps.
        if !matches!(self.screen, Screen::Utilisateur(_)) || self.identifiant.is_empty() {
            self.oublier_pins();
            return;
        }
        let mode = utilisateur::identification(self.etat.as_ref())
            .unwrap_or(protocole_u::ModeUtilisateurs::Identification);
        match r {
            Err(e) => {
                log::warn!("identification : {e}");
                self.oublier_pins();
                self.aller_u(
                    Etape::Identifiant,
                    Some(format!("Identification impossible ({e}). Réessayez ou prévenez votre administrateur.")),
                );
            }
            Ok(v) => match v["decision"].as_str() {
                Some("acceptee") => {
                    self.oublier_pins();
                    self.utilisateur_ok = true;
                    self.msg_u = None;
                    self.input = Input::text(128);
                    self.screen = Screen::Choix;
                }
                Some("pin_a_changer") if self.pin_saisi.is_some() => {
                    self.nouveau_pin = None;
                    let m = v["message"]
                        .as_str()
                        .unwrap_or("PIN initial accepté : choisissez votre propre PIN.");
                    self.aller_u(Etape::NouveauPin, Some(m.into()));
                }
                _ => {
                    self.oublier_pins();
                    let m = v["message"].as_str().map_or_else(
                        || utilisateur::message_refus(mode, v["attente_s"].as_u64()),
                        str::to_string,
                    );
                    self.aller_u(Etape::Identifiant, Some(m));
                }
            },
        }
    }

    fn reset(&mut self) {
        self.oublier_pins();
        self.identifiant.clear();
        self.msg_u = None;
        // Seul le disque qui vient d'être traité est écarté : un disque déjà présent au
        // démarrage (ou inséré pendant une session clé) doit être proposé.
        if self.src.as_ref().is_some_and(est_optique)
            && self.optique.as_ref().is_some_and(|e| e.present)
        {
            self.disque_ecarte = true;
        }
        if let Some(c) = cle_a_ecarter(self.src.as_ref(), &self.devices) {
            self.cle_ecartee = Some(c);
        }
        self.screen = Screen::Accueil;
        self.src = None;
        self.dst = None;
        self.analysis = None;
        self.progress = None;
        self.dst_refused = None;
        self.input = Input::text(128);
        self.demarrable = false;
        self.format = FsType::Exfat;
        self.estimation = None;
        self.format_refus = None;
    }

    fn update(&mut self, m: Msg) -> Task<Msg> {
        let avant = std::mem::discriminant(&self.screen);
        let etait_fin = matches!(self.screen, Screen::Fin(_));
        let etape_avant = self.progress.map(|(s, _, _)| s);
        let sans_sortie = self.dst.is_none();
        let mut t = self.maj(m);
        if matches!(self.screen, Screen::Analyse) {
            self.session_sale = true;
        }
        if self.utilisateur_ok && matches!(self.screen, Screen::Accueil) {
            // Retour à l'accueil par n'importe quel chemin (administration, usbsas relancé…) :
            // personne ne transfère au nom du précédent.
            self.utilisateur_ok = false;
            if utilisateur::exigee_ici(self.etat.as_ref()) {
                let sock = self.cfg.admin_socket.clone();
                t = Task::batch([
                    t,
                    Task::perform(
                        async move {
                            let op = serde_json::json!({"op": "utilisateur_fin"});
                            crate::admin::call(sock, op).await
                        },
                        Msg::Fait,
                    ),
                ]);
            }
        }
        if self.session_sale && matches!(self.screen, Screen::Accueil) {
            // Fin de session : les données lues ne doivent pas rester sur le disque
            self.session_sale = false;
            t = Task::batch([t, self.renouveler_travail()]);
        }
        if std::mem::discriminant(&self.screen) != avant {
            self.depuis = std::time::Instant::now();
            self.retour_fin = etait_fin && matches!(self.screen, Screen::Accueil);
            self.maintien = None;
        } else if sans_sortie && self.dst.is_some() && matches!(self.screen, Screen::Sortie) {
            // Clé de sortie branchée : son arrivée se joue maintenant.
            self.depuis = std::time::Instant::now();
        }
        // Barre : jamais en recul ; repart à chaque écran ou étape ; horodatée à chaque avancée
        // (au-delà de 30 s sans avancée, le message « fichier volumineux » s'affiche).
        let f = self.fraction().unwrap_or(0.0);
        let etape = self.progress.map(|(s, _, _)| s);
        let nouvelle = std::mem::discriminant(&self.screen) != avant || etape != etape_avant;
        if nouvelle || f > self.barre_val + 0.0005 {
            self.barre_val = f;
            self.barre_maj = std::time::Instant::now();
        }
        t
    }

    fn maj(&mut self, m: Msg) -> Task<Msg> {
        if matches!(m, Msg::Anim) {
            mesure::image_animee();
        }
        match m {
            Msg::Worker(ev) => self.on_worker(ev),
            Msg::Choisir(_) if self.travail_ko => {
                self.screen = Screen::Erreur {
                    message: "Borne hors service : elle n'a pas pu se remettre à neuf après le passage précédent. Aucune analyse n'est possible ; redémarrez la borne ou prévenez votre administrateur.".into(),
                    retry: false,
                };
                Task::none()
            }
            Msg::Choisir(mode) => {
                // Borne en ligne seulement (aucun champ « serveur » hors ligne) : la file des
                // rapports de passage est pleine → hors service, aucun passage sans rapport.
                if self.src.is_some() && file_passages_pleine(self.etat.as_ref()) {
                    self.screen = Screen::Erreur {
                        message: "Borne hors service : les rapports des passages précédents n'ont pas encore pu être transmis au serveur. Aucune analyse n'est possible pour l'instant ; prévenez votre administrateur.".into(),
                        retry: false,
                    };
                    return Task::none();
                }
                if let Some(src) = self.src.clone() {
                    self.mode = mode;
                    self.progress = None;
                    self.optique_avance = None;
                    self.analysis_progress = (0, 0, 0);
                    self.analysis_second = None;
                    self.estimation = None;
                    self.screen = Screen::Analyse;
                    self.send(Cmd::Analyse {
                        src,
                        nominatif: utilisateur::exigee_ici(self.etat.as_ref()),
                    });
                }
                Task::none()
            }
            Msg::Key(k) => {
                self.input.press(k);
                Task::none()
            }
            Msg::Valider | Msg::Ignorer => {
                let Screen::MotDePasse(req) = &self.screen else {
                    return Task::none();
                };
                let pw = matches!(m, Msg::Valider).then(|| self.input.value.to_string());
                let (an, job) = (self.analyzer.clone(), req.job.clone());
                self.input = Input::text(128);
                self.screen = Screen::Analyse;
                Task::perform(
                    smol::unblock(move || {
                        an.answer(&job, pw.as_deref()).map_err(|e| e.to_string())
                    }),
                    Msg::Repondu,
                )
            }
            Msg::Repondu(r) => {
                if let Err(e) = r {
                    log::warn!("réponse mot de passe : {e}");
                }
                Task::none()
            }
            Msg::VersSortie => {
                self.dst = None;
                self.dst_refused = None;
                self.echange_fait = false;
                self.screen = Screen::Sortie;
                // Disque → disque : le disque analysé est éjecté pour l'échange
                if self.mode == Mode::Graver && self.src.as_ref().is_some_and(est_optique) {
                    return self.optique_op("ejecter");
                }
                self.choisir_disque();
                Task::none()
            }
            Msg::ActionDemarrable => {
                self.demarrable = true;
                self.mode = Mode::Blanchir;
                self.maj(Msg::Blanchir)
            }
            Msg::Action(mode) => {
                self.demarrable = false;
                self.mode = mode;
                match mode {
                    Mode::Blanchir => self.maj(Msg::Blanchir),
                    Mode::Copier | Mode::Graver => self.maj(Msg::VersSortie),
                }
            }
            Msg::Ecrire => self.start_write(false),
            Msg::Format(f) => {
                self.format = f;
                self.format_refus = None;
                Task::none()
            }
            Msg::Blanchir => match self.screen {
                // Blanchiment autorisé sur toute clé, même non enrôlée (décision du 21/11) :
                // il n'écrit sur la clé source que ses propres fichiers sains.
                Screen::Resume => {
                    self.screen = Screen::ConfirmBlanchir;
                    Task::none()
                }
                _ => self.start_write(true),
            },
            Msg::Reessayer => self.start_write(false),
            Msg::Terminer => {
                self.reset();
                Task::none()
            }
            Msg::Etat(r) => {
                match r {
                    Ok(v) => {
                        // Préférences d'affichage (thème Nuit, animations réduites)
                        let p = &v["preferences"];
                        style::set_nuit(p["theme"].as_str() == Some("nuit"));
                        style::set_animations_reduites(
                            p["animations_reduites"].as_bool() == Some(true),
                        );
                        self.admin.apres_etat(&v);
                        self.antivirus_muet = (v["versions"]["clamav"] == "indisponible")
                            .then(|| self.antivirus_muet.unwrap_or_else(std::time::Instant::now));
                        self.etat = Some(v)
                    }
                    Err(e) => log::warn!("état admin : {e}"),
                }
                Task::none()
            }
            Msg::Tick => {
                // S-08 : session abandonnée après l'analyse (résultat, sortie, fin, erreur)
                // sans aucune action pendant INACTIVITE → retour à l'accueil, qui recrée
                // l'espace de travail : les fichiers sains ne restent pas jusqu'à la session
                // suivante.
                if session_abandonnee(&self.screen, self.utilisateur_ok, self.depuis.elapsed()) {
                    log::info!("session abandonnée : retour à l'accueil, espace de travail recréé");
                    self.reset();
                }
                // Une seule demande à la fois : chacune redémarre des services.
                if self.travail_ko && !self.renouvellement && matches!(self.screen, Screen::Accueil)
                {
                    return Task::batch([self.refresh_etat(), self.renouveler_travail()]);
                }
                self.refresh_etat()
            }
            Msg::SessionRenouvelee(r) => {
                let attendait = self.en_preparation();
                self.renouvellement = false;
                match &r {
                    Ok(()) => {
                        if self.travail_ko {
                            log::info!("espace de travail recréé : borne de nouveau en service");
                        }
                        self.travail_ko = false;
                    }
                    Err(e) => {
                        log::error!("espace de travail non recréé : {e}");
                        self.travail_ko = true;
                    }
                }
                if attendait {
                    // Clé branchée pendant l'attente : prise en compte maintenant.
                    self.on_devices(self.devices.clone());
                }
                self.refresh_etat()
            }
            Msg::Anim => {
                // « Maintenir pour effacer » : 2 s d'appui continu valent confirmation.
                if self
                    .maintien
                    .is_some_and(|d| d.elapsed() >= std::time::Duration::from_secs(2))
                {
                    self.maintien = None;
                    return self.maj(Msg::Blanchir);
                }
                Task::none()
            }
            Msg::Reveil => {
                if self.en_veille() {
                    self.depuis = std::time::Instant::now();
                }
                Task::none()
            }
            Msg::Maintien(appui) => {
                self.maintien = if appui && matches!(self.screen, Screen::ConfirmBlanchir) {
                    self.maintien.or(Some(std::time::Instant::now()))
                } else {
                    None
                };
                Task::none()
            }
            Msg::OptiqueTick => Task::perform(
                crate::optique::etat_async(self.cfg.optique_socket.clone()),
                Msg::Optique,
            ),
            Msg::PortsTick => {
                let sock = self.cfg.admin_socket.clone();
                Task::perform(
                    async move {
                        let op = serde_json::json!({"op": "hors_port"});
                        crate::admin::call(sock, op)
                            .await
                            .is_ok_and(|r| r["hors_port"] == true)
                    },
                    Msg::HorsPort,
                )
            }
            Msg::HorsPort(oui) => {
                self.hors_port = oui;
                Task::none()
            }
            Msg::Optique(r) => {
                let err = r.as_ref().err().cloned();
                if err != self.optique_err {
                    if let Some(e) = &err {
                        log::warn!("lecteur optique : {e}");
                    } else {
                        log::info!("lecteur optique : service joignable");
                    }
                    self.optique_err = err;
                }
                self.on_optique(r.ok());
                Task::none()
            }
            Msg::Ejecter => self.optique_op("ejecter"),
            Msg::Fait(r) => {
                if let Err(e) = r {
                    log::warn!("{e}");
                }
                Task::none()
            }
            Msg::BadgeTick => Task::perform(
                crate::admin::call(
                    self.cfg.admin_socket.clone(),
                    serde_json::json!({"op": "badge_lu"}),
                ),
                Msg::BadgeLu,
            ),
            Msg::BadgeLu(r) => {
                self.badge_lu(&r.unwrap_or_default());
                Task::none()
            }
            Msg::Passage(r) => {
                if let Err(e) = r {
                    log::warn!("rapport de passage : {e}");
                }
                self.refresh_etat()
            }
            Msg::Admin(am) => admin_ui::update(self, am),
            Msg::UValider => self.valider_u(),
            Msg::UAnnuler => {
                self.reset();
                Task::none()
            }
            Msg::UReponse(r) => {
                self.reponse_u(r);
                Task::none()
            }
        }
    }

    fn start_write(&mut self, wipe: bool) -> Task<Msg> {
        let (Some(src), Some(an)) = (self.src.clone(), self.analysis.clone()) else {
            return Task::none();
        };
        if self.mode != Mode::Copier && utilisateur::entree_seule(self.etat.as_ref()) {
            self.screen = Screen::Erreur {
                message: "Cette borne est réservée à l'entrée : seule la copie vers une clé de sortie est possible.".into(),
                retry: false,
            };
            return Task::none();
        }
        let dst = match self.mode {
            Mode::Blanchir => src.clone(),
            Mode::Copier | Mode::Graver => match self.dst.clone() {
                Some(d) => d,
                None => return Task::none(),
            },
        };
        // FAT32 : un fichier de plus de 4 Go est refusé ici, avant toute écriture.
        if !matches!(self.mode, Mode::Graver) {
            let fstype = if self.mode == Mode::Blanchir {
                FsType::Exfat
            } else {
                self.format
            };
            if let Err(e) =
                barbacane_parcours::verifier_format(fstype, an.report.copied().map(|f| f.size))
            {
                self.format_refus = Some(e.to_string());
                return Task::none();
            }
        }
        self.progress = None;
        self.optique_avance = None;
        self.screen = Screen::Ecriture;
        self.send(Cmd::Write {
            src,
            dst,
            wipe,
            demarrable: self.demarrable && self.mode == Mode::Blanchir,
            image: self.demarrable && self.mode == Mode::Blanchir && an.demarrable_autre,
            job: an.report.id.clone(),
            fstype: if self.mode == Mode::Copier {
                self.format
            } else {
                FsType::Exfat
            },
            officielle: an.officielle.clone().map(Box::new),
            nominatif: utilisateur::exigee_ici(self.etat.as_ref()),
        });
        Task::none()
    }

    fn on_worker(&mut self, ev: Ev) -> Task<Msg> {
        match ev {
            Ev::Ready(tx) => self.cmd = Some(tx),
            Ev::Connected(false) => {
                if matches!(self.screen, Screen::Accueil | Screen::Choix) {
                    self.screen = Screen::Connexion;
                }
            }
            Ev::Connected(true) => (),
            Ev::Devices(d) => self.on_devices(d),
            Ev::NonInscrite => self.non_inscrite = true,
            Ev::Verifie(d, r) => {
                self.sorties.retain(|(s, _)| *s != d);
                if r.is_some() {
                    self.sorties.push((d, r));
                }
            }
            Ev::Op(Event::Progress {
                status,
                current,
                total,
            }) => {
                if self.progress.is_none_or(|(s, _, _)| s != status) {
                    self.mesure.vider();
                }
                self.mesure.ajouter(std::time::Instant::now(), current);
                self.progress = Some((status, current, total));
            }
            Ev::Op(Event::Analysis {
                done,
                total,
                scanned,
                second,
            }) => {
                self.analysis_progress = (done, total, scanned);
                self.analysis_second = second;
            }
            Ev::Op(Event::Password(req)) => {
                if matches!(self.screen, Screen::Analyse | Screen::MotDePasse(_)) {
                    self.input = Input::text(128);
                    self.screen = Screen::MotDePasse(req);
                }
            }
            Ev::Op(Event::Estimation(t)) => self.estimation = Some(t),
            Ev::Op(Event::Verification { nom, taille }) => {
                self.estimation = Some(format!(
                    "Vérification de l'empreinte de {nom} ({}) dans la liste des images officielles…",
                    barbacane_parcours::go(taille)
                ));
            }
            Ev::Op(Event::PasswordDone) => {
                if matches!(self.screen, Screen::MotDePasse(_)) {
                    self.screen = Screen::Analyse;
                }
            }
            Ev::Analysed(r) if matches!(self.screen, Screen::Admin) => {
                return admin_ui::analysed(self, r.map(|_| ()));
            }
            Ev::Analysed(Ok(a)) => {
                let t = self.rapport_passage(&a.report.id);
                self.analysis = Some(a);
                self.screen = Screen::Resume;
                return t;
            }
            Ev::Analysed(Err(e)) => {
                self.screen = Screen::Erreur {
                    message: message_echec_analyse(&e),
                    retry: false,
                }
            }
            Ev::Written(Ok(n)) => {
                self.screen = Screen::Fin(n);
                // Disque source rendu à l'utilisateur (la gravure éjecte déjà le disque gravé)
                if self.src.as_ref().is_some_and(est_optique) {
                    return self.optique_op("ejecter");
                }
            }
            Ev::Written(Err(e)) if e.starts_with(worker::NON_INSCRIT) => {
                self.screen = Screen::Erreur {
                    message: format!(
                        "Transfert refusé : {e}. Rien n'a été écrit ni effacé. Prévenez votre administrateur."
                    ),
                    retry: true,
                }
            }
            Ev::Written(Err(e)) => {
                self.screen = Screen::Erreur {
                    message: match self.mode {
                        Mode::Blanchir => format!(
                            "Le blanchiment a échoué : {e}.\nLa clé a peut-être été effacée sans être réécrite : ne l'utilisez pas en l'état. \
                             Laissez-la branchée et réessayez l'écriture."
                        ),
                        Mode::Copier => format!(
                            "L'écriture sur la clé de sortie a échoué : {e}.\nNe l'utilisez pas en l'état ; réessayez."
                        ),
                        Mode::Graver => format!(
                            "La gravure du disque a échoué : {e}.\nNe l'utilisez pas en l'état ; réessayez, ou essayez un autre disque."
                        ),
                    },
                    retry: true,
                }
            }
            Ev::Exported(r) => return admin_ui::exported(self, r),
            Ev::Optique(a) => self.optique_avance = Some(a),
        }
        Task::none()
    }

    // ---------------------------------------------------------------- vue

    fn view(&self) -> Element<'_, Msg> {
        #[cfg(feature = "x11")]
        if std::env::var_os("BARBACANE_GALERIE").is_some() {
            return sur_sol(dessin::galerie(self.depuis.elapsed().as_secs_f32()));
        }
        if self.en_veille() {
            return self.view_veille();
        }
        let body: Element<Msg> = match &self.screen {
            Screen::Connexion => {
                // Charte : le logo se construit, puis « Préparation de la borne… » tant que les
                // services ne répondent pas ; au-delà de 2 min, le service en cause est nommé.
                // Charte v2 : l'emblème 3D se construit (séquence embleme-construction, 2,2 s).
                let mut c = column![sequences::vue(
                    sequences::Seq::EmblemeConstruction,
                    sequences::Seq::EmblemeConstruction.image_avancement(self.avancement(2200)),
                    sequences::COTE,
                )];
                if self.depuis.elapsed().as_secs() < 120 {
                    c = c.push(texte("Préparation de la borne…"));
                } else {
                    c = c
                        .push(titre("La borne n'est pas prête."))
                        .push(texte("Prévenez l'administrateur."))
                        .push(
                            text("usbsas-server (lecture des clés USB)")
                                .size(style::PETIT)
                                .font(style::MONO)
                                .color(style::c().encre_douce),
                        );
                }
                centre(c)
            }
            Screen::Accueil if self.hors_service().is_some() => centre(column![
                dessin::hors_service(),
                titre("Borne hors service"),
                carte(column![texte(self.hors_service().unwrap_or_default())]),
            ]),
            Screen::Accueil => centre(column![
                // Charte : en attente, la clé invite à entrer ; après une copie, les clés
                // repartent et la herse se referme (1,5 s), puis l'attente reprend.
                if self.retour_fin && self.depuis.elapsed().as_millis() < 1500 {
                    dessin::retrait(self.avancement(1500))
                } else {
                    // Charte v2 : l'emblème 3D pivote en aller-retour (15 i/s) puis s'arrête de face
                    // après 2 min sans activité (économie de processeur).
                    let t = self.depuis.elapsed().as_secs_f32();
                    let i = if style::animations_reduites() || t >= VEILLE_EMBLEME {
                        EMBLEME_DE_FACE
                    } else {
                        sequences::Seq::EmblemePivot.image_boucle(t, true)
                    };
                    sequences::vue(sequences::Seq::EmblemePivot, i, sequences::COTE)
                },
                // Charte : « clé à analyser » / « disque à analyser » ; les deux si un lecteur existe
                titre(if self.en_preparation() {
                    "Préparation de la borne"
                } else if self.optique.is_some() {
                    "Insérez la clé ou le disque à analyser"
                } else {
                    "Insérez la clé à analyser"
                }),
                texte(if self.etat.is_none() {
                    "Lecture des réglages. Si ce message reste affiché, prévenez l'administrateur."
                } else if self.antivirus_en_attente() {
                    "L'antivirus redémarre avant le prochain passage. Patientez un instant."
                } else if self.optique.is_some() {
                    "sur le port d'entrée ou dans le lecteur de la borne."
                } else {
                    "sur le port d'entrée de la borne."
                }),
                Space::new().height(30),
                if self.hors_port && self.surveille_ports() {
                    alerte(
                        "Appareil de stockage sur un port non prévu. Pour une clé, utilisez le port d'entrée.",
                    )
                } else if self
                    .antivirus_muet
                    .is_some_and(|d| d.elapsed() >= ANTIVIRUS_CHARGE)
                {
                    alerte(
                        "L'antivirus ne répond pas : l'analyse échouera. Prévenez l'administrateur.",
                    )
                } else {
                    Space::new().height(0).into()
                },
                petit(if self.cle_ecartee.is_some() {
                    "Passage terminé : retirez la clé. Pour un nouveau passage, rebranchez-la."
                } else {
                    "Tous les fichiers seront analysés, y compris le contenu des archives.\nSeuls les fichiers sains seront copiés."
                }),
            ]),
            Screen::Choix => self.view_choix(),
            Screen::Analyse => self.view_progress("Analyse en cours", "Ne retirez pas la clé."),
            Screen::MotDePasse(req) => self.view_password(req),
            Screen::Resume => self.view_resume(),
            Screen::Sortie => self.view_sortie(),
            Screen::ConfirmBlanchir => centre(column![
                titre("Blanchir cette clé ?"),
                carte(column![
                    texte_c(
                        "La clé va être ENTIÈREMENT EFFACÉE, puis seuls les fichiers sains y seront réécrits.",
                        style::c().menace
                    ),
                    texte(&format!(
                        "{} à réécrire.",
                        nombre(
                            self.analysis
                                .as_ref()
                                .map_or(0, |a| a.report.copied().count()),
                            "fichier sain",
                            "fichiers sains"
                        )
                    )),
                    petit("Les fichiers refusés seront définitivement supprimés de la clé."),
                    petit(
                        match (
                            self.demarrable,
                            self.analysis.as_ref().is_some_and(|a| a.demarrable_autre)
                        ) {
                            (true, false) =>
                                "Clé démarrable : Ventoy est réinstallé depuis la version de la borne ; \
                         la partie démarrage d'origine, la configuration et les greffons Ventoy \
                         (dossier ventoy) ne sont pas conservés.",
                            (true, true) =>
                                "Clé démarrable : la borne relit l'image de la clé ; si c'est une \
                         image officielle déclarée par l'administrateur, la clé est effacée puis \
                         cette image est réécrite à l'identique. Sinon, rien n'est modifié.",
                            _ => "",
                        }
                    ),
                ]),
                Space::new().height(20),
                row![
                    bouton("Annuler", Msg::Terminer, style::secondaire),
                    self.maintenir("Maintenir pour effacer"),
                ]
                .spacing(30)
                .align_y(Alignment::Center),
                petit("Gardez le bouton enfoncé 2 secondes ; le relâcher avant annule."),
            ]),
            Screen::Ecriture => {
                let disque =
                    self.src.as_ref().is_some_and(est_optique) || self.mode == Mode::Graver;
                self.view_progress(
                    match self.mode {
                        Mode::Copier => "Écriture sur la clé de sortie",
                        Mode::Graver => "Gravure du disque",
                        Mode::Blanchir if disque => "Blanchiment du disque",
                        Mode::Blanchir => "Blanchiment de la clé",
                    },
                    if disque {
                        "Ne retirez ni la clé ni le disque."
                    } else {
                        "Ne retirez aucune clé."
                    },
                )
            }
            Screen::Fin(n) => centre(column![
                dessin::sain_ondes(self.avancement(dessin::DUREE_ONDES)),
                titre("Terminé"),
                texte(&format!(
                    "{}, avec le rapport (rapport-barbacane-…txt / .html).",
                    nombre(*n as usize, "fichier sain écrit", "fichiers sains écrits")
                )),
                texte("Vous pouvez retirer les clés."),
                Space::new().height(20),
                bouton("Nouveau transfert", Msg::Terminer, style::primaire),
            ]),
            Screen::Erreur { message, retry } => {
                let mut b = row![bouton(
                    "Recommencer depuis le début",
                    Msg::Terminer,
                    style::secondaire
                )]
                .spacing(30);
                if *retry {
                    b = b.push(bouton(
                        "Réessayer l'écriture",
                        Msg::Reessayer,
                        style::primaire,
                    ));
                }
                centre(column![
                    // Hors service : porte fermée ; sinon la clé « refuse » (tremblement).
                    if message.starts_with("Borne hors service") {
                        dessin::hors_service()
                    } else {
                        dessin::illisible(self.avancement(600))
                    },
                    titre("Une erreur est survenue"),
                    carte(column![texte(message)]),
                    Space::new().height(20),
                    b,
                ])
            }
            Screen::Admin => admin_ui::view(self),
            Screen::Utilisateur(e) => self.view_utilisateur(*e),
        };
        let page = column![
            self.view_header(),
            self.view_etapes(),
            container(body)
                .padding(iced::Padding {
                    top: 30.0,
                    bottom: 30.0,
                    // Charte : le nouvel écran arrive de 24 px à droite (300 ms).
                    left: 30.0 + anim::arrivee(self.avancement(300)),
                    right: 30.0,
                })
                .width(Length::Fill)
                .height(Length::Fill),
            self.view_footer()
        ];
        sur_sol(page)
    }

    fn view_header(&self) -> Element<'_, Msg> {
        let mut r = row![
            icone(LOGO_NUIT, 52.0),
            text(self.cfg.title.to_uppercase())
                .size(34)
                .font(style::TITRE_POLICE)
                .color(style::c().sur_bandeau),
            Space::new().width(Length::Fill)
        ]
        .spacing(14)
        .align_y(Alignment::Center);
        let age = self
            .etat
            .as_ref()
            .and_then(|e| e["signatures_age_days"].as_u64());
        match age {
            Some(a) if a > self.cfg.signatures_max_age_days => r = r.push(
                container(
                    text(format!(
                        "⚠ Signatures antivirales anciennes ({a} jours) : prévenez l'administrateur"
                    ))
                    .size(style::PETIT)
                    .shaping(text::Shaping::Advanced),
                )
                .padding(8)
                .style(style::alerte),
            ),
            Some(a) => {
                r = r.push(
                    text(format!(
                        "Signatures antivirales : {}",
                        nombre(a as usize, "jour", "jours")
                    ))
                    .size(style::PETIT)
                    .color(style::c().sur_bandeau),
                )
            }
            None if self.etat.is_some() => {
                r = r.push(
                    container(
                        text("⚠ Base antivirale absente ou illisible : prévenez l'administrateur")
                            .size(style::PETIT)
                            .shaping(text::Shaping::Advanced),
                    )
                    .padding(8)
                    .style(style::alerte),
                )
            }
            None => (),
        }
        let alerte = if self.non_inscrite {
            Some("⚠ Opération non inscrite au rapport : prévenez l'administrateur")
        } else {
            self.etat
                .as_ref()
                .is_some_and(|e| e["journaux"]["alerte"].is_string())
                .then_some("⚠ Journaux à exporter : prévenez l'administrateur")
        };
        if let Some(t) = alerte {
            r = r.push(
                container(text(t).size(style::PETIT).shaping(text::Shaping::Advanced))
                    .padding(8)
                    .style(style::alerte),
            );
        }
        container(r)
            .padding([14, 30])
            .style(style::bandeau)
            .width(Length::Fill)
            .into()
    }

    /// Veille : fond encre, logo nuit qui se déplace lentement (pas d'image fixe marquée à
    /// l'écran), consigne lisible.
    fn view_veille(&self) -> Element<'_, Msg> {
        let t = self.depuis.elapsed().as_secs_f32();
        let (dx, dy) = position_veille(t);
        let logo = iced::widget::svg(iced::widget::svg::Handle::from_memory(LOGO_NUIT))
            .width(120)
            .height(120);
        let bloc = column![
            logo,
            text("Insérez une clé ou cliquez pour continuer")
                .size(22)
                .color(style::c().sur_bandeau)
                .shaping(text::Shaping::Advanced),
        ]
        .spacing(16)
        .align_x(Alignment::Center);
        container(
            column![
                Space::new().height(Length::FillPortion((100.0 + dy * 100.0) as u16)),
                row![
                    Space::new().width(Length::FillPortion((100.0 + dx * 100.0) as u16)),
                    bloc,
                    Space::new().width(Length::FillPortion((100.0 - dx * 100.0) as u16)),
                ],
                Space::new().height(Length::FillPortion((100.0 - dy * 100.0) as u16)),
            ]
            .width(Length::Fill)
            .height(Length::Fill),
        )
        // Une teinte sur 255 change à chaque déplacement (1 fois par seconde) : tout l'écran est
        // redessiné, sinon des pixels du texte précédent restent derrière lui.
        .style(move |_| {
            let mut fond = style::c().bandeau;
            fond.b += f32::from(u8::from(t as u32 % 2 == 1)) / 255.0;
            container::Style {
                background: Some(iced::Background::Color(fond)),
                ..Default::default()
            }
        })
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }

    fn view_footer(&self) -> Element<'_, Msg> {
        let admin_ok = matches!(
            self.screen,
            Screen::Accueil | Screen::Connexion | Screen::Choix
        );
        let mut adm = button(text("Administration").size(style::PETIT)).style(style::discret);
        if admin_ok {
            adm = adm.on_press(Msg::Admin(AdminMsg::Ouvrir));
        }
        let mut r = row![
            petit(&format!(
                "Barbacane {} — {}",
                env!("CARGO_PKG_VERSION"),
                mention_station(self.etat.as_ref().unwrap_or(&serde_json::Value::Null))
            )),
            Space::new().width(Length::Fill),
        ]
        .align_y(Alignment::Center);
        if self.utilisateur_ok && utilisateur::exigee_ici(self.etat.as_ref()) {
            r = r
                .push(petit(&format!(
                    "Utilisateur : {}",
                    court(&self.identifiant, 28)
                )))
                .push(Space::new().width(20));
        }
        if self.enrolled().is_some() {
            r = r
                .push(petit("Mode clés enrôlées"))
                .push(Space::new().width(20));
        }
        container(r.push(adm))
            .padding([6, 30])
            .width(Length::Fill)
            .into()
    }

    fn view_choix(&self) -> Element<'_, Msg> {
        let d = self
            .src
            .as_ref()
            .map(barbacane_parcours::describe)
            .unwrap_or_default();
        let disque = self.src.as_ref().is_some_and(est_optique);
        // Parcours unique (17/11/2026) : on analyse d'abord ; copier, graver, blanchir ou arrêter
        // se décide sur l'écran de résultat, en connaissant ce que contient le support.
        let reinscriptible = self.optique.as_ref().is_some_and(|e| e.reinscriptible);
        // Port d'entrée dédié : c'est bien une clé, seulement lue.
        let lecture_seule = source_lecture_seule(self.src.as_ref(), None)
            && !utilisateur::entree_seule(self.etat.as_ref());
        let choix = row![grand_choix(
            "Analyser",
            if disque {
                "Toutes les sessions du disque sont lues et analysées. Rien n'est écrit : vous choisirez ensuite quoi faire des fichiers sains."
            } else if lecture_seule {
                "Le contenu du support est lu et analysé. Rien n'est écrit : vous choisirez ensuite quoi faire des fichiers sains."
            } else {
                "Tout le contenu de la clé est lu et analysé. Rien n'est écrit : vous choisirez ensuite quoi faire des fichiers sains."
            },
            Msg::Choisir(Mode::Copier)
        )]
        // Seul choix : largeur d'une carte, pas tout l'écran
        .width(Length::Fixed(620.0));
        // Charte : la clé glisse vers la porte, ou le tiroir remonte avec le disque (600 ms).
        let mut c = column![
            if disque {
                dessin::disque_detecte(self.avancement(600))
            } else {
                dessin::insertion(false, self.avancement(600))
            },
            titre(if disque {
                "Disque détecté"
            } else if lecture_seule {
                "Support détecté"
            } else {
                "Clé détectée"
            }),
            texte(&d),
            Space::new().height(8),
            container(choix).center_x(Length::Fill),
        ]
        .max_width(1460);
        if disque && !reinscriptible {
            c = c.push(petit(
                "Ce disque n'est pas réinscriptible : il ne peut pas être blanchi (seulement lu).",
            ));
        }
        if lecture_seule {
            c = c.push(petit(LECTURE_SEULE));
        }
        if disque {
            // Utiliser une clé alors qu'un disque est dans le lecteur : le disque est ignoré
            // jusqu'à son retrait.
            c = c.push(Space::new().height(0)).push(bouton(
                "Ignorer ce disque",
                Msg::Terminer,
                style::secondaire,
            ));
        }
        centre(c)
    }

    fn view_progress(&self, t: &str, sub: &str) -> Element<'_, Msg> {
        let temps = self.depuis.elapsed().as_secs_f32();
        let disque_source = self.src.as_ref().is_some_and(est_optique);
        // Même avancement pour l'objet et pour la barre
        let avance = self.fraction().map(|f| f.max(self.barre_val));
        // Animation du moment, au centre, au-dessus de la consigne (charte).
        let scene: Element<Msg> = match (&self.screen, self.mode) {
            (Screen::Analyse, _) if disque_source && self.optique_avance.is_some() => {
                dessin::disque(temps, None)
            }
            (Screen::Analyse, _) => dessin::analyse(avance.unwrap_or(0.0)),
            (Screen::Ecriture, Mode::Graver) => {
                dessin::disque(temps, Some(self.fraction().unwrap_or(0.0)))
            }
            (Screen::Ecriture, _) if matches!(self.progress, Some((Status::Wipe, _, _))) => {
                dessin::effacement(self.fraction().unwrap_or(0.0))
            }
            _ => dessin::copie(temps, self.mode == Mode::Blanchir),
        };
        let mut c = column![scene, titre(t), texte(sub)]
            .spacing(8)
            .align_x(Alignment::Center);
        let mut etape_txt = None;
        let mut details = None;
        if let Some((s, cur, tot)) = self.progress {
            etape_txt = Some(etape(s).to_string());
            // Étapes en octets : quantité, vitesse de la clé, temps restant
            if tot > 0 && matches!(s, Status::ReadSrc | Status::WriteDst | Status::Wipe) {
                let mut l = format!(
                    "{} sur {}  ({} %)",
                    mesure::taille(cur),
                    mesure::taille(tot),
                    cur * 100 / tot
                );
                if let (Some(v), Some(r)) = (self.mesure.vitesse(), self.mesure.restant(tot)) {
                    l.push_str(&format!(
                        "  ·  {}  ·  reste {}",
                        mesure::debit(v),
                        mesure::duree(r)
                    ));
                }
                details = Some(l);
            }
        }
        if let Some((phase, p, restant)) = &self.optique_avance {
            etape_txt = Some(format!("Disque : {phase}"));
            let mut l = format!("{p:.0} %");
            if let Some(r) = restant {
                l.push_str(&format!(
                    "  ·  reste environ {}",
                    mesure::duree(std::time::Duration::from_secs(*r))
                ));
            }
            details = Some(l);
        }
        let (done, total, scanned) = self.analysis_progress;
        if matches!(self.screen, Screen::Analyse) && total > 0 {
            details = Some(match &self.analysis_second {
                Some(s) => format!(
                    "Deuxième antivirus ({}) : {} / {} fichiers",
                    s.nom, s.done, s.total
                ),
                None => {
                    format!("{done} / {total} fichiers ({scanned} avec le contenu des archives)")
                }
            });
        }
        if let Some(e) = etape_txt {
            c = c.push(texte(&e));
        }
        if matches!(self.screen, Screen::Analyse)
            && let Some(e) = &self.estimation
        {
            c = c.push(petit(e));
        }
        // Barre vivante + chronomètre (charte : la borne montre qu'elle travaille).
        c = c.push(barre::barre(avance, temps, 700.0));
        c = c.push(
            row![
                text(details.unwrap_or_default())
                    .size(style::PETIT)
                    .color(style::c().encre_douce)
                    .shaping(text::Shaping::Advanced),
                Space::new().width(Length::Fill),
                text(barre::chrono(self.depuis.elapsed().as_secs()))
                    .size(style::PETIT)
                    .font(style::MONO)
                    .color(style::c().encre_douce),
            ]
            .width(Length::Fixed(700.0)),
        );
        // Fichier long : la barre n'a pas bougé depuis 30 s.
        if self.barre_maj.elapsed().as_secs() >= 30 {
            let pal = style::c();
            let point_allume = style::animations_reduites() || (temps / 1.2).rem_euclid(1.0) < 0.5;
            c = c.push(
                container(
                    row![
                        container(Space::new().width(10).height(10)).style(move |_| {
                            container::Style {
                                background: Some(iced::Background::Color(if point_allume {
                                    pal.laiton
                                } else {
                                    pal.laiton_pale
                                })),
                                border: iced::Border::default().rounded(5),
                                ..Default::default()
                            }
                        }),
                        text("Ce fichier est volumineux. L'opération continue, la borne n'est pas bloquée.")
                            .size(style::PETIT)
                            .color(pal.encre)
                            .shaping(text::Shaping::Advanced),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .padding([8, 16])
                .style(move |_| container::Style {
                    background: Some(iced::Background::Color(pal.laiton_pale)),
                    border: iced::Border::default().rounded(4),
                    ..Default::default()
                }),
            );
        }
        if self.mesure.vitesse().is_some_and(|v| v < mesure::CLE_LENTE) {
            c = c.push(petit(
                "Clé lente : l'opération prend du temps, c'est normal. Ne la retirez pas.",
            ));
        }
        if self.optique_avance.is_some() {
            c = c.push(petit("Ne retirez pas le disque pendant l'opération."));
        }
        centre(c)
    }

    /// Avancement affiché par la barre (jamais en recul), `None` tant que le total est inconnu.
    fn fraction(&self) -> Option<f32> {
        let (done, total, _) = self.analysis_progress;
        if let Some((_, p, _)) = &self.optique_avance {
            return Some(p / 100.0);
        }
        if matches!(self.screen, Screen::Analyse) && total > 0 {
            return Some(done as f32 / total as f32);
        }
        match self.progress {
            Some((_, cur, tot)) if tot > 0 => Some(cur as f32 / tot as f32),
            _ => None,
        }
    }

    // ------------------------------------------------ charte : étapes et animations

    /// Animation à rafraîchir : analyse (en boucle) ou un moment joué une fois, pas encore fini.
    /// Cadence de rafraîchissement : 30 images/s pendant une animation, 1/s pour le seul
    /// chronomètre (animations réduites), rien sinon.
    /// Écran de veille : accueil sans activité depuis `VEILLE` (écran préservé, processeur au
    /// repos : l'accueil anime à 30 images par seconde). Une clé insérée ou un toucher réveille.
    fn en_veille(&self) -> bool {
        matches!(self.screen, Screen::Accueil) && self.depuis.elapsed() >= VEILLE
    }

    fn anime(&self) -> Option<std::time::Duration> {
        use std::time::Duration;
        if self.en_veille() {
            return Some(Duration::from_secs(1));
        }
        let ms = self.depuis.elapsed().as_millis();
        let en_cours = matches!(
            self.screen,
            Screen::Analyse | Screen::Ecriture | Screen::Connexion
        );
        if self.maintien.is_some() {
            return Some(Duration::from_millis(33));
        }
        #[cfg(feature = "x11")]
        if std::env::var_os("BARBACANE_GALERIE").is_some() {
            return Some(Duration::from_millis(33));
        }
        if style::animations_reduites() {
            return en_cours.then_some(Duration::from_secs(1));
        }
        let anime = ms < 300
            || en_cours
            || match self.screen {
                Screen::Accueil => ms < (VEILLE_EMBLEME * 1000.0) as u128,
                Screen::Choix => ms < 600,
                Screen::Resume => ms < u128::from(dessin::DUREE_MENACE),
                Screen::Fin(_) => ms < u128::from(dessin::DUREE_ONDES),
                Screen::Erreur { .. } => ms < 600,
                Screen::Sortie => ms < 900,
                Screen::Utilisateur(_) => self.attente_u,
                _ => false,
            };
        anime.then_some(Duration::from_millis(33))
    }

    /// Bouton destructif « Maintenir pour effacer » (charte) : un voile encre remplit le bouton
    /// pendant 2 s ; relâcher avant la fin annule. Animations réduites : compte à rebours.
    fn maintenir(&self, libelle: &str) -> Element<'_, Msg> {
        const L: f32 = 380.0;
        const H: f32 = 72.0;
        let pal = style::c();
        let p = self
            .maintien
            .map_or(0.0, |d| (d.elapsed().as_secs_f32() / 2.0).min(1.0));
        let texte_bouton = match self.maintien {
            Some(d) if style::animations_reduites() => {
                format!("{}…", 2 - d.elapsed().as_secs().min(1))
            }
            _ => libelle.to_string(),
        };
        let fond = container(Space::new().width(L).height(H)).style(move |_| container::Style {
            background: Some(iced::Background::Color(pal.menace)),
            border: iced::Border::default().rounded(8),
            ..Default::default()
        });
        let voile =
            container(Space::new().width(L * p).height(H)).style(move |_| container::Style {
                background: Some(iced::Background::Color(pal.encre)),
                border: iced::Border::default().rounded(8),
                ..Default::default()
            });
        let etiquette = container(
            text(texte_bouton)
                .size(24)
                .font(style::CORPS_GRAS)
                .color(pal.sur_encre)
                .shaping(text::Shaping::Advanced),
        )
        .center_x(L)
        .center_y(H);
        en_relief(
            iced::widget::mouse_area(iced::widget::stack![fond, voile, etiquette])
                .on_press(Msg::Maintien(true))
                .on_release(Msg::Maintien(false))
                .on_exit(Msg::Maintien(false))
                .into(),
            Some(pal.menace_fonce),
        )
    }

    /// Avancement (0 → 1) d'une animation de `duree_ms` jouée une fois depuis l'entrée dans
    /// l'écran ; 1 directement si les animations sont réduites.
    fn avancement(&self, duree_ms: u64) -> f32 {
        if style::animations_reduites() {
            return 1.0;
        }
        (self.depuis.elapsed().as_millis() as f32 / duree_ms as f32).clamp(0.0, 1.0)
    }

    /// Bandeau d'étapes (charte, composant Etapes) : faites en encre avec une coche, en cours
    /// sur laiton pâle bordée de laiton, à venir en encre douce. Masqué hors du parcours.
    fn view_etapes(&self) -> Element<'_, Msg> {
        let actuelle = match self.screen {
            Screen::Choix => 0,
            Screen::Analyse | Screen::MotDePasse(_) => 1,
            Screen::Resume => 2,
            Screen::Sortie | Screen::ConfirmBlanchir => 3,
            Screen::Ecriture => 4,
            Screen::Fin(_) => 5,
            _ => return Space::new().height(0).into(),
        };
        // Libellés fixes, quel que soit le choix : on se repère mieux (review du 22/12/2026).
        let support = if self.src.as_ref().is_some_and(est_optique) {
            "Disque"
        } else {
            "Clé"
        };
        let noms = [
            support,
            "Analyse",
            "Résultat",
            "Sortie",
            "Écriture",
            "Terminé",
        ];
        let pal = style::c();
        let mut r = row![].spacing(6).align_y(Alignment::Center);
        for (i, nom) in noms.iter().enumerate() {
            if i > 0 {
                r = r.push(text("›").size(style::PETIT).color(pal.encre_douce));
            }
            let (lib, coul) = if i < actuelle {
                (format!("✓ {nom}"), pal.encre)
            } else {
                (
                    format!("{} {nom}", i + 1),
                    if i == actuelle {
                        pal.encre
                    } else {
                        pal.encre_douce
                    },
                )
            };
            let t = text(lib)
                .size(style::PETIT)
                .color(coul)
                .font(if i == actuelle {
                    style::CORPS_GRAS
                } else {
                    style::CORPS
                })
                .shaping(text::Shaping::Advanced);
            let c = container(t).padding([4, 12]);
            // Charte v2 : en cours = bloc à tranche laiton, à venir = creusé, faite = à plat.
            r = r.push(if i == actuelle {
                en_relief_ep(
                    c.style(move |_| container::Style {
                        background: Some(style::degrade(pal.bloc_haut, pal.laiton_pale)),
                        border: iced::Border::default()
                            .rounded(8)
                            .width(1)
                            .color(pal.laiton),
                        ..Default::default()
                    })
                    .into(),
                    Some(pal.laiton),
                    3.0,
                    8.0,
                    false,
                )
            } else if i > actuelle {
                c.style(|t| {
                    let mut s = style::creux(t);
                    s.border.color = style::c().trait_;
                    s
                })
                .into()
            } else {
                Element::from(c)
            });
        }
        container(r)
            .padding([6, 30])
            .center_x(Length::Fill)
            .style(move |_| container::Style {
                background: Some(iced::Background::Color(pal.surface_haute)),
                border: iced::Border::default().width(0),
                ..Default::default()
            })
            .into()
    }

    /// Identification : mêmes composants que la saisie du PIN
    /// administrateur (titre, champ en carte, clavier virtuel, message, Annuler / Valider).
    fn view_utilisateur(&self, e: Etape) -> Element<'_, Msg> {
        let auth = utilisateur::identification(self.etat.as_ref())
            == Some(protocole_u::ModeUtilisateurs::Authentification);
        let consigne = match e {
            Etape::Identifiant if self.lecteur_badge && self.attend_badge() => {
                "Posez votre badge ou saisissez votre identifiant, puis votre PIN."
            }
            Etape::Identifiant if self.attend_badge() => {
                "Lecteur de badge non détecté : saisissez votre identifiant, puis votre PIN."
            }
            Etape::Identifiant if auth => "Saisissez votre identifiant, puis votre PIN.",
            Etape::Identifiant => "Saisissez votre identifiant pour utiliser la borne.",
            Etape::Pin => "Saisissez votre PIN (6 à 12 chiffres).",
            Etape::NouveauPin => "Nouveau PIN : 6 à 12 chiffres, ni suite ni chiffre répété.",
            Etape::Confirmation => "Confirmez votre nouveau PIN.",
        };
        // Un message prend la place de la consigne : les boutons ne s'écrasent pas en 1280×768.
        let msg: Element<Msg> = match &self.msg_u {
            Some(m) if self.attente_u => container(
                row![
                    dessin::attente_serveur(self.depuis.elapsed().as_secs_f32()),
                    texte(m)
                ]
                .spacing(14)
                .align_y(Alignment::Center),
            )
            .padding([2, 12])
            .style(style::carte)
            .into(),
            Some(m) => container(texte_c(m, style::c().menace))
                .padding([2, 12])
                .style(style::alerte)
                .into(),
            None => texte(consigne).into(),
        };
        let mut c = column![titre("Identification"), msg];
        if e != Etape::Identifiant {
            c = c.push(petit(&format!("Identifiant : {}", self.identifiant)));
        }
        let c = c
            .push(
                container(
                    text(self.input.shown())
                        .size(30)
                        .shaping(text::Shaping::Advanced),
                )
                .padding(8)
                .width(Length::Fixed(if e == Etape::Identifiant {
                    700.0
                } else {
                    360.0
                }))
                .style(style::creux),
            )
            .push(self.input.view(Msg::Key))
            .push(
                row![
                    bouton("Annuler", Msg::UAnnuler, style::secondaire),
                    bouton("Valider", Msg::UValider, style::primaire),
                ]
                .spacing(30),
            )
            .spacing(10) // tient en 1280×768
            .align_x(Alignment::Center);
        container(c)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into()
    }

    fn view_password(&self, req: &PasswordRequest) -> Element<'_, Msg> {
        // Écran le plus haut (clavier virtuel de 5 rangées) : espacements resserrés pour que les
        // boutons tiennent en 1280×768 avec le bandeau d'étapes.
        let c = column![
            text("Archive protégée par mot de passe")
                .size(36)
                .font(style::TITRE_POLICE)
                .color(style::c().encre),
            petit(&format!(
                "« {} » : saisissez son mot de passe pour en analyser le contenu (essai {} sur {}). Sans mot de passe, l'archive sera refusée.",
                req.archive, req.attempt, req.max_attempts
            )),
            container(
                text(self.input.shown())
                    .size(26)
                    .shaping(text::Shaping::Advanced)
            )
            .padding([6, 14])
            .width(Length::Fixed(700.0))
            .style(style::creux),
            self.input.view(Msg::Key),
            row![
                bouton("Ignorer cette archive", Msg::Ignorer, style::secondaire),
                bouton("Valider", Msg::Valider, style::primaire),
            ]
            .spacing(30),
        ]
        .spacing(8)
        .align_x(Alignment::Center);
        container(c)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into()
    }

    fn view_resume(&self) -> Element<'_, Msg> {
        let Some(a) = &self.analysis else {
            return centre(column![titre("…")]);
        };
        let copied = a.report.copied().count();
        let refused: Vec<_> = a.report.refused().collect();
        // Hauteur en 1280×768-800 : la liste des refus cède la place à la 2e ligne de boutons
        // (clé Ventoy) et à l'avertissement des clés Rufus/Etcher ; les boutons ne s'écrasent pas.
        let optique_src = self.src.as_ref().is_some_and(est_optique);
        // Clé Etcher / Rufus « mode DD » : proposé seulement si l'administrateur a déclaré des
        // images officielles (écart n° 11) ; la borne vérifie l'image avant d'écrire.
        let lecture_seule = source_lecture_seule(self.src.as_ref(), Some(a));
        // Borne réservée à l'entrée : rien n'est réécrit sur la clé lue, rien n'est gravé.
        let copie_seule = utilisateur::entree_seule(self.etat.as_ref());
        let image_possible = !optique_src
            && !copie_seule
            && !lecture_seule
            && a.demarrable_autre
            && !barbacane_parcours::images_officielles(barbacane_parcours::LISTE_IMAGES).is_empty();
        let deux_lignes =
            !copie_seule && !optique_src && !lecture_seule && (a.ventoy || image_possible);
        let avertissement = !copie_seule && !optique_src && !lecture_seule && a.demarrable_autre;
        // Ligne « archives avec des fichiers refusés » (sinon les boutons sont rognés).
        let extraites = a.report.files.iter().any(|f| a.report.is_unpacked(f));
        let hauteur_liste: f32 = 126.0
            - if deux_lignes { 74.0 } else { 0.0 }
            - if avertissement || (lecture_seule && !copie_seule) {
                46.0
            } else {
                0.0
            }
            - if extraites { 40.0 } else { 0.0 };
        let mut list = Column::new().spacing(8);
        let est_menace = |r: &str| r.starts_with("menace détectée");
        let menaces = refused.iter().filter(|f| est_menace(&f.reason)).count();
        for f in &refused {
            let (ic, c) = if est_menace(&f.reason) {
                (ICONE_MENACE, style::c().menace)
            } else {
                (ICONE_ALERTE, style::c().alerte)
            };
            list = list.push(
                row![
                    icone_etat(ic, 26.0, c),
                    column![
                        text(&f.path)
                            .size(style::PETIT)
                            .font(style::MONO)
                            .color(style::c().encre)
                            .shaping(text::Shaping::Advanced),
                        petit(&f.reason)
                    ]
                    .spacing(2)
                ]
                .spacing(12),
            );
        }
        for f in &a.filtered {
            list = list.push(
                column![
                    text(f.trim_start_matches('/'))
                        .size(style::TEXTE_TAILLE)
                        .color(style::c().encre_douce)
                        .shaping(text::Shaping::Advanced),
                    petit("fichier système écarté")
                ]
                .spacing(2),
            );
        }
        let unpacked: Vec<_> = a
            .report
            .files
            .iter()
            .filter(|f| a.report.is_unpacked(f))
            .collect();
        // Verdict (charte) : un seul bandeau, la menace l'emporte sur l'alerte.
        let ecartes = refused.len() - menaces + a.filtered.len();
        let (ic, c, fond, titre_v) = if menaces > 0 {
            (
                ICONE_MENACE,
                style::c().menace,
                style::c().menace_fond,
                nombre(menaces, "menace détectée", "menaces détectées"),
            )
        } else if ecartes > 0 {
            (
                ICONE_ALERTE,
                style::c().alerte,
                style::c().alerte_fond,
                nombre(ecartes, "fichier écarté", "fichiers écartés"),
            )
        } else {
            (
                ICONE_SAIN,
                style::c().sain,
                style::c().sain_fond,
                "Aucune menace détectée".to_string(),
            )
        };
        let verdict = container(
            row![
                if menaces > 0 {
                    dessin::menace(self.avancement(dessin::DUREE_MENACE))
                } else if ecartes > 0 {
                    icone_etat(ic, 48.0, c)
                } else {
                    dessin::sain(self.avancement(420))
                },
                column![
                    text(titre_v).size(36).font(style::TITRE_POLICE).color(c),
                    texte(&format!(
                        "{} à copier · {}",
                        nombre(copied, "fichier sain", "fichiers sains"),
                        nombre(refused.len() + a.filtered.len(), "refusé", "refusés")
                    )),
                ]
                .spacing(2)
            ]
            .spacing(20)
            .align_y(Alignment::Center),
        )
        .padding(if menaces > 0 || ecartes == 0 {
            [2, 28] // objet 3D de 120 px, marges comprises dans l'image
        } else {
            [16, 28]
        })
        .width(Length::Fixed(900.0))
        .style(style::verdict(fond, c));
        let verdict = en_relief_ep(verdict.into(), Some(style::fonce(c)), 6.0, 16.0, true);
        let mut c = column![titre("Résultat de l'analyse"), verdict]
            .spacing(16)
            .align_x(Alignment::Center);
        if let Some(o) = &a.officielle {
            c = c.push(texte(&format!(
                "Image officielle reconnue : {} ({}), empreinte présente dans la liste signée de l'administrateur. Elle sera copiée intacte, sans analyse de son contenu.",
                o.chemin.trim_start_matches('/'),
                barbacane_parcours::go(o.taille)
            )));
            if o.ignores > 0 {
                c = c.push(petit(&format!(
                    "Non copiés pendant ce passage : {} de la clé. Faites-les analyser dans un passage séparé.",
                    nombre(o.ignores, "autre élément", "autres éléments")
                )));
            }
        }
        if !unpacked.is_empty() {
            c = c.push(petit(&format!(
                "{} avec des fichiers refusés : le contenu sain sera copié dans un dossier « <archive>.extrait ».",
                nombre(unpacked.len(), "archive", "archives")
            )));
        }
        if !refused.is_empty() || !a.filtered.is_empty() {
            c = c.push(texte("Ce qui ne passe pas, et pourquoi :")).push(
                container(
                    // Hauteur bornée : les boutons doivent rester visibles en 1280×768.
                    scrollable(list)
                        .height(Length::Fixed(hauteur_liste.max(56.0)))
                        .width(Length::Fixed(900.0)),
                )
                // Liste la plus courte : marges réduites, pour montrer au moins un refus en entier.
                .padding(if hauteur_liste < 56.0 {
                    [8, 16]
                } else {
                    [16, 16]
                })
                .style(style::carte),
            );
        }
        let disque = self.src.as_ref().is_some_and(est_optique);
        let reinscriptible = self.optique.as_ref().is_some_and(|e| e.reinscriptible);
        // Une ligne (libellés courts, tient en 1280 px) ; le blanchiment démarrable d'une clé
        // Ventoy, 5e choix, passe sur une seconde ligne.
        // Charte : l'action principale (Copier) en bas à droite ; l'effacement, le plus loin d'elle.
        let mut actions = row![].spacing(24);
        if !copie_seule && (!disque || reinscriptible) && !lecture_seule && a.officielle.is_none() {
            actions = actions.push(bouton(
                if disque {
                    "Blanchir le disque"
                } else {
                    "Blanchir la clé"
                },
                Msg::Action(Mode::Blanchir),
                style::danger,
            ));
        }
        if !copie_seule && self.optique.is_some() {
            actions = actions.push(bouton(
                "Graver un disque",
                Msg::Action(Mode::Graver),
                style::secondaire,
            ));
        }
        actions = actions
            .push(bouton("Arrêter ici", Msg::Terminer, style::secondaire))
            .push(bouton(
                "Copier vers une clé de sortie",
                Msg::Action(Mode::Copier),
                style::primaire,
            ));
        if avertissement {
            c = c.push(petit(
                "Clé démarrable (image Rufus ou Etcher) : sa partie démarrage ne peut pas être \
                 vérifiée. Un blanchiment la rendra non démarrable ; recréez-la ensuite depuis \
                 une image officielle.",
            ));
        }
        if lecture_seule && !copie_seule {
            c = c.push(petit(LECTURE_SEULE));
        }
        c = c.push(Space::new().height(10)).push(actions);
        if deux_lignes {
            c = c.push(bouton(
                "Blanchir en gardant démarrable",
                Msg::ActionDemarrable,
                style::danger,
            ));
        }
        // Cas le plus haut (clé démarrable, archives, deux lignes de boutons) : resserré, pour tenir
        // en 1280×768 avec le verdict de la charte v2.
        container(c.spacing(if deux_lignes { 9 } else { 16 }))
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into()
    }

    fn view_sortie_disque(&self) -> Element<'_, Msg> {
        let attente = self.src.as_ref().is_some_and(est_optique) && !self.echange_fait;
        let mut c = if attente {
            column![
                titre("Retirez le disque analysé"),
                texte("puis insérez le disque de sortie, réinscriptible, dans le lecteur."),
            ]
        } else {
            column![
                titre("Insérez le disque de sortie"),
                texte("CD-RW, DVD-RW, DVD+RW ou BD-RE, dans le lecteur de la borne."),
            ]
        }
        .spacing(14)
        .align_x(Alignment::Center);
        if let Some(r) = &self.dst_refused {
            c = c.push(
                container(texte(r))
                    .padding(12)
                    .max_width(900)
                    .style(style::alerte),
            );
        }
        let mut go = button(
            text("Effacer ce disque et y graver les fichiers")
                .size(24)
                .font(style::CORPS_GRAS),
        )
        .padding(iced::Padding {
            top: 16.0,
            right: 30.0,
            bottom: 20.0,
            left: 30.0,
        })
        .style(style::danger);
        if let Some(d) = &self.dst {
            c = c.push(carte(column![
                texte(&format!("Disque de sortie : {}", d.description)),
                texte_c(
                    "Son contenu actuel sera entièrement effacé (effacement complet), puis les fichiers \
                     gravés à vitesse réduite et relus pour vérification.",
                    style::c().menace
                ),
            ]));
            go = go.on_press(Msg::Ecrire);
        }
        c = c.push(Space::new().height(20)).push(
            row![
                bouton("Abandonner", Msg::Terminer, style::secondaire),
                bouton("Éjecter le disque", Msg::Ejecter, style::secondaire),
                // Charte (Bouton) : « Effacer » = variante Destructive (fond menace, tranche encre).
                // Charte v2 : désactivé (pas de destination) = à plat, même encombrement (tranche transparente)
                en_relief(
                    go.into(),
                    Some(if self.dst.is_some() {
                        style::c().menace_fonce
                    } else {
                        iced::Color::TRANSPARENT
                    })
                )
            ]
            .spacing(30),
        );
        centre(c)
    }

    fn view_sortie(&self) -> Element<'_, Msg> {
        if self.mode == Mode::Graver {
            return self.view_sortie_disque();
        }
        // Charte : la clé de confiance (laiton) arrive de la droite, le sceau vert la confirme.
        let scene = if self.dst.is_some() {
            dessin::insertion(true, self.avancement(600))
        } else {
            Space::new().height(0).into()
        };
        let mut c = column![
            scene,
            titre(if self.dst.is_some() {
                "Clé de sortie détectée"
            } else {
                "Insérez la clé de sortie"
            }),
        ]
        .spacing(14)
        .align_x(Alignment::Center);
        if self.dst.is_none() {
            c = c.push(texte(if self.sorties.iter().any(|(_, r)| r.is_none()) {
                "Vérification du support branché…"
            } else {
                "sur le port de sortie de la borne."
            }));
            if self.hors_port && self.surveille_ports() {
                c = c.push(alerte("Appareil de stockage sur un port non prévu. Pour une clé, utilisez le port de sortie."));
            }
        }
        if let Some(r) = &self.dst_refused {
            c = c.push(
                container(texte(r))
                    .padding(12)
                    .max_width(900)
                    .style(style::alerte),
            );
        }
        if let Some(r) = &self.format_refus {
            c = c.push(
                container(texte(r))
                    .padding(12)
                    .max_width(900)
                    .style(style::alerte),
            );
        }
        let mut formats = row![texte("Format de la clé :")]
            .spacing(14)
            .align_y(Alignment::Center);
        for f in [FsType::Exfat, FsType::Ntfs, FsType::Fat] {
            let libelle = if f == FsType::Exfat {
                "exFAT (recommandé)".to_string()
            } else {
                barbacane_parcours::nom_format(f).to_string()
            };
            formats = formats.push(bouton(
                &libelle,
                Msg::Format(f),
                if f == self.format {
                    style::primaire
                } else {
                    style::secondaire
                },
            ));
        }
        c = c.push(formats);
        let mut go = button(
            text("Effacer cette clé et y copier les fichiers")
                .size(24)
                .font(style::CORPS_GRAS),
        )
        .padding(iced::Padding {
            top: 16.0,
            right: 30.0,
            bottom: 20.0,
            left: 30.0,
        })
        .style(style::danger);
        if let Some(d) = &self.dst {
            c = c.push(carte(column![
                texte(&format!(
                    "Clé de sortie : {}",
                    barbacane_parcours::describe(d)
                )),
                texte_c(
                    "Son contenu actuel sera entièrement effacé.",
                    style::c().menace
                ),
            ]));
            go = go.on_press(Msg::Ecrire);
        }
        c = c.push(Space::new().height(20)).push(
            row![
                bouton("Abandonner", Msg::Terminer, style::secondaire),
                // Charte (Bouton) : « Effacer » = variante Destructive (fond menace, tranche encre).
                // Charte v2 : désactivé (pas de destination) = à plat, même encombrement (tranche transparente)
                en_relief(
                    go.into(),
                    Some(if self.dst.is_some() {
                        style::c().menace_fonce
                    } else {
                        iced::Color::TRANSPARENT
                    })
                )
            ]
            .spacing(30),
        );
        centre(c)
    }
}

// ---------------------------------------------------------------- briques

// Une seule ligne en 1280 px : une deuxième rogne les boutons du résultat.
const LECTURE_SEULE: &str = "Support en lecture seule (CD, DVD ou port de lecture) : il ne peut pas être blanchi. \
     Copiez les fichiers sains vers une clé.";

/// Erreurs brutes d'usbsas (en anglais) traduites en consigne compréhensible (charte : dire ce
/// qui s'est passé et quoi faire). Le texte d'origine reste entre parenthèses pour le support.
fn explique_erreur(e: &str) -> String {
    if e.contains("Not enough space") {
        format!(
            "l'espace de travail de la borne est insuffisant pour analyser ce contenu. \
             Une image d'installation officielle (Windows, Debian…) \
             peut passer si l'administrateur l'a déclarée dans la liste signée ({e})"
        )
    } else if e.contains("Remote server error") {
        format!(
            "l'analyseur n'a pas pu traiter le contenu de la clé (espace de travail plein ou \
             service redémarré). Réessayez ; si l'erreur revient, prévenez l'administrateur \
             avec l'export des journaux ({e})"
        )
    } else {
        e.to_string()
    }
}

/// Écran d'erreur d'une analyse : explication, puis une seule fois « rien copié, rien effacé »
/// (les refus du parcours finissent déjà par « Rien n'a été copié. » : ni « copié.. » ni
/// phrase redite, campagne 950 du 08/12).
fn message_echec_analyse(e: &str) -> String {
    let x = explique_erreur(e);
    let x = x.trim_end().trim_end_matches('.');
    match x.strip_suffix("Rien n'a été copié") {
        Some(debut) => format!(
            "L'analyse n'a pas pu aboutir : {debut}Aucun fichier n'a été copié, rien n'a été effacé."
        ),
        None => format!(
            "L'analyse n'a pas pu aboutir : {x}. Aucun fichier n'a été copié, rien n'a été effacé."
        ),
    }
}

/// Texte trop long pour sa place : coupé, avec « … ».
pub fn court(t: &str, max: usize) -> String {
    if t.chars().count() <= max {
        return t.into();
    }
    t.chars().take(max - 1).chain(['…']).collect()
}

/// Nombre et nom accordés : « 0 menace », « 1 menace », « 4 menaces ».
pub fn nombre(n: usize, un: &str, plusieurs: &str) -> String {
    format!("{n} {}", if n < 2 { un } else { plusieurs })
}

pub fn centre<'a>(c: Column<'a, Msg>) -> Element<'a, Msg> {
    container(c.spacing(16).align_x(Alignment::Center))
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .into()
}

/// Logo en relief (version nuit sur le bandeau encre).
const LOGO_NUIT: &[u8] = include_bytes!("../ressources/icones/barbacane-relief-nuit.svg");
pub const ICONE_SAIN: &[u8] = include_bytes!("../ressources/icones/shield-check.svg");
pub const ICONE_ALERTE: &[u8] = include_bytes!("../ressources/icones/triangle-alert.svg");
pub const ICONE_MENACE: &[u8] = include_bytes!("../ressources/icones/octagon-x.svg");

/// Image SVG embarquée, carrée.
pub fn icone<'a>(svg: &'static [u8], taille: f32) -> Element<'a, Msg> {
    iced::widget::svg(iced::widget::svg::Handle::from_memory(svg))
        .width(taille)
        .height(taille)
        .into()
}

/// Icône au trait (Lucide) colorée selon l'état.
pub fn icone_etat<'a>(svg: &'static [u8], taille: f32, c: iced::Color) -> Element<'a, Msg> {
    iced::widget::svg(iced::widget::svg::Handle::from_memory(svg))
        .width(taille)
        .height(taille)
        .style(move |_, _| iced::widget::svg::Style { color: Some(c) })
        .into()
}

fn alerte<'a>(t: &str) -> Element<'a, Msg> {
    container(texte(t))
        .padding(12)
        .max_width(900)
        .style(style::alerte)
        .into()
}

/// Borne en ligne : file des rapports de passage pleine (état d'admind). Toujours faux hors
/// ligne (aucun champ « serveur »).
pub fn file_passages_pleine(etat: Option<&serde_json::Value>) -> bool {
    etat.is_some_and(|e| e["serveur"]["file_pleine"] == serde_json::Value::Bool(true))
}

/// Pied de page : « station blanche hors ligne » (v1), sauf sur une borne en ligne dont
/// l'agent est actif (il publie son état).
pub fn mention_station(etat: &serde_json::Value) -> &'static str {
    if etat["serveur"]["agent"].is_object() {
        "station blanche en ligne"
    } else {
        "station blanche hors ligne"
    }
}

pub fn titre<'a>(t: &str) -> Element<'a, Msg> {
    text(t.to_string())
        .size(style::TITRE)
        .font(style::TITRE_POLICE)
        .color(style::c().encre)
        .shaping(text::Shaping::Advanced)
        .into()
}

pub fn texte<'a>(t: &str) -> Element<'a, Msg> {
    text(t.to_string())
        .size(style::TEXTE_TAILLE)
        .shaping(text::Shaping::Advanced)
        .into()
}

pub fn texte_c<'a>(t: &str, c: iced::Color) -> Element<'a, Msg> {
    text(t.to_string())
        .size(style::TEXTE_TAILLE)
        .color(c)
        .shaping(text::Shaping::Advanced)
        .into()
}

pub fn petit<'a>(t: &str) -> Element<'a, Msg> {
    text(t.to_string())
        .size(style::PETIT)
        .color(style::c().encre_douce)
        .shaping(text::Shaping::Advanced)
        .into()
}

pub fn carte<'a>(c: Column<'a, Msg>) -> Element<'a, Msg> {
    container(c.spacing(10))
        .padding(20)
        .style(style::carte)
        .into()
}

pub fn bouton<'a>(
    t: &str,
    m: Msg,
    s: fn(&iced::Theme, button::Status) -> button::Style,
) -> Element<'a, Msg> {
    // Charte : 24 px gras, cible d'au moins 64 px (72 px visés en 1080p)
    en_relief(
        button(
            text(t.to_string())
                .size(24)
                .font(style::CORPS_GRAS)
                .shaping(text::Shaping::Advanced),
        )
        .padding(iced::Padding {
            top: 16.0,
            right: 32.0,
            bottom: 20.0,
            left: 32.0,
        }) // police : plus de marge en haut des lettres
        .style(s)
        .on_press(m)
        .into(),
        style::tranche(s),
    )
}

/// Relief de la charte v2 (niveau 2, « bloc ») : tranche NETTE de 4 px sous le bloc (la lumière vient
/// d'en haut à gauche, l'épaisseur se voit dessous) et ombre portée de 3 px. Une tranche
/// transparente garde l'encombrement d'un bouton désactivé (à plat).
pub fn en_relief<'a>(b: Element<'a, Msg>, tranche: Option<iced::Color>) -> Element<'a, Msg> {
    en_relief_ep(b, tranche, 4.0, 8.0, true)
}

/// Tranche nette de `epaisseur` px sous `b`. `ombre` : avec l'ombre portée (boutons et panneaux, pas
/// les touches du clavier). Tranche et ombre sont des calques OPAQUES, jamais une `iced::Shadow` :
/// tiny-skia la redessine hors de la zone rafraîchie, elle s'assombrit à chaque survol.
pub fn en_relief_ep<'a, M: 'a>(
    b: Element<'a, M>,
    tranche: Option<iced::Color>,
    epaisseur: f32,
    rayon: f32,
    ombre: bool,
) -> Element<'a, M> {
    let Some(t) = tranche else { return b };
    let portee = if ombre { 3.0 } else { 0.0 };
    let base = container(b).padding(iced::Padding {
        bottom: epaisseur + portee,
        ..iced::Padding::ZERO
    });
    let plaque = |couleur: iced::Color, marge: iced::Padding| {
        container(
            container(Space::new().width(Length::Fill).height(Length::Fill)).style(move |_| {
                container::Style {
                    background: Some(iced::Background::Color(couleur)),
                    border: iced::Border::default().rounded(rayon),
                    ..Default::default()
                }
            }),
        )
        .padding(marge)
        .width(Length::Fill)
        .height(Length::Fill)
    };
    let mut pile = iced::widget::Stack::new().push(base).push_under(plaque(
        t,
        iced::Padding {
            top: epaisseur,
            bottom: portee,
            ..iced::Padding::ZERO
        },
    ));
    if ombre && t.a > 0.0 {
        pile = pile.push_under(plaque(
            style::ombre_portee(),
            iced::Padding {
                top: epaisseur + portee,
                left: 2.0,
                right: 2.0,
                bottom: 0.0,
            },
        ));
    }
    pile.into()
}

fn grand_choix<'a>(t: &str, d: &str, m: Msg) -> Element<'a, Msg> {
    let b = button(
        column![
            text(t.to_string()).size(style::SOUS_TITRE),
            text(d.to_string())
                .size(style::PETIT)
                .align_x(Alignment::Center)
                .width(Length::Fill)
        ]
        .spacing(14)
        .align_x(Alignment::Center),
    )
    .padding(30)
    // Largeur partagée : trois choix (clé + lecteur optique) tiennent sur un écran de 1280 px.
    .width(Length::FillPortion(1))
    .style(style::primaire)
    .on_press(m);
    // La carte remplit sa part de largeur : le relief l'accompagne.
    container(en_relief(b.into(), style::tranche(style::primaire)))
        .width(Length::FillPortion(1))
        .into()
}

/// Pose un écran sur le sol de la charte (dégradé en bandes, voir `style::sol`).
fn sur_sol<'a>(ecran: impl Into<Element<'a, Msg>>) -> Element<'a, Msg> {
    let bandes = (0..style::BANDES_SOL).map(|i| {
        container(Space::new())
            .style(move |_| style::sol(i))
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    });
    iced::widget::stack![
        iced::widget::Column::with_children(bandes),
        container(ecran)
            .style(style::fond)
            .width(Length::Fill)
            .height(Length::Fill)
    ]
    .into()
}

/// clamd met jusqu'à une minute environ à charger sa base, au démarrage de la borne : pas une panne.
const ANTIVIRUS_CHARGE: std::time::Duration = std::time::Duration::from_secs(120);

/// Après ce délai sur l'accueil (s), l'emblème cesse de pivoter (charte v2, animations.md).
const VEILLE_EMBLEME: f32 = 120.0;
/// Image de face de la séquence embleme-pivot (lacet 0°, milieu de −22° → +22°).
const EMBLEME_DE_FACE: u32 = 12;

/// Délai sans activité avant l'écran de veille.
const VEILLE: std::time::Duration = std::time::Duration::from_secs(600);
/// Session laissée sans action après l'analyse (S-08) : retour à l'accueil et effacement.
const INACTIVITE: std::time::Duration = std::time::Duration::from_secs(600);

/// Écran d'après l'analyse (des fichiers sains sont préparés) resté sans action pendant
/// [`INACTIVITE`] : la session est abandonnée (S-08). Jamais pendant une lecture ou une écriture.
/// Utilisateur identifié puis parti avant l'analyse : abandonnée aussi, son nom ne reste pas offert.
fn session_abandonnee(ecran: &Screen, identifie: bool, duree: std::time::Duration) -> bool {
    (matches!(
        ecran,
        Screen::Resume
            | Screen::Sortie
            | Screen::ConfirmBlanchir
            | Screen::Fin(_)
            | Screen::Erreur { .. }
    ) || identifie && matches!(ecran, Screen::Choix))
        && duree >= INACTIVITE
}

/// Décalage du logo de veille (-0,8‥0,8 en largeur et en hauteur), lent et sans saut.
fn position_veille(t: f32) -> (f32, f32) {
    (0.8 * (t / 37.0).sin(), 0.8 * (t / 53.0).cos())
}

#[cfg(test)]
mod tests_retour_accueil {
    use super::*;

    fn cle(busnum: u32, devnum: u32, src: bool) -> UsbDevice {
        UsbDevice {
            busnum,
            devnum,
            is_src: src,
            ..Default::default()
        }
    }

    #[test]
    fn arreter_ici_ecarte_la_cle_encore_branchee() {
        let c = cle(1, 4, true);
        let mut d = Devices::default();
        d.usb.push((1, c.clone()));
        assert!(App::same(&cle_a_ecarter(Some(&c), &d).unwrap(), &c));
        // Clé déjà retirée : rien à écarter, la prochaine clé est détectée normalement.
        assert!(cle_a_ecarter(Some(&c), &Devices::default()).is_none());
        assert!(cle_a_ecarter(None, &d).is_none());
        // Une autre clé branchée n'est pas écartée.
        assert!(cle_a_ecarter(Some(&cle(2, 9, true)), &d).is_none());
        // Disque optique : suivi par disque_ecarte, pas par cle_ecartee.
        let o = barbacane_parcours::optique("CD");
        assert!(cle_a_ecarter(Some(&o), &d).is_none());
    }
}

#[cfg(test)]
mod tests_hors_service {
    use super::*;

    #[test]
    fn panne_annoncee_des_l_accueil_puis_cle_reprise() {
        let mut a = App::new(Config::default()).0;
        a.screen = Screen::Accueil;
        a.etat = Some(serde_json::json!({}));
        assert!(a.hors_service().is_none() && !a.surveille_ports());
        let _ = a.maj(Msg::SessionRenouvelee(Err("antivirus muet".into())));
        assert!(a.hors_service().is_some());
        // Clé insérée pendant la panne : pas de choix proposé, puis prise en compte au retour.
        let mut d = Devices::default();
        let cle = UsbDevice {
            is_src: true,
            ..Default::default()
        };
        d.usb.push((1, cle));
        a.on_devices(d);
        assert!(matches!(a.screen, Screen::Accueil));
        let _ = a.maj(Msg::SessionRenouvelee(Ok(())));
        assert!(a.hors_service().is_none());
        assert!(!matches!(a.screen, Screen::Accueil));
        a.screen = Screen::Accueil;
        a.etat = Some(serde_json::json!({"usage": {"port_entree": true}}));
        assert!(a.surveille_ports());
        a.etat = Some(serde_json::json!({"usage": {"ports_perdus": true}}));
        assert!(a.hors_service().is_some() && !a.surveille_ports());
    }

    /// Le chargement au démarrage n'est pas une panne ; une panne garde sa date de début.
    #[test]
    fn antivirus_muet_depuis_sa_premiere_absence() {
        let mut a = App::new(Config::default()).0;
        let mut etat = |clamav: &str| {
            let v = serde_json::json!({"versions": {"clamav": clamav}});
            let _ = a.maj(Msg::Etat(Ok(v)));
            a.antivirus_muet
        };
        let debut = etat("indisponible");
        assert!(debut.is_some_and(|d| d.elapsed() < ANTIVIRUS_CHARGE));
        assert_eq!(etat("indisponible"), debut);
        assert!(etat("ClamAV 1.4.3").is_none());
    }
}

#[cfg(test)]
mod tests_lecture_seule {
    use super::*;

    /// Le lecteur DW316 reste branché pendant une copie : jamais proposé, dans les deux cas.
    #[test]
    fn lecteur_optique_usb_jamais_cle_de_sortie() {
        let usb = |devnum, is_dst| UsbDevice {
            busnum: 1,
            devnum,
            is_src: true,
            is_dst,
            ..Default::default()
        };
        let branches = |l: &[&UsbDevice]| Devices {
            usb: l.iter().map(|u| (u.devnum.into(), (*u).clone())).collect(),
            ..Default::default()
        };
        let (src, cle) = (usb(1, true), usb(2, true));
        // Annoncé comme lecteur optique (08:02:50) : pas même candidat
        let declare = usb(3, false);
        let d = branches(&[&src, &declare]);
        assert_eq!(choisir_sortie(&d, Some(&src), &[]), Sortie::Aucune);
        // Annoncé comme une clé (08:06:50) : interrogé, puis refusé
        let deguise = usb(4, true);
        let d = branches(&[&src, &deguise]);
        let choix = |d: &Devices, s: &[_]| choisir_sortie(d, Some(&src), s);
        assert_eq!(choix(&d, &[]), Sortie::AVerifier(deguise.clone()));
        assert_eq!(choix(&d, &[(deguise.clone(), None)]), Sortie::EnCours);
        let refuse = (deguise.clone(), Some(false));
        assert_eq!(choix(&d, std::slice::from_ref(&refuse)), Sortie::Refusee);
        // Une vraie clé branchée à côté est proposée, une fois vérifiée
        let d = branches(&[&src, &deguise, &cle]);
        assert_eq!(
            choix(&d, std::slice::from_ref(&refuse)),
            Sortie::AVerifier(cle.clone())
        );
        let ok = (cle.clone(), Some(true));
        assert_eq!(choix(&d, &[refuse, ok]), Sortie::Prete(cle));
    }

    fn analyse(lecture_seule: bool) -> Analysis {
        Analysis {
            uid: String::new(),
            report: barbacane_parcours::Report {
                id: String::new(),
                status: String::new(),
                files: Vec::new(),
            },
            filtered: Vec::new(),
            ventoy: false,
            demarrable_autre: false,
            lecture_seule,
            officielle: None,
        }
    }

    /// CD dans un lecteur USB (Dell DW316) : « Blanchir la clé » était proposé, puis échouait.
    #[test]
    fn lecteur_optique_usb_jamais_blanchi() {
        let usb = |is_dst| UsbDevice {
            is_src: true,
            is_dst,
            ..Default::default()
        };
        // Annoncé comme lecteur optique (08:02:50) : connu dès le branchement
        assert!(source_lecture_seule(Some(&usb(false)), None));
        // Annoncé comme une clé (08:06:50) : reconnu à ses secteurs, après l'analyse
        assert!(!source_lecture_seule(Some(&usb(true)), None));
        assert!(source_lecture_seule(Some(&usb(true)), Some(&analyse(true))));
        // Vraie clé et lecteur interne : inchangés
        assert!(!source_lecture_seule(
            Some(&usb(true)),
            Some(&analyse(false))
        ));
        let interne = barbacane_parcours::optique("CD-R");
        assert!(!source_lecture_seule(Some(&interne), Some(&analyse(false))));
    }
}

#[cfg(test)]
mod tests_message_analyse {
    use super::*;

    #[test]
    fn refus_sans_point_double_ni_phrase_redite() {
        let refus = barbacane_parcours::verifier_analyse(
            &barbacane_parcours::Inventaire {
                images: 4_400_000_000,
                ..Default::default()
            },
            None,
        )
        .unwrap_err()
        .to_string();
        let m = message_echec_analyse(&refus);
        assert!(!m.contains(".."), "{m}");
        assert_eq!(m.matches("copié").count(), 1, "{m}");
        assert!(
            m.starts_with("L'analyse n'a pas pu aboutir : image disque trop volumineuse")
                && m.contains("4,4 Go d'images (plafond 4,0 Go")
                && m.ends_with(
                    "peut passer au-delà. Aucun fichier n'a été copié, rien n'a été effacé."
                ),
            "{m}"
        );
        // Erreur brute d'usbsas : traduite, puis la même fin, une seule fois
        let m = message_echec_analyse("Not enough space");
        assert!(!m.contains("..") && m.matches("copié").count() == 1, "{m}");
        let m = message_echec_analyse("erreur inconnue");
        assert_eq!(
            m,
            "L'analyse n'a pas pu aboutir : erreur inconnue. Aucun fichier n'a été copié, rien n'a été effacé."
        );
    }
}

#[cfg(test)]
mod tests_session {
    use super::*;

    #[test]
    fn session_abandonnee_apres_l_analyse_seulement() {
        let longtemps = INACTIVITE + std::time::Duration::from_secs(1);
        for e in [
            Screen::Resume,
            Screen::Sortie,
            Screen::ConfirmBlanchir,
            Screen::Fin(3),
        ] {
            assert!(session_abandonnee(&e, false, longtemps));
            assert!(!session_abandonnee(
                &e,
                true,
                std::time::Duration::from_secs(30)
            ));
        }
        // Lecture, analyse, écriture : jamais interrompues ; accueil : rien à effacer de plus.
        for e in [
            Screen::Analyse,
            Screen::Ecriture,
            Screen::Accueil,
            Screen::Choix,
        ] {
            assert!(!session_abandonnee(&e, false, longtemps * 10));
        }
        assert!(session_abandonnee(&Screen::Choix, true, longtemps));
        assert!(!session_abandonnee(&Screen::Analyse, true, longtemps * 10));
    }
}

#[cfg(test)]
mod tests_veille {
    #[test]
    fn logo_reste_a_l_ecran() {
        for i in 0..10_000 {
            let (x, y) = super::position_veille(i as f32);
            assert!((-0.8..=0.8).contains(&x) && (-0.8..=0.8).contains(&y));
        }
    }
}

#[cfg(test)]
mod tests_passages {
    use serde_json::json;

    #[test]
    fn hors_service_seulement_en_ligne_et_file_pleine() {
        assert!(!super::file_passages_pleine(None));
        // Borne hors ligne (v1) : aucun champ « serveur », jamais hors service par ce biais.
        assert!(!super::file_passages_pleine(Some(
            &json!({"pin_set": true})
        )));
        assert!(!super::file_passages_pleine(Some(
            &json!({"serveur": {"file_pleine": false}})
        )));
        assert!(super::file_passages_pleine(Some(
            &json!({"serveur": {"file_pleine": true}})
        )));
    }
}
