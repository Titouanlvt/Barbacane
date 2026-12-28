//! Écrans du mode administrateur (PIN au clavier virtuel). Toutes les
//! actions sont exécutées par barbacane-admind, qui vérifie le jeton.

use crate::app::{App, Msg, Screen, bouton, carte, petit, texte, texte_c, titre};
use crate::keyboard::{Input, Key};
use crate::style;
use crate::worker::Cmd;
use barbacane_parcours::proto::common::UsbDevice;
use iced::widget::{Column, Space, column, container, row, scrollable, text};
use iced::{Alignment, Element, Length, Task};
use serde_json::{Value, json};

#[derive(Debug, Clone, PartialEq)]
pub enum Page {
    /// PIN nominatifs : identifiant du compte (de la Console, ou créé sur la borne autonome)
    Identifiant,
    Pin,
    Menu,
    Etat,
    MiseAJour,
    Export,
    Enrolement,
    /// Borne autonome seulement : borne réservée à l'entrée, ports par rôle
    Usage,
    Limites,
    /// Borne autonome seulement : comptes administrateurs
    Comptes,
    /// Borne autonome seulement : utilisateurs qui transfèrent, identification, badges
    Utilisateurs,
    /// Identifiant du compte à créer, puis son PIN ([`Page::NouveauPin`])
    CompteNouveau,
    NouveauPin,
    /// Thème Jour / Nuit (valeur enregistrée « pierre » / « nuit »), animations réduites
    Affichage,
    /// Borne autonome seulement : réglage de l'heure
    Heure,
    /// Borne autonome seulement : profil de sécurité et comparaison avec les textes
    Profil,
    /// Crédits : projets sur lesquels repose Barbacane
    APropos,
    /// Borne en ligne seulement : liaison avec le serveur de gestion
    Serveur,
    /// Borne en ligne seulement : saisie du jeton d'enrôlement
    Jeton,
    /// Clé de secours saisie pour sceller de nouveau le disque au TPM
    Resceller,
    /// Borne hors ligne : état du disque, création de la clé de secours
    Disque,
    /// Borne hors ligne : clé de secours, affichée une seule fois
    CleSecours,
    Confirmer(&'static str),
}

#[derive(Debug, Clone)]
pub enum AdminMsg {
    Ouvrir,
    Key(Key),
    Login,
    /// Identifiant saisi : passer au PIN
    IdentifiantSuivant,
    Aller(Page),
    Quitter,
    Resp(&'static str, Result<Value, String>),
    /// Lire la clé admin (via usbsas) puis appliquer la mise à jour
    LireMaj,
    /// Exporter ce qui ne l'a pas encore été, ou tout
    Exporter(bool),
    /// Durée de conservation (années)
    Conservation(u64),
    /// Date et heure saisies : à régler par admind
    ReglerHeure,
    Profil(&'static str),
    /// Rôle (« entree » ou « sortie ») et clé
    Enroler(&'static str, UsbDevice),
    EntreeSeule(bool),
    LibererPorts,
    /// Port où la clé est branchée, pour ce rôle
    Port(&'static str, UsbDevice),
    Retirer(Value),
    ModeEnrole(bool),
    AntivirusNeuf(bool),
    Limite(&'static str, i64),
    EnregistrerLimites,
    EnregistrerPin,
    /// Identifiant du nouveau compte saisi : passer à son PIN
    CompteSuivant,
    RetirerCompte(String),
    /// Créer un utilisateur (et non un administrateur)
    NouvelUtilisateur,
    /// Réglage ou action de la page « Utilisateurs » : la liste est relue ensuite
    Utilisateur(Value),
    Executer(&'static str),
    /// Thème (« pierre » ou « nuit ») et animations réduites
    Affichage(&'static str, bool),
    /// Borne en ligne : jeton saisi, à déposer par admind
    EnregistrerJeton,
    /// Borne en ligne : vérifier et appliquer la mise à jour reçue du serveur
    AppliquerMajServeur,
    /// Relire l'état (page Serveur)
    Actualiser,
    /// Clé de secours saisie, disque à sceller de nouveau au TPM
    Resceller,
}

pub struct AdminUi {
    socket: String,
    pub page: Page,
    token: Option<String>,
    input: Input,
    first_pin: Option<zeroize::Zeroizing<String>>,
    /// Identifiant saisi (PIN nominatifs)
    identifiant: String,
    /// Administrateur connecté (identifiant, ou `pin-partage`)
    administrateur: Option<String>,
    /// Compte en cours de création (None : c'est son propre PIN que l'on change)
    nouveau: Option<String>,
    /// Le compte en cours de création est celui d'un utilisateur
    pour_utilisateur: bool,
    /// Comptes de la borne (administrateurs ou utilisateurs), demandés à l'ouverture de la page
    comptes: Vec<Value>,
    message: Option<(bool, String)>,
    /// Texte de l'accusé « Jeton enregistré… » : retiré dès que l'agent a quitté l'état
    /// « non enrôlée » (défaut du labo 21/11 : il restait affiché sur la borne connectée).
    message_jeton: Option<String>,
    limits: Value,
    /// Clé de secours à noter : effacée dès que l'écran est quitté
    cle_secours: Option<zeroize::Zeroizing<String>>,
    busy: bool,
}

impl AdminUi {
    pub fn new(socket: String) -> Self {
        AdminUi {
            socket,
            page: Page::Pin,
            token: None,
            input: Input::digits(12),
            first_pin: None,
            identifiant: String::new(),
            administrateur: None,
            nouveau: None,
            pour_utilisateur: false,
            comptes: Vec::new(),
            message: None,
            message_jeton: None,
            limits: json!({}),
            cle_secours: None,
            busy: false,
        }
    }

    /// Nouvel état d'admind : l'accusé du jeton devient périmé dès que l'enrôlement avance.
    pub fn apres_etat(&mut self, etat: &Value) {
        let mode = etat["serveur"]["agent"]["mode"].as_str();
        if self.message_jeton.is_some() && mode.is_some_and(|m| m != "non_enrolee") {
            let j = self.message_jeton.take();
            if self.message.as_ref().map(|(_, t)| t) == j.as_ref() {
                self.message = None;
            }
        }
    }

    /// Comptes de la page affichée.
    fn lire_comptes(&mut self) -> Task<Msg> {
        let op = if self.page == Page::Utilisateurs {
            "utilisateurs"
        } else {
            "comptes"
        };
        self.call("comptes", json!({"op": op}))
    }

    fn call(&mut self, tag: &'static str, mut req: Value) -> Task<Msg> {
        if let Some(t) = &self.token {
            req["token"] = json!(t);
        }
        self.busy = true;
        Task::perform(crate::admin::call(self.socket.clone(), req), move |r| {
            Msg::Admin(AdminMsg::Resp(tag, r))
        })
    }
}

/// PIN nominatifs : borne en ligne qui en a reçu du serveur, ou comptes créés sur la borne.
pub fn nominatif(etat: &Value) -> bool {
    etat["pin_mode"] == "nominatif" || etat["pin_mode"] == "local"
}

/// Première page de connexion : identifiant (PIN nominatifs) ou PIN partagé.
fn page_connexion(a: &mut AdminUi, nominatif: bool) {
    a.administrateur = None;
    if nominatif {
        a.page = Page::Identifiant;
        a.input = Input {
            visible: true,
            ..Input::text(32)
        };
    } else {
        a.page = Page::Pin;
        a.input = Input::digits(12);
    }
}

pub fn update(app: &mut App, m: AdminMsg) -> Task<Msg> {
    let nomin = app.etat.as_ref().is_some_and(nominatif);
    let a = &mut app.admin;
    match m {
        AdminMsg::Ouvrir => {
            page_connexion(a, nomin);
            a.identifiant.clear();
            a.cle_secours = None;
            a.message = None;
            app.screen = Screen::Admin;
            return app.refresh_etat();
        }
        AdminMsg::Key(k) => a.input.press(k),
        AdminMsg::IdentifiantSuivant => {
            a.identifiant = a.input.value.trim().to_lowercase();
            a.page = Page::Pin;
            a.input = Input::digits(12);
            a.message = None;
        }
        AdminMsg::Login => {
            let pin = a.input.value.to_string();
            let id = std::mem::take(&mut a.identifiant);
            page_connexion(a, nomin);
            return a.call(
                "login",
                json!({"op": "login", "identifiant": id, "pin": pin}),
            );
        }
        AdminMsg::Aller(p) => {
            a.message = None;
            a.cle_secours = None;
            a.input = if p == Page::Jeton {
                Input {
                    visible: true,
                    ..Input::text(40)
                }
            } else if p == Page::Heure {
                Input {
                    visible: true,
                    ..Input::digits(12)
                }
            } else if p == Page::Resceller {
                Input {
                    visible: true,
                    ..Input::text(71)
                }
            } else {
                Input::digits(12)
            };
            a.first_pin = None;
            a.nouveau = None;
            a.pour_utilisateur = false;
            if p == Page::Comptes || p == Page::Utilisateurs {
                a.page = p;
                a.comptes.clear();
                return Task::batch([a.lire_comptes(), app.refresh_etat()]);
            }
            if p == Page::CompteNouveau {
                a.input = Input {
                    visible: true,
                    ..Input::text(32)
                };
            }
            if p == Page::Limites {
                a.limits = app
                    .etat
                    .as_ref()
                    .map(|e| e["limits"].clone())
                    .unwrap_or(json!({}));
            }
            a.page = p;
            return app.refresh_etat();
        }
        AdminMsg::Quitter => {
            let t = if a.token.is_some() {
                a.call("logout", json!({"op": "logout"}))
            } else {
                Task::none()
            };
            a.token = None;
            app.screen = Screen::Accueil;
            return Task::batch([t, app.refresh_etat()]);
        }
        AdminMsg::Resp(tag, r) => {
            a.busy = false;
            match (tag, r) {
                ("login", Ok(v)) => {
                    a.token = v["token"].as_str().map(str::to_string);
                    a.administrateur = v["administrateur"].as_str().map(str::to_string);
                    a.message = None;
                    // Imposé par admind, qui refuse tout le reste.
                    a.page = match v["a_faire"].as_str() {
                        Some("creer_compte") => {
                            a.message = Some((
                                true,
                                "Le profil de la borne impose un compte par administrateur : créez le vôtre.".into(),
                            ));
                            a.comptes.clear();
                            Page::Comptes
                        }
                        Some("changer_pin") => {
                            a.nouveau = None;
                            a.first_pin = None;
                            a.input = Input::digits(12);
                            a.message = Some((
                                true,
                                "Votre PIN est provisoire : choisissez le vôtre (6 chiffres minimum)."
                                    .into(),
                            ));
                            Page::NouveauPin
                        }
                        _ => Page::Menu,
                    };
                }
                ("logout", _) => (),
                ("comptes", Ok(v)) => {
                    a.comptes = v["comptes"]
                        .as_array()
                        .or(v["utilisateurs"].as_array())
                        .cloned()
                        .unwrap_or_default();
                }
                ("compte", Ok(v)) => {
                    if let Some(id) = v["administrateur"].as_str() {
                        a.administrateur = Some(id.into());
                    }
                    a.message = v["message"].as_str().map(|m| (true, m.into()));
                    a.nouveau = None;
                    a.page = Page::Comptes;
                    return Task::batch([a.lire_comptes(), app.refresh_etat()]);
                }
                ("utilisateur", Ok(v)) => {
                    a.message = v["message"].as_str().map(|m| (true, m.into()));
                    a.nouveau = None;
                    a.pour_utilisateur = false;
                    a.page = Page::Utilisateurs;
                    return Task::batch([a.lire_comptes(), app.refresh_etat()]);
                }
                ("disque_cle_secours", Ok(v)) => {
                    a.message = None;
                    a.cle_secours = v["cle"].as_str().map(|c| c.to_string().into());
                    a.page = Page::CleSecours;
                    return app.refresh_etat();
                }
                ("prepare_export", Ok(_)) => {
                    // Fichiers prêts : écriture sur la clé admin via usbsas.
                    let dst: Vec<_> = app.devices.destinations().map(|(_, d)| d.clone()).collect();
                    match dst.is_empty() {
                        false => {
                            app.admin.busy = true;
                            app.admin.message =
                                Some((true, "Écriture des journaux sur la clé…".into()));
                            if let Some(tx) = app_cmd(app) {
                                let _ = tx.send(Cmd::Export { dst });
                            }
                        }
                        true => {
                            app.admin.message = Some((
                                false,
                                "Branchez la clé administrateur sur le port de sortie.".into(),
                            ))
                        }
                    }
                }
                ("arm_import", Ok(_)) => match app.devices.sources().next().map(|(_, d)| d.clone())
                {
                    Some(src) => {
                        app.admin.busy = true;
                        app.admin.message =
                            Some((true, "Lecture de la clé administrateur…".into()));
                        if let Some(tx) = app_cmd(app) {
                            let _ = tx.send(Cmd::Analyse {
                                src,
                                nominatif: false,
                            });
                        }
                    }
                    None => {
                        app.admin.message = Some((
                            false,
                            "Branchez la clé administrateur sur le port d'entrée.".into(),
                        ))
                    }
                },
                ("apply_update", Ok(v)) => {
                    let txt = v["report"]
                        .as_str()
                        .unwrap_or("Mise à jour appliquée.")
                        .to_string();
                    app.admin.message = Some((true, txt));
                    return app.refresh_etat();
                }
                (_, Ok(v)) => {
                    app.admin.message =
                        Some((true, v["message"].as_str().unwrap_or("Fait.").to_string()));
                    if tag == "regler_heure" {
                        app.admin.input.value.clear();
                    }
                    if tag == "set_pin" {
                        app.admin.page = Page::Menu;
                    }
                    if tag == "disque_resceller" {
                        app.admin.input = Input::digits(12);
                        app.admin.page = page_disque(app.etat.as_ref().unwrap_or(&Value::Null));
                    }
                    if tag == "serveur_jeton" {
                        app.admin.message_jeton =
                            app.admin.message.as_ref().map(|(_, t)| t.clone());
                        app.admin.input = Input::digits(12);
                        app.admin.page = Page::Serveur;
                    }
                    return app.refresh_etat();
                }
                ("confirmer_export", Err(e)) => {
                    a.message = Some((
                        false,
                        format!(
                            "Export écrit sur la clé, mais non inscrit ({e}) : le prochain le reprendra."
                        ),
                    ));
                }
                ("login", Err(e)) => a.message = Some((false, e)),
                (_, Err(e)) => {
                    if e.contains("session") {
                        a.token = None;
                        page_connexion(a, nomin);
                    }
                    a.message = Some((false, e));
                }
            }
        }
        AdminMsg::Affichage(theme, reduites) => {
            a.message = None;
            return a.call(
                "set_preferences",
                json!({"op": "set_preferences", "theme": theme, "animations_reduites": reduites}),
            );
        }
        AdminMsg::LireMaj => {
            a.message = None;
            return a.call("arm_import", json!({"op": "arm_import"}));
        }
        AdminMsg::Exporter(complet) => {
            a.message = None;
            return a.call(
                "prepare_export",
                json!({"op": "prepare_export", "complet": complet}),
            );
        }
        AdminMsg::Conservation(n) => {
            a.message = None;
            return a.call(
                "set_conservation",
                json!({"op": "set_conservation", "annees": n}),
            );
        }
        AdminMsg::Profil(p) => {
            a.message = None;
            return a.call("set_profil", json!({"op": "set_profil", "profil": p}));
        }
        AdminMsg::ReglerHeure => {
            a.message = None;
            match heure_iso(&a.input.value) {
                Some(h) => {
                    return a.call("regler_heure", json!({"op": "regler_heure", "heure": h}));
                }
                None => {
                    a.message = Some((
                        false,
                        "Saisissez les 12 chiffres : jour, mois, année, heure, minutes.".into(),
                    ))
                }
            }
        }
        AdminMsg::EntreeSeule(on) => {
            return a.call(
                "set_entree_seule",
                json!({"op": "set_entree_seule", "enabled": on}),
            );
        }
        AdminMsg::LibererPorts => {
            return a.call("liberer_ports", json!({"op": "liberer_ports"}));
        }
        AdminMsg::Port(role, d) => {
            return a.call(
                "set_port",
                json!({"op": "set_port", "role": role, "busnum": d.busnum, "devnum": d.devnum}),
            );
        }
        AdminMsg::Enroler(sens, d) => {
            return a.call(
                "enroll_add",
                json!({"op": "enroll_add", "sens": sens, "vendorid": d.vendorid, "productid": d.productid, "serial": d.serial,
                       "description": barbacane_parcours::describe(&d)}),
            );
        }
        AdminMsg::Retirer(k) => {
            return a.call("enroll_remove", json!({"op": "enroll_remove", "key": k}));
        }
        AdminMsg::ModeEnrole(on) => {
            return a.call(
                "set_enrolled_mode",
                json!({"op": "set_enrolled_mode", "enabled": on}),
            );
        }
        AdminMsg::AntivirusNeuf(on) => {
            return a.call(
                "set_antivirus_neuf",
                json!({"op": "set_antivirus_neuf", "enabled": on}),
            );
        }
        AdminMsg::Limite(k, delta) => {
            let cur = a.limits[k].as_i64().unwrap_or(0);
            let step = match k {
                "max_depth" => 1,
                "max_files" => 1000,
                _ => 512 * 1024 * 1024,
            };
            a.limits[k] = json!((cur + delta * step).max(step));
        }
        AdminMsg::EnregistrerLimites => {
            let l = a.limits.clone();
            return a.call("set_limits", json!({"op": "set_limits", "limits": l}));
        }
        AdminMsg::EnregistrerPin => {
            let v = a.input.value.clone();
            a.input = Input::digits(12);
            match a.first_pin.take() {
                None => {
                    if v.len() < 6 {
                        a.message =
                            Some((false, "Le PIN doit comporter au moins 6 chiffres.".into()));
                    } else {
                        a.first_pin = Some(v);
                        a.message = None; // la consigne demande de confirmer
                    }
                }
                Some(first) if *first == *v => {
                    if let Some(id) = a.nouveau.as_ref().filter(|_| a.pour_utilisateur) {
                        return a.call(
                            "utilisateur",
                            json!({"op": "utilisateur_ajouter", "identifiant": id, "pin": v.as_str()}),
                        );
                    }
                    if let Some(id) = &a.nouveau {
                        return a.call(
                            "compte",
                            json!({"op": "compte_ajouter", "identifiant": id, "pin": v.as_str()}),
                        );
                    }
                    return a.call("set_pin", json!({"op": "set_pin", "pin": v.as_str()}));
                }
                Some(_) => {
                    a.message = Some((false, "Les deux saisies diffèrent, recommencez.".into()))
                }
            }
        }
        AdminMsg::CompteSuivant => {
            let id = a.input.value.trim().to_lowercase();
            a.message = None;
            if id.is_empty() {
                a.message = Some((false, "Saisissez un identifiant.".into()));
            } else {
                a.nouveau = Some(id);
                a.first_pin = None;
                a.input = Input::digits(12);
                a.page = Page::NouveauPin;
            }
        }
        AdminMsg::RetirerCompte(id) => {
            return a.call("compte", json!({"op": "compte_retirer", "identifiant": id}));
        }
        AdminMsg::NouvelUtilisateur => {
            let t = update(app, AdminMsg::Aller(Page::CompteNouveau));
            app.admin.pour_utilisateur = true;
            app.admin.input = Input {
                visible: true,
                ..Input::text(barbacane_protocole::utilisateurs::IDENTIFIANT_MAX)
            };
            return t;
        }
        AdminMsg::Utilisateur(req) => return a.call("utilisateur", req),
        AdminMsg::Executer(op) => return a.call(op, json!({"op": op})),
        AdminMsg::EnregistrerJeton => {
            let j = a.input.value.to_string();
            a.message = None;
            return a.call("serveur_jeton", json!({"op": "serveur_jeton", "jeton": j}));
        }
        AdminMsg::AppliquerMajServeur => {
            a.message = Some((
                true,
                "Vérification et application de la mise à jour…".into(),
            ));
            // Même réponse que la mise à jour par clé : même affichage du compte rendu.
            return a.call("apply_update", json!({"op": "serveur_appliquer_maj"}));
        }
        AdminMsg::Actualiser => return app.refresh_etat(),
        AdminMsg::Resceller => {
            let c = zeroize::Zeroizing::new(a.input.value.to_string());
            a.input = Input::digits(12);
            a.message = None;
            return a.call(
                "disque_resceller",
                json!({"op": "disque_resceller", "cle": c.as_str()}),
            );
        }
    }
    Task::none()
}

fn app_cmd(app: &App) -> Option<std::sync::mpsc::Sender<Cmd>> {
    app.cmd.clone()
}

/// Fin de lecture de la clé admin (transfert usbsas) : demande l'application.
pub fn analysed(app: &mut App, r: Result<(), String>) -> Task<Msg> {
    match r {
        Ok(()) => {
            app.admin.message = Some((
                true,
                "Vérification et application de la mise à jour…".into(),
            ));
            app.admin
                .call("apply_update", json!({"op": "apply_update"}))
        }
        Err(e) => {
            app.admin.busy = false;
            app.admin.message = Some((false, format!("Lecture de la clé impossible : {e}")));
            Task::none()
        }
    }
}

pub fn exported(app: &mut App, r: Result<UsbDevice, String>) -> Task<Msg> {
    app.admin.busy = false;
    match r {
        // Écrit sur la clé : admind l'inscrit, puis supprime ce qui a dépassé la durée choisie.
        Ok(d) => app.admin.call(
            "confirmer_export",
            json!({"op": "confirmer_export", "destination": crate::worker::support(&d)}),
        ),
        Err(e) => {
            app.admin.message = Some((false, format!("Export impossible : {e}")));
            Task::none()
        }
    }
}

/// « JJMMAAAAHHMM » → « AAAA-MM-JJTHH:MM » ; admind contrôle la date.
fn heure_iso(s: &str) -> Option<String> {
    (s.len() == 12 && s.bytes().all(|c| c.is_ascii_digit())).then(|| {
        format!(
            "{}-{}-{}T{}:{}",
            &s[4..8],
            &s[2..4],
            &s[..2],
            &s[8..10],
            &s[10..]
        )
    })
}

/// Saisie en cours, avec des repères : « 24/12/20__ __:__ ».
fn heure_saisie(s: &str) -> String {
    let mut c = s.chars();
    "JJ/MM/AAAA HH:MM"
        .chars()
        .map(|m| {
            if m.is_alphabetic() {
                c.next().unwrap_or('_')
            } else {
                m
            }
        })
        .collect()
}

fn am(m: AdminMsg) -> Msg {
    Msg::Admin(m)
}

fn menu_btn<'a>(t: &str, p: Page) -> Element<'a, Msg> {
    bouton(t, am(AdminMsg::Aller(p)), style::secondaire)
}

pub fn view(app: &App) -> Element<'_, Msg> {
    let a = &app.admin;
    let etat = app.etat.clone().unwrap_or(json!({}));
    let msg: Element<Msg> = match &a.message {
        Some((true, m)) => container(texte(m)).padding(12).style(style::carte).into(),
        Some((false, m)) => container(texte_c(m, style::c().menace))
            .padding(12)
            .style(style::alerte)
            .into(),
        None => Space::new().height(0).into(),
    };
    let retour = bouton(
        "Retour au menu",
        am(AdminMsg::Aller(Page::Menu)),
        style::secondaire,
    );
    let nomin = nominatif(&etat);
    let local = etat["pin_mode"] == "local";
    let consigne_pin = if local {
        format!("PIN de {}.", a.identifiant)
    } else if nomin {
        format!("PIN de {} (6 chiffres).", a.identifiant)
    } else if etat["pin_set"] == false {
        "Premier démarrage : choisissez le PIN administrateur (6 chiffres minimum).".into()
    } else {
        "Saisissez le PIN administrateur.".into()
    };
    // Écrans de saisie : un message prend la place de la consigne, il ne tient pas en plus en 1280×768.
    let consigne = |t: &str| -> Element<Msg> {
        match &a.message {
            Some((ok, m)) => texte_c(
                m,
                if *ok {
                    style::c().encre
                } else {
                    style::c().menace
                },
            ),
            None => texte(t),
        }
    };
    let body: Element<Msg> = match &a.page {
        Page::Identifiant => column![
            titre("Mode administrateur"),
            consigne(if local {
                "Saisissez votre identifiant, puis votre PIN personnel."
            } else {
                "Saisissez votre identifiant (votre compte de la Console du serveur), puis votre PIN personnel."
            }),
            container(text(a.input.shown()).size(30).font(style::MONO)).padding(8).width(Length::Fixed(480.0)).style(style::creux),
            a.input.view(|k| am(AdminMsg::Key(k))),
            row![bouton("Annuler", am(AdminMsg::Quitter), style::secondaire), bouton("Suivant", am(AdminMsg::IdentifiantSuivant), style::primaire)].spacing(30),
        ]
        .spacing(12) // tient en 1280×768
        .align_x(Alignment::Center)
        .into(),
        Page::Pin => column![
            titre("Mode administrateur"),
            consigne(&consigne_pin),
            container(text(a.input.shown()).size(30)).padding(8).width(Length::Fixed(360.0)).style(style::creux),
            a.input.view(|k| am(AdminMsg::Key(k))),
            row![bouton("Annuler", am(AdminMsg::Quitter), style::secondaire), bouton("Valider", am(AdminMsg::Login), style::primaire)].spacing(30),
        ]
        .spacing(12) // tient en 1280×768
        .align_x(Alignment::Center)
        .into(),
        Page::Menu => column![
            titre("Administration"),
            texte(&match a.administrateur.as_deref() {
                Some(id) if local => format!("Connecté : {id} (actions inscrites à votre nom au journal de la borne)"),
                Some(id) if nomin => format!("Connecté : {id} (actions inscrites à votre nom au journal du serveur)"),
                _ => String::new(),
            }),
            {
                let r = row![menu_btn("État de la borne", Page::Etat), menu_btn("Mettre à jour", Page::MiseAJour), menu_btn("Journaux", Page::Export)].spacing(20);
                // Borne en ligne : liaison avec le serveur, qui porte aussi les préréglages.
                if profil_en_ligne(&etat) { r.push(menu_btn("Serveur", Page::Serveur)) } else { r.push(menu_btn("Profil de sécurité", Page::Profil)).push(menu_btn("Utilisateurs", Page::Utilisateurs)) }
            },
            {
                let r = row![menu_btn(if profil_en_ligne(&etat) { "Clés de sortie enrôlées" } else { "Clés et ports" }, Page::Enrolement), menu_btn("Limites d'analyse", Page::Limites)].spacing(20);
                // PIN nominatifs : changés dans la Console du serveur, jamais sur la borne.
                if !profil_en_ligne(&etat) {
                    r.push(menu_btn("Administrateurs", Page::Comptes)).push(menu_btn("Date et heure", Page::Heure))
                } else if nomin {
                    r
                } else {
                    r.push(menu_btn("Changer le PIN", Page::NouveauPin))
                }
            },
            {
                let r = if profil_en_ligne(&etat) { row![] } else { row![menu_btn("Disque", Page::Disque)] };
                r.push(menu_btn("Affichage", Page::Affichage))
                    .push(menu_btn("À propos", Page::APropos))
                    .push(bouton("Redémarrer", am(AdminMsg::Aller(Page::Confirmer("reboot"))), style::secondaire))
                    .push(bouton("Éteindre", am(AdminMsg::Aller(Page::Confirmer("poweroff"))), style::secondaire))
                    .spacing(20)
            },
            if a.message.is_none() && sans_cle_secours(&etat) {
                container(texte_c("Disque chiffré sans clé de secours : si la carte mère tombe en panne, ses données seront perdues. Ouvrez « Disque ».", style::c().menace))
                    .padding(12)
                    .style(style::alerte)
                    .into()
            } else {
                msg
            },
            bouton("Quitter le mode administrateur", am(AdminMsg::Quitter), style::primaire),
        ]
        .spacing(20)
        .align_x(Alignment::Center)
        .into(),
        Page::Etat => {
            let mut c = Column::new().spacing(6);
            let line = |k: &str, v: String| row![text(format!("{k} :")).size(style::TEXTE_TAILLE).width(Length::Fixed(380.0)), texte(&v)];
            // Lignes regroupées : l'écran doit tenir en 1280×768 avec son bouton de retour.
            let v = |k: &str| etat["versions"][k].as_str().unwrap_or("?").to_string();
            c = c.push(line("Versions", format!("Barbacane {}, usbsas {}", v("barbacane"), v("usbsas"))));
            c = c.push(line("Antivirus", format!("{}, signatures de {}", v("clamav"), etat["signatures_age_days"].as_u64().map_or("? jours".into(), |d| crate::app::nombre(d as usize, "jour", "jours")))));
            c = c.push(line("Règles YARA", etat["yara_rules"].as_u64().map(|n| if n == 0 { "aucune, analyse par ClamAV seul".into() } else { crate::app::nombre(n as usize, "règle", "règles") }).unwrap_or("?".into())));
            c = c.push(line("Deuxième antivirus", etat["second_moteur"].as_str().unwrap_or("aucun").into()));
            c = c.push(line("Fichiers autorisés sans analyse", etat["fichiers_autorises"].as_u64().map_or("?".into(), |n| n.to_string())));
            c = c.push(line("Dernier paquet de mise à jour", etat["update_version"].as_u64().map(|n| n.to_string()).unwrap_or("aucun".into())));
            c = c.push(line("Disque", disque_lisible(&etat).into()));
            c = c.push(line("Espace disque libre", etat["disk_free"].as_str().unwrap_or("?").into()));
            c = c.push(line("Espace de travail (analyse)", espace_travail(&etat["espace_travail"])));
            c = c.push(line("Transferts journalisés", etat["reports"].as_u64().map(|n| n.to_string()).unwrap_or("?".into())));
            column![titre("État de la borne"), carte(c), retour].spacing(20).align_x(Alignment::Center).into()
        }
        Page::MiseAJour => column![
            titre("Mise à jour hors ligne"),
            carte(column![
                texte("1. Branchez la clé administrateur contenant le paquet de mise à jour (*.bcu et *.bcu.minisig) sur le port d'entrée."),
                texte("2. Lancez la lecture : le paquet est lu par usbsas, sa signature et sa version sont vérifiées, puis il est appliqué."),
                petit("Un paquet non signé, corrompu ou plus ancien que la version installée est refusé."),
            ]),
            msg,
            row![retour, bouton_busy("Lire et appliquer", am(AdminMsg::LireMaj), a.busy)].spacing(30),
        ]
        .spacing(20)
        .align_x(Alignment::Center)
        .into(),
        Page::Export => column![
            titre("Journaux et rapports"),
            carte(column![
                [1u64, 3, 5].into_iter().fold(row![texte("Durée de conservation")].spacing(20).align_y(Alignment::Center), |r, n| {
                    let j = &etat["journaux"];
                    r.push(choix(
                        &crate::app::nombre(n as usize, "an", "ans"),
                        j["annees"].as_u64() == Some(n),
                        AdminMsg::Conservation(n),
                    ))
                }),
                // la place manque en 1280×768 avec une alerte ou un message
                (a.message.is_none() && etat["journaux"]["alerte"].is_null()).then(|| petit("Rien d'ancien n'est supprimé avant d'avoir été exporté.")),
            ]),
            carte(column![
                texte(&resume_journaux(&etat["journaux"])),
                texte_c("Clé administrateur sur le port de sortie : elle sera effacée et formatée en exFAT.", style::c().menace),
                petit("Empreinte de la borne, à noter pour vérifier ses exports :"),
                text(etat["signature_export"].as_str().unwrap_or("absente").to_string()).size(34).font(style::MONO),
                petit("« Exporter le nouveau » : ce qui ne l'a pas encore été. « Tout exporter » : si une clé d'export a été perdue."),
            ]),
            // un message prend sa place : l'alerte reste dans le bandeau du haut
            match etat["journaux"]["alerte"].as_str().filter(|_| a.message.is_none()) {
                Some(t) => container(texte_c(t, style::c().menace)).padding(12).style(style::alerte).into(),
                None => Element::from(Space::new().height(0)),
            },
            msg,
            row![
                retour,
                bouton_secondaire("Tout exporter", am(AdminMsg::Exporter(true)), a.busy),
                bouton_busy("Exporter le nouveau", am(AdminMsg::Exporter(false)), a.busy)
            ]
            .spacing(30),
        ]
        .spacing(12) // tient en 1280×768 avec une alerte ou un message
        .align_x(Alignment::Center)
        .into(),
        Page::Heure => column![
            titre("Date et heure"),
            texte(&format!(
                "Heure de la borne : {} ({})",
                etat["heure"]["locale"].as_str().unwrap_or("?"),
                etat["heure"]["fuseau"].as_str().unwrap_or("?")
            )),
            // l'un ou l'autre : les deux ne tiennent pas en 1280×768
            if a.message.is_some() {
                msg
            } else {
                petit("Saisissez jour, mois, année, heure et minutes. L'ancienne et la nouvelle heure sont inscrites au journal.")
            },
            container(text(heure_saisie(&a.input.value)).size(30).font(style::MONO)).padding(8).width(Length::Fixed(360.0)).style(style::creux),
            a.input.view(|k| am(AdminMsg::Key(k))),
            row![retour, bouton_busy("Régler l'heure", am(AdminMsg::ReglerHeure), a.busy)].spacing(30),
        ]
        .spacing(5) // tient en 1280×768
        .align_x(Alignment::Center)
        .into(),
        Page::Profil => view_profil(&etat["profil"], msg, retour),
        Page::Enrolement => view_cles(app, &etat, msg, retour),
        Page::Usage => view_usage(app, &etat["usage"], msg),
        Page::Affichage => {
            let p = &etat["preferences"];
            let nuit = p["theme"].as_str() == Some("nuit");
            let reduites = p["animations_reduites"].as_bool() == Some(true);
            column![
                titre("Affichage"),
                carte(column![
                    texte("Thème"),
                    row![
                        choix("Jour (clair)", !nuit, AdminMsg::Affichage("pierre", reduites)),
                        choix("Nuit (sombre)", nuit, AdminMsg::Affichage("nuit", reduites)),
                    ]
                    .spacing(20),
                    petit("Jour : bureau éclairé (par défaut). Nuit : salle peu éclairée."),
                    Space::new().height(10),
                    texte("Animations"),
                    row![
                        choix("Normales", !reduites, AdminMsg::Affichage(if nuit { "nuit" } else { "pierre" }, false)),
                        choix("Réduites", reduites, AdminMsg::Affichage(if nuit { "nuit" } else { "pierre" }, true)),
                    ]
                    .spacing(20),
                    petit("Réduites : chaque écran s'affiche directement dans son état final."),
                ]),
                row![msg, retour].spacing(20).align_y(Alignment::Center),
            ]
            .spacing(20)
            .align_x(Alignment::Center)
            .into()
        }
        Page::APropos => {
            // Charte, composant Credits : nom, rôle, éditeur, licence et adresse ; pas de logos
            // redessinés ; mention « non affilié » obligatoire.
            let pal = style::c();
            let projet = |nom: &str, role: &str, editeur: &str, adresse: &str| {
                container(
                    column![
                        text(nom.to_string()).size(30).font(style::TITRE_POLICE),
                        text(role.to_string()).size(style::PETIT),
                        text(editeur.to_string())
                            .size(15)
                            .font(style::MONO)
                            .color(pal.encre_douce),
                        text(adresse.to_string())
                            .size(15)
                            .font(style::MONO)
                            .color(pal.encre_douce),
                    ]
                    .spacing(4),
                )
                .padding(iced::Padding { top: 14.0, ..iced::Padding::ZERO })
                .width(Length::Fixed(300.0))
                .style(move |_| container::Style {
                    border: iced::Border::default().width(0),
                    ..Default::default()
                })
            };
            let filet = || {
                container(Space::new().width(300).height(4)).style(move |_| container::Style {
                    background: Some(iced::Background::Color(pal.laiton)),
                    ..Default::default()
                })
            };
            column![
                titre("À propos"),
                carte(column![
                    text("BARBACANE S'APPUIE SUR").size(26).font(style::TITRE_POLICE),
                    row![
                        column![filet(), projet("usbsas", "Lecture isolée des supports USB", "CEA-SEC · GPLv3", "github.com/cea-sec/usbsas")],
                        column![filet(), projet("ClamAV", "Moteur antivirus et signatures", "Cisco Talos · GPLv2", "clamav.net")],
                        column![filet(), projet("YARA", "Règles de détection", "VirusTotal · BSD-3-Clause", "virustotal.github.io/yara")],
                    ]
                    .spacing(24),
                    petit("Marques et logos appartenant à leurs détenteurs. Barbacane n'est ni affilié ni approuvé par eux."),
                ]),
                petit(&format!("Barbacane {} — {}", env!("CARGO_PKG_VERSION"), crate::app::mention_station(&etat))),
                retour,
            ]
            .spacing(20)
            .align_x(Alignment::Center)
            .into()
        }
        Page::Limites => {
            let l = &a.limits;
            let neuf = etat["antivirus_neuf"].as_bool() == Some(true);
            let ligne = |lib: &str, k: &'static str, v: String| {
                row![
                    text(lib.to_string()).size(style::TEXTE_TAILLE).width(Length::Fixed(420.0)),
                    bouton("−", am(AdminMsg::Limite(k, -1)), style::secondaire),
                    text(v).size(style::TEXTE_TAILLE).width(Length::Fixed(160.0)).center(),
                    bouton("+", am(AdminMsg::Limite(k, 1)), style::secondaire),
                ]
                .spacing(14)
                .align_y(Alignment::Center)
            };
            column![
                titre("Limites d'analyse des archives"),
                carte(column![
                    ligne("Profondeur d'imbrication", "max_depth", l["max_depth"].to_string()),
                    ligne("Nombre de fichiers par transfert", "max_files", l["max_files"].to_string()),
                    ligne(
                        "Taille décompressée par transfert",
                        "max_total_size",
                        format!("{:.1} Go", l["max_total_size"].as_f64().unwrap_or(0.0) / 1073741824.0).replace('.', ",")
                    ),
                ]),
                msg,
                // Sur la ligne des boutons : une carte de plus ne tient pas en 1280×768.
                row![
                    retour,
                    bouton(
                        if neuf { "Antivirus neuf à chaque passage : oui" } else { "Antivirus neuf à chaque passage : non" },
                        am(AdminMsg::AntivirusNeuf(!neuf)),
                        style::secondaire
                    ),
                    bouton_busy("Enregistrer", am(AdminMsg::EnregistrerLimites), a.busy)
                ]
                .spacing(14),
            ]
            .spacing(20)
            .align_x(Alignment::Center)
            .into()
        }
        Page::Comptes => view_comptes(a, local, msg, retour),
        Page::Utilisateurs => view_utilisateurs(a, &etat, msg, retour),
        Page::CompteNouveau => column![
            titre(if a.pour_utilisateur { "Nouvel utilisateur" } else { "Nouvel administrateur" }),
            consigne("Identifiant : par exemple prenom.nom, sans accent ni espace."),
            container(text(a.input.shown()).size(30).font(style::MONO)).padding(8).width(Length::Fixed(480.0)).style(style::creux),
            a.input.view(|k| am(AdminMsg::Key(k))),
            row![menu_btn("Annuler", if a.pour_utilisateur { Page::Utilisateurs } else { Page::Comptes }), bouton("Suivant", am(AdminMsg::CompteSuivant), style::primaire)].spacing(30),
        ]
        .spacing(12) // tient en 1280×768
        .align_x(Alignment::Center)
        .into(),
        Page::NouveauPin => column![
            titre(&match &a.nouveau {
                Some(id) if local || a.pour_utilisateur => format!("PIN provisoire de {}", crate::app::court(id, 32)),
                Some(id) => format!("PIN de {id}"),
                None => "Changer le PIN".into(),
            }),
            consigne(if a.first_pin.is_some() { "Confirmez le nouveau PIN." } else { "Nouveau PIN (6 chiffres minimum)." }),
            container(text(a.input.shown()).size(30)).padding(8).width(Length::Fixed(360.0)).style(style::creux),
            a.input.view(|k| am(AdminMsg::Key(k))),
            row![retour, bouton("Valider", am(AdminMsg::EnregistrerPin), style::primaire)].spacing(30),
        ]
        .spacing(12) // tient en 1280×768
        .align_x(Alignment::Center)
        .into(),
        Page::Serveur => view_serveur(&etat, msg, retour, a.busy),
        Page::Jeton => column![
            titre("Jeton d'enrôlement"),
            texte("Saisissez le jeton remis par l'administrateur du serveur (forme 43118-ABCD…)."),
            container(text(a.input.value.to_uppercase()).size(26).font(style::MONO)).padding(8).width(Length::Fixed(720.0)).style(style::creux),
            a.input.view(|k| am(AdminMsg::Key(k))),
            msg,
            row![
                bouton("Annuler", am(AdminMsg::Aller(Page::Serveur)), style::secondaire),
                bouton_busy("Valider", am(AdminMsg::EnregistrerJeton), a.busy),
            ]
            .spacing(30),
        ]
        .spacing(12) // tient en 1280×768
        .align_x(Alignment::Center)
        .into(),
        Page::Resceller => column![
            titre("Sceller de nouveau le disque au TPM"),
            texte(if profil_en_ligne(&etat) { "Saisissez la clé de secours remise par le serveur (8 groupes de 8 lettres)." } else { "Saisissez la clé de secours gardée au coffre (8 groupes de 8 lettres)." }),
            petit(if profil_en_ligne(&etat) { "Une nouvelle clé de secours sera ensuite créée et déposée au serveur : celle-ci ne servira plus." } else { "Elle restera valable ensuite." }),
            container(text(a.input.value.to_lowercase()).size(22).font(style::MONO)).padding(8).width(Length::Fixed(1000.0)).style(style::creux),
            a.input.view(|k| am(AdminMsg::Key(k))),
            msg,
            row![
                bouton("Annuler", am(AdminMsg::Aller(page_disque(&etat))), style::secondaire),
                bouton_busy("Sceller", am(AdminMsg::Resceller), a.busy),
            ]
            .spacing(30),
        ]
        .spacing(12) // tient en 1280×768
        .align_x(Alignment::Center)
        .into(),
        Page::Disque => view_disque(&etat, msg, retour, a.busy),
        Page::CleSecours => column![
            titre("Clé de secours du disque"),
            carte(column![
                texte("Notez-la maintenant sur papier, elle ne sera plus jamais affichée :"),
                text(cle_groupee(a.cle_secours.as_ref().map_or("", |c| c.as_str()))).size(34).font(style::MONO),
                texte("Relisez-la, puis rangez-la au coffre, hors de la borne, protégée comme les données de la borne."),
                petit("Elle rouvre le disque si le TPM ne le fait plus. Toute clé de secours précédente est effacée."),
            ].spacing(12)),
            bouton("La clé est notée", am(AdminMsg::Aller(Page::Disque)), style::primaire),
        ]
        .spacing(20)
        .align_x(Alignment::Center)
        .into(),
        Page::Confirmer(op) => column![
            titre(match *op {
                "reboot" => "Redémarrer la borne ?",
                "disque_cle_secours" => "Remplacer la clé de secours ? Celle du coffre ne servira plus.",
                _ => "Éteindre la borne ?",
            }),
            msg,
            row![retour, bouton("Confirmer", am(AdminMsg::Executer(op)), style::primaire)].spacing(30),
        ]
        .spacing(20)
        .align_x(Alignment::Center)
        .into(),
    };
    container(body)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .into()
}

/// Bouton d'un choix exclusif, coché s'il est actif.
fn choix<'a>(lib: &str, actif: bool, m: AdminMsg) -> Element<'a, Msg> {
    bouton(
        &if actif {
            format!("✓ {lib}")
        } else {
            lib.to_string()
        },
        am(m),
        if actif {
            style::primaire
        } else {
            style::secondaire
        },
    )
}

/// Comptes administrateurs de la borne autonome.
fn view_comptes<'a>(
    a: &AdminUi,
    local: bool,
    msg: Element<'a, Msg>,
    retour: Element<'a, Msg>,
) -> Element<'a, Msg> {
    let liste: Element<Msg> = if local {
        let mut l = Column::new().spacing(8);
        for c in &a.comptes {
            let id = c["identifiant"].as_str().unwrap_or("?");
            let nom = if c["moi"] == true {
                format!("{id} (vous)")
            } else if c["provisoire"] == true {
                format!("{id} (PIN provisoire, à changer à la première connexion)")
            } else {
                id.to_string()
            };
            let mut r = row![container(texte(&nom)).width(Length::Fill)]
                .spacing(20)
                .align_y(Alignment::Center);
            if c["moi"] != true {
                r = r.push(bouton(
                    "Retirer",
                    am(AdminMsg::RetirerCompte(id.into())),
                    style::secondaire,
                ));
            }
            l = l.push(r);
        }
        container(
            scrollable(l)
                .height(Length::Fixed(220.0))
                .width(Length::Fixed(1000.0)),
        )
        .padding(12)
        .style(style::carte)
        .into()
    } else {
        texte(
            "Toute l'équipe utilise le même PIN. Créez un compte par personne : chaque action sera inscrite à son nom.\nLe premier compte est le vôtre. Il remplace le PIN partagé, définitivement.",
        )
    };
    let creer = if local {
        "Ajouter un administrateur"
    } else {
        "Créer mon compte"
    };
    column![
        titre("Administrateurs"),
        liste,
        petit("PIN oublié : un autre administrateur retire le compte, puis le crée de nouveau."),
        msg,
        row![
            retour,
            menu_btn(
                if local {
                    "Changer mon PIN"
                } else {
                    "Changer le PIN"
                },
                Page::NouveauPin
            ),
            bouton(
                creer,
                am(AdminMsg::Aller(Page::CompteNouveau)),
                style::primaire
            ),
        ]
        .spacing(20),
    ]
    .spacing(18)
    .align_x(Alignment::Center)
    .into()
}

/// Utilisateurs de la borne autonome : identification avant chaque transfert, badges.
fn view_utilisateurs<'a>(
    a: &AdminUi,
    etat: &Value,
    msg: Element<'a, Msg>,
    retour: Element<'a, Msg>,
) -> Element<'a, Msg> {
    let i = &etat["identification"];
    let (exigee, badge) = (i["exigee"] == true, i["badge"] == true);
    let action = |op: &str, id: &str| AdminMsg::Utilisateur(json!({"op": op, "identifiant": id}));
    let reglage = |lib: &str, note: &str, op: &str, actif: bool| {
        let m = |on: bool| AdminMsg::Utilisateur(json!({"op": op, "enabled": on}));
        row![
            column![texte(lib), petit(note)].width(Length::Fill),
            choix("Oui", actif, m(true)),
            choix("Non", !actif, m(false)),
        ]
        .spacing(20)
        .align_y(Alignment::Center)
    };
    // à droite : la place de la barre de défilement
    let mut l = Column::new().spacing(8).padding(iced::Padding {
        right: 20.0,
        ..iced::Padding::ZERO
    });
    for u in &a.comptes {
        let id = u["identifiant"].as_str().unwrap_or("?");
        let note = if u["provisoire"] == true {
            "PIN provisoire"
        } else {
            ""
        };
        let mut r = row![
            container(texte(&crate::app::court(id, 34))).width(Length::Fill),
            petit(note)
        ]
        .spacing(14)
        .align_y(Alignment::Center);
        if u["badge"] == true {
            r = r.push(bouton(
                "Retirer le badge",
                am(action("badge_retirer", id)),
                style::secondaire,
            ));
        } else if badge {
            r = r.push(bouton(
                "Associer un badge",
                am(action("badge_associer", id)),
                style::secondaire,
            ));
        }
        l = l.push(r.push(bouton(
            "Retirer",
            am(action("utilisateur_retirer", id)),
            style::secondaire,
        )));
    }
    if a.comptes.is_empty() {
        l = l.push(texte("Aucun utilisateur."));
    }
    column![
        titre("Utilisateurs"),
        container(
            column![
                reglage(
                    "Identifiant et PIN avant chaque transfert",
                    "Le nom de l'utilisateur est inscrit au rapport et au journal.",
                    "set_identification",
                    exigee
                ),
                reglage(
                    "Badge à la place de l'identifiant (PIN toujours demandé)",
                    if i["badge_installe"] == false {
                        "Composants absents : préparez une mise à jour avec « Lecture des badges »."
                    } else {
                        "Lecteurs ACR122U et ACR1252U. Non essayé sur un vrai lecteur."
                    },
                    "set_badge",
                    badge
                ),
            ]
            .spacing(6)
        )
        .padding(12)
        .width(Length::Fixed(1160.0))
        .style(style::carte),
        container(scrollable(l).height(Length::Fixed(144.0)))
            .width(Length::Fixed(1160.0))
            .padding(12)
            .style(style::carte),
        // l'un ou l'autre : les deux ne tiennent pas en 1280×768
        if a.message.is_some() {
            msg
        } else {
            petit("PIN oublié : retirez l'utilisateur, puis créez-le de nouveau.")
        },
        row![
            retour,
            bouton(
                "Ajouter un utilisateur",
                am(AdminMsg::NouvelUtilisateur),
                style::primaire
            ),
        ]
        .spacing(20),
    ]
    .spacing(10) // tient en 1280×768 avec un message
    .align_x(Alignment::Center)
    .into()
}

/// Clés enrôlées, en entrée et en sortie.
fn view_cles<'a>(
    app: &App,
    etat: &Value,
    msg: Element<'a, Msg>,
    retour: Element<'a, Msg>,
) -> Element<'a, Msg> {
    let en_ligne = profil_en_ligne(etat);
    let seule = etat["usage"]["entree_seule"] == true;
    let on = etat["enrolled_mode"] == true;
    let cles: Vec<Value> = etat["enrolled"].as_array().cloned().unwrap_or_default();
    let mut list = Column::new().spacing(8);
    for k in &cles {
        let role = if k["sens"] == "entree" {
            "Entrée"
        } else {
            "Sortie"
        };
        let d = k["description"].as_str().unwrap_or("?");
        list = list.push(
            row![
                container(texte(&format!("{role} : {d}"))).width(Length::Fill),
                bouton(
                    "Retirer",
                    am(AdminMsg::Retirer(k.clone())),
                    style::secondaire
                )
            ]
            .spacing(20)
            .align_y(Alignment::Center),
        );
    }
    let mut add = Column::new().spacing(8).align_x(Alignment::Center);
    // Une clé déjà enrôlée n'est plus proposée.
    for (_, d) in app
        .devices
        .usb
        .iter()
        .filter(|(_, d)| !cles.iter().any(|k| crate::utilisateur::meme_cle(k, d)))
        // Une à la fois, sinon l'écran déborde ; la suivante apparaît une fois celle-ci enrôlée.
        .take(1)
    {
        let enroler =
            |t: &str, sens| bouton(t, am(AdminMsg::Enroler(sens, d.clone())), style::primaire);
        add = add.push(if en_ligne {
            enroler(
                &format!("Enrôler : {}", barbacane_parcours::describe(d)),
                "sortie",
            )
        } else {
            row![
                texte(&barbacane_parcours::describe(d)),
                enroler("Enrôler en entrée", "entree"),
                enroler("Enrôler en sortie", "sortie"),
            ]
            .spacing(14)
            .align_y(Alignment::Center)
            .into()
        });
    }
    let mode = texte(if seule {
        "Borne réservée à l'entrée : seules ces clés sont acceptées, chacune dans son rôle."
    } else if on {
        "Seules les clés de sortie de cette liste sont acceptées en sortie."
    } else {
        "Toute clé est acceptée en sortie."
    });
    let mut boutons = row![retour].spacing(20);
    if !en_ligne {
        boutons = boutons.push(menu_btn("Entrée seule et ports", Page::Usage));
    }
    column![
        titre("Clés enrôlées"),
        if seule {
            row![mode]
        } else {
            row![
                mode,
                bouton(
                    if on {
                        "Accepter toute clé"
                    } else {
                        "N'accepter que ces clés"
                    },
                    am(AdminMsg::ModeEnrole(!on)),
                    style::secondaire
                ),
            ]
        }
        .spacing(20)
        .align_y(Alignment::Center),
        container(
            scrollable(list)
                .height(Length::Fixed(140.0))
                .width(Length::Fixed(1000.0))
        )
        .padding(12)
        .style(style::carte),
        petit("Pour enrôler une clé, branchez-la : elle apparaît ci-dessous."),
        add,
        msg,
        boutons,
    ]
    .spacing(14)
    .align_x(Alignment::Center)
    .into()
}

/// Borne réservée à l'entrée : réglage, ports, ce qui manque encore.
fn view_usage<'a>(app: &App, u: &Value, msg: Element<'a, Msg>) -> Element<'a, Msg> {
    let seule = u["entree_seule"] == true;
    let (entree, sortie) = (u["port_entree"] == true, u["port_sortie"] == true);
    let perdus = u["ports_perdus"] == true;
    let etat_port = |ok: bool| match (perdus, ok) {
        (true, _) => "introuvable",
        (_, true) => "désigné",
        _ => "tout port",
    };
    let manque: Vec<_> = u["manque"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        // Hors « entrée seule », seuls les ports introuvables (en tête) bloquent.
        .take(if seule { usize::MAX } else { 1 })
        .collect();
    let mut ports = row![texte(&format!(
        "Port d'entrée : {}. Port de sortie : {}.",
        etat_port(entree),
        etat_port(sortie)
    ))]
    .spacing(20)
    .align_y(Alignment::Center);
    if entree || sortie || perdus {
        ports = ports.push(bouton(
            "Libérer les ports",
            am(AdminMsg::LibererPorts),
            style::secondaire,
        ));
    }
    let mut c = column![
        titre("Entrée seule et ports"),
        carte(
            column![
                row![
                    texte("Borne réservée à l'entrée"),
                    choix("Oui", seule, AdminMsg::EntreeSeule(true)),
                    choix("Non", !seule, AdminMsg::EntreeSeule(false)),
                ]
                .spacing(20)
                .align_y(Alignment::Center),
                petit("Oui : clés et ports imposés ; ni « Blanchir », ni gravure, ni disque, ni clé démarrable."),
            ]
            .spacing(10)
        ),
        ports,
    ]
    .spacing(9) // tient en 1280×768
    .align_x(Alignment::Center);
    if !(perdus || entree && sortie) {
        c = c.push(petit(
            "Branchez une clé sur le port à désigner, une seule à la fois.",
        ));
        // Deux clés branchées : impossible de savoir laquelle est sur le port montré.
        if let [(_, d)] = app.devices.usb.as_slice() {
            let mut r = row![texte(&barbacane_parcours::describe(d))]
                .spacing(14)
                .align_y(Alignment::Center);
            for (fait, t, role) in [
                (entree, "Port d'entrée", "entree"),
                (sortie, "Port de sortie", "sortie"),
            ] {
                if !fait {
                    r = r.push(bouton(
                        t,
                        am(AdminMsg::Port(role, d.clone())),
                        style::primaire,
                    ));
                }
            }
            c = c.push(r);
        }
    }
    // L'un ou l'autre : les deux ne tiennent pas en 1280×768.
    let alerte = if app.admin.message.is_none() && (seule || perdus) && !manque.is_empty() {
        container(texte_c(
            &format!(
                "Aucun transfert possible : il manque {}.",
                manque.join(", ")
            ),
            style::c().menace,
        ))
        .padding(12)
        .style(style::alerte)
        .into()
    } else {
        msg
    };
    c.push(alerte)
        .push(menu_btn("Retour aux clés", Page::Enrolement))
        .into()
}

/// « Dernier export : il y a 12 jours ; 34 rapports à exporter. »
fn resume_journaux(j: &Value) -> String {
    let n = j["rapports_a_exporter"].as_u64().unwrap_or(0) as usize;
    format!(
        "Dernier export : {}{} ; {} à exporter.",
        match j["dernier_numero"].as_u64() {
            Some(n) if n > 0 => format!("n° {n}, "),
            _ => String::new(),
        },
        il_y_a(j["dernier_export"].as_u64()),
        crate::app::nombre(n, "rapport", "rapports")
    )
}

const PROFILS: [(&str, &str); 4] = [
    ("standard", "Standard"),
    ("nis2", "NIS 2, ISO 27001"),
    ("dr", "Diffusion Restreinte"),
    ("igi1300", "Préparation IGI 1300"),
];

/// Profil actif et comparaison, point par point, groupée par ce qu'il reste à faire.
fn view_profil<'a>(p: &Value, msg: Element<'a, Msg>, retour: Element<'a, Msg>) -> Element<'a, Msg> {
    let mut liste = Column::new().spacing(6).width(Length::Fill);
    let points: Vec<&Value> = p["points"].as_array().into_iter().flatten().collect();
    for (constat, libelle, couleur) in [
        ("ecart", "À régler sur la borne", style::c().menace),
        ("logiciel", "Manque dans le logiciel", style::c().menace),
        ("organisme", "À la charge de l'organisme", style::c().encre),
        ("respecte", "Respecté", style::c().sain),
    ] {
        let groupe: Vec<_> = points.iter().filter(|x| x["constat"] == constat).collect();
        if groupe.is_empty() {
            continue;
        }
        liste = liste.push(texte_c(&format!("{libelle} ({})", groupe.len()), couleur));
        for x in groupe {
            let s = |k: &str| x[k].as_str().unwrap_or_default().to_string();
            let reference = match s("reference") {
                r if r.is_empty() => r,
                r => format!(" ({r})"),
            };
            liste = liste.push(petit(&format!(
                "• {} : {}{reference}",
                s("titre"),
                s("detail")
            )));
        }
    }
    column![
        titre("Profil de sécurité"),
        PROFILS.iter().fold(row![].spacing(12), |r, (id, nom)| {
            r.push(choix(nom, p["profil"] == *id, AdminMsg::Profil(id)))
        }),
        container(petit(p["avertissement"].as_str().unwrap_or_default()))
            .padding(8)
            .style(style::alerte),
        container(scrollable(liste).height(Length::Fixed(236.0)))
            .width(Length::Fixed(1160.0))
            .padding(12)
            .style(style::carte),
        row![container(msg).max_width(900.0), retour]
            .spacing(20)
            .align_y(Alignment::Center),
    ]
    .spacing(14)
    .align_x(Alignment::Center)
    .into()
}

/// Second choix, indisponible pendant une opération.
fn bouton_secondaire<'a>(t: &str, m: Msg, busy: bool) -> Element<'a, Msg> {
    if busy {
        Space::new().into()
    } else {
        bouton(t, m, style::secondaire)
    }
}

fn bouton_busy<'a>(t: &str, m: Msg, busy: bool) -> Element<'a, Msg> {
    if busy {
        iced::widget::button(text("Patientez…").size(style::TEXTE_TAILLE))
            .padding([18, 30])
            .style(style::secondaire)
            .into()
    } else {
        bouton(t, m, style::primaire)
    }
}

/// « 120,3 Go libres sur 128,0 Go : contenu analysable jusqu'à 40,1 Go environ »
fn espace_travail(v: &serde_json::Value) -> String {
    match (v["libre"].as_u64(), v["total"].as_u64()) {
        (Some(libre), Some(total)) => format!(
            "{} libres sur {} : contenu analysable jusqu'à {} environ",
            barbacane_parcours::go(libre),
            barbacane_parcours::go(total),
            barbacane_parcours::go(libre / barbacane_parcours::FACTEUR_ESPACE)
        ),
        _ => "non monté".into(),
    }
}

/// Profil en ligne : admind ne publie le bloc `serveur` que si l'agent est configuré.
pub fn profil_en_ligne(etat: &Value) -> bool {
    etat["serveur"].is_object()
}

/// « il y a 42 s », « il y a 5 min »… (heure de la borne).
fn il_y_a(t: Option<u64>) -> String {
    let Some(t) = t else {
        return "jamais".into();
    };
    let maintenant = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let d = maintenant.saturating_sub(t);
    match d {
        0..60 => format!("il y a {d} s"),
        60..3600 => format!("il y a {} min", d / 60),
        3600..86400 => format!("il y a {} h", d / 3600),
        _ => format!(
            "il y a {}",
            crate::app::nombre((d / 86400) as usize, "jour", "jours")
        ),
    }
}

/// Empreinte en groupes de 4, sur deux lignes (à faire retaper côté serveur).
fn empreinte_groupee(e: &str) -> String {
    let groupes: Vec<String> = e
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    groupes
        .chunks(8)
        .map(|l| l.join(" "))
        .collect::<Vec<_>>()
        .join("\n")
}

fn mode_lisible(mode: Option<&str>) -> &'static str {
    match mode {
        Some("non_enrolee") => "Non enrôlée : saisissez un jeton d'enrôlement",
        Some("attente_validation") => "En attente de validation par l'administrateur du serveur",
        Some("connectee") => "Enrôlée, liaison établie",
        Some("degradee") => "Mode dégradé : serveur injoignable (la borne fonctionne hors ligne)",
        Some("refusee") => "Refusée par le serveur : nouvel enrôlement nécessaire",
        _ => "Agent arrêté (aucun état publié)",
    }
}

/// Page qui montre le disque : « Serveur » (borne en ligne) ou « Disque ».
fn page_disque(etat: &Value) -> Page {
    if profil_en_ligne(etat) {
        Page::Serveur
    } else {
        Page::Disque
    }
}

/// Borne hors ligne au disque chiffré dont personne n'a encore noté de clé de secours.
fn sans_cle_secours(etat: &Value) -> bool {
    let d = &etat["disque"];
    !profil_en_ligne(etat) && d["chiffre"] == true && d["secours"] == false
}

/// Clé de secours sur deux lignes de quatre groupes.
fn cle_groupee(c: &str) -> String {
    let g: Vec<&str> = c.split('-').collect();
    g.chunks(4)
        .map(|l| l.join("-"))
        .collect::<Vec<_>>()
        .join("-\n")
}

fn view_disque<'a>(
    etat: &Value,
    msg: Element<'a, Msg>,
    retour: Element<'a, Msg>,
    busy: bool,
) -> Element<'a, Msg> {
    let d = &etat["disque"];
    let mut c = column![texte(disque_lisible(etat))].spacing(10);
    let mut actions = row![retour].spacing(30);
    if d["chiffre"] == true {
        c = c.push(texte(if d["secours"] == true {
            "Clé de secours : créée. Elle doit être au coffre, hors de la borne."
        } else {
            "Clé de secours : AUCUNE. Créez-la et notez-la."
        }));
        c = c.push(petit("Sans TPM (carte mère changée) ni clé de secours, journaux et rapports sont perdus : exportez-les régulièrement."));
        actions = actions.push(if d["tpm"] == true {
            if d["secours"] == true {
                menu_btn(
                    "Remplacer la clé de secours",
                    Page::Confirmer("disque_cle_secours"),
                )
            } else {
                bouton_busy(
                    "Créer la clé de secours",
                    am(AdminMsg::Executer("disque_cle_secours")),
                    busy,
                )
            }
        } else {
            bouton(
                "Sceller au TPM",
                am(AdminMsg::Aller(Page::Resceller)),
                style::primaire,
            )
        });
    } else if d["chiffre"] == false {
        c = c.push(petit("Le disque est chiffré à l'installation si le poste a un TPM 2.0 actif et démarre en UEFI. Journaux et rapports y sont lisibles ; les fichiers des clés, eux, restent dans l'espace de travail chiffré."));
    }
    column![titre("Disque de la borne"), carte(c), msg, actions]
        .spacing(20)
        .align_x(Alignment::Center)
        .into()
}

/// État du disque publié par admind.
fn disque_lisible(etat: &Value) -> &'static str {
    let d = &etat["disque"];
    match (d["chiffre"].as_bool(), d["tpm"].as_bool()) {
        (Some(true), Some(true)) => "Chiffré, déverrouillé par le TPM",
        (Some(true), _) => "Chiffré, démarré par la clé de secours : à sceller de nouveau au TPM",
        (Some(false), _) if !profil_en_ligne(etat) => "NON chiffré",
        (Some(false), _) => "NON chiffré (installée avant la 2.5.0) : à réinstaller",
        _ => "inconnu",
    }
}

fn view_serveur<'a>(
    etat: &Value,
    msg: Element<'a, Msg>,
    retour: Element<'a, Msg>,
    busy: bool,
) -> Element<'a, Msg> {
    let s = &etat["serveur"];
    let ag = &s["agent"];
    let line = |k: &str, v: String| {
        row![
            text(format!("{k} :"))
                .size(style::TEXTE_TAILLE)
                .width(Length::Fixed(380.0)),
            texte(&v)
        ]
    };
    let mut c = Column::new().spacing(6);
    c = c.push(line(
        "Serveur",
        s["adresse"].as_str().unwrap_or("?").to_string(),
    ));
    c = c.push(line("État", mode_lisible(ag["mode"].as_str()).into()));
    let disque = &etat["disque"];
    let resceller = disque["chiffre"] == true && disque["tpm"] == false;
    c = c.push(line("Disque", disque_lisible(etat).into()));
    if let Some(e) = ag["empreinte"].as_str() {
        c = c.push(texte(
            "Empreinte de la demande, à faire retaper par l'administrateur du serveur :",
        ));
        c = c.push(text(empreinte_groupee(e)).size(22).font(style::MONO));
    }
    c = c.push(line(
        "Dernière synchronisation",
        il_y_a(ag["derniere_liaison"].as_u64()),
    ));
    c = c.push(line(
        "Écart d'horloge",
        match ag["ecart_horloge_s"].as_i64() {
            Some(e) if ag["horloge_derivee"] == true => {
                format!("{e:+} s (horloge décalée : signalé au serveur)")
            }
            Some(e) => format!("{e:+} s"),
            None => "inconnu".into(),
        },
    ));
    c = c.push(line(
        "Rapports en attente d'envoi",
        ag["rapports_en_attente"].as_u64().unwrap_or(0).to_string(),
    ));
    if let Some(m) = ag["message"].as_str().or(s["erreur"].as_str()) {
        c = c.push(petit(m));
    }
    let maj = &ag["mise_a_jour"];
    let mut actions = row![retour].spacing(30);
    if maj["prete"] == true {
        c = c.push(Space::new().height(8));
        c = c.push(texte(&format!(
            "Mise à jour {} reçue du serveur ({}).",
            maj["version_maj"].as_u64().unwrap_or(0),
            barbacane_parcours::go(maj["taille"].as_u64().unwrap_or(0))
        )));
        c = c.push(petit("Sa signature et sa version sont vérifiées par la borne avant l'application, comme pour une clé administrateur."));
        actions = actions.push(bouton_busy(
            "Vérifier et appliquer",
            am(AdminMsg::AppliquerMajServeur),
            busy,
        ));
    } else if maj["rapport_en_attente"] == true {
        c = c.push(petit(&format!(
            "Résultat de la mise à jour {} en attente de transmission au serveur.",
            maj["version_maj"].as_u64().unwrap_or(0)
        )));
    }
    if resceller {
        actions = actions.push(bouton(
            "Sceller au TPM",
            am(AdminMsg::Aller(Page::Resceller)),
            style::primaire,
        ));
    }
    actions = actions
        .push(bouton(
            "Actualiser",
            am(AdminMsg::Actualiser),
            style::secondaire,
        ))
        .push(bouton(
            "Saisir un jeton",
            am(AdminMsg::Aller(Page::Jeton)),
            style::secondaire,
        ));
    column![titre("Serveur de gestion"), carte(c), msg, actions]
        .spacing(20)
        .align_x(Alignment::Center)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etat_du_disque_lisible() {
        let hl = |d: Value| json!({"disque": d});
        assert_eq!(
            disque_lisible(&hl(json!({"chiffre": true, "tpm": true}))),
            "Chiffré, déverrouillé par le TPM"
        );
        assert!(
            disque_lisible(&hl(json!({"chiffre": true, "tpm": false}))).contains("clé de secours")
        );
        assert_eq!(
            disque_lisible(&hl(json!({"chiffre": false}))),
            "NON chiffré"
        );
        let el = json!({"serveur": {}, "disque": {"chiffre": false}});
        assert!(disque_lisible(&el).contains("à réinstaller"));
        assert_eq!(disque_lisible(&Value::Null), "inconnu");
    }

    #[test]
    fn rappel_de_la_cle_de_secours_hors_ligne() {
        let etat = |s: bool| json!({"disque": {"chiffre": true, "tpm": true, "secours": s}});
        assert!(sans_cle_secours(&etat(false)));
        assert!(!sans_cle_secours(&etat(true)));
        assert!(!sans_cle_secours(&json!({"disque": {"chiffre": false}})));
        assert!(!sans_cle_secours(&Value::Null));
        let mut el = etat(false);
        el["serveur"] = json!({});
        assert!(!sans_cle_secours(&el), "clé confiée au serveur");
        assert_eq!(cle_groupee("a-b-c-d-e-f-g-h"), "a-b-c-d-\ne-f-g-h");
    }

    #[test]
    fn hors_ligne_sans_page_serveur() {
        // État d'admind v1 (aucun bloc « serveur ») : profil hors ligne.
        assert!(!profil_en_ligne(&json!({"pin_set": true, "reports": 3})));
        assert!(profil_en_ligne(&json!({"serveur": {"agent": null}})));
        use crate::app::mention_station;
        assert_eq!(
            mention_station(&json!({"pin_set": true})),
            "station blanche hors ligne"
        );
        assert_eq!(mention_station(&Value::Null), "station blanche hors ligne");
        assert_eq!(
            mention_station(&json!({"serveur": {"agent": null}})),
            "station blanche hors ligne",
            "agent arrêté"
        );
        assert_eq!(
            mention_station(&json!({"serveur": {"agent": {"mode": "connectee"}}})),
            "station blanche en ligne"
        );
    }

    #[test]
    fn connexion_nominative_si_l_etat_le_dit() {
        // v1 et transition : PIN partagé seul ; nominatif : identifiant puis PIN.
        for (etat, attendu) in [
            (json!({"pin_set": true}), false),
            (json!({"pin_mode": "partage"}), false),
            (json!({"pin_mode": "transition"}), false),
            (json!({"pin_mode": "nominatif"}), true),
            (json!({"pin_mode": "local"}), true),
        ] {
            assert_eq!(nominatif(&etat), attendu, "{etat}");
            let mut a = AdminUi::new(String::new());
            page_connexion(&mut a, attendu);
            assert_eq!(a.page == Page::Identifiant, attendu);
            assert_eq!(a.input.visible, attendu, "identifiant visible, PIN masqué");
        }
    }

    #[test]
    fn accuse_du_jeton_retire_apres_enrolement() {
        let mut a = AdminUi::new(String::new());
        let accuse = "Jeton enregistré : la demande d'enrôlement va être envoyée au serveur.";
        a.message = Some((true, accuse.into()));
        a.message_jeton = Some(accuse.into());
        let etat = |m: &str| json!({"serveur": {"agent": {"mode": m}}});
        a.apres_etat(&etat("non_enrolee"));
        assert!(
            a.message.is_some(),
            "demande pas encore déposée : l'accusé reste"
        );
        a.apres_etat(&etat("connectee"));
        assert!(a.message.is_none(), "borne connectée : l'accusé disparaît");
        assert!(a.message_jeton.is_none());
        // Un autre message (affiché après l'accusé) n'est jamais effacé.
        a.message = Some((false, "autre".into()));
        a.message_jeton = Some(accuse.into());
        a.apres_etat(&etat("attente_validation"));
        assert_eq!(a.message.as_ref().map(|(_, t)| t.as_str()), Some("autre"));
    }

    #[test]
    fn empreinte_sur_deux_lignes() {
        let e = "0123456789abcdef".repeat(4);
        let g = empreinte_groupee(&e);
        assert_eq!(g.lines().count(), 2);
        assert_eq!(g.replace([' ', '\n'], ""), e);
        assert!(g.starts_with("0123 4567 89ab cdef"));
    }

    #[test]
    fn saisie_de_l_heure() {
        assert_eq!(heure_saisie("2412"), "24/12/____ __:__");
        assert_eq!(heure_saisie("241220262330"), "24/12/2026 23:30");
        assert_eq!(
            heure_iso("241220262330").as_deref(),
            Some("2026-12-24T23:30")
        );
        assert_eq!(heure_iso("2412"), None);
    }

    #[test]
    fn durees() {
        assert_eq!(il_y_a(None), "jamais");
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(il_y_a(Some(t - 300)), "il y a 5 min");
    }
}
