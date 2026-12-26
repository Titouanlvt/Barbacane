//! Borne autonome réservée à l'entrée : ports par rôle, clés d'entrée enrôlées, ni blanchiment, ni
//! gravure, ni clé démarrable (docs/suite/entree-seule.md).
//!
//! Les ports sont imposés par usbsas lui-même (`[usb_port_accesses]`) : une clé branchée sur le port
//! d'entrée n'y est jamais une destination, quoi que demande l'interface.

use crate::{Ctx, Enrolled};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Fichier de présence, comme `antivirus-neuf` : un contenu abîmé ne lève pas l'interdiction. Lu aussi
/// par systemd (`ConditionPathExists` de barbacane-optique.service).
const FICHIER: &str = "entree-seule";
const PORTS: &str = "ports.json";
const DEBUT: &str =
    "# --- Ports désignés dans Administration (barbacane-admind) : ne pas modifier ---";

/// Chemins usbsas : numéro de bus, puis numéros de port.
type Chemins = Vec<Vec<u8>>;

/// Port physique, sans numéro de bus : Linux les redistribue à chaque démarrage. Un port USB 3 en
/// donne deux (USB 2 et USB 3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Port {
    /// Chemin sysfs du contrôleur, ponts PCI compris
    controleur: PathBuf,
    /// Côté USB 3 du contrôleur (il a un bus par génération)
    usb3: bool,
    ports: Vec<u8>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Ports {
    entree: Vec<Port>,
    sortie: Vec<Port>,
}

/// Rôle d'une clé enrôlée ; sans mention (enrôlée avant ce réglage) : clé de sortie.
pub fn sens(cle: &Value) -> &str {
    cle["sens"].as_str().unwrap_or("sortie")
}

impl Ctx {
    pub fn entree_seule(&self) -> bool {
        self.path(FICHIER).exists()
    }

    pub fn set_entree_seule(&self, actif: bool) -> Result<()> {
        self.autonome()?;
        if !actif && self.profil().entree_seule() {
            bail!(
                "le profil « {} » réserve la borne à l'entrée",
                self.profil().nom()
            );
        }
        let p = self.path(FICHIER);
        if actif {
            std::fs::create_dir_all(&self.conf.state_dir)?;
            std::fs::write(&p, "")?;
        } else if p.exists() {
            std::fs::remove_file(&p)?;
        }
        log::info!("borne réservée à l'entrée : {actif}");
        // L'arrêt dure : tant que le fichier existe, systemd ne relance pas le service.
        let action = if actif { "stop" } else { "start" };
        self.run(&["systemctl", action, "barbacane-optique.service"])?;
        Ok(())
    }

    /// Désigne comme port d'entrée ou de sortie celui où est branchée la clé `busnum`-`devnum`.
    pub fn set_port(&self, req: &Value) -> Result<String> {
        self.autonome()?;
        let n = |k: &str| req[k].as_u64().with_context(|| format!("{k} manquant"));
        let sys = &self.conf.sysfs_usb;
        let ports = chemins_du_port(sys, n("busnum")?, n("devnum")?)?
            .iter()
            .map(|c| identifier(sys, c))
            .collect::<Result<Vec<_>>>()?;
        let mut p = self.lire_ports()?;
        let (role, autre, nom) = match req["role"].as_str() {
            Some("entree") => (&mut p.entree, &p.sortie, "d'entrée"),
            Some("sortie") => (&mut p.sortie, &p.entree, "de sortie"),
            _ => bail!("rôle inconnu"),
        };
        if autre.iter().any(|c| ports.contains(c)) {
            bail!("ce port a déjà l'autre rôle : branchez la clé sur un autre port");
        }
        let texte = format!("{ports:?}");
        *role = ports;
        self.ecrire_ports(&p)?;
        log::info!("port {nom} : {texte}");
        Ok(format!("Port {nom} désigné."))
    }

    pub fn liberer_ports(&self) -> Result<()> {
        self.autonome()?;
        self.ecrire_ports(&Ports::default())?;
        log::info!("ports USB libérés : tout port sert à l'entrée et à la sortie");
        Ok(())
    }

    /// Ports désignés. Fichier illisible, ou perdu alors qu'usbsas a des ports imposés : erreur,
    /// jamais « tout port ».
    fn lire_ports(&self) -> Result<Ports> {
        let perdus = "ports désignés illisibles : libérez les ports, puis désignez-les de nouveau";
        match std::fs::read(self.path(PORTS)) {
            Ok(o) => serde_json::from_slice(&o).context(perdus),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let conf = std::fs::read_to_string(&self.conf.usbsas_config).unwrap_or_default();
                if conf.contains(DEBUT) {
                    bail!(perdus);
                }
                Ok(Ports::default())
            }
            Err(e) => Err(e).context(perdus),
        }
    }

    /// Juste avant chaque démarrage d'usbsas (`ExecStartPre`) : numéros de bus du moment. Un port
    /// introuvable ferme tous les ports.
    pub fn appliquer_ports(&self) -> Result<()> {
        let chemins = match self.lire_ports() {
            Ok(p) if p.entree.is_empty() && p.sortie.is_empty() => return Ok(()),
            Ok(p) => {
                // Au démarrage, un contrôleur peut apparaître un peu après.
                while p.resoudre(&self.conf.sysfs_usb).is_none() && allume_depuis() < 60 {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
                p.resoudre(&self.conf.sysfs_usb)
            }
            Err(e) => {
                log::error!("{e:#}");
                None
            }
        };
        if chemins.is_none() {
            log::error!("ports désignés introuvables : aucun port USB accepté");
        }
        self.ecrire_config(chemins.as_ref())
    }

    fn ecrire_config(&self, chemins: Option<&(Chemins, Chemins)>) -> Result<()> {
        let f = &self.conf.usbsas_config;
        let actuel = std::fs::read_to_string(f).with_context(|| f.display().to_string())?;
        let neuf = config_ports(&actuel, chemins)?;
        if neuf != actuel {
            let tmp = f.with_extension("toml.tmp");
            std::fs::write(&tmp, neuf)?;
            // Lu par le compte d'usbsas : l'UMask du service (0007) ne doit rien y changer.
            let m = std::fs::metadata(f)?;
            std::os::unix::fs::chown(&tmp, Some(m.uid()), Some(m.gid()))?;
            std::fs::set_permissions(&tmp, m.permissions())?;
            std::fs::rename(tmp, f)?;
        }
        Ok(())
    }

    /// Écrit la configuration d'usbsas, puis l'état : si la première échoue, l'écran ne ment pas.
    fn ecrire_ports(&self, p: &Ports) -> Result<()> {
        self.ecrire_config(p.resoudre(&self.conf.sysfs_usb).as_ref())?;
        self.write_json(PORTS, p)?;
        self.run(&["systemctl", "restart", "usbsas-server.service"])?;
        Ok(())
    }

    fn autonome(&self) -> Result<()> {
        if crate::serveur::Liaison::ouvrir(self)?.is_some() {
            bail!("borne en ligne : la politique du site se règle dans la Console du serveur");
        }
        Ok(())
    }

    /// Bloc `usage` de l'état : lu par l'interface et par la comparaison du profil.
    pub(crate) fn etat_usage(&self, e: &Enrolled) -> Value {
        let lus = self.lire_ports();
        let perdus = lus
            .as_ref()
            .map_or(true, |p| p.resoudre(&self.conf.sysfs_usb).is_none());
        let p = lus.unwrap_or_default();
        let cles = |s: &str| e.keys.iter().filter(|k| sens(k) == s).count();
        let mut manque = Vec::new();
        for (absent, quoi) in [
            (
                perdus,
                "les ports désignés, introuvables (à libérer, puis à désigner de nouveau)",
            ),
            (!perdus && p.entree.is_empty(), "le port d'entrée"),
            (!perdus && p.sortie.is_empty(), "le port de sortie"),
            (cles("entree") == 0, "une clé d'entrée"),
            (cles("sortie") == 0, "une clé de sortie"),
        ] {
            if absent {
                manque.push(quoi);
            }
        }
        json!({
            "entree_seule": self.entree_seule(),
            "ports_perdus": perdus,
            "port_entree": !p.entree.is_empty(),
            "port_sortie": !p.sortie.is_empty(),
            "manque": manque,
        })
    }

    /// Une clé est-elle branchée hors des ports désignés ? usbsas l'ignore : l'écran le dit.
    pub(crate) fn hors_port(&self) -> bool {
        let sys = &self.conf.sysfs_usb;
        let Some((entree, sortie)) = self.lire_ports().ok().and_then(|p| p.resoudre(sys)) else {
            return false;
        };
        // Un seul rôle désigné : tout port garde l'autre.
        if entree.is_empty() || sortie.is_empty() {
            return false;
        }
        std::fs::read_dir(sys)
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| {
                chemin(&e.file_name().to_string_lossy())
                    .is_some_and(|c| !entree.contains(&c) && !sortie.contains(&c))
                    && est_cle(&e.path())
            })
    }
}

impl Ports {
    /// Chemins usbsas du moment (entrée, sortie) ; `None` si un seul port est introuvable.
    fn resoudre(&self, sys: &Path) -> Option<(Chemins, Chemins)> {
        let bus = bus(sys);
        let un = |p: &Port| {
            let (n, ..) = bus
                .iter()
                .find(|(_, c, usb3)| *c == p.controleur && *usb3 == p.usb3)?;
            Some([&[*n], p.ports.as_slice()].concat())
        };
        let tous = |v: &[Port]| v.iter().map(un).collect::<Option<Chemins>>();
        Some((tous(&self.entree)?, tous(&self.sortie)?))
    }
}

/// Bus USB présents : numéro, contrôleur, USB 3 ou non.
fn bus(sys: &Path) -> Vec<(u8, PathBuf, bool)> {
    std::fs::read_dir(sys)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_str()?.strip_prefix("usb")?.parse().ok()?;
            let racine = std::fs::canonicalize(e.path()).ok()?;
            let vitesse = std::fs::read_to_string(racine.join("speed")).ok()?;
            let usb3 = vitesse.trim().parse::<f32>().ok()? >= 5000.0;
            Some((n, racine.parent()?.to_path_buf(), usb3))
        })
        .collect()
}

fn identifier(sys: &Path, chemin: &[u8]) -> Result<Port> {
    let (n, ports) = chemin.split_first().context("port USB non reconnu")?;
    let (_, controleur, usb3) = bus(sys)
        .into_iter()
        .find(|(b, ..)| b == n)
        .context("contrôleur USB non reconnu")?;
    Ok(Port {
        controleur,
        usb3,
        ports: ports.to_vec(),
    })
}

/// Stockage de masse amovible ; ni lecteur optique (sous-classe 02), ni lecteur de cartes interne. Un
/// lecteur optique peut aussi s'annoncer comme une clé (06) : l'écran dit donc « appareil de stockage ».
fn est_cle(dev: &Path) -> bool {
    let lit = |p: PathBuf| std::fs::read_to_string(p).unwrap_or_default();
    lit(dev.join("removable")).trim() != "fixed"
        && std::fs::read_dir(dev)
            .into_iter()
            .flatten()
            .flatten()
            .any(|i| {
                lit(i.path().join("bInterfaceClass")).trim() == "08"
                    && lit(i.path().join("bInterfaceSubClass")).trim() != "02"
            })
}

/// Secondes depuis l'allumage.
fn allume_depuis() -> u64 {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|t| t.split('.').next()?.parse().ok())
        .unwrap_or(u64::MAX)
}

/// Remplace la partie écrite par admind (à la fin du fichier), sans toucher au reste. `None` : ports
/// introuvables, aucun n'est accepté.
fn config_ports(actuel: &str, chemins: Option<&(Chemins, Chemins)>) -> Result<String> {
    let base = actuel.split(DEBUT).next().unwrap_or_default().trim_end();
    let t: toml::Table = toml::from_str(base).context("configuration d'usbsas illisible")?;
    if t.contains_key("usb_port_accesses") {
        bail!("les ports sont déjà réglés à la main dans la configuration d'usbsas");
    }
    let mut s = format!("{base}\n");
    if let Some((entree, sortie)) = chemins {
        if !entree.is_empty() || !sortie.is_empty() {
            s += &format!("\n{DEBUT}\n[usb_port_accesses]\n");
        }
        for (cle, c) in [("ports_src", entree), ("ports_dst", sortie)] {
            if !c.is_empty() {
                s += &format!("{cle} = {c:?}\n");
            }
        }
    } else {
        s += &format!("\n{DEBUT}\n[usb_port_accesses]\nports_src = []\nports_dst = []\n");
    }
    toml::from_str::<toml::Table>(&s).context("configuration des ports")?;
    Ok(s)
}

/// Port physique d'un périphérique branché : son chemin et celui de son jumeau (même prise, autre bus).
fn chemins_du_port(sys: &Path, busnum: u64, devnum: u64) -> Result<Chemins> {
    let lit = |p: &Path, f: &str| {
        std::fs::read_to_string(p.join(f))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
    };
    let dev = std::fs::read_dir(sys)
        .context("périphériques USB")?
        .flatten()
        .map(|e| e.path())
        .find(|p| lit(p, "busnum") == Some(busnum) && lit(p, "devnum") == Some(devnum))
        .context("la clé a été retirée")?;
    let nom = |p: &Path| {
        p.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    };
    let mut v = vec![chemin(&nom(&dev)).context("port USB non reconnu")?];
    // « port » mène à « 2-1-port3 » (concentrateur) ou « usb2-port3 » ; « peer », au jumeau.
    if let Ok(jumeau) = std::fs::canonicalize(dev.join("port/peer")) {
        let n = nom(&jumeau);
        let (hub, port) = n.rsplit_once("-port").context("port USB non reconnu")?;
        let texte = match hub.strip_prefix("usb") {
            Some(bus) => format!("{bus}-{port}"),
            None => format!("{hub}.{port}"),
        };
        v.push(chemin(&texte).context("port USB non reconnu")?);
    }
    Ok(v)
}

/// « 1-2.3 » → `[1, 2, 3]`, comme `port_path` d'usbsas.
fn chemin(nom: &str) -> Option<Vec<u8>> {
    let (bus, ports) = nom.split_once('-')?;
    std::iter::once(bus)
        .chain(ports.split('.'))
        .map(|n| n.parse().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn port_usb3_vu_sur_ses_deux_bus() {
        let t = tempfile::tempdir().unwrap();
        let s = t.path();
        let dev = |nom: &str, bus: &str, dev: &str| {
            std::fs::create_dir_all(s.join(nom)).unwrap();
            std::fs::write(s.join(nom).join("busnum"), format!("{bus}\n")).unwrap();
            std::fs::write(s.join(nom).join("devnum"), format!("{dev}\n")).unwrap();
        };
        dev("1-2", "1", "5");
        dev("1-4.3", "1", "6");
        dev("1-9", "1", "7");
        for (p, jumeau) in [("1-2", "usb2-port1"), ("1-4.3", "2-4-port3")] {
            let (a, b) = (s.join("ports").join(p), s.join("ports").join(jumeau));
            std::fs::create_dir_all(&a).unwrap();
            std::fs::create_dir_all(&b).unwrap();
            symlink(&b, a.join("peer")).unwrap();
            symlink(&a, s.join(p).join("port")).unwrap();
        }
        assert_eq!(chemins_du_port(s, 1, 5).unwrap(), [vec![1, 2], vec![2, 1]]);
        assert_eq!(
            chemins_du_port(s, 1, 6).unwrap(),
            [vec![1, 4, 3], vec![2, 4, 3]]
        );
        assert_eq!(chemins_du_port(s, 1, 7).unwrap(), [vec![1, 9]]);
        assert!(chemins_du_port(s, 1, 8).is_err());
    }

    /// Deux contrôleurs, deux bus chacun (USB 2 puis USB 3), numérotés comme demandé.
    fn deux_controleurs(s: &Path, bus: [u8; 4]) {
        let _ = std::fs::remove_dir_all(s.join("bus"));
        let _ = std::fs::remove_dir_all(s.join("devices"));
        std::fs::create_dir_all(s.join("bus")).unwrap();
        for (i, n) in bus.iter().enumerate() {
            let c = ["0000:00:14.0", "0000:00:1c.4/0000:03:00.0"][i / 2];
            let d = s.join("devices/pci0000:00").join(c).join(format!("usb{n}"));
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("speed"), ["480\n", "10000\n"][i % 2]).unwrap();
            symlink(&d, s.join("bus").join(format!("usb{n}"))).unwrap();
        }
    }

    #[test]
    fn ports_retrouves_quand_les_bus_changent_de_numero() {
        let t = tempfile::tempdir().unwrap();
        let sys = t.path().join("bus");
        deux_controleurs(t.path(), [1, 2, 3, 4]);
        let id = |c: &[u8]| identifier(&sys, c).unwrap();
        let p = Ports {
            entree: vec![id(&[1, 2]), id(&[2, 1])],
            sortie: vec![id(&[3, 2]), id(&[4, 1])],
        };
        let p: Ports = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
        // Contrôleurs découverts dans l'autre ordre : avec les anciens numéros, rôles échangés.
        deux_controleurs(t.path(), [3, 4, 1, 2]);
        assert_eq!(
            p.resoudre(&sys).unwrap(),
            (vec![vec![3, 2], vec![4, 1]], vec![vec![1, 2], vec![2, 1]])
        );
        deux_controleurs(t.path(), [10, 9, 5, 7]);
        assert_eq!(
            p.resoudre(&sys).unwrap(),
            (vec![vec![10, 2], vec![9, 1]], vec![vec![5, 2], vec![7, 1]])
        );
        // Un contrôleur manque : rien n'est deviné.
        std::fs::remove_file(sys.join("usb5")).unwrap();
        assert!(p.resoudre(&sys).is_none());
        assert!(identifier(&sys, &[8, 1]).is_err());
    }

    #[test]
    fn configuration_de_la_borne_completee_puis_rendue() {
        let borne = include_str!("../../../systeme/etc/config.toml");
        let p = Some((vec![vec![1, 2], vec![2, 1]], vec![vec![1, 3]]));
        let a = config_ports(borne, p.as_ref()).unwrap();
        assert!(a.contains("ports_src = [[1, 2], [2, 1]]\nports_dst = [[1, 3]]\n"));
        assert!(a.starts_with(borne.trim_end()));
        // Réécrire remplace, sans empiler ; libérer rend le fichier d'origine.
        assert_eq!(config_ports(&a, p.as_ref()).unwrap(), a);
        let vide = config_ports(&a, Some(&Default::default())).unwrap();
        assert_eq!(vide.trim_end(), borne.trim_end());
        // Réglage fait à la main : jamais écrasé.
        let main = format!("{borne}\n[usb_port_accesses]\nports_src = [[1, 1]]\n");
        assert!(config_ports(&main, p.as_ref()).is_err());
        // Ports introuvables : aucun port, et non tous.
        let ferme = config_ports(&a, None).unwrap();
        assert!(ferme.ends_with("ports_src = []\nports_dst = []\n"));
    }
}
