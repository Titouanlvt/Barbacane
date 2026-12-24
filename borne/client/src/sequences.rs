//! Objets 3D pré-calculés de la charte v2 (`docs/charte/3d/`, composant Objets3D) : une bande PNG
//! par séquence et par thème, images de même taille côte à côte (240 × 240 px, sauf `Seq::taille`).
//!
//! Rendu : chaque bande est décodée et découpée UNE fois ; les poignées d'image sont gardées, donc
//! iced garde les pixels en cache. Aucune 3D ni mise à l'échelle par trame (charte, realisation.md).

use crate::app::Msg;
use crate::style;
use iced::widget::image;
use iced::{Element, Length};

/// Côté d'une image dans les bandes (sequences.json, `cote`).
pub const COTE: f32 = 240.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Seq {
    EmblemePivot,
    EmblemeConstruction,
    EmblemeHerse,
    Cle,
    CleDestination,
    CleBlanche,
    Bouclier,
    Disque,
    Analyse,
    Fichier,
}

impl Seq {
    /// (images, images par seconde) — docs/charte/3d/sequences.json (vérifié par un test).
    pub const fn format(self) -> (u32, u32) {
        match self {
            Seq::EmblemePivot => (24, 15),
            Seq::EmblemeConstruction => (32, 15),
            Seq::EmblemeHerse => (16, 30),
            Seq::Cle => (16, 30),
            Seq::CleDestination => (16, 30),
            Seq::CleBlanche => (1, 1),
            Seq::Bouclier => (14, 30),
            Seq::Disque => (18, 30),
            // Image choisie par l'avancement, pas par le temps
            Seq::Analyse => (12, 1),
            Seq::Fichier => (1, 1),
        }
    }

    /// (largeur, hauteur) d'une image, en pixels — sequences.json (vérifié par un test).
    const fn taille(self) -> (u32, u32) {
        match self {
            Seq::Analyse => (400, 140),
            Seq::Fichier => (28, 28),
            _ => (COTE_PX, COTE_PX),
        }
    }

    #[cfg(test)]
    fn nom(self) -> &'static str {
        match self {
            Seq::EmblemePivot => "embleme-pivot",
            Seq::EmblemeConstruction => "embleme-construction",
            Seq::EmblemeHerse => "embleme-herse",
            Seq::Cle => "cle",
            Seq::CleDestination => "cle-destination",
            Seq::CleBlanche => "cle-blanche",
            Seq::Bouclier => "bouclier",
            Seq::Disque => "disque",
            Seq::Analyse => "analyse",
            Seq::Fichier => "fichier",
        }
    }

    fn octets(self, nuit: bool) -> &'static [u8] {
        macro_rules! bande {
            ($n:literal) => {
                if nuit {
                    include_bytes!(concat!("../../../docs/charte/3d/", $n, "-nuit.png")).as_slice()
                } else {
                    include_bytes!(concat!("../../../docs/charte/3d/", $n, "-jour.png")).as_slice()
                }
            };
        }
        match self {
            Seq::EmblemePivot => bande!("embleme-pivot"),
            Seq::EmblemeConstruction => bande!("embleme-construction"),
            Seq::EmblemeHerse => bande!("embleme-herse"),
            Seq::Cle => bande!("cle"),
            Seq::CleDestination => bande!("cle-destination"),
            Seq::CleBlanche => bande!("cle-blanche"),
            Seq::Bouclier => bande!("bouclier"),
            Seq::Disque => bande!("disque"),
            Seq::Analyse => bande!("analyse"),
            Seq::Fichier => bande!("fichier"),
        }
    }

    /// Image `i` pour le thème courant, vue par le cadre `c`. La bande est décodée une seule fois ;
    /// chaque image demandée est recadrée une fois puis gardée (le découpage par `clip` d'une image
    /// n'est pas respecté par le rendu tiny-skia).
    fn poignee(self, i: u32, c: Cadre) -> image::Handle {
        let nuit = style::est_nuit();
        POIGNEES.with(|p| {
            p.borrow_mut()
                .entry((self, nuit, i, c))
                .or_insert_with(|| {
                    let mut img = image_de(self, nuit, i);
                    if c.blanchi > 0 {
                        // Clé blanchie jusqu'à la ligne `blanchi`, clé d'origine au-dessous.
                        let blanche = image_de(Seq::CleBlanche, nuit, 0);
                        let n = (c.blanchi * COTE_PX * 4) as usize;
                        img[..n].copy_from_slice(&blanche[..n]);
                    }
                    let (largeur, _) = self.taille();
                    let l = (largeur * 4) as usize;
                    let (d, f) = (c.haut as usize * l, (c.haut + c.hauteur) as usize * l);
                    image::Handle::from_rgba(largeur, c.hauteur, img[d..f].to_vec())
                })
                .clone()
        })
    }

    /// Image correspondant à l'avancement `p` (0 → 1) d'une séquence jouée une fois.
    pub fn image_avancement(self, p: f32) -> u32 {
        let (n, _) = self.format();
        ((p.clamp(0.0, 1.0) * (n - 1) as f32).round() as u32).min(n - 1)
    }

    /// Image au temps `t` (s) d'une séquence en boucle ; `aller_retour` : 0‥n-1‥0.
    pub fn image_boucle(self, t: f32, aller_retour: bool) -> u32 {
        let (n, ips) = self.format();
        let k = (t.max(0.0) * ips as f32) as u32;
        if aller_retour && n > 1 {
            let periode = 2 * (n - 1);
            let i = k % periode;
            if i < n { i } else { periode - i }
        } else {
            k % n
        }
    }
}

const COTE_PX: u32 = 240;

/// Partie visible d'une image : bande horizontale de `hauteur` lignes à partir de `haut`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cadre {
    pub haut: u32,
    pub hauteur: u32,
    /// Blanchiment : lignes (depuis le haut de l'image) déjà prises dans `cle-blanche`
    pub blanchi: u32,
}

const ENTIER: Cadre = Cadre {
    haut: 0,
    hauteur: COTE_PX,
    blanchi: 0,
};

type Bandes = std::collections::HashMap<(Seq, bool), Vec<Vec<u8>>>;
type Poignees = std::collections::HashMap<(Seq, bool, u32, Cadre), image::Handle>;

thread_local! {
    static BANDES: std::cell::RefCell<Bandes> = std::cell::RefCell::new(Bandes::new());
    static POIGNEES: std::cell::RefCell<Poignees> = std::cell::RefCell::new(Poignees::new());
}

/// Pixels RGBA de l'image `i` d'une bande, décodée au premier appel.
fn image_de(s: Seq, nuit: bool, i: u32) -> Vec<u8> {
    BANDES.with(|b| {
        let mut b = b.borrow_mut();
        let images = b
            .entry((s, nuit))
            .or_insert_with(|| decouper(s.octets(nuit), s.taille()));
        images[(i as usize).min(images.len() - 1)].clone()
    })
}

/// Découpe une bande PNG horizontale d'images de `l` × `h` (ressource embarquée : format vérifié
/// par le test `format_conforme_a_sequences_json`).
fn decouper(png: &'static [u8], (l, h): (u32, u32)) -> Vec<Vec<u8>> {
    let rgba = ::image::load_from_memory_with_format(png, ::image::ImageFormat::Png)
        .expect("bande PNG embarquée illisible")
        .to_rgba8();
    (0..rgba.width() / l)
        .map(|k| {
            ::image::imageops::crop_imm(&rgba, k * l, 0, l, h)
                .to_image()
                .into_raw()
        })
        .collect()
}

/// Image `i` de la séquence, affichée à `cote` px (240 ou 120 : taille de rendu ou sa moitié exacte).
pub fn vue<'a>(s: Seq, i: u32, cote: f32) -> Element<'a, Msg> {
    let (n, _) = s.format();
    image(s.poignee(i.min(n - 1), ENTIER))
        .width(Length::Fixed(cote))
        .height(Length::Fixed(cote))
        .into()
}

/// Image `i` à sa taille de rendu, sans les marges vides au-dessus et au-dessous de l'objet.
pub fn vue_cadre<'a>(s: Seq, i: u32, c: Cadre) -> Element<'a, Msg> {
    let (n, _) = s.format();
    image(s.poignee(i.min(n - 1), c))
        .width(Length::Fixed(COTE))
        .height(Length::Fixed(c.hauteur as f32))
        .into()
}

/// Image `i` entière, à sa taille de rendu.
pub fn vue_pleine<'a>(s: Seq, i: u32) -> Element<'a, Msg> {
    let (n, _) = s.format();
    let (l, h) = s.taille();
    let c = Cadre {
        haut: 0,
        hauteur: h,
        blanchi: 0,
    };
    image(s.poignee(i.min(n - 1), c))
        .width(Length::Fixed(l as f32))
        .height(Length::Fixed(h as f32))
        .into()
}

#[cfg(test)]
mod tests {
    use super::Seq;

    #[test]
    fn format_conforme_a_sequences_json() {
        let j: serde_json::Value =
            serde_json::from_str(include_str!("../../../docs/charte/3d/sequences.json")).unwrap();
        assert_eq!(j["cote"], 240);
        for s in [
            Seq::EmblemePivot,
            Seq::EmblemeConstruction,
            Seq::EmblemeHerse,
            Seq::Cle,
            Seq::CleDestination,
            Seq::CleBlanche,
            Seq::Bouclier,
            Seq::Disque,
            Seq::Analyse,
            Seq::Fichier,
        ] {
            let (n, ips) = s.format();
            assert_eq!(j["sequences"][s.nom()]["images"], n, "{}", s.nom());
            assert_eq!(j["sequences"][s.nom()]["ips"], ips, "{}", s.nom());
            let (l, h) = s.taille();
            let e = &j["sequences"][s.nom()];
            assert_eq!(e["largeur"].as_u64().unwrap_or(240), u64::from(l));
            assert_eq!(e["hauteur"].as_u64().unwrap_or(240), u64::from(h));
            // Taille de la bande PNG = n images côte à côte (en-tête IHDR)
            for nuit in [false, true] {
                let o = s.octets(nuit);
                let lb = u32::from_be_bytes([o[16], o[17], o[18], o[19]]);
                let hb = u32::from_be_bytes([o[20], o[21], o[22], o[23]]);
                assert_eq!((lb, hb), (l * n, h), "{} nuit={nuit}", s.nom());
            }
        }
    }

    #[test]
    fn cadres_dans_l_image_et_gardes_en_cache() {
        crate::style::set_nuit(false);
        let c = super::Cadre {
            haut: 60,
            hauteur: 120,
            blanchi: 100,
        };
        assert_eq!(Seq::Cle.poignee(15, c).id(), Seq::Cle.poignee(15, c).id());
        assert_ne!(
            Seq::Cle.poignee(15, c).id(),
            Seq::Cle.poignee(15, super::ENTIER).id()
        );
    }

    #[test]
    fn boucles() {
        assert_eq!(Seq::EmblemePivot.image_boucle(0.0, true), 0);
        // 15 i/s, 24 images, aller-retour : période 46 images
        assert_eq!(Seq::EmblemePivot.image_boucle(23.0 / 15.0, true), 23);
        assert_eq!(Seq::EmblemePivot.image_boucle(24.0 / 15.0, true), 22);
        assert_eq!(Seq::Disque.image_boucle(18.0 / 30.0, false), 0);
        assert_eq!(Seq::Bouclier.image_avancement(1.0), 13);
        assert_eq!(Seq::Bouclier.image_avancement(0.0), 0);
    }
}
