//! Scènes animées de la charte v2 (docs/charte/animations.md) : objets 3D pré-calculés
//! (`sequences.rs`) et quelques formes SVG pleines (faisceau, lame, tête laser, ondes).
//!
//! Le mouvement se fait par choix d'image et par translation, ce que tiny-skia rend sans flou ni
//! transparence animée. Toutes les cotes sont en pixels d'écran.

use crate::anim;
use crate::app::Msg;
use crate::sequences::{self, Cadre, Seq};
use crate::style::{self, Palette};
use iced::widget::{Space, column, container, pin, row, stack, svg};
use iced::{Background, Border, Color, Element, Length, Point};

fn hx(c: Color) -> String {
    let [r, g, b, _] = c.into_rgba8();
    format!("#{r:02X}{g:02X}{b:02X}")
}

/// Un calque : viewBox et contenu SVG, couleurs `{encre}`, `{trait}`… remplacées par la palette.
fn calque(viewbox: &str, corps: &str) -> svg::Handle {
    let p: &Palette = style::c();
    let corps = corps
        .replace("{encre}", &hx(p.encre))
        .replace("{laiton}", &hx(p.laiton))
        .replace("{laitonfonce}", &hx(p.laiton_fonce))
        .replace("{analyse}", &hx(p.analyse))
        .replace("{analysefonce}", &hx(p.analyse_fonce))
        .replace("{sain}", &hx(p.sain))
        .replace("{sainfond}", &hx(p.sain_fond))
        .replace("{alerte}", &hx(p.alerte))
        .replace("{alertefond}", &hx(p.alerte_fond));
    let texte =
        format!("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"{viewbox}\">{corps}</svg>");
    // Charte v2 (realisation.md, « Cache des calques SVG ») : une poignée neuve à chaque image
    // obligeait iced à ré-analyser et re-tramer le SVG. On garde une poignée par texte final
    // (donc par thème) et on la clone : le clone garde l'identifiant, donc le cache d'iced.
    CALQUES.with(|c| {
        let mut c = c.borrow_mut();
        if c.len() > LIMITE_CALQUES {
            c.clear();
        }
        c.entry(texte)
            .or_insert_with_key(|t| svg::Handle::from_memory(t.clone().into_bytes()))
            .clone()
    })
}

/// Au-delà, le cache est vidé (variantes bornées : ~15 calques × 2 thèmes + 16 états de gravure).
const LIMITE_CALQUES: usize = 1024;

thread_local! {
    static CALQUES: std::cell::RefCell<std::collections::HashMap<String, svg::Handle>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

/// Place `e` en (x, y) px, décalages négatifs compris, dans une zone de `l` × `h` px découpée.
fn zone<'a>(e: Element<'a, Msg>, x: f32, y: f32, l: f32, h: f32) -> Element<'a, Msg> {
    container(
        pin(e)
            .position(Point::new(x, y))
            .width(Length::Fill)
            .height(Length::Fill),
    )
    .width(Length::Fixed(l))
    .height(Length::Fixed(h))
    .clip(true)
    .into()
}

/// Superpose des calques placés en (x, y) dans une scène de `l` × `h` px.
fn scene<'a>(
    l: f32,
    h: f32,
    calques: impl IntoIterator<Item = (Element<'a, Msg>, f32, f32)>,
) -> Element<'a, Msg> {
    let mut s = stack![];
    for (e, x, y) in calques {
        s = s.push(zone(e, x, y, l, h));
    }
    container(s)
        .width(Length::Fixed(l))
        .height(Length::Fixed(h))
        .into()
}

fn forme<'a>(l: f32, h: f32, corps: &str) -> Element<'a, Msg> {
    svg(calque(&format!("0 0 {l} {h}"), corps))
        .width(l)
        .height(h)
        .into()
}

fn aplat<'a>(l: f32, h: f32, c: Color, rayon: f32) -> Element<'a, Msg> {
    container(Space::new().width(l).height(h))
        .style(move |_| container::Style {
            background: Some(Background::Color(c)),
            border: Border::default().rounded(rayon),
            ..Default::default()
        })
        .into()
}

const fn cadre(haut: u32, hauteur: u32) -> Cadre {
    Cadre {
        haut,
        hauteur,
        blanchi: 0,
    }
}

/// Dernière image des séquences de clés : clé posée, de profil.
const CLE_POSEE: u32 = 15;

// ------------------------------------------------------------------- scènes

/// Clé détectée : elle arrive de la gauche en pivotant vers la porte (600 ms, une fois).
/// `sortie` : clé de sortie (laiton), qui arrive de la droite.
pub fn insertion<'a>(sortie: bool, p: f32) -> Element<'a, Msg> {
    let reste = 165.0 * (1.0 - anim::ease_bezier(p));
    let (s, x) = if sortie {
        (Seq::CleDestination, 170.0 + reste)
    } else {
        (Seq::Cle, 170.0 - reste)
    };
    let i = s.image_avancement(p);
    scene(
        580.0,
        126.0,
        [(sequences::vue_cadre(s, i, cadre(52, 126)), x, 0.0)],
    )
}

/// Cadre du disque : son plateau est une ellipse de centre (120, 55), rayons 100 et 44.
const DISQUE: Cadre = cadre(60, 134);

/// Disque détecté : il monte de 40 px (600 ms, une fois).
pub fn disque_detecte<'a>(p: f32) -> Element<'a, Msg> {
    let y = 40.0 * (1.0 - anim::ease_bezier(p));
    scene(
        240.0,
        174.0,
        [(sequences::vue_cadre(Seq::Disque, 0, DISQUE), 0.0, y)],
    )
}

fn tete_laser<'a>() -> Element<'a, Msg> {
    forme(
        12.0,
        45.0,
        "<rect fill=\"{analyse}\" x=\"4\" width=\"4\" height=\"9\"/>\
         <rect fill=\"{laitonfonce}\" y=\"11\" width=\"12\" height=\"34\" rx=\"3\"/>\
         <rect fill=\"{encre}\" y=\"8\" width=\"12\" height=\"34\" rx=\"3\"/>",
    )
}

/// Disque qui tourne (un demi-tour en 600 ms). `grave` : part gravée, les pistes sombres
/// gagnent du centre vers le bord et la tête laser le suit ; `None` (lecture) : la tête va et
/// vient. Animations réduites : disque immobile, les pistes suivent la progression.
pub fn disque<'a>(t: f32, grave: Option<f32>) -> Element<'a, Msg> {
    const CENTRE: f32 = 0.36;
    let reduites = style::animations_reduites();
    let i = if reduites {
        0
    } else {
        Seq::Disque.image_boucle(t, false)
    };
    let p = match grave {
        Some(p) => (p.clamp(0.0, 1.0) * 100.0).round() / 100.0,
        None if reduites => 0.5,
        None => anim::balayage(t / 1.5),
    };
    let r = CENTRE + (0.97 - CENTRE) * p;
    let mut c = vec![(sequences::vue_cadre(Seq::Disque, i, DISQUE), 0.0, 0.0)];
    if grave.is_some() {
        // Pistes gravées : ellipses opaques serrées (tiny-skia rend mal un SVG translucide).
        let mut pistes = String::new();
        let mut q = CENTRE;
        while q < r {
            pistes += &format!(
                "<ellipse fill=\"none\" stroke=\"{{analysefonce}}\" stroke-width=\"1.5\" cx=\"120\" cy=\"55\" rx=\"{:.1}\" ry=\"{:.1}\"/>",
                100.0 * q,
                44.0 * q
            );
            q += 0.04;
        }
        c.push((forme(240.0, 134.0, &pistes), 0.0, 0.0));
    }
    c.push((tete_laser(), 114.0 + 100.0 * r, 48.0));
    scene(240.0, 134.0, c)
}

/// Analyse : les fichiers défilent lentement (32 px/s) derrière le faisceau, qui balaie de haut
/// en bas (1,6 s par aller).
pub fn analyse<'a>(t: f32) -> Element<'a, Msg> {
    const L: f32 = 300.0;
    const H: f32 = 140.0;
    const PAS: f32 = 24.0;
    let largeurs = [212.0, 150.0, 188.0, 120.0, 200.0, 96.0, 168.0, 136.0];
    let periode = PAS * largeurs.len() as f32;
    let reduites = style::animations_reduites();
    let defile = if reduites {
        0.0
    } else {
        (t * 32.0).rem_euclid(periode)
    };
    let fond = container(Space::new().width(L).height(H)).style(style::creux);
    let mut c = vec![(fond.into(), 0.0, 0.0)];
    // Lignes rognées à la main au bord du creux : le rendu tiny-skia ne découpe ni les images ni
    // les SVG avec `clip`.
    // Une seule couche pour toutes les lignes : chaque élément d'une pile coûte un masque plein écran
    // par zone redessinée.
    let encre = style::c().trait_fort;
    let mut lignes = column![];
    let mut fin = 0.0;
    for k in 0..(((H + periode) / PAS).ceil() as usize) {
        let y = k as f32 * PAS + 12.0 - defile;
        let (haut, bas) = (y.max(5.0), (y + 10.0).min(H - 5.0));
        if bas - haut >= 1.0 {
            let l = largeurs[k % largeurs.len()];
            lignes = lignes.push(Space::new().height(haut - fin)).push(row![
                aplat(12.0, bas - haut, encre, 2.0),
                Space::new().width(12),
                aplat(l, bas - haut, encre, 2.0)
            ]);
            fin = bas;
        }
    }
    c.push((lignes.into(), 24.0, 0.0));
    if !reduites {
        let y = 6.0 + (H - 18.0) * anim::balayage(t);
        c.push((aplat(L - 24.0, 6.0, style::c().analyse, 3.0), 12.0, y));
    }
    scene(L, H, c)
}

/// Sain : le bouclier pivote de la tranche vers la face (420 ms, une fois), à 120 px.
pub fn sain<'a>(p: f32) -> Element<'a, Msg> {
    sequences::vue(
        Seq::Bouclier,
        Seq::Bouclier.image_avancement(p),
        sequences::COTE / 2.0,
    )
}

/// Durée totale de `sain_ondes` (ms).
pub const DUREE_ONDES: u64 = 1220;

/// Fin de passage : le bouclier, puis deux ondes qui s'élargissent par paliers et s'éteignent
/// (`p` : avancement sur `DUREE_ONDES`).
pub fn sain_ondes<'a>(p: f32) -> Element<'a, Msg> {
    const L: f32 = 210.0;
    const PALIERS: f32 = 6.0;
    let ms = p * DUREE_ONDES as f32;
    let mut c = Vec::new();
    for debut in [430.0, 710.0] {
        let q = (ms - debut) / 510.0;
        if (0.0..1.0).contains(&q) {
            let k = (q * PALIERS).floor();
            let r = 42.0 + (102.0 - 42.0) * k / (PALIERS - 1.0) - 3.0;
            let couleur = if k < 3.0 { "{sain}" } else { "{sainfond}" };
            c.push((
                forme(
                    L,
                    L,
                    &format!(
                        "<circle fill=\"none\" stroke=\"{couleur}\" stroke-width=\"6\" cx=\"105\" cy=\"105\" r=\"{r}\"/>"
                    ),
                ),
                0.0,
                0.0,
            ));
        }
    }
    c.push((sain(ms / 420.0), 45.0, 45.0));
    scene(L, L, c)
}

/// Durée totale de `menace` (ms) : 60 % de chute, puis le tremblement amorti.
pub const DUREE_MENACE: u64 = 900;

/// Menace : la herse tombe (courbe lourde cuite dans les images), puis l'emblème tremble de ±4 px.
pub fn menace<'a>(p: f32) -> Element<'a, Msg> {
    let (_, dx) = anim::herse(p);
    let i = Seq::EmblemeHerse.image_avancement(p / 0.6);
    let cote = sequences::COTE / 2.0;
    scene(
        cote + 8.0,
        cote,
        [(sequences::vue(Seq::EmblemeHerse, i, cote), 4.0 + dx, 0.0)],
    )
}

/// Borne hors service : porte fermée, immobile (aucune boucle).
pub fn hors_service<'a>() -> Element<'a, Msg> {
    sequences::vue(Seq::EmblemeHerse, CLE_POSEE, sequences::COTE / 2.0)
}

/// Fin de passage, retour à l'accueil : la herse retombe derrière l'utilisateur.
pub fn retrait<'a>(p: f32) -> Element<'a, Msg> {
    let i = Seq::EmblemeHerse.image_avancement((p - 0.3) / 0.4);
    sequences::vue(Seq::EmblemeHerse, i, sequences::COTE)
}

/// Copie : les fichiers sains descendent dans la clé de sortie, un toutes les 600 ms.
/// `blanchie` : réécriture sur la clé qui vient d'être blanchie.
pub fn copie<'a>(t: f32, blanchie: bool) -> Element<'a, Msg> {
    let s = if blanchie {
        Seq::CleBlanche
    } else {
        Seq::CleDestination
    };
    let mut c = Vec::new();
    if !style::animations_reduites() {
        for (k, x) in [58.0, 90.0, 122.0].into_iter().enumerate() {
            let q = ((t + 0.6 * k as f32) / 1.8).rem_euclid(1.0);
            // La clé, dessinée après, masque le fichier qui entre.
            c.push((aplat(18.0, 22.0, style::c().analyse, 3.0), x, 62.0 * q));
        }
    }
    c.push((
        sequences::vue_cadre(s, CLE_POSEE, cadre(70, 100)),
        0.0,
        40.0,
    ));
    scene(240.0, 140.0, c)
}

/// Blanchiment : la lame de laiton descend par sixièmes du travail réel et découvre la clé
/// blanchie. Rien n'est redessiné entre deux paliers.
pub fn effacement<'a>(p: f32) -> Element<'a, Msg> {
    const HAUT: u32 = 70;
    // Corps de la clé dans l'image : lignes 80 à 158.
    let palier = (p.clamp(0.0, 1.0) * 6.0).floor() as u32;
    let ligne = 80 + 13 * palier;
    let vue = Cadre {
        haut: HAUT,
        hauteur: 100,
        blanchi: if palier == 0 { 0 } else { ligne },
    };
    let mut c = vec![(sequences::vue_cadre(Seq::Cle, CLE_POSEE, vue), 0.0, 20.0)];
    if palier < 6 && !style::animations_reduites() {
        let lame = forme(
            200.0,
            8.0,
            "<rect fill=\"{laitonfonce}\" y=\"2\" width=\"200\" height=\"6\" rx=\"3\"/>\
             <rect fill=\"{laiton}\" width=\"200\" height=\"6\" rx=\"3\"/>",
        );
        c.push((lame, 20.0, 20.0 + (ligne - HAUT) as f32 - 3.0));
    }
    scene(240.0, 130.0, c)
}

/// Support illisible : la clé tremble trois fois, le triangle d'alerte apparaît (600 ms).
pub fn illisible<'a>(p: f32) -> Element<'a, Msg> {
    let dx = if p >= 1.0 {
        0.0
    } else {
        (p * std::f32::consts::PI * 6.0).sin() * 6.0 * (1.0 - p)
    };
    let e = anim::echelle_sceau(p);
    let (l, h) = (56.0 * e, 50.0 * e);
    let triangle = svg(calque(
        "50 20 50 44",
        "<path fill=\"{alerte}\" d=\"M75 22 98 62H52Z\"/>\
         <path d=\"M75 36v12M75 54v.5\" stroke=\"{alertefond}\" stroke-width=\"4\" stroke-linecap=\"round\"/>",
    ))
    .width(l)
    .height(h);
    scene(
        260.0,
        140.0,
        [
            (
                sequences::vue_cadre(Seq::Cle, CLE_POSEE, cadre(70, 100)),
                10.0 + dx,
                40.0,
            ),
            (triangle.into(), 130.0 - l / 2.0, 30.0 - h / 2.0),
        ],
    )
}

/// Attente du serveur : trois créneaux s'allument l'un après l'autre (1,2 s la boucle).
pub fn attente_serveur<'a>(t: f32) -> Element<'a, Msg> {
    let p = style::c();
    let allume = if style::animations_reduites() {
        3
    } else {
        (t / 0.4).rem_euclid(3.0) as usize + 1
    };
    scene(
        80.0,
        14.0,
        (0..3).map(|k| {
            let c = if k < allume { p.analyse } else { p.trait_ };
            (aplat(20.0, 14.0, c, 3.0), 30.0 * k as f32, 0.0)
        }),
    )
}

/// Galerie de toutes les scènes, en boucle (variable `BARBACANE_GALERIE`, construction de
/// développement `x11` seulement) : contrôle visuel des écrans difficiles à provoquer.
#[cfg(feature = "x11")]
pub fn galerie<'a>(t: f32) -> Element<'a, Msg> {
    use iced::widget::{column, row};
    let p = (t / 4.0).fract();
    column![
        row![insertion(false, p), insertion(true, p)].spacing(20),
        row![
            disque_detecte(p),
            disque(t, None),
            disque(t, Some(p)),
            effacement(p),
        ]
        .spacing(20),
        row![copie(t, false), copie(t, true), illisible(p), analyse(t)].spacing(20),
        row![
            sain_ondes(p),
            menace(p),
            hors_service(),
            retrait(p),
            attente_serveur(t)
        ]
        .spacing(20),
    ]
    .spacing(10)
    .padding(20)
    .into()
}

#[cfg(test)]
mod tests {
    #[test]
    fn calques_mis_en_cache_par_theme() {
        let c = || {
            super::calque(
                "0 0 1 1",
                "<rect fill=\"{laiton}\" width=\"1\" height=\"1\"/>",
            )
        };
        crate::style::set_nuit(false);
        let (a, b) = (c(), c());
        assert_eq!(
            a.id(),
            b.id(),
            "même calque, même thème : même poignée (cache iced)"
        );
        crate::style::set_nuit(true);
        assert_ne!(
            a.id(),
            c().id(),
            "changement de thème : nouvelle poignée (couleurs différentes)"
        );
        crate::style::set_nuit(false);
    }

    /// Chaque scène se construit sur toute sa durée (cadres dans l'image, images existantes).
    #[test]
    fn scenes_constructibles() {
        for i in 0..=40 {
            let p = i as f32 / 40.0;
            let _ = super::insertion(false, p);
            let _ = super::insertion(true, p);
            let _ = super::disque_detecte(p);
            let _ = super::disque(p * 3.0, Some(p));
            let _ = super::disque(p * 3.0, None);
            let _ = super::analyse(p * 7.0);
            let _ = super::sain_ondes(p);
            let _ = super::menace(p);
            let _ = super::retrait(p);
            let _ = super::copie(p * 2.0, i % 2 == 0);
            let _ = super::effacement(p);
            let _ = super::illisible(p);
            let _ = super::attente_serveur(p * 2.0);
        }
        let _ = super::hors_service();
    }
}
