//! Réglage tracé de l'heure (v2.12.0). Borne autonome seulement : sur une borne en ligne, reculer
//! l'heure prolongerait la validité des PIN nominatifs gardés en cache.

use crate::Ctx;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Aucune borne de cette version n'a vécu avant : refuse une saisie manifestement fausse.
const PREMIERE_ANNEE: i16 = 2026;
const DERNIERE_ANNEE: i16 = 2099;
const REGLAGE: &str = "heure.json";

#[derive(Debug, Default, Serialize, Deserialize)]
struct Reglage {
    ancienne: String,
    nouvelle: String,
    ecart_secondes: i64,
}

impl Ctx {
    pub fn etat_heure(&self) -> Value {
        let z = jiff::ZonedDateTime::now();
        json!({
            "locale": z.strftime("%d/%m/%Y %H:%M").to_string(),
            "fuseau": z.time_zone().iana_name().unwrap_or("inconnu"),
            "dernier_reglage": self.path(REGLAGE).exists().then(|| self.read_json::<Reglage>(REGLAGE)),
        })
    }

    /// `voulue` : heure locale « AAAA-MM-JJTHH:MM ». L'ancienne et la nouvelle heure sont écrites au
    /// journal AVANT le changement, puis une seconde fois après.
    pub fn regler_heure(&self, voulue: &str) -> Result<String> {
        if crate::serveur::Liaison::ouvrir(self)?.is_some() {
            bail!("le réglage de l'heure est réservé à la borne autonome");
        }
        let d: jiff::civil::DateTime = voulue.parse().ok().context("date ou heure invalide")?;
        if !(PREMIERE_ANNEE..=DERNIERE_ANNEE).contains(&d.year()) {
            bail!("année attendue entre {PREMIERE_ANNEE} et {DERNIERE_ANNEE}");
        }
        let avant = jiff::ZonedDateTime::now();
        let apres = d.to_zoned_datetime(avant.time_zone().clone())?;
        let r = Reglage {
            ancienne: avant.strftime("%d/%m/%Y %H:%M:%S %:z").to_string(),
            nouvelle: apres.strftime("%d/%m/%Y %H:%M:%S %:z").to_string(),
            ecart_secondes: apres.timestamp().as_second() - avant.timestamp().as_second(),
        };
        let trace = format!(
            "ancienne {}, nouvelle {}, écart {:+} s",
            r.ancienne, r.nouvelle, r.ecart_secondes
        );
        log::warn!("réglage de l'heure demandé : {trace}");
        self.oublier_curseur()?;
        // Règle aussi l'horloge matérielle ; timedated agit hors du bac à sable d'admind.
        self.run(&[
            "timedatectl",
            "--no-ask-password",
            "set-time",
            &apres.strftime("%Y-%m-%d %H:%M:%S").to_string(),
        ])?;
        self.write_json(REGLAGE, &r)?;
        log::warn!("heure réglée : {trace}");
        Ok(format!(
            "Heure réglée : {}.",
            apres.strftime("%d/%m/%Y %H:%M")
        ))
    }
}
