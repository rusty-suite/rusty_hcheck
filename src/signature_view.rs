//! Carte « Signature numérique » de la page fichier unique : qui a signé le programme, par
//! quelle autorité, quand (horodatage), si le contenu est intact depuis, et l'avis de
//! Windows sur la confiance. Lecture faite en tâche de fond (voir [`start`]).

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};

use eframe::egui;
use rusty_core::lang::Lang;
use rusty_ui::{self as ui, tokens as tk, Text, Tone};

use crate::authenticode::{self, CertInfo, Signature, Trust};

/// Signature lue pour un fichier.
#[derive(Clone, Debug)]
pub struct SigView {
    pub path: PathBuf,
    pub sig: Signature,
    /// Avis du système (Windows seulement).
    pub trust: Option<Trust>,
}

/// Lit la signature de `path` dans un fil séparé (l'empreinte d'un gros programme prend un
/// moment).
pub fn start(path: &Path, ctx: &egui::Context) -> Receiver<SigView> {
    let (tx, rx) = mpsc::channel();
    let (path, ctx) = (path.to_path_buf(), ctx.clone());
    std::thread::spawn(move || {
        let sig = authenticode::inspect(&path);
        // L'avis du système n'a de sens que si une signature est présente.
        let trust = matches!(sig, Signature::Signed(_)).then(|| authenticode::system_trust(&path)).flatten();
        let _ = tx.send(SigView { path, sig, trust });
        ctx.request_repaint();
    });
    rx
}

fn t(lang: &Lang, key: &str) -> String {
    lang.t(&format!("ui.{key}"))
}

fn tf(lang: &Lang, key: &str, args: &[(&str, &str)]) -> String {
    lang.tf(&format!("ui.{key}"), args)
}

/// Ligne « libellé : valeur » de la grille.
fn row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.label(Text::Label.rich(label).color(tk::TEXT_SECONDARY));
    ui.add(egui::Label::new(Text::Body.rich(value).color(tk::TEXT_PRIMARY)).wrap());
    ui.end_row();
}

fn validity(lang: &Lang, c: &CertInfo) -> String {
    let range = tf(lang, "sig_validity_value", &[("from", &c.not_before), ("to", &c.not_after)]);
    if c.expired {
        format!("{range} · {}", t(lang, "sig_expired"))
    } else {
        range
    }
}

/// Affiche la carte (rien pour un fichier qui n'est pas un programme Windows).
pub fn show(ui: &mut egui::Ui, lang: &Lang, view: Option<&SigView>, reading: bool) {
    if reading {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(Text::Caption.rich(t(lang, "sig_reading")).color(tk::TEXT_SECONDARY));
        });
        return;
    }
    let Some(view) = view else { return };
    ui.add_space(tk::SPACE_2);
    ui.label(Text::Overline.rich(t(lang, "sig_title")).color(tk::TEXT_SECONDARY));
    let info = match &view.sig {
        Signature::NotPe => {
            ui.label(Text::Caption.rich(t(lang, "sig_not_pe")).color(tk::TEXT_MUTED));
            return;
        }
        Signature::Unsigned => {
            ui::banner(ui, Tone::Info, &t(lang, "sig_unsigned"), Some(&t(lang, "sig_unsigned_text")));
            return;
        }
        Signature::Invalid(detail) => {
            ui::banner(ui, Tone::Warning, &t(lang, "sig_invalid"), Some(detail));
            return;
        }
        Signature::Signed(info) => info,
    };

    // Verdict : contenu modifié d'abord (le plus grave), puis l'avis de Windows, sinon (Linux)
    // seulement la conformité du contenu.
    let signer = info.signer.name.clone();
    let (tone, title, text) = match view.trust {
        _ if !info.digest_ok || view.trust == Some(Trust::BadDigest) => (Tone::Error, t(lang, "sig_modified"), t(lang, "sig_modified_text")),
        Some(Trust::Trusted) => (Tone::Success, t(lang, "sig_valid"), tf(lang, "sig_valid_text", &[("signer", &signer)])),
        Some(Trust::Other(code)) => (Tone::Warning, t(lang, "sig_not_trusted"), format!("{} (0x{code:08X})", t(lang, Trust::Other(code).key()))),
        Some(other) => (Tone::Warning, t(lang, "sig_not_trusted"), t(lang, other.key())),
        None => (Tone::Info, t(lang, "sig_intact"), tf(lang, "sig_intact_text", &[("signer", &signer)])),
    };
    ui::banner(ui, tone, &title, Some(&text));

    ui::card(ui, |ui| {
        egui::Grid::new("sig_grid").num_columns(2).spacing([tk::SPACE_6, tk::SPACE_2]).show(ui, |ui| {
            let s = &info.signer;
            row(ui, &t(lang, "sig_signer"), &s.name);
            if !s.organization.is_empty() && s.organization != s.name {
                row(ui, &t(lang, "sig_organization"), &s.organization);
            }
            row(ui, &t(lang, "sig_issuer"), &s.issuer);
            row(ui, &t(lang, "sig_validity"), &validity(lang, s));
            let ts = match &info.timestamp {
                Some(ts) => match &ts.authority {
                    Some(a) => format!("{} · {a}", ts.date),
                    None => ts.date.clone(),
                },
                None => t(lang, "sig_no_timestamp"),
            };
            row(ui, &t(lang, "sig_timestamp"), &ts);
            row(ui, &t(lang, "sig_algorithm"), &info.digest_alg);
            if info.nested > 0 {
                row(ui, &t(lang, "sig_nested"), &info.nested.to_string());
            }
        });
        ui::row_separator(ui);
        ui.label(Text::Overline.rich(t(lang, "sig_serial")).color(tk::TEXT_MUTED));
        ui::copy_value(ui, "sig_serial", &info.signer.serial);
        ui.label(Text::Overline.rich(t(lang, "sig_thumbprint_sha1")).color(tk::TEXT_MUTED));
        ui::copy_value(ui, "sig_sha1", &info.signer.sha1);
        ui.label(Text::Overline.rich(t(lang, "sig_thumbprint_sha256")).color(tk::TEXT_MUTED));
        ui::copy_value(ui, "sig_sha256", &info.signer.sha256);
        if !info.others.is_empty() {
            ui::row_separator(ui);
            egui::CollapsingHeader::new(Text::Label.rich(tf(lang, "sig_others", &[("n", &info.others.len().to_string())])).color(tk::TEXT_SECONDARY))
                .id_salt("sig_others")
                .show(ui, |ui| {
                    for c in &info.others {
                        ui.label(Text::BodyStrong.rich(&c.name).color(tk::TEXT_PRIMARY));
                        ui.label(Text::Caption.rich(format!("{} {} · {}", t(lang, "sig_issued_by"), c.issuer, validity(lang, c))).color(tk::TEXT_SECONDARY));
                        ui.add_space(tk::SPACE_1);
                    }
                });
        }
        if view.trust.is_none() {
            ui::row_separator(ui);
            ui.label(Text::Caption.rich(t(lang, "sig_linux_note")).color(tk::TEXT_MUTED));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticode::{SignatureInfo, Timestamp};

    /// Rendu sans écran de tous les états de la carte, dans toutes les langues : aucun texte
    /// manquant (une clé absente s'afficherait telle quelle) et aucune erreur.
    #[test]
    fn card_renders_every_state_in_every_language() {
        let cert = |name: &str| CertInfo { name: name.into(), organization: "Org".into(), issuer: "CA".into(), not_before: "2026-01-01 00:00 UTC".into(), not_after: "2027-01-01 00:00 UTC".into(), ..Default::default() };
        let info = SignatureInfo {
            signer: cert("Éditeur"),
            others: vec![cert("CA")],
            timestamp: Some(Timestamp { date: "2026-06-01 10:00 UTC".into(), authority: Some("TSA".into()) }),
            digest_alg: "SHA-256".into(),
            digest_ok: true,
            nested: 1,
        };
        let bad = SignatureInfo { digest_ok: false, timestamp: None, ..info.clone() };
        let views = [
            (Signature::NotPe, None),
            (Signature::Unsigned, None),
            (Signature::Invalid("x".into()), None),
            (Signature::Signed(Box::new(info.clone())), Some(Trust::Trusted)),
            (Signature::Signed(Box::new(info.clone())), Some(Trust::UntrustedRoot)),
            (Signature::Signed(Box::new(info.clone())), Some(Trust::Other(5))),
            (Signature::Signed(Box::new(info)), None),
            (Signature::Signed(Box::new(bad)), Some(Trust::BadDigest)),
        ];
        for stem in rusty_core::lang::STEMS {
            let lang = Lang::load(crate::language::PACKS, &std::env::temp_dir().join("rusty_hcheck_sig_test"), stem);
            for (sig, trust) in &views {
                let view = SigView { path: PathBuf::from("a.exe"), sig: sig.clone(), trust: *trust };
                let ctx = egui::Context::default();
                ui::install(&ctx);
                let _ = ctx.run(egui::RawInput::default(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| show(ui, &lang, Some(&view), false));
                });
            }
            for key in ["sig_title", "sig_valid_text", "sig_trust_other", "sig_linux_note", "sig_others"] {
                assert!(!t(&lang, key).starts_with("ui."), "{stem} : {key}");
            }
        }
    }
}
