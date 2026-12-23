use crate::app::AnalysisState;
use crate::static_analysis::{LookupLink, StaticReport};
use eframe::egui::{self, RichText};

const SECTION_GAP: f32 = 18.0;
const HEADING_GAP: f32 = 6.0;
const BLOCK_GAP: f32 = 8.0;
const URL_PREVIEW_CHARS: usize = 50;

/// - Requiere: nada.
/// - Asegura: dibuja información del archivo, hashes, enlaces externos y hallazgos; muestra mensajes de avance o vacío según el estado.
/// - Modifica: nada.
/// - Puede pasar: que la sección de hallazgos muestre el mensaje de pendiente porque `findings` está vacío.
/// - No puede pasar: panic; abrir enlaces automáticamente.
/// - Invariante: no aplica.
pub fn show(ui: &mut egui::Ui, state: &AnalysisState, report: &StaticReport, has_path: bool) {
    egui::ScrollArea::vertical()
        .id_salt("summary_scroll")
        .auto_shrink([false, true])
        .show(ui, |ui| {
            if let AnalysisState::Error(message) = state {
                ui.colored_label(ui.visuals().error_fg_color, format!("Error: {message}"));
                ui.add_space(SECTION_GAP);
            }

            ui.heading("Información del archivo");
            ui.add_space(HEADING_GAP);
            if let Some(info) = &report.file_info {
                ui.add(egui::Label::new(RichText::new(&info.name).strong()).truncate())
                    .on_hover_text(&info.name);

                let path = info.path.display().to_string();
                ui.add(
                    egui::Label::new(RichText::new(&path).monospace().weak()).truncate(),
                )
                .on_hover_text(path);

                ui.add_space(BLOCK_GAP);
                ui.horizontal(|ui| {
                    ui.strong("Tamaño:");
                    ui.monospace(format!("{} bytes", info.size_bytes));
                });
            } else if matches!(state, AnalysisState::Hashing) {
                ui.label("Analizando archivo...");
            } else if has_path {
                ui.label("Listo para analizar.");
            } else {
                ui.label("Seleccioná un binario para comenzar.");
            }

            section_break(ui);

            ui.heading("Hashes");
            ui.add_space(HEADING_GAP);
            if let Some(hashes) = &report.hashes {
                hash_block(ui, "SHA-256:", &hashes.sha256);
                ui.add_space(BLOCK_GAP);
                hash_block(ui, "SHA-1:", &hashes.sha1);
                ui.add_space(BLOCK_GAP);
                hash_block(ui, "MD5:", &hashes.md5);
            } else if matches!(state, AnalysisState::Hashing) {
                ui.label("Calculando hashes...");
            } else {
                ui.label("Sin hashes calculados todavía.");
            }

            section_break(ui);

            ui.heading("Consultas externas");
            ui.add_space(HEADING_GAP);
            if !report.lookup_links.is_empty() {
                for link in &report.lookup_links {
                    lookup_link_row(ui, link);
                }
            } else if matches!(state, AnalysisState::Hashing) {
                ui.label("Generando enlaces cuando finalicen los hashes...");
            } else if report.hashes.is_some() {
                ui.weak("No se pudieron generar enlaces válidos con los hashes disponibles.");
            } else {
                ui.weak("Los enlaces de consulta estarán disponibles tras calcular los hashes.");
            }

            section_break(ui);

            ui.heading("Hallazgos e indicadores");
            ui.add_space(HEADING_GAP);
            if report.findings.is_empty() {
                ui.weak("Pendiente: los hallazgos e indicadores se mostrarán acá cuando se implementen los analizadores.");
            } else {
                for finding in &report.findings {
                    ui.label(format!("• {finding}"));
                }
            }
        });
}

fn section_break(ui: &mut egui::Ui) {
    ui.add_space(SECTION_GAP);
    ui.separator();
    ui.add_space(HEADING_GAP);
}

fn hash_block(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.strong(label);
        if ui.small_button("Copiar").clicked() {
            ui.ctx().copy_text(value.to_owned());
        }
    });
    ui.add(egui::Label::new(RichText::new(value).monospace()).truncate())
        .on_hover_text(value);
}

fn lookup_link_row(ui: &mut egui::Ui, link: &LookupLink) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;

        ui.strong(link.platform).on_hover_text(link.description);
        ui.weak(link.hash_kind);

        let link_color = ui.visuals().hyperlink_color;
        ui.hyperlink_to(
            RichText::new(url_preview(&link.url))
                .color(link_color)
                .underline(),
            &link.url,
        )
        .on_hover_text(&link.url);

        if ui.small_button("Copiar").clicked() {
            ui.ctx().copy_text(link.url.clone());
        }
    });
}

/// Recorta la URL para mostrarla en una fila sin perder el enlace completo.
/// - Requiere: nada.
/// - Asegura: devuelve la URL intacta si tiene 50 caracteres o menos; si no, 49 caracteres más puntos suspensivos.
/// - Modifica: nada.
/// - Puede pasar: recortar una URL larga.
/// - No puede pasar: panic; devolver más de 50 caracteres.
/// - Invariante: no aplica.
fn url_preview(url: &str) -> String {
    if url.chars().count() <= URL_PREVIEW_CHARS {
        return url.to_owned();
    }

    let mut preview: String = url.chars().take(URL_PREVIEW_CHARS - 1).collect();
    preview.push('…');
    preview
}

#[cfg(test)]
mod tests {
    use super::url_preview;

    #[test]
    fn url_preview_is_capped_at_50_chars() {
        let long_url = format!("https://www.virustotal.com/gui/file/{}", "a".repeat(80));
        let preview = url_preview(&long_url);

        assert_eq!(preview.chars().count(), 50);
        assert!(preview.ends_with('…'));
        assert!(long_url.starts_with(preview.trim_end_matches('…')));
        assert_eq!(url_preview("https://a.bc"), "https://a.bc");
    }
}
