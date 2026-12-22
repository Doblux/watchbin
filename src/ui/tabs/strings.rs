use crate::static_analysis::{StaticReport, StringEncoding, StringFinding, StringsReport};
use crate::ui::UiState;
use eframe::egui;

pub fn show(ui: &mut egui::Ui, report: &StaticReport, ui_state: &mut UiState) {
    ui.heading("Strings");
    ui.add_space(6.0);

    ui.horizontal_wrapped(|ui| {
        ui.label("Filtro:");
        ui.add(egui::TextEdit::singleline(&mut ui_state.strings_filter).desired_width(220.0));

        ui.add_space(8.0);
        ui.label("Largo mínimo:");
        ui.add(egui::DragValue::new(&mut ui_state.strings_min_len).range(1..=128));
    });

    ui.add_space(6.0);
    ui.separator();
    ui.add_space(6.0);

    let Some(strings) = &report.strings else {
        // Sin reporte no hay índices válidos: liberar la caché del análisis anterior.
        ui_state.strings_filter_cache = Default::default();
        if let Some(progress) = &report.strings_progress {
            let total = progress
                .total_bytes
                .map_or_else(|| String::from("?"), |total| total.to_string());
            ui.label(format!(
                "Analizando strings… {} de {} bytes ({} encontrados)",
                progress.bytes_scanned, total, progress.strings_found
            ));
        } else if let Some(error) = &report.strings_error {
            ui.colored_label(
                ui.visuals().error_fg_color,
                format!("No se pudieron extraer strings: {error}"),
            );
        } else {
            ui.weak("Módulo pendiente: la extracción de strings estará disponible próximamente.");
        }
        return;
    };

    for warning in &strings.warnings {
        ui.colored_label(
            ui.visuals().warn_fg_color,
            format!("Advertencia: {warning}"),
        );
    }

    let filtered_len = filtered_indices(strings, ui_state).len();

    ui.label(format!(
        "Mostrando {} de {} strings únicos ({} coincidencias, {} bytes escaneados{})",
        filtered_len,
        strings.findings.len(),
        strings.total_found,
        strings.bytes_scanned,
        if strings.truncated { ", truncado" } else { "" }
    ));
    ui.add_space(4.0);

    if filtered_len == 0 {
        ui.weak("No hay strings que coincidan con el filtro actual.");
        return;
    }

    let indices = &ui_state.strings_filter_cache.indices;
    let row_height = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
    egui::ScrollArea::vertical()
        .id_salt("strings_scroll")
        .auto_shrink([false, false])
        .show_rows(ui, row_height, indices.len(), |ui, row_range| {
            let Some(row_indices) = indices.get(row_range) else {
                return;
            };
            for &index in row_indices {
                let Some(entry) = strings.findings.get(index) else {
                    continue;
                };
                ui.add(egui::Label::new(egui::RichText::new(&entry.text).monospace()).truncate())
                    .on_hover_text(finding_tooltip(entry));
            }
        });
}

/// Recalcula los índices filtrados solo si cambió el filtro o el reporte.
fn filtered_indices<'state>(
    strings: &StringsReport,
    ui_state: &'state mut UiState,
) -> &'state [usize] {
    let query = ui_state.strings_filter.trim().to_lowercase();
    let min_len = ui_state.strings_min_len;
    let cache = &mut ui_state.strings_filter_cache;

    let stale = !cache.valid
        || cache.query != query
        || cache.min_len != min_len
        || cache.findings_len != strings.findings.len()
        || cache.total_found != strings.total_found
        || cache.bytes_scanned != strings.bytes_scanned;

    if stale {
        cache.indices.clear();
        cache.indices.extend(
            strings
                .findings
                .iter()
                .enumerate()
                .filter(|(_, entry)| {
                    entry.text.chars().count() >= min_len
                        && (query.is_empty() || entry.text.to_lowercase().contains(&query))
                })
                .map(|(index, _)| index),
        );
        cache.query = query;
        cache.min_len = min_len;
        cache.findings_len = strings.findings.len();
        cache.total_found = strings.total_found;
        cache.bytes_scanned = strings.bytes_scanned;
        cache.valid = true;
    }

    &cache.indices
}

fn finding_tooltip(finding: &StringFinding) -> String {
    let mut tooltip = format!(
        "{} · offset 0x{:x} · {} bytes · {} aparición{}",
        encoding_label(finding.encoding),
        finding.offset,
        finding.length,
        finding.occurrences,
        if finding.occurrences == 1 { "" } else { "es" }
    );
    if finding.truncated {
        tooltip.push_str("\nTruncado a la longitud máxima configurada.");
    }
    for signal in &finding.signals {
        tooltip.push_str("\n• ");
        tooltip.push_str(signal.reason);
    }
    tooltip
}

fn encoding_label(encoding: StringEncoding) -> &'static str {
    match encoding {
        StringEncoding::Ascii => "ASCII",
        StringEncoding::Utf8 => "UTF-8",
        StringEncoding::Utf16Le => "UTF-16LE",
        StringEncoding::Utf16Be => "UTF-16BE",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(text: &str, offset: u64) -> StringFinding {
        StringFinding {
            text: text.to_owned(),
            offset,
            length: text.len(),
            encoding: StringEncoding::Ascii,
            occurrences: 1,
            truncated: false,
            signals: Vec::new(),
        }
    }

    fn strings_report(findings: Vec<StringFinding>) -> StringsReport {
        StringsReport {
            total_found: findings.len(),
            findings,
            bytes_scanned: 100,
            truncated: false,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn filter_cache_follows_query_and_min_len() {
        let report = strings_report(vec![
            finding("hello", 0),
            finding("WORLD", 10),
            finding("hell", 20),
        ]);
        let mut state = UiState {
            strings_filter: String::from("hell"),
            strings_min_len: 4,
            ..UiState::default()
        };

        assert_eq!(filtered_indices(&report, &mut state), &[0, 2][..]);

        state.strings_filter = String::from("world");
        assert_eq!(filtered_indices(&report, &mut state), &[1][..]);

        state.strings_filter.clear();
        state.strings_min_len = 5;
        assert_eq!(filtered_indices(&report, &mut state), &[0, 1][..]);
    }

    #[test]
    fn filter_cache_is_discarded_when_report_changes() {
        let first = strings_report(vec![finding("alpha", 0), finding("beta", 10)]);
        let mut state = UiState::default();
        assert_eq!(filtered_indices(&first, &mut state), &[0, 1][..]);

        // La pestaña limpia la caché cuando el reporte pasa a None.
        state.strings_filter_cache = Default::default();
        let second = strings_report(vec![finding("gamma", 0)]);
        assert_eq!(filtered_indices(&second, &mut state), &[0][..]);
    }
}
