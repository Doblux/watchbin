use crate::static_analysis::{StaticReport, StringEncoding, StringFinding};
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

    let query = ui_state.strings_filter.trim().to_lowercase();
    let filtered: Vec<&StringFinding> = strings
        .findings
        .iter()
        .filter(|entry| {
            entry.text.chars().count() >= ui_state.strings_min_len
                && (query.is_empty() || entry.text.to_lowercase().contains(&query))
        })
        .collect();

    ui.label(format!(
        "Mostrando {} de {} strings únicos ({} coincidencias, {} bytes escaneados{})",
        filtered.len(),
        strings.findings.len(),
        strings.total_found,
        strings.bytes_scanned,
        if strings.truncated { ", truncado" } else { "" }
    ));
    ui.add_space(4.0);

    if filtered.is_empty() {
        ui.weak("No hay strings que coincidan con el filtro actual.");
        return;
    }

    let row_height = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
    egui::ScrollArea::vertical()
        .id_salt("strings_scroll")
        .auto_shrink([false, false])
        .show_rows(ui, row_height, filtered.len(), |ui, row_range| {
            for entry in &filtered[row_range] {
                ui.add(egui::Label::new(egui::RichText::new(&entry.text).monospace()).truncate())
                    .on_hover_text(finding_tooltip(entry));
            }
        });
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
