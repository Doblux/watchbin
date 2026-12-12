use crate::static_analysis::StaticReport;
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

    let Some(entries) = &report.strings else {
        ui.weak("Módulo pendiente: la extracción de strings estará disponible próximamente.");
        return;
    };

    let query = ui_state.strings_filter.trim().to_lowercase();
    let filtered: Vec<&str> = entries
        .iter()
        .map(String::as_str)
        .filter(|entry| {
            entry.chars().count() >= ui_state.strings_min_len
                && (query.is_empty() || entry.to_lowercase().contains(&query))
        })
        .collect();

    ui.label(format!(
        "Mostrando {} de {} strings",
        filtered.len(),
        entries.len()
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
                ui.add(egui::Label::new(egui::RichText::new(*entry).monospace()).truncate())
                    .on_hover_text(*entry);
            }
        });
}
