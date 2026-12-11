use crate::app::AnalysisState;
use crate::static_analysis::StaticReport;
use eframe::egui;

pub fn show(ui: &mut egui::Ui, state: &AnalysisState, report: &StaticReport, has_path: bool) {
    egui::ScrollArea::both()
        .id_salt("summary_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if let AnalysisState::Error(message) = state {
                ui.colored_label(ui.visuals().error_fg_color, format!("Error: {message}"));
                ui.add_space(10.0);
            }

            ui.heading("Información del archivo");
            ui.add_space(4.0);
            if let Some(info) = &report.file_info {
                egui::Grid::new("file_info_grid")
                    .num_columns(2)
                    .spacing([12.0, 4.0])
                    .show(ui, |ui| {
                        ui.strong("Nombre:");
                        ui.monospace(&info.name);
                        ui.end_row();

                        ui.strong("Ruta:");
                        ui.monospace(info.path.display().to_string());
                        ui.end_row();

                        ui.strong("Tamaño:");
                        ui.monospace(format!("{} bytes", info.size_bytes));
                        ui.end_row();
                    });
            } else if matches!(state, AnalysisState::Hashing) {
                ui.label("Analizando archivo...");
            } else if has_path {
                ui.label("Listo para analizar.");
            } else {
                ui.label("Seleccioná un binario para comenzar.");
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);

            ui.heading("Hashes");
            ui.add_space(4.0);
            if let Some(hashes) = &report.hashes {
                egui::Grid::new("hashes_grid")
                    .num_columns(3)
                    .spacing([10.0, 6.0])
                    .show(ui, |ui| {
                        hash_row(ui, "SHA-256:", &hashes.sha256);
                        hash_row(ui, "SHA-1:", &hashes.sha1);
                        hash_row(ui, "MD5:", &hashes.md5);
                    });
            } else if matches!(state, AnalysisState::Hashing) {
                ui.label("Calculando hashes...");
            } else {
                ui.label("Sin hashes calculados todavía.");
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);

            ui.heading("Hallazgos e indicadores");
            ui.add_space(4.0);
            if report.findings.is_empty() {
                ui.weak("Pendiente: los hallazgos e indicadores se mostrarán acá cuando se implementen los analizadores.");
            } else {
                for finding in &report.findings {
                    ui.label(format!("• {finding}"));
                }
            }
        });
}

fn hash_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.strong(label);
    ui.monospace(value);
    if ui.button("Copiar").clicked() {
        ui.ctx().copy_text(value.to_owned());
    }
    ui.end_row();
}
