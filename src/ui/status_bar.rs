use crate::app::AnalysisState;
use crate::static_analysis::StaticReport;
use eframe::egui::{self, Align, Layout};

pub fn show(ui: &mut egui::Ui, state: &AnalysisState, report: &StaticReport, busy: bool) {
    ui.horizontal(|ui| {
        if let AnalysisState::Error(message) = state {
            ui.colored_label(ui.visuals().error_fg_color, format!("Error: {message}"));
        } else if busy {
            ui.label("Analizando...");
        } else {
            match state {
                AnalysisState::Hashing => {
                    ui.label("Calculando hashes...");
                }
                _ => {
                    ui.label("Listo");
                }
            };
        }

        if let Some(info) = &report.file_info {
            ui.separator();
            ui.label(format!("Tamaño: {} bytes", info.size_bytes));
        }

        if let Some(hashes) = &report.hashes {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let preview = hashes.sha256.get(..16).unwrap_or(&hashes.sha256);
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(format!("SHA-256: {preview}…")).monospace(),
                    )
                    .truncate(),
                )
                .on_hover_text(&hashes.sha256);
            });
        }
    });
}
