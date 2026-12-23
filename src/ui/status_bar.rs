use crate::app::AnalysisState;
use crate::static_analysis::StaticReport;
use eframe::egui::{self, Align, Layout};

/// - Requiere: `busy` debe reflejar si hay algún job pendiente (hoy lo pasa `WatchbinGui` desde `is_busy`).
/// - Asegura: muestra el error si lo hay; si no y `busy`, muestra “Analizando...”; si no, “Calculando hashes...” durante `Hashing` y “Listo” en el resto. Además muestra el tamaño y el SHA-256 truncado.
/// - Modifica: nada.
/// - Puede pasar: que un estado `HashesReady` se muestre como “Analizando...” mientras otros jobs corren, que es lo deseado.
/// - No puede pasar: panic; mostrar “Listo” con jobs pendientes si `busy` es correcto.
/// - Invariante: no aplica.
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
