pub mod dynamic;
pub mod entropy;
pub mod headers;
pub mod strings;
pub mod summary;

use super::UiState;
use crate::app::AnalysisState;
use crate::static_analysis::StaticReport;
use eframe::egui;

/// Pestañas principales de la interfaz.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tab {
    #[default]
    Summary,
    Headers,
    Strings,
    Entropy,
    Dynamic,
}

/// Dibuja el selector de pestañas en la barra superior.
pub fn show_selector(ui: &mut egui::Ui, active_tab: &mut Tab) {
    ui.horizontal_wrapped(|ui| {
        ui.selectable_value(active_tab, Tab::Summary, "Resumen");
        ui.selectable_value(active_tab, Tab::Headers, "Cabeceras");
        ui.selectable_value(active_tab, Tab::Strings, "Strings");
        ui.selectable_value(active_tab, Tab::Entropy, "Entropía");

        ui.add_enabled(
            false,
            egui::Button::selectable(*active_tab == Tab::Dynamic, "Dinámico (futuro)"),
        );
    });
}

/// Dibuja el contenido correspondiente a la pestaña activa.
pub fn show_active(
    ui: &mut egui::Ui,
    state: &AnalysisState,
    report: &StaticReport,
    ui_state: &mut UiState,
    has_path: bool,
) {
    match ui_state.active_tab {
        Tab::Summary => summary::show(ui, state, report, has_path),
        Tab::Headers => headers::show(ui, state, report, ui_state, has_path),
        Tab::Strings => strings::show(ui, report, ui_state),
        Tab::Entropy => entropy::show(ui, state, report, ui_state, has_path),
        Tab::Dynamic => dynamic::show(ui),
    }
}
