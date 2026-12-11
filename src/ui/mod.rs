// Orquestación de la pantalla con egui

mod status_bar;
mod tabs;
mod top_bar;

use crate::app::WatchbinApp;
use eframe::egui;
use std::time::Duration;
use tabs::Tab;

// Tamaño de referencia: a este tamaño la UI se ve a escala 1.0
pub const BASE_WIDTH: f32 = 900.0;
pub const BASE_HEIGHT: f32 = 560.0;

const MIN_SCALE: f32 = 0.75;
const MAX_SCALE: f32 = 3.0;

/// Estado propio de la interfaz gráfica, desacoplado de `app.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiState {
    pub active_tab: Tab,
    pub strings_filter: String,
    pub strings_min_len: usize,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            active_tab: Tab::Summary,
            strings_filter: String::new(),
            strings_min_len: 4,
        }
    }
}

/// Raíz de la GUI: separa el estado de negocio (`WatchbinApp`) del estado visual (`UiState`).
#[derive(Default)]
pub struct WatchbinGui {
    app: WatchbinApp,
    ui_state: UiState,
}

/// Ajusta el zoom de egui según el tamaño actual de la ventana.
fn apply_proportional_scale(ctx: &egui::Context) {
    let current_zoom = ctx.zoom_factor();

    let size = ctx.content_rect().size() * current_zoom;

    let scale = (size.x / BASE_WIDTH)
        .min(size.y / BASE_HEIGHT)
        .clamp(MIN_SCALE, MAX_SCALE);

    // Umbral para evitar parpadeos por cambios minúsculos
    if (scale - current_zoom).abs() > 0.01 {
        ctx.set_zoom_factor(scale);
    }
}

impl eframe::App for WatchbinGui {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if self.app.poll() {
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        }

        apply_proportional_scale(ui.ctx());

        egui::Panel::top("top_bar").show(ui, |ui| {
            top_bar::show(ui, &mut self.app);
            ui.add_space(4.0);
            tabs::show_selector(ui, &mut self.ui_state.active_tab);
        });

        egui::Panel::bottom("status_bar").show(ui, |ui| {
            status_bar::show(ui, self.app.state(), self.app.report());
        });

        egui::CentralPanel::default_margins().show(ui, |ui| {
            tabs::show_active(
                ui,
                self.app.state(),
                self.app.report(),
                &mut self.ui_state,
                self.app.has_path(),
            );
        });
    }
}
