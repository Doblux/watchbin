// Arranca eframe y monta la app
mod app;
mod static_analysis;
mod ui;

use eframe::egui;
use ui::WatchbinGui;

/// - Requiere: nada.
/// - Asegura: abre la ventana con tamaño inicial y mínimo configurables, y retorna el resultado de `eframe::run_native`.
/// - Modifica: el entorno gráfico del proceso.
/// - Puede pasar: devolver el error de eframe si no se puede crear la ventana.
/// - No puede pasar: panic por datos de un archivo; no lee ninguna muestra.
/// - Invariante: no toca ninguno.
fn main() -> eframe::Result<()> {
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([ui::BASE_WIDTH, ui::BASE_HEIGHT])
            .with_min_inner_size([480.0, 320.0])
            .with_resizable(true),
        ..Default::default()
    };

    eframe::run_native(
        "watchbin",
        native_options,
        Box::new(|_cc| Ok(Box::new(WatchbinGui::default()))),
    )
}
