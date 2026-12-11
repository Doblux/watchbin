// Arranca eframe y monta la app
mod app;
mod static_analysis;
mod ui;

use eframe::egui;
use ui::WatchbinGui;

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
