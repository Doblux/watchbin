use crate::app::WatchbinApp;
use eframe::egui::{self, Align, Layout};

pub fn show(ui: &mut egui::Ui, app: &mut WatchbinApp) {
    ui.heading("Watchbin");
    ui.add_space(4.0);

    ui.horizontal(|ui| {
        ui.label("Archivo:");

        // Right-to-left: primero los botones (quedan a la derecha)
        // y el campo de texto toma todo el espacio que sobra.
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui
                .add_enabled(!app.is_busy(), egui::Button::new("Analizar"))
                .clicked()
            {
                app.analyze();
            }

            if ui.button("Examinar...").clicked()
                && let Some(path) = rfd::FileDialog::new().pick_file()
            {
                app.select_file(path);
            }

            let mut path_text = app.path_text().to_owned();
            let response =
                ui.add(egui::TextEdit::singleline(&mut path_text).desired_width(f32::INFINITY));
            if response.changed() {
                app.set_path_text(path_text);
            }
        });
    });
}
