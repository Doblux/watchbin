use eframe::egui;

pub fn show(ui: &mut egui::Ui) {
    egui::ScrollArea::vertical()
        .id_salt("entropy_scroll")
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.heading("Entropía");
            ui.add_space(6.0);

            ui.weak("Módulo pendiente: el cálculo de entropía estará disponible próximamente.");
            ui.add_space(6.0);
            ui.add(egui::ProgressBar::new(0.0).text("Global: pendiente (0.0 - 8.0 bits/byte)"));

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);

            ui.heading("Entropía por sección");
            ui.add_space(4.0);
            egui::Grid::new("entropy_sections_grid")
                .num_columns(3)
                .striped(true)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.strong("Sección");
                    ui.strong("Tamaño");
                    ui.strong("Entropía");
                    ui.end_row();

                    ui.weak("—");
                    ui.weak("—");
                    ui.weak("pendiente");
                    ui.end_row();
                });
        });
}
