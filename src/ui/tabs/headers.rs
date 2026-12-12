use eframe::egui;

pub fn show(ui: &mut egui::Ui) {
    egui::ScrollArea::vertical()
        .id_salt("headers_scroll")
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.heading("Cabeceras y estructura");
            ui.add_space(6.0);

            egui::CollapsingHeader::new("Cabecera")
                .default_open(true)
                .show(ui, |ui| {
                    ui.weak(
                        "Módulo pendiente: formato, arquitectura y punto de entrada estarán disponibles próximamente.",
                    );
                });

            egui::CollapsingHeader::new("Secciones").show(ui, |ui| {
                ui.weak("Módulo pendiente: tabla de secciones disponible próximamente.");
            });

            egui::CollapsingHeader::new("Imports").show(ui, |ui| {
                ui.weak("Módulo pendiente: listado de imports disponible próximamente.");
            });

            egui::CollapsingHeader::new("Exports").show(ui, |ui| {
                ui.weak("Módulo pendiente: listado de exports disponible próximamente.");
            });
        });
}
