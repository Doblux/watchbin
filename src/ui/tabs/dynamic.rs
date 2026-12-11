use eframe::egui;

pub fn show(ui: &mut egui::Ui) {
    egui::ScrollArea::both()
        .id_salt("dynamic_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.heading("Análisis dinámico");
            ui.add_space(6.0);
            ui.weak(
                "Módulo futuro: ejecución controlada, trazas y monitoreo estarán disponibles próximamente.",
            );
        });
}
