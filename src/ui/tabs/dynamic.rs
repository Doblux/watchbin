use eframe::egui;

/// - Requiere: nada.
/// - Asegura: dibuja el mensaje de que el análisis dinámico no está disponible.
/// - Modifica: nada.
/// - Puede pasar: nada más.
/// - No puede pasar: ejecutar nada ni leer la muestra.
/// - Invariante: no aplica.
pub fn show(ui: &mut egui::Ui) {
    egui::ScrollArea::vertical()
        .id_salt("dynamic_scroll")
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.heading("Análisis dinámico");
            ui.add_space(6.0);
            ui.weak(
                "Módulo futuro: ejecución controlada, trazas y monitoreo estarán disponibles próximamente.",
            );
        });
}
