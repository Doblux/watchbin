// Orquestación de la pantalla con egui

mod status_bar;
mod tabs;
mod top_bar;

use crate::app::WatchbinApp;
use crate::static_analysis::HeadersTable;
use eframe::egui;
use std::time::Duration;
use tabs::Tab;

// Tamaño inicial de la ventana.
pub const BASE_WIDTH: f32 = 900.0;
pub const BASE_HEIGHT: f32 = 560.0;

/// Estado propio de la interfaz gráfica, desacoplado de `app.rs`.
///
/// Qué representa: el estado visual de la aplicación, separado del análisis.
///
/// Invariante de representación:
/// 1. `active_tab` es una pestaña habilitada; el selector nunca produce `Dynamic`.
/// 2. `strings_filter_cache` es consistente con el último reporte dibujado.
/// 3. `headers_request` es `None` salvo el frame en que se pidió una tabla, y se consume después de dibujar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiState {
    pub active_tab: Tab,
    pub strings_filter: String,
    pub strings_min_len: usize,
    pub entropy_only_high: bool,
    /// Pedido de carga/ampliación de una tabla de cabeceras; lo aplica `app.rs`.
    pub headers_request: Option<HeadersTable>,
    /// Índices filtrados de Strings; se recalculan solo si cambia la clave.
    pub strings_filter_cache: StringsFilterCache,
}

// DISCREPANCIA: src/ui/mod.rs, StringsFilterCache, y src/ui/tabs/strings.rs, filtered_indices. La clave de la caché usa largo y estadísticas del reporte, no su generación. AGENTS.md, sección 7, dice explícitamente que la clave del reporte es la generación, no el largo. Hoy funciona porque la pestaña limpia la caché cuando el reporte pasa por None, pero la identidad del reporte no está en la clave.
/// Caché del filtro de la pestaña Strings.
///
/// Qué representa: los índices filtrados de la pestaña Strings y la clave con la que se calcularon.
///
/// Invariante de representación:
/// 1. Si `valid` es verdadero, cada índice apunta a una posición existente del reporte con el que se calculó.
/// 2. `query`, `min_len`, `findings_len`, `total_found` y `bytes_scanned` son la clave usada.
/// 3. La clave no incluye la identidad ni la generación del reporte: se apoya en que la pestaña limpia la caché cuando el reporte pasa a `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StringsFilterCache {
    valid: bool,
    query: String,
    min_len: usize,
    findings_len: usize,
    total_found: usize,
    bytes_scanned: u64,
    indices: Vec<usize>,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            active_tab: Tab::Summary,
            strings_filter: String::new(),
            strings_min_len: 4,
            entropy_only_high: false,
            headers_request: None,
            strings_filter_cache: StringsFilterCache::default(),
        }
    }
}

/// Raíz de la GUI: separa el estado de negocio (`WatchbinApp`) del estado visual (`UiState`).
///
/// Qué representa: la raíz de la GUI, dueña de `WatchbinApp` y `UiState`.
///
/// Invariante de representación: el estado de negocio y el visual están separados; la GUI solo los conecta.
#[derive(Default)]
pub struct WatchbinGui {
    app: WatchbinApp,
    ui_state: UiState,
}

impl eframe::App for WatchbinGui {
    /// - Requiere: ejecutarse en el hilo de UI.
    /// - Asegura: avanza `poll`, pide repintado inmediato si hubo backlog o diferido a 100 ms si hay trabajo pendiente; dibuja barra superior, estado y pestañas; aplica el pedido de cabeceras después de dibujar.
    /// - Modifica: `WatchbinApp` a través de sus métodos y `UiState`.
    /// - Puede pasar: que un pedido de cabeceras se aplique un frame después de hacer clic.
    /// - No puede pasar: bloquearse con I/O de la muestra; abrir archivos desde la UI.
    /// - Invariante: lo conserva.
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if self.app.poll() {
            if self.app.needs_immediate_repaint() {
                // Quedó backlog por drenar: no esperar el intervalo de 100 ms.
                ui.ctx().request_repaint();
            } else {
                ui.ctx().request_repaint_after(Duration::from_millis(100));
            }
        }

        egui::Panel::top("top_bar").show(ui, |ui| {
            top_bar::show(ui, &mut self.app);
            ui.add_space(4.0);
            tabs::show_selector(ui, &mut self.ui_state.active_tab);
        });

        egui::Panel::bottom("status_bar").show(ui, |ui| {
            status_bar::show(ui, self.app.state(), self.app.report(), self.app.is_busy());
        });

        egui::CentralPanel::default_margins().show(ui, |ui| {
            tabs::show_active(
                ui,
                self.app.state(),
                self.app.report(),
                &mut self.ui_state,
                self.app.has_path(),
            );

            if let Some(table) = self.ui_state.headers_request.take() {
                self.app.load_headers_table(table);
                ui.ctx().request_repaint_after(Duration::from_millis(100));
            }
        });
    }
}
