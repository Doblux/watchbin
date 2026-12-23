use crate::app::AnalysisState;
use crate::static_analysis::{
    EntropyAssessment, EntropyProgress, EntropyReport, EntropyWindow, StaticReport,
};
use crate::ui::UiState;
use eframe::egui;

const CHART_HEIGHT: f32 = 160.0;
const MAX_TABLE_ROWS: usize = 500;

/// - Requiere: nada.
/// - Asegura: muestra progreso, error o el reporte con tarjetas, notas, gráfico, filtro y tabla acotada.
/// - Modifica: `ui_state.entropy_only_high`.
/// - Puede pasar: que la tabla muestre hasta 500 ventanas.
/// - No puede pasar: panic; leer la muestra.
/// - Invariante: no aplica.
pub fn show(
    ui: &mut egui::Ui,
    state: &AnalysisState,
    report: &StaticReport,
    ui_state: &mut UiState,
    has_path: bool,
) {
    egui::ScrollArea::vertical()
        .id_salt("entropy_scroll")
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.heading("Entropía");
            ui.add_space(6.0);

            if let Some(progress) = &report.entropy_progress {
                show_progress(ui, progress);
                ui.add_space(8.0);
            }

            if let Some(entropy) = &report.entropy {
                show_report(ui, entropy, ui_state);
            } else if let Some(error) = &report.entropy_error {
                ui.colored_label(
                    ui.visuals().error_fg_color,
                    format!("No se pudo calcular la entropía: {error}"),
                );
            } else if report.entropy_progress.is_none() {
                match state {
                    AnalysisState::Hashing | AnalysisState::HashesReady => {
                        ui.label("Calculando entropía…");
                    }
                    AnalysisState::Error(message) => {
                        ui.colored_label(ui.visuals().error_fg_color, format!("Error: {message}"));
                    }
                    AnalysisState::Idle if has_path => {
                        ui.label("Listo para analizar.");
                    }
                    AnalysisState::Idle => {
                        ui.label("Seleccioná un binario para comenzar.");
                    }
                }
            }
        });
}

/// - Requiere: nada.
/// - Asegura: dibuja una barra con fracción acotada entre 0 y 1 y texto de bytes y ventanas.
/// - Modifica: el layout.
/// - Puede pasar: que sin total conocido la fracción sea cero.
/// - No puede pasar: dividir por cero; panic.
/// - Invariante: no aplica.
fn show_progress(ui: &mut egui::Ui, progress: &EntropyProgress) {
    let fraction = match progress.total_bytes {
        Some(total) if total > 0 => (progress.bytes_scanned as f32 / total as f32).clamp(0.0, 1.0),
        _ => 0.0,
    };
    let total = progress
        .total_bytes
        .map_or_else(|| String::from("?"), |total| total.to_string());

    ui.add(egui::ProgressBar::new(fraction).text(format!(
        "{} de {} bytes · {} ventanas procesadas",
        progress.bytes_scanned, total, progress.windows_processed
    )));
}

/// - Requiere: nada.
/// - Asegura: muestra tarjetas con global, promedio, máximo, densas, umbral, evaluación y bytes; notas, advertencias, gráfico, filtro y tabla.
/// - Modifica: `ui_state.entropy_only_high`.
/// - Puede pasar: que el texto de truncamiento aparezca cuando corresponde.
/// - No puede pasar: panic.
/// - Invariante: no aplica.
fn show_report(ui: &mut egui::Ui, entropy: &EntropyReport, ui_state: &mut UiState) {
    ui.horizontal_wrapped(|ui| {
        stat_card(
            ui,
            "Entropía global",
            &format!("{:.2} bits/byte", entropy.overall_entropy),
        );
        stat_card(
            ui,
            "Promedio por ventana",
            &format!("{:.2}", entropy.summary.mean_window_entropy),
        );
        stat_card(
            ui,
            "Máximo por ventana",
            &format!("{:.2}", entropy.summary.max_window_entropy),
        );
        stat_card(
            ui,
            "Ventanas densas",
            &format!(
                "{} de {}",
                entropy.high_entropy_windows,
                entropy.windows.len()
            ),
        );
        stat_card(
            ui,
            "Umbral",
            &format!("{:.1} bits/byte", entropy.high_entropy_threshold),
        );
        stat_card(
            ui,
            "Evaluación",
            assessment_label(entropy.summary.assessment),
        );
        stat_card(ui, "Bytes escaneados", &entropy.bytes_scanned.to_string());
    });

    ui.add_space(4.0);
    ui.weak(format!(
        "Proporción de ventanas sobre el umbral: {:.0}%",
        entropy.summary.high_entropy_ratio * 100.0
    ));
    if entropy.truncated {
        ui.colored_label(
            ui.visuals().warn_fg_color,
            "Análisis truncado por los límites configurados.",
        );
    }

    ui.add_space(6.0);
    for note in &entropy.summary.notes {
        ui.weak(note);
    }
    for warning in &entropy.warnings {
        ui.colored_label(
            ui.visuals().warn_fg_color,
            format!("Advertencia: {warning}"),
        );
    }

    ui.add_space(10.0);
    ui.heading("Entropía por ventana");
    ui.add_space(4.0);
    draw_chart(ui, &entropy.windows, entropy.high_entropy_threshold);

    ui.add_space(10.0);
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(
            &mut ui_state.entropy_only_high,
            format!("Solo ≥ umbral ({:.1})", entropy.high_entropy_threshold),
        );
        let filtered = entropy
            .windows
            .iter()
            .filter(|window| {
                !ui_state.entropy_only_high || window.entropy >= entropy.high_entropy_threshold
            })
            .count();
        ui.weak(format!("{filtered} de {} ventanas", entropy.windows.len()));
    });
    ui.add_space(4.0);

    egui::Grid::new("entropy_windows_grid")
        .num_columns(3)
        .striped(true)
        .spacing([12.0, 4.0])
        .show(ui, |ui| {
            ui.strong("Offset");
            ui.strong("Largo");
            ui.strong("Entropía");
            ui.end_row();

            for window in entropy
                .windows
                .iter()
                .filter(|window| {
                    !ui_state.entropy_only_high || window.entropy >= entropy.high_entropy_threshold
                })
                .take(MAX_TABLE_ROWS)
            {
                ui.monospace(format!("0x{:x}", window.offset));
                ui.monospace(window.length.to_string());
                let value = format!("{:.3}", window.entropy);
                if window.entropy >= entropy.high_entropy_threshold {
                    ui.colored_label(ui.visuals().warn_fg_color, value);
                } else {
                    ui.monospace(value);
                }
                ui.end_row();
            }
        });

    if entropy.windows.len() > MAX_TABLE_ROWS {
        ui.weak(format!(
            "La tabla muestra hasta {MAX_TABLE_ROWS} ventanas; usá el filtro para acotar."
        ));
    }
}

/// Consultas con efecto de dibujo o traducción: la primera dibuja una tarjeta; la segunda traduce la evaluación a texto.
fn stat_card(ui: &mut egui::Ui, title: &str, value: &str) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_width(130.0);
        ui.vertical(|ui| {
            ui.weak(title);
            ui.strong(value);
        });
    });
}

/// Consultas con efecto de dibujo o traducción: la primera dibuja una tarjeta; la segunda traduce la evaluación a texto.
fn assessment_label(assessment: EntropyAssessment) -> &'static str {
    match assessment {
        EntropyAssessment::Empty => "Sin datos",
        EntropyAssessment::Low => "Baja",
        EntropyAssessment::Mixed => "Mixta",
        EntropyAssessment::Dense => "Densa (posible compresión/cifrado)",
    }
}

/// Gráfico de barras con el pico de cada grupo de ventanas y la línea del umbral.
/// - Requiere: nada.
/// - Asegura: dibuja una barra por grupo de ventanas (muestreando según el ancho) con el pico del grupo, y una línea en el umbral.
/// - Modifica: el layout y el painter.
/// - Puede pasar: que con muchas ventanas se agrupen y se pierda detalle.
/// - No puede pasar: panic con una ventana vacía o un ancho mínimo; divide por cantidades mayores que cero.
/// - Invariante: no aplica.
fn draw_chart(ui: &mut egui::Ui, windows: &[EntropyWindow], threshold: f64) {
    let desired = egui::vec2(ui.available_width().max(1.0), CHART_HEIGHT);
    let (response, painter) = ui.allocate_painter(desired, egui::Sense::hover());
    let rect = response.rect;
    painter.rect_filled(rect, 2.0, ui.visuals().extreme_bg_color);

    if windows.is_empty() {
        return;
    }

    let max_bars = (rect.width().max(1.0) as usize).max(1);
    let step = windows.len().div_ceil(max_bars).max(1);
    let bar_count = windows.len().div_ceil(step);
    let bar_width = rect.width() / bar_count as f32;

    for (index, chunk) in windows.chunks(step).enumerate() {
        let peak = chunk
            .iter()
            .map(|window| window.entropy)
            .fold(0.0f64, f64::max);
        let height = rect.height() * (peak / 8.0).clamp(0.0, 1.0) as f32;
        let left = rect.left() + index as f32 * bar_width;
        let bar = egui::Rect::from_min_max(
            egui::pos2(left, rect.bottom() - height),
            egui::pos2(left + bar_width.max(1.0), rect.bottom()),
        );
        let color = if peak >= threshold {
            ui.visuals().warn_fg_color
        } else {
            ui.visuals().selection.bg_fill
        };
        painter.rect_filled(bar, 0.0, color);
    }

    let threshold_y = rect.bottom() - rect.height() * (threshold / 8.0).clamp(0.0, 1.0) as f32;
    painter.line_segment(
        [
            egui::pos2(rect.left(), threshold_y),
            egui::pos2(rect.right(), threshold_y),
        ],
        egui::Stroke::new(1.0, ui.visuals().error_fg_color),
    );
    painter.text(
        egui::pos2(rect.right() - 4.0, threshold_y - 2.0),
        egui::Align2::RIGHT_BOTTOM,
        format!("umbral {threshold:.1}"),
        egui::FontId::monospace(10.0),
        ui.visuals().error_fg_color,
    );
}
