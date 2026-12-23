use crate::app::AnalysisState;
use crate::static_analysis::{
    CanaryStatus, Endianness, ExportTargetInfo, HeadersErrorKind, HeadersReport, HeadersStage,
    HeadersTable, HeadersTableState, NxStatus, PieStatus, Protections, RelroStatus,
    SectionPermissions, StaticReport, SymbolStatus,
};
use crate::ui::UiState;
use eframe::egui;

const SECTION_GAP: f32 = 10.0;
const ROW_SPACING: f32 = 6.0;
const CELL_PADDING: f32 = 4.0;
const TABLE_MAX_HEIGHT: f32 = 260.0;

/// - Requiere: nada.
/// - Asegura: si hay reporte lo dibuja; si hay progreso lo muestra; si hay error lo muestra y distingue formato; si no, muestra el mensaje del estado.
/// - Modifica: `ui_state` a través de los botones de carga.
/// - Puede pasar: que un error de una carga bajo demanda conviva con un reporte anterior.
/// - No puede pasar: leer la muestra; lanzar hilos.
/// - Invariante: no aplica.
pub fn show(
    ui: &mut egui::Ui,
    state: &AnalysisState,
    report: &StaticReport,
    ui_state: &mut UiState,
    has_path: bool,
) {
    egui::ScrollArea::vertical()
        .id_salt("headers_scroll")
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.heading("Cabeceras y estructura");
            ui.add_space(6.0);

            if report.headers.is_some() {
                show_headers(ui, report, ui_state);
            } else if let Some(progress) = &report.headers_progress {
                ui.label(format!(
                    "Analizando cabeceras… {} · {} secciones · {} imports · {} exports",
                    headers_stage_label(progress.stage),
                    progress.sections,
                    progress.imports,
                    progress.exports
                ));
            } else if let Some(error) = &report.headers_error {
                ui.colored_label(
                    ui.visuals().error_fg_color,
                    format!("No se pudieron analizar las cabeceras: {error}"),
                );
                if error.kind == HeadersErrorKind::Format {
                    ui.add_space(4.0);
                    ui.weak(
                        "Se esperaba un binario ELF, PE, Mach-O, COFF o XCOFF con cabeceras válidas.",
                    );
                }
            } else {
                match state {
                    AnalysisState::Hashing => {
                        ui.label("Analizando cabeceras...");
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
                    AnalysisState::HashesReady => {
                        ui.weak("Cabeceras no disponibles para este archivo.");
                    }
                }
            }
        });
}

/// - Requiere: `report.headers` es `Some`.
/// - Asegura: dibuja advertencias, aviso de truncamiento, cabecera, tablas virtualizadas y protecciones; los botones solo reportan pedidos.
/// - Modifica: `ui_state.headers_request` como mucho.
/// - Puede pasar: que el aviso de error de carga aparezca arriba de las tablas.
/// - No puede pasar: calcular entropía ni cabeceras.
/// - Invariante: no aplica.
fn show_headers(ui: &mut egui::Ui, report: &StaticReport, ui_state: &mut UiState) {
    let Some(headers) = &report.headers else {
        return;
    };
    let tables = report.headers_tables;
    let loading = report.headers_progress.is_some();

    if let Some(error) = &report.headers_error {
        ui.colored_label(
            ui.visuals().error_fg_color,
            format!("No se pudieron cargar las cabeceras solicitadas: {error}"),
        );
        ui.add_space(6.0);
    }

    for warning in &headers.warnings {
        ui.colored_label(
            ui.visuals().warn_fg_color,
            format!("Advertencia: {warning}"),
        );
    }
    if !headers.warnings.is_empty() {
        ui.add_space(6.0);
    }
    if headers.truncated {
        ui.colored_label(
            ui.visuals().warn_fg_color,
            "Resultado truncado por los topes configurados.",
        );
        ui.add_space(6.0);
    }

    egui::CollapsingHeader::new("Cabecera")
        .default_open(true)
        .show(ui, |ui| {
            let widths = column_widths(ui.available_width(), 18.0, &[0.28, 0.72]);

            egui::Grid::new("headers_info_grid")
                .num_columns(2)
                .spacing([18.0, ROW_SPACING])
                .show(ui, |ui| {
                    cell(ui, widths[0], egui::RichText::new("Formato").strong());
                    cell(ui, widths[1], egui::RichText::new(headers.format.as_str()));
                    ui.end_row();

                    cell(ui, widths[0], egui::RichText::new("Arquitectura").strong());
                    cell(
                        ui,
                        widths[1],
                        egui::RichText::new(headers.architecture.as_str()),
                    );
                    ui.end_row();

                    cell(ui, widths[0], egui::RichText::new("Clase").strong());
                    cell(
                        ui,
                        widths[1],
                        egui::RichText::new(if headers.is_64 { "64 bits" } else { "32 bits" }),
                    );
                    ui.end_row();

                    cell(ui, widths[0], egui::RichText::new("Endianness").strong());
                    cell(
                        ui,
                        widths[1],
                        egui::RichText::new(endianness_label(headers.endianness)),
                    );
                    ui.end_row();

                    cell(ui, widths[0], egui::RichText::new("Tipo").strong());
                    cell(ui, widths[1], egui::RichText::new(headers.kind.as_str()));
                    ui.end_row();

                    cell(
                        ui,
                        widths[0],
                        egui::RichText::new("Punto de entrada").strong(),
                    );
                    cell(
                        ui,
                        widths[1],
                        egui::RichText::new(match headers.entry_point {
                            Some(address) => format!("0x{address:x}"),
                            None => String::from("—"),
                        })
                        .monospace(),
                    );
                    ui.end_row();

                    if let Some(elf) = &headers.elf {
                        if let Some(interpreter) = &elf.interpreter {
                            cell(ui, widths[0], egui::RichText::new("Intérprete").strong());
                            cell(
                                ui,
                                widths[1],
                                egui::RichText::new(interpreter.as_str()).monospace(),
                            )
                            .on_hover_text(interpreter);
                            ui.end_row();
                        }

                        if let Some(soname) = &elf.soname {
                            cell(ui, widths[0], egui::RichText::new("SONAME").strong());
                            cell(
                                ui,
                                widths[1],
                                egui::RichText::new(soname.as_str()).monospace(),
                            )
                            .on_hover_text(soname);
                            ui.end_row();
                        }
                    }
                });
        });

    ui.add_space(SECTION_GAP);

    egui::CollapsingHeader::new(table_title(
        "Secciones",
        tables.sections,
        headers.sections.len(),
        Some(headers.total_sections),
    ))
    .show(ui, |ui| {
        table_controls(
            ui,
            tables.sections,
            HeadersTable::Sections,
            "secciones",
            !loading,
            ui_state,
        );

        if headers.sections.is_empty() {
            ui.weak(if headers.total_sections == 0 {
                "El binario no expone una tabla de secciones."
            } else {
                "No se conservaron secciones por el tope configurado."
            });
            return;
        }

        virtual_sections_table(ui, headers);
    });

    ui.add_space(SECTION_GAP);

    egui::CollapsingHeader::new(table_title(
        "Imports",
        tables.imports,
        headers.imports.len(),
        headers.total_imports,
    ))
    .show(ui, |ui| {
        show_required_libraries(ui, headers);
        table_controls(
            ui,
            tables.imports,
            HeadersTable::Imports,
            "imports",
            !loading,
            ui_state,
        );

        if tables.imports == HeadersTableState::NotRequested {
            ui.weak("Tabla no solicitada.");
            return;
        }
        if headers.imports.is_empty() {
            ui.weak("Sin imports detectados.");
            return;
        }

        virtual_imports_table(ui, headers);
    });

    ui.add_space(SECTION_GAP);

    egui::CollapsingHeader::new(table_title(
        "Exports",
        tables.exports,
        headers.exports.len(),
        headers.total_exports,
    ))
    .show(ui, |ui| {
        table_controls(
            ui,
            tables.exports,
            HeadersTable::Exports,
            "exports",
            !loading,
            ui_state,
        );

        if tables.exports == HeadersTableState::NotRequested {
            ui.weak("Tabla no solicitada.");
            return;
        }
        if headers.exports.is_empty() {
            ui.weak("Sin exports detectados.");
            return;
        }

        virtual_exports_table(ui, headers);
    });

    ui.add_space(SECTION_GAP);
    show_protections(ui, &headers.protections);
}

/// Consulta sin efecto: “no solicitada” si no se pidió; si no, “X de Y” cuando hay total y “N” cuando no.
fn table_title(
    name: &str,
    state: HeadersTableState,
    loaded: usize,
    total: Option<usize>,
) -> String {
    match state {
        HeadersTableState::NotRequested => format!("{name} (no solicitada)"),
        _ => match total {
            Some(total) => format!("{name} ({loaded} de {total})"),
            None => format!("{name} ({loaded})"),
        },
    }
}

/// Consulta sin efecto: traduce el estado a “No solicitada”, “Parcial” o “Completa”.
fn table_state_label(state: HeadersTableState) -> &'static str {
    match state {
        HeadersTableState::NotRequested => "No solicitada",
        HeadersTableState::Partial => "Parcial",
        HeadersTableState::Complete => "Completa",
    }
}

/// - Requiere: nada.
/// - Asegura: muestra el estado y, si no está completa, un único botón: “Cargar” cuando no se pidió o “Ampliar límite” cuando es parcial. Al hacer clic guarda el pedido en `ui_state`.
/// - Modifica: `ui_state.headers_request`.
/// - Puede pasar: que el botón esté deshabilitado mientras hay un job en curso.
/// - No puede pasar: lanzar el job por sí mismo.
/// - Invariante: no aplica.
fn table_controls(
    ui: &mut egui::Ui,
    state: HeadersTableState,
    table: HeadersTable,
    noun: &str,
    enabled: bool,
    ui_state: &mut UiState,
) {
    ui.horizontal_wrapped(|ui| {
        ui.weak(table_state_label(state));

        if state != HeadersTableState::Complete {
            let label = match state {
                HeadersTableState::NotRequested => format!("Cargar {noun}"),
                _ => String::from("Ampliar límite"),
            };
            if ui.add_enabled(enabled, egui::Button::new(label)).clicked() {
                ui_state.headers_request = Some(table);
            }
        }
    });
    ui.add_space(4.0);
}

// NO VERIFICADO: que el alto estimado de fila de las tablas virtualizadas coincida visualmente con el alto real de cada `Grid` en la pestaña Cabeceras.
fn virtual_row_height(ui: &egui::Ui) -> f32 {
    ui.text_style_height(&egui::TextStyle::Body) + CELL_PADDING + ROW_SPACING
}

/// - Requiere: un reporte con las tablas ya cargadas.
/// - Asegura: dibujan encabezado fijo y filas con `show_rows`, usando `get` sobre el rango de filas y sobre cada elemento.
/// - Modifica: nada.
/// - Puede pasar: que el alto estimado de fila no coincida exactamente con el real y se vea un salto al hacer scroll.
/// - No puede pasar: panic si el rango viniera fuera de límites; dibujar más filas que las existentes.
/// - Invariante: no aplica.
fn virtual_sections_table(ui: &mut egui::Ui, headers: &HeadersReport) {
    let widths = column_widths(ui.available_width(), 12.0, &[0.34, 0.26, 0.24, 0.16]);

    egui::Grid::new("headers_sections_header")
        .num_columns(4)
        .spacing([12.0, ROW_SPACING])
        .show(ui, |ui| {
            cell(ui, widths[0], egui::RichText::new("Nombre").strong());
            cell(ui, widths[1], egui::RichText::new("Dirección").strong());
            cell(ui, widths[2], egui::RichText::new("Tamaño").strong());
            cell(ui, widths[3], egui::RichText::new("Perm").strong());
            ui.end_row();
        });

    egui::ScrollArea::vertical()
        .id_salt("headers_sections_scroll")
        .max_height(TABLE_MAX_HEIGHT)
        .auto_shrink([false, true])
        .show_rows(
            ui,
            virtual_row_height(ui),
            headers.sections.len(),
            |ui, range| {
                let Some(rows) = headers.sections.get(range.clone()) else {
                    return;
                };
                egui::Grid::new("headers_sections_rows")
                    .num_columns(4)
                    .striped(true)
                    .spacing([12.0, ROW_SPACING])
                    .show(ui, |ui| {
                        for section in rows {
                            let offset = match section.file_offset {
                                Some(offset) => format!("0x{offset:x}"),
                                None => String::from("—"),
                            };
                            let detail = format!(
                                "Tipo: {}\nOffset: {}\nAlineación: 0x{:x}",
                                section.kind, offset, section.align
                            );

                            cell(
                                ui,
                                widths[0],
                                egui::RichText::new(section.name.as_str()).monospace(),
                            )
                            .on_hover_text(detail);

                            let address = format!("0x{:x}", section.address);
                            cell(
                                ui,
                                widths[1],
                                egui::RichText::new(address.as_str()).monospace(),
                            )
                            .on_hover_text(&address);

                            cell(
                                ui,
                                widths[2],
                                egui::RichText::new(format!("{} bytes", section.size)).monospace(),
                            );

                            let (permissions, wx) = permissions_text(section.permissions);
                            let text = egui::RichText::new(permissions).monospace();
                            let text = if wx {
                                text.color(ui.visuals().warn_fg_color).strong()
                            } else {
                                text
                            };
                            cell(ui, widths[3], text)
                                .on_hover_text(permissions_tooltip(section.permissions));
                            ui.end_row();
                        }
                    });
            },
        );
}

/// - Requiere: un reporte con las tablas ya cargadas.
/// - Asegura: dibujan encabezado fijo y filas con `show_rows`, usando `get` sobre el rango de filas y sobre cada elemento.
/// - Modifica: nada.
/// - Puede pasar: que el alto estimado de fila no coincida exactamente con el real y se vea un salto al hacer scroll.
/// - No puede pasar: panic si el rango viniera fuera de límites; dibujar más filas que las existentes.
/// - Invariante: no aplica.
fn virtual_imports_table(ui: &mut egui::Ui, headers: &HeadersReport) {
    let widths = column_widths(ui.available_width(), 18.0, &[0.36, 0.64]);

    egui::Grid::new("headers_imports_header")
        .num_columns(2)
        .spacing([18.0, ROW_SPACING])
        .show(ui, |ui| {
            cell(ui, widths[0], egui::RichText::new("Origen").strong());
            cell(ui, widths[1], egui::RichText::new("Símbolo").strong());
            ui.end_row();
        });

    egui::ScrollArea::vertical()
        .id_salt("headers_imports_scroll")
        .max_height(TABLE_MAX_HEIGHT)
        .auto_shrink([false, true])
        .show_rows(
            ui,
            virtual_row_height(ui),
            headers.imports.len(),
            |ui, range| {
                let Some(rows) = headers.imports.get(range.clone()) else {
                    return;
                };
                egui::Grid::new("headers_imports_rows")
                    .num_columns(2)
                    .striped(true)
                    .spacing([18.0, ROW_SPACING])
                    .show(ui, |ui| {
                        for import in rows {
                            let origin = if !import.library.is_empty() {
                                import.library.as_str()
                            } else if let Some(version) = &import.version {
                                version.as_str()
                            } else {
                                "—"
                            };
                            let origin_detail = match (import.library.is_empty(), &import.version) {
                                (false, Some(version)) => {
                                    format!("Biblioteca: {}\nVersión: {version}", import.library)
                                }
                                (false, None) => format!("Biblioteca: {}", import.library),
                                (true, Some(version)) => format!("Versión: {version}"),
                                (true, None) => String::from("Origen no especificado"),
                            };
                            cell(ui, widths[0], egui::RichText::new(origin))
                                .on_hover_text(origin_detail);

                            let symbol = if import.weak {
                                format!("{} (weak)", import.name)
                            } else {
                                import.name.clone()
                            };
                            let symbol_detail = if import.weak {
                                format!("{}\nReferencia débil", import.name)
                            } else {
                                import.name.clone()
                            };
                            cell(ui, widths[1], egui::RichText::new(symbol).monospace())
                                .on_hover_text(symbol_detail);
                            ui.end_row();
                        }
                    });
            },
        );
}

/// - Requiere: un reporte con las tablas ya cargadas.
/// - Asegura: dibujan encabezado fijo y filas con `show_rows`, usando `get` sobre el rango de filas y sobre cada elemento.
/// - Modifica: nada.
/// - Puede pasar: que el alto estimado de fila no coincida exactamente con el real y se vea un salto al hacer scroll.
/// - No puede pasar: panic si el rango viniera fuera de límites; dibujar más filas que las existentes.
/// - Invariante: no aplica.
fn virtual_exports_table(ui: &mut egui::Ui, headers: &HeadersReport) {
    let widths = column_widths(ui.available_width(), 18.0, &[0.58, 0.42]);

    egui::Grid::new("headers_exports_header")
        .num_columns(2)
        .spacing([18.0, ROW_SPACING])
        .show(ui, |ui| {
            cell(ui, widths[0], egui::RichText::new("Nombre").strong());
            cell(ui, widths[1], egui::RichText::new("Destino").strong());
            ui.end_row();
        });

    egui::ScrollArea::vertical()
        .id_salt("headers_exports_scroll")
        .max_height(TABLE_MAX_HEIGHT)
        .auto_shrink([false, true])
        .show_rows(
            ui,
            virtual_row_height(ui),
            headers.exports.len(),
            |ui, range| {
                let Some(rows) = headers.exports.get(range.clone()) else {
                    return;
                };
                egui::Grid::new("headers_exports_rows")
                    .num_columns(2)
                    .striped(true)
                    .spacing([18.0, ROW_SPACING])
                    .show(ui, |ui| {
                        for export in rows {
                            let name = if export.weak {
                                format!("{} (weak)", export.name)
                            } else {
                                export.name.clone()
                            };
                            let name_detail = if export.weak {
                                format!("{}\nSímbolo débil", export.name)
                            } else {
                                export.name.clone()
                            };
                            cell(ui, widths[0], egui::RichText::new(name).monospace())
                                .on_hover_text(name_detail);

                            cell(
                                ui,
                                widths[1],
                                egui::RichText::new(export_target_text(&export.target)).monospace(),
                            )
                            .on_hover_text(export_target_tooltip(&export.target));
                            ui.end_row();
                        }
                    });
            },
        );
}

/// - Requiere: nada.
/// - Asegura: muestra PIE, NX, canary, RELRO, símbolos y regiones X/WX, con tooltips y resaltado WX.
/// - Modifica: nada.
/// - Puede pasar: que una región truncada se muestre como “X de Y segmentos”.
/// - No puede pasar: panic.
/// - Invariante: no aplica.
fn show_protections(ui: &mut egui::Ui, protections: &Protections) {
    egui::CollapsingHeader::new("Protecciones del binario")
        .default_open(true)
        .show(ui, |ui| {
            let widths = column_widths(ui.available_width(), 18.0, &[0.30, 0.70]);

            egui::Grid::new("headers_protections_grid")
                .num_columns(2)
                .striped(true)
                .spacing([18.0, ROW_SPACING])
                .show(ui, |ui| {
                    protection_row(
                        ui,
                        &widths,
                        "PIE / ASLR",
                        pie_text(protections.pie),
                        pie_tooltip(protections.pie),
                    );
                    protection_row(
                        ui,
                        &widths,
                        "NX / DEP",
                        nx_text(protections.nx),
                        nx_tooltip(protections.nx),
                    );
                    protection_row(
                        ui,
                        &widths,
                        "Stack Canary",
                        canary_text(protections.stack_canary),
                        canary_tooltip(protections.stack_canary),
                    );
                    protection_row(
                        ui,
                        &widths,
                        "RELRO",
                        relro_text(protections.relro),
                        relro_tooltip(protections.relro),
                    );
                    protection_row(
                        ui,
                        &widths,
                        "Símbolos",
                        symbols_text(protections.symbols),
                        symbols_tooltip(protections.symbols),
                    );

                    let (executable_text, executable_tooltip) = region_summary(
                        &protections.executable_sections,
                        &protections.executable_segments,
                        protections.total_executable_segments,
                        protections.executable_segments_truncated,
                        "No se detectaron regiones ejecutables.",
                    );
                    protection_row(
                        ui,
                        &widths,
                        "Regiones ejecutables (X)",
                        &executable_text,
                        &executable_tooltip,
                    );

                    let (wx_text, wx_tooltip) = region_summary(
                        &protections.wx_sections,
                        &protections.wx_segments,
                        protections.total_wx_segments,
                        protections.wx_segments_truncated,
                        "No se detectaron regiones con escritura y ejecución simultáneas.",
                    );
                    let has_wx =
                        !protections.wx_sections.is_empty() || protections.total_wx_segments > 0;
                    let wx_value = egui::RichText::new(wx_text);
                    let wx_value = if has_wx {
                        wx_value.color(ui.visuals().warn_fg_color).strong()
                    } else {
                        wx_value
                    };
                    cell(
                        ui,
                        widths[0],
                        egui::RichText::new("Regiones WX / RWX").strong(),
                    );
                    cell(ui, widths[1], wx_value).on_hover_text(wx_tooltip);
                    ui.end_row();
                });
        });
}

fn protection_row(ui: &mut egui::Ui, widths: &[f32], label: &str, value: &str, tooltip: &str) {
    cell(ui, widths[0], egui::RichText::new(label).strong());
    cell(ui, widths[1], egui::RichText::new(value)).on_hover_text(tooltip);
    ui.end_row();
}

/// - Requiere: total mayor o igual que la cantidad de segmentos guardados.
/// - Asegura: arma texto y tooltip; si está truncado, informa “X de Y segmentos”.
/// - Modifica: nada.
/// - Puede pasar: mostrar “Ninguna” cuando no hay nada y no hubo truncamiento.
/// - No puede pasar: panic; mostrar “X de Y” si no hubo truncamiento.
/// - Invariante: no aplica.
fn region_summary(
    sections: &[String],
    segments: &[String],
    total_segments: usize,
    truncated: bool,
    empty_tooltip: &str,
) -> (String, String) {
    if sections.is_empty() && segments.is_empty() && !truncated {
        return (String::from("Ninguna"), empty_tooltip.to_owned());
    }

    let mut details = Vec::new();
    if !sections.is_empty() {
        details.push(format!("Secciones: {}", sections.join(", ")));
    }
    if !segments.is_empty() {
        details.push(format!("Segmentos: {}", segments.join(", ")));
    }
    if truncated {
        details.push(format!(
            "Se muestran {} de {} segmentos.",
            segments.len(),
            total_segments
        ));
    }

    let segment_text = if truncated {
        format!("{} de {} segmentos", segments.len(), total_segments)
    } else {
        count_label(segments.len(), "segmento", "segmentos")
    };
    let show_segments = !segments.is_empty() || truncated;

    let text = if sections.is_empty() {
        segment_text
    } else if show_segments {
        format!(
            "{}, {}",
            count_label(sections.len(), "sección", "secciones"),
            segment_text
        )
    } else {
        count_label(sections.len(), "sección", "secciones")
    };

    (text, details.join("\n"))
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn count_label(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {plural}")
    }
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn pie_text(status: PieStatus) -> &'static str {
    match status {
        PieStatus::Enabled => "Habilitado (PIE)",
        PieStatus::Disabled => "Deshabilitado (no PIE)",
        PieStatus::SharedLibrary => "No aplica (biblioteca compartida)",
        PieStatus::NotApplicable => "No aplica",
        PieStatus::Unknown => "Desconocido",
    }
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn pie_tooltip(status: PieStatus) -> &'static str {
    match status {
        PieStatus::Enabled => "Ejecutable independiente de posición; puede cargarse con ASLR.",
        PieStatus::Disabled => {
            "Ejecutable de posición fija (sin PIE); no se aleatoriza su dirección base."
        }
        PieStatus::SharedLibrary => {
            "Biblioteca compartida; PIE/ASLR se evalúa en el ejecutable que la carga."
        }
        PieStatus::NotApplicable => "El formato o tipo de archivo no admite PIE.",
        PieStatus::Unknown => "No se pudo determinar a partir de las cabeceras.",
    }
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn nx_text(status: NxStatus) -> &'static str {
    match status {
        NxStatus::Enabled => "Habilitado",
        NxStatus::Disabled => "Pila ejecutable",
        NxStatus::NotIndicated => "No indicado",
        NxStatus::NotApplicable => "No aplica",
        NxStatus::Unknown => "Desconocido",
    }
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn nx_tooltip(status: NxStatus) -> &'static str {
    match status {
        NxStatus::Enabled => "El binario declara pila/datos no ejecutables (NX/DEP).",
        NxStatus::Disabled => "El binario declara una pila ejecutable; revisá las regiones X/WX.",
        NxStatus::NotIndicated => {
            "El binario no declara NX/DEP; el sistema operativo puede aplicarlo igualmente."
        }
        NxStatus::NotApplicable => "El tipo de archivo no tiene pila ni datos cargados.",
        NxStatus::Unknown => "No se pudo determinar a partir de las cabeceras.",
    }
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn canary_text(status: CanaryStatus) -> &'static str {
    match status {
        CanaryStatus::Present => "Presente",
        CanaryStatus::Absent => "No detectado",
        CanaryStatus::Unknown => "Desconocido",
    }
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn canary_tooltip(status: CanaryStatus) -> &'static str {
    match status {
        CanaryStatus::Present => {
            "Se encontraron símbolos o imports de stack canary (por ejemplo __stack_chk_fail)."
        }
        CanaryStatus::Absent => {
            "Se revisaron los símbolos/imports disponibles y no se encontraron indicios de stack canary."
        }
        CanaryStatus::Unknown => {
            "No hay suficientes símbolos/imports para concluir si usa stack canary."
        }
    }
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn relro_text(status: RelroStatus) -> &'static str {
    match status {
        RelroStatus::Full => "Full RELRO",
        RelroStatus::Partial => "Partial RELRO",
        RelroStatus::None => "Sin RELRO",
        RelroStatus::NotApplicable => "No aplica",
        RelroStatus::Unknown => "Desconocido",
    }
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn relro_tooltip(status: RelroStatus) -> &'static str {
    match status {
        RelroStatus::Full => "Full RELRO: PT_GNU_RELRO y enlace inmediato (BIND_NOW).",
        RelroStatus::Partial => {
            "Partial RELRO: PT_GNU_RELRO sin BIND_NOW; parte de la GOT queda escribible."
        }
        RelroStatus::None => "Sin PT_GNU_RELRO ni BIND_NOW.",
        RelroStatus::NotApplicable => "No es un ELF dinámico con tabla dinámica.",
        RelroStatus::Unknown => {
            "No se pudo determinar a partir de la tabla dinámica o los segmentos."
        }
    }
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn symbols_text(status: SymbolStatus) -> &'static str {
    match status {
        SymbolStatus::Stripped => "Stripped (sin tabla de símbolos)",
        SymbolStatus::NotStripped => "Símbolos presentes",
        SymbolStatus::Unknown => "Desconocido",
    }
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn symbols_tooltip(status: SymbolStatus) -> &'static str {
    match status {
        SymbolStatus::Stripped => "No se encontró tabla de símbolos; el binario está stripped.",
        SymbolStatus::NotStripped => "El binario conserva tabla de símbolos.",
        SymbolStatus::Unknown => "No se pudo determinar si conserva símbolos.",
    }
}

fn show_required_libraries(ui: &mut egui::Ui, headers: &HeadersReport) {
    let Some(elf) = &headers.elf else {
        return;
    };
    if elf.needed_libraries.is_empty() && !elf.needed_libraries_truncated {
        return;
    }

    ui.horizontal_wrapped(|ui| {
        let label = if elf.needed_libraries_truncated {
            format!(
                "Bibliotecas requeridas ({} de {}):",
                elf.needed_libraries.len(),
                elf.total_needed_libraries
            )
        } else {
            String::from("Bibliotecas requeridas:")
        };
        ui.weak(label);
        for library in &elf.needed_libraries {
            ui.monospace(library);
        }
    });
    ui.add_space(4.0);
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn headers_stage_label(stage: HeadersStage) -> &'static str {
    match stage {
        HeadersStage::Opened => "cabeceras leídas",
        HeadersStage::Sections => "secciones",
        HeadersStage::Imports => "imports",
        HeadersStage::Exports => "exports",
        HeadersStage::Metadata => "metadatos",
    }
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn permissions_text(permissions: Option<SectionPermissions>) -> (String, bool) {
    match permissions {
        Some(permissions) => (
            format!(
                "{}{}{}",
                if permissions.read { 'R' } else { '-' },
                if permissions.write { 'W' } else { '-' },
                if permissions.execute { 'X' } else { '-' },
            ),
            permissions.is_wx(),
        ),
        None => (String::from("—"), false),
    }
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn permissions_tooltip(permissions: Option<SectionPermissions>) -> String {
    match permissions {
        Some(permissions) if permissions.is_wx() => {
            String::from("Escritura y ejecución simultáneas (WX)")
        }
        Some(_) => String::from("Permisos de la sección"),
        None => String::from("El formato no expone permisos uniformes para esta sección."),
    }
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn export_target_text(target: &ExportTargetInfo) -> String {
    match target {
        ExportTargetInfo::Address(address) => format!("0x{address:x}"),
        ExportTargetInfo::Absolute(value) => format!("abs 0x{value:x}"),
        ExportTargetInfo::Tls(offset) => format!("TLS 0x{offset:x}"),
        ExportTargetInfo::TlvDescriptor(address) => format!("TLV 0x{address:x}"),
        ExportTargetInfo::Resolver { resolver, .. } => format!("resolver 0x{resolver:x}"),
        ExportTargetInfo::Reexport { library, name } if library.is_empty() => {
            format!("→ {name}")
        }
        ExportTargetInfo::Reexport { library, name } => format!("→ {library}!{name}"),
        ExportTargetInfo::Unknown => String::from("—"),
    }
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn export_target_tooltip(target: &ExportTargetInfo) -> String {
    match target {
        ExportTargetInfo::Address(address) => format!("Dirección de exportación: 0x{address:x}"),
        ExportTargetInfo::Absolute(value) => format!("Símbolo absoluto: 0x{value:x}"),
        ExportTargetInfo::Tls(offset) => format!("Offset TLS: 0x{offset:x}"),
        ExportTargetInfo::TlvDescriptor(address) => {
            format!("Descriptor TLV: 0x{address:x}")
        }
        ExportTargetInfo::Resolver { resolver, stub } => match stub {
            Some(stub) => format!("Resolver: 0x{resolver:x}\nStub: 0x{stub:x}"),
            None => format!("Resolver: 0x{resolver:x}"),
        },
        ExportTargetInfo::Reexport { library, name } if library.is_empty() => {
            format!("Reexportado desde una biblioteca externa: {name}")
        }
        ExportTargetInfo::Reexport { library, name } => {
            format!("Reexportado desde {library}: {name}")
        }
        ExportTargetInfo::Unknown => String::from("Destino no expuesto por el formato."),
    }
}

/// Consulta sin efecto: traducen datos de dominio a texto de UI. `canary_text` devuelve “Desconocido” para `Unknown` y “No detectado” solo para `Absent`.
fn endianness_label(endianness: Endianness) -> &'static str {
    match endianness {
        Endianness::Little => "little-endian",
        Endianness::Big => "big-endian",
    }
}

/// Consulta sin efecto: reparte el ancho disponible menos el espaciado según las fracciones. No valida que las fracciones sumen uno.
fn column_widths(available: f32, spacing_x: f32, fractions: &[f32]) -> Vec<f32> {
    let usable = (available - spacing_x * fractions.len() as f32).max(1.0);
    fractions.iter().map(|fraction| usable * fraction).collect()
}

/// - Requiere: nada.
/// - Asegura: asigna una celda de ancho fijo y alto de texto más relleno, y dibuja la etiqueta truncada.
/// - Modifica: el layout de la UI.
/// - Puede pasar: que el texto se corte visualmente.
/// - No puede pasar: panic.
/// - Invariante: no aplica.
fn cell(ui: &mut egui::Ui, width: f32, text: egui::RichText) -> egui::Response {
    let height = ui.text_style_height(&egui::TextStyle::Body) + CELL_PADDING;
    ui.allocate_ui_with_layout(
        egui::vec2(width, height),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_size(egui::vec2(width, height));
            ui.add(egui::Label::new(text).truncate())
        },
    )
    .inner
}
