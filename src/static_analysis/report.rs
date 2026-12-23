use crate::static_analysis::{
    EntropyError, EntropyProgress, EntropyReport, FileHashes, FileInfo, HeadersError,
    HeadersProgress, HeadersReport, LookupLink, StringsError, StringsProgress, StringsReport,
};

/// Disponibilidad de una tabla de cabeceras dentro del reporte.
/// Distingue explícitamente "no solicitada" de "vacía".
///
/// Qué representa: la disponibilidad de una tabla de cabeceras en el reporte.
///
/// Transiciones permitidas:
/// - De `NotRequested` a `Partial` o `Complete` cuando termina un job que la incluyó.
/// - De `Partial` a `Complete` al ampliar el tope.
/// - De cualquier estado a `NotRequested` al reiniciar el análisis.
///
/// Transiciones prohibidas:
/// - De `Complete` a `Partial` por un job fallido que no reemplazó el reporte.
/// - Mostrar `NotRequested` como si fuera una tabla vacía.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HeadersTableState {
    /// la tabla no se pidió; no significa que esté vacía.
    #[default]
    NotRequested,
    /// Cargada solo en parte por topes o errores.
    Partial,
    /// se pidió y se cargó todo lo que el formato expone.
    Complete,
}

/// Estado de cada tabla de cabeceras.
///
/// Qué representa: el estado de las tres tablas de cabeceras.
///
/// Invariante de representación:
/// 1. Cada campo es independiente; no hay relación forzada entre ellos.
/// 2. Los estados se recalculan al aplicar un reporte de cabeceras, salvo que el job falle: en ese caso conservan el valor anterior y queda el error en el reporte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeadersTables {
    pub sections: HeadersTableState,
    pub imports: HeadersTableState,
    pub exports: HeadersTableState,
}

/// Reporte acumulativo del análisis estático de un archivo.
/// Los módulos no implementados aún permanecen fuera del reporte hasta tener datos reales.
///
/// Qué representa: el acumulado del análisis estático de un archivo.
///
/// Invariante de representación:
/// 1. Cada módulo tiene su `Option` o su estado; `None` significa “todavía no hay dato”, no “vacío”.
/// 2. `headers_tables` distingue tablas no pedidas de tablas vacías.
/// 3. `strings_progress`, `entropy_progress` y `headers_progress` son `None` cuando el job correspondiente terminó o no existe.
/// 4. `findings` está vacío hoy: es un marcador sin productor.
/// 5. No relaciona `file_info.size_bytes` con `hashes` ni con los bytes escaneados por otros módulos: cada uno informa lo suyo.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StaticReport {
    pub file_info: Option<FileInfo>,
    pub hashes: Option<FileHashes>,
    pub headers: Option<HeadersReport>,
    pub headers_error: Option<HeadersError>,
    pub headers_progress: Option<HeadersProgress>,
    pub headers_tables: HeadersTables,
    pub lookup_links: Vec<LookupLink>,
    pub strings: Option<StringsReport>,
    pub strings_error: Option<StringsError>,
    pub strings_progress: Option<StringsProgress>,
    pub entropy: Option<EntropyReport>,
    pub entropy_error: Option<EntropyError>,
    pub entropy_progress: Option<EntropyProgress>,
    pub findings: Vec<String>,
}
