use crate::static_analysis::{
    EntropyError, EntropyProgress, EntropyReport, FileHashes, FileInfo, HeadersError,
    HeadersProgress, HeadersReport, LookupLink, StringsError, StringsProgress, StringsReport,
};

/// Disponibilidad de una tabla de cabeceras dentro del reporte.
/// Distingue explícitamente "no solicitada" de "vacía".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HeadersTableState {
    #[default]
    NotRequested,
    /// Cargada solo en parte por topes o errores.
    Partial,
    Complete,
}

/// Estado de cada tabla de cabeceras.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeadersTables {
    pub sections: HeadersTableState,
    pub imports: HeadersTableState,
    pub exports: HeadersTableState,
}

/// Reporte acumulativo del análisis estático de un archivo.
/// Los módulos no implementados aún permanecen fuera del reporte hasta tener datos reales.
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
