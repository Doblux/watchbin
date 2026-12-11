use crate::static_analysis::{FileHashes, FileInfo};

/// Reporte acumulativo del análisis estático de un archivo.
/// Los módulos no implementados aún permanecen fuera del reporte hasta tener datos reales.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StaticReport {
    pub file_info: Option<FileInfo>,
    pub hashes: Option<FileHashes>,
    pub strings: Option<Vec<String>>,
    pub findings: Vec<String>,
}
