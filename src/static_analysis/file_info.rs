use std::path::PathBuf;

/// Metadatos básicos del archivo analizado.
/// Futuro: detección por magic bytes y tipo de formato binario (PE, ELF, Mach-O, etc.).
///
/// Qué representa: metadatos básicos del archivo analizado para mostrar.
///
/// Invariante de representación:
/// 1. `path` es la ruta original, posiblemente no UTF-8.
/// 2. `name` es el nombre de archivo convertido a texto con reemplazo, o la ruta completa mostrada si no hay nombre.
/// 3. No hay relación garantizada entre `size_bytes` y el tamaño real en disco: lo decide el llamador.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInfo {
    pub name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
}

impl FileInfo {
    /// - Requiere: nada; `size_bytes` debería ser el tamaño real si se quiere mostrar un dato correcto.
    /// - Asegura: conserva `path` y arma `name` con el nombre de archivo o la ruta mostrada.
    /// - Modifica: nada fuera del valor de retorno.
    /// - Puede pasar: que `name` quede vacío si la ruta es vacía.
    /// - No puede pasar: panic; no abre ni lee el archivo.
    /// - Invariante: lo establece.
    pub fn from_path(path: PathBuf, size_bytes: u64) -> Self {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| path.display().to_string());

        Self {
            name,
            path,
            size_bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_file_name_and_size() {
        let info = FileInfo::from_path(PathBuf::from("/tmp/ejemplo.bin"), 42);
        assert_eq!(info.name, "ejemplo.bin");
        assert_eq!(info.path, PathBuf::from("/tmp/ejemplo.bin"));
        assert_eq!(info.size_bytes, 42);
    }
}
