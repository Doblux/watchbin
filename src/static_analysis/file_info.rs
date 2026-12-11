use std::path::PathBuf;

/// Metadatos básicos del archivo analizado.
/// Futuro: detección por magic bytes y tipo de formato binario (PE, ELF, Mach-O, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInfo {
    pub name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
}

impl FileInfo {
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
