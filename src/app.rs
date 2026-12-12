use crate::static_analysis::{
    FileInfo, HashJob, StaticReport, analyze_headers, build_lookup_links,
};
use std::io;
use std::path::PathBuf;

/// Estado del ciclo de análisis en la aplicación.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AnalysisState {
    #[default]
    Idle,
    Hashing,
    HashesReady,
    Error(String),
}

/// API interna de coordinación entre consumidores (UI, CLI, tests) y análisis estático.
#[derive(Default)]
pub struct WatchbinApp {
    path_input: String,
    selected_path: Option<PathBuf>,
    active_path: Option<PathBuf>,
    state: AnalysisState,
    report: StaticReport,
    job: Option<HashJob>,
}

impl WatchbinApp {
    pub fn state(&self) -> &AnalysisState {
        &self.state
    }

    pub fn report(&self) -> &StaticReport {
        &self.report
    }

    pub fn is_busy(&self) -> bool {
        matches!(self.state, AnalysisState::Hashing)
    }

    pub fn path_text(&self) -> &str {
        &self.path_input
    }

    pub fn has_path(&self) -> bool {
        self.selected_path.is_some() || !self.path_input.trim().is_empty()
    }

    #[cfg(test)]
    pub fn selected_path(&self) -> Option<&std::path::Path> {
        self.selected_path.as_deref()
    }

    /// Selecciona un archivo mediante `PathBuf` (preserva rutas no-UTF8) y reinicia el análisis.
    pub fn select_file(&mut self, path: PathBuf) {
        self.path_input = path.display().to_string();
        self.selected_path = Some(path);
        self.reset_analysis();
    }

    /// Actualiza la ruta editada manualmente, invalida el `PathBuf` previo y cancela trabajos activos.
    pub fn set_path_text(&mut self, text: impl Into<String>) {
        self.path_input = text.into();
        self.selected_path = None;
        self.reset_analysis();
    }

    /// Valida la ruta e inicia el cálculo de hashes sobre el archivo resuelto.
    pub fn analyze(&mut self) {
        let Some(path) = self.resolve_path() else {
            self.reset_analysis();
            self.state = AnalysisState::Error(String::from("Elegí un archivo primero."));
            return;
        };

        self.reset_analysis();

        match HashJob::spawn(&path) {
            Ok(job) => {
                self.active_path = Some(path);
                self.job = Some(job);
                self.state = AnalysisState::Hashing;
            }
            Err(error) => {
                self.state = AnalysisState::Error(format_open_error(&error));
            }
        }
    }

    /// Avanza el trabajo en curso sin bloquear. Devuelve `true` mientras siga pendiente.
    pub fn poll(&mut self) -> bool {
        let Some(job) = &self.job else {
            return false;
        };

        match job.poll() {
            None => true,
            Some(result) => {
                self.job = None;
                let analyzed_path = self.active_path.take();
                match result {
                    Ok(outcome) => {
                        self.report.lookup_links = build_lookup_links(&outcome.hashes);
                        self.report.hashes = Some(outcome.hashes);
                        if let Some(path) = analyzed_path {
                            match analyze_headers(&path) {
                                Ok(headers) => self.report.headers = Some(headers),
                                Err(error) => self.report.headers_error = Some(error),
                            }
                            self.report.file_info =
                                Some(FileInfo::from_path(path, outcome.bytes_processed));
                        }
                        self.state = AnalysisState::HashesReady;
                    }
                    Err(error) => {
                        self.state =
                            AnalysisState::Error(format!("Error al calcular hashes: {error}"));
                    }
                }
                false
            }
        }
    }

    fn resolve_path(&self) -> Option<PathBuf> {
        if let Some(path) = &self.selected_path {
            return Some(path.clone());
        }

        let trimmed = self.path_input.trim();
        (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
    }

    fn reset_analysis(&mut self) {
        // Dropear el `HashJob` activa su bandera cooperativa de cancelación.
        self.job = None;
        self.active_path = None;
        self.report = StaticReport::default();
        self.state = AnalysisState::Idle;
    }
}

fn format_open_error(error: &io::Error) -> String {
    match error.kind() {
        io::ErrorKind::NotFound => String::from("La ruta no existe."),
        io::ErrorKind::InvalidInput => String::from("La ruta no es un archivo regular."),
        _ => format!("No se puede leer el archivo: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::time::Duration;

    fn temp_file(label: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("watchbin-app-{label}-{}.tmp", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();
        path
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
    }

    fn wait_for_completion(app: &mut WatchbinApp) {
        for _ in 0..400 {
            if !app.poll() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("el análisis no terminó a tiempo");
    }

    #[test]
    fn empty_path_sets_error_without_job() {
        let mut app = WatchbinApp::default();

        app.analyze();

        assert_eq!(
            app.state(),
            &AnalysisState::Error(String::from("Elegí un archivo primero."))
        );
        assert!(!app.is_busy());
        assert!(!app.poll());
        assert_eq!(app.report(), &StaticReport::default());
    }

    #[test]
    fn select_file_updates_path_and_resets_report() {
        let path = temp_file("reset");
        let mut app = WatchbinApp::default();
        app.select_file(path.clone());
        app.analyze();
        wait_for_completion(&mut app);
        assert_eq!(app.state(), &AnalysisState::HashesReady);
        assert!(app.report().hashes.is_some());

        let next = PathBuf::from("/tmp/otro.bin");
        app.select_file(next.clone());

        assert_eq!(app.path_text(), "/tmp/otro.bin");
        assert_eq!(app.selected_path(), Some(next.as_path()));
        assert!(app.has_path());
        assert_eq!(app.state(), &AnalysisState::Idle);
        assert_eq!(app.report(), &StaticReport::default());
        cleanup(&path);
    }

    #[test]
    fn editing_path_invalidates_selected_path_and_cancels_active_job() {
        let path = temp_file("cancel");
        let mut app = WatchbinApp::default();
        app.select_file(path.clone());
        app.analyze();
        assert!(app.is_busy());

        app.set_path_text("/tmp/otro.bin");

        assert!(app.selected_path().is_none());
        assert_eq!(app.state(), &AnalysisState::Idle);
        assert!(!app.is_busy());
        assert!(!app.poll());
        cleanup(&path);
    }

    #[test]
    fn analyze_valid_file_populates_hashes_and_exact_size() {
        let path = temp_file("valid");
        let mut app = WatchbinApp::default();
        app.select_file(path.clone());

        app.analyze();
        assert!(app.is_busy());
        wait_for_completion(&mut app);

        assert_eq!(app.state(), &AnalysisState::HashesReady);

        let info = app
            .report()
            .file_info
            .as_ref()
            .expect("debería haber metadata de archivo");
        assert_eq!(info.path, path);
        assert_eq!(info.size_bytes, 3);

        let hashes = app
            .report()
            .hashes
            .as_ref()
            .expect("debería haber hashes calculados");
        assert_eq!(hashes.md5, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hashes.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            hashes.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(app.report().lookup_links.len(), 5);
        assert_eq!(
            app.report().lookup_links[0].url,
            "https://www.virustotal.com/gui/file/ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(app.report().headers.is_none());
        assert!(app.report().headers_error.is_some());
        cleanup(&path);
    }

    #[test]
    fn analyze_missing_file_fails_immediately_without_entering_hashing() {
        let path =
            std::env::temp_dir().join(format!("watchbin-app-missing-{}.tmp", std::process::id()));
        cleanup(&path);

        let mut app = WatchbinApp::default();
        app.select_file(path);
        app.analyze();

        assert_eq!(
            app.state(),
            &AnalysisState::Error(String::from("La ruta no existe."))
        );
        assert!(!app.is_busy());
        assert!(!app.poll());
    }

    #[test]
    fn analyze_directory_fails_immediately_without_entering_hashing() {
        let mut app = WatchbinApp::default();
        app.select_file(std::env::temp_dir());
        app.analyze();

        assert_eq!(
            app.state(),
            &AnalysisState::Error(String::from("La ruta no es un archivo regular."))
        );
        assert!(!app.is_busy());
        assert!(!app.poll());
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_selected_path_is_preserved_and_analyzed() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let mut raw = std::env::temp_dir().into_os_string().into_vec();
        raw.extend_from_slice(b"/watchbin-nonutf8-\xff-");
        raw.extend_from_slice(format!("{}.tmp", std::process::id()).as_bytes());
        let path = PathBuf::from(OsString::from_vec(raw));
        std::fs::write(&path, b"abc").unwrap();

        let mut app = WatchbinApp::default();
        app.select_file(path.clone());
        assert_eq!(app.selected_path(), Some(path.as_path()));

        app.analyze();
        assert!(app.is_busy());
        wait_for_completion(&mut app);

        assert_eq!(app.state(), &AnalysisState::HashesReady);
        let info = app.report().file_info.as_ref().unwrap();
        assert_eq!(info.path, path);
        assert_eq!(info.size_bytes, 3);
        cleanup(&path);
    }
}
