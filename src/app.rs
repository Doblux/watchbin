use crate::static_analysis::{
    EntropyConfig, EntropyEvent, EntropyJob, FileInfo, HashJob, HeadersConfig, HeadersEvent,
    HeadersJob, HeadersTable, HeadersTableState, HeadersTables, StaticReport, StringsConfig,
    StringsEvent, StringsJob, build_lookup_links,
};
use std::io;
use std::path::{Path, PathBuf};

/// Eventos máximos que se drenan por job en cada frame para no monopolizar la UI.
const MAX_EVENTS_PER_JOB_FRAME: usize = 64;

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
    headers_job: Option<HeadersJob>,
    strings_job: Option<StringsJob>,
    entropy_job: Option<EntropyJob>,
    headers_config: HeadersConfig,
    generation: u64,
    drain_exhausted: bool,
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
            || self.headers_job.is_some()
            || self.strings_job.is_some()
            || self.entropy_job.is_some()
    }

    /// El último `poll` cortó un backlog por el tope del frame; la UI debería
    /// repintar de inmediato en vez de esperar el próximo intervalo.
    pub fn needs_immediate_repaint(&self) -> bool {
        self.drain_exhausted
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
                self.job = Some(job);
                self.spawn_headers_job(&path);
                self.spawn_strings_job(&path);
                self.spawn_entropy_job(&path);
                self.active_path = Some(path);
                self.state = AnalysisState::Hashing;
            }
            Err(error) => {
                self.state = AnalysisState::Error(format_open_error(&error));
            }
        }
    }

    /// Avanza el trabajo en curso sin bloquear. Devuelve `true` mientras siga pendiente.
    pub fn poll(&mut self) -> bool {
        self.drain_exhausted = false;
        let hash_pending = self.poll_hash_job();
        let headers_pending = self.poll_headers_job();
        let strings_pending = self.poll_strings_job();
        let entropy_pending = self.poll_entropy_job();
        hash_pending || headers_pending || strings_pending || entropy_pending
    }

    fn poll_hash_job(&mut self) -> bool {
        let Some(job) = &self.job else {
            return false;
        };

        match job.poll() {
            None => true,
            Some(result) => {
                self.job = None;
                match result {
                    Ok(outcome) => {
                        self.report.lookup_links = build_lookup_links(&outcome.hashes);
                        self.report.hashes = Some(outcome.hashes);
                        if let Some(path) = self.active_path.clone() {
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

    fn spawn_headers_job(&mut self, path: &Path) {
        // Un pedido nuevo reemplaza al anterior; dropearlo cancela su hilo.
        self.headers_job = None;
        self.report.headers_progress = None;
        self.report.headers_error = None;
        match HeadersJob::spawn(path, self.headers_config.clone(), self.generation) {
            Ok(job) => self.headers_job = Some(job),
            Err(error) => self.report.headers_error = Some(error),
        }
    }

    fn poll_headers_job(&mut self) -> bool {
        let Some(mut job) = self.headers_job.take() else {
            return false;
        };
        let generation = job.generation();

        let outcome = drain_bounded_events(
            || job.poll(),
            |event| match event {
                HeadersEvent::Progress(progress) => {
                    self.report.headers_progress = Some(progress);
                    false
                }
                HeadersEvent::Finished(result) => {
                    self.report.headers_progress = None;
                    // Un resultado de una generación vieja ya no representa la ruta actual.
                    if generation == self.generation {
                        match result {
                            Ok(headers) => {
                                self.report.headers_tables = HeadersTables {
                                    sections: table_state(true, headers.sections_truncated),
                                    imports: table_state(
                                        self.headers_config.include_imports,
                                        headers.imports_truncated,
                                    ),
                                    exports: table_state(
                                        self.headers_config.include_exports,
                                        headers.exports_truncated,
                                    ),
                                };
                                self.report.headers = Some(headers);
                            }
                            Err(error) => self.report.headers_error = Some(error),
                        }
                    }
                    true
                }
            },
        );

        if outcome == DrainOutcome::Finished {
            return false;
        }
        if outcome == DrainOutcome::BudgetExhausted {
            self.drain_exhausted = true;
        }
        self.headers_job = Some(job);
        true
    }

    /// Carga o amplía una tabla de cabeceras del archivo actual, en segundo plano.
    pub fn load_headers_table(&mut self, table: HeadersTable) {
        let Some(path) = self.active_path.clone() else {
            return;
        };

        match table {
            HeadersTable::Sections => {
                self.headers_config.max_sections =
                    self.headers_config.max_sections.saturating_mul(2);
            }
            HeadersTable::Imports => {
                if self.headers_config.include_imports {
                    self.headers_config.max_imports =
                        self.headers_config.max_imports.saturating_mul(2);
                } else {
                    self.headers_config.include_imports = true;
                }
            }
            HeadersTable::Exports => {
                if self.headers_config.include_exports {
                    self.headers_config.max_exports =
                        self.headers_config.max_exports.saturating_mul(2);
                } else {
                    self.headers_config.include_exports = true;
                }
            }
        }

        self.spawn_headers_job(&path);
    }

    fn spawn_strings_job(&mut self, path: &Path) {
        match StringsJob::spawn(path, StringsConfig::default(), self.generation) {
            Ok(job) => self.strings_job = Some(job),
            Err(error) => self.report.strings_error = Some(error),
        }
    }

    fn spawn_entropy_job(&mut self, path: &Path) {
        match EntropyJob::spawn(path, EntropyConfig::default(), self.generation) {
            Ok(job) => self.entropy_job = Some(job),
            Err(error) => self.report.entropy_error = Some(error),
        }
    }

    fn poll_entropy_job(&mut self) -> bool {
        let Some(mut job) = self.entropy_job.take() else {
            return false;
        };
        let generation = job.generation();

        let outcome = drain_bounded_events(
            || job.poll(),
            |event| match event {
                EntropyEvent::Progress(progress) => {
                    self.report.entropy_progress = Some(progress);
                    false
                }
                EntropyEvent::Finished(result) => {
                    self.report.entropy_progress = None;
                    // Un resultado de una generación vieja ya no representa la ruta actual.
                    if generation == self.generation {
                        match result {
                            Ok(entropy) => self.report.entropy = Some(entropy),
                            Err(error) => self.report.entropy_error = Some(error),
                        }
                    }
                    true
                }
            },
        );

        if outcome == DrainOutcome::Finished {
            return false;
        }
        if outcome == DrainOutcome::BudgetExhausted {
            self.drain_exhausted = true;
        }
        self.entropy_job = Some(job);
        true
    }

    fn poll_strings_job(&mut self) -> bool {
        let Some(mut job) = self.strings_job.take() else {
            return false;
        };
        let generation = job.generation();

        let outcome = drain_bounded_events(
            || job.poll(),
            |event| match event {
                StringsEvent::Progress(progress) => {
                    self.report.strings_progress = Some(progress);
                    false
                }
                StringsEvent::Finished(result) => {
                    self.report.strings_progress = None;
                    // Un resultado de una generación vieja ya no representa la ruta actual.
                    if generation == self.generation {
                        match result {
                            Ok(strings) => self.report.strings = Some(strings),
                            Err(error) => self.report.strings_error = Some(error),
                        }
                    }
                    true
                }
            },
        );

        if outcome == DrainOutcome::Finished {
            return false;
        }
        if outcome == DrainOutcome::BudgetExhausted {
            self.drain_exhausted = true;
        }
        self.strings_job = Some(job);
        true
    }

    fn resolve_path(&self) -> Option<PathBuf> {
        if let Some(path) = &self.selected_path {
            return Some(path.clone());
        }

        let trimmed = self.path_input.trim();
        (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
    }

    fn reset_analysis(&mut self) {
        // Dropear los jobs activos activa sus banderas cooperativas de cancelación.
        self.job = None;
        self.headers_job = None;
        self.strings_job = None;
        self.entropy_job = None;
        self.active_path = None;
        self.report = StaticReport::default();
        self.headers_config = HeadersConfig::default();
        self.state = AnalysisState::Idle;
        // Invalida cualquier resultado que todavía esté en vuelo.
        self.generation = self.generation.wrapping_add(1);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DrainOutcome {
    /// No quedan eventos por ahora; el job sigue pendiente.
    Pending,
    /// Se procesó el evento terminal.
    Finished,
    /// Se alcanzó el tope del frame y puede quedar backlog.
    BudgetExhausted,
}

/// Drena como máximo [`MAX_EVENTS_PER_JOB_FRAME`] eventos.
/// `handle` devuelve `true` cuando el evento es terminal.
fn drain_bounded_events<T>(
    mut next: impl FnMut() -> Option<T>,
    mut handle: impl FnMut(T) -> bool,
) -> DrainOutcome {
    for _ in 0..MAX_EVENTS_PER_JOB_FRAME {
        match next() {
            None => return DrainOutcome::Pending,
            Some(event) => {
                if handle(event) {
                    return DrainOutcome::Finished;
                }
            }
        }
    }
    DrainOutcome::BudgetExhausted
}

fn table_state(requested: bool, truncated: bool) -> HeadersTableState {
    if !requested {
        HeadersTableState::NotRequested
    } else if truncated {
        HeadersTableState::Partial
    } else {
        HeadersTableState::Complete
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
        assert!(app.report().entropy.is_some());
        assert!(app.report().entropy_error.is_none());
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

    #[test]
    fn drains_backlog_and_applies_finished_in_few_polls() {
        #[derive(Debug, PartialEq, Eq)]
        enum Event {
            Progress(usize),
            Finished(u64),
        }

        let (sender, receiver) = std::sync::mpsc::channel();
        for index in 0..250 {
            sender.send(Event::Progress(index)).unwrap();
        }
        sender.send(Event::Finished(42)).unwrap();

        let mut drain_calls = 0usize;
        let mut progress_seen = 0usize;
        let mut finished = None;
        let mut outcome = DrainOutcome::BudgetExhausted;

        while outcome != DrainOutcome::Finished && drain_calls < 10 {
            drain_calls += 1;
            outcome = drain_bounded_events(
                || receiver.try_recv().ok(),
                |event| match event {
                    Event::Progress(_) => {
                        progress_seen += 1;
                        false
                    }
                    Event::Finished(value) => {
                        finished = Some(value);
                        true
                    }
                },
            );
        }

        assert_eq!(outcome, DrainOutcome::Finished);
        assert_eq!(finished, Some(42));
        assert_eq!(progress_seen, 250);
        assert!(drain_calls <= 5, "tardó {drain_calls} drenajes");
    }

    #[test]
    fn headers_result_is_stored_for_matching_generation() {
        let path = std::env::current_exe().unwrap();
        let mut app = WatchbinApp {
            generation: 3,
            headers_job: Some(
                HeadersJob::spawn(&path, HeadersConfig::default(), 3)
                    .expect("debería abrir el ejecutable de test"),
            ),
            ..WatchbinApp::default()
        };

        wait_for_completion(&mut app);

        assert!(app.report().headers.is_some());
        assert!(app.report().headers_progress.is_none());
        assert!(app.headers_job.is_none());
    }

    #[test]
    fn stale_headers_generation_is_discarded() {
        let path = std::env::current_exe().unwrap();
        let mut app = WatchbinApp {
            generation: 10,
            headers_job: Some(
                HeadersJob::spawn(&path, HeadersConfig::default(), 9)
                    .expect("debería abrir el ejecutable de test"),
            ),
            ..WatchbinApp::default()
        };

        wait_for_completion(&mut app);

        assert!(app.report().headers.is_none());
        assert!(app.report().headers_error.is_none());
        assert!(app.report().headers_progress.is_none());
        assert!(app.headers_job.is_none());
    }

    #[test]
    fn on_demand_imports_request_spawns_job_and_applies_result() {
        let path = std::env::current_exe().unwrap();
        let mut app = WatchbinApp {
            generation: 5,
            active_path: Some(path),
            ..WatchbinApp::default()
        };

        app.load_headers_table(HeadersTable::Imports);

        assert!(app.headers_job.is_some());
        wait_for_completion(&mut app);

        assert!(app.report().headers.is_some());
        assert_ne!(
            app.report().headers_tables.imports,
            HeadersTableState::NotRequested
        );
        assert!(app.headers_job.is_none());
    }

    #[test]
    fn strings_result_is_stored_for_matching_generation() {
        let path =
            std::env::temp_dir().join(format!("watchbin-app-strings-{}.tmp", std::process::id()));
        std::fs::write(&path, b"hello world desde un archivo").unwrap();

        let mut app = WatchbinApp {
            generation: 3,
            strings_job: Some(
                StringsJob::spawn(&path, StringsConfig::default(), 3)
                    .expect("debería abrir el archivo"),
            ),
            ..WatchbinApp::default()
        };

        wait_for_completion(&mut app);

        let strings = app
            .report()
            .strings
            .as_ref()
            .expect("debería guardarse el resultado vigente");
        assert!(
            strings
                .findings
                .iter()
                .any(|entry| entry.text.contains("hello world"))
        );
        assert!(app.strings_job.is_none());
        cleanup(&path);
    }

    #[test]
    fn stale_strings_generation_is_discarded() {
        let path = std::env::temp_dir().join(format!(
            "watchbin-app-strings-stale-{}.tmp",
            std::process::id()
        ));
        std::fs::write(&path, b"hello world desde un archivo").unwrap();

        let mut app = WatchbinApp {
            generation: 10,
            strings_job: Some(
                StringsJob::spawn(&path, StringsConfig::default(), 9)
                    .expect("debería abrir el archivo"),
            ),
            ..WatchbinApp::default()
        };

        wait_for_completion(&mut app);

        assert!(app.report().strings.is_none());
        assert!(app.report().strings_error.is_none());
        assert!(app.strings_job.is_none());
        cleanup(&path);
    }

    #[test]
    fn entropy_result_is_stored_for_matching_generation() {
        let path =
            std::env::temp_dir().join(format!("watchbin-app-entropy-{}.tmp", std::process::id()));
        std::fs::write(&path, [0u8; 8192]).unwrap();

        let mut app = WatchbinApp {
            generation: 3,
            entropy_job: Some(
                EntropyJob::spawn(&path, EntropyConfig::default(), 3)
                    .expect("debería abrir el archivo"),
            ),
            ..WatchbinApp::default()
        };

        wait_for_completion(&mut app);

        let entropy = app
            .report()
            .entropy
            .as_ref()
            .expect("debería guardarse el resultado vigente");
        assert_eq!(entropy.bytes_scanned, 8192);
        assert!(app.entropy_job.is_none());
        cleanup(&path);
    }

    #[test]
    fn stale_entropy_generation_is_discarded() {
        let path = std::env::temp_dir().join(format!(
            "watchbin-app-entropy-stale-{}.tmp",
            std::process::id()
        ));
        std::fs::write(&path, [0u8; 8192]).unwrap();

        let mut app = WatchbinApp {
            generation: 10,
            entropy_job: Some(
                EntropyJob::spawn(&path, EntropyConfig::default(), 9)
                    .expect("debería abrir el archivo"),
            ),
            ..WatchbinApp::default()
        };

        wait_for_completion(&mut app);

        assert!(app.report().entropy.is_none());
        assert!(app.report().entropy_error.is_none());
        assert!(app.entropy_job.is_none());
        cleanup(&path);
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
