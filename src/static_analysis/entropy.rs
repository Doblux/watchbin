//! Entropía de Shannon en streaming, con límites estrictos y ventanas.
//!
//! Toda la entrada se trata como hostil: el archivo se lee en bloques del
//! tamaño de ventana, el histograma de 256 contadores se reutiliza sin
//! reasignar y la cantidad de ventanas conservadas tiene un tope explícito.
//! El resumen es heurístico y explicable, nunca un veredicto.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

const DEFAULT_WINDOW_SIZE: usize = 4096;
const MIN_WINDOW_SIZE: usize = 16;
const MAX_WINDOW_SIZE: usize = 1024 * 1024;
const DEFAULT_MAX_BYTES_SCANNED: u64 = 256 * 1024 * 1024;
const DEFAULT_MAX_WINDOWS: usize = 65_536;
const DEFAULT_HIGH_ENTROPY_THRESHOLD: f64 = 7.2;
const PROGRESS_INTERVAL_BYTES: u64 = 1024 * 1024;

/// Límites explícitos del análisis de entropía.
///
/// Qué representa: límites del cálculo de entropía.
///
/// Invariante de representación:
/// 1. Valores por defecto: ventana 4096, máximo 256 MiB escaneados, 65536 ventanas, umbral 7.2.
/// 2. `validate` exige ventana entre 16 bytes y 1 MiB, máximo de bytes mayor que cero, máximo de ventanas mayor que cero y umbral finito entre 0 y 8.
#[derive(Debug, Clone, PartialEq)]
pub struct EntropyConfig {
    /// Tamaño de ventana en bytes; también es el bloque de lectura.
    pub window_size: usize,
    /// Máximo de bytes leídos del archivo.
    pub max_bytes_scanned: u64,
    /// Máximo de ventanas conservadas para acotar la memoria.
    pub max_windows: usize,
    /// Umbral de entropía (bits por byte) para marcar una ventana como densa.
    pub high_entropy_threshold: f64,
}

impl Default for EntropyConfig {
    fn default() -> Self {
        Self {
            window_size: DEFAULT_WINDOW_SIZE,
            max_bytes_scanned: DEFAULT_MAX_BYTES_SCANNED,
            max_windows: DEFAULT_MAX_WINDOWS,
            high_entropy_threshold: DEFAULT_HIGH_ENTROPY_THRESHOLD,
        }
    }
}

impl EntropyConfig {
    /// - Requiere: nada.
    /// - Asegura: devuelve `InvalidConfig` con detalle si alguna relación falla.
    /// - Modifica: nada.
    /// - Puede pasar: error `InvalidConfig`.
    /// - No puede pasar: panic.
    /// - Invariante: no aplica.
    fn validate(&self) -> Result<(), EntropyError> {
        if !(MIN_WINDOW_SIZE..=MAX_WINDOW_SIZE).contains(&self.window_size) {
            return Err(EntropyError::InvalidConfig(format!(
                "window_size debe estar entre {MIN_WINDOW_SIZE} y {MAX_WINDOW_SIZE}"
            )));
        }
        if self.max_bytes_scanned == 0 {
            return Err(EntropyError::InvalidConfig(String::from(
                "max_bytes_scanned debe ser mayor que cero",
            )));
        }
        if self.max_windows == 0 {
            return Err(EntropyError::InvalidConfig(String::from(
                "max_windows debe ser mayor que cero",
            )));
        }
        if !self.high_entropy_threshold.is_finite()
            || !(0.0..=8.0).contains(&self.high_entropy_threshold)
        {
            return Err(EntropyError::InvalidConfig(String::from(
                "high_entropy_threshold debe ser un número finito entre 0 y 8",
            )));
        }
        Ok(())
    }
}

/// Entropía calculada para una ventana del archivo.
///
/// Qué representa: la entropía de un bloque del archivo.
///
/// Invariante de representación:
/// 1. `entropy` está entre 0 y 8.
/// 2. `length` es mayor que cero y nunca supera el tamaño de ventana.
/// 3. Salvo la última, cada ventana tiene exactamente el tamaño configurado.
/// 4. `offset` es la suma de los largos anteriores.
#[derive(Debug, Clone, PartialEq)]
pub struct EntropyWindow {
    pub offset: u64,
    pub length: usize,
    pub entropy: f64,
}

/// Entropía de un rango ya delimitado por otro módulo (por ejemplo, una sección).
/// No conoce ningún parser: recibe nombre, offset y bytes.
///
/// Qué representa: la entropía de un rango ya delimitado por otro módulo.
///
/// Invariante de representación: `length` es la cantidad de bytes recibidos; `entropy` está entre 0 y 8; `offset` lo decide el llamador.
// shortcut: helper sin consumidor todavía; usar cuando la pestaña analice secciones.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq)]
pub struct SectionEntropy {
    pub name: String,
    pub offset: u64,
    pub length: u64,
    pub entropy: f64,
}

/// Interpretación heurística del perfil de entropía.
///
/// Qué representa: la interpretación heurística del perfil.
///
/// Transiciones permitidas: no es estado mutable; se calcula por reporte.
///
/// Transiciones prohibidas: ninguna, porque cada reporte tiene exactamente una y no cambia.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntropyAssessment {
    /// Sin datos analizables.
    Empty,
    /// Predominan zonas de baja entropía.
    Low,
    /// Mezcla de zonas bajas y densas.
    Mixed,
    /// Predominan zonas densas, compatibles con compresión o cifrado.
    Dense,
}

/// Resumen explicable del perfil observado; nunca un veredicto.
///
/// Qué representa: el resumen explicable de un reporte.
///
/// Invariante de representación:
/// 1. `max_window_entropy` es el máximo de las ventanas conservadas, o cero si no hay.
/// 2. `mean_window_entropy` es el promedio de las ventanas conservadas, o cero si no hay.
/// 3. `high_entropy_ratio` es la proporción de ventanas sobre el umbral, entre 0 y 1, o cero si no hay ventanas.
/// 4. `assessment` se determina con las reglas de `summarize`.
/// 5. `notes` contiene textos explicativos, nunca un veredicto.
#[derive(Debug, Clone, PartialEq)]
pub struct EntropySummary {
    pub max_window_entropy: f64,
    pub mean_window_entropy: f64,
    pub high_entropy_ratio: f64,
    pub assessment: EntropyAssessment,
    pub notes: Vec<String>,
}

/// Resultado completo de una pasada de entropía.
///
/// Qué representa: el resultado completo del cálculo.
///
/// Invariante de representación:
/// 1. `windows.len()` nunca supera `max_windows`.
/// 2. `bytes_scanned` es la suma de los largos de las ventanas y nunca supera `max_bytes_scanned`.
/// 3. `high_entropy_windows` es la cantidad de ventanas conservadas con entropía mayor o igual al umbral.
/// 4. `high_entropy_threshold` es copia de la configuración usada.
/// 5. `truncated` es verdadero si se cortó por bytes o ventanas.
/// 6. `warnings` tiene un mensaje fijo cuando hay truncamiento.
/// 7. `summary` se calcula sobre las ventanas conservadas, no sobre todo el archivo.
/// 8. `overall_entropy` se calcula sobre todos los bytes escaneados y puede diferir del promedio por ventana.
#[derive(Debug, Clone, PartialEq)]
pub struct EntropyReport {
    pub overall_entropy: f64,
    pub bytes_scanned: u64,
    pub windows: Vec<EntropyWindow>,
    pub high_entropy_windows: usize,
    pub high_entropy_threshold: f64,
    pub truncated: bool,
    pub warnings: Vec<String>,
    pub summary: EntropySummary,
}

/// Progreso acotado emitido durante el escaneo.
///
/// Qué representa: un avance acotado del job.
///
/// Invariante de representación: `bytes_scanned` no decrece y no supera el máximo; `windows_processed` es la cantidad de ventanas conservadas hasta el momento; `total_bytes` es el tamaño conocido, si existe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntropyProgress {
    pub bytes_scanned: u64,
    pub total_bytes: Option<u64>,
    pub windows_processed: usize,
}

/// Eventos que el hilo de entropía envía a la UI.
///
/// Qué representa: lo que envía el job.
///
/// Transiciones permitidas: varios `Progress` y luego un `Finished`.
///
/// Transiciones prohibidas: `Progress` después de `Finished`.
#[derive(Debug, Clone, PartialEq)]
pub enum EntropyEvent {
    Progress(EntropyProgress),
    Finished(Result<EntropyReport, EntropyError>),
}

/// Error tipado del cálculo de entropía.
///
/// Qué representa: error tipado del cálculo.
///
/// Variantes: `Io` (clase y mensaje), `InvalidConfig` (detalle), `InvalidInput` (detalle), `WorkerStopped`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntropyError {
    Io {
        kind: io::ErrorKind,
        message: String,
    },
    InvalidConfig(String),
    InvalidInput(String),
    WorkerStopped,
}

impl EntropyError {
    /// Consulta sin efecto sobre el error: construye o describe la variante. No falla.
    fn io(error: io::Error) -> Self {
        Self::Io {
            kind: error.kind(),
            message: error.to_string(),
        }
    }
}

impl fmt::Display for EntropyError {
    /// Consulta sin efecto sobre el error: construye o describe la variante. No falla.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EntropyError::Io { kind, message } => {
                write!(f, "error de E/S ({kind:?}): {message}")
            }
            EntropyError::InvalidConfig(detail) => write!(f, "configuración inválida: {detail}"),
            EntropyError::InvalidInput(detail) => write!(f, "entrada inválida: {detail}"),
            EntropyError::WorkerStopped => {
                write!(f, "el hilo de entropía terminó sin resultado")
            }
        }
    }
}

impl std::error::Error for EntropyError {}

/// Trabajo de cálculo de entropía en un hilo aparte.
///
/// Qué representa: el cálculo en background y su canal.
///
/// Invariante de representación: las mismas cuatro que `HeadersJob` y `StringsJob`: receptor en el job, emisor en el worker, generación fija, bandera compartida y bandera `finished`.
pub struct EntropyJob {
    cancelled: Arc<AtomicBool>,
    generation: u64,
    receiver: Receiver<EntropyEvent>,
    finished: bool,
}

impl EntropyJob {
    /// Valida el archivo y lanza el cálculo en un hilo aparte.
    /// - Requiere: ruta existente, regular y legible; configuración válida.
    /// - Asegura: valida, abre en solo lectura y lanza el hilo.
    /// - Modifica: crea hilo y canal.
    /// - Puede pasar: error de configuración, I/O o entrada.
    /// - No puede pasar: panic; escribir en la muestra.
    /// - Invariante: lo establece.
    pub fn spawn(
        path: &Path,
        config: EntropyConfig,
        generation: u64,
    ) -> Result<Self, EntropyError> {
        config.validate()?;
        let file = File::open(path).map_err(EntropyError::io)?;
        let metadata = file.metadata().map_err(EntropyError::io)?;
        if !metadata.is_file() {
            return Err(EntropyError::InvalidInput(String::from(
                "la ruta no es un archivo regular",
            )));
        }
        let total_bytes = metadata.len();

        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        let (sender, receiver) = mpsc::channel();

        thread::spawn(move || {
            let result = scan_reader(
                file,
                &config,
                Some(total_bytes),
                &worker_cancelled,
                |progress| sender.send(EntropyEvent::Progress(progress)).is_ok(),
            );
            let event = match result {
                Ok(Some(report)) => EntropyEvent::Finished(Ok(report)),
                // Cancelado o receptor cerrado: no hay a quién avisar.
                Ok(None) => return,
                Err(error) => EntropyEvent::Finished(Err(error)),
            };
            let _ = sender.send(event);
        });

        Ok(Self {
            cancelled,
            generation,
            receiver,
            finished: false,
        })
    }

    /// Generación con la que se lanzó el trabajo; permite descartar resultados viejos.
    /// Mismo contrato que en HeadersJob. `poll` no bloquea, devuelve `None` tras `Finished`, y `Drop` cancela sin esperar.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Señala al hilo de cálculo que se detenga cooperativamente.
    /// Mismo contrato que en HeadersJob. `poll` no bloquea, devuelve `None` tras `Finished`, y `Drop` cancela sin esperar.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Consulta el próximo evento sin bloquear.
    /// Mismo contrato que en HeadersJob. `poll` no bloquea, devuelve `None` tras `Finished`, y `Drop` cancela sin esperar.
    pub fn poll(&mut self) -> Option<EntropyEvent> {
        if self.finished {
            return None;
        }
        match self.receiver.try_recv() {
            Ok(event) => {
                if matches!(event, EntropyEvent::Finished(_)) {
                    self.finished = true;
                }
                Some(event)
            }
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                self.finished = true;
                if self.cancelled.load(Ordering::Acquire) {
                    None
                } else {
                    Some(EntropyEvent::Finished(Err(EntropyError::WorkerStopped)))
                }
            }
        }
    }
}

impl Drop for EntropyJob {
    /// Mismo contrato que en HeadersJob. `poll` no bloquea, devuelve `None` tras `Finished`, y `Drop` cancela sin esperar.
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Entropía de Shannon en bits por byte, en el rango `0.0..=8.0`.
/// - Requiere: `total` es la suma de los contadores del histograma.
/// - Asegura: devuelve la entropía de Shannon en bits por byte, entre 0 y 8; devuelve cero si el total es cero.
/// - Modifica: nada.
/// - Puede pasar: que un histograma incoherente con `total` dé un valor fuera de rango; el resultado se recorta.
/// - No puede pasar: panic; devolver un valor fuera de 0 a 8.
/// - Invariante: no aplica.
fn shannon_entropy(histogram: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let total = total as f64;
    let mut entropy = 0.0f64;
    for &count in histogram {
        if count == 0 {
            continue;
        }
        let probability = count as f64 / total;
        entropy -= probability * probability.log2();
    }
    entropy.clamp(0.0, 8.0)
}

/// - Requiere: nada.
/// - Asegura: suma uno al contador del byte con saturación.
/// - Modifica: el histograma.
/// - Puede pasar: saturarse con cantidades enormes.
/// - No puede pasar: panic; el índice siempre existe.
/// - Invariante: no aplica.
fn add_to_histogram(histogram: &mut [u64; 256], byte: u8) {
    if let Some(count) = histogram.get_mut(usize::from(byte)) {
        *count = count.saturating_add(1);
    }
}

/// Calcula la entropía de un rango de sección ya leído.
/// El llamador decide de dónde salen los bytes; este módulo no parsea formatos.
/// - Requiere: nada.
/// - Asegura: devuelve nombre, offset, largo y entropía del rango recibido.
/// - Modifica: nada.
/// - Puede pasar: entropía cero para un rango vacío.
/// - No puede pasar: panic; leer el archivo por su cuenta.
/// - Invariante: lo establece en el retorno.
#[allow(dead_code)]
pub fn entropy_for_section(name: &str, offset: u64, data: &[u8]) -> SectionEntropy {
    let mut histogram = [0u64; 256];
    for &byte in data {
        add_to_histogram(&mut histogram, byte);
    }
    SectionEntropy {
        name: name.to_owned(),
        offset,
        length: data.len() as u64,
        entropy: shannon_entropy(&histogram, data.len() as u64),
    }
}

/// - Requiere: configuración válida; `expected_len` es el tamaño si se conoce.
/// - Asegura: lee ventanas completas salvo la última, respeta ambos topes, emite progreso cada 1 MiB aproximadamente y arma el reporte con global, ventanas, umbral, flags y resumen.
/// - Modifica: consume el lector y llama al callback.
/// - Puede pasar: devolver `Ok(None)` si se cancela; error de I/O del lector; truncamiento por límites.
/// - No puede pasar: panic; cargar el archivo entero; superar los topes de ventanas.
/// - Invariante: lo establece en el reporte.
fn scan_reader<R: Read>(
    mut reader: R,
    config: &EntropyConfig,
    expected_len: Option<u64>,
    cancelled: &AtomicBool,
    mut on_progress: impl FnMut(EntropyProgress) -> bool,
) -> Result<Option<EntropyReport>, EntropyError> {
    config.validate()?;

    let mut buffer = vec![0u8; config.window_size];
    let mut windows: Vec<EntropyWindow> = Vec::new();
    let mut window_histogram = [0u64; 256];
    let mut global_histogram = [0u64; 256];
    let mut bytes_scanned = 0u64;
    let mut offset = 0u64;
    let mut truncated = false;
    let mut next_progress = PROGRESS_INTERVAL_BYTES;

    loop {
        if cancelled.load(Ordering::Acquire) {
            return Ok(None);
        }

        let remaining_limit = config.max_bytes_scanned.saturating_sub(bytes_scanned);
        if remaining_limit == 0 {
            truncated = match expected_len {
                Some(len) => bytes_scanned < len,
                None => true,
            };
            break;
        }

        let limit = buffer
            .len()
            .min(usize::try_from(remaining_limit).unwrap_or(buffer.len()));
        let mut filled = 0usize;
        while filled < limit {
            let Some(target) = buffer.get_mut(filled..limit) else {
                break;
            };
            let read = reader.read(target).map_err(EntropyError::io)?;
            if read == 0 {
                break;
            }
            filled = filled.saturating_add(read);
        }
        if filled == 0 {
            break;
        }

        let Some(window) = buffer.get(..filled) else {
            break;
        };
        window_histogram.fill(0);
        for &byte in window {
            add_to_histogram(&mut window_histogram, byte);
            add_to_histogram(&mut global_histogram, byte);
        }

        windows.push(EntropyWindow {
            offset,
            length: filled,
            entropy: shannon_entropy(&window_histogram, filled as u64),
        });
        bytes_scanned = bytes_scanned.saturating_add(filled as u64);
        offset = offset.saturating_add(filled as u64);

        if bytes_scanned >= next_progress {
            let progress = EntropyProgress {
                bytes_scanned,
                total_bytes: expected_len,
                windows_processed: windows.len(),
            };
            if !on_progress(progress) {
                return Ok(None);
            }
            next_progress = bytes_scanned.saturating_add(PROGRESS_INTERVAL_BYTES);
        }

        if windows.len() >= config.max_windows {
            if expected_len.is_none_or(|len| bytes_scanned < len) {
                truncated = true;
            }
            break;
        }

        // Una lectura corta significa fin de archivo.
        if filled < limit {
            break;
        }
    }

    if cancelled.load(Ordering::Acquire) {
        return Ok(None);
    }

    let overall_entropy = shannon_entropy(&global_histogram, bytes_scanned);
    let high_entropy_windows = windows
        .iter()
        .filter(|window| window.entropy >= config.high_entropy_threshold)
        .count();
    let summary = summarize(
        &windows,
        overall_entropy,
        config.high_entropy_threshold,
        truncated,
    );

    let mut warnings = Vec::new();
    if truncated {
        warnings.push(String::from(
            "El análisis se truncó por max_bytes_scanned o max_windows; cubre solo los bytes escaneados.",
        ));
    }

    Ok(Some(EntropyReport {
        overall_entropy,
        bytes_scanned,
        windows,
        high_entropy_windows,
        high_entropy_threshold: config.high_entropy_threshold,
        truncated,
        warnings,
        summary,
    }))
}

/// - Requiere: nada.
/// - Asegura: calcula máximo, promedio y proporción; asigna evaluación con estas reglas: sin ventanas `Empty`; si la proporción alta es al menos la mitad, o el máximo es al menos 7.5 y la proporción al menos 0.2, `Dense`; si el promedio es menor que 4, `Low`; si no, `Mixed`. Arma notas explicativas y agrega una si hay truncamiento.
/// - Modifica: nada.
/// - Puede pasar: clasificar como `Dense` un archivo pequeño con una sola ventana densa.
/// - No puede pasar: panic; dividir por cero.
/// - Invariante: no aplica.
fn summarize(
    windows: &[EntropyWindow],
    overall_entropy: f64,
    threshold: f64,
    truncated: bool,
) -> EntropySummary {
    let mut maximum = 0.0f64;
    let mut sum = 0.0f64;
    let mut high = 0usize;
    for window in windows {
        maximum = maximum.max(window.entropy);
        sum += window.entropy;
        if window.entropy >= threshold {
            high = high.saturating_add(1);
        }
    }

    let count = windows.len();
    let mean = if count == 0 { 0.0 } else { sum / count as f64 };
    let high_ratio = if count == 0 {
        0.0
    } else {
        high as f64 / count as f64
    };

    let assessment = if windows.is_empty() {
        EntropyAssessment::Empty
    } else if high_ratio >= 0.5 || (maximum >= 7.5 && high_ratio >= 0.2) {
        EntropyAssessment::Dense
    } else if mean < 4.0 {
        EntropyAssessment::Low
    } else {
        EntropyAssessment::Mixed
    };

    let mut notes = Vec::new();
    if windows.is_empty() {
        notes.push(String::from(
            "No hay ventanas con datos suficientes para analizar.",
        ));
    } else {
        notes.push(format!(
            "Entropía global: {overall_entropy:.2} bits/byte; promedio por ventana: {mean:.2}."
        ));
        notes.push(format!(
            "{high} de {count} ventanas alcanzan el umbral de {threshold:.2} bits/byte."
        ));
        match assessment {
            EntropyAssessment::Dense => notes.push(String::from(
                "El perfil es compatible con datos comprimidos o cifrados; es una heurística, no un veredicto.",
            )),
            EntropyAssessment::Low => notes.push(String::from(
                "Predominan zonas de baja entropía, típicas de código, texto o datos estructurados.",
            )),
            EntropyAssessment::Mixed => notes.push(String::from(
                "Hay mezcla de zonas de baja y alta entropía; conviene revisar las ventanas densas.",
            )),
            EntropyAssessment::Empty => {}
        }
    }
    if truncated {
        notes.push(String::from(
            "El análisis se truncó por los límites configurados; las conclusiones valen solo para lo escaneado.",
        ));
    }

    EntropySummary {
        max_window_entropy: maximum,
        mean_window_entropy: mean,
        high_entropy_ratio: high_ratio,
        assessment,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Borra el archivo temporal al salir de scope, incluso si falla un assert.
    struct TempFile(PathBuf);

    impl TempFile {
        fn new(label: &str, bytes: &[u8]) -> Self {
            let path = std::env::temp_dir().join(format!(
                "watchbin-entropy-{label}-{}.tmp",
                std::process::id()
            ));
            std::fs::write(&path, bytes).expect("no se pudo escribir el archivo temporal");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn scan_bytes(bytes: &[u8], config: &EntropyConfig) -> EntropyReport {
        let cancelled = AtomicBool::new(false);
        scan_reader(bytes, config, Some(bytes.len() as u64), &cancelled, |_| {
            true
        })
        .expect("el escaneo sintético no debería fallar")
        .expect("el escaneo no fue cancelado")
    }

    fn varied_bytes(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 256) as u8).collect()
    }

    #[test]
    fn empty_file_has_zero_entropy_and_no_windows() {
        let report = scan_bytes(&[], &EntropyConfig::default());

        assert_eq!(report.overall_entropy, 0.0);
        assert_eq!(report.bytes_scanned, 0);
        assert!(report.windows.is_empty());
        assert_eq!(report.high_entropy_windows, 0);
        assert_eq!(report.summary.assessment, EntropyAssessment::Empty);
        assert!(!report.truncated);
    }

    #[test]
    fn single_repeated_byte_has_zero_entropy() {
        let report = scan_bytes(b"A", &EntropyConfig::default());

        assert_eq!(report.overall_entropy, 0.0);
        assert_eq!(report.windows.len(), 1);
        assert_eq!(report.windows[0].entropy, 0.0);
        assert_eq!(report.windows[0].length, 1);

        let repeated = scan_bytes(&[b'A'; 4096], &EntropyConfig::default());
        assert_eq!(repeated.overall_entropy, 0.0);
        assert!(repeated.windows.iter().all(|window| window.entropy == 0.0));
    }

    #[test]
    fn uniform_bytes_reach_maximum_entropy() {
        let data = varied_bytes(1024);
        let config = EntropyConfig {
            window_size: 256,
            ..EntropyConfig::default()
        };
        let report = scan_bytes(&data, &config);

        assert!(report.overall_entropy >= 7.5);
        assert_eq!(report.windows.len(), 4);
        assert!(
            report.windows.iter().all(|window| window.entropy >= 7.5),
            "ventanas: {:?}",
            report.windows
        );
        assert_eq!(report.high_entropy_windows, 4);
        assert_eq!(report.summary.assessment, EntropyAssessment::Dense);
    }

    #[test]
    fn respects_max_bytes_scanned() {
        let data = varied_bytes(64);
        let config = EntropyConfig {
            window_size: 16,
            max_bytes_scanned: 40,
            ..EntropyConfig::default()
        };
        let report = scan_bytes(&data, &config);

        assert_eq!(report.bytes_scanned, 40);
        assert!(report.truncated);
        assert_eq!(report.windows.len(), 3);
        assert!(!report.warnings.is_empty());
    }

    #[test]
    fn respects_max_windows() {
        let data = varied_bytes(64);
        let config = EntropyConfig {
            window_size: 16,
            max_windows: 2,
            ..EntropyConfig::default()
        };
        let report = scan_bytes(&data, &config);

        assert_eq!(report.windows.len(), 2);
        assert_eq!(report.bytes_scanned, 32);
        assert!(report.truncated);
    }

    #[test]
    fn cancellation_stops_cooperatively() {
        let config = EntropyConfig::default();
        let cancelled = AtomicBool::new(true);

        let result = scan_reader(b"datos".as_slice(), &config, Some(5), &cancelled, |_| true)
            .expect("la cancelación no es un error");

        assert!(result.is_none());
    }

    #[test]
    fn progress_events_are_throttled() {
        let data = vec![0u8; 2 * 1024 * 1024 + 4096];
        let cancelled = AtomicBool::new(false);
        let mut progress = Vec::new();

        let report = scan_reader(
            data.as_slice(),
            &EntropyConfig::default(),
            Some(data.len() as u64),
            &cancelled,
            |event| {
                progress.push(event);
                true
            },
        )
        .expect("no debería fallar")
        .expect("no fue cancelado");

        assert!(
            progress.len() <= 3,
            "demasiados eventos: {}",
            progress.len()
        );
        assert!(
            progress
                .windows(2)
                .all(|pair| pair[0].bytes_scanned < pair[1].bytes_scanned)
        );
        assert_eq!(report.bytes_scanned, data.len() as u64);
    }

    #[test]
    fn invalid_config_is_rejected() {
        let cancelled = AtomicBool::new(false);

        for config in [
            EntropyConfig {
                window_size: 0,
                ..EntropyConfig::default()
            },
            EntropyConfig {
                max_windows: 0,
                ..EntropyConfig::default()
            },
            EntropyConfig {
                high_entropy_threshold: f64::NAN,
                ..EntropyConfig::default()
            },
        ] {
            let result = scan_reader(b"data".as_slice(), &config, Some(4), &cancelled, |_| true);
            assert!(matches!(result, Err(EntropyError::InvalidConfig(_))));
        }
    }

    #[test]
    fn section_helper_reports_range_entropy() {
        let data = varied_bytes(256);
        let section = entropy_for_section(".ficticia", 0x1000, &data);

        assert_eq!(section.name, ".ficticia");
        assert_eq!(section.offset, 0x1000);
        assert_eq!(section.length, 256);
        assert!((section.entropy - 8.0).abs() < f64::EPSILON);

        let empty = entropy_for_section(".vacia", 0, &[]);
        assert_eq!(empty.entropy, 0.0);
    }

    #[test]
    fn job_exposes_generation_and_cancels_on_drop() {
        let file = TempFile::new("job", "contenido sintético".as_bytes());
        let job = EntropyJob::spawn(file.path(), EntropyConfig::default(), 7)
            .expect("el archivo temporal debería abrir");
        assert_eq!(job.generation(), 7);

        let flag = Arc::clone(&job.cancelled);
        drop(job);
        assert!(flag.load(Ordering::Acquire));
    }

    #[test]
    fn job_emits_final_result() {
        let data = varied_bytes(8192);
        let file = TempFile::new("result", &data);
        let mut job = EntropyJob::spawn(file.path(), EntropyConfig::default(), 1)
            .expect("el archivo temporal debería abrir");

        let mut finished = None;
        for _ in 0..200 {
            match job.poll() {
                Some(EntropyEvent::Finished(result)) => {
                    finished = Some(result);
                    break;
                }
                Some(EntropyEvent::Progress(_)) | None => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
        }

        let report = finished
            .expect("debería llegar el evento final")
            .expect("el cálculo debería terminar bien");
        assert_eq!(report.bytes_scanned, 8192);
        assert!(report.overall_entropy > 7.0);
    }

    #[test]
    fn missing_file_and_directory_are_rejected() {
        let missing = std::env::temp_dir().join(format!(
            "watchbin-entropy-missing-{}.tmp",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&missing);

        assert!(matches!(
            EntropyJob::spawn(&missing, EntropyConfig::default(), 0),
            Err(EntropyError::Io {
                kind: io::ErrorKind::NotFound,
                ..
            })
        ));
        assert!(matches!(
            EntropyJob::spawn(&std::env::temp_dir(), EntropyConfig::default(), 0),
            Err(EntropyError::InvalidInput(_))
        ));
    }
}
