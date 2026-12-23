//! Extracción de strings con metadatos de triaje, en streaming y con límites.
//!
//! Toda la entrada se trata como hostil: el archivo se lee en bloques
//! contiguos y cada scanner conserva su estado entre bloques (incluido el
//! byte pendiente de los pares UTF-16), así que un string que cruza un borde
//! no se pierde. Cada estructura tiene un tope y las clasificaciones son
//! heurísticas explicables, nunca certezas.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;
const MAX_CHUNK_SIZE: usize = 1024 * 1024;
const MAX_STRING_LEN_LIMIT: usize = 1024 * 1024;
const PROGRESS_INTERVAL_BYTES: u64 = 1024 * 1024;

/// Codificación con la que se reconoció un string.
///
/// Qué representa: la codificación con la que se reconoció un string.
///
/// Variantes: `Ascii`, `Utf8`, `Utf16Le`, `Utf16Be`. No llevan datos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StringEncoding {
    Ascii,
    Utf8,
    Utf16Le,
    Utf16Be,
}

/// Codificaciones habilitadas durante la extracción.
///
/// Qué representa: qué codificaciones se habilitan en la extracción.
///
/// Invariante de representación: los cuatro campos son independientes; todos en falso es un valor válido y produce un reporte vacío sin leer el archivo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodingSet {
    pub ascii: bool,
    pub utf8: bool,
    pub utf16_le: bool,
    pub utf16_be: bool,
}

impl Default for EncodingSet {
    fn default() -> Self {
        Self {
            ascii: true,
            utf8: true,
            utf16_le: true,
            utf16_be: true,
        }
    }
}

// DISCREPANCIA: src/static_analysis/strings.rs, StringsConfig.max_string_len documentado como “caracteres” y aplicado en bytes por ByteRun para ASCII y UTF-8. Para UTF-8 el texto conservado puede tener menos caracteres que el tope declarado.
/// Límites explícitos del escaneo para acotar CPU y memoria.
///
/// Qué representa: límites y codificaciones de una extracción.
///
/// Invariante de representación:
/// 1. Los valores por defecto son: mínimo 4, máximo 20000 strings, máximo 256 MiB escaneados, máximo 1024 caracteres por string y las cuatro codificaciones habilitadas.
/// 2. `validate` exige mínimo mayor que cero, máximo de strings mayor que cero, máximo de longitud mayor o igual que el mínimo, máximo de longitud no mayor que 1 MiB, máximo de bytes mayor que cero.
/// 3. `max_string_len` se documenta como caracteres, pero en los tramos de 8 bits se aplica en bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringsConfig {
    /// Mínimo de caracteres para aceptar un string.
    pub min_len: usize,
    /// Máximo de strings únicos conservados.
    pub max_strings: usize,
    /// Máximo de bytes leídos del archivo.
    pub max_bytes_scanned: u64,
    /// Máximo de caracteres conservados por string.
    pub max_string_len: usize,
    pub encodings: EncodingSet,
}

impl Default for StringsConfig {
    fn default() -> Self {
        Self {
            min_len: 4,
            max_strings: 20_000,
            max_bytes_scanned: 256 * 1024 * 1024,
            max_string_len: 1024,
            encodings: EncodingSet::default(),
        }
    }
}

impl StringsConfig {
    /// - Requiere: nada.
    /// - Asegura: devuelve `InvalidConfig` con un detalle si alguna de las relaciones anteriores falla.
    /// - Modifica: nada.
    /// - Puede pasar: error `InvalidConfig`.
    /// - No puede pasar: panic.
    /// - Invariante: no aplica.
    fn validate(&self) -> Result<(), StringsError> {
        if self.min_len == 0 {
            return Err(StringsError::InvalidConfig(String::from(
                "min_len debe ser mayor que cero",
            )));
        }
        if self.max_strings == 0 {
            return Err(StringsError::InvalidConfig(String::from(
                "max_strings debe ser mayor que cero",
            )));
        }
        if self.max_string_len < self.min_len {
            return Err(StringsError::InvalidConfig(String::from(
                "max_string_len no puede ser menor que min_len",
            )));
        }
        if self.max_string_len > MAX_STRING_LEN_LIMIT {
            return Err(StringsError::InvalidConfig(format!(
                "max_string_len no puede superar {MAX_STRING_LEN_LIMIT}"
            )));
        }
        if self.max_bytes_scanned == 0 {
            return Err(StringsError::InvalidConfig(String::from(
                "max_bytes_scanned debe ser mayor que cero",
            )));
        }
        Ok(())
    }
}

/// Categoría de triaje asignada a un string.
///
/// Qué representa: la categoría de una señal de triaje.
///
/// Variantes: `Url`, `Domain`, `Ipv4`, `Ipv6`, `WindowsPath`, `UnixPath`, `Command`, `SuspiciousApi`, `PdbPath`, `MutexOrPipe`, `RegistryKey`, `Service`, `EncodedData`. No llevan datos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriageCategory {
    Url,
    Domain,
    Ipv4,
    Ipv6,
    WindowsPath,
    UnixPath,
    Command,
    SuspiciousApi,
    PdbPath,
    MutexOrPipe,
    RegistryKey,
    Service,
    EncodedData,
}

/// Señal de triaje con una explicación breve de por qué se asignó.
///
/// Qué representa: una categoría de triaje con su explicación.
///
/// Invariante de representación:
/// 1. `reason` no es vacío en las señales producidas por el clasificador.
/// 2. Dentro de un mismo hallazgo no se repite la categoría.
/// 3. Es una heurística: no afirma la presencia real de un IOC ni de una familia.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriageSignal {
    pub category: TriageCategory,
    pub reason: &'static str,
}

/// Un string extraído con su ubicación y señales.
///
/// `offset` y `length` son los de la primera aparición; `occurrences` cuenta
/// las repeticiones exactas del mismo texto y codificación.
///
/// Qué representa: un string extraído con su ubicación y señales.
///
/// Invariante de representación:
/// 1. `text` no es vacío y tiene como máximo `max_string_len` caracteres conservados.
/// 2. `offset` y `length` son de la primera aparición; `occurrences` cuenta repeticiones exactas del mismo texto y codificación.
/// 3. `occurrences` es al menos 1.
/// 4. `length` es la cantidad de bytes consumidos en el archivo, que para UTF-16 puede duplicar la cantidad de caracteres.
/// 5. `truncated` indica que `text` se cortó por el tope.
/// 6. `signals` no repite categorías.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringFinding {
    pub text: String,
    pub offset: u64,
    pub length: usize,
    pub encoding: StringEncoding,
    pub occurrences: usize,
    pub truncated: bool,
    pub signals: Vec<TriageSignal>,
}

// DISCREPANCIA: src/static_analysis/strings.rs, scan_reader y StringsReport.truncated. El truncamiento individual por max_string_len deja un aviso en warnings, pero no activa la bandera truncated. AGENTS.md, sección 3, pide que el reporte guarde el flag de truncamiento junto con el total.
/// Resultado completo de una pasada de extracción.
///
/// Qué representa: el resultado completo de una extracción.
///
/// Invariante de representación:
/// 1. `findings.len()` nunca supera `max_strings`.
/// 2. `total_found` es mayor o igual que `findings.len()` y mayor o igual que la suma de apariciones conservadas, porque incluye coincidencias descartadas.
/// 3. `bytes_scanned` nunca supera `max_bytes_scanned` ni el tamaño real leído.
/// 4. `truncated` es verdadero si se alcanzó el tope de bytes, el de strings o el de ventanas equivalente; no refleja el truncamiento individual de un string por `max_string_len`.
/// 5. `warnings` puede mencionar truncamiento individual aunque `truncated` sea falso.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringsReport {
    pub findings: Vec<StringFinding>,
    pub bytes_scanned: u64,
    pub total_found: usize,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

/// Progreso acotado emitido durante el escaneo.
///
/// Qué representa: un avance acotado del job de strings.
///
/// Invariante de representación: `bytes_scanned` no decrece dentro de un mismo job y no supera el máximo configurado; `total_bytes` es el tamaño conocido al lanzar, si existe; `strings_found` es la cantidad de hallazgos únicos hasta ese momento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringsProgress {
    pub bytes_scanned: u64,
    pub total_bytes: Option<u64>,
    pub strings_found: usize,
}

/// Eventos que el hilo de extracción envía a la UI.
///
/// Qué representa: lo que envía el job de strings.
///
/// Transiciones permitidas: varios `Progress` y luego exactamente un `Finished`.
///
/// Transiciones prohibidas: `Progress` después de `Finished`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StringsEvent {
    Progress(StringsProgress),
    Finished(Result<StringsReport, StringsError>),
}

/// Error tipado de la extracción de strings.
///
/// Qué representa: error tipado de la extracción.
///
/// Variantes:
/// - `Io`: error de entrada/salida con su clase y mensaje.
/// - `InvalidConfig`: la configuración no cumple las relaciones exigidas.
/// - `InvalidInput`: la ruta no es un archivo regular.
/// - `WorkerStopped`: el canal se cerró sin resultado y sin cancelación.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StringsError {
    Io {
        kind: io::ErrorKind,
        message: String,
    },
    InvalidConfig(String),
    InvalidInput(String),
    WorkerStopped,
}

impl StringsError {
    /// - Requiere: nada.
    /// - Asegura: conserva clase y mensaje del error.
    /// - Modifica: nada.
    /// - Puede pasar: nada más.
    /// - No puede pasar: panic.
    /// - Invariante: no aplica.
    fn io(error: io::Error) -> Self {
        Self::Io {
            kind: error.kind(),
            message: error.to_string(),
        }
    }
}

impl fmt::Display for StringsError {
    /// Consulta sin efecto: describe la variante.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StringsError::Io { kind, message } => {
                write!(f, "error de E/S ({kind:?}): {message}")
            }
            StringsError::InvalidConfig(detail) => write!(f, "configuración inválida: {detail}"),
            StringsError::InvalidInput(detail) => write!(f, "entrada inválida: {detail}"),
            StringsError::WorkerStopped => {
                write!(f, "el hilo de extracción terminó sin resultado")
            }
        }
    }
}

impl std::error::Error for StringsError {}

/// Trabajo de extracción de strings en un hilo aparte.
///
/// Qué representa: la extracción en background y su canal de eventos.
///
/// Invariante de representación:
/// 1. El receptor vive en el job; el emisor se mueve al worker.
/// 2. `generation` es fija desde el lanzamiento.
/// 3. La bandera de cancelación es compartida.
/// 4. `finished` se activa al consumir `Finished` o al detectar desconexión.
pub struct StringsJob {
    cancelled: Arc<AtomicBool>,
    generation: u64,
    receiver: Receiver<StringsEvent>,
    finished: bool,
}

impl StringsJob {
    /// Valida el archivo y lanza la extracción en un hilo aparte.
    /// - Requiere: ruta existente, regular y legible; configuración válida.
    /// - Asegura: valida configuración y archivo, y lanza el hilo.
    /// - Modifica: crea hilo y canal.
    /// - Puede pasar: error de configuración, de I/O o de entrada.
    /// - No puede pasar: panic; escribir en la muestra.
    /// - Invariante: lo establece.
    pub fn spawn(
        path: &Path,
        config: StringsConfig,
        generation: u64,
    ) -> Result<Self, StringsError> {
        config.validate()?;
        let file = File::open(path).map_err(StringsError::io)?;
        let metadata = file.metadata().map_err(StringsError::io)?;
        if !metadata.is_file() {
            return Err(StringsError::InvalidInput(String::from(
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
                DEFAULT_CHUNK_SIZE,
                Some(total_bytes),
                &worker_cancelled,
                |progress| sender.send(StringsEvent::Progress(progress)).is_ok(),
            );
            let event = match result {
                Ok(Some(report)) => StringsEvent::Finished(Ok(report)),
                // Cancelado o receptor cerrado: no hay a quién avisar.
                Ok(None) => return,
                Err(error) => StringsEvent::Finished(Err(error)),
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
    /// Mismo contrato que en HeadersJob: la generación se consulta, la cancelación es cooperativa, poll no bloquea y devuelve None tras Finished, y Drop cancela sin esperar al hilo. poll puede devolver Finished con WorkerStopped si el canal se cerró sin resultado y no hubo cancelación.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Señala al hilo de extracción que se detenga cooperativamente.
    /// Mismo contrato que en HeadersJob: la generación se consulta, la cancelación es cooperativa, poll no bloquea y devuelve None tras Finished, y Drop cancela sin esperar al hilo. poll puede devolver Finished con WorkerStopped si el canal se cerró sin resultado y no hubo cancelación.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Consulta el próximo evento sin bloquear.
    /// Mismo contrato que en HeadersJob: la generación se consulta, la cancelación es cooperativa, poll no bloquea y devuelve None tras Finished, y Drop cancela sin esperar al hilo. poll puede devolver Finished con WorkerStopped si el canal se cerró sin resultado y no hubo cancelación.
    pub fn poll(&mut self) -> Option<StringsEvent> {
        if self.finished {
            return None;
        }
        match self.receiver.try_recv() {
            Ok(event) => {
                if matches!(event, StringsEvent::Finished(_)) {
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
                    Some(StringsEvent::Finished(Err(StringsError::WorkerStopped)))
                }
            }
        }
    }
}

impl Drop for StringsJob {
    /// Mismo contrato que en HeadersJob: la generación se consulta, la cancelación es cooperativa, poll no bloquea y devuelve None tras Finished, y Drop cancela sin esperar al hilo. poll puede devolver Finished con WorkerStopped si el canal se cerró sin resultado y no hubo cancelación.
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Qué representa: el acumulador de hallazgos con deduplicación y tope durante un escaneo.
///
/// Invariante de representación:
/// 1. `findings.len()` nunca supera el tope de la configuración.
/// 2. Cada texto y codificación aparece una sola vez en `findings`; `index` mapea esa clave a su posición.
/// 3. `total_found` cuenta todos los intentos, incluidos los descartados por tope.
/// 4. `truncated` es verdadero si se descartó al menos una coincidencia nueva por tope.
struct FindingSink<'config> {
    config: &'config StringsConfig,
    findings: Vec<StringFinding>,
    index: HashMap<(StringEncoding, String), usize>,
    total_found: usize,
    truncated: bool,
}

impl<'config> FindingSink<'config> {
    fn new(config: &'config StringsConfig) -> Self {
        Self {
            config,
            findings: Vec::new(),
            index: HashMap::new(),
            total_found: 0,
            truncated: false,
        }
    }

    /// - Requiere: un texto no vacío.
    /// - Asegura: incrementa el total; si la clave ya existe, incrementa sus apariciones; si no, y hay lugar, clasifica y guarda el hallazgo; si no hay lugar, marca truncamiento.
    /// - Modifica: el acumulador.
    /// - Puede pasar: descartar el hallazgo por tope.
    /// - No puede pasar: superar el tope; panic.
    /// - Invariante: lo conserva.
    fn push(
        &mut self,
        encoding: StringEncoding,
        text: String,
        offset: u64,
        length: usize,
        truncated: bool,
    ) {
        self.total_found = self.total_found.saturating_add(1);
        match self.index.entry((encoding, text)) {
            Entry::Occupied(entry) => {
                let index = *entry.get();
                if let Some(finding) = self.findings.get_mut(index) {
                    finding.occurrences = finding.occurrences.saturating_add(1);
                }
            }
            Entry::Vacant(entry) => {
                if self.findings.len() >= self.config.max_strings {
                    self.truncated = true;
                    return;
                }

                // El mapa se queda con la clave y el hallazgo con una única copia.
                let text = entry.key().1.clone();
                let signals = classify(&text);
                entry.insert(self.findings.len());
                self.findings.push(StringFinding {
                    text,
                    offset,
                    length,
                    encoding,
                    occurrences: 1,
                    truncated,
                    signals,
                });
            }
        }
    }

    /// Consulta sin efecto: verdadero si se alcanzó el tope.
    fn is_full(&self) -> bool {
        self.findings.len() >= self.config.max_strings
    }
}

/// Acumula un tramo de bytes consecutivos (ASCII o candidato a UTF-8).
///
/// Qué representa: un tramo en curso de bytes consecutivos aceptados para ASCII o UTF-8.
///
/// Invariante de representación:
/// 1. `bytes.len()` nunca supera el máximo de la configuración.
/// 2. `start` es el offset del primer byte del tramo en curso.
/// 3. `truncated` es verdadero si se descartaron bytes por el tope.
#[derive(Default)]
struct ByteRun {
    bytes: Vec<u8>,
    start: u64,
    truncated: bool,
}

impl ByteRun {
    /// - Requiere: `base` es el offset absoluto del primer byte de `data`.
    /// - Asegura: extiende el tramo con cada byte aceptado y lo cierra al primer byte no aceptado; respeta el tope.
    /// - Modifica: el tramo y el acumulador.
    /// - Puede pasar: truncar el texto si supera el máximo.
    /// - No puede pasar: panic; guardar más bytes que el tope.
    /// - Invariante: lo conserva.
    fn feed(
        &mut self,
        data: &[u8],
        base: u64,
        encoding: StringEncoding,
        accept: fn(u8) -> bool,
        config: &StringsConfig,
        sink: &mut FindingSink<'_>,
    ) {
        for (index, &byte) in data.iter().enumerate() {
            let offset = base.saturating_add(index as u64);
            if accept(byte) {
                if self.bytes.is_empty() {
                    self.start = offset;
                }
                if self.bytes.len() < config.max_string_len {
                    self.bytes.push(byte);
                } else {
                    self.truncated = true;
                }
            } else {
                self.flush(encoding, config, sink);
            }
        }
    }

    /// - Requiere: nada.
    /// - Asegura: cierra el tramo. Para ASCII emite si alcanza el mínimo; para UTF-8 emite solo si es UTF-8 válido, no es puramente ASCII y alcanza el mínimo.
    /// - Modifica: vacía el tramo.
    /// - Puede pasar: descartar texto inválido o demasiado corto.
    /// - No puede pasar: panic por bytes inválidos.
    /// - Invariante: lo establece al vaciar.
    fn flush(
        &mut self,
        encoding: StringEncoding,
        config: &StringsConfig,
        sink: &mut FindingSink<'_>,
    ) {
        if self.bytes.is_empty() {
            return;
        }

        let bytes = std::mem::take(&mut self.bytes);
        let truncated = std::mem::take(&mut self.truncated);
        let length = bytes.len();

        match encoding {
            StringEncoding::Ascii => {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                if text.chars().count() >= config.min_len {
                    sink.push(encoding, text, self.start, length, truncated);
                }
            }
            StringEncoding::Utf8 => {
                if let Some(text) = valid_utf8_prefix(&bytes) {
                    // Solo UTF-8 multibyte: los tramos puramente ASCII ya los cubre ASCII.
                    if !text.is_ascii() && text.chars().count() >= config.min_len {
                        sink.push(encoding, text.to_owned(), self.start, length, truncated);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Consultas sin efecto: predicados y decodificaciones de bytes. `valid_utf8_prefix` devuelve el prefijo válido de un tramo; nunca falla con bytes inválidos.
fn ascii_printable(byte: u8) -> bool {
    byte.is_ascii_graphic() || byte == b' '
}

/// Consultas sin efecto: predicados y decodificaciones de bytes. `valid_utf8_prefix` devuelve el prefijo válido de un tramo; nunca falla con bytes inválidos.
fn utf8_candidate(byte: u8) -> bool {
    byte >= 0x20 && byte != 0x7F
}

/// Consultas sin efecto: predicados y decodificaciones de bytes. `valid_utf8_prefix` devuelve el prefijo válido de un tramo; nunca falla con bytes inválidos.
fn valid_utf8_prefix(bytes: &[u8]) -> Option<&str> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Some(text),
        Err(error) => std::str::from_utf8(bytes.get(..error.valid_up_to())?).ok(),
    }
}

/// Acumula pares de bytes decodificados como UTF-16.
///
/// Qué representa: un tramo en curso decodificado como UTF-16 en un orden de bytes.
///
/// Invariante de representación:
/// 1. `text` tiene como máximo `max_string_len` caracteres conservados.
/// 2. `total_units` cuenta todas las unidades del tramo; `ascii_units`, las menores que 128.
/// 3. `byte_len` es par y cuenta bytes consumidos.
/// 4. `dangling` guarda a lo sumo un byte pendiente de par.
/// 5. `start` es el offset del primer par del tramo.
#[derive(Default)]
struct Utf16Run {
    text: String,
    start: u64,
    byte_len: usize,
    kept_units: usize,
    total_units: usize,
    ascii_units: usize,
    truncated: bool,
    dangling: Option<u8>,
}

impl Utf16Run {
    /// - Requiere: `base` es el offset absoluto del primer byte de `data` y es contiguo con el bloque anterior.
    /// - Asegura: procesa pares completos, conserva un byte pendiente y cierra el tramo ante una unidad no imprimible.
    /// - Modifica: el tramo y el acumulador.
    /// - Puede pasar: truncar el texto por el tope.
    /// - No puede pasar: panic por un byte suelto; inventar texto con un par incompleto.
    /// - Invariante: lo conserva.
    fn feed(
        &mut self,
        data: &[u8],
        base: u64,
        little_endian: bool,
        encoding: StringEncoding,
        config: &StringsConfig,
        sink: &mut FindingSink<'_>,
    ) {
        let mut index = 0usize;

        if let Some(first) = self.dangling.take() {
            let Some(&second) = data.first() else {
                self.dangling = Some(first);
                return;
            };
            let offset = base.saturating_sub(1);
            let unit = utf16_unit(first, second, little_endian);
            self.push_unit(unit, offset, encoding, config, sink);
            index = 1;
        }

        while let Some(pair) = data.get(index..index.saturating_add(2)) {
            let offset = base.saturating_add(index as u64);
            let unit = match pair {
                [first, second] => utf16_unit(*first, *second, little_endian),
                _ => break,
            };
            self.push_unit(unit, offset, encoding, config, sink);
            index = index.saturating_add(2);
        }

        if let Some(&last) = data.get(index) {
            self.dangling = Some(last);
        }
    }

    /// - Requiere: nada.
    /// - Asegura: agrega el carácter si es imprimible y no es BOM; actualiza contadores; cierra el tramo si no es imprimible.
    /// - Modifica: el tramo.
    /// - Puede pasar: truncar si se alcanzó el máximo.
    /// - No puede pasar: panic.
    /// - Invariante: no aplica.
    fn push_unit(
        &mut self,
        unit: u16,
        offset: u64,
        encoding: StringEncoding,
        config: &StringsConfig,
        sink: &mut FindingSink<'_>,
    ) {
        let character =
            char::from_u32(u32::from(unit)).filter(|ch| !ch.is_control() && *ch != '\u{feff}');

        let Some(character) = character else {
            self.flush(encoding, config, sink);
            return;
        };

        if self.text.is_empty() {
            self.start = offset;
        }
        self.total_units = self.total_units.saturating_add(1);
        if unit < 0x80 {
            self.ascii_units = self.ascii_units.saturating_add(1);
        }
        self.byte_len = self.byte_len.saturating_add(2);
        if self.kept_units < config.max_string_len {
            self.text.push(character);
            self.kept_units = self.kept_units.saturating_add(1);
        } else {
            self.truncated = true;
        }
    }

    /// - Requiere: nada.
    /// - Asegura: emite solo si el tramo tiene al menos el mínimo de unidades y la mayoría son ASCII; si no, lo descarta.
    /// - Modifica: vacía el tramo y reinicia contadores.
    /// - Puede pasar: descartar texto UTF-16 mayormente no ASCII.
    /// - No puede pasar: panic.
    /// - Invariante: lo establece.
    fn flush(
        &mut self,
        encoding: StringEncoding,
        config: &StringsConfig,
        sink: &mut FindingSink<'_>,
    ) {
        if self.text.is_empty() {
            return;
        }

        // Sin mayoría de unidades ASCII, lo más probable es que sean pares de
        // bytes de texto de 8 bits interpretados como CJK, no un UTF-16 real.
        let majority_ascii =
            self.total_units > 0 && self.ascii_units.saturating_mul(2) >= self.total_units;
        if self.total_units >= config.min_len && majority_ascii {
            sink.push(
                encoding,
                std::mem::take(&mut self.text),
                self.start,
                self.byte_len,
                self.truncated,
            );
        } else {
            self.text.clear();
        }

        self.kept_units = 0;
        self.total_units = 0;
        self.ascii_units = 0;
        self.byte_len = 0;
        self.truncated = false;
    }
}

/// Consultas sin efecto: predicados y decodificaciones de bytes. `valid_utf8_prefix` devuelve el prefijo válido de un tramo; nunca falla con bytes inválidos.
fn utf16_unit(first: u8, second: u8, little_endian: bool) -> u16 {
    if little_endian {
        u16::from_le_bytes([first, second])
    } else {
        u16::from_be_bytes([first, second])
    }
}

/// Qué representa: el conjunto de los cuatro scanners que conservan estado entre bloques.
///
/// Invariante de representación: cada scanner mantiene su propio tramo; los bloques se pasan siempre contiguos y en orden.
struct Scanners {
    ascii: ByteRun,
    utf8: ByteRun,
    utf16_le: Utf16Run,
    utf16_be: Utf16Run,
}

impl Scanners {
    fn new() -> Self {
        Self {
            ascii: ByteRun::default(),
            utf8: ByteRun::default(),
            utf16_le: Utf16Run::default(),
            utf16_be: Utf16Run::default(),
        }
    }

    /// - Requiere: `base` contiguo con lo anterior.
    /// - Asegura: alimenta solo los scanners habilitados.
    /// - Modifica: los scanners y el acumulador.
    /// - Puede pasar: nada más.
    /// - No puede pasar: panic.
    /// - Invariante: lo conserva.
    fn feed(&mut self, data: &[u8], base: u64, config: &StringsConfig, sink: &mut FindingSink<'_>) {
        if config.encodings.ascii {
            self.ascii.feed(
                data,
                base,
                StringEncoding::Ascii,
                ascii_printable,
                config,
                sink,
            );
        }
        if config.encodings.utf8 {
            self.utf8.feed(
                data,
                base,
                StringEncoding::Utf8,
                utf8_candidate,
                config,
                sink,
            );
        }
        if config.encodings.utf16_le {
            self.utf16_le
                .feed(data, base, true, StringEncoding::Utf16Le, config, sink);
        }
        if config.encodings.utf16_be {
            self.utf16_be
                .feed(data, base, false, StringEncoding::Utf16Be, config, sink);
        }
    }

    /// - Requiere: nada.
    /// - Asegura: cierra los cuatro tramos al final del archivo.
    /// - Modifica: los scanners y el acumulador.
    /// - Puede pasar: descartar un byte UTF-16 pendiente.
    /// - No puede pasar: panic.
    /// - Invariante: lo establece.
    fn finish(&mut self, config: &StringsConfig, sink: &mut FindingSink<'_>) {
        self.ascii.flush(StringEncoding::Ascii, config, sink);
        self.utf8.flush(StringEncoding::Utf8, config, sink);
        self.utf16_le.flush(StringEncoding::Utf16Le, config, sink);
        self.utf16_be.flush(StringEncoding::Utf16Be, config, sink);
    }
}

/// - Requiere: configuración válida; `chunk_size` positivo (se acota entre 2 y 1 MiB); `expected_len` es el tamaño del archivo si se conoce.
/// - Asegura: lee en bloques, alimenta los scanners, respeta `max_bytes_scanned` y `max_strings`, emite progreso cada 1 MiB aproximadamente, y devuelve un reporte con totales y flags.
/// - Modifica: consume el lector y llama al callback.
/// - Puede pasar: devolver `Ok(None)` si se cancela o el callback devuelve falso; devolver error de I/O del lector; marcar truncamiento por límites.
/// - No puede pasar: panic; cargar el archivo entero en memoria; superar los topes de hallazgos.
/// - Invariante: lo establece en el reporte.
fn scan_reader<R: Read>(
    mut reader: R,
    config: &StringsConfig,
    chunk_size: usize,
    expected_len: Option<u64>,
    cancelled: &AtomicBool,
    mut on_progress: impl FnMut(StringsProgress) -> bool,
) -> Result<Option<StringsReport>, StringsError> {
    config.validate()?;

    if !config.encodings.ascii
        && !config.encodings.utf8
        && !config.encodings.utf16_le
        && !config.encodings.utf16_be
    {
        return Ok(Some(StringsReport {
            findings: Vec::new(),
            bytes_scanned: 0,
            total_found: 0,
            truncated: false,
            warnings: Vec::new(),
        }));
    }

    let buffer_len = chunk_size.clamp(2, MAX_CHUNK_SIZE);
    let mut buffer = vec![0u8; buffer_len];
    let mut scanners = Scanners::new();
    let mut sink = FindingSink::new(config);
    let mut bytes_scanned = 0u64;
    let mut next_progress = PROGRESS_INTERVAL_BYTES;
    let mut truncated_by_limit = false;

    loop {
        if cancelled.load(Ordering::Acquire) {
            return Ok(None);
        }

        let remaining_limit = config.max_bytes_scanned.saturating_sub(bytes_scanned);
        if remaining_limit == 0 {
            truncated_by_limit = match expected_len {
                Some(len) => bytes_scanned < len,
                None => true,
            };
            break;
        }

        let to_read = buffer_len.min(usize::try_from(remaining_limit).unwrap_or(buffer_len));
        let read = reader
            .read(&mut buffer[..to_read])
            .map_err(StringsError::io)?;
        if read == 0 {
            break;
        }

        let Some(chunk) = buffer.get(..read) else {
            break;
        };
        scanners.feed(chunk, bytes_scanned, config, &mut sink);
        bytes_scanned = bytes_scanned.saturating_add(read as u64);

        if bytes_scanned >= next_progress {
            let progress = StringsProgress {
                bytes_scanned,
                total_bytes: expected_len,
                strings_found: sink.findings.len(),
            };
            if !on_progress(progress) {
                return Ok(None);
            }
            next_progress = bytes_scanned.saturating_add(PROGRESS_INTERVAL_BYTES);
        }

        if sink.is_full() {
            // Solo es truncamiento si quedaban bytes por leer; si el archivo
            // terminó justo en el tope, el cierre de los scanners decide.
            if expected_len.is_none_or(|len| bytes_scanned < len) {
                sink.truncated = true;
            }
            break;
        }
    }

    if cancelled.load(Ordering::Acquire) {
        return Ok(None);
    }

    scanners.finish(config, &mut sink);

    let mut warnings = Vec::new();
    if truncated_by_limit {
        warnings.push(String::from(
            "Se alcanzó max_bytes_scanned; no se escaneó el archivo completo.",
        ));
    }
    if sink.truncated {
        warnings.push(String::from(
            "Se alcanzó max_strings; hay coincidencias omitidas.",
        ));
    }
    if sink.findings.iter().any(|finding| finding.truncated) {
        warnings.push(String::from(
            "Algunos strings se truncaron a max_string_len.",
        ));
    }

    Ok(Some(StringsReport {
        findings: sink.findings,
        bytes_scanned,
        total_found: sink.total_found,
        truncated: truncated_by_limit || sink.truncated,
        warnings,
    }))
}

/// Consulta sin efecto: agrega la señal solo si esa categoría no está.
fn push_signal(signals: &mut Vec<TriageSignal>, category: TriageCategory, reason: &'static str) {
    if !signals.iter().any(|signal| signal.category == category) {
        signals.push(TriageSignal { category, reason });
    }
}

/// - Requiere: nada.
/// - Asegura: devuelve señales sin categorías repetidas para URL, dominio, IP, rutas, comando, API, PDB, mutex o pipe, registro, servicio y datos codificados; usa heurísticas explicables.
/// - Modifica: nada.
/// - Puede pasar: clasificar un texto ambiguo como dominio o comando; no clasificar algo real por ser conservador.
/// - No puede pasar: panic; devolver una señal sin razón.
/// - Invariante: no aplica.
fn classify(text: &str) -> Vec<TriageSignal> {
    let mut signals = Vec::new();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return signals;
    }
    let lower = trimmed.to_ascii_lowercase();

    let is_url = is_url(&lower);
    if is_url {
        push_signal(
            &mut signals,
            TriageCategory::Url,
            "Esquema de URL o descarga remota",
        );
    }

    if !is_url && looks_like_domain(trimmed) {
        push_signal(
            &mut signals,
            TriageCategory::Domain,
            "Parece un nombre de dominio (heurístico)",
        );
    }

    match trimmed.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => push_signal(&mut signals, TriageCategory::Ipv4, "Dirección IPv4"),
        Ok(IpAddr::V6(_)) => push_signal(&mut signals, TriageCategory::Ipv6, "Dirección IPv6"),
        Err(_) => {}
    }

    if is_windows_path(trimmed) {
        push_signal(
            &mut signals,
            TriageCategory::WindowsPath,
            "Ruta de estilo Windows",
        );
    }
    if is_unix_path(trimmed) {
        push_signal(
            &mut signals,
            TriageCategory::UnixPath,
            "Ruta de estilo Unix",
        );
    }
    if lower.contains(".pdb") {
        push_signal(
            &mut signals,
            TriageCategory::PdbPath,
            "Ruta de símbolos PDB (filtra de compilación)",
        );
    }
    if is_registry_key(&lower) {
        push_signal(
            &mut signals,
            TriageCategory::RegistryKey,
            "Clave de registro de Windows",
        );
    }
    if is_mutex_or_pipe(&lower) {
        push_signal(
            &mut signals,
            TriageCategory::MutexOrPipe,
            "Nombre de mutex, pipe o sincronización",
        );
    }
    if is_service_reference(&lower) {
        push_signal(
            &mut signals,
            TriageCategory::Service,
            "Referencia a servicios del sistema",
        );
    }
    if let Some(reason) = command_reason(&lower) {
        push_signal(&mut signals, TriageCategory::Command, reason);
    }
    if is_suspicious_api(trimmed) {
        push_signal(
            &mut signals,
            TriageCategory::SuspiciousApi,
            "Coincide con una API de bajo nivel frecuente en malware",
        );
    }
    if let Some(reason) = encoded_reason(trimmed, &lower) {
        push_signal(&mut signals, TriageCategory::EncodedData, reason);
    }

    signals
}

/// Consultas sin efecto: aplican heurísticas de texto sobre datos de la muestra. Nunca ejecutan ni abren nada. Pueden dar falsos positivos y falsos negativos, por diseño.
fn is_url(lower: &str) -> bool {
    [
        "http://", "https://", "ftp://", "ftps://", "ws://", "wss://", "file://", "tcp://",
        "udp://",
    ]
    .iter()
    .any(|scheme| lower.starts_with(scheme))
}

/// Consultas sin efecto: aplican heurísticas de texto sobre datos de la muestra. Nunca ejecutan ni abren nada. Pueden dar falsos positivos y falsos negativos, por diseño.
fn looks_like_domain(text: &str) -> bool {
    if text.len() > 253
        || text.contains(char::is_whitespace)
        || text.contains(['/', '\\', ':', '@', '=', '?', '&'])
    {
        return false;
    }

    let mut labels = text.split('.');
    let Some(tld) = labels.next_back() else {
        return false;
    };
    if !(2..=24).contains(&tld.len()) || !tld.chars().all(|ch| ch.is_ascii_alphabetic()) {
        return false;
    }

    labels.all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
    }) && text.contains('.')
}

/// Consultas sin efecto: aplican heurísticas de texto sobre datos de la muestra. Nunca ejecutan ni abren nada. Pueden dar falsos positivos y falsos negativos, por diseño.
fn is_windows_path(text: &str) -> bool {
    let bytes = text.as_bytes();
    if text.starts_with("\\\\") {
        return true;
    }
    if let (Some(&drive), Some(&colon), Some(&separator)) =
        (bytes.first(), bytes.get(1), bytes.get(2))
        && drive.is_ascii_alphabetic()
        && colon == b':'
        && (separator == b'\\' || separator == b'/')
    {
        return true;
    }
    (text.starts_with('%') && text.contains("%\\"))
        || text.contains("\\Windows\\")
        || text.contains("\\System32\\")
}

/// Consultas sin efecto: aplican heurísticas de texto sobre datos de la muestra. Nunca ejecutan ni abren nada. Pueden dar falsos positivos y falsos negativos, por diseño.
fn is_unix_path(text: &str) -> bool {
    if text.contains("://") || text.starts_with("//") {
        return false;
    }
    let rest = text.strip_prefix('/').or_else(|| text.strip_prefix("~/"));
    let Some(rest) = rest else {
        return false;
    };
    !rest.is_empty() && !rest.starts_with(char::is_whitespace) && text.matches('/').count() >= 2
}

/// Consultas sin efecto: aplican heurísticas de texto sobre datos de la muestra. Nunca ejecutan ni abren nada. Pueden dar falsos positivos y falsos negativos, por diseño.
fn is_registry_key(lower: &str) -> bool {
    lower.starts_with("hkey_")
        || lower.starts_with("hklm\\")
        || lower.starts_with("hkcu\\")
        || lower.starts_with("hkcr\\")
        || lower.starts_with("hku\\")
        || lower.contains("\\currentversion\\run")
}

/// Consultas sin efecto: aplican heurísticas de texto sobre datos de la muestra. Nunca ejecutan ni abren nada. Pueden dar falsos positivos y falsos negativos, por diseño.
fn is_mutex_or_pipe(lower: &str) -> bool {
    lower.contains("\\pipe\\")
        || lower.starts_with("global\\")
        || lower.starts_with("local\\")
        || lower.contains("mutex")
}

/// Consultas sin efecto: aplican heurísticas de texto sobre datos de la muestra. Nunca ejecutan ni abren nada. Pueden dar falsos positivos y falsos negativos, por diseño.
fn is_service_reference(lower: &str) -> bool {
    lower.starts_with("sc create")
        || lower.starts_with("sc.exe create")
        || lower.contains("systemctl ")
        || lower.ends_with(".service")
        || lower.contains("\\currentversion\\runservices")
}

const COMMAND_NAMES: &[&str] = &[
    "powershell",
    "pwsh",
    "cmd",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "curl",
    "wget",
    "schtasks",
    "net",
    "net1",
    "reg",
    "sc",
    "wmic",
    "psexec",
    "whoami",
    "nltest",
    "ipconfig",
    "tasklist",
    "taskkill",
    "attrib",
    "icacls",
    "takeown",
    "vssadmin",
    "bcdedit",
    "wevtutil",
    "wbadmin",
    "diskshadow",
    "cipher",
    "msiexec",
    "installutil",
    "regasm",
    "cmstp",
    "odbcconf",
    "bash",
    "sh",
    "python",
    "python3",
    "perl",
    "ruby",
    "nc",
    "ncat",
    "socat",
    "ssh",
    "scp",
    "ftp",
    "tftp",
    "chmod",
    "chown",
    "rm",
    "cat",
    "echo",
    "find",
    "grep",
    "sed",
    "awk",
    "tar",
    "gzip",
    "base64",
    "base32",
    "xxd",
    "openssl",
];

/// Consultas sin efecto: aplican heurísticas de texto sobre datos de la muestra. Nunca ejecutan ni abren nada. Pueden dar falsos positivos y falsos negativos, por diseño.
fn command_reason(lower: &str) -> Option<&'static str> {
    let mut tokens = lower.split_whitespace();
    let first = tokens.next()?;
    // Una sola palabra no es una línea de comandos.
    tokens.next()?;

    let name = first.rsplit(['/', '\\']).next().unwrap_or(first);
    let name = name.strip_suffix(".exe").unwrap_or(name);
    if COMMAND_NAMES.contains(&name) {
        return Some("Invoca una utilidad de línea de comandos frecuente en ataques");
    }

    if [
        "-enc",
        "-encodedcommand",
        "frombase64string",
        "invoke-expression",
        "downloadstring",
        "iex ",
    ]
    .iter()
    .any(|pattern| lower.contains(pattern))
    {
        return Some("Contiene ejecución ofuscada o descarga de payload");
    }

    None
}

const SUSPICIOUS_APIS: &[&str] = &[
    "virtualalloc",
    "virtualallocex",
    "virtualprotect",
    "virtualprotectex",
    "writeprocessmemory",
    "readprocessmemory",
    "createremotethread",
    "createremotethreadex",
    "ntcreatethreadex",
    "openprocess",
    "loadlibrarya",
    "loadlibraryw",
    "getprocaddress",
    "winexec",
    "shellexecutea",
    "shellexecutew",
    "createprocessa",
    "createprocessw",
    "regsetvaluea",
    "regsetvaluew",
    "cryptencrypt",
    "internetopena",
    "internetopenw",
    "urldownloadtofilea",
    "urldownloadtofilew",
    "wsastartup",
    "socket",
    "connect",
    "send",
    "recv",
    "bind",
    "listen",
    "accept",
    "fork",
    "ptrace",
    "mmap",
    "mprotect",
    "dlopen",
    "dlsym",
    "system",
    "popen",
    "execve",
    "isdebuggerpresent",
    "checkremotedebuggerpresent",
    "ntqueryinformationprocess",
    "zwunmapviewofsection",
    "setwindowshookexa",
    "setwindowshookexw",
    "keybd_event",
    "getasynckeystate",
    "adjusttokenprivileges",
    "createservicea",
    "createservicew",
    "openscmanagera",
    "openscmanagerw",
    "startservicea",
    "startservicew",
];

/// Consultas sin efecto: aplican heurísticas de texto sobre datos de la muestra. Nunca ejecutan ni abren nada. Pueden dar falsos positivos y falsos negativos, por diseño.
fn is_suspicious_api(text: &str) -> bool {
    let name = normalize_symbol(text);
    SUSPICIOUS_APIS.contains(&name.as_str())
}

/// Consultas sin efecto: aplican heurísticas de texto sobre datos de la muestra. Nunca ejecutan ni abren nada. Pueden dar falsos positivos y falsos negativos, por diseño.
fn normalize_symbol(text: &str) -> String {
    let trimmed = text.trim();
    let trimmed = trimmed.trim_start_matches('_');
    let trimmed = trimmed.strip_prefix("imp_").unwrap_or(trimmed);
    let trimmed = trimmed.split('@').next().unwrap_or(trimmed);
    trimmed.to_ascii_lowercase()
}

/// Consultas sin efecto: aplican heurísticas de texto sobre datos de la muestra. Nunca ejecutan ni abren nada. Pueden dar falsos positivos y falsos negativos, por diseño.
fn encoded_reason(text: &str, lower: &str) -> Option<&'static str> {
    if lower.starts_with("eyj") && text.matches('.').count() == 2 {
        return Some("Parece un JWT");
    }
    if is_hex_token(text) {
        return Some("Cadena hexadecimal larga (posible hash o token)");
    }
    if is_base64_like(text) {
        return Some("Parece base64 (contenido ofuscado)");
    }
    None
}

/// Consultas sin efecto: aplican heurísticas de texto sobre datos de la muestra. Nunca ejecutan ni abren nada. Pueden dar falsos positivos y falsos negativos, por diseño.
fn is_hex_token(text: &str) -> bool {
    text.len() >= 32
        && text.len().is_multiple_of(2)
        && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Consultas sin efecto: aplican heurísticas de texto sobre datos de la muestra. Nunca ejecutan ni abren nada. Pueden dar falsos positivos y falsos negativos, por diseño.
fn is_base64_like(text: &str) -> bool {
    if text.len() < 20
        || !text.len().is_multiple_of(4)
        || text.starts_with('/')
        || text.contains(['\\', ':', ' '])
    {
        return false;
    }

    let body = text.trim_end_matches('=');
    if body.len() < 16 {
        return false;
    }

    let has_upper = body.bytes().any(|byte| byte.is_ascii_uppercase());
    let has_lower = body.bytes().any(|byte| byte.is_ascii_lowercase());
    let has_digit = body.bytes().any(|byte| byte.is_ascii_digit());
    let classes = [has_upper, has_lower, has_digit]
        .iter()
        .filter(|present| **present)
        .count();

    classes >= 2
        && body
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn scan_bytes(bytes: &[u8], config: &StringsConfig, chunk_size: usize) -> StringsReport {
        let cancelled = AtomicBool::new(false);
        scan_reader(
            bytes,
            config,
            chunk_size,
            Some(bytes.len() as u64),
            &cancelled,
            |_| true,
        )
        .expect("el escaneo sintético no debería fallar")
        .expect("el escaneo no fue cancelado")
    }

    fn finding<'report>(
        report: &'report StringsReport,
        text: &str,
    ) -> Option<&'report StringFinding> {
        report.findings.iter().find(|entry| entry.text == text)
    }

    fn utf16_bytes(text: &str, little_endian: bool) -> Vec<u8> {
        text.encode_utf16()
            .flat_map(|unit| {
                if little_endian {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                }
            })
            .collect()
    }

    /// Borra el archivo temporal al salir de scope, incluso si falla un assert.
    struct TempFile(PathBuf);

    impl TempFile {
        fn new(label: &str, bytes: &[u8]) -> Self {
            let path = std::env::temp_dir().join(format!(
                "watchbin-strings-{label}-{}.tmp",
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

    #[test]
    fn empty_and_short_inputs_yield_no_findings() {
        let config = StringsConfig::default();

        let empty = scan_bytes(&[], &config, 4);
        assert!(empty.findings.is_empty());
        assert_eq!(empty.bytes_scanned, 0);
        assert_eq!(empty.total_found, 0);
        assert!(!empty.truncated);

        let short = scan_bytes(b"abc", &config, 4);
        assert!(short.findings.is_empty());
        assert_eq!(short.bytes_scanned, 3);
    }

    #[test]
    fn extracts_ascii_and_deduplicates_occurrences() {
        let config = StringsConfig::default();
        let data = b"primero\x00hello world\x00hello world\x00";
        let report = scan_bytes(data, &config, 5);

        let entry = finding(&report, "hello world").expect("debería encontrar el string");
        assert_eq!(entry.encoding, StringEncoding::Ascii);
        assert_eq!(entry.occurrences, 2);
        assert_eq!(entry.offset, 8);
        assert_eq!(entry.length, "hello world".len());
        assert_eq!(report.total_found, 3); // "primero" + dos "hello world"
    }

    #[test]
    fn utf16le_and_be_survive_chunk_boundaries() {
        let config = StringsConfig::default();

        for (little_endian, encoding) in [
            (true, StringEncoding::Utf16Le),
            (false, StringEncoding::Utf16Be),
        ] {
            let data = utf16_bytes("Hello World", little_endian);
            // Chunk impar para partir pares de UTF-16 en cada borde.
            let report = scan_bytes(&data, &config, 7);

            let entry = finding(&report, "Hello World")
                .unwrap_or_else(|| panic!("no encontró UTF-16 con chunks de 7: {encoding:?}"));
            assert_eq!(entry.encoding, encoding);
            assert_eq!(entry.length, data.len());
        }
    }

    #[test]
    fn truncated_utf16_at_chunk_edge_does_not_panic_or_invent_text() {
        let config = StringsConfig::default();
        let mut data = utf16_bytes("Hello", true);
        data.push(0x41); // byte suelto: el par queda incompleto

        let report = scan_bytes(&data, &config, 3);

        assert!(finding(&report, "Hello").is_some());
        assert!(
            report
                .findings
                .iter()
                .all(|entry| !entry.text.contains('\u{fffd}'))
        );
    }

    #[test]
    fn classifies_fictitious_iocs() {
        let config = StringsConfig::default();
        let samples: &[(&str, TriageCategory)] = &[
            ("http://example.invalid/ruta", TriageCategory::Url),
            ("192.0.2.10", TriageCategory::Ipv4),
            ("2001:db8::1", TriageCategory::Ipv6),
            (
                "C:\\Users\\Public\\ficticio.exe",
                TriageCategory::WindowsPath,
            ),
            ("/tmp/ficticio.sh", TriageCategory::UnixPath),
            ("powershell -enc AAAA", TriageCategory::Command),
            ("VirtualAllocEx", TriageCategory::SuspiciousApi),
            ("C:\\build\\ficticio.pdb", TriageCategory::PdbPath),
            ("\\\\.\\pipe\\ficticio", TriageCategory::MutexOrPipe),
            (
                "HKEY_LOCAL_MACHINE\\Software\\Ficticio",
                TriageCategory::RegistryKey,
            ),
            ("sc create ficticio binPath= x", TriageCategory::Service),
            (
                "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=",
                TriageCategory::EncodedData,
            ),
        ];

        let mut data = Vec::new();
        for (sample, _) in samples {
            data.extend_from_slice(sample.as_bytes());
            data.push(b'\n');
        }
        let report = scan_bytes(&data, &config, 16);

        for (sample, category) in samples {
            let entry = finding(&report, sample)
                .unwrap_or_else(|| panic!("no extrajo el string sintético {sample:?}"));
            assert!(
                entry
                    .signals
                    .iter()
                    .any(|signal| signal.category == *category),
                "{sample:?} no se clasificó como {category:?}: {:?}",
                entry.signals
            );
            assert!(
                entry.signals.iter().all(|signal| !signal.reason.is_empty()),
                "cada señal debe explicarse"
            );
        }
    }

    #[test]
    fn repeated_flood_respects_max_strings() {
        let config = StringsConfig {
            max_strings: 5,
            ..StringsConfig::default()
        };
        let mut data = Vec::new();
        for index in 0..100 {
            data.extend_from_slice(format!("flood-{index:04}").as_bytes());
            data.push(b'\n');
        }

        let report = scan_bytes(&data, &config, 8);

        assert_eq!(report.findings.len(), 5);
        assert!(report.truncated);
        assert!(!report.warnings.is_empty());
    }

    #[test]
    fn max_bytes_scanned_stops_reading_early() {
        struct CountingReader<'a> {
            inner: &'a [u8],
            delivered: usize,
        }

        impl Read for CountingReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let len = buf.len().min(self.inner.len());
                if let (Some(target), Some(source)) = (buf.get_mut(..len), self.inner.get(..len)) {
                    target.copy_from_slice(source);
                }
                self.inner = self.inner.get(len..).unwrap_or(&[]);
                self.delivered += len;
                Ok(len)
            }
        }

        let config = StringsConfig {
            max_bytes_scanned: 12,
            ..StringsConfig::default()
        };
        let data = b"AAAAAAAA\x00BBBBBBBBBBBBBBBBBBBB\x00CCCCCCCC";
        let cancelled = AtomicBool::new(false);
        let mut reader = CountingReader {
            inner: data,
            delivered: 0,
        };

        let report = scan_reader(
            &mut reader,
            &config,
            4,
            Some(data.len() as u64),
            &cancelled,
            |_| true,
        )
        .expect("no debería fallar")
        .expect("no fue cancelado");

        assert!(reader.delivered <= 12);
        assert!(finding(&report, "AAAAAAAA").is_some());
        assert!(finding(&report, "BBBBBBBBBBBBBBBBBBBB").is_none());
        assert!(report.truncated);
    }

    #[test]
    fn max_string_len_truncates_and_reports() {
        let config = StringsConfig {
            max_string_len: 8,
            ..StringsConfig::default()
        };
        let report = scan_bytes(b"abcdefghijklmnop", &config, 5);

        let entry = finding(&report, "abcdefgh").expect("debería quedar el prefijo");
        assert!(entry.truncated);
        assert!(report.warnings.iter().any(|w| w.contains("max_string_len")));
    }

    #[test]
    fn cancellation_returns_none_without_reading() {
        let config = StringsConfig::default();
        let cancelled = AtomicBool::new(true);

        let result = scan_reader(
            b"hello world".as_slice(),
            &config,
            4,
            Some(11),
            &cancelled,
            |_| true,
        )
        .expect("la cancelación no es un error");

        assert!(result.is_none());
    }

    #[test]
    fn invalid_config_is_rejected() {
        let cancelled = AtomicBool::new(false);
        let config = StringsConfig {
            min_len: 0,
            ..StringsConfig::default()
        };

        let result = scan_reader(b"data".as_slice(), &config, 4, Some(4), &cancelled, |_| {
            true
        });

        assert!(matches!(result, Err(StringsError::InvalidConfig(_))));
    }

    #[test]
    fn progress_events_are_throttled() {
        let config = StringsConfig::default();
        let data = vec![0u8; 2 * 1024 * 1024 + 4096];
        let cancelled = AtomicBool::new(false);
        let mut progress = Vec::new();

        let report = scan_reader(
            data.as_slice(),
            &config,
            64 * 1024,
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
    fn job_exposes_generation_and_cancels_on_drop() {
        let file = TempFile::new("job", b"hello world");
        let job = StringsJob::spawn(file.path(), StringsConfig::default(), 7)
            .expect("el archivo temporal debería abrir");
        assert_eq!(job.generation(), 7);

        let flag = Arc::clone(&job.cancelled);
        drop(job);
        assert!(flag.load(Ordering::Acquire));
    }

    #[test]
    fn job_emits_final_result() {
        let file = TempFile::new("result", b"hello world desde un archivo");
        let mut job = StringsJob::spawn(file.path(), StringsConfig::default(), 1)
            .expect("el archivo temporal debería abrir");

        let mut finished = None;
        for _ in 0..200 {
            match job.poll() {
                Some(StringsEvent::Finished(result)) => {
                    finished = Some(result);
                    break;
                }
                Some(StringsEvent::Progress(_)) | None => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
        }

        let report = finished
            .expect("debería llegar el evento final")
            .expect("el escaneo debería terminar bien");
        assert!(
            report
                .findings
                .iter()
                .any(|entry| entry.text.contains("hello world"))
        );
    }

    #[test]
    fn missing_file_and_directory_are_rejected() {
        let missing = std::env::temp_dir().join(format!(
            "watchbin-strings-missing-{}.tmp",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&missing);

        assert!(matches!(
            StringsJob::spawn(&missing, StringsConfig::default(), 0),
            Err(StringsError::Io {
                kind: io::ErrorKind::NotFound,
                ..
            })
        ));
        assert!(matches!(
            StringsJob::spawn(&std::env::temp_dir(), StringsConfig::default(), 0),
            Err(StringsError::InvalidInput(_))
        ));
    }
}
