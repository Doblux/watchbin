use object::read::elf::{ElfFile, FileHeader, ProgramHeader as ElfProgramHeader};
use object::read::macho::{MachHeader, MachOFile};
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, PeFile};
use object::read::{ExportTarget, ImportFlags, NameOrOrdinal, ObjectSymbol, ReadRef};
use object::{
    Architecture, BinaryFormat, Endianness as ObjectEndianness, Object, ObjectKind, ObjectSection,
    ObjectSegment, SectionFlags, SectionKind, SegmentFlags,
};
use std::fmt;
use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

/// Orden de bytes del binario.
///
/// Qué representa: el orden de bytes del binario analizado.
///
/// Variantes: `Little` (por defecto) y `Big`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Endianness {
    #[default]
    Little,
    Big,
}

// DISCREPANCIA: src/static_analysis/headers.rs, HeadersReport y SectionInfo. Campos como `format`, `architecture`, `kind` y `SectionInfo.kind` guardan texto de UI en el dominio. AGENTS.md, sección 10, lo registra como deuda conocida y pide no copiar el patrón.
/// Información de cabeceras y estructura extraída de un binario.
///
/// Qué representa: todo lo extraído de las cabeceras de un binario, con sus tablas acotadas y sus metadatos.
///
/// Invariante de representación:
/// 1. `total_sections` es mayor o igual que `sections.len()`.
/// 2. `sections.len()` nunca supera `HeadersConfig.max_sections`.
/// 3. `total_imports` es `Some` solo si los imports fueron solicitados y su iterador terminó bien; si no, es `None`.
/// 4. `total_exports` es `Some` solo si los exports fueron solicitados y su iterador terminó bien; si no, es `None`.
/// 5. `imports.len()` nunca supera `max_imports` y `exports.len()` nunca supera `max_exports`.
/// 6. `sections_truncated` es verdadero si y solo si `total_sections` es mayor que `sections.len()`.
/// 7. `imports_truncated` es verdadero si se alcanzó `max_imports` o si la lectura de imports falló; no distingue ambos casos.
/// 8. `exports_truncated` es verdadero si se alcanzó `max_exports` o si la lectura de exports falló.
/// 9. `truncated` es verdadero si alguna de las flags anteriores es verdadera o si se truncaron segmentos o bibliotecas requeridas.
/// 10. `warnings` tiene como máximo `max_warnings` mensajes provenientes de `push_warning`, más un resumen de omisión; las advertencias de truncamiento agregadas directamente son una por categoría.
/// 11. Las colecciones internas de `protections` y `elf` respetan sus propios topes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeadersReport {
    pub format: String,
    pub architecture: String,
    pub kind: String,
    pub endianness: Endianness,
    pub is_64: bool,
    pub entry_point: Option<u64>,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<ImportInfo>,
    pub exports: Vec<ExportInfo>,
    /// Conteo total de secciones, aunque el vector esté acotado.
    pub total_sections: usize,
    /// Conteo total de imports; `None` si la tabla no se solicitó.
    pub total_imports: Option<usize>,
    /// Conteo total de exports; `None` si la tabla no se solicitó.
    pub total_exports: Option<usize>,
    pub sections_truncated: bool,
    pub imports_truncated: bool,
    pub exports_truncated: bool,
    /// Verdadero si alguna tabla quedó incompleta por los topes.
    pub truncated: bool,
    /// Protecciones detectables a partir de cabeceras, secciones y símbolos.
    pub protections: Protections,
    /// Metadatos adicionales disponibles solo para ELF.
    pub elf: Option<ElfMetadata>,
    /// Fallos parciales que no impidieron generar el reporte.
    pub warnings: Vec<String>,
}

/// Topes y alcance de un análisis de cabeceras.
///
/// Qué representa: topes y alcance de una pasada de cabeceras.
///
/// Invariante de representación:
/// 1. Los topes son enteros sin signo; cero es aceptado y significa “no conservar entradas” para esa tabla.
/// 2. `max_warnings` en cero deja un único resumen de advertencias omitidas.
/// 3. No hay validación que relacione los topes entre sí; cualquier combinación es aceptada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadersConfig {
    pub max_sections: usize,
    pub max_imports: usize,
    pub max_exports: usize,
    /// Máximo de segmentos ejecutables o WX conservados por vector.
    pub max_segments: usize,
    /// Máximo de bibliotecas `DT_NEEDED` conservadas.
    pub max_needed_libraries: usize,
    /// Máximo de advertencias conservadas.
    pub max_warnings: usize,
    /// El pase base automático los deja apagados para no parsear tablas pesadas.
    pub include_imports: bool,
    pub include_exports: bool,
}

impl Default for HeadersConfig {
    fn default() -> Self {
        Self {
            max_sections: 1024,
            max_imports: 1024,
            max_exports: 1024,
            max_segments: 1024,
            max_needed_libraries: 1024,
            max_warnings: 64,
            include_imports: false,
            include_exports: false,
        }
    }
}

/// Tabla pesada que puede cargarse o ampliarse bajo demanda.
///
/// Qué representa: la tabla pesada que el usuario puede pedir o ampliar.
///
/// Variantes: `Sections`, `Imports`, `Exports`. No llevan datos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadersTable {
    Sections,
    Imports,
    Exports,
}

/// Qué representa: una sección del binario para mostrar.
///
/// Invariante de representación:
/// 1. `file_offset` es `None` cuando la sección no tiene rango en disco.
/// 2. `align` es el valor declarado por el formato; puede ser cero o no ser potencia de dos si el archivo es hostil.
/// 3. `kind` es una etiqueta de texto en español; no es un enum de dominio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionInfo {
    pub name: String,
    pub kind: &'static str,
    pub address: u64,
    pub size: u64,
    pub file_offset: Option<u64>,
    pub align: u64,
    /// `None` cuando el formato no expone permisos de forma uniforme.
    pub permissions: Option<SectionPermissions>,
}

/// Qué representa: permisos de lectura, escritura y ejecución de una sección.
///
/// Invariante de representación: los tres campos son independientes; cualquier combinación es representable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SectionPermissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl SectionPermissions {
    /// Consulta sin efecto: devuelve verdadero si y solo si `write` y `execute` son verdaderos.
    pub fn is_wx(self) -> bool {
        self.write && self.execute
    }
}

/// Qué representa: un import con su biblioteca, nombre, versión y debilidad.
///
/// Invariante de representación:
/// 1. `library` puede ser vacío en formatos que no lo informan (ELF).
/// 2. `version` es `None` si el formato no la expone.
/// 3. El orden derivado (`Ord`) es por campos en orden de declaración; se usa para ordenar y deduplicar.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ImportInfo {
    pub library: String,
    pub name: String,
    pub version: Option<String>,
    pub weak: bool,
}

/// Qué representa: un export con nombre, destino y debilidad.
///
/// Invariante de representación: el orden derivado se usa para ordenar y deduplicar.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExportInfo {
    pub name: String,
    pub target: ExportTargetInfo,
    pub weak: bool,
}

/// Qué representa: el destino de un export según el formato.
///
/// Variantes: `Address`, `Absolute`, `Tls`, `TlvDescriptor`, `Resolver`, `Reexport`, `Unknown` (por defecto). Cargan uno o dos enteros, o biblioteca y nombre en `Reexport`. `Unknown` es válido cuando el formato no expone el destino.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum ExportTargetInfo {
    Address(u64),
    Absolute(u64),
    Tls(u64),
    TlvDescriptor(u64),
    Resolver {
        resolver: u64,
        stub: Option<u64>,
    },
    Reexport {
        library: String,
        name: String,
    },
    #[default]
    Unknown,
}

// DISCREPANCIA: src/static_analysis/headers.rs, HeadersReport.total_imports y total_exports, y ElfMetadata.total_needed_libraries. Los totales cuentan entradas crudas del iterador, mientras los vectores se deduplican. La UI puede mostrar “X de Y” como si faltaran elementos cuando en realidad son repetidos.
/// Metadatos ELF que el parser genérico no expone en las cabeceras comunes.
///
/// Qué representa: metadatos ELF que el parser genérico no expone.
///
/// Invariante de representación:
/// 1. `needed_libraries` está ordenado y sin duplicados.
/// 2. `total_needed_libraries` cuenta todas las entradas `DT_NEEDED` vistas, incluidas repetidas.
/// 3. `needed_libraries.len()` nunca supera `max_needed_libraries`.
/// 4. `needed_libraries_truncated` es verdadero solo si se alcanzó el tope; puede haber más entradas totales que guardadas aun sin la flag por deduplicación.
/// 5. `soname` conserva el último valor leído.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ElfMetadata {
    pub interpreter: Option<String>,
    pub needed_libraries: Vec<String>,
    /// Total de entradas `DT_NEEDED`, aunque el vector esté acotado.
    pub total_needed_libraries: usize,
    pub needed_libraries_truncated: bool,
    pub soname: Option<String>,
}

/// Protecciones del binario deducidas de sus cabeceras y símbolos.
///
/// Qué representa: las protecciones detectadas y las regiones ejecutables o WX encontradas.
///
/// Invariante de representación:
/// 1. Las cuatro colecciones de secciones y segmentos están ordenadas y sin duplicados.
/// 2. `total_executable_segments` es mayor o igual que `executable_segments.len()`.
/// 3. `total_wx_segments` es mayor o igual que `wx_segments.len()`.
/// 4. `executable_segments_truncated` verdadero implica que el total es mayor que lo guardado; el recíproco no está garantizado porque se deduplica.
/// 5. `wx_segments_truncated` tiene la misma relación.
/// 6. Las secciones ejecutables provienen solo de las secciones conservadas, que ya están acotadas.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Protections {
    pub pie: PieStatus,
    pub nx: NxStatus,
    pub stack_canary: CanaryStatus,
    pub relro: RelroStatus,
    pub symbols: SymbolStatus,
    /// Secciones con permiso de ejecución.
    pub executable_sections: Vec<String>,
    /// Segmentos con permiso de ejecución.
    pub executable_segments: Vec<String>,
    /// Total de segmentos ejecutables, aunque el vector esté acotado.
    pub total_executable_segments: usize,
    pub executable_segments_truncated: bool,
    /// Secciones con escritura y ejecución simultáneas.
    pub wx_sections: Vec<String>,
    /// Segmentos con escritura y ejecución simultáneas.
    pub wx_segments: Vec<String>,
    pub total_wx_segments: usize,
    pub wx_segments_truncated: bool,
}

/// Qué representa: el resultado sobre PIE o ASLR del binario.
///
/// Variantes: `Enabled`, `Disabled`, `SharedLibrary`, `NotApplicable`, `Unknown` (por defecto). `Unknown` es válido cuando el formato o tipo no permite decidir.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PieStatus {
    /// Ejecutable independiente de posición.
    Enabled,
    /// Ejecutable de posición fija.
    Disabled,
    /// Biblioteca compartida; PIE/ASLR se evalúa en el ejecutable que la carga.
    SharedLibrary,
    /// El tipo de archivo no admite PIE.
    NotApplicable,
    #[default]
    Unknown,
}

/// Qué representa: si el binario indica pila o datos no ejecutables.
///
/// Variantes: `Enabled`, `Disabled` (pila ejecutable), `NotIndicated` (el formato no lo declara), `NotApplicable`, `Unknown` (por defecto).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NxStatus {
    /// El formato indica datos o pila no ejecutables.
    Enabled,
    /// El formato indica una pila ejecutable.
    Disabled,
    /// El formato no declara la protección; el sistema operativo puede aplicarla.
    NotIndicated,
    /// El tipo de archivo no tiene pila ni datos cargados.
    NotApplicable,
    #[default]
    Unknown,
}

/// Qué representa: si se detectaron indicios de stack canary.
///
/// Transiciones permitidas: de `Unknown` a `Present` o `Absent` cuando se carga imports, exports o una tabla de símbolos.
///
/// Transiciones prohibidas: de `Absent` a `Unknown` sin un análisis nuevo; reportar `Absent` con imports o exports no solicitados.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CanaryStatus {
    /// Se encontraron símbolos o imports de stack canary.
    Present,
    /// Se revisaron símbolos/imports y no se encontraron indicios.
    Absent,
    /// no se encontró pero el alcance es parcial o no hay información.
    #[default]
    Unknown,
}

/// Qué representa: el nivel de RELRO de un ELF.
///
/// Variantes: `Full`, `Partial`, `None`, `NotApplicable`, `Unknown` (por defecto).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RelroStatus {
    Full,
    Partial,
    None,
    /// No es un ELF dinámico o no tiene tabla dinámica.
    NotApplicable,
    #[default]
    Unknown,
}

/// Qué representa: si el binario conserva símbolos.
///
/// Variantes: `Stripped`, `NotStripped`, `Unknown` (por defecto).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SymbolStatus {
    /// No se encontró tabla de símbolos.
    Stripped,
    /// El binario conserva tabla de símbolos.
    NotStripped,
    #[default]
    Unknown,
}

/// Qué representa: un error tipado del análisis de cabeceras.
///
/// Invariante de representación: `kind` clasifica el error; `detail` es texto mostrable que puede estar vacío en los casos generados por el job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadersError {
    pub kind: HeadersErrorKind,
    pub detail: String,
}

/// Qué representa: la clase de un error de cabeceras.
///
/// Variantes: `Io`, `Format`, `Cancelled`, `WorkerStopped`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadersErrorKind {
    Io,
    Format,
    Cancelled,
    WorkerStopped,
}

impl HeadersError {
    /// - Requiere: nada.
    /// - Asegura: construyen el error con la variante indicada y el detalle correspondiente.
    /// - Modifica: nada.
    /// - Puede pasar: que el detalle de un error de formato provenga del parser externo.
    /// - No puede pasar: panic.
    /// - Invariante: no aplica.
    fn io(error: io::Error) -> Self {
        Self {
            kind: HeadersErrorKind::Io,
            detail: error.to_string(),
        }
    }

    /// - Requiere: nada.
    /// - Asegura: construyen el error con la variante indicada y el detalle correspondiente.
    /// - Modifica: nada.
    /// - Puede pasar: que el detalle de un error de formato provenga del parser externo.
    /// - No puede pasar: panic.
    /// - Invariante: no aplica.
    fn format(error: impl fmt::Display) -> Self {
        Self {
            kind: HeadersErrorKind::Format,
            detail: error.to_string(),
        }
    }

    /// - Requiere: nada.
    /// - Asegura: construyen el error con la variante indicada y el detalle correspondiente.
    /// - Modifica: nada.
    /// - Puede pasar: que el detalle de un error de formato provenga del parser externo.
    /// - No puede pasar: panic.
    /// - Invariante: no aplica.
    fn cancelled() -> Self {
        Self {
            kind: HeadersErrorKind::Cancelled,
            detail: String::from("análisis cancelado"),
        }
    }

    /// - Requiere: nada.
    /// - Asegura: construyen el error con la variante indicada y el detalle correspondiente.
    /// - Modifica: nada.
    /// - Puede pasar: que el detalle de un error de formato provenga del parser externo.
    /// - No puede pasar: panic.
    /// - Invariante: no aplica.
    fn worker_stopped() -> Self {
        Self {
            kind: HeadersErrorKind::WorkerStopped,
            detail: String::from("el hilo de cabeceras terminó sin resultado"),
        }
    }
}

impl fmt::Display for HeadersError {
    /// Consulta sin efecto: describe la variante; para `Cancelled` y `WorkerStopped` usa un texto fijo.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            HeadersErrorKind::Io => write!(f, "no se pudo leer el archivo: {}", self.detail),
            HeadersErrorKind::Format => {
                write!(
                    f,
                    "formato no soportado o archivo inválido: {}",
                    self.detail
                )
            }
            HeadersErrorKind::Cancelled => write!(f, "análisis cancelado"),
            HeadersErrorKind::WorkerStopped => {
                write!(f, "el hilo de cabeceras terminó sin resultado")
            }
        }
    }
}

impl std::error::Error for HeadersError {}

/// Etapa del análisis de cabeceras reportada como progreso.
///
/// Qué representa: la etapa alcanzada del análisis de cabeceras.
///
/// Variantes: `Opened`, `Sections`, `Imports`, `Exports`, `Metadata`. No llevan datos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadersStage {
    Opened,
    Sections,
    Imports,
    Exports,
    Metadata,
}

/// Progreso acotado del análisis de cabeceras.
///
/// Qué representa: un avance acotado del job de cabeceras.
///
/// Invariante de representación:
/// 1. Los contadores son los elementos conservados hasta el momento, no los totales del archivo.
/// 2. Las etapas se emiten en orden creciente: primero `Opened`, después `Sections`, y `Imports`/`Exports` solo si fueron solicitadas, y al final `Metadata`.
/// 3. `imports` y `exports` son cero mientras su tabla no se procesó.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadersProgress {
    pub stage: HeadersStage,
    pub sections: usize,
    pub imports: usize,
    pub exports: usize,
}

/// Eventos que el hilo de cabeceras envía a la UI.
///
/// Qué representa: lo que el job de cabeceras envía por el canal.
///
/// Transiciones permitidas: varios `Progress` seguidos y, al final, exactamente un `Finished`.
///
/// Transiciones prohibidas: un `Progress` después de `Finished`; más de un `Finished` por job.
// El evento se envía una vez por trabajo; boxear el reporte solo agregaría indirección.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadersEvent {
    Progress(HeadersProgress),
    Finished(Result<HeadersReport, HeadersError>),
}

/// Trabajo de análisis de cabeceras en un hilo aparte.
///
/// Qué representa: la pasada de cabeceras en background y su canal de eventos.
///
/// Invariante de representación:
/// 1. El receptor vive en el job; el emisor se mueve al worker.
/// 2. `generation` es la generación de la app al lanzarlo y no cambia.
/// 3. La bandera de cancelación se comparte con el worker.
/// 4. `finished` se activa al consumir `Finished` o al detectar el canal desconectado.
pub struct HeadersJob {
    cancelled: Arc<AtomicBool>,
    generation: u64,
    receiver: Receiver<HeadersEvent>,
    finished: bool,
}

impl HeadersJob {
    /// Valida el archivo y lanza el análisis en un hilo aparte.
    /// - Requiere: `path` existente, regular y legible.
    /// - Asegura: abre el archivo en solo lectura, valida que sea regular, copia la configuración al worker y lanza el hilo.
    /// - Modifica: crea el hilo y el canal.
    /// - Puede pasar: devolver error de I/O si no existe, no es regular o no se puede abrir.
    /// - No puede pasar: panic; escribir en la muestra.
    /// - Invariante: lo establece.
    pub fn spawn(
        path: &Path,
        config: HeadersConfig,
        generation: u64,
    ) -> Result<Self, HeadersError> {
        let file = File::open(path).map_err(HeadersError::io)?;
        let metadata = file.metadata().map_err(HeadersError::io)?;
        if !metadata.is_file() {
            return Err(HeadersError::io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "la ruta no es un archivo regular",
            )));
        }

        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        let (sender, receiver) = mpsc::channel();

        thread::spawn(move || {
            let result = analyze_opened(file, &config, &worker_cancelled, &mut |progress| {
                sender.send(HeadersEvent::Progress(progress)).is_ok()
            });
            let event = match result {
                Ok(report) => HeadersEvent::Finished(Ok(report)),
                // Cancelado o receptor cerrado: no hay a quién avisar.
                Err(error) if error.kind == HeadersErrorKind::Cancelled => return,
                Err(error) => HeadersEvent::Finished(Err(error)),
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
    /// Consulta sin efecto: devuelve la generación guardada.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Señala al hilo de cabeceras que se detenga cooperativamente.
    /// - Requiere: nada.
    /// - Asegura: marca la bandera compartida.
    /// - Modifica: la bandera atómica.
    /// - Puede pasar: que el worker termine un bloque ya iniciado.
    /// - No puede pasar: matar el hilo.
    /// - Invariante: lo conserva.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Consulta el próximo evento sin bloquear.
    /// - Requiere: nada.
    /// - Asegura: devuelve como máximo un evento sin bloquear; después de `Finished` devuelve `None` para siempre.
    /// - Modifica: consume un evento y puede activar `finished`.
    /// - Puede pasar: devolver `Finished` con `WorkerStopped` si el canal se cerró sin resultado y no fue cancelado; devolver `None` mientras no haya eventos.
    /// - No puede pasar: bloquear; devolver eventos después de `Finished`.
    /// - Invariante: no aplica.
    pub fn poll(&mut self) -> Option<HeadersEvent> {
        if self.finished {
            return None;
        }
        match self.receiver.try_recv() {
            Ok(event) => {
                if matches!(event, HeadersEvent::Finished(_)) {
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
                    Some(HeadersEvent::Finished(Err(HeadersError::worker_stopped())))
                }
            }
        }
    }
}

impl Drop for HeadersJob {
    /// - Requiere: nada.
    /// - Asegura: cancela el job.
    /// - Modifica: la bandera.
    /// - Puede pasar: que el hilo siga hasta su próximo chequeo.
    /// - No puede pasar: esperar al hilo.
    /// - Invariante: lo conserva.
    fn drop(&mut self) {
        self.cancel();
    }
}

// DISCREPANCIA: src/static_analysis/headers.rs, función analyze_opened. Se acumulan todos los segmentos Mach-O en macho_segments sin tope. AGENTS.md, sección 3, exige tope para todo lo que crece con el archivo. Debería acotarse y registrar truncamiento, aunque eso degrade la asignación de permisos de secciones más allá del tope.
/// Lee formato, arquitectura, entrada, secciones, imports y exports.
/// El parser accede a las estructuras bajo demanda mediante `ReadCache`,
/// sin cargar el archivo completo en memoria.
/// - Requiere: un archivo abierto y una configuración válida (cualquier combinación de topes es aceptada).
/// - Asegura: parsea cabeceras con `ReadCache` sin cargar todo en memoria; respeta los topes de secciones, imports, exports, segmentos, bibliotecas y advertencias; completa totales y flags; consulta la cancelación entre etapas y por elemento; llama a `on_progress` por cada etapa.
/// - Modifica: consume el archivo y llama al callback.
/// - Puede pasar: devolver `Format` si el archivo no es un binario soportado o está truncado; devolver `Cancelled` si la bandera se activa o el callback devuelve falso; dejar advertencias por tablas ilegibles.
/// - No puede pasar: panic por offsets del archivo; guardar más elementos que los topes; indexar con offsets sin validar.
/// - Invariante: lo establece en el reporte que devuelve.
fn analyze_opened(
    file: File,
    config: &HeadersConfig,
    cancelled: &AtomicBool,
    on_progress: &mut impl FnMut(HeadersProgress) -> bool,
) -> Result<HeadersReport, HeadersError> {
    let cache = object::read::ReadCache::new(file);
    let object = object::File::parse(&cache).map_err(HeadersError::format)?;

    ensure_not_cancelled(cancelled)?;
    emit_progress(
        on_progress,
        HeadersProgress {
            stage: HeadersStage::Opened,
            sections: 0,
            imports: 0,
            exports: 0,
        },
    )?;

    let macho_segments: Vec<(u64, u64, SectionPermissions)> = object
        .segments()
        .filter_map(|segment| match segment.flags() {
            SegmentFlags::MachO { initprot, .. } => Some((
                segment.address(),
                segment.size(),
                SectionPermissions {
                    read: initprot.contains(object::macho::VM_PROT_READ),
                    write: initprot.contains(object::macho::VM_PROT_WRITE),
                    execute: initprot.contains(object::macho::VM_PROT_EXECUTE),
                },
            )),
            _ => None,
        })
        .collect();

    let mut unnamed_sections = 0usize;
    let mut sections = Vec::new();
    let mut total_sections = 0usize;
    for section in object.sections() {
        ensure_not_cancelled(cancelled)?;
        total_sections = total_sections.saturating_add(1);
        if sections.len() >= config.max_sections {
            continue;
        }
        let name = match section.name_bytes() {
            Ok(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            Err(_) => {
                unnamed_sections += 1;
                String::from("—")
            }
        };
        let file_offset = section.file_range().map(|(offset, _)| offset);

        sections.push(SectionInfo {
            name,
            kind: section_kind_label(section.kind()),
            address: section.address(),
            size: section.size(),
            file_offset,
            align: section.align(),
            permissions: section_permissions(section.flags(), section.address(), &macho_segments),
        });
    }

    let sections_truncated = total_sections > sections.len();

    let entry = object.entry();
    let mut report = HeadersReport {
        format: format_label(object.format()).to_owned(),
        architecture: architecture_label(object.architecture()),
        kind: object_kind_label(object.kind()).to_owned(),
        endianness: endianness(object.endianness()),
        is_64: object.is_64(),
        entry_point: (entry != 0).then_some(entry),
        sections,
        imports: Vec::new(),
        exports: Vec::new(),
        total_sections,
        total_imports: None,
        total_exports: None,
        sections_truncated,
        imports_truncated: false,
        exports_truncated: false,
        truncated: sections_truncated,
        protections: Protections::default(),
        elf: None,
        warnings: Vec::new(),
    };

    if unnamed_sections > 0 {
        report.warnings.push(format!(
            "{unnamed_sections} secciones tienen nombres ilegibles."
        ));
    }
    if sections_truncated {
        report.warnings.push(format!(
            "Secciones truncadas: {} de {} (max_sections = {}).",
            report.sections.len(),
            total_sections,
            config.max_sections
        ));
    }

    report
        .sections
        .sort_unstable_by(|a, b| a.address.cmp(&b.address).then_with(|| a.name.cmp(&b.name)));

    emit_progress(
        on_progress,
        HeadersProgress {
            stage: HeadersStage::Sections,
            sections: report.sections.len(),
            imports: 0,
            exports: 0,
        },
    )?;

    if config.include_imports {
        match object.imports() {
            Ok(imports) => {
                let mut total = 0usize;
                let mut skipped = 0usize;
                let mut capped = false;
                for import in imports {
                    ensure_not_cancelled(cancelled)?;
                    total = total.saturating_add(1);
                    if report.imports.len() >= config.max_imports {
                        capped = true;
                        continue;
                    }
                    match import {
                        Ok(import) => report.imports.push(ImportInfo {
                            library: String::from_utf8_lossy(import.library()).into_owned(),
                            name: name_or_ordinal(import.name()),
                            version: import_version(import.flags()),
                            weak: import.is_weak(),
                        }),
                        Err(_) => skipped += 1,
                    }
                }
                if skipped > 0 {
                    report
                        .warnings
                        .push(format!("Se omitieron {skipped} imports ilegibles."));
                }
                report.total_imports = Some(total);
                report.imports.sort_unstable();
                report.imports.dedup();
                report.imports_truncated = capped;
                if capped {
                    report.warnings.push(format!(
                        "Imports truncados: {} de {} (max_imports = {}).",
                        report.imports.len(),
                        total,
                        config.max_imports
                    ));
                }
            }
            Err(error) => {
                report.imports_truncated = true;
                report
                    .warnings
                    .push(format!("No se pudieron leer los imports: {error}"));
            }
        }

        emit_progress(
            on_progress,
            HeadersProgress {
                stage: HeadersStage::Imports,
                sections: report.sections.len(),
                imports: report.imports.len(),
                exports: 0,
            },
        )?;
    }

    if config.include_exports {
        match object.exports() {
            Ok(exports) => {
                let mut total = 0usize;
                let mut skipped = 0usize;
                let mut capped = false;
                for export in exports {
                    ensure_not_cancelled(cancelled)?;
                    total = total.saturating_add(1);
                    if report.exports.len() >= config.max_exports {
                        capped = true;
                        continue;
                    }
                    match export {
                        Ok(export) => report.exports.push(ExportInfo {
                            name: name_or_ordinal(export.name()),
                            target: export_target(export.target()),
                            weak: export.is_weak(),
                        }),
                        Err(_) => skipped += 1,
                    }
                }
                if skipped > 0 {
                    report
                        .warnings
                        .push(format!("Se omitieron {skipped} exports ilegibles."));
                }
                report.total_exports = Some(total);
                report.exports.sort_unstable();
                report.exports.dedup();
                report.exports_truncated = capped;
                if capped {
                    report.warnings.push(format!(
                        "Exports truncados: {} de {} (max_exports = {}).",
                        report.exports.len(),
                        total,
                        config.max_exports
                    ));
                }
            }
            Err(error) => {
                report.exports_truncated = true;
                report
                    .warnings
                    .push(format!("No se pudieron leer los exports: {error}"));
            }
        }

        emit_progress(
            on_progress,
            HeadersProgress {
                stage: HeadersStage::Exports,
                sections: report.sections.len(),
                imports: report.imports.len(),
                exports: report.exports.len(),
            },
        )?;
    }

    let protections = detect_protections(
        &object,
        config,
        &report.sections,
        &report.imports,
        &report.exports,
    );
    report.protections = protections;

    if let Some(metadata) = elf_metadata(&object, config, &mut report.warnings) {
        report.elf = Some(metadata);
    }

    if report.protections.executable_segments_truncated || report.protections.wx_segments_truncated
    {
        report.warnings.push(format!(
            "Segmentos truncados: {} ejecutables y {} WX conservados (max_segments = {}).",
            report.protections.executable_segments.len(),
            report.protections.wx_segments.len(),
            config.max_segments
        ));
    }

    report.truncated = report.sections_truncated
        || report.imports_truncated
        || report.exports_truncated
        || report.protections.executable_segments_truncated
        || report.protections.wx_segments_truncated
        || report
            .elf
            .as_ref()
            .is_some_and(|elf| elf.needed_libraries_truncated);

    emit_progress(
        on_progress,
        HeadersProgress {
            stage: HeadersStage::Metadata,
            sections: report.sections.len(),
            imports: report.imports.len(),
            exports: report.exports.len(),
        },
    )?;

    Ok(report)
}

/// - Requiere: una bandera válida.
/// - Asegura: devuelve `Cancelled` si está activa; si no, nada.
/// - Modifica: nada.
/// - Puede pasar: error `Cancelled`.
/// - No puede pasar: panic.
/// - Invariante: no aplica.
fn ensure_not_cancelled(cancelled: &AtomicBool) -> Result<(), HeadersError> {
    if cancelled.load(Ordering::Acquire) {
        Err(HeadersError::cancelled())
    } else {
        Ok(())
    }
}

/// - Requiere: un callback que devuelva falso para pedir cancelación.
/// - Asegura: llama al callback una vez; si devuelve falso, produce `Cancelled`.
/// - Modifica: lo que haga el callback.
/// - Puede pasar: error `Cancelled`.
/// - No puede pasar: panic propio.
/// - Invariante: no aplica.
fn emit_progress(
    on_progress: &mut impl FnMut(HeadersProgress) -> bool,
    progress: HeadersProgress,
) -> Result<(), HeadersError> {
    if on_progress(progress) {
        Ok(())
    } else {
        Err(HeadersError::cancelled())
    }
}

/// - Requiere: nada.
/// - Asegura: agrega el mensaje mientras haya lugar; al llegar justo al tope agrega un resumen de omisión; después no agrega más.
/// - Modifica: el vector de advertencias.
/// - Puede pasar: que con `max_warnings` cero quede solo el resumen.
/// - No puede pasar: superar el tope más uno.
/// - Invariante: no aplica.
fn push_warning(warnings: &mut Vec<String>, config: &HeadersConfig, message: impl Into<String>) {
    if warnings.len() < config.max_warnings {
        warnings.push(message.into());
    } else if warnings.len() == config.max_warnings {
        warnings.push(format!(
            "Se omitieron advertencias adicionales (max_warnings = {}).",
            config.max_warnings
        ));
    }
}

// NO VERIFICADO: la correctitud de los permisos Mach-O y XCOFF con binarios reales de esos formatos; solo hay lógica y tests sobre segmentos y flags.
/// - Requiere: flags de sección del formato y, para Mach-O, los segmentos recolectados.
/// - Asegura: ELF y COFF devuelven permisos derivados de sus flags; Mach-O devuelve los del segmento que contiene la dirección, si existe; otros formatos devuelven `None`.
/// - Modifica: nada.
/// - Puede pasar: `None` cuando no hay información uniforme o la dirección no cae en ningún segmento.
/// - No puede pasar: panic; inventar permisos.
/// - Invariante: no aplica.
fn section_permissions(
    flags: SectionFlags,
    address: u64,
    macho_segments: &[(u64, u64, SectionPermissions)],
) -> Option<SectionPermissions> {
    match flags {
        SectionFlags::Elf { sh_flags, .. } => Some(SectionPermissions {
            read: true,
            write: sh_flags.contains(object::elf::SHF_WRITE),
            execute: sh_flags.contains(object::elf::SHF_EXECINSTR),
        }),
        SectionFlags::Coff { characteristics } => Some(SectionPermissions {
            read: characteristics.contains(object::pe::IMAGE_SCN_MEM_READ),
            write: characteristics.contains(object::pe::IMAGE_SCN_MEM_WRITE),
            execute: characteristics.contains(object::pe::IMAGE_SCN_MEM_EXECUTE),
        }),
        SectionFlags::MachO { .. } => find_macho_segment_permissions(address, macho_segments),
        _ => None,
    }
}

/// Consulta sin efecto: devuelve los permisos del primer segmento cuyo rango contiene la dirección, o `None`. Usa suma saturada para el final.
fn find_macho_segment_permissions(
    address: u64,
    segments: &[(u64, u64, SectionPermissions)],
) -> Option<SectionPermissions> {
    segments
        .iter()
        .find(|(start, size, _)| address >= *start && address < start.saturating_add(*size))
        .map(|(_, _, permissions)| *permissions)
}

/// Consultas sin efecto sobre datos del parser: mapean a los tipos propios, sin panic. `import_version` solo devuelve versión para ELF. `export_target` conserva el destino real o `Unknown`.
fn import_version(flags: ImportFlags<'_>) -> Option<String> {
    match flags {
        ImportFlags::Elf { version, .. } => {
            version.map(|version| String::from_utf8_lossy(version).into_owned())
        }
        _ => None,
    }
}

/// Consultas sin efecto sobre datos del parser: mapean a los tipos propios, sin panic. `import_version` solo devuelve versión para ELF. `export_target` conserva el destino real o `Unknown`.
fn export_target(target: ExportTarget<'_>) -> ExportTargetInfo {
    match target {
        ExportTarget::Address { address } => ExportTargetInfo::Address(address),
        ExportTarget::Absolute { value } => ExportTargetInfo::Absolute(value),
        ExportTarget::Tls { offset } => ExportTargetInfo::Tls(offset),
        ExportTarget::TlvDescriptor { address } => ExportTargetInfo::TlvDescriptor(address),
        ExportTarget::Resolver { resolver, stub } => ExportTargetInfo::Resolver { resolver, stub },
        ExportTarget::Reexport { library, name } => ExportTargetInfo::Reexport {
            library: String::from_utf8_lossy(library).into_owned(),
            name: name_or_ordinal(name),
        },
        _ => ExportTargetInfo::Unknown,
    }
}

/// - Requiere: un objeto ya parseado y las tablas disponibles.
/// - Asegura: calcula PIE, NX, canary, RELRO y símbolos; recolecta regiones ejecutables y WX respetando `max_segments`; guarda totales y flags de truncamiento.
/// - Modifica: nada fuera del valor de retorno.
/// - Puede pasar: devolver `Unknown` en canary si imports o exports no fueron solicitados; devolver `NotApplicable` donde el formato no aplica.
/// - No puede pasar: panic; guardar más segmentos que el tope; nombrar una confianza que el formato no da.
/// - Invariante: lo establece.
fn detect_protections<'data, R: ReadRef<'data>>(
    object: &object::File<'data, R>,
    config: &HeadersConfig,
    sections: &[SectionInfo],
    imports: &[ImportInfo],
    exports: &[ExportInfo],
) -> Protections {
    let (pie, nx) = match object.kind() {
        ObjectKind::Relocatable | ObjectKind::Core => {
            (PieStatus::NotApplicable, NxStatus::NotApplicable)
        }
        _ => (PieStatus::Unknown, NxStatus::Unknown),
    };
    let mut protections = Protections {
        pie,
        nx,
        stack_canary: canary_status(
            object,
            imports,
            exports,
            config.include_imports,
            config.include_exports,
        ),
        relro: RelroStatus::NotApplicable,
        symbols: symbols_status(object, sections),
        ..Protections::default()
    };

    for section in sections {
        if let Some(permissions) = section.permissions {
            if permissions.execute {
                protections.executable_sections.push(section.name.clone());
            }
            if permissions.is_wx() {
                protections.wx_sections.push(section.name.clone());
            }
        }
    }

    let mut total_executable_segments = 0usize;
    let mut total_wx_segments = 0usize;
    let mut executable_capped = false;
    let mut wx_capped = false;
    for segment in object.segments() {
        let permissions = segment.permissions();

        if permissions.executable() {
            total_executable_segments = total_executable_segments.saturating_add(1);
            if protections.executable_segments.len() >= config.max_segments {
                executable_capped = true;
            }
        }
        if permissions.writable() && permissions.executable() {
            total_wx_segments = total_wx_segments.saturating_add(1);
            if protections.wx_segments.len() >= config.max_segments {
                wx_capped = true;
            }
        }

        let store_executable =
            permissions.executable() && protections.executable_segments.len() < config.max_segments;
        let store_wx = permissions.writable()
            && permissions.executable()
            && protections.wx_segments.len() < config.max_segments;
        if !store_executable && !store_wx {
            continue;
        }

        let name = segment.name().ok().flatten().unwrap_or("segmento");
        let label = format!(
            "{name} 0x{:x}-0x{:x}",
            segment.address(),
            segment.address().saturating_add(segment.size())
        );
        if store_executable {
            protections.executable_segments.push(label.clone());
        }
        if store_wx {
            protections.wx_segments.push(label);
        }
    }
    protections.total_executable_segments = total_executable_segments;
    protections.total_wx_segments = total_wx_segments;
    protections.executable_segments_truncated = executable_capped;
    protections.wx_segments_truncated = wx_capped;

    match object {
        object::File::Elf32(file) => apply_elf_protections(file, &mut protections),
        object::File::Elf64(file) => apply_elf_protections(file, &mut protections),
        object::File::Pe32(file) => apply_pe_protections(file, &mut protections),
        object::File::Pe64(file) => apply_pe_protections(file, &mut protections),
        object::File::MachO32(file) => apply_macho_protections(file, &mut protections),
        object::File::MachO64(file) => apply_macho_protections(file, &mut protections),
        _ => {}
    }

    protections.executable_sections.sort_unstable();
    protections.executable_sections.dedup();
    protections.executable_segments.sort_unstable();
    protections.executable_segments.dedup();
    protections.wx_sections.sort_unstable();
    protections.wx_sections.dedup();
    protections.wx_segments.sort_unstable();
    protections.wx_segments.dedup();

    protections
}

/// - Requiere: un ELF ya parseado.
/// - Asegura: decide PIE por tipo de archivo, entrada e intérprete; NX por `PT_GNU_STACK`; RELRO por `PT_GNU_RELRO` y `BIND_NOW`, `DF_BIND_NOW` o `DF_1_NOW`.
/// - Modifica: escribe en `protections`.
/// - Puede pasar: dejar RELRO en `Unknown` si la tabla dinámica no se puede leer y hay indicios de dinámico; `NotApplicable` si no hay tabla dinámica.
/// - No puede pasar: panic por una tabla mal formada; el parser devuelve error y se maneja.
/// - Invariante: conserva los topes ya establecidos.
fn apply_elf_protections<'data, Elf, R>(
    file: &ElfFile<'data, Elf, R>,
    protections: &mut Protections,
) where
    Elf: FileHeader,
    R: ReadRef<'data>,
{
    let endian = file.endian();
    let file_type = file.elf_header().e_type(endian);
    let entry = file.elf_header().e_entry(endian).into();
    let mut has_interpreter = false;
    let mut stack_executable = None;
    let mut has_relro = false;

    for header in file.elf_program_headers() {
        match header.p_type(endian) {
            object::elf::PT_INTERP => has_interpreter = true,
            object::elf::PT_GNU_STACK => {
                stack_executable = Some(header.p_flags(endian).contains(object::elf::PF_X));
            }
            object::elf::PT_GNU_RELRO => has_relro = true,
            _ => {}
        }
    }

    let applicable = file_type != object::elf::ET_REL && file_type != object::elf::ET_CORE;
    protections.pie = elf_pie_status(file_type, has_interpreter, entry);
    protections.nx = nx_status(stack_executable, applicable);

    if !applicable {
        return;
    }

    match file.elf_section_table().dynamic_table(endian, file.data()) {
        Ok(table) if table.is_empty() => {
            protections.relro = RelroStatus::NotApplicable;
        }
        Ok(table) => {
            let mut bind_now = false;
            for entry in table.iter() {
                match entry.tag {
                    object::elf::DT_BIND_NOW => bind_now = true,
                    object::elf::DT_FLAGS
                        if object::elf::DynamicFlags(entry.val)
                            .contains(object::elf::DF_BIND_NOW) =>
                    {
                        bind_now = true;
                    }
                    object::elf::DT_FLAGS_1
                        if object::elf::DynamicFlags1(entry.val)
                            .contains(object::elf::DF_1_NOW) =>
                    {
                        bind_now = true;
                    }
                    _ => {}
                }
            }
            protections.relro = relro_status(has_relro, bind_now, true);
        }
        Err(_) => {
            protections.relro = if has_interpreter || has_relro {
                RelroStatus::Unknown
            } else {
                RelroStatus::NotApplicable
            };
        }
    }
}

/// - Requiere: un PE o Mach-O ya parseado.
/// - Asegura: completan PIE y NX con los flags del formato; RELRO queda `NotApplicable`.
/// - Modifica: `protections`.
/// - Puede pasar: `NotIndicated` cuando el flag no está declarado.
/// - No puede pasar: panic.
/// - Invariante: conserva el resto.
fn apply_pe_protections<'data, Pe, R>(file: &PeFile<'data, Pe, R>, protections: &mut Protections)
where
    Pe: ImageNtHeaders,
    R: ReadRef<'data>,
{
    let endian = object::LittleEndian;
    let nt_headers = file.nt_headers();
    let characteristics = nt_headers.file_header().characteristics.get(endian);
    let dll_characteristics = nt_headers.optional_header().dll_characteristics();

    protections.pie = if characteristics.contains(object::pe::IMAGE_FILE_DLL) {
        PieStatus::SharedLibrary
    } else if dll_characteristics.contains(object::pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) {
        PieStatus::Enabled
    } else {
        PieStatus::Disabled
    };

    protections.nx = if dll_characteristics.contains(object::pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT)
    {
        NxStatus::Enabled
    } else {
        NxStatus::NotIndicated
    };

    protections.relro = RelroStatus::NotApplicable;
}

/// - Requiere: un PE o Mach-O ya parseado.
/// - Asegura: completan PIE y NX con los flags del formato; RELRO queda `NotApplicable`.
/// - Modifica: `protections`.
/// - Puede pasar: `NotIndicated` cuando el flag no está declarado.
/// - No puede pasar: panic.
/// - Invariante: conserva el resto.
fn apply_macho_protections<'data, Mach, R>(
    file: &MachOFile<'data, Mach, R>,
    protections: &mut Protections,
) where
    Mach: MachHeader,
    R: ReadRef<'data>,
{
    let endian = file.endian();
    let header = file.macho_header();
    let file_type = header.filetype(endian);
    let flags = header.flags(endian);

    protections.pie = match file_type {
        object::macho::MH_EXECUTE => {
            if flags.contains(object::macho::MH_PIE) {
                PieStatus::Enabled
            } else {
                PieStatus::Disabled
            }
        }
        object::macho::MH_DYLIB | object::macho::MH_DYLIB_STUB | object::macho::MH_BUNDLE => {
            PieStatus::SharedLibrary
        }
        _ => PieStatus::NotApplicable,
    };

    protections.nx = if flags.contains(object::macho::MH_ALLOW_STACK_EXECUTION) {
        NxStatus::Disabled
    } else {
        NxStatus::NotIndicated
    };

    protections.relro = RelroStatus::NotApplicable;
}

/// Consulta sin efecto: `ET_EXEC` da `Disabled`; `ET_DYN` con intérprete o entrada no nula da `Enabled`; `ET_DYN` sin ambos da `SharedLibrary`; relocatable o core dan `NotApplicable`; otro tipo da `Unknown`.
fn elf_pie_status(
    file_type: object::elf::FileType,
    has_interpreter: bool,
    entry: u64,
) -> PieStatus {
    match file_type {
        object::elf::ET_EXEC => PieStatus::Disabled,
        object::elf::ET_DYN => {
            if has_interpreter || entry != 0 {
                PieStatus::Enabled
            } else {
                PieStatus::SharedLibrary
            }
        }
        object::elf::ET_REL | object::elf::ET_CORE => PieStatus::NotApplicable,
        _ => PieStatus::Unknown,
    }
}

/// Consulta sin efecto: si no aplica da `NotApplicable`; con pila ejecutable da `Disabled`; sin ejecución da `Enabled`; sin dato da `NotIndicated`.
fn nx_status(stack_executable: Option<bool>, applicable: bool) -> NxStatus {
    if !applicable {
        return NxStatus::NotApplicable;
    }
    match stack_executable {
        Some(true) => NxStatus::Disabled,
        Some(false) => NxStatus::Enabled,
        None => NxStatus::NotIndicated,
    }
}

/// Consulta sin efecto: sin tabla dinámica da `NotApplicable`; con RELRO y enlace inmediato da `Full`; con RELRO solo da `Partial`; sin RELRO da `None`.
fn relro_status(has_relro: bool, bind_now: bool, has_dynamic: bool) -> RelroStatus {
    if !has_dynamic {
        return RelroStatus::NotApplicable;
    }
    match (has_relro, bind_now) {
        (true, true) => RelroStatus::Full,
        (true, false) => RelroStatus::Partial,
        (false, _) => RelroStatus::None,
    }
}

/// - Requiere: el objeto y las tablas que se hayan cargado.
/// - Asegura: devuelve `Present` si algún símbolo estático, dinámico, import o export coincide con un nombre de canary. Si no, devuelve `Unknown` cuando falta pedir imports o exports; devuelve `Absent` solo con alcance completo y alguna fuente observable; `Unknown` si no hay nada observable.
/// - Modifica: nada.
/// - Puede pasar: `Unknown` por alcance parcial aunque haya símbolos estáticos.
/// - No puede pasar: `Absent` con imports o exports no solicitados.
/// - Invariante: no aplica.
fn canary_status<'data, R: ReadRef<'data>>(
    object: &object::File<'data, R>,
    imports: &[ImportInfo],
    exports: &[ExportInfo],
    imports_requested: bool,
    exports_requested: bool,
) -> CanaryStatus {
    let mut found = imports
        .iter()
        .any(|import| is_canary_name(import.name.as_bytes()))
        || exports
            .iter()
            .any(|export| is_canary_name(export.name.as_bytes()));
    let mut observable = !imports.is_empty() || !exports.is_empty();

    // dynsym además de symtab: en binarios stripped suele ser la única tabla.
    for symbol in object.dynamic_symbols().chain(object.symbols()) {
        observable = true;
        if let Ok(name) = symbol.name_bytes() {
            found |= is_canary_name(name);
        }
    }

    if found {
        CanaryStatus::Present
    } else if !imports_requested || !exports_requested {
        // Alcance parcial: la canary puede estar en una tabla que no se cargó.
        CanaryStatus::Unknown
    } else {
        canary_status_from(found, observable)
    }
}

/// Consulta sin efecto: `Present` si se encontró; si no, `Absent` si hay fuentes observables y `Unknown` si no.
fn canary_status_from(found: bool, observable: bool) -> CanaryStatus {
    if found {
        CanaryStatus::Present
    } else if observable {
        CanaryStatus::Absent
    } else {
        CanaryStatus::Unknown
    }
}

/// Consulta sin efecto: ignora guiones bajos iniciales y compara con nombres conocidos de canary. Es heurístico: un nombre sin prefijo también coincide.
fn is_canary_name(name: &[u8]) -> bool {
    let mut name = name;
    while let Some(stripped) = name.strip_prefix(b"_") {
        name = stripped;
    }
    matches!(
        name,
        b"stack_chk_fail"
            | b"stack_chk_guard"
            | b"stack_chk_fail_local"
            | b"security_check_cookie"
            | b"security_cookie"
            | b"report_gsfailure"
    )
}

/// Consultas sin efecto: `NotStripped` si hay `.symtab` o símbolos; `Stripped` para formatos soportados sin símbolos; `Unknown` para formatos desconocidos.
fn symbols_status<'data, R: ReadRef<'data>>(
    object: &object::File<'data, R>,
    sections: &[SectionInfo],
) -> SymbolStatus {
    symbols_status_from(
        sections.iter().any(|section| section.name == ".symtab"),
        object.symbols().next().is_some(),
        object.format(),
    )
}

/// Consultas sin efecto: `NotStripped` si hay `.symtab` o símbolos; `Stripped` para formatos soportados sin símbolos; `Unknown` para formatos desconocidos.
fn symbols_status_from(has_symtab: bool, has_symbols: bool, format: BinaryFormat) -> SymbolStatus {
    if has_symtab || has_symbols {
        return SymbolStatus::NotStripped;
    }
    match format {
        BinaryFormat::Elf
        | BinaryFormat::Pe
        | BinaryFormat::MachO
        | BinaryFormat::Coff
        | BinaryFormat::Xcoff => SymbolStatus::Stripped,
        _ => SymbolStatus::Unknown,
    }
}

/// - Requiere: el objeto y la configuración.
/// - Asegura: para ELF32 o ELF64 delega en `extract_elf_metadata`; para otros formatos devuelve `None`.
/// - Modifica: el vector de advertencias.
/// - Puede pasar: `None` si no es ELF.
/// - No puede pasar: panic.
/// - Invariante: no aplica.
fn elf_metadata<'data, R: ReadRef<'data>>(
    object: &object::File<'data, R>,
    config: &HeadersConfig,
    warnings: &mut Vec<String>,
) -> Option<ElfMetadata> {
    match object {
        object::File::Elf32(file) => Some(extract_elf_metadata(file, config, warnings)),
        object::File::Elf64(file) => Some(extract_elf_metadata(file, config, warnings)),
        _ => None,
    }
}

/// - Requiere: un ELF ya parseado.
/// - Asegura: lee el intérprete, hasta `max_needed_libraries` bibliotecas requeridas, el total de entradas, el soname y las advertencias acotadas por `max_warnings`.
/// - Modifica: el vector de advertencias.
/// - Puede pasar: advertencias por entradas ilegibles; truncamiento si hay más bibliotecas que el tope.
/// - No puede pasar: panic por offsets inválidos; guardar más bibliotecas que el tope; superar el tope de advertencias más el resumen.
/// - Invariante: lo establece en el valor de retorno.
fn extract_elf_metadata<'data, Elf, R>(
    file: &ElfFile<'data, Elf, R>,
    config: &HeadersConfig,
    warnings: &mut Vec<String>,
) -> ElfMetadata
where
    Elf: FileHeader,
    R: ReadRef<'data>,
{
    let endian = file.endian();
    let mut metadata = ElfMetadata::default();

    for header in file.elf_program_headers() {
        match header.interpreter(endian, file.data()) {
            Ok(Some(interpreter)) => {
                if metadata.interpreter.is_none() {
                    metadata.interpreter = Some(String::from_utf8_lossy(interpreter).into_owned());
                }
            }
            Ok(None) => {}
            Err(error) => push_warning(
                warnings,
                config,
                format!("No se pudo leer PT_INTERP: {error}"),
            ),
        }
    }

    match file.elf_section_table().dynamic_table(endian, file.data()) {
        Ok(table) => {
            for entry in table.iter() {
                match entry.tag {
                    object::elf::DT_NEEDED => {
                        metadata.total_needed_libraries =
                            metadata.total_needed_libraries.saturating_add(1);
                        if metadata.needed_libraries.len() >= config.max_needed_libraries {
                            metadata.needed_libraries_truncated = true;
                            continue;
                        }
                        match table.string(entry) {
                            Ok(library) => metadata
                                .needed_libraries
                                .push(String::from_utf8_lossy(library).into_owned()),
                            Err(error) => push_warning(
                                warnings,
                                config,
                                format!("No se pudo leer una biblioteca requerida: {error}"),
                            ),
                        }
                    }
                    object::elf::DT_SONAME => match table.string(entry) {
                        Ok(soname) => {
                            metadata.soname = Some(String::from_utf8_lossy(soname).into_owned());
                        }
                        Err(error) => push_warning(
                            warnings,
                            config,
                            format!("No se pudo leer DT_SONAME: {error}"),
                        ),
                    },
                    _ => {}
                }
            }
        }
        Err(error) => push_warning(
            warnings,
            config,
            format!("No se pudo leer la tabla dinámica ELF: {error}"),
        ),
    }

    metadata.needed_libraries.sort_unstable();
    metadata.needed_libraries.dedup();

    if metadata.needed_libraries_truncated {
        push_warning(
            warnings,
            config,
            format!(
                "Bibliotecas requeridas truncadas: {} de {} (max_needed_libraries = {}).",
                metadata.needed_libraries.len(),
                metadata.total_needed_libraries,
                config.max_needed_libraries
            ),
        );
    }

    metadata
}

/// Consultas sin efecto sobre datos del parser: mapean a los tipos propios, sin panic. `import_version` solo devuelve versión para ELF. `export_target` conserva el destino real o `Unknown`.
fn name_or_ordinal(name: NameOrOrdinal<&[u8]>) -> String {
    match name {
        NameOrOrdinal::Name(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        NameOrOrdinal::Ordinal(ordinal) => format!("#{ordinal}"),
    }
}

/// Consultas sin efecto: traducen valores del parser a los tipos o etiquetas del dominio. No fallan.
fn endianness(value: ObjectEndianness) -> Endianness {
    match value {
        ObjectEndianness::Little => Endianness::Little,
        ObjectEndianness::Big => Endianness::Big,
    }
}

/// Consultas sin efecto: traducen valores del parser a los tipos o etiquetas del dominio. No fallan.
fn format_label(format: BinaryFormat) -> &'static str {
    match format {
        BinaryFormat::Coff => "COFF",
        BinaryFormat::Elf => "ELF",
        BinaryFormat::MachO => "Mach-O",
        BinaryFormat::Pe => "PE",
        BinaryFormat::Wasm => "WebAssembly",
        BinaryFormat::Xcoff => "XCOFF",
        _ => "Desconocido",
    }
}

/// Consultas sin efecto: traducen valores del parser a los tipos o etiquetas del dominio. No fallan.
fn architecture_label(architecture: Architecture) -> String {
    match architecture {
        Architecture::Unknown => "Desconocida",
        Architecture::Aarch64 | Architecture::Aarch64_Ilp32 => "ARM64 (AArch64)",
        Architecture::Arm => "ARM",
        Architecture::I386 => "x86 (32 bits)",
        Architecture::X86_64 | Architecture::X86_64_X32 => "x86-64",
        Architecture::LoongArch32 => "LoongArch 32",
        Architecture::LoongArch64 => "LoongArch 64",
        Architecture::Mips => "MIPS",
        Architecture::Mips64 | Architecture::Mips64_N32 => "MIPS 64",
        Architecture::PowerPc => "PowerPC",
        Architecture::PowerPc64 => "PowerPC 64",
        Architecture::Riscv32 => "RISC-V 32",
        Architecture::Riscv64 => "RISC-V 64",
        Architecture::S390x => "s390x",
        Architecture::Wasm32 => "WebAssembly 32",
        Architecture::Wasm64 => "WebAssembly 64",
        other => return format!("{other:?}"),
    }
    .to_owned()
}

/// Consultas sin efecto: traducen valores del parser a los tipos o etiquetas del dominio. No fallan.
fn object_kind_label(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Relocatable => "Objeto enlazable",
        ObjectKind::Executable => "Ejecutable",
        ObjectKind::Dynamic => "Biblioteca compartida",
        ObjectKind::Core => "Volcado de memoria",
        _ => "Desconocido",
    }
}

/// Consultas sin efecto: traducen valores del parser a los tipos o etiquetas del dominio. No fallan.
fn section_kind_label(kind: SectionKind) -> &'static str {
    match kind {
        SectionKind::Unknown => "Desconocida",
        SectionKind::Text => "Código",
        SectionKind::Data => "Datos",
        SectionKind::ReadOnlyData | SectionKind::ReadOnlyDataWithRel => "Datos de solo lectura",
        SectionKind::ReadOnlyString => "Strings de solo lectura",
        SectionKind::UninitializedData => "Datos sin inicializar",
        SectionKind::Tls => "TLS",
        SectionKind::UninitializedTls => "TLS sin inicializar",
        SectionKind::TlsVariables => "Variables TLS",
        SectionKind::OtherString => "Strings",
        SectionKind::Other => "Otra",
        SectionKind::Debug => "Depuración",
        SectionKind::DebugString => "Strings de depuración",
        SectionKind::Linker => "Enlazador",
        SectionKind::Note => "Nota",
        SectionKind::Metadata => "Metadatos",
        _ => "Desconocida",
    }
}

// ========================================================================================================================
// ========================================================================================================================
// ========================================================================================================================
// ========================================================================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use object::read::NameOrOrdinal;
    use std::path::PathBuf;

    fn temp_file(label: &str, bytes: &[u8]) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "watchbin-headers-{label}-{}.tmp",
            std::process::id()
        ));
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn analyze_path(path: &std::path::Path) -> Result<HeadersReport, HeadersError> {
        analyze_path_with(path, &HeadersConfig::default())
    }

    fn analyze_path_with(
        path: &std::path::Path,
        config: &HeadersConfig,
    ) -> Result<HeadersReport, HeadersError> {
        let file = File::open(path).map_err(HeadersError::io)?;
        let cancelled = AtomicBool::new(false);
        analyze_opened(file, config, &cancelled, &mut |_| true)
    }

    /// COFF mínimo con `section_count` cabeceras de sección y sin datos.
    fn synthetic_coff(section_count: u16) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&0x8664u16.to_le_bytes()); // machine x86-64
        data.extend_from_slice(&section_count.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes()); // timestamp
        data.extend_from_slice(&0u32.to_le_bytes()); // pointer to symbols
        data.extend_from_slice(&0u32.to_le_bytes()); // number of symbols
        data.extend_from_slice(&0u16.to_le_bytes()); // optional header size
        data.extend_from_slice(&0u16.to_le_bytes()); // characteristics

        for index in 0..section_count {
            let name = format!(".s{index}");
            let mut short_name = [0u8; 8];
            let bytes = name.as_bytes();
            let len = bytes.len().min(short_name.len());
            short_name[..len].copy_from_slice(&bytes[..len]);
            data.extend_from_slice(&short_name);
            data.extend_from_slice(&0u32.to_le_bytes()); // virtual size
            data.extend_from_slice(&(u32::from(index) * 0x1000).to_le_bytes()); // address
            data.extend_from_slice(&0u32.to_le_bytes()); // raw size
            data.extend_from_slice(&0u32.to_le_bytes()); // raw pointer
            data.extend_from_slice(&0u32.to_le_bytes()); // relocations pointer
            data.extend_from_slice(&0u32.to_le_bytes()); // line numbers pointer
            data.extend_from_slice(&0u16.to_le_bytes()); // relocations count
            data.extend_from_slice(&0u16.to_le_bytes()); // line numbers count
            data.extend_from_slice(&0x6000_0020u32.to_le_bytes()); // code | read | exec
        }

        data
    }

    #[test]
    fn analyzes_the_current_executable() {
        let path = std::env::current_exe().unwrap();
        let report = analyze_path(&path).expect("el binario de test debería ser analizable");

        assert!(!report.format.is_empty());
        assert!(!report.architecture.is_empty());
        assert!(!report.sections.is_empty());
        assert!(report.sections.iter().any(|s| s.file_offset.is_some()));
        assert_eq!(
            report.is_64,
            std::mem::size_of::<usize>() == std::mem::size_of::<u64>()
        );

        if report.format == "ELF" {
            assert!(report.elf.is_some());
            assert!(report.sections.iter().all(|s| s.permissions.is_some()));
            assert_ne!(report.protections.pie, PieStatus::Unknown);
            assert_ne!(report.protections.nx, NxStatus::Unknown);
            assert_ne!(report.protections.relro, RelroStatus::Unknown);
            assert_eq!(report.protections.symbols, SymbolStatus::NotStripped);
            assert!(
                report
                    .protections
                    .executable_sections
                    .iter()
                    .any(|name| name == ".text")
            );
            assert!(!report.protections.executable_segments.is_empty());
        }
    }

    /// ELF64 mínimo con `segment_count` PT_LOAD RWX y `needed_count` DT_NEEDED.
    fn synthetic_elf_with_segments_and_needed(segment_count: u16, needed_count: usize) -> Vec<u8> {
        fn put_u16(data: &mut Vec<u8>, value: u16) {
            data.extend_from_slice(&value.to_le_bytes());
        }
        fn put_u32(data: &mut Vec<u8>, value: u32) {
            data.extend_from_slice(&value.to_le_bytes());
        }
        fn put_u64(data: &mut Vec<u8>, value: u64) {
            data.extend_from_slice(&value.to_le_bytes());
        }
        fn align8(value: u64) -> u64 {
            (value.saturating_add(7)) & !7
        }

        let mut strtab = Vec::new();
        let mut dynamic = Vec::new();
        for index in 0..needed_count {
            let name = format!("lib{index}.so\0");
            dynamic.extend_from_slice(&1i64.to_le_bytes()); // DT_NEEDED
            dynamic.extend_from_slice(&(strtab.len() as u64).to_le_bytes());
            strtab.extend_from_slice(name.as_bytes());
        }
        dynamic.extend_from_slice(&0i64.to_le_bytes()); // DT_NULL
        dynamic.extend_from_slice(&0u64.to_le_bytes());

        let mut shstrtab = vec![0u8];
        let dynamic_name = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".dynamic\0");
        let dynstr_name = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".dynstr\0");
        let shstrtab_name = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");

        let phoff = 64u64;
        let strtab_off = phoff + u64::from(segment_count) * 56;
        let dyn_off = align8(strtab_off + strtab.len() as u64);
        let shstr_off = align8(dyn_off + dynamic.len() as u64);
        let shoff = align8(shstr_off + shstrtab.len() as u64);

        let mut data = Vec::new();
        data.extend_from_slice(b"\x7fELF");
        data.push(2); // 64 bits
        data.push(1); // little-endian
        data.push(1); // versión
        data.extend_from_slice(&[0u8; 9]);
        put_u16(&mut data, 3); // ET_DYN
        put_u16(&mut data, 62); // EM_X86_64
        put_u32(&mut data, 1); // versión
        put_u64(&mut data, 0); // entry
        put_u64(&mut data, phoff);
        put_u64(&mut data, shoff);
        put_u32(&mut data, 0); // flags
        put_u16(&mut data, 64); // ehsize
        put_u16(&mut data, 56); // phentsize
        put_u16(&mut data, segment_count);
        put_u16(&mut data, 64); // shentsize
        put_u16(&mut data, 4); // shnum
        put_u16(&mut data, 3); // shstrndx

        for index in 0..segment_count {
            put_u32(&mut data, 1); // PT_LOAD
            put_u32(&mut data, 7); // R | W | X
            put_u64(&mut data, 0); // offset
            put_u64(&mut data, u64::from(index) * 0x1000);
            put_u64(&mut data, u64::from(index) * 0x1000);
            put_u64(&mut data, 0); // filesz
            put_u64(&mut data, 0x1000);
            put_u64(&mut data, 0x1000);
        }

        data.extend_from_slice(&strtab);
        data.resize(dyn_off as usize, 0);
        data.extend_from_slice(&dynamic);
        data.resize(shstr_off as usize, 0);
        data.extend_from_slice(&shstrtab);
        data.resize(shoff as usize, 0);

        // Sección 0: nula.
        data.resize(data.len() + 64, 0);
        // Sección 1: SHT_DYNAMIC enlazada a la sección 2.
        put_u32(&mut data, dynamic_name);
        put_u32(&mut data, 6);
        put_u64(&mut data, 0);
        put_u64(&mut data, 0);
        put_u64(&mut data, dyn_off);
        put_u64(&mut data, dynamic.len() as u64);
        put_u32(&mut data, 2);
        put_u32(&mut data, 0);
        put_u64(&mut data, 8);
        put_u64(&mut data, 16);
        // Sección 2: SHT_STRTAB de la tabla dinámica.
        put_u32(&mut data, dynstr_name);
        put_u32(&mut data, 3);
        put_u64(&mut data, 0);
        put_u64(&mut data, 0);
        put_u64(&mut data, strtab_off);
        put_u64(&mut data, strtab.len() as u64);
        put_u32(&mut data, 0);
        put_u32(&mut data, 0);
        put_u64(&mut data, 1);
        put_u64(&mut data, 0);
        // Sección 3: SHT_STRTAB con nombres de secciones.
        put_u32(&mut data, shstrtab_name);
        put_u32(&mut data, 3);
        put_u64(&mut data, 0);
        put_u64(&mut data, 0);
        put_u64(&mut data, shstr_off);
        put_u64(&mut data, shstrtab.len() as u64);
        put_u32(&mut data, 0);
        put_u32(&mut data, 0);
        put_u64(&mut data, 1);
        put_u64(&mut data, 0);

        data
    }

    /// COFF mínimo con un único símbolo en la tabla de símbolos.
    fn synthetic_coff_with_symbol(name: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&0x8664u16.to_le_bytes()); // machine
        data.extend_from_slice(&0u16.to_le_bytes()); // sections
        data.extend_from_slice(&0u32.to_le_bytes()); // timestamp
        data.extend_from_slice(&20u32.to_le_bytes()); // symbol table offset
        data.extend_from_slice(&1u32.to_le_bytes()); // symbol count
        data.extend_from_slice(&0u16.to_le_bytes()); // optional header size
        data.extend_from_slice(&0u16.to_le_bytes()); // characteristics

        let mut name_field = [0u8; 8];
        let mut string_table = Vec::new();
        if name.len() <= 8 {
            name_field[..name.len()].copy_from_slice(name);
        } else {
            // Nombre largo: ceros + offset dentro de la string table.
            name_field[4..].copy_from_slice(&4u32.to_le_bytes());
            string_table.extend_from_slice(name);
            string_table.push(0);
        }

        data.extend_from_slice(&name_field);
        data.extend_from_slice(&0u32.to_le_bytes()); // value
        data.extend_from_slice(&0i16.to_le_bytes()); // section number
        data.extend_from_slice(&0u16.to_le_bytes()); // type
        data.push(2); // storage class external
        data.push(0); // auxiliary symbols
        data.extend_from_slice(&((4 + string_table.len()) as u32).to_le_bytes());
        data.extend_from_slice(&string_table);
        data
    }

    #[test]
    fn many_segments_and_needed_libraries_are_capped() {
        let data = synthetic_elf_with_segments_and_needed(2000, 5000);
        let path = temp_file("elf-capped", &data);
        let config = HeadersConfig {
            max_segments: 4,
            max_needed_libraries: 3,
            ..HeadersConfig::default()
        };

        let report =
            analyze_path_with(&path, &config).expect("el ELF sintético debería analizarse");
        let _ = std::fs::remove_file(path);

        assert_eq!(report.protections.executable_segments.len(), 4);
        assert_eq!(report.protections.total_executable_segments, 2000);
        assert!(report.protections.executable_segments_truncated);
        assert_eq!(report.protections.wx_segments.len(), 4);
        assert_eq!(report.protections.total_wx_segments, 2000);
        assert!(report.protections.wx_segments_truncated);

        let elf = report.elf.expect("debería haber metadatos ELF");
        assert_eq!(elf.needed_libraries.len(), 3);
        assert_eq!(elf.total_needed_libraries, 5000);
        assert!(elf.needed_libraries_truncated);
        assert!(report.truncated);
    }

    #[test]
    fn canary_scope_is_honest() {
        let data = synthetic_coff_with_symbol(b"not_a_canary");
        let path = temp_file("canary-scope", &data);

        let partial =
            analyze_path_with(&path, &HeadersConfig::default()).expect("COFF sintético válido");
        assert_eq!(partial.protections.stack_canary, CanaryStatus::Unknown);

        let complete = analyze_path_with(
            &path,
            &HeadersConfig {
                include_imports: true,
                include_exports: true,
                ..HeadersConfig::default()
            },
        )
        .expect("COFF sintético válido");
        assert_eq!(complete.protections.stack_canary, CanaryStatus::Absent);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn canary_is_present_when_symbols_contain_stack_check() {
        let data = synthetic_coff_with_symbol(b"__stack_chk_fail");
        let path = temp_file("canary-present", &data);

        let report =
            analyze_path_with(&path, &HeadersConfig::default()).expect("COFF sintético válido");
        let _ = std::fs::remove_file(path);

        assert_eq!(report.protections.stack_canary, CanaryStatus::Present);
    }

    #[test]
    fn base_scope_does_not_request_imports_or_exports() {
        let path = std::env::current_exe().unwrap();
        let report = analyze_path(&path).expect("el binario de test debería ser analizable");

        assert!(report.imports.is_empty());
        assert!(report.exports.is_empty());
        assert_eq!(report.total_imports, None);
        assert_eq!(report.total_exports, None);
        assert!(!report.imports_truncated);
        assert!(!report.exports_truncated);
        assert!(report.total_sections >= report.sections.len());
    }

    #[test]
    fn large_synthetic_coff_respects_max_sections() {
        let data = synthetic_coff(2000);
        let path = temp_file("coff-capped", &data);
        let config = HeadersConfig {
            max_sections: 8,
            ..HeadersConfig::default()
        };

        let report =
            analyze_path_with(&path, &config).expect("el COFF sintético debería analizarse");
        let _ = std::fs::remove_file(path);

        assert_eq!(report.total_sections, 2000);
        assert_eq!(report.sections.len(), 8);
        assert!(report.sections_truncated);
        assert!(report.truncated);
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("Secciones truncadas"))
        );
    }

    #[test]
    fn import_and_export_tables_respect_caps() {
        let path = std::env::current_exe().unwrap();
        let config = HeadersConfig {
            max_imports: 1,
            max_exports: 1,
            include_imports: true,
            include_exports: true,
            ..HeadersConfig::default()
        };

        let report =
            analyze_path_with(&path, &config).expect("el binario de test debería ser analizable");

        assert!(report.imports.len() <= 1);
        assert!(report.exports.len() <= 1);
        assert!(report.total_imports.is_some());
        assert!(report.total_exports.is_some());
        assert!(report.total_sections >= report.sections.len());
    }

    #[test]
    fn detects_stack_canary_names_across_formats() {
        let names: &[&[u8]] = &[
            b"__stack_chk_fail",
            b"__stack_chk_guard",
            b"___stack_chk_fail",
            b"__stack_chk_fail_local",
            b"__security_check_cookie",
            b"__security_cookie",
            b"__report_gsfailure",
        ];
        for name in names {
            assert!(is_canary_name(name), "no detectó {:?}", name);
        }

        assert!(!is_canary_name(b"memcpy"));
        assert!(!is_canary_name(b""));
    }

    #[test]
    fn maps_canary_observability() {
        assert_eq!(canary_status_from(true, false), CanaryStatus::Present);
        assert_eq!(canary_status_from(false, true), CanaryStatus::Absent);
        assert_eq!(canary_status_from(false, false), CanaryStatus::Unknown);
    }

    #[test]
    fn maps_elf_pie_status() {
        assert_eq!(
            elf_pie_status(object::elf::ET_EXEC, false, 0x1000),
            PieStatus::Disabled
        );
        assert_eq!(
            elf_pie_status(object::elf::ET_DYN, true, 0),
            PieStatus::Enabled
        );
        assert_eq!(
            elf_pie_status(object::elf::ET_DYN, false, 0x1000),
            PieStatus::Enabled
        );
        assert_eq!(
            elf_pie_status(object::elf::ET_DYN, false, 0),
            PieStatus::SharedLibrary
        );
        assert_eq!(
            elf_pie_status(object::elf::ET_REL, false, 0),
            PieStatus::NotApplicable
        );
        assert_eq!(
            elf_pie_status(object::elf::ET_CORE, false, 0),
            PieStatus::NotApplicable
        );
    }

    #[test]
    fn maps_nx_status() {
        assert_eq!(nx_status(Some(false), true), NxStatus::Enabled);
        assert_eq!(nx_status(Some(true), true), NxStatus::Disabled);
        assert_eq!(nx_status(None, true), NxStatus::NotIndicated);
        assert_eq!(nx_status(None, false), NxStatus::NotApplicable);
        assert_eq!(nx_status(Some(true), false), NxStatus::NotApplicable);
    }

    #[test]
    fn maps_relro_status() {
        assert_eq!(relro_status(true, true, true), RelroStatus::Full);
        assert_eq!(relro_status(true, false, true), RelroStatus::Partial);
        assert_eq!(relro_status(false, false, true), RelroStatus::None);
        assert_eq!(
            relro_status(false, false, false),
            RelroStatus::NotApplicable
        );
    }

    #[test]
    fn maps_symbol_presence() {
        assert_eq!(
            symbols_status_from(true, false, BinaryFormat::Elf),
            SymbolStatus::NotStripped
        );
        assert_eq!(
            symbols_status_from(false, true, BinaryFormat::Elf),
            SymbolStatus::NotStripped
        );
        assert_eq!(
            symbols_status_from(false, false, BinaryFormat::Elf),
            SymbolStatus::Stripped
        );
        assert_eq!(
            symbols_status_from(false, false, BinaryFormat::Pe),
            SymbolStatus::Stripped
        );
        assert_eq!(
            symbols_status_from(false, false, BinaryFormat::Wasm),
            SymbolStatus::Unknown
        );
    }

    #[test]
    fn maps_endianness_and_elf_permissions() {
        assert_eq!(endianness(ObjectEndianness::Little), Endianness::Little);
        assert_eq!(endianness(ObjectEndianness::Big), Endianness::Big);

        let wx = section_permissions(
            SectionFlags::Elf {
                sh_type: object::elf::SHT_PROGBITS,
                sh_flags: object::elf::SHF_ALLOC
                    | object::elf::SHF_WRITE
                    | object::elf::SHF_EXECINSTR,
            },
            0,
            &[],
        )
        .expect("ELF siempre expone flags de sección");

        assert!(wx.read);
        assert!(wx.write);
        assert!(wx.execute);
        assert!(wx.is_wx());
    }

    #[test]
    fn maps_coff_permissions_and_unknown_formats() {
        let permissions = section_permissions(
            SectionFlags::Coff {
                characteristics: object::pe::IMAGE_SCN_MEM_READ | object::pe::IMAGE_SCN_MEM_EXECUTE,
            },
            0,
            &[],
        )
        .expect("COFF expone characteristics");

        assert!(permissions.read);
        assert!(!permissions.write);
        assert!(permissions.execute);
        assert!(!permissions.is_wx());

        assert_eq!(section_permissions(SectionFlags::None, 0, &[]), None);
    }

    #[test]
    fn maps_macho_section_permissions_from_containing_segment() {
        let segments = [(
            0x1000,
            0x100,
            SectionPermissions {
                read: true,
                write: true,
                execute: true,
            },
        )];

        assert_eq!(
            find_macho_segment_permissions(0x1050, &segments),
            Some(SectionPermissions {
                read: true,
                write: true,
                execute: true,
            })
        );
        assert_eq!(find_macho_segment_permissions(0x2000, &segments), None);
    }

    #[test]
    fn maps_export_targets() {
        assert_eq!(
            export_target(ExportTarget::Address { address: 0x1234 }),
            ExportTargetInfo::Address(0x1234)
        );
        assert_eq!(
            export_target(ExportTarget::Absolute { value: 0x10 }),
            ExportTargetInfo::Absolute(0x10)
        );
        assert_eq!(
            export_target(ExportTarget::Tls { offset: 0x20 }),
            ExportTargetInfo::Tls(0x20)
        );
        assert_eq!(
            export_target(ExportTarget::TlvDescriptor { address: 0x30 }),
            ExportTargetInfo::TlvDescriptor(0x30)
        );
        assert_eq!(
            export_target(ExportTarget::Resolver {
                resolver: 0x10,
                stub: Some(0x20),
            }),
            ExportTargetInfo::Resolver {
                resolver: 0x10,
                stub: Some(0x20),
            }
        );
        assert_eq!(
            export_target(ExportTarget::Reexport {
                library: b"libc.so.6",
                name: NameOrOrdinal::Name(b"puts"),
            }),
            ExportTargetInfo::Reexport {
                library: String::from("libc.so.6"),
                name: String::from("puts"),
            }
        );
    }

    #[test]
    fn reads_elf_import_version_and_weak_flag() {
        let flags = ImportFlags::Elf {
            st_info: object::elf::SymbolInfo(0x12),
            st_other: object::elf::SymbolOther(0),
            version: Some(b"GLIBC_2.2.5"),
        };

        assert_eq!(import_version(flags).as_deref(), Some("GLIBC_2.2.5"));
        assert_eq!(import_version(ImportFlags::None), None);
    }

    #[test]
    fn job_exposes_generation_and_cancels_on_drop() {
        let path = std::env::current_exe().unwrap();
        let job = HeadersJob::spawn(&path, HeadersConfig::default(), 7)
            .expect("el ejecutable de test debería abrir");
        assert_eq!(job.generation(), 7);

        let flag = Arc::clone(&job.cancelled);
        drop(job);
        assert!(flag.load(Ordering::Acquire));
    }

    #[test]
    fn job_emits_progress_and_final_result() {
        let path = std::env::current_exe().unwrap();
        let mut job = HeadersJob::spawn(&path, HeadersConfig::default(), 1)
            .expect("el ejecutable de test debería abrir");

        let mut stages = Vec::new();
        let mut finished = None;
        for _ in 0..400 {
            match job.poll() {
                Some(HeadersEvent::Progress(progress)) => stages.push(progress.stage),
                Some(HeadersEvent::Finished(result)) => {
                    finished = Some(result);
                    break;
                }
                None => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }

        let report = finished
            .expect("debería llegar el evento final")
            .expect("debería analizar el ejecutable de test");
        assert!(!report.sections.is_empty());
        assert!(stages.contains(&HeadersStage::Sections));
    }

    #[test]
    fn job_rejects_missing_file_and_directory() {
        let missing = std::env::temp_dir().join(format!(
            "watchbin-headers-job-missing-{}.tmp",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&missing);

        assert!(HeadersJob::spawn(&missing, HeadersConfig::default(), 0).is_err());
        assert!(HeadersJob::spawn(&std::env::temp_dir(), HeadersConfig::default(), 0).is_err());
    }

    #[test]
    fn rejects_plain_text_as_unsupported() {
        let path = temp_file("text", b"esto no es un binario");
        let error = analyze_path(&path).unwrap_err();

        assert_eq!(error.kind, HeadersErrorKind::Format);
        assert!(!error.detail.is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn rejects_missing_file_as_io_error() {
        let path = std::env::temp_dir().join(format!(
            "watchbin-headers-missing-{}.tmp",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);

        let error = analyze_path(&path).unwrap_err();

        assert_eq!(error.kind, HeadersErrorKind::Io);
    }

    #[test]
    fn rejects_truncated_elf_without_panicking() {
        let path = temp_file("truncated", b"\x7fELF\x02\x01\x01");
        let error = analyze_path(&path).unwrap_err();

        assert_eq!(error.kind, HeadersErrorKind::Format);
        let _ = std::fs::remove_file(path);
    }
}
