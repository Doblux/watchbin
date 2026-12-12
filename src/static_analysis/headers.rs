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

/// Orden de bytes del binario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Endianness {
    #[default]
    Little,
    Big,
}

/// Información de cabeceras y estructura extraída de un binario.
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
    /// Protecciones detectables a partir de cabeceras, secciones y símbolos.
    pub protections: Protections,
    /// Metadatos adicionales disponibles solo para ELF.
    pub elf: Option<ElfMetadata>,
    /// Fallos parciales que no impidieron generar el reporte.
    pub warnings: Vec<String>,
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SectionPermissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl SectionPermissions {
    pub fn is_wx(self) -> bool {
        self.write && self.execute
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ImportInfo {
    pub library: String,
    pub name: String,
    pub version: Option<String>,
    pub weak: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExportInfo {
    pub name: String,
    pub target: ExportTargetInfo,
    pub weak: bool,
}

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

/// Metadatos ELF que el parser genérico no expone en las cabeceras comunes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ElfMetadata {
    pub interpreter: Option<String>,
    pub needed_libraries: Vec<String>,
    pub soname: Option<String>,
}

/// Protecciones del binario deducidas de sus cabeceras y símbolos.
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
    /// Secciones con escritura y ejecución simultáneas.
    pub wx_sections: Vec<String>,
    /// Segmentos con escritura y ejecución simultáneas.
    pub wx_segments: Vec<String>,
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CanaryStatus {
    /// Se encontraron símbolos o imports de stack canary.
    Present,
    /// Se revisaron símbolos/imports y no se encontraron indicios.
    Absent,
    #[default]
    Unknown,
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SymbolStatus {
    /// No se encontró tabla de símbolos.
    Stripped,
    /// El binario conserva tabla de símbolos.
    NotStripped,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadersError {
    pub kind: HeadersErrorKind,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadersErrorKind {
    Io,
    Format,
}

impl HeadersError {
    fn io(error: io::Error) -> Self {
        Self {
            kind: HeadersErrorKind::Io,
            detail: error.to_string(),
        }
    }

    fn format(error: impl fmt::Display) -> Self {
        Self {
            kind: HeadersErrorKind::Format,
            detail: error.to_string(),
        }
    }
}

impl fmt::Display for HeadersError {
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
        }
    }
}

impl std::error::Error for HeadersError {}

/// Lee formato, arquitectura, entrada, secciones, imports y exports.
/// El parser accede a las estructuras bajo demanda mediante `ReadCache`,
/// sin cargar el archivo completo en memoria.
pub fn analyze_headers(path: &Path) -> Result<HeadersReport, HeadersError> {
    let file = File::open(path).map_err(HeadersError::io)?;
    let cache = object::read::ReadCache::new(file);
    let object = object::File::parse(&cache).map_err(HeadersError::format)?;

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
    let sections = object
        .sections()
        .map(|section| {
            let name = match section.name_bytes() {
                Ok(bytes) => String::from_utf8_lossy(bytes).into_owned(),
                Err(_) => {
                    unnamed_sections += 1;
                    String::from("—")
                }
            };
            let file_offset = section.file_range().map(|(offset, _)| offset);

            SectionInfo {
                name,
                kind: section_kind_label(section.kind()),
                address: section.address(),
                size: section.size(),
                file_offset,
                align: section.align(),
                permissions: section_permissions(
                    section.flags(),
                    section.address(),
                    &macho_segments,
                ),
            }
        })
        .collect();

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
        protections: Protections::default(),
        elf: None,
        warnings: Vec::new(),
    };

    if unnamed_sections > 0 {
        report.warnings.push(format!(
            "{unnamed_sections} secciones tienen nombres ilegibles."
        ));
    }

    report
        .sections
        .sort_unstable_by(|a, b| a.address.cmp(&b.address).then_with(|| a.name.cmp(&b.name)));

    match object.imports() {
        Ok(imports) => {
            let mut skipped = 0usize;
            for import in imports {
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
            report.imports.sort_unstable();
            report.imports.dedup();
        }
        Err(error) => report
            .warnings
            .push(format!("No se pudieron leer los imports: {error}")),
    }

    match object.exports() {
        Ok(exports) => {
            let mut skipped = 0usize;
            for export in exports {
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
            report.exports.sort_unstable();
            report.exports.dedup();
        }
        Err(error) => report
            .warnings
            .push(format!("No se pudieron leer los exports: {error}")),
    }

    let protections =
        detect_protections(&object, &report.sections, &report.imports, &report.exports);
    report.protections = protections;

    if let Some(metadata) = elf_metadata(&object, &mut report.warnings) {
        report.elf = Some(metadata);
    }

    Ok(report)
}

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

fn find_macho_segment_permissions(
    address: u64,
    segments: &[(u64, u64, SectionPermissions)],
) -> Option<SectionPermissions> {
    segments
        .iter()
        .find(|(start, size, _)| address >= *start && address < start.saturating_add(*size))
        .map(|(_, _, permissions)| *permissions)
}

fn import_version(flags: ImportFlags<'_>) -> Option<String> {
    match flags {
        ImportFlags::Elf { version, .. } => {
            version.map(|version| String::from_utf8_lossy(version).into_owned())
        }
        _ => None,
    }
}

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

fn detect_protections<'data, R: ReadRef<'data>>(
    object: &object::File<'data, R>,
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
        stack_canary: canary_status(object, imports, exports),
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

    for segment in object.segments() {
        let permissions = segment.permissions();
        let name = segment.name().ok().flatten().unwrap_or("segmento");
        let label = format!(
            "{name} 0x{:x}-0x{:x}",
            segment.address(),
            segment.address().saturating_add(segment.size())
        );
        if permissions.executable() {
            protections.executable_segments.push(label.clone());
        }
        if permissions.writable() && permissions.executable() {
            protections.wx_segments.push(label);
        }
    }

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

fn canary_status<'data, R: ReadRef<'data>>(
    object: &object::File<'data, R>,
    imports: &[ImportInfo],
    exports: &[ExportInfo],
) -> CanaryStatus {
    let mut found = imports
        .iter()
        .any(|import| is_canary_name(import.name.as_bytes()))
        || exports
            .iter()
            .any(|export| is_canary_name(export.name.as_bytes()));
    let mut observable = !imports.is_empty() || !exports.is_empty();

    for symbol in object.symbols() {
        observable = true;
        if let Ok(name) = symbol.name_bytes() {
            found |= is_canary_name(name);
        }
    }

    canary_status_from(found, observable)
}

fn canary_status_from(found: bool, observable: bool) -> CanaryStatus {
    if found {
        CanaryStatus::Present
    } else if observable {
        CanaryStatus::Absent
    } else {
        CanaryStatus::Unknown
    }
}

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

fn elf_metadata<'data, R: ReadRef<'data>>(
    object: &object::File<'data, R>,
    warnings: &mut Vec<String>,
) -> Option<ElfMetadata> {
    match object {
        object::File::Elf32(file) => Some(extract_elf_metadata(file, warnings)),
        object::File::Elf64(file) => Some(extract_elf_metadata(file, warnings)),
        _ => None,
    }
}

fn extract_elf_metadata<'data, Elf, R>(
    file: &ElfFile<'data, Elf, R>,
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
            Err(error) => warnings.push(format!("No se pudo leer PT_INTERP: {error}")),
        }
    }

    match file.elf_section_table().dynamic_table(endian, file.data()) {
        Ok(table) => {
            for entry in table.iter() {
                match entry.tag {
                    object::elf::DT_NEEDED => match table.string(entry) {
                        Ok(library) => metadata
                            .needed_libraries
                            .push(String::from_utf8_lossy(library).into_owned()),
                        Err(error) => warnings
                            .push(format!("No se pudo leer una biblioteca requerida: {error}")),
                    },
                    object::elf::DT_SONAME => match table.string(entry) {
                        Ok(soname) => {
                            metadata.soname = Some(String::from_utf8_lossy(soname).into_owned());
                        }
                        Err(error) => {
                            warnings.push(format!("No se pudo leer DT_SONAME: {error}"));
                        }
                    },
                    _ => {}
                }
            }
        }
        Err(error) => warnings.push(format!("No se pudo leer la tabla dinámica ELF: {error}")),
    }

    metadata.needed_libraries.sort_unstable();
    metadata.needed_libraries.dedup();
    metadata
}

fn name_or_ordinal(name: NameOrOrdinal<&[u8]>) -> String {
    match name {
        NameOrOrdinal::Name(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        NameOrOrdinal::Ordinal(ordinal) => format!("#{ordinal}"),
    }
}

fn endianness(value: ObjectEndianness) -> Endianness {
    match value {
        ObjectEndianness::Little => Endianness::Little,
        ObjectEndianness::Big => Endianness::Big,
    }
}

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

fn object_kind_label(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Relocatable => "Objeto enlazable",
        ObjectKind::Executable => "Ejecutable",
        ObjectKind::Dynamic => "Biblioteca compartida",
        ObjectKind::Core => "Volcado de memoria",
        _ => "Desconocido",
    }
}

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

    #[test]
    fn analyzes_the_current_executable() {
        let path = std::env::current_exe().unwrap();
        let report = analyze_headers(&path).expect("el binario de test debería ser analizable");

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
            assert_ne!(report.protections.stack_canary, CanaryStatus::Unknown);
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
    fn rejects_plain_text_as_unsupported() {
        let path = temp_file("text", b"esto no es un binario");
        let error = analyze_headers(&path).unwrap_err();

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

        let error = analyze_headers(&path).unwrap_err();

        assert_eq!(error.kind, HeadersErrorKind::Io);
    }

    #[test]
    fn rejects_truncated_elf_without_panicking() {
        let path = temp_file("truncated", b"\x7fELF\x02\x01\x01");
        let error = analyze_headers(&path).unwrap_err();

        assert_eq!(error.kind, HeadersErrorKind::Format);
        let _ = std::fs::remove_file(path);
    }
}
