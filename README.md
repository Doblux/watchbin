# watchbin

Herramienta Blue Team de escritorio, escrita en Rust (`eframe`/`egui`), para analizar binarios sospechosos de forma estática y local. Calcula hashes, lee cabeceras y estructura, extrae strings y mide la entropía, y lo muestra en una GUI con pestañas.

La muestra **nunca se ejecuta**: solo se leen sus bytes. La aplicación no hace requests ni sube archivos; las consultas externas son enlaces con el hash que abre el usuario.

## Estado actual

**Implementado:**
- Selección de archivo con diálogo nativo (`rfd`) o ruta escrita a mano, preservando `PathBuf` (incluidas rutas no UTF-8 en Unix). Validación previa de existencia, archivo regular y legibilidad.
- Pipeline asíncrono: cuatro análisis independientes (hashes, cabeceras, strings, entropía), cada uno en su hilo, con generación para descartar resultados viejos, cancelación cooperativa (`Arc<AtomicBool>`) y drenado acotado de eventos por frame. Cada pestaña muestra su resultado apenas termina su módulo.
- **Resumen**: nombre, ruta y tamaño; `SHA-256`, `SHA-1` y `MD5` (una sola lectura por bloques de 64 KiB) con botón de copiar; y enlaces de consulta por hash (VirusTotal, MalwareBazaar, Hybrid Analysis, MetaDefender Cloud, MalShare), generados sin red.
- **Cabeceras**: ELF, PE, Mach-O, COFF y XCOFF. Formato, arquitectura, tipo, punto de entrada, secciones, imports y exports, y protecciones (PIE/ASLR, NX/DEP, stack canary, RELRO, símbolos, regiones ejecutables y WX/RWX). Las listas tienen tope e indican "X de Y"; el canary figura como "Desconocido" cuando el alcance es parcial.
- **Strings**: extracción de strings únicas con filtro, largo mínimo, topes de cantidad y de bytes escaneados, y tabla virtualizada.
- **Entropía**: global y por ventana (4096 bytes), umbral de 7.2 bits/byte, evaluación general, gráfico y tabla filtrable. Es una heurística, no un veredicto.
- **Robustez**: sin `unsafe`, sin `unwrap`/`expect` en código de producción, y topes con flags de truncamiento en todo lo que crece con el archivo.
- **Interfaz**: barra superior, pestañas (Resumen, Cabeceras, Strings, Entropía, Dinámico), barra de estado, tablas virtualizadas, copia al portapapeles e hipervínculos clicables.

**Pendiente:**
- **Hallazgos e indicadores** (`StaticReport.findings`): modelo tipado con severidad, confianza y evidencia, y clasificador estructural de packers y protectores. Hoy la sección del Resumen es un placeholder.
- **Información extendida de archivo** (`src/static_analysis/file_info.rs`): detección de tipo por magic bytes.
- **Entropía por sección.**
- **Reglas YARA** (`yara-x`): sujeto a aprobar la dependencia.
- **Exportar el informe** (JSON).
- **Análisis dinámico** (`src/dynamic_analysis/`): fuera del build hasta definir un aislamiento en VM. La pestaña está deshabilitada.

## Estructura

- `src/main.rs`: arranque de `eframe` y montaje de `WatchbinGui`.
- `src/app.rs`: estado de la aplicación (`WatchbinApp`, `AnalysisState`), ciclo de vida de los trabajos y aplicación de resultados. No depende de la UI.
- `src/static_analysis/`:
  - `hash.rs`: hashes criptográficos cancelables (`HashJob`, `FileHashes`).
  - `headers.rs`: cabeceras, estructura y protecciones con `object` (`HeadersReport`).
  - `strings.rs`: extracción de strings con filtros y topes.
  - `entropy.rs`: entropía global y por ventana.
  - `file_info.rs`: metadatos básicos del archivo (`FileInfo`).
  - `lookup_links.rs`: enlaces de consulta por hash (`LookupLink`, `build_lookup_links`).
  - `report.rs`: reporte acumulativo (`StaticReport`).
- `src/ui/`: presentación (`WatchbinGui`, `UiState`, `top_bar`, `status_bar` y una pestaña por archivo en `tabs/`).
- `src/dynamic_analysis/`: vacío y fuera del build.
- `AGENTS.md`: reglas de seguridad, arquitectura y convenciones para quien (o lo que) programe en el repo.

## Compilación y verificación

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo run
```