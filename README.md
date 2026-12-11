# watchbin

Aplicación de escritorio en Rust (`eframe`/`egui`) para inspeccionar y analizar archivos binarios.

## Estado actual

**Implementado hoy:**
- Selección de archivos mediante diálogo nativo (`rfd`) o edición manual de ruta, preservando `PathBuf` (incluidas rutas no-UTF8 en Unix) cuando se elige desde el selector.
- Validación previa de existencia, archivo regular y legibilidad antes de iniciar el análisis.
- Cálculo asíncrono en segundo plano en una sola lectura por bloques de 64 KiB de:
  - `SHA-256`
  - `SHA-1`
  - `MD5`
  - Conteo exacto de bytes procesados (`FileInfo`).
- Cancelación cooperativa (`Arc<AtomicBool>`) al editar/cambiar el archivo o reiniciar un análisis.
- Interfaz modular con barra superior, barra de estado, escalado proporcional y copia al portapapeles de cada hash.

**Placeholders / pendientes:**
- **Información extendida de archivo** (`src/static_analysis/file_info.rs`): detección por magic bytes y formato (PE/ELF/Mach-O).
- **Cabeceras y estructura**: arquitectura, punto de entrada, tabla de secciones, imports y exports.
- **Strings**: extracción de cadenas ASCII/UTF-16LE (la pestaña ya cuenta con filtro, largo mínimo y renderizado virtualizado).
- **Entropía**: cálculo de entropía de Shannon global y por sección.
- **Análisis dinámico** (`src/dynamic_analysis/`): fuera del build activo hasta definir alcance.

## Estructura

- `src/main.rs`: arranque de `eframe` y montaje de `WatchbinGui`.
- `src/app.rs`: coordinador de estado de análisis (`WatchbinApp`, `AnalysisState`) y ciclo de vida de trabajos sin dependencias de UI.
- `src/static_analysis/`:
  - `hash.rs`: cálculo multihilo y cancelable de hashes criptográficos (`HashJob`, `FileHashes`, `HashOutcome`).
  - `file_info.rs`: metadatos básicos del archivo (`FileInfo`).
  - `report.rs`: reporte acumulativo (`StaticReport`).
- `src/ui/`: capas de presentación (`WatchbinGui`, `UiState`, `top_bar`, `status_bar` y pestañas en `tabs/`).

## Compilación y verificación

```bash
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test
cargo run
```
