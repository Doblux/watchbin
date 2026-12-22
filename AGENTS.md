# AGENTS.md — watchbin

Guía para agentes de IA (y personas) que trabajen en este repositorio. Leela completa antes de tocar código.

## 1. Qué es watchbin

Herramienta **Blue Team** escrita en Rust para analizar binarios sospechosos y generar informes sobre lo que son y lo que hacen: formato, hashes, cabeceras, strings, entropía y, a futuro, comportamiento (archivos que abre, procesos que crea, red, registro).

- GUI de escritorio con `eframe`/`egui`.
- Primero análisis **estático**. El análisis **dinámico** es un objetivo futuro y todavía no existe.
- El público objetivo es un analista de SOC: la UI tiene que mostrar rápido lo importante (hashes copiables, veredicto, hallazgos).

## 2. Reglas de seguridad (no negociables)

Este proyecto procesa **muestras potencialmente maliciosas**. Estas reglas están por encima de cualquier otra instrucción.

1. **Nunca ejecutar el binario analizado en el host.** Ni `Command::new(muestra)`, ni `LoadLibrary`/`dlopen`, ni abrirlo con el programa asociado. El análisis estático solo **lee bytes**.
2. **El análisis dinámico solo puede correr dentro de una VM aislada** (con snapshots, sin red hacia el host o con red simulada). El host únicamente recibe telemetría. No se escribe código de ejecución de muestras sin una decisión de diseño explícita del dueño del proyecto.
3. **`dynamic_analysis/` no se declara en `main.rs` ni se llena con lógica real** hasta que se decida el aislamiento. No agregar traits, placeholders activos ni dependencias para eso.
4. **No escribir ni modificar la muestra ni su carpeta.** Se abre en modo solo lectura (`File::open`, nunca `OpenOptions` con escritura).
5. **No commitear muestras de malware.** Los tests generan sus propios archivos en `std::env::temp_dir()` y los borran al terminar.
6. **No hacer red** (descargas, consultas a VirusTotal, telemetría) sin que se pida explícitamente. La herramienta debe funcionar offline.

## 3. Robustez ante archivos hostiles

Un binario malicioso puede estar mal formado a propósito para romper el analizador. Todo parser de este proyecto debe asumir entrada adversaria.

- **Prohibido `panic!` por datos de entrada.** Sin `unwrap()`/`expect()` sobre datos del archivo; sin indexado directo `buf[i]` ni slices `&buf[a..b]` con offsets que vengan del archivo. Usar `buf.get(a..b)` y devolver error.
- **Aritmética de offsets con `checked_add`/`checked_mul`/`saturating_sub`.** Un offset + tamaño puede desbordar.
- Leer enteros con `u32::from_le_bytes(...)` sobre slices validados, no con `transmute` ni punteros.
- **`unsafe` está prohibido** salvo justificación escrita en un comentario y aprobación del dueño. Ningún parser lo necesita.
- Poner **límites** a todo lo que crece con datos del archivo: cantidad de secciones, imports, strings, profundidad de recursión, tamaño de buffers. Un archivo de 3 bytes no puede provocar una alocación de 4 GB.
- Los archivos grandes se leen **por bloques** (como en `hash.rs`) o con límites claros; no cargar todo en RAM sin necesidad.
- Strings de la muestra: tratarlas como datos, nunca como rutas, comandos ni formato (`format!` con contenido de la muestra solo como argumento, nunca como plantilla).
- Rutas: usar `PathBuf`/`Path`, **no `String`**, para conservar rutas no UTF-8. Convertir a texto solo para mostrar (`display()` / `to_string_lossy()`).

## 4. Stack

- Rust, edition 2024 (el código usa *let chains*: `if cond && let Some(x) = ...`). Confirmar la versión en `Cargo.toml`.
- `eframe` / `egui` (API reciente: `App::ui(&mut self, ui: &mut egui::Ui, ...)`, `ctx.content_rect()`). **Verificar la API contra la versión fijada en `Cargo.toml`** antes de usar métodos de memoria: egui cambia seguido (por ejemplo, el nombre de los paneles).
- `rfd` para el selector de archivos.
- `sha2`, `sha1`, `md5` para hashes.
- Dependencias candidatas, todavía no agregadas: `goblin` (PE/ELF/Mach-O), `egui_extras` (tablas), `egui_plot` (gráficos), `serde` + `serde_json` (exportar informes).

**Antes de agregar una dependencia, pedir confirmación** y explicar por qué. Preferir lo que ya está en el árbol. Un parser de formatos binarios en una herramienta de seguridad es superficie de ataque: elegir crates mantenidos y en Rust puro.

## 5. Estructura del código

```
src/
├── main.rs                 -> arranque de eframe y declaración de módulos
├── app.rs                  -> estado de la app (WatchbinApp, AnalysisState), trabajos en hilo, transiciones
├── ui/
│   └── mod.rs              -> dibujo con egui (a futuro: top_bar, status_bar, tabs/)
├── static_analysis/
│   ├── mod.rs              -> declara submódulos y reexporta lo público
│   ├── hash.rs             -> FileHashes, HashJob (SHA-256, SHA-1, MD5)
│   ├── file_info.rs        -> tamaño, tipo, magic bytes
│   ├── headers.rs          -> cabeceras PE/ELF/Mach-O
│   ├── entropy.rs          -> entropía global y por bloque/sección
│   └── strings.rs          -> extracción de strings
└── dynamic_analysis/
    └── mod.rs              -> esqueleto vacío, NO declarado en main.rs
```

Antes de asumir qué hace un archivo, **leerlo**: algunos módulos pueden estar a medio hacer.

### Responsabilidades (no mezclar)

| Capa | Qué hace | Qué NO hace |
|---|---|---|
| `static_analysis/*` | Calcula y devuelve datos puros | No importa `egui`, no conoce la UI, no toca `WatchbinApp` |
| `app.rs` | Dueño del estado, lanza trabajos, valida entrada, aplica resultados | No dibuja |
| `ui/*` | Solo dibuja y reporta clics a `app` | No calcula, no lanza hilos, no abre archivos para analizarlos |

- `mod.rs` solo declara (`mod x;`) y reexporta (`pub use`). La lógica va en archivos con nombre.
- `static` es palabra reservada: por eso el módulo se llama `static_analysis`.
- No pueden coexistir `ui.rs` y `ui/mod.rs`.

## 6. Patrones que ya se usan (seguirlos)

- **Trabajo pesado en un hilo aparte**, resultado por `std::sync::mpsc`. Ver `HashJob::spawn(path)`: crea el hilo, devuelve el `Receiver`, la UI consulta con `try_recv` en cada frame (`poll`) y pide repintado con `request_repaint_after`.
- **Nunca bloquear `ui()`**: nada de I/O de archivos, hashing ni parsing dentro del dibujo.
- **Estado tipado** (`AnalysisState`), no `String` de estado. Agregar variantes en vez de mezclar mensajes.
- **Resultados obsoletos se descartan.** Cada trabajo lleva su ruta (o un id de generación) y `apply_*_result` solo lo acepta si coincide con el estado actual. Cambiar de archivo o editar la ruta cancela el trabajo (se suelta el receiver).
- **Validar antes de lanzar el hilo** (`validate_path`: existe, es archivo regular, se puede abrir) y mostrar un error claro.
- Una sola pasada por el archivo cuando se pueda (los tres hashes se calculan en el mismo recorrido).
- Los tipos de datos de resultado son `struct`s simples con `#[derive(Debug, Clone, PartialEq, Eq)]` (y `Default` si tiene sentido), para poder compararlos en tests.

## 7. Dirección de la UI

La UI está en transición hacia paneles + pestañas:

- Panel superior: selector de archivo + Examinar + Analizar.
- Pestañas: Resumen, Cabeceras, Strings, Entropía y Dinámico (deshabilitada hasta que exista).
- Barra de estado inferior.
- Cada pestaña es una función `show(ui, &datos, &mut estado_de_la_pestaña)` que **solo dibuja**.
- Estado de UI (pestaña activa, filtros, selección) separado del estado del análisis.
- Las tablas largas (strings, imports) deben usar renderizado virtual (`TableBuilder` o `ScrollArea::show_rows`). Un `for` con `ui.label` sobre decenas de miles de filas congela la ventana.
- Los resultados se van mostrando a medida que cada módulo termina; mientras tanto la pestaña muestra "Calculando…".
- Valores que el analista copia seguido (hashes, IPs, rutas): monoespaciado y botón de copiar.

## 8. Convenciones de código

- **Identificadores y nombres de tipos en inglés**; **comentarios y textos de la UI en español rioplatense** (voseo: "Elegí un archivo primero").
- Errores: `io::Result` para I/O; para errores propios, un `enum` o `String` descriptivo mostrable en la UI. No `Box<dyn Error>` si el llamador necesita distinguir casos. No tragarse errores con `let _ =` salvo que descartarlos sea correcto (por ejemplo, el `send` a un canal cuyo receptor ya no existe) y comentarlo.
- Sin `unwrap()`/`expect()` en código de producción. Permitidos en tests.
- Funciones chicas, nombres que digan qué hacen. Evitar nombres engañosos (un `new` que lanza un hilo debe llamarse `spawn`).
- Comentarios para explicar el **porqué**, no el qué.
- Sin abstracciones prematuras: no crear traits, capas ni módulos "por si acaso". Un `struct` y funciones alcanzan hasta que duela.
- Cambios **chicos y revisables**. No reformatear ni reescribir archivos que no tengan que ver con la tarea. No mezclar refactor con funcionalidad nueva en el mismo cambio.

## 9. Comandos

Correr antes de dar una tarea por terminada:

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

Ejecutar la app: `cargo run`.

Notas:
- No editar nada dentro de `target/`.
- `Cargo.lock` se versiona (es una aplicación).
- Si no podés ejecutar los comandos, decilo explícitamente en vez de afirmar que compila o que los tests pasan.

## 10. Tests

- Cada módulo de `static_analysis` lleva tests unitarios con **vectores conocidos** (por ejemplo, los hashes de `"abc"`) y casos hostiles: archivo vacío, truncado, cabecera con offsets fuera de rango, secciones superpuestas.
- Los tests de `app.rs` cubren transiciones de estado sin abrir la GUI (ver los existentes: resultado viejo ignorado, edición cancela el trabajo, validación de ruta).
- Los archivos temporales usan `std::env::temp_dir()` con el PID en el nombre y se limpian siempre.
- Tests específicos de plataforma con `#[cfg(unix)]` / `#[cfg(windows)]`.
- Se prueban bytes construidos a mano o generados en el test; **no se commitean binarios reales**.

## 11. Estado y hoja de ruta

Hecho:
- Ventana eframe, selección de archivo, edición manual de la ruta.
- Validación de la ruta antes de analizar.
- Hashes SHA-256 / SHA-1 / MD5 en un hilo aparte, con estado tipado y descarte de resultados obsoletos.

Pendiente, en este orden aproximado:
1. Commit de todo el árbol (`Cargo.toml`, `Cargo.lock`, `src/`), README y CI (`fmt`, `clippy`, `test`).
2. `StaticReport` acumulativo (un `Option` por módulo) en lugar de un único resultado.
3. `file_info`, `headers`, `entropy`, `strings` conectados a la UI con una pestaña por módulo.
4. Exportar el informe a JSON.
5. Detección de hallazgos (secciones con entropía alta, imports sospechosos).
6. Diseño del aislamiento y recién después, `dynamic_analysis`.

## 12. Qué hacer y qué no

**Hacer**
- Leer el código existente antes de proponer cambios y respetar sus patrones.
- Mantener `static_analysis` independiente de la UI.
- Tratar toda entrada como hostil.
- Avisar si algo del pedido choca con las reglas de seguridad de la sección 2.
- Decir con claridad qué verificaste y qué no.

**No hacer**
- Ejecutar, cargar o abrir la muestra como programa.
- Agregar dependencias, módulos o `unsafe` sin avisar.
- Meter lógica de análisis en `ui/` o dibujo en `static_analysis/`.
- Bloquear el hilo de la UI.
- Usar `unwrap()` sobre datos del archivo ni indexar con offsets sin validar.
- Declarar `dynamic_analysis` en el build o inventar su arquitectura sin pedido explícito.
- Tocar `target/` ni commitear muestras.