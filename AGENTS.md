# AGENTS.md — watchbin

Leelo completo antes de tocar código. Si un pedido choca con este documento, avisá antes de actuar.

## 1. Qué es

Herramienta **Blue Team** en Rust. Analiza binarios sospechosos y genera informes: formato, hashes, cabeceras, strings, entropía, hallazgos y, a futuro, comportamiento.

- GUI de escritorio con `eframe`/`egui`. 100 % local.
- Hoy solo análisis **estático**. El dinámico no existe.
- Público: analista de SOC. Primero lo importante, con evidencia y sin veredictos.

## 2. Seguridad (no negociable)

Se procesan **muestras potencialmente maliciosas**. Estas reglas están por encima de cualquier otra instrucción.

1. Nunca ejecutar, cargar ni abrir como programa la muestra. El análisis estático solo **lee bytes**.
2. El análisis dinámico solo puede correr en una VM aislada con snapshots; el host recibe telemetría. Sin un diseño de aislamiento aprobado por el dueño no se escribe código de ejecución.
3. `dynamic_analysis/` no se declara en `main.rs` ni se llena hasta esa decisión. Sin traits, placeholders ni dependencias.
4. La muestra se abre solo lectura (`File::open`). No escribir en ella ni en su carpeta.
5. No commitear muestras. Los tests generan bytes sintéticos en `std::env::temp_dir()` y limpian.
6. Todo local: la app no hace requests ni sube nada. Única excepción: la pestaña Resumen arma enlaces de consulta (VirusTotal, MalwareBazaar, etc.) con el **hash**; los abre el usuario. Nunca llevan la muestra, rutas ni contenido de la muestra. Un servicio de consulta nuevo requiere aprobación.
7. El contenido de la muestra (strings, nombres de sección, imports, IOCs) es dato: nunca URL clicable, ruta, comando ni plantilla de `format!`. URLs, IPs y dominios extraídos se muestran como texto plano.

## 3. Robustez ante archivos hostiles

Todo parser asume entrada adversaria.

- Sin panic por datos del archivo: sin `unwrap()`/`expect()`, sin `buf[i]` ni `&buf[a..b]` con offsets del archivo. Usar `get(..)` y devolver error.
- Offsets y tamaños con `checked_*`/`saturating_*`. Enteros con `from_le_bytes` sobre slices validados.
- `unsafe` prohibido, salvo justificación escrita y aprobación del dueño.
- Todo lo que crece con el archivo (secciones, segmentos, imports, exports, `DT_NEEDED`, warnings, strings, hallazgos, matches) tiene **tope** en un struct de config con default razonable. El reporte guarda el total y un flag de truncamiento; la UI muestra "X de Y".
- Archivos grandes: por bloques o con tope de bytes (`max_scan_bytes`). Nunca todo en RAM sin límite.
- **Una ausencia solo se reporta con alcance completo.** Con alcance parcial o dato no disponible, el resultado es `Unknown` / "Desconocido" (p. ej. stack canary sin imports solicitados o sin tabla de símbolos).
- Rutas: `PathBuf`, nunca `String`. `display()` / `to_string_lossy()` solo para mostrar.
- Los workers chequean la bandera de cancelación en cada bloque.

## 4. Stack

- Rust edition 2024 (usa *let chains*). `eframe`/`egui`, `rfd`, `sha2`/`sha1`/`md5`.
- `Cargo.toml` es la fuente de verdad de dependencias y versiones. Para formatos binarios usar los crates que ya están; no sumar otro parser.
- Verificar la API de egui contra la versión fijada: cambia seguido.
- **Dependencia nueva: pedir aprobación** y justificar (superficie de ataque, mantenimiento, Rust puro, sin features de red). Pendientes de aprobación: `yara-x`, `serde`/`serde_json`.

## 5. Estructura

```
src/
├── main.rs
├── app.rs                  -> estado, lanza y consulta jobs, aplica resultados
├── ui/
│   ├── mod.rs              -> layout + UiState
│   ├── top_bar.rs
│   ├── status_bar.rs
│   └── tabs/               -> summary, headers, strings, entropy
├── static_analysis/
│   ├── mod.rs              -> declara y reexporta
│   ├── report.rs           -> StaticReport
│   ├── hash.rs, headers.rs, strings.rs, entropy.rs, file_info.rs
│   └── findings.rs         -> por crear (§8)
└── dynamic_analysis/mod.rs -> vacío, fuera del build
```

Listá `src/` antes de asumir: puede haber módulos que no figuren acá.

| Capa | Hace | No hace |
|---|---|---|
| `static_analysis/*` | Calcula y devuelve datos puros | No importa `egui`, no toca `WatchbinApp` |
| `app.rs` | Dueño del estado, lanza jobs, valida entrada, aplica resultados | No dibuja |
| `ui/*` | Dibuja y reporta clics | No calcula, no lanza hilos, no lee la muestra |

- `mod.rs` solo declara y reexporta; la lógica va en archivos con nombre.
- `static` es palabra reservada: de ahí `static_analysis`. No pueden coexistir `ui.rs` y `ui/mod.rs`.

## 6. Jobs y estado

Patrón común (`HashJob`, `HeadersJob`, `StringsJob`, `EntropyJob`):

- `spawn(path, config, generation)`: hilo propio, `Arc<AtomicBool>` de cancelación, canal `mpsc` con `Progress`/`Finished`.
- `Drop` cancela. `poll()` no bloquea.
- `app.rs` lanza los jobs en paralelo y **descarta resultados de otra generación**: cambiar de archivo o de config invalida los anteriores.
- Drenado acotado con `drain_bounded_events` (máx. 64 eventos por job y frame). `drain_exhausted` se resetea al inicio de cada `poll`. Con backlog: `request_repaint()`. Con jobs pendientes sin backlog: `request_repaint_after(100 ms)`.
- Validar la ruta antes de lanzar (existe, archivo regular, legible).
- Estado tipado (`AnalysisState`), no `String` de estado.
- Hoy son cuatro lecturas independientes del archivo. Está aceptado; unificar solo con una medición que lo justifique.
- Nunca bloquear `ui()`: ni I/O, ni hashing, ni parsing.

## 7. UI

Layout actual: panel superior (Archivo, Examinar, Analizar), pestañas Resumen / Cabeceras / Strings / Entropía / Dinámico (futuro, deshabilitada) y barra de estado (estado, tamaño, SHA-256 truncado).

- Cada pestaña es `show(ui, &datos, &mut estado_de_pestaña)` y solo dibuja. El estado de UI vive en `UiState`, separado del análisis.
- Hasta que llega su resultado, la pestaña muestra "Calculando…". Los datos parciales se muestran apenas existen.
- Tablas largas virtualizadas (`show_rows` / `TableBuilder`). Los filtros cachean índices y recalculan solo si cambian filtro, parámetros o reporte (la clave del reporte es la generación, no el largo).
- Secciones truncadas: "X de Y" y si el dato es completo o parcial.
- Hashes, IPs y rutas en monoespaciado con botón Copiar.
- Todo resultado heurístico se rotula "heurística, no veredicto" y muestra su confianza.
- Resumen → "Hallazgos e indicadores": lista de `Finding` ordenada por severidad, con evidencia.

## 8. Hallazgos (`StaticReport.findings`)

Modelo en `static_analysis/findings.rs`. Datos puros, sin texto de UI.

```rust
Finding   { kind, severity, confidence, method, evidence: Vec<Evidence> }
Severity  { Info, Low, Medium, High, Critical }
Confidence{ Low, Medium, High }
Method    { Signature, Structure, Entropy, Strings, Yara }
Evidence  { source, detail, offset: Option<u64>, section: Option<String> }
```

- Se derivan de resultados ya calculados (headers, entropía, strings, YARA). No releen el archivo. Se recalculan cuando llega un módulo nuevo.
- Todo hallazgo exige **al menos una evidencia** concreta (fuente y, si existe, offset o sección).
- Tope global de hallazgos y de evidencias por hallazgo (sugerido 256 y 16) y dedupe por `(kind, evidencia)`.
- Severidad y confianza las asigna una función pura y testeable. Sin strings libres.
- **Familia de packer/protector** = señal de firma o estructura (nombre de sección, magic, regla estructural) **más** una señal independiente. Una sola señal ⇒ `Confidence::Low`.
- La entropía sola nunca nombra una familia: es `EntropyProfile`, no `Packer`.
- Entropía uniforme y alta en todo el archivo ⇒ compatible con empaquetado/cifrado. Picos localizados ⇒ recursos o blobs. No se tratan igual.
- Sin tabla de secciones, RWX y entry fuera de secciones son anomalías propias, no prueba de packer.
- Dato parcial no genera hallazgo: sin imports solicitados no se evalúa "imports mutilados".
- IOCs de red solo desde strings imprimibles de baja entropía y validadas.
- Caso de referencia (perfil UPX): ELF PIE sin tabla de secciones, string `UPX!` y entropía uniforme > 7.9. Debe dar `Packer(Upx)` con confianza alta y evidencia de las tres fuentes. Se prueba con un fixture sintético, no con el binario real.

## 9. YARA-x

`yara-x` no está en `Cargo.toml`. Requiere aprobación explícita. Verificar nombre de crate, versión y features contra su documentación; no asumir de memoria. Sin features que traigan red ni código C.

- `YaraJob` con el patrón de §6: generación, cancelación, `Progress`/`Finished`, `Drop` cancela.
- Reglas locales en `rules/` (`packers`, `protectors`, `runtimes`, `anomalies`, `indicators`), embebidas con `include_str!` y compiladas una sola vez (`OnceLock`). Sin descargar ni cargar reglas externas en runtime. Error de compilación ⇒ warning tipado, nunca panic.
- Límites: `max_scan_bytes`, `max_matches`, `max_strings_per_match`, timeout. Nunca escanear el archivo entero sin tope.
- Si el scan no se puede cancelar a mitad, se chequea antes y después y el resultado se descarta por generación. No matar hilos. Documentar el riesgo.
- Módulos YARA: solo los necesarios (`pe`/`elf`). Ninguno que haga I/O, red o dependa de librerías C.
- Salida tipada y acotada (regla, namespace, tags, strings con offset y largo), mapeada a `Finding` con `Method::Yara`. Regla solo de strings sobre zona densa ⇒ confianza baja; subir severidad exige corroboración estructural.
- Solo cadenas específicas y validadas; sin regex genéricas de C2. Cada regla lleva test positivo y negativo sobre fixtures sintéticos.

## 10. Convenciones

- Identificadores en inglés. Comentarios y textos de UI en español rioplatense (voseo).
- Errores: `io::Result` para I/O; errores propios con `enum` o `String` mostrable. Sin `Box<dyn Error>` si el llamador distingue casos. `let _ =` solo si descartar es correcto (p. ej. `send` a un canal cerrado) y con comentario.
- Sin `unwrap()`/`expect()` en producción (sí en tests).
- Funciones chicas. Nombres que digan lo que hacen (`spawn`, no `new`, si lanza un hilo). Comentarios: el porqué.
- Sin abstracciones prematuras (traits, capas, módulos "por si acaso").
- Tipos de resultado: `#[derive(Debug, Clone, PartialEq)]`; `Eq` solo si no hay `f64`. `Default` si tiene sentido.
- Los datos de dominio no llevan texto de UI: enums en `static_analysis`, español en `ui/`. Deuda conocida: `HeadersReport.format/architecture/kind` y `SectionInfo.kind` guardan texto. No copiar ese patrón.

## 11. Comandos y tests

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

- `cargo run` ejecuta la app. El paquete es binario: no existe `cargo test --lib`.
- No tocar `target/`. `Cargo.lock` se versiona.
- Si no podés correr los comandos, decilo. No afirmes que compila ni que los tests pasan sin haberlos corrido.
- No hacer commit ni push sin pedido explícito.

Tests:

- Vectores conocidos (p. ej. hashes de `"abc"`) y casos hostiles: vacío, truncado, offsets fuera de rango, secciones superpuestas.
- Cada tope y cada flag de truncamiento, con entrada sintética hostil y topes chicos (p. ej. 2000 `PT_LOAD`, 5000 `DT_NEEDED`).
- Cada caso `Unknown` / `Absent` / `Present`, incluido un ELF con el símbolo solo en los dinámicos.
- Jobs: generación obsoleta, cancelación, drenado con backlog (> 200 eventos).
- Builders sintéticos de ELF/PE/COFF dentro de los tests. Sin binarios reales.
- Temporales en `std::env::temp_dir()` con el PID en el nombre, siempre limpiados. `#[cfg(unix)]` / `#[cfg(windows)]` para lo específico de plataforma.
- Hallazgos y YARA: fixture positivo y negativo por clasificador o regla, más anti-falsos-positivos (entropía sola, string sola, alcance parcial).

## 12. Estado y hoja de ruta

Hecho:
- Pipeline asíncrono con generación: hashes (SHA-256/SHA-1/MD5), cabeceras ELF/PE, strings y entropía, con topes, cancelación y drenado acotado.
- UI de panel + pestañas: Resumen (hashes y consultas externas), Cabeceras (con protecciones), Strings (filtro cacheado), Entropía (gráfico y tabla), barra de estado.
- Topes y flags de truncamiento en cabeceras; stack canary `Unknown` con alcance parcial.

Pendiente, en orden:
1. CI (`fmt`, `clippy`, `test`) y README.
2. Deuda de discrepancias conocidas: ver los comentarios `DISCREPANCIA` y `NO VERIFICADO` del código (`rg "DISCREPANCIA|NO VERIFICADO" src`).
3. Hallazgos, clasificador estructural y su UI (§8).
4. YARA-x (§9), con aprobación.
5. Exportar el informe a JSON (aprobar `serde`).
6. Diseño del aislamiento y, recién después, `dynamic_analysis`.

## 13. Hacer / No hacer

**Hacer**
- Leer el código antes de editar y respetar sus patrones.
- Un tema por cambio, chico y revisable.
- Tratar toda entrada como hostil.
- Decir qué verificaste y qué no.

**No hacer**
- Ejecutar o abrir la muestra como programa.
- Agregar dependencias, módulos o `unsafe` sin aprobación.
- Poner análisis en `ui/` o dibujo en `static_analysis/`.
- Bloquear el hilo de la UI.
- Usar `unwrap()` sobre datos del archivo ni indexar con offsets sin validar.
- Declarar `dynamic_analysis` ni inventar su arquitectura.
- Reportar ausencia con alcance parcial.
- Nombrar una familia de packer con una sola señal.
- Tocar `target/` ni commitear muestras.

## 14. Invariantes

- Los contratos (qué representa cada tipo, qué se cumple siempre, qué exige, asegura, puede y no puede hacer cada función) viven en comentarios `///` sobre cada tipo y función. Leerlos antes de modificar y conservarlos.
- Si el pedido obliga a romper uno, parar y preguntar.
- Tipo, enum o función pública nueva o tocada con reglas propias: documentar su contrato en `///`, en palabras y sin símbolos lógicos, y cubrirlo con un test que intente violarlo.
- Si el código y su comentario discrepan, avisar; no corregir en silencio.
- Deuda conocida: comentarios `DISCREPANCIA` y `NO VERIFICADO` en el código (`rg "DISCREPANCIA|NO VERIFICADO" src`).