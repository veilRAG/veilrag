# VeilRAG

🌐 [English](./README.md) | **Español**

> **Escáner local y offline de datos personales y secretos desarrollado en Rust para proteger los datos antes de incorporarlos a sistemas RAG e IA.**

Detecta información sensible en local hoy; la verificación de solo lectura de originales enumerados frente a inventarios privados completos está implementada en la pre-release, mientras que el saneamiento y la trazabilidad de datos en IA están planificados para versiones posteriores, todo diseñado para ejecutarse en local sin APIs externas ni telemetría.

> 🚧 **Pre-`v0.1.0`** — La CLI local `veilrag scan` analiza archivos y directorios con texto UTF-8, Markdown, CSV, JSON y dotenv. Incluye nueve detectores de PII de España y la UE y el contrato de salida `--fail-on` / `--allow-incomplete`. El comando `veilrag verify` de solo lectura comprueba los originales enumerados frente a un inventario privado completo.

---

## Inicio rápido

```bash
# v0.1.0 (actual, pre-release) — Escanear archivos o directorios UTF-8 de texto, Markdown, CSV, JSON y dotenv
veilrag scan tests/corpus/dni/valid.txt
veilrag scan tests/corpus/t08-acceptance/markdown/coverage.md
veilrag scan tests/corpus/t08-acceptance/csv/quoted_multiline.csv
veilrag scan tests/corpus/t08-acceptance/json/coverage.json
veilrag scan tests/corpus/t08-acceptance/dotenv/literal/.env
veilrag scan ./documentos
veilrag scan ./documentos --fail-on high
veilrag scan --fail-on=critical --allow-incomplete ./documentos
veilrag scan -- -archivo-que-empieza-por-guion.txt
veilrag --version
veilrag --help
veilrag scan --help
veilrag verify --help

# v0.2.0 (planificado) — Secretos, manifiesto con IA destino declarada, saneamiento Pre-RAG y verificación
veilrag scan ./documentos \
  --target-ai "soporte-rag-v1" \
  --output ./escaneo.json \
  --fail-on high

veilrag verify ./escaneo.json --source ./documentos
veilrag sanitize ./documentos --output-dir ./procesados --manifest ./procesados.json
veilrag verify ./procesados.json --source ./documentos
```

Compila el binario de pre-lanzamiento con `cargo build --workspace --locked`; los ejemplos con `veilrag` suponen que el binario resultante está en el `PATH` (por ejemplo `target/debug/veilrag`, `.exe` en Windows). `verify` está implementado en la pre-release; el resto de interfaces marcadas como planificadas para `v0.2.0` requieren una versión futura.

`scan` acepta exactamente una ruta no vacía y admite `--fail-on NIVEL`, `--fail-on=NIVEL`, `--allow-incomplete` y `-h`/`--help`. Los niveles no distinguen mayúsculas y minúsculas ASCII (`low`, `medium`, `high` o `critical`); un nivel desconocido o ausente sale con `2` sin escanear. Las opciones pueden ir antes o después de la única ruta y `--` termina el procesamiento de opciones antes de una ruta que empieza por `-`.

### Formatos admitidos, cobertura y salida

- **Texto y Markdown (`.txt`, `.md`):** Lectura UTF-8 acotada del archivo completo. Los encabezados, párrafos y bloques de código cercados de Markdown se escanean como texto.
- **CSV (`.csv`):** Se escanea cada celda, incluidas las delimitadas por comillas y las de varias líneas.
- **JSON (`.json`):** Se escanean claves, cadenas y números (tokens numéricos); los escapes de cadena se remiten a su posición original en el código fuente. Un JSON vacío es inválido.
- **Dotenv (`.env`, `*.env`, `.env.*` con sufijo no vacío):** Escanea los valores e ignora los comentarios. Admite finales de línea LF y CRLF. Un retorno de carro suelto se considera un error de sintaxis. El nombre dotenv tiene prioridad sobre otras extensiones, por lo que `.env.json` se trata como dotenv.

Los archivos estructurados se procesan campo a campo. Si un error de sintaxis o un límite de recursos estructurado interrumpe un archivo, se conservan los hallazgos de los campos ya validados por completo, se descarta el campo provisional, el archivo cuenta como pendiente de revisión en lugar de analizado y el análisis se marca como incompleto. El resto de archivos continúa. Un análisis incompleto imprime el resumen en stdout, emite en stderr una línea estática `Warning: incomplete scan - <reason>.` por cada motivo activo y sale con `3`, salvo que se pase `--allow-incomplete`; esa opción solo suprime el código `3`, conserva las advertencias y deja intactos los errores de argumentos/raíz (`2`) y los internos/salida (`4`). La precedencia de salida es `4 > 2 > 3 > 1 > 0`.

La salida protege la privacidad: stdout solo contiene recuentos del resumen y `Status` (`COMPLETE` o `INCOMPLETE`), mientras que stderr solo contiene advertencias y diagnósticos fijos. Ningún flujo imprime identificadores en bruto, texto coincidente ni rutas escaneadas. Las filas de `CIF`, `NIF`, `NUSS`, secretos técnicos y avisos de contexto aparecen solo cuando su recuento es distinto de cero.

Los detectores de secretos técnicos reconocen patrones sintácticos acotados sin validar credenciales. Las etiquetas de contexto en inglés y español generan avisos de severidad baja que cuentan para `--fail-on low`. Si algún archivo conserva un aviso, `Files requiring advisory review` indica cuántos archivos lo tienen. `Files requiring review` sigue contando los archivos con cobertura incompleta. Consulta las [reglas de detección](docs/v0.2.0-contract.md#initial-coverage-and-evidence-limits).

### Artefactos y revisión previstos para v0.2.0

Las opciones previstas para crear artefactos usan un directorio de origen y rutas de salida nuevas creadas con acceso privado (archivos `0600` y directorios nuevos `0700` en Unix durante la creación exclusiva; Windows sigue deshabilitado hasta verificar un comportamiento equivalente de ACL/creación privada). El inventario privado registra las huellas originales y las huellas procesadas opcionales y guarda las rutas relativas en campos separados de los hallazgos. Una exportación con `--redact-paths` contiene recuentos agregados y queda excluida de la verificación. Si se alcanza el umbral, se puede generar el inventario igualmente. Las rutas de origen que no puedan representarse sin pérdida como UTF-8 seguro se omiten con cobertura incompleta observable y sin ruta degradada; `scan --allow-incomplete` en modo artefacto conserva la cobertura incompleta registrada y solo suprime el código `3`, y `sanitize` no publica copia para esa entrada.

`sanitize` escribe copias validadas en un directorio nuevo, aplica enmascaramiento fijo (`[REDACTED]`) por defecto y seudónimos por documento `[REDACTED_00001]`–`[REDACTED_99999]` en modo seudonimización, y crea un inventario nuevo cuando se indica `--manifest`. El contexto indicativo de datos sensibles sigue visible. Las copias con avisos se pueden publicar tras la validación y requieren revisión humana antes de incorporarlas al sistema RAG (generación aumentada por recuperación). Los avisos de revisión por sí solos permiten el código 0. La CLI informa del indicador y del recuento de revisión, pero no aplica, verifica ni registra la revisión humana ni la ingesta, y ningún comando se conecta al destino declarado. Consulta el [contrato de comandos de v0.2.0](docs/v0.2.0-contract.md).

### Comando `verify` (implementado en la pre-release)

`veilrag verify <inventory> --source <dir>` verifica los originales enumerados frente a un inventario privado completo y no vacío sin ejecutar detectores ni saneamiento y sin modificar archivos. `--source <dir>` (o `--source=<dir>`) es obligatorio y puede aparecer antes o después de la ruta del inventario; `-h`/`--help` muestra la línea de uso y `--` termina el análisis de opciones antes de una ruta de inventario que empiece por `-`.

El inventario debe ser un inventario privado compatible (`manifest_schema_version` `1.0`), completo y no vacío (`scan_inventory` o `processed_inventory`); los inventarios vacíos, parciales o incompletos, redactados, inseguros y no admitidos se rechazan con código `2` antes de acceder al origen. La verificación compara únicamente la huella SHA-256 registrada de cada original enumerado con los bytes originales leídos de su ruta relativa dentro de `--source`; los archivos adicionales, los nombres de copias procesadas y las huellas procesadas (`sha256_sanitized`) se ignoran. stdout contiene la única línea `matched=<n> missing=<n> changed=<n> unsafe=<n> operational=<n>`, contando cada entrada enumerada una sola vez: `matched` (coincidencia de huella), `missing` (ruta ausente), `changed` (huella distinta, deriva de metadatos o longitud, o lectura truncada por el límite de bytes; un original enumerado que supera demostrablemente el límite de 10 MiB cuenta como cambiado), `unsafe` (enlace, alias, escape, identidad o contención rechazados) u `operational` (fallo de permisos, E/S o identidad de plataforma de la entrada). stderr solo contiene diagnósticos fijos; ningún flujo imprime rutas, huellas, etiquetas, contenido ni texto de errores del SO.

La verificación es de solo lectura y presupone una raíz de origen estable cuyos directorios no modifica ningún actor concurrente no confiable durante la ejecución. Cada original enumerado se abre una vez, se lee de forma acotada a través de esa misma apertura con un límite de 10 MiB por original más un byte, y se comprueba antes y después con metadatos e identidad de ruta y archivo abierto, contención y recuento de enlaces; los enlaces, escapes, alias de dispositivo, archivos con varios enlaces y cambios en la raíz fallan como `unsafe`. Solo se detectan algunos cambios concurrentes (por ejemplo, metadatos restaurados, marcas de tiempo de baja resolución, sistemas de archivos de red o superpuestos no verificados, intercambios fuera de las ventanas comprobadas y escrituras posteriores a la comprobación); no se ofrece garantía frente a carreras. Windows carece actualmente de identidad de archivo de plataforma fiable bajo `#![forbid(unsafe_code)]`, por lo que `verify` falla de forma cerrada con código `4` allí.

El código `0` significa que todos los originales enumerados coinciden; `1`, que falta o cambió al menos un original enumerado; `2`, argumentos, inventario o raíz inválidos, o una ruta de verificación insegura; y `4`, fallo interno, de permisos, E/S, identidad de plataforma o salida. La precedencia es `4 > 2 > 1 > 0`, y `verify` nunca devuelve `3`. Los diagnósticos fijos de error son `Error: invalid verification inventory.`, `Error: invalid verification root.`, `Error: unsafe verification path.` y `Error: verification failed.`; los argumentos inválidos imprimen `Usage: veilrag verify <inventory> --source <dir>` en stderr. Una coincidencia describe únicamente la integridad del contenido respecto a ese inventario privado de confianza local; no autentica el inventario ni establece autoría, ingesta, acceso del modelo, resultado de la revisión humana ni cumplimiento legal, y no aplica, verifica ni registra la finalización de esa revisión humana ni de la ingesta. Ningún comando se conecta al destino declarado. Consulta el [contrato de comandos de v0.2.0 (EN)](docs/v0.2.0-contract.md) y los [pares de estado de `verify` (EN)](docs/v0.2.0-contract.md#verify-status-pairs).

### Alcance de la primera versión (`v0.1.0`)

Para publicar primero una base pequeña, auditada y bien probada, **`v0.1.0`** se centra estrictamente en:
- Binario único CLI en Rust + formatos de texto plano/estructurado (`.txt`, `.md`, `.csv`, `.json`, `.env`) — implementado en la pre-release.
- Detectores validados de PII española y europea común (`DNI/NIE`, `CIF` de entidad, NIF personal numérico `K/L/M`, `IBAN`, `NUSS`, tarjetas `Luhn`, teléfonos ES, emails) — implementados en la pre-release.
- Códigos de salida documentados y corpus sintético reproducible (`tests/corpus/`). Los resultados de las comprobaciones de publicación están en el [registro de T10](docs/t10-task-report.md).

---

## Códigos de salida

### Códigos de salida de `scan`

| Código | Significado |
| ---: | :--- |
| `0` | El análisis terminó sin alcanzar un umbral configurado y la cobertura es completa o se autorizó con `--allow-incomplete` |
| `1` | Un hallazgo alcanza o supera `--fail-on` y la cobertura es completa o se autorizó con `--allow-incomplete` |
| `2` | Argumentos incorrectos (incluido un nivel desconocido o ausente) o raíz de análisis inválida |
| `3` | Análisis incompleto por archivos truncados, ilegibles, no admitidos u omitidos, límites de recorrido o presupuesto del escáner agotado. Se suprime con `--allow-incomplete` |
| `4` | Error interno o de salida |

Comportamiento de `scan`: stdout contiene solo los recuentos del resumen y `Status`; los análisis incompletos añaden a stderr una línea estática `Warning: incomplete scan - <reason>.` por cada motivo activo y salen con `3`, salvo que se pase `--allow-incomplete`. `--fail-on NIVEL` y `--fail-on=NIVEL` (sin distinguir mayúsculas y minúsculas ASCII) comparan el umbral con la severidad máxima de los hallazgos conservados, incluidos los de análisis estructurados parciales; la ausencia de umbral o de hallazgos nunca activa el código `1`. `--allow-incomplete` suprime solo el código `3`, conserva las advertencias y devuelve `0` o `1` según el umbral, mientras que los códigos `2` y `4` no cambian. Una raíz inválida imprime solo `Error: invalid scan root.` en stderr y sale con `2`. Ante un error interno o de salida, la CLI intenta emitir `Error: internal failure.` en stderr y sale con `4`. Ningún flujo imprime identificadores en bruto, texto coincidente ni rutas escaneadas. La precedencia es `4 > 2 > 3 > 1 > 0`.

El orden de severidad es `low < medium < high < critical`. Los niveles aceptan mayúsculas y minúsculas ASCII. El umbral se compara con el hallazgo de mayor severidad, incluidos los hallazgos conservados de análisis parciales. Si falta el umbral o no hay hallazgos, no se activa el código `1`.

| Detector | Severidad |
| :--- | :--- |
| `cif` | `medium` |
| `dni` | `high` |
| `email` | `medium` |
| `es_phone` | `medium` |
| `iban` | `critical` |
| `nie` | `high` |
| `nif` | `high` |
| `nuss` | `high` |
| `payment_card` | `critical` |

`cif` es el detector de NIF/CIF de entidad (`medium`); `nif` cubre el NIF personal numérico `K/L/M` (`high`, subconjunto numérico de siete dígitos); y `nuss` cubre el NUSS (`high`).

### Códigos de salida de `sanitize` y `verify` (v0.2.0)

`verify` está implementado en la pre-release; `sanitize` sigue planificado.

| Código | `sanitize` | `verify` |
| ---: | :--- | :--- |
| `0` | Se validaron y publicaron todas las copias. Los avisos pueden requerir revisión humana. | Todos los originales enumerados coinciden con su huella SHA-256 original registrada en un inventario privado completo. |
| `1` | — | Al menos un original enumerado falta o cambió. |
| `2` | Argumentos inválidos o ubicación de origen o salida insegura. | Argumentos, raíz o inventario inválidos (incluido un inventario vacío, parcial, redactado, inseguro o no admitido), o una ruta de verificación insegura. |
| `3` | Se retuvo una copia o la cobertura fue incompleta. | — |
| `4` | Error interno o de salida. | Error interno, de permisos, de E/S, de identidad de plataforma o de salida. |

La precedencia es `4 > 2 > 3 > 0` para `sanitize` y `4 > 2 > 1 > 0` para `verify`; `verify` nunca devuelve `3`. La verificación cubre únicamente los originales enumerados en el inventario. Los archivos adicionales y las huellas de las copias procesadas quedan fuera de la comparación.

---

## Objetivos de diseño

- **Núcleo local offline:** El escaneo, saneamiento y verificación locales están diseñados para ejecutarse 100 % offline sin telemetría; los conectores cloud futuros (`v2.0.0`) serán estrictamente opcionales (*opt-in*).
- **Arquitectura internacional con especialización inicial en España:** Detectores modulares por país (`common/`, `spain/`, extensibles a `portugal/`, `france/`, `germany/`, `italy/`).
- **Superficie mínima de dependencias:** Política estricta de dependencias en `veilrag-core` y `veilrag-cli`; sin ecosistema Node.js/npm.
- **Determinista y auditable:** Fallos de extracción explícitos, separación entre hallazgos sensibles y rutas/metadatos de archivo, y manifiestos SHA-256 verificables.
- **Trazabilidad de datos en IA en tres niveles:** Evolución progresiva de linaje *declarado* pre-ingesta (`v0.2.0`), a linaje *verificado* en RAG (`v2.0.0`), hasta trazabilidad *observada* en ejecución sobre LLM/MCP (`v3.0.0`).

---

## Capacidades y estado

*Estado: ✅ Implementado · 🚧 En desarrollo · 📋 Planificado · 🔬 Experimental*

### Núcleo Open-Source *(`MIT OR Apache-2.0`)*

| Capacidad | Estado | Versión objetivo |
| :--- | :---: | :---: |
| CLI + texto plano/estructurado (`.txt`, `.md`, `.csv`, `.json`, `.env`) | ✅ Implementado (pre-release) | `v0.1.0` |
| Detectores validados de PII española/UE (`common/` + `spain/`) | ✅ Implementado (pre-release) | `v0.1.0` |
| Textos de licencia, `SECURITY.md`, modelo de amenazas STRIDE, `cargo-deny`, `cargo-audit` programado y comprobaciones sin red | Consulta los [resultados](docs/t10-task-report.md) | `v0.1.0` |
| Secretos técnicos, entropía de Shannon y heurísticas Art. 9 RGPD | 📋 Planificado | `v0.2.0` |
| Saneamiento y seudonimización Pre-RAG (`sanitize --output-dir`) | 📋 Planificado | `v0.2.0` |
| Manifiestos SHA-256 (linaje *declarado*) y subcomando `verify` | ✅ Implementado (pre-release) | `v0.2.0` |
| Extractores acotados para `.pdf`, `.docx`, `.xlsx`, `.zip` | 📋 Planificado | `v0.3.0` |
| Proceso *worker* aislado para extractores, fuzzing y benchmarks | 📋 Planificado | `v0.4.0` |
| Dashboard local opcional (`crates/veilrag-web`) e informes HTML/impresión | 📋 Planificado | `v0.5.0` |
| Release estable multiplataforma en binario único (`v1.0.0`) | 📋 Planificado | `v1.0.0` |
| Proxy opt-in en ejecución para LLM/MCP (linaje *observado*) y WASM | 📋 Planificado | `v3.0.0` |

### Plataforma Comercial *(Repositorio privado separado — `v1.x Pro`+)*

| Capacidad | Estado | Versión objetivo |
| :--- | :---: | :---: |
| Panel multicliente para agencias e histórico de auditorías (SQLite WAL) | 📋 Planificado | `v1.x Pro` |
| Marca blanca e informes ejecutivos PDF offline | 📋 Planificado | `v1.x Pro` |
| Conectores cloud opt-in (Drive, Notion, SharePoint, S3) y linaje *verificado* en RAG | 📋 Planificado | `v2.0.0` |
| Consola de gobernanza en ejecución para agentes/MCP y alertas | 📋 Planificado | `v3.0.0` |

---

## Categorías de detección

1. **Datos personales (`v0.1.0`, implementado):** DNI/NIE español (módulo 23, con prefijo de IVA `ES` pegado sin distinción de mayúsculas), NIF/CIF de entidad (módulo 10, con `ES` pegado), NIF personal numérico K/L/M (módulo 23, con `ES` pegado), teléfonos españoles (formas locales/internacionales, `34` sin `+` y prefijos entre paréntesis), correos electrónicos (letras Unicode en parte local y etiquetas no finales del dominio, TLD ASCII o Punycode).
2. **Datos financieros y laborales (`v0.1.0`, subconjunto implementado):** IBAN español/europeo (ISO 7064 módulo 97), NUSS (módulo 97) y tarjetas bancarias (Luhn). Los indicadores contextuales de nóminas/salarios están planificados para `v0.2.0`.
3. **Categorías especiales del RGPD (heurísticas contextuales Art. 9 — planificadas para `v0.2.0`):** Indicadores de salud, afiliación sindical o referencias genéticas/biométricas.
4. **Secretos técnicos (planificados para `v0.2.0`):** API keys y tokens (OpenAI, Anthropic, AWS, Stripe, GitHub, JWT, claves privadas PEM, *connection strings*) + análisis de entropía de Shannon.

> **Nota terminológica (AEPD / RGPD):** Sustituir identificadores detectados con la máscara fija `[REDACTED]` o con un seudónimo por documento como `[REDACTED_00001]` constituye **saneamiento y seudonimización**, no anonimización legal garantizada, ya que el texto circundante puede permitir la reidentificación. Ver [docs/compliance-mapping.md](docs/compliance-mapping.md).

---

## Controles de seguridad y cadena de suministro

*Los controles de esta sección se aplican a la pre-release `v0.1.0` salvo aquellos marcados como planificados.*

- **Seguridad de memoria y límites:** Implementado con `#![forbid(unsafe_code)]` (para nuestros crates; las dependencias transitivas se revisan aparte) y `#![deny(clippy::unwrap_used, clippy::expect_used)]`, además de lints del workspace que deniegan `panic`, `todo`, `unimplemented` y `dbg_macro`.
- **Análisis acotado y límites de recursos:** Implementado sin motor de expresiones regulares mediante análisis acotados explícitos y límites de bytes, candidatos, resultados, anidamiento/segmentos/escapes/bytes decodificados/metadatos/asignación JSON y recorrido; el trabajo agotado se informa como incompleto en lugar de omitirse en silencio.
- **Higiene de RAM, logs y metadatos:** Implementado el borrado con `zeroize` de los buffers extraídos y temporales controlados por la aplicación al liberarse (la paginación del SO, los movimientos del compilador y las copias realizadas por llamadores o código de terceros siguen siendo riesgos residuales); la salida del escáner solo contiene recuentos y nunca imprime identificadores en bruto, texto coincidente ni rutas escaneadas. Las opciones de redacción de rutas siguen planificadas para `v0.2.0`.
- **Defensa ante documentos maliciosos (`v0.3.0`–`v0.4.0`):** Planificadas la validación por *magic bytes*, la descompresión acotada (`.take()`, límites de ratio/tamaño acumulado, bloqueo de *Zip Slip*) y los procesos *worker* aislados para extractores.
- **Cadena de suministro.** CI usa la versión fijada de Rust y el `Cargo.lock` del repositorio, ejecuta `cargo-deny` en los pull requests y configura ejecuciones diarias y manuales de `cargo-audit`. La ejecución programada usa la rama por defecto. Las publicaciones con `cargo-auditable`, los SBOM CycloneDX y las certificaciones de artefactos de GitHub siguen planificadas para `v1.0.0`.

### Política de dependencias

Toda dependencia directa requiere:
- Propósito documentado y justificación frente a alternativas de la biblioteca estándar.
- Revisión de licencia y estado de mantenimiento.
- Revisión de dependencias transitivas y código ejecutado en compilación (`build.rs` / macros procedurales).
- Features innecesarias desactivadas (`default-features = false`).
- Comprobación de avisos de seguridad con `cargo-deny` y `cargo-audit`.

---

## Arquitectura y documentación

```text
crates/
├── veilrag-core/        # Detectores y primitivas de escaneo (sanitizador, política y manifiesto planificados; sin Axum ni SQLite)
│   └── src/detectors/
│       ├── common/      # IBAN UE, tarjetas (Luhn), emails (secretos técnicos y entropía planificados)
│       ├── spain/       # Especialización inicial: DNI, NIE, CIF, NIF (K/L/M), NUSS, teléfonos ES
│       ├── portugal/    # Planificado / extensible por la comunidad
│       ├── france/      # Planificado / extensible por la comunidad
│       ├── germany/     # Planificado / extensible por la comunidad
│       └── italy/       # Planificado / extensible por la comunidad
├── veilrag-extract/     # Extractores acotados UTF-8 de texto/estructurados y recorrido seguro (guardias de archivo planificadas v0.3.0)
├── veilrag-cli/         # Binario CLI único (scan y verify implementados; sanitize planificado) — sin Axum ni Tokio
└── veilrag-web/         # (v0.5.0) Dashboard local opcional (crate Axum aislado)
```

- [Arquitectura y workspace Open-Core (EN)](docs/architecture.md)
- [Diseño de seguridad y cadena de suministro (incluye controles previstos) (EN)](docs/supply-chain-security.md)
- [Mapeo normativo, niveles de linaje y esquema de manifiesto (EN)](docs/compliance-mapping.md)
- [Cobertura de identificadores y límites de detectores (EN)](docs/identifier-coverage.md)
- [Roadmap incremental por versiones (EN)](docs/roadmap.md)

---

## Testing, benchmarks y limitaciones conocidas

Las comprobaciones locales del corpus sintético se ejecutan con `cargo test -p veilrag-cli --locked --test corpus_quality -- --nocapture`. El informe de calidad clasifica por separado el desarrollo, `evaluation-v1` y `evaluation-v2` y nunca combina sus recuentos. Ambas versiones de evaluación congeladas informan de 18 archivos completos y 18 hallazgos esperados y reales con cero falsos positivos y falsos negativos; los resultados de los fixtures de desarrollo existentes no cambian, mientras que el nuevo manifiesto `detector-enhancements` amplía el conjunto de desarrollo. Estos conjuntos sintéticos pequeños no establecen precisión en datos reales. Las mediciones de rendimiento, memoria pico y benchmarks siguen pendientes.

- **Versiones de evaluación y límites:** `evaluation-v1/` está congelado y es histórico. El issue #20 detectó que sus fixtures totalmente negativos de `es_phone` y `payment_card` reutilizan plantillas de desarrollo tras quitar el encabezado y normalizar los dígitos, lo que reduce la evidencia independiente de falsos positivos para esos dos detectores sin cambiar las etiquetas ni las puntuaciones congeladas. `evaluation-v2/` sustituye esos dos negativos por negativos puros nuevos de teléfono y tarjeta y conserva sin cambios los otros 16 archivos de evaluation-v1; por tanto, solo aporta evidencia independiente de falsos positivos para esos dos detectores, y sus 18 aciertos proceden de los archivos reutilizados. Ambas versiones permanecen separadas en los informes.
- **Corpus sintético (`tests/corpus/`):** Fixtures por detector (`card/`, `dni/`, `email/`, `iban/`, `nif/`, `phone/`), fixtures de mejoras de detectores (`detector-enhancements/` para los issues #39–#41), casos de aceptación de identificadores y formatos estructurados (`t08-identifiers/`, `t08-acceptance/`), los conjuntos congelados `evaluation-v1/` y `evaluation-v2/` y etiquetas esperadas en `expected-results/` (exclusivamente datos ficticios, nunca datos personales reales).
- **Cobertura de mejoras de detectores (Issues #39–#41):** El manifiesto `detector-enhancements` añade fixtures de aceptación documentados para teléfonos con `34` sin `+` y prefijos entre paréntesis, prefijos de IVA `ES` pegados y letras Unicode en correos dentro del conjunto de desarrollo; los conjuntos de evaluación congelados no cambian. La detección de teléfonos con `34` sin `+` carece de dígito de control y asume un riesgo acotado de falsos positivos en secuencias de 11 dígitos que empiezan por `34` a cambio de cubrir números españoles sin prefijo `+`. El soporte de correos Unicode exige etiquetas finales/TLD ASCII o Punycode y excluye marcas combinantes NFD e indicadores ordinales (ver [Cobertura de identificadores y límites de detectores (EN)](docs/identifier-coverage.md)).
- **Métricas previstas por release:** rendimiento (MB/s), memoria pico, tamaño del binario, tiempo de arranque, dependencias directas y transitivas, precisión/recall por detector, cobertura de extracción, porcentaje parcialmente analizado y hallazgos residuales tras el saneamiento.
- **Convenciones de límites de identificadores:** Los intervalos agrupados de IBAN, tarjetas de pago, teléfonos españoles y NUSS aceptan espacio ASCII, espacio duro (`U+00A0`) y espacio fino duro (`U+202F`) como separadores de agrupación; las reglas de vecinos cortos en tarjetas agrupadas, importes finales y solapamientos parciales en IBAN, tokens adyacentes en teléfonos españoles y la heurística acotada de elegibilidad para tarjetas compactas que empiezan por `1` están documentadas en [Cobertura de identificadores y límites de detectores (EN)](docs/identifier-coverage.md). El contrato de regresiones de revisión resuelve solapamientos parciales de IBAN al rango válido extendido conservando la supresión de sufijos contenidos; recupera tarjetas agrupadas junto a barras `/` y fechas de caducidad adjuntas en las 27 combinaciones de espacios de agrupación; detecta tríos y cuartetos completos de teléfonos, rechaza continuaciones con guiones malformados, vecinos con fechas inválidas en el calendario gregoriano y etiquetas independientes `ext.` pegadas; y conserva las alertas de tarjetas agrupadas válidas por Luhn salvo en la excepción acotada `Tel.` + teléfono compacto + código postal independiente de cinco dígitos (que emite solo el teléfono: salida `0` con `--fail-on critical`, `1` con `--fail-on medium`).
- **Limitaciones conocidas:** La extracción de documentos enriquecidos (`.pdf`, `.docx`, `.xlsx`, `.zip`) está planificada para `v0.3.0`; está previsto señalar los PDFs solo imagen como puntos ciegos (sin OCR embebido). El CIF de entidad sigue la política de control de compatibilidad T08 documentada y el NIF personal `K/L/M` cubre solo el subconjunto numérico de siete dígitos ASCII; la detección de teléfonos españoles con `34` sin `+` carece de dígito de control y asume un riesgo acotado de falsos positivos en secuencias de 11 dígitos que empiezan por `34`; las letras Unicode en correos se aceptan solo en parte local y etiquetas no finales del dominio (TLD ASCII o Punycode), sin normalización ni relajación de indicadores ordinales; las primeras versiones usan validación determinista y heurísticas en lugar de NER basado en ML (previsto como ONNX local opcional en `v3.0.0`); las referencias al RGPD y al EU AI Act son soporte técnico orientativo, no asesoramiento jurídico.

El caso de buzón de voz de `evaluation-v2` sirvió para definir la regla del prefijo `ext.` pegado al número. La [nota sobre la evaluación](docs/t09-task-report.md#detector-review-follow-up) explica cómo se contabiliza ese caso.

---

## Contribuciones y licencia

- Sigue la [política de seguridad](SECURITY.md) para informar de vulnerabilidades en privado. Usa datos sintéticos en los informes. Las guías de contribución siguen planificadas.
- Las crates de código abierto usan la licencia dual **MIT OR Apache-2.0**, tal como figura en los metadatos de Cargo. Consulta [MIT](LICENSE-MIT) y [Apache-2.0](LICENSE-APACHE).
- **Plataforma Comercial:** Licencia comercial propietaria en repositorio privado independiente.
