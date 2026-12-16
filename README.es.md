# VeilRAG

🌐 [English](./README.md) | **Español**

> **Escáner local y offline de datos personales y secretos desarrollado en Rust para proteger los datos antes de incorporarlos a sistemas RAG e IA.**

Detecta información sensible, sanea documentos, verifica su integridad con manifiestos SHA-256 y traza qué datos llegan a tus sistemas de IA: todo en local, sin APIs externas ni telemetría.

> 🚧 **Pre-`v0.1.0`** — La CLI local `veilrag scan` para archivos y directorios `.txt` UTF-8 ya es ejecutable; los formatos estructurados, las opciones de umbral y el endurecimiento de release siguen planificados.

---

## Inicio rápido

```bash
# v0.1.0 (actual) — Escanear un archivo o directorio .txt UTF-8
veilrag scan tests/corpus/dni/valid.txt
veilrag scan ./documentos
veilrag scan -- -archivo-que-empieza-por-guion.txt
veilrag --version
veilrag --help
veilrag scan --help

# Planificado — política de umbral (T07) y formatos estructurados adicionales (T08)
veilrag scan ./documentos --fail-on high

# v0.2.0 — Secretos, manifiesto con IA destino declarada, saneamiento Pre-RAG y verificación
veilrag scan ./documentos \
  --target-ai "soporte-rag-v1" \
  --output ./manifest.json \
  --fail-on high

veilrag sanitize ./documentos --output-dir ./procesados --manifest ./manifest.json
veilrag verify ./manifest.json --source ./documentos
```

Actualmente `scan` acepta exactamente una ruta no vacía y ninguna opción salvo `-h`/`--help`; usa `--` antes de una ruta que empiece por `-`. Opciones como `--fail-on` (T07) y formatos distintos de `.txt` (T08) están planificados. Un análisis incompleto imprime el resumen en stdout, una advertencia por cada motivo activo en stderr y devuelve `3`.

### Ejemplo de salida *(Ilustrativo — alcance documental de `v0.3.0`+)*

Invocación: `veilrag scan ./documentos --target-ai "soporte-rag-v1" --output ./manifest.json --fail-on high`

```text
  DOCUMENT SECURITY SCAN
  ──────────────────────────────────────────
  Target AI (declared)     soporte-rag-v1
  Files discovered         128
  Files analyzed           124
  Files requiring review     4  (ilegibles / PDFs escaneados sin capa de texto)

  FINDINGS
  ──────────────────────────────────────────
  Datos personales (DNI/NIE, email, tel.)   426
  Financieros y laborales (IBAN, tarjetas)   38
  Heurísticas Art. 9 RGPD                     3
  Secretos técnicos (API keys, tokens)        7

  Hallazgos críticos                          7
  Total hallazgos                           474

  STATUS                   INCOMPLETE SCAN (exit code 3)
  Manifest                 manifest.json
```

> Por defecto, una cobertura incompleta (como archivos ilegibles o PDFs solo imagen) devuelve **exit code `3`**, que prevalece sobre los hallazgos de umbral (`1`) para que los puntos ciegos nunca queden ocultos. Pasar `--allow-incomplete` rebaja los archivos incompletos a advertencias y devuelve `1` (o `0` si no se supera `--fail-on`).

### Alcance de la primera versión (`v0.1.0`)

Para publicar primero una base pequeña, auditada y bien probada, **`v0.1.0`** se centra estrictamente en:
- Binario único CLI en Rust + formatos de texto plano/estructurado (`.txt`, `.md`, `.csv`, `.json`, `.env`).
- Detectores validados de PII española y europea común (`DNI/NIE`, `CIF/NIF`, `IBAN`, `NUSS`, tarjetas `Luhn`, teléfonos ES, emails).
- Códigos de salida documentados, corpus sintético reproducible (`tests/corpus/`), `THREAT_MODEL.md`, `SECURITY.md` y CI (`cargo test`, `clippy`, `cargo-deny`, `cargo-audit`).

---

## Códigos de salida

### Códigos de salida de `scan` (actuales y planificados)

| Código | Significado |
| ---: | :--- |
| `0` | Análisis completado con cobertura completa |
| `1` | Planificado para T07: hallazgos iguales o superiores a `--fail-on` |
| `2` | Argumentos incorrectos o raíz de análisis inválida |
| `3` | Análisis incompleto (archivos truncados, ilegibles, no soportados u omitidos, límites de recorrido o presupuesto del escáner agotado) |
| `4` | Error interno o de salida |

Comportamiento actual de `scan`: los análisis completos imprimen el resumen en stdout y salen con `0`; los incompletos imprimen el resumen en stdout y una línea `Warning: incomplete scan - <reason>.` por cada motivo activo en stderr, y salen con `3`. Una raíz de análisis inválida imprime solo `Error: invalid scan root.` en stderr y sale con `2`. Un error interno o de salida intenta imprimir `Error: internal failure.` en stderr y sale con `4`. `--fail-on` y `--allow-incomplete` siguen planificados para T07, incluida la precedencia `4 > 2 > 3 > 1 > 0`.

### Códigos de salida en `verify` (`v0.2.0`)

| Código | Significado |
| ---: | :--- |
| `0` | Todos los archivos del manifiesto existen y coinciden con su huella SHA-256 |
| `1` | Discrepancia de hash, archivo ausente o modificación inesperada detectada |
| `2` | Argumentos inválidos o manifiesto malformado |
| `4` | Error interno |

---

## Objetivos de diseño

- **Núcleo local offline:** El escaneo, saneamiento y verificación locales están diseñados para ejecutarse 100 % offline sin telemetría; los conectores cloud futuros (`v2.0.0`) serán estrictamente opcionales (*opt-in*).
- **Arquitectura internacional con especialización inicial en España:** Detectores modulares por país (`common/`, `spain/`, extensibles a `portugal/`, `france/`, `germany/`, `italy/`).
- **Superficie mínima de dependencias:** Política estricta de dependencias en `veilrag-core` y `veilrag-cli`; sin ecosistema Node.js/npm.
- **Determinista y auditable:** Fallos de extracción explícitos, separación entre hallazgos sensibles y rutas/metadatos de archivo, y manifiestos SHA-256 verificables.
- **Trazabilidad de datos en IA en tres niveles:** Evolución progresiva de linaje *declarado* pre-ingesta (`v0.2.0`), a linaje *verificado* en RAG (`v2.0.0`), hasta trazabilidad *observada* en ejecución sobre LLM/MCP (`v3.0.0`).

---

## Capacidades planificadas

*Estado: ✅ Implementado · 🚧 En desarrollo · 📋 Planificado · 🔬 Experimental*

### Núcleo Open-Source *(Planificado — `Apache-2.0` / `MIT`)*

| Capacidad | Estado | Versión objetivo |
| :--- | :---: | :---: |
| CLI + texto plano/estructurado (`.txt`, `.md`, `.csv`, `.json`, `.env`) | 📋 Planificado | `v0.1.0` |
| Detectores validados de PII española/UE (`common/` + `spain/`) | 📋 Planificado | `v0.1.0` |
| Secretos técnicos, entropía de Shannon y heurísticas Art. 9 RGPD | 📋 Planificado | `v0.2.0` |
| Saneamiento y seudonimización Pre-RAG (`sanitize --output-dir`) | 📋 Planificado | `v0.2.0` |
| Manifiestos SHA-256 (linaje *declarado*) y subcomando `verify` | 📋 Planificado | `v0.2.0` |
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

1. **Datos personales:** DNI/NIE español (módulo 23), CIF/NIF, teléfonos españoles, correos electrónicos.
2. **Datos financieros y laborales:** IBAN español/europeo (ISO 7064 módulo 97), NUSS (módulo 97), tarjetas bancarias (Luhn) e indicadores contextuales de nóminas/salarios.
3. **Categorías especiales del RGPD (heurísticas contextuales Art. 9):** Indicadores de salud, afiliación sindical o referencias genéticas/biométricas.
4. **Secretos técnicos:** API keys y tokens (OpenAI, Anthropic, AWS, Stripe, GitHub, JWT, claves privadas PEM, *connection strings*) + análisis de entropía de Shannon.

> **Nota terminológica (AEPD / RGPD):** Sustituir identificadores detectados como `[DNI_1]` constituye **saneamiento y seudonimización**, no anonimización legal garantizada, ya que el texto circundante puede permitir la reidentificación. Ver [docs/compliance-mapping.md](docs/compliance-mapping.md).

---

## Controles previstos de seguridad y cadena de suministro

*Todos los controles siguientes son requisitos arquitectónicos previstos para implementarse progresivamente a partir de `v0.1.0`:*

- **Seguridad de memoria y límites:** `veilrag-core` previsto con `#![forbid(unsafe_code)]` (aplicable al propio crate; dependencias transitivas auditadas aparte) y `#![deny(clippy::unwrap_used, clippy::expect_used)]`.
- **Expresiones regulares con complejidad acotada:** Previsto sobre el motor `regex` de Rust sin backtracking exponencial (`O(m × n)` en búsquedas individuales y `O(m × n²)` en determinadas operaciones iterativas), acompañado de límites de tamaño e iteración para mitigar DoS.
- **Higiene de RAM, logs y metadatos:** Borrado previsto con `zeroize` en buffers controlados por la aplicación (asumiendo como riesgos residuales la paginación del SO, copias de stack y buffers de librerías); cero PII en claro en logs; separación explícita entre hallazgos de contenido y rutas/metadatos de archivo (con opciones previstas de redacción de rutas).
- **Defensa ante documentos maliciosos (`v0.3.0`–`v0.4.0`):** Validación por *magic bytes*, descompresión acotada (`.take()`, límites de ratio/tamaño acumulado, bloqueo de *Zip Slip*) y procesos *worker* aislados para extractores.
- **Cadena de suministro:** `Cargo.lock` commiteado, compilaciones con `--locked`, `rust-toolchain.toml`, `cargo-deny`, `cargo-audit` programado, releases con `cargo-auditable`, SBOM CycloneDX y *GitHub Artifact Attestations*.

### Política de dependencias

Toda dependencia directa requerirá:
- Propósito documentado y justificación frente a alternativas de la biblioteca estándar.
- Revisión de licencia y estado de mantenimiento.
- Revisión de dependencias transitivas y código ejecutado en compilación (`build.rs` / macros procedurales).
- Features innecesarias desactivadas (`default-features = false`).
- Monitorización continua de avisos de seguridad (`cargo-deny` / `cargo-audit`).

---

## Arquitectura y documentación

```text
crates/
├── veilrag-core/        # Detectores, sanitizador, política, manifiesto (sin Axum ni SQLite)
│   └── src/detectors/
│       ├── common/      # IBAN UE, tarjetas (Luhn), emails, secretos técnicos, entropía
│       ├── spain/       # Especialización inicial: DNI, NIE, CIF, NUSS, teléfonos ES
│       ├── portugal/    # Planificado / extensible por la comunidad
│       ├── france/      # Planificado / extensible por la comunidad
│       ├── germany/     # Planificado / extensible por la comunidad
│       └── italy/       # Planificado / extensible por la comunidad
├── veilrag-extract/     # Extractores detrás de traits + guardias anti-bomb y anti-Zip Slip
├── veilrag-cli/         # Binario CLI único (scan, sanitize, verify) — sin Axum ni Tokio
└── veilrag-web/         # (v0.5.0) Dashboard local opcional (crate Axum aislado)
```

- [Arquitectura y workspace Open-Core (EN)](docs/architecture.md)
- [Controles previstos de seguridad y cadena de suministro (EN)](docs/supply-chain-security.md)
- [Mapeo normativo, niveles de linaje y esquema de manifiesto (EN)](docs/compliance-mapping.md)
- [Roadmap incremental por versiones (EN)](docs/roadmap.md)

---

## Testing, benchmarks y limitaciones conocidas

`[Pendiente de benchmarks y métricas de precisión/recall sobre corpus sintético reproducible]`

- **Corpus sintético (`tests/corpus/`):** `valid-identifiers/`, `invalid-identifiers/`, `false-positives/`, `synthetic-invoices/`, `synthetic-payrolls/`, `mixed-documents/` y `expected-results/` (exclusivamente datos ficticios, nunca datos personales reales).
- **Métricas previstas por release:** rendimiento (MB/s), memoria pico, tamaño del binario, tiempo de arranque, dependencias directas y transitivas, precisión/recall por detector, cobertura de extracción, porcentaje parcialmente analizado y hallazgos residuales tras el saneamiento.
- **Limitaciones conocidas:** Los PDFs solo imagen se señalan como puntos ciegos (sin OCR embebido); las primeras versiones usan validación determinista y heurísticas en lugar de NER basado en ML (previsto como ONNX local opcional en `v3.0.0`); las referencias al RGPD y al EU AI Act son soporte técnico orientativo, no asesoramiento jurídico.

---

## Contribuciones y licencia

- Las guías de contribución (`CONTRIBUTING.md`) y divulgación de vulnerabilidades (`SECURITY.md`) están previstas para `v0.1.0`.
- **Núcleo Open-Source (`veilrag-core`, `veilrag-extract`, `veilrag-cli`, `veilrag-web`):** Doble licencia prevista **Apache-2.0** o **MIT** (`LICENSE-APACHE` y `LICENSE-MIT` a añadir antes de publicar).
- **Plataforma Comercial:** Licencia comercial propietaria en repositorio privado independiente.
