# VeilRAG

🌐 **English** | [Español](./README.es.md)

> **A privacy-first, offline PII and secrets scanner built in Rust for secure RAG and AI data pipelines.**

Detect sensitive information locally today; sanitization, SHA-256 manifest verification and AI data-lineage tracking are planned for later releases—all designed to run locally without external APIs or telemetry.

> 🚧 **Pre-`v0.1.0`** — The local `veilrag scan` CLI implements the `v0.1.0` text/structured scan scope for UTF-8 text/Markdown (`.txt`, `.md`), CSV, JSON and dotenv files and directories, with nine validated Spanish/EU PII detectors and the `--fail-on` / `--allow-incomplete` exit contract. Release hardening and `T10` security/release controls are still being added (hosted CI results are not claimed here); `v0.2.0+` capabilities remain planned.

---

## Quick Start

```bash
# v0.1.0 (current, pre-release) — Scan UTF-8 text, Markdown, CSV, JSON and dotenv files or directories
veilrag scan tests/corpus/dni/valid.txt
veilrag scan tests/corpus/t08-acceptance/markdown/coverage.md
veilrag scan tests/corpus/t08-acceptance/csv/quoted_multiline.csv
veilrag scan tests/corpus/t08-acceptance/json/coverage.json
veilrag scan tests/corpus/t08-acceptance/dotenv/literal/.env
veilrag scan ./documents
veilrag scan ./documents --fail-on high
veilrag scan --fail-on=critical --allow-incomplete ./documents
veilrag scan -- -name-starting-with-dash.txt
veilrag --version
veilrag --help
veilrag scan --help

# v0.2.0 (planned) — Secrets, declared target AI manifest, Pre-RAG sanitization & verification
veilrag scan ./documents \
  --target-ai "support-rag-v1" \
  --output ./manifest.json \
  --fail-on high

veilrag sanitize ./documents --output-dir ./sanitized --manifest ./manifest.json
veilrag verify ./manifest.json --source ./documents
```

Build the pre-release binary with `cargo build --workspace --locked`; the `veilrag` examples assume the resulting binary is on your `PATH` (for example `target/debug/veilrag`, `.exe` on Windows). The `v0.2.0` examples below are planned interfaces and are not available in `v0.1.0`.

`scan` accepts exactly one non-empty path and supports `--fail-on LEVEL`, `--fail-on=LEVEL`, `--allow-incomplete`, and `-h`/`--help`. Levels are ASCII case-insensitive (`low`, `medium`, `high` or `critical`); an unknown or missing level exits `2` without scanning. Options may appear before or after the single path, and `--` ends option parsing before a path that starts with `-`.

### Supported Inputs, Coverage and Output

- **Text and Markdown (`.txt`, `.md`):** Bounded UTF-8 whole-file reads. Markdown headings, paragraphs and fenced text are scanned as text.
- **CSV (`.csv`):** All cells are scanned, including quoted delimiters and multiline cells.
- **JSON (`.json`):** Keys, string values and numbers (numeric tokens) are scanned; string escapes map back to the original source. An empty JSON file is malformed.
- **Dotenv (`.env`, `*.env`, `.env.*` with a non-empty suffix):** Scans values and skips comments. Accepts LF and CRLF line endings. A lone carriage return is malformed. Dotenv names take priority over other extensions, so `.env.json` is treated as dotenv.

Structured files are processed field by field. If a syntax error or structured resource limit interrupts a file, findings from earlier fully validated fields are retained, the provisional field is discarded, the file counts as requiring review rather than analyzed, and the scan is marked incomplete. Other files continue. An incomplete scan prints the summary to stdout, emits one static `Warning: incomplete scan - <reason>.` line per active reason to stderr, and exits `3` unless `--allow-incomplete` is passed; that flag suppresses only exit `3`, preserving warnings and leaving argument/root errors (`2`) and internal/output errors (`4`) intact. Exit status precedence is `4 > 2 > 3 > 1 > 0`.

Output is privacy-safe: stdout contains only summary counts and `Status` (`COMPLETE` or `INCOMPLETE`), while stderr contains only fixed warnings and diagnostics. Neither stream prints raw identifiers, matched text or scanned paths. `CIF`, `NIF` and `NUSS` summary rows appear only when their count is nonzero; the other finding rows remain present, including zero counts.

### Example Output *(Illustrative only — planned `v0.2.0`+ flags and `v0.3.0`+ rich-document scope; not produced by the current `v0.1.0` CLI)*

Invocation: `veilrag scan ./documents --target-ai "support-rag-v1" --output ./manifest.json --fail-on high`

```text
  DOCUMENT SECURITY SCAN
  ──────────────────────────────────────────
  Target AI (declared)     support-rag-v1
  Files discovered         128
  Files analyzed           124
  Files requiring review     4  (unreadable / scanned PDFs without text layer)

  FINDINGS
  ──────────────────────────────────────────
  Personal data (DNI/NIE, email, phone)    426
  Financial & employment (IBAN, cards)      38
  GDPR Art. 9 contextual indicators          3
  Technical secrets (API keys, tokens)       7

  Critical findings                          7
  Total findings                           474

  STATUS                   INCOMPLETE SCAN (exit code 3)
  Manifest                 manifest.json
```

> By default, incomplete coverage (such as unreadable files, image-only PDFs, or malformed structured input) returns **exit code `3`**, which takes precedence over threshold findings (`1`) so coverage blind spots are never silently masked. Passing `--allow-incomplete` suppresses only exit `3`: warnings remain, the exit code becomes `1` when a configured `--fail-on` threshold is met, or `0` otherwise, while argument/root errors (`2`) and internal/output errors (`4`) are unchanged.

### First Release Scope (`v0.1.0`)

To ship a small, audited, well-tested foundation first, **`v0.1.0`** focuses strictly on:
- Single-binary Rust CLI + plain/structured text formats (`.txt`, `.md`, `.csv`, `.json`, `.env`) — implemented in the pre-release.
- Validated Spanish & common European PII detectors (`DNI/NIE`, entity `CIF`, personal numeric `K/L/M` NIF, `IBAN`, `NUSS`, `Luhn` cards, ES phones, emails) — implemented in the pre-release.
- Documented exit codes and reproducible synthetic corpus (`tests/corpus/`) — implemented. The in-progress `T10` release hardening is adding the dual license texts, `SECURITY.md`, `THREAT_MODEL.md`, `deny.toml`/`cargo-deny` on pull requests, scheduled `cargo-audit`, and dependency-tree/offline-run checks. CI configuration covers formatting, Clippy, locked builds/tests and corpus quality; hosted CI results are not claimed here.

---

## Exit Codes

### `scan` Exit Codes

| Code | Meaning |
| ---: | :--- |
| `0` | Complete scan with no configured threshold met, or incomplete scan with `--allow-incomplete` and no configured threshold met |
| `1` | Complete scan with a finding at or above `--fail-on`, or incomplete scan with `--allow-incomplete` whose retained findings meet the threshold |
| `2` | Invalid CLI arguments (including an unknown or missing `--fail-on` level) or invalid scan root |
| `3` | Incomplete scan (truncated, unreadable, unsupported or skipped inputs, traversal limits, or scanner budget exhaustion), unless `--allow-incomplete` is passed; overrides `1` |
| `4` | Internal or output error; highest precedence, even with `--allow-incomplete` |

Detector severities, ordered lowest to highest (`low < medium < high < critical`):

| Detector | Severity |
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

`cif` is the entity NIF/CIF detector (`medium`); `nif` covers personal numeric `K/L/M` NIF (`high`, seven-digit numeric subset); and `nuss` covers NUSS (`high`).

`scan` behavior: stdout contains only summary counts and `Status`; incomplete scans add one static `Warning: incomplete scan - <reason>.` line per active reason to stderr and exit `3` unless `--allow-incomplete` is passed. `--fail-on LEVEL` and `--fail-on=LEVEL` (ASCII case-insensitive) compare the threshold against the highest severity among retained findings, including findings kept from partial structured scans; absent thresholds and absent findings never trigger exit `1`. `--allow-incomplete` suppresses only exit `3`, preserving warnings and returning `0` or `1` according to the threshold, while errors `2` and `4` remain intact. An invalid scan root prints only `Error: invalid scan root.` to stderr and exits `2`. An internal or output error makes a best-effort write of `Error: internal failure.` to stderr and exits `4`. Neither stream prints raw identifiers, matched text or scanned paths. Precedence is `4 > 2 > 3 > 1 > 0`.

### `verify` Exit Codes (`v0.2.0`)

| Code | Meaning |
| ---: | :--- |
| `0` | Every file in the manifest exists and matches its recorded SHA-256 digest |
| `1` | Hash mismatch, missing file, or unexpected modification detected |
| `2` | Invalid arguments or malformed manifest |
| `4` | Internal error |

---

## Design Goals

- **Offline local core:** Local scanning, sanitization, and verification are designed to run 100 % offline with zero telemetry; future cloud connectors (`v2.0.0`) are strictly opt-in.
- **International architecture, Spain-first specialization:** Country-modular detectors (`common/`, `spain/`, extensible to `portugal/`, `france/`, `germany/`, `italy/`).
- **Minimal dependency footprint:** Strict dependency policy on `veilrag-core` and `veilrag-cli`; zero Node.js/npm stack.
- **Deterministic & auditable:** Explicit extraction failures, separation of sensitive content findings from file paths/metadata, and verifiable SHA-256 manifests.
- **Three-stage AI data traceability:** Progressing from *declared* pre-ingestion lineage (`v0.2.0`), to *verified* RAG ingestion (`v2.0.0`), to *observed* runtime LLM/MCP traceability (`v3.0.0`).

---

## Capabilities & Status

*Status: ✅ Implemented · 🚧 In progress · 📋 Planned · 🔬 Experimental*

### Open-Source Core *(`MIT OR Apache-2.0`)*

| Capability | Status | Target Version |
| :--- | :---: | :---: |
| CLI + plain/structured text (`.txt`, `.md`, `.csv`, `.json`, `.env`) | ✅ Implemented (pre-release) | `v0.1.0` |
| Validated Spanish/EU PII detectors (`common/` + `spain/`) | ✅ Implemented (pre-release) | `v0.1.0` |
| License texts, `SECURITY.md`, STRIDE threat model, `cargo-deny`, scheduled `cargo-audit` and offline checks | 🚧 In progress | `v0.1.0` |
| Technical secrets, Shannon entropy & GDPR Art. 9 heuristics | 📋 Planned | `v0.2.0` |
| Pre-RAG sanitization & pseudonymization (`sanitize --output-dir`) | 📋 Planned | `v0.2.0` |
| SHA-256 manifests (*declared* lineage) & `verify` subcommand | 📋 Planned | `v0.2.0` |
| Bounded extractors for `.pdf`, `.docx`, `.xlsx`, `.zip` | 📋 Planned | `v0.3.0` |
| Isolated extractor worker process, fuzzing & benchmarks | 📋 Planned | `v0.4.0` |
| Optional local dashboard (`crates/veilrag-web`) & HTML/print reports | 📋 Planned | `v0.5.0` |
| Stable cross-platform single-binary release (`v1.0.0`) | 📋 Planned | `v1.0.0` |
| Opt-in runtime LLM/MCP audit proxy (*observed* traceability) & WASM | 📋 Planned | `v3.0.0` |

### Commercial Platform *(Separate Private Repository — `v1.x Pro`+)*

| Capability | Status | Target Version |
| :--- | :---: | :---: |
| Multi-client agency dashboard & audit history (SQLite WAL) | 📋 Planned | `v1.x Pro` |
| White-label branding & offline executive PDF reports | 📋 Planned | `v1.x Pro` |
| Opt-in cloud connectors (Drive, Notion, SharePoint, S3) & *verified* RAG lineage | 📋 Planned | `v2.0.0` |
| Runtime agent/MCP governance console & alerts | 📋 Planned | `v3.0.0` |

---

## Detection Categories

1. **Personal Data (`v0.1.0`, implemented):** Spanish DNI/NIE (mod-23), entity NIF/CIF (mod-10), personal numeric K/L/M NIF (mod-23), Spanish phone numbers, email addresses.
2. **Financial & Employment Data (`v0.1.0`, implemented subset):** Spanish/EU IBAN (ISO 7064 mod-97), NUSS (mod-97), payment cards (Luhn). Payroll/salary contextual indicators are planned for `v0.2.0`.
3. **GDPR Special Categories (Art. 9 contextual heuristics — planned for `v0.2.0`):** Health/medical indicators, union membership, genetic/biometric references.
4. **Technical Secrets (planned for `v0.2.0`):** API keys & tokens (OpenAI, Anthropic, AWS, Stripe, GitHub, JWT, PEM private keys, connection strings) + Shannon entropy scoring.

> **Terminology note (AEPD / GDPR):** Replacing detected identifiers such as `[DNI_1]` performs **sanitization and pseudonymization**, not legally guaranteed anonymization, because indirect identifiers may remain in surrounding text. See [docs/compliance-mapping.md](docs/compliance-mapping.md).

---

## Security & Supply Chain Controls

*Status: controls below are implemented in the `v0.1.0` pre-release unless marked planned or in progress. The `T10` release-hardening controls are still being added; hosted CI results are not claimed here.*

- **Memory safety & bounds:** Implemented with `#![forbid(unsafe_code)]` (for our crates; transitive crates are reviewed separately) and `#![deny(clippy::unwrap_used, clippy::expect_used)]`, plus workspace lints denying `panic`, `todo`, `unimplemented` and `dbg_macro`.
- **Bounded parsing & resource limits:** Implemented without a regex engine through explicit bounded scans and byte, candidate, result, JSON nesting/segment/escape/decoded-byte/metadata/allocation and traversal limits; exhausted work is reported as incomplete rather than silently skipped.
- **RAM, logs & metadata hygiene:** Implemented `zeroize` wiping of application-controlled extracted and scratch buffers on drop (OS paging, compiler moves and copies made by callers or third-party code remain residual risks); scanner output is count-only and never prints raw identifiers, matched text or scanned paths. Path-redaction options remain planned for `v0.2.0`.
- **Hostile document defenses (`v0.3.0`–`v0.4.0`):** Planned magic-byte validation, bounded decompression (`.take()`, ratio/total-size caps, Zip Slip rejection), and isolated extractor worker processes.
- **Supply chain controls:** Committed `Cargo.lock`, pinned `rust-toolchain.toml`, `--locked` builds and tests, and a direct-dependency record (`DEPENDENCIES.md`) are implemented. The in-progress `T10` hardening is adding `deny.toml`/`cargo-deny` on pull requests, a scheduled `cargo-audit` workflow, and release dependency-tree and offline-run checks; `cargo-auditable` releases, CycloneDX SBOMs and GitHub Artifact Attestations remain planned for `v1.0.0`.

### Dependency Policy

Every direct dependency requires:
- A documented purpose and justification against standard library alternatives.
- A license and maintenance review.
- A review of transitive dependencies and build-time code (`build.rs` / proc-macros).
- Unnecessary features disabled (`default-features = false`).
- Continuous advisory monitoring (`cargo-deny` / `cargo-audit`; the `T10` workflows are in progress).

---

## Architecture & Documentation

```text
crates/
├── veilrag-core/        # Detectors and scanning primitives (sanitizer, policy, manifest planned; sync-only, no Axum/SQLite)
│   └── src/detectors/
│       ├── common/      # EU IBAN, Luhn cards, emails (technical secrets and entropy planned)
│       ├── spain/       # Initial specialization: DNI, NIE, CIF, NIF (K/L/M), NUSS, ES phones
│       ├── portugal/    # Planned / community-extensible
│       ├── france/      # Planned / community-extensible
│       ├── germany/     # Planned / community-extensible
│       └── italy/       # Planned / community-extensible
├── veilrag-extract/     # Bounded UTF-8 text/structured extractors and safe traversal (archive guards planned v0.3.0)
├── veilrag-cli/         # Single-binary CLI (scan implemented; sanitize and verify planned) — no Axum/Tokio
└── veilrag-web/         # (v0.5.0) Optional local dashboard (isolated Axum crate)
```

- [Architecture & Open-Core Workspace](docs/architecture.md)
- [Security & Supply Chain Design (including planned controls)](docs/supply-chain-security.md)
- [Compliance Mapping, Lineage Levels & Manifest Schema](docs/compliance-mapping.md)
- [Spanish Identifier Coverage](docs/identifier-coverage.md)
- [Incremental Release Roadmap](docs/roadmap.md)

---

## Testing, Benchmarks & Known Limitations

Local synthetic-corpus checks are executable with `cargo test -p veilrag-cli --locked --test corpus_quality -- --nocapture`. In the current synthetic development and frozen evaluation sets, all labeled findings matched with zero false positives or false negatives; these small sets do not establish real-world accuracy. Throughput, peak-memory and benchmark measurements remain pending.

- **Synthetic corpus (`tests/corpus/`):** Per-detector fixtures (`card/`, `dni/`, `email/`, `iban/`, `nif/`, `phone/`), identifier and structured acceptance cases (`t08-identifiers/`, `t08-acceptance/`), the frozen `evaluation-v1/` set, and expected labels in `expected-results/` (strictly synthetic, never real personal data).
- **Metrics planned per release:** throughput (MB/s), peak RAM, binary size, startup time, direct/transitive dependency count, precision/recall per detector, extraction coverage, partially analyzed ratio, and residual findings after sanitization.
- **Known limitations:** Rich document extraction (`.pdf`, `.docx`, `.xlsx`, `.zip`) is planned for `v0.3.0`; image-only scanned PDFs are planned to be flagged as coverage gaps (no embedded OCR). Entity CIF follows the documented T08 compatibility control policy and personal `K/L/M` NIF covers the seven-ASCII-digit numeric subset only; early releases use deterministic validation/heuristics rather than ML-based NER (planned as optional local ONNX in `v3.0.0`); references to GDPR / EU AI Act are technical support indicators, not legal advice.

---

## Contributing & License

- Contribution guidelines (`CONTRIBUTING.md`) remain planned. `v0.1.0` hardening (`T10`) is adding `SECURITY.md` with private vulnerability reporting through GitHub Private Vulnerability Reporting; never include real personal data, live credentials or secrets in reports.
- **Open-Source Core (`veilrag-core`, `veilrag-extract`, `veilrag-cli`; `veilrag-web` planned):** Dual-licensed under **MIT OR Apache-2.0**, matching the Cargo metadata; `LICENSE-MIT` and `LICENSE-APACHE` texts are being added in the `T10` hardening.
- **Commercial Platform:** Proprietary license in a separate private repository.
