# VeilRAG

🌐 **English** | [Español](./README.es.md)

> **A privacy-first, offline PII and secrets scanner built in Rust for secure RAG and AI data pipelines.**

Detect sensitive information, sanitize documents, verify integrity with SHA-256 manifests, and track what data reaches your AI systems—locally, without external APIs or telemetry.

> 🚧 **Pre-`v0.1.0`** — The local `veilrag scan` CLI for UTF-8 `.txt` files and directories is executable; structured formats, threshold flags and release hardening remain planned.

---

## Quick Start

```bash
# v0.1.0 (current) — Scan a UTF-8 .txt file or directory
veilrag scan tests/corpus/dni/valid.txt
veilrag scan ./documents
veilrag scan -- -name-starting-with-dash.txt
veilrag --version
veilrag --help
veilrag scan --help

# Planned — threshold policy (T07) and additional structured formats (T08)
veilrag scan ./documents --fail-on high

# v0.2.0 — Secrets, declared target AI manifest, Pre-RAG sanitization & verification
veilrag scan ./documents \
  --target-ai "support-rag-v1" \
  --output ./manifest.json \
  --fail-on high

veilrag sanitize ./documents --output-dir ./sanitized --manifest ./manifest.json
veilrag verify ./manifest.json --source ./documents
```

`scan` currently accepts exactly one non-empty path and no flags besides `-h`/`--help`; use `--` before a path that starts with `-`. Options such as `--fail-on` (T07) and formats other than `.txt` (T08) are planned. An incomplete scan prints the summary to stdout, one warning per active reason to stderr, and exits `3`.

### Example Output *(Illustrative — `v0.3.0`+ rich-document scope)*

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

> By default, incomplete coverage (such as unreadable or image-only PDFs) returns **exit code `3`**, which takes precedence over threshold findings (`1`) so coverage blind spots are never silently masked. Passing `--allow-incomplete` downgrades incomplete files to warnings and returns `1` (or `0` if below `--fail-on`).

### First Release Scope (`v0.1.0`)

To ship a small, audited, well-tested foundation first, **`v0.1.0`** focuses strictly on:
- Single-binary Rust CLI + plain/structured text formats (`.txt`, `.md`, `.csv`, `.json`, `.env`).
- Validated Spanish & common European PII detectors (`DNI/NIE`, `CIF/NIF`, `IBAN`, `NUSS`, `Luhn` cards, ES phones, emails).
- Documented exit codes, reproducible synthetic corpus (`tests/corpus/`), `THREAT_MODEL.md`, `SECURITY.md`, and CI (`cargo test`, `clippy`, `cargo-deny`, `cargo-audit`).

---

## Exit Codes

### `scan` Exit Codes (Current and Planned)

| Code | Meaning |
| ---: | :--- |
| `0` | Scan completed cleanly with complete coverage |
| `1` | Planned for T07: findings met or exceeded `--fail-on` |
| `2` | Invalid CLI arguments or invalid scan root |
| `3` | Incomplete scan (truncated, unreadable, unsupported or skipped inputs, traversal limits, or scanner budget exhaustion) |
| `4` | Internal or output error |

Current `scan` behavior: complete scans print the summary to stdout and exit `0`; incomplete scans print the summary to stdout and one `Warning: incomplete scan - <reason>.` line per active reason to stderr, then exit `3`. An invalid scan root prints only `Error: invalid scan root.` to stderr and exits `2`. An internal or output error makes a best-effort write of `Error: internal failure.` to stderr and exits `4`. `--fail-on` and `--allow-incomplete` remain planned for T07, including the precedence `4 > 2 > 3 > 1 > 0`.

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

## Planned Capabilities

*Status: ✅ Implemented · 🚧 In progress · 📋 Planned · 🔬 Experimental*

### Open-Source Core *(Planned — `Apache-2.0` / `MIT`)*

| Capability | Status | Target Version |
| :--- | :---: | :---: |
| CLI + plain/structured text (`.txt`, `.md`, `.csv`, `.json`, `.env`) | 📋 Planned | `v0.1.0` |
| Validated Spanish/EU PII detectors (`common/` + `spain/`) | 📋 Planned | `v0.1.0` |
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

1. **Personal Data:** Spanish DNI/NIE (mod-23), CIF/NIF, Spanish phone numbers, email addresses.
2. **Financial & Employment Data:** Spanish/EU IBAN (ISO 7064 mod-97), NUSS (mod-97), payment cards (Luhn), payroll/salary contextual indicators.
3. **GDPR Special Categories (Art. 9 contextual heuristics):** Health/medical indicators, union membership, genetic/biometric references.
4. **Technical Secrets:** API keys & tokens (OpenAI, Anthropic, AWS, Stripe, GitHub, JWT, PEM private keys, connection strings) + Shannon entropy scoring.

> **Terminology note (AEPD / GDPR):** Replacing detected identifiers such as `[DNI_1]` performs **sanitization and pseudonymization**, not legally guaranteed anonymization, because indirect identifiers may remain in surrounding text. See [docs/compliance-mapping.md](docs/compliance-mapping.md).

---

## Planned Security & Supply Chain Controls

*All controls below are architectural requirements planned to be implemented and enforced progressively from `v0.1.0` onward:*

- **Memory safety & bounds:** `veilrag-core` planned with `#![forbid(unsafe_code)]` (covering our own crate; transitive crates audited separately) and `#![deny(clippy::unwrap_used, clippy::expect_used)]`.
- **Bounded regex execution:** Planned on Rust's `regex` engine without exponential backtracking (`O(m × n)` for single matches, `O(m × n²)` for certain iterative operations), paired with explicit input-size and iteration limits to mitigate DoS.
- **RAM, logs & metadata hygiene:** Planned `zeroize` wiping of application-controlled buffers (acknowledging OS swap, stack moves, and third-party parser copies as residual risks); no plaintext PII in logs; explicit separation between content findings and file paths/metadata (with planned path-redaction options).
- **Hostile document defenses (`v0.3.0`–`v0.4.0`):** Magic-byte validation, bounded decompression (`.take()`, ratio/total-size caps, Zip Slip rejection), and isolated extractor worker processes.
- **Supply chain controls:** Committed `Cargo.lock`, `--locked` builds, `rust-toolchain.toml`, `cargo-deny`, scheduled `cargo-audit`, `cargo-auditable` releases, CycloneDX SBOMs, and GitHub Artifact Attestations.

### Dependency Policy

Every direct dependency will require:
- A documented purpose and justification against standard library alternatives.
- A license and maintenance review.
- A review of transitive dependencies and build-time code (`build.rs` / proc-macros).
- Unnecessary features disabled (`default-features = false`).
- Continuous advisory monitoring (`cargo-deny` / `cargo-audit`).

---

## Architecture & Documentation

```text
crates/
├── veilrag-core/        # Detectors, sanitizer, policy, manifest (sync-only, no Axum/SQLite)
│   └── src/detectors/
│       ├── common/      # EU IBAN, Luhn cards, emails, technical secrets, entropy
│       ├── spain/       # Initial specialization: DNI, NIE, CIF, NUSS, ES phones
│       ├── portugal/    # Planned / community-extensible
│       ├── france/      # Planned / community-extensible
│       ├── germany/     # Planned / community-extensible
│       └── italy/       # Planned / community-extensible
├── veilrag-extract/     # Trait-based file extractors + anti-bomb/Zip-Slip guards
├── veilrag-cli/         # Single-binary CLI (scan, sanitize, verify) — no Axum/Tokio
└── veilrag-web/         # (v0.5.0) Optional local dashboard (isolated Axum crate)
```

- [Architecture & Open-Core Workspace](docs/architecture.md)
- [Planned Security & Supply Chain Controls](docs/supply-chain-security.md)
- [Compliance Mapping, Lineage Levels & Manifest Schema](docs/compliance-mapping.md)
- [Incremental Release Roadmap](docs/roadmap.md)

---

## Testing, Benchmarks & Known Limitations

`[Pending benchmarks and precision/recall metrics on reproducible synthetic corpus]`

- **Synthetic corpus (`tests/corpus/`):** `valid-identifiers/`, `invalid-identifiers/`, `false-positives/`, `synthetic-invoices/`, `synthetic-payrolls/`, `mixed-documents/`, and `expected-results/` (strictly synthetic, never real personal data).
- **Metrics planned per release:** throughput (MB/s), peak RAM, binary size, startup time, direct/transitive dependency count, precision/recall per detector, extraction coverage, partially analyzed ratio, and residual findings after sanitization.
- **Known limitations:** Image-only scanned PDFs are flagged as coverage gaps (no embedded OCR); early releases use deterministic validation/heuristics rather than ML-based NER (planned as optional local ONNX in `v3.0.0`); references to GDPR / EU AI Act are technical support indicators, not legal advice.

---

## Contributing & License

- Contribution guidelines (`CONTRIBUTING.md`) and vulnerability disclosure (`SECURITY.md`) are planned for `v0.1.0`.
- **Open-Source Core (`veilrag-core`, `veilrag-extract`, `veilrag-cli`, `veilrag-web`):** Planned dual license under **Apache-2.0** or **MIT** (`LICENSE-APACHE` and `LICENSE-MIT` to be committed before release).
- **Commercial Platform:** Proprietary license in a separate private repository.
