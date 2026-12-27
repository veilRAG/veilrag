# Incremental Release Roadmap

Development is structured into small, independently shippable, tested releases. Core security controls, unit tests, and input validation are required from `v0.1.0`.

---

## Open-Source Core Releases

### `v0.1.0` — Core Engine & Text Scanner *(First Public Release)*

See the [implementation checklist](v0.1.0-checklist.md) for individual tasks, acceptance criteria and the first end-to-end demo.

- Cargo workspace (`veilrag-core`, `veilrag-extract`, `veilrag-cli`) with `rust-toolchain.toml`, `Cargo.lock`, `deny.toml`, `LICENSE-APACHE`, `LICENSE-MIT`, `THREAT_MODEL.md`, and `SECURITY.md`.
- Plain and structured text formats: `.txt`, `.md`, `.csv`, `.json`, `.env`.
- Validated Spanish & common European PII detectors (`detectors/common/` + `detectors/spain/`): DNI/NIE (mod-23), CIF/NIF, IBAN (mod-97), NUSS (mod-97), payment cards (Luhn), Spanish phones, emails.
- Documented exit codes (`0`, `1`, `2`, `3`, `4`) with strict precedence (`4 > 2 > 3 > 1 > 0`).
- Initial reproducible synthetic corpus (`tests/corpus/`) and CI (`cargo test`, `clippy`, `cargo-deny`, `cargo-audit`).

### `v0.2.0` — Secrets, Pre-RAG Sanitization & Manifest Verification

See the [proposed implementation checklist](v0.2.0-checklist.md) for individual tasks (`T11–T18`), proposed contract decisions, acceptance criteria and the first vertical demo.

- Technical secret detectors (API keys, JWTs, PEM keys, connection strings) + Shannon entropy scoring + GDPR Art. 9 contextual heuristics.
- `veilrag sanitize ./documents --output-dir ./sanitized` for deterministic Pre-RAG masking & pseudonymization.
- Full SHA-256 JSON manifests (*Level 1: Declared Lineage*) with independent `manifest_schema_version` and separation between content findings and file paths/metadata (plus path-redaction options).
- Independent verification subcommand: `veilrag verify ./manifest.json --source ./documents` (exit `0` match, `1` hash mismatch / missing file, `2` invalid input/manifest, `4` internal error).

### `v0.3.0` — Rich Document & Archive Extractors
- Bounded `.zip` extraction (anti-ZIP bomb `.take()`, ratio/size/depth caps, Zip Slip rejection).
- `.docx` and `.xlsx` extractors (handling split XML runs, headers/footers, comments, hidden sheets/cells, shared strings, and password-protected files).
- Pure-Rust `.pdf` extractor with explicit detection and reporting of image-only scanned PDFs (triggering `exit code 3` by default unless `--allow-incomplete` is passed).

### `v0.4.0` — Hardening, Isolation, Fuzzing & Benchmarks
- Isolated child worker subprocess for untrusted document extractors with OS memory/CPU limits and per-file hard timeouts.
- `cargo-fuzz` harnesses for extractors and detectors.
- Published `criterion` performance & accuracy benchmarks (MB/s, peak RAM, binary size, startup time, dependency counts, precision/recall, extraction coverage, partially analyzed ratio, residual findings after sanitization).

### `v0.5.0` — Optional Local Dashboard & Printable Reports
- Separate optional workspace crate (`crates/veilrag-web/`) providing a localhost-only (`127.0.0.1`) single-user web dashboard (`axum` + auto-escaping server-side templates, zero `npm`), strictly decoupled so `veilrag-core` and `veilrag-cli` never pull in `axum` or `tokio`.
- Self-contained HTML/CSS `@media print` audit reports.

### `v1.0.0` — Stable Open-Source Release
- Frozen CLI & manifest JSON schema (`v1`).
- Multi-platform single-binary releases (`musl` static Linux, Windows, macOS) built with `cargo-auditable`, SHA-256 checksums, CycloneDX SBOMs, and GitHub Artifact Attestations.
- Optional Ed25519 cryptographic signing of manifests.

---

## Commercial Platform & Full Traceability Milestones

### `v1.x Pro` — Multi-Client Agency Platform *(Separate Private Repository)*
- Multi-client workspace, project history, and trend tracking on embedded SQLite (WAL mode).
- White-label branding (agency logo, colors, report metadata).
- Offline executive PDF report generation (evaluating embedded Typst after dependency/size audit).
- Bilingual dashboard and reports (Spanish & English).

### `v2.0.0` — Opt-In Connectors & Verified RAG Lineage *(Level 2 Lineage)*
- Explicitly opt-in, read-only connectors for cloud sources (Google Drive, SharePoint, Notion, S3) and vector databases (local core remains 100 % offline by default).
- Automated verification of **which documents are actually indexed in each RAG system**, permission exposure auditing, and GDPR retention policy checks.

### `v3.0.0` — Runtime AI/MCP Traceability, WASM & Local NER *(Level 3 Traceability)*
- Opt-in runtime proxy for LLM APIs and **Model Context Protocol (MCP)** servers recording an append-only audit trail of **which documents, chunks, and fields an AI model/agent accesses live**, with optional real-time PII leak blocking/masking.
- `veilrag-wasm`: browser-side WebAssembly execution without file uploads.
- Optional local ML-based NER (ONNX) for unstructured personal names and free-text addresses.
