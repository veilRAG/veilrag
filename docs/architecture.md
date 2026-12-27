# Architecture & Open-Core Workspace Design

This document describes the planned architectural vision, crate boundaries, language conventions, and technical trade-offs of **VeilRAG**. All components described below are in design/planning stage prior to `v0.1.0`.

---

## 1. End-to-End AI Data Governance Vision

The platform is designed around three progressive layers covering the lifecycle of enterprise data entering AI systems:

```text
          DATA SOURCES (Local files; opt-in Drive, S3, Notion in v2.0+)
                                         │
                                         ▼
           ┌──────────────────────────────────────────────────────────┐
           │  LAYER 1 — PRE-INGESTION SCANNER & SANITIZER (v0.1–v0.3) │
           │  Validated EU/ES PII, secrets, Pre-RAG pseudonymization  │
           └─────────────────────────────┬────────────────────────────┘
                                         │
                                         ▼
           ┌──────────────────────────────────────────────────────────┐
           │  LAYER 2 — DATA GOVERNANCE & LINEAGE (v0.2 -> v2.0)      │
           │  Declared SHA-256 manifests -> verified RAG ingestion,   │
           │  permissions auditing, retention policies                │
           └─────────────────────────────┬────────────────────────────┘
                                         │
                                         ▼
                              AI SYSTEMS / RAG / VECTOR DB
                                         │
                                         ▼
           ┌──────────────────────────────────────────────────────────┐
           │  LAYER 3 — RUNTIME TRACEABILITY (v3.0)                   │
           │  LLM & MCP audit proxy: observed document/data access    │
           │  at runtime, PII leak blocking, append-only audit trail  │
           └─────────────────────────────┬────────────────────────────┘
                                         │
                                         ▼
              VERIFIABLE MANIFESTS (JSON + SHA-256) & EXECUTIVE REPORTS
```

### Scope of the Offline Guarantee
- **Local core (`v0.1.0`–`v1.0.0`):** Local scanning, sanitization, manifest verification, and the optional localhost (`127.0.0.1`) dashboard are designed to run **100 % locally with zero outbound / external network connections and zero telemetry**.
- **Opt-in network features (`v2.0.0`+):** Future cloud connectors (Google Drive, Notion, SharePoint, S3, vector stores) and runtime LLM/MCP proxies will be strictly opt-in, disabled by default, and isolated in separate modules/crates so the local scanner never makes external network requests unless explicitly configured.

---

## 2. Open-Core Repository & Crate Separation

To keep the security-critical scanning core minimal—and to preserve clean licensing boundaries—the architecture separates the open-source repository from the commercial platform repository:

### Open-Source Repository *(Planned — `Apache-2.0` / `MIT`)*

```text
veilrag/
├── README.md                    # Primary documentation (English)
├── README.es.md                 # Spanish documentation
├── LICENSE-APACHE               # Full Apache-2.0 license text (added before release)
├── LICENSE-MIT                  # Full MIT license text (added before release)
├── SECURITY.md                  # Vulnerability disclosure policy
├── CONTRIBUTING.md              # Contribution guide & synthetic corpus rules
├── THREAT_MODEL.md              # Public STRIDE threat model
├── DEPENDENCIES.md              # Explicit justification of every direct crate
├── Cargo.toml                   # Workspace root
├── Cargo.lock                   # Committed lockfile
├── rust-toolchain.toml          # Pinned Rust compiler toolchain
├── deny.toml                    # cargo-deny policy
├── docs/
│   ├── architecture.md
│   ├── supply-chain-security.md
│   ├── compliance-mapping.md
│   ├── roadmap.md
│   └── adr/                     # Architecture Decision Records
├── crates/
│   ├── veilrag-core/            # #![forbid(unsafe_code)], sync-only, WASM-ready
│   │   └── src/
│   │       ├── detectors/
│   │       │   ├── common/      # IBAN (ISO 7064), cards (Luhn), emails, secrets, entropy
│   │       │   ├── spain/       # DNI/NIE (mod-23), CIF, NUSS (mod-97), ES phones
│   │       │   ├── portugal/    # Planned — community-extensible country module
│   │       │   ├── france/      # Planned — community-extensible country module
│   │       │   ├── germany/     # Planned — community-extensible country module
│   │       │   └── italy/       # Planned — community-extensible country module
│   │       ├── sanitizer/       # Deterministic Pre-RAG masking & pseudonymization
│   │       ├── policy/          # Severity scoring, thresholds, contextual heuristics
│   │       └── manifest/        # SHA-256 evidence schema & independent verification
│   ├── veilrag-extract/         # Format extractors behind traits + resource-bounded readers
│   │   └── src/
│   │       ├── text.rs          # TXT, MD, CSV, JSON, ENV (v0.1.0)
│   │       ├── ooxml.rs         # DOCX & XLSX with explicit edge-case handling (v0.3.0)
│   │       ├── pdf.rs           # Pure-Rust PDF extraction + scanned-PDF detection (v0.3.0)
│   │       └── archive.rs       # ZIP decompression with anti-bomb / anti-Zip-Slip guards (v0.3.0)
│   ├── veilrag-cli/             # Single-binary CLI (scan, sanitize, verify) — NO Axum/Tokio
│   ├── veilrag-web/             # (v0.5.0) Optional local single-user dashboard (isolated Axum crate)
│   └── veilrag-wasm/            # (v3.0.0) Browser-side WebAssembly bindings
├── tests/
│   └── corpus/                  # Synthetic test corpus (valid, invalid, false-positives)
├── benches/                     # Criterion performance & precision benchmarks
└── fuzz/                        # cargo-fuzz targets
```

### Commercial Platform Repository *(Separate Private Repo — depends on `veilrag-core` & `veilrag-extract`)*

```text
veilrag-platform/
└── crates/
    ├── report-pdf/              # Offline white-label PDF engine (evaluating Typst vs. alternatives)
    ├── platform-db/             # Embedded SQLite (rusqlite, WAL mode) for multi-client history
    └── platform-web/            # Multi-client agency web server (Axum + server-side templates + branding)
```

---

## 3. Key Architectural Decisions & Trade-offs

### 3.1. Isolating `veilrag-core` and `veilrag-cli` from Web & Database Dependencies
- `veilrag-core` and `veilrag-cli` will have **no async runtime (`tokio`)**, **no HTTP server (`axum`)**, **no SQLite/FFI**, and **no PDF layout engine**.
- The optional open-source local dashboard planned for `v0.5.0` lives in its own crate (`crates/veilrag-web/`), built as a separate binary or feature-gated target so CLI users and CI/CD pipelines never pull `axum`/`tokio` into their dependency tree.
- Multi-client persistence (`rusqlite` in WAL mode), agency white-label branding, and offline PDF compilation remain strictly in the commercial repository (`veilrag-platform`).

### 3.2. Country-Modular Detector Architecture
- While the initial specialization targets **Spain** (`detectors/spain/`), every detector implements a shared trait so additional European identifiers (`portugal`, `france`, `germany`, `italy`) can be contributed cleanly without coupling country rules to the core engine.

### 3.3. Document Extraction Trade-offs (`v0.3.0` — OOXML & PDF)
- **OOXML (`.docx`, `.xlsx`):** Parsing OOXML directly over `zip` + XML avoids legacy binary OLE2/CFB attack surfaces, while requiring careful handling of real-world OOXML edge cases. Both `roxmltree` and streaming `quick-xml` will be benchmarked against:
  - Identifiers split across multiple XML text runs (`<w:t>`).
  - Hidden cells, hidden worksheets, comments, headers, and footers.
  - Excel shared strings (`xl/sharedStrings.xml`).
  - Partially corrupted archives and password-protected files (flagged explicitly as incomplete, never silently skipped).
- **PDF (`.pdf`):** Pure-Rust PDF extraction preserves single-binary portability without bundling C++ `libpdfium`, at the cost of lower tolerance for severely malformed PDFs or missing `ToUnicode` CMaps. The extractor trait will explicitly distinguish:
  - `ok` — text layer extracted.
  - `scanned_image_no_text_layer` — image-only PDF requiring OCR (flagged as a coverage gap).
  - `encrypted_or_unreadable` — extraction failed (triggers incomplete-scan status).

### 3.4. Web UI & Report Generation (Zero `npm` Footprint)
- Both the optional local dashboard (`veilrag-web`, `v0.5.0`) and the commercial agency panel (`platform-web`, `v1.x Pro`) are designed around **server-rendered HTML templates** (`askama` or `minijinja`, with automatic HTML escaping against XSS), clean CSS, and minimal vanilla JS—avoiding `node_modules` supply-chain overhead.
- Early local reports (`v0.5.0`) will use self-contained HTML `@media print` layouts. For commercial white-label PDFs (`v1.x Pro`), **Typst** (embedded as a library) is the primary candidate, pending an explicit audit of its transitive dependency count, binary size impact, and compile times.

---

### 3.5. Local document evidence and publication (planned for v0.2.0)

`veilrag-extract` owns bounded source reads, original-byte hashing, safe output staging and the format adapters. It obtains original evidence from the same opened handle and bytes presented to the scanner, checks path/handle metadata and platform identity before and after each bounded same-handle read, and never reopens a document for its scan digest. Stable source roots not modified by untrusted concurrent actors are required; these checks detect only some concurrent changes and no race-proof guarantee is claimed. `veilrag-extract` also owns and wipes decoded/extracted copies and staging buffers with the existing workspace `zeroize` dependency, and the output adapter owns staging files, wipes owned staging memory and cleans temporary files on success, withhold, failure and early return. `veilrag-cli` connects these stages and resolves exit codes and safe rendering. `veilrag-core` owns in-memory findings, replacement planning and manifest data and JSON parsing; its APIs stay synchronous and filesystem-free, working on borrowed ranges where possible. If T15 requires core-owned sensitive storage, it reuses the existing workspace `zeroize` dependency subject to dependency policy and adds no new crate under T11. Verification validates a complete private inventory before asking the extractor to resolve or read any source document.

The output adapter publishes only validated copies and publishes any requested inventory after document outcomes are known. Artifacts and copies are created with exclusive private access: on Unix `0600` files and `0700` newly created output directories at creation; Windows private-ACL/creation support stays disabled until verified equivalently (unsupported preflight returns status `2`, late failure `4`). An advisory review flag expresses an operator obligation before ingestion, separately from technical publication and the command exit status, and is neither enforced nor verified by the CLI. The [command contract](v0.2.0-contract.md) documents the artifact variants, field and path limits and status matrices.

## 4. Language & Internationalization Strategy

| Component | Language |
| :--- | :--- |
| `README.md`, code, identifiers, comments, commits, PRs, issues, `docs/` | English |
| `README.es.md` | Spanish |
| CLI output | English by default |
| Web dashboard & executive audit reports | Spanish & English (i18n) |
| Initial commercial landing page | Spanish |
