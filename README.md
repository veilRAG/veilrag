# VeilRAG

🌐 **English** | [Español](./README.es.md)

> **A privacy-first, offline PII and secrets scanner built in Rust for secure RAG and AI data pipelines.**

Detect sensitive information locally today; read-only verification of listed originals against complete private inventories is implemented in the pre-release, while sanitization and AI data-lineage tracking are planned for later releases—all designed to run locally without external APIs or telemetry.

> 🚧 **Pre-`v0.1.0`** — The local `veilrag scan` CLI scans UTF-8 text, Markdown, CSV, JSON and dotenv files and directories. It includes nine Spanish/EU PII detectors and the `--fail-on` / `--allow-incomplete` exit contract. The read-only `veilrag verify` command checks listed originals against a complete private inventory.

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
veilrag verify --help

# v0.2.0 (planned) — Secrets, declared target AI manifest, Pre-RAG sanitization & verification
veilrag scan ./documents \
  --target-ai "support-rag-v1" \
  --output ./scan.json \
  --fail-on high

veilrag verify ./scan.json --source ./documents
veilrag sanitize ./documents --output-dir ./sanitized --manifest ./processed.json
veilrag verify ./processed.json --source ./documents
```

Build the pre-release binary with `cargo build --workspace --locked`. The `veilrag` examples assume the resulting binary is on your `PATH` (for example `target/debug/veilrag`, `.exe` on Windows). `verify` is implemented in the pre-release; other interfaces marked planned for `v0.2.0` require a future release.

`scan` accepts exactly one non-empty path and supports `--fail-on LEVEL`, `--fail-on=LEVEL`, `--allow-incomplete`, and `-h`/`--help`. Levels are ASCII case-insensitive (`low`, `medium`, `high` or `critical`); an unknown or missing level exits `2` without scanning. Options may appear before or after the single path, and `--` ends option parsing before a path that starts with `-`.

### Supported Inputs, Coverage and Output

- **Text and Markdown (`.txt`, `.md`):** Bounded UTF-8 whole-file reads. Markdown headings, paragraphs and fenced text are scanned as text.
- **CSV (`.csv`):** All cells are scanned, including quoted delimiters and multiline cells.
- **JSON (`.json`):** Keys, string values and numbers (numeric tokens) are scanned; string escapes map back to the original source. An empty JSON file is malformed.
- **Dotenv (`.env`, `*.env`, `.env.*` with a non-empty suffix):** Scans values and skips comments. Accepts LF and CRLF line endings. A lone carriage return is malformed. Dotenv names take priority over other extensions, so `.env.json` is treated as dotenv.

Structured files are processed field by field. If a syntax error or structured resource limit interrupts a file, findings from earlier fully validated fields are retained, the provisional field is discarded, the file counts as requiring review rather than analyzed, and the scan is marked incomplete. Other files continue. An incomplete scan prints the summary to stdout, emits one static `Warning: incomplete scan - <reason>.` line per active reason to stderr, and exits `3` unless `--allow-incomplete` is passed; that flag suppresses only exit `3`, preserving warnings and leaving argument/root errors (`2`) and internal/output errors (`4`) intact. Exit status precedence is `4 > 2 > 3 > 1 > 0`.

Output is privacy-safe: stdout contains only summary counts and `Status` (`COMPLETE` or `INCOMPLETE`), while stderr contains only fixed warnings and diagnostics. Neither stream prints raw identifiers, matched text or scanned paths. `CIF`, `NIF`, `NUSS`, technical-secret and advisory-context rows appear only when their count is nonzero.

Technical-secret detectors recognize bounded syntax patterns without validating credentials. Bilingual context labels produce low-severity advisory findings that count toward `--fail-on low`. When any file has a retained advisory finding, `Files requiring advisory review` reports the number of affected files. `Files requiring review` continues to count files with incomplete coverage. See the [detector rules](docs/v0.2.0-contract.md#initial-coverage-and-evidence-limits).

### Planned v0.2.0 artifacts and review

The planned artifact options use a directory source and fresh output locations created with private access (Unix `0600` files and `0700` new directories at exclusive creation; Windows remains disabled until equivalent private ACL/creation behavior is verified). A private inventory records original digests and optional processed digests and keeps relative paths separate from findings. An explicit `--redact-paths` export contains aggregate counts and is ineligible for verification. A threshold hit can still produce an inventory. Source paths that cannot be represented losslessly as safe UTF-8 are omitted with observable incomplete coverage and no lossy path; artifact-mode `scan --allow-incomplete` preserves recorded incomplete coverage while suppressing only exit `3`, and `sanitize` publishes no copy for such an entry.

`sanitize` writes validated copies to a fresh directory, uses fixed masking (`[REDACTED]`) by default and per-document pseudonyms `[REDACTED_00001]`–`[REDACTED_99999]` in pseudonymize mode, and creates a fresh inventory when `--manifest` is supplied. Advisory context remains visible. Copies with advisory findings can be published after validation and require human review before ingestion into a retrieval-augmented generation (RAG) system. Review warnings alone allow status 0. The CLI reports the review flag and count but does not enforce, verify or record human review or ingestion, and no command connects to the declared target. See the [v0.2.0 command contract](docs/v0.2.0-contract.md).

### `verify` Command (implemented pre-release)

`veilrag verify <inventory> --source <dir>` verifies listed originals against a complete, nonempty private inventory without running detectors or the sanitizer and without modifying files. `--source <dir>` (or `--source=<dir>`) is required and may appear before or after the inventory path; `-h`/`--help` prints the usage line, and `--` ends option parsing before an inventory path starting with `-`.

The inventory must be a supported (`manifest_schema_version` `1.0`), complete, nonempty private inventory (`scan_inventory` or `processed_inventory`); empty, partial or incomplete, redacted, unsafe and unsupported inventories are rejected with exit `2` before any source access. Verification compares only the recorded SHA-256 digest of each listed original with the raw bytes read from its relative path inside `--source`; extra files, processed-copy names and processed digests (`sha256_sanitized`) are ignored. Stdout is the single line `matched=<n> missing=<n> changed=<n> unsafe=<n> operational=<n>`, with each listed entry counted once: `matched` (digest match), `missing` (absent path), `changed` (digest mismatch, metadata or length drift, or a read truncated by the byte cap; a listed original demonstrably over the 10 MiB cap counts as changed), `unsafe` (rejected link, alias, escape, identity or containment) or `operational` (permission, I/O or platform-identity failure). Stderr contains only fixed diagnostics; neither stream prints paths, digests, labels, content or OS error text.

Verification is read-only and assumes a stable source root whose directories are not modified by untrusted concurrent actors during the run. Each listed original is opened once, read through that same handle with a bound of the 10 MiB original byte cap plus one byte, and checked before and after with path and handle metadata and identity, containment and single-link checks. Links, escapes, device aliases, multiply linked files and root changes fail as `unsafe`. Only some concurrent changes are detectable (for example, restored metadata, coarse timestamps, unverified network or overlay filesystems, swaps outside checked windows and writes after checking); no race-proof guarantee is claimed. Windows currently lacks reliable platform file identity under `#![forbid(unsafe_code)]`, so `verify` fails closed with exit `4` there.

Exit `0` means every listed original matched; `1` means at least one listed original is missing or changed; `2` means invalid arguments, inventory or root, or an unsafe verification path; `4` means internal, permission, I/O, platform-identity or output failure. Precedence is `4 > 2 > 1 > 0`, and `verify` never returns `3`. Fixed error diagnostics are `Error: invalid verification inventory.`, `Error: invalid verification root.`, `Error: unsafe verification path.` and `Error: verification failed.`; invalid arguments print `Usage: veilrag verify <inventory> --source <dir>` to stderr. A match describes only content integrity relative to that locally trusted private inventory; it does not authenticate the inventory or establish authorship, ingestion, model access, the outcome of human review or legal compliance, and it neither enforces, verifies nor records completion of that human review or ingestion. No command connects to the declared target. See the [v0.2.0 command contract](docs/v0.2.0-contract.md) and the [verify status pairs](docs/v0.2.0-contract.md#verify-status-pairs).

### First Release Scope (`v0.1.0`)

To ship a small, audited, well-tested foundation first, **`v0.1.0`** focuses strictly on:
- Single-binary Rust CLI + plain/structured text formats (`.txt`, `.md`, `.csv`, `.json`, `.env`) — implemented in the pre-release.
- Validated Spanish & common European PII detectors (`DNI/NIE` including attached `ES` VAT prefixes, entity `CIF`, personal numeric `K/L/M` NIF, `IBAN`, `NUSS`, `Luhn` cards, ES phones including bare `34` and parenthesized area-code forms, emails with Unicode letters) — implemented in the pre-release.
- Documented exit codes and a reproducible synthetic corpus (`tests/corpus/`). Release check results are tracked in the [T10 task record](docs/t10-task-report.md).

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

### `sanitize` and `verify` exit codes (v0.2.0)

`verify` is implemented in the pre-release; `sanitize` remains planned.

| Code | `sanitize` | `verify` |
| ---: | :--- | :--- |
| `0` | All copies validated and published. Advisory warnings may still require human review. | Every listed original matches its recorded original SHA-256 digest in a complete private inventory. |
| `1` | — | At least one listed original is missing or changed. |
| `2` | Invalid arguments or unsafe source or output location. | Invalid arguments, root or inventory (including an empty, partial, redacted, unsafe or unsupported inventory), or an unsafe verification path. |
| `3` | A copy was withheld or coverage was incomplete. | — |
| `4` | Internal or output failure. | Internal, permission, I/O, platform-identity or output failure. |

Precedence is `4 > 2 > 3 > 0` for `sanitize` and `4 > 2 > 1 > 0` for `verify`; `verify` never returns `3`. Verification covers only originals listed in the inventory. Extra files and processed-copy digests are outside its comparison.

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
| License texts, `SECURITY.md`, STRIDE threat model, `cargo-deny`, scheduled `cargo-audit` and offline checks | See the [release check results](docs/t10-task-report.md) | `v0.1.0` |
| Technical secrets, Shannon entropy & GDPR Art. 9 heuristics | 📋 Planned | `v0.2.0` |
| Pre-RAG sanitization & pseudonymization (`sanitize --output-dir`) | 📋 Planned | `v0.2.0` |
| SHA-256 manifests (*declared* lineage) & `verify` subcommand | ✅ Implemented (pre-release) | `v0.2.0` |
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

1. **Personal Data (`v0.1.0`, implemented):** Spanish DNI/NIE (mod-23, including attached case-insensitive `ES` VAT prefixes), entity NIF/CIF (mod-10, including attached `ES`), personal numeric K/L/M NIF (mod-23, including attached `ES`), Spanish phone numbers (local/international forms, bare `34`, and parenthesized area codes), email addresses (Unicode letters in local and non-final domain labels, ASCII/Punycode TLD).
2. **Financial & Employment Data (`v0.1.0`, implemented subset):** Spanish/EU IBAN (ISO 7064 mod-97), NUSS (mod-97), payment cards (Luhn). Payroll/salary contextual indicators are planned for `v0.2.0`.
3. **GDPR Special Categories (Art. 9 contextual heuristics — planned for `v0.2.0`):** Health/medical indicators, union membership, genetic/biometric references.
4. **Technical Secrets (planned for `v0.2.0`):** API keys & tokens (OpenAI, Anthropic, AWS, Stripe, GitHub, JWT, PEM private keys, connection strings) + Shannon entropy scoring.

> **Terminology note (AEPD / GDPR):** Replacing detected identifiers with fixed-mask `[REDACTED]` or a per-document pseudonym such as `[REDACTED_00001]` performs **sanitization and pseudonymization**, not legally guaranteed anonymization, because indirect identifiers may remain in surrounding text. See [docs/compliance-mapping.md](docs/compliance-mapping.md).

---

## Security & Supply Chain Controls

*Controls in this section apply to the `v0.1.0` pre-release unless marked planned.*

- **Memory safety & bounds:** Implemented with `#![forbid(unsafe_code)]` (for our crates; transitive crates are reviewed separately) and `#![deny(clippy::unwrap_used, clippy::expect_used)]`, plus workspace lints denying `panic`, `todo`, `unimplemented` and `dbg_macro`.
- **Bounded parsing & resource limits:** Implemented without a regex engine through explicit bounded scans and byte, candidate, result, JSON nesting/segment/escape/decoded-byte/metadata/allocation and traversal limits; exhausted work is reported as incomplete rather than silently skipped.
- **RAM, logs & metadata hygiene:** Implemented `zeroize` wiping of application-controlled extracted and scratch buffers on drop (OS paging, compiler moves and copies made by callers or third-party code remain residual risks); scanner output is count-only and never prints raw identifiers, matched text or scanned paths. Path-redaction options remain planned for `v0.2.0`.
- **Hostile document defenses (`v0.3.0`–`v0.4.0`):** Planned magic-byte validation, bounded decompression (`.take()`, ratio/total-size caps, Zip Slip rejection), and isolated extractor worker processes.
- **Supply chain controls.** CI uses the pinned Rust toolchain and committed `Cargo.lock`, runs `cargo-deny` on pull requests, and configures daily and manual `cargo-audit` runs. The scheduled job runs from the default branch. `cargo-auditable` releases, CycloneDX SBOMs and GitHub Artifact Attestations remain planned for `v1.0.0`.

### Dependency Policy

Every direct dependency requires:
- A documented purpose and justification against standard library alternatives.
- A license and maintenance review.
- A review of transitive dependencies and build-time code (`build.rs` / proc-macros).
- Unnecessary features disabled (`default-features = false`).
- Advisory checks with `cargo-deny` and `cargo-audit`.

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
├── veilrag-cli/         # Single-binary CLI (scan and verify implemented; sanitize planned) — no Axum/Tokio
└── veilrag-web/         # (v0.5.0) Optional local dashboard (isolated Axum crate)
```

- [Architecture & Open-Core Workspace](docs/architecture.md)
- [Security & Supply Chain Design (including planned controls)](docs/supply-chain-security.md)
- [Compliance Mapping, Lineage Levels & Manifest Schema](docs/compliance-mapping.md)
- [Identifier Coverage and Detector Boundaries](docs/identifier-coverage.md)
- [Incremental Release Roadmap](docs/roadmap.md)

---

## Testing, Benchmarks & Known Limitations

Local synthetic-corpus checks are executable with `cargo test -p veilrag-cli --locked --test corpus_quality -- --nocapture`. The quality report classifies development, `evaluation-v1` and `evaluation-v2` separately and never merges their counts. Both frozen evaluation versions report 18 complete files and 18 expected and actual findings with zero false positives or false negatives; existing development-fixture results are unchanged, while the new `detector-enhancements` manifest expands the development set. These small synthetic sets do not establish real-world accuracy. Throughput, peak-memory and benchmark measurements remain pending.

- **Evaluation versions and limits:** `evaluation-v1/` is frozen and historical. Issue #20 found that its all-negative `es_phone` and `payment_card` fixtures reuse development templates after removing the heading and normalizing digits, reducing independent false-positive evidence for those two detectors without changing the frozen labels or scores. `evaluation-v2/` replaces those two negatives with fresh phone and card pure negatives and carries over the other 16 files unchanged from evaluation-v1; it therefore adds independent false-positive evidence only for those two detectors, and its 18 hits come from the carried-over files. Both versions remain separate in reports.
- **Synthetic corpus (`tests/corpus/`):** Per-detector fixtures (`card/`, `dni/`, `email/`, `iban/`, `nif/`, `phone/`), detector-enhancement fixtures (`detector-enhancements/` for Issues #39–#41), identifier and structured acceptance cases (`t08-identifiers/`, `t08-acceptance/`), the frozen `evaluation-v1/` and `evaluation-v2/` sets, and expected labels in `expected-results/` (strictly synthetic, never real personal data).
- **Detector-enhancement coverage (Issues #39–#41):** The `detector-enhancements` manifest adds documented acceptance fixtures for bare-`34` and parenthesized-area-code phones, attached `ES` VAT prefixes, and Unicode email letters under the development set; the frozen evaluation sets remain unchanged. Bare-`34` phone detection has no check digit and therefore trades a bounded false-positive risk on 11-digit runs beginning with `34` for coverage of unprefixed Spanish numbers. Unicode email support requires ASCII or Punycode final/TLD labels and excludes NFD combining marks and ordinal indicators (see [Identifier Coverage and Detector Boundaries](docs/identifier-coverage.md)).
- **Metrics planned per release:** throughput (MB/s), peak RAM, binary size, startup time, direct/transitive dependency count, precision/recall per detector, extraction coverage, partially analyzed ratio, and residual findings after sanitization.
- **Identifier boundary conventions:** Grouped IBAN, payment-card, Spanish-phone and NUSS spans accept ASCII space, no-break space (`U+00A0`) and narrow no-break space (`U+202F`) as grouping spaces; grouped-card short-neighbor rules, IBAN trailing amounts and partial-overlap resolution, Spanish phone adjacent-token rules and the narrow compact-`1` payment-card eligibility heuristic are documented in [Identifier Coverage and Detector Boundaries](docs/identifier-coverage.md). The review regression contract resolves partially overlapping IBAN candidates to the valid extending raw span while preserving contained-suffix suppression; recovers slash-adjacent grouped cards and attached expiry orders across all 27 grouping-space combinations; reports complete phone triples and quadruples, rejects malformed hyphen continuations and calendar-invalid date neighbors, and rejects attached standalone `ext.` labels; and retains ambiguous Luhn-valid grouped cards except for the narrow standalone `Tel.` + compact phone + standalone five-digit postal-code exception (which emits the phone only: exit `0` with `--fail-on critical`, `1` with `--fail-on medium`).
- **Known limitations:** Rich document extraction (`.pdf`, `.docx`, `.xlsx`, `.zip`) is planned for `v0.3.0`; image-only scanned PDFs are planned to be flagged as coverage gaps (no embedded OCR). Entity CIF follows the documented T08 compatibility control policy and personal `K/L/M` NIF covers the seven-ASCII-digit numeric subset only; bare-`34` Spanish phone detection has no check digit and accepts a bounded false-positive risk on 11-digit runs beginning with `34`; Unicode email letters are accepted only in local parts and non-final domain labels (ASCII or Punycode TLD restriction), without normalization or ordinal-indicator relaxation; early releases use deterministic validation/heuristics rather than ML-based NER (planned as optional local ONNX in `v3.0.0`); references to GDPR / EU AI Act are technical support indicators, not legal advice.

The attached `ext.` phone rule was informed by the `evaluation-v2` voicemail fixture. See the [evaluation evidence note](docs/t09-task-report.md#detector-review-follow-up) for how that fixture is counted.

---

## Contributing & License

- Follow the [security policy](SECURITY.md) for private vulnerability reporting. Use synthetic data in reports. Contribution guidelines remain planned.
- The open-source crates use the dual license **MIT OR Apache-2.0**, matching the Cargo metadata. See [MIT](LICENSE-MIT) and [Apache-2.0](LICENSE-APACHE).
- **Commercial Platform:** Proprietary license in a separate private repository.
