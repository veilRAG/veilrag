# Security by Design & Supply Chain Controls

Because **VeilRAG** is designed to process untrusted documents containing confidential personal, financial, and credential data, security controls are defined upfront as engineering requirements.

> **Status note (v0.1.0 snapshot):** The `v0.1.0` workspace and local `veilrag scan` CLI for UTF-8 text/Markdown, CSV, JSON and dotenv files/directories are implemented. This document separates **observed controls in the current snapshot** from **planned controls** that are not implemented or not yet verified. The v0.1.0 threat analysis is in the public [STRIDE threat model](../THREAT_MODEL.md); later-release controls remain on the [roadmap](roadmap.md) and [v0.1.0 checklist](v0.1.0-checklist.md).
>
> **Observed in this snapshot:** the three workspace crates with `#![forbid(unsafe_code)]` and denied Clippy lint set, self-wiping extraction buffers, bounded reader/traversal/structured-parser/scanner limits, privacy-safe CLI output, committed `Cargo.lock`, pinned `rust-toolchain.toml`, `zeroize 1.9.2` as the only third-party dependency, and a CI workflow configured for formatting, Clippy, locked build/tests and corpus quality.
>
> **Not yet present or verified in this snapshot:** `deny.toml` and the `cargo-deny` pull-request gate (T10.4), scheduled `cargo-audit` workflow (T10.5), final release-tree review and network-disabled/connection-attempt evidence (T10.6–T10.7), `LICENSE-APACHE`/`LICENSE-MIT` and `SECURITY.md` (T10.1–T10.2), and all `v0.2.0`+ capabilities. No advisory check or offline runtime observation is claimed. Where a section below is planned, treat it as a requirement for future releases, not as an implemented v0.1.0 control.

---

## 1. Threat Surface & Mitigations

The [STRIDE threat model](../THREAT_MODEL.md) covers Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service and Elevation of Privilege across the actual v0.1.0 trust boundaries (CLI arguments, filesystem/extractor, extractor/scanner, output/exit status, and build/dependency supply chain), mapping each risk to linked controls, tests or residual risk. This section summarizes the security design areas and clearly marks observed versus planned scope.

### 1.1. Memory Safety & Bounded Scanning *(observed in `v0.1.0`)*

- **Crate policy implemented:** `veilrag-core`, `veilrag-extract` and `veilrag-cli` compile with `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used)]`; workspace lints also deny `panic`, `todo`, `unimplemented` and `dbg_macro` ([Cargo.toml](../Cargo.toml), [veilrag-core/src/lib.rs](../crates/veilrag-core/src/lib.rs), [veilrag-extract/src/lib.rs](../crates/veilrag-extract/src/lib.rs), [veilrag-cli/src/main.rs](../crates/veilrag-cli/src/main.rs)).
  - *Scope boundary:* `#![forbid(unsafe_code)]` applies to our own crates; third-party code (currently only `zeroize`) is covered separately by the dependency policy and review record in [DEPENDENCIES.md](../DEPENDENCIES.md).
- **No regular-expression engine in `v0.1.0`:** the early design anticipated Rust's finite-automata `regex` engine with explicit input caps and iteration guards. The implemented v0.1.0 detectors instead use hand-written bounded scans with candidate/result budgets and a fixed 64-byte phone-prefix lookback; there is no `regex` dependency and therefore no regular-expression backtracking surface ([scanner.rs](../crates/veilrag-core/src/scanner.rs), [detector.rs](../crates/veilrag-core/src/detector.rs), [detectors/spain/phone.rs](../crates/veilrag-core/src/detectors/spain/phone.rs)). Any future use of `regex` or another parsing engine remains subject to the dependency policy and the same bounded-work requirement.
- **Bounded work implemented:** file reads stop at `limit + 1` bytes (default 10 MiB) through a fixed 8 KiB scratch buffer with no metadata-based preallocation; scanner defaults cap 100,000 candidates and 10,000 results per file (shared across structured segments); traversal caps 10,000 candidate files, depth 32 and 50,000 retained directory entries globally (plus at most one lookahead probe); structured parsing caps JSON nesting at 128 open containers, 100,000 segments per file, 65,536 checkpoints per segment, 10 MiB decoded bytes per segment and 4 MiB mapping metadata with fallible allocation. Exhaustion produces explicit incomplete status, warnings and exit `3` unless `--allow-incomplete` is supplied; allocation and span errors map to safe outcomes or exit `4` ([read.rs](../crates/veilrag-extract/src/read.rs), [buffer.rs](../crates/veilrag-extract/src/buffer.rs), [traverse.rs](../crates/veilrag-extract/src/traverse.rs), [text.rs](../crates/veilrag-extract/src/text.rs), [segment.rs](../crates/veilrag-extract/src/text/segment.rs), [scanner.rs](../crates/veilrag-core/src/scanner.rs), [main.rs](../crates/veilrag-cli/src/main.rs)).
  - *Residual:* no aggregate directory byte or wall-clock timeout; no worker isolation or fuzzing until `v0.4.0`. The full limit table and test links are in the [threat model](../THREAT_MODEL.md#resource-limits-v010-defaults).

### 1.2. Sensitive Data Hygiene (RAM, Logs & Metadata) *(wiping and privacy-safe output observed; report/manifest features planned)*

- **In-memory wiping implemented:** Application-controlled buffers holding raw extracted text, temporary read scratch and decoded structured fields are cleared on drop using `zeroize` (`default-features = false`, version 1.9.2). `SensitiveBuffer` also wipes its previous allocation and spare capacity before release on growth; invalid UTF-8 recovery and structured segment resets wipe their buffers. Test-owned drop/growth/reset hooks observe zeroed bytes before deallocation on success, early I/O error, truncation, invalid UTF-8 and parser stop paths ([buffer.rs](../crates/veilrag-extract/src/buffer.rs), [read.rs](../crates/veilrag-extract/src/read.rs), [segment.rs](../crates/veilrag-extract/src/text/segment.rs)).
  - *Residual risks acknowledged:* `zeroize` cannot guarantee erasure of compiler stack moves or register spills, earlier `Vec` reallocations that may have left old heap blocks (the current growth path wipes its own previous allocation), OS page cache or swap, crash dumps, copies made by callers after borrowing exported text, or copies outside our allocations. Because unsafe code is forbidden, buffers are not pinned and memory is not locked. This matches the crate-level residual note in [veilrag-extract/src/lib.rs](../crates/veilrag-extract/src/lib.rs) and the explicit [zeroization limitations](../THREAT_MODEL.md#7-zeroization-limitations).
- **Log and report redaction implemented for `v0.1.0`:** stdout contains only fixed count rows and `Status: COMPLETE|INCOMPLETE`; stderr contains only fixed `Warning: incomplete scan - <reason>.` lines and static usage/error messages. Findings store only detector ID, byte span and severity; `Debug` implementations report lengths/counts or safe categories, and errors keep only `ErrorKind`/static reasons, never content, paths or OS messages ([finding.rs](../crates/veilrag-core/src/finding.rs), [summary.rs](../crates/veilrag-cli/src/summary.rs), [main.rs](../crates/veilrag-cli/src/main.rs), [scan.rs](../crates/veilrag-cli/src/scan.rs)). Marker-injection tests cover stdout/stderr across success, incomplete, malformed, error and internal-failure paths ([privacy.rs](../crates/veilrag-cli/tests/privacy.rs), [t09_privacy.rs](../crates/veilrag-cli/tests/t09_privacy.rs)).
  - *Planned extension:* `v0.1.0` does not emit per-finding records, masked values or manifests. Masked representations (e.g., `123****8Z`) and per-finding report fields belong to the `v0.2.0` manifest/report work and are **not implemented here**.
  - *Residual:* counts, warnings, exit codes, timing and process argv (which contains the scan root) are metadata visible to local observers, shell history, terminal scrollback and CI logs.
- **Separation of content findings vs. file paths and metadata:** File paths, filenames and document metadata can themselves disclose personal data even when finding values are masked. In `v0.1.0`, neither content findings nor scanned paths are printed; only aggregate counts are emitted. Keeping sensitive content findings strictly separate from file paths/metadata in shareable reports, with options such as relative-path normalization or path redaction/hashing, remains planned for `v0.2.0` ([roadmap](roadmap.md), [compliance mapping](compliance-mapping.md)).

### 1.3. Input Handling, Coverage & Output *(observed in `v0.1.0`)*

- **Supported inputs:** UTF-8 `.txt` and `.md` whole-file reads, CSV cells, JSON keys/string values/numeric lexemes, and dotenv values (`.env`, `*.env`, `.env.*`). Unsupported extensions, invalid UTF-8, truncation, malformed syntax, structured limits and traversal/scanner limits are explicit incomplete outcomes; readable siblings continue and all incomplete files are excluded from `Files analyzed` ([read.rs](../crates/veilrag-extract/src/read.rs), [traverse.rs](../crates/veilrag-extract/src/traverse.rs), [scan.rs](../crates/veilrag-cli/src/scan.rs), [README.md](../README.md)).
- **Filesystem scope and read-only behavior:** Static symlinks, Windows junctions/reparse points and non-regular entries are rejected before open; directories are canonicalized and constrained to the canonical root; visited canonical directories reject cycles; inputs are opened read-only and never modified. Concurrent path replacement between metadata checks and open/read remains a documented TOCTOU residual under `forbid(unsafe_code)` ([fs.rs](../crates/veilrag-extract/src/fs.rs), [traverse.rs](../crates/veilrag-extract/src/traverse.rs), [threat model](../THREAT_MODEL.md#8-toctou-and-concurrency-residuals)).
- **Structured isolation and output contract:** structured parsers commit isolated fields with original-source spans; a syntax error or limit discards the provisional field while retaining prior validated fields, and mapping validation occurs before findings are published. Exit status precedence is `4 > 2 > 3 > 1 > 0`; `--allow-incomplete` preserves warnings/counts and only suppresses exit `3` ([text.rs](../crates/veilrag-extract/src/text.rs), [segment.rs](../crates/veilrag-extract/src/text/segment.rs), [status.rs](../crates/veilrag-cli/src/status.rs), [exit.rs](../crates/veilrag-cli/tests/exit.rs), [t08_coverage.rs](../crates/veilrag-cli/tests/t08_coverage.rs)).
- **Coverage limits:** detectors cover only the nine documented syntax/checksum-based identifier classes; free-text names, addresses, secrets, contextual heuristics and sanitization are not in `v0.1.0`. Synthetic corpus results do not establish real-world accuracy ([identifier coverage](identifier-coverage.md), [T09 report](t09-task-report.md)).

### 1.4. Hostile & Malformed Documents *(planned for `v0.3.0`–`v0.4.0`; not implemented in `v0.1.0`)*

`v0.1.0` does not parse archives, OOXML (`.docx`/`.xlsx`) or PDF, and classifies formats by filename extension rather than content magic bytes. The following remain planned controls that must be implemented and reviewed before those formats are enabled:

- **Magic-byte sniffing:** File formats will be identified by header bytes rather than trusting file extensions.
- **ZIP bomb / DOCX bomb defenses (`v0.3.0`):**
  - Never pre-allocate memory from untrusted archive header fields (`entry.size()`).
  - Wrap every decompressed stream in `.take(MAX_ENTRY_BYTES + 1)`.
  - Enforce hard ceilings on compression ratio, total uncompressed bytes per archive, maximum entry count, and nesting depth.
- **Zip Slip & path traversal (`v0.3.0`):** Validate all archive paths strictly; reject `..`, absolute paths, and symbolic links.
- **Process isolation (`v0.4.0`):** Run untrusted document extractors inside an ephemeral child worker process with OS-level memory/CPU limits (`rlimit` on Unix, Job Objects on Windows) and hard per-file timeouts so a corrupted file cannot crash or exhaust the parent process.

### 1.5. Local Web Dashboard Hardening *(planned for `v0.5.0`+; not present in `v0.1.0`)*

There is no web crate or dashboard in `v0.1.0`. When the optional local dashboard is built:

- Bind exclusively to `127.0.0.1` by default (never `0.0.0.0` unless explicitly configured for server deployment).
- Generate a random session token on local startup.
- Enforce strict HTTP security headers (`Content-Security-Policy: default-src 'self'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`).
- Use auto-escaping server-side templates (`askama` / `minijinja`) to mitigate XSS from malicious filenames or document excerpts.

---

## 2. Software Supply Chain Security

### 2.1. Dependency Policy

Every direct dependency added to `Cargo.toml` requires:

1. A documented purpose and justification against Rust standard library alternatives.
2. A license compatibility (SPDX whitelist) and maintenance review.
3. A review of transitive dependencies and build-time code (`cargo tree -e build` for `build.rs` and procedural macros).
4. Unnecessary features disabled (`default-features = false` wherever supported).
5. Continuous advisory monitoring via `cargo-deny` and `cargo-audit` (advisory gates are planned/open T10.4–T10.5; no passing advisory result is claimed in this snapshot).

Each review is recorded in [DEPENDENCIES.md](../DEPENDENCIES.md). **Observed in the current tree:** `veilrag-core` and `veilrag-cli` have no third-party direct dependencies; `veilrag-extract` has exactly one, `zeroize = { version = "1.9.2", default-features = false }`, locked with checksum `85ccff8a4805aba1eaa4cd4afcd49f7557dd2cf5fd79ffc37f8959466effc5aa`, no enabled features, and no normal, build or transitive dependencies. `DEPENDENCIES.md` records purpose, license (`Apache-2.0 OR MIT`), maintenance, package-integrity and feature/transitive review. Local `cargo-audit`/`cargo-deny` were not installed when that record was written, and no advisory audit result is claimed here ([Cargo.lock](../Cargo.lock), [Cargo.toml](../crates/veilrag-extract/Cargo.toml), [DEPENDENCIES.md](../DEPENDENCIES.md)).

**Offline posture (observed vs. pending):** The workspace declares no network, HTTP, async, database or FFI dependency, and no network socket/client API is referenced in `crates/`. `veilrag-core` and `veilrag-cli` remain free of async/web/database runtimes, and the scanner/CLI perform local synchronous file I/O only. Tests use local synthetic fixtures and temporary files with no runtime network dependency. This is a source/dependency observation; the T10.7 check that runs the built binary with networking disabled and separately observes connection attempts is **not yet recorded** in this snapshot, and a successful offline scan alone cannot establish zero connection attempts ([testing strategy](testing-strategy.md#t007-security-and-privacy)). Cold CI builds still use network access to fetch the toolchain/crates and run hosted actions; the offline guarantee applies to local scan execution.

### 2.2. Build & CI Controls

**Observed in `v0.1.0`:**

- **Pinned resolution & toolchain:** `Cargo.lock` is committed to version control, `rust-toolchain.toml` pins channel `1.100.1` with `rustfmt` and `clippy`, and CI runs formatting, Clippy, build and tests with `--locked` ([Cargo.lock](../Cargo.lock), [rust-toolchain.toml](../rust-toolchain.toml), [ci.yml](../.github/workflows/ci.yml)). *(Verifiable bitwise-reproducible binaries remain a separate future goal.)*
- **CI least privilege and integrity:** the workflow sets `permissions: contents: read`, checks out with `persist-credentials: false`, pins each action to a full commit SHA, cancels superseded non-main runs, and includes a pull-request i686 Windows target check plus the corpus quality report ([ci.yml](../.github/workflows/ci.yml)).
- **Dependency review record:** the single direct dependency and zero-transitive tree are recorded under the dependency policy in [DEPENDENCIES.md](../DEPENDENCIES.md).

**Planned or not yet present in this snapshot (not claimed as passing):**

- **`cargo-deny` (`deny.toml`):** Planned on every PR to block RustSec advisories, yanked/unmaintained crates, unauthorized licenses, duplicate version bloat, and non-`crates.io` sources (T10.4). No `deny.toml` exists in this snapshot.
- **`cargo-audit`:** Planned as a daily scheduled GitHub Actions workflow to catch newly disclosed advisories even between commits (T10.5).
- **Release dependency-tree review and offline run:** T10.6's final review of the release dependency tree (confirming no web/async/database runtimes) and T10.7's network-disabled demo plus connection-attempt observation remain separate release checks; the current dependency record and source review support but do not replace them.
- **`cargo-auditable`:** Planned for release builds to embed dependency metadata into executables so downstream scanners (Trivy, Grype, OSV-Scanner) can audit deployed binaries.
- **Release provenance (`v1.0.0`):** Planned to publish SHA-256 checksums, CycloneDX SBOMs (`cargo-cyclonedx`), and GitHub Artifact Attestations (SLSA provenance).
- **Fuzzing (`v0.4.0`):** Planned `cargo-fuzz` (`libFuzzer`) harnesses targeting archive/OOXML/PDF extractors and PII validators.

---

## 3. Integrity & Independent Verification

SHA-256 hashes verify that a file's bytes have not changed relative to a trusted reference manifest; by themselves, hashes do not prove authorship, trusted time, or immutability.

The integrity model is planned in stages and is **not implemented in `v0.1.0`** (there is no manifest or `verify` subcommand yet):

1. **`v0.2.0` — SHA-256 manifests + `verify` subcommand:** Full 64-character SHA-256 digests of source and processed files, paired with `veilrag verify ./manifest.json --source ./documents` for independent verification (exiting `0` on full match, `1` on mismatch/missing file, `2` on invalid input/manifest, `4` on internal error).
2. **`v1.0.0`+ — Cryptographic hardening:** Optional Ed25519 manifest signing, append-only audit logs, and verifiable timestamping where audit workflows require them.

---

## 4. Verification Map (T00 / T10)

| Area | Observed evidence in this snapshot | Pending or limited |
| --- | --- | --- |
| Workspace checks (T00.1) | CI and local commands: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo build --workspace --locked`, `cargo test --workspace --locked` | Hosted CI run status and optional coverage/mutation tooling are not claimed by this document. |
| Limits, access and writes (T00.7) | Linked unit/integration/binary tests for byte, candidate, result, depth, file, directory-entry, JSON depth, segment, checkpoint, decoded-byte and metadata boundaries; link/reparse/cycle rejection; input snapshot assertions ([threat model](../THREAT_MODEL.md#3-stride-analysis), [testing strategy](testing-strategy.md#t007-security-and-privacy)) | Aggregate directory workload has no wall-clock timeout; TOCTOU residuals; Unix symlink runtime tests are conditional and Windows junction tests cover the local Windows host. |
| Sensitive buffers (T00.7) | Test-owned drop/growth/reset hooks verify wiping on success and early-return paths without inspecting freed memory ([read.rs](../crates/veilrag-extract/src/read.rs), [buffer.rs](../crates/veilrag-extract/src/buffer.rs), [segment.rs](../crates/veilrag-extract/src/text/segment.rs)) | Zeroization residual copies (stack/registers, OS swap/cache/dumps, caller borrows, no pinning/locking) remain as documented in section 1.2 and the [threat model](../THREAT_MODEL.md#7-zeroization-limitations). |
| Output privacy (T00.7) | Marker tests across content, filename and parent directories for stdout/stderr, errors and internal failures ([privacy.rs](../crates/veilrag-cli/tests/privacy.rs), [t09_privacy.rs](../crates/veilrag-cli/tests/t09_privacy.rs)) | Counts/exit codes/timing and process argv remain observable metadata; report path-redaction options are planned for `v0.2.0`. |
| Supply chain (T10.4–T10.7) | Locked dependency set with checksum, pinned toolchain, minimal `zeroize` review record, CI least-privilege/pinned actions, no async/web/database or network dependencies in the workspace | `deny.toml`/`cargo-deny` (T10.4), scheduled `cargo-audit` (T10.5), final release-tree review (T10.6) and network-disabled/connection-attempt evidence (T10.7) are not present/recorded in this snapshot; license texts and `SECURITY.md` (T10.1–T10.2) are not present. |
| Network access (T00.7) | Source and manifest review shows no network APIs or network-capable crates; tests use local fixtures/temp files | T10.7 runtime offline run with separate connection-attempt observation is **open/unverified** here; build-time CI requires network access. |
