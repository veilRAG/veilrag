# Planned Security by Design & Supply Chain Controls

Because **VeilRAG** is designed to process untrusted documents containing confidential personal, financial, and credential data, security controls are defined upfront as engineering requirements.

> **Status note:** This repository currently contains architectural and design documentation only (no implementation or active CI yet). Every control below describes the **planned** architecture to be enforced progressively starting in `v0.1.0`.

---

## 1. Planned Threat Surface & Mitigations

A full STRIDE threat model (`THREAT_MODEL.md`) will be published alongside `v0.1.0`. The planned controls address the following threat classes:

### 1.1. Memory Safety & Regular Expression DoS
- **`veilrag-core` crate policy:** Planned to compile with `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used)]`.
  - *Scope boundary:* `#![forbid(unsafe_code)]` strictly applies to our own `veilrag-core` crate; transitive dependencies will be audited separately under the Dependency Policy.
- **Bounded regex execution:** Planned to use Rust's `regex` engine (finite automata without exponential backtracking; documented worst-case complexity of `O(m × n)` for single matches and `O(m × n²)` for certain iterative patterns such as `find_iter`). Explicit input-size caps and iteration guards will be enforced to mitigate algorithmic DoS on hostile inputs.

### 1.2. Sensitive Data Hygiene (RAM, Logs & Metadata)
- **In-memory wiping:** Application-controlled buffers holding raw extracted text or matched values are planned to be cleared on drop using `zeroize`.
  - *Residual risks acknowledged:* `zeroize` does not guarantee erasure of transient copies created inside third-party parsers, compiler stack moves, CPU registers, or OS swap/page files.
- **Log & report redaction:** Plaintext PII and secrets will never be written to logs or default console/JSON output; findings will store byte offsets, locations, and masked representations (e.g., `123****8Z`).
- **Separation of content findings vs. file paths and metadata:** File paths, filenames, and document metadata (e.g., `payrolls/juan_garcia_2026.csv`, author fields) can themselves disclose personal data even when finding values are masked. Reports and manifests are planned to keep **sensitive content findings** strictly separate from **file paths and metadata**, with planned options (such as relative-path normalization or path redaction/hashing) when exporting shareable reports.

### 1.3. Hostile & Malformed Documents (`v0.3.0`–`v0.4.0`)
- **Magic-byte sniffing:** File formats will be identified by header bytes rather than trusting file extensions.
- **ZIP bomb / DOCX bomb defenses (`v0.3.0`):**
  - Never pre-allocate memory from untrusted archive header fields (`entry.size()`).
  - Wrap every decompressed stream in `.take(MAX_ENTRY_BYTES + 1)`.
  - Enforce hard ceilings on compression ratio, total uncompressed bytes per archive, maximum entry count, and nesting depth.
- **Zip Slip & path traversal (`v0.3.0`):** Validate all archive paths strictly; reject `..`, absolute paths, and symbolic links.
- **Process isolation (`v0.4.0`):** Run untrusted document extractors inside an ephemeral child worker process with OS-level memory/CPU limits (`rlimit` on Unix, Job Objects on Windows) and hard per-file timeouts so a corrupted file cannot crash or exhaust the parent process.

### 1.4. Local Web Dashboard Hardening (`v0.5.0`+)
- Bind exclusively to `127.0.0.1` by default (never `0.0.0.0` unless explicitly configured for server deployment).
- Generate a random session token on local startup.
- Enforce strict HTTP security headers (`Content-Security-Policy: default-src 'self'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`).
- Use auto-escaping server-side templates (`askama` / `minijinja`) to mitigate XSS from malicious filenames or document excerpts.

---

## 2. Planned Software Supply Chain Security

### 2.1. Dependency Policy
Every direct dependency added to `Cargo.toml` will require:
1. A documented purpose and justification against Rust standard library alternatives.
2. A license compatibility (SPDX whitelist) and maintenance review.
3. A review of transitive dependencies and build-time code (`cargo tree -e build` for `build.rs` and procedural macros).
4. Unnecessary features disabled (`default-features = false` wherever supported).
5. Continuous advisory monitoring via `cargo-deny` and `cargo-audit`.

### 2.2. Planned Build & CI Controls
- **Pinned resolution & toolchain:** `Cargo.lock` committed to version control, CI builds enforced with `--locked`, and compiler version pinned via `rust-toolchain.toml`. *(Verifiable bitwise-reproducible binaries are tracked as a separate future goal.)*
- **`cargo-deny` (`deny.toml`):** Planned on every PR to block RustSec advisories, yanked/unmaintained crates, unauthorized licenses, duplicate version bloat, and non-`crates.io` sources.
- **`cargo-audit`:** Planned as a daily scheduled GitHub Actions workflow to catch newly disclosed advisories even between commits.
- **`cargo-auditable`:** Planned for release builds to embed dependency metadata into executables so downstream scanners (Trivy, Grype, OSV-Scanner) can audit deployed binaries.
- **Release provenance (`v1.0.0`):** Planned to publish SHA-256 checksums, CycloneDX SBOMs (`cargo-cyclonedx`), and GitHub Artifact Attestations (SLSA provenance).
- **Fuzzing (`v0.4.0`):** Planned `cargo-fuzz` (`libFuzzer`) harnesses targeting archive/OOXML/PDF extractors and PII validators.

---

## 3. Integrity & Independent Verification

SHA-256 hashes verify that a file's bytes have not changed relative to a trusted reference manifest; by themselves, hashes do not prove authorship, trusted time, or immutability.

The planned integrity model progresses in stages:
1. **`v0.2.0` — SHA-256 manifests + `verify` subcommand:** Full 64-character SHA-256 digests of source and processed files, paired with `veilrag verify ./manifest.json --source ./documents` for independent verification (exiting `0` on full match, `1` on mismatch/missing file, `2` on invalid input/manifest, `4` on internal error).
2. **`v1.0.0`+ — Cryptographic hardening:** Optional Ed25519 manifest signing, append-only audit logs, and verifiable timestamping where audit workflows require them.
