# Task record · T05 Read local input safely

## Scope and plan

- Requested IDs and expected outcome — Implement T05.1–T05.8 in
  `veilrag-extract`: explicit extraction outcomes, bounded byte reads,
  zeroization of owned sensitive buffers, exact UTF-8 `.txt` extraction,
  stable sorted traversal, link/reparse rejection, traversal budgets and
  continuation after per-file/directory errors. Keep `veilrag-core` free of I/O
  and dependencies, keep the extraction API independent of `veilrag-core`
  until T06, and add regression tests for positive, negative and boundary cases.
- Starting revision, local changes and prerequisites — HEAD
  `9ab6e9638527689115ade2d9accf579042d9a20d`; the pre-existing `AGENTS.md`
  modification was preserved without edits. No commits or pull request were
  created. Owned paths only: `crates/veilrag-extract/**`, `Cargo.lock`,
  `DEPENDENCIES.md` and `docs/t05-task-report.md`; the eight T05 checkboxes in
  `docs/v0.1.0-checklist.md` remain unchanged and unchecked for the
  coordinator.
- Planner findings and execution order — Single implementation candidate;
  all T05 subtasks grouped. The implementation follows the reconciled design:
  reader/outcome layer first, self-wiping buffers and test drop hooks,
  file-system seam and traversal with budgets/containment, then public
  integration tests and dependency documentation.
- Architecture, privacy and security decisions —
  - `ExtractionOutcome` distinguishes `Extracted`, `Empty`, `Truncated`,
    `Unsupported` and `Unreadable`; only `Extracted` and `Empty` are complete.
    `Truncated` carries only `limit`/`bytes_read` and returns no text.
  - `UnreadableReason` and `RootError` retain only `std::io::ErrorKind`,
    static safe reasons or counts. They never store paths, OS error strings or
    content; `SensitiveText` debug output reports only its length.
  - `SensitiveText` wraps a private byte buffer validated through
    `String::from_utf8`; invalid UTF-8 uses `FromUtf8Error::into_bytes()` inside
    a wiping wrapper. Owned buffers and the fixed 8 KiB read scratch wipe on
    every drop path through `zeroize` (no default features). A safe
    `cfg(test)` drop hook observes zeroed bytes before deallocation.
  - Reader actual bytes are capped at `limit + 1` with checked arithmetic,
    `Interrupted` retries, short-read looping and no allocation from file
    metadata. Exact limit succeeds; `limit + 1` bytes returns `Truncated`,
    discards accumulated text and stops reading. Default limit is 10 MiB.
  - Traversal uses a private `FileSystem` seam for deterministic fake I/O and
    opener-path recording. It rejects symlinks, Windows reparse points
    (`FILE_ATTRIBUTE_REPARSE_POINT`), root links and non-regular entries before
    open; rejects root special entries; enforces canonical-root containment and
    visited canonical directories; sorts entries deterministically depth-first.
  - Budgets default to `max_files = 10_000`, `max_depth = 32` and global
    `max_directory_entries = 50_000` (configurable). Direct child files have
    depth 0; child directories increment depth. `max_directory_entries` counts
    directory entries retained from listings across the entire traversal
    (still buffered, processed, or later discarded after overflow or a terminal
    directory read error), not a per-directory or per-depth allowance. Each
    listing receives only the unspent remainder; every entry returned by the
    filesystem adapter, including partial entries returned with a terminal
    `DirEntry` iteration error, is charged before storage or processing and
    `directory_entries()` reports that charged count. Complete listings are
    sorted deterministically. An overflowing or terminally failing listing is
    marked incomplete and discarded entirely without processing, opening or
    descending its entries, so observable outcomes do not depend on unsorted OS
    enumeration order. The filesystem adapter may inspect at most one additional
    non-retained lookahead entry per traversal to detect overflow, and once the
    budget is exceeded traversal does not probe or descend further
    subdirectories. Root directory listing failures, including terminal errors
    after partial entries, remain `RootError::Io`. Total entries inspected are
    bounded by the global cap plus at most that one non-retained lookahead
    probe.
  - Totals are reconciled: regular candidate files = extracted + empty +
    truncated + unreadable + unsupported; analyzed = extracted + empty.
    Unsupported regular files (`.md`, etc.) are recorded as outcomes and mark
    coverage incomplete; directories, symlinks and special entries have
    separate skip counters. Siblings continue after per-file and subdirectory
    errors.
  - Residual risks are documented in crate docs: stack moves/register spills,
    earlier `Vec` reallocations, OS page cache/swap/crash dumps, caller copies,
    and concurrent path replacement between metadata check and open/walk under
    `forbid(unsafe_code)` (not claimed race-proof).
- Acceptance examples, including negative and boundary cases — see the results
  table below and the test names in `crates/veilrag-extract/src/**` and
  `crates/veilrag-extract/tests/**`.

## Agent assignments

- Task ID and role — T05.1–T05.8 implementation sub-agent (single grouped
  implementation candidate; no PR/commit/checklist closure authority beyond
  local evidence).
- Agent and role owner — OpenCode Go DeepSeek V4.1 Flash 1214. Requested medium
  effort is unavailable for this model in T3; available variants are
  `t3:default`, `low`, `high`, `max`. Provider default `t3:default` was used and
  this limitation is recorded.
- Input revision and local changes — HEAD
  `9ab6e9638527689115ade2d9accf579042d9a20d` with pre-existing modified
  `AGENTS.md` preserved and the T05 changes described above.
- Files owned or read-only scope — Owned
  `crates/veilrag-extract/**`, `Cargo.lock`, `DEPENDENCIES.md`,
  and `docs/t05-task-report.md`. Read-only:
  `docs/testing-strategy.md` (T00.1–T00.10),
  `docs/supply-chain-security.md`, `docs/v0.1.0-checklist.md`,
  `docs/development-workflow.md`, `docs/task-template.md`,
  `docs/architecture.md` and existing workspace crates.
- Dependencies and applicable T00 checks — Added `zeroize 1.9.2` with
  `default-features = false`; dependency review recorded in
  `DEPENDENCIES.md`. Applied T00.1 workspace checks, T00.4 acceptance cases,
  T00.7 privacy/limits/buffer/access checks, T00.9 T05 matrix row and T00.10
  Definition of Done evidence.
- Expected deliverable and evidence — Public extraction/traversal API in
  `veilrag-extract`, regression tests, updated lockfile and dependency record,
  workspace check results, and this report. Independent verifier, validator,
  candidate judge (not applicable for one candidate) and improvement/privacy/
  regression reviewer are coordinator assignments and were not self-approved by
  the implementer.
- Correction round 1 (T05.7, reusing the original implementer context/model) —
  Fixed the reviewed defect where `max_directory_entries` bounded entries loaded
  per single directory rather than all buffered listings across recursive
  traversal depth. The fix charges every loaded listing against one
  traversal-wide cap before storage/processing, passes only the unspent
  remainder to each directory read, keeps deterministic sorted depth-first
  ordering, clarifies loaded/charged versus processed semantics in code docs
  and this report, and adds the nested-depth fake-FS regression counting all
  entries returned across nested reads. Checklist checkboxes, `AGENTS.md`, git
  history and pull requests were left unchanged in this round.
- Correction round 2 (T05.7, reusing the original implementer context/model) —
  Addressed two fresh regression-review findings. (1) HIGH: `DirectoryListing`
  now preserves partial retained entries together with `terminal_error`, and
  `StdFileSystem::read_directory` plus the fake adapter return entries read
  before a later `DirEntry` iteration error; `read_listing` charges every
  returned entry before handling failure so sibling/nested partially failing
  directories cannot retry the same remaining global budget. (2) MEDIUM:
  overflowing listings are detected with one bounded lookahead probe and
  discarded entirely after charging their retained entries, making observable
  over-limit results deterministic and independent of unsorted OS enumeration
  order without unbounded reads or memory. Added sibling/nested partial-error
  regressions and unsorted/repeated over-limit deterministic regressions;
  updated public rustdoc and this report. Checklist checkboxes, `AGENTS.md`,
  git history and pull requests were left unchanged in this round.

## Results

Environment: Windows host, Rust 1.100.1 (`rustc 1.100.1 (20ddd0171 2026-11-25)`,
`cargo 1.100.1 (3acc79c0f 2026-11-05)`), rustfmt and Clippy from the pinned
toolchain. Reviewed snapshot: HEAD `9ab6e9638527689115ade2d9accf579042d9a20d`
plus local T05 changes, including correction rounds 1 and 2. Corpus version not applicable to synthetic temporary
fixtures created by the tests.

Workspace checks run on the final code state:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --locked
```

Observed: formatting check passed; Clippy passed with warnings denied; locked
workspace build passed; locked workspace tests passed with 161 tests total
(`veilrag-cli` 5, `veilrag-core` 119, `veilrag-extract` 37 = 27 unit + 3
`extraction` integration + 7 `traversal` integration; 0 doc-tests executed).
Focused extraction checks also passed:
`cargo clippy -p veilrag-extract --all-targets --locked -- -D warnings` and
`cargo test -p veilrag-extract --locked` (37 tests passed).

| ID | Input and action | Expected | Observed | Command, test or run link | Reviewer | PASS / FAIL / BLOCKED |
| --- | --- | --- | --- | --- | --- | --- |
| T05.1 | Empty, valid UTF-8, `.md`, truncated, missing, directory and invalid-UTF-8 inputs; root file traversal and root missing/read-error cases; debug/display checks with synthetic content/path markers | Five distinguishable outcomes; empty complete; unreadable/truncated/unsupported/links incomplete; root errors separate; no content/path/OS string leakage | All outcomes and completeness flags matched; root errors returned `RootError::Io`/`RejectedLink`/`NonRegular`; debug/display outputs omitted synthetic markers and paths | Unit `read::tests::t05_1_*`, `traverse::tests::t05_1_*`; integration `extraction.rs::t05_1_*`, `traversal.rs::t05_1_*` | Implementation self-check; independent verification pending coordinator | PASS (local) |
| T05.2 | Files/readers of 3, 4 and 5 bytes at limit 4; 128-byte unknown-length reader; zero limit; `usize::MAX` limit; short reads, `Interrupted` retries, read failure and invalid reader count | Below/exact extracted; one over returns `Truncated { bytes_read: limit + 1 }` with no text and stops reading; at most `limit + 1` bytes requested/read; no overflow panic; failures reported safely | All boundary outcomes matched; unknown-length reader delivered 5 bytes in 1 read with request lengths ≤ 5; retries and short reads completed; overflow-safe; read failure mapped to safe `ErrorKind` | Unit `read::tests::t05_2_*`; integration `extraction.rs::t05_2_*` | Implementation self-check; independent verification pending coordinator | PASS (local) |
| T05.3 | Test-owned safe drop hook on success, early I/O return after partial bytes, truncation with partial buffer, invalid UTF-8 recovery and direct sensitive buffer drop; scratch hook checked | Hook runs before deallocation and observes all zero bytes at original lengths; scratch buffer zeroed; no freed-memory inspection or unsafe | Observed zeroed output buffers of expected original lengths (success `synthetic-ñ` bytes, partial I/O 7, truncation 4, invalid UTF-8 3, direct buffer 16) and 8192-byte scratch on every path | Unit `read::tests::t05_3_*`; residual-risk documentation in `crates/veilrag-extract/src/lib.rs` | Implementation self-check; independent verification pending coordinator | PASS (local) |
| T05.4 | `.TXT`, `.TxT`, `.hidden.txt`; CRLF/LF file; UTF-8 BOM file; invalid UTF-8 file | Case-insensitive `.txt`; dotfiles scanned; exact bytes, BOM and line endings preserved with identical byte offsets; invalid UTF-8 unreadable and incomplete | Extensions/dotfile accepted; line endings matched input bytes and `line2` offset 7; BOM bytes retained and `ID` offset 3; invalid UTF-8 `Unreadable(InvalidUtf8)` with no text | Unit `read::tests::t05_4_*`; integration `extraction.rs::t05_4_*` | Implementation self-check; independent verification pending coordinator | PASS (local) |
| T05.5 | Nested synthetic tree with dotfile, subdirectories and unsorted creation order; root single file; unsupported `.md` with supported siblings; before/after directory listing and file bytes | Stable sorted depth-first order, each eligible file once; unsupported recorded as outcome and totals reconciled exactly; no dotfile skip; no modification | Observed order `hidden, a, b, sub-a, m, z`; each file once; unsupported counted; discovered 6 = extracted 5 + unsupported 1, analyzed 5; files unchanged; single root file produced one outcome | Unit `traverse::tests::t05_5_*`; integration `traversal.rs::t05_5_*` | Implementation self-check; independent verification pending coordinator | PASS (local) |
| T05.6 | Fake traversal tree with link entries and recorded open/read-dir/canonicalize calls; containment escape and duplicate canonical directory; Windows host junctions to outside directory, cycle to root and root junction; Unix symlink test compiled conditionally | Links/reparse points rejected before open/descend; root link rejected; outside content never read/changed; canonical containment and visited directories enforced; cycle bounded | Fake logger showed opener/read_directory/canonicalize never received link paths; containment/cycle signals set; Windows junctions rejected with `skipped_symlinks = 2`, report incomplete, external marker absent and external/inside bytes unchanged; root junction rejected | Unit `traverse::tests::t05_6_*`; integration `traversal.rs::t05_6_windows_*`; Unix `t05_6_unix_*` not runnable on Windows host | Implementation self-check; independent verification pending coordinator | PASS (local, Windows junction + fake; Unix runtime test skipped on Windows) |
| T05.7 | Depth tree with direct child plus nested depths; 1/2/3 files at `max_files = 2`; 3-file and 4-empty-directory trees at entry cap boundaries; nested fake-FS tree at depths 2/4/8 with width 3–4 and cap 10 counting all entries read/returned across reads; nested exact cap 5 versus short cap 4; sibling/nested partially failing directories yielding entries then returning a terminal `DirEntry` error; unsorted fake entry orders repeated across runs; default constants; root file with zero file budget | Exact boundaries complete; overflowing listings discarded entirely after charging retained entries via one bounded lookahead probe and marked incomplete; partial-error entries preserved in the listing, charged, and discarded to stop sibling retries; counters include retained/discarded entries and never exceed cap; total entries read bounded by cap + one non-retained probe; deterministic sorted outcomes independent of unsorted OS order; defaults 10,000 / 32 / 50,000; zero budget safe | Depth 0/1/2 produced expected partial/exact/complete results; file counts 1 and 2 complete, 3 incomplete with 2 outcomes and 1 skipped; entry cap 3 complete vs 2 incomplete with overflowing root discarded (0 outcomes/opened, 2 charged/returned, 3 read incl. 1 probe); wide empty tree cap 4 complete vs 3 incomplete with only root read (3 charged/returned, 4 read incl. 1 probe); nested depths 2/4/8 complete with 7 charged/7 read for cap 10, or incomplete with 10 charged/10 returned/11 read incl. 1 probe at depths 4/8 and charges matching `directory_entries()`; exact nested tree cap 5 complete in order `x,y,z` with 5 charged/5 read, cap 4 incomplete with `y,z`, 4 charged/5 read incl. 1 probe; sibling partial-error tree cap 8 charged/returned 8, read 9 incl. 1 probe, 2 failed directories, 0 outcomes/opened, both `directory_read_failure` and `max_directory_entries_exceeded` signals; nested partial-error tree cap 8 similarly charged/returned 8, read 9 incl. 1 probe, 2 failed directories, 0 outcomes/opened, both signals; unsorted over-limit lists across 3 orders × 3 runs each produced identical root (0 outcomes) and nested (only `z`) reports with counter/probe assertions; zero root budget skipped without open | Unit `traverse::tests::t05_7_*` including `t05_7_nested_directory_entry_budget_is_global_and_does_not_amplify_with_depth`, `t05_7_partially_failing_sibling_directories_charge_entries_and_stop_retries`, `t05_7_nested_partially_failing_directories_charge_entries_without_amplification` and `t05_7_unsorted_over_limit_listings_are_discarded_deterministically`; integration `traversal.rs::t05_7_*` with repeated-run equality | Implementation self-check; correction rounds 1–2 regressions; independent verification pending coordinator | PASS (local) |
| T05.8 | Deterministic fake open failure with readable siblings; directory read failure with readable sibling plus special/link entries; totals reconciliation | Failed file/directory recorded with safe reason/counters; siblings still scanned in order; totals reconcile; special/link counters separate; incomplete signal set | Failed file `PermissionDenied` between extracted siblings `aaa`/`ccc`: discovered 3 = extracted 2 + unreadable 1, analyzed 2; directory error continued to `z.txt`, failed_directories 1, skipped_non_regular 1, skipped_symlinks 1; no open for broken/special/link paths | Unit `traverse::tests::t05_8_*` | Implementation self-check; independent verification pending coordinator | PASS (local) |

Dependency verification:

- `DEPENDENCIES.md` records purpose/alternatives, license, features, maintenance
  and transitive/build review for `zeroize 1.9.2`.
- Commands checked the real locked tree: `cargo tree --workspace --locked -e all
  --prefix depth` shows `zeroize v1.9.2` as the only third-party package;
  `cargo tree -p veilrag-extract --locked -e features -f "{p} features={f}"`
  shows empty feature lists; `cargo tree --workspace --locked -e build` shows
  only workspace crates; `cargo metadata --format-version 1 --locked` reports
  `zeroize` license `Apache-2.0 OR MIT`, repository
  `https://github.com/RustCrypto/utils`, `rust_version 1.85`. Only core
  slice/array/spare-capacity `Zeroize` APIs are used.

## Review and closure

- Implementation summary and affected files —
  - `crates/veilrag-extract/Cargo.toml`: added `zeroize 1.9.2` with
    `default-features = false`.
  - `crates/veilrag-extract/src/lib.rs`: public exports and residual-risk docs.
  - `crates/veilrag-extract/src/buffer.rs`: `SensitiveText`, wiping
    `SensitiveBuffer`, UTF-8 conversion recovery, redacted debug.
  - `crates/veilrag-extract/src/read.rs`: extraction config/outcomes, bounded
    reader loop, scratch buffer wiping, unit tests and zeroization hooks.
  - `crates/veilrag-extract/src/fs.rs`: private file-system seam, `StdFileSystem`,
    Windows reparse-point classification, safe metadata/open helpers,
    `extract_file`; `DirectoryListing` preserves partial retained entries plus
    `terminal_error` after a later `DirEntry` error, and `StdFileSystem`
    documents the transferred-entry charging contract and at-most-one
    non-retained lookahead probe used to report overflow.
  - `crates/veilrag-extract/src/traverse.rs`: traversal budget/report/counters/
    signals, deterministic sorted traversal, containment/visited/link checks,
    global retained-entry charging, discard of incomplete overflow/terminal-error
    listings, and sibling/nested partial-error plus unsorted over-limit
    regressions in fake filesystem unit tests; public docs define the entry
    budget as retained/charged entries across the entire traversal and document
    deterministic discard of incomplete listings.
  - `crates/veilrag-extract/tests/common/mod.rs`,
    `tests/extraction.rs`, `tests/traversal.rs`: std-only temporary-directory
    helpers, real-file and Windows junction tests, public API acceptance cases.
  - `Cargo.lock` and `DEPENDENCIES.md`: locked `zeroize 1.9.2` and supply-chain
    record.
  - `docs/v0.1.0-checklist.md`: T05 checkboxes remain unchecked pending
    coordinator closure after independent review.
- Independent review findings and impact — Independent mechanical verification
  and improvement/privacy/regression review passed on correction round 2.
  Independent black-box validation passed all 15 public-API-observable cases;
  two internal-only observations were blocked through the public API and are
  covered by the crate's white-box fake-filesystem tests. The implementation
  records its own acceptance evidence above. Correction round 1 addressed the
  reviewed T05.7 defect where `max_directory_entries` bounded entries loaded per
  single directory but not all buffered listings across recursive traversal
  depth. Correction round 2 addressed the fresh HIGH finding that partial
  entries before a terminal `DirEntry` error were not charged (letting siblings
  retry the same remaining budget) and the MEDIUM finding that over-limit
  retention was OS-enumeration-order dependent; partial entries are now
  preserved/charged/discarded and overflowing listings are fully discarded
  deterministically after one bounded lookahead probe. Fresh independent
  rechecks remain coordinator assignments.
- Fixes, regression cases and recheck results — Local test failures during
  development were corrected test expectations (limit fixture length, UTF-8
  support marker, sorted name order for `d1` vs `direct.txt`, and Windows
  `mklink` raw argument quoting); correction round 1 passed 33 extraction and
  157 workspace tests. Correction round 2 passed 37 extraction and 161
  workspace tests. Correction round 1
  fixed the T05.7 global directory-entry budget by charging every loaded listing
  against one traversal-wide cap before storage/processing and passing only the
  unspent remainder to nested reads; added the nested fake-FS regression
  counting all entries returned across depths 2/4/8 (7/10/10 for cap 10, no
  amplification) plus nested exact/short boundary cases. Correction round 2
  changed `DirectoryListing`/`StdFileSystem::read_directory` to preserve partial
  entries with a terminal error, charged all returned entries before discarding
  partial-error listings (preventing sibling retries from reusing the same
  remainder), and discarded overflowing listings entirely after charging
  retained entries so observable over-limit outcomes are deterministic
  independent of unsorted enumeration order. Added sibling/nested partial-error
  fake regressions (8 charged/returned, 9 read incl. 1 probe for cap 8, 0
  outcomes/opened, both signals), a listing-preservation test, and unsorted
  over-limit repeated-run tests across three orders for root and nested cases;
  updated public rustdoc accordingly. Focused 37-test extraction suite and all
  161 workspace tests plus formatting, Clippy and locked build were rerun green
  on the corrected snapshot.
- Optional improvements accepted or deferred, with reasons — The
  over-limit detection path may inspect at most one additional non-retained
  lookahead entry per traversal so an exact boundary can still be reported
  complete while an overflow is detected; charged/retained entries (including
  entries later discarded from overflowing or terminally failing listings)
  remain bounded by `max_directory_entries`, and total entries inspected are
  bounded by that cap plus at most one lookahead probe. Incomplete listings are
  discarded so outcomes stay deterministic. No other improvements outside T05
  scope. Unix symlink runtime test remains conditional (`#[cfg(unix)]`) and was
  not executed on this Windows host; generic fake-link coverage ran locally.
- Skipped checks, blockers and next action — `cargo-llvm-cov`, `cargo-mutants`,
  `cargo-deny` and `cargo-audit` are not installed locally; hosted CI and PR
  checks remain unclaimed. Unix symlink runtime tests were not run on this
  Windows host. Next action: coordinator closure and PR creation.
- Definition of Done assessment and checklist IDs updated — T05.1–T05.8 local
  acceptance tests, workspace checks, privacy/limit/error checks, dependency
  record and residual-risk documentation are complete; T05.1–T05.8 checkboxes in
  `docs/v0.1.0-checklist.md` remain unchecked for coordinator closure and were
  not modified by the implementer. T00.10 independent review and hosted checks
  remain open/pending as noted above.
