# VeilRAG testing strategy

## T00.1 Strategy

For v0.1.0, prioritize missed findings, silent gaps in scan coverage and disclosure through diagnostics. The [implementation checklist](v0.1.0-checklist.md) assigns the work. T00 defines how to evaluate it. A checked T00 item records a design decision only.

Start with a failing example for each detector or policy change, implement the smallest correction, then refactor with the test passing. Use cheap unit tests for exhaustive cases, integration tests at crate boundaries and a small set of real CLI runs for public outcomes. Choose the mix by risk. A fixed percentage of tests at each level would reward splitting tests.

The [CI workflow](../.github/workflows/ci.yml) runs these checks from the workspace root. Reproduce them locally with the pinned toolchain.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --locked
```

The existing [CLI tests](../crates/veilrag-cli/tests/version.rs) exercise version flags and usage errors. The scan cases below become executable with T02–T09. T10 adds dependency and release checks. No optional test tool is required for the current suite.

## T00.2 Test design

Choose a level, a way to select inputs and an observable result independently.

| Dimension | Choice | Example |
| --- | --- | --- |
| Level | Unit | Compute the DNI letter for all 23 remainders. |
| Level | Integration | Pass extracted UTF-8 through the public scanner and compare original byte spans. |
| Level | End-to-end (E2E) | Launch the compiled binary on a temporary directory and inspect both streams, files and status. |
| Input selection | Black box | Derive clean, invalid and incomplete inputs from the [CLI contract](../README.md). |
| Input selection | White box | Exercise early returns, failed reads, boundary arithmetic and every status precedence branch. |
| Assertion | State | Compare findings, counts, severity and completeness after scanning. |
| Assertion | Behavior | Use a recording reader to prove a limit stops further reads or a failed file leaves its sibling eligible. |

Prefer real components. Use a test double for deterministic failures or interactions that cannot be observed in the final report. Avoid assertions on private call order unless order is part of the contract. Property tests, regressions and privacy checks can apply at any level.

## T00.3 Layout and conventions

| Location | Responsibility |
| --- | --- |
| `crates/<package>/src/` | Place private unit tests in adjacent `#[cfg(test)]` modules. |
| `crates/<package>/tests/*.rs` | Exercise public APIs. Put shared helpers under `tests/common/mod.rs` within the package. |
| `crates/veilrag-cli/tests/` | Launch `env!("CARGO_BIN_EXE_veilrag")` with `std::process::Command`. Keep version, scan, privacy and exit cases separate. |
| `tests/corpus/` | Store synthetic data and expectations. A package test must load them explicitly because the workspace root is virtual. |

Use names such as `scan_incomplete_input_overrides_threshold_hit`. Resolve fixtures relative to `CARGO_MANIFEST_DIR`. Isolate writable inputs per test, avoid process-wide environment changes and run without a network dependency. Use explicit seeds for generated inputs and include the seed and case ID in failure reports. Pin fixture bytes or generate them at runtime when CRLF conversion could change offsets.

## T00.4 Acceptance criteria

For each change, specify the input, action, observable result and failure condition before coding. Include a positive, negative and boundary case where applicable. For a CLI change assert the numeric status and both output streams. Match contractual fields so unrelated spacing changes do not break tests.

**First demo (T06.4).** Create a UTF-8 file containing exactly `ID 12345678Z`. The core should return one DNI at byte range `[3, 12)`. The binary should report one analyzed file and one DNI, exit 0 without a threshold and disclose neither the identifier nor the full path. Change only Z to A and expect zero findings, one analyzed file and exit 0. Verify the input bytes after each invocation.

| Scan scenario | Expected status | Required observation |
| --- | --- | --- |
| Complete, no threshold or below threshold | 0 | Report all findings, including below-threshold ones. |
| Complete, severity equal to or above threshold | 1 | Preserve counts at the equality boundary. |
| Unknown severity or missing path argument | 2 | Emit a usage diagnostic without scanning. |
| Incomplete with or without a threshold hit | 3 | Identify incomplete coverage and retain readable-file results. |
| Incomplete with `--allow-incomplete` | 0 or 1 | Keep warnings. Return 1 only when a configured threshold is met. |
| Internal failure | 4 | Return a safe diagnostic even with `--allow-incomplete`. |

Exercise all pairs in `4 > 2 > 3 > 1 > 0` in the status resolver, including ties and reversed order. Use controlled error injection at the application boundary for status 4 if the binary cannot trigger it reliably. Record that case as integration coverage and keep fault injection out of production flags.

## T00.5 Synthetic data

- Generate data from documented rules. Never copy customer files, production logs, live credentials or real identity records. Use reserved example domains and artificial path markers. A valid checksum establishes syntax only.
- Keep the first demo under `tests/corpus/dni/`. For each fixture record a stable ID, format, provenance or generator seed, expected completeness and findings in a separate expectation file outside the scanned directory. Use an empty list for known negatives.
- Label each finding with detector ID and original half-open byte range. For example, the demo label is `{"detector":"dni","start":3,"end":12}`. Review labels independently of the implementation. Never calculate expected labels by calling the detector under test.
- Keep development cases and a versioned evaluation set separate. Split by template family and seed to prevent near-duplicates. Freeze evaluation labels before measuring. If an evaluation case drives a fix, promote it to regression coverage and replace it in the next independent set.
- Include multilingual text, repeated identifiers, nearby punctuation, invalid controls, clean lookalikes, escaped fields and malformed inputs. Record the intended outcome for partial files separately from detection labels.

## T00.6 Quality metrics

**Required for the affected change.** All applicable automated checks pass. No known raw marker disclosure, silent incomplete scan or modified input is acceptable. For release, cover every documented status and precedence pair, every defined checksum class and every labeled development regression. A skipped case is a coverage gap to report.

**Initial measurement targets.** Review these after collecting a baseline. They are advisory until the team has representative data and reproducible instrumentation.

| Measure | Target | Method |
| --- | --- | --- |
| Line coverage | ≥95% core, ≥85% workspace | Use cargo-llvm-cov on production code. Report uncovered lines and exclusions. |
| Core mutation score | ≥85% | Use cargo-mutants. Divide caught mutants by caught plus missed. List timeouts, unviable and reviewed equivalent mutants separately. |
| Precision and recall | ≥99% each per detector | Report counts, corpus version, sample sizes and incomplete files alongside percentages. |

Match predictions one-to-one on file ID, detector ID, start and end. A match is a true positive (TP), an unmatched prediction a false positive (FP) and an unmatched label a false negative (FN). Extra copies count as FP. A wrong span yields both FP and FN. Score all labeled inputs, including missed labels on partial files. Report the fraction of fully analyzed files separately.

Precision = TP / (TP + FP). Recall = TP / (TP + FN). Report a zero denominator as N/A and leave that target unevaluated. For example, two expected findings with one correct prediction repeated twice give TP=1, FP=1, FN=1 and 50% for both metrics. A tiny perfect sample cannot establish real-world accuracy.

## T00.7 Security and privacy

| Risk | Verification |
| --- | --- |
| Output disclosure | Plant distinct synthetic markers in content, filename and parent directory. Check stdout, stderr, debug output and captured logs on success and errors. Report only the case ID and affected channel on failure. |
| Unbounded work | Test limit minus one, exact limit and limit plus one for bytes, candidates, results, nesting and traversal. Verify bounded reads even when size metadata is absent and explicit incomplete status when work is cut short. |
| Unintended access or writes | Use an isolated temporary tree with a cycle and a sibling outside the scan root. Check that external content is never read and compare names and bytes before and after the scan. |
| Sensitive buffers | Observe cleanup through a test-owned hook on success and early return. Never inspect freed memory. Document residual copies per the [security design](supply-chain-security.md). |
| Network access | In T10.7 run the built binary offline and separately observe connection attempts. A successful offline scan alone cannot establish zero attempts. |

Use deterministic read failures for portable CI. Record platform-specific checks separately when symlink creation or network observation requires host support.

## T00.8 Regression and execution policy

1. Reproduce a defect with the smallest synthetic case. Capture expected versus actual behavior and the affected task ID.
2. Prove the test fails for the intended reason before fixing. Reduce generated failures to a stable input and keep the seed.
3. Fix the issue, rerun the focused test and run the workspace checks. Keep the case in the regular suite. Review any expectation change against the contract.
4. For intermittent failures, record the platform and reproduction conditions. A successful retry alone does not close the defect.

Run deterministic regressions on each pull request. T09 adds corpus comparisons to CI. T10 adds cargo-deny on pull requests and daily cargo-audit. Before release, review the independent evaluation, offline evidence and outstanding gaps. Keep longer mutation campaigns separate from the fast suite. Fuzzing and throughput or peak-memory benchmarks belong to v0.4.0 per the [roadmap](roadmap.md). Review any new testing dependency under the same dependency policy as production code.

## T00.9 Component matrix

| Tasks | Component | Primary check | Boundary or failure case |
| --- | --- | --- | --- |
| T01 | Workspace and binary | Build and E2E version checks | Missing, extra and unknown arguments |
| T02 | Core scanner | Unit state and property tests for stable ordering and valid spans | Multibyte boundaries, exhausted budgets |
| T03 | DNI and NIE | White-box remainder table and generated valid/invalid pairs | Leading zeros, X/Y/Z, embedded tokens, duplicate hits |
| T04 | Common detectors | Black-box email, IBAN, phone and card fixtures | Punctuation, country lengths, changed controls, longer numbers |
| T05 | Extraction and traversal | Integration with real files and recording readers | Short reads, limits, invalid UTF-8, cycles and partial failure |
| T06 | CLI scan | Binary E2E on the demo and nested files | Mixed readable and unreadable files, private paths |
| T07 | Exit policy | Resolver table and CLI threshold tests | Equality, conflicting failures and allowed incompleteness |
| T08 | Additional identifiers and formats | NIF/CIF and NUSS tables, Markdown, CSV, JSON and dotenv extraction | Escapes, field boundaries, malformed structure, original byte spans |
| T09 | Evaluation | Hand-counted metric examples and corpus regression | Duplicate hits, wrong spans, empty denominators, raw markers |
| T10 | Release | Clean locked build, dependency review and offline run | Unexpected dependencies, attempted connections, missing evidence |

## T00.10 Definition of Done

- [ ] Link the task to its acceptance examples and relevant matrix row.
- [ ] Exercise the applicable positive, negative and boundary cases at the lowest useful level. Include an integration or binary test for changed public behavior.
- [ ] Check privacy, limits and failure handling when affected. Add a permanent reproduction for a bug fix.
- [ ] Run the focused tests and workspace checks for code changes. For documentation changes, verify links, task IDs and consistency with the documented contract.
- [ ] Update affected documentation, fixture labels and dependency records. Explain any unverified checks and leave unmet acceptance criteria open.
- [ ] Record evidence in the change description using the template below. Omit raw inputs, paths and captured sensitive output.

```text
Task and acceptance case |
Revision, platform, toolchain and corpus version if applicable |
Commands or review steps |
Expected and observed results |
Skipped checks, reason and follow-up |
```

## T00.11 Planned v0.2.0 command and artifact acceptance

The [v0.2.0 contract](v0.2.0-contract.md) fixes the command decisions, resource caps and pairwise exit tables. The cases below apply when their owner implements the affected interface. Check both output streams and the numeric exit code in each CLI case. Label expected source byte spans and output bytes independently from the code. Draw mixed batches from development fixtures, and keep a separate frozen evaluation set.

| Case | Expected observation | Task |
| --- | --- | --- |
| A01 Original bytes and identity | Independently hash empty, CRLF and multibyte files. Compare exactly the bytes passed to the scanner, test a short read, read errors and mutations. For each read cap, run limit −1, exact and +1. Open each original once; check path and handle metadata/platform identity before and after the bounded same-handle read and verify a stable-root precondition. Exercise detection limits for concurrent changes (size/metadata/identity changes, restored metadata, path swaps outside checks) without claiming race-proof consistency. A truncated prefix never yields an original digest and the file is never reopened for its scan digest. | T12.1 |
| A02 Mapped evidence and coverage | Match escaped/repeated text and a retained finding before a malformed tail. Verify half-open original-byte ranges, fixed reasons, reconciled totals, budget exhaustion and every ordered scan status pair including ties and the incomplete override. | T12.2, T14.2 |
| A03 Output containment and cleanup | Use disjoint temporary roots and inject output failures. Reject checked aliases, links, collisions and destination changes. Compare input and pre-existing entries before and after each run. Verify restrictive access: Unix `0600` files and `0700` newly created output directories during exclusive creation; Windows private-ACL/creation support stays disabled until verified; unsupported preflight gives 2 and late permission/containment failure gives 4. Verify no partial artifact publication, test-owned hooks confirm owned staging memory is wiped, and owned temporary files are cleaned on success, withhold, failure and early return. | T12.3, T15.3, T16.3, T16.4 |
| A04 Synthetic secret syntax | Cover each provider and structured variant with inert values, exact spans, malformed boundaries, unsupported variants and bounded lengths. Verify entropy below, at and above threshold and no second finding. For connection strings, assert the full span of an ordered path/query/fragment after a valid authority, and zero findings for six port digits, a second authority `@`, a second raw `#` or malformed percent escapes anywhere in the token. No raw marker or decoded payload appears in observable channels. | T13.1–T13.3 |
| A05 Bilingual advisory review | Positive and negated strings in both languages, ambiguous standalone values and neighboring unrelated fields. Verify equality for `scan --fail-on low` and no hit at `medium` on advisory-only input. A complete advisory-only sanitize run publishes the examined copy, preserves advisory content and returns 0 with a review flag/count. A staged-only advisory sets the flag/count without adding an original-byte finding or fabricated span. An actionable match in the same file still receives a replacement. Confirm review is reported as an unenforced operator obligation only. | T14.1, T14.2, T15.3, T18.2 |
| A06 Safe formatted rewrite | Compare bytes across two fresh output trees. Cover UTF-8, existing `[REDACTED]` token text, `[REDACTED_00001]`–`[REDACTED_99999]` allocation, repeated values, disjoint/overlapping spans, multiline CSV and escaped JSON. Withhold on unsafe JSON keys/numeric tokens, CSV cross-field or invalid mappings, dotenv actionable matches in keys or comments or uncertain coverage, staged reparse/rescan failure, token collision/exhaustion, and token/byte/mapping/copy limits: check −1, exact and +1 against 10 MiB staged bytes per document, 10,000 active mappings per document and 10,000 copies per batch. A clean sibling may publish with batch status 3. Verify extract-owned decoded/staging buffers are wiped and core mapping state is released per document with no reverse map. | T15.1–T15.3, T18.2 |
| A07 Artifact fields and data channels | Use distinct markers for content, source/destination paths and declared target. Private inventory has intended relative paths and label only in their documented fields. Redacted report has aggregate fields and no per-document records, paths, labels, digests or offsets. Verify exact caps, deterministic ordered output and absent processed fields for withheld copies. Verify a boundary source path that cannot be represented losslessly as a safe UTF-8 relative path (non-Unicode or unsafe/over-component-cap name) is omitted with no lossy path, observable incomplete coverage/warning, no sanitized copy for it, and `scan --allow-incomplete` preserves recorded incomplete coverage. Exceed each inventory/report schema cap at production and require safe status 4 without truncation or partial JSON; `verify` rejects over-cap input with 2. Independently hash actual published bytes. | T16.1–T16.4, T18.2 |
| A08 Verify validation and comparison | Reject oversized, malformed, duplicate-key, duplicate-identity, invalid-path, unsupported, empty, incomplete and redacted inventories before source access. Complete private inventories match with 0. File missing or changed gives 1. An extra file has no effect. Denied reads and output errors give 4. Check every ordered verify status pair and no writes. | T16.2, T17.1, T17.2 |
| A09 Binary rehearsal | Run the four planned README commands on a new synthetic directory containing a DNI and fake secret, expecting 1, 0, 0 and 0, respectively. Get 1 with a one-byte source mutation, 2 with a redacted report, 3 with truncated sanitizer input and 4 for injected publication failure. Inject a late publication failure after an earlier copy published and verify the earlier copy remains present and recorded and the summary/any published inventory reflect partial coverage. Compare names and source bytes, inspect both streams and record zero network attempts under observation. Check every ordered sanitize status pair including ties. | T15.3, T16.4, T17.2, T18.2 |
| A10 Locked dependency graph | Inspect resolved versions, features, all-target transitive packages, build scripts and procedural macros. Compare workspace build, lint and test results with the clean baseline. Record the results of `cargo deny check` and `cargo audit` separately from hosted CI. | T11.2 |
