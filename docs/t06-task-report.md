# Task record · T06 Ship the first local scan

## Scope and plan

- T06.1–T06.5 deliver `veilrag scan <path>` for local UTF-8 text files and directories, with an English count summary and explicit incomplete coverage.
- The task branch `feature/t06-ship-the-first-local-scan` started clean at `4aab23b032061d647f69a9c4a266c3ae1b38e544` from `origin/main`. T05 provided extraction, traversal budgets and buffer cleanup. The baseline passed all four T00 workspace checks with Rust 1.100.1 on Windows. The baseline binary returned code 2 for `scan`.
- T06.3 determines the critical scope risk because reports and diagnostics could disclose identifiers or paths. The two planning reports agreed on streaming traversal, all six existing detectors and a summary that receives only counters and status.
- The architecture review recommended one renderer. The planner reconciled this with the initial comparison proposal and selected fallible direct writes. Buffering the same fixed fourteen lines would offer no demonstrated improvement in CLI performance and would still permit a partial output write on sink failure.

## Agent assignments

| Assignment | Model and effort | Scope |
| --- | --- | --- |
| Planning and reconciliation | Codex GPT-6.3 Astra, medium | Staffing, ownership, CLI contract and acceptance cases |
| Architecture and privacy | Antigravity Gemini 4 Neon, medium | Independent input, traversal, resource and output review |
| Streaming traversal | OpenCode Go DeepSeek V4.1 Flash Fast, max | T06.5 extraction API and traversal tests |
| CLI integration | OpenCode Go DeepSeek V4.1 Flash Fast, max | T06.1, T06.2, T06.5 CLI wiring and invocation documentation |
| Binary acceptance tests | OpenCode Go DeepSeek V4.1 Flash Fast, max | T06.4, binary behavior and privacy checks |
| Summary renderer | OpenCode Go DeepSeek V4.1 Flash Fast, max | T06.3 renderer and focused writer tests |
| Mechanical verification | OpenCode Go DeepSeek V4.1 Flash Fast, low | Independent workspace checks, version tests, dependency and documentation checks |
| Binary validation | Antigravity Gemini 4 Neon, medium | Independent runtime acceptance, privacy markers and input preservation |
| Privacy and regression review | OpenCode Go DeepSeek V4.1 Flash Fast, max | Independent output, resource accounting, traversal and API review |

## Results

The implementation assignments started from the base revision above in the shared task checkout with disjoint file ownership. All three independent reviewers verified the clean integrated code revision `675112684d33b0284c2e00daea1bab656bbf6cee` on Windows with pinned Rust 1.100.1. The binary validator used the repository DNI fixtures and independently generated synthetic files. The fixture corpus and its labels are unchanged.

The summary owner verified formatting, seven unit cases and Clippy in an isolated harness with the agreed summary model. The cases covered deterministic output, zero and mixed counts, a wide total, inconsistent file counts, short writes and terminal sink failure. The harness verifies the renderer only. The CLI module wiring and workspace checks require the integrated snapshot.

The traversal owner passed 45 extraction tests and package Clippy. The visitor and collecting entry points shared the same traversal and reported matching order, counters, signals and errors. A synthetic filesystem test confirmed that the callback received each outcome before the next open. The Windows junction case ran locally. Unix link coverage remains platform-specific.

The binary test owner reproduced the baseline scan failures, then passed all 50 CLI tests after integration. The coordinator, mechanical verifier and privacy reviewer independently ran `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo build --workspace --locked` and `cargo test --workspace --locked`. All four commands passed, including 214 tests. The mechanical verifier confirmed the documentation links, version tests and unchanged dependency tree.

| ID | Input and action | Expected | Observed | Evidence and reviewers | Status |
| --- | --- | --- | --- | --- | --- |
| T06.1 | Invoke help, malformed commands and an invalid root | Static help or error on the expected stream, with exit 0 or 2 | Both help forms and preserved version flags returned 0. Missing, empty or extra arguments and invalid roots returned 2. A path after `--` scanned normally. | CLI tests and built binary, mechanical verifier and binary validator | PASS |
| T06.2 | Scan single-file DNI fixtures and a fixture with all six detectors | One analyzed file and expected counts per detector | The valid, wrong-letter and embedded DNI fixtures returned counts of 1, 0 and 0. An independent mixed file returned one result per detector. | CLI tests and built binary, mechanical verifier and binary validator | PASS |
| T06.3 | Render complete and incomplete scans with planted markers | Reconciled English counts, deterministic output and no marker disclosure | Repeated runs matched byte for byte. No planted content, path or argument markers appeared on either stream. A closed stdout pipe produced status 4 and a static diagnostic. | Renderer tests, privacy tests and built binary, all three reviewers | PASS |
| T06.4 | Run the compiled binary on the positive and negative demo fixtures | Expected counts, both streams and exit code, input bytes preserved | Both runs exited 0 with empty stderr. The positive case reported one DNI. The wrong-letter case reported zero. Both inputs kept their original hashes. The core fixture test covers the original byte span. | CLI and core tests and built binary, mechanical verifier and binary validator | PASS |
| T06.5 | Scan nested readable files alongside unreadable and malformed files | Readable siblings counted, partial coverage reported and exit 3 | A Windows ACL-denied member yielded four discovered files, three analyzed and one unreadable. The invalid UTF-8 case also preserved readable sibling results. Both exited 3 without modifying inputs. | CLI and traversal tests and built binary, all three reviewers | PASS |

## Review and closure

- The binary validator independently exercised empty, truncated, unsupported and uppercase-extension inputs, Windows junctions, the traversal depth limit, both scanner budgets, multiple simultaneous warnings and a closed stdout pipe. The privacy reviewer independently confirmed retained findings at the result budget and incomplete coverage for a skipped junction with no discovered regular files.
- No review found a blocking defect. Deferred optional improvements include early traversal exit after an internal scanner error, documentation of the review counter for skipped non-file entries, a single permanent test for status 4 and its diagnostic together, and refreshing the extraction module's integration wording. The binary validator observed the combined status 4 behavior using a closed stdout pipe.
- POSIX symlink and permissions behavior was not exercised on Windows. The automated traversal suite covered file-count limits, while the independent binary validator exercised other limits without creating a directory large enough to hit the file-count limit. Hosted CI status is tracked on the PR.
- T06 meets the applicable [T00 Definition of Done](testing-strategy.md#t0010-definition-of-done). The checklist records T06.1–T06.5 as complete. Threshold options and structured formats retain their T07 and T08 acceptance criteria.
