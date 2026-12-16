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

## Results

The implementation assignments started from the base revision above in the shared task checkout with disjoint file ownership. Independent verification is pending.

The summary owner verified formatting, seven unit cases and Clippy in an isolated harness with the agreed summary model. The cases covered deterministic output, zero and mixed counts, a wide total, inconsistent file counts, short writes and terminal sink failure. The harness verifies the renderer only. The CLI module wiring and workspace checks require the integrated snapshot.

The traversal owner passed 45 extraction tests and package Clippy. The visitor and collecting entry points shared the same traversal and reported matching order, counters, signals and errors. A synthetic filesystem test confirmed that the callback received each outcome before the next open. The Windows junction case ran locally. Unix link coverage remains platform-specific.

The binary test owner reproduced the baseline scan failures, then passed all 50 CLI tests after integration. The coordinator ran formatting, locked workspace Clippy with warnings denied, locked build and locked tests on the shared Windows checkout. All four commands passed, including 214 tests. Independent reviewers will rerun checks against the frozen revision.

| ID | Input and action | Expected | Status |
| --- | --- | --- | --- |
| T06.1 | Invoke help, malformed commands and an invalid root | Static help or error on the expected stream, with exit 0 or 2 | BLOCKED |
| T06.2 | Scan one text file with a synthetic DNI | One analyzed file and one DNI | BLOCKED |
| T06.3 | Render complete and incomplete scans with planted markers | Reconciled English counts and no marker disclosure | BLOCKED |
| T06.4 | Run the compiled binary on the positive and negative demo fixtures | Expected counts, both streams and exit code, input bytes preserved | BLOCKED |
| T06.5 | Scan nested readable files alongside an invalid UTF-8 file | Readable siblings counted, partial coverage reported and exit 3 | BLOCKED |
