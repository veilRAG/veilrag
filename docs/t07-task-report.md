# T07 · CLI exit contract

## Scope and plan

T07.1–T07.6 add threshold configuration, exit precedence and an explicit allowance for incomplete coverage. The starting revision was `df24c0c4786927a2908f76b3ad556902abdc5721` with T06 merged and a clean working tree. T07.4 and T07.5 were critical because incorrect precedence or suppression could hide incomplete coverage. The other components retained their release risk assignments.

The [T00 acceptance cases](testing-strategy.md#t004-acceptance-criteria) and [component matrix](testing-strategy.md#t009-component-matrix) drove the checks. The CLI aggregates the highest retained finding severity, including budget-limited results. The allowance suppresses the incomplete exit contribution while preserving the original summary and warnings. Argument and output errors retain their precedence and fixed diagnostics.

## Agent assignments and snapshots

| Assignment | Model and effort | Snapshot and scope |
| --- | --- | --- |
| Planning and reconciliation | GPT-6.3 Astra, medium | Starting revision. Read-only staffing, acceptance and component boundaries |
| Architecture | Gemini 4 Neon, medium | Starting revision. Read-only status, warning, diagnostic and privacy contract |
| Severity, aggregation and English docs | DeepSeek V4.1 Flash, max | Starting revision. CLI scan module and English README, T07.1/T07.3 |
| Threshold arguments and wiring | DeepSeek V4.1 Flash, max | Starting revision. CLI entry point, T07.2 |
| Shared binary acceptance suite | DeepSeek V4.1 Flash, max | Starting revision. CLI exit integration tests, T07.6 |
| Three isolated candidates | DeepSeek V4.1 Flash max, Hy4 high, Kimi K3.1 Pro max | Clean common baseline `007247ac084a0c1caa0d09cdbf837c007e0ca348`. Each implemented T07.4 and T07.5 separately |
| Candidate judge | Gemini 4 Neon, medium | Read-only comparison of all isolated candidate commits against the common baseline |
| Mechanical verifier | DeepSeek V4.1 Flash, low | Clean implementation `8fa2ff0761bb63e6f0ada2679c2e4714056cf757` |
| Black-box validator | Gemini 4 Neon, medium | Same clean implementation. Compiled Windows binary and injected failure checks |
| Improvement, privacy and regression reviewer | DeepSeek V4.1 Flash, max | Same clean implementation. Full diff, focused probes and workspace checks |
| Documentation correction verifier | Fresh DeepSeek V4.1 Flash, max | Clean `e1009181bff07e7d0d7f499a9c9c9b6e9b588769`. Spanish README, links and CLI smoke tests |

All delegations inherited coordinator permissions. The Windows host used the pinned Rust/Cargo 1.100.1 MSVC toolchain and synthetic fixtures.

## Competition

| Candidate | T07.4 commit | T07.5 commit | T07.4 result | T07.5 result |
| --- | --- | --- | --- | --- |
| Kimi K3.1 Pro | `37f4c4d` | `8fa2ff0` | 9.69, selected | 9.50, selected |
| Hy4 | `f018a94` | `9161b61` | 9.53 | 9.47 |
| DeepSeek V4.1 Flash | `eecf8e7` | `86ac6ab` | 9.53 | Rejected |

The frozen binary suite had 8 passes and 6 expected failures at the common baseline. All three combined candidates passed 14/14 after implementation and left the suite unchanged. Each ran the same CLI unit, exit, scan, privacy and version checks, and workspace format, Clippy, build and test commands. The judge rejected DeepSeek's T07.5 because a scan output error could return 4 without attempting the internal failure diagnostic. The selected exhaustive status match avoids a separate ranking table. The selected CLI integration also keeps standard stream locks scoped to writes.

No candidate correction rounds were required before selection. Kimi reported approximately seven minutes, and Hy4 reported about seven to eight minutes from its first implementation commit to final verification. DeepSeek elapsed time, total competition elapsed time, OpenCode and Antigravity quota changes, and performance benchmarks were unavailable. The judge excluded benchmark-based performance scores equally.

## Acceptance results

The independent mechanical verifier reproduced the workspace checks on the integrated implementation. The independent black-box validator ran 68 assertions on the compiled binary, 10 broken-pipe probes, and 11 argument and native-path probes. The improvement reviewer ran the workspace checks and separately verified the diagnostic with a closed stdout pipe.

| ID | Input and action | Expected and observed | Evidence | Result |
| --- | --- | --- | --- | --- |
| T07.1 | Compare six registered detectors and severities, then exercise their boundaries | Exact assignments and strict ordering match both README tables | Registry unit tests, 18 independent detector-boundary cases, documentation recheck | PASS |
| T07.2 | Run separated and inline threshold flags, mixed case and malformed levels | Valid levels scan. Invalid levels return 2 with static usage and empty stdout | Parser tests, binary exit tests and independent argument probes | PASS |
| T07.3 | Scan complete files with absent, below, equal and above thresholds, including zero findings | Exit 0 or 1 as configured. All finding counts remain visible | CLI scan unit tests, binary exit suite and independent boundary cases | PASS |
| T07.4 | Resolve every ordered status pair and trigger output failures | All 25 pairs match `4 > 2 > 3 > 1 > 0`. Broken-pipe probes return 4 and stdout failures attempt a safe diagnostic | Resolver table, injected failures and 10 independent real-binary broken-pipe probes | PASS |
| T07.5 | Allow partial results with absent, missed and hit thresholds. Exercise invalid root and output failures | Exit 0 or 1 with unchanged warnings and summary. Invalid arguments/root still return 2 and output errors return 4 | Binary exit suite and independent comparison of both streams | PASS |
| T07.6 | Scan a mixed nested tree with readable, unsupported and invalid UTF-8 input | Default exit 3 overrides a threshold hit. Allowance returns 1 for a hit and 0 otherwise. No marker disclosure or input changes | Both streams and input snapshots verified in binary integration and independent validation | PASS |

## Review and closure

- On the implementation snapshot, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo build --workspace --locked` and `cargo test --workspace --locked` passed. The test run passed 243 tests with none ignored. The CLI suite included 39 unit, 14 exit, 17 scan, 4 privacy and 5 version tests.
- The improvement review found outdated Spanish README language. A documentation-only correction aligned it with the English README and the CLI. The fresh verifier confirmed links and UTF-8, checked the examples on synthetic inputs, and reran all 14 binary exit tests successfully.
- Permanent coverage for non-UTF Windows arguments and a combined broken-pipe diagnostic case is optional. Independent real-binary probes covered both. Existing injected tests cover scan internals and write and flush failures.
- No dependencies changed. Hosted CI, optional coverage tooling and release offline checks are outside the local evidence recorded here.
- The [T00 Definition of Done](testing-strategy.md#t0010-definition-of-done) is satisfied for T07.1–T07.6. The release rehearsal across both README files remains tracked under T10.8.
