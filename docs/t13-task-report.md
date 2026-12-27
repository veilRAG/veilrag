# Task record · T13 Recognize technical secrets

## Scope and plan

T13.1 covers provider token syntax. T13.2 covers JWT, private PEM, and credential-bearing connection URIs. T13.3 adds a private, bounded Shannon-entropy signal. All three are H2. T11.1 was complete on the clean starting revision `aff6f6047ff15827ba55fcd42fec97394b3809a8`. T14.2 owns registration in the CLI and cross-format checks.

Astra medium planned staffing. An independent Gemini 4 Neon medium architecture review confirmed the crate boundary, borrowed-input scanning, candidate budgets, and offline syntax-only rules. Reconciliation specified an inclusive entropy threshold, primary-finding retention when entropy exhausts the budget, nested PEM suppression, mixed LF/CRLF handling, syntax-only ports, and maximal URI recovery.

## Candidate evidence

Each pair used two isolated worktrees from the same commit, with DeepSeek V4.1 Flash max and Gemini 4 Neon high. An independent Gemini 4 Neon medium judge compared the six owned diffs with the frozen T00 A04 cases and the documented scoring weights.

| Component | DeepSeek commit and outcome | Gemini commit and outcome |
| --- | --- | --- |
| T13.1 | `84a8add`, 8.98 | `c4817c1`, 9.45, selected |
| T13.2 | `53a6afd`, rejected because an inexact PEM opening could suppress a later valid block | `0f1c348`, 9.85, selected |
| T13.3 | `363b968`, rejected because rounding excluded a sample at exactly 3.5 bits/byte | `ff68332`, 9.50, selected |

The paired runs passed formatting, Clippy, locked builds, workspace suites, and frozen tests. The additional exact-threshold witness distinguished the entropy implementations. Initial link failures due to disk exhaustion were recovered by cleaning generated build artifacts and rerunning comparisons with shared Cargo output, incremental builds disabled, and debug info disabled. On Linux x86_64 with Rust 1.100.1, a single optimized scorer microbenchmark of 50,000 samples at the threshold took about 3.23 s with the selected scorer. The near-threshold control took about 39 ms. The judge found the exact fallback bounded and suggested minimizing limb operations as a follow-up. The judge also suggested charging provider candidates earlier to reduce work before an exhausted budget returns. Comparable provider quota and cost data was unavailable.

## Integrated implementation

The coordinator integrated the selected candidates at `60af5f2e81b80baa27f7101e5d8bc0b6d8b5cd6c`, exported eight standalone detectors, and added regressions for both rejected behaviors. The source remains in `veilrag-core`, uses existing scanner budgets, and carries only detector metadata and byte ranges into findings. No dependency change was needed.

Local verification on the integrated revision passed `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo build --workspace --locked`, and `cargo test --workspace --locked -q` with 740 tests passed. The baseline unused `serde_json` manifest warning remained.

Independent mechanical verification by a fresh DeepSeek V4.1 Flash low agent reproduced formatting, Clippy, locked builds, 354 core tests, and all 740 workspace tests on the same clean revision. The dependency tree resolved with the lockfile, manifests and dependency records unchanged. All three criteria passed mechanical verification.

Independent improvement, privacy and regression review by a fresh DeepSeek V4.1 Flash max agent passed T13.1–3 and T00 A04 on the same revision. The reviewer reproduced the workspace checks, verified borrowed input and metadata-only findings across tested channels, and reported no blocking defects. Additional mixed-boundary examples and a public provider example at the exact entropy threshold were optional.

Independent black-box validation by a fresh Gemini 4 Neon medium agent passed T13.1 and T13.3, JWT/URI syntax and recovery, and PEM cases other than recovery after an unterminated supported opening marker. The validator expected later valid-looking PEM blocks to be found in that case and recorded a failure. The Astra medium reconciliation checked the discrepancy against the approved preimplementation plan and confirmed that nested suppression continues through EOF when there is no closing marker. The 16 KiB limit determines whether the enclosing block can yield a finding. It does not delimit nesting. Consequently, an exact supported PEM opening line with no closing marker can suppress subsequent private-key detections through EOF in that input segment. No code change was made during reconciliation.

A fresh Gemini 4 Neon medium validator reran the PEM harness with assertions. All 13 tests passed. They verified no findings for an unclosed supported opener, exact independent findings after a closing delimiter below and above the 16 KiB cap, and candidate exhaustion before the independent block under a one-candidate budget.

| Criterion | Reviewed outcome | Status |
| --- | --- | --- |
| T13.1 | All provider variants, approved lengths and boundaries, exact byte ranges and metadata-only output | PASS |
| T13.2 | JWT, PEM and connection URI syntax and bounds, nested PEM suppression, recovery after a closing delimiter, and metadata-only output | PASS |
| T13.3 | Class alphabets, scoring bounds, inclusive threshold including an exact non-dyadic sample, and shared budget without a duplicate finding | PASS |

The Definition of Done is satisfied for the standalone core API. Release-level corpus evaluation belongs to T18.1. CLI registration, summary counts, and end-to-end coverage across the five document formats belong to T14.2. Hosted verification is pending publication.
