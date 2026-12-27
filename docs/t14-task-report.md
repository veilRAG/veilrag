# Task record · T14 Distinguish context from validated identifiers

## Scope and plan

T14.1 adds five bilingual low-severity advisory detectors to the core scanner API. T14.2 connects the advisory detectors, the T13 secret detectors, and the nine legacy detectors to the CLI through one registry. The task branch started clean at `aff6f6047ff15827ba55fcd42fec97394b3809a8`. T11.1 and T12.2 were present. T14.2 started after T13 merged into `origin/main`.

GPT-6.3 Astra medium planned staffing. An independent Gemini 4 Neon medium architecture review confirmed the core and extractor boundaries, label-only byte spans, and document-level budgets. Reconciliation fixed the public constructors, whole-label charging, BOM and carriage-return handling, isolated structured fields, and the CLI summary contract. The five advisory IDs have low severity and remain distinct from incomplete coverage. Findings contain only detector metadata and byte ranges.

## Assignments and comparison

| Component | Assignment | Snapshot and result |
| --- | --- | --- |
| T14.1 (H2) | DeepSeek V4.1 Flash max, isolated implementation | `44c226dd0d6d2b169e6116d720df915d1ba33e18`. All 713 workspace tests and six common acceptance tests passed. |
| T14.1 (H2) | Gemini 4 Neon high, isolated implementation | `d05724a39b30f9cf2efdd23f7c7b9c7acebeee66`. All 713 workspace tests and six common acceptance tests passed. |
| T14.1 candidate comparison | Fresh Gemini 4 Neon medium, read-only judge | Selected the Neon candidate, 9.78/10 versus 9.36/10, because it reused canonical IDs and made line processing and restricted case folding easier to verify. Performance measurements were unavailable for both candidates and the judge normalized the other weights. |
| T14.2 (C3) | Three isolated implementations and independent comparison | Three direct descendants of `3cc3280` compared after T13 merged. |
| T14 integrated review | Fresh DeepSeek low mechanical verification, fresh Neon medium black-box validation, fresh DeepSeek max privacy and regression review | All three reviewed `23fb0f5` and passed the applicable T14 criteria. |

Both candidates were compared against the same parent and the same frozen T14.1 suite for [T00 A05](testing-strategy.md#t0011-planned-v020-command-and-artifact-acceptance). The suite covered all 19 English and Spanish label phrases, exact byte windows, candidate charging, field isolation, case folding, negation, and privacy. Initial candidate builds shared a Cargo target directory and exposed cross-worktree cache reuse. The coordinator repeated all checks in separate target directories and used these results for the comparison.

The coordinator integrated the winning candidate and adopted four regression cases from the other candidate at `3366e0b760c1ba5f53e5985d539c6c1801ae49ee`. The additions check alternating case, a wrong accent, a label inside a value, and result-budget exhaustion across further segments. Formatting, strict Clippy, locked builds, all 713 workspace tests, and all six frozen cases passed on the integrated code and tests under Rust 1.100.1 on Linux. Cargo reported the baseline unused `serde_json` manifest warning. No dependencies changed. Comparable provider cost and quota data were unavailable.

## Advisory development measurements

An additional development run scored exact one-to-one label spans by detector ID. For each contracted phrase it exercised two positive spellings and two suppressed examples. Precision and recall were 100% in every row of this small development run. The independent frozen release evaluation belongs to T18.1.

| Advisory ID | True positives | False positives | False negatives | Complete inputs |
| --- | ---: | ---: | ---: | ---: |
| `context_health` | 8 | 0 | 0 | 16/16 |
| `context_union` | 6 | 0 | 0 | 12/12 |
| `context_genetic` | 8 | 0 | 0 | 16/16 |
| `context_biometric` | 8 | 0 | 0 | 16/16 |
| `context_employment` | 8 | 0 | 0 | 16/16 |

## T14.2 comparison and combined verification

T13 merged in PR #51 at `05bda72cd10f898dd4a18b4e33162595e3953508`. The T14 branch was rebased onto that revision. The combined pre-change baseline `3cc328061009beb3db045add54c9f64239d48d84` passed 756 workspace tests and six frozen T14.1 cases. The new CLI suite reproduced the missing behavior on that baseline.

| Candidate | Commit | Workspace tests | Frozen CLI suite | Judge score |
| --- | --- | ---: | ---: | ---: |
| DeepSeek V4.1 Flash max | `fd14a9619eb74dc1ffbe5e66e1c15db6f4b55471` | 776 | 6/6 | 8.75/10 |
| Gemini 4 Neon high | `3a6a5c40e3653e1de166af38fddd5b23eb0ef121` | 778 | 6/6 | 9.67/10 |
| Hy4 high | `a95e686ab8187d0d7bf6fa64fa1f23e8d9c0a714` | 776 | 6/6 | 8.28/10 |

All candidates passed formatting, strict Clippy and locked builds with isolated Cargo targets. The same independent Neon medium judge selected the Neon implementation for its registry-indexed counting, CLI-owned presentation, unknown-ID precedence, and advisory count bounds. The judge left performance unscored for lack of comparative measurements. The coordinator narrowed the registry API, preserved duplicate registration checks internally, and incorporated bare-label tests around the candidate limit.

The integrated code and README revision `23fb0f5c4bcc0e9fb337257721caaccce3bc4bac` passed formatting, strict Clippy, locked builds, 777 workspace tests and six frozen CLI cases on Linux with Rust/Cargo 1.100.1. The pre-existing unused `serde_json` manifest warning remained. The Cargo manifests, lockfile and dependency record were unchanged.

- Fresh DeepSeek V4.1 Flash low mechanical verifier passed T14.1, T14.2 and T00 A02 and reproduced 777 workspace tests and six frozen CLI cases. Focused integration suites passed 11 context, four registry and five CLI tests.
- Fresh DeepSeek V4.1 Flash max privacy and regression reviewer passed T14.1, T14.2 and the applicable parts of T00 A02, A04 and A05. Independent five-format synthetic runs confirmed channel privacy, threshold equality, partial coverage and separate counts. All 777 workspace tests passed.

- Fresh Gemini 4 Neon medium black-box validator passed 26 independently derived checks against the CLI and public APIs. The 38-case advisory development set recorded 19 exact true positives, zero false positives, zero false negatives and complete coverage in every case. The validator also checked all five formats, the 22 detector IDs and severities, escaped original spans, overlapping findings, budget boundaries, retained partial findings, fixed warnings and exit precedence including output failure.

## Acceptance and closure

| ID | Expected | Observed | Evidence and status |
| --- | --- | --- | --- |
| T14.1 | Exact bilingual labels, low advisory classification, bounded label-only matches, and separate quality measurements | The core tests, independent bilingual cases and privacy review confirmed the contract. Development results are reported separately above. | **PASS** on `23fb0f5`. |
| T14.2 | A stable registry and safe deterministic findings, summaries, and exit statuses across all five formats | Independent CLI and API checks confirmed canonical registration, retained overlaps and partial findings, budget accounting, warning retention, and legacy behavior. | **PASS** on `23fb0f5`. |

Both T14 checklist items meet the Definition of Done. T18.1 owns the independent frozen release corpus. The sanitizer portion of A05 belongs to T15.3 and T18.2. Hosted CI and non-Linux behavior were outside these local verification runs.
