# Task record · T14 Distinguish context from validated identifiers

## Scope and plan

T14.1 adds five bilingual low-severity advisory detectors to the core scanner API. T14.2 connects the advisory detectors, the T13 secret detectors, and the nine legacy detectors to the CLI through one registry. The task branch started clean at `aff6f6047ff15827ba55fcd42fec97394b3809a8`. T11.1 and T12.2 were present. T14.2 requires T13 in `origin/main` before its candidate baseline is prepared.

GPT-6.3 Astra medium planned staffing. An independent Gemini 4 Neon medium architecture review confirmed the core and extractor boundaries, label-only byte spans, and document-level budgets. Reconciliation fixed the public constructors, whole-label charging, BOM and carriage-return handling, isolated structured fields, and the CLI summary contract. The five advisory IDs have low severity and remain distinct from incomplete coverage. Findings contain only detector metadata and byte ranges.

## Assignments and comparison

| Component | Assignment | Snapshot and result |
| --- | --- | --- |
| T14.1 (H2) | DeepSeek V4.1 Flash max, isolated implementation | `44c226dd0d6d2b169e6116d720df915d1ba33e18`. All 713 workspace tests and six common acceptance tests passed. |
| T14.1 (H2) | Gemini 4 Neon high, isolated implementation | `d05724a39b30f9cf2efdd23f7c7b9c7acebeee66`. All 713 workspace tests and six common acceptance tests passed. |
| T14.1 candidate comparison | Fresh Gemini 4 Neon medium, read-only judge | Selected the Neon candidate, 9.78/10 versus 9.36/10, because it reused canonical IDs and made line processing and restricted case folding easier to verify. Performance measurements were unavailable for both candidates and the judge normalized the other weights. |
| T14.2 (C3) | Three isolated implementations and independent comparison | Pending T13 in `origin/main`. |
| T14 integrated review | Fresh DeepSeek low mechanical verification, fresh Neon medium black-box validation, fresh DeepSeek max privacy and regression review | Pending an integrated T14 snapshot. |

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

## Acceptance and closure

| ID | Expected | Observed | Evidence and status |
| --- | --- | --- | --- |
| T14.1 | Exact bilingual labels, low advisory classification, bounded label-only matches, and separate quality measurements | Core implementation and development measurements are available. | **BLOCKED** for closure pending the three independent reviews on the integrated T14 snapshot. |
| T14.2 | A stable registry and safe deterministic findings, summaries, and exit statuses across all five formats | Architecture and summary behavior are specified. The T13 code is absent from the current upstream base. | **BLOCKED** pending T13 in `origin/main`, candidate comparison, and independent verification. |

Both checklist items remain open. After T13 lands, update the task branch to the actual upstream revision, rerun T14.1, and use that clean combined revision for all three T14.2 candidates.
