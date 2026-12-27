# Task record · T15 Create safe processed copies

## Scope and plan

T15.1 plans fixed masks and per-document pseudonyms. T15.2 applies the edits within the supported file formats and reparses the result. T15.3 will rescan staged bytes and publish only validated copies. The three subtasks share the T15 feature branch.

Planning began from clean `origin/main` at `05bda72cd10f898dd4a18b4e33162595e3953508`. T11.1 and T12.2 were available. T14.2 is required for T15.3 and is pending in [PR #52](https://github.com/veilRAG/veilrag/pull/52). T15.1 and T15.2 are each critical and received three isolated implementations. The common checks are based on [T00 A06](testing-strategy.md#t0011-planned-v020-command-and-artifact-acceptance) and the [command contract](v0.2.0-contract.md#sanitization-and-review).

Astra medium planned and reconciled the interface. An independent Gemini 4 Neon medium architecture review examined buffer ownership, format coverage and publication error semantics. The core planner borrows decoded values and returns only edit metadata. The format adapter owns retained decoded text and output buffers, clears owned sensitive allocations and keeps the existing scanner behavior. T15.3 will use the T12.3 publication adapter and the merged T14.2 registry. The real processed inventory is tracked under T16.4.

## Candidate evidence

DeepSeek V4.1 Flash max, Gemini 4 Neon high and Hy4 high implemented each stage in separate worktrees from the same commit, in that order. A separate Gemini 4 Neon medium judge compared the candidates across both stages. Builds used separate Cargo target directories on Linux with Rust 1.100.1, incremental compilation off and debug information disabled. The workspace's existing unused `serde_json` manifest warning remained.

| Stage | Candidate commit | Common suite | Outcome |
| --- | --- | --- | --- |
| T15.1 | `273c8eb156cdd6900e17e98b73c1dcccbe8da11f` | 14/16 | Rejected. Accepted an excessive decoded-view count and excessive aggregate decoded bytes. |
| T15.1 | `d13d970ab134adc0c39a6407f59739c87c6781f8` | 16/16 | Selected, 9.55/10. Enforced both limits with the required error classes. |
| T15.1 | `1391bc9925c7bb377339875a27e5712c93785d7c` | 15/16 | Rejected. Reported view-count overflow as a mapping limit instead of invalid input. |
| T15.2 | `bc4c637946d0a8f96273e4aacbbbe3c0261fe260` | 14/14 | Rejected. The judge found incomplete cumulative metadata and decoded-byte accounting. |
| T15.2 | `46ec315dc7da3cd646d06ce0dacd7c1135bc7850` | 14/14 | Selected, 9.66/10. Compact bounded metadata and streaming validation of structure and decoded field values. |
| T15.2 | `d7eb1c516c55f953b7526a28a53f844eb3f44a10` | 14/14 | Rejected. The metadata cost per field cut the accepted count below the supported bound for ordinary unescaped fields. |

T15.1 was integrated at `5fb270c7093565f326940a3aab8f80f1f7e1d1fa` and reproduced 776 passing workspace tests including the 16 common tests. It passed formatting, strict Clippy and the locked build. That commit was the common T15.2 baseline. T15.2 was integrated at `1533d30a392cbc585fadd7b781d408b1833cf1a6` with the same tree as the selected candidate. The integrated revision passed 790 workspace tests including the 14 common tests, formatting, strict Clippy and the locked build.

The T15.1 shared suite SHA-256 is `0b11dac43bd0f70c83f835fd23cc2c42a043d93d1b9067d571f750065a47dae4`. Its initial expectation for aggregate byte overflow was corrected to `ByteLimit` and all candidates were rerun. The selected candidate's first full Cargo run passed but a changed shell runner produced a trailing shell error. A clean rerun exited successfully. The T15.2 shared suite SHA-256 is `3f21afc16599b3c20d78c60bbc4b3028ab525505ed0bf610e32fa96da37c0095`. For the third T15.2 candidate, Git whitespace checking was rerun with CR-at-EOL permitted for intentional CRLF fixtures. Comparative provider usage and runtime benchmarks were unavailable.

## Review and closure

| ID | Evidence to date | Status |
| --- | --- | --- |
| T15.1 | Identical candidate comparisons and integrated locked workspace checks, including overlap unions, Unicode, ordinal limits and exact repeated-value mapping. | BLOCKED pending final independent review. |
| T15.2 | Identical candidate comparisons covered the five formats, byte fidelity, malformed syntax, invalid mappings and size limits. Candidate tests add wipe observers and parser structure checks. | BLOCKED pending final independent review. |
| T15.3 | Required T14.2 revision absent from the current base. | BLOCKED pending T14.2 and T15.3 implementation. |

The judge suggested a 100,000-segment regression case. The selected adapter already checks 100,000 fields and the first excess field in its package tests. The checklist remains open until the integrated sanitizer passes its independent mechanical, black-box and privacy/regression reviews. T15 has no pull request yet.
