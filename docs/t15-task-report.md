# Task record · T15 Create safe processed copies

## Scope and plan

T15.1 plans fixed masks and per-document pseudonyms. T15.2 applies the edits within the supported file formats and reparses the result. T15.3 rescans staged bytes and publishes only validated copies. The three subtasks share the T15 feature branch.

Planning began from clean `origin/main` at `05bda72cd10f898dd4a18b4e33162595e3953508`. T11.1 and T12.2 were available. T15.3 began after T14.2 merged in [PR #52](https://github.com/veilRAG/veilrag/pull/52). Each critical subtask received three isolated implementations. The common checks are based on [T00 A06](testing-strategy.md#t0011-planned-v020-command-and-artifact-acceptance) and the [command contract](v0.2.0-contract.md#sanitization-and-review).

Astra medium planned and reconciled the interface. An independent Gemini 4 Neon medium architecture review examined buffer ownership, format coverage and publication error semantics. The core planner borrows decoded values and returns only edit metadata. The format adapter owns retained decoded text and output buffers, clears owned sensitive allocations and keeps the existing scanner behavior. T15.3 uses the T12.3 publication adapter and the merged T14.2 registry. The real processed inventory is tracked under T16.4.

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

## T15.3 publication

PR #52 merged into `origin/main` at `e54c388be39d20ff1bda79e3dd9613e3b80670ff`. The T15 branch incorporated it at `b5f3aaf8f0c2e825da0cb9ecc9f0e8277d3a83e6`, keeping the registry, policy and sanitizer exports in the one conflicting file. That combined revision passed 827 workspace tests including the shared T15.2 suite.

| Candidate commit | Workspace with shared tests | Decision |
| --- | ---: | --- |
| `ef4cf2146f5a436f9237f96abbd8f44a32bff8ff` | 862 | Rejected. A late traversal root error could return the usage status and skip batch completion after output creation. The equals form of the destination option rejected native non-Unicode paths. |
| `b4282b3f70ccfdc60b91537cff0d12903fd63c95` | 865 | Selected, 9.76/10. Validated actual staged bytes, preserved receipts and classified early and late failures. |
| `f53c92f2b1a6018a2bb8edabda2cf02cc51f9026` | 881 | Rejected. A document observer error could stop the batch without marking coverage incomplete, and an unreadable root could pass preflight. |

All three passed the common binary and controlled-failure suites. Their SHA-256 values are `e8de09a0c057a2f4029f887f7bfc7d6cb4a2a522fba9ba8ff9eb4b9390d20f9d` and `911b52994590879d707246220ea63b44eb891f100a1280aa53c6fcec57d41800`, respectively. The selected candidate was integrated at `f2a356708a514c2326425f8fd629833485fd7071`. A regression test verifies that an unreadable source is rejected before output creation. Its Unix permission mode was written in octal to satisfy Clippy. The updated snapshot `29e1da115841ddba55d0c9c7e8535bfd19949611` passed formatting, strict Clippy, locked builds, both shared suites and 866 workspace tests with the shared tests applied.

A fresh Gemini 4 Neon medium validator passed 18 independent binary scenarios and 71 CLI unit tests on that snapshot. Cases covered exact byte outputs across five formats, repeated runs, valid empty documents, non-Unicode names, isolated failures and unchanged originals. The validator used a lowered copy limit in the controlled-failure suite. Real 10,000-copy and 50,000-entry batches, unsupported publication platforms and network tracing were not exercised in that run. Manifest serialization and independent manifest digest checks are tracked in T16.4.

A fresh DeepSeek V4.1 Flash low verifier reproduced 834 pristine-tree workspace tests and 866 with the shared tests applied. It also reproduced 108 focused tests, including 10 sanitizer binary integration cases and 71 CLI unit tests. Format, strict Clippy, locked builds, diff whitespace and the locked dependency tree passed. The toolchain file, lockfile and crate manifests matched `origin/main`. Coverage, mutation, dependency audit, hosted CI and network observation were outside this run.

A fresh DeepSeek V4.1 Flash max privacy and regression reviewer found no blocking code defects. Its independent run passed 834 workspace tests and the shared binary harness. It checked the bounded original and staged scan sessions, escaped values, forbidden fields, wiped buffers, advisory counts, private output, unchanged sources, fixed diagnostics, observer failures and late committed receipts. The reviewed source was unchanged while the independent checks ran.

## Review and closure

| ID | Evidence | Status |
| --- | --- | --- |
| T15.1 | Integrated mechanical checks, exact Unicode and overlap cases, placeholder reservation and exact decoded-value equality, plus independent privacy and binary validation. | PASS |
| T15.2 | Integrated mechanical checks, five-format exact-byte and malformed-input cases, parser structure and invalid-mapping checks, plus independent wiping and privacy review. | PASS |
| T15.3 | Integrated mechanical checks, independent binary coverage of five formats and failure cases, actual staged-byte rescan, and independent review of cleanup, review obligations and committed receipts. The bounded observer receives the final outcome before any future inventory write. | PASS for plain sanitize and observer integration |
| T16.4 | Actual processed manifest flags, serialization, separate digest checks and exclusive inventory publication. | DEFERRED to T16.4 |

Optional refinements were deferred because the reviewed behavior satisfies the T15 bounds and status contract. The staged operational-error branch already returns status 4 even if abort also fails. Production stages the exact bytes verified by the rewrite, and remaining input visits after a stop perform bounded reads without publishing. Extraction-buffer allocation classification can be considered with the extractor's shared read error contract. No full-size batch or unsupported-platform result is claimed beyond the controlled boundary tests. Hosted CI evidence is separate from local verification.
