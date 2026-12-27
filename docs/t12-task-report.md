# Task record · T12 preserve document evidence and contain writes

## Scope and plan

- T12.1 records bounded original-byte identity. T12.2 delivers scan evidence before aggregation. T12.3 provides private staging and exclusive publication. The existing binary scan stays on its legacy path. Artifact commands will use the new APIs in later tasks.
- The operator selected the T11 stack base `29ff0bc356d45f7b2ec64f2839246a7c7593e2b0`. The clean baseline passed 647 tests. The final implementation snapshot is `0282b15c2c26e3532984280c4b9a9ad32a514dbf`.
- All three components were classified C3. Astra medium planned and assigned owners. Neon medium reviewed architecture. Each competition used three isolated candidates, one each from DeepSeek V4.1 Flash max, Gemini 4 Neon high and Hy4 high. The same independent Neon medium judge compared the components separately. T12.1 and T12.3 used the T11 baseline. T12.2 used fresh isolated checkouts of the selected T12.1 revision without T12.3.

| Component | DeepSeek | Neon | Hy4 | Selected base |
| --- | --- | --- | --- | --- |
| T12.1 | `45592cd` | `042637d` | `8a8cbd6` | `042637d` |
| T12.2 | `b9d8fae` | `eb80aee` | `9e83fca` | `eb80aee` |
| T12.3 | `ac7fcf0` | `0cdf7a0` | `2c26208` | `0cdf7a0` |

The judge applied the contract and privacy gates before scoring. The winning read candidate checked the opened handle before reading and reported unstable reads as incomplete. The scan winner shared the mapping pipeline with legacy scanning and bounded collected evidence. The output winner used private staging and atomic no-clobber publication. Integration removed the output digest from `Debug` and added a regression assertion. The integrated snapshot `f2c4de1` passed 692 tests.

## Acceptance evidence

| Criterion | Observed on the reviewed implementation | Result |
| --- | --- | --- |
| T12.1 / A01 | Independent SHA-256 vectors for original empty, CRLF, multibyte and invalid UTF-8 bytes matched. Boundary reads, short reads, links, metadata drift and I/O failures were exercised. Tests confirmed one open, no prefix digest, and retained findings for stable structured truncation. | PASS |
| T12.2 / A02 | Evidence-path tests verified original half-open byte ranges, fixed reasons, detector IDs and severity, retained findings, budgets, consumer errors and reconciled totals. Binary tests verified legacy stdout, stderr, status precedence and incomplete override. | PASS |
| T12.3 / A03 | Linux public API and fault tests checked disjointness, links, collisions, changed directories, `0600`/`0700` at creation, no-clobber publication, cleanup and buffer wiping. Late cleanup failures report committed state and preserve complete output. Unverified platforms fail preflight. | PASS |

## Independent review and closure

- On `f2c4de1`, DeepSeek low mechanical verification passed the workspace checks, 44 focused T12 tests, `cargo deny --locked check` and `cargo audit --file Cargo.lock --deny warnings`. Neon medium functional validation passed 27 binary checks and independent extractor API fixtures. DeepSeek max privacy review found gaps in early staging cleanup and post-read checks for failed or partial reads.
- Fresh DeepSeek max corrected the findings at `0282b15`, added five regression tests, strengthened destination identity checks and gated Linux-only output tests. The coordinator and fresh DeepSeek low mechanical recheck reproduced formatting, locked Clippy/build/tests and the Windows cross-target check. The workspace passed 697 tests across 44 suites. The coordinator also ran cross-target Clippy with warnings denied. The pre-existing unused `serde_json` manifest warning remains.
- Fresh DeepSeek max functional and privacy rechecks on `0282b15` verified the early cleanup paths, stable and drifting partial reads, committed-state errors and legacy behavior. Independent synthetic tests confirmed that unverified entries are preserved and cleanup errors are reported. Neither recheck found a blocking defect.
- Output is enabled on verified Linux backends. Windows was checked for compilation on `i686-pc-windows-msvc` and was not executed natively. Output remains disabled there. If identity cannot be captured after creation, the adapter reports the cleanup error and preserves the unverified entry. A restrictive umask can trigger this with an empty private directory. Stable roots are required and metadata checks cannot detect every concurrent mutation. See the [threat model](../THREAT_MODEL.md#8-toctou-and-concurrency-residuals).
- Further hardening for artifact reservations and extra cleanup reporting was recorded as optional by the privacy recheck. Local disk pressure caused one candidate test retry. It passed after generated build caches were cleared. Provider usage, comparable elapsed times and equivalent cost were unavailable. No savings are claimed.
- A01–A03 meet the Definition of Done for the T12 foundation. Hosted CI and artifact command integration remain separate from this evidence.
