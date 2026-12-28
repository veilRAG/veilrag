# Task record · T17 Verify originals against declared lineage

## Scope and plan

T17.1 compares bounded original-byte digests for paths listed in a validated inventory. T17.2 exposes that comparison through `veilrag verify`. The branch started at clean `origin/main` `7449a19`, after [T16 PR #54](https://github.com/veilRAG/veilrag/pull/54) merged. T12.1 and T16.2 were available at the start. Both subtasks are critical because path resolution must stay inside the source root and verification must never report a match for bytes it did not verify.

Astra medium planned and reconciled the interface after an independent Neon medium architecture review. DeepSeek Flash max led implementation. The user restored Gemini Helium xhigh as the second candidate, and Hy4 high supplied the third. The same Neon medium judge independently compared both stages. Two DeepSeek Flash max test owners prepared independent common suites under [A01, A08 and A09](testing-strategy.md#t0011-planned-v020-command-and-artifact-acceptance). Candidate implementations and common suites occupied separate worktrees.

The CLI validates the entire bounded inventory before accessing the source. Extraction compares only the listed originals and requires a stable root. It opens each retained original once, checks path and handle evidence and hashes raw bytes with bounded, wiped scratch memory. The CLI reports fixed counts and resolves outcomes using the precedence in the [command contract](v0.2.0-contract.md#verify-status-pairs).

## Candidate evidence

| Stage | Base | Candidate | Common suite | Workspace | Decision |
| --- | --- | --- | --- | --- | --- |
| T17.1 | `7449a19` | `8fc91ab` | 15/15 | 926 | 82.50/100. Directory identity collisions could poison unrelated siblings. |
| T17.1 | `7449a19` | `d312e2d` | 15/15 | 921 | Selected, 95.30/100. Bounded same-handle evidence and sibling isolation. |
| T17.1 | `7449a19` | `ce6070a` | 15/15 | 932 | Rejected. Its prefix budget omitted listed leaf paths. |
| T17.2 | `f05fe9e` | `9384de4` | 20/20 | 955 | 87.10/100. It lacked post-read inventory path and handle checks. |
| T17.2 | `f05fe9e` | `72facc1` | 20/20 | 953 | Selected, 96.95/100. Bounded inventory reads with pre- and post-read checks and a dedicated status type. |
| T17.2 | `f05fe9e` | `2236cb1` | 20/20 | 960 | Rejected. Its opened inventory was not checked against the path metadata. |

Workspace counts include the applicable common suites. The judge ran formatting, strict Clippy, locked builds, focused tests and locked workspace tests in isolated snapshots. It also checked the prefix cap, listed and unlisted native file types, root spellings, the full scan/sanitize/verify chain and output failures. T17.1 used the suite from `251f1f3`. T17.2 used `6ab6323`, which moved five inventory fixture writes before the initial filesystem snapshot and kept the no-write assertion.

The T17.1 lead fast-forwarded the coordinator branch after committing its isolated proposal, before selection. The coordinator reverted that change at `d3e058c` and confirmed that the tree again matched `7449a19`. All original candidate snapshots remained separate and retained the same verified base. The selected T17.1 code and common suite were integrated at `f05fe9e` and reproduced 921 passing workspace tests. The selected T17.2 code and its common suite were integrated at `7979717`.

Builds used Linux with isolated Cargo target directories, two build jobs, incremental compilation off and development and test debug information disabled. Dependency manifests and the lockfile are unchanged. The existing unused `serde_json` manifest warning remains. Comparable provider cost and complete per-assignment elapsed times are unavailable.

## Review and closure

| ID | Evidence available | Status |
| --- | --- | --- |
| T17.1 | Independent common suite, comparison probes and integrated locked workspace checks. | BLOCKED pending final integrated review |
| T17.2 | Independent common suite and comparison probes for inventory eligibility, status, streams and no writes. | BLOCKED pending final integrated review |
