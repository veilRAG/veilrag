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

At `fe252d0`, a fresh DeepSeek Flash low verifier reproduced 953 locked workspace tests, all 35 tests from the two common suites, formatting, strict Clippy and the locked build. The Windows MSVC cross-target check passed with conditional-code warnings. Both README link checks passed, and the documented command sequence returned 1, 0, 0 and 0.

A fresh Neon medium validator passed 11 independent Linux binary suites and eight edge probes. Independent digests matched both private inventory kinds. The validator confirmed input and original byte limits, precedence, no writes, fixed diagnostics, path rejection and exit 4 on stream failure. Offline checks ran in an isolated network namespace. The run did not trace individual network syscalls, exercise Windows at runtime or test concurrent source mutation outside the stable-root assumption.

A fresh DeepSeek Flash max privacy review found an order-dependent directory alias collision in the public extract API. After observing the same directory identity at two listed prefixes, a later entry under the first prefix could count as matched. The independent fake-filesystem reproduction expected three unsafe entries and observed two unsafe entries and one match. A DeepSeek Flash max correction added persistent conflict bookkeeping and a regression. The coordinator integrated it at `94a12af`.

On `94a12af`, the coordinator and a fresh DeepSeek Flash low verifier each reproduced 954 locked workspace tests, formatting, strict Clippy and the locked build. The verifier also repeated the Windows cross-target compile check. A fresh DeepSeek Flash max validator passed 14 groups of binary and public API probes, including independent digests, status precedence, both orders of native link cases, privacy and unchanged source and output trees. The privacy recheck first failed to start due to a sandbox network rule. A fresh DeepSeek Flash max retry passed six independent fake-filesystem scenarios covering the original order, permutations, later aliases, identity drift, unrelated siblings, operational precedence and bounded bookkeeping. It also reproduced 954 workspace tests. All reviewers found the corrected snapshot ready.

The final review recorded optional hardening for identities observed on already-rejected containment paths and optional documentation refinements. Windows received compile-only coverage. Concurrent source changes beyond the documented stable-root assumptions remain outside the guarantee.

| ID | Evidence available | Status |
| --- | --- | --- |
| T17.1 | Independent common suite, comparison probes, integrated workspace and black-box checks, and independent rechecks of the alias-order fix on `94a12af`. | PASS |
| T17.2 | Independent mechanical, black-box and privacy checks, README rehearsal, and targeted end-to-end rechecks on `94a12af`. | PASS |
