# Task record · T16 Produce and parse declared-lineage manifests

## Scope and plan

T16.1 defines the versioned schema and writer. T16.2 validates untrusted manifest bytes before verification can access the source. T16.3 publishes private inventories and aggregate redacted reports from scan evidence. T16.4 records the original and published-copy digests for sanitize. The four subtasks share one feature branch.

Planning began at clean `origin/main` `e54c388`. Astra medium planned and reconciled the wire contract after a separate Neon medium architecture review. T16.1 is high risk with two candidates. T16.2–4 are critical with three candidates per subtask. The plan uses [A03, A07, A08 and A09](testing-strategy.md#t0011-planned-v020-command-and-artifact-acceptance) and the [command and artifact contract](v0.2.0-contract.md).

## Candidate evidence

Candidates used separate worktrees from the same commit at each stage. DeepSeek V4.1 Flash max led implementation. Neon high competed on T16.1–2 and Hy4 high supplied the third critical candidate. Astra medium replaced Neon on T16.3–4 after quota exhaustion. The T16.4 Astra implementation resumed after its own quota reset. Neon medium judged T16.1–2. Fresh Astra medium sessions handled the T16.3 and initial T16.4 comparisons after Neon exhausted quota.

| Stage | Base | Candidate revisions | Decision |
| --- | --- | --- | --- |
| T16.1 | `e54c388` | `0829a72`, `9c4c4fc` | Selected `9c4c4fc`, 9.25/10. The other candidate accepted oversized and inconsistent redacted counts. |
| T16.2 | `9c4c4fc` | `7a8ab8a`, `2587c12`, `ace0de0` | Selected `2587c12`, 9.30/10. It applies limits during parsing and exposes a checked verification input type. The third candidate checked document limits after building its JSON tree. |
| T16.3 | `2587c12` | `8055e43`, `d7b40c6`, `5af0d4e` | Selected `d7b40c6`, 91.5/100. The other candidates published clipped inventories when the document or finding cap was exceeded. |
| T16.4 | `7a686bb` | `f6826d2`, `3b4602c`, `e7950a5` | All three passed seven frozen tests. Additional checks found clipped inventories in the first and third candidates and a false overflow in the second when the search budget was exhausted. Corrections are under comparison. |

T16.3 used a separate DeepSeek max test owner. The common suite at `b0e703b` corrected two expectations after checking the base contract. The artifact parent must exist, and the reported incomplete state is required even if a summary counts findings separately from the artifact. Integration at `9c6dd37` passed 822 workspace tests. Three cap and collision regressions in `5f46220` raised the total to 825. The separate T16.4 suite is at `92863a9`.

## Integration and review evidence

[PR #53](https://github.com/veilRAG/veilrag/pull/53) merged at `3035193`, satisfying T15.3 before T16.4 implementation. The merge into T16 preserved both CLI commands. A subsequent fix added the new sanitize variants to the privacy-safe invocation debug formatter. The common T16.4 base `7a686bb` passed 882 workspace tests, format, strict Clippy and the locked build, independently reproduced by a DeepSeek Flash low verifier.

A DeepSeek Flash max privacy review found that source entries omitted from an inventory could still exhaust the scan artifact finding cap. It also found that the report writer could accept counts that the parser rejected under the same tightened per-document limit. DeepSeek Flash max fixed both in `d5ccb02`. The integrated revision passed 887 workspace tests, format, strict Clippy and the locked build. A fresh DeepSeek Flash max reviewer passed 213 focused tests and confirmed both fixes.

Checks ran on Linux with isolated Cargo target directories, incremental compilation off and development and test debug information disabled. The pre-existing unused `serde_json` production dependency warning remains. Some runs required cleanup of disposable build targets or a separate temporary directory after disk exhaustion. Comparable provider cost and complete per-assignment elapsed times are unavailable.

## Closure status

| ID | Evidence available | Status |
| --- | --- | --- |
| T16.1 | Selected schema and writer, canonical output and limits, integrated and targeted review evidence. | BLOCKED pending final integrated review |
| T16.2 | Selected incremental parser, hostile input and default-limit cases, integrated and targeted review evidence. | BLOCKED pending final integrated review |
| T16.3 | Private and redacted binary cases, shared cap and collision regressions, targeted review after fixes. | BLOCKED pending final integrated review |
| T16.4 | Frozen acceptance suite and initial independent candidate comparison. | BLOCKED pending corrected comparison and final integrated review |
