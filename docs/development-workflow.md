# Development workflow

Use this procedure for each implementation task in the active release checklist ([v0.1.0](v0.1.0-checklist.md) or [v0.2.0](v0.2.0-checklist.md)). The coordinator owns integration and the final decision for each acceptance criterion. Use the [task template](task-template.md) for the plan, handoffs and closing record.

## 1. Plan and assess risks

Inspect the current diff, including untracked files. Identify the exact task IDs, existing work and missing prerequisites. Consult the [roadmap](roadmap.md), [architecture](architecture.md), [security controls](supply-chain-security.md) and [T00 strategy](testing-strategy.md). Distinguish planned capabilities from executable ones.

Start two read-only assignments in parallel.

| Role | Deliverable |
| --- | --- |
| Planner | Dependencies, ordered subtasks, file ownership, examples and a check for each acceptance criterion |
| Architecture and security reviewer | Crate boundaries, sensitive data flows, resource limits, relevant failure modes and dependency implications |

Resolve conflicting proposals against the task contract before coding. Identify the tests that can run now and those that need the implementation. Pass the agreed plan to each implementer.

## 2. Implement and integrate

Assign independent work to implementers in parallel. Give shared files and interfaces a single owner. Sequence dependent changes and use one implementer when the work cannot be split safely. Preserve unrelated work and keep fixes within the requested scope.

For behavior changes, reproduce a failing case first when feasible. Implement, run focused tests and refactor. Select positive, negative and boundary cases using T00. Use white-box tests for internal branches and black-box tests for public contracts. Assert resulting state and observable behavior. Add integration and real binary tests when the affected interface exists.

The coordinator integrates the work and identifies the exact revision and any uncommitted changes under review. With separate checkouts, make sure reviewers receive those changes. An unchanged base commit cannot establish that a local edit works.

## 3. Verify, validate and review

Assign the integrated result to independent reviewers who did not implement it. Run these checks in parallel against the same snapshot. Reviewers report findings without changing the implementation.

| Role | Required evidence |
| --- | --- |
| Verifier | Reproduce focused tests and the applicable T00 workspace checks. Record commands, results, environment and skipped checks. |
| Validator | Derive examples directly from each checklist criterion. Compare expected and actual outcomes, including invalid input and boundaries. Use the built binary for CLI contracts. |
| Improvement reviewer | Inspect the diff for regressions, privacy risks, missing tests and simpler designs. Separate defects from optional improvements and explain their impact. |

For documentation changes, check links, IDs, examples and consistency with the project contracts. A local command run can demonstrate local behavior. A claim about a hosted CI run requires evidence from that run.

## 4. Correct and close

1. Resolve findings against the acceptance criteria. Record the reason for declining a suggestion. Leave unrelated improvements as follow-ups.
2. Reproduce defects, add regression coverage and fix them. Repeat affected checks and independent review on the updated result. Rerun workspace checks after code changes.
3. Mark each criterion **PASS**, **FAIL** or **BLOCKED**. PASS requires evidence for the entire criterion. Record the observed mismatch for FAIL and the missing prerequisite for BLOCKED.
4. Apply the [Definition of Done](testing-strategy.md#t0010-definition-of-done). Record evidence in the change description or a task report. Only check passing items. Leave the parent open while any criterion is unresolved.
5. Summarize what changed, how it was verified, which improvements were applied and what remains. Keep implementation, local verification and hosted verification distinct.
6. Open a pull request for the implemented feature once verification is complete. Include a brief description of what was done (summary of changes, verification evidence and any limitations or follow-ups), omitting raw sensitive inputs and private paths. If the environment cannot open a pull request, report the limitation clearly.

## Example from T01

The planner separates workspace configuration from CI. The security reviewer checks lint rules and dependency choices. One implementer owns Cargo and the crates, another owns the workflow. The verifier runs the locked build and tests. The validator invokes the binary with valid and invalid arguments. The improvement reviewer checks whether the tests would catch an incorrect version or exit code.

For T01.2, compare `git check-ignore target/` with `git ls-files --error-unmatch Cargo.lock`. An ignored build directory and a locally present lockfile alone do not satisfy the tracking criterion. For T01.7, inspect the pull request trigger and record a matching hosted run before closing the item.
