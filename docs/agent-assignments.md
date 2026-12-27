# Implementation assignments

Use this reference with [AGENTS.md](../AGENTS.md), the [v0.1.0 release checklist](v0.1.0-checklist.md) and the [proposed v0.2.0 release checklist](v0.2.0-checklist.md).

## Models and risk

| Role | Default assignment |
|---|---|
| Planning, implementation staffing, technical reconciliation and exceptional decisions | Codex GPT-6.3 Astra, medium |
| Dispatch and progress tracking | Active coordinator, following the approved plan |
| Architecture, security and specification refinement | OpenCode Go DeepSeek V4.1 Flash for low and medium risk, Antigravity Gemini 4 Neon at medium for high and critical risk |
| Implementation, tests, synthetic fixtures and corrections | OpenCode Go DeepSeek V4.1 Flash |
| Additional competing solutions | Antigravity Gemini Helium at xhigh second (temporary exception through 2026-12-28: Antigravity Gemini 4 Neon at high), OpenCode Go Hy4 third |
| Candidate comparison | Independent Gemini 4 Neon medium judge across compatible components |
| Independent mechanical verification | Fresh DeepSeek V4.1 Flash agent |
| Independent black-box validation | Fresh DeepSeek V4.1 Flash agent for low risk, fresh Gemini 4 Neon agent at medium for medium, high and critical risk |
| Independent improvement, privacy and regression review | Fresh DeepSeek V4.1 Flash agent |

Use the release table for unchanged subtasks. Classify each new or materially changed subtask by risk. Use the highest affected risk once for the shared planning and review assignments. Low covers routine, localized changes with clear expected behavior. Medium covers ordinary feature work. High covers complex cross-component behavior or sensitive data handling. Critical covers potential sensitive data exposure, root escapes, resource limit bypasses or silent misreporting of coverage. Record the rationale separately from candidate counts.

Plan zero Gemini assignments for low risk, one for medium and two Neon assignments for high or critical risk before adding the independent judge and the Gemini competing implementer (Gemini Helium at xhigh by default; temporary exception through 2026-12-28: Gemini 4 Neon at high). Reserve one additional Neon assignment at high effort for a specific unresolved critical risk and record why it is needed. These are baseline counts before quota substitutions. Do not switch DeepSeek roles to Gemini. Keep all independent roles separate even when they use the same model.

For OpenCode Go, use only `opencode-go/deepseek-v4.1-flash` for DeepSeek roles and `opencode-go/hy4` for the third candidate. For Antigravity, use `gemini-helium` with `thought_level: "xhigh"` for the second candidate — **exceptional temporary override (2026-12-25 through 2026-12-28): use `gemini-4-neon` with `thought_level: "high"` instead of `gemini-helium` for the second candidate, reverting to `gemini-helium` at `xhigh` after 2026-12-28**. Check the exact model and reasoning options in T3 before dispatch. If the requested effort is unavailable, use the provider default and report the limitation. Record the actual model and effort.

Use provider defaults where effort is unspecified. On missing access or rate limits, report the affected role, use only a listed fallback or explicit user override, and leave unsupported steps open. Never silently substitute models or treat self-review as independent validation.

## Automatic quota fallback

| Original assignment with exhausted quota | Replacement |
|---|---|
| Codex GPT-6.3 Astra for planning, staffing or related reconciliation | Antigravity Gemini 4 Neon, medium |
| Antigravity Gemini 4 Neon for any role, including judging, architecture, validation and exceptional critical review | Codex GPT-6.3 Astra, medium |

Switch automatically once per assignment. Report the affected role and record the actual provider and effort. Give a fresh agent the same brief, snapshot and relevant completed work. Preserve independent roles even if they now use the same model. If the replacement is unavailable or also out of quota, report the blocker and leave the affected step open. Never switch back in a loop or let the coordinator take over.

## Agent counts and reasoning effort

Count delegated assignments across the whole requested scope, excluding the existing coordinator thread. The tables give first-pass estimates. Count five shared roles (planner, architecture reviewer, verifier, validator and improvement reviewer), plus the actual implementers and independent judges. Record extra assignments for corrections, handoffs, reviews and escalations separately.

| Role | Assignments per scope | Reasoning effort |
|---|---|---|
| Coordinator and dispatch | 0 new agents | Preserve active thread settings |
| Planning and staffing decisions | 1 | Astra medium, or Neon medium on Astra quota exhaustion |
| Architecture, security and specification refinement | 1 | DeepSeek high for low risk, max for medium risk, Neon medium for high/critical risk |
| Implementers, including tests and fixtures | One DeepSeek per independent workstream, plus required competitors | DeepSeek high for low risk, max for medium, high and critical risk, complex tests and corrections. Gemini Helium uses xhigh (temporary exception through 2026-12-28: Gemini 4 Neon uses high). Hy4 uses its highest supported effort |
| Independent candidate judge | 0 without competition, otherwise 1 across compatible comparisons | Neon medium, Astra medium on Neon quota exhaustion |
| Independent mechanical verifier | 1 | DeepSeek low |
| Independent black-box validator | 1 | DeepSeek high for low risk, Neon medium otherwise |
| Independent improvement, privacy and regression reviewer | 1 | DeepSeek max |

Scope risk determines the shared provider allocation. Each subtask's own risk limits its candidates. A critical sibling never increases another subtask's candidate count.

| Single implementation component | Astra | Gemini (Neon incl. judge + Helium) | OpenCode including competitors | Total delegated |
|---|---|---|---|---|
| Low | 1 | 0 | 5 | 6 |
| Medium | 1 | 1 | 4 | 6 |
| High | 1 | 4 | 3 | 8 |
| Critical | 1 | 4 | 4 | 9 |

Count additional owners and competitors on their assigned providers. Share a judge across compatible comparisons. Keep the judge separate from planning, architecture and validation. Count exceptional reviews and quota substitutions separately.

## Number of implementation candidates

Count independent solutions to the same subtask. Exclude planners, reviewers and verifiers. For a parent task, classify each component separately. Keep one integration owner per component. Direct requests above never enter this selection process.

| Subtask risk | Required candidates | Model order |
|---|---|---|
| Low | 1 | DeepSeek V4.1 Flash |
| Medium | 1 | DeepSeek V4.1 Flash |
| High | 2 | DeepSeek, then Gemini Helium (xhigh) — temporary exception through 2026-12-28: Gemini 4 Neon (high) |
| Critical | 3 | DeepSeek, then Gemini Helium (xhigh) — temporary exception through 2026-12-28: Gemini 4 Neon (high) — then Hy4 |

| Candidates for a single component | Implementer assignments | Judge assignments | Other delegated roles | Total delegated assignments | Including existing coordinator |
|---|---|---|---|---|---|
| 1 | 1 | 0 | 5 | 6 | 7 |
| 2 | 2 | 1 | 5 | 8 | 9 |
| 3 | 3 | 1 | 5 | 9 | 10 |

## v0.1.0 subtask risk and candidate limits

Each entry is a subtask suffix. Ranges are inclusive. T00 is the shared testing strategy. Do not reopen completed work.

| Task | Low | Medium | High | Critical | Most candidates per component | Delegated roles for that component alone |
|---|---|---|---|---|---|---|
| T01 | 1-2, 4-6 | 3, 7 | — | — | 1 | 6 |
| T02 | 3 | 1, 4 | — | 2, 5 | 3 | 9 |
| T03 | 1-2, 5 | 4, 6 | 3 | — | 2 | 8 |
| T04 | — | 1, 3, 5 | 2, 4 | — | 2 | 8 |
| T05 | — | 5 | 1, 4, 8 | 2, 3, 6, 7 | 3 | 9 |
| T06 | 4 | 1 | 2, 5 | 3 | 3 | 9 |
| T07 | 1 | 2-3, 6 | — | 4-5 | 3 | 9 |
| T08 | 1 | 3-4 | 2, 5, 7 | 6, 8 | 3 | 9 |
| T09 | 1 | 2-3 | 4 | — | 2 | 8 |
| T10 | 1 | 2, 4-5, 8 | 3, 6-7 | — | 2 | 8 |

The last columns describe the highest-risk single implementation component under the current policy. They are estimates, not historical execution counts. For a full task, count shared roles once. Reuse compatible agents across subtasks while retaining all required candidates per component.

## v0.2.0 subtask risk and candidate limits

Each entry is a subtask suffix from the [proposed v0.2.0 checklist](v0.2.0-checklist.md). Ranges are inclusive. `T11.1` is planning only (`0` implementation candidates); `T18.3` command-only checks add zero implementations.

| Task | Low | Medium | High | Critical | Most candidates per component | Delegated roles for that component alone |
|---|---|---|---|---|---|---|
| T11 | — | 2 | — | — | 1 | 6 |
| T12 | — | — | — | 1-3 | 3 | 9 |
| T13 | — | — | 1-3 | — | 2 | 8 |
| T14 | — | — | 1 | 2 | 3 | 9 |
| T15 | — | — | — | 1-3 | 3 | 9 |
| T16 | — | — | 1 | 2-4 | 3 | 9 |
| T17 | — | — | — | 1-2 | 3 | 9 |
| T18 | — | 1, 3 | 2 | — | 2 | 8 |

## Planning authority before dispatch

Honor explicit user overrides first. Otherwise, the assigned planner makes both decisions below in the planning assignment. Return a concrete plan listing parallel owners, files, dependencies, candidate counts, models, approaches and comparison checks per component. State why each split or comparison is warranted. For high or critical risk, the assigned architecture reviewer independently checks the plan assumptions and recommends any necessary changes in its architecture report.

The coordinator (including Luna or Sol) only checks completeness, communicates the plan and dispatches it. Never let the coordinator select, add, remove or merge implementers or candidates. If the reports agree, use the assigned planner's plan directly. If a decision is missing, the architecture reviewer proposes a change, or new constraints affect staffing, send the relevant findings to the assigned planner for a binding revision before dispatching the affected work. Show the user the approved plan and proceed without waiting for approval unless a product decision is unresolved.

1. **Divide the work.** Group edits that depend on the same unfinished interface or require overlapping writes. Once interfaces are agreed, assign two DeepSeek owners when two groups have separate files and independently testable outcomes. Assign three when a third group qualifies, including integration tests if they can use the agreed public contract in separate files. Use one for a single coupled change. For more groups, schedule further batches as dependencies clear. Never count a test author as a competing solution.
2. **Enforce competition by subtask risk.** Require the full lineup even if the contract is fixed or the planner expects similar solutions. For example, T07.4 and T07.5 each require DeepSeek, Gemini Helium (xhigh) and Hy4. The same three owners may cover both in separate worktrees, one per model. The only automatic exceptions are command-only checks, verbatim license updates and literal-only constant changes with no design choice. Record the exception and retain independent reviews. If a required model or isolated baseline is unavailable, report the comparison as blocked. Never silently reduce the count.

## Candidate selection

Give each candidate the same contract, snapshot and independent acceptance tests. Allow independent approaches. Keep candidates isolated until they finish. Run identical checks against each and present anonymized patches and evidence to the judge where practical. Reject any violation of required behavior, privacy, security or resource limits before scoring. If none qualify, fix and retest. Never select a failing candidate.

| Criterion | Weight |
|---|---|
| Correctness and edge cases | 30% |
| Security and privacy | 25% |
| Simplicity and maintainability | 20% |
| Performance and resource use | 10% |
| Test quality | 10% |
| Architectural fit | 5% |

Score each criterion from 0 to 10 with supporting evidence. Mark unmeasured criteria and exclude them equally for all candidates, normalizing the remaining weights. Prefer the simpler solution on a tie. Select one base per component. Integrate only verified improvements from other submissions and retest before independent review.

Use T07 and T08 to evaluate this policy. Record winners, unique defects found, complexity avoided, correction rounds, elapsed time and observed OpenCode and Antigravity quota changes. Mark unavailable measurements explicitly. After T08 report whether the extra candidates justified their cost and recommend any changes to the user.

## Reuse implementation context

A shared crate or model alone is insufficient reason to group everything. Agree on interfaces first, give shared files to one owner and list files, tests and acceptance cases per assignment. Keep tightly coupled edits together. If a broad task needs a single implementer, explain the concrete dependency. Reuse each owner for related fixes when possible.

For example, T05 can split into bounded reads and buffer cleanup (T05.1–4), directory traversal and budgets (T05.5–8), and separate integration tests for nested limits, partial failures and ordering. The test author uses the agreed public contract and separate test files. This is implementation work and cannot replace independent validation. Consider a competing traversal design if the same checks can compare resource accounting across error paths.

Preserve the candidate count and model lineup for each component. For example, one DeepSeek agent can implement T04.2 and T04.4 in one isolated worktree while one Gemini Helium (xhigh) agent implements both independently in another from the same baseline. Keep changes and test evidence separable so the judge can choose a different winner for each component. For three-candidate components, Hy4 supplies the third independent solution. Keep independent reviewers separate from authors and follow the fresh review requirements below.

When an agent reports context compaction, tell the user which assignment was affected. If implementation remains, preserve the current changes and give a fresh agent on the same model the unfinished scope and a short handoff. Prevent concurrent edits by the outgoing and incoming agents. Verify the starting snapshot and any uncommitted changes before resuming.
