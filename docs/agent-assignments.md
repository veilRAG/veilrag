# Implementation assignments

Use this reference with [AGENTS.md](../AGENTS.md) and the [release checklist](v0.1.0-checklist.md).

## Models and risk

| Role | Default assignment |
|---|---|
| Planning, implementation staffing, technical reconciliation and exceptional decisions | Codex GPT-6.3 Astra, medium |
| Dispatch and progress tracking | Active coordinator, following the approved plan |
| Architecture, security and specification refinement | OpenCode Go DeepSeek V4.1 Flash Fast for low and medium risk, Antigravity Gemini 4 Neon at medium for high and critical risk |
| Implementation, tests, synthetic fixtures and corrections | OpenCode Go DeepSeek V4.1 Flash Fast |
| Additional competing solutions | OpenCode Go Hy4 second, Kimi K3.1 Pro third |
| Candidate comparison | Independent DeepSeek V4.1 Flash Fast judge across compatible components |
| Independent mechanical verification | Fresh DeepSeek V4.1 Flash Fast agent |
| Independent black-box validation | Fresh DeepSeek V4.1 Flash Fast agent for low risk, fresh Gemini 4 Neon agent at medium for medium, high and critical risk |
| Independent improvement, privacy and regression review | Fresh DeepSeek V4.1 Flash Fast agent |

Use the release table for unchanged subtasks. Classify each new or materially changed subtask by risk. Use the highest affected risk once for the shared planning and review assignments. Low covers routine, localized changes with clear expected behavior. Medium covers ordinary feature work. High covers complex cross-component behavior or sensitive data handling. Critical covers potential sensitive data exposure, root escapes, resource limit bypasses or silent misreporting of coverage. Record the rationale separately from candidate counts.

Plan zero Gemini assignments for low risk, one for medium and two for high or critical risk. Reserve one additional Neon assignment at high effort for a specific unresolved critical risk and record why it is needed. These are baseline counts before quota substitutions. Do not switch DeepSeek roles to Gemini. Keep all independent roles separate even when they use the same model.

For OpenCode Go, DeepSeek means `opencode-go/deepseek-v4.1-flash-fast`. If Fast is unavailable or rate-limited, report the switch and use `opencode-go/deepseek-v4.1-flash` for that role. Use `opencode-go/hy4` and `opencode-go/kimi-k3.1-pro` for the second and third candidates. Check the exact model and reasoning options in T3 before dispatch. If the requested effort is unavailable, use the provider default and report the limitation. Record the actual model and effort.

Use provider defaults where effort is unspecified. On missing access or rate limits, report the affected role, use only a listed fallback or explicit user override, and leave unsupported steps open. Never silently substitute models or treat self-review as independent validation.

## Automatic quota fallback

| Original assignment with exhausted quota | Replacement |
|---|---|
| Codex GPT-6.3 Astra for planning, staffing or related reconciliation | Antigravity Gemini 4 Neon, medium |
| Antigravity Gemini 4 Neon for any role, including architecture, validation and exceptional critical review | Codex GPT-6.3 Astra, medium |

Switch automatically once per assignment. Report the affected role and record the actual provider and effort. Give a fresh agent the same brief, snapshot and relevant completed work. Preserve independent roles even if they now use the same model. If the replacement is unavailable or also out of quota, report the blocker and leave the affected step open. Never switch back in a loop or let the coordinator take over.

## Agent counts and reasoning effort

Count delegated assignments across the whole requested scope, excluding the existing coordinator thread. The tables give first-pass estimates. Count five shared roles (planner, architecture reviewer, verifier, validator and improvement reviewer), plus the actual implementers and independent judges. Record extra assignments for corrections, handoffs, reviews and escalations separately.

| Role | Assignments per scope | Reasoning effort |
|---|---|---|
| Coordinator and dispatch | 0 new agents | Preserve active thread settings |
| Planning and staffing decisions | 1 | Astra medium, or Neon medium on Astra quota exhaustion |
| Architecture, security and specification refinement | 1 | DeepSeek high for low/medium risk, Neon medium for high/critical risk |
| Implementers, including tests and fixtures | One DeepSeek per independent workstream, plus justified competitors | DeepSeek high for low/medium risk and routine fixtures, max for high/critical risk, complex tests, competing implementations and corrections. Hy4 and Kimi use their highest supported effort |
| Independent candidate judge | 0 without competition, otherwise 1 across compatible comparisons | DeepSeek max |
| Independent mechanical verifier | 1 | DeepSeek low |
| Independent black-box validator | 1 | DeepSeek high for low risk, Neon medium otherwise |
| Independent improvement, privacy and regression reviewer | 1 | DeepSeek max |

Scope risk determines the shared provider allocation. Each subtask's own risk limits its candidates. A critical sibling never increases another subtask's candidate count.

| Scope risk | Astra assignments | Neon assignments | OpenCode assignments with one implementer | Total delegated assignments |
|---|---|---|---|---|
| Low | 1 | 0 | 5 | 6 |
| Medium | 1 | 1 | 4 | 6 |
| High | 1 | 2 | 3 | 6 |
| Critical | 1 | 2 | 3 | 6 |

Add one OpenCode assignment for each additional component owner, competitor or judge. For example, three DeepSeek owners on distinct components need eight delegated assignments in total. Add Hy4 on one of those components and a judge, and the total becomes ten. The reserved exceptional Neon assignment adds one only when justified.

## Number of implementation candidates

Count independent solutions to the same subtask. Exclude planners, reviewers and verifiers. For a parent task, classify each component separately. Keep one integration owner per component. Direct requests above never enter this selection process.

| Subtask risk | Allowed candidates | Model order |
|---|---|---|
| Low | 1 | DeepSeek V4.1 Flash Fast |
| Medium | 1 | DeepSeek V4.1 Flash Fast |
| High | 1 or 2 | DeepSeek, then Hy4 |
| Critical | 1, 2 or 3 | DeepSeek, then Hy4, then Kimi K3.1 Pro |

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
| T02 | 3 | 1, 4 | — | 2, 5 | 2 | 8 |
| T03 | 1-2, 5 | 4, 6 | 3 | — | 2 | 8 |
| T04 | — | 1, 3, 5 | 2, 4 | — | 2 | 8 |
| T05 | — | 5 | 1, 4, 8 | 2, 3, 6, 7 | 3 | 9 |
| T06 | 4 | 1 | 2, 5 | 3 | 2 | 8 |
| T07 | 1 | 2-3, 6 | — | 4-5 | 1 | 6 |
| T08 | 1 | 3-4 | 2, 5, 7 | 6, 8 | 3 | 9 |
| T09 | 1 | 2-3 | 4 | — | 1 | 6 |
| T10 | 1 | 2, 4-5, 8 | 3, 6-7 | — | 1 | 6 |

The final two columns describe the most competitive single component in each row. Estimate the full task from actual ownership and comparisons, counting shared roles once.

Apply the tighter of the risk limit and the following release limits. A higher review risk alone does not justify duplicate implementations.

| Candidate ceiling | Eligible v0.1.0 subtasks |
|---|---|
| 3 | T05.3, T05.6, T08.8 |
| 2 | T02.5, T03.3, T04.2, T04.4, T05.2, T05.7, T06.3, T08.2, T08.5, T08.6 |
| 1 | All remaining listed subtasks |

## Planning authority before dispatch

For example, T06 alone is critical because T06.3 is critical. Use Neon for architecture and validation. Compare two T06.3 designs if the planner identifies a meaningful distinction and a shared check. An unresolved choice must go back to the planner.

Honor explicit user overrides first. Otherwise, the assigned planner makes both decisions below in the planning assignment. Return a concrete plan listing parallel owners, files, dependencies, candidate counts, models, approaches and comparison checks per component. State why each split or comparison is warranted. For high or critical risk, the assigned architecture reviewer independently checks the plan assumptions and recommends any necessary changes in its architecture report.

The coordinator (including Luna or Sol) only checks completeness, communicates the plan and dispatches it. Never let the coordinator select, add, remove or merge implementers or candidates. If the reports agree, use the assigned planner's plan directly. If a decision is missing, the architecture reviewer proposes a change, or new constraints affect staffing, send the relevant findings to the assigned planner for a binding revision before dispatching the affected work. Show the user the approved plan and proceed without waiting for approval unless a product decision is unresolved.

1. **Divide the work.** Group edits that depend on the same unfinished interface or require overlapping writes. Once interfaces are agreed, assign two DeepSeek owners when two groups have separate files and independently testable outcomes. Assign three when a third group qualifies, including integration tests if they can use the agreed public contract in separate files. Use one for a single coupled change. For more groups, schedule further batches as dependencies clear. Never count a test author as a competing solution.
2. **Compare solutions within each component.** Apply the lower of the risk and release ceilings. For new or materially changed work use the actual risk ceiling. Ask the planner and architecture reviewer to propose distinct viable designs and a shared test or measurement for every component eligible for competition. Count only approaches that differ in how they handle a concrete failure or measurable trade-off. Different model names or code styles do not qualify.

| Decision after reconciliation | Required action |
|---|---|
| Ceiling of one, or only one viable design | Use DeepSeek alone and skip judging. For eligible components record why alternatives add no value. |
| Ceiling of at least two and two testable designs | Launch DeepSeek and Hy4 independently. Specify the trade-off and identical checks for both. |
| Ceiling of three and a third design addressing a distinct critical failure or trade-off with a discriminating check | Launch DeepSeek, Hy4 and Kimi independently. Otherwise retain just the qualifying pair or single design. |

Give each competing agent the same acceptance contract, baseline and checks, plus its assigned design. Compare results per component. Reject candidates that violate required behavior, privacy or resource limits. Among passing solutions prefer the simplest unless measurements justify added complexity. If none pass, correct and retest before selection. Preserve all independent reviews.

For example, T07.4 is critical because the exit code can mask incomplete coverage. Its explicit precedence rule needs one implementation and independent validation. T05.6 allows up to three distinct containment designs. If requested together, both receive critical review while T07.4 keeps one candidate.

## Reuse implementation context

A shared crate or model alone is insufficient reason to group everything. Agree on interfaces first, give shared files to one owner and list files, tests and acceptance cases per assignment. Keep tightly coupled edits together. If a broad task needs a single implementer, explain the concrete dependency. Reuse each owner for related fixes when possible.

For example, T05 can split into bounded reads and buffer cleanup (T05.1–4), directory traversal and budgets (T05.5–8), and separate integration tests for nested limits, partial failures and ordering. The test author uses the agreed public contract and separate test files. This is implementation work and cannot replace independent validation. Consider a competing traversal design if the same checks can compare resource accounting across error paths.

Preserve the candidate count and model lineup for each component. For example, one DeepSeek agent can implement T04.2 and T04.4 in one isolated worktree while one Hy4 agent implements both independently in another from the same baseline. Keep changes and test evidence separable so the judge can choose a different winner for each component. For three-candidate components, Kimi supplies the third independent solution. Keep independent reviewers separate from authors and follow the fresh review requirements below.

When an agent reports context compaction, tell the user which assignment was affected. If implementation remains, preserve the current changes and give a fresh agent on the same model the unfinished scope and a short handoff. Prevent concurrent edits by the outgoing and incoming agents. Verify the starting snapshot and any uncommitted changes before resuming.
