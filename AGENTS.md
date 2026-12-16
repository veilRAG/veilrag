# VeilRAG agent instructions

## Decide whether to start a task

Use the user's intent in the current request. Apply these rules to every model, including a directly addressed agent.

- **Direct work by default.** Answer questions, explain, inspect, review, brainstorm, plan, define new tasks or refine existing ones with the selected agent alone. This includes requested edits to task descriptions, acceptance criteria, planning documents and these instructions. Do not start the implementation workflow, delegate, close checklist items or open a PR unless explicitly requested. A request for one specialist opinion authorizes only that opinion.
- **Implementation.** Start the full workflow only when the user asks to execute, implement, fix or resume actual work. “Implement T04”, “Fix the T04.2 bug” and a standalone task ID such as “T04” in an execution context qualify. A task ID in a question, example, quoted command or planning discussion does not. “Astra, refine T04” stays with Astra even if it changes the checklist. For “refine T04 and then implement it”, start orchestration at the implementation step.
- If intent is unclear, stay in the current conversation and clarify before launching agents. Never infer permission to implement from a completed plan, a model selection or a previous implementation request. An assigned agent follows its brief without restarting the workflow.

For implementation, follow the [development workflow](docs/development-workflow.md). Read the [release checklist](docs/v0.1.0-checklist.md), [testing strategy](docs/testing-strategy.md) and [task template](docs/task-template.md) before editing. The workflow is self-contained and requires no prior chat history.

## Orchestrator

The user chooses the active thread model and can override any assignment. Prefer GPT-6 Luna at low effort as the T3 coordinator, with GPT-6.2 Sol at medium as backup. Keep the active thread in control and preserve its settings. Only the coordinator delegates. Check available providers, model IDs and effort settings before dispatch. The following cross-provider assignments are authorized for implementation only.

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

Classify each affected subtask by risk. Use the highest affected risk once for the shared planning and review assignments. Low covers routine, localized changes with clear expected behavior. Medium covers ordinary feature work. High covers complex cross-component behavior or sensitive data handling. Critical covers potential sensitive data exposure, root escapes, resource limit bypasses or silent misreporting of coverage. Record the rationale separately from candidate counts.

Plan zero Gemini assignments for low risk, one for medium and two for high or critical risk. Reserve one additional Neon assignment at high effort for a specific unresolved critical risk and record why it is needed. The planning quota fallback below is the only automatic exception to this Gemini budget. Do not switch DeepSeek roles to Gemini. Keep all independent roles separate even when they use the same model.

For OpenCode Go, DeepSeek means `opencode-go/deepseek-v4.1-flash-fast`. If Fast is unavailable or rate-limited, report the switch and use `opencode-go/deepseek-v4.1-flash` for that role. Use `opencode-go/hy4` and `opencode-go/kimi-k3.1-pro` for the second and third candidates. Check the exact model and reasoning options in T3 before dispatch. If the requested effort is unavailable, use the provider default and report the limitation. Record the actual model and effort.

Use provider defaults where effort is unspecified. On missing access or rate limits, report the affected role, use only a listed fallback or explicit user override, and leave unsupported steps open. Never silently substitute models or treat self-review as independent validation.

## Delegated permissions

Set `runtimeMode: "inherit"` on every T3 delegation, including reviews, retries and replacements. Preserve the coordinator's permission mode unless the user explicitly requests a more restrictive mode. Keep read-only assignments read-only through their briefs. Do not select `auto-accept-edits` as a substitute for inheritance.

Run routine in-scope terminal commands directly within the permissions granted, including file inspection, formatting, builds, linting and tests. Ask the user about unresolved technical decisions that change behavior, scope or security guarantees. Respect platform approval requirements. If a delegate is blocked, check the actual pending action and effective mode before reporting a blocker. A coordinator waiting for a running delegate does not imply a pending approval.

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

Apply the tighter of the risk limit and the following release limits. A higher review risk alone does not justify duplicate implementations.

| Candidate ceiling | Eligible v0.1.0 subtasks |
|---|---|
| 3 | T05.3, T05.6, T08.8 |
| 2 | T02.5, T03.3, T04.2, T04.4, T05.2, T05.7, T06.3, T08.2, T08.5, T08.6 |
| 1 | All remaining listed subtasks |

## Planning authority before dispatch

When Astra reports quota exhaustion during initial planning or a staffing revision, automatically assign the pending plan or decision to a fresh Antigravity Gemini 4 Neon agent at medium effort. Report the switch and record it as a substitution for the Astra planner in the provider counts. Pass along any completed planning work. Keep this planner separate from the architecture reviewer and validator. This fallback covers work division, candidate selection and related reconciliation only. If neither planner is available, report the blocker and leave the decision open. The coordinator never takes over.

Honor explicit user overrides first. Otherwise, the assigned planner makes both decisions below in the planning assignment. Return a concrete plan listing parallel owners, files, dependencies, candidate counts, models, approaches and comparison checks per component. State why each split or comparison is warranted. For high or critical risk, Neon independently checks the plan assumptions and recommends any necessary changes in its architecture report.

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

The final two columns describe the most competitive single component in each row. Estimate the full task from actual ownership and comparisons, counting shared roles once.

## Reuse implementation context

A shared crate or model alone is insufficient reason to group everything. Agree on interfaces first, give shared files to one owner and list files, tests and acceptance cases per assignment. Keep tightly coupled edits together. If a broad task needs a single implementer, explain the concrete dependency. Reuse each owner for related fixes when possible.

For example, T05 can split into bounded reads and buffer cleanup (T05.1–4), directory traversal and budgets (T05.5–8), and separate integration tests for nested limits, partial failures and ordering. The test author uses the agreed public contract and separate test files. This is implementation work and cannot replace independent validation. Consider a competing traversal design if the same checks can compare resource accounting across error paths.

Preserve the candidate count and model lineup for each component. For example, one DeepSeek agent can implement T04.2 and T04.4 in one isolated worktree while one Hy4 agent implements both independently in another from the same baseline. Keep changes and test evidence separable so the judge can choose a different winner for each component. For three-candidate components, Kimi supplies the third independent solution. Keep independent reviewers separate from authors and follow the fresh review requirements below.

When an agent reports context compaction, tell the user which assignment was affected. If implementation remains, preserve the current changes and give a fresh agent on the same model the unfinished scope and a short handoff. Prevent concurrent edits by the outgoing and incoming agents. Verify the starting snapshot and any uncommitted changes before resuming.

## Implementation sequence

1. Resolve the requested ID, scope and prerequisites against the working tree. Preserve existing edits. For a single subtask, keep the same process within that scope.
2. Launch read-only planning and architecture/security review in parallel. Include the candidate design questions above in both briefs. Have the architecture reviewer fill gaps only where needed in the brief, covering behavior, interfaces, constraints, failure modes, examples and observable checks. Separate existing requirements from proposals. Ask the user about unresolved product choices. Use the assigned planner's staffing decision. Refer unrelated technical conflicts or critical exceptions to Astra.
3. Give each agent the task ID, role, allowed files, acceptance cases and relevant documents. Include the current changes or a shared checkout so reviewers see the actual implementation.
4. Dispatch exactly the owners and candidates specified in the approved plan. Parallelize independent assignments only. For competing solutions, give each candidate the same contract and starting snapshot in isolated T3 worktrees. If the required baseline cannot be isolated, report that limitation. Run the same checks on each, then have the independent DeepSeek judge select the best supported base per component. Incorporate only demonstrated improvements and retest the integrated result.
5. Run workspace checks before dispatching fresh, independent verification, validation and improvement review in parallel on the same stable snapshot. The verifier reproduces commands. The validator derives adversarial cases from the original criteria independently of the authors, specification reviewer and candidate judge. Collect all findings before changing the snapshot. Record optional improvements for the user. Batch defect fixes with regression tests, rerun workspace checks and repeat affected independent reviews with fresh DeepSeek agents. Include affected interactions and expand coverage if the impact is uncertain. Escalate unresolved defects after two correction rounds to Astra.
6. Track assignments, snapshot, evidence, status and next action in the task record. Use `PASS`, `FAIL` or `BLOCKED` per criterion. The coordinator checks the evidence and Definition of Done before closure. Update only verified checklist entries. Explain the result, limitations and remaining work in the user's language.
7. When the feature is complete, open a pull request using the narrative below. Follow it with verification evidence and any remaining items. Omit personal data and secrets. If a pull request cannot be opened, state the limitation.

## Coordinator's closing message and pull request description

Start every implementation PR description with the same three-to-five-sentence account in English, written for reviewers. Explain the problem, what changed, any significant obstacle and how it was handled, and what the checks demonstrated. Keep the account current when later fixes change the outcome.

At the end of every implementation run, including partial or blocked runs, tell the user what happened in their language. Lead with a short paragraph of three to five sentences. Describe what changed for the user, the main obstacle and how it was resolved or why it remains open. Include a concrete verification result and any remaining limitation or PR status. Mention an alternative or correction only if it affected the outcome. Use the actual evidence and never invent an obstacle. Keep detailed checklists and agent logs in the task record.

## Every assigned agent

If you detect context compaction, notify the coordinator at the first opportunity with `CONTEXT_COMPACTED`. Include the task IDs, snapshot, changed files, completed checks, outstanding work and any uncertainty. If you are implementing, leave the checkout intact and stop editing at a safe point for handoff. Never infer compaction from session length alone.

Read the brief and relevant T00 criteria. Perform only your assigned role. Leave orchestration, delegation, checklist closure and pull request creation to the coordinator. Report results, evidence, uncertainties and suggested improvements. Use English for project files and synthetic data for tests. Keep personal data and secrets out of reports.

Return the task ID, role, snapshot, status, evidence and next action. Use `NEEDS_CLARIFICATION` for specification gaps, `CONFLICT` for technical escalation, `RATE_LIMITED` for quota limits and `READY_FOR_REVIEW` for integrated checks. These handoff states never count as a passing criterion.
