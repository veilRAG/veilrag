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
| Planning and exceptional technical decisions | Codex GPT-6.3 Astra, medium |
| Technical reconciliation | Active coordinator, in the same thread |
| Architecture, security and specification refinement | OpenCode Go DeepSeek V4.1 Flash 1214 for low and medium risk, Antigravity Gemini 4 Neon at medium for high and critical risk |
| Implementation, tests, synthetic fixtures and corrections | OpenCode Go DeepSeek V4.1 Flash 1214 |
| Additional competing solutions | OpenCode Go Hy4 second, Kimi K3.1 Pro third |
| Candidate comparison | Independent DeepSeek V4.1 Flash 1214 judge across compatible components |
| Independent mechanical verification | Fresh DeepSeek V4.1 Flash 1214 agent |
| Independent black-box validation | Fresh DeepSeek V4.1 Flash 1214 agent for low risk, fresh Gemini 4 Neon agent at medium for medium, high and critical risk |
| Independent improvement, privacy and regression review | Fresh DeepSeek V4.1 Flash 1214 agent |

Classify risk once per requested scope using the highest affected risk. Low covers routine, localized changes with clear expected behavior. Medium covers ordinary feature work. High covers complex cross-component behavior or sensitive data handling. Critical covers the failure modes in the three-candidate rubric below. Record the rationale separately from candidate counts.

Plan zero Gemini assignments for low risk, one for medium and two for high or critical risk. Reserve one additional Neon assignment at high effort for a specific unresolved critical risk and record why it is needed. Never switch to Gemini automatically when Astra or DeepSeek is unavailable. Keep all independent roles separate even when they use the same model.

For OpenCode Go, use low effort for mechanical verification and medium for routine implementation, tests, fixtures and reviews. Use the highest available effort for complex designs, high or critical risk analysis and competing implementations. Check each model's supported settings in T3 and record the actual effort. If the requested level is unavailable, use the provider default and report the limitation.

Use provider defaults where effort is unspecified. On missing access or rate limits, report the affected role, use only a listed fallback or explicit user override, and leave unsupported steps open. Never silently substitute models or treat self-review as independent validation.

## Agent counts and reasoning effort

Count delegated assignments across the whole requested scope, excluding the existing coordinator thread. The following counts describe the first pass with compatible work grouped by model. They are neither simultaneous agent counts nor a separate team for every subtask. Corrections normally reuse the implementer. Fresh reviews, context handoffs, necessary splits and exceptional escalations add assignments and must be recorded.

| Role | Assignments per scope | Reasoning effort |
|---|---|---|
| Coordinator and reconciliation | 0 new agents | Preserve active thread settings |
| Astra planner | 1 | Medium |
| Architecture, security and specification refinement | 1 | DeepSeek medium for low/medium risk, Neon medium for high/critical risk |
| Implementers, including tests and fixtures | 1-3 grouped by model | DeepSeek medium for routine work, maximum for complex or competing implementations |
| Independent candidate judge | 0 with one candidate, otherwise 1 across compatible comparisons | DeepSeek medium, maximum for high/critical risk analysis |
| Independent mechanical verifier | 1 | DeepSeek low |
| Independent black-box validator | 1 | DeepSeek medium for low risk, Neon medium otherwise |
| Independent improvement, privacy and regression reviewer | 1 | DeepSeek medium, maximum for high/critical risk analysis |

Risk changes the provider allocation, independently of the number of implementation candidates.

| Scope risk | Astra assignments | Neon assignments | OpenCode assignments with one implementer | Total delegated assignments |
|---|---|---|---|---|
| Low | 1 | 0 | 5 | 6 |
| Medium | 1 | 1 | 4 | 6 |
| High | 1 | 2 | 3 | 6 |
| Critical | 1 | 2 | 3 | 6 |

For two implementation candidates, add one Hy4 implementer and one DeepSeek judge to the relevant row. For three, also add one Kimi implementer. The reserved exceptional Neon assignment adds one only when justified. The maximum OpenCode effort rule above also applies to complex design or high/critical analysis within an architecture assignment.

## Number of implementation candidates

Count independent solutions to the same subtask. Exclude planners, reviewers and verifiers. For a parent task, classify each component separately. Keep one integration owner per component. Direct requests above never enter this selection process.

| Candidates | When to use | Models |
|---|---|---|
| 1 | A single clear approach, such as a standard checksum, configuration, fixtures, tests or a localized fix | DeepSeek V4.1 Flash 1214 |
| 2 | Two plausible designs with measurable trade-offs in correctness, parsing, resource use or maintainability | DeepSeek V4.1 Flash 1214 + Hy4 |
| 3 | Distinct designs for a critical boundary where failure could expose sensitive data, escape the input root, bypass resource limits or silently misreport coverage | DeepSeek V4.1 Flash 1214 + Hy4 + Kimi K3.1 Pro |

| Candidate count | Implementer assignments | Judge assignments | Other delegated roles | Total delegated assignments | Including existing coordinator |
|---|---|---|---|---|---|
| 1 | 1 | 0 | 5 | 6 | 7 |
| 2 | 2 | 1 | 5 | 8 | 9 |
| 3 | 3 | 1 | 5 | 9 | 10 |

Use these v0.1.0 defaults for requested checklist work. Each number is a subtask suffix, so 2 in row T04 means T04.2. Ranges are inclusive. T00 is the shared testing strategy. Do not reopen completed work.

| Task | One candidate | Two candidates | Three candidates | Grouped implementers | Delegated assignments |
|---|---|---|---|---|---|
| T01 | 1-7 | — | — | 1 | 6 |
| T02 | 1-4 | 5 | — | 2 | 8 |
| T03 | 1-2, 4-6 | 3 | — | 2 | 8 |
| T04 | 1, 3, 5 | 2, 4 | — | 2 | 8 |
| T05 | 1, 4, 5, 8 | 2, 7 | 3, 6 | 3 | 9 |
| T06 | 1, 2, 4, 5 | 3 | — | 2 | 8 |
| T07 | 1-6 | — | — | 1 | 6 |
| T08 | 1, 3, 4, 7 | 2, 5, 6 | 8 | 3 | 9 |
| T09 | 1-4 | — | — | 1 | 6 |
| T10 | 1-8 | — | — | 1 | 6 |

The final two columns assume all listed components are requested together and retain their candidate ceilings, with compatible work grouped into one implementer per model and one judge where needed. Recalculate for the actual pending scope. These are first-pass planning estimates. A single subtask with one candidate needs six delegated assignments regardless of competing work elsewhere in its parent task.

For example, T04.2 compares two ways to normalize IBANs while preserving source spans. T04.3 uses one implementation of the specified mod-97 algorithm. T05.6 compares three approaches to symlink containment.

Honor an explicit user count first. Otherwise, treat the table as a ceiling and use the rubric for new or changed work. Before launching competitors, name the distinct approaches and the test or measurement that can distinguish them. Use one candidate if there is no meaningful comparison. Add Kimi only for a third distinct approach to a critical risk. Record the count and rationale in the plan. Skip candidate judging for single solutions and retain all independent checks. Missing providers follow the fallback rules above.

## Reuse implementation context

Plan assignments by model and compatible scope. By default, give one implementer several features of the same task, including their tests and fixtures, in a single brief. List the allowed files and acceptance cases per subtask. Reuse that implementer for related fixes when the session and checkout still support it. Split work when isolation, dependencies, conflicting ownership or context limits require it.

Preserve the candidate count and model lineup for each component. For example, one DeepSeek agent can implement T04.2 and T04.4 in one isolated worktree while one Hy4 agent implements both independently in another from the same baseline. Keep changes and test evidence separable so the judge can choose a different winner for each component. For three-candidate components, Kimi supplies the third independent solution. Keep independent reviewers separate from authors and follow the fresh review requirements below.

When an agent reports context compaction, tell the user which assignment was affected. If implementation remains, preserve the current changes and give a fresh agent on the same model the unfinished scope and a short handoff. Prevent concurrent edits by the outgoing and incoming agents. Verify the starting snapshot and any uncommitted changes before resuming.

## Implementation sequence

1. Resolve the requested ID, scope and prerequisites against the working tree. Preserve existing edits. For a single subtask, keep the same process within that scope.
2. Launch read-only planning and architecture/security review in parallel. Before reconciliation, have the architecture reviewer fill gaps only where needed in the brief, covering behavior, interfaces, constraints, failure modes, examples and observable checks. Separate existing requirements from proposals. Ask the user about unresolved product choices. Reconcile both reports in the coordinator thread and escalate technical conflicts or critical exceptions to Astra.
3. Give each agent the task ID, role, allowed files, acceptance cases and relevant documents. Include the current changes or a shared checkout so reviewers see the actual implementation.
4. Apply the candidate counts and group compatible work as described above. Parallelize independent assignments only. For competing solutions, give each candidate the same contract and starting snapshot in isolated T3 worktrees. If the required baseline cannot be isolated, report that limitation. Run the same checks on each, then have the independent DeepSeek judge select the best supported base per component. Incorporate only demonstrated improvements and retest the integrated result.
5. Run workspace checks before dispatching fresh, independent verification, validation and improvement review in parallel on the same stable snapshot. The verifier reproduces commands. The validator derives adversarial cases from the original criteria independently of the authors, specification reviewer and candidate judge. Collect all findings before changing the snapshot. Record optional improvements for the user. Batch defect fixes with regression tests, rerun workspace checks and repeat affected independent reviews with fresh DeepSeek agents. Include affected interactions and expand coverage if the impact is uncertain. Escalate unresolved defects after two correction rounds to Astra.
6. Track assignments, snapshot, evidence, status and next action in the task record. Use `PASS`, `FAIL` or `BLOCKED` per criterion. The coordinator checks the evidence and Definition of Done before closure. Update only verified checklist entries. Explain the result, limitations and remaining work in the user's language.
7. When the feature is complete, open a pull request for the implemented feature with a concise description of what was done (summary of changes, verification evidence and any remaining items), omitting personal data and secrets. If a pull request cannot be opened, state the limitation.

## Every assigned agent

If you detect context compaction, notify the coordinator at the first opportunity with `CONTEXT_COMPACTED`. Include the task IDs, snapshot, changed files, completed checks, outstanding work and any uncertainty. If you are implementing, leave the checkout intact and stop editing at a safe point for handoff. Never infer compaction from session length alone.

Read the brief and relevant T00 criteria. Perform only your assigned role. Leave orchestration, delegation, checklist closure and pull request creation to the coordinator. Report results, evidence, uncertainties and suggested improvements. Use English for project files and synthetic data for tests. Keep personal data and secrets out of reports.

Return the task ID, role, snapshot, status, evidence and next action. Use `NEEDS_CLARIFICATION` for specification gaps, `CONFLICT` for technical escalation, `RATE_LIMITED` for quota limits and `READY_FOR_REVIEW` for integrated checks. These handoff states never count as a passing criterion.
