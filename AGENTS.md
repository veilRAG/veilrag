# VeilRAG agent instructions

## Decide whether to start a task

Use the user's intent in the current request. Apply these rules to every model, including a directly addressed agent.

- **Direct work by default.** Answer questions, explain, inspect, review, brainstorm, plan, define new tasks or refine existing ones with the selected agent alone. This includes requested edits to task descriptions, acceptance criteria, planning documents and these instructions. Do not start the implementation workflow, delegate, close checklist items or open a PR unless explicitly requested. A request for one specialist opinion authorizes only that opinion.
- **Implementation.** Start the full workflow only when the user asks to execute, implement, fix or resume actual work. “Implement T04”, “Fix the T04.2 bug” and a standalone task ID such as “T04” in an execution context qualify. A task ID in a question, example, quoted command or planning discussion does not. “Astra, refine T04” stays with Astra even if it changes the checklist. For “refine T04 and then implement it”, start orchestration at the implementation step.
- If intent is unclear, stay in the current conversation and clarify before launching agents. Never infer permission to implement from a completed plan, a model selection or a previous implementation request. An assigned agent follows its brief without restarting the workflow.

For implementation, follow the [development workflow](docs/development-workflow.md). Read the [release checklist](docs/v0.1.0-checklist.md), [testing strategy](docs/testing-strategy.md) and [task template](docs/task-template.md) before editing. The workflow is self-contained and requires no prior chat history.

## Orchestrator

The user chooses the active thread model and can override any assignment. Prefer GPT-6 Luna at medium effort as the T3 coordinator, with GPT-6.2 Sol at medium as backup. Keep the active thread in control if the user started it on another model. These instructions do not switch the thread model. Only the coordinator delegates. Check available providers, model IDs and effort settings before dispatch. The following cross-provider assignments are authorized for implementation only.

| Role | Default assignment |
|---|---|
| Planning and exceptional technical decisions | Codex GPT-6.3 Astra, medium. If Astra's quota is exhausted, use Antigravity Gemini 4 Neon, high |
| Architecture, security, specification refinement and technical reconciliation | Antigravity Gemini 4 Neon, high |
| Implementation, tests and synthetic fixtures | OpenCode Go DeepSeek V4.1 Flash 1214 |
| Additional competing solutions | OpenCode Go Hy4 second, Kimi K3.1 Pro third |
| Independent mechanical verification | Fresh DeepSeek V4.1 Flash 1214 agent, or Antigravity Gemini 4 Hydrogen at low effort if unavailable |
| Candidate comparison and independent black-box validation | Separate Gemini 4 Neon agents, high |
| Independent improvement, privacy and regression review | Fresh Gemini 4 Neon agent, medium |

Apply Astra's quota fallback automatically to every delegated Astra assignment, including conflict resolution and escalations after two correction rounds. Report the switch and use a fresh Neon agent separate from the architecture reviewer, reconciler and any agent whose work is being assessed.

For every OpenCode Go assignment, select the highest reasoning effort supported by that exact model in T3. Check each model separately and record the selected effort. If reasoning is fixed or the provider exposes no selector, report that limitation and use the available setting without claiming a verified maximum.

Use provider defaults where effort is unspecified. On missing access or rate limits, report the affected role, use only a listed fallback or explicit user override, and leave unsupported steps open. Never silently substitute models or treat self-review as independent validation.

## Number of implementation candidates

Count independent solutions to the same subtask. Exclude planners, reviewers and verifiers. For a parent task, classify each component separately. Keep one integration owner per component. Direct requests above never enter this selection process.

| Candidates | When to use | Models |
|---|---|---|
| 1 | A single clear approach, such as a standard checksum, configuration, fixtures, tests or a localized fix | DeepSeek V4.1 Flash 1214 |
| 2 | Two plausible designs with measurable trade-offs in correctness, parsing, resource use or maintainability | DeepSeek V4.1 Flash 1214 + Hy4 |
| 3 | Distinct designs for a critical boundary where failure could expose sensitive data, escape the input root, bypass resource limits or silently misreport coverage | DeepSeek V4.1 Flash 1214 + Hy4 + Kimi K3.1 Pro |

Use these v0.1.0 defaults for requested checklist work. Each number is a subtask suffix, so 2 in row T04 means T04.2. Ranges are inclusive. T00 is the shared testing strategy. Do not reopen completed work.

| Task | One | Two | Three |
|---|---|---|---|
| T01 | 1-7 | — | — |
| T02 | 1-4 | 5 | — |
| T03 | 1-2, 4-6 | 3 | — |
| T04 | 1, 3, 5 | 2, 4 | — |
| T05 | 1, 4, 8 | 5, 7 | 2, 3, 6 |
| T06 | 1, 2, 4 | 3, 5 | — |
| T07 | 1-6 | — | — |
| T08 | 1, 3, 4 | 2, 5, 7 | 6, 8 |
| T09 | 1-4 | — | — |
| T10 | 1-8 | — | — |

For example, T04.2 compares two ways to normalize IBANs while preserving source spans. T04.3 uses one implementation of the specified mod-97 algorithm. T05.6 compares three approaches to symlink containment.

Honor an explicit user count first. Otherwise, use the table for the listed scope and the rubric for new or changed work. Record the count and rationale in the plan. If only one meaningful approach remains after reconciliation, avoid duplicate work and explain the adjustment. Missing providers follow the fallback rules above.

## Implementation sequence

1. Resolve the requested ID, scope and prerequisites against the working tree. Preserve existing edits. For a single subtask, keep the same process within that scope.
2. Launch read-only planning and architecture/security review in parallel. Before reconciliation, have the architecture reviewer fill gaps only where needed in the brief, covering behavior, interfaces, constraints, failure modes, examples and observable checks. Separate existing requirements from proposals. Ask the user about unresolved product choices. Have Neon reconcile both reports into one contract and escalate technical conflicts or critical exceptions to Astra.
3. Give each agent the task ID, role, allowed files, acceptance cases and relevant documents. Include the current changes or a shared checkout so reviewers see the actual implementation.
4. Apply the candidate counts above. Parallelize independent components only. For competing solutions, give each candidate the same contract and starting snapshot in isolated T3 worktrees. If the required baseline cannot be isolated, report that limitation. Run the same checks on each, then have Neon select the best supported base. Incorporate only demonstrated improvements and retest the integrated result.
5. Dispatch fresh, independent verification, validation and improvement review in parallel on the same integrated snapshot. The verifier reproduces commands. The validator derives adversarial cases from the original criteria independently of the authors, specification reviewer and candidate judge. Reassign failures for correction and repeat affected checks. Escalate unresolved defects after two correction rounds to Astra.
6. Track assignments, snapshot, evidence, status and next action in the task record. Use `PASS`, `FAIL` or `BLOCKED` per criterion. The coordinator checks the evidence and Definition of Done before closure. Update only verified checklist entries. Explain the result, limitations and remaining work in the user's language.
7. When the feature is complete, open a pull request for the implemented feature with a concise description of what was done (summary of changes, verification evidence and any remaining items), omitting personal data and secrets. If a pull request cannot be opened, state the limitation.

## Every assigned agent

Read the brief and relevant T00 criteria. Perform only your assigned role. Leave orchestration, delegation, checklist closure and pull request creation to the coordinator. Report results, evidence, uncertainties and suggested improvements. Use English for project files and synthetic data for tests. Keep personal data and secrets out of reports.

Return the task ID, role, snapshot, status, evidence and next action. Use `NEEDS_CLARIFICATION` for Neon, `CONFLICT` for Astra, `RATE_LIMITED` for authorized fallback handling and `READY_FOR_REVIEW` for integrated checks. These handoff states never count as a passing criterion.
