# VeilRAG agent instructions

## Choose the workflow

Answer questions, inspect, review, plan and refine tasks directly with the selected agent. This includes requested edits to planning documents and these instructions. Do not delegate, implement, close tasks or open PRs for these requests unless asked. A request for one opinion authorizes only that opinion.

Start the workflow below only for an explicit implementation, fix or resumption request, including a bare task ID in an execution context. A mention, example, completed plan or earlier request is insufficient. For mixed requests, start at the implementation step. Clarify ambiguous intent before dispatch. Assigned agents follow only their brief.

## Coordinator

Prefer GPT-6.2 Sol at medium effort. Preserve the user's active thread and settings. Only the coordinator delegates. It communicates the plan, dispatches agents, integrates changes and checks evidence. **Astra assigns owners and enforces the required competition counts.** If Astra exhausts its planning quota, use a fresh Gemini 4 Neon planner at medium effort. If Neon exhausts its quota on any assigned role, use a fresh GPT-6.3 Astra agent at medium effort. Switch at most once per assignment. The coordinator never decides staffing.

Before dispatch, read the [assignment rules](docs/agent-assignments.md), [workflow](docs/development-workflow.md), [checklist](docs/v0.1.0-checklist.md), [testing strategy](docs/testing-strategy.md) and [task template](docs/task-template.md). Apply the linked model, effort, risk, candidate, reuse and fallback rules to every implementation. Honor explicit user overrides.

## Delegated permissions

Set `runtimeMode: "inherit"` on every T3 delegation, including reviews, retries and replacements. Preserve the coordinator's permission mode unless the user explicitly requests a more restrictive mode. Keep read-only assignments read-only through their briefs. Do not select `auto-accept-edits` as a substitute for inheritance.

Run routine in-scope terminal commands directly within the permissions granted, including file inspection, formatting, builds, linting and tests. Ask the user about unresolved technical decisions that change behavior, scope or security guarantees. Respect platform approval requirements. If a delegate is blocked, check the actual pending action and effective mode before reporting a blocker. A coordinator waiting for a running delegate does not imply a pending approval.

## One branch per implementation task

1. Inspect the active branch, staged and unstaged changes, untracked files, existing branches and prerequisites. Preserve other work. Fetch origin and create a fresh local branch from the latest `origin/main` before planning or editing. Honor an explicitly requested base. Report any unavailable base or conflicting local edits before proceeding.
2. Name it `feature/<task-id>-<task-title>` using the lowercase checklist ID and a hyphenated title, for example `feature/t06-ship-the-first-local-scan`. For a standalone subtask use its own ID and description. For unnumbered work use a descriptive slug. Keep subtasks requested together under their parent. Give each separately requested parent its own branch and PR.
3. Resume an existing branch only after verifying that it belongs to the same unfinished task. Never reset an existing branch or reuse another task's branch. Verify the branch and base before implementation and again before publishing. Pass them to every agent. Integrate isolated candidates into the task branch. Publish that branch for its PR.

## Implementation gates

1. **Plan.** Record the highest risk across requested subtasks using the release table. Check provider capabilities first. Dispatch the read-only Astra planner and architecture reviewer in parallel with explicit provider, model and supported effort. Use Neon for high or critical architecture and medium or higher validation. Verify actual assignments. Report missing access and use only documented fallbacks. Leave unsupported steps open.
2. **Confirm the plan.** Wait for both reports. Require named owners, allowed files, dependencies, tests, candidate counts and shared checks. Require one candidate for low/medium risk, two for high and three for critical per implementation component. Apply only the documented exceptions or explicit user overrides. Return gaps or disagreements to the planner. Ask the user about unresolved product choices. Announce the plan and execute it without an extra approval.
3. **Implement.** Give each agent the task ID, role, relevant documents, acceptance cases and verified snapshot. Parallelize independent owners as planned. Compare competitors in isolated T3 worktrees from the same baseline with identical checks and an independent Gemini 4 Neon medium judge (GPT-6.3 Astra medium on Neon quota exhaustion). Report isolation failures. Integrate, retest and identify the exact snapshot including local edits.
4. **Review.** Run workspace checks, then launch three fresh independent agents in parallel for mechanical verification, black-box validation and improvement/privacy review. Keep the snapshot stable until all report. Local checks never replace independent evidence. Batch defect fixes with regression tests, rerun checks and repeat affected reviews with fresh DeepSeek agents. Expand coverage when uncertain. Escalate unresolved defects after two rounds to Astra.
5. **Close.** Record assignments, snapshots, evidence, optional improvements and next actions using the template. Mark each criterion PASS, FAIL or BLOCKED. Only the coordinator may check completed items after independent evidence and the Definition of Done are satisfied. Leave unresolved items open. Open a PR for the completed feature or explain the blocker. Exclude personal data and secrets.

## Coordinator's closing message and pull request description

Start every implementation PR description with the same three-to-five-sentence account in English, written for reviewers. Explain the problem, what changed, any significant obstacle and how it was handled, and what the checks demonstrated. Keep the account current when later fixes change the outcome.

At the end of every implementation run, including partial or blocked runs, tell the user what happened in their language. Lead with a short paragraph of three to five sentences. Describe what changed for the user, the main obstacle and how it was resolved or why it remains open. Include a concrete verification result and any remaining limitation or PR status. Mention an alternative or correction only if it affected the outcome. Use the actual evidence and never invent an obstacle. Keep detailed checklists and agent logs in the task record.

## Every assigned agent

If you detect context compaction, notify the coordinator at the first opportunity with `CONTEXT_COMPACTED`. Include the task IDs, snapshot, changed files, completed checks, outstanding work and any uncertainty. If you are implementing, leave the checkout intact and stop editing at a safe point for handoff. Never infer compaction from session length alone.

Read the brief and relevant T00 criteria. Perform only your assigned role. Leave orchestration, delegation, checklist closure and pull request creation to the coordinator. Report results, evidence, uncertainties and suggested improvements. Use English for project files and synthetic data for tests. Keep personal data and secrets out of reports.

Return the task ID, role, snapshot, status, evidence and next action. Use `NEEDS_CLARIFICATION` for specification gaps, `CONFLICT` for technical escalation, `RATE_LIMITED` for quota limits and `READY_FOR_REVIEW` for integrated checks. These handoff states never count as a passing criterion.
