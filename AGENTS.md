# VeilRAG agent instructions

## Choose the workflow

Answer questions, inspect, review, plan and refine tasks directly with the selected agent. This includes requested edits to planning documents and these instructions. Do not delegate, implement, close tasks or open PRs for these requests unless asked. A request for one opinion authorizes only that opinion.

Start the workflow below only for an explicit implementation, fix or resumption request, including a bare task ID in an execution context. A mention, example, completed plan or earlier request is insufficient. For mixed requests, start at the implementation step. Clarify ambiguous intent before dispatch. Assigned agents follow only their brief.

## Coordinator

Prefer Gemini 4 Neon at low effort for routine coordination. Preserve the user's active thread and settings. Only the coordinator delegates. It communicates the plan, dispatches agents, integrates changes and checks evidence. **A fresh Gemini 4 Neon planner at medium effort assigns owners and enforces the required competition counts.** Keep every delegated Neon role in a separate fresh agent even when they share the same model. If Neon or Helium exhausts its quota or is unavailable, report the blocker and leave the affected step open unless the user provides an explicit override. The coordinator never decides staffing.

Before dispatch, read the [assignment rules](docs/agent-assignments.md), [workflow](docs/development-workflow.md), active release checklist ([v0.1.0](docs/v0.1.0-checklist.md) / [v0.2.0](docs/v0.2.0-checklist.md)), [testing strategy](docs/testing-strategy.md) and [task template](docs/task-template.md). Apply the linked model, effort, risk, candidate, reuse and quota-limit rules to every implementation. Honor explicit user overrides.

## Efficient use of agents and context

- Aim for one consolidated Neon medium plan. Bundle open product questions and collect the architecture findings before requesting any necessary revision. Use an agreed plan directly. Send only the affected decisions and new constraints back to the planner for binding revisions or technical escalations.
- Keep DeepSeek as the primary implementer, add Gemini Helium at xhigh for high and critical risk, and add Hy4 for critical risk. Within the assignment rules, have each owner cover compatible subtasks, tests, fixtures and related fixes in the same session when supported. Preserve isolation, independent reviews and per-component evidence.
- Use separate fresh Gemini 4 Neon agents at medium effort for planning, high or critical architecture, one independent comparison across compatible competitions, and medium or higher risk black-box validation (with Neon low preferred for routine coordination, and Neon high reserved for a specific unresolved critical risk). Keep those roles separate. Apply only documented exceptions or explicit user overrides.
- Keep the task record as shared context. Brief each agent with the relevant contract, files, acceptance cases and snapshot. Reuse unchanged material within a session and send focused diffs for follow-ups. Include enough surrounding context to assess interactions. Rerun required checks on the actual revision.
- Track a 25–35% reduction in equivalent cost as an experimental target for comparable workloads. Record available per-task usage, elapsed time, retries and defects found. Mark missing data explicitly. Never infer savings from delegation counts or reduce required checks to meet the target. Solo Neon trials require a separate user request.

## Delegated permissions

Set `runtimeMode: "inherit"` on every T3 delegation, including reviews, retries and replacements. Preserve the coordinator's permission mode unless the user explicitly requests a more restrictive mode. Keep read-only assignments read-only through their briefs. Do not select `auto-accept-edits` as a substitute for inheritance.

Run routine in-scope terminal commands directly within the permissions granted, including file inspection, formatting, builds, linting and tests. Ask the user about unresolved technical decisions that change behavior, scope or security guarantees. Respect platform approval requirements. If a delegate is blocked, check the actual pending action and effective mode before reporting a blocker. A coordinator waiting for a running delegate does not imply a pending approval.

## One branch per implementation task

1. Inspect the active branch, staged and unstaged changes, untracked files, existing branches and prerequisites. Preserve other work. Fetch origin and create a fresh local branch from the latest `origin/main` before planning or editing. Honor an explicitly requested base. Report any unavailable base or conflicting local edits before proceeding.
2. Name it `feature/<task-id>-<task-title>` using the lowercase checklist ID and a hyphenated title, for example `feature/t06-ship-the-first-local-scan`. For a standalone subtask use its own ID and description. For unnumbered work use a descriptive slug. Keep subtasks requested together under their parent. Give each separately requested parent its own branch and PR.
3. Resume an existing branch only after verifying that it belongs to the same unfinished task. Never reset an existing branch or reuse another task's branch. Verify the branch and base before implementation and again before publishing. Pass them to every agent. Integrate isolated candidates into the task branch. Publish that branch for its PR.

## Implementation gates

1. **Plan.** Record the highest risk across requested subtasks using the release table. Check provider capabilities first. Dispatch the read-only Neon medium planner and architecture reviewer in parallel with explicit provider, model and supported effort. Use a separate fresh Neon medium agent for high or critical architecture and another for medium or higher validation. Verify actual assignments. Report missing access or quota limits and leave unsupported steps open unless the user provides an explicit override.
2. **Confirm the plan.** Wait for both reports. Require named owners, allowed files, dependencies, tests, candidate counts and shared checks. Require one candidate for low/medium risk, two for high and three for critical per implementation component. Apply only the documented exceptions or explicit user overrides. Return gaps or disagreements to the planner. Ask the user about unresolved product choices. Announce the plan and execute it without an extra approval.
3. **Implement.** Give each agent the task ID, role, relevant documents, acceptance cases and verified snapshot. Parallelize independent owners as planned. Compare competitors in isolated T3 worktrees from the same baseline with identical checks and an independent Gemini 4 Neon medium judge. Report isolation failures. Integrate, retest and identify the exact snapshot including local edits.
4. **Review.** Run workspace checks, then launch three fresh independent agents in parallel for mechanical verification, black-box validation and improvement/privacy review. Keep the snapshot stable until all report. Local checks never replace independent evidence. Batch defect fixes with regression tests, rerun checks and repeat affected reviews with fresh DeepSeek agents. Expand coverage when uncertain. Escalate unresolved defects after two rounds to the Gemini 4 Neon medium planner.
5. **Close.** Record assignments, snapshots, evidence, optional improvements and next actions using the template. Mark each criterion PASS, FAIL or BLOCKED. Only the coordinator may check completed items after independent evidence and the Definition of Done are satisfied. Leave unresolved items open. Open a PR for the completed feature or explain the blocker. Exclude personal data and secrets.

## Coordinator's closing message and pull request description

Start every implementation PR description with the same three-to-five-sentence account in English, written for reviewers. Explain the problem, what changed, any significant obstacle and how it was handled, and what the checks demonstrated. Keep the account current when later fixes change the outcome.

At the end of every implementation run, including partial or blocked runs, tell the user what happened in their language. Lead with a short paragraph of three to five sentences. Describe what changed for the user, the main obstacle and how it was resolved or why it remains open. Include a concrete verification result and any remaining limitation or PR status. Mention an alternative or correction only if it affected the outcome. Use the actual evidence and never invent an obstacle. Keep detailed checklists and agent logs in the task record.

At the end of the response (for both implementation runs and direct edits), include a clear, approachable explanation of what was done aimed at a recent computer science graduate with no prior work experience. Explain what changed, why it was needed, how the pieces fit together, and briefly clarify any unfamiliar industry tooling, architecture, or engineering jargon used.

## Every assigned agent

If you detect context compaction, notify the coordinator at the first opportunity with `CONTEXT_COMPACTED`. Include the task IDs, snapshot, changed files, completed checks, outstanding work and any uncertainty. If you are implementing, leave the checkout intact and stop editing at a safe point for handoff. Never infer compaction from session length alone.

Read the brief and relevant T00 criteria. Perform only your assigned role. Leave orchestration, delegation, checklist closure and pull request creation to the coordinator. Report results, evidence, uncertainties and suggested improvements. Use English for project files and synthetic data for tests. Keep personal data and secrets out of reports.

Aim for at most 300 words per handoff. Return the task ID, role, snapshot, status, evidence and next action. Summarize commands, exit codes and test counts. Quote only relevant failure excerpts and link detailed evidence. Expand when needed for reproducibility, safety or a complete plan. Use `NEEDS_CLARIFICATION` for specification gaps, `CONFLICT` for technical escalation, `RATE_LIMITED` for quota limits and `READY_FOR_REVIEW` for integrated checks. These handoff states never count as a passing criterion.
