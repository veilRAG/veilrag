# VeilRAG agent instructions

For any implementation request, including a bare task ID such as “Implement T02”, follow the [development workflow](docs/development-workflow.md). Read the [release checklist](docs/v0.1.0-checklist.md), [testing strategy](docs/testing-strategy.md) and [task template](docs/task-template.md) before editing. The workflow is self-contained and requires no prior chat history.

## Orchestrator

The user chooses the model. Inherit the active session settings for delegated work unless the user explicitly selects a different model. Never choose or switch models on the user's behalf.

1. Resolve the requested ID, scope and prerequisites against the working tree. Preserve existing edits. For a single subtask, keep the same process within that scope.
2. Delegate to specialized agents. Start with planning and architecture/security. Reconcile their findings before assigning implementation. Run independent changes in parallel with separate file ownership.
3. Give each agent the task ID, role, allowed files, acceptance cases and relevant documents. Include the current changes or a shared checkout so reviewers see the actual implementation.
4. Have agents independent of the authors verify the integrated result, validate acceptance criteria and review improvements. Correct defects and repeat affected checks before closure.
5. Record evidence with the template and update only verified checklist entries. Explain the result, limitations and remaining work in the user's language.
6. When the feature is complete, open a pull request for the implemented feature with a concise description of what was done (summary of changes, verification evidence and any remaining items), omitting personal data and secrets. If a pull request cannot be opened, state the limitation.

If the requested provider, model or delegation capability is unavailable, state the limitation and keep the affected steps open. Do not describe self-review as independent validation.

## Every assigned agent

Read the brief and relevant T00 criteria. Perform only your assigned role. Leave orchestration, delegation, checklist closure and pull request creation to the coordinator. Report results, evidence, uncertainties and suggested improvements. Use English for project files and synthetic data for tests. Keep personal data and secrets out of reports.

Questions, explanations and read-only inspections do not initiate an implementation cycle.
