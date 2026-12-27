# Task record · T11 command behavior and dependencies

## Scope and plan

- T11.1 records the v0.2.0 command and evidence contract. T11.2 adds and reviews the dependencies needed by later roadmap tasks.
- Clean starting revision from `origin/main` is `8947ff0df09bc9151843f666cd542d596179ee55`. The branch is `feature/t11-agree-on-command-behavior-and-dependencies`. The documentation passed to the implementation owner is commit `2d2618f8063a735c704e45385f71718b17232227`.
- The operator approved the five checklist proposals. Copies with advisory context may be technically published after validation and require human review before ingestion. Advisory findings can meet a low scan threshold and do not by themselves fail sanitization.
- T11.1 is planning only, with zero candidates. T11.2 is a single medium-risk implementation component, with one candidate and no competition judge. The temporary Astra implementation exception was inapplicable because there was no independent implementation subtask.
- The [T11.1 contract](v0.2.0-contract.md) captures the agreed inputs, status tables, dispositions, artifact fields, caps and initial detection coverage. [T00.11](testing-strategy.md#t0011-planned-v020-command-and-artifact-acceptance) assigns later executable checks to their checklist owners.

## Agent assignments

| Role | Model and effort | Input and scope |
| --- | --- | --- |
| Planning and reconciliation | Codex GPT-6.3 Astra, medium | Read-only base `8947ff0`, staffing, ordered case plan and reconciliation of review and operator decisions. |
| Architecture and security | OpenCode Go DeepSeek V4.1 Flash, max | Read-only base `8947ff0`, privacy, integrity and crate boundaries. |
| Dependency implementation | OpenCode Go DeepSeek V4.1 Flash, max | `2d2618f`. Cargo declarations and lockfile, dependency record and affected snapshot descriptions. |
| Mechanical verification | OpenCode Go DeepSeek V4.1 Flash, low | Integrated snapshot. |
| Black-box validation | Antigravity Gemini 4 Neon, medium | Integrated snapshot. |
| Improvement and privacy review | OpenCode Go DeepSeek V4.1 Flash, max | Integrated snapshot. |

## Baseline and contract evidence

The coordinator checked both README command sequences and parsed the two illustrative JSON artifacts. An automated documentation check examined relative links and all 57 ordered status pairs. The command acceptance cases remain targets for later implementation tasks. At the clean starting revision, the architecture reviewer reported 647 passing tests under Rust 1.100.1, with formatting and locked Clippy passing. A baseline `cargo deny check` passed against the pre-dependency graph.

Available per-provider quota and equivalent cost measurements were not exposed. No cost reduction is claimed.

## Integrated snapshot and coordinator checks

Review input: `359ea5fc4a7b4cee9e086856196c7e7dd95a5033`, clean, Linux with Rust/Cargo 1.100.1.

- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo build --workspace --locked` and `cargo test --workspace --locked --quiet` exited 0. Across 41 suites, 647 tests passed and none failed.
- `cargo deny --locked check` passed advisories, bans, licenses and sources. `cargo audit --file Cargo.lock --deny warnings` loaded 1,691 RustSec advisories and scanned 24 lockfile entries, including workspace packages, without findings.
- The all-target, feature and build dependency trees were inspected. The task adds `serde_core` and `serde_json` with allocation support in core and `sha2` with default features disabled in extract. See the [dependency record](../DEPENDENCIES.md) for all-target and lock-only entries, checksums and scripts.
- The documentation check covered 343 relative links, 57 status pairs, both JSON examples and both README command sequences. The base-to-head whitespace and source/test diff checks passed.
- Cargo reports that `serde_json` and `sha2` have no current consumers. T16 and T12, respectively, will wire them in. Hosted checks and later acceptance fixtures are outside the local evidence.

## Independent review evidence

- Mechanical verification (DeepSeek V4.1 Flash, low) passed on `359ea5f`. The reviewer independently checked the 57 status pairs, links, examples and all 21 locked third-party checksums against the dependency record. Formatting, locked Clippy/build/tests (647 passed), dependency policy and audit passed. Hosted CI and a Windows build were outside this verification.
- Black-box validation (Gemini 4 Neon, medium) passed on `359ea5f`. The built v0.1.0 binary handled synthetic clean, threshold, incomplete and invalid inputs with expected 0/1/2/3 outcomes, unchanged sources and no marker leakage. Planned v0.2.0 subcommands and flags were rejected with status 2 and created no files. The reviewer also confirmed both README variants, the approved advisory review behavior, JSON field boundaries and the 647-test workspace result. No defects. The original dependency-review snapshot identifies the actual pre-commit tree examined by the author. Harmonization of older illustrative token names can be handled with the generated examples in T18.3.
- Improvement/privacy review (DeepSeek V4.1 Flash, max) confirmed T11.2 at `359ea5f`, independently including all 21 source archive checksums, and found eight contract documentation and acceptance gaps in T11.1. The affected items covered detector spans, non-UTF-8 paths, dotenv, stale examples, failure and limit coverage, sensitive-memory cleanup, output permissions and read consistency. A fresh DeepSeek max correction assignment on `359ea5f` owns the documentation fixes. The contract still requires human review for advisory findings before ingestion.
- DeepSeek V4.1 Flash max corrected all eight findings in the eleven-document delta `359ea5f..4267fac`. The coordinator checked the documentation and reran all workspace and advisory checks at `4267facb2a919f27d2d3a2c2fd3b71a3a7c0e819`. There were 346 local links, 57 status pairs, two JSON example documents, two README rehearsals and 647 passing workspace tests. Cargo configuration, dependency resolution, source and test files are unchanged since the initial reviews.
- Mechanical recheck (fresh DeepSeek V4.1 Flash, low) passed on `4267fac` with no blocking findings. Independently verified both JSON examples, the 57 status pairs, task references and README sequences, cross-document alignment, and that manifests, lockfile, source and test files were identical to the initially reviewed snapshot.
- Contract validation recheck (fresh DeepSeek V4.1 Flash, high) passed on `4267fac` with no blocking findings. Confirmed nonrepresentable path handling, safe-permission failure statuses, staged-only advisory flags, partial publication behavior, bounded grammars and bilingual parity. Optional refinements concern explicit URI authority parsing, inventory handling on publication failure and additional case granularity for later implementation tasks. The future interfaces were evaluated as design only.
- Privacy recheck (fresh DeepSeek V4.1 Flash, max) confirmed seven fixes on `4267fac` and found a remaining ambiguity between the URI authority and suffix. The coordinator fixed the explicit authority delimiter and ordered suffix grammar and added whole-token acceptance cases in A04 at `62174ef46c4f66c052c3528be14b5cc21b88c31a`. The two-file delta has no Cargo, source or test changes. Local link, matrix, JSON, bilingual examples and whitespace checks passed.
- Final focused review (fresh DeepSeek V4.1 Flash, max) passed on `62174ef`. The reviewer confirmed the complete-token grammar, explicit authority delimiter and ordered suffix, and A04's positive span and malformed-input cases. This closes the last finding. The final delta was documentation only.

## Criterion results

| Criterion | Reviewed result | Evidence | Status |
| --- | --- | --- | --- |
| T11.1 | The approved scope, artifact privacy, advisory review and statuses are recorded in the command contract, linked technical documents and both READMEs. Every new boundary has a planned acceptance case. | Initial independent mechanical and Neon validations on `359ea5f`, three DeepSeek rechecks on `4267fac`, and the focused DeepSeek final pass on `62174ef`. | PASS |
| T11.2 | Maintained SHA-256 and JSON dependencies use minimal features and locked versions. The license, build-script and transitive review is recorded. Core remains synchronous and filesystem-free. | Independent mechanical, black-box and privacy review on `359ea5f`, 647 passing tests and clean local deny/audit checks, reproduced on `4267fac` with identical code and dependency data. | PASS |

T11.1 and T11.2 meet T00.10. Later tasks retain their own implementation and executable acceptance checks, including Windows private creation before artifact support is enabled there. The hosted PR checks are separate from the local and independent evidence above.
