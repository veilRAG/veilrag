# T04 task record — Common detectors

## Scope and plan

- Requested scope: T04.1–T04.5, implemented on `feature/t04-common-detectors-main`.
- Starting revision: `a949cbba14cc5c61764fec7ecf88263686f6d165` (T03 integrated, clean worktree).
- Dependencies: T02 scanner and T03 DNI/NIE. No new dependencies.
- Architecture and security decisions: pure standard library detectors; original UTF-8 byte spans; bounded candidate/result accounting; findings and debug output omit matched values; email/card/IBAN under `common`, Spanish phone under `spain`.
- Candidate counts per `AGENTS.md`: T04.1 one (DeepSeek); T04.2 two (DeepSeek + Hy4); T04.3 one (DeepSeek); T04.4 two (DeepSeek + Hy4); T04.5 one (DeepSeek). The paired candidates were compared independently by Neon. IBAN selected DeepSeek with Hy4's bounded offset-zero normalization improvement; phone selected DeepSeek after differential adversarial comparison.

## Results

| ID | Acceptance evidence | Local status | Independent status |
|---|---|---|---|
| T04.1 | Email syntax, trailing punctuation, malformed addresses, Unicode boundaries; unit and public scanner tests | PASS | Prior FAIL (invisible/combining Unicode truncation) corrected with regressions; independent recheck pending |
| T04.2 | Country lengths, grouped normalization, original spans, separator/overlength cases; IBAN unit tests | PASS | Prior FAIL (overlapping nested candidate) corrected with nested FR/NO/BE regressions; independent recheck pending |
| T04.3 | Streaming mod-97, changed controls, malformed lengths, budgets and privacy; unit tests | PASS | Pending validator/reviewer |
| T04.4 | Local/international Spanish phones, foreign prefixes, longer numbers, IPv4, UTF-8 and budgets | PASS | Prior FAIL (foreign-prefix bleed, truncated spans, decimal false positives) corrected with regressions; independent recheck pending |
| T04.5 | Luhn, 13–19 digit limits, supported separators, longer runs and privacy | PASS | Prior FAILs corrected: separate valid whitespace token detection follows user choice; 20-digit grouped chain remains rejected; alphanumeric IBAN bank-code bleed guard added; independent recheck pending |
| T04 integration | All six detectors through public scanner; reverse registration order; independent corpus spans; UTF-8 offsets and debug privacy | PASS | Pending validator/reviewer |

## Verification

- Platform/toolchain: Windows, Rust 1.100.1.
- `cargo fmt --all -- --check` — PASS.
- `cargo clippy --workspace --all-targets --locked -- -D warnings` — PASS.
- `cargo build --workspace --locked` — PASS.
- `cargo test --workspace --locked` — PASS after correction round 1; 80 core unit tests, 16 scanner API tests, 4 common detector integration tests, 12 Spain integration tests, and 5 CLI tests (117 total; zero failures).
- `git diff --check` — PASS.
- Hosted CI, coverage/mutation tools, and CLI scan E2E are not applicable/available for this core-only task and remain unclaimed.
- Independent mechanical verification: OpenCode Go DeepSeek V4.1 Flash 1214 on Windows 11 Core `10.0.26200`, `x86_64-pc-windows-msvc`; Rust/cargo `1.100.1`, rustfmt `1.11.0-stable`, Clippy `0.1.100`. Reproduced all four workspace commands above plus `git diff --check`: **PASS**, 109 passed, 0 failed, clean worktree. The runtime exposed no effort selector, so max reasoning effort could not be independently verified. The reviewed code snapshot was `cd194d5f27492910be5c762b0e6d3342a2c49f20`; subsequent `0a03758` changes only this report.

## Review and next action

- Candidate judge for IBAN: Gemini 4 Neon, high; selected DeepSeek for contract fidelity and registry coverage, adopted O(1) standalone normalization and added regressions.
- Candidate judge for phone: Gemini 4 Neon, high; selected DeepSeek after testing 89 adversarial cases; applied its boundary and prefix fixes with regression tests.
- Full integrated checks after correction round 1 on `d4a8948fccfc24920a7c6ecbf3bffabe0a5fe424`: format, Clippy, locked build, locked workspace tests, and diff check PASS; 117 tests passed, zero failed.
- The first independent review cycle found actionable defects; all reported cases now have permanent regressions. The user chose separate-token card detection when the segment passes Luhn, while retaining rejection of a single grouped 20-digit chain.
- Fresh mechanical re-verification: **PASS** on `0461eaa0babf99c49480ab42efb4c279973137ec`. Windows 11 Home `10.0.26200`, x86_64-pc-windows-msvc; pinned Rust/cargo `1.100.1`, rustfmt `1.11.0-stable`, Clippy `0.1.100`. Reproduced fmt, Clippy `-D warnings`, locked build, locked workspace tests (117 passed, 0 failed), `git diff --check`, and clean worktree. The verifier runtime exposed no effort selector, so max reasoning effort was not independently verifiable. Hosted CI and optional coverage/mutation tools remain unclaimed.
- Fresh adversarial validation of prior defects and the final IBAN-prefix refinement is in progress. The correction-round privacy/regression review passed on `d4a8948`; the final refinement received focused unit testing and full local workspace checks. Keep checklist items open until final adversarial validation passes.
- Do not close checklist items or open the PR until those reviews return and any findings are resolved.
- Correction round 2 integrated snapshot: `bb04413fbe5b90d0b19b7c5a3589aaa60263b1c1`. Fresh mechanical verification **PASS** on Windows 11 / Rust `1.100.1`: fmt, Clippy, locked build, locked tests, diff check, and clean status. The verifier also repeated Clippy/build/tests from a fresh `CARGO_TARGET_DIR`; all passed. Test count is **122 passed, 0 failed** (85 core unit, 4 common integration, 16 scanner API, 12 Spain, 5 CLI). Hosted CI and optional coverage/mutation tools remain unclaimed. Fresh black-box validation and privacy/regression review are still pending.
- Correction-round-2 validation on `bb04413fbe5b90d0b19b7c5a3589aaa60263b1c1` found two remaining defects: phone prefix lookback crosses line breaks and compact card tokens can be swallowed after multiple short whitespace groups. All other reviewed dimensions passed; mechanical verification passed with 122 tests. Escalated both defects to GPT-6.3 Astra at medium effort as required by `AGENTS.md`; technical resolution is pending. Keep checklist items open and PR unopened until fixes and fresh reviews pass.
