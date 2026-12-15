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
| T04.1 | Email syntax, trailing punctuation, malformed addresses, Unicode boundaries; unit and public scanner tests | PASS | FAIL finding: invisible/combining Unicode truncates malformed tokens; correction underway |
| T04.2 | Country lengths, grouped normalization, original spans, separator/overlength cases; 12 IBAN unit tests | PASS | FAIL finding: overlapping nested candidate; correction underway |
| T04.3 | Streaming mod-97, changed controls, malformed lengths, budgets and privacy; unit tests | PASS | Pending validator/reviewer |
| T04.4 | Local/international Spanish phones, foreign prefixes, longer numbers, IPv4, UTF-8 and budgets | PASS | FAIL findings: foreign-prefix bleed, truncated prefixed spans, decimal-number false positives; correction underway |
| T04.5 | Luhn, 13–19 digit limits, supported separators, longer runs and privacy | PASS | FAIL findings: whitespace-adjacent card false negatives and alphanumeric IBAN cross-bleed; user chose separate-token detection when the card segment passes Luhn, while retaining rejection of one grouped 20-digit chain; correction underway |
| T04 integration | All six detectors through public scanner; reverse registration order; independent corpus spans; UTF-8 offsets and debug privacy | PASS | Pending validator/reviewer |

## Verification

- Platform/toolchain: Windows, Rust 1.100.1.
- `cargo fmt --all -- --check` — PASS.
- `cargo clippy --workspace --all-targets --locked -- -D warnings` — PASS.
- `cargo build --workspace --locked` — PASS.
- `cargo test --workspace --locked` — PASS; 73 core unit tests, 16 scanner API tests, 12 Spain integration tests, 3 common detector integration tests, and 5 CLI tests (109 total; zero failures).
- `git diff --check` — PASS.
- Hosted CI, coverage/mutation tools, and CLI scan E2E are not applicable/available for this core-only task and remain unclaimed.
- Independent mechanical verification: OpenCode Go DeepSeek V4.1 Flash 1214 on Windows 11 Core `10.0.26200`, `x86_64-pc-windows-msvc`; Rust/cargo `1.100.1`, rustfmt `1.11.0-stable`, Clippy `0.1.100`. Reproduced all four workspace commands above plus `git diff --check`: **PASS**, 109 passed, 0 failed, clean worktree. The runtime exposed no effort selector, so max reasoning effort could not be independently verified. The reviewed code snapshot was `cd194d5f27492910be5c762b0e6d3342a2c49f20`; subsequent `0a03758` changes only this report.

## Review and next action

- Candidate judge for IBAN: Gemini 4 Neon, high; selected DeepSeek for contract fidelity and registry coverage, adopted O(1) standalone normalization and added regressions.
- Candidate judge for phone: Gemini 4 Neon, high; selected DeepSeek after testing 89 adversarial cases; applied its boundary and prefix fixes with regression tests.
- Independent mechanical verification passed as above. Black-box validation and privacy/regression review are still running against integrated code revision `cd194d5f27492910be5c762b0e6d3342a2c49f20`.
- Independent improvement/privacy review found two correctness defects (T04.2 nested IBAN overlap; T04.5 whitespace-adjacent card false negatives), no privacy or T03 regression defects. IBAN correction and test improvements are underway. Card behavior has a documented ambiguity between standalone whitespace tokens and strict overlong-chain rejection; coordinator has asked the user to choose before changing it.
- Independent black-box validation expanded the findings: T04.1 invisible/combining Unicode token truncation; T04.4 foreign-prefix bleed/truncation and decimal-number false positives; T04.5 payment-card false positives on alphanumeric-bank-code IBANs. Correction round 1 is in progress with independent regression cases. It also confirms T04.2/T04.3 plus cross-detector ordering, budgets, privacy, and corpus spans pass. User chose separate-token card detection when the segment passes Luhn, while retaining rejection of a single grouped 20-digit chain.
- Do not close checklist items or open the PR until those reviews return and any findings are resolved.
