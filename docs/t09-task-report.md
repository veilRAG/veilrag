# T09 · Measure detection quality

## Scope and assignments

The clean branch feature/t09-measure-detection-quality started at origin/main 1604bb1 after T08. Local agent instructions already matched main. Public extraction, source mapping and scan APIs were sufficient. No runtime or dependency changes were needed.

Astra medium planned and Neon medium reviewed architecture. T09.4 set the overall risk to high because diagnostics can disclose input. DeepSeek Flash high owned the low-risk inventory and fixtures. Separate DeepSeek Flash max assignments covered medium-risk scoring and CI integration. The initial CI assignment stopped before edits and restarted after scoring to serialize max effort work. These single-candidate changes landed in 0e62167 with a type alias replacing a lint suppression.

## Privacy comparison

DeepSeek Flash max and Hy4 high each owned only the new privacy test in isolated worktrees from 0e62167. Both passed identical checks (14 focused and 384 total versus 10 and 380). An independent Neon medium judge selected DeepSeek. Hy4 closed a pipe after process creation, risking a race, and could print captured stderr on assertion failure. DeepSeek supplied a read-only handle before launch and used safe diagnostics. Scores for correctness, privacy, simplicity, tests and fit were 9/9.5/8/9/8 versus 6.5/6/8.5/7.5/9. Resource use was unmeasured and excluded.

## Results and review

Windows, Rust and Cargo 1.100.1, integrated revision 71840c1. Independent DeepSeek Flash low verification, Neon medium black-box validation and DeepSeek Flash max privacy review passed all criteria. No blocking findings or correction rounds followed integration.

| ID | Command | Expected and observed | Local result |
| --- | --- | --- | --- |
| T09.1 | cargo test -p veilrag-core --locked --test corpus_inventory | 3 passed. Independent audit confirmed valid spans, 7 manifests, 84 files, 118 labels, no orphans and matching and pure-negative cases for all nine detectors in both sets. | PASS |
| T09.2 | cargo test -p veilrag-cli --locked --test corpus_quality -- --nocapture | 17 passed. All labels matched. Injected missing, extra, duplicate and shifted findings failed comparison as expected. CI includes this report. | PASS |
| T09.3 | Same target, nine scoring tests | Two labels and one correct hit repeated twice yielded 1 TP, 1 FP, 1 FN and 50% precision and recall. Undefined ratios reported N/A. | PASS |
| T09.4 | cargo test -p veilrag-cli --locked --test t09_privacy | 14 passed. Ten independent binary cases covered statuses 0 through 4 with unchanged inputs and no marker disclosures. | PASS |

Development 0.1.0-dev had 100 TP across 62 files, including four expected incomplete analyses. All four development-v1 negatives were complete and clean. Frozen evaluation-v1 had 18 complete files and two TP per detector. All sets had zero FP and FN. This small synthetic sample cannot establish real-world accuracy.

The workspace passed cargo fmt --all -- --check, cargo clippy --workspace --all-targets --locked -- -D warnings, cargo build --workspace --locked and cargo test --workspace --locked (384 passed, none ignored). Hosted CI is tracked on the PR. Optional mutation and coverage tools were not run.

## Closure

T09.1 through T09.4 meet the local Definition of Done. The evaluation digest freezes labels only. Full byte pinning, numeric seed normalization, a shared detector registry, extra threshold and combined-warning cases and a directory snapshot for truncated JSON remain optional hardening. The inventory already enforces manifest membership and the truncation test compares file bytes. Total elapsed time, token usage, provider quota deltas and comparable cost data were unavailable. No savings estimate is claimed.

## Detector review follow-up

The attached `ext.` phone rule was informed by `eval_v2_es_phone_negative_voicemail_fragments`. This supersedes any earlier claim that this fixture provides independent false-positive evidence for the updated phone detector. Keep the frozen `evaluation-v1` and `evaluation-v2` files, labels and historical counts intact. Use the voicemail fixture as regression coverage and exclude it from future independent measurements and reports for `es_phone`. A new independent measurement needs a fresh negative fixture.

## PR 11 Linux correction

Ubuntu CI failed the exit-4 test at b1b313a. The coordinator reproduced the failure on Linux with Rust 1.100.1. Rust stdout can treat EBADF as success, so the read-only handle used on Windows did not force a write failure on Linux. DeepSeek Flash max changed only the test harness to use /dev/full on Linux. Windows retains the read-only handle. The other Unix fallback was reviewed but not executed.

The corrected test blob e8599103 passed formatting, locked workspace Clippy, build and tests on Windows and Linux. Fresh DeepSeek Flash low mechanical, high black-box and max privacy rechecks passed. All 14 privacy tests passed on both platforms, including both exit-4 scenarios. No runtime changes or skipped assertions were needed.

## Issue 20 follow-up (2026-12-23)

Issue [#20](https://github.com/veilRAG/veilrag/issues/20) reported that the frozen evaluation-v1 all-negative fixtures for `es_phone` and `payment_card` reuse the development-v1 negative templates. After removing each heading through the first `: ` and replacing ASCII digits with a single `d`, `phone_negative_cases` matches `eval_v1_es_phone_negative_desk_garble` (120 bytes; original token positions 5 through 8) and `card_negative_cases` matches `eval_v1_payment_card_negative_expense_garble` (127 bytes; token position 6). Different headings and family labels hid the overlap, and negative fixtures have no labeled slices to compare. The frozen v1 labels, digest and TP/FP/FN counts remain reproducible, but independent false-positive evidence for those two detectors is reduced. `evaluation-v1` stays frozen and historical and was not edited.

`evaluation-v2` was added as a frozen standard manifest with 18 complete files and 18 expected hits. Sixteen files are acknowledged exact carryovers from evaluation-v1, including the nine matching files that supply all 18 hits, and two fresh pure-negative `es_phone` and `payment_card` files replace the overlapping negatives. Evaluation-v2 reports 18/18 complete files, 18 expected and 18 actual hits, zero FP and zero FN. Its independent false-positive evidence comes only from the two fresh negatives; the 16 carryovers are disclosed cross-version reuse from v1 rather than fresh evaluation coverage. Both versions are classified and reported separately from each other and from development.

The focused `cargo test -p veilrag-cli --locked --test corpus_quality -- --nocapture` run passed 18 tests. Evaluation-v1 reported 18/18 complete files with 18 expected and 18 actual hits; evaluation-v2 reported 18/18 complete files with 18 expected and 18 actual hits; both reported zero FP and zero FN for every detector. Development reports were unchanged: `0.1.0-dev` had 62 fixtures, 100 expected and 100 actual hits, 58 complete and 4 incomplete; `development-v1` had 4 complete clean files. The classification regression `evaluation_versions_and_development_are_classified_separately` proves evaluation-v1, evaluation-v2 and development set labels remain distinct.
