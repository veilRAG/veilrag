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

## Supplementary es_phone negative fixture and advisory quality baselines (2026-12-26)

### Independent es_phone negative fixture (evaluation-v3)

Following the `## Detector review follow-up` note, where `eval_v2_es_phone_negative_voicemail_fragments` informed the PR #43 `ext.` rule and became regression-only coverage, `evaluation-v3` was added as a frozen supplementary single-file independent pure-negative set (`tests/corpus/expected-results/evaluation-v3.json`, fixture `eval_v3_es_phone_negative_calibration_log` at `tests/corpus/evaluation-v3/eval_v3_es_phone_negative_calibration_log.txt`, family `negative-calibration-log-es_phone`, seed `0xE3F30001`). There are zero carryovers from `evaluation-v1` or `evaluation-v2`; the `evaluation-v1` and `evaluation-v2` files, labels, manifests and historical counts remain frozen and untouched. Inventory pins are `EVALUATION_V2_FIXTURE_BYTES_DIGEST = 0x1D3D_A639_DE28_30C5`, `EVALUATION_V3_LABEL_DIGEST = 0x8C08_A802_64E9_DEC3` and `EVALUATION_V3_FIXTURE_BYTES_DIGEST = 0xAF49_5E62_D899_3798`, with zero family, seed, content or canonical template collisions against development, `evaluation-v1` and `evaluation-v2`.

`corpus_inventory` passed 7/7. `corpus_quality -- --nocapture` passed 19/19, classifying `evaluation-v3` separately with `1/1` complete files, `0` expected and `0` actual hits, `0` TP/FP/FN and `N/A` precision and recall for all detectors, while `0.1.0-dev`, `development-v1`, `evaluation-v1` and `evaluation-v2` counts were unchanged. Scanning the frozen fixture also produced `0` findings (`COMPLETE`) against `a05b48e` (pre-PR #43), `8415a89` (`origin/main` with PR #43 `ext.` rules) and `1ca4530` (`feature/issues-39-40-41-detector-enhancements`). This single synthetic pure-negative fixture restores clean independent false-positive checking for `es_phone` only and cannot establish real-world precision or recall by itself.

### Advisory line-coverage baseline (T00.6)

Linux x86_64, Rust/Cargo 1.100.1, `cargo-llvm-cov 0.9.4`, base `8415a89` plus `evaluation-v3`, using `cargo llvm-cov --workspace --locked --json` and `cargo llvm-cov report --summary-only` / `--show-missing-lines`. Both raw `src/` totals (which include inline `#[cfg(test)]` modules in `src/*.rs`; integration tests under `tests/` are excluded by default) and production-only totals (excluding inline `#[cfg(test)]` modules from each `src/*.rs` file) are reported:

- `veilrag-core`: production-only `3,324 / 3,496` (**95.08%**, 172 uncovered lines; target >=95% met); raw `src/` `9,376 / 9,577` (**97.90%**, 201 uncovered). Production uncovered lines by file: `payment_card.rs` (101), `phone.rs` (48), `email.rs` (14), `iban.rs` (5), `cif.rs` (2), `detector.rs` (1), `scanner.rs` (1); 100.00% production coverage on `boundary.rs`, `unicode_marks.rs`, `dni.rs`, `spain/mod.rs`, `nie.rs`, `nif.rs`, `nuss.rs`, `finding.rs` and `span.rs`.
- Workspace total: production-only `5,611 / 5,967` (**94.03%**, 356 uncovered lines; target >=85% met); raw `src/` `16,060 / 16,544` (**97.07%**, 484 uncovered). `veilrag-extract` is `1,774 / 1,928` (92.01%) with 154 uncovered lines across `json.rs` 37, `dotenv.rs` 33, `text.rs` 23, `segment.rs` 21, `traverse.rs` 16, `read.rs` 14, `csv.rs` 7, `fs.rs` 3 and `buffer.rs` 100%. `veilrag-cli` is `513 / 543` (94.48%) with 30 uncovered lines across `scan.rs` 25, `main.rs` 4, `summary.rs` 1 and `status.rs` 100%.

### Advisory core mutation baseline (T00.6)

Linux x86_64, Rust/Cargo 1.100.1, `cargo-mutants 27.1.0`, base `8415a89` plus `evaluation-v3`, using `CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=1 cargo mutants -p veilrag-core -j 2 -- --locked` over the full `veilrag-core` unit and integration test suite (65m elapsed, exit code 3 due to missed/timeout mutants). Across `1,912` generated mutants: `1,503` caught, `237` missed, `38` timeouts and `134` unviable. Raw mutation score (`caught / (caught + missed)`) is `1,503 / 1,740` = **86.38%** (target >=85% met). Two reviewed equivalent mutants are listed separately: `crates/veilrag-core/src/span.rs:60:9` (`Span::is_empty -> false`, invariant `start < end`, noted in checklist T09) and `crates/veilrag-core/src/scanner.rs:280:9` (`Scanner::builder -> Default::default()`, identical to `ScannerBuilder::default()`). Excluding those two reviewed equivalents, the adjusted score is `1,503 / 1,738` = **86.48%**; detector-level missed mutants were not individually audited for equivalence and remain counted as missed.

Main concentrations of missed and timeout mutants: `payment_card.rs` (494 caught, 132 missed, 78.91%, 22 timeouts), `phone.rs` (498 caught, 82 missed, 85.86%, 13 timeouts), `email.rs` (110 caught, 8 missed, 93.22%, 2 timeouts), `iban.rs` (85 caught, 7 missed, 92.39%), `scanner.rs` (23 caught, 4 missed, 85.19%), `nuss.rs` (57 caught, 2 missed, 96.61%), `cif.rs` (71 caught, 1 missed, 98.61%) and `span.rs` (12 caught, 1 missed, 92.31%); 100.00% on `detector.rs`, `boundary.rs` (1 timeout), `unicode_marks.rs`, `dni.rs`, `spain/mod.rs`, `nie.rs`, `nif.rs` and `finding.rs`. These coverage and mutation results remain advisory non-blocking baselines; no runtime code or `Cargo.toml`/`Cargo.lock` dependencies were modified.
