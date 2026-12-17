# T08 · Complete v0.1.0 coverage

## Scope and plan

T08 adds Spanish entity NIF/CIF, personal NIF with K/L/M prefixes, NUSS, and Markdown, CSV, JSON, and dotenv coverage. Work started on `feature/t08-complete-v010-coverage` at clean `origin/main` revision `2b7820b50ebb1ff6ebc257c9f66e5e1b0f88f6cc`. The shared risk is critical because extraction errors can hide findings, misstate coverage, or report incorrect source locations. Use the [release criteria](v0.1.0-checklist.md) and [T00](testing-strategy.md) for closure.

Entity NIF/CIF is Medium. Accept numeric controls for A/B/E/H, alphabetic controls for N/P/Q/R/S/W, and either form for C/D/F/G/J/U/V as the T08 compatibility policy. The corresponding official classification uses numeric controls for the latter group. Personal NIF K/L/M and NUSS are High. K/L/M coverage follows the AEAT technical specification for seven numeric characters and the personal mod-23 check. The regulation describes the middle characters as alphanumeric. The planned detector covers the verifiable numeric subset. [Eustat control specification](https://www.eustat.eus/documentos/datos/CT_fusion_cas.pdf#page=25) · [AEAT identifier specification](https://www.caib.es/sites/civitasmanualsisuport/f/41519#page=9) · [RD 1065/2007, arts. 19–20](https://www.boe.es/buscar/act.php?id=BOE-A-2007-15984#a19)

For NUSS, the TGSS first-affiliation table lists codes 01–53, 56, and 99. It reserves 00 as a missing-data value in the sample. The checksum reference documents the mod-97 calculation using the two-digit code and eight-digit serial. Multiply the code by 10,000,000 when the serial is below 10,000,000, and by 100,000,000 otherwise. Add the serial and compare the remainder to the two-digit control. The checksum formula has secondary-source evidence, while the code table comes directly from TGSS. [TGSS first-affiliation table](https://www.seg-social.es/wps/wcm/connect/wss/320b09c6-dc33-42be-b532-08880e618742/MCVLGuia20180725.pdf?MOD=AJPERES#page=23) · [Published NUSS checksum formula](https://www.letranif.com/formula-para-calcular-nuss-naf/)

Markdown uses the existing bounded UTF-8 read path. CSV scans every cell, JSON scans keys, string values, and numeric lexemes, and dotenv scans values in `.env`, `*.env`, and `.env.*` with a nonempty suffix. Dotenv classification takes priority for names such as `.env.json`. Comments are ignored. An empty JSON file is malformed.

Keep findings from fields validated before a syntax error or structured limit. The current provisional field is discarded. Other files continue, and each incomplete file stays out of the fully analyzed count. T07 status precedence still applies. An incomplete scan with a threshold hit exits 3 by default and 1 with `--allow-incomplete`. CLI output retains counts and uses static diagnostics.

## Candidate contract

The shared parser signature in `veilrag-extract/src/text/{csv,json,dotenv}.rs` takes the original UTF-8, an `InputEnd` distinguishing true EOF from truncation, `ParseLimits`, and a fallible `SegmentSink`. The sink commits on `end`, after `begin` and any `borrowed(Range<usize>)` or `decoded(char, Range<usize>)` calls. Source runs partition each field's content and exclude its surrounding syntax. An escaped scalar maps to the whole original escape, including both halves of a surrogate pair. Parser failures and scanner consumer stops are distinct. A sink error ends parsing immediately.

```rust
use core::ops::Range;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InputEnd {
    Eof,
    Truncated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SegmentKind {
    CsvCell,
    JsonKey,
    JsonString,
    JsonNumber,
    DotenvValue,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LimitKind {
    FileBytes,
    JsonDepth,
    Segments,
    Checkpoints,
    DecodedBytes,
    MetadataBytes,
    Allocation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ParseError {
    Syntax,
    Limit(LimitKind),
    ConsumerStopped,
    InvalidMapping,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ParseLimits {
    pub max_json_depth: usize,
    pub max_segments: usize,
    pub max_checkpoints: usize,
    pub max_decoded_bytes: usize,
    pub max_metadata_bytes: usize,
}

pub(crate) type ParseResult = Result<(), ParseError>;

pub(crate) trait SegmentSink {
    fn begin(&mut self, kind: SegmentKind, start: usize) -> ParseResult;
    fn borrowed(&mut self, source: Range<usize>) -> ParseResult;
    fn decoded(&mut self, scalar: char, source: Range<usize>) -> ParseResult;
    fn end(&mut self, end: usize) -> ParseResult;
}
```

Each parser exports the same signature in its own module.

```rust
pub(crate) fn parse<S: SegmentSink + ?Sized>(
    source: &str,
    input_end: InputEnd,
    limits: ParseLimits,
    sink: &mut S,
) -> ParseResult;
```

CSV commits at commas, record terminators, or true EOF. Support empty and trailing cells, LF/CRLF, variable row widths, doubled quotes, and multiline quoted content. A bare quote in an unquoted cell or junk following a closing quote is malformed.

JSON commits keys after a colon and scalar values after confirming a legal structural boundary for their context. Validate literals without emitting them. For example, `[123,` commits the number before the malformed tail, while `[123` lacks a valid nested boundary. Validate strict single-root syntax with an iterative, depth-bounded stack.

Dotenv commits a value after validating the assignment through the line ending or true EOF. Accept optional `export`, ASCII identifier keys, horizontal whitespace around `=`, empty values, and quoted or unquoted values. Single quotes are literal. Double quotes decode `\\`, `\"`, `\n`, `\r`, and `\t`. Reject unsupported escapes, unterminated quotes, and non-comment junk after a closing quote. Leave expansion and execution out of parsing.

Skip a leading UTF-8 BOM for structured grammar and retain its original offset. A truncated prefix preserves segments with independent boundaries, excludes an incomplete final UTF-8 code point, and reports `Limit(FileBytes)` at the artificial endpoint. A syntax error established before that point remains a syntax error. Existing invalid UTF-8 and I/O handling applies.

| Default | Scope |
| --- | --- |
| 10 MiB | Original file byte cap and per-segment decoded byte cap |
| 128 | Simultaneously open JSON containers |
| 100,000 | Segments per file, including empty emitted segments |
| 65,536 | Escape checkpoints per segment |
| 4 MiB | Live mapping metadata, charging each checkpoint 32 logical bytes and bounding actual allocation |
| 100,000 candidates and 10,000 results | Shared scanner budget per file |

Use the same frozen reference sink and expectations across candidates. Validate field boundaries, malformed tails, truncation, escapes, original byte spans, cross-field isolation, shared budgets, wiping, static diagnostics, and unchanged inputs. Check the three mapping backends against all three JSON parsers and both CSV and dotenv candidates. Select a qualifying candidate per component before integration.

## Agent assignments and evidence

| Scope | Assignment | State |
| --- | --- | --- |
| Planning, staffing, reconciliation, and contract | GPT-6.3 Astra, medium | Reports delivered |
| Architecture and privacy | Gemini 4 Neon, medium | Report delivered |
| T08.1 identifier boundary fixtures | DeepSeek V4.1 Flash, high | Candidate `554a7e1` integrated as `3ab6d71`. The author reported 243 passing workspace tests. Coordinator independently checked 13 labeled byte ranges across 12 fixtures. CIF and K/L/M follow-up `de2795c` integrated as `8644bfb`. Coordinator independently recomputed 58 checksum and raw byte labels across the 27 new fixtures. |
| T08.4 Markdown | DeepSeek V4.1 Flash, max | Candidate `ba67718` integrated as `90e1112`. Coordinator reran the four workspace gates on `90e1112`. All 250 tests passed, including direct and nested Markdown scanning, UTF-8 offsets and limits, byte preservation, and output privacy. Independent review remains pending. |
| Shared acceptance harness | DeepSeek V4.1 Flash, max | Three patches integrated through candidate baseline `5fd2179`. Six focused core/extract tests passed. The CLI suite passed Markdown and the negative NUSS case and recorded ten expected failures for unimplemented behavior. |
| Entity CIF and personal K/L/M NIF | DeepSeek V4.1 Flash max and Hy4 high | Both ran against clean `5fd2179`. DeepSeek submitted `9a97182` (CIF) and `aaa444b` (K/L/M). Hy4 submitted `b3a897f` (CIF) and `f4de241` (K/L/M). The same temporary coordinator scanner overlay passed on both isolated snapshots, matching detector, severity, and original ranges for 71 findings across 39 complete fixtures. The overlay exports only the detector types, so candidate helper exports emitted dead-code warnings under the overlay. Selection is pending. |
| NUSS and Spain detector exports | DeepSeek V4.1 Flash, max | Candidate `6703d1d` and export patch `ca1375e` integrated as `866b0eb` and `04c0c06`. Formatting, locked workspace Clippy, locked workspace build, and all 131 core tests passed on `04c0c06`. The nine NUSS unit tests include both sides of the short-serial boundary. CLI registration and independent review remain pending. |
| Segment mapping and JSON | DeepSeek V4.1 Flash max, Hy4 high, Kimi K3.1 Pro max | All three ran against clean `5fd2179`. DeepSeek submitted `cf33036` for mapping and `f3fa9d9` for JSON. Kimi submitted `8e34e89` for mapping and `f21c0c7` for JSON. Hy4 submitted `530cec4` for mapping and `7fce8aa` for JSON. JSON-dependent tests and small compilation cleanups accompany their JSON production files. |
| CSV and dotenv | DeepSeek V4.1 Flash max and Hy4 high | Both dispatched against clean `15b72fd`. T3 provisioned the current coordinator commit, whose only change from `5fd2179` is this report's dispatch and evidence entries. Production inputs, parser contract, fixtures and harness are identical. DeepSeek submitted `7a51059` for CSV and `df588c2` for dotenv. Hy4 submitted `579ee2c` for CSV and `d20ab4a` for dotenv. |
| Candidate comparison | Gemini 4 Neon, medium | Planned, independent |
| Mechanical, black-box, and privacy review | DeepSeek V4.1 Flash low, Gemini 4 Neon medium, DeepSeek V4.1 Flash max | Planned, independent |

Windows with Rust 1.100.1 passed formatting, locked Clippy with warnings denied, locked build, and locked workspace tests at the starting revision. Implementation evidence, candidate scores, elapsed time, quota measurements, and independent results remain pending. No T08 criteria are closed.

The shared acceptance baseline is `5fd21799ed6cb1085cc3914492154a446488e6c0`. SHA-256 for the reference sink is `d7998f4386b18dcc5069cfbf78a7c3f33300a29bb8e97673c4dddf03e9f2465`, for parser comparisons `cf95229acb3b7251e6cd6ab15b909f858d56a582176546c0f67f9f800746d519`, and for the acceptance labels `df0d7d9197d8bbbfba336f5ab142a0027092367a4e719ac7bbE4d2057ecf1226`.

The first cross-candidate run combined `f21c0c7` with `579ee2c` and `d20ab4a` in a temporary overlay. Replace the CSV and dotenv dispatch stubs with the selected parser files and module declarations, retaining the shared reference tests. All nine focused extract tests passed, including every-callback error injection. All eleven applicable binary cases passed. The positive NUSS case was filtered because this isolated mapping snapshot precedes NUSS registration. The candidate worktree was clean after removing the overlay. This is one compatibility observation and candidate selection is pending.

The same overlay and commands on `f21c0c7` with `7a51059` and `df588c2` also passed all nine focused extract tests and all eleven applicable binary cases. The temporary changes were removed, and both parser candidates have equivalent evidence for this mapping snapshot. Runs against the other mapping candidates remain pending.

On `7fce8aa`, both CSV/dotenv pairs passed the same four frozen comparison tests and all eleven applicable binary cases. Each run initially also reached a candidate-local test that assumes the production CSV and dotenv parsers are absent. Pointing that test at an explicitly empty temporary registry preserved its check. Both reruns passed all 33 focused extraction tests. The test-only substitution leaves an unused import warning.

Swapping JSON parser files exposed two different dependencies. Kimi mapping with the Hy4 JSON file failed production and test compilation because `SegmentBudget` is outside the frozen parser interface and absent from Kimi's mapping. The Hy4 parser tests also import a default limits constant from the enclosing module. Hy4 mapping with Kimi JSON passed all eleven applicable binary cases. Two Kimi parser tests initially needed `ParseError` to implement `std::error::Error`; a test-only static error implementation restored all 28 focused tests. Neither overlay changed the candidate commits. The judge must account for the difference between production coupling and test-only adaptation.

On the DeepSeek mapping and JSON snapshot, each CSV/dotenv pair passed six focused extraction tests and all eleven applicable binary tests. All six mapping-to-CSV/dotenv pairing runs passed with the native JSON parser and the documented test-only registry adjustment on Hy4.

| Mapping | DeepSeek JSON | Hy4 JSON | Kimi JSON |
| --- | --- | --- | --- |
| DeepSeek | 6 focused extract and 11 CLI pass | Production and test compilation blocked by `SegmentBudget` and test default limits constant | 6 focused extract and 11 CLI pass with test-only error trait |
| Hy4 | 11 CLI pass. Test compilation needs a `ParseLimits::default()` test adapter | 33 focused extract and 11 CLI pass after isolating absent-registry test | 28 focused extract and 11 CLI pass with absent-registry adjustment and test-only error trait |
| Kimi | 9 focused extract and 11 CLI pass | Production and test compilation blocked by `SegmentBudget` and test default limits constant | 9 focused extract and 11 CLI pass |

JSON swaps used the Hy4 CSV/dotenv pair. Only adjacent parser files and mechanical registration or test-only overlays changed in the worktrees. Each isolated binary run filtered the positive NUSS case because those snapshots preceded CLI registration.

## Independent candidate decision

Gemini 4 Neon medium evaluated all candidates on `00881b4`, with the shared baseline and matrix above. Performance received no score because runtime latency, throughput, and peak memory were unmeasured. The remaining documented weights were normalized equally for each candidate.

| Component | Independent selection | Normalized scores and result |
| --- | --- | --- |
| CIF | `b3a897f`, integrated as `77de8e3` | 9.39 vs 8.72. Selected implementation suppresses repeated overlapping CIF interpretations and preserves a valid candidate after a failed checksum. |
| Personal NIF | `aaa444b`, integrated as `3f242c0` | 9.39 vs 9.22. Checked range arithmetic and stronger fused-chain coverage. |
| Mapping | `8e34e89` as correction input | 7.86 vs 7.00 among streaming options. `cf33036` rejected for materializing the full file before scan and breaking early consumer stop. No unmodified mapping qualifies for integration. |
| JSON | `f21c0c7` parser only, integrated as `5d8bb46` | 9.50 vs 8.78. `7fce8aa` rejected for production coupling to a non-contract type and intermediate decoded storage without wiping. `f3fa9d9` charges escape metadata across the whole file rather than per live segment. |
| CSV | `7a51059`, integrated as `e6435e4` | 9.39 vs 8.94. Correctly distinguishes an artificial byte cap splitting CRLF from malformed true EOF. |
| Dotenv | `df588c2`, integrated as `8378c78` | 9.28 vs 8.61. Commits values at the validated line boundary, including inline comments, and handles split CRLF. |

The mandatory mapping correction `b440a8f` was integrated as `b9cf858`. A fresh Gemini 4 Neon medium reviewer qualified the mapping on `b9cf858`, independently reproducing 340 unfiltered workspace tests and confirming wiping, exact limits, source validation, and consumer stop. Coordinator completed all four workspace gates and four frozen parser overlay tests at that revision. Two follow-up regressions cover geometric checkpoint growth clamped to the actual cap and rejection of off-boundary original mapping requests in unchanged UTF-8. Formatting, locked Clippy, locked build, and the unfiltered 342-test suite passed after those changes.

Coordinator commit `29ce564` registers CIF, NIF and NUSS with their thresholds and adds their counts to totals. The three count rows are rendered when nonzero, preserving the existing summary layout for other files. The focused binary verified NUSS detection and mutation rejection and the CIF/NIF difference at the High threshold. Format, locked Clippy, locked build, and the 287 currently applicable workspace tests passed. Eleven structured cases were filtered at this intermediate revision, including nine CLI cases and two fixture tests. Re-run the unfiltered suite after mapping integration.

The distinct failures found in candidate comparison include premature dotenv commits, incorrect CSV truncation status, unbounded live decoded segments, non-contract JSON coupling, and cross-segment metadata charging. OpenCode and Antigravity quota deltas, comparable elapsed candidate time, and observed resource differences remain unmeasured.

## Final review round one

The three independent roles reviewed clean `e28884d`. DeepSeek V4.1 Flash low reproduced all 342 tests, formatting, Clippy, locked build, and the frozen artifact hashes. Gemini 4 Neon medium independently validated T08.1–T08.8 and K/L/M with synthetic inputs, original byte spans, marker privacy, and per-file reason counting on combined truncation, syntax, depth, and result-budget failures. DeepSeek V4.1 Flash max confirmed mapping bounds and wiping and found two runtime edge cases, missing permanent corpus/structured span coverage, and an assertion helper that skipped new count rows.

The bilingual README patch `92d1f5c` was integrated as `dc46ce0`. The author verified the relative links and ran 18 synthetic CLI checks. Coordinator commit `d2556b8` also updated both CLI help screens and made two runtime corrections. An ordinary space can separate a grouped NUSS from an adjacent multi-digit number or complete grouped NUSS, retaining the protection against single-digit extensions. Dotenv accepts LF and CRLF, and a lone CR produces a syntax error. Its already validated fields remain in the summary and its provisional field is discarded.

On `d2556b8`, formatting, locked Clippy, build, and 344 unfiltered tests passed. A binary probe observed two adjacent grouped NUSS findings with exit 0. A separate dotenv probe retained one earlier finding, gave a structured syntax warning, and exited 3. Permanent detection-corpus and structured span tests plus count assertions are assigned and still pending independent recheck.

## Final review round two

The permanent test patch `7645064` was integrated as `3d56c7c`. Commit `224af45` shares a single reference sink across the parser tests. The frozen corpus, labels, and adapter source are unchanged. Standard workspace tests now check all 39 tax identifier fixtures and 71 expected findings, the public scanning and source mapping pipeline on 13 structured fixtures, per-detector CLI counts, and all four parser comparison cases.

DeepSeek V4.1 Flash low independently verified formatting, locked Clippy, locked build, 350 tests with no failures or skips, README links, and CLI help on `224af45`. DeepSeek V4.1 Flash max rechecked the four findings, independently exercised the grouped NUSS and lone-CR dotenv corrections in the CLI, and found no regressions. The separate DeepSeek V4.1 Flash high black-box recheck failed twice at provider startup because account authentication was unavailable. The user authorized a fresh Gemini 4 Neon medium validator, which passed the recheck on `408a2dd`. The diff from `224af45` contained only this report.

| Criterion | Evidence on reviewed snapshots | Status |
| --- | --- | --- |
| T08.1 | Documented variant mapping, Unicode boundaries, and overlap. Independent original black-box review and permanent exact-span DNI/NIE/CIF/K/L/M corpus checks pass. | PASS |
| T08.2 | All three CIF control classes and K/L/M coverage and severity pass independent original black-box review and final corpus and attribution rechecks. | PASS |
| T08.3 | The final validator passed 35 binary probes for codes, serial and checksum boundaries, mutations, grouped adjacency, and longer digit chains. | PASS |
| T08.4 | Headings, paragraphs, fenced text, direct/nested paths, and privacy pass the original black-box review and current workspace suite. | PASS |
| T08.5 | Quoted delimiters, multiline fields, and malformed partial handling pass independent binary and current parser checks. | PASS |
| T08.6 | Nested values, original escape ranges, malformed tails, and depth boundaries pass independent binary, pipeline, and parser checks. | PASS |
| T08.7 | The final validator passed 21 binary probes for naming, quotes, comments, lone CR, split CRLF at the byte cap, retention, privacy, and exit precedence. | PASS |
| T08.8 | Independent original-byte and isolation probes passed. Permanent public structured pipeline and parser comparisons enforce those results on the current reviewed code. | PASS |

The final validator also reproduced the five repository quick-start examples and verified the independent CIF, NIF, and NUSS counts and severity thresholds. Input hashes matched before and after the probes. The mechanical, privacy, and black-box evidence together satisfy the T00 Definition of Done for T08. Hosted CI remains a separate check on the pull request.

## Competition assessment

The additional candidates exposed distinct defects in truncation, per-segment limits, plaintext lifetime, and source mapping. They provided independent alternatives that kept the structured scan streaming and eliminated parser coupling. CIF, CSV, and dotenv also had simpler candidates that preserved the required behavior. The selected mapping still required one correction after candidate comparison, followed by one integrated review correction round.

These results support retaining competing candidates for critical work. To evaluate the cost of the same approach on high-risk components, record comparable elapsed time, provider quota deltas, and allocation measurements in future comparisons. This run established the benefit in defects found and complexity avoided. Its cost and performance difference were unmeasured.
