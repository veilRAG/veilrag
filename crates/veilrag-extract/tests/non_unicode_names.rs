//! Regression coverage for issue #12: ASCII extension classification and
//! dotenv-name precedence must not require the whole native filename to be
//! valid Unicode.
//!
//! Native non-Unicode names are built with the platform representation:
//! - Windows: `OsString::from_wide` with an unpaired UTF-16 surrogate
//!   (`0xD800`). NTFS accepts ill-formed UTF-16 path units while `OsStr::to_str`
//!   rejects them. Network shares, redirected drives or other Windows
//!   filesystems that enforce well-formed UTF-16 may reject creation; the test
//!   reports the case as a representability failure instead of skipping.
//! - Unix: `OsString::from_vec` with the invalid UTF-8 byte `0xFF`. Linux
//!   ext4/tmpfs accept it while `OsStr::to_str` rejects it. Filesystems or
//!   mounts that enforce UTF-8 names may reject creation; the test reports the
//!   case instead of skipping.
//! - Other targets: standard-library `OsStringExt` does not expose ill-formed
//!   native names, so this file is compiled out there. That is a documented
//!   platform coverage limitation. Path length limits (`MAX_PATH`, `NAME_MAX`)
//!   are not exercised because every synthetic name is short.
#![cfg(any(unix, windows))]
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};

use common::TestDir;
use veilrag_extract::{
    ExtractionConfig, ExtractionOutcome, StructuredError, StructuredFormat, StructuredSegment,
    TraversalBudget, TraversalReport, extract_file, parse_structured, traverse_root,
};

const MARKER: &str = "12345678Z";
const PRIVACY_TOKEN: &str = "SYNTH_ISSUE12";
const PARENT_MARKER: &str = "SYNTH_PARENT_ISSUE12";

#[cfg(windows)]
mod native_names {
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    pub fn ordinary(prefix: &str, suffix: &str) -> OsString {
        from_unit(prefix, 0x0041, suffix)
    }

    pub fn non_unicode(prefix: &str, suffix: &str) -> OsString {
        from_unit(prefix, 0xD800, suffix)
    }

    fn from_unit(prefix: &str, unit: u16, suffix: &str) -> OsString {
        let units: Vec<u16> = prefix
            .encode_utf16()
            .chain([unit])
            .chain(suffix.encode_utf16())
            .collect();
        OsString::from_wide(&units)
    }

    pub fn is_non_unicode(name: &OsStr) -> bool {
        name.to_str().is_none()
            && name
                .encode_wide()
                .any(|unit| (0xD800..=0xDFFF).contains(&unit))
    }
}

#[cfg(unix)]
mod native_names {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    pub fn ordinary(prefix: &str, suffix: &str) -> OsString {
        from_byte(prefix, b'A', suffix)
    }

    pub fn non_unicode(prefix: &str, suffix: &str) -> OsString {
        from_byte(prefix, 0xFF, suffix)
    }

    fn from_byte(prefix: &str, byte: u8, suffix: &str) -> OsString {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(prefix.as_bytes());
        bytes.push(byte);
        bytes.extend_from_slice(suffix.as_bytes());
        OsString::from_vec(bytes)
    }

    pub fn is_non_unicode(name: &OsStr) -> bool {
        name.to_str().is_none() && name.as_bytes().contains(&0xFF)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NameKind {
    Ordinary,
    NativeNonUnicode,
}

impl NameKind {
    const ALL: [Self; 2] = [Self::Ordinary, Self::NativeNonUnicode];

    fn label(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::NativeNonUnicode => "native_non_unicode",
        }
    }
}

fn native_name(kind: NameKind, prefix: &str, suffix: &str) -> OsString {
    match kind {
        NameKind::Ordinary => native_names::ordinary(prefix, suffix),
        NameKind::NativeNonUnicode => native_names::non_unicode(prefix, suffix),
    }
}

fn assert_native_name_representation(case_id: &str, kind: NameKind, name: &OsStr) {
    match kind {
        NameKind::Ordinary => assert!(
            name.to_str().is_some(),
            "{case_id}: ordinary native name must convert to str"
        ),
        NameKind::NativeNonUnicode => assert!(
            name.to_str().is_none() && native_names::is_non_unicode(name),
            "{case_id}: native non-Unicode name must preserve an ill-formed unit"
        ),
    }
}

fn sorted_entries(root: &Path) -> Result<Vec<OsString>, Box<dyn Error>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(root)? {
        names.push(entry?.file_name());
    }
    names.sort();
    Ok(names)
}

struct Fixture {
    _dir: TestDir,
    root: PathBuf,
    path: PathBuf,
    entries_before: Vec<OsString>,
}

fn create_single_file_case(
    case_id: &str,
    kind: NameKind,
    prefix: &str,
    suffix: &str,
    content: &[u8],
) -> Result<Fixture, Box<dyn Error>> {
    let name = native_name(kind, prefix, suffix);
    assert_native_name_representation(case_id, kind, &name);
    let dir = TestDir::new()?;
    let root = dir.create_dir(PARENT_MARKER)?;
    let path = root.join(&name);
    fs::write(&path, content).map_err(|error| {
        format!("{case_id}: native filename is not representable on this filesystem ({error})")
    })?;
    assert_eq!(
        path.file_name(),
        Some(name.as_os_str()),
        "{case_id}: path construction changed the native filename"
    );
    let entries_before = sorted_entries(&root)?;
    assert_eq!(
        entries_before,
        vec![name],
        "{case_id}: filesystem normalized or rejected the native filename"
    );
    Ok(Fixture {
        _dir: dir,
        root,
        path,
        entries_before,
    })
}

fn assert_unchanged(
    case_id: &str,
    root: &Path,
    path: &Path,
    content: &[u8],
    entries_before: &[OsString],
) -> Result<(), Box<dyn Error>> {
    assert_eq!(
        fs::read(path)?,
        content,
        "{case_id}: extraction modified input bytes"
    );
    assert_eq!(
        sorted_entries(root)?.as_slice(),
        entries_before,
        "{case_id}: extraction changed directory entries"
    );
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct ObservedSegment {
    text: String,
    source: Range<usize>,
    mapped: Option<Range<usize>>,
}

fn segment(text: &str, source: Range<usize>) -> ObservedSegment {
    ObservedSegment {
        text: text.to_owned(),
        mapped: Some(source.clone()),
        source,
    }
}

fn parse_segments(
    format: StructuredFormat,
    source: &str,
) -> (Result<(), StructuredError>, Vec<ObservedSegment>) {
    let mut segments = Vec::new();
    let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
        let len = segment.as_str().len();
        segments.push(ObservedSegment {
            text: segment.as_str().to_owned(),
            source: segment.source_range(),
            mapped: segment.map_range(0..len),
        });
        Ok(())
    };
    let result = parse_structured(format, source, false, &mut consumer);
    (result, segments)
}

fn assert_expected_parse(
    case_id: &str,
    parse_result: Result<(), StructuredError>,
    expected_error: Option<StructuredError>,
) -> Result<(), Box<dyn Error>> {
    match expected_error {
        Some(error) => assert_eq!(
            parse_result,
            Err(error),
            "{case_id}: expected structured syntax failure"
        ),
        None => {
            if let Err(error) = parse_result {
                return Err(format!("{case_id}: structured parse failed: {error:?}").into());
            }
        }
    }
    Ok(())
}

fn assert_segments(
    case_id: &str,
    source: &str,
    actual: &[ObservedSegment],
    expected: &[ObservedSegment],
) {
    assert_eq!(
        actual, expected,
        "{case_id}: structured segment content or span mismatch"
    );
    for observed in actual {
        assert_eq!(
            source.get(observed.source.clone()),
            Some(observed.text.as_str()),
            "{case_id}: source range must slice to the decoded segment"
        );
        assert_eq!(
            observed.mapped.as_ref(),
            Some(&observed.source),
            "{case_id}: mapped range must match the original source range"
        );
    }
}

fn assert_outcome_private(case_id: &str, outcome: &ExtractionOutcome, prefix: &str, suffix: &str) {
    let debug = format!("{outcome:?}");
    let display = format!("{outcome}");
    for token in [MARKER, PRIVACY_TOKEN, PARENT_MARKER, prefix, suffix] {
        assert!(
            !debug.contains(token),
            "{case_id}: outcome Debug disclosed a protected token"
        );
        assert!(
            !display.contains(token),
            "{case_id}: outcome Display disclosed a protected token"
        );
    }
}

fn assert_report_private(case_id: &str, report: &TraversalReport) {
    let debug = format!("{report:?}");
    for token in [MARKER, PRIVACY_TOKEN, PARENT_MARKER] {
        assert!(
            !debug.contains(token),
            "{case_id}: report Debug disclosed a protected token"
        );
    }
}

fn assert_structured_outcome<'a>(
    case_id: &str,
    outcome: &'a ExtractionOutcome,
    expected_format: StructuredFormat,
    expected_text: &str,
) -> Result<&'a str, Box<dyn Error>> {
    match outcome {
        ExtractionOutcome::Structured { text, format } => {
            assert_eq!(
                *format, expected_format,
                "{case_id}: structured grammar selection mismatch"
            );
            assert_eq!(
                text.as_str(),
                expected_text,
                "{case_id}: extracted structured text changed"
            );
            assert_eq!(
                text.as_bytes(),
                expected_text.as_bytes(),
                "{case_id}: extracted structured bytes changed"
            );
            assert!(
                outcome.is_complete(),
                "{case_id}: complete structured extraction must be complete"
            );
            assert!(
                !outcome.is_incomplete(),
                "{case_id}: complete structured extraction cannot be incomplete"
            );
            Ok(text.as_str())
        }
        other => Err(format!(
            "{case_id}: expected complete Structured({expected_format:?}), got {other}"
        )
        .into()),
    }
}

fn assert_clean_supported_report(case_id: &str, report: &TraversalReport, directory_root: bool) {
    let signals = report.signals();
    assert!(
        !signals.truncated_file,
        "{case_id}: unexpected truncated signal"
    );
    assert!(
        !signals.unreadable_file,
        "{case_id}: unexpected unreadable signal"
    );
    assert!(
        !signals.unsupported_file,
        "{case_id}: unexpected unsupported signal"
    );
    assert!(
        !signals.rejected_link,
        "{case_id}: unexpected rejected_link signal"
    );
    assert!(
        !signals.skipped_non_regular,
        "{case_id}: unexpected skipped_non_regular signal"
    );
    assert!(
        !signals.directory_read_failure,
        "{case_id}: unexpected directory_read_failure signal"
    );
    assert!(
        !signals.containment_violation,
        "{case_id}: unexpected containment_violation signal"
    );
    assert!(
        !signals.directory_cycle,
        "{case_id}: unexpected directory_cycle signal"
    );
    assert!(
        !signals.max_files_exceeded,
        "{case_id}: unexpected max_files_exceeded signal"
    );
    assert!(
        !signals.max_depth_exceeded,
        "{case_id}: unexpected max_depth_exceeded signal"
    );
    assert!(
        !signals.max_directory_entries_exceeded,
        "{case_id}: unexpected max_directory_entries_exceeded signal"
    );
    assert!(signals.is_complete(), "{case_id}: signals must be complete");
    assert!(
        report.is_complete(),
        "{case_id}: supported traversal must be complete"
    );
    assert!(
        !report.is_incomplete(),
        "{case_id}: supported traversal cannot be incomplete"
    );

    let expected_directories = if directory_root { 1 } else { 0 };
    let expected_entries = if directory_root { 1 } else { 0 };
    let counters = report.counters();
    assert_eq!(
        counters.files_discovered(),
        1,
        "{case_id}: files_discovered"
    );
    assert_eq!(counters.files_extracted(), 1, "{case_id}: files_extracted");
    assert_eq!(counters.files_empty(), 0, "{case_id}: files_empty");
    assert_eq!(counters.files_truncated(), 0, "{case_id}: files_truncated");
    assert_eq!(
        counters.files_unreadable(),
        0,
        "{case_id}: files_unreadable"
    );
    assert_eq!(
        counters.files_unsupported(),
        0,
        "{case_id}: files_unsupported"
    );
    assert_eq!(counters.files_analyzed(), 1, "{case_id}: files_analyzed");
    assert_eq!(
        counters.files_discovered(),
        counters.files_extracted()
            + counters.files_empty()
            + counters.files_truncated()
            + counters.files_unreadable()
            + counters.files_unsupported(),
        "{case_id}: discovered totals must reconcile"
    );
    assert_eq!(
        counters.files_analyzed(),
        counters.files_extracted() + counters.files_empty(),
        "{case_id}: analyzed totals must reconcile"
    );
    assert_eq!(
        counters.directories_visited(),
        expected_directories,
        "{case_id}: directories_visited"
    );
    assert_eq!(
        counters.directory_entries(),
        expected_entries,
        "{case_id}: directory_entries"
    );
    assert_eq!(
        counters.skipped_symlinks(),
        0,
        "{case_id}: skipped_symlinks"
    );
    assert_eq!(
        counters.skipped_non_regular(),
        0,
        "{case_id}: skipped_non_regular"
    );
    assert_eq!(
        counters.failed_directories(),
        0,
        "{case_id}: failed_directories"
    );
    assert_eq!(
        counters.rejected_directories(),
        0,
        "{case_id}: rejected_directories"
    );
    assert_eq!(counters.failed_entries(), 0, "{case_id}: failed_entries");
    assert_eq!(
        counters.skipped_over_depth(),
        0,
        "{case_id}: skipped_over_depth"
    );
    assert_eq!(
        counters.skipped_over_file_limit(),
        0,
        "{case_id}: skipped_over_file_limit"
    );
}

fn assert_plain_report(
    case_id: &str,
    report: &TraversalReport,
    expected_text: &str,
    directory_root: bool,
) -> Result<(), Box<dyn Error>> {
    assert_clean_supported_report(case_id, report, directory_root);
    let outcomes = report.outcomes();
    assert_eq!(
        outcomes.len(),
        1,
        "{case_id}: expected one traversal outcome"
    );
    match &outcomes[0] {
        ExtractionOutcome::Extracted(text) => {
            assert_eq!(
                text.as_str(),
                expected_text,
                "{case_id}: plain text traversal content changed"
            );
            assert_eq!(
                text.as_bytes(),
                expected_text.as_bytes(),
                "{case_id}: plain text traversal bytes changed"
            );
            assert!(
                outcomes[0].is_complete(),
                "{case_id}: plain text outcome must be complete"
            );
            assert_eq!(
                outcomes[0].extracted_text().map(|text| text.as_str()),
                Some(expected_text),
                "{case_id}: extracted_text accessor mismatch"
            );
        }
        other => {
            return Err(format!(
                "{case_id}: expected plain Extracted traversal outcome, got {other}"
            )
            .into());
        }
    }
    Ok(())
}

struct StructuredCase<'a> {
    case_id: &'a str,
    kind: NameKind,
    prefix: &'a str,
    suffix: &'a str,
    content: &'a str,
    expected_format: StructuredFormat,
    expected_error: Option<StructuredError>,
    expected_segments: &'a [ObservedSegment],
}

fn assert_structured_report(
    case: &StructuredCase<'_>,
    report: &TraversalReport,
    directory_root: bool,
) -> Result<(), Box<dyn Error>> {
    assert_clean_supported_report(case.case_id, report, directory_root);
    let outcomes = report.outcomes();
    assert_eq!(
        outcomes.len(),
        1,
        "{}: expected one traversal outcome",
        case.case_id
    );
    let text = assert_structured_outcome(
        case.case_id,
        &outcomes[0],
        case.expected_format,
        case.content,
    )?;
    let (parse_result, segments) = parse_segments(case.expected_format, text);
    assert_expected_parse(case.case_id, parse_result, case.expected_error)?;
    assert_segments(case.case_id, text, &segments, case.expected_segments);
    Ok(())
}

fn run_structured_case(case: &StructuredCase<'_>) -> Result<(), Box<dyn Error>> {
    let Fixture {
        _dir,
        root,
        path,
        entries_before,
    } = create_single_file_case(
        case.case_id,
        case.kind,
        case.prefix,
        case.suffix,
        case.content.as_bytes(),
    )?;

    let outcome = extract_file(&path, ExtractionConfig::default());
    assert_outcome_private(case.case_id, &outcome, case.prefix, case.suffix);
    let text =
        assert_structured_outcome(case.case_id, &outcome, case.expected_format, case.content)?;
    let (parse_result, segments) = parse_segments(case.expected_format, text);
    assert_expected_parse(case.case_id, parse_result, case.expected_error)?;
    assert_segments(case.case_id, text, &segments, case.expected_segments);
    assert_unchanged(
        case.case_id,
        &root,
        &path,
        case.content.as_bytes(),
        &entries_before,
    )?;

    let report = traverse_root(
        &root,
        ExtractionConfig::default(),
        TraversalBudget::default(),
    )?;
    assert_report_private(case.case_id, &report);
    assert_structured_report(case, &report, true)?;

    let single = traverse_root(
        &path,
        ExtractionConfig::default(),
        TraversalBudget::default(),
    )?;
    assert_report_private(case.case_id, &single);
    assert_structured_report(case, &single, false)?;

    assert_unchanged(
        case.case_id,
        &root,
        &path,
        case.content.as_bytes(),
        &entries_before,
    )?;
    Ok(())
}

fn assert_unsupported_report(
    case_id: &str,
    report: &TraversalReport,
    directory_root: bool,
) -> Result<(), Box<dyn Error>> {
    let signals = report.signals();
    assert!(
        signals.unsupported_file,
        "{case_id}: expected unsupported_file signal"
    );
    assert!(
        !signals.truncated_file,
        "{case_id}: unexpected truncated signal"
    );
    assert!(
        !signals.unreadable_file,
        "{case_id}: unexpected unreadable signal"
    );
    assert!(
        !signals.rejected_link,
        "{case_id}: unexpected rejected_link signal"
    );
    assert!(
        !signals.skipped_non_regular,
        "{case_id}: unexpected skipped_non_regular signal"
    );
    assert!(
        !signals.directory_read_failure,
        "{case_id}: unexpected directory_read_failure signal"
    );
    assert!(
        !signals.containment_violation,
        "{case_id}: unexpected containment_violation signal"
    );
    assert!(
        !signals.directory_cycle,
        "{case_id}: unexpected directory_cycle signal"
    );
    assert!(
        !signals.max_files_exceeded,
        "{case_id}: unexpected max_files_exceeded signal"
    );
    assert!(
        !signals.max_depth_exceeded,
        "{case_id}: unexpected max_depth_exceeded signal"
    );
    assert!(
        !signals.max_directory_entries_exceeded,
        "{case_id}: unexpected max_directory_entries_exceeded signal"
    );
    assert!(
        signals.is_incomplete(),
        "{case_id}: unsupported signal must be incomplete"
    );
    assert!(
        report.is_incomplete(),
        "{case_id}: unsupported traversal must be incomplete"
    );
    assert!(
        !report.is_complete(),
        "{case_id}: unsupported traversal cannot be complete"
    );

    let outcomes = report.outcomes();
    assert_eq!(
        outcomes.len(),
        1,
        "{case_id}: expected one traversal outcome"
    );
    assert_eq!(
        outcomes[0],
        ExtractionOutcome::Unsupported,
        "{case_id}: unsupported extension must remain Unsupported"
    );
    assert!(
        outcomes[0].is_incomplete(),
        "{case_id}: unsupported outcome must be incomplete"
    );
    assert_eq!(
        outcomes[0].text(),
        None,
        "{case_id}: unsupported text must be None"
    );

    let expected_directories = if directory_root { 1 } else { 0 };
    let expected_entries = if directory_root { 1 } else { 0 };
    let counters = report.counters();
    assert_eq!(
        counters.files_discovered(),
        1,
        "{case_id}: files_discovered"
    );
    assert_eq!(counters.files_extracted(), 0, "{case_id}: files_extracted");
    assert_eq!(counters.files_empty(), 0, "{case_id}: files_empty");
    assert_eq!(counters.files_truncated(), 0, "{case_id}: files_truncated");
    assert_eq!(
        counters.files_unreadable(),
        0,
        "{case_id}: files_unreadable"
    );
    assert_eq!(
        counters.files_unsupported(),
        1,
        "{case_id}: files_unsupported"
    );
    assert_eq!(counters.files_analyzed(), 0, "{case_id}: files_analyzed");
    assert_eq!(
        counters.directories_visited(),
        expected_directories,
        "{case_id}: directories_visited"
    );
    assert_eq!(
        counters.directory_entries(),
        expected_entries,
        "{case_id}: directory_entries"
    );
    assert_eq!(
        counters.skipped_symlinks(),
        0,
        "{case_id}: skipped_symlinks"
    );
    assert_eq!(
        counters.skipped_non_regular(),
        0,
        "{case_id}: skipped_non_regular"
    );
    assert_eq!(counters.failed_entries(), 0, "{case_id}: failed_entries");
    Ok(())
}

#[test]
fn issue12_json_csv_and_env_use_same_grammar_and_spans_for_native_non_unicode_names()
-> Result<(), Box<dyn Error>> {
    let json_content = r#"["12345678Z","SYNTH_ISSUE12"]"#;
    let csv_content = "\"12345678Z\",SYNTH_ISSUE12\n";
    let env_content = "ID=12345678Z\nNOTE=SYNTH_ISSUE12\n";

    for kind in NameKind::ALL {
        let name_label = kind.label();

        let json_case_id = format!("json_marker/{name_label}");
        let json_segments = [segment(MARKER, 2..11), segment(PRIVACY_TOKEN, 14..27)];
        run_structured_case(&StructuredCase {
            case_id: &json_case_id,
            kind,
            prefix: "doc",
            suffix: ".json",
            content: json_content,
            expected_format: StructuredFormat::Json,
            expected_error: None,
            expected_segments: &json_segments,
        })?;

        let csv_case_id = format!("csv_marker/{name_label}");
        let csv_segments = [segment(MARKER, 1..10), segment(PRIVACY_TOKEN, 12..25)];
        run_structured_case(&StructuredCase {
            case_id: &csv_case_id,
            kind,
            prefix: "doc",
            suffix: ".csv",
            content: csv_content,
            expected_format: StructuredFormat::Csv,
            expected_error: None,
            expected_segments: &csv_segments,
        })?;

        let env_case_id = format!("env_marker/{name_label}");
        let env_segments = [segment(MARKER, 3..12), segment(PRIVACY_TOKEN, 18..31)];
        run_structured_case(&StructuredCase {
            case_id: &env_case_id,
            kind,
            prefix: "doc",
            suffix: ".env",
            content: env_content,
            expected_format: StructuredFormat::Dotenv,
            expected_error: None,
            expected_segments: &env_segments,
        })?;
    }

    Ok(())
}

#[test]
fn issue12_dotenv_precedence_skips_comments_and_reports_syntax_for_native_non_unicode_names()
-> Result<(), Box<dyn Error>> {
    let comment_content = "# ID 12345678Z SYNTH_ISSUE12\nCLEAN=ok\n";
    let malformed_content = "BARE_KEY_SYNTH_ISSUE12\n";

    for kind in NameKind::ALL {
        let name_label = kind.label();

        for suffix in [".txt", ".md", ".json"] {
            let case_id = format!("dotenv_comment_{suffix}/{name_label}");
            let clean_segments = [segment("ok", 35..37)];
            run_structured_case(&StructuredCase {
                case_id: &case_id,
                kind,
                prefix: ".env.",
                suffix,
                content: comment_content,
                expected_format: StructuredFormat::Dotenv,
                expected_error: None,
                expected_segments: &clean_segments,
            })?;
        }

        for suffix in [".txt", ".md"] {
            let case_id = format!("dotenv_malformed_{suffix}/{name_label}");
            run_structured_case(&StructuredCase {
                case_id: &case_id,
                kind,
                prefix: ".env.",
                suffix,
                content: malformed_content,
                expected_format: StructuredFormat::Dotenv,
                expected_error: Some(StructuredError::Syntax),
                expected_segments: &[],
            })?;
        }
    }

    Ok(())
}

#[test]
fn issue12_plain_text_and_unsupported_controls_keep_native_non_unicode_name_behavior()
-> Result<(), Box<dyn Error>> {
    let plain_content = "ID 12345678Z SYNTH_ISSUE12\n";
    let unsupported_content = "ID 12345678Z SYNTH_ISSUE12\n";

    for kind in NameKind::ALL {
        let name_label = kind.label();

        let plain_case_id = format!("plain_txt/{name_label}");
        let Fixture {
            _dir,
            root,
            path,
            entries_before,
        } = create_single_file_case(
            &plain_case_id,
            kind,
            "plain",
            ".txt",
            plain_content.as_bytes(),
        )?;
        let outcome = extract_file(&path, ExtractionConfig::default());
        assert_outcome_private(&plain_case_id, &outcome, "plain", ".txt");
        match &outcome {
            ExtractionOutcome::Extracted(text) => {
                assert_eq!(
                    text.as_str(),
                    plain_content,
                    "{plain_case_id}: plain text content changed"
                );
                assert_eq!(
                    text.as_bytes(),
                    plain_content.as_bytes(),
                    "{plain_case_id}: plain text bytes changed"
                );
            }
            other => {
                return Err(format!(
                    "{plain_case_id}: expected plain Extracted outcome, got {other}"
                )
                .into());
            }
        }
        assert!(
            outcome.is_complete(),
            "{plain_case_id}: plain text extraction must be complete"
        );
        assert!(
            !outcome.is_incomplete(),
            "{plain_case_id}: plain text extraction cannot be incomplete"
        );
        assert_eq!(
            outcome.extracted_text().map(|text| text.as_str()),
            Some(plain_content),
            "{plain_case_id}: extracted_text accessor mismatch"
        );

        let report = traverse_root(
            &root,
            ExtractionConfig::default(),
            TraversalBudget::default(),
        )?;
        assert_report_private(&plain_case_id, &report);
        assert_plain_report(&plain_case_id, &report, plain_content, true)?;

        let single = traverse_root(
            &path,
            ExtractionConfig::default(),
            TraversalBudget::default(),
        )?;
        assert_report_private(&plain_case_id, &single);
        assert_plain_report(&plain_case_id, &single, plain_content, false)?;

        assert_unchanged(
            &plain_case_id,
            &root,
            &path,
            plain_content.as_bytes(),
            &entries_before,
        )?;

        let unsupported_case_id = format!("unsupported_bin/{name_label}");
        let Fixture {
            _dir,
            root,
            path,
            entries_before,
        } = create_single_file_case(
            &unsupported_case_id,
            kind,
            "doc",
            ".bin",
            unsupported_content.as_bytes(),
        )?;
        let outcome = extract_file(&path, ExtractionConfig::default());
        assert_outcome_private(&unsupported_case_id, &outcome, "doc", ".bin");
        assert_eq!(
            outcome,
            ExtractionOutcome::Unsupported,
            "{unsupported_case_id}: unsupported extension must stay Unsupported"
        );
        assert!(
            outcome.is_incomplete(),
            "{unsupported_case_id}: unsupported outcome must be incomplete"
        );
        assert_eq!(
            outcome.text(),
            None,
            "{unsupported_case_id}: unsupported text must be None"
        );

        let report = traverse_root(
            &root,
            ExtractionConfig::default(),
            TraversalBudget::default(),
        )?;
        assert_report_private(&unsupported_case_id, &report);
        assert_unsupported_report(&unsupported_case_id, &report, true)?;

        let single = traverse_root(
            &path,
            ExtractionConfig::default(),
            TraversalBudget::default(),
        )?;
        assert_report_private(&unsupported_case_id, &single);
        assert_unsupported_report(&unsupported_case_id, &single, false)?;

        assert_unchanged(
            &unsupported_case_id,
            &root,
            &path,
            unsupported_content.as_bytes(),
            &entries_before,
        )?;
    }

    Ok(())
}
