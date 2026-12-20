#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg(any(windows, unix))]

mod common;

use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use common::{RunOutput, Summary, TempDir, assert_bytes_unchanged, run_veilrag, workspace_fixture};

const PARENT_MARKER: &str = "SYNTH_PARENT_MARKER_ISSUE12_C4E1";
const FILENAME_MARKER: &str = "SYNTH_FILENAME_MARKER_ISSUE12_A7B2";
const CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_ISSUE12_F3D4";
const DNI_VALUE: &str = "12345678Z";
const DNI_FIXTURE: &str = "tests/corpus/dni/valid.txt";
const WARNING_SYNTAX: &str = "Warning: incomplete scan - structured syntax error.\n";
const WARNING_UNSUPPORTED: &str = "Warning: incomplete scan - unsupported file.\n";

#[derive(Clone, Copy)]
enum CaseKind {
    Json,
    Csv,
    Env,
    DotenvTxt,
    DotenvMd,
    TxtControl,
    Unsupported,
}

impl CaseKind {
    fn id(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Env => "env",
            Self::DotenvTxt => "dotenv_txt",
            Self::DotenvMd => "dotenv_md",
            Self::TxtControl => "txt_control",
            Self::Unsupported => "unsupported_control",
        }
    }

    fn name_parts(self) -> (String, &'static str) {
        match self {
            Self::Json => (format!("{FILENAME_MARKER}_doc"), ".json"),
            Self::Csv => (format!("{FILENAME_MARKER}_doc"), ".csv"),
            Self::Env => (format!("{FILENAME_MARKER}_doc"), ".env"),
            Self::DotenvTxt => (format!(".env.{FILENAME_MARKER}_doc"), ".txt"),
            Self::DotenvMd => (format!(".env.{FILENAME_MARKER}_doc"), ".md"),
            Self::TxtControl => (format!("{FILENAME_MARKER}_doc"), ".txt"),
            Self::Unsupported => (format!("{FILENAME_MARKER}_doc"), ".bin"),
        }
    }
}

#[derive(Clone, Copy)]
enum NameVariant {
    Ordinary,
    NonUnicode,
}

impl NameVariant {
    fn id(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::NonUnicode => "non_unicode",
        }
    }
}

#[derive(Clone, Copy)]
enum ScanTarget {
    DirectFile,
    Directory,
}

impl ScanTarget {
    fn id(self) -> &'static str {
        match self {
            Self::DirectFile => "file",
            Self::Directory => "directory",
        }
    }
}

fn dni_marker() -> Result<String, Box<dyn Error>> {
    let bytes = workspace_fixture(DNI_FIXTURE)?;
    assert!(bytes == b"ID 12345678Z", "unexpected DNI fixture bytes");
    Ok(String::from_utf8(bytes)?)
}

fn ordinary_name(prefix: &str, suffix: &str) -> OsString {
    OsString::from(format!("{prefix}A{suffix}"))
}

#[cfg(windows)]
fn non_unicode_name(prefix: &str, suffix: &str) -> OsString {
    use std::os::windows::ffi::OsStringExt;

    let mut units: Vec<u16> = prefix.encode_utf16().collect();
    units.push(0xD800);
    units.extend(suffix.encode_utf16());
    OsString::from_wide(&units)
}

#[cfg(unix)]
fn non_unicode_name(prefix: &str, suffix: &str) -> OsString {
    use std::os::unix::ffi::OsStringExt;

    let mut bytes = prefix.as_bytes().to_vec();
    bytes.push(0xFF);
    bytes.extend_from_slice(suffix.as_bytes());
    OsString::from_vec(bytes)
}

fn file_name(kind: CaseKind, variant: NameVariant) -> OsString {
    let (prefix, suffix) = kind.name_parts();
    assert!(prefix.is_ascii(), "fixture prefix must be ASCII");
    assert!(suffix.is_ascii(), "fixture suffix must be ASCII");
    let name = match variant {
        NameVariant::Ordinary => ordinary_name(&prefix, suffix),
        NameVariant::NonUnicode => non_unicode_name(&prefix, suffix),
    };
    match variant {
        NameVariant::Ordinary => assert!(
            name.to_str().is_some(),
            "ordinary fixture name unexpectedly invalid Unicode"
        ),
        NameVariant::NonUnicode => assert!(
            name.to_str().is_none(),
            "non-Unicode fixture name unexpectedly valid Unicode"
        ),
    }
    name
}

fn contents(kind: CaseKind, dni: &str) -> Vec<u8> {
    let text = match kind {
        CaseKind::Json => format!("[\"{CONTENT_MARKER}\", \"{dni}\"]\n"),
        CaseKind::Csv => format!("\"{CONTENT_MARKER} {dni}\"\n"),
        CaseKind::Env => format!("# {CONTENT_MARKER}\nVALUE=\"{CONTENT_MARKER} {dni}\"\n"),
        CaseKind::DotenvTxt => format!("# {dni} {CONTENT_MARKER}\nCLEAN=\"ok\"\n"),
        CaseKind::DotenvMd => format!("# {CONTENT_MARKER}\nBARE_KEY\n"),
        CaseKind::TxtControl | CaseKind::Unsupported => format!("{CONTENT_MARKER} {dni}\n"),
    };
    text.into_bytes()
}

fn expected_result(kind: CaseKind) -> (i32, String, &'static str) {
    match kind {
        CaseKind::Json | CaseKind::Csv | CaseKind::Env | CaseKind::TxtControl => (
            1,
            Summary {
                discovered: 1,
                analyzed: 1,
                dni: 1,
                total: 1,
                ..Summary::complete()
            }
            .render(),
            "",
        ),
        CaseKind::DotenvTxt => (
            0,
            Summary {
                discovered: 1,
                analyzed: 1,
                ..Summary::complete()
            }
            .render(),
            "",
        ),
        CaseKind::DotenvMd => (
            3,
            Summary {
                discovered: 1,
                analyzed: 0,
                review: 1,
                ..Summary::incomplete()
            }
            .render(),
            WARNING_SYNTAX,
        ),
        CaseKind::Unsupported => (
            3,
            Summary {
                discovered: 1,
                analyzed: 0,
                review: 1,
                unsupported: 1,
                ..Summary::incomplete()
            }
            .render(),
            WARNING_UNSUPPORTED,
        ),
    }
}

fn assert_no_markers(case_id: &str, channel: &str, rendered: &str, markers: &[&str]) {
    for (index, marker) in markers.iter().enumerate() {
        assert!(
            !rendered.contains(marker),
            "sensitive marker disclosed in case={case_id} channel={channel} marker_index={index}"
        );
    }
}

fn assert_scan_result(
    case_id: &str,
    output: &RunOutput,
    expected_code: i32,
    expected_stdout: &str,
    expected_stderr: &str,
    path_texts: &[&str],
) {
    assert!(
        output.code == Some(expected_code),
        "unexpected exit code in case={case_id}"
    );
    let mut markers = vec![PARENT_MARKER, FILENAME_MARKER, CONTENT_MARKER, DNI_VALUE];
    markers.extend(path_texts.iter().copied().filter(|text| !text.is_empty()));
    assert_no_markers(case_id, "stdout", &output.stdout, &markers);
    assert_no_markers(case_id, "stderr", &output.stderr, &markers);
    assert!(
        output.stdout == expected_stdout,
        "unexpected output in case={case_id} channel=stdout"
    );
    assert!(
        output.stderr == expected_stderr,
        "unexpected output in case={case_id} channel=stderr"
    );
}

type TreeSnapshot = Vec<(PathBuf, Option<Vec<u8>>)>;

fn collect_tree(
    root: &Path,
    directory: &Path,
    entries: &mut TreeSnapshot,
) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let relative = path.strip_prefix(root)?.to_path_buf();
        if entry.file_type()?.is_dir() {
            entries.push((relative, None));
            collect_tree(root, &path, entries)?;
        } else {
            entries.push((relative, Some(fs::read(&path)?)));
        }
    }
    Ok(())
}

fn snapshot_tree(root: &Path) -> Result<TreeSnapshot, Box<dyn Error>> {
    let mut entries = Vec::new();
    collect_tree(root, root, &mut entries)?;
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

fn assert_tree_unchanged(
    case_id: &str,
    before: &TreeSnapshot,
    root: &Path,
) -> Result<(), Box<dyn Error>> {
    let after = snapshot_tree(root)?;
    assert!(
        before == &after,
        "input tree names or bytes changed in case={case_id}"
    );
    Ok(())
}

fn exercise_case(
    case_id: &str,
    kind: CaseKind,
    variant: NameVariant,
    target: ScanTarget,
) -> Result<(), Box<dyn Error>> {
    let dni = dni_marker()?;
    let bytes = contents(kind, &dni);
    let temp = TempDir::new(case_id)?;
    let parent = temp.create_dir(PARENT_MARKER)?;
    let expected_name = file_name(kind, variant);
    let path = parent.join(&expected_name);
    fs::write(&path, &bytes)?;
    let entries = fs::read_dir(&parent)?.collect::<Result<Vec<_>, _>>()?;
    assert!(
        entries.len() == 1 && entries[0].file_name() == expected_name,
        "filesystem did not preserve the fixture name in case={case_id}"
    );
    let scan_root = match target {
        ScanTarget::DirectFile => path.clone(),
        ScanTarget::Directory => parent,
    };
    let before = snapshot_tree(temp.path())?;

    let output = run_veilrag(
        [
            OsString::from("scan"),
            OsString::from("--fail-on"),
            OsString::from("high"),
            scan_root.as_os_str().to_os_string(),
        ],
        None,
    )?;
    let (expected_code, expected_stdout, expected_stderr) = expected_result(kind);
    let root_text = scan_root.to_string_lossy().into_owned();
    let file_text = path.to_string_lossy().into_owned();
    assert_scan_result(
        case_id,
        &output,
        expected_code,
        &expected_stdout,
        expected_stderr,
        &[&root_text, &file_text],
    );
    assert_bytes_unchanged(case_id, &path, &bytes)?;
    assert_tree_unchanged(case_id, &before, temp.path())?;
    Ok(())
}

fn run_matrix(kind: CaseKind) -> Result<(), Box<dyn Error>> {
    for variant in [NameVariant::Ordinary, NameVariant::NonUnicode] {
        for target in [ScanTarget::DirectFile, ScanTarget::Directory] {
            let case_id = format!("{}_{}_{}", kind.id(), variant.id(), target.id());
            exercise_case(&case_id, kind, variant, target)?;
        }
    }
    Ok(())
}

#[test]
fn json_non_unicode_name_matches_ordinary_file_and_directory_scan() -> Result<(), Box<dyn Error>> {
    run_matrix(CaseKind::Json)
}

#[test]
fn csv_non_unicode_name_matches_ordinary_file_and_directory_scan() -> Result<(), Box<dyn Error>> {
    run_matrix(CaseKind::Csv)
}

#[test]
fn env_non_unicode_name_matches_ordinary_file_and_directory_scan() -> Result<(), Box<dyn Error>> {
    run_matrix(CaseKind::Env)
}

#[test]
fn dotenv_precedence_txt_non_unicode_name_matches_ordinary_file_and_directory_scan()
-> Result<(), Box<dyn Error>> {
    run_matrix(CaseKind::DotenvTxt)
}

#[test]
fn dotenv_precedence_md_non_unicode_name_matches_ordinary_file_and_directory_scan()
-> Result<(), Box<dyn Error>> {
    run_matrix(CaseKind::DotenvMd)
}

#[test]
fn plain_txt_dni_control_matches_for_ordinary_and_non_unicode_names() -> Result<(), Box<dyn Error>>
{
    run_matrix(CaseKind::TxtControl)
}

#[test]
fn unsupported_extension_control_stays_unsupported_for_ordinary_and_non_unicode_names()
-> Result<(), Box<dyn Error>> {
    run_matrix(CaseKind::Unsupported)
}
