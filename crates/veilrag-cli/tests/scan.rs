#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::{OsStr, OsString};

use common::{RunOutput, Summary, TempDir, assert_bytes_unchanged, run_veilrag, workspace_fixture};

fn assert_result(
    output: &RunOutput,
    expected_stdout: &str,
    expected_code: i32,
    expected_stderr: &str,
) {
    assert_eq!(output.code, Some(expected_code), "unexpected exit code");
    assert_eq!(output.stderr, expected_stderr, "unexpected stderr");
    assert_eq!(output.stdout, expected_stdout, "unexpected stdout");
}

fn assert_output_private(output: &RunOutput, markers: &[&str]) {
    for (index, marker) in markers.iter().enumerate() {
        assert!(
            !output.stdout.contains(marker),
            "stdout disclosed marker index={index}"
        );
        assert!(
            !output.stderr.contains(marker),
            "stderr disclosed marker index={index}"
        );
    }
}

fn static_usage() -> Result<String, Box<dyn Error>> {
    let output = run_veilrag(["scan"], None)?;
    assert_eq!(
        output.code,
        Some(2),
        "unexpected exit code for missing path"
    );
    assert!(
        output.stdout.is_empty(),
        "expected empty stdout for missing path"
    );
    assert!(
        !output.stderr.trim().is_empty(),
        "expected static usage on stderr"
    );
    assert!(
        output.stderr.contains("Usage"),
        "expected usage text on stderr"
    );
    assert!(
        output.stderr.contains("scan"),
        "expected scan command in static usage"
    );
    Ok(output.stderr)
}

#[test]
fn help_flags_print_usage_to_stdout_and_exit_zero() -> Result<(), Box<dyn Error>> {
    let long = run_veilrag(["--help"], None)?;
    let short = run_veilrag(["-h"], None)?;

    for (flag, output) in [("--help", &long), ("-h", &short)] {
        assert_eq!(output.code, Some(0), "unexpected exit code for {flag}");
        assert!(output.stderr.is_empty(), "expected empty stderr for {flag}");
        assert!(
            output.stdout.contains("Usage"),
            "expected usage text on stdout for {flag}"
        );
        assert!(
            output.stdout.contains("scan"),
            "expected scan command in help for {flag}"
        );
    }
    assert_eq!(
        long.stdout, short.stdout,
        "help flags must print identical usage"
    );
    Ok(())
}

#[test]
fn scan_help_flags_print_scan_usage_to_stdout_and_exit_zero() -> Result<(), Box<dyn Error>> {
    let long = run_veilrag(["scan", "--help"], None)?;
    let short = run_veilrag(["scan", "-h"], None)?;

    for (flag, output) in [("scan --help", &long), ("scan -h", &short)] {
        assert_eq!(output.code, Some(0), "unexpected exit code for {flag}");
        assert!(output.stderr.is_empty(), "expected empty stderr for {flag}");
        assert!(
            output.stdout.contains("Usage"),
            "expected usage text on stdout for {flag}"
        );
        assert!(
            output.stdout.contains("scan"),
            "expected scan command in help for {flag}"
        );
    }
    assert_eq!(
        long.stdout, short.stdout,
        "scan help flags must print identical usage"
    );
    Ok(())
}

#[test]
fn scan_missing_path_prints_static_usage_and_exits_two() -> Result<(), Box<dyn Error>> {
    let usage = static_usage()?;
    let after_separator = run_veilrag(["scan", "--"], None)?;
    assert_result(&after_separator, "", 2, &usage);
    Ok(())
}

#[test]
fn scan_excess_arguments_print_static_usage_and_exit_two() -> Result<(), Box<dyn Error>> {
    let usage = static_usage()?;
    let temp = TempDir::new("excess-args")?;
    let valid = temp.write("valid.txt", b"ID 12345678Z")?;
    let path = valid.as_os_str();

    let extra = run_veilrag([OsStr::new("scan"), path, OsStr::new("extra")], None)?;
    assert_result(&extra, "", 2, &usage);

    let extra_after_separator = run_veilrag(
        [
            OsStr::new("scan"),
            OsStr::new("--"),
            path,
            OsStr::new("extra"),
        ],
        None,
    )?;
    assert_result(&extra_after_separator, "", 2, &usage);

    assert_bytes_unchanged("excess_args", &valid, b"ID 12345678Z")?;
    Ok(())
}

#[test]
fn scan_unknown_flags_print_static_usage_and_exit_two() -> Result<(), Box<dyn Error>> {
    let usage = static_usage()?;
    let temp = TempDir::new("unknown-flags")?;
    let valid = temp.write("valid.txt", b"ID 12345678Z")?;
    let path = valid.as_os_str();

    let before = run_veilrag([OsStr::new("scan"), OsStr::new("--bogus"), path], None)?;
    assert_result(&before, "", 2, &usage);

    let after = run_veilrag([OsStr::new("scan"), path, OsStr::new("--bogus")], None)?;
    assert_result(&after, "", 2, &usage);

    let short = run_veilrag([OsStr::new("scan"), OsStr::new("-x"), path], None)?;
    assert_result(&short, "", 2, &usage);

    assert_bytes_unchanged("unknown_flags", &valid, b"ID 12345678Z")?;
    Ok(())
}

#[test]
fn scan_double_dash_allows_dash_prefixed_path() -> Result<(), Box<dyn Error>> {
    let usage = static_usage()?;
    let temp = TempDir::new("dash-path")?;
    let content = b"ID 12345678Z";
    let dash_file = temp.write("-dash.txt", content)?;

    let without_separator = run_veilrag(["scan", "-dash.txt"], Some(temp.path()))?;
    assert_result(&without_separator, "", 2, &usage);

    let with_separator = run_veilrag(["scan", "--", "-dash.txt"], Some(temp.path()))?;
    let expected = Summary {
        discovered: 1,
        analyzed: 1,
        dni: 1,
        total: 1,
        ..Summary::complete()
    }
    .render();
    assert_result(&with_separator, &expected, 0, "");
    assert_bytes_unchanged("dash_path", &dash_file, content)?;
    Ok(())
}

#[test]
fn scan_invalid_root_prints_fixed_error_and_exits_two() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("invalid-root")?;
    let missing = temp.join("missing-root");
    let output = run_veilrag([OsStr::new("scan"), missing.as_os_str()], None)?;
    assert_result(&output, "", 2, "Error: invalid scan root.\n");
    Ok(())
}

#[test]
fn scan_ordinary_directory_root_spellings_and_relative_paths_preserve_inputs()
-> Result<(), Box<dyn Error>> {
    const PARENT_MARKER: &str = "SYNTH_ROOT_VARIANT_PARENT";
    const FILENAME_MARKER: &str = "SYNTH_ROOT_FILENAME";
    const ALPHA_MARKER: &str = "SYNTH_ROOT_ALPHA_CONTENT";
    const BETA_MARKER: &str = "SYNTH_ROOT_BETA_CONTENT";
    let temp = TempDir::new("root-variants")?;
    let parent = temp.create_dir(PARENT_MARKER)?;
    let root = parent.join("root");
    let alpha_bytes = b"ID 12345678Z\nSYNTH_ROOT_ALPHA_CONTENT";
    let beta_bytes = b"ID 00123456S\nSYNTH_ROOT_BETA_CONTENT";
    let alpha = temp.write(
        &format!("{PARENT_MARKER}/root/{FILENAME_MARKER}_alpha.txt"),
        alpha_bytes,
    )?;
    let beta = temp.write(
        &format!("{PARENT_MARKER}/root/nested/{FILENAME_MARKER}_beta.txt"),
        beta_bytes,
    )?;
    let expected = Summary {
        discovered: 2,
        analyzed: 2,
        dni: 2,
        total: 2,
        ..Summary::complete()
    }
    .render();
    let sep = std::path::MAIN_SEPARATOR;
    let relative = format!("{PARENT_MARKER}{sep}root");
    let repeated = {
        #[cfg(unix)]
        {
            Some((
                "repeated-separator",
                OsString::from(format!("{relative}//")),
            ))
        }
        #[cfg(not(unix))]
        {
            None
        }
    };
    let variants = [
        ("absolute", root.into_os_string()),
        ("relative", OsString::from(relative.clone())),
        (
            "trailing-separator",
            OsString::from(format!("{relative}{sep}")),
        ),
        ("dot-component", OsString::from(format!("{relative}{sep}."))),
        (
            "child-parent",
            OsString::from(format!("{relative}{sep}nested{sep}..")),
        ),
        (
            "parent-roundtrip",
            OsString::from(format!("{relative}{sep}..{sep}root")),
        ),
    ]
    .into_iter()
    .chain(repeated);
    let markers = [
        PARENT_MARKER,
        FILENAME_MARKER,
        ALPHA_MARKER,
        BETA_MARKER,
        "12345678Z",
        "00123456S",
    ];
    for (case_id, variant) in variants {
        let output = run_veilrag([OsString::from("scan"), variant], Some(temp.path()))?;
        assert_eq!(output.code, Some(0), "unexpected exit code case={case_id}");
        assert_eq!(output.stderr, "", "unexpected stderr case={case_id}");
        assert_eq!(output.stdout, expected, "unexpected stdout case={case_id}");
        assert_output_private(&output, &markers);
        assert_bytes_unchanged("root_variant_alpha", &alpha, alpha_bytes)?;
        assert_bytes_unchanged("root_variant_beta", &beta, beta_bytes)?;
    }
    Ok(())
}

#[test]
fn scan_root_paths_keep_real_filesystem_semantics_and_exit_two_path_free()
-> Result<(), Box<dyn Error>> {
    const PARENT_MARKER: &str = "SYNTH_FILE_ROOT_PARENT";
    const FILENAME_MARKER: &str = "SYNTH_FILE_ROOT_NAME";
    const CONTENT_MARKER: &str = "SYNTH_FILE_ROOT_CONTENT";
    let temp = TempDir::new("root-semantics")?;
    let parent = temp.create_dir(PARENT_MARKER)?;
    let root = parent.join("root");
    let bytes = b"ID 12345678Z\nSYNTH_FILE_ROOT_CONTENT";
    let file = temp.write(
        &format!("{PARENT_MARKER}/root/{FILENAME_MARKER}.txt"),
        bytes,
    )?;
    let markers = [PARENT_MARKER, FILENAME_MARKER, CONTENT_MARKER, "12345678Z"];
    let expected = Summary {
        discovered: 1,
        analyzed: 1,
        dni: 1,
        total: 1,
        ..Summary::complete()
    }
    .render();
    let output = run_veilrag([OsStr::new("scan"), file.as_os_str()], None)?;
    assert_result(&output, &expected, 0, "");
    assert_output_private(&output, &markers);
    assert_bytes_unchanged("file_root_valid", &file, bytes)?;

    let mut trailing = file.as_os_str().to_os_string();
    trailing.push(std::path::MAIN_SEPARATOR.to_string());
    let invalid = [
        ("trailing-separator", std::path::PathBuf::from(trailing)),
        ("dot-component", file.join(".")),
        ("parent-component", file.join("..")),
        ("child-component", file.join("child.txt")),
        (
            "missing-intermediate",
            root.join("missing")
                .join("..")
                .join(format!("{FILENAME_MARKER}.txt")),
        ),
        ("missing-directory", root.join("missing").join("..")),
    ];
    for (case_id, path) in invalid {
        let output = run_veilrag([OsStr::new("scan"), path.as_os_str()], None)?;
        assert_eq!(output.code, Some(2), "unexpected exit code case={case_id}");
        assert_eq!(
            output.stderr, "Error: invalid scan root.\n",
            "unexpected stderr case={case_id}"
        );
        assert_eq!(output.stdout, "", "unexpected stdout case={case_id}");
        assert_output_private(&output, &markers);
        assert_bytes_unchanged("file_root_invalid", &file, bytes)?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn scan_non_utf8_unix_root_names_are_preserved_and_private() -> Result<(), Box<dyn Error>> {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    fn non_utf8(bytes: &[u8]) -> OsString {
        let name = OsString::from_vec(bytes.to_vec());
        assert!(name.to_str().is_none());
        name
    }

    fn sorted_names(path: &std::path::Path) -> Result<Vec<OsString>, Box<dyn Error>> {
        let mut names: Vec<_> = std::fs::read_dir(path)?
            .map(|entry| entry.map(|value| value.file_name()))
            .collect::<Result<Vec<_>, _>>()?;
        names.sort();
        Ok(names)
    }

    const PARENT_MARKER: &str = "SYNTH_NON_UTF8_PARENT";
    let temp = TempDir::new("non-utf8-roots")?;
    let parent = temp.create_dir(PARENT_MARKER)?;
    let root_name = non_utf8(b"root_\xFF");
    let root = parent.join(&root_name);
    std::fs::create_dir(&root)?;
    let child_name = non_utf8(b"child_\xFE.txt");
    let child = root.join(&child_name);
    let dir_bytes = b"ID 12345678Z\nSYNTH_NON_UTF8_DIR_CONTENT";
    std::fs::write(&child, dir_bytes)?;
    let direct_name = non_utf8(b"direct_\xFF.txt");
    let direct = parent.join(&direct_name);
    let file_bytes = b"ID 00123456S\nSYNTH_NON_UTF8_FILE_CONTENT";
    std::fs::write(&direct, file_bytes)?;
    assert!(root.to_str().is_none());
    assert!(child.to_str().is_none());
    assert!(direct.to_str().is_none());
    let root_names_before = sorted_names(&root)?;
    let parent_names_before = sorted_names(&parent)?;
    assert_eq!(root_names_before, vec![child_name]);
    assert!(parent_names_before.contains(&root_name));
    assert!(parent_names_before.contains(&direct_name));

    let expected = Summary {
        discovered: 1,
        analyzed: 1,
        dni: 1,
        total: 1,
        ..Summary::complete()
    }
    .render();
    let dir_markers = [PARENT_MARKER, "SYNTH_NON_UTF8_DIR_CONTENT", "12345678Z"];
    let output = run_veilrag([OsStr::new("scan"), root.as_os_str()], None)?;
    assert_result(&output, &expected, 0, "");
    assert_output_private(&output, &dir_markers);
    assert_bytes_unchanged("non_utf8_dir_root", &child, dir_bytes)?;
    assert_eq!(sorted_names(&root)?, root_names_before);
    assert_eq!(sorted_names(&parent)?, parent_names_before);

    let file_markers = [
        PARENT_MARKER,
        "SYNTH_NON_UTF8_FILE_CONTENT",
        "00123456S",
        "12345678Z",
    ];
    let output = run_veilrag([OsStr::new("scan"), direct.as_os_str()], None)?;
    assert_result(&output, &expected, 0, "");
    assert_output_private(&output, &file_markers);
    assert_bytes_unchanged("non_utf8_file_root", &direct, file_bytes)?;
    assert_eq!(sorted_names(&root)?, root_names_before);
    assert_eq!(sorted_names(&parent)?, parent_names_before);
    Ok(())
}

#[cfg(unix)]
#[test]
fn scan_static_root_symlinks_are_rejected_with_path_free_exit_two() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::symlink;

    const OUTSIDE_MARKER: &str = "SYNTH_STATIC_OUTSIDE_PARENT";
    const SECRET_MARKER: &str = "SYNTH_STATIC_SECRET_CONTENT";
    const DIR_LINK_MARKER: &str = "SYNTH_STATIC_DIR_LINK";
    const FILE_LINK_MARKER: &str = "SYNTH_STATIC_FILE_LINK";
    let temp = TempDir::new("static-links")?;
    let outside = temp.create_dir(OUTSIDE_MARKER)?;
    let secret_bytes = b"ID 12345678Z\nSYNTH_STATIC_SECRET_CONTENT";
    let secret = temp.write(&format!("{OUTSIDE_MARKER}/secret.txt"), secret_bytes)?;
    let dir_link = temp.path().join(DIR_LINK_MARKER);
    symlink(&outside, &dir_link)?;
    let file_link = temp.path().join(FILE_LINK_MARKER);
    symlink(&secret, &file_link)?;
    let markers = [
        OUTSIDE_MARKER,
        SECRET_MARKER,
        DIR_LINK_MARKER,
        FILE_LINK_MARKER,
        "12345678Z",
    ];
    for (case_id, link) in [("directory", &dir_link), ("file", &file_link)] {
        let output = run_veilrag([OsStr::new("scan"), link.as_os_str()], None)?;
        assert_eq!(output.code, Some(2), "unexpected exit code case={case_id}");
        assert_eq!(
            output.stderr, "Error: invalid scan root.\n",
            "unexpected stderr case={case_id}"
        );
        assert_eq!(output.stdout, "", "unexpected stdout case={case_id}");
        assert_output_private(&output, &markers);
        assert!(
            std::fs::symlink_metadata(link)?.file_type().is_symlink(),
            "symlink changed case={case_id}"
        );
    }
    assert_bytes_unchanged("static_root_symlink_secret", &secret, secret_bytes)?;
    assert_eq!(std::fs::read_dir(&outside)?.count(), 1);
    Ok(())
}

#[test]
fn scan_valid_dni_demo_reports_one_finding_and_hides_identifier_and_path()
-> Result<(), Box<dyn Error>> {
    let fixture = workspace_fixture("tests/corpus/dni/valid.txt")?;
    assert_eq!(fixture.as_slice(), b"ID 12345678Z");
    assert_eq!(
        &fixture[3..12],
        b"12345678Z",
        "demo DNI byte span must be [3, 12)"
    );

    let temp = TempDir::new("demo-valid-dni")?;
    let file = temp.write("demo/valid.txt", &fixture)?;
    let output = run_veilrag([OsStr::new("scan"), file.as_os_str()], None)?;
    let expected = Summary {
        discovered: 1,
        analyzed: 1,
        dni: 1,
        total: 1,
        ..Summary::complete()
    }
    .render();
    assert_result(&output, &expected, 0, "");

    let path_text = file.to_string_lossy();
    assert!(
        !output.stdout.contains("12345678Z"),
        "demo output must not disclose the identifier"
    );
    assert!(
        !output.stdout.contains(path_text.as_ref()),
        "demo output must not disclose the full path"
    );
    assert_bytes_unchanged("demo_valid_dni", &file, &fixture)?;
    Ok(())
}

#[test]
fn scan_dni_wrong_letter_reports_zero_findings() -> Result<(), Box<dyn Error>> {
    let fixture = workspace_fixture("tests/corpus/dni/wrong_letter.txt")?;
    assert_eq!(fixture.as_slice(), b"ID 12345678A");

    let temp = TempDir::new("wrong-letter-dni")?;
    let file = temp.write("wrong-letter.txt", &fixture)?;
    let output = run_veilrag([OsStr::new("scan"), file.as_os_str()], None)?;
    let expected = Summary {
        discovered: 1,
        analyzed: 1,
        ..Summary::complete()
    }
    .render();
    assert_result(&output, &expected, 0, "");
    assert!(
        !output.stdout.contains("12345678A"),
        "output must not disclose the rejected candidate"
    );
    assert_bytes_unchanged("dni_wrong_letter", &file, &fixture)?;
    Ok(())
}

#[test]
fn scan_dni_embedded_negatives_report_zero_findings() -> Result<(), Box<dyn Error>> {
    let fixture = workspace_fixture("tests/corpus/dni/embedded.txt")?;
    assert!(!fixture.is_empty());

    let temp = TempDir::new("embedded-dni")?;
    let file = temp.write("embedded.txt", &fixture)?;
    let output = run_veilrag([OsStr::new("scan"), file.as_os_str()], None)?;
    let expected = Summary {
        discovered: 1,
        analyzed: 1,
        ..Summary::complete()
    }
    .render();
    assert_result(&output, &expected, 0, "");
    assert!(
        !output.stdout.contains("PREFIX12345678Z"),
        "output must not disclose embedded candidates"
    );
    assert!(
        !output.stdout.contains("12345678Z"),
        "output must not disclose embedded candidates"
    );
    assert_bytes_unchanged("dni_embedded", &file, &fixture)?;
    Ok(())
}

#[test]
fn scan_all_six_detector_types_and_repeated_hits_reports_exact_counts() -> Result<(), Box<dyn Error>>
{
    let mut content = String::new();
    for _ in 0..2 {
        content.push_str("DNI: 12345678Z\n");
        content.push_str("Email: alice@example.com\n");
        content.push_str("Phone: +34 612 345 678\n");
        content.push_str("IBAN: ES91 2100 0418 4502 0005 1332\n");
        content.push_str("NIE: X1234567L\n");
        content.push_str("Card: 4532 0151 1283 0366\n");
    }
    let bytes = content.as_bytes();
    let temp = TempDir::new("all-six-repeated")?;
    let file = temp.write("all-six.txt", bytes)?;
    let output = run_veilrag([OsStr::new("scan"), file.as_os_str()], None)?;
    let expected = Summary {
        discovered: 1,
        analyzed: 1,
        dni: 2,
        email: 2,
        spanish_phone: 2,
        iban: 2,
        nie: 2,
        payment_card: 2,
        total: 12,
        ..Summary::complete()
    }
    .render();
    assert_result(&output, &expected, 0, "");

    let path_text = file.to_string_lossy();
    for raw in [
        "12345678Z",
        "alice@example.com",
        "612 345 678",
        "ES91",
        "X1234567L",
        "4532 0151 1283 0366",
        path_text.as_ref(),
    ] {
        assert!(
            !output.stdout.contains(raw),
            "output must not disclose matched values or paths"
        );
    }
    assert_bytes_unchanged("all_six_repeated", &file, bytes)?;
    Ok(())
}

#[test]
fn scan_empty_file_is_complete_with_zero_findings() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("empty-file")?;
    let empty = temp.write("empty.txt", b"")?;
    let output = run_veilrag([OsStr::new("scan"), empty.as_os_str()], None)?;
    let expected = Summary {
        discovered: 1,
        analyzed: 1,
        ..Summary::complete()
    }
    .render();
    assert_result(&output, &expected, 0, "");
    assert_bytes_unchanged("empty_file", &empty, b"")?;
    Ok(())
}

#[test]
fn scan_empty_directory_is_complete_with_zero_files() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("empty-dir")?;
    let dir = temp.create_dir("empty-root")?;
    let output = run_veilrag([OsStr::new("scan"), dir.as_os_str()], None)?;
    let expected = Summary::complete().render();
    assert_result(&output, &expected, 0, "");
    Ok(())
}

#[test]
fn scan_nested_directory_with_invalid_utf8_reports_incomplete_summary() -> Result<(), Box<dyn Error>>
{
    let temp = TempDir::new("nested-incomplete")?;
    let root = temp.create_dir("root")?;
    let one_bytes = b"ID 12345678Z";
    let two_bytes = b"ID 00123456S";
    let bad_bytes = b"ID \xFF\xFE";
    let one = temp.write("root/alpha/one.txt", one_bytes)?;
    let two = temp.write("root/beta/deeper/two.txt", two_bytes)?;
    let bad = temp.write("root/gamma/invalid.txt", bad_bytes)?;

    let output = run_veilrag([OsStr::new("scan"), root.as_os_str()], None)?;
    let expected = Summary {
        discovered: 3,
        analyzed: 2,
        review: 1,
        unreadable: 1,
        dni: 2,
        total: 2,
        ..Summary::incomplete()
    }
    .render();
    assert_result(
        &output,
        &expected,
        3,
        "Warning: incomplete scan - unreadable file.\n",
    );

    assert_bytes_unchanged("nested_one", &one, one_bytes)?;
    assert_bytes_unchanged("nested_two", &two, two_bytes)?;
    assert_bytes_unchanged("nested_bad", &bad, bad_bytes)?;
    Ok(())
}

#[test]
fn scan_unsupported_file_reports_incomplete_and_keeps_readable_results()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("unsupported-mixed")?;
    let root = temp.create_dir("root")?;
    let txt_bytes = b"ID 12345678Z";
    let bin_bytes = b"ID 00123456S";
    let txt = temp.write("root/a-valid.txt", txt_bytes)?;
    let bin = temp.write("root/z-notes.bin", bin_bytes)?;

    let output = run_veilrag([OsStr::new("scan"), root.as_os_str()], None)?;
    let expected = Summary {
        discovered: 2,
        analyzed: 1,
        review: 1,
        unsupported: 1,
        dni: 1,
        total: 1,
        ..Summary::incomplete()
    }
    .render();
    assert_result(
        &output,
        &expected,
        3,
        "Warning: incomplete scan - unsupported file.\n",
    );

    assert_bytes_unchanged("unsupported_mixed_txt", &txt, txt_bytes)?;
    assert_bytes_unchanged("unsupported_mixed_bin", &bin, bin_bytes)?;
    Ok(())
}

#[test]
fn scan_unsupported_root_file_reports_incomplete_without_analysis() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("unsupported-root")?;
    let bin_bytes = b"ID 12345678Z";
    let bin = temp.write("notes.bin", bin_bytes)?;

    let output = run_veilrag([OsStr::new("scan"), bin.as_os_str()], None)?;
    let expected = Summary {
        discovered: 1,
        analyzed: 0,
        review: 1,
        unsupported: 1,
        ..Summary::incomplete()
    }
    .render();
    assert_result(
        &output,
        &expected,
        3,
        "Warning: incomplete scan - unsupported file.\n",
    );
    assert_bytes_unchanged("unsupported_root", &bin, bin_bytes)?;
    Ok(())
}

#[test]
fn scan_markdown_direct_file_scans_headings_paragraphs_and_fenced_text()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("markdown-direct")?;
    let markdown = "# Título 12345678Z\r\n\r\nPárrafo con Email: alice@example.com\r\n\r\n```text\r\nID 00123456S\r\n```\r\n";
    let file = temp.write("root/notes.md", markdown.as_bytes())?;

    let output = run_veilrag([OsStr::new("scan"), file.as_os_str()], None)?;
    let expected = Summary {
        discovered: 1,
        analyzed: 1,
        dni: 2,
        email: 1,
        total: 3,
        ..Summary::complete()
    }
    .render();
    assert_result(&output, &expected, 0, "");

    let path_text = file.to_string_lossy();
    for raw in [
        "12345678Z",
        "00123456S",
        "alice@example.com",
        path_text.as_ref(),
    ] {
        assert!(
            !output.stdout.contains(raw),
            "output must not disclose matched values or paths"
        );
    }
    assert_bytes_unchanged("markdown_direct", &file, markdown.as_bytes())?;
    Ok(())
}

#[test]
fn scan_markdown_nested_directory_reports_findings_and_preserves_inputs()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("markdown-nested")?;
    let root = temp.create_dir("root")?;
    let heading_bytes = b"# Heading\r\n\r\nDNI: 12345678Z\r\n";
    let fence_bytes = b"```text\r\nID 00123456S\r\n```\r\n";
    let heading = temp.write("root/a.md", heading_bytes)?;
    let fence = temp.write("root/nested/deeper/b.MD", fence_bytes)?;

    let output = run_veilrag([OsStr::new("scan"), root.as_os_str()], None)?;
    let expected = Summary {
        discovered: 2,
        analyzed: 2,
        dni: 2,
        total: 2,
        ..Summary::complete()
    }
    .render();
    assert_result(&output, &expected, 0, "");

    assert_bytes_unchanged("markdown_nested_heading", &heading, heading_bytes)?;
    assert_bytes_unchanged("markdown_nested_fence", &fence, fence_bytes)?;
    Ok(())
}

#[test]
fn scan_truncated_file_reports_incomplete_without_analysis() -> Result<(), Box<dyn Error>> {
    const LIMIT: usize = 10 * 1024 * 1024;
    let temp = TempDir::new("truncated")?;
    let prefix = b"ID 12345678Z\n";
    let mut bytes = vec![b'a'; LIMIT + 1];
    bytes[..prefix.len()].copy_from_slice(prefix);
    let path = temp.write("big.txt", &bytes)?;

    let output = run_veilrag([OsStr::new("scan"), path.as_os_str()], None)?;
    let expected = Summary {
        discovered: 1,
        analyzed: 0,
        review: 1,
        truncated: 1,
        ..Summary::incomplete()
    }
    .render();
    assert_result(
        &output,
        &expected,
        3,
        "Warning: incomplete scan - truncated file.\n",
    );
    assert_bytes_unchanged("truncated", &path, &bytes)?;
    Ok(())
}
