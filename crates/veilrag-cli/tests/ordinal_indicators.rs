#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::OsStr;

use common::{TempDir, assert_bytes_unchanged, run_veilrag};

const FILENAME_MARKER: &str = "SYNTH_FILENAME_MARKER_ISSUE37_ORDINAL_9B2E";

/// Scans `text` alone in a file and expects one finding in the `label` row, or
/// none when `label` is `None`.
fn assert_scan(case_id: &str, text: &str, label: Option<&str>) -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("ordinal-indicators")?;
    let content = format!("{text}\n");
    let path = temp.write(&format!("{FILENAME_MARKER}.txt"), content.as_bytes())?;
    let output = run_veilrag(
        [
            OsStr::new("scan"),
            OsStr::new("--fail-on"),
            OsStr::new("medium"),
            path.as_os_str(),
        ],
        None,
    )?;

    let rows: Vec<(&str, &str)> = output
        .stdout
        .lines()
        .filter_map(|line| line.split_once(": "))
        .collect();
    let expected_total = if label.is_some() { "1" } else { "0" };
    assert_eq!(
        output.code,
        Some(i32::from(label.is_some())),
        "unexpected exit code in case={case_id}"
    );
    for row in [("Status", "COMPLETE"), ("Total findings", expected_total)] {
        assert!(rows.contains(&row), "missing {row:?} in case={case_id}");
    }
    if let Some(label) = label {
        assert!(rows.contains(&(label, "1")), "wrong row in case={case_id}");
    }
    assert!(output.stderr.is_empty(), "stderr in case={case_id}");
    for marker in [text, FILENAME_MARKER] {
        assert!(!output.stdout.contains(marker), "leak in case={case_id}");
    }
    assert_bytes_unchanged(case_id, &path, content.as_bytes())
}

#[test]
fn identifiers_attached_to_an_ordinal_indicator_reach_the_threshold() -> Result<(), Box<dyn Error>>
{
    for (label, value) in [
        ("DNI", "12345678Z"),
        ("NIE", "X1234567L"),
        ("CIF", "A12345674"),
        ("NIF", "K1234567L"),
        ("NUSS", "281234567840"),
        ("Spanish phone", "612345678"),
        ("Payment card", "4532015112830366"),
        ("IBAN", "ES9121000418450200051332"),
    ] {
        // The last prefix uses a degree sign, which was already a boundary.
        for (prefix_id, prefix) in [("attached", "Nº"), ("spaced", "Nº "), ("degree", "N°")] {
            let case_id = format!("{label} {prefix_id}");
            assert_scan(&case_id, &format!("{prefix}{value}"), Some(label))?;
        }
    }
    Ok(())
}

#[test]
fn numbers_with_an_ordinal_indicator_do_not_hide_identifiers() -> Result<(), Box<dyn Error>> {
    for (case_id, text, label) in [
        ("card", "nº1234 4532 0151 1283 0366", "Payment card"),
        ("iban", "ES91 2100 0418 4502 0005 1332 2ª cuota", "IBAN"),
        ("phone", "nº001 612345678", "Spanish phone"),
        ("grouped phone", "nº12 612 345 678 2ª", "Spanish phone"),
        ("grouped NUSS", "nº1 28 12345678 40 2ª", "NUSS"),
    ] {
        assert_scan(case_id, text, Some(label))?;
    }
    Ok(())
}

#[test]
fn ordinal_indicators_inside_an_email_do_not_report_part_of_it() -> Result<(), Box<dyn Error>> {
    assert_scan("email", "mªjose@example.org", None)
}
