#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::OsStr;

use common::{RunOutput, Summary, TempDir, assert_bytes_unchanged, run_veilrag};

const CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_ISSUE14_PHONE_7A1C";
const FILENAME_MARKER: &str = "SYNTH_FILENAME_MARKER_ISSUE14_PHONE_9B2E";
const PARENT_MARKER: &str = "SYNTH_PARENT_MARKER_ISSUE14_PHONE_4D8F";
const PHONE_GROUPED: &str = "612 345 678";
const PHONE_COMPACT: &str = "612345678";

fn assert_private(case_id: &str, output: &RunOutput, path_text: &str) {
    let markers = [
        CONTENT_MARKER,
        FILENAME_MARKER,
        PARENT_MARKER,
        PHONE_GROUPED,
        PHONE_COMPACT,
        path_text,
    ];
    for (channel, rendered) in [
        ("stdout", output.stdout.as_str()),
        ("stderr", output.stderr.as_str()),
    ] {
        for (index, marker) in markers.iter().enumerate() {
            assert!(
                !rendered.contains(marker),
                "privacy leak in case={case_id} channel={channel} marker_index={index}"
            );
        }
    }
}

fn exercise_cases(label: &str, cases: &[(&str, &str, usize, i32)]) -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new(label)?;
    for &(case_id, input, expected_phone, expected_exit) in cases {
        let content = format!("marker={CONTENT_MARKER}\n{input}\n");
        let bytes = content.as_bytes();
        let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}_{case_id}.txt");
        let path = temp.write(&relative, bytes)?;
        let path_text = path.to_string_lossy();

        let output = run_veilrag(
            [
                OsStr::new("scan"),
                OsStr::new("--fail-on"),
                OsStr::new("medium"),
                path.as_os_str(),
            ],
            None,
        )?;
        let expected_stdout = Summary {
            discovered: 1,
            analyzed: 1,
            spanish_phone: expected_phone,
            total: expected_phone,
            ..Summary::complete()
        }
        .render();

        assert_eq!(
            output.code,
            Some(expected_exit),
            "unexpected exit code in case={case_id}"
        );
        assert!(
            output.stdout == expected_stdout,
            "unexpected output in case={case_id} channel=stdout"
        );
        assert!(
            output.stderr.is_empty(),
            "expected empty output in case={case_id} channel=stderr"
        );
        assert_private(case_id, &output, path_text.as_ref());
        assert_bytes_unchanged(case_id, &path, bytes)?;
    }
    Ok(())
}

#[test]
fn foreign_unwrapped_numbers_produce_zero_findings_and_exit_zero() -> Result<(), Box<dyn Error>> {
    exercise_cases(
        "phone-wrapping-foreign-unwrapped",
        &[
            ("plus33_grouped_unwrapped", "+33 612 345 678", 0, 0),
            ("plus33_compact_unwrapped", "+33 612345678", 0, 0),
            ("zeroprefix33_grouped_unwrapped", "0033 612 345 678", 0, 0),
            ("zeroprefix33_compact_unwrapped", "0033 612345678", 0, 0),
            (
                "plus33_trunk_grouped_unwrapped",
                "+33 (0) 612 345 678",
                0,
                0,
            ),
            ("plus33_trunk_compact_unwrapped", "+33 (0) 612345678", 0, 0),
            (
                "zeroprefix33_trunk_grouped_unwrapped",
                "0033 (0) 612 345 678",
                0,
                0,
            ),
            (
                "zeroprefix33_trunk_compact_unwrapped",
                "0033 (0) 612345678",
                0,
                0,
            ),
        ],
    )
}

#[test]
fn foreign_parenthesized_numbers_produce_zero_findings_and_exit_zero() -> Result<(), Box<dyn Error>>
{
    exercise_cases(
        "phone-wrapping-foreign-wrapped",
        &[
            ("plus33_grouped_wrapped", "+33 (612 345 678)", 0, 0),
            ("plus33_compact_wrapped", "+33 (612345678)", 0, 0),
            ("zeroprefix33_grouped_wrapped", "0033 (612 345 678)", 0, 0),
            ("zeroprefix33_compact_wrapped", "0033 (612345678)", 0, 0),
        ],
    )
}

#[test]
fn foreign_parenthesized_numbers_with_trunk_zero_produce_zero_findings()
-> Result<(), Box<dyn Error>> {
    exercise_cases(
        "phone-wrapping-foreign-wrapped-trunk",
        &[
            (
                "plus33_trunk_grouped_wrapped",
                "+33 (0) (612 345 678)",
                0,
                0,
            ),
            ("plus33_trunk_compact_wrapped", "+33 (0) (612345678)", 0, 0),
            (
                "zeroprefix33_trunk_grouped_wrapped",
                "0033 (0) (612 345 678)",
                0,
                0,
            ),
            (
                "zeroprefix33_trunk_compact_wrapped",
                "0033 (0) (612345678)",
                0,
                0,
            ),
        ],
    )
}

#[test]
fn standalone_and_spanish_numbers_report_one_finding_and_exit_one() -> Result<(), Box<dyn Error>> {
    exercise_cases(
        "phone-wrapping-positive-controls",
        &[
            ("standalone_grouped_wrapped", "(612 345 678)", 1, 1),
            ("standalone_compact_wrapped", "(612345678)", 1, 1),
            ("spanish_plus34_grouped", "+34 612 345 678", 1, 1),
            ("spanish_plus34_compact", "+34 612345678", 1, 1),
            ("spanish_plus34_grouped_wrapped", "+34 (612 345 678)", 1, 1),
            ("spanish_plus34_compact_wrapped", "+34 (612345678)", 1, 1),
            ("spanish_0034_grouped_wrapped", "0034 (612 345 678)", 1, 1),
            ("spanish_0034_compact_wrapped", "0034 (612345678)", 1, 1),
        ],
    )
}

#[test]
fn previous_line_foreign_prefixes_leave_local_number_independent() -> Result<(), Box<dyn Error>> {
    exercise_cases(
        "phone-wrapping-previous-line-prefixes",
        &[
            ("plus33_previous_line_grouped", "+33\n612 345 678", 1, 1),
            ("plus33_previous_line_compact", "+33\n612345678", 1, 1),
            (
                "zeroprefix33_previous_line_grouped",
                "0033\n612 345 678",
                1,
                1,
            ),
            (
                "zeroprefix33_previous_line_compact",
                "0033\n612345678",
                1,
                1,
            ),
            (
                "plus33_trunk_previous_line_grouped",
                "+33 (0)\n612 345 678",
                1,
                1,
            ),
            (
                "plus33_trunk_previous_line_compact",
                "+33 (0)\n612345678",
                1,
                1,
            ),
            (
                "zeroprefix33_trunk_previous_line_grouped",
                "0033 (0)\n612 345 678",
                1,
                1,
            ),
            (
                "zeroprefix33_trunk_previous_line_compact",
                "0033 (0)\n612345678",
                1,
                1,
            ),
        ],
    )
}
