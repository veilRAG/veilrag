//! Independent CLI end-to-end regression coverage for issues #33, #34, #35,
//! #36 and #38. Uses the real `veilrag` binary, synthetic inputs only, and
//! checks exact exit codes, summaries, privacy, and unchanged input bytes.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::OsStr;

use common::{RunOutput, TempDir, assert_bytes_unchanged, run_veilrag};

const CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_DETECTOR_BOUNDARIES_ZETA";
const FILENAME_MARKER: &str = "SYNTH_FILENAME_MARKER_DETECTOR_BOUNDARIES_THETA";
const PARENT_MARKER: &str = "SYNTH_PARENT_MARKER_DETECTOR_BOUNDARIES_OMEGA";

const CARD_A: &str = "4532 0151 1283 0366";
const CARD_A_COMPACT: &str = "4532015112830366";
const CARD_A_HYPHENATED: &str = "4532-0151-1283-0366";
const IBAN_ES: &str = "ES91 2100 0418 4502 0005 1332";
const PHONE_GROUPED: &str = "612 345 678";
const PHONE_COMPACT: &str = "612345678";
const NUSS_GROUPED: &str = "28 12345678 40";

const NBSP: &str = "\u{00A0}";
const NNBSP: &str = "\u{202F}";

const LUHN_EPOCH_TRIO: [&str; 3] = ["1798070400054", "1798070400054000", "1798070400054000000"];

const ISSUE_EPOCH_EXAMPLES: [&str; 3] =
    ["1798070400000", "1798070400000000", "1798070400000000000"];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ExpectedCounts {
    cards: usize,
    ibans: usize,
    phones: usize,
    nuss: usize,
}

impl ExpectedCounts {
    const fn new(cards: usize, ibans: usize, phones: usize, nuss: usize) -> Self {
        Self {
            cards,
            ibans,
            phones,
            nuss,
        }
    }

    const fn total(self) -> usize {
        self.cards + self.ibans + self.phones + self.nuss
    }

    fn render(self) -> String {
        let nuss_row = if self.nuss == 0 {
            String::new()
        } else {
            format!("NUSS: {}\n", self.nuss)
        };
        format!(
            concat!(
                "Files discovered: 1\n",
                "Files analyzed: 1\n",
                "Files requiring review: 0\n",
                "Files unreadable: 0\n",
                "Files unsupported: 0\n",
                "Files truncated: 0\n",
                "DNI: 0\n",
                "Email: 0\n",
                "Spanish phone: {}\n",
                "IBAN: {}\n",
                "NIE: 0\n",
                "Payment card: {}\n",
                "{}",
                "Total findings: {}\n",
                "Status: COMPLETE\n",
            ),
            self.phones,
            self.ibans,
            self.cards,
            nuss_row,
            self.total()
        )
    }
}

fn replace_spaces(input: &str, separator: &str) -> String {
    input.replace(' ', separator)
}

fn json_with_marker(body: &str) -> String {
    format!("{{\"marker\":\"{CONTENT_MARKER}\",{body}}}")
}

fn assert_private(case_id: &str, output: &RunOutput, path_text: &str, sensitive: &[&str]) {
    let mut markers = vec![CONTENT_MARKER, FILENAME_MARKER, PARENT_MARKER, path_text];
    markers.extend_from_slice(sensitive);
    for (channel, rendered) in [
        ("stdout", output.stdout.as_str()),
        ("stderr", output.stderr.as_str()),
    ] {
        for (index, marker) in markers.iter().enumerate() {
            assert!(
                !rendered.contains(marker),
                "privacy leak case={case_id} channel={channel} marker_index={index}"
            );
        }
    }
}

fn exercise_case(
    case_id: &str,
    extension: &str,
    source: &str,
    fail_on: &str,
    expected_exit: i32,
    counts: ExpectedCounts,
    sensitive: &[&str],
) -> Result<(), Box<dyn Error>> {
    assert!(
        source.contains(CONTENT_MARKER),
        "case={case_id} source must include the content marker"
    );
    let temp = TempDir::new(&format!("detector-boundaries-{case_id}"))?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}_{case_id}.{extension}");
    let bytes = source.as_bytes();
    let path = temp.write(&relative, bytes)?;
    let path_text = path.to_string_lossy().into_owned();

    let output = run_veilrag(
        [
            OsStr::new("scan"),
            OsStr::new("--fail-on"),
            OsStr::new(fail_on),
            path.as_os_str(),
        ],
        None,
    )?;

    assert_eq!(
        output.code,
        Some(expected_exit),
        "unexpected exit code case={case_id} fail_on={fail_on}"
    );
    assert_eq!(
        output.stdout,
        counts.render(),
        "unexpected stdout case={case_id} fail_on={fail_on}"
    );
    assert!(
        output.stderr.is_empty(),
        "expected empty stderr case={case_id} fail_on={fail_on}"
    );
    assert_private(case_id, &output, &path_text, sensitive);
    assert_bytes_unchanged(case_id, &path, bytes)?;
    Ok(())
}

#[test]
fn financial_timestamp_plain_text_and_json_exit_zero() -> Result<(), Box<dyn Error>> {
    let epochs = format!(
        "{} {} {} {} {} {}",
        LUHN_EPOCH_TRIO[0],
        LUHN_EPOCH_TRIO[1],
        LUHN_EPOCH_TRIO[2],
        ISSUE_EPOCH_EXAMPLES[0],
        ISSUE_EPOCH_EXAMPLES[1],
        ISSUE_EPOCH_EXAMPLES[2]
    );
    let text = format!("{CONTENT_MARKER}\n{epochs}\n");
    let sensitive = [
        LUHN_EPOCH_TRIO[0],
        LUHN_EPOCH_TRIO[1],
        LUHN_EPOCH_TRIO[2],
        ISSUE_EPOCH_EXAMPLES[0],
        ISSUE_EPOCH_EXAMPLES[2],
    ];
    exercise_case(
        "financial_epochs_text",
        "txt",
        &text,
        "critical",
        0,
        ExpectedCounts::default(),
        &sensitive,
    )?;

    let json = json_with_marker(
        r#""epoch_numbers":[1798070400054,1798070400054000,1798070400054000000,1798070400000,1798070400000000,1798070400000000000],"epoch_strings":["1798070400054","1798070400054000","1798070400054000000","1798070400000","1798070400000000","1798070400000000000"]"#,
    );
    exercise_case(
        "financial_epochs_json",
        "json",
        &json,
        "critical",
        0,
        ExpectedCounts::default(),
        &sensitive,
    )?;
    Ok(())
}

#[test]
fn financial_grouped_card_and_iban_plain_text_and_json_exit_one() -> Result<(), Box<dyn Error>> {
    let card_suffix_iban = format!("RO92 AAAA {CARD_A}");
    let text = format!(
        "{CONTENT_MARKER}\n{CARD_A} 12/28\n{IBAN_ES} 500 EUR\n{card_suffix_iban} 500 EUR\n"
    );
    exercise_case(
        "financial_card_iban_text",
        "txt",
        &text,
        "critical",
        1,
        ExpectedCounts::new(1, 2, 0, 0),
        &[CARD_A, IBAN_ES, card_suffix_iban.as_str()],
    )?;

    let json = json_with_marker(
        r#""card":"4532 0151 1283 0366 18","iban":"ES91 2100 0418 4502 0005 1332 500 EUR","iban_card_suffix":"RO92 AAAA 4532 0151 1283 0366 500 EUR""#,
    );
    exercise_case(
        "financial_card_iban_json",
        "json",
        &json,
        "critical",
        1,
        ExpectedCounts::new(1, 2, 0, 0),
        &[CARD_A, IBAN_ES, card_suffix_iban.as_str()],
    )?;
    Ok(())
}

#[test]
fn financial_card_expiry_controls_exit_one_and_stay_private() -> Result<(), Box<dyn Error>> {
    let cases = [
        ("card_exp_right", format!("{CARD_A} exp 12/28"), CARD_A),
        ("card_exp_left", format!("12/28 exp {CARD_A}"), CARD_A),
        (
            "compact_exp_right",
            format!("{CARD_A_COMPACT} 12/28"),
            CARD_A_COMPACT,
        ),
        (
            "compact_exp_left",
            format!("12/28 {CARD_A_COMPACT}"),
            CARD_A_COMPACT,
        ),
        (
            "hyphen_exp_right",
            format!("{CARD_A_HYPHENATED} 12/28"),
            CARD_A_HYPHENATED,
        ),
        (
            "hyphen_exp_left",
            format!("12/28 {CARD_A_HYPHENATED}"),
            CARD_A_HYPHENATED,
        ),
    ];

    for (case_id, row, card) in cases {
        let source = format!("{CONTENT_MARKER}\n{row}\n");
        exercise_case(
            case_id,
            "txt",
            &source,
            "critical",
            1,
            ExpectedCounts::new(1, 0, 0, 0),
            &[card],
        )?;
    }
    Ok(())
}

#[test]
fn financial_unicode_card_and_iban_plain_text_and_json_exit_one() -> Result<(), Box<dyn Error>> {
    let card_nbsp = replace_spaces(CARD_A, NBSP);
    let card_nnbsp = replace_spaces(CARD_A, NNBSP);
    let iban_nbsp = replace_spaces(IBAN_ES, NBSP);
    let iban_nnbsp = replace_spaces(IBAN_ES, NNBSP);
    let text = format!("{CONTENT_MARKER}\n{card_nbsp}\n{iban_nbsp}\n{card_nnbsp}\n{iban_nnbsp}\n");
    exercise_case(
        "financial_unicode_text_critical",
        "txt",
        &text,
        "critical",
        1,
        ExpectedCounts::new(2, 2, 0, 0),
        &[CARD_A, IBAN_ES, card_nbsp.as_str(), iban_nnbsp.as_str()],
    )?;
    exercise_case(
        "financial_unicode_text_medium",
        "txt",
        &text,
        "medium",
        1,
        ExpectedCounts::new(2, 2, 0, 0),
        &[CARD_A, IBAN_ES, card_nbsp.as_str(), iban_nnbsp.as_str()],
    )?;

    let json = json_with_marker(
        r#""card_nbsp":"4532\u00a00151\u00a01283\u00a00366","card_nnbsp":"4532\u202f0151\u202f1283\u202f0366","iban_nbsp":"ES91\u00a02100\u00a00418\u00a04502\u00a00005\u00a01332","iban_nnbsp":"ES91\u202f2100\u202f0418\u202f4502\u202f0005\u202f1332""#,
    );
    let json_sensitive = [
        CARD_A,
        IBAN_ES,
        card_nbsp.as_str(),
        card_nnbsp.as_str(),
        iban_nbsp.as_str(),
        iban_nnbsp.as_str(),
        r"4532\u00a00151\u00a01283\u00a00366",
        r"4532\u202f0151\u202f1283\u202f0366",
        r"ES91\u00a02100\u00a00418\u00a04502\u00a00005\u00a01332",
        r"ES91\u202f2100\u202f0418\u202f4502\u202f0005\u202f1332",
    ];
    exercise_case(
        "financial_unicode_json_critical",
        "json",
        &json,
        "critical",
        1,
        ExpectedCounts::new(2, 2, 0, 0),
        &json_sensitive,
    )?;
    exercise_case(
        "financial_unicode_json_medium",
        "json",
        &json,
        "medium",
        1,
        ExpectedCounts::new(2, 2, 0, 0),
        &json_sensitive,
    )?;
    Ok(())
}

#[test]
fn phone_adjacent_tokens_plain_text_and_json_exit_codes() -> Result<(), Box<dyn Error>> {
    let text = format!(
        "{CONTENT_MARKER}\n\
         {PHONE_GROUPED} {PHONE_GROUPED}\n\
         {PHONE_GROUPED} 28013 Madrid\n\
         +34 {PHONE_GROUPED} 28013 Madrid\n\
         28013 {PHONE_GROUPED}\n\
         2026-12-24 {PHONE_GROUPED}\n\
         {PHONE_GROUPED} 2026-12-24\n\
         {PHONE_COMPACT}-{PHONE_COMPACT}\n\
         Tel.{PHONE_COMPACT}\n\
         Tel.612.345.678\n"
    );
    let sensitive = [PHONE_GROUPED, PHONE_COMPACT, "2026-12-24"];
    exercise_case(
        "phone_adjacent_text_critical",
        "txt",
        &text,
        "critical",
        0,
        ExpectedCounts::new(0, 0, 11, 0),
        &sensitive,
    )?;
    exercise_case(
        "phone_adjacent_text_medium",
        "txt",
        &text,
        "medium",
        1,
        ExpectedCounts::new(0, 0, 11, 0),
        &sensitive,
    )?;

    let json = json_with_marker(
        r#""pair":"612 345 678 612 345 678","postal":"612 345 678 28013 Madrid","international":"+34 612 345 678 28013 Madrid","hyphen":"612345678-612345678","tel":"Tel.612345678","tel_grouped":"Tel.612.345.678""#,
    );
    exercise_case(
        "phone_adjacent_json_critical",
        "json",
        &json,
        "critical",
        0,
        ExpectedCounts::new(0, 0, 8, 0),
        &sensitive,
    )?;
    exercise_case(
        "phone_adjacent_json_medium",
        "json",
        &json,
        "medium",
        1,
        ExpectedCounts::new(0, 0, 8, 0),
        &sensitive,
    )?;
    Ok(())
}

#[test]
fn phone_unicode_grouping_spaces_plain_text_and_json_exit_codes() -> Result<(), Box<dyn Error>> {
    let phone_nbsp = replace_spaces(&format!("+34 {PHONE_GROUPED}"), NBSP);
    let phone_nnbsp = replace_spaces(&format!("0034 {PHONE_GROUPED}"), NNBSP);
    let phone_mixed = format!("612{NBSP}345{NNBSP}678");
    let phone_compact_nbsp = replace_spaces(PHONE_COMPACT, NBSP);
    let text = format!("{CONTENT_MARKER}\n{phone_nbsp}\n{phone_nnbsp}\n{phone_mixed}\n");
    let sensitive = [
        phone_nbsp.as_str(),
        phone_nnbsp.as_str(),
        phone_mixed.as_str(),
    ];
    exercise_case(
        "phone_unicode_text_critical",
        "txt",
        &text,
        "critical",
        0,
        ExpectedCounts::new(0, 0, 3, 0),
        &sensitive,
    )?;
    exercise_case(
        "phone_unicode_text_medium",
        "txt",
        &text,
        "medium",
        1,
        ExpectedCounts::new(0, 0, 3, 0),
        &sensitive,
    )?;

    let json = json_with_marker(
        r#""phone_nbsp":"+34\u00a0612\u00a0345\u00a0678","phone_nnbsp":"0034\u202f612\u202f345\u202f678","phone_mixed":"612\u00a0345\u202f678","phone_compact_nbsp":"612\u00a0345\u00a0678""#,
    );
    let json_sensitive = [
        PHONE_GROUPED,
        PHONE_COMPACT,
        phone_nbsp.as_str(),
        phone_nnbsp.as_str(),
        phone_mixed.as_str(),
        phone_compact_nbsp.as_str(),
        r"+34\u00a0612\u00a0345\u00a0678",
        r"0034\u202f612\u202f345\u202f678",
        r"612\u00a0345\u202f678",
        r"612\u00a0345\u00a0678",
    ];
    exercise_case(
        "phone_unicode_json_critical",
        "json",
        &json,
        "critical",
        0,
        ExpectedCounts::new(0, 0, 4, 0),
        &json_sensitive,
    )?;
    exercise_case(
        "phone_unicode_json_medium",
        "json",
        &json,
        "medium",
        1,
        ExpectedCounts::new(0, 0, 4, 0),
        &json_sensitive,
    )?;
    Ok(())
}

#[test]
fn nuss_grouped_and_unicode_plain_text_and_json_exit_codes() -> Result<(), Box<dyn Error>> {
    let nuss_nbsp = replace_spaces(NUSS_GROUPED, NBSP);
    let nuss_nnbsp = replace_spaces(NUSS_GROUPED, NNBSP);
    let text = format!(
        "{CONTENT_MARKER}\n{NUSS_GROUPED}\n{nuss_nbsp}\n{nuss_nnbsp}\n12{NBSP}{nuss_nbsp}\n{nuss_nnbsp}{NNBSP}0\n"
    );
    let sensitive = [NUSS_GROUPED, nuss_nbsp.as_str(), nuss_nnbsp.as_str()];
    exercise_case(
        "nuss_text_critical",
        "txt",
        &text,
        "critical",
        0,
        ExpectedCounts::new(0, 0, 0, 3),
        &sensitive,
    )?;
    exercise_case(
        "nuss_text_medium",
        "txt",
        &text,
        "medium",
        1,
        ExpectedCounts::new(0, 0, 0, 3),
        &sensitive,
    )?;

    let json = json_with_marker(
        r#""nuss_ascii":"28 12345678 40","nuss_nbsp":"28\u00a012345678\u00a040","nuss_nnbsp":"28\u202f12345678\u202f40""#,
    );
    let json_sensitive = [
        NUSS_GROUPED,
        nuss_nbsp.as_str(),
        nuss_nnbsp.as_str(),
        r"28\u00a012345678\u00a040",
        r"28\u202f12345678\u202f40",
    ];
    exercise_case(
        "nuss_json_critical",
        "json",
        &json,
        "critical",
        0,
        ExpectedCounts::new(0, 0, 0, 3),
        &json_sensitive,
    )?;
    exercise_case(
        "nuss_json_medium",
        "json",
        &json,
        "medium",
        1,
        ExpectedCounts::new(0, 0, 0, 3),
        &json_sensitive,
    )?;
    Ok(())
}

#[test]
fn combined_four_detectors_plain_text_and_json_complete_and_private() -> Result<(), Box<dyn Error>>
{
    let card_mixed = format!("4532 0151{NBSP}1283{NNBSP}0366");
    let iban_mixed = format!("ES91{NBSP}2100 0418{NNBSP}4502{NBSP}0005 1332");
    let phone_mixed = format!("+34{NNBSP}612 345{NBSP}678");
    let nuss_mixed = format!("28 12345678{NBSP}40");
    let text =
        format!("{CONTENT_MARKER}\n{card_mixed}\n{iban_mixed}\n{phone_mixed}\n{nuss_mixed}\n");
    let sensitive = [
        CARD_A,
        IBAN_ES,
        PHONE_GROUPED,
        NUSS_GROUPED,
        card_mixed.as_str(),
        iban_mixed.as_str(),
        phone_mixed.as_str(),
        nuss_mixed.as_str(),
    ];
    exercise_case(
        "combined_text_critical",
        "txt",
        &text,
        "critical",
        1,
        ExpectedCounts::new(1, 1, 1, 1),
        &sensitive,
    )?;
    exercise_case(
        "combined_text_medium",
        "txt",
        &text,
        "medium",
        1,
        ExpectedCounts::new(1, 1, 1, 1),
        &sensitive,
    )?;

    let json = json_with_marker(
        r#""card":"4532\u00a00151\u00a01283\u00a00366","iban":"ES91\u00a02100\u00a00418\u00a04502\u00a00005\u00a01332","phone":"+34\u202f612\u202f345\u202f678","nuss":"28\u202f12345678\u202f40""#,
    );
    let card_nbsp = replace_spaces(CARD_A, NBSP);
    let iban_nbsp = replace_spaces(IBAN_ES, NBSP);
    let phone_nnbsp = replace_spaces(&format!("+34 {PHONE_GROUPED}"), NNBSP);
    let nuss_nnbsp = replace_spaces(NUSS_GROUPED, NNBSP);
    let json_sensitive = [
        CARD_A,
        IBAN_ES,
        PHONE_GROUPED,
        NUSS_GROUPED,
        card_nbsp.as_str(),
        iban_nbsp.as_str(),
        phone_nnbsp.as_str(),
        nuss_nnbsp.as_str(),
        r"4532\u00a00151\u00a01283\u00a00366",
        r"ES91\u00a02100\u00a00418\u00a04502\u00a00005\u00a01332",
        r"+34\u202f612\u202f345\u202f678",
        r"28\u202f12345678\u202f40",
    ];
    exercise_case(
        "combined_json_critical",
        "json",
        &json,
        "critical",
        1,
        ExpectedCounts::new(1, 1, 1, 1),
        &json_sensitive,
    )?;
    exercise_case(
        "combined_json_medium",
        "json",
        &json,
        "medium",
        1,
        ExpectedCounts::new(1, 1, 1, 1),
        &json_sensitive,
    )?;
    Ok(())
}
