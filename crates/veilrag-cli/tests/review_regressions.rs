//! CLI end-to-end review regression coverage across TXT, Markdown, JSON, CSV
//! and ENV. Uses only synthetic identifiers and checks exact exits, summary
//! status, both output streams, privacy markers and unchanged input bytes.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::OsStr;

use common::{RunOutput, Summary, TempDir, assert_bytes_unchanged, run_veilrag};

const CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_REVIEW_REGRESSIONS_7A1C";
const FILENAME_MARKER: &str = "SYNTH_FILENAME_MARKER_REVIEW_REGRESSIONS_9B2E";
const PARENT_MARKER: &str = "SYNTH_PARENT_MARKER_REVIEW_REGRESSIONS_4D8F";

const CARD_A: &str = "4532 0151 1283 0366";
const CARD_B: &str = "4111 1111 1111 1111";
const IBAN_ES: &str = "ES91 2100 0418 4502 0005 1332";
const PHONE_GROUPED: &str = "612 345 678";

const NBSP: &str = "\u{00A0}";
const NNBSP: &str = "\u{202F}";
const GROUPING_SPACES: [&str; 3] = [" ", NBSP, NNBSP];

#[derive(Clone, Copy)]
enum FixtureFormat {
    Txt,
    Markdown,
    Json,
    Csv,
    Env,
}

impl FixtureFormat {
    const ALL: [Self; 5] = [Self::Txt, Self::Markdown, Self::Json, Self::Csv, Self::Env];

    const fn id(self) -> &'static str {
        match self {
            Self::Txt => "txt",
            Self::Markdown => "md",
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Env => "env",
        }
    }

    const fn extension(self) -> &'static str {
        self.id()
    }

    fn render_single(self, input: &str) -> String {
        match self {
            Self::Txt => format!("marker={CONTENT_MARKER}\n{input}\n"),
            Self::Markdown => format!("# Synthetic review {CONTENT_MARKER}\n\nField: {input}\n"),
            Self::Json => format!("{{\"marker\":\"{CONTENT_MARKER}\",\"field\":\"{input}\"}}\n"),
            Self::Csv => format!("marker,field\n\"{CONTENT_MARKER}\",\"{input}\"\n"),
            Self::Env => format!("MARKER=\"{CONTENT_MARKER}\"\nFIELD=\"{input}\"\n"),
        }
    }

    fn render_split_label(self, input: &str) -> String {
        match self {
            Self::Txt => format!("marker={CONTENT_MARKER}\nTel.\n{input}\n"),
            Self::Markdown => {
                format!("# Synthetic review {CONTENT_MARKER}\n\nTel.\n\n{input}\n")
            }
            Self::Json => format!(
                "{{\"marker\":\"{CONTENT_MARKER}\",\"label\":\"Tel.\",\"field\":\"{input}\"}}\n"
            ),
            Self::Csv => {
                format!("marker,label,field\n\"{CONTENT_MARKER}\",\"Tel.\",\"{input}\"\n")
            }
            Self::Env => {
                format!("MARKER=\"{CONTENT_MARKER}\"\nLABEL=\"Tel.\"\nFIELD=\"{input}\"\n")
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Counts {
    cards: usize,
    ibans: usize,
    phones: usize,
}

impl Counts {
    const fn new(cards: usize, ibans: usize, phones: usize) -> Self {
        Self {
            cards,
            ibans,
            phones,
        }
    }
}

fn expected_summary(counts: Counts) -> String {
    Summary {
        discovered: 1,
        analyzed: 1,
        spanish_phone: counts.phones,
        iban: counts.ibans,
        payment_card: counts.cards,
        total: counts.cards + counts.ibans + counts.phones,
        ..Summary::complete()
    }
    .render()
}

fn assert_private(
    case_id: &str,
    format: &str,
    output: &RunOutput,
    path_text: &str,
    sensitive: &[&str],
) {
    let mut markers = vec![CONTENT_MARKER, FILENAME_MARKER, PARENT_MARKER, path_text];
    markers.extend_from_slice(sensitive);
    for (channel, rendered) in [
        ("stdout", output.stdout.as_str()),
        ("stderr", output.stderr.as_str()),
    ] {
        for (index, marker) in markers.iter().enumerate() {
            assert!(
                !marker.is_empty() && !rendered.contains(marker),
                "privacy leak case={case_id} format={format} channel={channel} marker_index={index}"
            );
        }
    }
}

fn exercise_case(
    case_id: &str,
    input: &str,
    fail_on: &str,
    expected_exit: i32,
    counts: Counts,
    sensitive: &[&str],
) -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new(&format!("review-regressions-{case_id}"))?;
    let expected_stdout = expected_summary(counts);

    for format in FixtureFormat::ALL {
        let source = format.render_single(input);
        assert!(
            source.contains(CONTENT_MARKER),
            "missing content marker case={case_id} format={}",
            format.id()
        );
        let bytes = source.as_bytes();
        let relative = format!(
            "{PARENT_MARKER}/{FILENAME_MARKER}_{case_id}.{}",
            format.extension()
        );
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
            "unexpected exit code case={case_id} format={}",
            format.id()
        );
        assert_eq!(
            output.stdout,
            expected_stdout,
            "unexpected stdout case={case_id} format={}",
            format.id()
        );
        assert!(
            output.stderr.is_empty(),
            "expected empty stderr case={case_id} format={}",
            format.id()
        );
        assert_private(case_id, format.id(), &output, &path_text, sensitive);
        assert_bytes_unchanged(&format!("{case_id}_{}", format.id()), &path, bytes)?;
    }
    Ok(())
}

fn exercise_split_label_case(
    case_id: &str,
    input: &str,
    sensitive: &[&str],
) -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new(&format!("review-regressions-{case_id}"))?;
    let expected_stdout = expected_summary(Counts::new(1, 0, 1));

    for format in FixtureFormat::ALL {
        let source = format.render_split_label(input);
        assert!(source.contains(CONTENT_MARKER));
        let bytes = source.as_bytes();
        let relative = format!(
            "{PARENT_MARKER}/{FILENAME_MARKER}_{case_id}.{}",
            format.extension()
        );
        let path = temp.write(&relative, bytes)?;
        let path_text = path.to_string_lossy().into_owned();

        let output = run_veilrag(
            [
                OsStr::new("scan"),
                OsStr::new("--fail-on"),
                OsStr::new("critical"),
                path.as_os_str(),
            ],
            None,
        )?;

        assert_eq!(
            output.code,
            Some(1),
            "unexpected exit code case={case_id} format={}",
            format.id()
        );
        assert_eq!(
            output.stdout,
            expected_stdout,
            "unexpected stdout case={case_id} format={}",
            format.id()
        );
        assert!(
            output.stderr.is_empty(),
            "expected empty stderr case={case_id} format={}",
            format.id()
        );
        assert_private(case_id, format.id(), &output, &path_text, sensitive);
        assert_bytes_unchanged(&format!("{case_id}_{}", format.id()), &path, bytes)?;
    }
    Ok(())
}

#[test]
fn iban_invoice_regressions_exit_critical_and_report_one_iban_across_formats()
-> Result<(), Box<dyn Error>> {
    let sensitive = [IBAN_ES, "DE2026 IBAN", "DE2015 IBAN"];
    for (case_id, year) in [("iban_invoice_2026", 2026), ("iban_invoice_2015", 2015)] {
        let input = format!("Factura DE{year} IBAN {IBAN_ES}");
        exercise_case(
            case_id,
            &input,
            "critical",
            1,
            Counts::new(0, 1, 0),
            &sensitive,
        )?;
    }
    Ok(())
}

#[test]
fn iban_contained_suffix_controls_preserve_outcomes_across_formats() -> Result<(), Box<dyn Error>> {
    let valid_outer = "FR8500000000 NO9386011117947";
    let sensitive = [valid_outer, "NO9386011117947", "FR8600000000"];
    exercise_case(
        "iban_valid_outer",
        valid_outer,
        "critical",
        1,
        Counts::new(0, 1, 0),
        &sensitive,
    )?;
    exercise_case(
        "iban_corrupted_outer",
        "FR8600000000 NO9386011117947",
        "critical",
        0,
        Counts::new(0, 0, 0),
        &sensitive,
    )?;
    Ok(())
}

#[test]
fn slash_adjacent_card_regressions_report_exact_counts_across_formats() -> Result<(), Box<dyn Error>>
{
    let card_nbsp = CARD_A.replace(' ', NBSP);
    let cases = [
        ("slash_cards_ab", format!("{CARD_A}/{CARD_B}"), 2usize),
        ("slash_cards_ba", format!("{CARD_B}/{CARD_A}"), 2),
        ("card_expiry_after", format!("{CARD_A}/12/28"), 1),
        ("card_expiry_before", format!("12/28/{CARD_A}"), 1),
        ("card_expiry_after_nbsp", format!("{card_nbsp}/12/28"), 1),
    ];
    for (case_id, input, cards) in cases {
        let sensitive = [CARD_A, CARD_B, card_nbsp.as_str(), input.as_str()];
        exercise_case(
            case_id,
            &input,
            "critical",
            1,
            Counts::new(cards, 0, 0),
            &sensitive,
        )?;
    }
    Ok(())
}

#[test]
fn malformed_slash_and_overlong_card_controls_exit_zero_across_formats()
-> Result<(), Box<dyn Error>> {
    for (case_id, input) in [
        ("card_malformed_slash_after", format!("{CARD_A} 2028/12.5")),
        ("card_malformed_slash_before", format!("2028/12.5 {CARD_A}")),
        ("card_overlong_20", format!("{CARD_A} 2028")),
        ("card_overlong_25", format!("{CARD_A} 123456789")),
    ] {
        let sensitive = [CARD_A, input.as_str()];
        exercise_case(
            case_id,
            &input,
            "critical",
            0,
            Counts::new(0, 0, 0),
            &sensitive,
        )?;
    }
    Ok(())
}

#[test]
fn phone_triple_and_four_list_regressions_report_all_phones_across_formats()
-> Result<(), Box<dyn Error>> {
    for (case_id, input, phones) in [
        (
            "phone_triple_001",
            String::from("612 345 001 712 345 678 812 345 678"),
            3usize,
        ),
        (
            "phone_four_001",
            String::from("612 345 001 712 345 678 812 345 678 912 345 678"),
            4,
        ),
        (
            "phone_four_009",
            String::from("612 345 009 712 345 678 812 345 678 912 345 678"),
            4,
        ),
    ] {
        let sensitive = [
            PHONE_GROUPED,
            "612 345 001",
            "612 345 009",
            "712 345 678",
            "812 345 678",
            "912 345 678",
            input.as_str(),
        ];
        exercise_case(
            case_id,
            &input,
            "medium",
            1,
            Counts::new(0, 0, phones),
            &sensitive,
        )?;
    }
    Ok(())
}

#[test]
fn malformed_hyphen_continuations_exit_zero_across_formats() -> Result<(), Box<dyn Error>> {
    for (case_id, input) in [
        ("hyphen_extra_left", "123-612345678-712345678"),
        ("hyphen_extra_right", "612345678-712345678-12"),
    ] {
        let sensitive = ["612345678", "712345678", input];
        exercise_case(
            case_id,
            input,
            "medium",
            0,
            Counts::new(0, 0, 0),
            &sensitive,
        )?;
    }
    Ok(())
}

#[test]
fn invalid_calendar_date_neighbors_exit_zero_across_formats() -> Result<(), Box<dyn Error>> {
    for (case_id, input) in [
        ("date_april_31_after", "612 345 678 2026-04-31"),
        ("date_feb_29_before", "2026-02-29 612 345 678"),
    ] {
        let sensitive = [PHONE_GROUPED, input];
        exercise_case(
            case_id,
            input,
            "medium",
            0,
            Counts::new(0, 0, 0),
            &sensitive,
        )?;
    }
    Ok(())
}

#[test]
fn valid_phone_pairs_and_calendar_dates_preserve_exits_across_formats() -> Result<(), Box<dyn Error>>
{
    for (case_id, input, phones) in [
        (
            "phone_pair_grouped",
            format!("{PHONE_GROUPED} {PHONE_GROUPED}"),
            2usize,
        ),
        (
            "date_leap_day_after",
            String::from("612 345 678 2024-02-29"),
            1,
        ),
        (
            "date_april_30_before",
            String::from("2026-04-30 612 345 678"),
            1,
        ),
    ] {
        let sensitive = [PHONE_GROUPED, input.as_str()];
        exercise_case(
            case_id,
            &input,
            "medium",
            1,
            Counts::new(0, 0, phones),
            &sensitive,
        )?;
    }
    Ok(())
}

#[test]
fn labelled_tel_postal_phone_uses_both_thresholds_across_formats() -> Result<(), Box<dyn Error>> {
    for gap in GROUPING_SPACES {
        let input = format!("Tel. 612345678{gap}28018 Madrid");
        let sensitive = ["612345678", "28018", input.as_str()];
        exercise_case(
            &format!("labelled_postal_critical_{}", gap.len()),
            &input,
            "critical",
            0,
            Counts::new(0, 0, 1),
            &sensitive,
        )?;
        exercise_case(
            &format!("labelled_postal_medium_{}", gap.len()),
            &input,
            "medium",
            1,
            Counts::new(0, 0, 1),
            &sensitive,
        )?;
    }
    Ok(())
}

#[test]
fn ambiguous_luhn_cards_and_unlabelled_lookalikes_keep_outcomes_across_formats()
-> Result<(), Box<dyn Error>> {
    let cases = [
        (
            "unlabelled_9_5_nbsp",
            format!("612345678{NBSP}28018 Madrid"),
            1usize,
            1usize,
        ),
        (
            "ambiguous_9_9_nnbsp",
            format!("612345678{NNBSP}712345676"),
            1,
            2,
        ),
        (
            "distant_label_keeps_card",
            format!("Tel. info 612345678{NBSP}28018 Madrid"),
            1,
            1,
        ),
        ("ordinary_card_after_label", format!("Tel. {CARD_A}"), 1, 0),
    ];
    for (case_id, input, cards, phones) in cases {
        let sensitive = [CARD_A, "612345678", "28018", "712345676", input.as_str()];
        exercise_case(
            case_id,
            &input,
            "critical",
            1,
            Counts::new(cards, 0, phones),
            &sensitive,
        )?;
    }
    Ok(())
}

#[test]
fn label_in_separate_line_or_field_does_not_suppress_card_across_formats()
-> Result<(), Box<dyn Error>> {
    let input = format!("612345678{NBSP}28018 Madrid");
    let sensitive = ["612345678", "28018", input.as_str()];
    exercise_split_label_case("split_label_no_context", &input, &sensitive)
}

#[test]
fn attached_ext_extension_labels_exit_zero_across_formats() -> Result<(), Box<dyn Error>> {
    for (case_id, input) in [
        ("ext_compact_lower", "ext.612345678"),
        ("ext_dotted_mixed", "Ext.612.345.678"),
        ("ext_uppercase", "EXT.612345678"),
    ] {
        let sensitive = ["612345678", "Ext.612.345.678", input];
        exercise_case(
            case_id,
            input,
            "medium",
            0,
            Counts::new(0, 0, 0),
            &sensitive,
        )?;
    }
    Ok(())
}

#[test]
fn accepted_period_labels_keep_phone_exit_one_across_formats() -> Result<(), Box<dyn Error>> {
    for (case_id, input) in [
        ("tel_attached", "Tel.612345678"),
        ("tel_accent", "Tél.612345678"),
        ("text_embedded_ext", "text.612345678"),
        ("ext_spaced", "ext. 612345678"),
    ] {
        let sensitive = ["612345678", input];
        exercise_case(
            case_id,
            input,
            "medium",
            1,
            Counts::new(0, 0, 1),
            &sensitive,
        )?;
    }
    Ok(())
}
