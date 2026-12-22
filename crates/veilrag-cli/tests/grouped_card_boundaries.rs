#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::OsStr;

use common::{RunOutput, Summary, TempDir, assert_bytes_unchanged, run_veilrag};

const CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_ISSUE17_CARD_7A1C";
const FILENAME_MARKER: &str = "SYNTH_FILENAME_MARKER_ISSUE17_CARD_9B2E";
const PARENT_MARKER: &str = "SYNTH_PARENT_MARKER_ISSUE17_CARD_4D8F";

const CARD_A: &str = "4532 0151 1283 0366";
const CARD_A_COMPACT: &str = "4532015112830366";
const CARD_B: &str = "3782 822463 10005";

#[derive(Clone, Copy)]
enum FixtureFormat {
    Text,
    Markdown,
}

impl FixtureFormat {
    const ALL: [Self; 2] = [Self::Text, Self::Markdown];

    const fn id(self) -> &'static str {
        match self {
            Self::Text => "txt",
            Self::Markdown => "md",
        }
    }

    const fn extension(self) -> &'static str {
        self.id()
    }

    fn render(self, input: &str) -> String {
        match self {
            Self::Text => format!("marker={CONTENT_MARKER}\n{input}\n"),
            Self::Markdown => format!(
                "# Synthetic card review {CONTENT_MARKER}\n\n\
                 Statement row: {input}\n\n\
                 ```text\n\
                 Reference {CONTENT_MARKER}\n\
                 ```\n"
            ),
        }
    }
}

fn expected_summary(payment_cards: usize) -> String {
    Summary {
        discovered: 1,
        analyzed: 1,
        payment_card: payment_cards,
        total: payment_cards,
        ..Summary::complete()
    }
    .render()
}

fn assert_private(case_id: &str, output: &RunOutput, path_text: &str, markers: &[(&str, &str)]) {
    for (channel, rendered) in [
        ("stdout", output.stdout.as_str()),
        ("stderr", output.stderr.as_str()),
    ] {
        for (label, marker) in markers {
            assert!(
                !rendered.contains(marker),
                "privacy leak in case={case_id} channel={channel} marker={label}"
            );
        }
        assert!(
            !rendered.contains(path_text),
            "privacy leak in case={case_id} channel={channel} marker=path"
        );
    }
}

fn exercise_input(
    case_id: &str,
    input: &str,
    expected_cards: usize,
    expected_exit: i32,
) -> Result<(), Box<dyn Error>> {
    let expected_stdout = expected_summary(expected_cards);
    let markers = [
        ("content", CONTENT_MARKER),
        ("filename", FILENAME_MARKER),
        ("parent", PARENT_MARKER),
        ("card_a", CARD_A),
        ("card_a_compact", CARD_A_COMPACT),
        ("card_b", CARD_B),
        ("input", input),
    ];

    for format in FixtureFormat::ALL {
        let case_label = format!("{case_id}_{}", format.id());
        let source = format.render(input);
        let bytes = source.as_bytes();
        let temp = TempDir::new(&format!("grouped-card-{case_id}-{}", format.id()))?;
        let relative = format!(
            "{PARENT_MARKER}/{FILENAME_MARKER}_{case_label}.{}",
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
            Some(expected_exit),
            "unexpected exit code in case={case_label}"
        );
        assert!(
            output.stdout == expected_stdout,
            "unexpected stdout in case={case_label}"
        );
        assert!(
            output.stderr.is_empty(),
            "expected empty output in case={case_label} channel=stderr"
        );
        assert_private(&case_label, &output, &path_text, &markers);
        assert_bytes_unchanged(&case_label, &path, bytes)?;
    }
    Ok(())
}

#[test]
fn single_space_grouped_card_pairs_report_both_cards() -> Result<(), Box<dyn Error>> {
    for (case_id, input) in [
        ("grouped_a_b", format!("{CARD_A} {CARD_B}")),
        ("grouped_b_a", format!("{CARD_B} {CARD_A}")),
        ("grouped_a_a", format!("{CARD_A} {CARD_A}")),
    ] {
        exercise_input(case_id, &input, 2, 1)?;
    }
    Ok(())
}

#[test]
fn grouped_and_compact_neighbors_report_both_cards() -> Result<(), Box<dyn Error>> {
    for (case_id, input) in [
        ("grouped_then_compact", format!("{CARD_A} {CARD_A_COMPACT}")),
        ("compact_then_grouped", format!("{CARD_A_COMPACT} {CARD_A}")),
    ] {
        exercise_input(case_id, &input, 2, 1)?;
    }
    Ok(())
}

#[test]
fn triple_grouped_cards_report_all_three() -> Result<(), Box<dyn Error>> {
    for (case_id, input) in [
        ("triple_repeated_a", format!("{CARD_A} {CARD_A} {CARD_A}")),
        ("triple_mixed_a_b_a", format!("{CARD_A} {CARD_B} {CARD_A}")),
    ] {
        exercise_input(case_id, &input, 3, 1)?;
    }
    Ok(())
}

#[test]
fn tab_and_double_space_controls_keep_two_findings() -> Result<(), Box<dyn Error>> {
    for (case_id, input) in [
        ("grouped_tab_separated", format!("{CARD_A}\t{CARD_A}")),
        (
            "grouped_double_space_separated",
            format!("{CARD_A}  {CARD_A}"),
        ),
    ] {
        exercise_input(case_id, &input, 2, 1)?;
    }
    Ok(())
}

#[test]
fn overlong_card_chains_report_no_cards_and_exit_zero() -> Result<(), Box<dyn Error>> {
    for (case_id, input) in [
        (
            "compact_20_digit_chain",
            String::from("40000000000000000002"),
        ),
        (
            "grouped_20_digit_chain",
            String::from("4000 0000 0000 0000 0002"),
        ),
        (
            "compact_card_with_short_tail",
            String::from("45320151128303661234"),
        ),
        ("grouped_card_with_short_tail", format!("{CARD_A} 1234")),
        (
            "grouped_card_with_invalid_tail",
            format!("{CARD_A} 3782 822463 10006"),
        ),
    ] {
        exercise_input(case_id, &input, 0, 0)?;
    }
    Ok(())
}
