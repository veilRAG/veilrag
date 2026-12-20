//! Independent core regression coverage for issue #14: foreign Spanish phone
//! prefixes must reject round-wrapped national numbers without hiding local
//! numbers or Spanish-prefixed controls.

use std::error::Error;

use veilrag_core::detectors::spain::{SpainPhoneDetector, find_spain_phone_candidates};
use veilrag_core::{Finding, ScanStatus, Scanner, Severity, Span};

const COMPACT_NSN: &str = "612345678";
const GROUPED_NSN: &str = "612 345 678";
const HYPHEN_GROUPED_NSN: &str = "612-345-678";
const NSN_FORMS: [&str; 3] = [COMPACT_NSN, GROUPED_NSN, HYPHEN_GROUPED_NSN];

const VERTICAL_SEPARATORS: [&str; 8] = [
    "\n", "\r", "\r\n", "\u{000B}", "\u{000C}", "\u{0085}", "\u{2028}", "\u{2029}",
];

const HORIZONTAL_GAPS: [&str; 14] = [
    " ", "\t", "/", "-", ".", "\u{00A0}", "\u{202F}", "\u{2003}", "\u{200B}", "\u{2010}",
    "\u{2011}", "\u{2012}", "\u{2013}", "\u{2014}",
];

fn build_phone_scanner() -> Result<Scanner, Box<dyn Error>> {
    let scanner = Scanner::builder().register(SpainPhoneDetector).build()?;
    Ok(scanner)
}

fn assert_phone_spans(
    scanner: &Scanner,
    case_id: &str,
    input: &str,
    expected: &[(usize, usize)],
) -> Result<(), Box<dyn Error>> {
    let iterator_spans: Vec<(usize, usize)> = find_spain_phone_candidates(input)
        .map(|span| (span.start(), span.end()))
        .collect();
    assert_eq!(
        iterator_spans, expected,
        "case={case_id} input={input:?} iterator spans mismatch"
    );

    let mut expected_findings = Vec::with_capacity(expected.len());
    for &(start, end) in expected {
        expected_findings.push(Finding::new(
            SpainPhoneDetector::ID,
            Span::new(input, start, end)?,
            Severity::Medium,
        ));
    }
    expected_findings.sort();

    let report = scanner.scan(input)?;
    assert_eq!(report.status(), ScanStatus::Complete, "case={case_id}");
    assert!(report.is_complete(), "case={case_id}");
    assert_eq!(
        report.candidates_evaluated(),
        expected.len(),
        "case={case_id} input={input:?} candidate count mismatch"
    );
    assert_eq!(
        report.findings(),
        expected_findings.as_slice(),
        "case={case_id} input={input:?} scanner findings mismatch"
    );
    Ok(())
}

#[test]
fn unwrapped_foreign_prefix_variants_remain_rejected() -> Result<(), Box<dyn Error>> {
    let scanner = build_phone_scanner()?;
    for prefix in ["+33 ", "0033 ", "+33 (0) ", "0033 (0) "] {
        for nsn in NSN_FORMS {
            let input = format!("{prefix}{nsn}");
            let case_id = format!("unwrapped prefix={prefix:?} nsn={nsn:?}");
            assert_phone_spans(&scanner, &case_id, &input, &[])?;
        }
    }
    Ok(())
}

#[test]
fn foreign_parenthesized_compact_and_grouped_numbers_are_rejected() -> Result<(), Box<dyn Error>> {
    let scanner = build_phone_scanner()?;
    for prefix in ["+33 ", "0033 ", "+33 (0) ", "0033 (0) "] {
        for nsn in NSN_FORMS {
            let input = format!("{prefix}({nsn})");
            let case_id = format!("round prefix={prefix:?} nsn={nsn:?}");
            assert_phone_spans(&scanner, &case_id, &input, &[])?;
        }
    }
    Ok(())
}

#[test]
fn foreign_nested_parenthesized_numbers_are_rejected() -> Result<(), Box<dyn Error>> {
    let scanner = build_phone_scanner()?;
    for prefix in ["+33 ", "0033 ", "+33 (0) ", "0033 (0) "] {
        for nsn in NSN_FORMS {
            for depth in [2usize, 3] {
                let input = format!("{prefix}{}{nsn}{}", "(".repeat(depth), ")".repeat(depth));
                let case_id = format!("nested depth={depth} prefix={prefix:?} nsn={nsn:?}");
                assert_phone_spans(&scanner, &case_id, &input, &[])?;
            }
        }
    }
    Ok(())
}

#[test]
fn foreign_adjacent_parenthesized_numbers_are_rejected() -> Result<(), Box<dyn Error>> {
    let scanner = build_phone_scanner()?;
    for input in [
        "+33(612345678)",
        "+33(612 345 678)",
        "+33((612345678))",
        "0033(612345678)",
        "0033(612 345 678)",
        "0033((612 345 678))",
        "+33 (0)(612345678)",
        "0033 (0)(612 345 678)",
    ] {
        assert_phone_spans(&scanner, input, input, &[])?;
    }
    Ok(())
}

#[test]
fn parenthesized_local_numbers_keep_inner_spans() -> Result<(), Box<dyn Error>> {
    let scanner = build_phone_scanner()?;
    for nsn in NSN_FORMS {
        let input = format!("({nsn})");
        assert_phone_spans(&scanner, &input, &input, &[(1, 1 + nsn.len())])?;
    }
    Ok(())
}

#[test]
fn spanish_prefixed_parenthesized_numbers_keep_inner_spans() -> Result<(), Box<dyn Error>> {
    let scanner = build_phone_scanner()?;
    for prefix in ["+34 ", "0034 "] {
        for nsn in NSN_FORMS {
            let input = format!("{prefix}({nsn})");
            let start = prefix.len() + 1;
            assert_phone_spans(&scanner, &input, &input, &[(start, start + nsn.len())])?;
        }
    }
    Ok(())
}

#[test]
fn spanish_prefixed_unwrapped_numbers_keep_full_spans() -> Result<(), Box<dyn Error>> {
    let scanner = build_phone_scanner()?;
    for input in [
        format!("+34 {COMPACT_NSN}"),
        format!("+34 {GROUPED_NSN}"),
        format!("+34 {HYPHEN_GROUPED_NSN}"),
        "+34612345678".to_owned(),
        "+34-612-345-678".to_owned(),
        format!("0034 {COMPACT_NSN}"),
        format!("0034 {GROUPED_NSN}"),
        "0034612345678".to_owned(),
        "0034-612-345-678".to_owned(),
    ] {
        assert_phone_spans(&scanner, &input, &input, &[(0, input.len())])?;
    }
    Ok(())
}

#[test]
fn vertical_separators_isolate_local_numbers_from_foreign_prefixes() -> Result<(), Box<dyn Error>> {
    let scanner = build_phone_scanner()?;
    for sep in VERTICAL_SEPARATORS {
        let unwrapped = format!("+33{sep}612 345 678");
        let unwrapped_start = "+33".len() + sep.len();
        assert_phone_spans(
            &scanner,
            &format!("vertical unwrapped sep={sep:?}"),
            &unwrapped,
            &[(unwrapped_start, unwrapped_start + "612 345 678".len())],
        )?;

        let wrapped = format!("+33{sep}(612 345 678)");
        let wrapped_start = "+33".len() + sep.len() + 1;
        assert_phone_spans(
            &scanner,
            &format!("vertical wrapped sep={sep:?}"),
            &wrapped,
            &[(wrapped_start, wrapped_start + "612 345 678".len())],
        )?;

        let trunk = format!("+33 (0){sep}(612345678)");
        let trunk_start = "+33 (0)".len() + sep.len() + 1;
        assert_phone_spans(
            &scanner,
            &format!("vertical trunk sep={sep:?}"),
            &trunk,
            &[(trunk_start, trunk_start + "612345678".len())],
        )?;
    }
    Ok(())
}

#[test]
fn horizontal_gaps_preserve_foreign_prefix_rejection_for_wrapped_numbers()
-> Result<(), Box<dyn Error>> {
    let scanner = build_phone_scanner()?;
    for gap in HORIZONTAL_GAPS {
        for input in [
            format!("+33{gap}(612 345 678)"),
            format!("0033{gap}(612345678)"),
            format!("+33 (0){gap}(612 345 678)"),
            format!("0033 (0){gap}(612345678)"),
            format!("+33{gap}((612 345 678))"),
        ] {
            let case_id = format!("horizontal gap={gap:?} input={input:?}");
            assert_phone_spans(&scanner, &case_id, &input, &[])?;
        }
    }
    Ok(())
}

#[test]
fn lookback_window_includes_foreign_prefix_at_exactly_64_bytes() -> Result<(), Box<dyn Error>> {
    let scanner = build_phone_scanner()?;
    let spaces = " ".repeat(60);
    for nsn in [COMPACT_NSN, GROUPED_NSN] {
        let input = format!("+33{spaces}({nsn})");
        let nsn_start = "+33".len() + spaces.len() + 1;
        assert_eq!(
            nsn_start, 64,
            "fixture alignment: NSN must start at byte 64"
        );
        assert_phone_spans(&scanner, &format!("64-byte nsn={nsn:?}"), &input, &[])?;
    }
    Ok(())
}

#[test]
fn lookback_window_excludes_foreign_prefix_beyond_64_bytes() -> Result<(), Box<dyn Error>> {
    let scanner = build_phone_scanner()?;
    let spaces = " ".repeat(61);
    for nsn in [COMPACT_NSN, GROUPED_NSN] {
        let input = format!("+33{spaces}({nsn})");
        let nsn_start = "+33".len() + spaces.len() + 1;
        assert_eq!(
            nsn_start, 65,
            "fixture alignment: NSN must start at byte 65"
        );
        assert_phone_spans(
            &scanner,
            &format!("65-byte nsn={nsn:?}"),
            &input,
            &[(nsn_start, nsn_start + nsn.len())],
        )?;
    }
    Ok(())
}

#[test]
fn many_opening_parens_beyond_lookback_yield_one_local_span() -> Result<(), Box<dyn Error>> {
    let scanner = build_phone_scanner()?;
    let opens = "(".repeat(10_000);

    let local_input = format!("{opens}{COMPACT_NSN}");
    let local_start = opens.len();
    assert_phone_spans(
        &scanner,
        "10000 opens local",
        &local_input,
        &[(local_start, local_start + COMPACT_NSN.len())],
    )?;

    let beyond_lookback_input = format!("+33{opens}{GROUPED_NSN}");
    let beyond_start = "+33".len() + opens.len();
    assert_phone_spans(
        &scanner,
        "10000 opens beyond lookback",
        &beyond_lookback_input,
        &[(beyond_start, beyond_start + GROUPED_NSN.len())],
    )?;
    Ok(())
}
