//! Core regressions for issue #37: an ordinal indicator (`º` or `ª`) delimits an
//! identifier, while a number that carries one (`nº12`, `2ª`) stays separate
//! from the identifiers around it.

use std::error::Error;

use veilrag_core::detectors::common::{
    EmailDetector, IbanDetector, PaymentCardDetector, find_payment_card_candidates,
};
use veilrag_core::detectors::spain::{
    CifDetector, DniDetector, NieDetector, NifDetector, NussDetector, SpainPhoneDetector,
};
use veilrag_core::{ScanStatus, Scanner};

const CARD: &str = "4532 0151 1283 0366";
const SHORT_CARD: &str = "3782 822463 10005";
/// Card layouts whose second group starts with zero, one and eight.
const CARDS: [&str; 3] = [CARD, "4111 1111 1111 1111", SHORT_CARD];
const IBAN: &str = "ES91 2100 0418 4502 0005 1332";
const PHONE: &str = "612345678";

/// Accepted spellings of every identifier, with the detector that reports them.
const IDENTIFIERS: [(&str, &str); 22] = [
    ("dni", "12345678Z"),
    ("dni", "12345678-Z"),
    ("nie", "X1234567L"),
    ("nie", "X-1234567-L"),
    ("cif", "A12345674"),
    ("nif", "K1234567L"),
    ("nif", "K-1234567-L"),
    ("nuss", "281234567840"),
    ("nuss", "28 12345678 40"),
    ("nuss", "28/12345678/40"),
    ("es_phone", PHONE),
    ("es_phone", "612 345 678"),
    ("es_phone", "+34 612 345 678"),
    ("es_phone", "(+34) 612345678"),
    ("es_phone", "0034 612345678"),
    ("payment_card", "4532015112830366"),
    ("payment_card", CARD),
    ("payment_card", "4532-0151-1283-0366"),
    ("payment_card", SHORT_CARD),
    ("iban", "ES9121000418450200051332"),
    ("iban", IBAN),
    ("iban", "ES91-2100-0418-4502-0005-1332"),
];

fn full_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder()
        .register(DniDetector)
        .register(NieDetector)
        .register(CifDetector)
        .register(NifDetector)
        .register(NussDetector)
        .register(SpainPhoneDetector)
        .register(EmailDetector)
        .register(IbanDetector)
        .register(PaymentCardDetector)
        .build()?)
}

fn assert_findings(
    scanner: &Scanner,
    input: &str,
    expected: &[(&str, &str)],
) -> Result<(), Box<dyn Error>> {
    let report = scanner.scan(input)?;
    assert_eq!(report.status(), ScanStatus::Complete, "input={input:?}");
    let actual: Vec<(&str, Option<&str>)> = report
        .findings()
        .iter()
        .map(|finding| (finding.detector_id().as_str(), finding.span().slice(input)))
        .collect();
    let expected: Vec<(&str, Option<&str>)> = expected
        .iter()
        .map(|&(detector, text)| (detector, Some(text)))
        .collect();
    assert_eq!(actual, expected, "input={input:?}");
    Ok(())
}

#[test]
fn ordinal_indicators_delimit_every_identifier_on_both_sides() -> Result<(), Box<dyn Error>> {
    let scanner = full_scanner()?;
    for (detector, text) in IDENTIFIERS {
        for before in ["", "Nº", "n.º", "Mª", "º", "2ª", "nº ", "2ª "] {
            for after in ["", "º", "ª", "ª, "] {
                let input = format!("{before}{text}{after}");
                assert_findings(&scanner, &input, &[(detector, text)])?;
            }
        }
    }
    Ok(())
}

#[test]
fn numbers_with_an_ordinal_indicator_do_not_join_a_card() -> Result<(), Box<dyn Error>> {
    let scanner = full_scanner()?;
    for card in CARDS {
        for before in ["", "nº1 ", "nº12 ", "nº1234 ", "nº123456 ", "2ª ", "Nº"] {
            for after in ["", "ª", " 2ª", " 12º piso", " 123ª"] {
                let input = format!("{before}{card}{after}");
                assert_findings(&scanner, &input, &[("payment_card", card)])?;
            }
        }

        let hyphenated = card.replace(' ', "-");
        for before in ["nº1-", "nº1234-", "nº1234 "] {
            let input = format!("{before}{hyphenated}");
            assert_findings(&scanner, &input, &[("payment_card", &hyphenated)])?;
        }
        // A hyphen after a complete card still means a longer number.
        assert_findings(&scanner, &format!("{hyphenated}-2ª"), &[])?;
    }
    // With `123`, the last three groups would pass Luhn as a 13-digit card.
    assert_findings(
        &scanner,
        "Nº28 12345678 40 123º",
        &[("nuss", "28 12345678 40")],
    )
}

#[test]
fn ordinal_indicators_keep_consecutive_cards_apart_from_other_numbers() -> Result<(), Box<dyn Error>>
{
    let scanner = full_scanner()?;
    for card in CARDS {
        for before in ["", "Nº", "nº ", "nº12 ", "nº1234 "] {
            for after in ["", " 2ª"] {
                let input = format!("{before}{card} {SHORT_CARD}{after}");
                assert_findings(
                    &scanner,
                    &input,
                    &[("payment_card", card), ("payment_card", SHORT_CARD)],
                )?;
            }
        }
    }
    Ok(())
}

#[test]
fn card_candidates_exclude_numbers_with_an_ordinal_indicator() {
    for (input, expected) in [
        (format!("Nº{CARD}"), CARD),
        (format!("nº1234 {SHORT_CARD}"), SHORT_CARD),
        (format!("{SHORT_CARD} 2ª"), SHORT_CARD),
    ] {
        let actual: Vec<Option<&str>> = find_payment_card_candidates(&input)
            .map(|span| span.slice(&input))
            .collect();
        assert_eq!(actual, [Some(expected)], "input={input:?}");
    }
}

#[test]
fn ordinal_numbers_after_a_grouped_iban_are_not_extra_groups() -> Result<(), Box<dyn Error>> {
    let scanner = full_scanner()?;
    for after in [" 2ª cuota", " 12º", " 123ª", " 1234º", "\u{00A0}2ª"] {
        for before in ["", "Nº"] {
            let input = format!("{before}{IBAN}{after}");
            assert_findings(&scanner, &input, &[("iban", IBAN)])?;
        }
    }
    Ok(())
}

#[test]
fn ordinal_numbers_beside_a_grouped_identifier_are_not_extra_groups() -> Result<(), Box<dyn Error>>
{
    let scanner = full_scanner()?;
    for (detector, text) in [
        ("nuss", "28 12345678 40"),
        ("nuss", "28-12345678-40"),
        ("es_phone", "612 345 678"),
        ("es_phone", "612-345-678"),
        ("es_phone", "+34 612 345 678"),
        ("es_phone", "0034 612 345 678"),
        ("payment_card", CARD),
        ("iban", IBAN),
    ] {
        for space in [' ', '\u{00A0}', '\u{202F}'] {
            for (before, after) in [
                ("nº1", "2ª"),
                ("nº12", "12º piso"),
                ("nº1234", "123ª"),
                ("nº001", "2ºA"),
            ] {
                let input = format!("{before}{space}{text}{space}{after}");
                assert_findings(&scanner, &input, &[(detector, text)])?;
            }
        }
    }
    Ok(())
}

#[test]
fn other_numbers_beside_a_grouped_identifier_still_extend_it() -> Result<(), Box<dyn Error>> {
    let scanner = full_scanner()?;
    for text in ["612 345 678", "28 12345678 40"] {
        for (before, after) in [
            ("1 ", ""),
            ("", " 2"),
            // Only the nearest number counts, and only across a space.
            ("nº1 2 ", ""),
            ("", " 2 3ª"),
            ("nº1-", ""),
            ("", "-2ª"),
        ] {
            assert_findings(&scanner, &format!("{before}{text}{after}"), &[])?;
        }
    }
    Ok(())
}

#[test]
fn numbers_after_an_ordinal_indicator_are_not_phone_prefixes() -> Result<(), Box<dyn Error>> {
    let scanner = full_scanner()?;
    for before in ["nº1 ", "nº001 ", "nº0012 ", "nº00 1 ", "nº001/", "nº001: "] {
        let input = format!("{before}{PHONE}");
        assert_findings(&scanner, &input, &[("es_phone", PHONE)])?;
        let input = format!("{before}({PHONE})");
        assert_findings(&scanner, &input, &[("es_phone", PHONE)])?;
    }
    Ok(())
}

#[test]
fn ordinal_indicators_next_to_an_email_do_not_yield_a_partial_address() -> Result<(), Box<dyn Error>>
{
    let scanner = full_scanner()?;
    for input in [
        "mªjose@example.org",
        "jose@example.orgª",
        "jose@example.orgnº12",
    ] {
        assert_findings(&scanner, input, &[])?;
    }
    assert_findings(
        &scanner,
        "nº jose@example.org",
        &[("email", "jose@example.org")],
    )
}
