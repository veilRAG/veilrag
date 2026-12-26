//! Spanish identifier detectors.

mod cif;
mod dni;
mod nie;
mod nif;
mod nuss;
mod phone;

pub use cif::{CifDetector, cif_check_characters, cif_control_value, find_cif_candidates};
pub use dni::{DniDetector, dni_check_letter, find_dni_candidates};
pub use nie::{NieDetector, find_nie_candidates, nie_check_letter, normalize_nie_prefix};
pub use nif::{NifDetector, find_nif_candidates, nif_check_letter};
pub use nuss::{NussDetector, find_nuss_candidates, nuss_check_control};
pub use phone::{SpainPhoneDetector, find_spain_phone_candidates, normalize_spain_phone};

pub(crate) use crate::detectors::boundary::{AlnumRunStarts, has_valid_right_boundary};

/// Official Spanish Ministry of Interior mod-23 check-letter table.
///
/// Contains 23 uppercase ASCII letters and excludes `I`, `Ñ`, `O`, and `U`.
const MOD23_TABLE: &[u8; 23] = b"TRWAGMYFPDXBNJZSQVHLCKE";

/// Computes the official Spanish mod-23 check letter for `number`.
pub(crate) const fn mod23_letter(number: u32) -> char {
    MOD23_TABLE[(number % 23) as usize] as char
}

/// Returns the byte length (`2`) of an optional attached ASCII `ES` VAT prefix
/// (`ES`, `es`, `Es`, `eS`) at the start of `bytes`, or `0` when absent.
const fn es_vat_prefix_len(bytes: &[u8]) -> usize {
    match bytes {
        [b'E' | b'e', b'S' | b's', ..] => 2,
        _ => 0,
    }
}

/// Parses a slice of ASCII decimal digits into `u32`, returning `None` if any
/// byte is not an ASCII digit or on arithmetic overflow.
pub(crate) fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    let mut value = 0u32;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))?;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::{
        AlnumRunStarts, es_vat_prefix_len, has_valid_right_boundary, mod23_letter,
        parse_ascii_digits,
    };

    #[test]
    fn helpers_handle_boundaries_overflow_and_unicode_runs() {
        assert_eq!(mod23_letter(0), 'T');
        assert_eq!(mod23_letter(22), 'E');
        assert_eq!(mod23_letter(23), 'T');

        for prefixed in [b"ES123".as_slice(), b"es123", b"Es123", b"eS123", b"ES"] {
            assert_eq!(es_vat_prefix_len(prefixed), 2);
        }
        for unprefixed in [
            b"".as_slice(),
            b"E",
            b"E12345674",
            b"E-S",
            b"FR12345674",
            b"XES12345678Z",
            "\u{0415}S12345678Z".as_bytes(),
        ] {
            assert_eq!(es_vat_prefix_len(unprefixed), 0);
        }

        assert_eq!(parse_ascii_digits(b"00123456"), Some(123_456));
        assert_eq!(parse_ascii_digits(b"12a4"), None);
        assert_eq!(parse_ascii_digits(b"9999999999"), None);
        assert_eq!(parse_ascii_digits(b"4294967296"), None);

        let sample = "Café-123";
        // 'é' spans bytes 3..5; byte 4 is mid-character.
        assert!(!has_valid_right_boundary(sample, 4));
        assert!(!has_valid_right_boundary(sample, sample.len() + 1));
        assert!(has_valid_right_boundary(sample, 5));
        assert!(has_valid_right_boundary(sample, sample.len()));
        assert!(!has_valid_right_boundary(sample, 0));

        let starts: Vec<usize> = AlnumRunStarts::new("Café_123-😀A").collect();
        assert_eq!(starts, vec![0, 6, 14]);
    }

    #[test]
    fn es_vat_prefix_cross_detector_safety_with_spanish_iban()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::{CifDetector, DniDetector, NieDetector, NifDetector};
        use crate::detectors::common::IbanDetector;
        use crate::scanner::Scanner;

        let scanner = Scanner::builder()
            .register(CifDetector)
            .register(DniDetector)
            .register(NieDetector)
            .register(NifDetector)
            .register(IbanDetector)
            .build()?;

        // Compact, spaced, and hyphenated Spanish IBANs must produce ONLY iban findings.
        for iban in [
            "ES9121000418450200051332",
            "ES91 2100 0418 4502 0005 1332",
            "ES91-2100-0418-4502-0005-1332",
        ] {
            let report = scanner.scan(iban)?;
            assert!(report.is_complete(), "iban={iban:?}");
            let findings: Vec<(&str, Option<&str>)> = report
                .findings()
                .iter()
                .map(|finding| (finding.detector_id().as_str(), finding.span().slice(iban)))
                .collect();
            assert_eq!(findings, vec![("iban", Some(iban))], "iban={iban:?}");
        }

        // Combined document with attached ES, separated ES, and compact IBAN.
        let mixed = "VAT ESA12345674 ES12345678Z esX1234567L eSK1234567L ES 12345678Z ES-A12345674 IBAN ES9121000418450200051332";
        let report = scanner.scan(mixed)?;
        assert!(report.is_complete());
        let actual: Vec<(&str, Option<&str>)> = report
            .findings()
            .iter()
            .map(|finding| (finding.detector_id().as_str(), finding.span().slice(mixed)))
            .collect();
        assert_eq!(
            actual,
            vec![
                ("cif", Some("ESA12345674")),
                ("dni", Some("ES12345678Z")),
                ("nie", Some("esX1234567L")),
                ("nif", Some("eSK1234567L")),
                ("dni", Some("12345678Z")),
                ("cif", Some("A12345674")),
                ("iban", Some("ES9121000418450200051332")),
            ]
        );
        Ok(())
    }
}
