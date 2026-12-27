use std::io::{self, Write};

use veilrag_core::registry::{BUILTIN_DETECTOR_COUNT, BuiltinDetector};

use crate::sanitize::evidence::SanitizeBatchSummary;
use crate::scan::Summary;

const ALWAYS_SHOWN_DETECTORS: [BuiltinDetector; 6] = [
    BuiltinDetector::Dni,
    BuiltinDetector::Email,
    BuiltinDetector::EsPhone,
    BuiltinDetector::Iban,
    BuiltinDetector::Nie,
    BuiltinDetector::PaymentCard,
];

const OPTIONAL_DETECTORS: [BuiltinDetector; 16] = [
    BuiltinDetector::Cif,
    BuiltinDetector::Nif,
    BuiltinDetector::Nuss,
    BuiltinDetector::SecretOpenAi,
    BuiltinDetector::SecretAnthropic,
    BuiltinDetector::SecretAwsAccessKeyId,
    BuiltinDetector::SecretStripe,
    BuiltinDetector::SecretGithub,
    BuiltinDetector::SecretJwt,
    BuiltinDetector::SecretPemPrivateKey,
    BuiltinDetector::SecretConnectionString,
    BuiltinDetector::ContextHealth,
    BuiltinDetector::ContextUnion,
    BuiltinDetector::ContextGenetic,
    BuiltinDetector::ContextBiometric,
    BuiltinDetector::ContextEmployment,
];

// Compile-time proof that the summary row tables cover every registered
// built-in detector exactly once with no omissions or duplicates.
const _: () = {
    assert!(ALWAYS_SHOWN_DETECTORS.len() + OPTIONAL_DETECTORS.len() == BUILTIN_DETECTOR_COUNT);
    let mut seen = [false; BUILTIN_DETECTOR_COUNT];
    let mut i = 0usize;
    while i < ALWAYS_SHOWN_DETECTORS.len() {
        let slot = ALWAYS_SHOWN_DETECTORS[i].index();
        assert!(!seen[slot]);
        seen[slot] = true;
        i += 1;
    }
    let mut j = 0usize;
    while j < OPTIONAL_DETECTORS.len() {
        let slot = OPTIONAL_DETECTORS[j].index();
        assert!(!seen[slot]);
        seen[slot] = true;
        j += 1;
    }
    let mut k = 0usize;
    while k < BUILTIN_DETECTOR_COUNT {
        assert!(seen[k]);
        k += 1;
    }
};

const fn detector_label(detector: BuiltinDetector) -> &'static str {
    match detector {
        BuiltinDetector::Dni => "DNI",
        BuiltinDetector::Email => "Email",
        BuiltinDetector::EsPhone => "Spanish phone",
        BuiltinDetector::Iban => "IBAN",
        BuiltinDetector::Nie => "NIE",
        BuiltinDetector::PaymentCard => "Payment card",
        BuiltinDetector::Cif => "CIF",
        BuiltinDetector::Nif => "NIF",
        BuiltinDetector::Nuss => "NUSS",
        BuiltinDetector::SecretOpenAi => "OpenAI secret",
        BuiltinDetector::SecretAnthropic => "Anthropic secret",
        BuiltinDetector::SecretAwsAccessKeyId => "AWS access key ID",
        BuiltinDetector::SecretStripe => "Stripe secret",
        BuiltinDetector::SecretGithub => "GitHub secret",
        BuiltinDetector::SecretJwt => "JWT",
        BuiltinDetector::SecretPemPrivateKey => "PEM private key",
        BuiltinDetector::SecretConnectionString => "Connection string",
        BuiltinDetector::ContextHealth => "Health context",
        BuiltinDetector::ContextUnion => "Union membership context",
        BuiltinDetector::ContextGenetic => "Genetic context",
        BuiltinDetector::ContextBiometric => "Biometric context",
        BuiltinDetector::ContextEmployment => "Employment context",
    }
}

pub(crate) fn render(out: &mut impl Write, summary: &Summary) -> io::Result<()> {
    let review = summary
        .discovered
        .checked_sub(summary.analyzed)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "analyzed file count exceeds discovered file count",
            )
        })?;
    if summary.advisory_review > summary.discovered {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "advisory review file count exceeds discovered file count",
        ));
    }
    let total = summary.total_findings();

    write_row(out, "Files discovered", summary.discovered)?;
    write_row(out, "Files analyzed", summary.analyzed)?;
    write_row(out, "Files requiring review", review)?;
    if summary.advisory_review != 0 {
        write_row(
            out,
            "Files requiring advisory review",
            summary.advisory_review,
        )?;
    }
    write_row(out, "Files unreadable", summary.unreadable)?;
    write_row(out, "Files unsupported", summary.unsupported)?;
    write_row(out, "Files truncated", summary.truncated)?;
    for detector in ALWAYS_SHOWN_DETECTORS {
        write_row(
            out,
            detector_label(detector),
            summary.detector_count(detector),
        )?;
    }
    for detector in OPTIONAL_DETECTORS {
        let count = summary.detector_count(detector);
        if count != 0 {
            write_row(out, detector_label(detector), count)?;
        }
    }
    write_row(out, "Total findings", total)?;
    write_row(
        out,
        "Status",
        if summary.incomplete {
            "INCOMPLETE"
        } else {
            "COMPLETE"
        },
    )?;

    Ok(())
}

fn write_row(out: &mut impl Write, label: &str, value: impl std::fmt::Display) -> io::Result<()> {
    out.write_all(label.as_bytes())?;
    out.write_all(b": ")?;
    write!(out, "{value}")?;
    out.write_all(b"\n")
}

pub(crate) fn render_sanitize(
    out: &mut impl Write,
    summary: &SanitizeBatchSummary,
) -> io::Result<()> {
    if summary.review_required > summary.published {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "review required count exceeds published copy count",
        ));
    }

    write_row(out, "Published", summary.published)?;
    write_row(out, "Withheld", summary.withheld)?;
    write_row(out, "Review required", summary.review_required)?;
    write_row(
        out,
        "Incomplete",
        if summary.incomplete { "yes" } else { "no" },
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io::{self, Write};

    use veilrag_core::registry::{BUILTIN_DETECTOR_COUNT, BuiltinDetector};

    use super::{OPTIONAL_DETECTORS, detector_label, render, render_sanitize};
    use crate::sanitize::evidence::SanitizeBatchSummary;
    use crate::scan::Summary;

    const SAMPLE_OUTPUT: &str = "\
Files discovered: 9
Files analyzed: 6
Files requiring review: 3
Files unreadable: 1
Files unsupported: 1
Files truncated: 1
DNI: 2
Email: 3
Spanish phone: 4
IBAN: 5
NIE: 6
Payment card: 7
Total findings: 27
Status: COMPLETE
";

    fn sample_summary() -> Summary {
        let mut summary = Summary {
            discovered: 9,
            analyzed: 6,
            unreadable: 1,
            unsupported: 1,
            truncated: 1,
            incomplete: false,
            ..Summary::default()
        };
        summary.findings.set(BuiltinDetector::Dni, 2);
        summary.findings.set(BuiltinDetector::Email, 3);
        summary.findings.set(BuiltinDetector::EsPhone, 4);
        summary.findings.set(BuiltinDetector::Iban, 5);
        summary.findings.set(BuiltinDetector::Nie, 6);
        summary.findings.set(BuiltinDetector::PaymentCard, 7);
        summary
    }

    fn render_to_string(summary: &Summary) -> Result<String, Box<dyn Error>> {
        let mut out = Vec::new();
        render(&mut out, summary)?;
        Ok(String::from_utf8(out)?)
    }

    #[test]
    fn renders_exact_label_order_and_values() -> Result<(), Box<dyn Error>> {
        assert_eq!(render_to_string(&sample_summary())?, SAMPLE_OUTPUT);
        Ok(())
    }

    #[test]
    fn renders_all_zero_rows_for_default_summary() -> Result<(), Box<dyn Error>> {
        let expected = "\
Files discovered: 0
Files analyzed: 0
Files requiring review: 0
Files unreadable: 0
Files unsupported: 0
Files truncated: 0
DNI: 0
Email: 0
Spanish phone: 0
IBAN: 0
NIE: 0
Payment card: 0
Total findings: 0
Status: COMPLETE
";
        assert_eq!(render_to_string(&Summary::default())?, expected);
        Ok(())
    }

    #[test]
    fn renders_all_legacy_finding_types_and_incomplete_status() -> Result<(), Box<dyn Error>> {
        let mut summary = Summary {
            discovered: 10,
            analyzed: 8,
            unreadable: 1,
            unsupported: 1,
            truncated: 0,
            incomplete: true,
            ..Summary::default()
        };
        summary.findings.set(BuiltinDetector::Dni, 1);
        summary.findings.set(BuiltinDetector::Email, 2);
        summary.findings.set(BuiltinDetector::EsPhone, 3);
        summary.findings.set(BuiltinDetector::Iban, 4);
        summary.findings.set(BuiltinDetector::Nie, 5);
        summary.findings.set(BuiltinDetector::PaymentCard, 6);
        summary.findings.set(BuiltinDetector::Cif, 7);
        summary.findings.set(BuiltinDetector::Nif, 8);
        summary.findings.set(BuiltinDetector::Nuss, 9);
        let expected = "\
Files discovered: 10
Files analyzed: 8
Files requiring review: 2
Files unreadable: 1
Files unsupported: 1
Files truncated: 0
DNI: 1
Email: 2
Spanish phone: 3
IBAN: 4
NIE: 5
Payment card: 6
CIF: 7
NIF: 8
NUSS: 9
Total findings: 45
Status: INCOMPLETE
";
        assert_eq!(render_to_string(&summary)?, expected);
        Ok(())
    }

    #[test]
    fn renders_all_22_detectors_and_advisory_review_in_exact_contract_order()
    -> Result<(), Box<dyn Error>> {
        let mut summary = Summary {
            discovered: 12,
            analyzed: 10,
            advisory_review: 4,
            unreadable: 1,
            unsupported: 1,
            truncated: 0,
            incomplete: true,
            ..Summary::default()
        };
        let ordered = [
            (BuiltinDetector::Dni, 1),
            (BuiltinDetector::Email, 2),
            (BuiltinDetector::EsPhone, 3),
            (BuiltinDetector::Iban, 4),
            (BuiltinDetector::Nie, 5),
            (BuiltinDetector::PaymentCard, 6),
            (BuiltinDetector::Cif, 7),
            (BuiltinDetector::Nif, 8),
            (BuiltinDetector::Nuss, 9),
            (BuiltinDetector::SecretOpenAi, 10),
            (BuiltinDetector::SecretAnthropic, 11),
            (BuiltinDetector::SecretAwsAccessKeyId, 12),
            (BuiltinDetector::SecretStripe, 13),
            (BuiltinDetector::SecretGithub, 14),
            (BuiltinDetector::SecretJwt, 15),
            (BuiltinDetector::SecretPemPrivateKey, 16),
            (BuiltinDetector::SecretConnectionString, 17),
            (BuiltinDetector::ContextHealth, 18),
            (BuiltinDetector::ContextUnion, 19),
            (BuiltinDetector::ContextGenetic, 20),
            (BuiltinDetector::ContextBiometric, 21),
            (BuiltinDetector::ContextEmployment, 22),
        ];
        for (detector, count) in ordered {
            summary.findings.set(detector, count);
        }

        let expected = "\
Files discovered: 12
Files analyzed: 10
Files requiring review: 2
Files requiring advisory review: 4
Files unreadable: 1
Files unsupported: 1
Files truncated: 0
DNI: 1
Email: 2
Spanish phone: 3
IBAN: 4
NIE: 5
Payment card: 6
CIF: 7
NIF: 8
NUSS: 9
OpenAI secret: 10
Anthropic secret: 11
AWS access key ID: 12
Stripe secret: 13
GitHub secret: 14
JWT: 15
PEM private key: 16
Connection string: 17
Health context: 18
Union membership context: 19
Genetic context: 20
Biometric context: 21
Employment context: 22
Total findings: 253
Status: INCOMPLETE
";
        assert_eq!(render_to_string(&summary)?, expected);
        Ok(())
    }

    #[test]
    fn suppresses_each_of_the_14_new_rows_independently_at_zero() -> Result<(), Box<dyn Error>> {
        // 1. Advisory review row alone (nonzero advisory_review with zero detector counts).
        let advisory_only_row = Summary {
            discovered: 1,
            analyzed: 1,
            advisory_review: 1,
            ..Summary::default()
        };
        let rendered_advisory_row = render_to_string(&advisory_only_row)?;
        assert!(rendered_advisory_row.contains(
            "Files requiring review: 0\nFiles requiring advisory review: 1\nFiles unreadable: 0\n"
        ));
        for detector in OPTIONAL_DETECTORS {
            let prefix = format!("{}: ", detector_label(detector));
            assert!(!rendered_advisory_row.contains(&prefix));
        }

        // 2. Each of the 13 new detector rows (8 secrets + 5 advisory) appears only when nonzero.
        let new_detectors = &OPTIONAL_DETECTORS[3..];
        assert_eq!(new_detectors.len(), 13);
        for &active in new_detectors {
            let mut summary = Summary {
                discovered: 1,
                analyzed: 1,
                ..Summary::default()
            };
            summary.findings.set(active, 1);
            let rendered = render_to_string(&summary)?;
            assert!(!rendered.contains("Files requiring advisory review:"));
            for &candidate in OPTIONAL_DETECTORS.iter() {
                let row = format!("{}: 1\n", detector_label(candidate));
                if candidate == active {
                    assert!(
                        rendered.contains(&row),
                        "missing row for {:?}",
                        candidate.id()
                    );
                } else {
                    assert!(
                        !rendered.contains(&format!("{}: ", detector_label(candidate))),
                        "unexpected row for {:?}",
                        candidate.id()
                    );
                }
            }
            assert!(rendered.contains("Total findings: 1\n"));
        }
        Ok(())
    }

    #[test]
    fn renders_large_total_in_u128() -> Result<(), Box<dyn Error>> {
        let big = usize::MAX;
        let mut summary = Summary {
            discovered: big,
            analyzed: 0,
            advisory_review: big,
            unreadable: 0,
            unsupported: 0,
            truncated: 0,
            incomplete: false,
            ..Summary::default()
        };
        for detector in BuiltinDetector::ALL {
            summary.findings.set(detector, big);
        }
        let total = big as u128 * BUILTIN_DETECTOR_COUNT as u128;
        let expected = format!(
            "\
Files discovered: {big}
Files analyzed: 0
Files requiring review: {big}
Files requiring advisory review: {big}
Files unreadable: 0
Files unsupported: 0
Files truncated: 0
DNI: {big}
Email: {big}
Spanish phone: {big}
IBAN: {big}
NIE: {big}
Payment card: {big}
CIF: {big}
NIF: {big}
NUSS: {big}
OpenAI secret: {big}
Anthropic secret: {big}
AWS access key ID: {big}
Stripe secret: {big}
GitHub secret: {big}
JWT: {big}
PEM private key: {big}
Connection string: {big}
Health context: {big}
Union membership context: {big}
Genetic context: {big}
Biometric context: {big}
Employment context: {big}
Total findings: {total}
Status: COMPLETE
"
        );

        assert_eq!(render_to_string(&summary)?, expected);
        Ok(())
    }

    #[test]
    fn rejects_analyzed_or_advisory_count_above_discovered_without_writing()
    -> Result<(), Box<dyn Error>> {
        for (discovered, analyzed, advisory_review) in [(4, 5, 0), (0, 1, 0), (4, 4, 5), (0, 0, 1)]
        {
            let mut summary = Summary {
                discovered,
                analyzed,
                advisory_review,
                ..Summary::default()
            };
            summary.findings.set(BuiltinDetector::Dni, 3);
            let mut out = Vec::new();

            match render(&mut out, &summary) {
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::InvalidData),
                Ok(()) => return Err("expected InvalidData for inconsistent counts".into()),
            }
            assert!(out.is_empty(), "inconsistent summary must not write output");
        }

        Ok(())
    }

    #[test]
    fn completes_output_through_short_writes() -> Result<(), Box<dyn Error>> {
        let mut out = ShortWriter {
            bytes: Vec::new(),
            max_write: 1,
        };

        render(&mut out, &sample_summary())?;

        assert_eq!(String::from_utf8(out.bytes)?, SAMPLE_OUTPUT);
        Ok(())
    }

    #[test]
    fn propagates_terminal_sink_failure() -> Result<(), Box<dyn Error>> {
        let mut immediate = FailingAfter { remaining: 0 };
        match render(&mut immediate, &sample_summary()) {
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::BrokenPipe),
            Ok(()) => return Err("expected BrokenPipe from failing sink".into()),
        }

        let mut mid_stream = FailingAfter { remaining: 17 };
        match render(&mut mid_stream, &sample_summary()) {
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::BrokenPipe),
            Ok(()) => return Err("expected BrokenPipe from failing sink".into()),
        }

        Ok(())
    }

    #[test]
    fn renders_sanitize_summary_with_exact_frozen_format() -> Result<(), Box<dyn Error>> {
        let mut out = Vec::new();
        let complete = SanitizeBatchSummary {
            published: 3,
            withheld: 0,
            review_required: 2,
            incomplete: false,
        };
        render_sanitize(&mut out, &complete)?;
        assert_eq!(
            String::from_utf8(out)?,
            "Published: 3\nWithheld: 0\nReview required: 2\nIncomplete: no\n"
        );

        let mut incomplete_out = Vec::new();
        let incomplete = SanitizeBatchSummary {
            published: 2,
            withheld: 1,
            review_required: 1,
            incomplete: true,
        };
        render_sanitize(&mut incomplete_out, &incomplete)?;
        assert_eq!(
            String::from_utf8(incomplete_out)?,
            "Published: 2\nWithheld: 1\nReview required: 1\nIncomplete: yes\n"
        );

        Ok(())
    }

    #[test]
    fn rejects_sanitize_review_count_above_published_without_writing() -> Result<(), Box<dyn Error>>
    {
        let invalid = SanitizeBatchSummary {
            published: 1,
            withheld: 2,
            review_required: 2,
            incomplete: true,
        };
        let mut out = Vec::new();
        match render_sanitize(&mut out, &invalid) {
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::InvalidData),
            Ok(()) => return Err("expected InvalidData for inconsistent sanitize counts".into()),
        }
        assert!(out.is_empty());
        Ok(())
    }

    struct ShortWriter {
        bytes: Vec<u8>,
        max_write: usize,
    }

    impl Write for ShortWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let len = buf.len().min(self.max_write);
            self.bytes.extend_from_slice(&buf[..len]);
            Ok(len)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct FailingAfter {
        remaining: usize,
    }

    impl Write for FailingAfter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "synthetic sink failure",
                ));
            }
            let len = buf.len().min(self.remaining);
            self.remaining -= len;
            Ok(len)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}
