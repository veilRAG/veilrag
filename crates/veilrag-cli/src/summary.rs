use std::io::{self, Write};

use crate::scan::Summary;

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
    let total = summary.dni as u128
        + summary.email as u128
        + summary.es_phone as u128
        + summary.iban as u128
        + summary.nie as u128
        + summary.payment_card as u128
        + summary.cif as u128
        + summary.nif as u128
        + summary.nuss as u128;

    write_row(out, "Files discovered", summary.discovered)?;
    write_row(out, "Files analyzed", summary.analyzed)?;
    write_row(out, "Files requiring review", review)?;
    write_row(out, "Files unreadable", summary.unreadable)?;
    write_row(out, "Files unsupported", summary.unsupported)?;
    write_row(out, "Files truncated", summary.truncated)?;
    write_row(out, "DNI", summary.dni)?;
    write_row(out, "Email", summary.email)?;
    write_row(out, "Spanish phone", summary.es_phone)?;
    write_row(out, "IBAN", summary.iban)?;
    write_row(out, "NIE", summary.nie)?;
    write_row(out, "Payment card", summary.payment_card)?;
    for (label, count) in [
        ("CIF", summary.cif),
        ("NIF", summary.nif),
        ("NUSS", summary.nuss),
    ] {
        if count != 0 {
            write_row(out, label, count)?;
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

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io::{self, Write};

    use super::render;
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
        Summary {
            discovered: 9,
            analyzed: 6,
            unreadable: 1,
            unsupported: 1,
            truncated: 1,
            dni: 2,
            email: 3,
            es_phone: 4,
            iban: 5,
            nie: 6,
            payment_card: 7,
            incomplete: false,
            ..Summary::default()
        }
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
    fn renders_all_finding_types_and_incomplete_status() -> Result<(), Box<dyn Error>> {
        let summary = Summary {
            discovered: 10,
            analyzed: 8,
            unreadable: 1,
            unsupported: 1,
            truncated: 0,
            dni: 1,
            email: 2,
            es_phone: 3,
            iban: 4,
            nie: 5,
            payment_card: 6,
            cif: 7,
            nif: 8,
            nuss: 9,
            incomplete: true,
        };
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
    fn renders_large_total_in_u128() -> Result<(), Box<dyn Error>> {
        let big = usize::MAX;
        let summary = Summary {
            discovered: big,
            analyzed: 0,
            unreadable: 0,
            unsupported: 0,
            truncated: 0,
            dni: big,
            email: big,
            es_phone: big,
            iban: big,
            nie: big,
            payment_card: big,
            cif: big,
            nif: big,
            nuss: big,
            incomplete: false,
        };
        let total = big as u128 * 9;
        let expected = format!(
            "\
Files discovered: {big}
Files analyzed: 0
Files requiring review: {big}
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
Total findings: {total}
Status: COMPLETE
"
        );

        assert_eq!(render_to_string(&summary)?, expected);
        Ok(())
    }

    #[test]
    fn rejects_analyzed_count_above_discovered_without_writing() -> Result<(), Box<dyn Error>> {
        for (discovered, analyzed) in [(4, 5), (0, 1)] {
            let summary = Summary {
                discovered,
                analyzed,
                dni: 3,
                ..Summary::default()
            };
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
