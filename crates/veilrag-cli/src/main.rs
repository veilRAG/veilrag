#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod scan;
mod summary;

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use veilrag_core::Severity;

use crate::scan::{ScanFailure, ScanOutcome};

const GLOBAL_USAGE: &str = "Usage: veilrag <--version | --help | scan <path>>";
const SCAN_USAGE: &str = "Usage: veilrag scan [--fail-on <level>] [--] <path>";
const HELP_TEXT: &str = "\
Usage: veilrag <--version | --help | scan <path>>

Commands:
  scan <path>   Scan a .txt file or directory
  --version     Print version information
  --help        Show this help

Use --help after scan for scan usage.
";
const SCAN_HELP_TEXT: &str = "\
Usage: veilrag scan [--fail-on <level>] [--] <path>

Scan one UTF-8 .txt file or directory in stable order.
Use --fail-on <level> or --fail-on=<level> to exit 1 when findings meet or
exceed low, medium, high or critical (case-insensitive).
Use -- before a path that starts with '-'.
";
const INVALID_ROOT_ERROR: &str = "Error: invalid scan root.";
const INTERNAL_ERROR: &str = "Error: internal failure.";

#[derive(Debug, PartialEq, Eq)]
enum Invocation {
    Version,
    Help,
    ScanHelp,
    Scan {
        path: PathBuf,
        fail_on: Option<Severity>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseError {
    GlobalUsage,
    ScanUsage,
}

fn main() -> ExitCode {
    run(std::env::args_os().skip(1))
}

fn run<I>(args: I) -> ExitCode
where
    I: IntoIterator<Item = OsString>,
{
    match parse_args(args) {
        Ok(Invocation::Version) => {
            let version = format!("veilrag {}\n", env!("CARGO_PKG_VERSION"));
            emit_stdout(&version)
        }
        Ok(Invocation::Help) => emit_stdout(HELP_TEXT),
        Ok(Invocation::ScanHelp) => emit_stdout(SCAN_HELP_TEXT),
        Ok(Invocation::Scan { path, fail_on }) => scan_command(&path, fail_on),
        Err(ParseError::GlobalUsage) => write_stderr_exit(GLOBAL_USAGE, 2),
        Err(ParseError::ScanUsage) => write_stderr_exit(SCAN_USAGE, 2),
    }
}

fn parse_args<I>(args: I) -> Result<Invocation, ParseError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let Some(first) = args.next() else {
        return Err(ParseError::GlobalUsage);
    };
    match first.to_str() {
        Some("--version" | "-V") => {
            if args.next().is_some() {
                Err(ParseError::GlobalUsage)
            } else {
                Ok(Invocation::Version)
            }
        }
        Some("--help" | "-h") => {
            if args.next().is_some() {
                Err(ParseError::GlobalUsage)
            } else {
                Ok(Invocation::Help)
            }
        }
        Some("scan") => parse_scan(args),
        _ => Err(ParseError::GlobalUsage),
    }
}

fn parse_scan<I>(args: I) -> Result<Invocation, ParseError>
where
    I: Iterator<Item = OsString>,
{
    let mut args = args.peekable();
    let Some(first) = args.peek() else {
        return Err(ParseError::ScanUsage);
    };
    if matches!(first.to_str(), Some("--help" | "-h")) {
        args.next();
        return if args.next().is_none() {
            Ok(Invocation::ScanHelp)
        } else {
            Err(ParseError::ScanUsage)
        };
    }

    let mut path = None;
    let mut fail_on = None;
    let mut literal_paths = false;

    while let Some(arg) = args.next() {
        if literal_paths {
            set_scan_path(&mut path, arg)?;
            continue;
        }
        let Some(text) = arg.to_str() else {
            if arg.to_string_lossy().starts_with('-') {
                return Err(ParseError::ScanUsage);
            }
            set_scan_path(&mut path, arg)?;
            continue;
        };
        match text {
            "--" => literal_paths = true,
            "--fail-on" => {
                if fail_on.is_some() {
                    return Err(ParseError::ScanUsage);
                }
                let Some(level) = args.next() else {
                    return Err(ParseError::ScanUsage);
                };
                let Some(level) = level.to_str() else {
                    return Err(ParseError::ScanUsage);
                };
                fail_on = Some(parse_severity(level)?);
            }
            _ => {
                if let Some(level) = text.strip_prefix("--fail-on=") {
                    if fail_on.is_some() {
                        return Err(ParseError::ScanUsage);
                    }
                    fail_on = Some(parse_severity(level)?);
                } else if text.starts_with('-') {
                    return Err(ParseError::ScanUsage);
                } else {
                    set_scan_path(&mut path, arg)?;
                }
            }
        }
    }

    let Some(path) = path else {
        return Err(ParseError::ScanUsage);
    };
    Ok(Invocation::Scan { path, fail_on })
}

fn parse_severity(value: &str) -> Result<Severity, ParseError> {
    value.parse::<Severity>().map_err(|_| ParseError::ScanUsage)
}

fn set_scan_path(path: &mut Option<PathBuf>, arg: OsString) -> Result<(), ParseError> {
    if arg.as_os_str().is_empty() || path.is_some() {
        return Err(ParseError::ScanUsage);
    }
    *path = Some(PathBuf::from(arg));
    Ok(())
}

fn scan_command(path: &Path, fail_on: Option<Severity>) -> ExitCode {
    let outcome = match scan::scan_root(path) {
        Ok(outcome) => outcome,
        Err(ScanFailure::InvalidRoot) => return write_stderr_exit(INVALID_ROOT_ERROR, 2),
        Err(ScanFailure::Internal) => return exit_internal(),
    };
    let result = {
        let mut stdout = io::stdout().lock();
        let mut stderr = io::stderr().lock();
        emit_outcome(&outcome, &mut stdout, &mut stderr)
    };
    match output_exit_code(&result, &outcome, fail_on) {
        Some(code) => ExitCode::from(code),
        None => exit_internal(),
    }
}

fn emit_outcome<W: Write, E: Write>(
    outcome: &ScanOutcome,
    stdout: &mut W,
    stderr: &mut E,
) -> io::Result<()> {
    summary::render(&mut *stdout, &outcome.summary)?;
    stdout.flush()?;
    if outcome.summary.incomplete {
        for reason in outcome.reasons.warnings() {
            writeln!(stderr, "Warning: incomplete scan - {reason}.")?;
        }
        stderr.flush()?;
    }
    Ok(())
}

fn output_exit_code(
    result: &io::Result<()>,
    outcome: &ScanOutcome,
    fail_on: Option<Severity>,
) -> Option<u8> {
    match result {
        Err(_) => None,
        Ok(()) if outcome.summary.incomplete => Some(3),
        Ok(()) if outcome.meets_threshold(fail_on) => Some(1),
        Ok(()) => Some(0),
    }
}

fn emit_stdout(text: &str) -> ExitCode {
    let result = {
        let mut stdout = io::stdout().lock();
        write_and_flush(&mut stdout, text.as_bytes())
    };
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        exit_internal()
    }
}

fn write_and_flush(out: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    out.write_all(bytes)?;
    out.flush()
}

fn write_error_line(stderr: &mut impl Write, message: &str) -> io::Result<()> {
    writeln!(stderr, "{message}")?;
    stderr.flush()
}

fn write_stderr_exit(message: &str, code: u8) -> ExitCode {
    let result = {
        let mut stderr = io::stderr().lock();
        write_error_line(&mut stderr, message)
    };
    match result {
        Ok(()) => ExitCode::from(code),
        Err(_) => exit_internal(),
    }
}

fn exit_internal() -> ExitCode {
    let result = {
        let mut stderr = io::stderr().lock();
        write_error_line(&mut stderr, INTERNAL_ERROR)
    };
    let _ = result;
    ExitCode::from(4)
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::ffi::OsString;
    use std::io::{self, Write};
    use std::path::PathBuf;

    use super::{
        INTERNAL_ERROR, Invocation, ParseError, emit_outcome, output_exit_code, parse_args,
        write_error_line,
    };
    use crate::scan::{IncompleteReasons, ScanOutcome, Summary};
    use veilrag_core::Severity;

    fn parse_str(args: &[&str]) -> Result<Invocation, ParseError> {
        parse_args(args.iter().map(OsString::from))
    }

    fn scan(path: &str, fail_on: Option<Severity>) -> Invocation {
        Invocation::Scan {
            path: PathBuf::from(path),
            fail_on,
        }
    }

    #[test]
    fn parses_version_help_and_scan_paths() -> Result<(), Box<dyn Error>> {
        assert_eq!(parse_str(&["--version"]), Ok(Invocation::Version));
        assert_eq!(parse_str(&["-V"]), Ok(Invocation::Version));
        assert_eq!(parse_str(&["--help"]), Ok(Invocation::Help));
        assert_eq!(parse_str(&["-h"]), Ok(Invocation::Help));
        assert_eq!(parse_str(&["scan", "--help"]), Ok(Invocation::ScanHelp));
        assert_eq!(parse_str(&["scan", "-h"]), Ok(Invocation::ScanHelp));
        assert_eq!(
            parse_str(&["scan", "sample.txt"]),
            Ok(scan("sample.txt", None))
        );
        assert_eq!(
            parse_str(&["scan", "--", "-dash.txt"]),
            Ok(scan("-dash.txt", None))
        );
        assert_eq!(
            parse_str(&["scan", "--", "--help"]),
            Ok(scan("--help", None))
        );
        Ok(())
    }

    #[test]
    fn parses_fail_on_levels_before_and_after_path_case_insensitively() {
        for (level, expected) in [
            ("low", Severity::Low),
            ("MeDiUm", Severity::Medium),
            ("HIGH", Severity::High),
            ("cRiTiCaL", Severity::Critical),
        ] {
            assert_eq!(
                parse_str(&["scan", "--fail-on", level, "sample.txt"]),
                Ok(scan("sample.txt", Some(expected)))
            );
            assert_eq!(
                parse_str(&["scan", "sample.txt", "--fail-on", level]),
                Ok(scan("sample.txt", Some(expected)))
            );
            let inline = format!("--fail-on={level}");
            assert_eq!(
                parse_str(&["scan", inline.as_str(), "sample.txt"]),
                Ok(scan("sample.txt", Some(expected)))
            );
            assert_eq!(
                parse_str(&["scan", "sample.txt", inline.as_str()]),
                Ok(scan("sample.txt", Some(expected)))
            );
        }
    }

    #[test]
    fn fail_on_composes_with_literal_paths_after_double_dash() {
        assert_eq!(
            parse_str(&["scan", "--fail-on", "high", "--", "-dash.txt"]),
            Ok(scan("-dash.txt", Some(Severity::High)))
        );
        assert_eq!(
            parse_str(&["scan", "--fail-on=critical", "--", "--fail-on"]),
            Ok(scan("--fail-on", Some(Severity::Critical)))
        );
        assert_eq!(
            parse_str(&["scan", "--", "--fail-on"]),
            Ok(scan("--fail-on", None))
        );
        assert_eq!(
            parse_str(&["scan", "--fail-on=low", "--", "--help"]),
            Ok(scan("--help", Some(Severity::Low)))
        );
    }

    #[test]
    fn rejects_invalid_fail_on_forms_with_scan_usage() {
        let cases: &[&[&str]] = &[
            &["scan", "--fail-on"],
            &["scan", "--fail-on", "high"],
            &["scan", "--fail-on=high"],
            &["scan", "sample.txt", "--fail-on"],
            &["scan", "--fail-on", "", "sample.txt"],
            &["scan", "sample.txt", "--fail-on", ""],
            &["scan", "--fail-on=", "sample.txt"],
            &["scan", "sample.txt", "--fail-on="],
            &["scan", "--fail-on", "bogus", "sample.txt"],
            &["scan", "sample.txt", "--fail-on=bogus"],
            &["scan", "--fail-on", "hıgh", "sample.txt"],
            &["scan", "--fail-on", "high ", "sample.txt"],
            &[
                "scan",
                "--fail-on",
                "low",
                "--fail-on",
                "high",
                "sample.txt",
            ],
            &["scan", "--fail-on=low", "sample.txt", "--fail-on=low"],
            &["scan", "--fail-on", "low", "--fail-on=high", "sample.txt"],
            &["scan", "--fail-onhigh", "sample.txt"],
            &["scan", "--fail-on==high", "sample.txt"],
            &["scan", "--fail-on=high=extra", "sample.txt"],
            &["scan", "--fail-on", "--", "sample.txt"],
            &["scan", "--fail-on", "high", "sample.txt", "extra"],
            &["scan", "sample.txt", "extra", "--fail-on", "high"],
            &["scan", "--fail-on=high", "sample.txt", "--bogus"],
            &["scan", "--fail-on", "high", ""],
            &["scan", "--fail-on", "high", "--", ""],
            &["scan", "--help", "--fail-on", "high"],
            &["scan", "--fail-on=high", "--help"],
            &["scan", "sample.txt", "--help"],
            &["scan", "--", "sample.txt", "--fail-on", "high"],
            &["scan", "--fail-on", "high", "--", "sample.txt", "extra"],
        ];
        for case in cases {
            assert_eq!(parse_str(case), Err(ParseError::ScanUsage), "case={case:?}");
        }
    }

    #[test]
    fn rejects_unknown_flags_missing_paths_empty_paths_and_extras() {
        assert_eq!(parse_str(&[]), Err(ParseError::GlobalUsage));
        assert_eq!(parse_str(&["--unknown"]), Err(ParseError::GlobalUsage));
        assert_eq!(
            parse_str(&["--version", "extra"]),
            Err(ParseError::GlobalUsage)
        );
        assert_eq!(
            parse_str(&["--help", "extra"]),
            Err(ParseError::GlobalUsage)
        );
        assert_eq!(parse_args([OsString::new()]), Err(ParseError::GlobalUsage));
        assert_eq!(parse_str(&["scan"]), Err(ParseError::ScanUsage));
        assert_eq!(parse_str(&["scan", "--"]), Err(ParseError::ScanUsage));
        assert_eq!(parse_str(&["scan", ""]), Err(ParseError::ScanUsage));
        assert_eq!(parse_str(&["scan", "--", ""]), Err(ParseError::ScanUsage));
        assert_eq!(
            parse_str(&["scan", "--help", "extra"]),
            Err(ParseError::ScanUsage)
        );
        assert_eq!(
            parse_str(&["scan", "path.txt", "extra"]),
            Err(ParseError::ScanUsage)
        );
        assert_eq!(
            parse_str(&["scan", "path.txt", "--bogus"]),
            Err(ParseError::ScanUsage)
        );
        assert_eq!(
            parse_str(&["scan", "--bogus", "path.txt"]),
            Err(ParseError::ScanUsage)
        );
        assert_eq!(
            parse_str(&["scan", "-dash.txt"]),
            Err(ParseError::ScanUsage)
        );
        assert_eq!(parse_str(&["scan", "-"]), Err(ParseError::ScanUsage));
        assert_eq!(
            parse_str(&["scan", "--", "-", "extra"]),
            Err(ParseError::ScanUsage)
        );
    }

    fn complete_outcome() -> ScanOutcome {
        ScanOutcome {
            summary: Summary {
                discovered: 1,
                analyzed: 1,
                dni: 1,
                ..Summary::default()
            },
            reasons: IncompleteReasons::default(),
            max_severity: Some(Severity::High),
        }
    }

    fn all_reasons_outcome() -> ScanOutcome {
        ScanOutcome {
            summary: Summary {
                discovered: 13,
                analyzed: 0,
                unreadable: 1,
                unsupported: 1,
                truncated: 1,
                incomplete: true,
                ..Summary::default()
            },
            reasons: IncompleteReasons {
                truncated_file: true,
                unreadable_file: true,
                unsupported_file: true,
                rejected_link: true,
                skipped_non_regular: true,
                directory_read_failure: true,
                containment_violation: true,
                directory_cycle: true,
                max_files_exceeded: true,
                max_depth_exceeded: true,
                max_directory_entries_exceeded: true,
                candidate_budget_exhausted: true,
                result_budget_exhausted: true,
            },
            max_severity: None,
        }
    }

    #[test]
    fn complete_outcome_writes_summary_only_and_exits_zero() -> Result<(), Box<dyn Error>> {
        let outcome = complete_outcome();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let result = emit_outcome(&outcome, &mut stdout, &mut stderr);

        assert!(result.is_ok());
        assert_eq!(output_exit_code(&result, &outcome, None), Some(0));
        let rendered = String::from_utf8(stdout)?;
        assert!(rendered.contains("Files discovered: 1\n"));
        assert!(rendered.contains("Files analyzed: 1\n"));
        assert!(rendered.contains("DNI: 1\n"));
        assert!(rendered.contains("Status: COMPLETE\n"));
        assert!(stderr.is_empty());
        Ok(())
    }

    #[test]
    fn incomplete_outcome_writes_ordered_warnings_once_and_exits_three()
    -> Result<(), Box<dyn Error>> {
        let outcome = all_reasons_outcome();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let result = emit_outcome(&outcome, &mut stdout, &mut stderr);

        assert!(result.is_ok());
        assert_eq!(output_exit_code(&result, &outcome, None), Some(3));
        let rendered = String::from_utf8(stdout)?;
        assert!(rendered.contains("Status: INCOMPLETE\n"));
        assert_eq!(
            String::from_utf8(stderr)?,
            "\
Warning: incomplete scan - truncated file.
Warning: incomplete scan - unreadable file.
Warning: incomplete scan - unsupported file.
Warning: incomplete scan - rejected link.
Warning: incomplete scan - skipped non-regular entry.
Warning: incomplete scan - directory read failure.
Warning: incomplete scan - containment violation.
Warning: incomplete scan - directory cycle.
Warning: incomplete scan - file limit exceeded.
Warning: incomplete scan - depth limit exceeded.
Warning: incomplete scan - directory entry limit exceeded.
Warning: incomplete scan - candidate budget exhausted.
Warning: incomplete scan - result budget exhausted.
"
        );
        Ok(())
    }

    #[test]
    fn output_write_failure_maps_to_internal_status() -> Result<(), Box<dyn Error>> {
        let outcome = complete_outcome();
        let mut stdout = FailingWriter;
        let mut stderr = Vec::new();

        let result = emit_outcome(&outcome, &mut stdout, &mut stderr);

        assert!(result.is_err());
        assert_eq!(
            output_exit_code(&result, &outcome, Some(Severity::Low)),
            None
        );
        assert!(stderr.is_empty());
        Ok(())
    }

    #[test]
    fn complete_scan_exit_code_uses_threshold_and_incomplete_overrides_it()
    -> Result<(), Box<dyn Error>> {
        let outcome = complete_outcome();
        let ok = Ok(());

        assert_eq!(output_exit_code(&ok, &outcome, None), Some(0));
        assert_eq!(
            output_exit_code(&ok, &outcome, Some(Severity::Critical)),
            Some(0)
        );
        assert_eq!(
            output_exit_code(&ok, &outcome, Some(Severity::High)),
            Some(1)
        );
        assert_eq!(
            output_exit_code(&ok, &outcome, Some(Severity::Low)),
            Some(1)
        );

        let no_findings = ScanOutcome {
            summary: Summary {
                discovered: 1,
                analyzed: 1,
                ..Summary::default()
            },
            reasons: IncompleteReasons::default(),
            max_severity: None,
        };
        assert_eq!(
            output_exit_code(&ok, &no_findings, Some(Severity::Low)),
            Some(0)
        );

        let mut incomplete = all_reasons_outcome();
        incomplete.max_severity = Some(Severity::Critical);
        assert_eq!(
            output_exit_code(&ok, &incomplete, Some(Severity::Low)),
            Some(3)
        );

        let failed: io::Result<()> = Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "synthetic sink failure",
        ));
        assert_eq!(
            output_exit_code(&failed, &outcome, Some(Severity::Low)),
            None
        );
        Ok(())
    }

    #[test]
    fn stdout_flush_failure_maps_to_internal_without_warnings() -> Result<(), Box<dyn Error>> {
        let outcome = all_reasons_outcome();
        let mut stdout = FlushFailWriter;
        let mut stderr = Vec::new();

        let result = emit_outcome(&outcome, &mut stdout, &mut stderr);

        assert!(result.is_err());
        assert_eq!(output_exit_code(&result, &outcome, None), None);
        assert!(stderr.is_empty());
        Ok(())
    }

    #[test]
    fn stderr_warning_write_and_flush_failures_are_output_failures() -> Result<(), Box<dyn Error>> {
        let outcome = all_reasons_outcome();

        let mut stdout = Vec::new();
        let mut stderr = FailingWriter;
        let write_result = emit_outcome(&outcome, &mut stdout, &mut stderr);
        assert!(write_result.is_err());
        assert_eq!(output_exit_code(&write_result, &outcome, None), None);

        let mut stdout = Vec::new();
        let mut stderr = FlushFailWriter;
        let flush_result = emit_outcome(&outcome, &mut stdout, &mut stderr);
        assert!(flush_result.is_err());
        assert_eq!(output_exit_code(&flush_result, &outcome, None), None);
        Ok(())
    }

    #[test]
    fn error_time_line_is_best_effort_and_exact() -> Result<(), Box<dyn Error>> {
        let mut stderr = Vec::new();
        write_error_line(&mut stderr, INTERNAL_ERROR)?;
        assert_eq!(String::from_utf8(stderr)?, "Error: internal failure.\n");

        let mut failing = FailingWriter;
        assert!(write_error_line(&mut failing, INTERNAL_ERROR).is_err());
        Ok(())
    }

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "synthetic sink failure",
            ))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct FlushFailWriter;

    impl Write for FlushFailWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "synthetic flush failure",
            ))
        }
    }
}
