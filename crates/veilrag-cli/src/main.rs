#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod scan;
mod summary;

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::scan::{ScanFailure, ScanOutcome};

const GLOBAL_USAGE: &str = "Usage: veilrag <--version | --help | scan <path>>";
const SCAN_USAGE: &str = "Usage: veilrag scan [--] <path>";
const HELP_TEXT: &str = "\
Usage: veilrag <--version | --help | scan <path>>

Commands:
  scan <path>   Scan a .txt file or directory
  --version     Print version information
  --help        Show this help

Use --help after scan for scan usage.
";
const SCAN_HELP_TEXT: &str = "\
Usage: veilrag scan [--] <path>

Scan one UTF-8 .txt file or directory in stable order.
Use -- before a path that starts with '-'.
";
const INVALID_ROOT_ERROR: &str = "Error: invalid scan root.";
const INTERNAL_ERROR: &str = "Error: internal failure.";

#[derive(Debug, PartialEq, Eq)]
enum Invocation {
    Version,
    Help,
    ScanHelp,
    Scan(PathBuf),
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
        Ok(Invocation::Scan(path)) => scan_command(&path),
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

fn parse_scan<I>(mut args: I) -> Result<Invocation, ParseError>
where
    I: Iterator<Item = OsString>,
{
    let Some(first) = args.next() else {
        return Err(ParseError::ScanUsage);
    };
    match first.to_str() {
        Some("--help" | "-h") => {
            if args.next().is_some() {
                Err(ParseError::ScanUsage)
            } else {
                Ok(Invocation::ScanHelp)
            }
        }
        Some("--") => {
            let Some(path) = args.next() else {
                return Err(ParseError::ScanUsage);
            };
            if path.as_os_str().is_empty() || args.next().is_some() {
                return Err(ParseError::ScanUsage);
            }
            Ok(Invocation::Scan(PathBuf::from(path)))
        }
        Some(flag) if flag.starts_with('-') => Err(ParseError::ScanUsage),
        _ => {
            if first.as_os_str().is_empty() || args.next().is_some() {
                return Err(ParseError::ScanUsage);
            }
            Ok(Invocation::Scan(PathBuf::from(first)))
        }
    }
}

fn scan_command(path: &Path) -> ExitCode {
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
    match output_exit_code(&result, outcome.summary.incomplete) {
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

fn output_exit_code(result: &io::Result<()>, incomplete: bool) -> Option<u8> {
    match result {
        Ok(()) if incomplete => Some(3),
        Ok(()) => Some(0),
        Err(_) => None,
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

    fn parse_str(args: &[&str]) -> Result<Invocation, ParseError> {
        parse_args(args.iter().map(OsString::from))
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
            Ok(Invocation::Scan(PathBuf::from("sample.txt")))
        );
        assert_eq!(
            parse_str(&["scan", "--", "-dash.txt"]),
            Ok(Invocation::Scan(PathBuf::from("-dash.txt")))
        );
        assert_eq!(
            parse_str(&["scan", "--", "--help"]),
            Ok(Invocation::Scan(PathBuf::from("--help")))
        );
        Ok(())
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
        }
    }

    #[test]
    fn complete_outcome_writes_summary_only_and_exits_zero() -> Result<(), Box<dyn Error>> {
        let outcome = complete_outcome();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let result = emit_outcome(&outcome, &mut stdout, &mut stderr);

        assert!(result.is_ok());
        assert_eq!(
            output_exit_code(&result, outcome.summary.incomplete),
            Some(0)
        );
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
        assert_eq!(
            output_exit_code(&result, outcome.summary.incomplete),
            Some(3)
        );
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
        assert_eq!(output_exit_code(&result, false), None);
        assert!(stderr.is_empty());
        Ok(())
    }

    #[test]
    fn stdout_flush_failure_maps_to_internal_without_warnings() -> Result<(), Box<dyn Error>> {
        let outcome = all_reasons_outcome();
        let mut stdout = FlushFailWriter;
        let mut stderr = Vec::new();

        let result = emit_outcome(&outcome, &mut stdout, &mut stderr);

        assert!(result.is_err());
        assert_eq!(output_exit_code(&result, true), None);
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
        assert_eq!(output_exit_code(&write_result, true), None);

        let mut stdout = Vec::new();
        let mut stderr = FlushFailWriter;
        let flush_result = emit_outcome(&outcome, &mut stdout, &mut stderr);
        assert!(flush_result.is_err());
        assert_eq!(output_exit_code(&flush_result, true), None);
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
