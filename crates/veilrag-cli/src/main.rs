#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod manifest;
mod sanitize;
mod scan;
mod status;
mod summary;
mod verify;

use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use veilrag_core::Severity;
use veilrag_core::sanitizer::Mode;

use crate::scan::{ScanFailure, ScanOutcome};
use crate::status::{Status, VerifyStatus, resolve};
use manifest::ArtifactOptions;
use veilrag_core::manifest::TargetAiSystem;

const GLOBAL_USAGE: &str = "Usage: veilrag <--version | --help | scan <path> | sanitize --output-dir <dir> <directory> | verify <inventory> --source <dir>>";
const SCAN_USAGE: &str = "Usage: veilrag scan [--fail-on <level>] [--allow-incomplete] [--] <path>";
const SANITIZE_USAGE: &str =
    "Usage: veilrag sanitize [--mode mask|pseudonymize] --output-dir <dir> [--] <directory>";
const HELP_TEXT: &str = "\
Usage: veilrag <--version | --help | scan <path> | sanitize --output-dir <dir> <directory> | verify <inventory> --source <dir>>

Commands:
  scan <path>       Scan a supported UTF-8 file or directory
  sanitize <dir>    Write verified sanitized copies to a fresh directory
  verify <inv>      Verify originals against a complete private inventory
  --version         Print version information
  --help            Show this help

Use --help after scan, sanitize or verify for command usage.
";
const SCAN_HELP_TEXT: &str = "\
Usage: veilrag scan [--fail-on <level>] [--allow-incomplete] [--] <path>

Scan one supported UTF-8 file or directory in stable order.
Formats: .txt, .md, .csv, .json and dotenv (.env, *.env, .env.*).
Use --fail-on <level> or --fail-on=<level> to exit 1 when findings meet or
exceed low, medium, high or critical (case-insensitive).
Use --allow-incomplete to preserve warnings but return 0 or 1 instead of 3.
For a directory, use --output <file> outside the source to create a private
inventory. Optionally add --target-ai <label> to declare a destination or
--redact-paths to write only aggregate counts. The file must be new.
Use -- before a path that starts with '-'.
";
const SANITIZE_HELP_TEXT: &str = "\
Usage: veilrag sanitize [--mode mask|pseudonymize] --output-dir <dir> [--] <directory>

Write verified sanitized copies from one stable source directory into a fresh,
disjoint output directory without modifying the original files.
Formats: .txt, .md, .csv, .json and dotenv (.env, *.env, .env.*).
Modes:
  mask          Replace actionable matches with [REDACTED] (default)
  pseudonymize  Replace isolated actionable matches with per-document
                [REDACTED_00001]-[REDACTED_99999] tokens
Options:
  --mode <mode>         Replacement mode: mask or pseudonymize
  --output-dir <dir>    Fresh private destination directory (required)
  --manifest <file>     Write a private processed inventory to a new file
  --target-ai <label>   Declare a target in the private inventory
  --redact-paths        Write aggregate counts only, without a target label
  -h, --help            Show this help

Incomplete, unreadable, malformed, unsafe or unverified documents are withheld
without publishing a copy (exit 3). Copies with advisory context findings may
be published (exit 0) and require human review before downstream ingestion;
without an inventory, a nonzero review count calls for reviewing the entire
output batch. Supply a stable source directory.
Use -- before a directory path that starts with '-'.
";
const VERIFY_HELP_TEXT: &str = "\
Usage: veilrag verify <inventory> --source <dir>

Verify listed originals inside a stable source directory against a complete,
nonempty private inventory without running detectors or modifying files.
Options:
  --source <dir>    Source directory root containing listed originals (required)
  -h, --help        Show this help

Exit codes:
  0  Every listed original matched
  1  At least one listed original was missing or changed
  2  Invalid arguments, inventory, root, or unsafe verification path
  4  Operational, permission, I/O, or output failure

Extra files inside the source directory and processed-copy fields are ignored.
Use -- before an inventory path that starts with '-'.
";
const INVALID_ROOT_ERROR: &str = "Error: invalid scan root.";
const INTERNAL_ERROR: &str = "Error: internal failure.";

#[derive(PartialEq, Eq)]
enum Invocation {
    Version,
    Help,
    ScanHelp,
    Scan {
        path: PathBuf,
        artifact: Option<ArtifactOptions>,
        fail_on: Option<Severity>,
        allow_incomplete: bool,
    },
    SanitizeHelp,
    Sanitize {
        source: PathBuf,
        output_dir: PathBuf,
        mode: Mode,
        artifact: Option<ArtifactOptions>,
    },
    VerifyHelp,
    Verify {
        inventory: PathBuf,
        source: PathBuf,
    },
}

impl std::fmt::Debug for Invocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Version => "Version",
            Self::Help => "Help",
            Self::ScanHelp => "ScanHelp",
            Self::Scan { .. } => "Scan { .. }",
            Self::SanitizeHelp => "SanitizeHelp",
            Self::Sanitize { .. } => "Sanitize { .. }",
            Self::VerifyHelp => "VerifyHelp",
            Self::Verify { .. } => "Verify { .. }",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
enum ParseError {
    GlobalUsage,
    ScanUsage,
    SanitizeUsage,
    VerifyUsage,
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
        Ok(Invocation::Scan {
            path,
            fail_on,
            allow_incomplete,
            artifact,
        }) => scan_command(&path, fail_on, allow_incomplete, artifact),
        Ok(Invocation::SanitizeHelp) => emit_stdout(SANITIZE_HELP_TEXT),
        Ok(Invocation::Sanitize {
            source,
            output_dir,
            mode,
            artifact,
        }) => sanitize_command(&source, &output_dir, mode, artifact),
        Ok(Invocation::VerifyHelp) => emit_stdout(VERIFY_HELP_TEXT),
        Ok(Invocation::Verify { inventory, source }) => verify_command(&inventory, &source),
        Err(ParseError::GlobalUsage) => write_stderr_exit(GLOBAL_USAGE, Status::Usage),
        Err(ParseError::ScanUsage) => write_stderr_exit(SCAN_USAGE, Status::Usage),
        Err(ParseError::SanitizeUsage) => write_stderr_exit(SANITIZE_USAGE, Status::Usage),
        Err(ParseError::VerifyUsage) => {
            let status = {
                let mut stderr = io::stderr().lock();
                verify::write_stderr_verify_status(
                    &mut stderr,
                    verify::VERIFY_USAGE,
                    VerifyStatus::Invalid,
                )
            };
            ExitCode::from(status.code())
        }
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
        Some("sanitize") => parse_sanitize(args),
        Some("verify") => parse_verify(args),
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
    let mut allow_incomplete = false;
    let mut output = None;
    let mut target = None;
    let mut redact = false;
    let mut literal_paths = false;

    while let Some(arg) = args.next() {
        if literal_paths {
            set_scan_path(&mut path, arg)?;
            continue;
        }
        let Some(text) = arg.to_str() else {
            if arg.as_encoded_bytes().starts_with(b"-") {
                return Err(ParseError::ScanUsage);
            }
            set_scan_path(&mut path, arg)?;
            continue;
        };
        match text {
            "--" => literal_paths = true,
            "--allow-incomplete" => {
                if allow_incomplete {
                    return Err(ParseError::ScanUsage);
                }
                allow_incomplete = true;
            }
            "--redact-paths" if !redact => redact = true,
            "--output" => {
                let value = args.next().ok_or(ParseError::ScanUsage)?;
                if value.as_encoded_bytes().starts_with(b"-") {
                    return Err(ParseError::ScanUsage);
                }
                set_scan_path(&mut output, value)?;
            }
            _ if text.starts_with("--output=") => {
                set_scan_path(&mut output, OsString::from(&text["--output=".len()..]))?;
            }
            _ if text == "--target-ai" || text.starts_with("--target-ai=") => {
                if target.is_some() {
                    return Err(ParseError::ScanUsage);
                }
                let value = text
                    .strip_prefix("--target-ai=")
                    .map(OsString::from)
                    .or_else(|| args.next())
                    .ok_or(ParseError::ScanUsage)?;
                target = Some(
                    TargetAiSystem::new(value.to_str().ok_or(ParseError::ScanUsage)?)
                        .map_err(|_| ParseError::ScanUsage)?,
                );
            }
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
    if (redact && target.is_some()) || (output.is_none() && (redact || target.is_some())) {
        return Err(ParseError::ScanUsage);
    }
    Ok(Invocation::Scan {
        artifact: output.map(|output| ArtifactOptions {
            output,
            target,
            redact,
        }),
        path,
        fail_on,
        allow_incomplete,
    })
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

fn parse_sanitize<I>(args: I) -> Result<Invocation, ParseError>
where
    I: Iterator<Item = OsString>,
{
    let mut args = args.peekable();
    let Some(first) = args.peek() else {
        return Err(ParseError::SanitizeUsage);
    };
    if matches!(first.to_str(), Some("--help" | "-h")) {
        args.next();
        return if args.next().is_none() {
            Ok(Invocation::SanitizeHelp)
        } else {
            Err(ParseError::SanitizeUsage)
        };
    }

    let mut source = None;
    let mut output_dir = None;
    let mut mode = None;
    let mut output = None;
    let mut target = None;
    let mut redact = false;
    let mut literal_paths = false;

    while let Some(arg) = args.next() {
        if literal_paths {
            set_sanitize_path(&mut source, arg)?;
            continue;
        }
        if let Some(value) = strip_os_prefix(&arg, "--manifest=") {
            set_sanitize_path(&mut output, value)?;
            continue;
        }
        if let Some(value) = strip_os_prefix(&arg, "--output-dir=") {
            set_sanitize_output_dir(&mut output_dir, value)?;
            continue;
        }
        let Some(text) = arg.to_str() else {
            if arg.to_string_lossy().starts_with('-') {
                return Err(ParseError::SanitizeUsage);
            }
            set_sanitize_path(&mut source, arg)?;
            continue;
        };
        match text {
            "--" => literal_paths = true,
            "--manifest" => {
                let value = args.next().ok_or(ParseError::SanitizeUsage)?;
                if value.as_encoded_bytes().starts_with(b"-") {
                    return Err(ParseError::SanitizeUsage);
                }
                set_sanitize_path(&mut output, value)?;
            }
            "--redact-paths" if !redact => redact = true,
            _ if text == "--target-ai" || text.starts_with("--target-ai=") => {
                if target.is_some() {
                    return Err(ParseError::SanitizeUsage);
                }
                let value = text
                    .strip_prefix("--target-ai=")
                    .map(OsString::from)
                    .or_else(|| args.next())
                    .ok_or(ParseError::SanitizeUsage)?;
                target = Some(
                    TargetAiSystem::new(value.to_str().ok_or(ParseError::SanitizeUsage)?)
                        .map_err(|_| ParseError::SanitizeUsage)?,
                );
            }

            "--output-dir" => {
                let Some(dir) = args.next() else {
                    return Err(ParseError::SanitizeUsage);
                };
                set_sanitize_output_dir(&mut output_dir, dir)?;
            }
            "--mode" => {
                if mode.is_some() {
                    return Err(ParseError::SanitizeUsage);
                }
                let Some(value) = args.next() else {
                    return Err(ParseError::SanitizeUsage);
                };
                let Some(value) = value.to_str() else {
                    return Err(ParseError::SanitizeUsage);
                };
                mode = Some(parse_sanitize_mode(value)?);
            }
            _ => {
                if let Some(value) = text.strip_prefix("--mode=") {
                    if mode.is_some() {
                        return Err(ParseError::SanitizeUsage);
                    }
                    mode = Some(parse_sanitize_mode(value)?);
                } else if text.starts_with('-') {
                    return Err(ParseError::SanitizeUsage);
                } else {
                    set_sanitize_path(&mut source, arg)?;
                }
            }
        }
    }

    let Some(source) = source else {
        return Err(ParseError::SanitizeUsage);
    };
    let Some(output_dir) = output_dir else {
        return Err(ParseError::SanitizeUsage);
    };
    if (redact && target.is_some()) || (output.is_none() && (redact || target.is_some())) {
        return Err(ParseError::SanitizeUsage);
    }
    Ok(Invocation::Sanitize {
        artifact: output.map(|output| ArtifactOptions {
            output,
            target,
            redact,
        }),
        source,
        output_dir,
        mode: mode.unwrap_or(Mode::Mask),
    })
}

fn parse_sanitize_mode(value: &str) -> Result<Mode, ParseError> {
    match value {
        "mask" => Ok(Mode::Mask),
        "pseudonymize" => Ok(Mode::Pseudonymize),
        _ => Err(ParseError::SanitizeUsage),
    }
}

fn set_sanitize_path(slot: &mut Option<PathBuf>, arg: OsString) -> Result<(), ParseError> {
    if arg.as_os_str().is_empty() || slot.is_some() {
        return Err(ParseError::SanitizeUsage);
    }
    *slot = Some(PathBuf::from(arg));
    Ok(())
}

fn set_sanitize_output_dir(slot: &mut Option<PathBuf>, arg: OsString) -> Result<(), ParseError> {
    if arg.as_os_str().is_empty() || slot.is_some() {
        return Err(ParseError::SanitizeUsage);
    }
    *slot = Some(PathBuf::from(arg));
    Ok(())
}

#[cfg(unix)]
fn strip_os_prefix(arg: &OsStr, prefix: &str) -> Option<OsString> {
    use std::os::unix::ffi::OsStrExt;

    arg.as_bytes()
        .strip_prefix(prefix.as_bytes())
        .map(|rest| OsStr::from_bytes(rest).to_os_string())
}

#[cfg(not(unix))]
fn strip_os_prefix(arg: &OsStr, prefix: &str) -> Option<OsString> {
    arg.to_str()
        .and_then(|text| text.strip_prefix(prefix))
        .map(OsString::from)
}

fn parse_verify<I>(args: I) -> Result<Invocation, ParseError>
where
    I: Iterator<Item = OsString>,
{
    let mut args = args.peekable();
    let Some(first) = args.peek() else {
        return Err(ParseError::VerifyUsage);
    };
    if matches!(first.to_str(), Some("--help" | "-h")) {
        args.next();
        return if args.next().is_none() {
            Ok(Invocation::VerifyHelp)
        } else {
            Err(ParseError::VerifyUsage)
        };
    }

    let mut inventory = None;
    let mut source = None;
    let mut literal_paths = false;

    while let Some(arg) = args.next() {
        if literal_paths {
            set_verify_path(&mut inventory, arg)?;
            continue;
        }
        if let Some(value) = strip_os_prefix(&arg, "--source=") {
            set_verify_path(&mut source, value)?;
            continue;
        }
        let Some(text) = arg.to_str() else {
            if arg.as_encoded_bytes().starts_with(b"-") {
                return Err(ParseError::VerifyUsage);
            }
            set_verify_path(&mut inventory, arg)?;
            continue;
        };
        match text {
            "--" => literal_paths = true,
            "--source" => {
                let value = args.next().ok_or(ParseError::VerifyUsage)?;
                if value.as_encoded_bytes().starts_with(b"-") {
                    return Err(ParseError::VerifyUsage);
                }
                set_verify_path(&mut source, value)?;
            }
            _ if text.starts_with('-') => return Err(ParseError::VerifyUsage),
            _ => set_verify_path(&mut inventory, arg)?,
        }
    }

    let Some(inventory) = inventory else {
        return Err(ParseError::VerifyUsage);
    };
    let Some(source) = source else {
        return Err(ParseError::VerifyUsage);
    };
    Ok(Invocation::Verify { inventory, source })
}

fn set_verify_path(slot: &mut Option<PathBuf>, arg: OsString) -> Result<(), ParseError> {
    if arg.as_os_str().is_empty() || slot.is_some() {
        return Err(ParseError::VerifyUsage);
    }
    *slot = Some(PathBuf::from(arg));
    Ok(())
}

fn verify_command(inventory: &Path, source: &Path) -> ExitCode {
    let status = {
        let mut stdout = io::stdout().lock();
        let mut stderr = io::stderr().lock();
        verify::run_command(inventory, source, &mut stdout, &mut stderr)
    };
    ExitCode::from(status.code())
}

fn sanitize_command(
    source: &Path,
    output_dir: &Path,
    mode: Mode,
    artifact: Option<ArtifactOptions>,
) -> ExitCode {
    let status = {
        let mut stdout = io::stdout().lock();
        let mut stderr = io::stderr().lock();
        sanitize::run_command(source, output_dir, mode, artifact, &mut stdout, &mut stderr)
    };
    ExitCode::from(status.code())
}

fn scan_command(
    path: &Path,
    fail_on: Option<Severity>,
    allow_incomplete: bool,
    artifact: Option<ArtifactOptions>,
) -> ExitCode {
    let result = match artifact {
        Some(options) => {
            let Ok(destination) = options.preflight(path) else {
                return write_stderr_exit(
                    "Error: invalid artifact source or destination.",
                    Status::Usage,
                );
            };
            options.publish(path, destination)
        }
        None => scan::scan_root(path),
    };
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(ScanFailure::InvalidRoot) => {
            return write_stderr_exit(INVALID_ROOT_ERROR, Status::Usage);
        }
        Err(ScanFailure::Internal) => return exit_internal(),
    };
    let result = {
        let mut stdout = io::stdout().lock();
        let mut stderr = io::stderr().lock();
        emit_outcome(&outcome, &mut stdout, &mut stderr)
    };
    let status = output_status(&result, &outcome, fail_on, allow_incomplete);
    if status == Status::Internal {
        exit_internal()
    } else {
        ExitCode::from(status.code())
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

fn output_status(
    result: &io::Result<()>,
    outcome: &ScanOutcome,
    fail_on: Option<Severity>,
    allow_incomplete: bool,
) -> Status {
    let threshold = if outcome.meets_threshold(fail_on) {
        Status::Threshold
    } else {
        Status::Success
    };
    let completeness = if outcome.summary.incomplete && !allow_incomplete {
        Status::Incomplete
    } else {
        Status::Success
    };
    let scan_status = resolve(completeness, threshold);

    match result {
        Ok(()) => scan_status,
        Err(_) => resolve(Status::Internal, scan_status),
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

pub(crate) fn write_error_line(stderr: &mut impl Write, message: &str) -> io::Result<()> {
    writeln!(stderr, "{message}")?;
    stderr.flush()
}

fn write_stderr_exit(message: &str, status: Status) -> ExitCode {
    let status = {
        let mut stderr = io::stderr().lock();
        write_stderr_status(&mut stderr, message, status)
    };
    ExitCode::from(status.code())
}

fn write_stderr_status(stderr: &mut impl Write, message: &str, status: Status) -> Status {
    match write_error_line(stderr, message) {
        Ok(()) => status,
        Err(_) => internal_status(stderr),
    }
}

fn exit_internal() -> ExitCode {
    let status = {
        let mut stderr = io::stderr().lock();
        internal_status(&mut stderr)
    };
    ExitCode::from(status.code())
}

fn internal_status(stderr: &mut impl Write) -> Status {
    let _ = write_error_line(stderr, INTERNAL_ERROR);
    Status::Internal
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::ffi::OsString;
    use std::io::{self, Write};
    use std::path::PathBuf;

    use super::{
        INTERNAL_ERROR, Invocation, ParseError, SCAN_USAGE, emit_outcome, internal_status,
        output_status, parse_args, write_error_line, write_stderr_status,
    };
    use crate::scan::{IncompleteReasons, ScanOutcome, Summary};
    use crate::status::Status;
    use veilrag_core::Severity;
    use veilrag_core::registry::BuiltinDetector;
    use veilrag_core::sanitizer::Mode;

    fn parse_str(args: &[&str]) -> Result<Invocation, ParseError> {
        parse_args(args.iter().map(OsString::from))
    }

    fn scan(path: &str, fail_on: Option<Severity>) -> Invocation {
        scan_with_allowance(path, fail_on, false)
    }

    fn scan_with_allowance(
        path: &str,
        fail_on: Option<Severity>,
        allow_incomplete: bool,
    ) -> Invocation {
        Invocation::Scan {
            path: PathBuf::from(path),
            artifact: None,
            fail_on,
            allow_incomplete,
        }
    }

    #[test]
    fn artifact_options_are_exclusive_and_debug_is_private() {
        let invocation = parse_str(&[
            "scan",
            "source-marker",
            "--output=out-marker",
            "--target-ai",
            "target-marker",
        ]);
        assert!(invocation.is_ok());
        assert!(!format!("{invocation:?}").contains("marker"));
        let invalid: &[&[&str]] = &[
            &["--target-ai", "label"],
            &["--redact-paths"],
            &["--output="],
            &["--output", "--redact-paths"],
            &["--output=x", "--output", "y"],
            &["--output=x", "--target-ai=Invalid"],
            &["--output=x", "--target-ai=alias", "--redact-paths"],
            &["--output=x", "--target-ai=alias", "--target-ai", "alias"],
            &["--output=x", "--redact-paths", "--redact-paths"],
        ];
        for flags in invalid {
            let args = ["scan", "source"].into_iter().chain(flags.iter().copied());
            assert_eq!(
                parse_args(args.map(OsString::from)),
                Err(ParseError::ScanUsage)
            );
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
    fn parses_allow_incomplete_around_path_and_in_either_flag_order() {
        assert_eq!(
            parse_str(&["scan", "--allow-incomplete", "sample.txt"]),
            Ok(scan_with_allowance("sample.txt", None, true))
        );
        assert_eq!(
            parse_str(&["scan", "sample.txt", "--allow-incomplete"]),
            Ok(scan_with_allowance("sample.txt", None, true))
        );

        let high_cases: &[&[&str]] = &[
            &[
                "scan",
                "--allow-incomplete",
                "--fail-on",
                "high",
                "sample.txt",
            ],
            &[
                "scan",
                "--fail-on",
                "high",
                "--allow-incomplete",
                "sample.txt",
            ],
            &["scan", "--allow-incomplete", "--fail-on=high", "sample.txt"],
            &["scan", "--fail-on=high", "--allow-incomplete", "sample.txt"],
            &[
                "scan",
                "--allow-incomplete",
                "sample.txt",
                "--fail-on",
                "high",
            ],
            &["scan", "--fail-on=high", "sample.txt", "--allow-incomplete"],
            &["scan", "sample.txt", "--allow-incomplete", "--fail-on=high"],
            &[
                "scan",
                "sample.txt",
                "--fail-on",
                "high",
                "--allow-incomplete",
            ],
        ];
        for case in high_cases {
            assert_eq!(
                parse_str(case),
                Ok(scan_with_allowance(
                    "sample.txt",
                    Some(Severity::High),
                    true
                )),
                "case={case:?}"
            );
        }

        assert_eq!(
            parse_str(&[
                "scan",
                "--allow-incomplete",
                "--fail-on=high",
                "--",
                "-dash.txt"
            ]),
            Ok(scan_with_allowance("-dash.txt", Some(Severity::High), true))
        );
        assert_eq!(
            parse_str(&["scan", "--", "--allow-incomplete"]),
            Ok(scan("--allow-incomplete", None))
        );
    }

    #[test]
    fn rejects_duplicate_valued_or_pathless_allow_incomplete() {
        let cases: &[&[&str]] = &[
            &["scan", "--allow-incomplete"],
            &["scan", "--allow-incomplete=high", "sample.txt"],
            &[
                "scan",
                "--allow-incomplete",
                "--allow-incomplete",
                "sample.txt",
            ],
            &[
                "scan",
                "--allow-incomplete",
                "sample.txt",
                "--allow-incomplete",
            ],
            &[
                "scan",
                "sample.txt",
                "--allow-incomplete",
                "--allow-incomplete",
            ],
        ];
        for case in cases {
            assert_eq!(parse_str(case), Err(ParseError::ScanUsage), "case={case:?}");
        }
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

    #[test]
    fn parses_sanitize_help_modes_and_option_positions() {
        assert_eq!(
            parse_str(&["sanitize", "--help"]),
            Ok(Invocation::SanitizeHelp)
        );
        assert_eq!(parse_str(&["sanitize", "-h"]), Ok(Invocation::SanitizeHelp));

        let expected_mask = Ok(Invocation::Sanitize {
            artifact: None,
            source: PathBuf::from("src_dir"),
            output_dir: PathBuf::from("out_dir"),
            mode: Mode::Mask,
        });
        assert_eq!(
            parse_str(&["sanitize", "--output-dir", "out_dir", "src_dir"]),
            expected_mask
        );
        assert_eq!(
            parse_str(&["sanitize", "src_dir", "--output-dir", "out_dir"]),
            expected_mask
        );
        assert_eq!(
            parse_str(&["sanitize", "--output-dir=out_dir", "src_dir"]),
            expected_mask
        );
        assert_eq!(
            parse_str(&["sanitize", "src_dir", "--output-dir=out_dir"]),
            expected_mask
        );
        assert_eq!(
            parse_str(&[
                "sanitize",
                "--mode",
                "mask",
                "--output-dir",
                "out_dir",
                "src_dir"
            ]),
            expected_mask
        );
        assert_eq!(
            parse_str(&["sanitize", "src_dir", "--mode=mask", "--output-dir=out_dir"]),
            expected_mask
        );

        let expected_pseudo = Ok(Invocation::Sanitize {
            artifact: None,
            source: PathBuf::from("-dash_dir"),
            output_dir: PathBuf::from("out_dir"),
            mode: Mode::Pseudonymize,
        });
        assert_eq!(
            parse_str(&[
                "sanitize",
                "--mode=pseudonymize",
                "--output-dir",
                "out_dir",
                "--",
                "-dash_dir"
            ]),
            expected_pseudo
        );
        assert_eq!(
            parse_str(&[
                "sanitize",
                "--output-dir=out_dir",
                "--mode",
                "pseudonymize",
                "--",
                "-dash_dir"
            ]),
            expected_pseudo
        );
    }

    #[test]
    fn rejects_invalid_sanitize_invocations_and_unsupported_flags() {
        let cases: &[&[&str]] = &[
            &["sanitize"],
            &["sanitize", "src"],
            &["sanitize", "--output-dir", "out"],
            &["sanitize", "--output-dir", "", "src"],
            &["sanitize", "--output-dir=", "src"],
            &["sanitize", "--output-dir", "out", ""],
            &["sanitize", "--output-dir", "out", "--", ""],
            &["sanitize", "--output-dir", "a", "--output-dir", "b", "src"],
            &["sanitize", "--output-dir=a", "--output-dir=b", "src"],
            &[
                "sanitize",
                "--mode",
                "mask",
                "--mode",
                "mask",
                "--output-dir",
                "out",
                "src",
            ],
            &[
                "sanitize",
                "--mode=mask",
                "--mode=pseudonymize",
                "--output-dir",
                "out",
                "src",
            ],
            &[
                "sanitize",
                "--mode",
                "unknown",
                "--output-dir",
                "out",
                "src",
            ],
            &["sanitize", "--mode=MASK", "--output-dir", "out", "src"],
            &["sanitize", "--mode=", "--output-dir", "out", "src"],
            &["sanitize", "--mode", "", "--output-dir", "out", "src"],
            &["sanitize", "--mode"],
            &["sanitize", "--output-dir", "out", "src", "extra"],
            &["sanitize", "--output-dir", "out", "--", "src", "extra"],
            &["sanitize", "--help", "extra"],
            &["sanitize", "--output-dir", "out", "src", "--help"],
            &[
                "sanitize",
                "--allow-incomplete",
                "--output-dir",
                "out",
                "src",
            ],
            &[
                "sanitize",
                "--fail-on",
                "high",
                "--output-dir",
                "out",
                "src",
            ],
            &["sanitize", "--fail-on=high", "--output-dir", "out", "src"],
            &[
                "sanitize",
                "--manifest",
                "m.json",
                "--manifest=duplicate",
                "--output-dir",
                "out",
                "src",
            ],
            &[
                "sanitize",
                "--target-ai",
                "rag-v1",
                "--output-dir",
                "out",
                "src",
            ],
            &["sanitize", "--redact-paths", "--output-dir", "out", "src"],
            &["sanitize", "--unknown", "--output-dir", "out", "src"],
            &["sanitize", "-dash", "--output-dir", "out"],
        ];
        for case in cases {
            assert_eq!(
                parse_str(case),
                Err(ParseError::SanitizeUsage),
                "case={case:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn preserves_non_unicode_os_native_paths_for_sanitize() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let raw_src = OsStr::from_bytes(b"src_\xff_dir").to_os_string();
        let raw_out = OsStr::from_bytes(b"out_\xfe_dir").to_os_string();
        let mut inline_out = b"--output-dir=".to_vec();
        inline_out.extend_from_slice(b"out_\xfe_dir");
        let inline_out = OsStr::from_bytes(&inline_out).to_os_string();

        assert_eq!(
            parse_args([
                OsString::from("sanitize"),
                OsString::from("--output-dir"),
                raw_out.clone(),
                raw_src.clone(),
            ]),
            Ok(Invocation::Sanitize {
                artifact: None,
                source: PathBuf::from(&raw_src),
                output_dir: PathBuf::from(&raw_out),
                mode: Mode::Mask,
            })
        );
        assert_eq!(
            parse_args([OsString::from("sanitize"), inline_out, raw_src.clone()]),
            Ok(Invocation::Sanitize {
                artifact: None,
                source: PathBuf::from(&raw_src),
                output_dir: PathBuf::from(&raw_out),
                mode: Mode::Mask,
            })
        );
    }

    fn complete_outcome() -> ScanOutcome {
        let mut summary = Summary {
            discovered: 1,
            analyzed: 1,
            ..Summary::default()
        };
        summary.findings.set(BuiltinDetector::Dni, 1);
        ScanOutcome {
            summary,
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
                structured_syntax: true,
                json_depth_exceeded: true,
                segments_exceeded: true,
                checkpoints_exceeded: true,
                decoded_bytes_exceeded: true,
                metadata_bytes_exceeded: true,
                allocation_exceeded: true,
                invalid_mapping: true,
                candidate_budget_exhausted: true,
                result_budget_exhausted: true,
                ..Default::default()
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
        for allow_incomplete in [false, true] {
            assert_eq!(
                output_status(&result, &outcome, None, allow_incomplete),
                Status::Success
            );
        }
        let rendered = String::from_utf8(stdout)?;
        assert!(rendered.contains("Files discovered: 1\n"));
        assert!(rendered.contains("Files analyzed: 1\n"));
        assert!(rendered.contains("DNI: 1\n"));
        assert!(rendered.contains("Status: COMPLETE\n"));
        assert!(stderr.is_empty());
        Ok(())
    }

    #[test]
    fn advisory_only_complete_outcome_writes_summary_without_extra_stderr_warning()
    -> Result<(), Box<dyn Error>> {
        let mut summary = Summary {
            discovered: 1,
            analyzed: 1,
            advisory_review: 1,
            ..Summary::default()
        };
        summary.findings.set(BuiltinDetector::ContextEmployment, 1);
        let outcome = ScanOutcome {
            summary,
            reasons: IncompleteReasons::default(),
            max_severity: Some(Severity::Low),
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let result = emit_outcome(&outcome, &mut stdout, &mut stderr);

        assert!(result.is_ok());
        assert_eq!(
            output_status(&result, &outcome, None, false),
            Status::Success
        );
        assert_eq!(
            output_status(&result, &outcome, Some(Severity::Low), false),
            Status::Threshold
        );
        assert_eq!(
            output_status(&result, &outcome, Some(Severity::Medium), false),
            Status::Success
        );
        let rendered = String::from_utf8(stdout)?;
        assert!(rendered.contains("Files requiring advisory review: 1\n"));
        assert!(rendered.contains("Employment context: 1\n"));
        assert!(rendered.contains("Total findings: 1\n"));
        assert!(rendered.contains("Status: COMPLETE\n"));
        assert!(stderr.is_empty());
        Ok(())
    }

    #[test]
    fn incomplete_outcome_preserves_summary_and_warnings_when_allowed() -> Result<(), Box<dyn Error>>
    {
        let outcome = all_reasons_outcome();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let result = emit_outcome(&outcome, &mut stdout, &mut stderr);

        assert!(result.is_ok());
        assert_eq!(
            output_status(&result, &outcome, None, false),
            Status::Incomplete
        );
        assert_eq!(
            output_status(&result, &outcome, None, true),
            Status::Success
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
Warning: incomplete scan - structured syntax error.
Warning: incomplete scan - JSON nesting limit exceeded.
Warning: incomplete scan - segment limit exceeded.
Warning: incomplete scan - escape checkpoint limit exceeded.
Warning: incomplete scan - decoded byte limit exceeded.
Warning: incomplete scan - mapping metadata limit exceeded.
Warning: incomplete scan - structured allocation limit exceeded.
Warning: incomplete scan - invalid structured mapping.
Warning: incomplete scan - candidate budget exhausted.
Warning: incomplete scan - result budget exhausted.
"
        );
        Ok(())
    }

    #[test]
    fn output_write_failure_maps_to_internal_status_with_or_without_allowance()
    -> Result<(), Box<dyn Error>> {
        let outcome = complete_outcome();
        let mut stdout = FailingWriter;
        let mut stderr = Vec::new();

        let result = emit_outcome(&outcome, &mut stdout, &mut stderr);

        assert!(result.is_err());
        for allow_incomplete in [false, true] {
            assert_eq!(
                output_status(&result, &outcome, Some(Severity::Low), allow_incomplete),
                Status::Internal
            );
        }
        assert!(stderr.is_empty());
        Ok(())
    }

    #[test]
    fn status_resolution_handles_thresholds_allowance_and_output_errors() {
        let outcome = complete_outcome();
        let ok = Ok(());

        assert_eq!(output_status(&ok, &outcome, None, false), Status::Success);
        assert_eq!(
            output_status(&ok, &outcome, Some(Severity::Critical), false),
            Status::Success
        );
        assert_eq!(
            output_status(&ok, &outcome, Some(Severity::High), false),
            Status::Threshold
        );
        assert_eq!(
            output_status(&ok, &outcome, Some(Severity::Low), true),
            Status::Threshold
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
            output_status(&ok, &no_findings, Some(Severity::Low), false),
            Status::Success
        );

        let mut incomplete = all_reasons_outcome();
        incomplete.max_severity = Some(Severity::Critical);
        assert_eq!(
            output_status(&ok, &incomplete, Some(Severity::Low), false),
            Status::Incomplete
        );
        assert_eq!(
            output_status(&ok, &incomplete, Some(Severity::Low), true),
            Status::Threshold
        );

        incomplete.max_severity = Some(Severity::High);
        assert_eq!(
            output_status(&ok, &incomplete, Some(Severity::Critical), true),
            Status::Success
        );

        let failed: io::Result<()> = Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "synthetic sink failure",
        ));
        for allow_incomplete in [false, true] {
            assert_eq!(
                output_status(&failed, &incomplete, Some(Severity::Low), allow_incomplete),
                Status::Internal
            );
        }
    }

    #[test]
    fn stdout_flush_failure_maps_to_internal_without_warnings() {
        let outcome = all_reasons_outcome();

        for allow_incomplete in [false, true] {
            let mut stdout = FlushFailWriter;
            let mut stderr = Vec::new();
            let result = emit_outcome(&outcome, &mut stdout, &mut stderr);

            assert!(result.is_err());
            assert_eq!(
                output_status(&result, &outcome, None, allow_incomplete),
                Status::Internal
            );
            assert!(stderr.is_empty());
        }
    }

    #[test]
    fn stderr_warning_write_and_flush_failures_are_output_failures() {
        let outcome = all_reasons_outcome();

        for allow_incomplete in [false, true] {
            let mut stdout = Vec::new();
            let mut stderr = FailingWriter;
            let write_result = emit_outcome(&outcome, &mut stdout, &mut stderr);
            assert!(write_result.is_err());
            assert_eq!(
                output_status(&write_result, &outcome, None, allow_incomplete),
                Status::Internal
            );

            let mut stdout = Vec::new();
            let mut stderr = FlushFailWriter;
            let flush_result = emit_outcome(&outcome, &mut stdout, &mut stderr);
            assert!(flush_result.is_err());
            assert_eq!(
                output_status(&flush_result, &outcome, None, allow_incomplete),
                Status::Internal
            );
        }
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

    #[test]
    fn usage_error_boundary_flushes_and_maps_write_failures_to_internal() {
        let mut stderr = RecordingWriter::default();
        assert_eq!(
            write_stderr_status(&mut stderr, SCAN_USAGE, Status::Usage),
            Status::Usage
        );
        assert_eq!(stderr.bytes, format!("{SCAN_USAGE}\n").into_bytes());
        assert_eq!(stderr.flushes, 1);

        let mut write_failure = FailingWriter;
        assert_eq!(
            write_stderr_status(&mut write_failure, SCAN_USAGE, Status::Usage),
            Status::Internal
        );

        let mut flush_failure = FlushFailWriter;
        assert_eq!(
            write_stderr_status(&mut flush_failure, SCAN_USAGE, Status::Usage),
            Status::Internal
        );
    }

    #[test]
    fn parses_verify_help_option_positions_and_private_debug() {
        assert_eq!(parse_str(&["verify", "--help"]), Ok(Invocation::VerifyHelp));
        assert_eq!(parse_str(&["verify", "-h"]), Ok(Invocation::VerifyHelp));

        let expected = Ok(Invocation::Verify {
            inventory: PathBuf::from("inv-marker.json"),
            source: PathBuf::from("src-marker"),
        });
        assert_eq!(
            parse_str(&["verify", "inv-marker.json", "--source", "src-marker"]),
            expected
        );
        assert_eq!(
            parse_str(&["verify", "--source", "src-marker", "inv-marker.json"]),
            expected
        );
        assert_eq!(
            parse_str(&["verify", "inv-marker.json", "--source=src-marker"]),
            expected
        );
        assert_eq!(
            parse_str(&["verify", "--source=src-marker", "inv-marker.json"]),
            expected
        );
        let debug_text = format!("{expected:?}");
        assert!(!debug_text.contains("marker"));
        assert_eq!(debug_text, "Ok(Verify { .. })");

        assert_eq!(
            parse_str(&["verify", "--source=-dash-dir", "--", "-dash-inv.json"]),
            Ok(Invocation::Verify {
                inventory: PathBuf::from("-dash-inv.json"),
                source: PathBuf::from("-dash-dir"),
            })
        );
        assert_eq!(
            parse_str(&["verify", "--source", "src", "--", "--help"]),
            Ok(Invocation::Verify {
                inventory: PathBuf::from("--help"),
                source: PathBuf::from("src"),
            })
        );
    }

    #[test]
    fn rejects_invalid_verify_invocations_and_unsupported_flags() {
        let cases: &[&[&str]] = &[
            &["verify"],
            &["verify", "inv.json"],
            &["verify", "--source", "src"],
            &["verify", "inv.json", "--source"],
            &["verify", "inv.json", "--source="],
            &["verify", "inv.json", "--source", ""],
            &["verify", "", "--source", "src"],
            &["verify", "--source", "src", "--", ""],
            &["verify", "inv.json", "--source", "-dash-dir"],
            &["verify", "inv.json", "--source", "--allow-incomplete"],
            &["verify", "inv.json", "extra", "--source", "src"],
            &["verify", "inv.json", "--source", "src", "extra"],
            &["verify", "inv.json", "--source", "s1", "--source", "s2"],
            &["verify", "inv.json", "--source=s1", "--source=s2"],
            &["verify", "--help", "extra"],
            &["verify", "--help", "--source", "src"],
            &["verify", "inv.json", "--source", "src", "--help"],
            &[
                "verify",
                "inv.json",
                "--source",
                "src",
                "--allow-incomplete",
            ],
            &["verify", "inv.json", "--source", "src", "--fail-on", "high"],
            &["verify", "inv.json", "--source", "src", "--redact-paths"],
            &[
                "verify",
                "inv.json",
                "--source",
                "src",
                "--target-ai",
                "rag",
            ],
            &["verify", "inv.json", "--source", "src", "--unknown"],
            &["verify", "-dash", "--source", "src"],
            &["verify", "--", "-dash-inv.json", "--source", "src"],
        ];
        for case in cases {
            assert_eq!(
                parse_str(case),
                Err(ParseError::VerifyUsage),
                "case={case:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn preserves_non_unicode_os_native_paths_for_verify() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let raw_inv = OsStr::from_bytes(b"inv_\xff.json").to_os_string();
        let raw_src = OsStr::from_bytes(b"src_\xfe_dir").to_os_string();
        let mut inline_src = b"--source=".to_vec();
        inline_src.extend_from_slice(b"src_\xfe_dir");
        let inline_src = OsStr::from_bytes(&inline_src).to_os_string();

        assert_eq!(
            parse_args([
                OsString::from("verify"),
                raw_inv.clone(),
                OsString::from("--source"),
                raw_src.clone(),
            ]),
            Ok(Invocation::Verify {
                inventory: PathBuf::from(&raw_inv),
                source: PathBuf::from(&raw_src),
            })
        );
        assert_eq!(
            parse_args([OsString::from("verify"), inline_src, raw_inv.clone()]),
            Ok(Invocation::Verify {
                inventory: PathBuf::from(&raw_inv),
                source: PathBuf::from(&raw_src),
            })
        );
    }

    #[test]
    fn internal_error_boundary_is_best_effort_for_write_and_flush_failures() {
        let mut stderr = RecordingWriter::default();
        assert_eq!(internal_status(&mut stderr), Status::Internal);
        assert_eq!(stderr.bytes, format!("{INTERNAL_ERROR}\n").into_bytes());
        assert_eq!(stderr.flushes, 1);

        let mut write_failure = FailingWriter;
        assert_eq!(internal_status(&mut write_failure), Status::Internal);

        let mut flush_failure = FlushFailWriter;
        assert_eq!(internal_status(&mut flush_failure), Status::Internal);
    }

    #[derive(Default)]
    struct RecordingWriter {
        bytes: Vec<u8>,
        flushes: usize,
    }

    impl Write for RecordingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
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
