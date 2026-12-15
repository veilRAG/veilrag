#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::error::Error;
use std::process::Command;

fn veilrag_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_veilrag"))
}

#[test]
fn version_long_flag_prints_package_version() -> Result<(), Box<dyn Error>> {
    let output = veilrag_cmd().arg("--version").output()?;

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;

    assert_eq!(
        stdout.trim(),
        format!("veilrag {}", env!("CARGO_PKG_VERSION"))
    );
    assert!(stderr.is_empty(), "expected empty stderr, got: {stderr:?}");
    Ok(())
}

#[test]
fn version_short_flag_prints_package_version() -> Result<(), Box<dyn Error>> {
    let output = veilrag_cmd().arg("-V").output()?;

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;

    assert_eq!(
        stdout.trim(),
        format!("veilrag {}", env!("CARGO_PKG_VERSION"))
    );
    assert!(stderr.is_empty(), "expected empty stderr, got: {stderr:?}");
    Ok(())
}

#[test]
fn missing_arguments_exits_with_usage_error() -> Result<(), Box<dyn Error>> {
    let output = veilrag_cmd().output()?;

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;

    assert!(stdout.is_empty(), "expected empty stdout, got: {stdout:?}");
    assert!(
        !stderr.trim().is_empty(),
        "expected usage message on stderr"
    );
    Ok(())
}

#[test]
fn unknown_argument_exits_with_usage_error() -> Result<(), Box<dyn Error>> {
    let output = veilrag_cmd().arg("--unknown").output()?;

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;

    assert!(stdout.is_empty(), "expected empty stdout, got: {stdout:?}");
    assert!(
        !stderr.trim().is_empty(),
        "expected usage message on stderr"
    );
    Ok(())
}

#[test]
fn version_with_extra_argument_exits_with_usage_error() -> Result<(), Box<dyn Error>> {
    let output = veilrag_cmd().args(["--version", "extra"]).output()?;

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;

    assert!(stdout.is_empty(), "expected empty stdout, got: {stdout:?}");
    assert!(
        !stderr.trim().is_empty(),
        "expected usage message on stderr"
    );
    Ok(())
}
