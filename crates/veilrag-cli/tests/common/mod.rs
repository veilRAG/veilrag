#![allow(dead_code)]

use std::error::Error;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

/// Small std-only temporary directory helper with unique paths per test.
pub struct TempDir {
    base: PathBuf,
}

impl TempDir {
    pub fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "veilrag-cli-test-{label}-{}-{id}",
            std::process::id()
        ));
        if base.exists() {
            fs::remove_dir_all(&base)?;
        }
        fs::create_dir_all(&base)?;
        Ok(Self { base })
    }

    pub fn path(&self) -> &Path {
        &self.base
    }

    pub fn join(&self, relative: &str) -> PathBuf {
        self.base.join(relative)
    }

    pub fn create_dir(&self, relative: &str) -> Result<PathBuf, Box<dyn Error>> {
        let path = self.join(relative);
        fs::create_dir_all(&path)?;
        Ok(path)
    }

    pub fn write(&self, relative: &str, bytes: &[u8]) -> Result<PathBuf, Box<dyn Error>> {
        let path = self.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, bytes)?;
        Ok(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

pub struct RunOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Runs the compiled CLI binary with the given arguments and optional working directory.
pub fn run_veilrag<I, S>(args: I, current_dir: Option<&Path>) -> Result<RunOutput, Box<dyn Error>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = Command::new(env!("CARGO_BIN_EXE_veilrag"));
    if let Some(dir) = current_dir {
        command.current_dir(dir);
    }
    command.args(args);
    let output = command.output()?;
    Ok(RunOutput {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout)?,
        stderr: String::from_utf8(output.stderr)?,
    })
}

/// Reads a workspace-relative fixture without newline translation.
pub fn workspace_fixture(relative_path: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to resolve workspace root from CARGO_MANIFEST_DIR")?;
    let bytes = fs::read(root.join(relative_path))?;
    Ok(bytes)
}

/// Checks that a file's bytes still match the pre-scan snapshot without echoing sensitive data.
pub fn assert_bytes_unchanged(
    case_id: &str,
    path: &Path,
    expected: &[u8],
) -> Result<(), Box<dyn Error>> {
    let actual = fs::read(path)?;
    assert!(
        actual.as_slice() == expected,
        "input bytes changed in case={case_id}"
    );
    Ok(())
}

/// Exact CLI scan summary fields and contractual rendering order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub discovered: usize,
    pub analyzed: usize,
    pub review: usize,
    pub unreadable: usize,
    pub unsupported: usize,
    pub truncated: usize,
    pub dni: usize,
    pub email: usize,
    pub spanish_phone: usize,
    pub iban: usize,
    pub nie: usize,
    pub payment_card: usize,
    pub total: usize,
    pub complete: bool,
}

impl Summary {
    pub const fn complete() -> Self {
        Self {
            discovered: 0,
            analyzed: 0,
            review: 0,
            unreadable: 0,
            unsupported: 0,
            truncated: 0,
            dni: 0,
            email: 0,
            spanish_phone: 0,
            iban: 0,
            nie: 0,
            payment_card: 0,
            total: 0,
            complete: true,
        }
    }

    pub fn incomplete() -> Self {
        Self {
            complete: false,
            ..Self::complete()
        }
    }

    pub fn render(&self) -> String {
        let status = if self.complete {
            "COMPLETE"
        } else {
            "INCOMPLETE"
        };
        format!(
            concat!(
                "Files discovered: {}\n",
                "Files analyzed: {}\n",
                "Files requiring review: {}\n",
                "Files unreadable: {}\n",
                "Files unsupported: {}\n",
                "Files truncated: {}\n",
                "DNI: {}\n",
                "Email: {}\n",
                "Spanish phone: {}\n",
                "IBAN: {}\n",
                "NIE: {}\n",
                "Payment card: {}\n",
                "Total findings: {}\n",
                "Status: {}\n",
            ),
            self.discovered,
            self.analyzed,
            self.review,
            self.unreadable,
            self.unsupported,
            self.truncated,
            self.dni,
            self.email,
            self.spanish_phone,
            self.iban,
            self.nie,
            self.payment_card,
            self.total,
            status,
        )
    }
}
