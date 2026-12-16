#![allow(dead_code)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

/// Small std-only temporary directory helper with unique paths per test.
pub struct TestDir {
    base: PathBuf,
    links: Vec<PathBuf>,
}

impl TestDir {
    pub fn new() -> Result<Self, Box<dyn Error>> {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("veilrag-extract-test-{}-{id}", std::process::id()));
        if base.exists() {
            fs::remove_dir_all(&base)?;
        }
        fs::create_dir_all(&base)?;
        Ok(Self {
            base,
            links: Vec::new(),
        })
    }

    pub fn path(&self, relative: &str) -> PathBuf {
        self.base.join(relative)
    }

    pub fn create_dir(&self, relative: &str) -> Result<PathBuf, Box<dyn Error>> {
        let path = self.path(relative);
        fs::create_dir_all(&path)?;
        Ok(path)
    }

    pub fn write(&self, relative: &str, bytes: &[u8]) -> Result<PathBuf, Box<dyn Error>> {
        let path = self.path(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, bytes)?;
        Ok(path)
    }

    #[cfg(unix)]
    pub fn create_dir_link(
        &mut self,
        relative: &str,
        target: &Path,
    ) -> Result<PathBuf, Box<dyn Error>> {
        self.create_link_path(relative)?;
        let link = self.path(relative);
        std::os::unix::fs::symlink(target, &link)?;
        self.links.push(link.clone());
        Ok(link)
    }

    #[cfg(unix)]
    pub fn create_file_link(
        &mut self,
        relative: &str,
        target: &Path,
    ) -> Result<PathBuf, Box<dyn Error>> {
        self.create_link_path(relative)?;
        let link = self.path(relative);
        std::os::unix::fs::symlink(target, &link)?;
        self.links.push(link.clone());
        Ok(link)
    }

    #[cfg(windows)]
    pub fn create_dir_link(
        &mut self,
        relative: &str,
        target: &Path,
    ) -> Result<PathBuf, Box<dyn Error>> {
        use std::os::windows::process::CommandExt;

        self.create_link_path(relative)?;
        let link = self.path(relative);
        let command = format!("mklink /J \"{}\" \"{}\"", link.display(), target.display());
        let status = std::process::Command::new("cmd")
            .arg("/C")
            .raw_arg(command)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err(format!("mklink /J failed with status {status}").into());
        }
        self.links.push(link.clone());
        Ok(link)
    }

    fn create_link_path(&self, relative: &str) -> Result<(), Box<dyn Error>> {
        let link = self.path(relative);
        if let Some(parent) = link.parent() {
            fs::create_dir_all(parent)?;
        }
        Ok(())
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        for link in self.links.drain(..) {
            #[cfg(unix)]
            let _ = fs::remove_file(&link);
            #[cfg(windows)]
            {
                if fs::remove_dir(&link).is_err() {
                    let _ = fs::remove_file(&link);
                }
            }
        }
        let _ = fs::remove_dir_all(&self.base);
    }
}
