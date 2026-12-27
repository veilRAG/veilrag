use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct FileIdentity {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirEntryKind {
    File,
    Directory,
    Symlink,
    #[cfg_attr(
        not(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "riscv64",
                target_arch = "riscv32",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "s390x",
                target_arch = "loongarch64",
            )
        )),
        allow(dead_code)
    )]
    Special,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EntryStat {
    pub(crate) kind: DirEntryKind,
    pub(crate) identity: FileIdentity,
    pub(crate) mode: u32,
    pub(crate) uid: u32,
    pub(crate) len: u64,
    pub(crate) nlink: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "s390x",
            target_arch = "loongarch64",
        )
    )),
    allow(dead_code)
)]
pub(crate) enum WalkError {
    RejectedLink,
    NotFound,
    NotADirectory,
    PermissionDenied,
    Io(ErrorKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PlatformContext {
    pub(crate) expected_uid: u32,
}

pub(crate) trait StageFile: Send {
    fn write_chunk(&mut self, bytes: &[u8]) -> io::Result<usize>;
    fn flush(&mut self) -> io::Result<()>;
    fn sync_all(&self) -> io::Result<()>;
    fn stat(&self) -> io::Result<EntryStat>;
}

/// Newly created exclusive stage entry with the identity captured at creation.
pub(crate) struct CreatedStage {
    pub(crate) file: Box<dyn StageFile>,
    pub(crate) identity: FileIdentity,
}

/// Creation failure that distinguishes a clean failure from one where an owned
/// entry may have been created but its identity or cleanup could not be verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CreationError {
    pub(crate) kind: ErrorKind,
    pub(crate) cleanup_error: Option<ErrorKind>,
}

impl CreationError {
    pub(crate) const fn not_created(kind: ErrorKind) -> Self {
        Self {
            kind,
            cleanup_error: None,
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "s390x",
            target_arch = "loongarch64",
        )
    ))]
    pub(crate) const fn created_unverified(kind: ErrorKind) -> Self {
        Self {
            kind,
            cleanup_error: Some(kind),
        }
    }
}

impl From<io::Error> for CreationError {
    fn from(error: io::Error) -> Self {
        Self::not_created(error.kind())
    }
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
pub(crate) use super::linux::{AnchoredDir, LinuxOutputBackend as SystemOutputBackend};

#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
)))]
mod unsupported {
    use super::*;

    pub(crate) struct AnchoredDir {
        _private: (),
    }

    impl AnchoredDir {
        pub(crate) fn identity(&self) -> FileIdentity {
            FileIdentity { dev: 0, ino: 0 }
        }
    }

    impl Drop for AnchoredDir {
        fn drop(&mut self) {}
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub(crate) struct UnsupportedOutputBackend;

    impl OutputBackend for UnsupportedOutputBackend {
        fn verify_platform(&self) -> Result<PlatformContext, super::super::OutputPreflightError> {
            Err(super::super::OutputPreflightError::UnsupportedPlatform)
        }

        fn open_dir_walk(
            &self,
            _is_absolute: bool,
            _components: &[OsString],
        ) -> Result<AnchoredDir, WalkError> {
            Err(WalkError::Io(ErrorKind::Unsupported))
        }

        fn open_child_dir(
            &self,
            _parent: &AnchoredDir,
            _name: &OsStr,
        ) -> Result<AnchoredDir, WalkError> {
            Err(WalkError::Io(ErrorKind::Unsupported))
        }

        fn verify_dir_anchor(&self, _dir: &AnchoredDir) -> io::Result<()> {
            Err(ErrorKind::Unsupported.into())
        }

        fn dir_identity(&self, dir: &AnchoredDir) -> FileIdentity {
            dir.identity()
        }

        fn dir_stat(&self, _dir: &AnchoredDir) -> io::Result<EntryStat> {
            Err(ErrorKind::Unsupported.into())
        }

        fn sync_dir(&self, _dir: &AnchoredDir) -> io::Result<()> {
            Err(ErrorKind::Unsupported.into())
        }

        fn canonical_dir_path(&self, _dir: &AnchoredDir) -> io::Result<PathBuf> {
            Err(ErrorKind::Unsupported.into())
        }

        fn ancestor_identities(&self, _dir: &AnchoredDir) -> io::Result<BTreeSet<FileIdentity>> {
            Err(ErrorKind::Unsupported.into())
        }

        fn inspect_protected_root(
            &self,
            _path: &Path,
        ) -> Result<(PathBuf, FileIdentity), super::super::OutputPreflightError> {
            Err(super::super::OutputPreflightError::UnsupportedPlatform)
        }

        fn symlink_stat_in_dir(&self, _dir: &AnchoredDir, _name: &OsStr) -> io::Result<EntryStat> {
            Err(ErrorKind::Unsupported.into())
        }

        fn create_private_dir_in_dir(
            &self,
            _parent: &AnchoredDir,
            _name: &OsStr,
        ) -> Result<FileIdentity, CreationError> {
            Err(CreationError::not_created(ErrorKind::Unsupported))
        }

        fn remove_dir_in_dir(
            &self,
            _parent: &AnchoredDir,
            _name: &OsStr,
            _expected: FileIdentity,
        ) -> io::Result<()> {
            Err(ErrorKind::Unsupported.into())
        }

        fn create_private_stage_file(
            &self,
            _dir: &AnchoredDir,
            _name: &OsStr,
        ) -> Result<CreatedStage, CreationError> {
            Err(CreationError::not_created(ErrorKind::Unsupported))
        }

        fn hard_link_in_dir(
            &self,
            _dir: &AnchoredDir,
            _stage_name: &OsStr,
            _target_name: &OsStr,
        ) -> io::Result<()> {
            Err(ErrorKind::Unsupported.into())
        }

        fn unlink_file_in_dir(
            &self,
            _dir: &AnchoredDir,
            _name: &OsStr,
            _expected: FileIdentity,
        ) -> io::Result<()> {
            Err(ErrorKind::Unsupported.into())
        }
    }
}

#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
)))]
pub(crate) use unsupported::{AnchoredDir, UnsupportedOutputBackend as SystemOutputBackend};

/// Internal directory-anchored output backend abstraction so tests can inject
/// deterministic write, flush, publication, cleanup, permission, and platform
/// failures over real Linux filesystem operations.
pub(crate) trait OutputBackend: Send + Sync {
    fn verify_platform(&self) -> Result<PlatformContext, super::OutputPreflightError>;

    fn open_dir_walk(
        &self,
        is_absolute: bool,
        components: &[OsString],
    ) -> Result<AnchoredDir, WalkError>;

    fn open_child_dir(&self, parent: &AnchoredDir, name: &OsStr) -> Result<AnchoredDir, WalkError>;

    fn verify_dir_anchor(&self, dir: &AnchoredDir) -> io::Result<()>;

    fn dir_identity(&self, dir: &AnchoredDir) -> FileIdentity;

    fn dir_stat(&self, dir: &AnchoredDir) -> io::Result<EntryStat>;

    fn sync_dir(&self, dir: &AnchoredDir) -> io::Result<()>;

    fn canonical_dir_path(&self, dir: &AnchoredDir) -> io::Result<PathBuf>;

    fn ancestor_identities(&self, dir: &AnchoredDir) -> io::Result<BTreeSet<FileIdentity>>;

    fn inspect_protected_root(
        &self,
        path: &Path,
    ) -> Result<(PathBuf, FileIdentity), super::OutputPreflightError>;

    fn symlink_stat_in_dir(&self, dir: &AnchoredDir, name: &OsStr) -> io::Result<EntryStat>;

    fn create_private_dir_in_dir(
        &self,
        parent: &AnchoredDir,
        name: &OsStr,
    ) -> Result<FileIdentity, CreationError>;

    fn remove_dir_in_dir(
        &self,
        parent: &AnchoredDir,
        name: &OsStr,
        expected: FileIdentity,
    ) -> io::Result<()>;

    fn create_private_stage_file(
        &self,
        dir: &AnchoredDir,
        name: &OsStr,
    ) -> Result<CreatedStage, CreationError>;

    fn hard_link_in_dir(
        &self,
        dir: &AnchoredDir,
        stage_name: &OsStr,
        target_name: &OsStr,
    ) -> io::Result<()>;

    fn unlink_file_in_dir(
        &self,
        dir: &AnchoredDir,
        name: &OsStr,
        expected: FileIdentity,
    ) -> io::Result<()>;
}
