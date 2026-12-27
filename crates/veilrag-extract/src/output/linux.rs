use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use super::OutputPreflightError;
use super::backend::{
    CreatedStage, CreationError, DirEntryKind, EntryStat, FileIdentity, OutputBackend,
    PlatformContext, StageFile, WalkError,
};
use super::path::{protected_root_probe_path, validate_single_os_name};

// Linux kernel open(2) flags vary by CPU architecture. Only architectures with
// verified constants compile this backend; other platforms/architectures fail
// preflight with `OutputPreflightError::UnsupportedPlatform`.
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "x86",
    target_arch = "riscv64",
    target_arch = "riscv32",
    target_arch = "s390x",
    target_arch = "loongarch64",
))]
const O_DIRECTORY: i32 = 0o200_000;
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "x86",
    target_arch = "riscv64",
    target_arch = "riscv32",
    target_arch = "s390x",
    target_arch = "loongarch64",
))]
const O_NOFOLLOW: i32 = 0o400_000;

#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "powerpc",
    target_arch = "powerpc64",
))]
const O_DIRECTORY: i32 = 0o40_000;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "powerpc",
    target_arch = "powerpc64",
))]
const O_NOFOLLOW: i32 = 0o100_000;

const O_CLOEXEC: i32 = 0o2_000_000;

// Linux errno values used to distinguish symlink/not-a-directory rejections
// deterministically without depending on `libc`.
const ELOOP_ERRNO: i32 = 40;
const ENOTDIR_ERRNO: i32 = 20;

const PROC_ROOT_INO: u64 = 1;
const MAX_MOUNTINFO_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ANCESTOR_STEPS: usize = 256;

const PRIVATE_FILE_MODE: u32 = 0o600;
const PRIVATE_DIR_MODE: u32 = 0o700;

pub(crate) struct AnchoredDir {
    file: File,
    identity: FileIdentity,
    proc_dev: u64,
}

impl AnchoredDir {
    pub(crate) fn identity(&self) -> FileIdentity {
        self.identity
    }

    fn proc_fd_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }

    fn anchored_child_path(&self, name: &OsStr) -> io::Result<PathBuf> {
        validate_single_os_name(name).map_err(|()| io::Error::from(ErrorKind::InvalidInput))?;
        let mut path = self.proc_fd_path();
        path.push(name);
        Ok(path)
    }

    fn anchored_parent_path(&self) -> PathBuf {
        let mut path = self.proc_fd_path();
        path.push("..");
        path
    }
}

struct LinuxStageFile {
    file: File,
}

impl StageFile for LinuxStageFile {
    fn write_chunk(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.file.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }

    fn sync_all(&self) -> io::Result<()> {
        self.file.sync_all()
    }

    fn stat(&self) -> io::Result<EntryStat> {
        self.file.metadata().map(|meta| stat_from_metadata(&meta))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct LinuxOutputBackend;

#[derive(Debug, Clone, Copy)]
struct TrustedProcFs {
    proc_dev: u64,
    expected_uid: u32,
}

impl LinuxOutputBackend {
    fn verify_trusted_procfs() -> Result<TrustedProcFs, OutputPreflightError> {
        let proc_dir = OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            .open("/proc")
            .map_err(|_| OutputPreflightError::UnsupportedPlatform)?;
        let proc_meta = proc_dir
            .metadata()
            .map_err(|_| OutputPreflightError::UnsupportedPlatform)?;
        if !proc_meta.is_dir() || proc_meta.ino() != PROC_ROOT_INO {
            return Err(OutputPreflightError::UnsupportedPlatform);
        }
        let proc_dev = proc_meta.dev();

        let self_link_meta = fs::symlink_metadata("/proc/self")
            .map_err(|_| OutputPreflightError::UnsupportedPlatform)?;
        if !self_link_meta.file_type().is_symlink() || self_link_meta.dev() != proc_dev {
            return Err(OutputPreflightError::UnsupportedPlatform);
        }
        let self_target =
            fs::read_link("/proc/self").map_err(|_| OutputPreflightError::UnsupportedPlatform)?;
        if self_target.as_os_str() != OsStr::new(&std::process::id().to_string()) {
            return Err(OutputPreflightError::UnsupportedPlatform);
        }

        if !verify_proc_mountinfo(proc_dev)? {
            return Err(OutputPreflightError::UnsupportedPlatform);
        }

        let fd_dir = OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            .open("/proc/self/fd")
            .map_err(|_| OutputPreflightError::UnsupportedPlatform)?;
        let fd_meta = fd_dir
            .metadata()
            .map_err(|_| OutputPreflightError::UnsupportedPlatform)?;
        if !fd_meta.is_dir() || fd_meta.dev() != proc_dev {
            return Err(OutputPreflightError::UnsupportedPlatform);
        }

        // Verify live kernel fd-table resolution through `/proc/self/fd/<fd>`.
        let probe = format!("/proc/self/fd/{}", fd_dir.as_raw_fd());
        let link_meta =
            fs::symlink_metadata(&probe).map_err(|_| OutputPreflightError::UnsupportedPlatform)?;
        if !link_meta.file_type().is_symlink() || link_meta.dev() != proc_dev {
            return Err(OutputPreflightError::UnsupportedPlatform);
        }
        let resolved_meta =
            fs::metadata(&probe).map_err(|_| OutputPreflightError::UnsupportedPlatform)?;
        if resolved_meta.dev() != fd_meta.dev() || resolved_meta.ino() != fd_meta.ino() {
            return Err(OutputPreflightError::UnsupportedPlatform);
        }

        Ok(TrustedProcFs {
            proc_dev,
            expected_uid: fd_meta.uid(),
        })
    }

    fn verify_anchored_handle(dir: &AnchoredDir) -> io::Result<()> {
        let probe = dir.proc_fd_path();
        let link_meta = fs::symlink_metadata(&probe)?;
        if !link_meta.file_type().is_symlink() || link_meta.dev() != dir.proc_dev {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "procfs fd anchor unavailable",
            ));
        }
        let resolved_meta = fs::metadata(&probe)?;
        let resolved_id = FileIdentity {
            dev: resolved_meta.dev(),
            ino: resolved_meta.ino(),
        };
        if !resolved_meta.is_dir() || resolved_id != dir.identity {
            return Err(io::Error::other("directory anchor identity mismatch"));
        }
        Ok(())
    }

    fn open_dir_no_follow(path: &Path, proc_dev: u64) -> Result<AnchoredDir, WalkError> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            .open(path)
            .map_err(|err| classify_dir_open_error(path, err))?;
        let meta = file.metadata().map_err(classify_walk_error)?;
        if !meta.is_dir() {
            return Err(WalkError::NotADirectory);
        }
        let dir = AnchoredDir {
            file,
            identity: FileIdentity {
                dev: meta.dev(),
                ino: meta.ino(),
            },
            proc_dev,
        };
        Self::verify_anchored_handle(&dir).map_err(classify_walk_error)?;
        Ok(dir)
    }
}

impl OutputBackend for LinuxOutputBackend {
    fn verify_platform(&self) -> Result<PlatformContext, OutputPreflightError> {
        let procfs = Self::verify_trusted_procfs()?;
        Ok(PlatformContext {
            expected_uid: procfs.expected_uid,
        })
    }

    fn open_dir_walk(
        &self,
        is_absolute: bool,
        components: &[OsString],
    ) -> Result<AnchoredDir, WalkError> {
        let procfs =
            Self::verify_trusted_procfs().map_err(|_| WalkError::Io(ErrorKind::Unsupported))?;
        let start = if is_absolute {
            Path::new("/")
        } else {
            Path::new(".")
        };
        let mut current = Self::open_dir_no_follow(start, procfs.proc_dev)?;
        for component in components {
            current = self.open_child_dir(&current, component)?;
        }
        Ok(current)
    }

    fn open_child_dir(&self, parent: &AnchoredDir, name: &OsStr) -> Result<AnchoredDir, WalkError> {
        Self::verify_anchored_handle(parent).map_err(classify_walk_error)?;
        let child_path = parent
            .anchored_child_path(name)
            .map_err(classify_walk_error)?;
        Self::open_dir_no_follow(&child_path, parent.proc_dev)
    }

    fn verify_dir_anchor(&self, dir: &AnchoredDir) -> io::Result<()> {
        Self::verify_anchored_handle(dir)
    }

    fn dir_identity(&self, dir: &AnchoredDir) -> FileIdentity {
        dir.identity()
    }

    fn dir_stat(&self, dir: &AnchoredDir) -> io::Result<EntryStat> {
        dir.file.metadata().map(|meta| stat_from_metadata(&meta))
    }

    fn sync_dir(&self, dir: &AnchoredDir) -> io::Result<()> {
        Self::verify_anchored_handle(dir)?;
        dir.file.sync_all()
    }

    fn canonical_dir_path(&self, dir: &AnchoredDir) -> io::Result<PathBuf> {
        Self::verify_anchored_handle(dir)?;
        fs::canonicalize(dir.proc_fd_path())
    }

    fn ancestor_identities(&self, dir: &AnchoredDir) -> io::Result<BTreeSet<FileIdentity>> {
        Self::verify_anchored_handle(dir)?;
        let mut seen = BTreeSet::new();
        seen.insert(dir.identity);

        let first_parent_path = dir.anchored_parent_path();
        let first_parent =
            Self::open_dir_no_follow(&first_parent_path, dir.proc_dev).map_err(walk_error_to_io)?;
        let first_id = first_parent.identity;
        seen.insert(first_id);
        if first_id == dir.identity {
            return Ok(seen);
        }

        walk_remaining_ancestors(first_parent, seen)
    }

    fn inspect_protected_root(
        &self,
        path: &Path,
    ) -> Result<(PathBuf, FileIdentity), OutputPreflightError> {
        if path.as_os_str().is_empty() || path.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(OutputPreflightError::InvalidProtectedRoot);
        }

        if let Some(probe) = protected_root_probe_path(path)
            && let Ok(meta) = fs::symlink_metadata(&probe)
            && meta.file_type().is_symlink()
        {
            return Err(OutputPreflightError::RejectedLink);
        }

        let meta = fs::symlink_metadata(path).map_err(|err| match err.kind() {
            ErrorKind::PermissionDenied => OutputPreflightError::PermissionDenied,
            ErrorKind::NotFound => OutputPreflightError::InvalidProtectedRoot,
            kind => OutputPreflightError::Io(kind),
        })?;

        if meta.file_type().is_symlink() {
            return Err(OutputPreflightError::RejectedLink);
        }
        if !meta.is_dir() && !meta.is_file() {
            return Err(OutputPreflightError::InvalidProtectedRoot);
        }

        let canonical = fs::canonicalize(path).map_err(|err| match err.kind() {
            ErrorKind::PermissionDenied => OutputPreflightError::PermissionDenied,
            ErrorKind::NotFound => OutputPreflightError::InvalidProtectedRoot,
            kind => OutputPreflightError::Io(kind),
        })?;

        Ok((
            canonical,
            FileIdentity {
                dev: meta.dev(),
                ino: meta.ino(),
            },
        ))
    }

    fn symlink_stat_in_dir(&self, dir: &AnchoredDir, name: &OsStr) -> io::Result<EntryStat> {
        Self::verify_anchored_handle(dir)?;
        let path = dir.anchored_child_path(name)?;
        fs::symlink_metadata(&path).map(|meta| stat_from_metadata(&meta))
    }

    fn create_private_dir_in_dir(
        &self,
        parent: &AnchoredDir,
        name: &OsStr,
    ) -> Result<FileIdentity, CreationError> {
        Self::verify_anchored_handle(parent).map_err(CreationError::from)?;
        let path = parent
            .anchored_child_path(name)
            .map_err(CreationError::from)?;
        DirBuilder::new()
            .mode(PRIVATE_DIR_MODE)
            .create(&path)
            .map_err(CreationError::from)?;

        // The directory now exists exclusively. Immediately anchor it to
        // capture the created identity; if verification fails, ownership
        // cannot be established without risking a replacement, so report the
        // unresolved cleanup obligation instead of unlinking by name.
        let opened = match Self::open_dir_no_follow(&path, parent.proc_dev) {
            Ok(opened) => opened,
            Err(err) => {
                return Err(CreationError::created_unverified(
                    walk_error_to_io(err).kind(),
                ));
            }
        };
        let identity = opened.identity;
        drop(opened);
        Ok(identity)
    }

    fn remove_dir_in_dir(
        &self,
        parent: &AnchoredDir,
        name: &OsStr,
        expected: FileIdentity,
    ) -> io::Result<()> {
        Self::verify_anchored_handle(parent)?;
        let path = parent.anchored_child_path(name)?;
        let stat = fs::symlink_metadata(&path).map(|meta| stat_from_metadata(&meta))?;
        if stat.kind != DirEntryKind::Directory || stat.identity != expected {
            return Err(io::Error::other(
                "refusing to remove non-matching directory entry",
            ));
        }
        fs::remove_dir(&path)
    }

    fn create_private_stage_file(
        &self,
        dir: &AnchoredDir,
        name: &OsStr,
    ) -> Result<CreatedStage, CreationError> {
        Self::verify_anchored_handle(dir).map_err(CreationError::from)?;
        let path = dir.anchored_child_path(name).map_err(CreationError::from)?;
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PRIVATE_FILE_MODE)
            .custom_flags(O_NOFOLLOW | O_CLOEXEC)
            .open(&path)
            .map_err(CreationError::from)?;

        // The staging file now exists exclusively. Capture its handle identity
        // before returning it; without a verified identity, leave the entry
        // untouched rather than unlinking a possible replacement and report the
        // unresolved cleanup obligation.
        let meta = match file.metadata() {
            Ok(meta) => meta,
            Err(err) => {
                let kind = err.kind();
                drop(file);
                return Err(CreationError::created_unverified(kind));
            }
        };
        if !meta.is_file() {
            drop(file);
            return Err(CreationError::created_unverified(ErrorKind::InvalidData));
        }
        Ok(CreatedStage {
            file: Box::new(LinuxStageFile { file }),
            identity: FileIdentity {
                dev: meta.dev(),
                ino: meta.ino(),
            },
        })
    }

    fn hard_link_in_dir(
        &self,
        dir: &AnchoredDir,
        stage_name: &OsStr,
        target_name: &OsStr,
    ) -> io::Result<()> {
        Self::verify_anchored_handle(dir)?;
        let stage_path = dir.anchored_child_path(stage_name)?;
        let target_path = dir.anchored_child_path(target_name)?;
        fs::hard_link(&stage_path, &target_path)
    }

    fn unlink_file_in_dir(
        &self,
        dir: &AnchoredDir,
        name: &OsStr,
        expected: FileIdentity,
    ) -> io::Result<()> {
        Self::verify_anchored_handle(dir)?;
        let path = dir.anchored_child_path(name)?;
        let stat = fs::symlink_metadata(&path).map(|meta| stat_from_metadata(&meta))?;
        if stat.kind != DirEntryKind::File || stat.identity != expected {
            return Err(io::Error::other(
                "refusing to unlink non-matching staging entry",
            ));
        }
        fs::remove_file(&path)
    }
}

fn walk_remaining_ancestors(
    mut current: AnchoredDir,
    mut seen: BTreeSet<FileIdentity>,
) -> io::Result<BTreeSet<FileIdentity>> {
    for _ in 0..MAX_ANCESTOR_STEPS {
        let next_path = current.anchored_parent_path();
        let next = LinuxOutputBackend::open_dir_no_follow(&next_path, current.proc_dev)
            .map_err(walk_error_to_io)?;
        let next_id = next.identity;
        let same = next_id == current.identity;
        seen.insert(next_id);
        current = next;
        if same {
            break;
        }
    }
    Ok(seen)
}

fn walk_error_to_io(err: WalkError) -> io::Error {
    match err {
        WalkError::PermissionDenied => io::Error::from(ErrorKind::PermissionDenied),
        WalkError::NotFound => io::Error::from(ErrorKind::NotFound),
        WalkError::Io(kind) => io::Error::from(kind),
        WalkError::RejectedLink | WalkError::NotADirectory => io::Error::from(ErrorKind::Other),
    }
}

fn verify_proc_mountinfo(proc_dev: u64) -> Result<bool, OutputPreflightError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC)
        .open("/proc/self/mountinfo")
        .map_err(|_| OutputPreflightError::UnsupportedPlatform)?;
    let meta = file
        .metadata()
        .map_err(|_| OutputPreflightError::UnsupportedPlatform)?;
    if !meta.is_file() || meta.dev() != proc_dev {
        return Err(OutputPreflightError::UnsupportedPlatform);
    }

    let mut content = String::new();
    file.take(MAX_MOUNTINFO_BYTES)
        .read_to_string(&mut content)
        .map_err(|_| OutputPreflightError::UnsupportedPlatform)?;

    let expected_dev = format!("{}:{}", linux_major(proc_dev), linux_minor(proc_dev));
    for line in content.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut left_fields = left.split_whitespace();
        let _mount_id = left_fields.next();
        let _parent_id = left_fields.next();
        let Some(dev_pair) = left_fields.next() else {
            continue;
        };
        let Some(root) = left_fields.next() else {
            continue;
        };
        let Some(mount_point) = left_fields.next() else {
            continue;
        };
        let Some(fs_type) = right.split_whitespace().next() else {
            continue;
        };
        if dev_pair == expected_dev && root == "/" && mount_point == "/proc" && fs_type == "proc" {
            return Ok(true);
        }
    }

    Ok(false)
}

fn linux_major(dev: u64) -> u64 {
    ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)
}

fn linux_minor(dev: u64) -> u64 {
    (dev & 0xff) | ((dev >> 12) & !0xff)
}

fn stat_from_metadata(meta: &Metadata) -> EntryStat {
    let file_type = meta.file_type();
    let kind = if file_type.is_symlink() {
        DirEntryKind::Symlink
    } else if file_type.is_dir() {
        DirEntryKind::Directory
    } else if file_type.is_file() {
        DirEntryKind::File
    } else {
        DirEntryKind::Special
    };
    EntryStat {
        kind,
        identity: FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        },
        mode: meta.mode(),
        uid: meta.uid(),
        len: meta.len(),
        nlink: meta.nlink(),
    }
}

fn classify_dir_open_error(path: &Path, error: io::Error) -> WalkError {
    let classified = classify_walk_error(error);
    if matches!(classified, WalkError::NotADirectory)
        && let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return WalkError::RejectedLink;
    }
    classified
}

fn classify_walk_error(error: io::Error) -> WalkError {
    if let Some(raw) = error.raw_os_error() {
        if raw == ELOOP_ERRNO {
            return WalkError::RejectedLink;
        }
        if raw == ENOTDIR_ERRNO {
            return WalkError::NotADirectory;
        }
    }
    match error.kind() {
        ErrorKind::NotFound => WalkError::NotFound,
        ErrorKind::NotADirectory => WalkError::NotADirectory,
        ErrorKind::PermissionDenied => WalkError::PermissionDenied,
        kind => WalkError::Io(kind),
    }
}
