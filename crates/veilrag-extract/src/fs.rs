use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};

use crate::read::{
    BoundedReadResult, DocumentEvidence, DocumentFormat, ExtractionConfig, ExtractionOutcome,
    InconsistencyReason, ReadConsistency, StructuredFormat, UnreadableReason,
    extract_bounded_with_digest, extract_reader, extract_structured_reader,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    File,
    Directory,
    LinkOrReparse,
    Special,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PlatformFileIdentity {
    pub(crate) device: u64,
    pub(crate) inode: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileTimestamps {
    #[cfg(unix)]
    pub(crate) modified: (i64, i64),
    #[cfg(unix)]
    pub(crate) status_changed: (i64, i64),
    #[cfg(not(unix))]
    pub(crate) modified: Option<std::time::SystemTime>,
}

impl FileTimestamps {
    #[cfg(test)]
    pub(crate) fn synthetic(secs: i64, nanos: i64) -> Self {
        #[cfg(unix)]
        {
            Self {
                modified: (secs, nanos),
                status_changed: (secs, nanos),
            }
        }
        #[cfg(not(unix))]
        {
            use std::time::{Duration, UNIX_EPOCH};

            let positive_secs = u64::try_from(secs.max(0)).unwrap_or(0);
            let positive_nanos = u32::try_from(nanos.max(0)).unwrap_or(0);
            Self {
                modified: UNIX_EPOCH.checked_add(Duration::new(positive_secs, positive_nanos)),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EntryMetadata {
    pub(crate) kind: EntryKind,
    pub(crate) len: u64,
    pub(crate) identity: Option<PlatformFileIdentity>,
    pub(crate) timestamps: FileTimestamps,
}

impl EntryMetadata {
    #[cfg(test)]
    pub(crate) fn simple(kind: EntryKind) -> Self {
        Self {
            kind,
            len: 0,
            identity: None,
            timestamps: FileTimestamps::synthetic(0, 0),
        }
    }
}

/// Returns `true` when this target provides reliable safe-Rust file identity
/// for evidence-carrying reads.
///
/// On Unix targets, safe standard-library `MetadataExt` provides `(dev, ino)`
/// for both path `symlink_metadata` and opened-handle `File::metadata`. On
/// non-Unix targets under `#![forbid(unsafe_code)]`, reliable platform file
/// identity is unavailable; evidence-carrying APIs explicitly report
/// [`ReadConsistency::PlatformIdentityUnavailable`] with no digest while
/// legacy extraction and traversal continue to work unchanged.
pub const fn platform_file_identity_supported() -> bool {
    cfg!(unix)
}

#[derive(Debug)]
pub(crate) struct DirectoryEntry {
    pub(crate) name: OsString,
    pub(crate) path: PathBuf,
}

#[derive(Debug)]
pub(crate) struct DirectoryListing {
    /// Retained entries, at most the caller's allowance. The caller charges
    /// these entries even when the listing is later discarded as incomplete.
    pub(crate) entries: Vec<DirectoryEntry>,
    /// `true` when the directory had an additional entry beyond `max_entries`.
    /// Detecting this may inspect at most one non-retained lookahead entry.
    pub(crate) over_limit: bool,
    /// Terminal iteration error preserved after any already-read entries, so
    /// the caller can charge those entries before discarding the listing.
    pub(crate) terminal_error: Option<ErrorKind>,
}

/// One opened file handle supporting bounded reads and handle-level metadata
/// inspection without reopening the path.
pub(crate) trait OpenedFile: Read {
    fn metadata(&self) -> io::Result<EntryMetadata>;
}

/// Small internal I/O abstraction so extraction and traversal tests can inject
/// deterministic failures, metadata/identity drift, short reads and record
/// paths that are passed to open, directory reads and canonicalization.
pub(crate) trait FileSystem {
    fn symlink_metadata(&self, path: &Path) -> io::Result<EntryMetadata>;
    /// Reads at most `max_entries` retained directory entries.
    ///
    /// If iteration fails after some entries were read, implementations return
    /// those partial entries together with `terminal_error` instead of dropping
    /// them. If the directory has additional entries beyond `max_entries`,
    /// implementations may inspect at most one additional non-retained
    /// lookahead entry, set `over_limit` and stop reading. Failure to start
    /// reading the directory may be returned as `Err` with no entries read.
    fn read_directory(&self, path: &Path, max_entries: usize) -> io::Result<DirectoryListing>;
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf>;
    fn open_file(&self, path: &Path) -> io::Result<Box<dyn OpenedFile>>;
}

pub(crate) struct StdFileSystem;

struct StdOpenedFile(File);

impl Read for StdOpenedFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl OpenedFile for StdOpenedFile {
    fn metadata(&self) -> io::Result<EntryMetadata> {
        self.0.metadata().map(|metadata| entry_metadata(&metadata))
    }
}

#[cfg(windows)]
fn is_link_or_reparse(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_type().is_symlink()
        || (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_link_or_reparse(metadata: &Metadata) -> bool {
    metadata.file_type().is_symlink()
}

fn classify(metadata: &Metadata) -> EntryKind {
    if is_link_or_reparse(metadata) {
        EntryKind::LinkOrReparse
    } else if metadata.file_type().is_dir() {
        EntryKind::Directory
    } else if metadata.file_type().is_file() {
        EntryKind::File
    } else {
        EntryKind::Special
    }
}

#[cfg(unix)]
pub(crate) fn entry_metadata(metadata: &Metadata) -> EntryMetadata {
    use std::os::unix::fs::MetadataExt;

    EntryMetadata {
        kind: classify(metadata),
        len: metadata.len(),
        identity: Some(PlatformFileIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        }),
        timestamps: FileTimestamps {
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            status_changed: (metadata.ctime(), metadata.ctime_nsec()),
        },
    }
}

#[cfg(not(unix))]
pub(crate) fn entry_metadata(metadata: &Metadata) -> EntryMetadata {
    EntryMetadata {
        kind: classify(metadata),
        len: metadata.len(),
        identity: None,
        timestamps: FileTimestamps {
            modified: metadata.modified().ok(),
        },
    }
}

#[cfg(unix)]
pub(crate) fn entry_nlink(metadata: &Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;

    Some(metadata.nlink())
}

#[cfg(not(unix))]
pub(crate) fn entry_nlink(_metadata: &Metadata) -> Option<u64> {
    None
}

/// Error returned when opening a regular file without following a terminal
/// symbolic link on platforms that support `O_NOFOLLOW`.
pub(crate) enum OpenNoFollowError {
    RejectedLink,
    Io(io::Error),
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
const VERIFY_O_NOFOLLOW: i32 = 0o400_000;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
    )
))]
const VERIFY_O_NOFOLLOW: i32 = 0o100_000;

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
pub(crate) fn open_file_no_follow(path: &Path) -> Result<File, OpenNoFollowError> {
    use std::os::unix::fs::OpenOptionsExt;

    const O_NONBLOCK: i32 = 0o4_000;
    const O_CLOEXEC: i32 = 0o2_000_000;
    const ELOOP_ERRNO: i32 = 40;

    fs::OpenOptions::new()
        .read(true)
        .custom_flags(VERIFY_O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        .open(path)
        .map_err(|error| {
            if error.raw_os_error() == Some(ELOOP_ERRNO) {
                OpenNoFollowError::RejectedLink
            } else {
                OpenNoFollowError::Io(error)
            }
        })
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
pub(crate) fn open_file_no_follow(path: &Path) -> Result<File, OpenNoFollowError> {
    File::open(path).map_err(OpenNoFollowError::Io)
}

impl FileSystem for StdFileSystem {
    fn symlink_metadata(&self, path: &Path) -> io::Result<EntryMetadata> {
        fs::symlink_metadata(path).map(|metadata| entry_metadata(&metadata))
    }

    fn read_directory(&self, path: &Path, max_entries: usize) -> io::Result<DirectoryListing> {
        let mut entries = Vec::new();
        let mut over_limit = false;
        let mut terminal_error = None;

        for item in fs::read_dir(path)? {
            match item {
                Ok(entry) => {
                    if entries.len() < max_entries {
                        entries.push(DirectoryEntry {
                            name: entry.file_name(),
                            path: entry.path(),
                        });
                    } else {
                        // One non-retained lookahead probe establishes that the
                        // directory has more entries than the caller's allowance.
                        over_limit = true;
                        break;
                    }
                }
                Err(error) => {
                    // Keep entries already read so the caller can charge them
                    // against the global budget before discarding this
                    // incomplete listing.
                    terminal_error = Some(error.kind());
                    break;
                }
            }
        }

        entries.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(DirectoryListing {
            entries,
            over_limit,
            terminal_error,
        })
    }

    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        fs::canonicalize(path)
    }

    fn open_file(&self, path: &Path) -> io::Result<Box<dyn OpenedFile>> {
        File::open(path).map(|file| Box::new(StdOpenedFile(file)) as Box<dyn OpenedFile>)
    }
}

/// Classifies a path by matching ASCII portions of its native filename.
///
/// Native encoded bytes preserve non-Unicode filename portions, so an unrelated
/// surrogate or invalid byte cannot hide a supported extension. Dotenv names
/// take priority over extensions such as `.env.json`.
pub(crate) fn file_format(path: &Path) -> Option<DocumentFormat> {
    let name = path.file_name()?.as_encoded_bytes();
    if name.eq_ignore_ascii_case(b".env")
        || (name.len() > 5 && name[..4].eq_ignore_ascii_case(b".env") && name[4] == b'.')
    {
        return Some(DocumentFormat::Dotenv);
    }

    let extension = path.extension()?.as_encoded_bytes();
    if extension.eq_ignore_ascii_case(b"env") {
        Some(DocumentFormat::Dotenv)
    } else if extension.eq_ignore_ascii_case(b"csv") {
        Some(DocumentFormat::Csv)
    } else if extension.eq_ignore_ascii_case(b"json") {
        Some(DocumentFormat::Json)
    } else if extension.eq_ignore_ascii_case(b"txt") {
        Some(DocumentFormat::Text)
    } else if extension.eq_ignore_ascii_case(b"md") {
        Some(DocumentFormat::Markdown)
    } else {
        None
    }
}

/// Classifies whether one path uses a supported whole-file UTF-8 format.
///
/// Plain text (`.txt`) and whole-file Markdown (`.md`) share the same bounded
/// UTF-8 read path and preserve original bytes and byte offsets. Structured
/// formats retain their original source and a valid bounded prefix on overflow.
pub(crate) fn has_supported_extension(path: &Path) -> bool {
    file_format(path).is_some()
}

pub(crate) fn structured_format(path: &Path) -> Option<StructuredFormat> {
    file_format(path).and_then(DocumentFormat::structured_format)
}

/// Reads one supported local UTF-8 file and returns a self-wiping outcome.
///
/// The final meaningful root component is checked with `symlink_metadata`
/// without trailing redundant separators or `.` components that could make the
/// OS dereference a terminal link, then the supplied path is evaluated with its
/// original spelling so a static symlink, junction or other reparse point at the
/// root is rejected without following it and file-versus-directory path errors
/// are preserved. A concurrent replacement after these checks remains a
/// documented residual risk under the crate's `forbid(unsafe_code)` policy.
pub fn extract_file(path: &Path, config: ExtractionConfig) -> ExtractionOutcome {
    extract_file_with_fs(&StdFileSystem, path, config)
}

/// Reads one supported local file with bounded original-byte evidence.
///
/// # Stable-root assumption and detection limits
///
/// Operators must supply a stable source file and parent directory not modified
/// by untrusted concurrent actors for the duration of the read. Each supported
/// regular file is opened at most once: path and opened-handle metadata and
/// reliable platform file identity are checked before reading, at most
/// `config.max_file_bytes() + 1` bytes are read through that same handle, and
/// handle and path metadata/identity plus the read byte count are rechecked
/// afterwards. The file is never reopened to compute a digest, and partial,
/// truncated, failed, inconsistent or platform-identity-unavailable reads never
/// emit a SHA-256 digest.
///
/// These checks detect only some concurrent changes. In-place modifications
/// with restored metadata, coarse timestamp resolution, unverified network or
/// overlay filesystem behavior, path swaps outside checked windows or writes
/// after checking can remain undetected. No race-proof guarantee is claimed.
pub fn extract_file_with_evidence(path: &Path, config: ExtractionConfig) -> DocumentEvidence {
    extract_file_with_evidence_and_fs(&StdFileSystem, path, config)
}

pub(crate) fn extract_file_with_fs<F: FileSystem>(
    fs: &F,
    path: &Path,
    config: ExtractionConfig,
) -> ExtractionOutcome {
    match root_metadata(fs, path) {
        Err(error) => ExtractionOutcome::Unreadable(UnreadableReason::Io(error.kind())),
        Ok(metadata) => match metadata.kind {
            EntryKind::LinkOrReparse => {
                ExtractionOutcome::Unreadable(UnreadableReason::RejectedLink)
            }
            EntryKind::File => extract_regular_file(fs, path, config),
            EntryKind::Directory | EntryKind::Special => {
                ExtractionOutcome::Unreadable(UnreadableReason::NonRegular)
            }
        },
    }
}

pub(crate) fn extract_file_with_evidence_and_fs<F: FileSystem>(
    fs: &F,
    path: &Path,
    config: ExtractionConfig,
) -> DocumentEvidence {
    match root_metadata(fs, path) {
        Err(error) => {
            let kind = error.kind();
            DocumentEvidence::new(
                None,
                ExtractionOutcome::Unreadable(UnreadableReason::Io(kind)),
                0,
                ReadConsistency::IoError(kind),
                None,
            )
        }
        Ok(metadata) => match metadata.kind {
            EntryKind::LinkOrReparse => DocumentEvidence::new(
                None,
                ExtractionOutcome::Unreadable(UnreadableReason::RejectedLink),
                0,
                ReadConsistency::NotRead,
                None,
            ),
            EntryKind::File => extract_regular_file_with_evidence(fs, path, metadata, true, config),
            EntryKind::Directory | EntryKind::Special => DocumentEvidence::new(
                None,
                ExtractionOutcome::Unreadable(UnreadableReason::NonRegular),
                0,
                ReadConsistency::NotRead,
                None,
            ),
        },
    }
}

/// Finds the byte or UTF-16 prefix ending at the final meaningful component.
///
/// Only trailing redundant separators and trailing `.` components are removed;
/// preceding components, native spelling, non-Unicode names, relative
/// prefixes, drive/UNC roots and `..` components are left untouched.
#[cfg(any(unix, windows))]
fn root_probe_trim_len<T: Copy + Eq>(
    units: &[T],
    is_separator: impl Fn(T) -> bool,
    dot: T,
    has_meaningful_component: impl Fn(&[T]) -> bool,
) -> usize {
    let mut end = units.len();
    loop {
        if end == 0 {
            break;
        }
        let mut without_separators = end;
        while without_separators > 0 && is_separator(units[without_separators - 1]) {
            without_separators -= 1;
        }
        if without_separators != end {
            if has_meaningful_component(&units[..without_separators]) {
                end = without_separators;
                continue;
            }
            break;
        }
        if end > 1 && units[end - 1] == dot && is_separator(units[end - 2]) {
            end -= 1;
            continue;
        }
        break;
    }
    end
}

#[cfg(unix)]
fn root_probe_path(path: &Path) -> Option<PathBuf> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::path::Component;

    let bytes = path.as_os_str().as_bytes();
    let end = root_probe_trim_len(
        bytes,
        |unit| unit == b'/',
        b'.',
        |candidate| {
            Path::new(OsStr::from_bytes(candidate))
                .components()
                .any(|component| !matches!(component, Component::RootDir))
        },
    );
    if end == bytes.len() {
        None
    } else {
        Some(PathBuf::from(OsString::from_vec(bytes[..end].to_vec())))
    }
}

#[cfg(windows)]
fn root_probe_path(path: &Path) -> Option<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::Component;

    let units: Vec<u16> = path.as_os_str().encode_wide().collect();
    let end = root_probe_trim_len(
        &units,
        |unit| unit == u16::from(b'\\') || unit == u16::from(b'/'),
        u16::from(b'.'),
        |candidate| {
            PathBuf::from(OsString::from_wide(candidate))
                .components()
                .any(|component| !matches!(component, Component::Prefix(_) | Component::RootDir))
        },
    );
    if end == units.len() {
        None
    } else {
        Some(PathBuf::from(OsString::from_wide(&units[..end])))
    }
}

#[cfg(not(any(unix, windows)))]
fn root_probe_path(_path: &Path) -> Option<PathBuf> {
    None
}

/// Classifies a supplied root path while rejecting a static link or reparse
/// point at its final meaningful component. Trailing separators and `.`
/// components can make the OS metadata lookup follow a terminal link, so that
/// component is probed first; every other result still evaluates the original
/// spelling so file-versus-directory path errors and counters are unchanged.
pub(crate) fn root_metadata<F: FileSystem>(fs: &F, path: &Path) -> io::Result<EntryMetadata> {
    if let Some(probe) = root_probe_path(path)
        && let Ok(metadata) = fs.symlink_metadata(&probe)
        && metadata.kind == EntryKind::LinkOrReparse
    {
        return Ok(metadata);
    }
    fs.symlink_metadata(path)
}

pub(crate) fn extract_regular_file<F: FileSystem>(
    fs: &F,
    path: &Path,
    config: ExtractionConfig,
) -> ExtractionOutcome {
    if !has_supported_extension(path) {
        return ExtractionOutcome::Unsupported;
    }
    let format = structured_format(path);
    match fs.open_file(path) {
        Ok(mut file) => match format {
            Some(format) => extract_structured_reader(&mut *file, config, format),
            None => extract_reader(&mut *file, config),
        },
        Err(error) => ExtractionOutcome::Unreadable(UnreadableReason::Io(error.kind())),
    }
}

fn check_snapshot_pair(
    before: &EntryMetadata,
    after: &EntryMetadata,
) -> Result<bool, InconsistencyReason> {
    if before.kind != EntryKind::File || after.kind != EntryKind::File {
        return Err(InconsistencyReason::NonRegular);
    }
    let identity_available = match (before.identity, after.identity) {
        (Some(left), Some(right)) => {
            if left != right {
                return Err(InconsistencyReason::IdentityChanged);
            }
            true
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(InconsistencyReason::IdentityChanged);
        }
        (None, None) => false,
    };
    if before.len != after.len || before.timestamps != after.timestamps {
        return Err(InconsistencyReason::MetadataChanged);
    }
    Ok(identity_available)
}

fn inconsistent_outcome(kind: EntryKind, reason: InconsistencyReason) -> ExtractionOutcome {
    match reason {
        InconsistencyReason::NonRegular => match kind {
            EntryKind::LinkOrReparse => {
                ExtractionOutcome::Unreadable(UnreadableReason::RejectedLink)
            }
            _ => ExtractionOutcome::Unreadable(UnreadableReason::NonRegular),
        },
        InconsistencyReason::VerificationIo(io_kind) => {
            ExtractionOutcome::Unreadable(UnreadableReason::Io(io_kind))
        }
        InconsistencyReason::IdentityChanged
        | InconsistencyReason::MetadataChanged
        | InconsistencyReason::LengthMismatch => {
            ExtractionOutcome::Unreadable(UnreadableReason::Io(ErrorKind::InvalidData))
        }
    }
}

#[derive(Clone, Copy)]
enum BoundedReadState {
    Complete,
    Truncated,
    IoError(ErrorKind),
}

pub(crate) fn partial_read_length_mismatch(bytes_read: usize, expected_len: u64) -> bool {
    match u64::try_from(bytes_read) {
        Ok(read) => read > expected_len,
        Err(_) => true,
    }
}

pub(crate) fn extract_regular_file_with_evidence<F: FileSystem>(
    fs: &F,
    path: &Path,
    pre_path: EntryMetadata,
    is_root: bool,
    config: ExtractionConfig,
) -> DocumentEvidence {
    let Some(format) = file_format(path) else {
        return DocumentEvidence::new(
            None,
            ExtractionOutcome::Unsupported,
            0,
            ReadConsistency::NotRead,
            None,
        );
    };

    let mut file = match fs.open_file(path) {
        Ok(file) => file,
        Err(error) => {
            let kind = error.kind();
            return DocumentEvidence::new(
                Some(format),
                ExtractionOutcome::Unreadable(UnreadableReason::Io(kind)),
                0,
                ReadConsistency::IoError(kind),
                None,
            );
        }
    };

    let pre_handle = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => {
            let kind = error.kind();
            return DocumentEvidence::new(
                Some(format),
                ExtractionOutcome::Unreadable(UnreadableReason::Io(kind)),
                0,
                ReadConsistency::Inconsistent(InconsistencyReason::VerificationIo(kind)),
                None,
            );
        }
    };

    let pre_identity_available = match check_snapshot_pair(&pre_path, &pre_handle) {
        Ok(available) => available,
        Err(reason) => {
            return DocumentEvidence::new(
                Some(format),
                inconsistent_outcome(pre_handle.kind, reason),
                0,
                ReadConsistency::Inconsistent(reason),
                None,
            );
        }
    };

    let (outcome, bytes_read, sha256, read_state) =
        match extract_bounded_with_digest(&mut *file, config, format.structured_format()) {
            BoundedReadResult::IoError { kind, bytes_read } => (
                ExtractionOutcome::Unreadable(UnreadableReason::Io(kind)),
                bytes_read,
                None,
                BoundedReadState::IoError(kind),
            ),
            BoundedReadResult::Truncated {
                outcome,
                bytes_read,
            } => (outcome, bytes_read, None, BoundedReadState::Truncated),
            BoundedReadResult::Complete {
                outcome,
                bytes_read,
                sha256,
            } => (outcome, bytes_read, sha256, BoundedReadState::Complete),
        };

    let post_handle = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => {
            drop(outcome);
            let kind = error.kind();
            return DocumentEvidence::new(
                Some(format),
                ExtractionOutcome::Unreadable(UnreadableReason::Io(kind)),
                bytes_read,
                ReadConsistency::Inconsistent(InconsistencyReason::VerificationIo(kind)),
                None,
            );
        }
    };

    let handle_identity_available = match check_snapshot_pair(&pre_handle, &post_handle) {
        Ok(available) => available,
        Err(reason) => {
            drop(outcome);
            return DocumentEvidence::new(
                Some(format),
                inconsistent_outcome(post_handle.kind, reason),
                bytes_read,
                ReadConsistency::Inconsistent(reason),
                None,
            );
        }
    };

    let post_path = if is_root {
        root_metadata(fs, path)
    } else {
        fs.symlink_metadata(path)
    };
    let post_path = match post_path {
        Ok(metadata) => metadata,
        Err(error) => {
            drop(outcome);
            let kind = error.kind();
            return DocumentEvidence::new(
                Some(format),
                ExtractionOutcome::Unreadable(UnreadableReason::Io(kind)),
                bytes_read,
                ReadConsistency::Inconsistent(InconsistencyReason::VerificationIo(kind)),
                None,
            );
        }
    };

    let post_identity_available = match check_snapshot_pair(&post_handle, &post_path) {
        Ok(available) => available,
        Err(reason) => {
            drop(outcome);
            return DocumentEvidence::new(
                Some(format),
                inconsistent_outcome(post_path.kind, reason),
                bytes_read,
                ReadConsistency::Inconsistent(reason),
                None,
            );
        }
    };

    match read_state {
        BoundedReadState::Complete => {
            if u64::try_from(bytes_read).ok() != Some(pre_handle.len) {
                drop(outcome);
                return DocumentEvidence::new(
                    Some(format),
                    ExtractionOutcome::Unreadable(UnreadableReason::Io(ErrorKind::InvalidData)),
                    bytes_read,
                    ReadConsistency::Inconsistent(InconsistencyReason::LengthMismatch),
                    None,
                );
            }

            if !(pre_identity_available && handle_identity_available && post_identity_available) {
                return DocumentEvidence::new(
                    Some(format),
                    outcome,
                    bytes_read,
                    ReadConsistency::PlatformIdentityUnavailable,
                    None,
                );
            }

            DocumentEvidence::new(
                Some(format),
                outcome,
                bytes_read,
                ReadConsistency::Consistent,
                sha256,
            )
        }
        BoundedReadState::Truncated => {
            if partial_read_length_mismatch(bytes_read, pre_handle.len) {
                drop(outcome);
                return DocumentEvidence::new(
                    Some(format),
                    ExtractionOutcome::Unreadable(UnreadableReason::Io(ErrorKind::InvalidData)),
                    bytes_read,
                    ReadConsistency::Inconsistent(InconsistencyReason::LengthMismatch),
                    None,
                );
            }
            DocumentEvidence::new(
                Some(format),
                outcome,
                bytes_read,
                ReadConsistency::Truncated,
                None,
            )
        }
        BoundedReadState::IoError(kind) => {
            if partial_read_length_mismatch(bytes_read, pre_handle.len) {
                drop(outcome);
                return DocumentEvidence::new(
                    Some(format),
                    ExtractionOutcome::Unreadable(UnreadableReason::Io(ErrorKind::InvalidData)),
                    bytes_read,
                    ReadConsistency::Inconsistent(InconsistencyReason::LengthMismatch),
                    None,
                );
            }
            DocumentEvidence::new(
                Some(format),
                outcome,
                bytes_read,
                ReadConsistency::IoError(kind),
                None,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(any(unix, windows))]
    use std::cell::RefCell;
    #[cfg(any(unix, windows))]
    use std::collections::BTreeMap;
    #[cfg(any(unix, windows))]
    use std::ffi::{OsStr, OsString};
    #[cfg(any(unix, windows))]
    use std::io::{self, ErrorKind};
    use std::path::Path;
    #[cfg(any(unix, windows))]
    use std::path::PathBuf;

    #[cfg(any(unix, windows))]
    use super::{
        DirectoryListing, EntryKind, EntryMetadata, FileSystem, OpenedFile, extract_file_with_fs,
        root_probe_path,
    };
    use super::{has_supported_extension, structured_format};
    use crate::read::StructuredFormat;
    #[cfg(any(unix, windows))]
    use crate::read::{ExtractionConfig, ExtractionOutcome, UnreadableReason};

    #[cfg(windows)]
    fn non_unicode_name(prefix: &str, suffix: &str) -> OsString {
        use std::os::windows::ffi::OsStringExt;

        let wide: Vec<u16> = prefix
            .encode_utf16()
            .chain([0xD800])
            .chain(suffix.encode_utf16())
            .collect();
        OsString::from_wide(&wide)
    }

    #[cfg(unix)]
    fn non_unicode_name(prefix: &str, suffix: &str) -> OsString {
        use std::os::unix::ffi::OsStringExt;

        let mut bytes = prefix.as_bytes().to_vec();
        bytes.push(0xFF);
        bytes.extend_from_slice(suffix.as_bytes());
        OsString::from_vec(bytes)
    }

    #[cfg(any(unix, windows))]
    fn assert_non_unicode_classification(
        case: &str,
        name: &OsStr,
        format: Option<StructuredFormat>,
        supported: bool,
    ) {
        assert!(name.to_str().is_none(), "case={case}");
        let path = Path::new(name);
        assert_eq!(structured_format(path), format, "case={case}");
        assert_eq!(has_supported_extension(path), supported, "case={case}");
    }

    #[test]
    fn t08_routes_structured_names_with_dotenv_priority_and_preserves_txt_markdown() {
        for (name, format) in [
            ("data.csv", StructuredFormat::Csv),
            ("DATA.JSON", StructuredFormat::Json),
            (".env", StructuredFormat::Dotenv),
            ("custom.env", StructuredFormat::Dotenv),
            (".env.local", StructuredFormat::Dotenv),
            (".Env.JSON", StructuredFormat::Dotenv),
        ] {
            let path = Path::new(name);
            assert_eq!(structured_format(path), Some(format), "name={name}");
            assert!(has_supported_extension(path), "name={name}");
        }
        for name in ["plain.txt", "notes.md", "UPPER.MD"] {
            let path = Path::new(name);
            assert_eq!(structured_format(path), None);
            assert!(has_supported_extension(path));
        }
        for name in [".env.", "environment", "data.bin"] {
            assert!(!has_supported_extension(Path::new(name)), "name={name}");
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn issue_12_non_unicode_names_use_native_ascii_format_classification() {
        for (case, name, format, supported) in [
            (
                "json",
                non_unicode_name("doc", ".json"),
                Some(StructuredFormat::Json),
                true,
            ),
            (
                "json-mixed-case",
                non_unicode_name("doc", ".JsOn"),
                Some(StructuredFormat::Json),
                true,
            ),
            (
                "csv-mixed-case",
                non_unicode_name("doc", ".CsV"),
                Some(StructuredFormat::Csv),
                true,
            ),
            (
                "env-mixed-case",
                non_unicode_name("doc", ".EnV"),
                Some(StructuredFormat::Dotenv),
                true,
            ),
            (
                "dotenv-suffix-json",
                non_unicode_name(".env.", ".json"),
                Some(StructuredFormat::Dotenv),
                true,
            ),
            (
                "dotenv-suffix-text",
                non_unicode_name(".env.", ".txt"),
                Some(StructuredFormat::Dotenv),
                true,
            ),
            (
                "dotenv-suffix-mixed-case",
                non_unicode_name(".EnV.", ".md"),
                Some(StructuredFormat::Dotenv),
                true,
            ),
            (
                "dotenv-suffix-without-extension",
                non_unicode_name(".env.", ""),
                Some(StructuredFormat::Dotenv),
                true,
            ),
            (
                "dotenv-near-miss-json",
                non_unicode_name(".env", ".json"),
                Some(StructuredFormat::Json),
                true,
            ),
            (
                "dotenv-near-miss-text",
                non_unicode_name(".env", ".txt"),
                None,
                true,
            ),
            (
                "text-mixed-case",
                non_unicode_name("doc", ".TxT"),
                None,
                true,
            ),
            (
                "markdown-mixed-case",
                non_unicode_name("doc", ".Md"),
                None,
                true,
            ),
            (
                "unsupported-extension",
                non_unicode_name("doc", ".bin"),
                None,
                false,
            ),
            (
                "missing-extension",
                non_unicode_name("doc", ""),
                None,
                false,
            ),
            (
                "empty-extension-after-env",
                non_unicode_name("doc", ".env."),
                None,
                false,
            ),
        ] {
            assert_non_unicode_classification(case, &name, format, supported);
        }
    }

    #[cfg(any(unix, windows))]
    fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
        let mut spelled = path.as_os_str().to_os_string();
        spelled.push(suffix);
        PathBuf::from(spelled)
    }

    #[cfg(any(unix, windows))]
    fn assert_root_probe(path: &Path, expected: Option<&OsStr>) {
        assert_eq!(
            root_probe_path(path).as_deref().map(Path::as_os_str),
            expected,
            "unexpected root probe for {path:?}"
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn t05_6_root_probe_lexical_policy_preserves_component_semantics() {
        let separator = std::path::MAIN_SEPARATOR;
        let root = Path::new("root");
        assert_root_probe(root, None);
        assert_root_probe(
            &with_suffix(root, &separator.to_string()),
            Some(OsStr::new("root")),
        );
        assert_root_probe(
            &with_suffix(root, &format!("{separator}{separator}")),
            Some(OsStr::new("root")),
        );
        assert_root_probe(
            &with_suffix(root, &format!("{separator}.")),
            Some(OsStr::new("root")),
        );
        assert_root_probe(
            &with_suffix(root, &format!("{separator}.{separator}")),
            Some(OsStr::new("root")),
        );
        assert_root_probe(
            &with_suffix(root, &format!("{separator}.{separator}.{separator}")),
            Some(OsStr::new("root")),
        );
        assert_root_probe(&with_suffix(root, &format!("{separator}..")), None);
        let parent = with_suffix(root, &format!("{separator}.."));
        let parent_trailing = with_suffix(&parent, &separator.to_string());
        assert_root_probe(&parent_trailing, Some(parent.as_os_str()));
        let parent_dot = with_suffix(&parent, &format!("{separator}."));
        assert_root_probe(&parent_dot, Some(parent.as_os_str()));
        let internal_parent = with_suffix(
            &with_suffix(root, &format!("{separator}.")),
            &format!("{separator}.."),
        );
        assert_root_probe(&internal_parent, None);
        let lexical = root.join("missing").join("..").join("link");
        let lexical_variant = with_suffix(&lexical, &format!("{separator}.{separator}"));
        assert_root_probe(&lexical_variant, Some(lexical.as_os_str()));
        assert_root_probe(Path::new("."), None);
        assert_root_probe(
            &with_suffix(Path::new("."), &separator.to_string()),
            Some(OsStr::new(".")),
        );
        assert_root_probe(
            &with_suffix(Path::new("."), &format!("{separator}.")),
            Some(OsStr::new(".")),
        );
        assert_root_probe(Path::new(".."), None);
        assert_root_probe(
            &with_suffix(Path::new(".."), &format!("{separator}.")),
            Some(OsStr::new("..")),
        );
        assert_root_probe(
            &with_suffix(Path::new("..."), &format!("{separator}.")),
            Some(OsStr::new("...")),
        );
        let relative = Path::new(".").join("root");
        let relative_dot = with_suffix(&relative, &format!("{separator}."));
        assert_root_probe(&relative_dot, Some(relative.as_os_str()));
    }

    #[cfg(unix)]
    #[test]
    fn t05_6_root_probe_preserves_unix_roots_double_slash_and_non_unicode() {
        use std::os::unix::ffi::OsStringExt;

        assert_root_probe(Path::new("/"), None);
        assert_root_probe(Path::new("//"), None);
        assert_root_probe(Path::new("///"), None);
        let absolute = Path::new("/root/link");
        assert_root_probe(&with_suffix(absolute, "/./"), Some(absolute.as_os_str()));
        let double_slash = Path::new("//server/share/link");
        assert_root_probe(
            &with_suffix(double_slash, "/./"),
            Some(double_slash.as_os_str()),
        );
        let name = OsString::from_vec(b"root_\xFF/missing/../link_\xFE".to_vec());
        let non_unicode = PathBuf::from(&name);
        assert_root_probe(
            &with_suffix(&non_unicode, "/./"),
            Some(non_unicode.as_os_str()),
        );
    }

    #[cfg(windows)]
    #[test]
    fn t05_6_root_probe_preserves_windows_drive_unc_and_non_unicode() {
        use std::os::windows::ffi::OsStringExt;

        assert_root_probe(Path::new(r"C:\"), None);
        assert_root_probe(Path::new(r"C:\root"), None);
        let drive = Path::new(r"C:\root\missing\..\link");
        assert_root_probe(&with_suffix(drive, r"\.\"), Some(drive.as_os_str()));
        let forward = Path::new(r"C:/root/link");
        assert_root_probe(&with_suffix(forward, "/./"), Some(forward.as_os_str()));
        let unc = Path::new(r"\\server\share\root\link");
        assert_root_probe(&with_suffix(unc, r"\.\"), Some(unc.as_os_str()));
        assert_root_probe(Path::new(r"\\server\share\"), None);
        assert_root_probe(Path::new(r"\\?\C:\"), None);
        let name = OsString::from_wide(&[0x72, 0x6F, 0x6F, 0x74, 0xD800]);
        let non_unicode = PathBuf::from(&name);
        assert_root_probe(&with_suffix(&non_unicode, r"\.\"), Some(name.as_os_str()));
    }

    #[cfg(any(unix, windows))]
    struct RootClassificationFs {
        metadata: BTreeMap<OsString, Result<EntryKind, ErrorKind>>,
        opened: RefCell<Vec<PathBuf>>,
    }

    #[cfg(any(unix, windows))]
    impl RootClassificationFs {
        fn new() -> Self {
            Self {
                metadata: BTreeMap::new(),
                opened: RefCell::new(Vec::new()),
            }
        }

        fn set(&mut self, path: &Path, result: Result<EntryKind, ErrorKind>) {
            self.metadata
                .insert(path.as_os_str().to_os_string(), result);
        }

        fn opened(&self) -> Vec<PathBuf> {
            self.opened.borrow().clone()
        }
    }

    #[cfg(any(unix, windows))]
    impl FileSystem for RootClassificationFs {
        fn symlink_metadata(&self, path: &Path) -> io::Result<EntryMetadata> {
            match self.metadata.get(path.as_os_str()) {
                Some(Ok(kind)) => Ok(EntryMetadata::simple(*kind)),
                Some(Err(kind)) => Err((*kind).into()),
                None => Err(ErrorKind::NotFound.into()),
            }
        }

        fn read_directory(
            &self,
            _path: &Path,
            _max_entries: usize,
        ) -> io::Result<DirectoryListing> {
            Err(ErrorKind::Unsupported.into())
        }

        fn canonicalize(&self, _path: &Path) -> io::Result<PathBuf> {
            Err(ErrorKind::Unsupported.into())
        }

        fn open_file(&self, path: &Path) -> io::Result<Box<dyn OpenedFile>> {
            self.opened.borrow_mut().push(path.to_path_buf());
            Err(ErrorKind::PermissionDenied.into())
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn t05_6_direct_extraction_rejects_link_probe_for_trailing_root_suffixes() {
        let separator = std::path::MAIN_SEPARATOR;
        let link = Path::new("link");
        let variants = [
            PathBuf::from(link),
            with_suffix(link, &separator.to_string()),
            with_suffix(link, &format!("{separator}.")),
            with_suffix(link, &format!("{separator}.{separator}")),
            with_suffix(link, &format!("{separator}{separator}")),
        ];
        for variant in variants {
            let mut fs = RootClassificationFs::new();
            // Simulate the OS reporting a directory for a link when the
            // supplied root spelling ends in separators or a `.` component.
            fs.set(&variant, Ok(EntryKind::Directory));
            fs.set(link, Ok(EntryKind::LinkOrReparse));
            assert_eq!(
                extract_file_with_fs(&fs, &variant, ExtractionConfig::default()),
                ExtractionOutcome::Unreadable(UnreadableReason::RejectedLink),
                "variant={variant:?}"
            );
            assert!(fs.opened().is_empty(), "variant={variant:?}");
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn t05_6_direct_extraction_keeps_original_file_semantics_for_directory_spelling() {
        let separator = std::path::MAIN_SEPARATOR;
        let file = Path::new("SYNTH_FILE_ROOT.txt");
        let variants = [
            with_suffix(file, &separator.to_string()),
            with_suffix(file, &format!("{separator}.")),
        ];
        for variant in variants {
            let mut fs = RootClassificationFs::new();
            fs.set(file, Ok(EntryKind::File));
            fs.set(&variant, Err(ErrorKind::NotADirectory));
            assert_eq!(
                extract_file_with_fs(&fs, &variant, ExtractionConfig::default()),
                ExtractionOutcome::Unreadable(UnreadableReason::Io(ErrorKind::NotADirectory)),
                "variant={variant:?}"
            );
            assert!(fs.opened().is_empty(), "variant={variant:?}");
        }
    }

    mod evidence_tests {
        use std::cell::RefCell;
        use std::collections::VecDeque;
        use std::error::Error;
        use std::io::{self, ErrorKind, Read};
        use std::path::{Path, PathBuf};
        use std::rc::Rc;

        use super::super::{
            DirectoryListing, EntryKind, EntryMetadata, FileSystem, FileTimestamps, OpenedFile,
            PlatformFileIdentity, extract_file_with_evidence_and_fs, extract_file_with_fs,
            file_format,
        };
        use crate::read::{
            DocumentFormat, ExtractionConfig, ExtractionOutcome, InconsistencyReason,
            ReadConsistency, UnreadableReason,
        };

        #[derive(Clone)]
        enum ChunkStep {
            Data(Vec<u8>),
            Interrupted,
            Error(ErrorKind),
            Eof,
        }

        struct ScriptedHandleState {
            steps: VecDeque<ChunkStep>,
            pending: Vec<u8>,
            handle_metadata: VecDeque<Result<EntryMetadata, ErrorKind>>,
            read_calls: usize,
            delivered_bytes: usize,
        }

        struct ScriptedHandle {
            state: Rc<RefCell<ScriptedHandleState>>,
        }

        impl Read for ScriptedHandle {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let mut state = self.state.borrow_mut();
                state.read_calls += 1;
                if state.pending.is_empty() {
                    let Some(step) = state.steps.pop_front() else {
                        return Ok(0);
                    };
                    match step {
                        ChunkStep::Data(bytes) => state.pending = bytes,
                        ChunkStep::Interrupted => return Err(ErrorKind::Interrupted.into()),
                        ChunkStep::Error(kind) => return Err(kind.into()),
                        ChunkStep::Eof => return Ok(0),
                    }
                }
                let take = state.pending.len().min(buf.len());
                buf[..take].copy_from_slice(&state.pending[..take]);
                state.pending.drain(..take);
                state.delivered_bytes += take;
                Ok(take)
            }
        }

        impl OpenedFile for ScriptedHandle {
            fn metadata(&self) -> io::Result<EntryMetadata> {
                match self.state.borrow_mut().handle_metadata.pop_front() {
                    Some(Ok(metadata)) => Ok(metadata),
                    Some(Err(kind)) => Err(kind.into()),
                    None => Err(ErrorKind::Other.into()),
                }
            }
        }

        struct ScriptedEvidenceFs {
            path_metadata: RefCell<VecDeque<Result<EntryMetadata, ErrorKind>>>,
            open_error: Option<ErrorKind>,
            handle_state: Rc<RefCell<ScriptedHandleState>>,
            open_calls: RefCell<usize>,
        }

        impl ScriptedEvidenceFs {
            fn new(
                path_metadata: Vec<Result<EntryMetadata, ErrorKind>>,
                handle_metadata: Vec<Result<EntryMetadata, ErrorKind>>,
                steps: Vec<ChunkStep>,
            ) -> Self {
                Self {
                    path_metadata: RefCell::new(path_metadata.into()),
                    open_error: None,
                    handle_state: Rc::new(RefCell::new(ScriptedHandleState {
                        steps: steps.into(),
                        pending: Vec::new(),
                        handle_metadata: handle_metadata.into(),
                        read_calls: 0,
                        delivered_bytes: 0,
                    })),
                    open_calls: RefCell::new(0),
                }
            }

            fn with_open_error(
                path_metadata: Vec<Result<EntryMetadata, ErrorKind>>,
                error: ErrorKind,
            ) -> Self {
                let mut fs = Self::new(path_metadata, Vec::new(), Vec::new());
                fs.open_error = Some(error);
                fs
            }

            fn open_calls(&self) -> usize {
                *self.open_calls.borrow()
            }

            fn read_calls(&self) -> usize {
                self.handle_state.borrow().read_calls
            }

            fn delivered_bytes(&self) -> usize {
                self.handle_state.borrow().delivered_bytes
            }
        }

        impl FileSystem for ScriptedEvidenceFs {
            fn symlink_metadata(&self, _path: &Path) -> io::Result<EntryMetadata> {
                match self.path_metadata.borrow_mut().pop_front() {
                    Some(Ok(metadata)) => Ok(metadata),
                    Some(Err(kind)) => Err(kind.into()),
                    None => Err(ErrorKind::NotFound.into()),
                }
            }

            fn read_directory(
                &self,
                _path: &Path,
                _max_entries: usize,
            ) -> io::Result<DirectoryListing> {
                Err(ErrorKind::Unsupported.into())
            }

            fn canonicalize(&self, _path: &Path) -> io::Result<PathBuf> {
                Err(ErrorKind::Unsupported.into())
            }

            fn open_file(&self, _path: &Path) -> io::Result<Box<dyn OpenedFile>> {
                *self.open_calls.borrow_mut() += 1;
                if let Some(kind) = self.open_error {
                    return Err(kind.into());
                }
                Ok(Box::new(ScriptedHandle {
                    state: Rc::clone(&self.handle_state),
                }))
            }
        }

        fn meta(
            kind: EntryKind,
            len: u64,
            inode: Option<u64>,
            secs: i64,
            nanos: i64,
        ) -> EntryMetadata {
            EntryMetadata {
                kind,
                len,
                identity: inode.map(|inode| PlatformFileIdentity { device: 7, inode }),
                timestamps: FileTimestamps::synthetic(secs, nanos),
            }
        }

        fn hex_to_digest(hex: &str) -> Result<[u8; 32], Box<dyn Error>> {
            let mut out = [0u8; 32];
            for (index, slot) in out.iter_mut().enumerate() {
                *slot = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)?;
            }
            Ok(out)
        }

        #[test]
        fn t12_1_file_format_distinguishes_all_five_formats() {
            assert_eq!(file_format(Path::new("a.txt")), Some(DocumentFormat::Text));
            assert_eq!(
                file_format(Path::new("a.MD")),
                Some(DocumentFormat::Markdown)
            );
            assert_eq!(file_format(Path::new("a.csv")), Some(DocumentFormat::Csv));
            assert_eq!(file_format(Path::new("a.json")), Some(DocumentFormat::Json));
            assert_eq!(
                file_format(Path::new(".env.json")),
                Some(DocumentFormat::Dotenv)
            );
            assert_eq!(file_format(Path::new("a.bin")), None);
        }

        #[test]
        fn t12_1_file_evidence_verifies_single_open_short_chunks_and_policy_non_opens()
        -> Result<(), Box<dyn Error>> {
            let stable = meta(EntryKind::File, 6, Some(42), 100, 5);
            let fs = ScriptedEvidenceFs::new(
                vec![Ok(stable), Ok(stable)],
                vec![Ok(stable), Ok(stable)],
                vec![
                    ChunkStep::Interrupted,
                    ChunkStep::Data(b"a\r".to_vec()),
                    ChunkStep::Data(b"\nb".to_vec()),
                    ChunkStep::Interrupted,
                    ChunkStep::Data(b"\r\n".to_vec()),
                    ChunkStep::Eof,
                ],
            );
            let evidence = extract_file_with_evidence_and_fs(
                &fs,
                Path::new("doc.txt"),
                ExtractionConfig::new(16),
            );
            assert_eq!(fs.open_calls(), 1);
            assert_eq!(fs.delivered_bytes(), 6);
            assert_eq!(evidence.format(), Some(DocumentFormat::Text));
            assert_eq!(evidence.bytes_read(), 6);
            assert_eq!(evidence.read_consistency(), ReadConsistency::Consistent);
            assert_eq!(evidence.outcome().text(), Some("a\r\nb\r\n"));
            assert_eq!(
                evidence.sha256(),
                Some(hex_to_digest(
                    "58055bdcc73787eb88c78d36f0b4939e9c5dc1c3ad17e25cc85a6833cf1a0cab"
                )?)
            );

            // Unsupported file is never opened.
            let unsupported_fs = ScriptedEvidenceFs::new(vec![Ok(stable)], vec![], vec![]);
            let unsupported = extract_file_with_evidence_and_fs(
                &unsupported_fs,
                Path::new("blob.bin"),
                ExtractionConfig::default(),
            );
            assert_eq!(unsupported_fs.open_calls(), 0);
            assert_eq!(unsupported.format(), None);
            assert_eq!(unsupported.outcome(), &ExtractionOutcome::Unsupported);
            assert_eq!(unsupported.read_consistency(), ReadConsistency::NotRead);
            assert_eq!(unsupported.sha256(), None);

            // Symlink and special entries are never opened.
            let link_fs = ScriptedEvidenceFs::new(
                vec![Ok(meta(EntryKind::LinkOrReparse, 0, Some(9), 1, 0))],
                vec![],
                vec![],
            );
            let link = extract_file_with_evidence_and_fs(
                &link_fs,
                Path::new("link.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(link_fs.open_calls(), 0);
            assert_eq!(
                link.outcome(),
                &ExtractionOutcome::Unreadable(UnreadableReason::RejectedLink)
            );
            assert_eq!(link.read_consistency(), ReadConsistency::NotRead);
            assert_eq!(link.sha256(), None);

            // Open failure records IoError and no digest.
            let open_fail =
                ScriptedEvidenceFs::with_open_error(vec![Ok(stable)], ErrorKind::PermissionDenied);
            let failed = extract_file_with_evidence_and_fs(
                &open_fail,
                Path::new("denied.md"),
                ExtractionConfig::default(),
            );
            assert_eq!(open_fail.open_calls(), 1);
            assert_eq!(failed.format(), Some(DocumentFormat::Markdown));
            assert_eq!(
                failed.read_consistency(),
                ReadConsistency::IoError(ErrorKind::PermissionDenied)
            );
            assert_eq!(failed.sha256(), None);

            // Truncated read stops at cap + 1 and never emits a digest.
            let over_meta = meta(EntryKind::File, 12, Some(77), 100, 0);
            let over_fs = ScriptedEvidenceFs::new(
                vec![Ok(over_meta), Ok(over_meta)],
                vec![Ok(over_meta), Ok(over_meta)],
                vec![ChunkStep::Data(b"123456789012".to_vec())],
            );
            let over = extract_file_with_evidence_and_fs(
                &over_fs,
                Path::new("over.txt"),
                ExtractionConfig::new(4),
            );
            assert_eq!(over_fs.open_calls(), 1);
            assert_eq!(over_fs.delivered_bytes(), 5);
            assert_eq!(over.bytes_read(), 5);
            assert_eq!(over.read_consistency(), ReadConsistency::Truncated);
            assert_eq!(over.sha256(), None);
            assert_eq!(
                over.outcome(),
                &ExtractionOutcome::Truncated {
                    limit: 4,
                    bytes_read: 5
                }
            );
            Ok(())
        }

        #[test]
        fn t12_1_file_evidence_detects_pre_and_post_read_drift_and_premature_eof() {
            let base = meta(EntryKind::File, 4, Some(10), 100, 0);
            let diff_inode = meta(EntryKind::File, 4, Some(11), 100, 0);
            let diff_mtime = meta(EntryKind::File, 4, Some(10), 101, 0);
            let diff_len = meta(EntryKind::File, 5, Some(10), 100, 0);
            let special = meta(EntryKind::Special, 0, Some(10), 100, 0);
            let link = meta(EntryKind::LinkOrReparse, 4, Some(11), 100, 0);

            // Pre-read identity drift stops before reading any byte.
            let pre_id = ScriptedEvidenceFs::new(
                vec![Ok(base)],
                vec![Ok(diff_inode)],
                vec![ChunkStep::Data(b"abcd".to_vec())],
            );
            let res = extract_file_with_evidence_and_fs(
                &pre_id,
                Path::new("a.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(pre_id.open_calls(), 1);
            assert_eq!(pre_id.read_calls(), 0);
            assert_eq!(res.bytes_read(), 0);
            assert_eq!(res.sha256(), None);
            assert_eq!(
                res.read_consistency(),
                ReadConsistency::Inconsistent(InconsistencyReason::IdentityChanged)
            );
            assert!(res.outcome().is_incomplete());

            // Pre-read non-regular handle stops before reading.
            let pre_special = ScriptedEvidenceFs::new(
                vec![Ok(base)],
                vec![Ok(special)],
                vec![ChunkStep::Data(b"abcd".to_vec())],
            );
            let res = extract_file_with_evidence_and_fs(
                &pre_special,
                Path::new("a.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(pre_special.read_calls(), 0);
            assert_eq!(
                res.read_consistency(),
                ReadConsistency::Inconsistent(InconsistencyReason::NonRegular)
            );
            assert_eq!(
                res.outcome(),
                &ExtractionOutcome::Unreadable(UnreadableReason::NonRegular)
            );
            assert_eq!(res.sha256(), None);

            // Pre-read metadata drift stops before reading.
            let pre_meta = ScriptedEvidenceFs::new(
                vec![Ok(base)],
                vec![Ok(diff_mtime)],
                vec![ChunkStep::Data(b"abcd".to_vec())],
            );
            let res = extract_file_with_evidence_and_fs(
                &pre_meta,
                Path::new("a.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(pre_meta.read_calls(), 0);
            assert_eq!(
                res.read_consistency(),
                ReadConsistency::Inconsistent(InconsistencyReason::MetadataChanged)
            );
            assert_eq!(res.sha256(), None);

            // Post-read handle metadata drift invalidates digest and outcome.
            let post_handle_mtime = ScriptedEvidenceFs::new(
                vec![Ok(base), Ok(base)],
                vec![Ok(base), Ok(diff_mtime)],
                vec![ChunkStep::Data(b"abcd".to_vec()), ChunkStep::Eof],
            );
            let res = extract_file_with_evidence_and_fs(
                &post_handle_mtime,
                Path::new("a.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(post_handle_mtime.open_calls(), 1);
            assert_eq!(res.bytes_read(), 4);
            assert_eq!(res.sha256(), None);
            assert_eq!(
                res.read_consistency(),
                ReadConsistency::Inconsistent(InconsistencyReason::MetadataChanged)
            );
            assert_eq!(res.outcome().text(), None);

            // Post-read handle length drift invalidates digest.
            let post_handle_len = ScriptedEvidenceFs::new(
                vec![Ok(base), Ok(diff_len)],
                vec![Ok(base), Ok(diff_len)],
                vec![ChunkStep::Data(b"abcd".to_vec()), ChunkStep::Eof],
            );
            let res = extract_file_with_evidence_and_fs(
                &post_handle_len,
                Path::new("a.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(
                res.read_consistency(),
                ReadConsistency::Inconsistent(InconsistencyReason::MetadataChanged)
            );
            assert_eq!(res.sha256(), None);

            // Post-read path identity drift (path swapped to another inode).
            let post_path_swap = ScriptedEvidenceFs::new(
                vec![Ok(base), Ok(diff_inode)],
                vec![Ok(base), Ok(base)],
                vec![ChunkStep::Data(b"abcd".to_vec()), ChunkStep::Eof],
            );
            let res = extract_file_with_evidence_and_fs(
                &post_path_swap,
                Path::new("a.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(
                res.read_consistency(),
                ReadConsistency::Inconsistent(InconsistencyReason::IdentityChanged)
            );
            assert_eq!(res.sha256(), None);

            // Post-read path replaced by link yields RejectedLink and no digest.
            let post_path_link = ScriptedEvidenceFs::new(
                vec![Ok(base), Ok(link)],
                vec![Ok(base), Ok(base)],
                vec![ChunkStep::Data(b"abcd".to_vec()), ChunkStep::Eof],
            );
            let res = extract_file_with_evidence_and_fs(
                &post_path_link,
                Path::new("a.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(
                res.read_consistency(),
                ReadConsistency::Inconsistent(InconsistencyReason::NonRegular)
            );
            assert_eq!(
                res.outcome(),
                &ExtractionOutcome::Unreadable(UnreadableReason::RejectedLink)
            );
            assert_eq!(res.sha256(), None);

            // Post-read path deleted (NotFound) yields VerificationIo and no digest.
            let post_path_missing = ScriptedEvidenceFs::new(
                vec![Ok(base), Err(ErrorKind::NotFound)],
                vec![Ok(base), Ok(base)],
                vec![ChunkStep::Data(b"abcd".to_vec()), ChunkStep::Eof],
            );
            let res = extract_file_with_evidence_and_fs(
                &post_path_missing,
                Path::new("a.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(
                res.read_consistency(),
                ReadConsistency::Inconsistent(InconsistencyReason::VerificationIo(
                    ErrorKind::NotFound
                ))
            );
            assert_eq!(res.sha256(), None);

            // Premature EOF: metadata reports 10 bytes, handle returns 4 then EOF.
            let expected10 = meta(EntryKind::File, 10, Some(10), 100, 0);
            let premature = ScriptedEvidenceFs::new(
                vec![Ok(expected10), Ok(expected10)],
                vec![Ok(expected10), Ok(expected10)],
                vec![ChunkStep::Data(b"abcd".to_vec()), ChunkStep::Eof],
            );
            let res = extract_file_with_evidence_and_fs(
                &premature,
                Path::new("a.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(res.bytes_read(), 4);
            assert_eq!(
                res.read_consistency(),
                ReadConsistency::Inconsistent(InconsistencyReason::LengthMismatch)
            );
            assert_eq!(res.sha256(), None);
            assert_eq!(res.outcome().text(), None);

            // Growing read within cap: metadata reports 4 bytes, handle yields 6.
            let growing = ScriptedEvidenceFs::new(
                vec![Ok(base), Ok(base)],
                vec![Ok(base), Ok(base)],
                vec![ChunkStep::Data(b"abcdef".to_vec()), ChunkStep::Eof],
            );
            let res = extract_file_with_evidence_and_fs(
                &growing,
                Path::new("a.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(res.bytes_read(), 6);
            assert_eq!(
                res.read_consistency(),
                ReadConsistency::Inconsistent(InconsistencyReason::LengthMismatch)
            );
            assert_eq!(res.sha256(), None);

            // Mid-read I/O error yields IoError and no digest after post-read checks.
            let io_err = ScriptedEvidenceFs::new(
                vec![Ok(base), Ok(base)],
                vec![Ok(base), Ok(base)],
                vec![
                    ChunkStep::Data(b"ab".to_vec()),
                    ChunkStep::Error(ErrorKind::BrokenPipe),
                ],
            );
            let res = extract_file_with_evidence_and_fs(
                &io_err,
                Path::new("a.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(res.bytes_read(), 2);
            assert_eq!(
                res.read_consistency(),
                ReadConsistency::IoError(ErrorKind::BrokenPipe)
            );
            assert_eq!(res.sha256(), None);
            assert_eq!(
                res.outcome(),
                &ExtractionOutcome::Unreadable(UnreadableReason::Io(ErrorKind::BrokenPipe))
            );
        }

        #[test]
        fn t12_1_truncated_and_io_error_reads_still_verify_post_read_metadata()
        -> Result<(), Box<dyn Error>> {
            let over = meta(EntryKind::File, 12, Some(77), 100, 0);
            let post_handle_drift = meta(EntryKind::File, 12, Some(77), 101, 0);
            let post_path_swap = meta(EntryKind::File, 12, Some(78), 100, 0);

            // Stable structured truncation preserves partial prefix findings while
            // still performing post-read handle and path checks, with no digest.
            let stable_truncation = ScriptedEvidenceFs::new(
                vec![Ok(over), Ok(over)],
                vec![Ok(over), Ok(over)],
                vec![ChunkStep::Data(b"{\"a\":123456789}".to_vec())],
            );
            let evidence = extract_file_with_evidence_and_fs(
                &stable_truncation,
                Path::new("doc.json"),
                ExtractionConfig::new(4),
            );
            assert_eq!(stable_truncation.open_calls(), 1);
            assert_eq!(stable_truncation.read_calls(), 1);
            assert_eq!(stable_truncation.delivered_bytes(), 5);
            assert_eq!(evidence.format(), Some(DocumentFormat::Json));
            assert_eq!(evidence.bytes_read(), 5);
            assert_eq!(evidence.read_consistency(), ReadConsistency::Truncated);
            assert_eq!(evidence.sha256(), None);
            assert!(matches!(
                evidence.outcome(),
                ExtractionOutcome::StructuredPrefix {
                    format: crate::read::StructuredFormat::Json,
                    limit: 4,
                    bytes_read: 5,
                    ..
                }
            ));

            // Truncated read whose handle metadata changes is inconsistent and
            // drops partial text instead of presenting it as a stable truncation.
            let truncated_handle_drift = ScriptedEvidenceFs::new(
                vec![Ok(over), Ok(over)],
                vec![Ok(over), Ok(post_handle_drift)],
                vec![ChunkStep::Data(b"{\"a\":123456789}".to_vec())],
            );
            let evidence = extract_file_with_evidence_and_fs(
                &truncated_handle_drift,
                Path::new("doc.json"),
                ExtractionConfig::new(4),
            );
            assert_eq!(
                evidence.read_consistency(),
                ReadConsistency::Inconsistent(InconsistencyReason::MetadataChanged)
            );
            assert_eq!(evidence.sha256(), None);
            assert!(evidence.outcome().text().is_none());

            // Truncated read whose path is swapped is inconsistent and carries no
            // prefix or digest.
            let truncated_path_swap = ScriptedEvidenceFs::new(
                vec![Ok(over), Ok(post_path_swap)],
                vec![Ok(over), Ok(over)],
                vec![ChunkStep::Data(b"{\"a\":123456789}".to_vec())],
            );
            let evidence = extract_file_with_evidence_and_fs(
                &truncated_path_swap,
                Path::new("doc.json"),
                ExtractionConfig::new(4),
            );
            assert_eq!(
                evidence.read_consistency(),
                ReadConsistency::Inconsistent(InconsistencyReason::IdentityChanged)
            );
            assert_eq!(evidence.sha256(), None);
            assert!(evidence.outcome().text().is_none());

            // Post-read metadata errors on a truncated read report VerificationIo
            // and no digest.
            let truncated_handle_io = ScriptedEvidenceFs::new(
                vec![Ok(over), Ok(over)],
                vec![Ok(over), Err(ErrorKind::PermissionDenied)],
                vec![ChunkStep::Data(b"{\"a\":123456789}".to_vec())],
            );
            let evidence = extract_file_with_evidence_and_fs(
                &truncated_handle_io,
                Path::new("doc.json"),
                ExtractionConfig::new(4),
            );
            assert_eq!(
                evidence.read_consistency(),
                ReadConsistency::Inconsistent(InconsistencyReason::VerificationIo(
                    ErrorKind::PermissionDenied
                ))
            );
            assert_eq!(evidence.sha256(), None);
            assert_eq!(
                evidence.outcome(),
                &ExtractionOutcome::Unreadable(UnreadableReason::Io(ErrorKind::PermissionDenied))
            );

            // Failed read with stable post-read metadata stays an IoError with no
            // digest and no retained partial text.
            let base = meta(EntryKind::File, 4, Some(10), 100, 0);
            let stable_io = ScriptedEvidenceFs::new(
                vec![Ok(base), Ok(base)],
                vec![Ok(base), Ok(base)],
                vec![
                    ChunkStep::Data(b"ab".to_vec()),
                    ChunkStep::Error(ErrorKind::BrokenPipe),
                ],
            );
            let evidence = extract_file_with_evidence_and_fs(
                &stable_io,
                Path::new("failed.json"),
                ExtractionConfig::default(),
            );
            assert_eq!(evidence.bytes_read(), 2);
            assert_eq!(
                evidence.read_consistency(),
                ReadConsistency::IoError(ErrorKind::BrokenPipe)
            );
            assert_eq!(evidence.sha256(), None);
            assert_eq!(
                evidence.outcome(),
                &ExtractionOutcome::Unreadable(UnreadableReason::Io(ErrorKind::BrokenPipe))
            );

            // Failed read whose post-read path metadata changes is inconsistent.
            let post_path_meta_drift = meta(EntryKind::File, 4, Some(10), 101, 0);
            let io_path_drift = ScriptedEvidenceFs::new(
                vec![Ok(base), Ok(post_path_meta_drift)],
                vec![Ok(base), Ok(base)],
                vec![
                    ChunkStep::Data(b"ab".to_vec()),
                    ChunkStep::Error(ErrorKind::BrokenPipe),
                ],
            );
            let evidence = extract_file_with_evidence_and_fs(
                &io_path_drift,
                Path::new("failed.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(
                evidence.read_consistency(),
                ReadConsistency::Inconsistent(InconsistencyReason::MetadataChanged)
            );
            assert_eq!(evidence.sha256(), None);
            Ok(())
        }

        #[test]
        fn t12_1_file_evidence_reports_unavailable_identity_and_preserves_legacy_scan() {
            let no_id = meta(EntryKind::File, 5, None, 100, 0);
            let evidence_fs = ScriptedEvidenceFs::new(
                vec![Ok(no_id), Ok(no_id)],
                vec![Ok(no_id), Ok(no_id)],
                vec![ChunkStep::Data(b"hello".to_vec()), ChunkStep::Eof],
            );
            let evidence = extract_file_with_evidence_and_fs(
                &evidence_fs,
                Path::new("plain.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(evidence_fs.open_calls(), 1);
            assert_eq!(
                evidence.read_consistency(),
                ReadConsistency::PlatformIdentityUnavailable
            );
            assert!(evidence.read_consistency().is_unavailable());
            assert_eq!(evidence.sha256(), None);
            assert_eq!(evidence.bytes_read(), 5);
            assert_eq!(evidence.outcome().text(), Some("hello"));

            // Legacy extraction continues to work identically without platform identity.
            let legacy_fs = ScriptedEvidenceFs::new(
                vec![Ok(no_id)],
                vec![],
                vec![ChunkStep::Data(b"hello".to_vec()), ChunkStep::Eof],
            );
            let legacy = extract_file_with_fs(
                &legacy_fs,
                Path::new("plain.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(legacy.text(), Some("hello"));
            assert!(legacy.is_complete());

            // Observable metadata drift is still caught even without platform identity.
            let drifted_no_id = meta(EntryKind::File, 5, None, 101, 0);
            let drift_fs = ScriptedEvidenceFs::new(
                vec![Ok(no_id), Ok(drifted_no_id)],
                vec![Ok(no_id), Ok(no_id)],
                vec![ChunkStep::Data(b"hello".to_vec()), ChunkStep::Eof],
            );
            let drifted = extract_file_with_evidence_and_fs(
                &drift_fs,
                Path::new("plain.txt"),
                ExtractionConfig::default(),
            );
            assert_eq!(
                drifted.read_consistency(),
                ReadConsistency::Inconsistent(InconsistencyReason::MetadataChanged)
            );
            assert_eq!(drifted.sha256(), None);
            assert_eq!(drifted.outcome().text(), None);
        }
    }
}
