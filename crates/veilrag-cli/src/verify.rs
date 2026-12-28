use std::fs::{self, File, Metadata};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use veilrag_core::manifest::{MAX_ARTIFACT_BYTES, VerifiableInventory};
use veilrag_extract::{VerifyError, VerifySummary, verify_originals};

use crate::status::{VerifyStatus, resolve_verify};
use crate::write_error_line;

pub(crate) const VERIFY_USAGE: &str = "Usage: veilrag verify <inventory> --source <dir>";
const ERROR_INVENTORY: &str = "Error: invalid verification inventory.";
const ERROR_ROOT: &str = "Error: invalid verification root.";
const ERROR_UNSAFE: &str = "Error: unsafe verification path.";
const ERROR_FAILED: &str = "Error: verification failed.";

const READ_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InventoryEntryKind {
    File,
    Directory,
    LinkOrReparse,
    Special,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    device: u64,
    inode: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileTimestamps {
    #[cfg(unix)]
    modified: (i64, i64),
    #[cfg(unix)]
    status_changed: (i64, i64),
    #[cfg(not(unix))]
    modified: Option<std::time::SystemTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InventoryMetadata {
    kind: InventoryEntryKind,
    len: u64,
    identity: Option<FileIdentity>,
    timestamps: FileTimestamps,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InventoryReadError {
    Invalid,
    Operational,
}

trait InventoryFile: Read {
    fn metadata(&self) -> io::Result<InventoryMetadata>;
}

trait InventoryFs {
    fn symlink_metadata(&self, path: &Path) -> io::Result<InventoryMetadata>;
    fn open_read_only_no_follow(&self, path: &Path) -> io::Result<Box<dyn InventoryFile>>;
    fn requires_identity(&self) -> bool;
}

struct StdInventoryFs;

struct StdInventoryFile(File);

impl Read for StdInventoryFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl InventoryFile for StdInventoryFile {
    fn metadata(&self) -> io::Result<InventoryMetadata> {
        self.0.metadata().map(|meta| inventory_metadata(&meta))
    }
}

impl InventoryFs for StdInventoryFs {
    fn symlink_metadata(&self, path: &Path) -> io::Result<InventoryMetadata> {
        fs::symlink_metadata(path).map(|meta| inventory_metadata(&meta))
    }

    fn open_read_only_no_follow(&self, path: &Path) -> io::Result<Box<dyn InventoryFile>> {
        open_inventory_no_follow(path)
            .map(|file| Box::new(StdInventoryFile(file)) as Box<dyn InventoryFile>)
    }

    fn requires_identity(&self) -> bool {
        cfg!(unix)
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

fn classify_entry(metadata: &Metadata) -> InventoryEntryKind {
    if is_link_or_reparse(metadata) {
        InventoryEntryKind::LinkOrReparse
    } else if metadata.file_type().is_dir() {
        InventoryEntryKind::Directory
    } else if metadata.file_type().is_file() {
        InventoryEntryKind::File
    } else {
        InventoryEntryKind::Special
    }
}

#[cfg(unix)]
fn inventory_metadata(metadata: &Metadata) -> InventoryMetadata {
    use std::os::unix::fs::MetadataExt;

    InventoryMetadata {
        kind: classify_entry(metadata),
        len: metadata.len(),
        identity: Some(FileIdentity {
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
fn inventory_metadata(metadata: &Metadata) -> InventoryMetadata {
    InventoryMetadata {
        kind: classify_entry(metadata),
        len: metadata.len(),
        identity: None,
        timestamps: FileTimestamps {
            modified: metadata.modified().ok(),
        },
    }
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
const INVENTORY_O_NOFOLLOW: i32 = 0o400_000;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
    )
))]
const INVENTORY_O_NOFOLLOW: i32 = 0o100_000;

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
fn open_inventory_no_follow(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    const O_NONBLOCK: i32 = 0o4_000;
    const O_CLOEXEC: i32 = 0o2_000_000;

    fs::OpenOptions::new()
        .read(true)
        .custom_flags(INVENTORY_O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        .open(path)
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
fn open_inventory_no_follow(path: &Path) -> io::Result<File> {
    fs::OpenOptions::new().read(true).open(path)
}

fn is_inventory_shape_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        ErrorKind::NotFound
            | ErrorKind::NotADirectory
            | ErrorKind::IsADirectory
            | ErrorKind::InvalidInput
    ) {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        const ELOOP_ERRNO: i32 = 40;
        const ENOTDIR_ERRNO: i32 = 20;
        const EISDIR_ERRNO: i32 = 21;
        if matches!(
            error.raw_os_error(),
            Some(ELOOP_ERRNO | ENOTDIR_ERRNO | EISDIR_ERRNO)
        ) {
            return true;
        }
    }
    false
}

fn classify_inventory_io_error(error: &io::Error) -> InventoryReadError {
    if is_inventory_shape_error(error) {
        InventoryReadError::Invalid
    } else {
        InventoryReadError::Operational
    }
}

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
fn probe_path(path: &Path) -> Option<PathBuf> {
    use std::ffi::{OsStr, OsString};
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
fn probe_path(path: &Path) -> Option<PathBuf> {
    use std::ffi::OsString;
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
fn probe_path(_path: &Path) -> Option<PathBuf> {
    None
}

fn snapshots_match(
    first: InventoryMetadata,
    second: InventoryMetadata,
    requires_identity: bool,
) -> bool {
    if first.kind != second.kind || first.len != second.len || first.timestamps != second.timestamps
    {
        return false;
    }
    if requires_identity {
        first.identity.is_some() && first.identity == second.identity
    } else {
        first.identity == second.identity
    }
}

fn read_inventory_bounded<F: InventoryFs>(
    fs: &F,
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, InventoryReadError> {
    let encoded = path.as_os_str().as_encoded_bytes();
    if encoded.is_empty() || encoded.contains(&0) {
        return Err(InventoryReadError::Invalid);
    }

    if let Some(trimmed) = probe_path(path) {
        let trimmed_meta = fs
            .symlink_metadata(&trimmed)
            .map_err(|error| classify_inventory_io_error(&error))?;
        if trimmed_meta.kind != InventoryEntryKind::File {
            return Err(InventoryReadError::Invalid);
        }
    }

    let pre_path = fs
        .symlink_metadata(path)
        .map_err(|error| classify_inventory_io_error(&error))?;
    if pre_path.kind != InventoryEntryKind::File {
        return Err(InventoryReadError::Invalid);
    }

    let mut file = fs
        .open_read_only_no_follow(path)
        .map_err(|error| classify_inventory_io_error(&error))?;
    let pre_handle = file
        .metadata()
        .map_err(|error| classify_inventory_io_error(&error))?;
    if pre_handle.kind != InventoryEntryKind::File {
        return Err(InventoryReadError::Invalid);
    }

    let requires_identity = fs.requires_identity();
    if !snapshots_match(pre_path, pre_handle, requires_identity) {
        return Err(InventoryReadError::Operational);
    }

    let max_bytes_u64 = u64::try_from(max_bytes).map_err(|_| InventoryReadError::Operational)?;
    if pre_handle.len > max_bytes_u64 {
        return Err(InventoryReadError::Invalid);
    }

    let read_cap = max_bytes
        .checked_add(1)
        .ok_or(InventoryReadError::Operational)?;
    let mut chunk = vec![0u8; READ_CHUNK_BYTES.min(read_cap).max(1)];
    let mut bytes = Vec::new();
    let initial_cap = usize::try_from(pre_handle.len)
        .unwrap_or(READ_CHUNK_BYTES)
        .min(READ_CHUNK_BYTES);
    bytes
        .try_reserve(initial_cap)
        .map_err(|_| InventoryReadError::Operational)?;

    loop {
        let remaining = read_cap.saturating_sub(bytes.len());
        if remaining == 0 {
            return Err(InventoryReadError::Invalid);
        }
        let read_len = chunk.len().min(remaining);
        match file.read(&mut chunk[..read_len]) {
            Ok(0) => break,
            Ok(n) => {
                if n > read_len {
                    return Err(InventoryReadError::Operational);
                }
                if bytes
                    .len()
                    .checked_add(n)
                    .is_none_or(|next| next > max_bytes)
                {
                    return Err(InventoryReadError::Invalid);
                }
                bytes
                    .try_reserve(n)
                    .map_err(|_| InventoryReadError::Operational)?;
                bytes.extend_from_slice(&chunk[..n]);
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(InventoryReadError::Operational),
        }
    }

    let post_handle = file
        .metadata()
        .map_err(|_| InventoryReadError::Operational)?;
    if !snapshots_match(pre_handle, post_handle, requires_identity) {
        return Err(InventoryReadError::Operational);
    }

    let post_path = fs
        .symlink_metadata(path)
        .map_err(|_| InventoryReadError::Operational)?;
    if !snapshots_match(pre_path, post_path, requires_identity) {
        return Err(InventoryReadError::Operational);
    }

    if u64::try_from(bytes.len()).ok() != Some(pre_handle.len) {
        return Err(InventoryReadError::Operational);
    }

    Ok(bytes)
}

trait VerifyBackend {
    fn verify_originals<'a>(
        &mut self,
        root: &Path,
        entries: impl IntoIterator<Item = (&'a str, [u8; 32])>,
    ) -> Result<VerifySummary, VerifyError>;
}

struct ExtractVerifyBackend;

impl VerifyBackend for ExtractVerifyBackend {
    fn verify_originals<'a>(
        &mut self,
        root: &Path,
        entries: impl IntoIterator<Item = (&'a str, [u8; 32])>,
    ) -> Result<VerifySummary, VerifyError> {
        verify_originals(root, entries)
    }
}

pub(crate) fn run_command(
    inventory_path: &Path,
    source_root: &Path,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> VerifyStatus {
    let mut backend = ExtractVerifyBackend;
    run_command_with(
        &StdInventoryFs,
        &mut backend,
        inventory_path,
        source_root,
        MAX_ARTIFACT_BYTES,
        stdout,
        stderr,
    )
}

fn run_command_with<F: InventoryFs, B: VerifyBackend>(
    fs: &F,
    backend: &mut B,
    inventory_path: &Path,
    source_root: &Path,
    max_inventory_bytes: usize,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> VerifyStatus {
    let bytes = match read_inventory_bounded(fs, inventory_path, max_inventory_bytes) {
        Ok(bytes) => bytes,
        Err(InventoryReadError::Invalid) => {
            return write_stderr_verify_status(stderr, ERROR_INVENTORY, VerifyStatus::Invalid);
        }
        Err(InventoryReadError::Operational) => {
            return operational_status(stderr);
        }
    };

    let parsed = VerifiableInventory::from_json_bytes(&bytes);
    drop(bytes);

    let Ok(verifiable) = parsed else {
        return write_stderr_verify_status(stderr, ERROR_INVENTORY, VerifyStatus::Invalid);
    };

    let entries = verifiable.entries().map(|entry| {
        (
            entry.source_path().as_str(),
            *entry.sha256_original().as_bytes(),
        )
    });

    let summary = match backend.verify_originals(source_root, entries) {
        Ok(summary) => summary,
        Err(VerifyError::InvalidEntries) => {
            return write_stderr_verify_status(stderr, ERROR_INVENTORY, VerifyStatus::Invalid);
        }
        Err(VerifyError::InvalidRoot) => {
            return write_stderr_verify_status(stderr, ERROR_ROOT, VerifyStatus::Invalid);
        }
        Err(VerifyError::Operational) => {
            return operational_status(stderr);
        }
    };

    emit_summary(summary, stdout, stderr)
}

fn status_from_summary(summary: VerifySummary) -> VerifyStatus {
    let mut status = VerifyStatus::Matched;
    if summary.missing > 0 || summary.changed > 0 {
        status = resolve_verify(status, VerifyStatus::Mismatch);
    }
    if summary.unsafe_entries > 0 {
        status = resolve_verify(status, VerifyStatus::Invalid);
    }
    if summary.operational > 0 {
        status = resolve_verify(status, VerifyStatus::Operational);
    }
    status
}

fn emit_summary(
    summary: VerifySummary,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> VerifyStatus {
    let batch_status = status_from_summary(summary);
    let line = format!(
        "matched={} missing={} changed={} unsafe={} operational={}\n",
        summary.matched,
        summary.missing,
        summary.changed,
        summary.unsafe_entries,
        summary.operational,
    );

    if stdout
        .write_all(line.as_bytes())
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return operational_status(stderr);
    }

    match batch_status {
        VerifyStatus::Matched => VerifyStatus::Matched,
        VerifyStatus::Mismatch => VerifyStatus::Mismatch,
        VerifyStatus::Invalid => {
            write_stderr_verify_status(stderr, ERROR_UNSAFE, VerifyStatus::Invalid)
        }
        VerifyStatus::Operational => operational_status(stderr),
    }
}

pub(crate) fn write_stderr_verify_status(
    stderr: &mut impl Write,
    message: &str,
    status: VerifyStatus,
) -> VerifyStatus {
    match write_error_line(stderr, message) {
        Ok(()) => status,
        Err(_) => VerifyStatus::Operational,
    }
}

fn operational_status(stderr: &mut impl Write) -> VerifyStatus {
    let _ = write_error_line(stderr, ERROR_FAILED);
    VerifyStatus::Operational
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::error::Error;
    use std::fs;
    use std::io::{self, ErrorKind, Read, Write};
    use std::path::{Path, PathBuf};
    use std::rc::Rc;

    use veilrag_core::manifest::{
        BatchCoverage, MAX_ARTIFACT_BYTES, ManifestDocument, ManifestFormat, PrivateArtifactKind,
        PrivateInventory, ProcessedName, RelativeManifestPath, Sha256Digest, TargetAiSystem,
        WithholdReason,
    };
    use veilrag_extract::{VerifyError, VerifySummary};

    use super::{
        ERROR_FAILED, ERROR_INVENTORY, ERROR_ROOT, ERROR_UNSAFE, FileIdentity, FileTimestamps,
        InventoryEntryKind, InventoryFile, InventoryFs, InventoryMetadata, InventoryReadError,
        VERIFY_USAGE, VerifyBackend, emit_summary, read_inventory_bounded, run_command_with,
        status_from_summary, write_stderr_verify_status,
    };
    use crate::status::VerifyStatus;

    const SHA_ALPHA: [u8; 32] = [0x11; 32];
    const SHA_BETA: [u8; 32] = [0x22; 32];
    const SHA_PROCESSED: [u8; 32] = [0x33; 32];
    const PATH_MARKER: &str = "synth-path-marker-t172";
    const TARGET_MARKER: &str = "target-label-t172";

    fn file_meta(len: u64, inode: u64, secs: i64) -> InventoryMetadata {
        InventoryMetadata {
            kind: InventoryEntryKind::File,
            len,
            identity: Some(FileIdentity { device: 1, inode }),
            timestamps: timestamps(secs),
        }
    }

    fn timestamps(secs: i64) -> FileTimestamps {
        #[cfg(unix)]
        {
            FileTimestamps {
                modified: (secs, 0),
                status_changed: (secs, 0),
            }
        }
        #[cfg(not(unix))]
        {
            use std::time::{Duration, UNIX_EPOCH};

            let positive = u64::try_from(secs.max(0)).unwrap_or(0);
            FileTimestamps {
                modified: UNIX_EPOCH.checked_add(Duration::from_secs(positive)),
            }
        }
    }

    struct FakeEntry {
        meta_results: Vec<io::Result<InventoryMetadata>>,
        open_result: Option<io::Result<Box<dyn InventoryFile>>>,
    }

    impl FakeEntry {
        fn regular_file(bytes: Vec<u8>) -> Self {
            let meta = file_meta(bytes.len() as u64, 42, 100);
            let file = FakeFile::new(bytes, vec![Ok(meta), Ok(meta)]);
            Self {
                meta_results: vec![Ok(meta), Ok(meta)],
                open_result: Some(Ok(Box::new(file))),
            }
        }
    }

    struct FakeFs {
        entries: RefCell<BTreeMap<PathBuf, FakeEntry>>,
        meta_calls: RefCell<Vec<PathBuf>>,
        requires_identity: bool,
    }

    impl FakeFs {
        fn new() -> Self {
            Self {
                entries: RefCell::new(BTreeMap::new()),
                meta_calls: RefCell::new(Vec::new()),
                requires_identity: true,
            }
        }

        fn insert(&self, path: &Path, entry: FakeEntry) {
            self.entries.borrow_mut().insert(path.to_path_buf(), entry);
        }

        fn meta_calls(&self) -> Vec<PathBuf> {
            self.meta_calls.borrow().clone()
        }
    }

    impl InventoryFs for FakeFs {
        fn symlink_metadata(&self, path: &Path) -> io::Result<InventoryMetadata> {
            self.meta_calls.borrow_mut().push(path.to_path_buf());
            let mut entries = self.entries.borrow_mut();
            let Some(entry) = entries.get_mut(path) else {
                return Err(io::Error::from(ErrorKind::NotFound));
            };
            if entry.meta_results.len() > 1 {
                entry.meta_results.remove(0)
            } else {
                entry
                    .meta_results
                    .first()
                    .map(|result| match result {
                        Ok(meta) => Ok(*meta),
                        Err(err) => Err(clone_io_error(err)),
                    })
                    .unwrap_or_else(|| Err(io::Error::from(ErrorKind::NotFound)))
            }
        }

        fn open_read_only_no_follow(&self, path: &Path) -> io::Result<Box<dyn InventoryFile>> {
            let mut entries = self.entries.borrow_mut();
            let Some(entry) = entries.get_mut(path) else {
                return Err(io::Error::from(ErrorKind::NotFound));
            };
            entry
                .open_result
                .take()
                .unwrap_or_else(|| Err(io::Error::other("fake file already opened")))
        }

        fn requires_identity(&self) -> bool {
            self.requires_identity
        }
    }

    fn clone_io_error(error: &io::Error) -> io::Error {
        if let Some(raw) = error.raw_os_error() {
            io::Error::from_raw_os_error(raw)
        } else {
            io::Error::from(error.kind())
        }
    }

    enum ReadStep {
        Bytes(Vec<u8>),
        Err(ErrorKind),
        OverflowRead(usize),
    }

    struct FakeFile {
        steps: Vec<ReadStep>,
        bytes: Vec<u8>,
        cursor: usize,
        meta_results: Vec<io::Result<InventoryMetadata>>,
    }

    impl FakeFile {
        fn new(bytes: Vec<u8>, meta_results: Vec<io::Result<InventoryMetadata>>) -> Self {
            Self {
                steps: Vec::new(),
                bytes,
                cursor: 0,
                meta_results,
            }
        }

        fn with_steps(
            steps: Vec<ReadStep>,
            meta_results: Vec<io::Result<InventoryMetadata>>,
        ) -> Self {
            Self {
                steps,
                bytes: Vec::new(),
                cursor: 0,
                meta_results,
            }
        }
    }

    impl Read for FakeFile {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.steps.is_empty() {
                return match self.steps.remove(0) {
                    ReadStep::Bytes(chunk) => {
                        let count = chunk.len().min(buf.len());
                        buf[..count].copy_from_slice(&chunk[..count]);
                        if count < chunk.len() {
                            self.steps
                                .insert(0, ReadStep::Bytes(chunk[count..].to_vec()));
                        }
                        Ok(count)
                    }
                    ReadStep::Err(kind) => Err(io::Error::from(kind)),
                    ReadStep::OverflowRead(count) => Ok(count),
                };
            }
            let remaining = &self.bytes[self.cursor..];
            let count = remaining.len().min(buf.len());
            buf[..count].copy_from_slice(&remaining[..count]);
            self.cursor += count;
            Ok(count)
        }
    }

    impl InventoryFile for FakeFile {
        fn metadata(&self) -> io::Result<InventoryMetadata> {
            self.meta_results
                .first()
                .map(|result| match result {
                    Ok(meta) => Ok(*meta),
                    Err(err) => Err(clone_io_error(err)),
                })
                .unwrap_or_else(|| Err(io::Error::other("missing handle metadata")))
        }
    }

    struct ChangingMetaFile {
        bytes: Vec<u8>,
        cursor: usize,
        metas: RefCell<Vec<io::Result<InventoryMetadata>>>,
    }

    impl Read for ChangingMetaFile {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let remaining = &self.bytes[self.cursor..];
            let count = remaining.len().min(buf.len());
            buf[..count].copy_from_slice(&remaining[..count]);
            self.cursor += count;
            Ok(count)
        }
    }

    impl InventoryFile for ChangingMetaFile {
        fn metadata(&self) -> io::Result<InventoryMetadata> {
            let mut metas = self.metas.borrow_mut();
            if metas.len() > 1 {
                metas.remove(0)
            } else {
                metas
                    .first()
                    .map(|result| match result {
                        Ok(meta) => Ok(*meta),
                        Err(err) => Err(clone_io_error(err)),
                    })
                    .unwrap_or_else(|| Err(io::Error::other("missing handle metadata")))
            }
        }
    }

    struct RepeatingZeroFile {
        remaining: u64,
        meta: InventoryMetadata,
    }

    impl Read for RepeatingZeroFile {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Ok(0);
            }
            let count = self.remaining.min(buf.len() as u64) as usize;
            buf[..count].fill(b' ');
            self.remaining -= count as u64;
            Ok(count)
        }
    }

    impl InventoryFile for RepeatingZeroFile {
        fn metadata(&self) -> io::Result<InventoryMetadata> {
            Ok(self.meta)
        }
    }

    type RecordedEntry = (String, [u8; 32]);
    type RecordedCall = (PathBuf, Vec<RecordedEntry>);

    struct RecordingBackend {
        calls: Rc<RefCell<Vec<RecordedCall>>>,
        response: Result<VerifySummary, VerifyError>,
    }

    impl RecordingBackend {
        fn new(response: Result<VerifySummary, VerifyError>) -> Self {
            Self {
                calls: Rc::new(RefCell::new(Vec::new())),
                response,
            }
        }

        fn calls(&self) -> Vec<RecordedCall> {
            self.calls.borrow().clone()
        }
    }

    impl VerifyBackend for RecordingBackend {
        fn verify_originals<'a>(
            &mut self,
            root: &Path,
            entries: impl IntoIterator<Item = (&'a str, [u8; 32])>,
        ) -> Result<VerifySummary, VerifyError> {
            let collected = entries
                .into_iter()
                .map(|(path, digest)| (path.to_owned(), digest))
                .collect();
            self.calls
                .borrow_mut()
                .push((root.to_path_buf(), collected));
            self.response
        }
    }

    struct FailingWriter {
        fail_on_write: bool,
        fail_on_flush: bool,
        bytes: Vec<u8>,
    }

    impl FailingWriter {
        fn write_error() -> Self {
            Self {
                fail_on_write: true,
                fail_on_flush: false,
                bytes: Vec::new(),
            }
        }

        fn flush_error() -> Self {
            Self {
                fail_on_write: false,
                fail_on_flush: true,
                bytes: Vec::new(),
            }
        }
    }

    impl Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail_on_write {
                return Err(io::Error::from(ErrorKind::BrokenPipe));
            }
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail_on_flush {
                return Err(io::Error::from(ErrorKind::BrokenPipe));
            }
            Ok(())
        }
    }

    fn scan_inventory_bytes() -> Result<Vec<u8>, Box<dyn Error>> {
        let doc = ManifestDocument::scanned_complete(
            RelativeManifestPath::new(&format!("nested/{PATH_MARKER}.txt"))?,
            ManifestFormat::Txt,
            10,
            Sha256Digest::from_bytes(SHA_ALPHA),
            Vec::new(),
        )?;
        let inv = PrivateInventory::new(
            PrivateArtifactKind::ScanInventory,
            BatchCoverage::Complete,
            0,
            Some(TargetAiSystem::new(TARGET_MARKER)?),
            vec![doc],
        )?;
        Ok(inv.to_json_bytes()?)
    }

    fn processed_inventory_bytes() -> Result<Vec<u8>, Box<dyn Error>> {
        let doc = ManifestDocument::published(
            RelativeManifestPath::new("beta.md")?,
            ProcessedName::new(1, ManifestFormat::Md)?,
            ManifestFormat::Md,
            20,
            Sha256Digest::from_bytes(SHA_BETA),
            Sha256Digest::from_bytes(SHA_PROCESSED),
            Vec::new(),
            true,
        )?;
        let inv = PrivateInventory::new(
            PrivateArtifactKind::ProcessedInventory,
            BatchCoverage::Complete,
            0,
            Some(TargetAiSystem::new(TARGET_MARKER)?),
            vec![doc],
        )?;
        Ok(inv.to_json_bytes()?)
    }

    #[test]
    fn validates_inventory_completely_before_any_root_call() -> Result<(), Box<dyn Error>> {
        let inv_path = Path::new("inventory.json");
        let root_path = Path::new("missing-root");
        let incomplete = PrivateInventory::new(
            PrivateArtifactKind::ProcessedInventory,
            BatchCoverage::Incomplete,
            0,
            None,
            vec![ManifestDocument::withheld(
                RelativeManifestPath::new("alpha.txt")?,
                ManifestFormat::Txt,
                1,
                Some(Sha256Digest::from_bytes(SHA_ALPHA)),
                WithholdReason::LimitExceeded,
                Vec::new(),
            )?],
        )?
        .to_json_bytes()?;
        let empty = PrivateInventory::new(
            PrivateArtifactKind::ScanInventory,
            BatchCoverage::Complete,
            0,
            None,
            Vec::new(),
        )?
        .to_json_bytes()?;
        let redacted = PrivateInventory::new(
            PrivateArtifactKind::ScanInventory,
            BatchCoverage::Complete,
            0,
            None,
            Vec::new(),
        )?
        .to_redacted_report()
        .to_json_bytes()?;

        let cases = [b"{".to_vec(), incomplete, empty, redacted];
        for (index, bytes) in cases.iter().enumerate() {
            let fs = FakeFs::new();
            fs.insert(inv_path, FakeEntry::regular_file(bytes.clone()));
            let mut backend = RecordingBackend::new(Ok(VerifySummary::default()));
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();

            let status = run_command_with(
                &fs,
                &mut backend,
                inv_path,
                root_path,
                MAX_ARTIFACT_BYTES,
                &mut stdout,
                &mut stderr,
            );

            assert_eq!(status, VerifyStatus::Invalid, "case={index}");
            assert!(stdout.is_empty(), "stdout must stay empty case={index}");
            assert_eq!(
                String::from_utf8(stderr)?,
                format!("{ERROR_INVENTORY}\n"),
                "stderr case={index}"
            );
            assert!(
                backend.calls().is_empty(),
                "backend must not be called before inventory validates case={index}"
            );
        }

        // Also ensure inventory read failures (missing and permission denied) never call backend.
        let missing_fs = FakeFs::new();
        let mut backend = RecordingBackend::new(Ok(VerifySummary::default()));
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_command_with(
                &missing_fs,
                &mut backend,
                inv_path,
                root_path,
                MAX_ARTIFACT_BYTES,
                &mut stdout,
                &mut stderr,
            ),
            VerifyStatus::Invalid
        );
        assert!(backend.calls().is_empty());
        assert!(stdout.is_empty());
        assert_eq!(String::from_utf8(stderr)?, format!("{ERROR_INVENTORY}\n"));

        let denied_fs = FakeFs::new();
        let meta = file_meta(10, 1, 10);
        denied_fs.insert(
            inv_path,
            FakeEntry {
                meta_results: vec![Ok(meta)],
                open_result: Some(Err(io::Error::from(ErrorKind::PermissionDenied))),
            },
        );
        let mut backend = RecordingBackend::new(Ok(VerifySummary::default()));
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_command_with(
                &denied_fs,
                &mut backend,
                inv_path,
                root_path,
                MAX_ARTIFACT_BYTES,
                &mut stdout,
                &mut stderr,
            ),
            VerifyStatus::Operational
        );
        assert!(backend.calls().is_empty());
        assert!(stdout.is_empty());
        assert_eq!(String::from_utf8(stderr)?, format!("{ERROR_FAILED}\n"));
        Ok(())
    }

    #[test]
    fn passes_only_source_paths_and_original_digests_to_backend() -> Result<(), Box<dyn Error>> {
        let inv_path = Path::new("inv.json");
        let root_path = Path::new("src");

        let scan_bytes = scan_inventory_bytes()?;
        let fs = FakeFs::new();
        fs.insert(inv_path, FakeEntry::regular_file(scan_bytes));
        let mut backend = RecordingBackend::new(Ok(VerifySummary {
            matched: 1,
            ..VerifySummary::default()
        }));
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let status = run_command_with(
            &fs,
            &mut backend,
            inv_path,
            root_path,
            MAX_ARTIFACT_BYTES,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(status, VerifyStatus::Matched);
        assert_eq!(
            backend.calls(),
            vec![(
                root_path.to_path_buf(),
                vec![(format!("nested/{PATH_MARKER}.txt"), SHA_ALPHA)]
            )]
        );
        let out_text = String::from_utf8(stdout)?;
        assert_eq!(
            out_text,
            "matched=1 missing=0 changed=0 unsafe=0 operational=0\n"
        );
        assert!(!out_text.contains(PATH_MARKER));
        assert!(!out_text.contains(TARGET_MARKER));
        assert!(stderr.is_empty());

        let processed_bytes = processed_inventory_bytes()?;
        let fs = FakeFs::new();
        fs.insert(inv_path, FakeEntry::regular_file(processed_bytes));
        let mut backend = RecordingBackend::new(Ok(VerifySummary {
            matched: 1,
            ..VerifySummary::default()
        }));
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let status = run_command_with(
            &fs,
            &mut backend,
            inv_path,
            root_path,
            MAX_ARTIFACT_BYTES,
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(status, VerifyStatus::Matched);
        assert_eq!(
            backend.calls(),
            vec![(
                root_path.to_path_buf(),
                vec![(String::from("beta.md"), SHA_BETA)]
            )]
        );
        assert!(stderr.is_empty());
        Ok(())
    }

    #[test]
    fn enforces_inventory_byte_bounds_minus_exact_plus_and_stream_overflow() {
        let path = Path::new("bound.json");
        for (len, max_bytes, expected) in [
            (7usize, 8usize, Ok(7usize)),
            (8usize, 8usize, Ok(8usize)),
            (9usize, 8usize, Err(InventoryReadError::Invalid)),
        ] {
            let meta = file_meta(len as u64, 9, 100);
            let fs = FakeFs::new();
            fs.insert(
                path,
                FakeEntry {
                    meta_results: vec![Ok(meta), Ok(meta)],
                    open_result: Some(Ok(Box::new(RepeatingZeroFile {
                        remaining: len as u64,
                        meta,
                    }))),
                },
            );
            let result = read_inventory_bounded(&fs, path, max_bytes);
            assert_eq!(
                result.map(|bytes| bytes.len()),
                expected,
                "len={len} max={max_bytes}"
            );
        }

        // Virtual/growing file reporting len=0 but streaming MAX+1 bytes still stops with Invalid.
        let zero_meta = file_meta(0, 10, 100);
        let fs = FakeFs::new();
        fs.insert(
            path,
            FakeEntry {
                meta_results: vec![Ok(zero_meta), Ok(zero_meta)],
                open_result: Some(Ok(Box::new(RepeatingZeroFile {
                    remaining: 9,
                    meta: zero_meta,
                }))),
            },
        );
        assert_eq!(
            read_inventory_bounded(&fs, path, 8),
            Err(InventoryReadError::Invalid)
        );
    }

    #[test]
    fn classifies_inventory_types_errors_interrupted_reads_and_drift() {
        let path = Path::new("item.json");

        // Empty and interior-NUL paths are invalid without filesystem calls.
        let empty_fs = FakeFs::new();
        assert_eq!(
            read_inventory_bounded(&empty_fs, Path::new(""), MAX_ARTIFACT_BYTES),
            Err(InventoryReadError::Invalid)
        );
        assert_eq!(
            read_inventory_bounded(&empty_fs, Path::new("bad\0name"), MAX_ARTIFACT_BYTES),
            Err(InventoryReadError::Invalid)
        );
        assert!(empty_fs.meta_calls().is_empty());

        // Directory, symlink, special entries return Invalid without opening.
        for kind in [
            InventoryEntryKind::Directory,
            InventoryEntryKind::LinkOrReparse,
            InventoryEntryKind::Special,
        ] {
            let fs = FakeFs::new();
            let meta = InventoryMetadata {
                kind,
                ..file_meta(10, 1, 1)
            };
            fs.insert(
                path,
                FakeEntry {
                    meta_results: vec![Ok(meta)],
                    open_result: None,
                },
            );
            assert_eq!(
                read_inventory_bounded(&fs, path, MAX_ARTIFACT_BYTES),
                Err(InventoryReadError::Invalid),
                "kind={kind:?}"
            );
        }

        // Shape errors return Invalid; other I/O errors return Operational.
        for (kind, expected) in [
            (ErrorKind::NotFound, InventoryReadError::Invalid),
            (ErrorKind::NotADirectory, InventoryReadError::Invalid),
            (ErrorKind::IsADirectory, InventoryReadError::Invalid),
            (ErrorKind::InvalidInput, InventoryReadError::Invalid),
            (ErrorKind::PermissionDenied, InventoryReadError::Operational),
            (ErrorKind::BrokenPipe, InventoryReadError::Operational),
        ] {
            let fs = FakeFs::new();
            fs.insert(
                path,
                FakeEntry {
                    meta_results: vec![Err(io::Error::from(kind))],
                    open_result: None,
                },
            );
            assert_eq!(
                read_inventory_bounded(&fs, path, MAX_ARTIFACT_BYTES),
                Err(expected),
                "kind={kind:?}"
            );
        }

        // Interrupted read retries and succeeds.
        let meta = file_meta(4, 77, 100);
        let fs = FakeFs::new();
        fs.insert(
            path,
            FakeEntry {
                meta_results: vec![Ok(meta), Ok(meta)],
                open_result: Some(Ok(Box::new(FakeFile::with_steps(
                    vec![
                        ReadStep::Err(ErrorKind::Interrupted),
                        ReadStep::Bytes(b"abcd".to_vec()),
                        ReadStep::Bytes(Vec::new()),
                    ],
                    vec![Ok(meta)],
                )))),
            },
        );
        assert_eq!(
            read_inventory_bounded(&fs, path, MAX_ARTIFACT_BYTES),
            Ok(b"abcd".to_vec())
        );

        // Short read (EOF before metadata len) returns Operational.
        let fs = FakeFs::new();
        fs.insert(
            path,
            FakeEntry {
                meta_results: vec![Ok(meta), Ok(meta)],
                open_result: Some(Ok(Box::new(FakeFile::new(b"ab".to_vec(), vec![Ok(meta)])))),
            },
        );
        assert_eq!(
            read_inventory_bounded(&fs, path, MAX_ARTIFACT_BYTES),
            Err(InventoryReadError::Operational)
        );

        // Buggy reader returning more bytes than requested buffer returns Operational.
        let fs = FakeFs::new();
        fs.insert(
            path,
            FakeEntry {
                meta_results: vec![Ok(meta), Ok(meta)],
                open_result: Some(Ok(Box::new(FakeFile::with_steps(
                    vec![ReadStep::OverflowRead(MAX_ARTIFACT_BYTES)],
                    vec![Ok(meta)],
                )))),
            },
        );
        assert_eq!(
            read_inventory_bounded(&fs, path, MAX_ARTIFACT_BYTES),
            Err(InventoryReadError::Operational)
        );

        // Handle metadata identity drift between pre-path and pre-handle returns Operational.
        let drifted = file_meta(4, 78, 100);
        let fs = FakeFs::new();
        fs.insert(
            path,
            FakeEntry {
                meta_results: vec![Ok(meta), Ok(meta)],
                open_result: Some(Ok(Box::new(ChangingMetaFile {
                    bytes: b"abcd".to_vec(),
                    cursor: 0,
                    metas: RefCell::new(vec![Ok(drifted)]),
                }))),
            },
        );
        assert_eq!(
            read_inventory_bounded(&fs, path, MAX_ARTIFACT_BYTES),
            Err(InventoryReadError::Operational)
        );

        // Post-read handle timestamp drift returns Operational.
        let later = file_meta(4, 77, 101);
        let fs = FakeFs::new();
        fs.insert(
            path,
            FakeEntry {
                meta_results: vec![Ok(meta), Ok(meta)],
                open_result: Some(Ok(Box::new(ChangingMetaFile {
                    bytes: b"abcd".to_vec(),
                    cursor: 0,
                    metas: RefCell::new(vec![Ok(meta), Ok(later)]),
                }))),
            },
        );
        assert_eq!(
            read_inventory_bounded(&fs, path, MAX_ARTIFACT_BYTES),
            Err(InventoryReadError::Operational)
        );

        // Post-read path replacement returns Operational.
        let fs = FakeFs::new();
        fs.insert(
            path,
            FakeEntry {
                meta_results: vec![Ok(meta), Ok(drifted)],
                open_result: Some(Ok(Box::new(FakeFile::new(
                    b"abcd".to_vec(),
                    vec![Ok(meta)],
                )))),
            },
        );
        assert_eq!(
            read_inventory_bounded(&fs, path, MAX_ARTIFACT_BYTES),
            Err(InventoryReadError::Operational)
        );
    }

    #[test]
    fn maps_backend_errors_and_summary_precedence_with_exact_messages() -> Result<(), Box<dyn Error>>
    {
        let inv_path = Path::new("inv.json");
        let root_path = Path::new("src");
        let valid_bytes = scan_inventory_bytes()?;

        for (backend_err, expected_status, expected_stderr) in [
            (
                VerifyError::InvalidEntries,
                VerifyStatus::Invalid,
                ERROR_INVENTORY,
            ),
            (VerifyError::InvalidRoot, VerifyStatus::Invalid, ERROR_ROOT),
            (
                VerifyError::Operational,
                VerifyStatus::Operational,
                ERROR_FAILED,
            ),
        ] {
            let fs = FakeFs::new();
            fs.insert(inv_path, FakeEntry::regular_file(valid_bytes.clone()));
            let mut backend = RecordingBackend::new(Err(backend_err));
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();

            let status = run_command_with(
                &fs,
                &mut backend,
                inv_path,
                root_path,
                MAX_ARTIFACT_BYTES,
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(status, expected_status);
            assert!(stdout.is_empty());
            assert_eq!(String::from_utf8(stderr)?, format!("{expected_stderr}\n"));
        }

        let cases = [
            (
                VerifySummary {
                    matched: 2,
                    ..VerifySummary::default()
                },
                VerifyStatus::Matched,
                "matched=2 missing=0 changed=0 unsafe=0 operational=0\n",
                "",
            ),
            (
                VerifySummary {
                    matched: 1,
                    missing: 2,
                    changed: 3,
                    ..VerifySummary::default()
                },
                VerifyStatus::Mismatch,
                "matched=1 missing=2 changed=3 unsafe=0 operational=0\n",
                "",
            ),
            (
                VerifySummary {
                    matched: 1,
                    missing: 1,
                    changed: 1,
                    unsafe_entries: 1,
                    operational: 0,
                },
                VerifyStatus::Invalid,
                "matched=1 missing=1 changed=1 unsafe=1 operational=0\n",
                "Error: unsafe verification path.\n",
            ),
            (
                VerifySummary {
                    matched: 1,
                    missing: 1,
                    changed: 1,
                    unsafe_entries: 1,
                    operational: 1,
                },
                VerifyStatus::Operational,
                "matched=1 missing=1 changed=1 unsafe=1 operational=1\n",
                "Error: verification failed.\n",
            ),
        ];

        for (summary, expected_status, expected_stdout, expected_stderr) in cases {
            assert_eq!(status_from_summary(summary), expected_status);
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let status = emit_summary(summary, &mut stdout, &mut stderr);
            assert_eq!(status, expected_status);
            assert_eq!(String::from_utf8(stdout)?, expected_stdout);
            assert_eq!(String::from_utf8(stderr)?, expected_stderr);
        }
        Ok(())
    }

    #[test]
    fn maps_stdout_and_stderr_write_and_flush_failures_to_operational() -> Result<(), Box<dyn Error>>
    {
        let summaries = [
            VerifySummary {
                matched: 1,
                ..VerifySummary::default()
            },
            VerifySummary {
                missing: 1,
                ..VerifySummary::default()
            },
            VerifySummary {
                unsafe_entries: 1,
                ..VerifySummary::default()
            },
            VerifySummary {
                operational: 1,
                ..VerifySummary::default()
            },
        ];

        for summary in summaries {
            for mut stdout in [FailingWriter::write_error(), FailingWriter::flush_error()] {
                let mut stderr = Vec::new();
                let status = emit_summary(summary, &mut stdout, &mut stderr);
                assert_eq!(status, VerifyStatus::Operational);
                assert_eq!(String::from_utf8(stderr)?, format!("{ERROR_FAILED}\n"));
            }
        }

        // Stderr write/flush failures on unsafe summary and prerequisite messages yield 4.
        let unsafe_summary = VerifySummary {
            unsafe_entries: 1,
            ..VerifySummary::default()
        };
        for mut stderr in [FailingWriter::write_error(), FailingWriter::flush_error()] {
            let mut stdout = Vec::new();
            assert_eq!(
                emit_summary(unsafe_summary, &mut stdout, &mut stderr),
                VerifyStatus::Operational
            );
            assert_eq!(
                String::from_utf8(stdout)?,
                "matched=0 missing=0 changed=0 unsafe=1 operational=0\n"
            );
        }
        for message in [VERIFY_USAGE, ERROR_INVENTORY, ERROR_ROOT, ERROR_UNSAFE] {
            for mut stderr in [FailingWriter::write_error(), FailingWriter::flush_error()] {
                assert_eq!(
                    write_stderr_verify_status(&mut stderr, message, VerifyStatus::Invalid),
                    VerifyStatus::Operational
                );
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_trailing_slash_directory_and_fifo_inventory_files()
    -> Result<(), Box<dyn Error>> {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let base = std::env::temp_dir().join(format!(
            "veilrag-verify-unit-{}-{}",
            std::process::id(),
            "inv-types"
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base)?;
        let valid_file = base.join("valid.json");
        fs::write(&valid_file, scan_inventory_bytes()?)?;
        let valid_file_slash = PathBuf::from(format!("{}/", valid_file.display()));
        let dir = base.join("dir");
        fs::create_dir(&dir)?;
        let sym_file = base.join("link.json");
        symlink(&valid_file, &sym_file)?;
        let sym_file_slash = PathBuf::from(format!("{}/", sym_file.display()));
        let sym_dir = base.join("dirlink");
        symlink(&dir, &sym_dir)?;
        let sym_dir_slash = PathBuf::from(format!("{}/", sym_dir.display()));
        let sym_dir_dot = sym_dir.join(".");
        let fifo = base.join("pipe.json");
        let mkfifo = Command::new("mkfifo").arg(&fifo).status()?;
        assert!(mkfifo.success());

        let fs = super::StdInventoryFs;
        for candidate in [
            &valid_file_slash,
            &dir,
            &sym_file,
            &sym_file_slash,
            &sym_dir,
            &sym_dir_slash,
            &sym_dir_dot,
            &fifo,
        ] {
            assert_eq!(
                read_inventory_bounded(&fs, candidate, MAX_ARTIFACT_BYTES),
                Err(InventoryReadError::Invalid),
                "candidate={candidate:?}"
            );
        }

        // Valid regular file with read-only permissions succeeds.
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&valid_file, fs::Permissions::from_mode(0o400))?;
        assert!(read_inventory_bounded(&fs, &valid_file, MAX_ARTIFACT_BYTES).is_ok());

        // Permission-denied regular inventory returns Operational (unless running as root).
        let denied_file = base.join("denied.json");
        fs::write(&denied_file, scan_inventory_bytes()?)?;
        fs::set_permissions(&denied_file, fs::Permissions::from_mode(0o000))?;
        if fs::File::open(&denied_file).is_err() {
            assert_eq!(
                read_inventory_bounded(&fs, &denied_file, MAX_ARTIFACT_BYTES),
                Err(InventoryReadError::Operational)
            );
        }
        fs::set_permissions(&denied_file, fs::Permissions::from_mode(0o600))?;
        fs::set_permissions(&valid_file, fs::Permissions::from_mode(0o600))?;

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
