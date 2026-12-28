use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use sha2::{Digest, Sha256};

use super::path::{
    MAX_ENTRIES, MAX_PATH_BYTES, MAX_PATH_COMPONENTS, MAX_PREFIXES, prevalidate_entries,
};
use super::{
    VerifyError, VerifyFileSystem, VerifyMetadata, VerifyOpenedFile, VerifySummary,
    verify_originals, verify_originals_with_fs,
};
use crate::buffer::DropObserver;
use crate::fs::{
    EntryKind, EntryMetadata, FileTimestamps, OpenNoFollowError, PlatformFileIdentity,
};

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> io::Result<Self> {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "veilrag-t17-verify-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn dir_meta(device: u64, inode: u64) -> VerifyMetadata {
    VerifyMetadata {
        entry: EntryMetadata {
            kind: EntryKind::Directory,
            len: 0,
            identity: Some(PlatformFileIdentity { device, inode }),
            timestamps: FileTimestamps::synthetic(10, 0),
        },
        nlink: Some(2),
    }
}

fn file_meta(device: u64, inode: u64, len: u64, nlink: Option<u64>, secs: i64) -> VerifyMetadata {
    VerifyMetadata {
        entry: EntryMetadata {
            kind: EntryKind::File,
            len,
            identity: Some(PlatformFileIdentity { device, inode }),
            timestamps: FileTimestamps::synthetic(secs, 0),
        },
        nlink,
    }
}

fn special_meta(kind: EntryKind, device: u64, inode: u64) -> VerifyMetadata {
    VerifyMetadata {
        entry: EntryMetadata {
            kind,
            len: 0,
            identity: Some(PlatformFileIdentity { device, inode }),
            timestamps: FileTimestamps::synthetic(10, 0),
        },
        nlink: Some(1),
    }
}

enum ReadStep {
    Data(Vec<u8>),
    Interrupted,
    Error(ErrorKind),
    Eof,
    InvalidCount(usize),
}

struct FakeHandleState {
    meta_queue: VecDeque<Result<VerifyMetadata, ErrorKind>>,
    default_meta: Result<VerifyMetadata, ErrorKind>,
    steps: VecDeque<ReadStep>,
    pending: Vec<u8>,
    delivered_bytes: usize,
    read_calls: usize,
    max_requested: usize,
    on_first_read: Option<Box<dyn FnOnce()>>,
}

struct FakeOpenedHandle {
    state: Rc<RefCell<FakeHandleState>>,
}

impl Read for FakeOpenedHandle {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let hook = {
            let mut state = self.state.borrow_mut();
            state.read_calls += 1;
            state.max_requested = state.max_requested.max(buf.len());
            state.on_first_read.take()
        };
        if let Some(hook) = hook {
            hook();
        }
        let mut state = self.state.borrow_mut();
        if state.pending.is_empty() {
            let Some(step) = state.steps.pop_front() else {
                return Ok(0);
            };
            match step {
                ReadStep::Data(data) => state.pending = data,
                ReadStep::Interrupted => return Err(ErrorKind::Interrupted.into()),
                ReadStep::Error(kind) => return Err(kind.into()),
                ReadStep::Eof => return Ok(0),
                ReadStep::InvalidCount(count) => return Ok(count),
            }
        }
        let take = state.pending.len().min(buf.len());
        buf[..take].copy_from_slice(&state.pending[..take]);
        state.pending.drain(..take);
        state.delivered_bytes += take;
        Ok(take)
    }
}

impl VerifyOpenedFile for FakeOpenedHandle {
    fn metadata(&self) -> io::Result<VerifyMetadata> {
        let mut state = self.state.borrow_mut();
        let next = state.meta_queue.pop_front().unwrap_or(state.default_meta);
        next.map_err(io::Error::from)
    }
}

enum OpenPlan {
    Handle(Rc<RefCell<FakeHandleState>>),
    RejectedLink,
    Error(ErrorKind),
}

struct FakeNode {
    meta_queue: VecDeque<Result<VerifyMetadata, ErrorKind>>,
    default_meta: Result<VerifyMetadata, ErrorKind>,
    canon_queue: VecDeque<Result<PathBuf, ErrorKind>>,
    default_canon: Result<PathBuf, ErrorKind>,
    open_queue: VecDeque<OpenPlan>,
    default_open: Option<Vec<u8>>,
    open_calls: usize,
    meta_calls: usize,
    canon_calls: usize,
}

impl FakeNode {
    fn dir(path: &Path, inode: u64) -> Self {
        Self {
            meta_queue: VecDeque::new(),
            default_meta: Ok(dir_meta(1, inode)),
            canon_queue: VecDeque::new(),
            default_canon: Ok(path.to_path_buf()),
            open_queue: VecDeque::new(),
            default_open: None,
            open_calls: 0,
            meta_calls: 0,
            canon_calls: 0,
        }
    }

    fn file(path: &Path, inode: u64, bytes: &[u8]) -> Self {
        Self {
            meta_queue: VecDeque::new(),
            default_meta: Ok(file_meta(1, inode, bytes.len() as u64, Some(1), 10)),
            canon_queue: VecDeque::new(),
            default_canon: Ok(path.to_path_buf()),
            open_queue: VecDeque::new(),
            default_open: Some(bytes.to_vec()),
            open_calls: 0,
            meta_calls: 0,
            canon_calls: 0,
        }
    }

    fn missing() -> Self {
        Self {
            meta_queue: VecDeque::new(),
            default_meta: Err(ErrorKind::NotFound),
            canon_queue: VecDeque::new(),
            default_canon: Err(ErrorKind::NotFound),
            open_queue: VecDeque::new(),
            default_open: None,
            open_calls: 0,
            meta_calls: 0,
            canon_calls: 0,
        }
    }
}

struct FakeFsState {
    identity_supported: bool,
    nodes: BTreeMap<PathBuf, FakeNode>,
    meta_calls_total: usize,
    canon_calls_total: usize,
    open_calls_total: usize,
    scratch_observers: VecDeque<DropObserver>,
}

struct FakeFs {
    state: Rc<RefCell<FakeFsState>>,
}

impl FakeFs {
    fn new() -> Self {
        Self {
            state: Rc::new(RefCell::new(FakeFsState {
                identity_supported: true,
                nodes: BTreeMap::new(),
                meta_calls_total: 0,
                canon_calls_total: 0,
                open_calls_total: 0,
                scratch_observers: VecDeque::new(),
            })),
        }
    }

    fn insert_dir(&self, path: impl AsRef<Path>, inode: u64) {
        let p = path.as_ref().to_path_buf();
        self.state
            .borrow_mut()
            .nodes
            .insert(p.clone(), FakeNode::dir(&p, inode));
    }

    fn insert_file(&self, path: impl AsRef<Path>, inode: u64, bytes: &[u8]) {
        let p = path.as_ref().to_path_buf();
        self.state
            .borrow_mut()
            .nodes
            .insert(p.clone(), FakeNode::file(&p, inode, bytes));
    }

    fn setup_abs_root(&self) {
        self.insert_dir("/", 1);
        self.insert_dir("/root", 2);
    }

    fn set_node_meta(&self, path: impl AsRef<Path>, meta: Result<VerifyMetadata, ErrorKind>) {
        let p = path.as_ref().to_path_buf();
        let mut state = self.state.borrow_mut();
        let node = state.nodes.entry(p).or_insert_with(FakeNode::missing);
        node.default_meta = meta;
    }

    fn push_node_meta(&self, path: impl AsRef<Path>, meta: Result<VerifyMetadata, ErrorKind>) {
        let p = path.as_ref().to_path_buf();
        let mut state = self.state.borrow_mut();
        let node = state.nodes.entry(p).or_insert_with(FakeNode::missing);
        node.meta_queue.push_back(meta);
    }

    fn set_node_canon(&self, path: impl AsRef<Path>, canon: Result<PathBuf, ErrorKind>) {
        let p = path.as_ref().to_path_buf();
        let mut state = self.state.borrow_mut();
        let node = state.nodes.entry(p).or_insert_with(FakeNode::missing);
        node.default_canon = canon;
    }

    fn push_node_canon(&self, path: impl AsRef<Path>, canon: Result<PathBuf, ErrorKind>) {
        let p = path.as_ref().to_path_buf();
        let mut state = self.state.borrow_mut();
        let node = state.nodes.entry(p).or_insert_with(FakeNode::missing);
        node.canon_queue.push_back(canon);
    }

    fn push_open_plan(&self, path: impl AsRef<Path>, plan: OpenPlan) {
        let p = path.as_ref().to_path_buf();
        let mut state = self.state.borrow_mut();
        let node = state.nodes.entry(p).or_insert_with(FakeNode::missing);
        node.open_queue.push_back(plan);
    }

    fn total_calls(&self) -> (usize, usize, usize) {
        let state = self.state.borrow();
        (
            state.meta_calls_total,
            state.canon_calls_total,
            state.open_calls_total,
        )
    }

    fn open_calls(&self, path: impl AsRef<Path>) -> usize {
        self.state
            .borrow()
            .nodes
            .get(path.as_ref())
            .map_or(0, |node| node.open_calls)
    }
}

impl VerifyFileSystem for FakeFs {
    fn identity_supported(&self) -> bool {
        self.state.borrow().identity_supported
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<VerifyMetadata> {
        let mut state = self.state.borrow_mut();
        state.meta_calls_total += 1;
        let Some(node) = state.nodes.get_mut(path) else {
            return Err(ErrorKind::NotFound.into());
        };
        node.meta_calls += 1;
        let next = node.meta_queue.pop_front().unwrap_or(node.default_meta);
        next.map_err(io::Error::from)
    }

    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        let mut state = self.state.borrow_mut();
        state.canon_calls_total += 1;
        let Some(node) = state.nodes.get_mut(path) else {
            return Err(ErrorKind::NotFound.into());
        };
        node.canon_calls += 1;
        let next = node
            .canon_queue
            .pop_front()
            .unwrap_or_else(|| node.default_canon.clone());
        next.map_err(io::Error::from)
    }

    fn open_file_no_follow(
        &self,
        path: &Path,
    ) -> Result<Box<dyn VerifyOpenedFile>, OpenNoFollowError> {
        let mut state = self.state.borrow_mut();
        state.open_calls_total += 1;
        let Some(node) = state.nodes.get_mut(path) else {
            return Err(OpenNoFollowError::Io(ErrorKind::NotFound.into()));
        };
        node.open_calls += 1;
        if let Some(plan) = node.open_queue.pop_front() {
            return match plan {
                OpenPlan::Handle(handle) => Ok(Box::new(FakeOpenedHandle { state: handle })),
                OpenPlan::RejectedLink => Err(OpenNoFollowError::RejectedLink),
                OpenPlan::Error(kind) => Err(OpenNoFollowError::Io(kind.into())),
            };
        }
        let Some(bytes) = node.default_open.clone() else {
            return Err(OpenNoFollowError::Io(ErrorKind::InvalidInput.into()));
        };
        let handle_meta = node.default_meta;
        Ok(Box::new(FakeOpenedHandle {
            state: Rc::new(RefCell::new(FakeHandleState {
                meta_queue: VecDeque::new(),
                default_meta: handle_meta,
                steps: VecDeque::from([ReadStep::Data(bytes), ReadStep::Eof]),
                pending: Vec::new(),
                delivered_bytes: 0,
                read_calls: 0,
                max_requested: 0,
                on_first_read: None,
            })),
        }))
    }

    fn take_scratch_observer(&self) -> Option<DropObserver> {
        self.state.borrow_mut().scratch_observers.pop_front()
    }
}

fn assert_exact_once(summary: VerifySummary, total: usize) {
    assert_eq!(
        summary.matched
            + summary.missing
            + summary.changed
            + summary.unsafe_entries
            + summary.operational,
        total
    );
}

#[test]
fn prevalidation_runs_before_root_access_and_ignores_lying_size_hints() {
    struct LyingIter {
        items: Vec<(&'static str, [u8; 32])>,
        index: usize,
        hint: (usize, Option<usize>),
    }

    impl Iterator for LyingIter {
        type Item = (&'static str, [u8; 32]);

        fn next(&mut self) -> Option<Self::Item> {
            let item = self.items.get(self.index).copied()?;
            self.index += 1;
            Some(item)
        }

        fn size_hint(&self) -> (usize, Option<usize>) {
            self.hint
        }
    }

    let fs = FakeFs::new();

    // Empty iterator claiming many items is rejected without touching root.
    let err = verify_originals_with_fs(
        &fs,
        Path::new("/missing"),
        LyingIter {
            items: Vec::new(),
            index: 0,
            hint: (10, Some(10)),
        },
        16,
    );
    assert_eq!(err, Err(VerifyError::InvalidEntries));
    assert_eq!(fs.total_calls(), (0, 0, 0));

    // Invalid entry on nonexistent root returns InvalidEntries without root access.
    let err = verify_originals_with_fs(&fs, Path::new("/missing"), [("../escape", [0; 32])], 16);
    assert_eq!(err, Err(VerifyError::InvalidEntries));
    assert_eq!(fs.total_calls(), (0, 0, 0));

    // Lying size_hint of (0, Some(0)) still validates and accepts 1 actual item.
    fs.setup_abs_root();
    fs.insert_file("/root/ok.bin", 10, b"raw");
    let summary = verify_originals_with_fs(
        &fs,
        Path::new("/root"),
        LyingIter {
            items: vec![("ok.bin", sha256_bytes(b"raw"))],
            index: 0,
            hint: (0, Some(0)),
        },
        16,
    );
    assert_eq!(
        summary,
        Ok(VerifySummary {
            matched: 1,
            ..VerifySummary::default()
        })
    );

    // Actual item count 10,000 accepted and 10,001 rejected regardless of size_hint.
    let valid_10k: Vec<String> = (0..MAX_ENTRIES).map(|i| format!("f{i}")).collect();
    let refs_10k: Vec<(&str, [u8; 32])> = valid_10k.iter().map(|s| (s.as_str(), [0; 32])).collect();
    assert!(prevalidate_entries(refs_10k).is_ok());

    let invalid_10001: Vec<String> = (0..=MAX_ENTRIES).map(|i| format!("f{i}")).collect();
    let refs_10001: Vec<(&str, [u8; 32])> = invalid_10001
        .iter()
        .map(|s| (s.as_str(), [0; 32]))
        .collect();
    assert_eq!(
        prevalidate_entries(refs_10001),
        Err(VerifyError::InvalidEntries)
    );
}

#[test]
fn portable_path_validation_matches_manifest_rules_and_prefix_cap() {
    let rejected = [
        "",
        "/",
        "/a",
        "a/",
        "a//b",
        ".",
        "..",
        "a/./b",
        "a/../b",
        "a\\b",
        "a\0b",
        "a\tb",
        "a\x7fb",
        "a<b",
        "a>b",
        "a:b",
        "a\"b",
        "a|b",
        "a?b",
        "a*b",
        "a ",
        "a.",
        "con",
        "CON.txt",
        "prn .log",
        "AUX.a.b",
        "nul",
        "conin$.txt",
        "CONOUT$",
        "clock$.dat",
        "com0",
        "COM9.txt",
        "lpt0",
        "lpt9 .bin",
        "COM\u{00B9}",
        "com\u{00B2}.txt",
        "LPT\u{00B3}",
        "com\u{2070}",
        "lpt\u{2074}",
        "COM\u{2079}.md",
    ];
    for path in rejected {
        assert_eq!(
            prevalidate_entries([(path, [0; 32])]),
            Err(VerifyError::InvalidEntries),
            "expected rejection for path {path:?}"
        );
    }

    // Valid edge cases: dotfiles, double-dot prefix, non-reserved names, non-ASCII.
    let accepted = [
        ".env",
        "..a",
        "CON1",
        "com10",
        "LPT11.txt",
        "caf\u{00E9}.bin",
        "sub/noext",
    ];
    for path in accepted {
        assert!(
            prevalidate_entries([(path, [0; 32])]).is_ok(),
            "expected acceptance for path {path:?}"
        );
    }

    // Component cap: 32 accepted, 33 rejected.
    let depth_32 = vec!["d"; MAX_PATH_COMPONENTS].join("/");
    let depth_33 = vec!["d"; MAX_PATH_COMPONENTS + 1].join("/");
    assert!(prevalidate_entries([(depth_32.as_str(), [0; 32])]).is_ok());
    assert_eq!(
        prevalidate_entries([(depth_33.as_str(), [0; 32])]),
        Err(VerifyError::InvalidEntries)
    );

    // Byte cap: 1024 accepted, 1025 rejected (including multibyte UTF-8).
    let exact_1024 = "a".repeat(MAX_PATH_BYTES);
    let over_1025 = "a".repeat(MAX_PATH_BYTES + 1);
    let exact_mb_1024 = "\u{00E9}".repeat(MAX_PATH_BYTES / 2);
    let over_mb_1025 = format!("{exact_mb_1024}a");
    assert!(prevalidate_entries([(exact_1024.as_str(), [0; 32])]).is_ok());
    assert!(prevalidate_entries([(exact_mb_1024.as_str(), [0; 32])]).is_ok());
    assert_eq!(
        prevalidate_entries([(over_1025.as_str(), [0; 32])]),
        Err(VerifyError::InvalidEntries)
    );
    assert_eq!(
        prevalidate_entries([(over_mb_1025.as_str(), [0; 32])]),
        Err(VerifyError::InvalidEntries)
    );

    // Duplicates, ASCII case-fold collisions, and prefix conflicts in both orders.
    let conflict_sets = [
        vec!["a/b", "a/b"],
        vec!["a/b", "A/B"],
        vec!["a", "a/b"],
        vec!["a/b", "a"],
        vec!["A", "a/b"],
        vec!["a/b", "A"],
        vec!["a/b", "A/b/c"],
        vec!["A/b/c", "a/b"],
    ];
    for set in conflict_sets {
        let entries: Vec<(&str, [u8; 32])> = set.iter().map(|p| (*p, [0; 32])).collect();
        assert_eq!(
            prevalidate_entries(entries),
            Err(VerifyError::InvalidEntries),
            "expected conflict rejection for {set:?}"
        );
    }

    // Sibling hyphen vs directory separator and distinct-case parent dirs are accepted.
    assert!(prevalidate_entries([("a", [0; 32]), ("a-b", [0; 32])]).is_ok());
    assert!(prevalidate_entries([("dir/a.txt", [0; 32]), ("Dir/b.txt", [0; 32])]).is_ok());

    // Prefix cap: 49,999 and 50,000 accepted; 50,001 rejected.
    // 1562 paths of 32 components = 49,984 distinct prefixes (with unique first component).
    let mut paths_50k: Vec<String> = Vec::new();
    for i in 0..1_562 {
        let mut parts = vec![format!("g{i}")];
        for j in 0..31 {
            parts.push(format!("d{j}"));
        }
        paths_50k.push(parts.join("/"));
    }
    // Add 15 prefixes -> 49,999.
    paths_50k.push(
        (0..15)
            .map(|j| format!("x{j}"))
            .collect::<Vec<_>>()
            .join("/"),
    );
    let refs_49999: Vec<(&str, [u8; 32])> =
        paths_50k.iter().map(|s| (s.as_str(), [0; 32])).collect();
    assert!(prevalidate_entries(refs_49999).is_ok());

    // Add 1 more distinct leaf -> 50,000.
    paths_50k.push("tail".to_owned());
    assert_eq!(paths_50k.len(), 1_564);
    let refs_50000: Vec<(&str, [u8; 32])> =
        paths_50k.iter().map(|s| (s.as_str(), [0; 32])).collect();
    assert!(prevalidate_entries(refs_50000).is_ok());

    // Add 1 more distinct leaf -> 50,001 (rejected).
    paths_50k.push("overflow".to_owned());
    let refs_50001: Vec<(&str, [u8; 32])> =
        paths_50k.iter().map(|s| (s.as_str(), [0; 32])).collect();
    assert_eq!(
        prevalidate_entries(refs_50001),
        Err(VerifyError::InvalidEntries)
    );
    assert_eq!(MAX_PREFIXES, 50_000);
}

#[test]
fn root_validation_checks_ancestors_trailing_dots_relative_roots_and_identity_support() {
    let entries = [("doc.bin", sha256_bytes(b"ok"))];

    // Empty and NUL roots.
    let fs = FakeFs::new();
    assert_eq!(
        verify_originals_with_fs(&fs, Path::new(""), entries, 16),
        Err(VerifyError::InvalidRoot)
    );
    assert_eq!(
        verify_originals_with_fs(&fs, Path::new("/root\0bad"), entries, 16),
        Err(VerifyError::InvalidRoot)
    );

    // Unavailable reliable platform identity (e.g. Windows simulation) -> Operational.
    fs.setup_abs_root();
    fs.state.borrow_mut().identity_supported = false;
    assert_eq!(
        verify_originals_with_fs(&fs, Path::new("/root"), entries, 16),
        Err(VerifyError::Operational)
    );
    fs.state.borrow_mut().identity_supported = true;

    // Missing, non-dir, linked root and ancestor (including trailing slash, dot, and ..).
    let fs = FakeFs::new();
    fs.insert_dir("/", 1);
    assert_eq!(
        verify_originals_with_fs(&fs, Path::new("/missing"), entries, 16),
        Err(VerifyError::InvalidRoot)
    );
    fs.insert_file("/file_root", 2, b"x");
    assert_eq!(
        verify_originals_with_fs(&fs, Path::new("/file_root"), entries, 16),
        Err(VerifyError::InvalidRoot)
    );
    assert_eq!(
        verify_originals_with_fs(&fs, Path::new("/file_root/"), entries, 16),
        Err(VerifyError::InvalidRoot)
    );
    fs.set_node_meta(
        "/link_root",
        Ok(special_meta(EntryKind::LinkOrReparse, 1, 3)),
    );
    assert_eq!(
        verify_originals_with_fs(&fs, Path::new("/link_root"), entries, 16),
        Err(VerifyError::InvalidRoot)
    );
    assert_eq!(
        verify_originals_with_fs(&fs, Path::new("/link_root/"), entries, 16),
        Err(VerifyError::InvalidRoot)
    );
    assert_eq!(
        verify_originals_with_fs(&fs, Path::new("/link_root/."), entries, 16),
        Err(VerifyError::InvalidRoot)
    );
    assert_eq!(
        verify_originals_with_fs(&fs, Path::new("/link_root/../real"), entries, 16),
        Err(VerifyError::InvalidRoot)
    );

    // Denied, I/O error, and missing identity on root -> Operational.
    fs.set_node_meta("/denied", Err(ErrorKind::PermissionDenied));
    assert_eq!(
        verify_originals_with_fs(&fs, Path::new("/denied"), entries, 16),
        Err(VerifyError::Operational)
    );
    fs.set_node_meta(
        "/no_id",
        Ok(VerifyMetadata {
            entry: EntryMetadata {
                kind: EntryKind::Directory,
                len: 0,
                identity: None,
                timestamps: FileTimestamps::synthetic(1, 0),
            },
            nlink: Some(2),
        }),
    );
    assert_eq!(
        verify_originals_with_fs(&fs, Path::new("/no_id"), entries, 16),
        Err(VerifyError::Operational)
    );

    // Ordinary relative root and trailing `dir/..` where child `dir` is verifiable.
    let fs = FakeFs::new();
    fs.insert_dir("/", 1);
    fs.insert_dir("/work", 2);
    fs.insert_dir("/work/sub", 3);
    fs.insert_dir(".", 2);
    fs.insert_dir("sub", 3);
    fs.set_node_canon("sub", Ok(PathBuf::from("/work/sub")));
    fs.insert_file("/work/sub/doc.bin", 4, b"ok");
    assert_eq!(
        verify_originals_with_fs(&fs, Path::new("sub"), entries, 16),
        Ok(VerifySummary {
            matched: 1,
            ..VerifySummary::default()
        })
    );
    assert_eq!(
        verify_originals_with_fs(&fs, Path::new("sub/."), entries, 16),
        Ok(VerifySummary {
            matched: 1,
            ..VerifySummary::default()
        })
    );

    // Root spelled `/work/sub/..` resolves to `/work`, and child `sub/doc.bin` is not a cycle.
    fs.insert_dir("/work/sub/..", 2);
    fs.set_node_canon("/work/sub/..", Ok(PathBuf::from("/work")));
    let parent_entries = [("sub/doc.bin", sha256_bytes(b"ok"))];
    assert_eq!(
        verify_originals_with_fs(&fs, Path::new("/work/sub/.."), parent_entries, 16),
        Ok(VerifySummary {
            matched: 1,
            ..VerifySummary::default()
        })
    );
}

#[test]
fn raw_bytes_cap_boundaries_interrupted_and_scratch_wipe() {
    let fs = FakeFs::new();
    fs.setup_abs_root();

    // Limit - 1, exact, and + 1 with non-UTF-8 raw bytes and no extension filtering.
    let limit = 8usize;
    let below = [0xFFu8, 0x00, b'\r', b'\n', 0x80, 0xFE, 0x01];
    let exact = [0xAAu8; 8];
    let over = [0xBBu8; 9];

    fs.insert_file("/root/below", 10, &below);
    fs.insert_file("/root/exact.unknown", 11, &exact);
    fs.insert_file("/root/over.exe", 12, &over);

    let wiped_logs = Rc::new(RefCell::new(Vec::<(usize, bool)>::new()));
    for _ in 0..3 {
        let log = Rc::clone(&wiped_logs);
        fs.state
            .borrow_mut()
            .scratch_observers
            .push_back(Box::new(move |bytes: &[u8]| {
                log.borrow_mut()
                    .push((bytes.len(), bytes.iter().all(|b| *b == 0)));
            }));
    }

    let handle_over = Rc::new(RefCell::new(FakeHandleState {
        meta_queue: VecDeque::new(),
        default_meta: Ok(file_meta(1, 12, 9, Some(1), 10)),
        steps: VecDeque::from([
            ReadStep::Interrupted,
            ReadStep::Data(over.to_vec()),
            ReadStep::Data(vec![0xCC; 100]),
        ]),
        pending: Vec::new(),
        delivered_bytes: 0,
        read_calls: 0,
        max_requested: 0,
        on_first_read: None,
    }));
    fs.push_open_plan("/root/over.exe", OpenPlan::Handle(Rc::clone(&handle_over)));

    let summary = verify_originals_with_fs(
        &fs,
        Path::new("/root"),
        [
            ("below", sha256_bytes(&below)),
            ("exact.unknown", sha256_bytes(&exact)),
            ("over.exe", sha256_bytes(&over[..limit])),
        ],
        limit,
    );
    assert_eq!(
        summary,
        Ok(VerifySummary {
            matched: 2,
            changed: 1,
            ..VerifySummary::default()
        })
    );
    assert_eq!(handle_over.borrow().delivered_bytes, limit + 1);
    assert!(handle_over.borrow().max_requested <= limit + 1);
    assert_eq!(fs.open_calls("/root/below"), 1);
    assert_eq!(fs.open_calls("/root/exact.unknown"), 1);
    assert_eq!(fs.open_calls("/root/over.exe"), 1);

    // Every scratch buffer was wiped to all zeros on drop (complete and truncated).
    let logs = wiped_logs.borrow();
    assert_eq!(logs.len(), 3);
    assert!(logs.iter().all(|&(len, zeroed)| len == 8 * 1024 && zeroed));
}

#[test]
fn injected_races_drift_collisions_cycles_and_precedence_over_truncation() {
    let limit = 8usize;

    // 1. Same-file length drift and timestamp drift -> changed even if digest matches.
    let fs = FakeFs::new();
    fs.setup_abs_root();
    fs.insert_file("/root/time_drift", 10, b"same");
    fs.push_node_meta("/root/time_drift", Ok(file_meta(1, 10, 4, Some(1), 10)));
    fs.push_node_meta("/root/time_drift", Ok(file_meta(1, 10, 4, Some(1), 11)));
    assert_eq!(
        verify_originals_with_fs(
            &fs,
            Path::new("/root"),
            [("time_drift", sha256_bytes(b"same"))],
            limit,
        ),
        Ok(VerifySummary {
            changed: 1,
            ..VerifySummary::default()
        })
    );

    // 2. Unexplained short read -> operational.
    let fs = FakeFs::new();
    fs.setup_abs_root();
    fs.insert_file("/root/short", 10, b"abcdef");
    fs.push_open_plan(
        "/root/short",
        OpenPlan::Handle(Rc::new(RefCell::new(FakeHandleState {
            meta_queue: VecDeque::new(),
            default_meta: Ok(file_meta(1, 10, 6, Some(1), 10)),
            steps: VecDeque::from([ReadStep::Data(b"abc".to_vec()), ReadStep::Eof]),
            pending: Vec::new(),
            delivered_bytes: 0,
            read_calls: 0,
            max_requested: 0,
            on_first_read: None,
        }))),
    );
    assert_eq!(
        verify_originals_with_fs(
            &fs,
            Path::new("/root"),
            [("short", sha256_bytes(b"abcdef"))],
            limit,
        ),
        Ok(VerifySummary {
            operational: 1,
            ..VerifySummary::default()
        })
    );

    // 3. Invalid read count (> requested) -> operational.
    let fs = FakeFs::new();
    fs.setup_abs_root();
    fs.insert_file("/root/badcount", 10, b"abcdef");
    fs.push_open_plan(
        "/root/badcount",
        OpenPlan::Handle(Rc::new(RefCell::new(FakeHandleState {
            meta_queue: VecDeque::new(),
            default_meta: Ok(file_meta(1, 10, 6, Some(1), 10)),
            steps: VecDeque::from([ReadStep::InvalidCount(999)]),
            pending: Vec::new(),
            delivered_bytes: 0,
            read_calls: 0,
            max_requested: 0,
            on_first_read: None,
        }))),
    );
    assert_eq!(
        verify_originals_with_fs(
            &fs,
            Path::new("/root"),
            [("badcount", sha256_bytes(b"abcdef"))],
            limit,
        ),
        Ok(VerifySummary {
            operational: 1,
            ..VerifySummary::default()
        })
    );

    // 4. Higher failure takes precedence over truncation:
    //    (a) overcap + post-handle metadata I/O error -> operational
    //    (b) overcap + post-path identity swap -> unsafe_entries
    //    (c) overcap + post-path vanished -> unsafe_entries
    //    (d) overcap + same-file length growth (10->11) -> changed
    let fs = FakeFs::new();
    fs.setup_abs_root();
    fs.insert_file("/root/over_io", 10, b"123456789");
    fs.push_open_plan(
        "/root/over_io",
        OpenPlan::Handle(Rc::new(RefCell::new(FakeHandleState {
            meta_queue: VecDeque::from([
                Ok(file_meta(1, 10, 9, Some(1), 10)),
                Err(ErrorKind::PermissionDenied),
            ]),
            default_meta: Err(ErrorKind::PermissionDenied),
            steps: VecDeque::from([ReadStep::Data(b"123456789".to_vec())]),
            pending: Vec::new(),
            delivered_bytes: 0,
            read_calls: 0,
            max_requested: 0,
            on_first_read: None,
        }))),
    );

    fs.insert_file("/root/over_swap", 11, b"123456789");
    fs.push_node_meta("/root/over_swap", Ok(file_meta(1, 11, 9, Some(1), 10)));
    fs.push_node_meta("/root/over_swap", Ok(file_meta(1, 99, 9, Some(1), 10)));

    fs.insert_file("/root/over_gone", 12, b"123456789");
    fs.push_node_meta("/root/over_gone", Ok(file_meta(1, 12, 9, Some(1), 10)));
    fs.push_node_meta("/root/over_gone", Err(ErrorKind::NotFound));

    fs.insert_file("/root/over_grow", 13, b"123456789");
    fs.push_node_meta("/root/over_grow", Ok(file_meta(1, 13, 8, Some(1), 10)));
    fs.push_node_meta("/root/over_grow", Ok(file_meta(1, 13, 9, Some(1), 11)));
    fs.push_open_plan(
        "/root/over_grow",
        OpenPlan::Handle(Rc::new(RefCell::new(FakeHandleState {
            meta_queue: VecDeque::from([
                Ok(file_meta(1, 13, 8, Some(1), 10)),
                Ok(file_meta(1, 13, 9, Some(1), 11)),
            ]),
            default_meta: Ok(file_meta(1, 13, 9, Some(1), 11)),
            steps: VecDeque::from([ReadStep::Data(b"123456789".to_vec())]),
            pending: Vec::new(),
            delivered_bytes: 0,
            read_calls: 0,
            max_requested: 0,
            on_first_read: None,
        }))),
    );

    let summary = verify_originals_with_fs(
        &fs,
        Path::new("/root"),
        [
            ("over_io", [0; 32]),
            ("over_swap", [0; 32]),
            ("over_gone", [0; 32]),
            ("over_grow", [0; 32]),
        ],
        limit,
    );
    assert_eq!(
        summary,
        Ok(VerifySummary {
            changed: 1,
            unsafe_entries: 2,
            operational: 1,
            ..VerifySummary::default()
        })
    );

    // 5. Native identity collision retroactively marks BOTH leaves unsafe (no unverified match).
    let fs = FakeFs::new();
    fs.setup_abs_root();
    fs.insert_file("/root/caf\u{00E9}.bin", 50, b"data");
    fs.insert_file("/root/CAF\u{00C9}.bin", 50, b"data");
    let summary = verify_originals_with_fs(
        &fs,
        Path::new("/root"),
        [
            ("caf\u{00E9}.bin", sha256_bytes(b"data")),
            ("CAF\u{00C9}.bin", sha256_bytes(b"data")),
        ],
        limit,
    );
    assert_eq!(
        summary,
        Ok(VerifySummary {
            unsafe_entries: 2,
            ..VerifySummary::default()
        })
    );

    // 6. Native directory identity collision retroactively marks entries under both dirs unsafe.
    let fs = FakeFs::new();
    fs.setup_abs_root();
    fs.insert_dir("/root/d1", 60);
    fs.insert_file("/root/d1/a", 61, b"a");
    fs.insert_dir("/root/d2", 60);
    fs.insert_file("/root/d2/b", 62, b"b");
    fs.insert_file("/root/clean", 63, b"c");
    let summary = verify_originals_with_fs(
        &fs,
        Path::new("/root"),
        [
            ("d1/a", sha256_bytes(b"a")),
            ("d2/b", sha256_bytes(b"b")),
            ("clean", sha256_bytes(b"c")),
        ],
        limit,
    );
    assert_eq!(
        summary,
        Ok(VerifySummary {
            matched: 1,
            unsafe_entries: 2,
            ..VerifySummary::default()
        })
    );

    // 7. Cycle to root, direct subdir cycle leaves sibling intact, dir leaf,
    //    non-dir intermediate, special, ELOOP on open, open error, read error,
    //    missing nlink, nlink=0, unexplained over-length truncated read,
    //    post-read canonical escape on leaf and dir, and sibling dir drift.
    let fs = FakeFs::new();
    fs.setup_abs_root();
    fs.insert_dir("/root/cycle", 2);
    fs.insert_dir("/root/d_ok", 68);
    fs.insert_file("/root/d_ok/ok", 69, b"ok");
    fs.insert_dir("/root/d_ok/loop", 68);
    fs.insert_dir("/root/dirleaf", 70);
    fs.insert_file("/root/nondir", 71, b"x");
    fs.set_node_meta("/root/fifo", Ok(special_meta(EntryKind::Special, 1, 72)));
    fs.insert_file("/root/eloop", 73, b"x");
    fs.push_open_plan("/root/eloop", OpenPlan::RejectedLink);
    fs.insert_file("/root/open_denied", 80, b"x");
    fs.push_open_plan(
        "/root/open_denied",
        OpenPlan::Error(ErrorKind::PermissionDenied),
    );
    fs.insert_file("/root/read_err", 81, b"123456789");
    fs.push_open_plan(
        "/root/read_err",
        OpenPlan::Handle(Rc::new(RefCell::new(FakeHandleState {
            meta_queue: VecDeque::new(),
            default_meta: Ok(file_meta(1, 81, 9, Some(1), 10)),
            steps: VecDeque::from([ReadStep::Error(ErrorKind::Other)]),
            pending: Vec::new(),
            delivered_bytes: 0,
            read_calls: 0,
            max_requested: 0,
            on_first_read: None,
        }))),
    );
    fs.set_node_meta("/root/nlink_none", Ok(file_meta(1, 82, 1, None, 10)));
    fs.set_node_canon("/root/nlink_none", Ok(PathBuf::from("/root/nlink_none")));
    fs.set_node_meta("/root/nlink_zero", Ok(file_meta(1, 83, 1, Some(0), 10)));
    fs.set_node_canon("/root/nlink_zero", Ok(PathBuf::from("/root/nlink_zero")));
    fs.insert_file("/root/unexplained_over", 84, b"123456789");
    fs.set_node_meta(
        "/root/unexplained_over",
        Ok(file_meta(1, 84, 5, Some(1), 10)),
    );
    fs.insert_file("/root/escape", 74, b"x");
    fs.set_node_canon("/root/escape", Ok(PathBuf::from("/outside/escape")));
    fs.insert_file("/root/post_escape", 85, b"x");
    fs.push_node_canon("/root/post_escape", Ok(PathBuf::from("/root/post_escape")));
    fs.push_node_canon(
        "/root/post_escape",
        Ok(PathBuf::from("/outside/post_escape")),
    );
    fs.insert_file("/root/missing_leaf", 75, b"x");
    fs.set_node_meta("/root/missing_leaf", Err(ErrorKind::NotFound));
    fs.insert_dir("/root/drift_dir", 86);
    fs.insert_file("/root/drift_dir/a", 87, b"a");
    fs.insert_file("/root/drift_dir/b", 88, b"b");
    // drift_dir succeeds for a (pre + post), then swaps inode for b.
    fs.push_node_meta("/root/drift_dir", Ok(dir_meta(1, 86)));
    fs.push_node_meta("/root/drift_dir", Ok(dir_meta(1, 86)));
    fs.push_node_meta("/root/drift_dir", Ok(dir_meta(1, 99)));
    fs.insert_file("/root/sibling_ok", 76, b"ok");
    let summary = verify_originals_with_fs(
        &fs,
        Path::new("/root"),
        [
            ("cycle/x", [0; 32]),
            ("d_ok/ok", sha256_bytes(b"ok")),
            ("d_ok/loop/x", [0; 32]),
            ("dirleaf", [0; 32]),
            ("nondir/x", [0; 32]),
            ("fifo", [0; 32]),
            ("eloop", [0; 32]),
            ("open_denied", [0; 32]),
            ("read_err", [0; 32]),
            ("nlink_none", [0; 32]),
            ("nlink_zero", [0; 32]),
            ("unexplained_over", [0; 32]),
            ("escape", [0; 32]),
            ("post_escape", [0; 32]),
            ("missing_leaf", [0; 32]),
            ("missing_dir/x", [0; 32]),
            ("drift_dir/a", sha256_bytes(b"a")),
            ("drift_dir/b", sha256_bytes(b"b")),
            ("sibling_ok", sha256_bytes(b"ok")),
        ],
        limit,
    );
    assert_eq!(
        summary,
        Ok(VerifySummary {
            matched: 2,
            missing: 2,
            unsafe_entries: 11,
            operational: 4,
            ..VerifySummary::default()
        })
    );
    assert_exact_once(summary.unwrap_or_default(), 19);

    // 8. Leaf and directory sharing the same native identity collide retroactively in both orders.
    for order in [
        vec![("leaf_file", [0; 32]), ("dir_alias/child", [0; 32])],
        vec![("dir_alias/child", [0; 32]), ("leaf_file", [0; 32])],
    ] {
        let fs = FakeFs::new();
        fs.setup_abs_root();
        fs.insert_file("/root/leaf_file", 90, b"data");
        fs.insert_dir("/root/dir_alias", 90);
        fs.insert_file("/root/dir_alias/child", 91, b"child");
        let summary = verify_originals_with_fs(
            &fs,
            Path::new("/root"),
            [
                (
                    order[0].0,
                    sha256_bytes(if order[0].0 == "leaf_file" {
                        b"data"
                    } else {
                        b"child"
                    }),
                ),
                (
                    order[1].0,
                    sha256_bytes(if order[1].0 == "leaf_file" {
                        b"data"
                    } else {
                        b"child"
                    }),
                ),
            ],
            limit,
        );
        assert_eq!(
            summary,
            Ok(VerifySummary {
                unsafe_entries: 2,
                ..VerifySummary::default()
            })
        );
    }
}

#[test]
fn directory_identity_collisions_poison_existing_and_future_entries_in_all_orders() {
    let limit = 16usize;

    // A/B/A: a later entry under the first-observed prefix remains unsafe,
    // while an independent sibling directory stays matched.
    let fs = FakeFs::new();
    fs.setup_abs_root();
    fs.insert_dir("/root/a", 50);
    fs.insert_dir("/root/b", 50);
    fs.insert_dir("/root/c", 60);
    fs.insert_file("/root/a/one", 51, b"one");
    fs.insert_file("/root/b/two", 52, b"two");
    fs.insert_file("/root/a/three", 53, b"three");
    fs.insert_file("/root/c/four", 61, b"four");
    let summary = verify_originals_with_fs(
        &fs,
        Path::new("/root"),
        [
            ("a/one", sha256_bytes(b"one")),
            ("b/two", sha256_bytes(b"two")),
            ("a/three", sha256_bytes(b"three")),
            ("c/four", sha256_bytes(b"four")),
        ],
        limit,
    );
    assert_eq!(
        summary,
        Ok(VerifySummary {
            matched: 1,
            unsafe_entries: 3,
            ..VerifySummary::default()
        })
    );
    assert_exact_once(summary.unwrap_or_default(), 4);

    // A prefix group larger than two poisons every member and later entries
    // under all earlier members without touching an independent sibling.
    let fs = FakeFs::new();
    fs.setup_abs_root();
    fs.insert_dir("/root/a", 70);
    fs.insert_dir("/root/b", 70);
    fs.insert_dir("/root/c", 70);
    fs.insert_dir("/root/d", 80);
    fs.insert_file("/root/a/x", 71, b"ax");
    fs.insert_file("/root/b/y", 72, b"by");
    fs.insert_file("/root/c/z", 73, b"cz");
    fs.insert_file("/root/a/w", 74, b"aw");
    fs.insert_file("/root/b/v", 75, b"bv");
    fs.insert_file("/root/d/ok", 81, b"ok");
    let summary = verify_originals_with_fs(
        &fs,
        Path::new("/root"),
        [
            ("a/x", sha256_bytes(b"ax")),
            ("b/y", sha256_bytes(b"by")),
            ("c/z", sha256_bytes(b"cz")),
            ("a/w", sha256_bytes(b"aw")),
            ("b/v", sha256_bytes(b"bv")),
            ("d/ok", sha256_bytes(b"ok")),
        ],
        limit,
    );
    assert_eq!(
        summary,
        Ok(VerifySummary {
            matched: 1,
            unsafe_entries: 5,
            ..VerifySummary::default()
        })
    );
    assert_exact_once(summary.unwrap_or_default(), 6);

    // Drifted identities for the same prefix poison entries before, during,
    // and after the drift while preserving an independent sibling.
    let fs = FakeFs::new();
    fs.setup_abs_root();
    fs.insert_dir("/root/p", 90);
    fs.insert_file("/root/p/first", 91, b"first");
    fs.insert_file("/root/p/second", 92, b"second");
    fs.insert_file("/root/p/third", 93, b"third");
    fs.insert_dir("/root/s", 100);
    fs.insert_file("/root/s/ok", 101, b"ok");
    fs.push_node_meta("/root/p", Ok(dir_meta(1, 90)));
    fs.push_node_meta("/root/p", Ok(dir_meta(1, 90)));
    fs.push_node_meta("/root/p", Ok(dir_meta(1, 95)));
    let summary = verify_originals_with_fs(
        &fs,
        Path::new("/root"),
        [
            ("p/first", sha256_bytes(b"first")),
            ("p/second", sha256_bytes(b"second")),
            ("p/third", sha256_bytes(b"third")),
            ("s/ok", sha256_bytes(b"ok")),
        ],
        limit,
    );
    assert_eq!(
        summary,
        Ok(VerifySummary {
            matched: 1,
            unsafe_entries: 3,
            ..VerifySummary::default()
        })
    );
    assert_exact_once(summary.unwrap_or_default(), 4);
}

#[test]
fn loss_of_shared_root_invalidates_further_resolution() {
    let fs = FakeFs::new();
    fs.setup_abs_root();
    fs.insert_file("/root/first", 10, b"one");
    fs.insert_file("/root/second", 11, b"two");
    fs.insert_file("/root/third", 12, b"three");

    let fs_state = Rc::clone(&fs.state);
    let handle = Rc::new(RefCell::new(FakeHandleState {
        meta_queue: VecDeque::new(),
        default_meta: Ok(file_meta(1, 10, 3, Some(1), 10)),
        steps: VecDeque::from([ReadStep::Data(b"one".to_vec()), ReadStep::Eof]),
        pending: Vec::new(),
        delivered_bytes: 0,
        read_calls: 0,
        max_requested: 0,
        on_first_read: Some(Box::new(move || {
            // Simulate shared root being replaced mid-read.
            if let Some(root_node) = fs_state.borrow_mut().nodes.get_mut(Path::new("/root")) {
                root_node.default_meta = Ok(dir_meta(1, 999));
            }
        })),
    }));
    fs.push_open_plan("/root/first", OpenPlan::Handle(handle));

    let summary = verify_originals_with_fs(
        &fs,
        Path::new("/root"),
        [
            ("first", sha256_bytes(b"one")),
            ("second", sha256_bytes(b"two")),
            ("third", sha256_bytes(b"three")),
        ],
        16,
    );
    assert_eq!(
        summary,
        Ok(VerifySummary {
            unsafe_entries: 3,
            ..VerifySummary::default()
        })
    );
    assert_eq!(fs.open_calls("/root/second"), 0);
    assert_eq!(fs.open_calls("/root/third"), 0);
}

#[test]
fn privacy_safe_error_formatting_and_no_directory_enumeration() {
    for err in [
        VerifyError::InvalidEntries,
        VerifyError::InvalidRoot,
        VerifyError::Operational,
    ] {
        let debug = format!("{err:?}");
        let display = format!("{err}");
        assert!(!debug.contains('/'));
        assert!(!display.contains('/'));
    }
}

#[cfg(unix)]
#[test]
fn real_filesystem_roundtrip_links_hardlinks_extra_and_no_writes() -> io::Result<()> {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new("real-fs")?;
    let root = temp.path().join("source");
    let sub = root.join("nested");
    let outside = temp.path().join("outside");
    fs::create_dir_all(&sub)?;
    fs::create_dir_all(&outside)?;

    let clean_bytes = b"hello\r\n\xFF\xFE\x00world";
    let changed_bytes = b"modified";
    let hardlink_bytes = b"linked";
    fs::write(root.join("clean.bin"), clean_bytes)?;
    fs::write(sub.join("changed.txt"), changed_bytes)?;
    fs::write(root.join("extra_unlisted.txt"), b"ignored")?;
    fs::write(root.join("hard_a"), hardlink_bytes)?;
    fs::hard_link(root.join("hard_a"), root.join("hard_b"))?;
    fs::write(outside.join("secret.txt"), b"outside")?;
    symlink(outside.join("secret.txt"), root.join("sym_leaf"))?;
    symlink(&outside, root.join("sym_dir"))?;
    fs::create_dir(root.join("dir_leaf"))?;
    fs::write(root.join("regular_parent"), b"not-a-dir")?;

    let linked_root = temp.path().join("linked_root");
    symlink(&root, &linked_root)?;
    let link_parent = temp.path().join("link_parent");
    symlink(&root, &link_parent)?;
    assert_eq!(
        verify_originals(
            &link_parent.join("nested"),
            [("changed.txt", sha256_bytes(changed_bytes))]
        ),
        Err(VerifyError::InvalidRoot)
    );
    assert_eq!(
        verify_originals(&linked_root, [("clean.bin", sha256_bytes(clean_bytes))]),
        Err(VerifyError::InvalidRoot)
    );
    // Real trailing separator and trailing dot on a valid directory are accepted.
    assert_eq!(
        verify_originals(
            &PathBuf::from(format!("{}/", root.display())),
            [("clean.bin", sha256_bytes(clean_bytes))]
        ),
        Ok(VerifySummary {
            matched: 1,
            ..VerifySummary::default()
        })
    );
    assert_eq!(
        verify_originals(&root.join("."), [("clean.bin", sha256_bytes(clean_bytes))]),
        Ok(VerifySummary {
            matched: 1,
            ..VerifySummary::default()
        })
    );
    let linked_root_slash = PathBuf::from(format!("{}/", linked_root.display()));
    assert_eq!(
        verify_originals(
            &linked_root_slash,
            [("clean.bin", sha256_bytes(clean_bytes))]
        ),
        Err(VerifyError::InvalidRoot)
    );
    let linked_root_dot = linked_root.join(".");
    assert_eq!(
        verify_originals(&linked_root_dot, [("clean.bin", sha256_bytes(clean_bytes))]),
        Err(VerifyError::InvalidRoot)
    );
    assert_eq!(
        verify_originals(
            &linked_root.join("..").join("source"),
            [("clean.bin", sha256_bytes(clean_bytes))]
        ),
        Err(VerifyError::InvalidRoot)
    );

    let before_entries = fs::read_dir(&root)?.count();
    let summary = verify_originals(
        &root,
        [
            ("clean.bin", sha256_bytes(clean_bytes)),
            ("nested/changed.txt", sha256_bytes(b"original")),
            ("missing.txt", [0; 32]),
            ("absent_dir/file.txt", [0; 32]),
            ("hard_a", sha256_bytes(hardlink_bytes)),
            ("sym_leaf", sha256_bytes(b"outside")),
            ("sym_dir/secret.txt", sha256_bytes(b"outside")),
            ("dir_leaf", [0; 32]),
            ("regular_parent/child", [0; 32]),
        ],
    );
    let after_entries = fs::read_dir(&root)?.count();
    assert_eq!(before_entries, after_entries);
    assert_eq!(fs::read(root.join("clean.bin"))?, clean_bytes);
    assert_eq!(
        summary,
        Ok(VerifySummary {
            matched: 1,
            missing: 2,
            changed: 1,
            unsafe_entries: 5,
            operational: 0,
        })
    );

    Ok(())
}
