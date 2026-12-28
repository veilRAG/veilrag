#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::cell::Cell;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use sha2::{Digest, Sha256};
use veilrag_extract::{VerifyError, VerifySummary, verify_originals};

const MAX_FILE_BYTES: usize = 10 * 1024 * 1024;
const MAX_DOCUMENTS: usize = 10_000;

static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

struct TestDir {
    base: PathBuf,
}

impl TestDir {
    fn new() -> Result<Self, Box<dyn Error>> {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "veilrag-t17-verify-test-{}-{id}",
            std::process::id()
        ));
        if base.exists() {
            let _ = fs::remove_dir_all(&base);
        }
        fs::create_dir_all(&base)?;
        Ok(Self { base })
    }

    fn base(&self) -> &Path {
        &self.base
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.base.join(relative)
    }

    fn create_dir(&self, relative: &str) -> Result<PathBuf, Box<dyn Error>> {
        let path = self.path(relative);
        fs::create_dir_all(&path)?;
        Ok(path)
    }

    fn write(&self, relative: &str, bytes: &[u8]) -> Result<PathBuf, Box<dyn Error>> {
        let path = self.path(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, bytes)?;
        Ok(path)
    }

    fn write_nested(
        &self,
        root: &Path,
        components: &[String],
        bytes: &[u8],
    ) -> Result<PathBuf, Box<dyn Error>> {
        let mut relative = PathBuf::new();
        for component in components {
            relative.push(component);
        }
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, bytes)?;
        Ok(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

fn hex_to_digest(hex: &str) -> Result<[u8; 32], Box<dyn Error>> {
    if hex.len() != 64 {
        return Err("expected a 64-character SHA-256 hex digest".into());
    }
    let mut digest = [0u8; 32];
    for (index, slot) in digest.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)?;
    }
    Ok(digest)
}

fn digest_to_hex(digest: [u8; 32]) -> String {
    let mut rendered = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut rendered, "{byte:02x}");
    }
    rendered
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExpectedSummary {
    matched: usize,
    missing: usize,
    changed: usize,
    unsafe_entries: usize,
    operational: usize,
}

fn expect_ok(
    result: Result<VerifySummary, VerifyError>,
    case: &str,
) -> Result<VerifySummary, Box<dyn Error>> {
    match result {
        Ok(summary) => Ok(summary),
        Err(error) => Err(format!("case={case}: expected Ok summary, got Err({error:?})").into()),
    }
}

fn expect_error(
    result: Result<VerifySummary, VerifyError>,
    expected: VerifyError,
    case: &str,
) -> Result<(), Box<dyn Error>> {
    match result {
        Err(actual) if actual == expected => Ok(()),
        Err(actual) => {
            Err(format!("case={case}: expected Err({expected:?}), got Err({actual:?})").into())
        }
        Ok(summary) => {
            Err(format!("case={case}: expected Err({expected:?}), got Ok({summary:?})").into())
        }
    }
}

fn check_summary(
    result: Result<VerifySummary, VerifyError>,
    expected: ExpectedSummary,
    case: &str,
) -> Result<(), Box<dyn Error>> {
    let summary = expect_ok(result, case)?;
    let actual = ExpectedSummary {
        matched: summary.matched,
        missing: summary.missing,
        changed: summary.changed,
        unsafe_entries: summary.unsafe_entries,
        operational: summary.operational,
    };
    if actual != expected {
        return Err(format!("case={case}: expected {expected:?}, got {actual:?}").into());
    }
    Ok(())
}

fn assert_marker_absent(rendered: &str, marker: &str, case: &str) {
    assert!(!marker.is_empty(), "case={case}: empty marker is invalid");
    assert!(
        !rendered.contains(marker),
        "case={case}: collected diagnostics disclosed a sensitive marker"
    );
}

#[derive(Debug, PartialEq, Eq)]
struct SnapshotEntry {
    relative: String,
    kind: &'static str,
    #[cfg(unix)]
    mode: u32,
    link_target: Option<String>,
    bytes: Option<Vec<u8>>,
}

fn snapshot_tree(base: &Path) -> Result<Vec<SnapshotEntry>, Box<dyn Error>> {
    let mut snapshot = Vec::new();
    snapshot_directory(base, base, &mut snapshot)?;
    snapshot.sort_by(|left, right| left.relative.cmp(&right.relative));
    Ok(snapshot)
}

fn snapshot_directory(
    base: &Path,
    directory: &Path,
    snapshot: &mut Vec<SnapshotEntry>,
) -> Result<(), Box<dyn Error>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(directory)? {
        names.push(entry?.file_name());
    }
    names.sort();

    for name in names {
        let path = directory.join(&name);
        let relative = path
            .strip_prefix(base)?
            .to_str()
            .ok_or("test fixture contains a non-UTF-8 relative path")?
            .to_owned();
        let metadata = fs::symlink_metadata(&path)?;
        let file_type = metadata.file_type();
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode() & 0o7777
        };
        let (kind, link_target, bytes) = if file_type.is_symlink() {
            let target = fs::read_link(&path)?;
            let target = target
                .to_str()
                .ok_or("test fixture contains a non-UTF-8 symlink target")?
                .to_owned();
            ("symlink", Some(target), None)
        } else if file_type.is_dir() {
            ("dir", None, None)
        } else if file_type.is_file() {
            ("file", None, Some(fs::read(&path)?))
        } else {
            ("special", None, None)
        };
        snapshot.push(SnapshotEntry {
            relative,
            kind,
            #[cfg(unix)]
            mode,
            link_target,
            bytes,
        });
        if file_type.is_dir() {
            snapshot_directory(base, &path, snapshot)?;
        }
    }
    Ok(())
}

fn write_repeated_file(path: &Path, len: usize) -> Result<[u8; 32], Box<dyn Error>> {
    let bytes = vec![0xA5u8; len];
    let digest = sha256_bytes(&bytes);
    fs::write(path, &bytes)?;
    Ok(digest)
}

struct LyingHintIter<'a> {
    paths: &'a [String],
    index: usize,
    yielded: Rc<Cell<usize>>,
}

impl<'a> LyingHintIter<'a> {
    fn new(paths: &'a [String]) -> (Self, Rc<Cell<usize>>) {
        let yielded = Rc::new(Cell::new(0));
        (
            Self {
                paths,
                index: 0,
                yielded: Rc::clone(&yielded),
            },
            yielded,
        )
    }
}

impl<'a> Iterator for LyingHintIter<'a> {
    type Item = (&'a str, [u8; 32]);

    fn next(&mut self) -> Option<Self::Item> {
        let paths: &'a [String] = self.paths;
        let path = paths.get(self.index)?;
        self.index += 1;
        self.yielded.set(self.yielded.get() + 1);
        Some((path.as_str(), [0u8; 32]))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        // Deliberately understates both the remaining items and the total.
        (0, Some(1))
    }
}

#[cfg(unix)]
struct ModeGuard {
    path: PathBuf,
    original_mode: u32,
}

#[cfg(unix)]
impl ModeGuard {
    fn new(path: &Path) -> Result<Self, Box<dyn Error>> {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::symlink_metadata(path)?;
        let original_mode = metadata.permissions().mode() & 0o7777;
        fs::set_permissions(path, fs::Permissions::from_mode(0o000))?;
        Ok(Self {
            path: path.to_path_buf(),
            original_mode,
        })
    }
}

#[cfg(unix)]
impl Drop for ModeGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.original_mode));
    }
}

fn assert_frozen_traits<T: std::fmt::Debug + Clone + Copy + PartialEq + Eq>() {}

#[test]
fn t17_1_public_types_implement_frozen_traits() {
    assert_frozen_traits::<VerifySummary>();
    assert_frozen_traits::<VerifyError>();

    let errors = [
        VerifyError::InvalidEntries,
        VerifyError::InvalidRoot,
        VerifyError::Operational,
    ];
    assert_ne!(errors[0], errors[1]);
    assert_ne!(errors[1], errors[2]);
    assert_ne!(errors[0], errors[2]);
    for error in errors {
        let copied = error;
        assert_eq!(error, copied);
        assert_eq!(error.clone(), copied);
        assert!(!format!("{error:?}").is_empty());
    }
}

#[test]
fn t17_1_literal_independent_sha256_vectors() -> Result<(), Box<dyn Error>> {
    const MULTIBYTE: &str = "niño € 水\r\n";
    let cases: [(&str, &[u8], &str); 4] = [
        (
            "empty.txt",
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "crlf.txt",
            b"line one\r\nline two\r\n",
            "6612d9c94c2da8d2544e1188348fc7baf717ffff1bacde51929a166404a41ffc",
        ),
        (
            "multibyte.txt",
            MULTIBYTE.as_bytes(),
            "3cc8cc507ab519727a1e5c88dad87a3481e54fbe4a6063b71bb827c49133ccd9",
        ),
        (
            "binary.bin",
            b"\x00\x01\x7f\x80\xff\x00\xfe",
            "343d584c5364d3ada15cea9b2cb2ec38000e5a8a68e445bcffd4c21acfddc0dc",
        ),
    ];

    let dir = TestDir::new()?;
    let root = dir.create_dir("root")?;
    let mut entries = Vec::new();
    for (name, bytes, hex) in cases {
        dir.write(&format!("root/{name}"), bytes)?;
        let digest = hex_to_digest(hex)?;
        assert_eq!(sha256_bytes(bytes), digest, "case={name}");
        entries.push((name, digest));
    }

    check_summary(
        verify_originals(&root, entries),
        ExpectedSummary {
            matched: 4,
            missing: 0,
            changed: 0,
            unsafe_entries: 0,
            operational: 0,
        },
        "literal_vectors",
    )
}

#[test]
fn t17_1_equal_length_mutations_missing_paths_and_extras() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    let root = dir.create_dir("root")?;

    let safe = b"safe contents\n";
    let original_a = b"mutation-AAAA";
    let mutated_a = b"mutation-BBBB";
    let original_b = b"zebra-12345";
    let mutated_b = b"zebra-92345";
    assert_eq!(original_a.len(), mutated_a.len());
    assert_eq!(original_b.len(), mutated_b.len());

    dir.write("root/safe.txt", safe)?;
    dir.write("root/changed_a.txt", mutated_a)?;
    dir.write("root/nested/changed_b.txt", mutated_b)?;
    dir.create_dir("root/present")?;
    dir.write(
        "root/present/other.txt",
        b"unrelated sibling in present dir",
    )?;
    dir.write("root/unlisted_extra.txt", b"extra file outside inventory")?;
    dir.write("root/extra_dir/ignored.bin", b"extra nested file")?;

    let entries = [
        ("safe.txt", sha256_bytes(safe)),
        ("changed_a.txt", sha256_bytes(original_a)),
        ("nested/changed_b.txt", sha256_bytes(original_b)),
        ("absent_parent/leaf.txt", [0x11u8; 32]),
        ("present/missing_leaf.txt", [0x22u8; 32]),
        ("missing_root_leaf.txt", [0x33u8; 32]),
    ];

    check_summary(
        verify_originals(&root, entries),
        ExpectedSummary {
            matched: 1,
            missing: 3,
            changed: 2,
            unsafe_entries: 0,
            operational: 0,
        },
        "mutations_missing_extras",
    )
}

#[test]
fn t17_1_original_byte_cap_minus_one_exact_and_plus_one() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    let root = dir.create_dir("root")?;

    let below = write_repeated_file(&root.join("below.bin"), MAX_FILE_BYTES - 1)?;
    let exact = write_repeated_file(&root.join("exact.bin"), MAX_FILE_BYTES)?;
    let above = write_repeated_file(&root.join("above.bin"), MAX_FILE_BYTES + 1)?;

    let entries = [
        ("below.bin", below),
        ("exact.bin", exact),
        ("above.bin", above),
    ];
    check_summary(
        verify_originals(&root, entries),
        ExpectedSummary {
            matched: 2,
            missing: 0,
            changed: 1,
            unsafe_entries: 0,
            operational: 0,
        },
        "byte_cap",
    )
}

#[test]
fn t17_1_prevalidates_entire_manifest_before_root_access() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    let missing_root = dir.path("missing-root-for-prevalidation");
    let digest = [0x44u8; 32];

    expect_error(
        verify_originals(&missing_root, std::iter::empty::<(&str, [u8; 32])>()),
        VerifyError::InvalidEntries,
        "empty_entries_before_root",
    )?;
    expect_error(
        verify_originals(&missing_root, [("../escape.txt", digest)]),
        VerifyError::InvalidEntries,
        "invalid_path_before_root",
    )?;
    expect_error(
        verify_originals(
            &missing_root,
            [("valid_first.txt", digest), ("../late_escape.txt", digest)],
        ),
        VerifyError::InvalidEntries,
        "late_invalid_path_before_root",
    )?;
    expect_error(
        verify_originals(
            &missing_root,
            [("duplicate.txt", digest), ("duplicate.txt", digest)],
        ),
        VerifyError::InvalidEntries,
        "duplicate_before_root",
    )?;
    expect_error(
        verify_originals(
            &missing_root,
            [("Dir/File.txt", digest), ("dir/file.TXT", digest)],
        ),
        VerifyError::InvalidEntries,
        "fold_duplicate_before_root",
    )?;
    expect_error(
        verify_originals(&missing_root, [("dir", digest), ("dir/file.txt", digest)]),
        VerifyError::InvalidEntries,
        "prefix_conflict_before_root",
    )?;

    let too_many_components = vec!["a"; 33].join("/");
    expect_error(
        verify_originals(&missing_root, [(too_many_components.as_str(), digest)]),
        VerifyError::InvalidEntries,
        "component_cap_before_root",
    )?;

    expect_error(
        verify_originals(&missing_root, [("valid.txt", digest)]),
        VerifyError::InvalidRoot,
        "valid_entries_missing_root",
    )?;

    let file_root = dir.write("file-root", b"not a directory")?;
    expect_error(
        verify_originals(&file_root, [("../escape.txt", digest)]),
        VerifyError::InvalidEntries,
        "invalid_entries_before_non_dir_root",
    )?;
    expect_error(
        verify_originals(&file_root, [("valid.txt", digest)]),
        VerifyError::InvalidRoot,
        "non_dir_root",
    )
}

#[test]
fn t17_1_path_component_and_byte_caps_accept_boundaries() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    let root = dir.create_dir("root")?;

    let bytes_32 = b"thirty-two components";
    let mut components_32: Vec<String> = (0..31).map(|index| format!("c{index:02}")).collect();
    components_32.push("leaf.txt".to_owned());
    assert_eq!(components_32.len(), 32);
    let path_32 = components_32.join("/");
    dir.write_nested(&root, &components_32, bytes_32)?;

    let bytes_1024 = b"exact 1024 byte path";
    let mut components_1024: Vec<String> = (0..31).map(|index| format!("d{index:029}")).collect();
    components_1024.push(format!("leaf_{}", "x".repeat(58)));
    assert_eq!(components_1024.len(), 32);
    let path_1024 = components_1024.join("/");
    assert_eq!(path_1024.len(), 1024);
    dir.write_nested(&root, &components_1024, bytes_1024)?;

    let bytes_multibyte_1024 = b"exact 1024 byte multibyte path";
    let mut components_multibyte_1024: Vec<String> =
        (0..31).map(|_| format!("{}d", "é".repeat(15))).collect();
    components_multibyte_1024.push(format!("{}aaaa", "é".repeat(14)));
    assert_eq!(components_multibyte_1024.len(), 32);
    let path_multibyte_1024 = components_multibyte_1024.join("/");
    assert_eq!(path_multibyte_1024.len(), 1024);
    assert!(path_multibyte_1024.chars().count() < 1024);
    dir.write_nested(&root, &components_multibyte_1024, bytes_multibyte_1024)?;

    let entries = [
        (path_32.as_str(), sha256_bytes(bytes_32)),
        (path_1024.as_str(), sha256_bytes(bytes_1024)),
        (
            path_multibyte_1024.as_str(),
            sha256_bytes(bytes_multibyte_1024),
        ),
    ];
    check_summary(
        verify_originals(&root, entries),
        ExpectedSummary {
            matched: 3,
            missing: 0,
            changed: 0,
            unsafe_entries: 0,
            operational: 0,
        },
        "accepted_path_boundaries",
    )?;

    let components_33: Vec<String> = (0..33).map(|index| format!("e{index:02}")).collect();
    let path_33 = components_33.join("/");
    expect_error(
        verify_originals(&root, [(path_33.as_str(), [0u8; 32])]),
        VerifyError::InvalidEntries,
        "thirty_three_components",
    )?;

    let mut components_1025: Vec<String> = (0..31).map(|index| format!("f{index:030}")).collect();
    components_1025.push(format!("leaf_{}", "y".repeat(28)));
    assert_eq!(components_1025.len(), 32);
    let path_1025 = components_1025.join("/");
    assert_eq!(path_1025.len(), 1025);
    expect_error(
        verify_originals(&root, [(path_1025.as_str(), [0u8; 32])]),
        VerifyError::InvalidEntries,
        "1025_byte_path",
    )?;

    let mut components_multibyte_1025: Vec<String> =
        (0..31).map(|_| format!("{}d", "é".repeat(15))).collect();
    components_multibyte_1025.push(format!("{}aaa", "é".repeat(15)));
    assert_eq!(components_multibyte_1025.len(), 32);
    let path_multibyte_1025 = components_multibyte_1025.join("/");
    assert_eq!(path_multibyte_1025.len(), 1025);
    assert!(path_multibyte_1025.chars().count() < 1024);
    expect_error(
        verify_originals(&root, [(path_multibyte_1025.as_str(), [0u8; 32])]),
        VerifyError::InvalidEntries,
        "1025_byte_multibyte_path",
    )?;

    #[cfg(unix)]
    {
        let allowed_names = [
            "COM",
            "COM10",
            "CONSOLE.txt",
            "LPT80",
            "NULX.txt",
            "PRN1.txt",
        ];
        let mut allowed_entries = Vec::new();
        for (index, name) in allowed_names.into_iter().enumerate() {
            let bytes = format!("allowed-{index}");
            dir.write(&format!("root/{name}"), bytes.as_bytes())?;
            let digest = sha256_bytes(bytes.as_bytes());
            allowed_entries.push((name, digest));
        }
        check_summary(
            verify_originals(&root, allowed_entries),
            ExpectedSummary {
                matched: 6,
                missing: 0,
                changed: 0,
                unsafe_entries: 0,
                operational: 0,
            },
            "non_reserved_similar_names",
        )?;
    }

    Ok(())
}

#[test]
fn t17_1_path_grammar_rejects_forbidden_device_and_superscript_names() -> Result<(), Box<dyn Error>>
{
    let dir = TestDir::new()?;
    let root = dir.create_dir("root")?;
    let mut cases: Vec<(String, String)> = vec![
        ("empty".to_owned(), String::new()),
        ("leading_slash".to_owned(), "/absolute/file.txt".to_owned()),
        ("windows_drive".to_owned(), "C:/temp/file.txt".to_owned()),
        (
            "windows_unc".to_owned(),
            "\\\\server\\share\\file.txt".to_owned(),
        ),
        ("trailing_slash".to_owned(), "dir/file.txt/".to_owned()),
        ("double_slash".to_owned(), "dir//file.txt".to_owned()),
        ("only_slash".to_owned(), "/".to_owned()),
        ("dot".to_owned(), ".".to_owned()),
        ("dotdot".to_owned(), "..".to_owned()),
        ("dot_prefix".to_owned(), "./file.txt".to_owned()),
        ("dot_segment".to_owned(), "dir/./file.txt".to_owned()),
        ("parent_prefix".to_owned(), "../file.txt".to_owned()),
        ("parent_segment".to_owned(), "dir/../file.txt".to_owned()),
        (
            "parent_escape".to_owned(),
            "dir/../../outside.txt".to_owned(),
        ),
        ("backslash".to_owned(), "dir\\file.txt".to_owned()),
        ("trailing_space".to_owned(), "file.txt ".to_owned()),
        ("trailing_dot".to_owned(), "file.txt.".to_owned()),
        (
            "component_trailing_space".to_owned(),
            "dir /file.txt".to_owned(),
        ),
        (
            "component_trailing_dot".to_owned(),
            "dir./file.txt".to_owned(),
        ),
        (
            "nested_trailing_space".to_owned(),
            "dir/sub /leaf.txt".to_owned(),
        ),
        (
            "nested_trailing_dot".to_owned(),
            "dir/sub./leaf.txt".to_owned(),
        ),
        ("control_nul".to_owned(), "a\u{0000}b".to_owned()),
        ("control_lf".to_owned(), "a\nb".to_owned()),
        ("control_cr".to_owned(), "a\rb".to_owned()),
        ("control_tab".to_owned(), "a\tb".to_owned()),
        ("control_unit_separator".to_owned(), "a\u{001f}b".to_owned()),
        ("control_del".to_owned(), "a\u{007f}b".to_owned()),
        ("control_c1".to_owned(), "a\u{0085}b".to_owned()),
    ];

    for forbidden in ['<', '>', ':', '"', '|', '?', '*'] {
        cases.push((
            format!("forbidden_{:04X}", forbidden as u32),
            format!("a{forbidden}b"),
        ));
    }

    for device in ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"] {
        cases.push((format!("device_upper_{device}"), device.to_owned()));
        cases.push((
            format!("device_lower_{device}"),
            device.to_ascii_lowercase(),
        ));
        cases.push((format!("device_ext_{device}"), format!("{device}.txt")));
        cases.push((
            format!("device_lower_ext_{device}"),
            format!("{}.log", device.to_ascii_lowercase()),
        ));
    }

    for digit in 0..=9 {
        for prefix in ["COM", "LPT"] {
            let name = format!("{prefix}{digit}");
            cases.push((format!("device_{name}"), name.clone()));
            cases.push((format!("device_lower_{name}"), name.to_ascii_lowercase()));
            cases.push((format!("device_ext_{name}"), format!("{name}.log")));
        }
    }

    let superscripts = [
        "\u{00B9}", "\u{00B2}", "\u{00B3}", "\u{2070}", "\u{2074}", "\u{2075}", "\u{2076}",
        "\u{2077}", "\u{2078}", "\u{2079}",
    ];
    for prefix in ["COM", "LPT"] {
        for superscript in superscripts {
            let name = format!("{prefix}{superscript}");
            cases.push((format!("device_superscript_{name}"), name));
        }
    }

    cases.push((
        "device_intermediate".to_owned(),
        "dir/NUL/file.txt".to_owned(),
    ));
    cases.push((
        "device_superscript_intermediate".to_owned(),
        "dir/com\u{00B9}/file.txt".to_owned(),
    ));

    for (case, path) in cases {
        let entries = [(path.as_str(), [0u8; 32])];
        expect_error(
            verify_originals(&root, entries),
            VerifyError::InvalidEntries,
            &case,
        )?;
    }
    Ok(())
}

#[test]
fn t17_1_rejects_duplicate_fold_and_component_prefix_collisions() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    let root = dir.create_dir("root")?;
    let digest = [0x55u8; 32];

    let invalid_cases: Vec<(&str, Vec<&str>)> = vec![
        ("exact_duplicate", vec!["dup.txt", "dup.txt"]),
        ("ascii_fold_duplicate", vec!["Dir/File.txt", "dir/file.TXT"]),
        (
            "ascii_fold_duplicate_reverse",
            vec!["dir/file.txt", "DIR/FILE.txt"],
        ),
        ("exact_prefix_forward", vec!["dir", "dir/file.txt"]),
        ("exact_prefix_reverse", vec!["dir/file.txt", "dir"]),
        ("fold_prefix_forward", vec!["Dir", "dir/file.txt"]),
        ("fold_prefix_reverse", vec!["dir/file.txt", "DIR"]),
        ("nested_prefix_forward", vec!["a/b", "a/b/c/d.txt"]),
        ("nested_prefix_reverse", vec!["a/b/c/d.txt", "a/b"]),
    ];
    for (case, paths) in invalid_cases {
        let entries: Vec<(&str, [u8; 32])> = paths.iter().map(|path| (*path, digest)).collect();
        expect_error(
            verify_originals(&root, entries),
            VerifyError::InvalidEntries,
            case,
        )?;
    }

    let one = b"one";
    let two = b"two";
    let three = b"three";
    let four = b"four";
    dir.write("root/a/file.txt", one)?;
    dir.write("root/ab/file.txt", two)?;
    dir.write("root/foo.txt", three)?;
    dir.write("root/foo.txt.bak", four)?;
    let entries = [
        ("a/file.txt", sha256_bytes(one)),
        ("ab/file.txt", sha256_bytes(two)),
        ("foo.txt", sha256_bytes(three)),
        ("foo.txt.bak", sha256_bytes(four)),
    ];
    check_summary(
        verify_originals(&root, entries),
        ExpectedSummary {
            matched: 4,
            missing: 0,
            changed: 0,
            unsafe_entries: 0,
            operational: 0,
        },
        "non_conflicting_similar_paths",
    )
}

#[test]
fn t17_1_accepts_ten_thousand_entries_and_fifty_thousand_prefixes() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    let root = dir.create_dir("root")?;

    let mut paths = Vec::with_capacity(MAX_DOCUMENTS);
    for index in 0..MAX_DOCUMENTS {
        paths.push(format!(
            "a{index:05}/b{index:05}/c{index:05}/d{index:05}/e{index:05}"
        ));
    }
    assert_eq!(paths.len(), MAX_DOCUMENTS);
    let prefix_total: usize = paths.iter().map(|path| path.split('/').count()).sum();
    assert_eq!(prefix_total, 50_000);

    let (entries, yielded) = LyingHintIter::new(&paths);
    check_summary(
        verify_originals(&root, entries),
        ExpectedSummary {
            matched: 0,
            missing: MAX_DOCUMENTS,
            changed: 0,
            unsafe_entries: 0,
            operational: 0,
        },
        "ten_thousand_prefixes",
    )?;
    assert_eq!(yielded.get(), MAX_DOCUMENTS);
    Ok(())
}

#[test]
fn t17_1_iteration_rejects_ten_thousand_and_one_items_regardless_of_size_hint()
-> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    let missing_root = dir.path("missing-root-for-entry-cap");
    let mut paths = Vec::with_capacity(MAX_DOCUMENTS * 2);
    for index in 0..(MAX_DOCUMENTS * 2) {
        paths.push(format!("p{index:05}"));
    }

    let (entries, yielded) = LyingHintIter::new(&paths);
    expect_error(
        verify_originals(&missing_root, entries),
        VerifyError::InvalidEntries,
        "ten_thousand_and_one_items",
    )?;
    let consumed = yielded.get();
    assert!(
        consumed <= MAX_DOCUMENTS + 1,
        "case=ten_thousand_and_one_items: iterator was over-consumed ({consumed})"
    );
    assert!(
        consumed > 0,
        "case=ten_thousand_and_one_items: iterator was not inspected"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn t17_1_unix_links_and_hardlinks_are_unsafe_with_safe_sibling() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new()?;
    let root = dir.create_dir("root")?;
    let safe_bytes = b"safe sibling";
    let outside_bytes = b"outside target";
    let safe_digest = sha256_bytes(safe_bytes);
    let outside_digest = sha256_bytes(outside_bytes);

    let safe_path = root.join("safe.txt");
    fs::write(&safe_path, safe_bytes)?;
    let outside = dir.write("outside/secret.txt", outside_bytes)?;

    let link_outside = root.join("link_outside.txt");
    symlink(&outside, &link_outside)?;
    let hardlink_outside = root.join("hardlink_outside.txt");
    fs::hard_link(&outside, &hardlink_outside)?;
    let link_inside = root.join("link_inside.txt");
    symlink(&safe_path, &link_inside)?;
    let dangling_target = dir.path("outside/does-not-exist");
    let dangling_link = root.join("dangling.txt");
    symlink(&dangling_target, &dangling_link)?;
    let unlisted_link = root.join("unlisted_link.txt");
    symlink(&outside, &unlisted_link)?;

    let entries = [
        ("safe.txt", safe_digest),
        ("link_outside.txt", outside_digest),
        ("hardlink_outside.txt", outside_digest),
        ("link_inside.txt", safe_digest),
        ("dangling.txt", [0u8; 32]),
    ];
    check_summary(
        verify_originals(&root, entries),
        ExpectedSummary {
            matched: 1,
            missing: 0,
            changed: 0,
            unsafe_entries: 4,
            operational: 0,
        },
        "unix_links_and_hardlinks",
    )?;
    assert_eq!(fs::read(&safe_path)?, safe_bytes);
    assert_eq!(fs::read(&outside)?, outside_bytes);
    Ok(())
}

#[test]
fn t17_1_nonregular_and_intermediate_non_directory_entries_are_unsafe() -> Result<(), Box<dyn Error>>
{
    let dir = TestDir::new()?;
    let root = dir.create_dir("root")?;
    let safe_bytes = b"safe";
    let safe_digest = sha256_bytes(safe_bytes);

    dir.write("root/safe.txt", safe_bytes)?;
    dir.create_dir("root/leaf_dir")?;
    dir.write("root/regular_parent", b"not a directory")?;
    dir.write("root/existing_dir/placeholder.txt", b"placeholder")?;

    let entries = [
        ("safe.txt", safe_digest),
        ("leaf_dir", [0u8; 32]),
        ("regular_parent/child.txt", [0u8; 32]),
        ("absent_parent/child.txt", [0u8; 32]),
        ("existing_dir/missing.txt", [0u8; 32]),
    ];
    check_summary(
        verify_originals(&root, entries),
        ExpectedSummary {
            matched: 1,
            missing: 2,
            changed: 0,
            unsafe_entries: 2,
            operational: 0,
        },
        "nonregular_and_intermediate",
    )?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;

        let _listener = UnixListener::bind(root.join("socket_entry"))?;
        let real_dir = dir.create_dir("real_dir")?;
        let inside_bytes = b"inside target";
        fs::write(real_dir.join("inside.txt"), inside_bytes)?;
        symlink(&real_dir, root.join("linked_dir"))?;
        symlink(&root, root.join("cycle_dir"))?;

        let entries = [
            ("safe.txt", safe_digest),
            ("socket_entry", [0u8; 32]),
            ("linked_dir/inside.txt", sha256_bytes(inside_bytes)),
            ("cycle_dir/safe.txt", safe_digest),
        ];
        check_summary(
            verify_originals(&root, entries),
            ExpectedSummary {
                matched: 1,
                missing: 0,
                changed: 0,
                unsafe_entries: 3,
                operational: 0,
            },
            "unix_special_and_intermediate_links",
        )?;
    }
    Ok(())
}

#[test]
fn t17_1_invalid_roots_are_rejected() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    let digest = [0x66u8; 32];

    let missing_root = dir.path("missing-root");
    expect_error(
        verify_originals(&missing_root, [("file.txt", digest)]),
        VerifyError::InvalidRoot,
        "missing_root",
    )?;

    let file_root = dir.write("file-root", b"regular file root")?;
    expect_error(
        verify_originals(&file_root, [("file.txt", digest)]),
        VerifyError::InvalidRoot,
        "non_directory_root",
    )?;

    let empty_root = dir.create_dir("empty-root")?;
    check_summary(
        verify_originals(&empty_root, [("missing.txt", digest)]),
        ExpectedSummary {
            matched: 0,
            missing: 1,
            changed: 0,
            unsafe_entries: 0,
            operational: 0,
        },
        "valid_empty_root_missing_leaf",
    )?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let real_root = dir.create_dir("real-root")?;
        let real_bytes = b"real content";
        fs::write(real_root.join("file.txt"), real_bytes)?;
        let real_digest = sha256_bytes(real_bytes);

        let linked_root = dir.path("linked-root");
        symlink(&real_root, &linked_root)?;
        expect_error(
            verify_originals(&linked_root, [("file.txt", real_digest)]),
            VerifyError::InvalidRoot,
            "linked_root",
        )?;

        let dangling_root = dir.path("dangling-root");
        symlink(dir.path("missing-target"), &dangling_root)?;
        expect_error(
            verify_originals(&dangling_root, [("file.txt", real_digest)]),
            VerifyError::InvalidRoot,
            "dangling_linked_root",
        )?;
    }
    Ok(())
}

#[cfg(not(unix))]
#[test]
fn t17_1_unavailable_platform_identity_is_operational() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    let root = dir.create_dir("root")?;
    let bytes = b"content needing platform identity";
    dir.write("root/file.txt", bytes)?;
    assert!(!veilrag_extract::platform_file_identity_supported());

    expect_error(
        verify_originals(&root, [("file.txt", sha256_bytes(bytes))]),
        VerifyError::Operational,
        "unavailable_platform_identity",
    )
}

#[cfg(unix)]
#[test]
fn t17_1_denied_access_is_operational_without_sensitive_diagnostics() -> Result<(), Box<dyn Error>>
{
    let dir = TestDir::new()?;
    let root = dir.create_dir("root")?;
    let safe_bytes = b"safe sibling";
    let blocked_bytes = b"blocked content";
    let blocked_rel = "T17_DENIED_FILE_MARKER.txt";
    let safe_digest = sha256_bytes(safe_bytes);
    let blocked_digest = sha256_bytes(blocked_bytes);

    dir.write("root/safe.txt", safe_bytes)?;
    let blocked_path = root.join(blocked_rel);
    fs::write(&blocked_path, blocked_bytes)?;
    let file_guard = ModeGuard::new(&blocked_path)?;

    let open_probe = fs::File::open(&blocked_path);
    let denied = matches!(
        &open_probe,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied
    );
    drop(open_probe);
    if !denied {
        return Ok(());
    }

    let entries = [(blocked_rel, blocked_digest), ("safe.txt", safe_digest)];
    let result = verify_originals(&root, entries);
    let debug = format!("{result:?}");
    assert_marker_absent(&debug, blocked_rel, "denied_read_diag");
    check_summary(
        result,
        ExpectedSummary {
            matched: 1,
            missing: 0,
            changed: 0,
            unsafe_entries: 0,
            operational: 1,
        },
        "denied_listed_file",
    )?;
    drop(file_guard);
    assert_eq!(fs::read(&blocked_path)?, blocked_bytes);

    let locked_parent = dir.create_dir("T17_LOCKED_PARENT_MARKER")?;
    let denied_root = locked_parent.join("root");
    fs::create_dir(&denied_root)?;
    let root_file = denied_root.join("file.txt");
    fs::write(&root_file, safe_bytes)?;
    let parent_guard = ModeGuard::new(&locked_parent)?;

    let stat_probe = fs::symlink_metadata(&denied_root);
    let root_denied = matches!(
        &stat_probe,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied
    );
    drop(stat_probe);
    if !root_denied {
        return Ok(());
    }

    let result = verify_originals(&denied_root, [("file.txt", safe_digest)]);
    let debug = format!("{result:?}");
    assert_marker_absent(&debug, "T17_LOCKED_PARENT_MARKER", "denied_root_diag");
    expect_error(result, VerifyError::Operational, "denied_root_access")?;
    drop(parent_guard);
    assert_eq!(fs::read(&root_file)?, safe_bytes);
    Ok(())
}

#[test]
fn t17_1_no_writes_and_privacy_safe_diagnostics() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    let marker_path = "T17_PRIVATE_PATH_MARKER_7A3F";
    let marker_name = "T17_PRIVATE_NAME_MARKER_4C1D.txt";
    let marker_content = "T17_PRIVATE_CONTENT_MARKER_9E2B";
    let root = dir.create_dir(marker_path)?;
    dir.write(
        &format!("{marker_path}/{marker_name}"),
        marker_content.as_bytes(),
    )?;

    let correct = sha256_bytes(marker_content.as_bytes());
    let wrong = [0xAAu8; 32];
    let correct_hex = digest_to_hex(correct);
    let wrong_hex = digest_to_hex(wrong);
    let before = snapshot_tree(dir.base())?;

    let result = verify_originals(&root, [(marker_name, correct)]);
    let debug = format!("{result:?}");
    for marker in [marker_path, marker_name, marker_content, &correct_hex] {
        assert_marker_absent(&debug, marker, "matched_private_diag");
    }
    check_summary(
        result,
        ExpectedSummary {
            matched: 1,
            missing: 0,
            changed: 0,
            unsafe_entries: 0,
            operational: 0,
        },
        "privacy_matched",
    )?;

    let result = verify_originals(&root, [(marker_name, wrong)]);
    let debug = format!("{result:?}");
    for marker in [marker_path, marker_name, marker_content, &wrong_hex] {
        assert_marker_absent(&debug, marker, "changed_private_diag");
    }
    check_summary(
        result,
        ExpectedSummary {
            matched: 0,
            missing: 0,
            changed: 1,
            unsafe_entries: 0,
            operational: 0,
        },
        "privacy_changed",
    )?;

    let invalid_path = format!("../{marker_path}/escape.txt");
    let result = verify_originals(&root, [(invalid_path.as_str(), correct)]);
    let debug = format!("{result:?}");
    for marker in [marker_path, marker_name, marker_content, &correct_hex] {
        assert_marker_absent(&debug, marker, "invalid_entries_private_diag");
    }
    expect_error(
        result,
        VerifyError::InvalidEntries,
        "privacy_invalid_entries",
    )?;

    let missing_root = dir.path(marker_path).join("T17_PRIVATE_ROOT_MARKER_55AF");
    let result = verify_originals(&missing_root, [(marker_name, correct)]);
    let debug = format!("{result:?}");
    for marker in [
        marker_path,
        marker_name,
        marker_content,
        "T17_PRIVATE_ROOT_MARKER_55AF",
        &correct_hex,
    ] {
        assert_marker_absent(&debug, marker, "invalid_root_private_diag");
    }
    expect_error(result, VerifyError::InvalidRoot, "privacy_invalid_root")?;

    let after = snapshot_tree(dir.base())?;
    assert_eq!(
        after, before,
        "case=no_writes: verification changed the fixture tree"
    );
    Ok(())
}
