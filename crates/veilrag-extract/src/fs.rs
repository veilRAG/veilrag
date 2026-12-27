use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};

use crate::read::{
    ExtractionConfig, ExtractionOutcome, StructuredFormat, UnreadableReason, extract_reader,
    extract_structured_reader,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    File,
    Directory,
    LinkOrReparse,
    Special,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EntryMetadata {
    pub(crate) kind: EntryKind,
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

/// Small internal I/O abstraction so traversal tests can inject deterministic
/// failures and record paths that are passed to open, directory reads and
/// canonicalization.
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
    fn open_reader(&self, path: &Path) -> io::Result<Box<dyn Read>>;
}

pub(crate) struct StdFileSystem;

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

impl FileSystem for StdFileSystem {
    fn symlink_metadata(&self, path: &Path) -> io::Result<EntryMetadata> {
        fs::symlink_metadata(path).map(|metadata| EntryMetadata {
            kind: classify(&metadata),
        })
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

    fn open_reader(&self, path: &Path) -> io::Result<Box<dyn Read>> {
        File::open(path).map(|file| Box::new(file) as Box<dyn Read>)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileFormat {
    Structured(StructuredFormat),
    Text,
}

/// Classifies a path by matching ASCII portions of its native filename.
///
/// Native encoded bytes preserve non-Unicode filename portions, so an unrelated
/// surrogate or invalid byte cannot hide a supported extension. Dotenv names
/// take priority over extensions such as `.env.json`.
fn file_format(path: &Path) -> Option<FileFormat> {
    let name = path.file_name()?.as_encoded_bytes();
    if name.eq_ignore_ascii_case(b".env")
        || (name.len() > 5 && name[..4].eq_ignore_ascii_case(b".env") && name[4] == b'.')
    {
        return Some(FileFormat::Structured(StructuredFormat::Dotenv));
    }

    let extension = path.extension()?.as_encoded_bytes();
    if extension.eq_ignore_ascii_case(b"env") {
        Some(FileFormat::Structured(StructuredFormat::Dotenv))
    } else if extension.eq_ignore_ascii_case(b"csv") {
        Some(FileFormat::Structured(StructuredFormat::Csv))
    } else if extension.eq_ignore_ascii_case(b"json") {
        Some(FileFormat::Structured(StructuredFormat::Json))
    } else if extension.eq_ignore_ascii_case(b"txt") || extension.eq_ignore_ascii_case(b"md") {
        Some(FileFormat::Text)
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
    match file_format(path) {
        Some(FileFormat::Structured(format)) => Some(format),
        Some(FileFormat::Text) | None => None,
    }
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
    match fs.open_reader(path) {
        Ok(reader) => match format {
            Some(format) => extract_structured_reader(reader, config, format),
            None => extract_reader(reader, config),
        },
        Err(error) => ExtractionOutcome::Unreadable(UnreadableReason::Io(error.kind())),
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
    use std::io::{self, ErrorKind, Read};
    use std::path::Path;
    #[cfg(any(unix, windows))]
    use std::path::PathBuf;

    #[cfg(any(unix, windows))]
    use super::{
        DirectoryListing, EntryKind, EntryMetadata, FileSystem, extract_file_with_fs,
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
                Some(Ok(kind)) => Ok(EntryMetadata { kind: *kind }),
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

        fn open_reader(&self, path: &Path) -> io::Result<Box<dyn Read>> {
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
}
