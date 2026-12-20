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
/// The path is checked with `symlink_metadata` before open so a static
/// symlink, junction or other reparse point is rejected without following it.
/// A concurrent replacement after this check remains a documented residual
/// risk under the crate's `forbid(unsafe_code)` policy.
pub fn extract_file(path: &Path, config: ExtractionConfig) -> ExtractionOutcome {
    extract_file_with_fs(&StdFileSystem, path, config)
}

pub(crate) fn extract_file_with_fs<F: FileSystem>(
    fs: &F,
    path: &Path,
    config: ExtractionConfig,
) -> ExtractionOutcome {
    match fs.symlink_metadata(path) {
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
    use std::ffi::{OsStr, OsString};
    use std::path::Path;

    use super::{has_supported_extension, structured_format};
    use crate::read::StructuredFormat;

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
}
