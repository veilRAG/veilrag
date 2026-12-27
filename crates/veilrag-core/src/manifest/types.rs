use std::cmp::Ordering;
use std::fmt;

use crate::finding::{DetectorId, Finding, Severity};
use crate::registry::BuiltinDetector;

use super::error::{
    EngineVersionError, ManifestError, ProcessedNameError, Sha256DigestError, TargetAiSystemError,
};
use super::path::RelativeManifestPath;
use super::{
    CURRENT_ENGINE_VERSION, MAX_DECODED_STRING_BYTES, MAX_FINDINGS_PER_DOCUMENT,
    MAX_PROCESSED_ORDINAL, MAX_TARGET_AI_SYSTEM_BYTES, MIN_PROCESSED_ORDINAL,
};

/// Canonical engine version (`MAJOR.MINOR.PATCH`, for example `"0.1.0"` or `"0.2.0"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EngineVersion(String);

impl EngineVersion {
    /// Returns the actual Cargo workspace/package version (`env!("CARGO_PKG_VERSION")`).
    pub fn current() -> Self {
        Self(CURRENT_ENGINE_VERSION.to_owned())
    }

    /// Validates and constructs a canonical `MAJOR.MINOR.PATCH` engine version.
    pub fn new(version: &str) -> Result<Self, EngineVersionError> {
        Self::new_with_max_bytes(version, MAX_DECODED_STRING_BYTES)
    }

    /// Validates and constructs a canonical `MAJOR.MINOR.PATCH` engine version
    /// with an explicit decoded string byte cap.
    pub fn new_with_max_bytes(
        version: &str,
        max_decoded_string_bytes: usize,
    ) -> Result<Self, EngineVersionError> {
        if version.is_empty() {
            return Err(EngineVersionError::Empty);
        }
        if !is_canonical_semver_bytes(version.as_bytes()) {
            return Err(EngineVersionError::InvalidFormat);
        }
        if version.len() > max_decoded_string_bytes {
            return Err(EngineVersionError::ExceedsMaxStringBytes);
        }
        Ok(Self(version.to_owned()))
    }

    /// Returns the canonical version string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EngineVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

const fn is_canonical_semver_bytes(bytes: &[u8]) -> bool {
    let mut index = 0usize;
    let mut segment = 0usize;

    while segment < 3 {
        let start = index;
        while index < bytes.len() && bytes[index] != b'.' {
            if !bytes[index].is_ascii_digit() {
                return false;
            }
            index += 1;
        }
        let len = index - start;
        if len == 0 {
            return false;
        }
        if len > 1 && bytes[start] == b'0' {
            return false;
        }
        if segment < 2 {
            if index >= bytes.len() || bytes[index] != b'.' {
                return false;
            }
            index += 1;
        } else if index != bytes.len() {
            return false;
        }
        segment += 1;
    }

    true
}

// Compile-time check ensuring Cargo's package version is always canonical MAJOR.MINOR.PATCH.
const _: () = {
    assert!(is_canonical_semver_bytes(CURRENT_ENGINE_VERSION.as_bytes()));
    assert!(CURRENT_ENGINE_VERSION.len() <= MAX_DECODED_STRING_BYTES);
};

/// Top-level manifest artifact kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactKind {
    /// Private inventory produced by `sanitize --manifest`.
    ProcessedInventory,
    /// Aggregate-only redacted report produced with `--redact-paths`.
    RedactedReport,
    /// Private inventory produced by `scan --output`.
    ScanInventory,
}

impl ArtifactKind {
    /// Returns the canonical wire string for this artifact kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProcessedInventory => "processed_inventory",
            Self::RedactedReport => "redacted_report",
            Self::ScanInventory => "scan_inventory",
        }
    }

    /// Parses a canonical wire string into an [`ArtifactKind`].
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "processed_inventory" => Some(Self::ProcessedInventory),
            "redacted_report" => Some(Self::RedactedReport),
            "scan_inventory" => Some(Self::ScanInventory),
            _ => None,
        }
    }
}

impl fmt::Display for ArtifactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Private inventory artifact kind (`scan_inventory` or `processed_inventory`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrivateArtifactKind {
    /// Private inventory produced by `sanitize --manifest`.
    ProcessedInventory,
    /// Private inventory produced by `scan --output`.
    ScanInventory,
}

impl PrivateArtifactKind {
    /// Returns the corresponding [`ArtifactKind`].
    pub const fn artifact_kind(self) -> ArtifactKind {
        match self {
            Self::ProcessedInventory => ArtifactKind::ProcessedInventory,
            Self::ScanInventory => ArtifactKind::ScanInventory,
        }
    }

    /// Returns the canonical wire string.
    pub const fn as_str(self) -> &'static str {
        self.artifact_kind().as_str()
    }
}

impl fmt::Display for PrivateArtifactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Batch coverage recorded in the artifact header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BatchCoverage {
    /// Every document in the batch completed with no omissions, withholdings, or traversal gaps.
    Complete,
    /// At least one omission, incomplete document, withheld document, or traversal gap occurred.
    Incomplete,
}

impl BatchCoverage {
    /// Returns the canonical wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
        }
    }

    /// Parses a canonical wire string into a [`BatchCoverage`].
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "complete" => Some(Self::Complete),
            "incomplete" => Some(Self::Incomplete),
            _ => None,
        }
    }
}

impl fmt::Display for BatchCoverage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Declared destination AI system label matching ASCII `[a-z][a-z0-9-]{0,62}`.
///
/// Stored only in private inventories. `Debug` omits the label text.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TargetAiSystem(String);

impl TargetAiSystem {
    /// Validates and constructs a [`TargetAiSystem`] label.
    pub fn new(label: &str) -> Result<Self, TargetAiSystemError> {
        let bytes = label.as_bytes();
        let Some((&first, rest)) = bytes.split_first() else {
            return Err(TargetAiSystemError::Empty);
        };
        if bytes.len() > MAX_TARGET_AI_SYSTEM_BYTES {
            return Err(TargetAiSystemError::TooLong);
        }
        if !first.is_ascii_lowercase() {
            return Err(TargetAiSystemError::InvalidStartByte);
        }
        if rest
            .iter()
            .any(|&b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
        {
            return Err(TargetAiSystemError::InvalidByte);
        }
        Ok(Self(label.to_owned()))
    }

    /// Returns the validated ASCII label string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for TargetAiSystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TargetAiSystem")
            .field("byte_len", &self.0.len())
            .finish()
    }
}

/// Document format recorded in manifests, ordered by UTF-8 wire key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ManifestFormat {
    /// Comma-separated values (`"csv"`).
    Csv,
    /// Dotenv (`"env"`).
    Env,
    /// JSON (`"json"`).
    Json,
    /// Markdown (`"md"`).
    Md,
    /// Plain text (`"txt"`).
    Txt,
    /// Unsupported file format (`"unsupported"`). Requires incomplete status.
    Unsupported,
}

impl ManifestFormat {
    /// All formats in canonical UTF-8 wire key order.
    pub const ALL: [Self; 6] = [
        Self::Csv,
        Self::Env,
        Self::Json,
        Self::Md,
        Self::Txt,
        Self::Unsupported,
    ];

    /// Returns the canonical wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Env => "env",
            Self::Json => "json",
            Self::Md => "md",
            Self::Txt => "txt",
            Self::Unsupported => "unsupported",
        }
    }

    /// Returns `true` if this format is one of the five supported text formats.
    pub const fn is_supported(self) -> bool {
        !matches!(self, Self::Unsupported)
    }

    /// Parses a canonical lowercase format string.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "csv" => Some(Self::Csv),
            "env" => Some(Self::Env),
            "json" => Some(Self::Json),
            "md" => Some(Self::Md),
            "txt" => Some(Self::Txt),
            "unsupported" => Some(Self::Unsupported),
            _ => None,
        }
    }
}

impl fmt::Display for ManifestFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-document processing status, ordered by UTF-8 wire key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DocumentStatus {
    /// Document was completely analyzed/processed (`"complete"`).
    Complete,
    /// Document coverage is incomplete (`"incomplete"`).
    Incomplete,
}

impl DocumentStatus {
    /// All statuses in canonical UTF-8 wire key order.
    pub const ALL: [Self; 2] = [Self::Complete, Self::Incomplete];

    /// Returns the canonical wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
        }
    }

    /// Parses a canonical wire string into a [`DocumentStatus`].
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "complete" => Some(Self::Complete),
            "incomplete" => Some(Self::Incomplete),
            _ => None,
        }
    }
}

impl fmt::Display for DocumentStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-document disposition, ordered by UTF-8 wire key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Disposition {
    /// Sanitized copy passed reparse and rescan and was published (`"published"`).
    Published,
    /// Document observed during `scan` (`"scanned"`).
    Scanned,
    /// Document withheld by `sanitize` (`"withheld"`).
    Withheld,
}

impl Disposition {
    /// All dispositions in canonical UTF-8 wire key order.
    pub const ALL: [Self; 3] = [Self::Published, Self::Scanned, Self::Withheld];

    /// Returns the canonical wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::Scanned => "scanned",
            Self::Withheld => "withheld",
        }
    }

    /// Parses a canonical wire string into a [`Disposition`].
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "published" => Some(Self::Published),
            "scanned" => Some(Self::Scanned),
            "withheld" => Some(Self::Withheld),
            _ => None,
        }
    }
}

impl fmt::Display for Disposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed set of privacy-safe withhold reasons mirroring T15.3 `WithholdReason`
/// in mechanical `snake_case`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WithholdReason {
    TruncatedInput,
    UnsupportedInput,
    UnreadableInput,
    InconsistentRead,
    UnavailableOriginalEvidence,
    InvalidSyntax,
    LimitExceeded,
    InvalidMapping,
    ScannerBudgetExhausted,
    ForbiddenActionableField,
    MappingLimitExceeded,
    TokenExhausted,
    ByteLimitExceeded,
    StructureChanged,
    StageLimitExceeded,
    CopyLimitExceeded,
    InvalidStagedOutput,
    StagedBudgetExhausted,
    ResidualActionableFinding,
    OperationalFailure,
}

impl WithholdReason {
    /// All 20 closed withhold reasons in declaration order matching T15.3.
    pub const ALL: [Self; 20] = [
        Self::TruncatedInput,
        Self::UnsupportedInput,
        Self::UnreadableInput,
        Self::InconsistentRead,
        Self::UnavailableOriginalEvidence,
        Self::InvalidSyntax,
        Self::LimitExceeded,
        Self::InvalidMapping,
        Self::ScannerBudgetExhausted,
        Self::ForbiddenActionableField,
        Self::MappingLimitExceeded,
        Self::TokenExhausted,
        Self::ByteLimitExceeded,
        Self::StructureChanged,
        Self::StageLimitExceeded,
        Self::CopyLimitExceeded,
        Self::InvalidStagedOutput,
        Self::StagedBudgetExhausted,
        Self::ResidualActionableFinding,
        Self::OperationalFailure,
    ];

    /// Returns the canonical mechanical `snake_case` wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TruncatedInput => "truncated_input",
            Self::UnsupportedInput => "unsupported_input",
            Self::UnreadableInput => "unreadable_input",
            Self::InconsistentRead => "inconsistent_read",
            Self::UnavailableOriginalEvidence => "unavailable_original_evidence",
            Self::InvalidSyntax => "invalid_syntax",
            Self::LimitExceeded => "limit_exceeded",
            Self::InvalidMapping => "invalid_mapping",
            Self::ScannerBudgetExhausted => "scanner_budget_exhausted",
            Self::ForbiddenActionableField => "forbidden_actionable_field",
            Self::MappingLimitExceeded => "mapping_limit_exceeded",
            Self::TokenExhausted => "token_exhausted",
            Self::ByteLimitExceeded => "byte_limit_exceeded",
            Self::StructureChanged => "structure_changed",
            Self::StageLimitExceeded => "stage_limit_exceeded",
            Self::CopyLimitExceeded => "copy_limit_exceeded",
            Self::InvalidStagedOutput => "invalid_staged_output",
            Self::StagedBudgetExhausted => "staged_budget_exhausted",
            Self::ResidualActionableFinding => "residual_actionable_finding",
            Self::OperationalFailure => "operational_failure",
        }
    }

    /// Parses a canonical `snake_case` withhold reason wire string.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "truncated_input" => Some(Self::TruncatedInput),
            "unsupported_input" => Some(Self::UnsupportedInput),
            "unreadable_input" => Some(Self::UnreadableInput),
            "inconsistent_read" => Some(Self::InconsistentRead),
            "unavailable_original_evidence" => Some(Self::UnavailableOriginalEvidence),
            "invalid_syntax" => Some(Self::InvalidSyntax),
            "limit_exceeded" => Some(Self::LimitExceeded),
            "invalid_mapping" => Some(Self::InvalidMapping),
            "scanner_budget_exhausted" => Some(Self::ScannerBudgetExhausted),
            "forbidden_actionable_field" => Some(Self::ForbiddenActionableField),
            "mapping_limit_exceeded" => Some(Self::MappingLimitExceeded),
            "token_exhausted" => Some(Self::TokenExhausted),
            "byte_limit_exceeded" => Some(Self::ByteLimitExceeded),
            "structure_changed" => Some(Self::StructureChanged),
            "stage_limit_exceeded" => Some(Self::StageLimitExceeded),
            "copy_limit_exceeded" => Some(Self::CopyLimitExceeded),
            "invalid_staged_output" => Some(Self::InvalidStagedOutput),
            "staged_budget_exhausted" => Some(Self::StagedBudgetExhausted),
            "residual_actionable_finding" => Some(Self::ResidualActionableFinding),
            "operational_failure" => Some(Self::OperationalFailure),
            _ => None,
        }
    }
}

impl fmt::Display for WithholdReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed set of privacy-safe document `reason` wire values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DocumentReason {
    /// Required reason for incomplete `scanned` documents (`"incomplete_scan"`).
    IncompleteScan,
    /// Required reason for `withheld` documents (closed 20-variant T15.3 set).
    Withheld(WithholdReason),
}

impl DocumentReason {
    /// Returns the canonical wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IncompleteScan => "incomplete_scan",
            Self::Withheld(reason) => reason.as_str(),
        }
    }

    /// Parses a canonical wire string into a [`DocumentReason`].
    pub fn parse(value: &str) -> Option<Self> {
        if value == "incomplete_scan" {
            Some(Self::IncompleteScan)
        } else {
            WithholdReason::parse(value).map(Self::Withheld)
        }
    }
}

impl fmt::Display for DocumentReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated 32-byte SHA-256 digest serialized as lowercase 64-hex ASCII.
///
/// `Debug` omits the digest bytes and hex representation.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Constructs a [`Sha256Digest`] from raw 32-byte digest output.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses a strictly lowercase 64-character hexadecimal SHA-256 digest.
    pub fn from_hex(hex: &str) -> Result<Self, Sha256DigestError> {
        let raw = hex.as_bytes();
        if raw.len() != 64 {
            return Err(Sha256DigestError::InvalidLength);
        }

        let mut out = [0u8; 32];
        let mut index = 0usize;
        while index < 32 {
            let hi = decode_lower_hex_nibble(raw[index * 2])?;
            let lo = decode_lower_hex_nibble(raw[index * 2 + 1])?;
            out[index] = (hi << 4) | lo;
            index += 1;
        }

        Ok(Self(out))
    }

    /// Returns the underlying 32 digest bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats this digest into a stack-allocated lowercase 64-byte ASCII hex buffer.
    pub const fn to_hex_bytes(&self) -> [u8; 64] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; 64];
        let mut index = 0usize;
        while index < 32 {
            let byte = self.0[index];
            out[index * 2] = HEX[(byte >> 4) as usize];
            out[index * 2 + 1] = HEX[(byte & 0x0f) as usize];
            index += 1;
        }
        out
    }

    /// Formats this digest as a lowercase 64-character hexadecimal `String`.
    pub fn to_hex(&self) -> String {
        let bytes = self.to_hex_bytes();
        let mut out = String::with_capacity(64);
        for byte in bytes {
            out.push(char::from(byte));
        }
        out
    }
}

const fn decode_lower_hex_nibble(byte: u8) -> Result<u8, Sha256DigestError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(Sha256DigestError::InvalidHexDigit),
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sha256Digest(<redacted>)")
    }
}

/// Validated neutral output filename for a published copy (`00001.txt`..`99999.env`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcessedName {
    ordinal: u32,
    format: ManifestFormat,
}

impl ProcessedName {
    /// Constructs a neutral output name from a five-digit ordinal (`1..=99_999`)
    /// and a supported [`ManifestFormat`].
    pub const fn new(ordinal: u32, format: ManifestFormat) -> Result<Self, ProcessedNameError> {
        if ordinal < MIN_PROCESSED_ORDINAL || ordinal > MAX_PROCESSED_ORDINAL {
            return Err(ProcessedNameError::InvalidOrdinal);
        }
        if !format.is_supported() {
            return Err(ProcessedNameError::InvalidFormatSuffix);
        }
        Ok(Self { ordinal, format })
    }

    /// Parses a strictly formatted `<five-digit-ordinal>.<supported-format>` name.
    pub fn parse(name: &str) -> Result<Self, ProcessedNameError> {
        let Some((digits, suffix)) = name.split_once('.') else {
            return Err(ProcessedNameError::InvalidFormat);
        };
        if digits.len() != 5 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ProcessedNameError::InvalidFormat);
        }
        let Ok(ordinal) = digits.parse::<u32>() else {
            return Err(ProcessedNameError::InvalidOrdinal);
        };
        if !(MIN_PROCESSED_ORDINAL..=MAX_PROCESSED_ORDINAL).contains(&ordinal) {
            return Err(ProcessedNameError::InvalidOrdinal);
        }
        let format = match suffix {
            "txt" => ManifestFormat::Txt,
            "md" => ManifestFormat::Md,
            "csv" => ManifestFormat::Csv,
            "json" => ManifestFormat::Json,
            "env" => ManifestFormat::Env,
            _ => return Err(ProcessedNameError::InvalidFormatSuffix),
        };
        Ok(Self { ordinal, format })
    }

    /// Returns the numeric ordinal (`1..=99_999`).
    pub const fn ordinal(self) -> u32 {
        self.ordinal
    }

    /// Returns the supported format associated with this neutral name's suffix.
    pub const fn format(self) -> ManifestFormat {
        self.format
    }

    /// Formats the canonical neutral name (for example `"00001.txt"`).
    pub fn to_wire_string(self) -> String {
        format!("{:05}.{}", self.ordinal, self.format.as_str())
    }
}

impl fmt::Debug for ProcessedName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessedName")
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

/// Validated finding record using a canonical built-in detector and non-empty
/// half-open original byte range `[start, end)`.
///
/// Ordered canonically by `(start, end, detector_id, severity)`, matching
/// [`Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ManifestFinding {
    detector: BuiltinDetector,
    start: u64,
    end: u64,
}

impl ManifestFinding {
    /// Constructs a [`ManifestFinding`] from a canonical [`BuiltinDetector`]
    /// and a non-empty half-open original byte range `[start, end)`.
    pub const fn new(
        detector: BuiltinDetector,
        start: u64,
        end: u64,
    ) -> Result<Self, ManifestError> {
        if start >= end {
            return Err(ManifestError::InvalidFindingSpan);
        }
        Ok(Self {
            detector,
            start,
            end,
        })
    }

    /// Constructs a [`ManifestFinding`] from an explicit [`DetectorId`], span
    /// bounds, and [`Severity`], validating registry membership and canonical severity.
    pub const fn from_raw(
        detector_id: DetectorId,
        start: u64,
        end: u64,
        severity: Severity,
    ) -> Result<Self, ManifestError> {
        let Some(detector) = BuiltinDetector::from_id(detector_id) else {
            return Err(ManifestError::UnknownDetector);
        };
        if detector.severity() as u8 != severity as u8 {
            return Err(ManifestError::SeverityMismatch);
        }
        Self::new(detector, start, end)
    }

    /// Converts a scanner [`Finding`] into a validated [`ManifestFinding`].
    pub fn from_finding(finding: Finding) -> Result<Self, ManifestError> {
        let start =
            u64::try_from(finding.span().start()).map_err(|_| ManifestError::InvalidFindingSpan)?;
        let end =
            u64::try_from(finding.span().end()).map_err(|_| ManifestError::InvalidFindingSpan)?;
        Self::from_raw(finding.detector_id(), start, end, finding.severity())
    }

    /// Returns the canonical built-in detector.
    pub const fn detector(self) -> BuiltinDetector {
        self.detector
    }

    /// Returns the canonical detector identifier.
    pub const fn detector_id(self) -> DetectorId {
        self.detector.id()
    }

    /// Returns the inclusive original start byte offset.
    pub const fn start(self) -> u64 {
        self.start
    }

    /// Returns the exclusive original end byte offset.
    pub const fn end(self) -> u64 {
        self.end
    }

    /// Returns the canonical severity for this detector.
    pub const fn severity(self) -> Severity {
        self.detector.severity()
    }
}

impl Ord for ManifestFinding {
    fn cmp(&self, other: &Self) -> Ordering {
        self.start
            .cmp(&other.start)
            .then_with(|| self.end.cmp(&other.end))
            .then_with(|| self.detector_id().cmp(&other.detector_id()))
            .then_with(|| self.severity().cmp(&other.severity()))
    }
}

impl PartialOrd for ManifestFinding {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Ordered `metadata` block of a manifest document.
///
/// `Debug` omits the `source_path` text.
#[derive(Clone, PartialEq, Eq)]
pub struct DocumentMetadata {
    source_path: RelativeManifestPath,
    processed_name: Option<ProcessedName>,
    format: ManifestFormat,
    size_bytes: u64,
}

impl DocumentMetadata {
    /// Constructs a [`DocumentMetadata`] block.
    pub const fn new(
        source_path: RelativeManifestPath,
        processed_name: Option<ProcessedName>,
        format: ManifestFormat,
        size_bytes: u64,
    ) -> Self {
        Self {
            source_path,
            processed_name,
            format,
            size_bytes,
        }
    }

    /// Returns the validated portable relative source path.
    pub const fn source_path(&self) -> &RelativeManifestPath {
        &self.source_path
    }

    /// Returns the optional neutral output filename (present only for `published`).
    pub const fn processed_name(&self) -> Option<ProcessedName> {
        self.processed_name
    }

    /// Returns the document format.
    pub const fn format(&self) -> ManifestFormat {
        self.format
    }

    /// Returns the document size in original bytes read.
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }
}

impl fmt::Debug for DocumentMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DocumentMetadata")
            .field("source_path", &self.source_path)
            .field("has_processed_name", &self.processed_name.is_some())
            .field("format", &self.format)
            .field("size_bytes", &self.size_bytes)
            .finish()
    }
}

/// Ordered `integrity` block of a manifest document.
///
/// `Debug` omits digest bytes and hex representations.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DocumentIntegrity {
    sha256_original: Option<Sha256Digest>,
    sha256_sanitized: Option<Sha256Digest>,
}

impl DocumentIntegrity {
    /// Constructs a [`DocumentIntegrity`] block.
    pub const fn new(
        sha256_original: Option<Sha256Digest>,
        sha256_sanitized: Option<Sha256Digest>,
    ) -> Self {
        Self {
            sha256_original,
            sha256_sanitized,
        }
    }

    /// Returns the original-byte SHA-256 digest, when established by a stable full read.
    pub const fn sha256_original(&self) -> Option<Sha256Digest> {
        self.sha256_original
    }

    /// Returns the sanitized-byte SHA-256 digest (present only for `published`).
    pub const fn sha256_sanitized(&self) -> Option<Sha256Digest> {
        self.sha256_sanitized
    }
}

impl fmt::Debug for DocumentIntegrity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DocumentIntegrity")
            .field("has_sha256_original", &self.sha256_original.is_some())
            .field("has_sha256_sanitized", &self.sha256_sanitized.is_some())
            .finish()
    }
}

/// Validated per-document manifest record with canonicalized finding order.
///
/// `Debug` omits `source_path` and SHA-256 digest values.
#[derive(Clone, PartialEq, Eq)]
pub struct ManifestDocument {
    metadata: DocumentMetadata,
    integrity: DocumentIntegrity,
    status: DocumentStatus,
    risk_level: Option<Severity>,
    disposition: Disposition,
    reason: Option<DocumentReason>,
    advisory_review_required: bool,
    findings: Vec<ManifestFinding>,
}

impl ManifestDocument {
    /// Constructs a validated complete `scanned` document record.
    pub fn scanned_complete(
        source_path: RelativeManifestPath,
        format: ManifestFormat,
        size_bytes: u64,
        sha256_original: Sha256Digest,
        findings: Vec<ManifestFinding>,
    ) -> Result<Self, ManifestError> {
        let risk_level = max_severity(&findings);
        let advisory_review_required = has_original_advisory(&findings);
        Self::from_parts(
            DocumentMetadata::new(source_path, None, format, size_bytes),
            DocumentIntegrity::new(Some(sha256_original), None),
            DocumentStatus::Complete,
            risk_level,
            Disposition::Scanned,
            None,
            advisory_review_required,
            findings,
        )
    }

    /// Constructs a validated incomplete `scanned` document record with
    /// `reason: "incomplete_scan"` and optional `sha256_original` (set only on
    /// a stable full read).
    pub fn scanned_incomplete(
        source_path: RelativeManifestPath,
        format: ManifestFormat,
        size_bytes: u64,
        sha256_original: Option<Sha256Digest>,
        findings: Vec<ManifestFinding>,
    ) -> Result<Self, ManifestError> {
        let risk_level = max_severity(&findings);
        let advisory_review_required = has_original_advisory(&findings);
        Self::from_parts(
            DocumentMetadata::new(source_path, None, format, size_bytes),
            DocumentIntegrity::new(sha256_original, None),
            DocumentStatus::Incomplete,
            risk_level,
            Disposition::Scanned,
            Some(DocumentReason::IncompleteScan),
            advisory_review_required,
            findings,
        )
    }

    /// Constructs a validated `published` document record.
    ///
    /// `staged_advisory_review` may set `advisory_review_required: true` even
    /// when `findings` contains no original advisory finding, without adding a
    /// fabricated original span.
    #[allow(clippy::too_many_arguments)]
    pub fn published(
        source_path: RelativeManifestPath,
        processed_name: ProcessedName,
        format: ManifestFormat,
        size_bytes: u64,
        sha256_original: Sha256Digest,
        sha256_sanitized: Sha256Digest,
        findings: Vec<ManifestFinding>,
        staged_advisory_review: bool,
    ) -> Result<Self, ManifestError> {
        let risk_level = max_severity(&findings);
        let advisory_review_required = has_original_advisory(&findings) || staged_advisory_review;
        Self::from_parts(
            DocumentMetadata::new(source_path, Some(processed_name), format, size_bytes),
            DocumentIntegrity::new(Some(sha256_original), Some(sha256_sanitized)),
            DocumentStatus::Complete,
            risk_level,
            Disposition::Published,
            None,
            advisory_review_required,
            findings,
        )
    }

    /// Constructs a validated `withheld` document record (`status: "incomplete"`,
    /// `advisory_review_required: false`, null processed fields, and optional
    /// `sha256_original` iff backed by a stable full read).
    pub fn withheld(
        source_path: RelativeManifestPath,
        format: ManifestFormat,
        size_bytes: u64,
        sha256_original: Option<Sha256Digest>,
        reason: WithholdReason,
        findings: Vec<ManifestFinding>,
    ) -> Result<Self, ManifestError> {
        let risk_level = max_severity(&findings);
        Self::from_parts(
            DocumentMetadata::new(source_path, None, format, size_bytes),
            DocumentIntegrity::new(sha256_original, None),
            DocumentStatus::Incomplete,
            risk_level,
            Disposition::Withheld,
            Some(DocumentReason::Withheld(reason)),
            false,
            findings,
        )
    }

    /// Validates all document invariants from explicit field values and
    /// canonicalizes finding order under the default per-document finding limit.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        metadata: DocumentMetadata,
        integrity: DocumentIntegrity,
        status: DocumentStatus,
        risk_level: Option<Severity>,
        disposition: Disposition,
        reason: Option<DocumentReason>,
        advisory_review_required: bool,
        findings: Vec<ManifestFinding>,
    ) -> Result<Self, ManifestError> {
        Self::from_parts_with_max_findings(
            metadata,
            integrity,
            status,
            risk_level,
            disposition,
            reason,
            advisory_review_required,
            findings,
            MAX_FINDINGS_PER_DOCUMENT,
        )
    }

    /// Validates all document invariants from explicit field values with an
    /// explicit per-document finding limit.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_with_max_findings(
        metadata: DocumentMetadata,
        integrity: DocumentIntegrity,
        status: DocumentStatus,
        risk_level: Option<Severity>,
        disposition: Disposition,
        reason: Option<DocumentReason>,
        advisory_review_required: bool,
        mut findings: Vec<ManifestFinding>,
        max_findings_per_document: usize,
    ) -> Result<Self, ManifestError> {
        if findings.len() > max_findings_per_document {
            return Err(ManifestError::FindingsPerDocumentLimitExceeded);
        }

        for finding in &findings {
            if finding.start() >= finding.end() {
                return Err(ManifestError::InvalidFindingSpan);
            }
            if finding.end() > metadata.size_bytes {
                return Err(ManifestError::FindingOutOfBounds);
            }
        }

        findings.sort();

        let expected_risk_level = max_severity(&findings);
        if risk_level != expected_risk_level {
            return Err(ManifestError::RiskLevelMismatch);
        }

        let original_advisory = has_original_advisory(&findings);

        if metadata.format == ManifestFormat::Unsupported && status != DocumentStatus::Incomplete {
            return Err(ManifestError::UnsupportedFormatMustBeIncomplete);
        }

        match disposition {
            Disposition::Scanned => {
                if metadata.processed_name.is_some() || integrity.sha256_sanitized.is_some() {
                    return Err(ManifestError::UnexpectedProcessedFields);
                }
                if advisory_review_required != original_advisory {
                    return Err(ManifestError::InvalidAdvisoryReviewFlag);
                }
                match status {
                    DocumentStatus::Complete => {
                        if integrity.sha256_original.is_none() {
                            return Err(ManifestError::MissingOriginalDigest);
                        }
                        if reason.is_some() {
                            return Err(ManifestError::InvalidReasonForState);
                        }
                    }
                    DocumentStatus::Incomplete => {
                        if reason != Some(DocumentReason::IncompleteScan) {
                            return Err(ManifestError::InvalidReasonForState);
                        }
                    }
                }
            }
            Disposition::Published => {
                if status != DocumentStatus::Complete {
                    return Err(ManifestError::PublishedMustBeComplete);
                }
                if !metadata.format.is_supported() {
                    return Err(ManifestError::UnsupportedFormatMustBeIncomplete);
                }
                if integrity.sha256_original.is_none() {
                    return Err(ManifestError::MissingOriginalDigest);
                }
                let (Some(processed_name), Some(_sanitized)) =
                    (metadata.processed_name, integrity.sha256_sanitized)
                else {
                    return Err(ManifestError::MissingProcessedFields);
                };
                if processed_name.format() != metadata.format {
                    return Err(ManifestError::ProcessedNameFormatMismatch);
                }
                if reason.is_some() {
                    return Err(ManifestError::InvalidReasonForState);
                }
                if original_advisory && !advisory_review_required {
                    return Err(ManifestError::InvalidAdvisoryReviewFlag);
                }
            }
            Disposition::Withheld => {
                if status != DocumentStatus::Incomplete {
                    return Err(ManifestError::WithheldMustBeIncomplete);
                }
                if metadata.processed_name.is_some() || integrity.sha256_sanitized.is_some() {
                    return Err(ManifestError::UnexpectedProcessedFields);
                }
                if !matches!(reason, Some(DocumentReason::Withheld(_))) {
                    return Err(ManifestError::InvalidReasonForState);
                }
                if advisory_review_required {
                    return Err(ManifestError::InvalidAdvisoryReviewFlag);
                }
            }
        }

        Ok(Self {
            metadata,
            integrity,
            status,
            risk_level,
            disposition,
            reason,
            advisory_review_required,
            findings,
        })
    }

    /// Returns the document metadata block.
    pub const fn metadata(&self) -> &DocumentMetadata {
        &self.metadata
    }

    /// Returns the document integrity block.
    pub const fn integrity(&self) -> &DocumentIntegrity {
        &self.integrity
    }

    /// Returns the document status.
    pub const fn status(&self) -> DocumentStatus {
        self.status
    }

    /// Returns the maximum original finding severity, or `None` when there are no findings.
    pub const fn risk_level(&self) -> Option<Severity> {
        self.risk_level
    }

    /// Returns the document disposition.
    pub const fn disposition(&self) -> Disposition {
        self.disposition
    }

    /// Returns the document reason, if any.
    pub const fn reason(&self) -> Option<DocumentReason> {
        self.reason
    }

    /// Returns whether human advisory review is required.
    pub const fn advisory_review_required(&self) -> bool {
        self.advisory_review_required
    }

    /// Returns the canonically sorted original-byte findings.
    pub fn findings(&self) -> &[ManifestFinding] {
        &self.findings
    }
}

impl fmt::Debug for ManifestDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestDocument")
            .field("metadata", &self.metadata)
            .field("integrity", &self.integrity)
            .field("status", &self.status)
            .field("risk_level", &self.risk_level)
            .field("disposition", &self.disposition)
            .field("reason", &self.reason)
            .field("advisory_review_required", &self.advisory_review_required)
            .field("finding_count", &self.findings.len())
            .finish()
    }
}

fn max_severity(findings: &[ManifestFinding]) -> Option<Severity> {
    findings.iter().map(|finding| finding.severity()).max()
}

fn has_original_advisory(findings: &[ManifestFinding]) -> bool {
    findings
        .iter()
        .any(|finding| finding.detector().is_advisory())
}

// Compile-time invariants verifying UTF-8 key order for map-key enums.
const fn str_lt(left: &str, right: &str) -> bool {
    let l = left.as_bytes();
    let r = right.as_bytes();
    let min_len = if l.len() < r.len() { l.len() } else { r.len() };
    let mut i = 0usize;
    while i < min_len {
        if l[i] < r[i] {
            return true;
        }
        if l[i] > r[i] {
            return false;
        }
        i += 1;
    }
    l.len() < r.len()
}

const _: () = {
    let mut i = 1usize;
    while i < ManifestFormat::ALL.len() {
        assert!(str_lt(
            ManifestFormat::ALL[i - 1].as_str(),
            ManifestFormat::ALL[i].as_str()
        ));
        i += 1;
    }

    assert!(str_lt(
        DocumentStatus::ALL[0].as_str(),
        DocumentStatus::ALL[1].as_str()
    ));

    let mut j = 1usize;
    while j < Disposition::ALL.len() {
        assert!(str_lt(
            Disposition::ALL[j - 1].as_str(),
            Disposition::ALL[j].as_str()
        ));
        j += 1;
    }

    // Ensure all 20 withhold reasons are distinct and never collide with "incomplete_scan".
    let mut a = 0usize;
    while a < WithholdReason::ALL.len() {
        let sa = WithholdReason::ALL[a].as_str().as_bytes();
        assert!(!bytes_eq(sa, b"incomplete_scan"));
        let mut b = a + 1;
        while b < WithholdReason::ALL.len() {
            assert!(!bytes_eq(sa, WithholdReason::ALL[b].as_str().as_bytes()));
            b += 1;
        }
        a += 1;
    }
};

const fn bytes_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut i = 0usize;
    while i < left.len() {
        if left[i] != right[i] {
            return false;
        }
        i += 1;
    }
    true
}
