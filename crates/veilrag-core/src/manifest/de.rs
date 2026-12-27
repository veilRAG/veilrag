use std::collections::{BTreeMap, BTreeSet};

use crate::finding::Severity;
use crate::registry::BuiltinDetector;

use super::error::{ManifestError, ManifestParseError};
use super::path::{IncrementalPathIndex, RelativeManifestPath};
use super::types::{
    ArtifactKind, BatchCoverage, Disposition, DocumentIntegrity, DocumentMetadata, DocumentReason,
    DocumentStatus, EngineVersion, ManifestDocument, ManifestFinding, ManifestFormat,
    PrivateArtifactKind, ProcessedName, Sha256Digest, TargetAiSystem,
};
use super::{
    MANIFEST_SCHEMA_VERSION, ManifestArtifact, ManifestLimits, PrivateInventory, RedactedCounts,
    RedactedReport, validate_disposition_for_kind,
};

/// Parses and validates any declared-lineage manifest artifact (`scan_inventory`,
/// `processed_inventory`, or `redacted_report`) from raw JSON bytes with
/// incremental enforcement of `limits`.
pub(crate) fn parse_manifest_bytes_with_limits(
    input: &[u8],
    limits: ManifestLimits,
) -> Result<ManifestArtifact, ManifestParseError> {
    let mut parser = BoundedJsonParser::new(input, limits)?;
    let artifact = parser.parse_root_manifest()?;
    parser.finish_eof()?;
    Ok(artifact)
}

struct ParsedDocuments {
    documents: Vec<ManifestDocument>,
    any_incomplete_or_withheld: bool,
    seen_scanned: bool,
    seen_processed_or_withheld: bool,
}

/// Incremental, synchronous, filesystem-free RFC 8259 JSON parser enforcing
/// byte, nesting-depth, decoded UTF-8 string length (including escapes),
/// duplicate decoded key, and entry-count caps without materializing an untyped
/// JSON DOM.
pub(crate) struct BoundedJsonParser<'a> {
    input: &'a [u8],
    pos: usize,
    limits: ManifestLimits,
    current_depth: usize,
}

impl<'a> BoundedJsonParser<'a> {
    pub(crate) fn new(input: &'a [u8], limits: ManifestLimits) -> Result<Self, ManifestParseError> {
        if input.len() > limits.max_artifact_bytes() {
            return Err(ManifestParseError::ByteLimitExceeded);
        }
        Ok(Self {
            input,
            pos: 0,
            limits,
            current_depth: 0,
        })
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(byte) = self.peek() {
            if matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn consume_byte(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn finish_eof(&mut self) -> Result<(), ManifestParseError> {
        self.skip_ws();
        if self.pos == self.input.len() {
            Ok(())
        } else {
            Err(ManifestParseError::TrailingData)
        }
    }

    fn enter_container_depth(&mut self) -> Result<(), ManifestParseError> {
        let next_depth = self
            .current_depth
            .checked_add(1)
            .ok_or(ManifestParseError::NestingDepthExceeded)?;
        if next_depth > self.limits.max_nesting_depth() {
            return Err(ManifestParseError::NestingDepthExceeded);
        }
        self.current_depth = next_depth;
        Ok(())
    }

    fn exit_container_depth(&mut self) {
        self.current_depth = self.current_depth.saturating_sub(1);
    }

    fn enter_object(&mut self) -> Result<(), ManifestParseError> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => {
                self.enter_container_depth()?;
                self.pos += 1;
                Ok(())
            }
            Some(b'[') => {
                let next_depth = self
                    .current_depth
                    .checked_add(1)
                    .ok_or(ManifestParseError::NestingDepthExceeded)?;
                if next_depth > self.limits.max_nesting_depth() {
                    return Err(ManifestParseError::NestingDepthExceeded);
                }
                Err(ManifestParseError::InvalidType)
            }
            _ => Err(self.classify_wrong_type_or_syntax()),
        }
    }

    fn enter_array(&mut self) -> Result<(), ManifestParseError> {
        self.skip_ws();
        match self.peek() {
            Some(b'[') => {
                self.enter_container_depth()?;
                self.pos += 1;
                Ok(())
            }
            Some(b'{') => {
                let next_depth = self
                    .current_depth
                    .checked_add(1)
                    .ok_or(ManifestParseError::NestingDepthExceeded)?;
                if next_depth > self.limits.max_nesting_depth() {
                    return Err(ManifestParseError::NestingDepthExceeded);
                }
                Err(ManifestParseError::InvalidType)
            }
            _ => Err(self.classify_wrong_type_or_syntax()),
        }
    }

    fn expect_colon(&mut self) -> Result<(), ManifestParseError> {
        self.skip_ws();
        if self.consume_byte(b':') {
            Ok(())
        } else {
            Err(self.unexpected_syntax_error())
        }
    }

    fn classify_non_ascii_at(&self, pos: usize) -> ManifestParseError {
        let Some(&lead) = self.input.get(pos) else {
            return ManifestParseError::InvalidJson;
        };
        let seq_len = match lead {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => return ManifestParseError::InvalidUtf8,
        };
        let Some(end) = pos.checked_add(seq_len) else {
            return ManifestParseError::InvalidUtf8;
        };
        let Some(slice) = self.input.get(pos..end) else {
            return ManifestParseError::InvalidUtf8;
        };
        if core::str::from_utf8(slice).is_ok() {
            ManifestParseError::InvalidJson
        } else {
            ManifestParseError::InvalidUtf8
        }
    }

    fn unexpected_syntax_error(&self) -> ManifestParseError {
        match self.peek() {
            Some(byte) if byte >= 0x80 => self.classify_non_ascii_at(self.pos),
            _ => ManifestParseError::InvalidJson,
        }
    }

    fn matches_keyword(&self, keyword: &[u8]) -> bool {
        let Some(end) = self.pos.checked_add(keyword.len()) else {
            return false;
        };
        let Some(slice) = self.input.get(self.pos..end) else {
            return false;
        };
        if slice != keyword {
            return false;
        }
        is_value_delimiter(self.input.get(end).copied())
    }

    fn classify_wrong_type_or_syntax(&self) -> ManifestParseError {
        match self.peek() {
            Some(b'"' | b'{' | b'[') => ManifestParseError::InvalidType,
            Some(b'0'..=b'9') => ManifestParseError::InvalidType,
            Some(b'-') => match self.input.get(self.pos.saturating_add(1)).copied() {
                Some(b'0'..=b'9') => ManifestParseError::InvalidType,
                _ => ManifestParseError::InvalidJson,
            },
            Some(b't') if self.matches_keyword(b"true") => ManifestParseError::InvalidType,
            Some(b'f') if self.matches_keyword(b"false") => ManifestParseError::InvalidType,
            Some(b'n') if self.matches_keyword(b"null") => ManifestParseError::InvalidType,
            Some(byte) if byte >= 0x80 => self.classify_non_ascii_at(self.pos),
            _ => ManifestParseError::InvalidJson,
        }
    }

    fn parse_object_key_into(&mut self, out: &mut String) -> Result<(), ManifestParseError> {
        self.skip_ws();
        if self.peek() != Some(b'"') {
            return Err(self.unexpected_syntax_error());
        }
        self.parse_string_after_quote_check(out)
    }

    fn parse_string_into(&mut self, out: &mut String) -> Result<(), ManifestParseError> {
        self.skip_ws();
        if self.peek() != Some(b'"') {
            return Err(self.classify_wrong_type_or_syntax());
        }
        self.parse_string_after_quote_check(out)
    }

    fn parse_nullable_string_into(&mut self, out: &mut String) -> Result<bool, ManifestParseError> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') if self.matches_keyword(b"null") => {
                self.pos += 4;
                Ok(false)
            }
            Some(b'"') => {
                self.parse_string_after_quote_check(out)?;
                Ok(true)
            }
            _ => Err(self.classify_wrong_type_or_syntax()),
        }
    }

    fn parse_string_after_quote_check(
        &mut self,
        out: &mut String,
    ) -> Result<(), ManifestParseError> {
        out.clear();
        // Consume opening `"`.
        self.pos += 1;
        let max_bytes = self.limits.max_decoded_string_bytes();

        loop {
            // Fast path for contiguous unescaped ASCII characters (`0x20..=0x7F` excluding `"` and `\`).
            let ascii_start = self.pos;
            let remaining = max_bytes.saturating_sub(out.len());
            let mut ascii_count = 0usize;
            while let Some(&byte) = self.input.get(self.pos) {
                if byte == b'"' || byte == b'\\' || !(0x20..0x80).contains(&byte) {
                    break;
                }
                if ascii_count == remaining {
                    return Err(ManifestParseError::StringLimitExceeded);
                }
                ascii_count += 1;
                self.pos += 1;
            }
            if ascii_count > 0 {
                let slice = self
                    .input
                    .get(ascii_start..self.pos)
                    .ok_or(ManifestParseError::InvalidJson)?;
                let valid =
                    core::str::from_utf8(slice).map_err(|_| ManifestParseError::InvalidUtf8)?;
                out.push_str(valid);
            }

            let Some(byte) = self.peek() else {
                return Err(ManifestParseError::InvalidJson);
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(());
                }
                b'\\' => {
                    self.pos += 1;
                    self.parse_escape_into(out)?;
                }
                0x00..=0x1F => {
                    // RFC 8259 forbids unescaped control characters inside strings.
                    return Err(ManifestParseError::InvalidJson);
                }
                0x80..=0xFF => {
                    let seq_len = match byte {
                        0xC2..=0xDF => 2,
                        0xE0..=0xEF => 3,
                        0xF0..=0xF4 => 4,
                        _ => return Err(ManifestParseError::InvalidUtf8),
                    };
                    let end = self
                        .pos
                        .checked_add(seq_len)
                        .ok_or(ManifestParseError::InvalidUtf8)?;
                    let slice = self
                        .input
                        .get(self.pos..end)
                        .ok_or(ManifestParseError::InvalidUtf8)?;
                    let valid =
                        core::str::from_utf8(slice).map_err(|_| ManifestParseError::InvalidUtf8)?;
                    self.push_str_bounded(out, valid)?;
                    self.pos = end;
                }
                _ => {
                    // Any remaining ASCII byte (`0x20..=0x7F` other than `"` and `\`) is only
                    // reachable if the fast path stopped without consuming it.
                    return Err(ManifestParseError::StringLimitExceeded);
                }
            }
        }
    }

    fn parse_escape_into(&mut self, out: &mut String) -> Result<(), ManifestParseError> {
        let Some(esc) = self.peek() else {
            return Err(ManifestParseError::InvalidJson);
        };
        self.pos += 1;
        let ch = match esc {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{0008}',
            b'f' => '\u{000C}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let code = self.parse_hex4()?;
                if (0xD800..=0xDBFF).contains(&code) {
                    let next_two = self
                        .input
                        .get(self.pos..self.pos.saturating_add(2))
                        .ok_or(ManifestParseError::InvalidJson)?;
                    if next_two != b"\\u" {
                        return Err(ManifestParseError::InvalidJson);
                    }
                    self.pos += 2;
                    let low = self.parse_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(ManifestParseError::InvalidJson);
                    }
                    let scalar =
                        0x10000 + ((u32::from(code - 0xD800) << 10) | u32::from(low - 0xDC00));
                    char::from_u32(scalar).ok_or(ManifestParseError::InvalidJson)?
                } else if (0xDC00..=0xDFFF).contains(&code) {
                    return Err(ManifestParseError::InvalidJson);
                } else {
                    char::from_u32(u32::from(code)).ok_or(ManifestParseError::InvalidJson)?
                }
            }
            _ => return Err(ManifestParseError::InvalidJson),
        };
        self.push_char_bounded(out, ch)
    }

    fn parse_hex4(&mut self) -> Result<u16, ManifestParseError> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or(ManifestParseError::InvalidJson)?;
        let slice = self
            .input
            .get(self.pos..end)
            .ok_or(ManifestParseError::InvalidJson)?;
        let mut value = 0u16;
        for &byte in slice {
            let nibble = match byte {
                b'0'..=b'9' => u16::from(byte - b'0'),
                b'a'..=b'f' => u16::from(byte - b'a' + 10),
                b'A'..=b'F' => u16::from(byte - b'A' + 10),
                _ => return Err(ManifestParseError::InvalidJson),
            };
            value = (value << 4) | nibble;
        }
        self.pos = end;
        Ok(value)
    }

    fn push_str_bounded(&self, out: &mut String, s: &str) -> Result<(), ManifestParseError> {
        let next_len = out
            .len()
            .checked_add(s.len())
            .ok_or(ManifestParseError::StringLimitExceeded)?;
        if next_len > self.limits.max_decoded_string_bytes() {
            return Err(ManifestParseError::StringLimitExceeded);
        }
        out.push_str(s);
        Ok(())
    }

    fn push_char_bounded(&self, out: &mut String, ch: char) -> Result<(), ManifestParseError> {
        let next_len = out
            .len()
            .checked_add(ch.len_utf8())
            .ok_or(ManifestParseError::StringLimitExceeded)?;
        if next_len > self.limits.max_decoded_string_bytes() {
            return Err(ManifestParseError::StringLimitExceeded);
        }
        out.push(ch);
        Ok(())
    }

    fn parse_bool(&mut self) -> Result<bool, ManifestParseError> {
        self.skip_ws();
        match self.peek() {
            Some(b't') if self.matches_keyword(b"true") => {
                self.pos += 4;
                Ok(true)
            }
            Some(b'f') if self.matches_keyword(b"false") => {
                self.pos += 5;
                Ok(false)
            }
            _ => Err(self.classify_wrong_type_or_syntax()),
        }
    }

    fn parse_u64(&mut self) -> Result<u64, ManifestParseError> {
        self.skip_ws();
        match self.peek() {
            Some(b'-') => {
                let next = self.input.get(self.pos.saturating_add(1)).copied();
                match next {
                    Some(b'0') => {
                        if matches!(
                            self.input.get(self.pos.saturating_add(2)).copied(),
                            Some(b'0'..=b'9')
                        ) {
                            Err(ManifestParseError::InvalidJson)
                        } else {
                            Err(ManifestParseError::InvalidNumber)
                        }
                    }
                    Some(b'1'..=b'9') => Err(ManifestParseError::InvalidNumber),
                    _ => Err(ManifestParseError::InvalidJson),
                }
            }
            Some(b'0') => {
                self.pos += 1;
                match self.peek() {
                    Some(b'0'..=b'9') => Err(ManifestParseError::InvalidJson),
                    Some(b'.' | b'e' | b'E') => Err(ManifestParseError::InvalidNumber),
                    other if is_value_delimiter(other) => Ok(0),
                    _ => Err(self.unexpected_syntax_error()),
                }
            }
            Some(b'1'..=b'9') => {
                let mut value = 0u64;
                while let Some(digit @ b'0'..=b'9') = self.peek() {
                    value = value
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(u64::from(digit - b'0')))
                        .ok_or(ManifestParseError::InvalidNumber)?;
                    self.pos += 1;
                }
                match self.peek() {
                    Some(b'.' | b'e' | b'E') => Err(ManifestParseError::InvalidNumber),
                    other if is_value_delimiter(other) => Ok(value),
                    _ => Err(self.unexpected_syntax_error()),
                }
            }
            _ => Err(self.classify_wrong_type_or_syntax()),
        }
    }

    fn parse_object_fields<F>(&mut self, mut on_field: F) -> Result<(), ManifestParseError>
    where
        F: FnMut(&mut Self, &str) -> Result<(), ManifestParseError>,
    {
        self.enter_object()?;
        self.skip_ws();
        if self.consume_byte(b'}') {
            self.exit_container_depth();
            return Ok(());
        }

        let mut key_buf = String::new();
        loop {
            self.parse_object_key_into(&mut key_buf)?;
            self.expect_colon()?;
            on_field(self, &key_buf)?;

            self.skip_ws();
            if self.consume_byte(b',') {
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    return Err(ManifestParseError::InvalidJson);
                }
                continue;
            }
            if self.consume_byte(b'}') {
                self.exit_container_depth();
                return Ok(());
            }
            return Err(self.unexpected_syntax_error());
        }
    }

    fn parse_root_manifest(&mut self) -> Result<ManifestArtifact, ManifestParseError> {
        const F_SCHEMA_VERSION: u16 = 1 << 0;
        const F_ENGINE_VERSION: u16 = 1 << 1;
        const F_ARTIFACT_KIND: u16 = 1 << 2;
        const F_COVERAGE: u16 = 1 << 3;
        const F_OMITTED_DOCUMENTS: u16 = 1 << 4;
        const F_TARGET_AI_SYSTEM: u16 = 1 << 5;
        const F_DOCUMENTS: u16 = 1 << 6;
        const F_COUNTS: u16 = 1 << 7;

        let mut seen = 0u16;
        let mut engine_version: Option<EngineVersion> = None;
        let mut artifact_kind: Option<ArtifactKind> = None;
        let mut coverage: Option<BatchCoverage> = None;
        let mut omitted_documents: Option<u64> = None;
        let mut target_ai_system: Option<Option<TargetAiSystem>> = None;
        let mut parsed_documents: Option<ParsedDocuments> = None;
        let mut counts: Option<RedactedCounts> = None;
        let mut val_buf = String::new();

        self.parse_object_fields(|parser, key| match key {
            "manifest_schema_version" => {
                claim_bit_u16(&mut seen, F_SCHEMA_VERSION)?;
                parser.parse_string_into(&mut val_buf)?;
                if val_buf != MANIFEST_SCHEMA_VERSION {
                    return Err(ManifestParseError::UnsupportedSchemaVersion);
                }
                Ok(())
            }
            "engine_version" => {
                claim_bit_u16(&mut seen, F_ENGINE_VERSION)?;
                parser.parse_string_into(&mut val_buf)?;
                let parsed = EngineVersion::new_with_max_bytes(
                    &val_buf,
                    parser.limits.max_decoded_string_bytes(),
                )
                .map_err(ManifestError::from)?;
                engine_version = Some(parsed);
                Ok(())
            }
            "artifact_kind" => {
                claim_bit_u16(&mut seen, F_ARTIFACT_KIND)?;
                parser.parse_string_into(&mut val_buf)?;
                let kind = ArtifactKind::parse(&val_buf)
                    .ok_or(ManifestParseError::UnsupportedArtifactKind)?;
                match kind {
                    ArtifactKind::RedactedReport => {
                        if (seen & (F_TARGET_AI_SYSTEM | F_DOCUMENTS)) != 0 {
                            return Err(ManifestParseError::UnknownField);
                        }
                    }
                    ArtifactKind::ScanInventory => {
                        if (seen & F_COUNTS) != 0 {
                            return Err(ManifestParseError::UnknownField);
                        }
                        if let Some(docs) = &parsed_documents
                            && docs.seen_processed_or_withheld
                        {
                            return Err(ManifestParseError::Validation(
                                ManifestError::DispositionArtifactKindMismatch,
                            ));
                        }
                    }
                    ArtifactKind::ProcessedInventory => {
                        if (seen & F_COUNTS) != 0 {
                            return Err(ManifestParseError::UnknownField);
                        }
                        if let Some(docs) = &parsed_documents
                            && docs.seen_scanned
                        {
                            return Err(ManifestParseError::Validation(
                                ManifestError::DispositionArtifactKindMismatch,
                            ));
                        }
                    }
                }
                artifact_kind = Some(kind);
                Ok(())
            }
            "coverage" => {
                claim_bit_u16(&mut seen, F_COVERAGE)?;
                parser.parse_string_into(&mut val_buf)?;
                let parsed =
                    BatchCoverage::parse(&val_buf).ok_or(ManifestParseError::InvalidEnumValue)?;
                coverage = Some(parsed);
                Ok(())
            }
            "omitted_documents" => {
                claim_bit_u16(&mut seen, F_OMITTED_DOCUMENTS)?;
                omitted_documents = Some(parser.parse_u64()?);
                Ok(())
            }
            "target_ai_system" => {
                claim_bit_u16(&mut seen, F_TARGET_AI_SYSTEM)?;
                if artifact_kind == Some(ArtifactKind::RedactedReport) || (seen & F_COUNTS) != 0 {
                    return Err(ManifestParseError::UnknownField);
                }
                let present = parser.parse_nullable_string_into(&mut val_buf)?;
                let parsed = if present {
                    Some(TargetAiSystem::new(&val_buf).map_err(ManifestError::from)?)
                } else {
                    None
                };
                target_ai_system = Some(parsed);
                Ok(())
            }
            "documents" => {
                claim_bit_u16(&mut seen, F_DOCUMENTS)?;
                if artifact_kind == Some(ArtifactKind::RedactedReport) || (seen & F_COUNTS) != 0 {
                    return Err(ManifestParseError::UnknownField);
                }
                let private_kind = match artifact_kind {
                    Some(ArtifactKind::ScanInventory) => Some(PrivateArtifactKind::ScanInventory),
                    Some(ArtifactKind::ProcessedInventory) => {
                        Some(PrivateArtifactKind::ProcessedInventory)
                    }
                    _ => None,
                };
                parsed_documents = Some(parser.parse_documents_array(private_kind)?);
                Ok(())
            }
            "counts" => {
                claim_bit_u16(&mut seen, F_COUNTS)?;
                if matches!(
                    artifact_kind,
                    Some(ArtifactKind::ScanInventory | ArtifactKind::ProcessedInventory)
                ) || (seen & (F_TARGET_AI_SYSTEM | F_DOCUMENTS)) != 0
                {
                    return Err(ManifestParseError::UnknownField);
                }
                counts = Some(parser.parse_redacted_counts()?);
                Ok(())
            }
            _ => Err(ManifestParseError::UnknownField),
        })?;

        // Check trailing data before assembling domain objects so syntax/trailing errors
        // always take precedence over incomplete-object missing-field checks.
        self.finish_eof()?;

        if (seen & F_SCHEMA_VERSION) == 0 {
            return Err(ManifestParseError::MissingField);
        }
        let engine_version = engine_version.ok_or(ManifestParseError::MissingField)?;
        let artifact_kind = artifact_kind.ok_or(ManifestParseError::MissingField)?;
        let coverage = coverage.ok_or(ManifestParseError::MissingField)?;
        let omitted_documents = omitted_documents.ok_or(ManifestParseError::MissingField)?;

        match artifact_kind {
            ArtifactKind::ScanInventory | ArtifactKind::ProcessedInventory => {
                let private_kind = match artifact_kind {
                    ArtifactKind::ScanInventory => PrivateArtifactKind::ScanInventory,
                    ArtifactKind::ProcessedInventory => PrivateArtifactKind::ProcessedInventory,
                    ArtifactKind::RedactedReport => {
                        return Err(ManifestParseError::UnsupportedArtifactKind);
                    }
                };
                let target_ai_system = target_ai_system.ok_or(ManifestParseError::MissingField)?;
                let parsed_docs = parsed_documents.ok_or(ManifestParseError::MissingField)?;

                let inventory = PrivateInventory::from_validated_parsed(
                    engine_version,
                    private_kind,
                    coverage,
                    omitted_documents,
                    target_ai_system,
                    parsed_docs.documents,
                    parsed_docs.any_incomplete_or_withheld,
                    self.limits,
                )?;
                Ok(ManifestArtifact::Private(inventory))
            }
            ArtifactKind::RedactedReport => {
                let counts = counts.ok_or(ManifestParseError::MissingField)?;
                let report = RedactedReport::new_with_version_and_limits(
                    engine_version,
                    coverage,
                    omitted_documents,
                    counts,
                    self.limits,
                )?;
                Ok(ManifestArtifact::Redacted(report))
            }
        }
    }

    fn parse_documents_array(
        &mut self,
        known_kind: Option<PrivateArtifactKind>,
    ) -> Result<ParsedDocuments, ManifestParseError> {
        self.enter_array()?;
        self.skip_ws();
        if self.consume_byte(b']') {
            self.exit_container_depth();
            return Ok(ParsedDocuments {
                documents: Vec::new(),
                any_incomplete_or_withheld: false,
                seen_scanned: false,
                seen_processed_or_withheld: false,
            });
        }

        let mut documents = Vec::new();
        let mut path_index = IncrementalPathIndex::default();
        let mut processed_names: BTreeSet<ProcessedName> = BTreeSet::new();
        let mut total_findings = 0usize;
        let mut any_incomplete_or_withheld = false;
        let mut seen_scanned = false;
        let mut seen_processed_or_withheld = false;

        loop {
            if documents.len() >= self.limits.max_documents() {
                return Err(ManifestParseError::Validation(
                    ManifestError::DocumentLimitExceeded,
                ));
            }

            let document = self.parse_document(&mut total_findings)?;

            if let Some(kind) = known_kind {
                validate_disposition_for_kind(kind, document.disposition())?;
            } else {
                match document.disposition() {
                    Disposition::Scanned => {
                        if seen_processed_or_withheld {
                            return Err(ManifestParseError::Validation(
                                ManifestError::DispositionArtifactKindMismatch,
                            ));
                        }
                        seen_scanned = true;
                    }
                    Disposition::Published | Disposition::Withheld => {
                        if seen_scanned {
                            return Err(ManifestParseError::Validation(
                                ManifestError::DispositionArtifactKindMismatch,
                            ));
                        }
                        seen_processed_or_withheld = true;
                    }
                }
            }

            if let Some(processed_name) = document.metadata().processed_name()
                && !processed_names.insert(processed_name)
            {
                return Err(ManifestParseError::Validation(
                    ManifestError::DuplicateProcessedName,
                ));
            }

            path_index.insert(document.metadata().source_path())?;

            if document.status() == DocumentStatus::Incomplete
                || document.disposition() == Disposition::Withheld
            {
                any_incomplete_or_withheld = true;
            }
            documents.push(document);

            self.skip_ws();
            if self.consume_byte(b',') {
                self.skip_ws();
                if self.peek() == Some(b']') {
                    return Err(ManifestParseError::InvalidJson);
                }
                continue;
            }
            if self.consume_byte(b']') {
                self.exit_container_depth();
                return Ok(ParsedDocuments {
                    documents,
                    any_incomplete_or_withheld,
                    seen_scanned,
                    seen_processed_or_withheld,
                });
            }
            return Err(self.unexpected_syntax_error());
        }
    }

    fn parse_document(
        &mut self,
        total_findings: &mut usize,
    ) -> Result<ManifestDocument, ManifestParseError> {
        const F_METADATA: u16 = 1 << 0;
        const F_INTEGRITY: u16 = 1 << 1;
        const F_STATUS: u16 = 1 << 2;
        const F_RISK_LEVEL: u16 = 1 << 3;
        const F_DISPOSITION: u16 = 1 << 4;
        const F_REASON: u16 = 1 << 5;
        const F_ADVISORY_REVIEW: u16 = 1 << 6;
        const F_FINDINGS: u16 = 1 << 7;

        let mut seen = 0u16;
        let mut metadata: Option<DocumentMetadata> = None;
        let mut integrity: Option<DocumentIntegrity> = None;
        let mut status: Option<DocumentStatus> = None;
        let mut risk_level: Option<Option<Severity>> = None;
        let mut disposition: Option<Disposition> = None;
        let mut reason: Option<Option<DocumentReason>> = None;
        let mut advisory_review_required: Option<bool> = None;
        let mut findings: Option<Vec<ManifestFinding>> = None;
        let mut val_buf = String::new();

        self.parse_object_fields(|parser, key| match key {
            "metadata" => {
                claim_bit_u16(&mut seen, F_METADATA)?;
                metadata = Some(parser.parse_document_metadata()?);
                Ok(())
            }
            "integrity" => {
                claim_bit_u16(&mut seen, F_INTEGRITY)?;
                integrity = Some(parser.parse_document_integrity()?);
                Ok(())
            }
            "status" => {
                claim_bit_u16(&mut seen, F_STATUS)?;
                parser.parse_string_into(&mut val_buf)?;
                status = Some(
                    DocumentStatus::parse(&val_buf).ok_or(ManifestParseError::InvalidEnumValue)?,
                );
                Ok(())
            }
            "risk_level" => {
                claim_bit_u16(&mut seen, F_RISK_LEVEL)?;
                let present = parser.parse_nullable_string_into(&mut val_buf)?;
                let parsed = if present {
                    Some(
                        parse_severity_exact(&val_buf)
                            .ok_or(ManifestParseError::InvalidEnumValue)?,
                    )
                } else {
                    None
                };
                risk_level = Some(parsed);
                Ok(())
            }
            "disposition" => {
                claim_bit_u16(&mut seen, F_DISPOSITION)?;
                parser.parse_string_into(&mut val_buf)?;
                disposition =
                    Some(Disposition::parse(&val_buf).ok_or(ManifestParseError::InvalidEnumValue)?);
                Ok(())
            }
            "reason" => {
                claim_bit_u16(&mut seen, F_REASON)?;
                let present = parser.parse_nullable_string_into(&mut val_buf)?;
                let parsed = if present {
                    Some(
                        DocumentReason::parse(&val_buf)
                            .ok_or(ManifestParseError::InvalidEnumValue)?,
                    )
                } else {
                    None
                };
                reason = Some(parsed);
                Ok(())
            }
            "advisory_review_required" => {
                claim_bit_u16(&mut seen, F_ADVISORY_REVIEW)?;
                advisory_review_required = Some(parser.parse_bool()?);
                Ok(())
            }
            "findings" => {
                claim_bit_u16(&mut seen, F_FINDINGS)?;
                findings = Some(parser.parse_findings_array(total_findings)?);
                Ok(())
            }
            _ => Err(ManifestParseError::UnknownField),
        })?;

        let metadata = metadata.ok_or(ManifestParseError::MissingField)?;
        let integrity = integrity.ok_or(ManifestParseError::MissingField)?;
        let status = status.ok_or(ManifestParseError::MissingField)?;
        let risk_level = risk_level.ok_or(ManifestParseError::MissingField)?;
        let disposition = disposition.ok_or(ManifestParseError::MissingField)?;
        let reason = reason.ok_or(ManifestParseError::MissingField)?;
        let advisory_review_required =
            advisory_review_required.ok_or(ManifestParseError::MissingField)?;
        let findings = findings.ok_or(ManifestParseError::MissingField)?;

        let document = ManifestDocument::from_parts_with_max_findings(
            metadata,
            integrity,
            status,
            risk_level,
            disposition,
            reason,
            advisory_review_required,
            findings,
            self.limits.max_findings_per_document(),
        )?;
        Ok(document)
    }

    fn parse_document_metadata(&mut self) -> Result<DocumentMetadata, ManifestParseError> {
        const F_SOURCE_PATH: u16 = 1 << 0;
        const F_PROCESSED_NAME: u16 = 1 << 1;
        const F_FORMAT: u16 = 1 << 2;
        const F_SIZE_BYTES: u16 = 1 << 3;

        let mut seen = 0u16;
        let mut source_path: Option<RelativeManifestPath> = None;
        let mut processed_name: Option<Option<ProcessedName>> = None;
        let mut format: Option<ManifestFormat> = None;
        let mut size_bytes: Option<u64> = None;
        let mut val_buf = String::new();

        self.parse_object_fields(|parser, key| match key {
            "source_path" => {
                claim_bit_u16(&mut seen, F_SOURCE_PATH)?;
                parser.parse_string_into(&mut val_buf)?;
                let path = RelativeManifestPath::new_with_max_bytes(
                    &val_buf,
                    parser.limits.max_decoded_string_bytes(),
                )
                .map_err(ManifestError::from)?;
                source_path = Some(path);
                Ok(())
            }
            "processed_name" => {
                claim_bit_u16(&mut seen, F_PROCESSED_NAME)?;
                let present = parser.parse_nullable_string_into(&mut val_buf)?;
                let parsed = if present {
                    Some(ProcessedName::parse(&val_buf).map_err(ManifestError::from)?)
                } else {
                    None
                };
                processed_name = Some(parsed);
                Ok(())
            }
            "format" => {
                claim_bit_u16(&mut seen, F_FORMAT)?;
                parser.parse_string_into(&mut val_buf)?;
                format = Some(
                    ManifestFormat::parse(&val_buf).ok_or(ManifestParseError::InvalidEnumValue)?,
                );
                Ok(())
            }
            "size_bytes" => {
                claim_bit_u16(&mut seen, F_SIZE_BYTES)?;
                size_bytes = Some(parser.parse_u64()?);
                Ok(())
            }
            _ => Err(ManifestParseError::UnknownField),
        })?;

        let source_path = source_path.ok_or(ManifestParseError::MissingField)?;
        let processed_name = processed_name.ok_or(ManifestParseError::MissingField)?;
        let format = format.ok_or(ManifestParseError::MissingField)?;
        let size_bytes = size_bytes.ok_or(ManifestParseError::MissingField)?;

        Ok(DocumentMetadata::new(
            source_path,
            processed_name,
            format,
            size_bytes,
        ))
    }

    fn parse_document_integrity(&mut self) -> Result<DocumentIntegrity, ManifestParseError> {
        const F_SHA256_ORIGINAL: u16 = 1 << 0;
        const F_SHA256_SANITIZED: u16 = 1 << 1;

        let mut seen = 0u16;
        let mut sha256_original: Option<Option<Sha256Digest>> = None;
        let mut sha256_sanitized: Option<Option<Sha256Digest>> = None;
        let mut val_buf = String::new();

        self.parse_object_fields(|parser, key| match key {
            "sha256_original" => {
                claim_bit_u16(&mut seen, F_SHA256_ORIGINAL)?;
                let present = parser.parse_nullable_string_into(&mut val_buf)?;
                let parsed = if present {
                    Some(Sha256Digest::from_hex(&val_buf).map_err(ManifestError::from)?)
                } else {
                    None
                };
                sha256_original = Some(parsed);
                Ok(())
            }
            "sha256_sanitized" => {
                claim_bit_u16(&mut seen, F_SHA256_SANITIZED)?;
                let present = parser.parse_nullable_string_into(&mut val_buf)?;
                let parsed = if present {
                    Some(Sha256Digest::from_hex(&val_buf).map_err(ManifestError::from)?)
                } else {
                    None
                };
                sha256_sanitized = Some(parsed);
                Ok(())
            }
            _ => Err(ManifestParseError::UnknownField),
        })?;

        let sha256_original = sha256_original.ok_or(ManifestParseError::MissingField)?;
        let sha256_sanitized = sha256_sanitized.ok_or(ManifestParseError::MissingField)?;

        Ok(DocumentIntegrity::new(sha256_original, sha256_sanitized))
    }

    fn parse_findings_array(
        &mut self,
        total_findings: &mut usize,
    ) -> Result<Vec<ManifestFinding>, ManifestParseError> {
        self.enter_array()?;
        self.skip_ws();
        if self.consume_byte(b']') {
            self.exit_container_depth();
            return Ok(Vec::new());
        }

        let mut findings = Vec::new();
        loop {
            if findings.len() >= self.limits.max_findings_per_document() {
                return Err(ManifestParseError::Validation(
                    ManifestError::FindingsPerDocumentLimitExceeded,
                ));
            }
            let next_total =
                total_findings
                    .checked_add(1)
                    .ok_or(ManifestParseError::Validation(
                        ManifestError::TotalFindingsLimitExceeded,
                    ))?;
            if next_total > self.limits.max_total_findings() {
                return Err(ManifestParseError::Validation(
                    ManifestError::TotalFindingsLimitExceeded,
                ));
            }

            let finding = self.parse_finding()?;
            *total_findings = next_total;
            findings.push(finding);

            self.skip_ws();
            if self.consume_byte(b',') {
                self.skip_ws();
                if self.peek() == Some(b']') {
                    return Err(ManifestParseError::InvalidJson);
                }
                continue;
            }
            if self.consume_byte(b']') {
                self.exit_container_depth();
                return Ok(findings);
            }
            return Err(self.unexpected_syntax_error());
        }
    }

    fn parse_finding(&mut self) -> Result<ManifestFinding, ManifestParseError> {
        const F_DETECTOR_ID: u16 = 1 << 0;
        const F_START: u16 = 1 << 1;
        const F_END: u16 = 1 << 2;
        const F_SEVERITY: u16 = 1 << 3;

        let mut seen = 0u16;
        let mut detector: Option<BuiltinDetector> = None;
        let mut start: Option<u64> = None;
        let mut end: Option<u64> = None;
        let mut severity: Option<Severity> = None;
        let mut val_buf = String::new();

        self.parse_object_fields(|parser, key| match key {
            "detector_id" => {
                claim_bit_u16(&mut seen, F_DETECTOR_ID)?;
                parser.parse_string_into(&mut val_buf)?;
                let parsed = parse_builtin_detector(&val_buf).ok_or(
                    ManifestParseError::Validation(ManifestError::UnknownDetector),
                )?;
                detector = Some(parsed);
                Ok(())
            }
            "start" => {
                claim_bit_u16(&mut seen, F_START)?;
                start = Some(parser.parse_u64()?);
                Ok(())
            }
            "end" => {
                claim_bit_u16(&mut seen, F_END)?;
                end = Some(parser.parse_u64()?);
                Ok(())
            }
            "severity" => {
                claim_bit_u16(&mut seen, F_SEVERITY)?;
                parser.parse_string_into(&mut val_buf)?;
                severity = Some(
                    parse_severity_exact(&val_buf).ok_or(ManifestParseError::InvalidEnumValue)?,
                );
                Ok(())
            }
            _ => Err(ManifestParseError::UnknownField),
        })?;

        let detector = detector.ok_or(ManifestParseError::MissingField)?;
        let start = start.ok_or(ManifestParseError::MissingField)?;
        let end = end.ok_or(ManifestParseError::MissingField)?;
        let severity = severity.ok_or(ManifestParseError::MissingField)?;

        let finding = ManifestFinding::from_raw(detector.id(), start, end, severity)?;
        Ok(finding)
    }

    fn parse_redacted_counts(&mut self) -> Result<RedactedCounts, ManifestParseError> {
        const F_FORMATS: u16 = 1 << 0;
        const F_STATUSES: u16 = 1 << 1;
        const F_DISPOSITIONS: u16 = 1 << 2;
        const F_ADVISORY_REVIEW: u16 = 1 << 3;
        const F_DETECTORS: u16 = 1 << 4;
        const F_SEVERITIES: u16 = 1 << 5;

        let mut seen = 0u16;
        let mut formats: Option<BTreeMap<ManifestFormat, u64>> = None;
        let mut statuses: Option<BTreeMap<DocumentStatus, u64>> = None;
        let mut dispositions: Option<BTreeMap<Disposition, u64>> = None;
        let mut advisory_review_required: Option<u64> = None;
        let mut detectors: Option<BTreeMap<BuiltinDetector, u64>> = None;
        let mut severities: Option<BTreeMap<Severity, u64>> = None;

        self.parse_object_fields(|parser, key| match key {
            "formats" => {
                claim_bit_u16(&mut seen, F_FORMATS)?;
                formats = Some(parser.parse_formats_map()?);
                Ok(())
            }
            "statuses" => {
                claim_bit_u16(&mut seen, F_STATUSES)?;
                statuses = Some(parser.parse_statuses_map()?);
                Ok(())
            }
            "dispositions" => {
                claim_bit_u16(&mut seen, F_DISPOSITIONS)?;
                dispositions = Some(parser.parse_dispositions_map()?);
                Ok(())
            }
            "advisory_review_required" => {
                claim_bit_u16(&mut seen, F_ADVISORY_REVIEW)?;
                advisory_review_required = Some(parser.parse_u64()?);
                Ok(())
            }
            "detectors" => {
                claim_bit_u16(&mut seen, F_DETECTORS)?;
                detectors = Some(parser.parse_detectors_map()?);
                Ok(())
            }
            "severities" => {
                claim_bit_u16(&mut seen, F_SEVERITIES)?;
                severities = Some(parser.parse_severities_map()?);
                Ok(())
            }
            _ => Err(ManifestParseError::UnknownField),
        })?;

        let formats = formats.ok_or(ManifestParseError::MissingField)?;
        let statuses = statuses.ok_or(ManifestParseError::MissingField)?;
        let dispositions = dispositions.ok_or(ManifestParseError::MissingField)?;
        let advisory_review_required =
            advisory_review_required.ok_or(ManifestParseError::MissingField)?;
        let detectors = detectors.ok_or(ManifestParseError::MissingField)?;
        let severities = severities.ok_or(ManifestParseError::MissingField)?;

        let counts = RedactedCounts::from_parts_with_limits(
            formats,
            statuses,
            dispositions,
            advisory_review_required,
            detectors,
            severities,
            self.limits,
        )?;
        Ok(counts)
    }

    fn parse_formats_map(&mut self) -> Result<BTreeMap<ManifestFormat, u64>, ManifestParseError> {
        let mut seen = 0u16;
        let mut map = BTreeMap::new();
        self.parse_object_fields(|parser, key| {
            let format = ManifestFormat::parse(key).ok_or(ManifestParseError::InvalidEnumValue)?;
            let bit = 1u16 << (format as u8);
            claim_bit_u16(&mut seen, bit)?;
            let count = parser.parse_u64()?;
            if count == 0 {
                return Err(ManifestParseError::Validation(
                    ManifestError::ZeroCountEntry,
                ));
            }
            map.insert(format, count);
            Ok(())
        })?;
        Ok(map)
    }

    fn parse_statuses_map(&mut self) -> Result<BTreeMap<DocumentStatus, u64>, ManifestParseError> {
        let mut seen = 0u16;
        let mut map = BTreeMap::new();
        self.parse_object_fields(|parser, key| {
            let status = DocumentStatus::parse(key).ok_or(ManifestParseError::InvalidEnumValue)?;
            let bit = 1u16 << (status as u8);
            claim_bit_u16(&mut seen, bit)?;
            let count = parser.parse_u64()?;
            if count == 0 {
                return Err(ManifestParseError::Validation(
                    ManifestError::ZeroCountEntry,
                ));
            }
            map.insert(status, count);
            Ok(())
        })?;
        Ok(map)
    }

    fn parse_dispositions_map(&mut self) -> Result<BTreeMap<Disposition, u64>, ManifestParseError> {
        let mut seen = 0u16;
        let mut map = BTreeMap::new();
        self.parse_object_fields(|parser, key| {
            let disposition =
                Disposition::parse(key).ok_or(ManifestParseError::InvalidEnumValue)?;
            let bit = 1u16 << (disposition as u8);
            claim_bit_u16(&mut seen, bit)?;
            let count = parser.parse_u64()?;
            if count == 0 {
                return Err(ManifestParseError::Validation(
                    ManifestError::ZeroCountEntry,
                ));
            }
            map.insert(disposition, count);
            Ok(())
        })?;
        Ok(map)
    }

    fn parse_detectors_map(
        &mut self,
    ) -> Result<BTreeMap<BuiltinDetector, u64>, ManifestParseError> {
        let mut seen = 0u32;
        let mut map = BTreeMap::new();
        self.parse_object_fields(|parser, key| {
            let detector = parse_builtin_detector(key).ok_or(ManifestParseError::Validation(
                ManifestError::UnknownDetector,
            ))?;
            let bit = 1u32 << (detector.index() as u32);
            if (seen & bit) != 0 {
                return Err(ManifestParseError::DuplicateKey);
            }
            seen |= bit;
            let count = parser.parse_u64()?;
            if count == 0 {
                return Err(ManifestParseError::Validation(
                    ManifestError::ZeroCountEntry,
                ));
            }
            map.insert(detector, count);
            Ok(())
        })?;
        Ok(map)
    }

    fn parse_severities_map(&mut self) -> Result<BTreeMap<Severity, u64>, ManifestParseError> {
        let mut seen = 0u16;
        let mut map = BTreeMap::new();
        self.parse_object_fields(|parser, key| {
            let severity = parse_severity_exact(key).ok_or(ManifestParseError::InvalidEnumValue)?;
            let bit = 1u16 << (severity as u8);
            claim_bit_u16(&mut seen, bit)?;
            let count = parser.parse_u64()?;
            if count == 0 {
                return Err(ManifestParseError::Validation(
                    ManifestError::ZeroCountEntry,
                ));
            }
            map.insert(severity, count);
            Ok(())
        })?;
        Ok(map)
    }
}

const fn is_value_delimiter(byte: Option<u8>) -> bool {
    matches!(
        byte,
        None | Some(b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']')
    )
}

fn claim_bit_u16(mask: &mut u16, bit: u16) -> Result<(), ManifestParseError> {
    if (*mask & bit) != 0 {
        return Err(ManifestParseError::DuplicateKey);
    }
    *mask |= bit;
    Ok(())
}

fn parse_builtin_detector(value: &str) -> Option<BuiltinDetector> {
    BuiltinDetector::ALL
        .binary_search_by(|detector| detector.id().as_str().cmp(value))
        .ok()
        .and_then(|index| BuiltinDetector::ALL.get(index).copied())
}

fn parse_severity_exact(value: &str) -> Option<Severity> {
    match value {
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::BoundedJsonParser;
    use crate::manifest::{
        MAX_DECODED_STRING_BYTES, MAX_NESTING_DEPTH, ManifestLimits, ManifestParseError,
    };

    enum Frame {
        Array {
            expect_value: bool,
        },
        Object {
            expect_key: bool,
            keys: BTreeSet<String>,
        },
    }

    /// Iterative generic bounded JSON structural validator built directly on
    /// `BoundedJsonParser` primitives so unit tests can exercise arbitrary nesting
    /// depths (`MAX_NESTING_DEPTH - 1 / exact / + 1`) and duplicate decoded keys
    /// at every depth up to 16 without risking call-stack recursion.
    fn validate_bounded_json_structure(
        input: &[u8],
        limits: ManifestLimits,
    ) -> Result<(), ManifestParseError> {
        let mut parser = BoundedJsonParser::new(input, limits)?;
        let mut stack: Vec<Frame> = Vec::new();
        let mut scratch = String::new();
        let mut root_parsed = false;

        loop {
            let need_value = match stack.last_mut() {
                None => {
                    if root_parsed {
                        return parser.finish_eof();
                    }
                    root_parsed = true;
                    true
                }
                Some(Frame::Array { expect_value }) => {
                    if *expect_value {
                        *expect_value = false;
                        true
                    } else {
                        parser.skip_ws();
                        if parser.consume_byte(b',') {
                            parser.skip_ws();
                            if parser.peek() == Some(b']') {
                                return Err(ManifestParseError::InvalidJson);
                            }
                            true
                        } else if parser.consume_byte(b']') {
                            parser.exit_container_depth();
                            let _ = stack.pop();
                            false
                        } else {
                            return Err(parser.unexpected_syntax_error());
                        }
                    }
                }
                Some(Frame::Object { expect_key, keys }) => {
                    if !*expect_key {
                        parser.skip_ws();
                        if parser.consume_byte(b',') {
                            parser.skip_ws();
                            if parser.peek() == Some(b'}') {
                                return Err(ManifestParseError::InvalidJson);
                            }
                        } else if parser.consume_byte(b'}') {
                            parser.exit_container_depth();
                            let _ = stack.pop();
                            continue;
                        } else {
                            return Err(parser.unexpected_syntax_error());
                        }
                    }
                    *expect_key = false;
                    parser.parse_object_key_into(&mut scratch)?;
                    if !keys.insert(scratch.clone()) {
                        return Err(ManifestParseError::DuplicateKey);
                    }
                    parser.expect_colon()?;
                    true
                }
            };

            if !need_value {
                continue;
            }

            parser.skip_ws();
            match parser.peek() {
                Some(b'{') => {
                    parser.enter_container_depth()?;
                    parser.pos += 1;
                    parser.skip_ws();
                    if parser.consume_byte(b'}') {
                        parser.exit_container_depth();
                    } else {
                        stack.push(Frame::Object {
                            expect_key: true,
                            keys: BTreeSet::new(),
                        });
                    }
                }
                Some(b'[') => {
                    parser.enter_container_depth()?;
                    parser.pos += 1;
                    parser.skip_ws();
                    if parser.consume_byte(b']') {
                        parser.exit_container_depth();
                    } else {
                        stack.push(Frame::Array { expect_value: true });
                    }
                }
                Some(b'"') => {
                    parser.parse_string_into(&mut scratch)?;
                }
                Some(b't') if parser.matches_keyword(b"true") => {
                    parser.pos += 4;
                }
                Some(b'f') if parser.matches_keyword(b"false") => {
                    parser.pos += 5;
                }
                Some(b'n') if parser.matches_keyword(b"null") => {
                    parser.pos += 4;
                }
                Some(b'0'..=b'9') => {
                    let _ = parser.parse_u64()?;
                }
                _ => return Err(parser.unexpected_syntax_error()),
            }
        }
    }

    #[test]
    fn bounded_parser_enforces_default_nesting_depth_16_minus_exact_plus() {
        for (depth, expected_ok) in [
            (MAX_NESTING_DEPTH - 1, true),
            (MAX_NESTING_DEPTH, true),
            (MAX_NESTING_DEPTH + 1, false),
            (1_000, false),
        ] {
            let mut array_json = String::with_capacity(depth * 2);
            for _ in 0..depth {
                array_json.push('[');
            }
            for _ in 0..depth {
                array_json.push(']');
            }
            let res =
                validate_bounded_json_structure(array_json.as_bytes(), ManifestLimits::default());
            if expected_ok {
                assert_eq!(res, Ok(()), "array depth {depth} should succeed");
            } else {
                assert_eq!(
                    res,
                    Err(ManifestParseError::NestingDepthExceeded),
                    "array depth {depth} should fail"
                );
            }

            let mut obj_json = String::new();
            for _ in 0..(depth - 1) {
                obj_json.push_str(r#"{"a":"#);
            }
            obj_json.push_str("{}");
            for _ in 0..(depth - 1) {
                obj_json.push('}');
            }
            let res =
                validate_bounded_json_structure(obj_json.as_bytes(), ManifestLimits::default());
            if expected_ok {
                assert_eq!(res, Ok(()), "object depth {depth} should succeed");
            } else {
                assert_eq!(
                    res,
                    Err(ManifestParseError::NestingDepthExceeded),
                    "object depth {depth} should fail"
                );
            }
        }
    }

    #[test]
    fn bounded_parser_rejects_duplicate_decoded_keys_at_every_depth_up_to_16() {
        for depth in 1..=MAX_NESTING_DEPTH {
            let mut json = String::new();
            for _ in 1..depth {
                json.push_str(r#"{"n":"#);
            }
            json.push_str(r#"{"dup":1,"d\u0075p":2}"#);
            for _ in 1..depth {
                json.push('}');
            }
            assert_eq!(
                validate_bounded_json_structure(json.as_bytes(), ManifestLimits::default()),
                Err(ManifestParseError::DuplicateKey),
                "duplicate decoded key at depth {depth} must fail"
            );
        }
    }

    #[test]
    fn bounded_parser_decoded_string_cap_with_escapes_and_surrogates() {
        // 512 * \u00e9 = 1024 decoded UTF-8 bytes (3072 encoded bytes) -> exact cap passes.
        let exact_2byte = format!(r#""{}""#, r"\u00e9".repeat(MAX_DECODED_STRING_BYTES / 2));
        assert_eq!(
            validate_bounded_json_structure(exact_2byte.as_bytes(), ManifestLimits::default()),
            Ok(())
        );

        let over_2byte = format!(r#""{}a""#, r"\u00e9".repeat(MAX_DECODED_STRING_BYTES / 2));
        assert_eq!(
            validate_bounded_json_structure(over_2byte.as_bytes(), ManifestLimits::default()),
            Err(ManifestParseError::StringLimitExceeded)
        );

        // 256 * \uD83D\uDE00 = 1024 decoded UTF-8 bytes (3072 encoded bytes) -> exact cap passes.
        let exact_4byte = format!(
            r#""{}""#,
            r"\uD83D\uDE00".repeat(MAX_DECODED_STRING_BYTES / 4)
        );
        assert_eq!(
            validate_bounded_json_structure(exact_4byte.as_bytes(), ManifestLimits::default()),
            Ok(())
        );

        // 255 * 4 + 3 + 4 = 1027 > 1024 -> fails before pushing final surrogate pair.
        let over_4byte = format!(
            r#""{}aaa\uD83D\uDE00""#,
            r"\uD83D\uDE00".repeat((MAX_DECODED_STRING_BYTES / 4) - 1)
        );
        assert_eq!(
            validate_bounded_json_structure(over_4byte.as_bytes(), ManifestLimits::default()),
            Err(ManifestParseError::StringLimitExceeded)
        );

        // Incremental stop: over-cap string followed by malformed escape stops at byte 1025.
        let incremental = format!(r#""{}\z""#, "a".repeat(MAX_DECODED_STRING_BYTES + 1));
        assert_eq!(
            validate_bounded_json_structure(incremental.as_bytes(), ManifestLimits::default()),
            Err(ManifestParseError::StringLimitExceeded)
        );
    }

    #[test]
    fn bounded_parser_rejects_hostile_escapes_and_invalid_utf8() {
        for bad in [
            br#""\uD800""#.as_slice(),
            br#""\uD800a""#.as_slice(),
            br#""\uD800\u0041""#.as_slice(),
            br#""\uD800\uD800""#.as_slice(),
            br#""\uDC00""#.as_slice(),
            br#""\uDE00\uD83D""#.as_slice(),
            br#""\u123""#.as_slice(),
            br#""\u123g""#.as_slice(),
            br#""\x41""#.as_slice(),
            br#""\a""#.as_slice(),
            b"\"line\nbreak\"".as_slice(),
            b"\"nul\x00byte\"".as_slice(),
            b"\"\t\"".as_slice(),
            b"\"unterminated".as_slice(),
        ] {
            assert_eq!(
                validate_bounded_json_structure(bad, ManifestLimits::default()),
                Err(ManifestParseError::InvalidJson),
                "expected InvalidJson for {bad:?}"
            );
        }

        for bad_utf8 in [
            b"\"\xFF\"".as_slice(),
            b"\"\xC0\xAF\"".as_slice(),
            b"\"\xE0\x80\xAF\"".as_slice(),
            b"\"\xED\xA0\x80\"".as_slice(),
            b"\"\xF4\x90\x80\x80\"".as_slice(),
            b"\"\xC2\"".as_slice(),
            b"\"\xE2\x82\"".as_slice(),
            b"\"\xF0\x9F\x98\"".as_slice(),
            b"\xFF".as_slice(),
        ] {
            assert_eq!(
                validate_bounded_json_structure(bad_utf8, ManifestLimits::default()),
                Err(ManifestParseError::InvalidUtf8),
                "expected InvalidUtf8 for {bad_utf8:?}"
            );
        }
    }
}
