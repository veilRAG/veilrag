use std::fmt;

use serde_core::ser::{self, SerializeMap, SerializeSeq, SerializeStruct};
use serde_core::{Serialize, Serializer};

use crate::finding::Severity;

use super::error::ManifestSerializeError;
use super::types::{
    DocumentIntegrity, DocumentMetadata, DocumentReason, ManifestDocument, ManifestFinding,
    ProcessedName, Sha256Digest,
};
use super::{
    ArtifactKind, MANIFEST_SCHEMA_VERSION, ManifestArtifact, ManifestLimits, PrivateInventory,
    RedactedCounts, RedactedReport,
};

impl ser::Error for ManifestSerializeError {
    fn custom<T: fmt::Display>(_msg: T) -> Self {
        // Privacy guarantee: never retain formatted external messages.
        Self::UnsupportedValue
    }
}

/// Sink abstraction used by [`BoundedJsonSerializer`] so serialization can
/// target a `Vec<u8>` or a counting sink without buffering past the byte cap.
pub(crate) trait JsonSink {
    fn write_bytes(&mut self, bytes: &[u8]);
}

impl JsonSink for Vec<u8> {
    fn write_bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

/// Incremental bounded compact JSON serializer implementing [`serde_core::Serializer`].
///
/// Enforces:
/// - `max_artifact_bytes` before writing any byte
/// - `max_nesting_depth` (root container = depth 1) on every `{` and `[`
/// - `max_decoded_string_bytes` on every object key and string value
/// - compact RFC 8259 JSON with no trailing newline
pub(crate) struct BoundedJsonSerializer<'a, S: JsonSink> {
    sink: &'a mut S,
    limits: ManifestLimits,
    bytes_written: usize,
    current_depth: usize,
}

impl<'a, S: JsonSink> BoundedJsonSerializer<'a, S> {
    pub(crate) const fn new(sink: &'a mut S, limits: ManifestLimits) -> Self {
        Self {
            sink,
            limits,
            bytes_written: 0,
            current_depth: 0,
        }
    }

    #[cfg(test)]
    pub(crate) const fn bytes_written(&self) -> usize {
        self.bytes_written
    }

    fn write_raw(&mut self, bytes: &[u8]) -> Result<(), ManifestSerializeError> {
        let next = self
            .bytes_written
            .checked_add(bytes.len())
            .ok_or(ManifestSerializeError::ByteLimitExceeded)?;
        if next > self.limits.max_artifact_bytes() {
            return Err(ManifestSerializeError::ByteLimitExceeded);
        }
        self.sink.write_bytes(bytes);
        self.bytes_written = next;
        Ok(())
    }

    fn write_byte(&mut self, byte: u8) -> Result<(), ManifestSerializeError> {
        self.write_raw(&[byte])
    }

    fn enter_container(&mut self, open_byte: u8) -> Result<(), ManifestSerializeError> {
        let next_depth = self
            .current_depth
            .checked_add(1)
            .ok_or(ManifestSerializeError::NestingDepthExceeded)?;
        if next_depth > self.limits.max_nesting_depth() {
            return Err(ManifestSerializeError::NestingDepthExceeded);
        }
        self.current_depth = next_depth;
        self.write_byte(open_byte)
    }

    fn exit_container(&mut self, close_byte: u8) -> Result<(), ManifestSerializeError> {
        self.write_byte(close_byte)?;
        self.current_depth = self.current_depth.saturating_sub(1);
        Ok(())
    }

    fn write_json_string(&mut self, value: &str) -> Result<(), ManifestSerializeError> {
        if value.len() > self.limits.max_decoded_string_bytes() {
            return Err(ManifestSerializeError::StringLimitExceeded);
        }
        self.write_byte(b'"')?;

        let bytes = value.as_bytes();
        let mut chunk_start = 0usize;
        let mut index = 0usize;
        while index < bytes.len() {
            let byte = bytes[index];
            let escape: Option<&[u8]> = match byte {
                b'"' => Some(b"\\\""),
                b'\\' => Some(b"\\\\"),
                0x08 => Some(b"\\b"),
                0x0c => Some(b"\\f"),
                b'\n' => Some(b"\\n"),
                b'\r' => Some(b"\\r"),
                b'\t' => Some(b"\\t"),
                0x00..=0x1f => None,
                _ => {
                    index += 1;
                    continue;
                }
            };

            if chunk_start < index {
                self.write_raw(&bytes[chunk_start..index])?;
            }
            if let Some(esc) = escape {
                self.write_raw(esc)?;
            } else {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let unicode_escape = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(byte >> 4) as usize],
                    HEX[(byte & 0x0f) as usize],
                ];
                self.write_raw(&unicode_escape)?;
            }
            index += 1;
            chunk_start = index;
        }

        if chunk_start < bytes.len() {
            self.write_raw(&bytes[chunk_start..])?;
        }
        self.write_byte(b'"')
    }

    fn write_u64_decimal(&mut self, mut value: u64) -> Result<(), ManifestSerializeError> {
        let mut buf = [0u8; 20];
        let mut pos = buf.len();
        loop {
            pos -= 1;
            buf[pos] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        self.write_raw(&buf[pos..])
    }
}

pub(crate) fn serialize_to_vec_bounded<T: Serialize>(
    value: &T,
    limits: ManifestLimits,
) -> Result<Vec<u8>, ManifestSerializeError> {
    let mut out = Vec::new();
    let mut serializer = BoundedJsonSerializer::new(&mut out, limits);
    value.serialize(&mut serializer)?;
    Ok(out)
}

pub(crate) fn serialize_to_string_bounded<T: Serialize>(
    value: &T,
    limits: ManifestLimits,
) -> Result<String, ManifestSerializeError> {
    let bytes = serialize_to_vec_bounded(value, limits)?;
    String::from_utf8(bytes).map_err(|_| ManifestSerializeError::UnsupportedValue)
}

pub(crate) struct BoundedSeq<'a, 'b, S: JsonSink> {
    ser: &'a mut BoundedJsonSerializer<'b, S>,
    first: bool,
}

impl<S: JsonSink> SerializeSeq for BoundedSeq<'_, '_, S> {
    type Ok = ();
    type Error = ManifestSerializeError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        if !self.first {
            self.ser.write_byte(b',')?;
        }
        self.first = false;
        value.serialize(&mut *self.ser)
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.ser.exit_container(b']')
    }
}

pub(crate) struct BoundedMap<'a, 'b, S: JsonSink> {
    ser: &'a mut BoundedJsonSerializer<'b, S>,
    first: bool,
}

impl<S: JsonSink> SerializeMap for BoundedMap<'_, '_, S> {
    type Ok = ();
    type Error = ManifestSerializeError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Self::Error> {
        if !self.first {
            self.ser.write_byte(b',')?;
        }
        self.first = false;
        key.serialize(MapKeySerializer { ser: self.ser })
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.ser.write_byte(b':')?;
        value.serialize(&mut *self.ser)
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.ser.exit_container(b'}')
    }
}

pub(crate) struct BoundedStruct<'a, 'b, S: JsonSink> {
    ser: &'a mut BoundedJsonSerializer<'b, S>,
    first: bool,
}

impl<S: JsonSink> SerializeStruct for BoundedStruct<'_, '_, S> {
    type Ok = ();
    type Error = ManifestSerializeError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        if !self.first {
            self.ser.write_byte(b',')?;
        }
        self.first = false;
        self.ser.write_json_string(key)?;
        self.ser.write_byte(b':')?;
        value.serialize(&mut *self.ser)
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.ser.exit_container(b'}')
    }
}

struct MapKeySerializer<'a, 'b, S: JsonSink> {
    ser: &'a mut BoundedJsonSerializer<'b, S>,
}

impl<S: JsonSink> Serializer for MapKeySerializer<'_, '_, S> {
    type Ok = ();
    type Error = ManifestSerializeError;
    type SerializeSeq = ser::Impossible<(), ManifestSerializeError>;
    type SerializeTuple = ser::Impossible<(), ManifestSerializeError>;
    type SerializeTupleStruct = ser::Impossible<(), ManifestSerializeError>;
    type SerializeTupleVariant = ser::Impossible<(), ManifestSerializeError>;
    type SerializeMap = ser::Impossible<(), ManifestSerializeError>;
    type SerializeStruct = ser::Impossible<(), ManifestSerializeError>;
    type SerializeStructVariant = ser::Impossible<(), ManifestSerializeError>;

    fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
        self.ser.write_json_string(v)
    }

    fn serialize_bool(self, _v: bool) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_i8(self, _v: i8) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_i16(self, _v: i16) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_i32(self, _v: i32) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_i64(self, _v: i64) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_u8(self, _v: u8) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_u16(self, _v: u16) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_u32(self, _v: u32) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_u64(self, _v: u64) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_f32(self, _v: f32) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_f64(self, _v: f64) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_char(self, _v: char) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_bytes(self, _v: &[u8]) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_some<T: ?Sized + Serialize>(self, _value: &T) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        self.ser.write_json_string(variant)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
}

impl<'a, 'b, S: JsonSink> Serializer for &'a mut BoundedJsonSerializer<'b, S> {
    type Ok = ();
    type Error = ManifestSerializeError;
    type SerializeSeq = BoundedSeq<'a, 'b, S>;
    type SerializeTuple = ser::Impossible<(), ManifestSerializeError>;
    type SerializeTupleStruct = ser::Impossible<(), ManifestSerializeError>;
    type SerializeTupleVariant = ser::Impossible<(), ManifestSerializeError>;
    type SerializeMap = BoundedMap<'a, 'b, S>;
    type SerializeStruct = BoundedStruct<'a, 'b, S>;
    type SerializeStructVariant = ser::Impossible<(), ManifestSerializeError>;

    fn serialize_bool(self, v: bool) -> Result<Self::Ok, Self::Error> {
        self.write_raw(if v { b"true" } else { b"false" })
    }

    fn serialize_i8(self, _v: i8) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_i16(self, _v: i16) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_i32(self, _v: i32) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_i64(self, _v: i64) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }

    fn serialize_u8(self, v: u8) -> Result<Self::Ok, Self::Error> {
        self.write_u64_decimal(u64::from(v))
    }
    fn serialize_u16(self, v: u16) -> Result<Self::Ok, Self::Error> {
        self.write_u64_decimal(u64::from(v))
    }
    fn serialize_u32(self, v: u32) -> Result<Self::Ok, Self::Error> {
        self.write_u64_decimal(u64::from(v))
    }
    fn serialize_u64(self, v: u64) -> Result<Self::Ok, Self::Error> {
        self.write_u64_decimal(v)
    }

    fn serialize_f32(self, _v: f32) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_f64(self, _v: f64) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
    fn serialize_char(self, v: char) -> Result<Self::Ok, Self::Error> {
        let mut buf = [0u8; 4];
        self.write_json_string(v.encode_utf8(&mut buf))
    }

    fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
        self.write_json_string(v)
    }

    fn serialize_bytes(self, _v: &[u8]) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }

    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        self.write_raw(b"null")
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        self.write_raw(b"null")
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<Self::Ok, Self::Error> {
        self.write_raw(b"null")
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        self.write_json_string(variant)
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }

    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        self.enter_container(b'[')?;
        Ok(BoundedSeq {
            ser: self,
            first: true,
        })
    }

    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        self.enter_container(b'{')?;
        Ok(BoundedMap {
            ser: self,
            first: true,
        })
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        self.enter_container(b'{')?;
        Ok(BoundedStruct {
            ser: self,
            first: true,
        })
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(ManifestSerializeError::UnsupportedValue)
    }
}

struct WireDigest(Sha256Digest);

impl Serialize for WireDigest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let hex = self.0.to_hex_bytes();
        let hex_str = core::str::from_utf8(&hex)
            .map_err(|_| ser::Error::custom("digest hex is valid UTF-8"))?;
        serializer.serialize_str(hex_str)
    }
}

struct WireProcessedName(ProcessedName);

impl Serialize for WireProcessedName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0u8; 10];
        let mut ordinal = self.0.ordinal();
        for slot in (0..5).rev() {
            buf[slot] = b'0' + (ordinal % 10) as u8;
            ordinal /= 10;
        }
        buf[5] = b'.';
        let ext = self.0.format().as_str().as_bytes();
        let len = 6 + ext.len();
        buf[6..len].copy_from_slice(ext);
        let name = core::str::from_utf8(&buf[..len])
            .map_err(|_| ser::Error::custom("processed name is valid UTF-8"))?;
        serializer.serialize_str(name)
    }
}

impl Serialize for ManifestFinding {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("ManifestFinding", 4)?;
        state.serialize_field("detector_id", self.detector_id().as_str())?;
        state.serialize_field("start", &self.start())?;
        state.serialize_field("end", &self.end())?;
        state.serialize_field("severity", self.severity().as_str())?;
        state.end()
    }
}

impl Serialize for DocumentMetadata {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("DocumentMetadata", 4)?;
        state.serialize_field("source_path", self.source_path().as_str())?;
        state.serialize_field(
            "processed_name",
            &self.processed_name().map(WireProcessedName),
        )?;
        state.serialize_field("format", self.format().as_str())?;
        state.serialize_field("size_bytes", &self.size_bytes())?;
        state.end()
    }
}

impl Serialize for DocumentIntegrity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("DocumentIntegrity", 2)?;
        state.serialize_field("sha256_original", &self.sha256_original().map(WireDigest))?;
        state.serialize_field("sha256_sanitized", &self.sha256_sanitized().map(WireDigest))?;
        state.end()
    }
}

impl Serialize for ManifestDocument {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("ManifestDocument", 8)?;
        state.serialize_field("metadata", self.metadata())?;
        state.serialize_field("integrity", self.integrity())?;
        state.serialize_field("status", self.status().as_str())?;
        state.serialize_field("risk_level", &self.risk_level().map(Severity::as_str))?;
        state.serialize_field("disposition", self.disposition().as_str())?;
        state.serialize_field("reason", &self.reason().map(DocumentReason::as_str))?;
        state.serialize_field("advisory_review_required", &self.advisory_review_required())?;
        state.serialize_field("findings", self.findings())?;
        state.end()
    }
}

impl Serialize for PrivateInventory {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("PrivateInventory", 7)?;
        state.serialize_field("manifest_schema_version", MANIFEST_SCHEMA_VERSION)?;
        state.serialize_field("engine_version", self.engine_version().as_str())?;
        state.serialize_field("artifact_kind", self.artifact_kind().as_str())?;
        state.serialize_field("coverage", self.coverage().as_str())?;
        state.serialize_field("omitted_documents", &self.omitted_documents())?;
        state.serialize_field(
            "target_ai_system",
            &self.target_ai_system().map(|target| target.as_str()),
        )?;
        state.serialize_field("documents", self.documents())?;
        state.end()
    }
}

struct SparsePairMap<'a>(&'a [(&'static str, u64)]);

impl Serialize for SparsePairMap<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for &(key, count) in self.0 {
            map.serialize_entry(key, &count)?;
        }
        map.end()
    }
}

impl Serialize for RedactedCounts {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let formats: Vec<(&'static str, u64)> = self
            .formats_iter()
            .map(|(format, count)| (format.as_str(), count))
            .collect();
        let statuses: Vec<(&'static str, u64)> = self
            .statuses_iter()
            .map(|(status, count)| (status.as_str(), count))
            .collect();
        let dispositions: Vec<(&'static str, u64)> = self
            .dispositions_iter()
            .map(|(disposition, count)| (disposition.as_str(), count))
            .collect();
        let detectors: Vec<(&'static str, u64)> = self
            .detectors_iter()
            .map(|(detector, count)| (detector.id().as_str(), count))
            .collect();
        let severities: Vec<(&'static str, u64)> = self
            .severities_iter()
            .map(|(severity, count)| (severity.as_str(), count))
            .collect();

        let mut state = serializer.serialize_struct("RedactedCounts", 6)?;
        state.serialize_field("formats", &SparsePairMap(&formats))?;
        state.serialize_field("statuses", &SparsePairMap(&statuses))?;
        state.serialize_field("dispositions", &SparsePairMap(&dispositions))?;
        state.serialize_field("advisory_review_required", &self.advisory_review_required())?;
        state.serialize_field("detectors", &SparsePairMap(&detectors))?;
        state.serialize_field("severities", &SparsePairMap(&severities))?;
        state.end()
    }
}

impl Serialize for RedactedReport {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("RedactedReport", 6)?;
        state.serialize_field("manifest_schema_version", MANIFEST_SCHEMA_VERSION)?;
        state.serialize_field("engine_version", self.engine_version().as_str())?;
        state.serialize_field("artifact_kind", ArtifactKind::RedactedReport.as_str())?;
        state.serialize_field("coverage", self.coverage().as_str())?;
        state.serialize_field("omitted_documents", &self.omitted_documents())?;
        state.serialize_field("counts", self.counts())?;
        state.end()
    }
}

impl Serialize for ManifestArtifact {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Private(inventory) => inventory.serialize(serializer),
            Self::Redacted(report) => report.serialize(serializer),
        }
    }
}
