#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg(unix)]

mod common;

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::{RunOutput, TempDir, assert_bytes_unchanged, run_veilrag};

const PARENT_MARKER: &str = "SYNTH_T163_PARENT_5N8R";
const TARGET_LABEL: &str = "target-synth-t163-9qk";
const INVALID_TARGET_MARKER: &str = "Bad_Target_T163_Marker";

const FILE_ALPHA: &str = "a_alpha.txt";
const FILE_BETA: &str = "b_beta.md";
const FILE_GAMMA: &str = "c_gamma.json";
const FILE_DELTA: &str = "d_delta.csv";
const FILE_EPSILON: &str = "e_epsilon.env";

const CONTENT_TXT: &str = "SYNTH_T163_CONTENT_TXT_6KQ";
const CONTENT_JSON: &str = "SYNTH_T163_CONTENT_JSON_8M2";
const CONTENT_CSV: &str = "SYNTH_T163_CONTENT_CSV_3V7";
const CONTENT_ENV: &str = "SYNTH_T163_CONTENT_ENV_5X1";
const HEALTH_VALUE: &str = "SYNTH_T163_HEALTH_7D2";
const DNI_VALUE: &str = "12345678Z";
const EMAIL_VALUE: &str = "alice@example.com";

const WARNING_SYNTAX: &str = "Warning: incomplete scan - structured syntax error.\n";

const TOP_PRIVATE_KEYS: [&str; 7] = [
    "manifest_schema_version",
    "engine_version",
    "artifact_kind",
    "coverage",
    "omitted_documents",
    "target_ai_system",
    "documents",
];
const TOP_REDACTED_KEYS: [&str; 6] = [
    "manifest_schema_version",
    "engine_version",
    "artifact_kind",
    "coverage",
    "omitted_documents",
    "counts",
];
const DOC_KEYS: [&str; 8] = [
    "metadata",
    "integrity",
    "status",
    "risk_level",
    "disposition",
    "reason",
    "advisory_review_required",
    "findings",
];
const METADATA_KEYS: [&str; 4] = ["source_path", "processed_name", "format", "size_bytes"];
const INTEGRITY_KEYS: [&str; 2] = ["sha256_original", "sha256_sanitized"];
const FINDING_KEYS: [&str; 4] = ["detector_id", "start", "end", "severity"];
const COUNT_KEYS: [&str; 6] = [
    "formats",
    "statuses",
    "dispositions",
    "advisory_review_required",
    "detectors",
    "severities",
];

const SENSITIVE_STREAM_MARKERS: [&str; 17] = [
    PARENT_MARKER,
    TARGET_LABEL,
    FILE_ALPHA,
    FILE_BETA,
    FILE_GAMMA,
    FILE_DELTA,
    FILE_EPSILON,
    CONTENT_TXT,
    CONTENT_JSON,
    CONTENT_CSV,
    CONTENT_ENV,
    HEALTH_VALUE,
    DNI_VALUE,
    EMAIL_VALUE,
    "a_alpha",
    "b_beta",
    "c_gamma",
];

const SENSITIVE_CONTENT_MARKERS: [&str; 8] = [
    PARENT_MARKER,
    CONTENT_TXT,
    CONTENT_JSON,
    CONTENT_CSV,
    CONTENT_ENV,
    HEALTH_VALUE,
    DNI_VALUE,
    EMAIL_VALUE,
];

fn os(value: &str) -> OsString {
    OsString::from(value)
}

fn json_error(message: &str) -> Box<dyn Error> {
    Box::new(io::Error::new(
        io::ErrorKind::InvalidData,
        message.to_string(),
    ))
}

fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn optional_json_string(value: Option<&str>) -> String {
    match value {
        Some(text) => json_string(text),
        None => String::from("null"),
    }
}

fn assert_output_code(case_id: &str, output: &RunOutput, expected: i32) {
    assert!(
        output.code == Some(expected),
        "unexpected exit code case={case_id}"
    );
}

fn assert_text_eq(case_id: &str, channel: &str, actual: &str, expected: &str) {
    assert!(
        actual == expected,
        "unexpected output case={case_id} channel={channel} actual_len={} expected_len={}",
        actual.len(),
        expected.len()
    );
}

fn assert_bytes_eq(case_id: &str, channel: &str, actual: &[u8], expected: &[u8]) {
    assert!(
        actual == expected,
        "unexpected bytes case={case_id} channel={channel} actual_len={} expected_len={}",
        actual.len(),
        expected.len()
    );
}

fn assert_no_markers(case_id: &str, channel: &str, rendered: &str, markers: &[&str]) {
    for (idx, marker) in markers.iter().enumerate() {
        if marker.is_empty() {
            continue;
        }
        assert!(
            !rendered.contains(marker),
            "sensitive marker disclosed idx={idx} case={case_id} channel={channel}"
        );
    }
}

fn assert_channel_privacy(case_id: &str, output: &RunOutput, extra_markers: &[&str]) {
    let mut markers = SENSITIVE_STREAM_MARKERS.to_vec();
    markers.extend_from_slice(extra_markers);
    assert_no_markers(case_id, "stdout", &output.stdout, &markers);
    assert_no_markers(case_id, "stderr", &output.stderr, &markers);
}

fn assert_private_artifact_privacy(case_id: &str, text: &str) {
    assert_no_markers(
        case_id,
        "private_artifact",
        text,
        &SENSITIVE_CONTENT_MARKERS,
    );
}

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut words = [0u32; 64];
        for (idx, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            words[idx] = u32::from_be_bytes(*word);
        }
        for idx in 16..64 {
            let x = words[idx - 15];
            let y = words[idx - 2];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            words[idx] = words[idx - 16]
                .wrapping_add(s0)
                .wrapping_add(words[idx - 7])
                .wrapping_add(s1);
        }

        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];

        for (&k, &word) in K.iter().zip(words.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    format!(
        "{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExpectedFinding {
    detector_id: &'static str,
    start: usize,
    end: usize,
    severity: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExpectedDocument {
    source_path: String,
    format: &'static str,
    size_bytes: usize,
    sha256_original: Option<String>,
    status: &'static str,
    risk_level: Option<&'static str>,
    reason: Option<&'static str>,
    advisory_review_required: bool,
    findings: Vec<ExpectedFinding>,
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 0,
    }
}

fn sort_findings(findings: &mut [ExpectedFinding]) {
    findings.sort_by(|left, right| {
        (left.start, left.end, left.detector_id, left.severity).cmp(&(
            right.start,
            right.end,
            right.detector_id,
            right.severity,
        ))
    });
}

fn expected_complete_document(
    source_path: &str,
    format: &'static str,
    bytes: &[u8],
    mut findings: Vec<ExpectedFinding>,
) -> ExpectedDocument {
    sort_findings(&mut findings);
    let risk_level = findings
        .iter()
        .max_by_key(|finding| severity_rank(finding.severity))
        .map(|finding| finding.severity);
    let advisory_review_required = findings
        .iter()
        .any(|finding| finding.detector_id.starts_with("context_"));
    ExpectedDocument {
        source_path: source_path.to_string(),
        format,
        size_bytes: bytes.len(),
        sha256_original: Some(sha256_hex(bytes)),
        status: "complete",
        risk_level,
        reason: None,
        advisory_review_required,
        findings,
    }
}

fn expected_incomplete_document(
    source_path: &str,
    format: &'static str,
    bytes: &[u8],
    digest_present: bool,
    mut findings: Vec<ExpectedFinding>,
) -> ExpectedDocument {
    sort_findings(&mut findings);
    let risk_level = findings
        .iter()
        .max_by_key(|finding| severity_rank(finding.severity))
        .map(|finding| finding.severity);
    let advisory_review_required = findings
        .iter()
        .any(|finding| finding.detector_id.starts_with("context_"));
    ExpectedDocument {
        source_path: source_path.to_string(),
        format,
        size_bytes: bytes.len(),
        sha256_original: digest_present.then(|| sha256_hex(bytes)),
        status: "incomplete",
        risk_level,
        reason: Some("incomplete_scan"),
        advisory_review_required,
        findings,
    }
}

fn expected_document_json(doc: &ExpectedDocument) -> String {
    let sha_original = optional_json_string(doc.sha256_original.as_deref());
    let findings = doc
        .findings
        .iter()
        .map(|finding| {
            format!(
                "{{\"detector_id\":{},\"start\":{},\"end\":{},\"severity\":{}}}",
                json_string(finding.detector_id),
                finding.start,
                finding.end,
                json_string(finding.severity)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        concat!(
            "{{\"metadata\":{{\"source_path\":{},\"processed_name\":null,\"format\":{},\"size_bytes\":{}}},",
            "\"integrity\":{{\"sha256_original\":{},\"sha256_sanitized\":null}},",
            "\"status\":{},\"risk_level\":{},\"disposition\":\"scanned\",\"reason\":{},",
            "\"advisory_review_required\":{},\"findings\":[{}]}}"
        ),
        json_string(&doc.source_path),
        json_string(doc.format),
        doc.size_bytes,
        sha_original,
        json_string(doc.status),
        optional_json_string(doc.risk_level),
        optional_json_string(doc.reason),
        if doc.advisory_review_required {
            "true"
        } else {
            "false"
        },
        findings
    )
}

fn ordered_documents(docs: &[ExpectedDocument]) -> Vec<ExpectedDocument> {
    let mut ordered = docs.to_vec();
    ordered.sort_by(|left, right| {
        left.source_path
            .as_bytes()
            .cmp(right.source_path.as_bytes())
    });
    ordered
}

fn expected_scan_inventory(
    coverage: &str,
    omitted_documents: usize,
    target_ai_system: Option<&str>,
    docs: &[ExpectedDocument],
) -> String {
    let documents = ordered_documents(docs)
        .iter()
        .map(expected_document_json)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        concat!(
            "{{\"manifest_schema_version\":\"1.0\",\"engine_version\":{},",
            "\"artifact_kind\":\"scan_inventory\",\"coverage\":{},\"omitted_documents\":{},",
            "\"target_ai_system\":{},\"documents\":[{}]}}"
        ),
        json_string(env!("CARGO_PKG_VERSION")),
        json_string(coverage),
        omitted_documents,
        optional_json_string(target_ai_system),
        documents
    )
}

fn sorted_count_map(counts: &BTreeMap<String, usize>) -> String {
    let entries = counts
        .iter()
        .filter(|(_, count)| **count > 0)
        .map(|(key, count)| format!("{}:{}", json_string(key), count))
        .collect::<Vec<_>>()
        .join(",");
    format!("{{{entries}}}")
}

fn increment_count(map: &mut BTreeMap<String, usize>, key: &str) {
    *map.entry(key.to_string()).or_insert(0) += 1;
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedCounts {
    formats: BTreeMap<String, usize>,
    statuses: BTreeMap<String, usize>,
    dispositions: BTreeMap<String, usize>,
    advisory_review_required: usize,
    detectors: BTreeMap<String, usize>,
    severities: BTreeMap<String, usize>,
}

fn aggregate_counts(docs: &[ExpectedDocument]) -> ParsedCounts {
    let mut formats = BTreeMap::new();
    let mut statuses = BTreeMap::new();
    let mut dispositions = BTreeMap::new();
    let mut detectors = BTreeMap::new();
    let mut severities = BTreeMap::new();
    let mut advisory_review_required = 0usize;
    for doc in docs {
        increment_count(&mut formats, doc.format);
        increment_count(&mut statuses, doc.status);
        increment_count(&mut dispositions, "scanned");
        if doc.advisory_review_required {
            advisory_review_required += 1;
        }
        for finding in &doc.findings {
            increment_count(&mut detectors, finding.detector_id);
            increment_count(&mut severities, finding.severity);
        }
    }
    ParsedCounts {
        formats,
        statuses,
        dispositions,
        advisory_review_required,
        detectors,
        severities,
    }
}

fn expected_redacted_report(
    coverage: &str,
    omitted_documents: usize,
    docs: &[ExpectedDocument],
) -> String {
    let aggregate = aggregate_counts(docs);
    let counts = format!(
        concat!(
            "{{\"formats\":{},\"statuses\":{},\"dispositions\":{},",
            "\"advisory_review_required\":{},\"detectors\":{},\"severities\":{}}}"
        ),
        sorted_count_map(&aggregate.formats),
        sorted_count_map(&aggregate.statuses),
        sorted_count_map(&aggregate.dispositions),
        aggregate.advisory_review_required,
        sorted_count_map(&aggregate.detectors),
        sorted_count_map(&aggregate.severities)
    );
    format!(
        concat!(
            "{{\"manifest_schema_version\":\"1.0\",\"engine_version\":{},",
            "\"artifact_kind\":\"redacted_report\",\"coverage\":{},\"omitted_documents\":{},",
            "\"counts\":{}}}"
        ),
        json_string(env!("CARGO_PKG_VERSION")),
        json_string(coverage),
        omitted_documents,
        counts
    )
}

fn expected_summary(
    discovered: usize,
    analyzed: usize,
    advisory_review: usize,
    dni: usize,
    email: usize,
    health: usize,
    complete: bool,
) -> String {
    let mut out = format!(
        "Files discovered: {discovered}\nFiles analyzed: {analyzed}\nFiles requiring review: {}\n",
        discovered - analyzed
    );
    if advisory_review != 0 {
        out.push_str(&format!(
            "Files requiring advisory review: {advisory_review}\n"
        ));
    }
    out.push_str("Files unreadable: 0\nFiles unsupported: 0\nFiles truncated: 0\n");
    out.push_str(&format!(
        "DNI: {dni}\nEmail: {email}\nSpanish phone: 0\nIBAN: 0\nNIE: 0\nPayment card: 0\n"
    ));
    if health != 0 {
        out.push_str(&format!("Health context: {health}\n"));
    }
    out.push_str(&format!(
        "Total findings: {}\nStatus: {}\n",
        dni + email + health,
        if complete { "COMPLETE" } else { "INCOMPLETE" }
    ));
    out
}

fn find_byte_offset(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .unwrap_or(usize::MAX)
}

fn finding_for(
    haystack: &[u8],
    needle: &str,
    detector_id: &'static str,
    severity: &'static str,
) -> ExpectedFinding {
    let start = find_byte_offset(haystack, needle.as_bytes());
    assert!(
        start != usize::MAX,
        "synthetic fixture missing configured token"
    );
    ExpectedFinding {
        detector_id,
        start,
        end: start + needle.len(),
        severity,
    }
}

fn run_scan(args: &[OsString]) -> Result<RunOutput, Box<dyn Error>> {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push(os("scan"));
    full.extend(args.iter().cloned());
    run_veilrag(full, None)
}

fn assert_mode(case_id: &str, path: &Path, expected: u32) -> Result<(), Box<dyn Error>> {
    let mode = fs::metadata(path)?.permissions().mode() & 0o777;
    assert_eq!(mode, expected, "unexpected access mode case={case_id}");
    Ok(())
}

type TreeSnapshot = Vec<(PathBuf, Option<Vec<u8>>)>;

fn collect_tree(
    root: &Path,
    directory: &Path,
    entries: &mut TreeSnapshot,
) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let relative = path.strip_prefix(root)?.to_path_buf();
        if entry.file_type()?.is_dir() {
            entries.push((relative, None));
            collect_tree(root, &path, entries)?;
        } else {
            entries.push((relative, Some(fs::read(&path)?)));
        }
    }
    Ok(())
}

fn snapshot_tree(root: &Path) -> Result<TreeSnapshot, Box<dyn Error>> {
    let mut entries = Vec::new();
    collect_tree(root, root, &mut entries)?;
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

fn assert_tree_unchanged(case_id: &str, before: &TreeSnapshot, after: &TreeSnapshot) {
    assert!(before == after, "tree contents changed case={case_id}");
}

fn assert_directory_empty(case_id: &str, directory: &Path) -> Result<(), Box<dyn Error>> {
    let count = fs::read_dir(directory)?.count();
    assert_eq!(
        count, 0,
        "unexpected entries in output directory case={case_id}"
    );
    Ok(())
}

fn assert_only_output_entry(
    case_id: &str,
    directory: &Path,
    allowed_name: &str,
) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        assert!(
            entry.file_name() == OsStr::new(allowed_name),
            "unexpected temporary output entry case={case_id}"
        );
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Json {
    Null,
    Bool(bool),
    Number(u64),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    fn parse(mut self) -> Result<Json, Box<dyn Error>> {
        self.skip_ws();
        let value = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(json_error("trailing JSON bytes"));
        }
        Ok(value)
    }

    fn skip_ws(&mut self) {
        while let Some(byte) = self.bytes.get(self.pos).copied() {
            if matches!(byte, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn next_byte(&mut self) -> Result<u8, Box<dyn Error>> {
        let byte = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| json_error("unexpected end of JSON"))?;
        self.pos += 1;
        Ok(byte)
    }

    fn parse_value(&mut self) -> Result<Json, Box<dyn Error>> {
        match self.bytes.get(self.pos).copied() {
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(Json::Null)
            }
            Some(b't') => {
                self.expect_literal(b"true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal(b"false")?;
                Ok(Json::Bool(false))
            }
            Some(b'"') => Ok(Json::String(self.parse_string()?)),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            Some(b'0'..=b'9') => self.parse_number(),
            _ => Err(json_error("invalid JSON value")),
        }
    }

    fn expect_literal(&mut self, literal: &[u8]) -> Result<(), Box<dyn Error>> {
        for expected in literal {
            if self.next_byte()? != *expected {
                return Err(json_error("invalid JSON literal"));
            }
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u32, Box<dyn Error>> {
        let mut value = 0u32;
        for _ in 0..4 {
            let byte = self.next_byte()?;
            let digit = match byte {
                b'0'..=b'9' => u32::from(byte - b'0'),
                b'a'..=b'f' => u32::from(byte - b'a') + 10,
                b'A'..=b'F' => u32::from(byte - b'A') + 10,
                _ => return Err(json_error("invalid JSON unicode escape")),
            };
            value = value * 16 + digit;
        }
        Ok(value)
    }

    fn push_unicode_scalar(
        &mut self,
        first: u32,
        output: &mut Vec<u8>,
    ) -> Result<(), Box<dyn Error>> {
        let scalar = if (0xd800..=0xdbff).contains(&first) {
            if self.next_byte()? != b'\\' || self.next_byte()? != b'u' {
                return Err(json_error("unpaired JSON high surrogate"));
            }
            let second = self.parse_hex4()?;
            if !(0xdc00..=0xdfff).contains(&second) {
                return Err(json_error("invalid JSON low surrogate"));
            }
            0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
        } else if (0xdc00..=0xdfff).contains(&first) {
            return Err(json_error("unpaired JSON low surrogate"));
        } else {
            first
        };
        let ch = char::from_u32(scalar).ok_or_else(|| json_error("invalid unicode scalar"))?;
        let mut encoded = [0u8; 4];
        output.extend_from_slice(ch.encode_utf8(&mut encoded).as_bytes());
        Ok(())
    }

    fn parse_string(&mut self) -> Result<String, Box<dyn Error>> {
        if self.next_byte()? != b'"' {
            return Err(json_error("expected JSON string"));
        }
        let mut output = Vec::new();
        loop {
            let byte = self.next_byte()?;
            match byte {
                b'"' => {
                    return String::from_utf8(output)
                        .map_err(|_| json_error("JSON string was not valid UTF-8"));
                }
                b'\\' => {
                    let escaped = self.next_byte()?;
                    match escaped {
                        b'"' => output.push(b'"'),
                        b'\\' => output.push(b'\\'),
                        b'/' => output.push(b'/'),
                        b'b' => output.push(0x08),
                        b'f' => output.push(0x0c),
                        b'n' => output.push(b'\n'),
                        b'r' => output.push(b'\r'),
                        b't' => output.push(b'\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            self.push_unicode_scalar(code, &mut output)?;
                        }
                        _ => return Err(json_error("invalid JSON escape")),
                    }
                }
                0x00..=0x1f => return Err(json_error("unescaped JSON control byte")),
                raw => output.push(raw),
            }
        }
    }

    fn parse_number(&mut self) -> Result<Json, Box<dyn Error>> {
        let mut value = 0u64;
        let mut saw_digit = false;
        while let Some(byte) = self.bytes.get(self.pos).copied() {
            if !byte.is_ascii_digit() {
                break;
            }
            saw_digit = true;
            self.pos += 1;
            value = value
                .checked_mul(10)
                .and_then(|current| current.checked_add(u64::from(byte - b'0')))
                .ok_or_else(|| json_error("JSON integer overflow"))?;
        }
        if !saw_digit {
            return Err(json_error("invalid JSON number"));
        }
        Ok(Json::Number(value))
    }

    fn parse_array(&mut self) -> Result<Json, Box<dyn Error>> {
        if self.next_byte()? != b'[' {
            return Err(json_error("expected JSON array"));
        }
        let mut values = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos).copied() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Array(values));
        }
        loop {
            self.skip_ws();
            values.push(self.parse_value()?);
            self.skip_ws();
            match self.next_byte()? {
                b',' => {}
                b']' => return Ok(Json::Array(values)),
                _ => return Err(json_error("invalid JSON array separator")),
            }
        }
    }

    fn parse_object(&mut self) -> Result<Json, Box<dyn Error>> {
        if self.next_byte()? != b'{' {
            return Err(json_error("expected JSON object"));
        }
        let mut entries: Vec<(String, Json)> = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos).copied() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if entries.iter().any(|(existing, _)| existing == &key) {
                return Err(json_error("duplicate JSON object key"));
            }
            self.skip_ws();
            if self.next_byte()? != b':' {
                return Err(json_error("invalid JSON object separator"));
            }
            self.skip_ws();
            let value = self.parse_value()?;
            entries.push((key, value));
            self.skip_ws();
            match self.next_byte()? {
                b',' => {}
                b'}' => return Ok(Json::Object(entries)),
                _ => return Err(json_error("invalid JSON object separator")),
            }
        }
    }
}

fn parse_json(text: &str) -> Result<Json, Box<dyn Error>> {
    JsonParser::new(text).parse()
}

fn as_object<'a>(value: &'a Json, what: &str) -> Result<&'a [(String, Json)], Box<dyn Error>> {
    match value {
        Json::Object(entries) => Ok(entries),
        _ => Err(json_error(what)),
    }
}

fn as_array<'a>(value: &'a Json, what: &str) -> Result<&'a [Json], Box<dyn Error>> {
    match value {
        Json::Array(values) => Ok(values),
        _ => Err(json_error(what)),
    }
}

fn as_str<'a>(value: &'a Json, what: &str) -> Result<&'a str, Box<dyn Error>> {
    match value {
        Json::String(text) => Ok(text),
        _ => Err(json_error(what)),
    }
}

fn as_u64(value: &Json, what: &str) -> Result<u64, Box<dyn Error>> {
    match value {
        Json::Number(number) => Ok(*number),
        _ => Err(json_error(what)),
    }
}

fn as_bool(value: &Json, what: &str) -> Result<bool, Box<dyn Error>> {
    match value {
        Json::Bool(value) => Ok(*value),
        _ => Err(json_error(what)),
    }
}

fn as_optional_string(value: &Json, what: &str) -> Result<Option<String>, Box<dyn Error>> {
    match value {
        Json::Null => Ok(None),
        Json::String(text) => Ok(Some(text.clone())),
        _ => Err(json_error(what)),
    }
}

fn field<'a>(
    entries: &'a [(String, Json)],
    key: &str,
    what: &str,
) -> Result<&'a Json, Box<dyn Error>> {
    entries
        .iter()
        .find_map(|(name, value)| (name == key).then_some(value))
        .ok_or_else(|| json_error(what))
}

fn ensure_keys(case_id: &str, entries: &[(String, Json)], expected: &[&str], what: &str) {
    let actual = entries
        .iter()
        .map(|(key, _)| key.as_str())
        .collect::<Vec<_>>();
    assert!(
        actual.as_slice() == expected,
        "unexpected object fields case={case_id} object={what}"
    );
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedFinding {
    detector_id: String,
    start: usize,
    end: usize,
    severity: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedDocument {
    source_path: String,
    format: String,
    size_bytes: usize,
    sha256_original: Option<String>,
    sha256_sanitized: Option<String>,
    status: String,
    risk_level: Option<String>,
    disposition: String,
    reason: Option<String>,
    advisory_review_required: bool,
    findings: Vec<ParsedFinding>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedInventory {
    coverage: String,
    omitted_documents: usize,
    target_ai_system: Option<String>,
    documents: Vec<ParsedDocument>,
}

fn parse_private_inventory(case_id: &str, value: &Json) -> Result<ParsedInventory, Box<dyn Error>> {
    let top = as_object(value, "inventory root must be an object")?;
    ensure_keys(case_id, top, &TOP_PRIVATE_KEYS, "inventory_root");
    assert!(
        as_str(
            field(top, "manifest_schema_version", "schema version")?,
            "schema version"
        )? == "1.0",
        "unexpected schema version case={case_id}"
    );
    assert!(
        as_str(
            field(top, "artifact_kind", "artifact kind")?,
            "artifact kind"
        )? == "scan_inventory",
        "unexpected artifact kind case={case_id}"
    );
    assert!(
        as_str(
            field(top, "engine_version", "engine version")?,
            "engine version"
        )? == env!("CARGO_PKG_VERSION"),
        "unexpected engine version case={case_id}"
    );
    let coverage = as_str(field(top, "coverage", "coverage")?, "coverage")?.to_string();
    let omitted_documents = usize::try_from(as_u64(
        field(top, "omitted_documents", "omitted")?,
        "omitted",
    )?)?;
    let target_ai_system = as_optional_string(field(top, "target_ai_system", "target")?, "target")?;
    let docs_array = as_array(field(top, "documents", "documents")?, "documents")?;

    let mut documents = Vec::with_capacity(docs_array.len());
    for doc_value in docs_array {
        let doc = as_object(doc_value, "document must be an object")?;
        ensure_keys(case_id, doc, &DOC_KEYS, "document");
        let metadata = as_object(field(doc, "metadata", "metadata")?, "metadata")?;
        ensure_keys(case_id, metadata, &METADATA_KEYS, "metadata");
        let source_path = as_str(
            field(metadata, "source_path", "source path")?,
            "source path",
        )?
        .to_string();
        assert!(
            matches!(
                field(metadata, "processed_name", "processed name")?,
                Json::Null
            ),
            "scan inventory must have null processed_name case={case_id}"
        );
        let format = as_str(field(metadata, "format", "format")?, "format")?.to_string();
        let size_bytes = usize::try_from(as_u64(field(metadata, "size_bytes", "size")?, "size")?)?;

        let integrity = as_object(field(doc, "integrity", "integrity")?, "integrity")?;
        ensure_keys(case_id, integrity, &INTEGRITY_KEYS, "integrity");
        let sha256_original =
            as_optional_string(field(integrity, "sha256_original", "sha")?, "sha")?;
        assert!(
            matches!(
                field(integrity, "sha256_sanitized", "sanitized sha")?,
                Json::Null
            ),
            "scan inventory must have null sha256_sanitized case={case_id}"
        );

        let status = as_str(field(doc, "status", "status")?, "status")?.to_string();
        assert!(
            matches!(status.as_str(), "complete" | "incomplete"),
            "unexpected scan status case={case_id}"
        );
        let risk_level = as_optional_string(field(doc, "risk_level", "risk")?, "risk")?;
        let disposition =
            as_str(field(doc, "disposition", "disposition")?, "disposition")?.to_string();
        assert_eq!(
            disposition, "scanned",
            "unexpected disposition case={case_id}"
        );
        let reason = as_optional_string(field(doc, "reason", "reason")?, "reason")?;
        let advisory_review_required = as_bool(
            field(doc, "advisory_review_required", "advisory")?,
            "advisory",
        )?;
        let findings_array = as_array(field(doc, "findings", "findings")?, "findings")?;
        let mut findings = Vec::with_capacity(findings_array.len());
        for finding_value in findings_array {
            let finding = as_object(finding_value, "finding must be an object")?;
            ensure_keys(case_id, finding, &FINDING_KEYS, "finding");
            let detector_id =
                as_str(field(finding, "detector_id", "detector")?, "detector")?.to_string();
            let start = usize::try_from(as_u64(field(finding, "start", "start")?, "start")?)?;
            let end = usize::try_from(as_u64(field(finding, "end", "end")?, "end")?)?;
            let severity = as_str(field(finding, "severity", "severity")?, "severity")?.to_string();
            assert!(
                start < end && end <= size_bytes,
                "finding span outside document case={case_id}"
            );
            findings.push(ParsedFinding {
                detector_id,
                start,
                end,
                severity,
            });
        }

        documents.push(ParsedDocument {
            source_path,
            format,
            size_bytes,
            sha256_original,
            sha256_sanitized: None,
            status,
            risk_level,
            disposition,
            reason,
            advisory_review_required,
            findings,
        });
    }

    Ok(ParsedInventory {
        coverage,
        omitted_documents,
        target_ai_system,
        documents,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedRedactedReport {
    coverage: String,
    omitted_documents: usize,
    counts: ParsedCounts,
}

fn parse_count_map(
    case_id: &str,
    value: &Json,
    what: &str,
) -> Result<BTreeMap<String, usize>, Box<dyn Error>> {
    let entries = as_object(value, "count map must be an object")?;
    let mut map = BTreeMap::new();
    let mut last_key: Option<String> = None;
    for (key, count_value) in entries {
        if let Some(previous) = &last_key {
            assert!(
                previous.as_bytes() < key.as_bytes(),
                "count map keys are not strictly UTF-8 ordered case={case_id} map={what}"
            );
        }
        let count = usize::try_from(as_u64(count_value, "count must be an integer")?)?;
        assert!(
            count > 0,
            "sparse count map contains zero case={case_id} map={what}"
        );
        map.insert(key.clone(), count);
        last_key = Some(key.clone());
    }
    Ok(map)
}

fn parse_redacted_report(
    case_id: &str,
    value: &Json,
) -> Result<ParsedRedactedReport, Box<dyn Error>> {
    let top = as_object(value, "redacted root must be an object")?;
    ensure_keys(case_id, top, &TOP_REDACTED_KEYS, "redacted_root");
    assert!(
        as_str(
            field(top, "manifest_schema_version", "schema version")?,
            "schema version"
        )? == "1.0",
        "unexpected schema version case={case_id}"
    );
    assert!(
        as_str(
            field(top, "artifact_kind", "artifact kind")?,
            "artifact kind"
        )? == "redacted_report",
        "unexpected artifact kind case={case_id}"
    );
    assert!(
        as_str(
            field(top, "engine_version", "engine version")?,
            "engine version"
        )? == env!("CARGO_PKG_VERSION"),
        "unexpected engine version case={case_id}"
    );
    let coverage = as_str(field(top, "coverage", "coverage")?, "coverage")?.to_string();
    let omitted_documents = usize::try_from(as_u64(
        field(top, "omitted_documents", "omitted")?,
        "omitted",
    )?)?;
    let counts_object = as_object(field(top, "counts", "counts")?, "counts")?;
    ensure_keys(case_id, counts_object, &COUNT_KEYS, "counts");
    let formats = parse_count_map(
        case_id,
        field(counts_object, "formats", "formats")?,
        "formats",
    )?;
    let statuses = parse_count_map(
        case_id,
        field(counts_object, "statuses", "statuses")?,
        "statuses",
    )?;
    let dispositions = parse_count_map(
        case_id,
        field(counts_object, "dispositions", "dispositions")?,
        "dispositions",
    )?;
    let advisory_review_required = usize::try_from(as_u64(
        field(
            counts_object,
            "advisory_review_required",
            "advisory review count",
        )?,
        "advisory review count",
    )?)?;
    let detectors = parse_count_map(
        case_id,
        field(counts_object, "detectors", "detectors")?,
        "detectors",
    )?;
    let severities = parse_count_map(
        case_id,
        field(counts_object, "severities", "severities")?,
        "severities",
    )?;

    Ok(ParsedRedactedReport {
        coverage,
        omitted_documents,
        counts: ParsedCounts {
            formats,
            statuses,
            dispositions,
            advisory_review_required,
            detectors,
            severities,
        },
    })
}

fn parsed_counts_from_inventory(inventory: &ParsedInventory) -> ParsedCounts {
    let mut formats = BTreeMap::new();
    let mut statuses = BTreeMap::new();
    let mut dispositions = BTreeMap::new();
    let mut detectors = BTreeMap::new();
    let mut severities = BTreeMap::new();
    let mut advisory_review_required = 0usize;
    for doc in &inventory.documents {
        increment_count(&mut formats, &doc.format);
        increment_count(&mut statuses, &doc.status);
        increment_count(&mut dispositions, &doc.disposition);
        if doc.advisory_review_required {
            advisory_review_required += 1;
        }
        for finding in &doc.findings {
            increment_count(&mut detectors, &finding.detector_id);
            increment_count(&mut severities, &finding.severity);
        }
    }
    ParsedCounts {
        formats,
        statuses,
        dispositions,
        advisory_review_required,
        detectors,
        severities,
    }
}

fn parse_artifact_file(case_id: &str, path: &Path) -> Result<(Vec<u8>, Json), Box<dyn Error>> {
    let bytes = fs::read(path)?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| json_error("artifact is not valid UTF-8"))?;
    assert!(
        !text.ends_with('\n') && !text.ends_with('\r'),
        "artifact has trailing line ending case={case_id}"
    );
    let value = parse_json(text)?;
    Ok((bytes, value))
}

fn has_ascii_fold_collision(left: &str, right: &str) -> bool {
    let left_components = left
        .split('/')
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>();
    let right_components = right
        .split('/')
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>();
    left_components == right_components
        || (left_components.len() < right_components.len()
            && right_components.starts_with(&left_components))
        || (right_components.len() < left_components.len()
            && left_components.starts_with(&right_components))
}

type FixtureFileList = Vec<(String, Vec<u8>)>;

fn build_format_fixture(temp: &TempDir) -> Result<(PathBuf, FixtureFileList), Box<dyn Error>> {
    let root = temp.create_dir(PARENT_MARKER)?;
    let alpha = format!("ID {DNI_VALUE} {CONTENT_TXT}\n").into_bytes();
    let beta = format!("diagnosis: {HEALTH_VALUE}\nmail {EMAIL_VALUE}\n").into_bytes();
    let gamma = format!("{{\"id\":\"{DNI_VALUE}\",\"note\":\"{CONTENT_JSON}\"}}").into_bytes();
    let delta = format!("ID {DNI_VALUE},{CONTENT_CSV}\n").into_bytes();
    let epsilon = format!("KEY=\"{CONTENT_ENV}\"\n").into_bytes();
    let files = vec![
        (FILE_ALPHA.to_string(), alpha),
        (FILE_BETA.to_string(), beta),
        (FILE_GAMMA.to_string(), gamma),
        (FILE_DELTA.to_string(), delta),
        (FILE_EPSILON.to_string(), epsilon),
    ];
    for (name, bytes) in &files {
        fs::write(root.join(name), bytes)?;
    }
    Ok((root, files))
}

fn build_format_expected_docs(files: &[(String, Vec<u8>)]) -> Vec<ExpectedDocument> {
    let get = |name: &str| -> &[u8] {
        files
            .iter()
            .find_map(|(file, bytes)| (file == name).then_some(bytes.as_slice()))
            .unwrap_or(&[])
    };
    let alpha = get(FILE_ALPHA);
    let beta = get(FILE_BETA);
    let gamma = get(FILE_GAMMA);
    let delta = get(FILE_DELTA);
    let epsilon = get(FILE_EPSILON);
    vec![
        expected_complete_document(FILE_EPSILON, "env", epsilon, Vec::new()),
        expected_complete_document(
            FILE_BETA,
            "md",
            beta,
            vec![
                finding_for(beta, "diagnosis", "context_health", "low"),
                finding_for(beta, EMAIL_VALUE, "email", "medium"),
            ],
        ),
        expected_complete_document(
            FILE_ALPHA,
            "txt",
            alpha,
            vec![finding_for(alpha, DNI_VALUE, "dni", "high")],
        ),
        expected_complete_document(
            FILE_GAMMA,
            "json",
            gamma,
            vec![finding_for(gamma, DNI_VALUE, "dni", "high")],
        ),
        expected_complete_document(
            FILE_DELTA,
            "csv",
            delta,
            vec![finding_for(delta, DNI_VALUE, "dni", "high")],
        ),
    ]
}

#[test]
fn sha256_self_check_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn t16_3_private_inventory_redacted_report_round_trip_and_marker_channels()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t163-formats")?;
    let (source_root, files) = build_format_fixture(&temp)?;
    let source_before = snapshot_tree(&source_root)?;
    let expected_docs = build_format_expected_docs(&files);
    let expected_summary = expected_summary(5, 5, 1, 3, 1, 1, true);

    let private_path = temp.join("private-scan.json");
    let private_out = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        private_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("formats_private", &private_out, 0);
    assert_text_eq(
        "formats_private",
        "stdout",
        &private_out.stdout,
        &expected_summary,
    );
    assert_text_eq("formats_private", "stderr", &private_out.stderr, "");
    assert_channel_privacy("formats_private", &private_out, &[]);

    let expected_private =
        expected_scan_inventory("complete", 0, Some(TARGET_LABEL), &expected_docs);
    let (private_bytes, private_json) = parse_artifact_file("formats_private", &private_path)?;
    assert_bytes_eq(
        "formats_private",
        "artifact",
        &private_bytes,
        expected_private.as_bytes(),
    );
    let private_text = std::str::from_utf8(&private_bytes)?;
    assert_private_artifact_privacy("formats_private", private_text);
    assert_mode("formats_private", &private_path, 0o600)?;
    let parsed_private = parse_private_inventory("formats_private", &private_json)?;
    assert_eq!(parsed_private.coverage, "complete");
    assert_eq!(parsed_private.omitted_documents, 0);
    assert_eq!(
        parsed_private.target_ai_system.as_deref(),
        Some(TARGET_LABEL)
    );
    assert_eq!(parsed_private.documents.len(), expected_docs.len());
    let ordered_expected = ordered_documents(&expected_docs);
    for (parsed, expected) in parsed_private.documents.iter().zip(ordered_expected.iter()) {
        assert_eq!(parsed.source_path, expected.source_path);
        assert_eq!(parsed.format, expected.format);
        assert_eq!(parsed.size_bytes, expected.size_bytes);
        assert_eq!(parsed.sha256_original, expected.sha256_original);
        assert_eq!(parsed.sha256_sanitized, None);
        assert_eq!(parsed.status, expected.status);
        assert_eq!(parsed.risk_level.as_deref(), expected.risk_level);
        assert_eq!(parsed.reason.as_deref(), expected.reason);
        assert_eq!(
            parsed.advisory_review_required,
            expected.advisory_review_required
        );
        let expected_findings = expected
            .findings
            .iter()
            .map(|finding| ParsedFinding {
                detector_id: finding.detector_id.to_string(),
                start: finding.start,
                end: finding.end,
                severity: finding.severity.to_string(),
            })
            .collect::<Vec<_>>();
        assert_eq!(parsed.findings, expected_findings);
    }

    let redacted_path = temp.join("redacted-report.json");
    let redacted_out = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--redact-paths"),
        os("--output"),
        redacted_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("formats_redacted", &redacted_out, 0);
    assert_text_eq(
        "formats_redacted",
        "stdout",
        &redacted_out.stdout,
        &expected_summary,
    );
    assert_text_eq("formats_redacted", "stderr", &redacted_out.stderr, "");
    assert_channel_privacy("formats_redacted", &redacted_out, &[]);

    let expected_redacted = expected_redacted_report("complete", 0, &expected_docs);
    let (redacted_bytes, redacted_json) = parse_artifact_file("formats_redacted", &redacted_path)?;
    assert_bytes_eq(
        "formats_redacted",
        "artifact",
        &redacted_bytes,
        expected_redacted.as_bytes(),
    );
    let redacted_text = std::str::from_utf8(&redacted_bytes)?;
    assert_no_markers(
        "formats_redacted",
        "redacted_artifact",
        redacted_text,
        &[
            PARENT_MARKER,
            TARGET_LABEL,
            FILE_ALPHA,
            FILE_BETA,
            FILE_GAMMA,
            FILE_DELTA,
            FILE_EPSILON,
            CONTENT_TXT,
            CONTENT_JSON,
            CONTENT_CSV,
            CONTENT_ENV,
            HEALTH_VALUE,
            DNI_VALUE,
            EMAIL_VALUE,
            "\"documents\"",
            "\"target_ai_system\"",
            "\"source_path\"",
            "\"sha256_original\"",
            "\"metadata\"",
            "\"integrity\"",
            "\"start\"",
            "\"end\"",
        ],
    );
    for doc in &expected_docs {
        if let Some(digest) = &doc.sha256_original {
            assert!(
                !redacted_text.contains(digest),
                "redacted report disclosed digest case=formats_redacted"
            );
        }
    }
    assert_mode("formats_redacted", &redacted_path, 0o600)?;
    let parsed_redacted = parse_redacted_report("formats_redacted", &redacted_json)?;
    assert_eq!(parsed_redacted.coverage, parsed_private.coverage);
    assert_eq!(
        parsed_redacted.omitted_documents,
        parsed_private.omitted_documents
    );
    assert_eq!(
        parsed_redacted.counts,
        parsed_counts_from_inventory(&parsed_private)
    );
    let expected_counts = aggregate_counts(&expected_docs);
    assert_eq!(parsed_redacted.counts.formats, expected_counts.formats);
    assert_eq!(parsed_redacted.counts.statuses, expected_counts.statuses);
    assert_eq!(
        parsed_redacted.counts.dispositions,
        expected_counts.dispositions
    );
    assert_eq!(
        parsed_redacted.counts.advisory_review_required,
        expected_counts.advisory_review_required
    );
    assert_eq!(parsed_redacted.counts.detectors, expected_counts.detectors);
    assert_eq!(
        parsed_redacted.counts.severities,
        expected_counts.severities
    );

    for (name, bytes) in &files {
        assert_bytes_unchanged("formats_source", &source_root.join(name), bytes)?;
    }
    let source_after = snapshot_tree(&source_root)?;
    assert_tree_unchanged("formats_source", &source_before, &source_after);
    Ok(())
}

#[test]
fn t16_3_threshold_artifact_and_incomplete_override_preserve_coverage() -> Result<(), Box<dyn Error>>
{
    let threshold_temp = TempDir::new("t163-threshold")?;
    let threshold_root = threshold_temp.create_dir(PARENT_MARKER)?;
    let doc_bytes = format!("ID {DNI_VALUE}\n").into_bytes();
    fs::write(threshold_root.join("doc.txt"), &doc_bytes)?;
    let expected_doc = expected_complete_document(
        "doc.txt",
        "txt",
        &doc_bytes,
        vec![finding_for(&doc_bytes, DNI_VALUE, "dni", "high")],
    );
    let expected_artifact =
        expected_scan_inventory("complete", 0, Some(TARGET_LABEL), &[expected_doc]);
    let expected_complete_summary = expected_summary(1, 1, 0, 1, 0, 0, true);

    let path_high = threshold_temp.join("high.json");
    let high_out = run_scan(&[
        threshold_root.as_os_str().to_os_string(),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--fail-on"),
        os("high"),
        os("--output"),
        path_high.as_os_str().to_os_string(),
    ])?;
    assert_output_code("threshold_high", &high_out, 1);
    assert_text_eq(
        "threshold_high",
        "stdout",
        &high_out.stdout,
        &expected_complete_summary,
    );
    assert_text_eq("threshold_high", "stderr", &high_out.stderr, "");
    assert_channel_privacy("threshold_high", &high_out, &[]);
    let (high_bytes, high_json) = parse_artifact_file("threshold_high", &path_high)?;
    assert_bytes_eq(
        "threshold_high",
        "artifact",
        &high_bytes,
        expected_artifact.as_bytes(),
    );
    let parsed_high = parse_private_inventory("threshold_high", &high_json)?;
    assert_eq!(parsed_high.coverage, "complete");
    assert_mode("threshold_high", &path_high, 0o600)?;

    let path_critical = threshold_temp.join("critical.json");
    let critical_out = run_scan(&[
        threshold_root.as_os_str().to_os_string(),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--fail-on=critical"),
        os("--output"),
        path_critical.as_os_str().to_os_string(),
    ])?;
    assert_output_code("threshold_critical", &critical_out, 0);
    assert_text_eq(
        "threshold_critical",
        "stdout",
        &critical_out.stdout,
        &expected_complete_summary,
    );
    assert_text_eq("threshold_critical", "stderr", &critical_out.stderr, "");
    assert_channel_privacy("threshold_critical", &critical_out, &[]);
    let (critical_bytes, _) = parse_artifact_file("threshold_critical", &path_critical)?;
    assert_bytes_eq(
        "threshold_critical",
        "artifact",
        &critical_bytes,
        expected_artifact.as_bytes(),
    );

    let incomplete_temp = TempDir::new("t163-incomplete")?;
    let incomplete_root = incomplete_temp.create_dir(PARENT_MARKER)?;
    let malformed =
        format!("{{\"id\":\"{DNI_VALUE}\",\"note\":\"SYNTH_T163_INCOMPLETE_4P1\",\"broken\":")
            .into_bytes();
    let malformed_path = incomplete_root.join("partial.json");
    fs::write(&malformed_path, &malformed)?;
    let incomplete_before = snapshot_tree(&incomplete_root)?;
    let incomplete_doc = expected_incomplete_document(
        "partial.json",
        "json",
        &malformed,
        true,
        vec![finding_for(&malformed, DNI_VALUE, "dni", "high")],
    );
    let expected_incomplete_artifact =
        expected_scan_inventory("incomplete", 0, None, &[incomplete_doc]);
    let expected_incomplete_summary = expected_summary(1, 0, 0, 1, 0, 0, false);

    let cases: [(&str, &[&str], i32, &str); 3] = [
        ("incomplete_default", &[], 3, "incomplete-default.json"),
        (
            "incomplete_allow_high",
            &["--allow-incomplete", "--fail-on", "high"],
            1,
            "incomplete-allow-high.json",
        ),
        (
            "incomplete_allow_critical",
            &["--allow-incomplete", "--fail-on", "critical"],
            0,
            "incomplete-allow-critical.json",
        ),
    ];

    for (case_id, flags, expected_code, output_name) in cases {
        let output_path = incomplete_temp.join(output_name);
        let mut args = vec![
            incomplete_root.as_os_str().to_os_string(),
            os("--output"),
            output_path.as_os_str().to_os_string(),
        ];
        args.extend(flags.iter().map(|flag| os(flag)));
        let output = run_scan(&args)?;
        assert_output_code(case_id, &output, expected_code);
        assert_text_eq(
            case_id,
            "stdout",
            &output.stdout,
            &expected_incomplete_summary,
        );
        assert_text_eq(case_id, "stderr", &output.stderr, WARNING_SYNTAX);
        assert_channel_privacy(
            case_id,
            &output,
            &[
                malformed_path.to_string_lossy().as_ref(),
                "partial.json",
                "SYNTH_T163_INCOMPLETE_4P1",
            ],
        );
        let (artifact_bytes, artifact_json) = parse_artifact_file(case_id, &output_path)?;
        assert_bytes_eq(
            case_id,
            "artifact",
            &artifact_bytes,
            expected_incomplete_artifact.as_bytes(),
        );
        let parsed = parse_private_inventory(case_id, &artifact_json)?;
        assert_eq!(parsed.coverage, "incomplete");
        assert_eq!(parsed.omitted_documents, 0);
        assert_eq!(parsed.target_ai_system, None);
        assert_eq!(parsed.documents.len(), 1);
        assert_eq!(parsed.documents[0].status, "incomplete");
        assert_eq!(
            parsed.documents[0].reason.as_deref(),
            Some("incomplete_scan")
        );
        assert!(parsed.documents[0].sha256_original.is_some());
        assert_mode(case_id, &output_path, 0o600)?;
    }

    assert_bytes_unchanged("incomplete_source", &malformed_path, &malformed)?;
    let incomplete_after = snapshot_tree(&incomplete_root)?;
    assert_tree_unchanged("incomplete_source", &incomplete_before, &incomplete_after);
    Ok(())
}

#[test]
fn t16_3_omitted_unsafe_and_non_unicode_paths_stay_incomplete_without_lossy_paths()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t163-omitted-paths")?;
    let source_root = temp.create_dir(PARENT_MARKER)?;
    let safe_bytes = format!("ID {DNI_VALUE} SYNTH_T163_SAFE_PATH_2R9\n").into_bytes();
    fs::write(source_root.join("safe.txt"), &safe_bytes)?;
    let unsafe_bytes = format!("SYNTH_T163_UNSAFE_PATH_8W4 {DNI_VALUE}\n").into_bytes();
    fs::write(source_root.join("bad:name.txt"), &unsafe_bytes)?;
    let mut nonunicode_name = b"nonunicode_".to_vec();
    nonunicode_name.push(0xff);
    nonunicode_name.extend_from_slice(b".txt");
    let nonunicode_name = OsString::from_vec(nonunicode_name);
    let nonunicode_path = source_root.join(&nonunicode_name);
    let nonunicode_bytes = format!("SYNTH_T163_NONUNICODE_3J6 {DNI_VALUE}\n").into_bytes();
    fs::write(&nonunicode_path, &nonunicode_bytes)?;
    let source_before = snapshot_tree(&source_root)?;

    let safe_doc = expected_complete_document(
        "safe.txt",
        "txt",
        &safe_bytes,
        vec![finding_for(&safe_bytes, DNI_VALUE, "dni", "high")],
    );
    let expected_private = expected_scan_inventory(
        "incomplete",
        2,
        Some(TARGET_LABEL),
        std::slice::from_ref(&safe_doc),
    );
    let expected_redacted = expected_redacted_report("incomplete", 2, &[safe_doc]);

    let private_path = temp.join("omitted-private.json");
    let private_out = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        private_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("omitted_private", &private_out, 3);
    assert!(
        private_out.stdout.contains("Status: INCOMPLETE\n"),
        "expected incomplete coverage indicator case=omitted_private"
    );
    assert!(!private_out.stderr.is_empty());
    for line in private_out.stderr.lines() {
        assert!(
            line.starts_with("Warning: "),
            "expected fixed warning line case=omitted_private"
        );
    }
    assert_channel_privacy(
        "omitted_private",
        &private_out,
        &[
            "bad:name.txt",
            "bad%3Aname",
            "nonunicode_",
            "safe.txt",
            "SYNTH_T163_SAFE_PATH_2R9",
            "SYNTH_T163_UNSAFE_PATH_8W4",
            "SYNTH_T163_NONUNICODE_3J6",
            source_root.to_string_lossy().as_ref(),
        ],
    );

    let (private_bytes, private_json) = parse_artifact_file("omitted_private", &private_path)?;
    assert_bytes_eq(
        "omitted_private",
        "artifact",
        &private_bytes,
        expected_private.as_bytes(),
    );
    let private_text = std::str::from_utf8(&private_bytes)?;
    assert_no_markers(
        "omitted_private",
        "private_artifact",
        private_text,
        &[
            "bad:name",
            "bad%3Aname",
            "nonunicode_",
            "\u{fffd}",
            "SYNTH_T163_UNSAFE_PATH_8W4",
            "SYNTH_T163_NONUNICODE_3J6",
            "SYNTH_T163_SAFE_PATH_2R9",
            DNI_VALUE,
            PARENT_MARKER,
        ],
    );
    let parsed_private = parse_private_inventory("omitted_private", &private_json)?;
    assert_eq!(parsed_private.coverage, "incomplete");
    assert_eq!(parsed_private.omitted_documents, 2);
    assert_eq!(
        parsed_private.target_ai_system.as_deref(),
        Some(TARGET_LABEL)
    );
    assert_eq!(parsed_private.documents.len(), 1);
    assert_eq!(parsed_private.documents[0].source_path, "safe.txt");
    assert_eq!(parsed_private.documents[0].format, "txt");
    assert_eq!(parsed_private.documents[0].status, "complete");
    assert_mode("omitted_private", &private_path, 0o600)?;

    let allow_path = temp.join("omitted-allow.json");
    let allow_out = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--allow-incomplete"),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        allow_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("omitted_allow", &allow_out, 0);
    assert_text_eq(
        "omitted_allow",
        "stdout",
        &allow_out.stdout,
        &private_out.stdout,
    );
    assert_text_eq(
        "omitted_allow",
        "stderr",
        &allow_out.stderr,
        &private_out.stderr,
    );
    assert_channel_privacy(
        "omitted_allow",
        &allow_out,
        &[source_root.to_string_lossy().as_ref()],
    );
    let (allow_bytes, allow_json) = parse_artifact_file("omitted_allow", &allow_path)?;
    assert_bytes_eq(
        "omitted_allow",
        "artifact",
        &allow_bytes,
        expected_private.as_bytes(),
    );
    let parsed_allow = parse_private_inventory("omitted_allow", &allow_json)?;
    assert_eq!(parsed_allow.coverage, "incomplete");
    assert_eq!(parsed_allow.omitted_documents, 2);

    let redacted_path = temp.join("omitted-redacted.json");
    let redacted_out = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--redact-paths"),
        os("--output"),
        redacted_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("omitted_redacted", &redacted_out, 3);
    assert!(!redacted_out.stderr.is_empty());
    assert_channel_privacy(
        "omitted_redacted",
        &redacted_out,
        &[source_root.to_string_lossy().as_ref()],
    );
    let (redacted_bytes, redacted_json) = parse_artifact_file("omitted_redacted", &redacted_path)?;
    assert_bytes_eq(
        "omitted_redacted",
        "artifact",
        &redacted_bytes,
        expected_redacted.as_bytes(),
    );
    let parsed_redacted = parse_redacted_report("omitted_redacted", &redacted_json)?;
    assert_eq!(parsed_redacted.coverage, "incomplete");
    assert_eq!(parsed_redacted.omitted_documents, 2);
    assert_eq!(
        parsed_redacted.counts,
        parsed_counts_from_inventory(&parsed_private)
    );
    let redacted_text = std::str::from_utf8(&redacted_bytes)?;
    assert_no_markers(
        "omitted_redacted",
        "redacted_artifact",
        redacted_text,
        &[
            "safe.txt",
            "bad:name",
            "nonunicode_",
            "target-synth",
            TARGET_LABEL,
            DNI_VALUE,
            PARENT_MARKER,
        ],
    );

    assert_bytes_unchanged(
        "omitted_safe_source",
        &source_root.join("safe.txt"),
        &safe_bytes,
    )?;
    assert_bytes_unchanged(
        "omitted_unsafe_source",
        &source_root.join("bad:name.txt"),
        &unsafe_bytes,
    )?;
    assert_bytes_unchanged(
        "omitted_nonunicode_source",
        &nonunicode_path,
        &nonunicode_bytes,
    )?;
    let source_after = snapshot_tree(&source_root)?;
    assert_tree_unchanged("omitted_sources", &source_before, &source_after);
    Ok(())
}

#[test]
fn t16_3_colliding_source_paths_are_omitted_without_emitting_invalid_inventory()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t163-colliding-paths")?;
    let source_root = temp.create_dir(PARENT_MARKER)?;
    let body_dni = format!("ID {DNI_VALUE}\n").into_bytes();
    let body_email = format!("mail {EMAIL_VALUE}\n").into_bytes();
    fs::write(source_root.join("safe.txt"), &body_dni)?;
    fs::write(source_root.join("Case.txt"), &body_dni)?;
    fs::write(source_root.join("case.txt"), &body_email)?;
    fs::write(source_root.join("archive.txt"), &body_dni)?;
    fs::create_dir_all(source_root.join("Archive.txt"))?;
    fs::write(source_root.join("Archive.txt/x.txt"), &body_dni)?;
    let source_before = snapshot_tree(&source_root)?;
    let originals = [
        "safe.txt",
        "Case.txt",
        "case.txt",
        "archive.txt",
        "Archive.txt/x.txt",
    ];

    let output_path = temp.join("colliding.json");
    let output = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        output_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("colliding_paths", &output, 3);
    assert!(
        output.stdout.contains("Status: INCOMPLETE\n"),
        "expected incomplete summary case=colliding_paths"
    );
    assert!(!output.stderr.is_empty());
    for line in output.stderr.lines() {
        assert!(
            line.starts_with("Warning: "),
            "expected fixed warning line case=colliding_paths"
        );
    }
    assert_channel_privacy(
        "colliding_paths",
        &output,
        &[
            "Case.txt",
            "case.txt",
            "archive.txt",
            "Archive.txt",
            "safe.txt",
            source_root.to_string_lossy().as_ref(),
        ],
    );

    let (artifact_bytes, artifact_json) = parse_artifact_file("colliding_paths", &output_path)?;
    let parsed = parse_private_inventory("colliding_paths", &artifact_json)?;
    assert_eq!(parsed.coverage, "incomplete");
    assert!(
        parsed.omitted_documents >= 1,
        "expected omitted collision entries case=colliding_paths"
    );
    assert!(
        parsed.documents.len() < originals.len(),
        "expected at least one colliding document omitted case=colliding_paths"
    );
    assert!(
        parsed
            .documents
            .iter()
            .any(|doc| doc.source_path == "safe.txt"),
        "expected safe sibling scan to continue case=colliding_paths"
    );
    for doc in &parsed.documents {
        assert!(
            originals.contains(&doc.source_path.as_str()),
            "inventory emitted a non-original or lossy path case=colliding_paths"
        );
        assert_eq!(doc.format, "txt", "unexpected format case=colliding_paths");
        assert_eq!(
            doc.status, "complete",
            "unexpected status case=colliding_paths"
        );
    }
    for left_index in 0..parsed.documents.len() {
        for right_index in (left_index + 1)..parsed.documents.len() {
            let left = &parsed.documents[left_index].source_path;
            let right = &parsed.documents[right_index].source_path;
            assert!(
                !has_ascii_fold_collision(left, right),
                "inventory contains colliding paths case=colliding_paths"
            );
        }
    }
    assert_mode("colliding_paths", &output_path, 0o600)?;
    let artifact_text = std::str::from_utf8(&artifact_bytes)?;
    assert_private_artifact_privacy("colliding_paths", artifact_text);
    assert_no_markers(
        "colliding_paths",
        "private_artifact",
        artifact_text,
        &[
            PARENT_MARKER,
            "SYNTH_T163_CONTENT_COLLISION",
            CONTENT_TXT,
            DNI_VALUE,
            EMAIL_VALUE,
        ],
    );

    let source_after = snapshot_tree(&source_root)?;
    assert_tree_unchanged("colliding_sources", &source_before, &source_after);
    Ok(())
}

#[test]
fn t16_3_nested_component_prefix_collision_omits_parent_and_child() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t163-prefix-collision-tree")?;
    let source_root = temp.create_dir(PARENT_MARKER)?;
    let root_bytes = format!("ID {DNI_VALUE}\n").into_bytes();
    fs::write(source_root.join("A.txt"), &root_bytes)?;
    let child_dir = source_root.join("a.txt").join("b.txt").join("a.txt");
    fs::create_dir_all(&child_dir)?;
    let child_bytes = format!("mail {EMAIL_VALUE}\n").into_bytes();
    let child_path = child_dir.join("c.txt");
    fs::write(&child_path, &child_bytes)?;
    let source_before = snapshot_tree(&source_root)?;

    let output_parent = temp.create_dir("artifact-parent")?;
    fs::set_permissions(&output_parent, fs::Permissions::from_mode(0o700))?;
    let output_path = output_parent.join("collision.json");
    let output = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        output_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("nested_prefix_collision", &output, 3);
    assert!(
        output.stdout.contains("Status: INCOMPLETE\n"),
        "expected incomplete coverage indicator case=nested_prefix_collision"
    );
    assert!(!output.stderr.is_empty());
    for line in output.stderr.lines() {
        assert!(
            line.starts_with("Warning: "),
            "expected fixed warning line case=nested_prefix_collision"
        );
    }
    assert_channel_privacy(
        "nested_prefix_collision",
        &output,
        &[
            source_root.to_string_lossy().as_ref(),
            "A.txt",
            "a.txt",
            "b.txt",
            "c.txt",
            "a.txt/b.txt/a.txt/c.txt",
        ],
    );

    let expected = expected_scan_inventory("incomplete", 2, Some(TARGET_LABEL), &[]);
    let (artifact_bytes, artifact_json) =
        parse_artifact_file("nested_prefix_collision", &output_path)?;
    assert_bytes_eq(
        "nested_prefix_collision",
        "artifact",
        &artifact_bytes,
        expected.as_bytes(),
    );
    let artifact_text = std::str::from_utf8(&artifact_bytes)?;
    assert_no_markers(
        "nested_prefix_collision",
        "private_artifact",
        artifact_text,
        &[
            "A.txt",
            "a.txt",
            "b.txt",
            "c.txt",
            "a.txt/b.txt/a.txt/c.txt",
            DNI_VALUE,
            EMAIL_VALUE,
            PARENT_MARKER,
        ],
    );
    let parsed = parse_private_inventory("nested_prefix_collision", &artifact_json)?;
    assert_eq!(parsed.coverage, "incomplete");
    assert_eq!(parsed.omitted_documents, 2);
    assert_eq!(parsed.target_ai_system.as_deref(), Some(TARGET_LABEL));
    assert!(parsed.documents.is_empty());
    assert_mode("nested_prefix_collision", &output_path, 0o600)?;
    assert_only_output_entry("nested_prefix_collision", &output_parent, "collision.json")?;

    assert_bytes_unchanged(
        "nested_prefix_collision_source",
        &source_root.join("A.txt"),
        &root_bytes,
    )?;
    assert_bytes_unchanged("nested_prefix_collision_source", &child_path, &child_bytes)?;
    let source_after = snapshot_tree(&source_root)?;
    assert_tree_unchanged(
        "nested_prefix_collision_source",
        &source_before,
        &source_after,
    );
    Ok(())
}

#[test]
fn t16_3_document_count_cap_overflow_fails_without_artifact_even_with_override()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t163-document-cap")?;
    let source_root = temp.create_dir(PARENT_MARKER)?;
    let docs_dir = source_root.join("docs");
    fs::create_dir(&docs_dir)?;
    for index in 0..10_001usize {
        fs::write(docs_dir.join(format!("doc_{index:05}.txt")), b"x")?;
    }
    let output_parent = temp.create_dir("artifact-parent")?;
    fs::set_permissions(&output_parent, fs::Permissions::from_mode(0o700))?;

    let cases: [(&str, &[&str], &str); 3] = [
        (
            "document_cap_private",
            &["--target-ai", TARGET_LABEL],
            "private.json",
        ),
        (
            "document_cap_allow_incomplete",
            &["--target-ai", TARGET_LABEL, "--allow-incomplete"],
            "allow.json",
        ),
        (
            "document_cap_redacted_allow_incomplete",
            &["--redact-paths", "--allow-incomplete"],
            "redacted.json",
        ),
    ];
    for (case_id, flags, output_name) in cases {
        let output_path = output_parent.join(output_name);
        let mut args = vec![
            source_root.as_os_str().to_os_string(),
            os("--output"),
            output_path.as_os_str().to_os_string(),
        ];
        args.extend(flags.iter().map(|flag| os(flag)));
        let output = run_scan(&args)?;
        assert_output_code(case_id, &output, 4);
        assert!(!output.stderr.trim().is_empty());
        assert_channel_privacy(
            case_id,
            &output,
            &[
                source_root.to_string_lossy().as_ref(),
                "doc_10000.txt",
                output_path.to_string_lossy().as_ref(),
            ],
        );
        assert!(
            !output_path.exists(),
            "overflowed document artifact must not be published case={case_id}"
        );
        assert_directory_empty(case_id, &output_parent)?;
    }

    assert_eq!(fs::read_dir(&docs_dir)?.count(), 10_001);
    assert_bytes_unchanged("document_cap_source", &docs_dir.join("doc_00000.txt"), b"x")?;
    assert_bytes_unchanged("document_cap_source", &docs_dir.join("doc_10000.txt"), b"x")?;
    Ok(())
}

#[test]
fn t16_3_findings_per_document_cap_overflow_fails_without_artifact_even_with_override()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t163-finding-cap")?;
    let source_root = temp.create_dir(PARENT_MARKER)?;
    let content = format!("{DNI_VALUE}\n").repeat(10_001);
    let file_path = source_root.join("many.txt");
    fs::write(&file_path, content.as_bytes())?;
    let source_before = snapshot_tree(&source_root)?;
    let output_parent = temp.create_dir("artifact-parent")?;
    fs::set_permissions(&output_parent, fs::Permissions::from_mode(0o700))?;

    let cases: [(&str, &[&str], &str); 3] = [
        (
            "findings_cap_private",
            &["--target-ai", TARGET_LABEL],
            "private.json",
        ),
        (
            "findings_cap_allow_incomplete",
            &["--target-ai", TARGET_LABEL, "--allow-incomplete"],
            "allow.json",
        ),
        (
            "findings_cap_redacted_allow_incomplete",
            &["--redact-paths", "--allow-incomplete"],
            "redacted.json",
        ),
    ];
    for (case_id, flags, output_name) in cases {
        let output_path = output_parent.join(output_name);
        let mut args = vec![
            source_root.as_os_str().to_os_string(),
            os("--output"),
            output_path.as_os_str().to_os_string(),
        ];
        args.extend(flags.iter().map(|flag| os(flag)));
        let output = run_scan(&args)?;
        assert_output_code(case_id, &output, 4);
        assert!(!output.stderr.trim().is_empty());
        assert_channel_privacy(
            case_id,
            &output,
            &[
                source_root.to_string_lossy().as_ref(),
                "many.txt",
                output_path.to_string_lossy().as_ref(),
            ],
        );
        assert!(
            !output_path.exists(),
            "overflowed findings artifact must not be published case={case_id}"
        );
        assert_directory_empty(case_id, &output_parent)?;
    }

    assert_bytes_unchanged("findings_cap_source", &file_path, content.as_bytes())?;
    let source_after = snapshot_tree(&source_root)?;
    assert_tree_unchanged("findings_cap_source", &source_before, &source_after);
    Ok(())
}

#[test]
fn t16_3_decoded_path_cap_boundary_and_overflow_fail_safely() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t163-string-cap")?;
    let exact_root = temp.create_dir(&format!("{PARENT_MARKER}_exact"))?;
    let exact_path = format!(
        "a{}/b{}/c{}/d{}/f.md",
        "x".repeat(253),
        "y".repeat(253),
        "z".repeat(253),
        "q".repeat(253)
    );
    assert_eq!(exact_path.len(), 1024, "fixture path must hit exact cap");
    let exact_full = exact_root.join(&exact_path);
    if let Some(parent) = exact_full.parent() {
        fs::create_dir_all(parent)?;
    }
    let exact_bytes = format!("ID {DNI_VALUE}\n").into_bytes();
    fs::write(&exact_full, &exact_bytes)?;
    let exact_before = snapshot_tree(&exact_root)?;
    let exact_doc = expected_complete_document(
        &exact_path,
        "md",
        &exact_bytes,
        vec![finding_for(&exact_bytes, DNI_VALUE, "dni", "high")],
    );
    let expected_exact = expected_scan_inventory("complete", 0, Some(TARGET_LABEL), &[exact_doc]);
    let exact_out_path = temp.join("exact-output.json");
    let exact_out = run_scan(&[
        exact_root.as_os_str().to_os_string(),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        exact_out_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("path_cap_exact", &exact_out, 0);
    let expected_exact_summary = expected_summary(1, 1, 0, 1, 0, 0, true);
    assert_text_eq(
        "path_cap_exact",
        "stdout",
        &exact_out.stdout,
        &expected_exact_summary,
    );
    assert_text_eq("path_cap_exact", "stderr", &exact_out.stderr, "");
    assert_channel_privacy("path_cap_exact", &exact_out, &[]);
    let (exact_artifact_bytes, exact_artifact_json) =
        parse_artifact_file("path_cap_exact", &exact_out_path)?;
    assert_bytes_eq(
        "path_cap_exact",
        "artifact",
        &exact_artifact_bytes,
        expected_exact.as_bytes(),
    );
    let parsed_exact = parse_private_inventory("path_cap_exact", &exact_artifact_json)?;
    assert_eq!(parsed_exact.documents.len(), 1);
    assert_eq!(parsed_exact.documents[0].source_path.len(), 1024);
    assert_eq!(parsed_exact.documents[0].source_path, exact_path);
    assert_mode("path_cap_exact", &exact_out_path, 0o600)?;
    let exact_after = snapshot_tree(&exact_root)?;
    assert_tree_unchanged("path_cap_exact_source", &exact_before, &exact_after);

    let overflow_root = temp.create_dir(&format!("{PARENT_MARKER}_overflow"))?;
    let overflow_components = [
        format!("e{}", "a".repeat(199)),
        format!("f{}", "b".repeat(199)),
        format!("g{}", "c".repeat(199)),
        format!("h{}", "d".repeat(199)),
        format!("i{}", "e".repeat(199)),
        format!("j{}", "f".repeat(199)),
    ];
    let overflow_path = format!(
        "{}/{}/{}/{}/{}/{}/g.txt",
        overflow_components[0],
        overflow_components[1],
        overflow_components[2],
        overflow_components[3],
        overflow_components[4],
        overflow_components[5]
    );
    assert!(
        overflow_path.len() > 1024,
        "fixture path must exceed decoded string cap"
    );
    let overflow_full = overflow_root.join(&overflow_path);
    if let Some(parent) = overflow_full.parent() {
        fs::create_dir_all(parent)?;
    }
    let overflow_bytes = format!("ID {DNI_VALUE}\n").into_bytes();
    fs::write(&overflow_full, &overflow_bytes)?;
    let overflow_before = snapshot_tree(&overflow_root)?;
    let overflow_out_dir = temp.create_dir("overflow-out")?;

    let overflow_cases: [(&str, &[&str], &str); 3] = [
        (
            "path_cap_private_overflow",
            &["--target-ai", TARGET_LABEL],
            "private-overflow.json",
        ),
        (
            "path_cap_redacted_overflow",
            &["--redact-paths"],
            "redacted-overflow.json",
        ),
        (
            "path_cap_allow_overflow",
            &["--target-ai", TARGET_LABEL, "--allow-incomplete"],
            "allow-overflow.json",
        ),
    ];
    for (case_id, flags, output_name) in overflow_cases {
        let output_path = overflow_out_dir.join(output_name);
        let mut args = vec![
            overflow_root.as_os_str().to_os_string(),
            os("--output"),
            output_path.as_os_str().to_os_string(),
        ];
        args.extend(flags.iter().map(|flag| os(flag)));
        let output = run_scan(&args)?;
        assert_output_code(case_id, &output, 4);
        assert!(!output.stderr.is_empty());
        assert_no_markers(
            case_id,
            "stdout",
            &output.stdout,
            &[
                PARENT_MARKER,
                TARGET_LABEL,
                DNI_VALUE,
                &overflow_components[0],
                overflow_path.as_str(),
            ],
        );
        assert_no_markers(
            case_id,
            "stderr",
            &output.stderr,
            &[
                PARENT_MARKER,
                TARGET_LABEL,
                DNI_VALUE,
                &overflow_components[0],
                overflow_path.as_str(),
            ],
        );
        assert!(
            !output_path.exists(),
            "overflowed artifact must not be published case={case_id}"
        );
        assert_directory_empty(case_id, &overflow_out_dir)?;
    }

    assert_bytes_unchanged("path_cap_overflow_source", &overflow_full, &overflow_bytes)?;
    let overflow_after = snapshot_tree(&overflow_root)?;
    assert_tree_unchanged(
        "path_cap_overflow_source",
        &overflow_before,
        &overflow_after,
    );
    Ok(())
}

#[test]
fn t16_3_invalid_targets_usage_and_artifact_input_rules_exit_two() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t163-invalid-args")?;
    let source_root = temp.create_dir(PARENT_MARKER)?;
    let file_bytes = format!("ID {DNI_VALUE}\n").into_bytes();
    let file_path = source_root.join("doc.txt");
    fs::write(&file_path, &file_bytes)?;
    let source_before = snapshot_tree(&source_root)?;
    let guard = temp.create_dir("invalid-output-guard")?;
    let guard_before = snapshot_tree(&guard)?;

    let valid_output = temp.join("valid-control.json");
    let valid = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        valid_output.as_os_str().to_os_string(),
    ])?;
    assert_output_code("invalid_args_positive_control", &valid, 0);
    assert_text_eq("invalid_args_positive_control", "stderr", &valid.stderr, "");
    assert!(
        valid_output.exists(),
        "positive control did not create artifact case=invalid_args_positive_control"
    );

    let output_one = guard.join("one.json");
    let output_two = guard.join("two.json");
    let missing_root = temp.join("does-not-exist");
    let source_text = source_root.to_string_lossy().into_owned();
    let missing_root_text = missing_root.to_string_lossy().into_owned();
    let cases: Vec<(&str, Vec<OsString>, Vec<&str>)> = vec![
        (
            "missing_output_target",
            vec![
                source_root.as_os_str().to_os_string(),
                os("--target-ai"),
                os(TARGET_LABEL),
            ],
            vec![source_text.as_str()],
        ),
        (
            "missing_output_redact",
            vec![source_root.as_os_str().to_os_string(), os("--redact-paths")],
            vec![source_text.as_str()],
        ),
        (
            "target_and_redact",
            vec![
                source_root.as_os_str().to_os_string(),
                os("--target-ai"),
                os(TARGET_LABEL),
                os("--redact-paths"),
                os("--output"),
                output_one.as_os_str().to_os_string(),
            ],
            vec![source_text.as_str()],
        ),
        (
            "file_input_artifact_mode",
            vec![
                file_path.as_os_str().to_os_string(),
                os("--target-ai"),
                os(TARGET_LABEL),
                os("--output"),
                output_one.as_os_str().to_os_string(),
            ],
            vec![source_text.as_str(), "doc.txt"],
        ),
        (
            "duplicate_output",
            vec![
                source_root.as_os_str().to_os_string(),
                os("--target-ai"),
                os(TARGET_LABEL),
                os("--output"),
                output_one.as_os_str().to_os_string(),
                os("--output"),
                output_two.as_os_str().to_os_string(),
            ],
            vec![source_text.as_str()],
        ),
        (
            "duplicate_target",
            vec![
                source_root.as_os_str().to_os_string(),
                os("--target-ai"),
                os(TARGET_LABEL),
                os("--target-ai"),
                os(TARGET_LABEL),
                os("--output"),
                output_one.as_os_str().to_os_string(),
            ],
            vec![source_text.as_str()],
        ),
        (
            "missing_source_root",
            vec![
                missing_root.as_os_str().to_os_string(),
                os("--target-ai"),
                os(TARGET_LABEL),
                os("--output"),
                output_one.as_os_str().to_os_string(),
            ],
            vec![missing_root_text.as_str(), source_text.as_str()],
        ),
    ];

    for (case_id, args, extras) in cases {
        let output = run_scan(&args)?;
        assert_output_code(case_id, &output, 2);
        assert_text_eq(case_id, "stdout", &output.stdout, "");
        assert!(
            !output.stderr.trim().is_empty(),
            "expected fixed usage diagnostic case={case_id}"
        );
        assert_channel_privacy(case_id, &output, &extras);
    }

    let invalid_labels = [
        INVALID_TARGET_MARKER.to_string(),
        "1starts-with-digit".to_string(),
        "rag_underscore".to_string(),
        "rag.dot".to_string(),
        "rag label".to_string(),
        "a".repeat(64),
        "rag-\u{00f1}".to_string(),
        String::new(),
    ];
    for (index, label) in invalid_labels.iter().enumerate() {
        let case_id = format!("invalid_target_{index}");
        let output_path = guard.join(format!("invalid-{index}.json"));
        let output = run_scan(&[
            source_root.as_os_str().to_os_string(),
            os("--target-ai"),
            label.as_str().into(),
            os("--output"),
            output_path.as_os_str().to_os_string(),
        ])?;
        assert_output_code(&case_id, &output, 2);
        assert_text_eq(&case_id, "stdout", &output.stdout, "");
        assert!(
            !output.stderr.trim().is_empty(),
            "expected fixed usage diagnostic case={case_id}"
        );
        assert_channel_privacy(
            &case_id,
            &output,
            &[
                label.as_str(),
                source_root.to_string_lossy().as_ref(),
                output_path.to_string_lossy().as_ref(),
            ],
        );
    }

    assert!(!output_one.exists() && !output_two.exists());
    for index in 0..invalid_labels.len() {
        assert!(!guard.join(format!("invalid-{index}.json")).exists());
    }
    let guard_after = snapshot_tree(&guard)?;
    assert_tree_unchanged("invalid_args_guard", &guard_before, &guard_after);
    assert_bytes_unchanged("invalid_args_source", &file_path, &file_bytes)?;
    let source_after = snapshot_tree(&source_root)?;
    assert_tree_unchanged("invalid_args_source", &source_before, &source_after);
    Ok(())
}

#[test]
fn t16_3_private_creation_no_clobber_containment_and_stream_failure() -> Result<(), Box<dyn Error>>
{
    let temp = TempDir::new("t163-containment")?;
    let source_root = temp.create_dir(PARENT_MARKER)?;
    let doc_bytes = format!("ID {DNI_VALUE}\n").into_bytes();
    let doc_path = source_root.join("doc.txt");
    fs::write(&doc_path, &doc_bytes)?;
    let source_before = snapshot_tree(&source_root)?;
    let expected_doc = expected_complete_document(
        "doc.txt",
        "txt",
        &doc_bytes,
        vec![finding_for(&doc_bytes, DNI_VALUE, "dni", "high")],
    );
    let expected_artifact =
        expected_scan_inventory("complete", 0, Some(TARGET_LABEL), &[expected_doc]);
    let expected_summary = expected_summary(1, 1, 0, 1, 0, 0, true);

    let private_parent = temp.create_dir("private-parent")?;
    fs::set_permissions(&private_parent, fs::Permissions::from_mode(0o700))?;
    let private_path = private_parent.join("scan.json");
    let fresh_out = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        private_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("private_creation", &fresh_out, 0);
    assert_text_eq(
        "private_creation",
        "stdout",
        &fresh_out.stdout,
        &expected_summary,
    );
    assert_text_eq("private_creation", "stderr", &fresh_out.stderr, "");
    assert_channel_privacy("private_creation", &fresh_out, &[]);
    let (private_bytes, private_json) = parse_artifact_file("private_creation", &private_path)?;
    assert_bytes_eq(
        "private_creation",
        "artifact",
        &private_bytes,
        expected_artifact.as_bytes(),
    );
    let parsed = parse_private_inventory("private_creation", &private_json)?;
    assert_eq!(parsed.coverage, "complete");
    assert_mode("private_creation", &private_parent, 0o700)?;
    assert_mode("private_creation", &private_path, 0o600)?;
    assert_only_output_entry("private_creation", &private_parent, "scan.json")?;

    let missing_parent = temp.join("missing-parent");
    let missing_output = missing_parent.join("scan.json");
    let missing_parent_out = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        missing_output.as_os_str().to_os_string(),
    ])?;
    assert_output_code("missing_artifact_parent", &missing_parent_out, 2);
    assert_text_eq(
        "missing_artifact_parent",
        "stdout",
        &missing_parent_out.stdout,
        "",
    );
    assert!(!missing_parent_out.stderr.trim().is_empty());
    assert_channel_privacy(
        "missing_artifact_parent",
        &missing_parent_out,
        &[
            source_root.to_string_lossy().as_ref(),
            missing_parent.to_string_lossy().as_ref(),
            missing_output.to_string_lossy().as_ref(),
        ],
    );
    assert!(!missing_parent.exists());
    assert!(!missing_output.exists());

    let sentinel_parent = temp.create_dir("sentinel-parent")?;
    let sentinel_path = sentinel_parent.join("existing.json");
    let sentinel_bytes = b"SYNTH_T163_NO_CLOBBER_SENTINEL_7P4";
    fs::write(&sentinel_path, sentinel_bytes)?;
    fs::set_permissions(&sentinel_path, fs::Permissions::from_mode(0o640))?;
    let sentinel_before = snapshot_tree(&sentinel_parent)?;
    let existing_out = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        sentinel_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("no_clobber_existing", &existing_out, 2);
    assert_text_eq("no_clobber_existing", "stdout", &existing_out.stdout, "");
    assert!(!existing_out.stderr.trim().is_empty());
    assert_channel_privacy(
        "no_clobber_existing",
        &existing_out,
        &[sentinel_path.to_string_lossy().as_ref()],
    );
    assert_bytes_unchanged("no_clobber_existing", &sentinel_path, sentinel_bytes)?;
    assert_mode("no_clobber_existing", &sentinel_path, 0o640)?;
    let sentinel_after = snapshot_tree(&sentinel_parent)?;
    assert_tree_unchanged("no_clobber_existing", &sentinel_before, &sentinel_after);

    let existing_dir = temp.create_dir("existing-dir-output")?;
    let dir_before = snapshot_tree(&existing_dir)?;
    let dir_out = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--redact-paths"),
        os("--output"),
        existing_dir.as_os_str().to_os_string(),
    ])?;
    assert_output_code("existing_directory_output", &dir_out, 2);
    assert_text_eq("existing_directory_output", "stdout", &dir_out.stdout, "");
    assert!(!dir_out.stderr.trim().is_empty());
    assert_channel_privacy(
        "existing_directory_output",
        &dir_out,
        &[existing_dir.to_string_lossy().as_ref()],
    );
    let dir_after = snapshot_tree(&existing_dir)?;
    assert_tree_unchanged("existing_directory_output", &dir_before, &dir_after);

    let inside_path = source_root.join("inside.json");
    let inside_out = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        inside_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("output_inside_source", &inside_out, 2);
    assert_text_eq("output_inside_source", "stdout", &inside_out.stdout, "");
    assert!(!inside_out.stderr.trim().is_empty());
    assert_channel_privacy(
        "output_inside_source",
        &inside_out,
        &[
            source_root.to_string_lossy().as_ref(),
            inside_path.to_string_lossy().as_ref(),
            "inside.json",
        ],
    );
    assert!(!inside_path.exists());
    let source_after_inside = snapshot_tree(&source_root)?;
    assert_tree_unchanged("output_inside_source", &source_before, &source_after_inside);

    let alias_parent = temp.create_dir("alias-parent")?;
    let alias_source_link = alias_parent.join("source-alias");
    symlink(&source_root, &alias_source_link)?;
    let alias_child = alias_source_link.join("created-via-alias.json");
    let alias_out = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        alias_child.as_os_str().to_os_string(),
    ])?;
    assert_output_code("output_via_symlink_parent", &alias_out, 2);
    assert_text_eq("output_via_symlink_parent", "stdout", &alias_out.stdout, "");
    assert!(!alias_out.stderr.trim().is_empty());
    assert_channel_privacy(
        "output_via_symlink_parent",
        &alias_out,
        &[
            alias_parent.to_string_lossy().as_ref(),
            source_root.to_string_lossy().as_ref(),
            "source-alias",
            "created-via-alias.json",
        ],
    );
    assert!(!source_root.join("created-via-alias.json").exists());
    assert!(
        fs::symlink_metadata(&alias_source_link)?
            .file_type()
            .is_symlink()
    );

    let victim = temp.join("victim.txt");
    let victim_bytes = b"SYNTH_T163_SYMLINK_VICTIM_3C8";
    fs::write(&victim, victim_bytes)?;
    let alias_file = temp.join("alias-output.json");
    symlink(&victim, &alias_file)?;
    let file_alias_out = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--redact-paths"),
        os("--output"),
        alias_file.as_os_str().to_os_string(),
    ])?;
    assert_output_code("output_symlink_alias", &file_alias_out, 2);
    assert_text_eq("output_symlink_alias", "stdout", &file_alias_out.stdout, "");
    assert!(!file_alias_out.stderr.trim().is_empty());
    assert_channel_privacy(
        "output_symlink_alias",
        &file_alias_out,
        &[
            alias_file.to_string_lossy().as_ref(),
            victim.to_string_lossy().as_ref(),
        ],
    );
    assert!(fs::symlink_metadata(&alias_file)?.file_type().is_symlink());
    assert_bytes_unchanged("output_symlink_alias", &victim, victim_bytes)?;

    assert_bytes_unchanged("containment_source", &doc_path, &doc_bytes)?;
    let source_after = snapshot_tree(&source_root)?;
    assert_tree_unchanged("containment_source", &source_before, &source_after);

    #[cfg(target_os = "linux")]
    {
        let full_out_dir = temp.create_dir("devfull-output")?;
        let full_out_path = full_out_dir.join("scan.json");
        let sink = OpenOptions::new().write(true).open("/dev/full")?;
        let child = Command::new(env!("CARGO_BIN_EXE_veilrag"))
            .args([
                os("scan"),
                source_root.as_os_str().to_os_string(),
                os("--target-ai"),
                os(TARGET_LABEL),
                os("--output"),
                full_out_path.as_os_str().to_os_string(),
            ])
            .stdout(Stdio::from(sink))
            .stderr(Stdio::piped())
            .output()?;
        assert!(
            child.status.code() == Some(4),
            "stdout sink failure must exit 4 case=devfull_stdout"
        );
        let stderr = String::from_utf8(child.stderr)?;
        assert!(!stderr.trim().is_empty());
        assert_no_markers(
            "devfull_stdout",
            "stderr",
            &stderr,
            &SENSITIVE_STREAM_MARKERS,
        );
        if full_out_path.exists() {
            let (full_bytes, full_json) = parse_artifact_file("devfull_stdout", &full_out_path)?;
            assert_bytes_eq(
                "devfull_stdout",
                "artifact",
                &full_bytes,
                expected_artifact.as_bytes(),
            );
            let parsed_full = parse_private_inventory("devfull_stdout", &full_json)?;
            assert_eq!(parsed_full.coverage, "complete");
            assert_mode("devfull_stdout", &full_out_path, 0o600)?;
        } else {
            assert_directory_empty("devfull_stdout", &full_out_dir)?;
        }
        assert_only_output_entry("devfull_stdout", &full_out_dir, "scan.json")?;
        let source_after_full = snapshot_tree(&source_root)?;
        assert_tree_unchanged("devfull_stdout", &source_before, &source_after_full);
    }

    Ok(())
}

#[test]
fn t16_3_omitted_path_findings_do_not_consume_artifact_caps_or_threshold()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t163-omitted-finding-cap")?;
    let source_root = temp.create_dir(PARENT_MARKER)?;
    let safe_bytes = format!("ID {DNI_VALUE}\n").into_bytes();
    fs::write(source_root.join("safe.txt"), &safe_bytes)?;
    let unsafe_bytes = format!("{DNI_VALUE}\n").repeat(10_001).into_bytes();
    fs::write(source_root.join("bad:name.txt"), &unsafe_bytes)?;
    let source_before = snapshot_tree(&source_root)?;

    let safe_doc = expected_complete_document(
        "safe.txt",
        "txt",
        &safe_bytes,
        vec![finding_for(&safe_bytes, DNI_VALUE, "dni", "high")],
    );
    let expected_private = expected_scan_inventory(
        "incomplete",
        1,
        Some(TARGET_LABEL),
        std::slice::from_ref(&safe_doc),
    );
    let expected_redacted =
        expected_redacted_report("incomplete", 1, std::slice::from_ref(&safe_doc));
    let expected_summary_text = expected_summary(2, 1, 0, 1, 0, 0, false);
    let expected_warning =
        "Warning: incomplete scan - unrepresentable or conflicting source paths omitted.\n";

    let private_path = temp.join("omitted-private.json");
    let private_out = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        private_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("omitted_finding_cap_private", &private_out, 3);
    assert_text_eq(
        "omitted_finding_cap_private",
        "stdout",
        &private_out.stdout,
        &expected_summary_text,
    );
    assert_text_eq(
        "omitted_finding_cap_private",
        "stderr",
        &private_out.stderr,
        expected_warning,
    );
    assert_channel_privacy(
        "omitted_finding_cap_private",
        &private_out,
        &[
            source_root.to_string_lossy().as_ref(),
            "safe.txt",
            "bad:name.txt",
        ],
    );
    let (private_bytes, private_json) =
        parse_artifact_file("omitted_finding_cap_private", &private_path)?;
    assert_bytes_eq(
        "omitted_finding_cap_private",
        "artifact",
        &private_bytes,
        expected_private.as_bytes(),
    );
    let private_text = std::str::from_utf8(&private_bytes)?;
    assert_private_artifact_privacy("omitted_finding_cap_private", private_text);
    let parsed_private = parse_private_inventory("omitted_finding_cap_private", &private_json)?;
    assert_eq!(parsed_private.coverage, "incomplete");
    assert_eq!(parsed_private.omitted_documents, 1);
    assert_eq!(parsed_private.documents.len(), 1);
    assert_eq!(parsed_private.documents[0].source_path, "safe.txt");
    assert_eq!(parsed_private.documents[0].findings.len(), 1);
    assert_mode("omitted_finding_cap_private", &private_path, 0o600)?;

    let allow_high_path = temp.join("omitted-allow-high.json");
    let allow_high = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--allow-incomplete"),
        os("--fail-on"),
        os("high"),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        allow_high_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("omitted_finding_cap_allow_high", &allow_high, 1);
    assert_text_eq(
        "omitted_finding_cap_allow_high",
        "stdout",
        &allow_high.stdout,
        &expected_summary_text,
    );
    assert_text_eq(
        "omitted_finding_cap_allow_high",
        "stderr",
        &allow_high.stderr,
        expected_warning,
    );
    let (allow_high_bytes, _) =
        parse_artifact_file("omitted_finding_cap_allow_high", &allow_high_path)?;
    assert_bytes_eq(
        "omitted_finding_cap_allow_high",
        "artifact",
        &allow_high_bytes,
        expected_private.as_bytes(),
    );

    let allow_critical_path = temp.join("omitted-allow-critical.json");
    let allow_critical = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--allow-incomplete"),
        os("--fail-on=critical"),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        allow_critical_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("omitted_finding_cap_allow_critical", &allow_critical, 0);
    assert_text_eq(
        "omitted_finding_cap_allow_critical",
        "stdout",
        &allow_critical.stdout,
        &expected_summary_text,
    );
    assert_text_eq(
        "omitted_finding_cap_allow_critical",
        "stderr",
        &allow_critical.stderr,
        expected_warning,
    );

    let redacted_path = temp.join("omitted-redacted.json");
    let redacted_out = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--redact-paths"),
        os("--output"),
        redacted_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("omitted_finding_cap_redacted", &redacted_out, 3);
    assert_text_eq(
        "omitted_finding_cap_redacted",
        "stdout",
        &redacted_out.stdout,
        &expected_summary_text,
    );
    assert_text_eq(
        "omitted_finding_cap_redacted",
        "stderr",
        &redacted_out.stderr,
        expected_warning,
    );
    let (redacted_bytes, redacted_json) =
        parse_artifact_file("omitted_finding_cap_redacted", &redacted_path)?;
    assert_bytes_eq(
        "omitted_finding_cap_redacted",
        "artifact",
        &redacted_bytes,
        expected_redacted.as_bytes(),
    );
    let parsed_redacted = parse_redacted_report("omitted_finding_cap_redacted", &redacted_json)?;
    assert_eq!(parsed_redacted.coverage, "incomplete");
    assert_eq!(parsed_redacted.omitted_documents, 1);
    assert_eq!(
        parsed_redacted.counts,
        parsed_counts_from_inventory(&parsed_private)
    );

    // A high-severity finding in an omitted path must not meet the threshold
    // when only a medium-severity document is retained.
    let retained_root = temp.create_dir("retained-threshold")?;
    let email_bytes = format!("mail {EMAIL_VALUE}\n").into_bytes();
    fs::write(retained_root.join("email.txt"), &email_bytes)?;
    fs::write(retained_root.join("bad:name.txt"), &unsafe_bytes)?;
    let email_doc = expected_complete_document(
        "email.txt",
        "txt",
        &email_bytes,
        vec![finding_for(&email_bytes, EMAIL_VALUE, "email", "medium")],
    );
    let expected_retained =
        expected_scan_inventory("incomplete", 1, None, std::slice::from_ref(&email_doc));
    let retained_path = temp.join("retained-threshold.json");
    let retained_out = run_scan(&[
        retained_root.as_os_str().to_os_string(),
        os("--allow-incomplete"),
        os("--fail-on"),
        os("high"),
        os("--output"),
        retained_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("omitted_finding_cap_retained_threshold", &retained_out, 0);
    assert_text_eq(
        "omitted_finding_cap_retained_threshold",
        "stdout",
        &retained_out.stdout,
        &expected_summary(2, 1, 0, 0, 1, 0, false),
    );
    assert_text_eq(
        "omitted_finding_cap_retained_threshold",
        "stderr",
        &retained_out.stderr,
        expected_warning,
    );
    let (retained_bytes, _) =
        parse_artifact_file("omitted_finding_cap_retained_threshold", &retained_path)?;
    assert_bytes_eq(
        "omitted_finding_cap_retained_threshold",
        "artifact",
        &retained_bytes,
        expected_retained.as_bytes(),
    );

    assert_bytes_unchanged(
        "omitted_finding_cap_source",
        &source_root.join("safe.txt"),
        &safe_bytes,
    )?;
    assert_bytes_unchanged(
        "omitted_finding_cap_source",
        &source_root.join("bad:name.txt"),
        &unsafe_bytes,
    )?;
    let source_after = snapshot_tree(&source_root)?;
    assert_tree_unchanged("omitted_finding_cap_source", &source_before, &source_after);
    Ok(())
}

#[test]
fn t16_3_colliding_path_findings_do_not_consume_artifact_caps() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t163-colliding-finding-cap")?;
    let source_root = temp.create_dir(PARENT_MARKER)?;
    let safe_bytes = format!("ID {DNI_VALUE}\n").into_bytes();
    let colliding_bytes = format!("{DNI_VALUE}\n").repeat(10_001).into_bytes();
    fs::write(source_root.join("safe.txt"), &safe_bytes)?;
    fs::write(source_root.join("Case.txt"), &colliding_bytes)?;
    fs::write(source_root.join("case.txt"), b"mail alice@example.com\n")?;
    let source_before = snapshot_tree(&source_root)?;

    let safe_doc = expected_complete_document(
        "safe.txt",
        "txt",
        &safe_bytes,
        vec![finding_for(&safe_bytes, DNI_VALUE, "dni", "high")],
    );
    let expected_private = expected_scan_inventory(
        "incomplete",
        2,
        Some(TARGET_LABEL),
        std::slice::from_ref(&safe_doc),
    );
    let expected_summary_text = expected_summary(3, 1, 0, 1, 0, 0, false);
    let expected_warning =
        "Warning: incomplete scan - unrepresentable or conflicting source paths omitted.\n";

    let output_path = temp.join("colliding-cap.json");
    let output = run_scan(&[
        source_root.as_os_str().to_os_string(),
        os("--target-ai"),
        os(TARGET_LABEL),
        os("--output"),
        output_path.as_os_str().to_os_string(),
    ])?;
    assert_output_code("colliding_finding_cap", &output, 3);
    assert_text_eq(
        "colliding_finding_cap",
        "stdout",
        &output.stdout,
        &expected_summary_text,
    );
    assert_text_eq(
        "colliding_finding_cap",
        "stderr",
        &output.stderr,
        expected_warning,
    );
    let (artifact_bytes, artifact_json) =
        parse_artifact_file("colliding_finding_cap", &output_path)?;
    assert_bytes_eq(
        "colliding_finding_cap",
        "artifact",
        &artifact_bytes,
        expected_private.as_bytes(),
    );
    let parsed = parse_private_inventory("colliding_finding_cap", &artifact_json)?;
    assert_eq!(parsed.coverage, "incomplete");
    assert_eq!(parsed.omitted_documents, 2);
    assert_eq!(parsed.documents.len(), 1);
    assert_eq!(parsed.documents[0].source_path, "safe.txt");
    assert_eq!(parsed.documents[0].findings.len(), 1);

    assert_bytes_unchanged(
        "colliding_finding_cap_source",
        &source_root.join("safe.txt"),
        &safe_bytes,
    )?;
    assert_bytes_unchanged(
        "colliding_finding_cap_source",
        &source_root.join("Case.txt"),
        &colliding_bytes,
    )?;
    assert_bytes_unchanged(
        "colliding_finding_cap_source",
        &source_root.join("case.txt"),
        b"mail alice@example.com\n",
    )?;
    let source_after = snapshot_tree(&source_root)?;
    assert_tree_unchanged(
        "colliding_finding_cap_source",
        &source_before,
        &source_after,
    );
    Ok(())
}
