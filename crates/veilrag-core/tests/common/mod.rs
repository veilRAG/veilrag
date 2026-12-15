use std::error::Error;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Parsed representation of a corpus expectation file (e.g. `tests/corpus/expected-results/dni.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedCorpus {
    pub corpus_version: String,
    pub fixtures: Vec<ExpectedFixture>,
}

/// Expected scan metadata and labeled findings for a single synthetic fixture file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedFixture {
    pub id: String,
    pub path: String,
    pub format: String,
    pub provenance: String,
    pub expected_completeness: String,
    pub findings: Vec<ExpectedFinding>,
}

/// Expected detector finding with half-open UTF-8 byte offsets `[start, end)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedFinding {
    pub detector: String,
    pub start: usize,
    pub end: usize,
}

/// Resolves the virtual workspace root directory from `CARGO_MANIFEST_DIR`.
pub fn workspace_root() -> Result<PathBuf, Box<dyn Error>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to resolve workspace root from CARGO_MANIFEST_DIR")?;
    Ok(root.to_path_buf())
}

/// Reads a workspace-relative fixture file as exact UTF-8 bytes without newline translation.
pub fn read_workspace_fixture(relative_path: &str) -> Result<String, Box<dyn Error>> {
    if relative_path.is_empty() {
        return Err("fixture path must not be empty".into());
    }
    let rel = Path::new(relative_path);
    if rel.is_absolute()
        || rel
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(
            format!("fixture path must be a normalized relative path: {relative_path}").into(),
        );
    }
    let full_path = workspace_root()?.join(rel);
    let bytes = fs::read(&full_path)?;
    let text = String::from_utf8(bytes)?;
    Ok(text)
}

/// Loads and parses `tests/corpus/expected-results/dni.json`.
pub fn load_dni_corpus() -> Result<ExpectedCorpus, Box<dyn Error>> {
    load_corpus("tests/corpus/expected-results/dni.json")
}

/// Loads and parses a workspace-relative corpus expectation file.
pub fn load_corpus(path: &str) -> Result<ExpectedCorpus, Box<dyn Error>> {
    let json = read_workspace_fixture(path)?;
    parse_expected_corpus(&json).map_err(Into::into)
}

/// Deterministic SplitMix64 PRNG for reproducible seeded property tests without external crates.
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn next_u32(&mut self, upper_exclusive: u32) -> u32 {
        if upper_exclusive == 0 {
            return 0;
        }
        let bound = u64::from(upper_exclusive);
        u32::try_from(self.next_u64() % bound).unwrap_or(0)
    }

    pub fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive == 0 {
            return 0;
        }
        let bound = u64::try_from(upper_exclusive).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % bound).unwrap_or(0)
    }

    pub fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

fn parse_expected_corpus(input: &str) -> Result<ExpectedCorpus, String> {
    let mut parser = JsonParser::new(input);
    let corpus = parser.parse_corpus()?;
    parser.skip_whitespace();
    if parser.pos != parser.input.len() {
        return Err(format!(
            "unexpected trailing content at byte {}",
            parser.pos
        ));
    }
    Ok(corpus)
}

struct JsonParser<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(input: &'a str) -> Self {
        Self { input, pos: 0 }
    }

    fn rest(&self) -> Result<&'a str, String> {
        self.input
            .get(self.pos..)
            .ok_or_else(|| format!("parser cursor out of bounds at byte {}", self.pos))
    }

    fn peek_char(&self) -> Option<char> {
        self.input.get(self.pos..)?.chars().next()
    }

    fn next_char(&mut self) -> Result<char, String> {
        let ch = self
            .peek_char()
            .ok_or_else(|| format!("unexpected end of JSON input at byte {}", self.pos))?;
        self.pos += ch.len_utf8();
        Ok(ch)
    }

    fn skip_whitespace(&mut self) {
        while let Some(ch) = self.peek_char() {
            if matches!(ch, ' ' | '\t' | '\r' | '\n') {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn expect_char(&mut self, expected: char) -> Result<(), String> {
        self.skip_whitespace();
        let actual = self.next_char()?;
        if actual != expected {
            return Err(format!(
                "expected '{expected}', found '{actual}' near byte {}",
                self.pos
            ));
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let start = self.pos;
        for _ in 0..4 {
            let ch = self.next_char()?;
            if !ch.is_ascii_hexdigit() {
                return Err(format!("invalid unicode escape near byte {}", self.pos));
            }
        }
        let hex = self
            .input
            .get(start..self.pos)
            .ok_or_else(|| format!("invalid unicode escape slice at byte {start}"))?;
        u16::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid hex digits in unicode escape at byte {start}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_char('"')?;
        let mut out = String::new();
        loop {
            let ch = self.next_char()?;
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let esc = self.next_char()?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000C}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let unit = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&unit) {
                                if self.next_char()? != '\\' || self.next_char()? != 'u' {
                                    return Err(format!(
                                        "missing low surrogate escape near byte {}",
                                        self.pos
                                    ));
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(format!(
                                        "invalid low surrogate escape near byte {}",
                                        self.pos
                                    ));
                                }
                                let code_point = 0x10000
                                    + ((u32::from(unit) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let decoded = char::from_u32(code_point).ok_or_else(|| {
                                    format!("invalid unicode scalar near byte {}", self.pos)
                                })?;
                                out.push(decoded);
                            } else {
                                let decoded = char::from_u32(u32::from(unit)).ok_or_else(|| {
                                    format!("invalid unicode scalar near byte {}", self.pos)
                                })?;
                                out.push(decoded);
                            }
                        }
                        other => {
                            return Err(format!(
                                "unsupported escape '\\{other}' near byte {}",
                                self.pos
                            ));
                        }
                    }
                }
                c if (c as u32) < 0x20 => {
                    return Err(format!(
                        "unescaped control character in JSON string near byte {}",
                        self.pos
                    ));
                }
                c => out.push(c),
            }
        }
    }

    fn parse_usize(&mut self) -> Result<usize, String> {
        self.skip_whitespace();
        let start = self.pos;
        let rest = self.rest()?;
        let mut digit_count = 0usize;
        for byte in rest.bytes() {
            if byte.is_ascii_digit() {
                digit_count += 1;
            } else {
                break;
            }
        }
        if digit_count == 0 {
            return Err(format!("expected non-negative integer at byte {start}"));
        }
        let slice = self
            .input
            .get(start..start + digit_count)
            .ok_or_else(|| format!("invalid integer slice at byte {start}"))?;
        if slice.len() > 1 && slice.starts_with('0') {
            return Err(format!(
                "leading zeros not allowed in JSON integer at byte {start}"
            ));
        }
        let mut value = 0usize;
        for byte in slice.bytes() {
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(usize::from(byte - b'0')))
                .ok_or_else(|| format!("integer overflow at byte {start}"))?;
        }
        self.pos += digit_count;
        Ok(value)
    }

    fn parse_object<F>(&mut self, mut on_field: F) -> Result<(), String>
    where
        F: FnMut(&mut Self, &str) -> Result<(), String>,
    {
        self.expect_char('{')?;
        self.skip_whitespace();
        if self.peek_char() == Some('}') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            let key = self.parse_string()?;
            self.expect_char(':')?;
            on_field(self, &key)?;
            self.skip_whitespace();
            match self.next_char()? {
                ',' => {
                    self.skip_whitespace();
                    if self.peek_char() == Some('}') {
                        return Err(format!(
                            "trailing comma in JSON object at byte {}",
                            self.pos
                        ));
                    }
                }
                '}' => return Ok(()),
                other => {
                    return Err(format!(
                        "expected ',' or '}}' in JSON object, found '{other}' near byte {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_array<T, F>(&mut self, mut parse_elem: F) -> Result<Vec<T>, String>
    where
        F: FnMut(&mut Self) -> Result<T, String>,
    {
        self.expect_char('[')?;
        self.skip_whitespace();
        let mut items = Vec::new();
        if self.peek_char() == Some(']') {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            items.push(parse_elem(self)?);
            self.skip_whitespace();
            match self.next_char()? {
                ',' => {
                    self.skip_whitespace();
                    if self.peek_char() == Some(']') {
                        return Err(format!("trailing comma in JSON array at byte {}", self.pos));
                    }
                }
                ']' => return Ok(items),
                other => {
                    return Err(format!(
                        "expected ',' or ']' in JSON array, found '{other}' near byte {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_corpus(&mut self) -> Result<ExpectedCorpus, String> {
        let mut corpus_version: Option<String> = None;
        let mut fixtures: Option<Vec<ExpectedFixture>> = None;

        self.parse_object(|parser, key| match key {
            "corpus_version" => set_once(&mut corpus_version, parser.parse_string()?, key),
            "fixtures" => {
                let parsed = parser.parse_array(Self::parse_fixture)?;
                set_once(&mut fixtures, parsed, key)
            }
            other => Err(format!("unknown key '{other}' in ExpectedCorpus")),
        })?;

        Ok(ExpectedCorpus {
            corpus_version: corpus_version
                .ok_or_else(|| "missing 'corpus_version' in ExpectedCorpus".to_owned())?,
            fixtures: fixtures.ok_or_else(|| "missing 'fixtures' in ExpectedCorpus".to_owned())?,
        })
    }

    fn parse_fixture(&mut self) -> Result<ExpectedFixture, String> {
        let mut id: Option<String> = None;
        let mut path: Option<String> = None;
        let mut format: Option<String> = None;
        let mut provenance: Option<String> = None;
        let mut expected_completeness: Option<String> = None;
        let mut findings: Option<Vec<ExpectedFinding>> = None;

        self.parse_object(|parser, key| match key {
            "id" => set_once(&mut id, parser.parse_string()?, key),
            "path" => set_once(&mut path, parser.parse_string()?, key),
            "format" => set_once(&mut format, parser.parse_string()?, key),
            "provenance" => set_once(&mut provenance, parser.parse_string()?, key),
            "expected_completeness" => {
                set_once(&mut expected_completeness, parser.parse_string()?, key)
            }
            "findings" => {
                let parsed = parser.parse_array(Self::parse_finding)?;
                set_once(&mut findings, parsed, key)
            }
            other => Err(format!("unknown key '{other}' in ExpectedFixture")),
        })?;

        Ok(ExpectedFixture {
            id: id.ok_or_else(|| "missing 'id' in ExpectedFixture".to_owned())?,
            path: path.ok_or_else(|| "missing 'path' in ExpectedFixture".to_owned())?,
            format: format.ok_or_else(|| "missing 'format' in ExpectedFixture".to_owned())?,
            provenance: provenance
                .ok_or_else(|| "missing 'provenance' in ExpectedFixture".to_owned())?,
            expected_completeness: expected_completeness
                .ok_or_else(|| "missing 'expected_completeness' in ExpectedFixture".to_owned())?,
            findings: findings.ok_or_else(|| "missing 'findings' in ExpectedFixture".to_owned())?,
        })
    }

    fn parse_finding(&mut self) -> Result<ExpectedFinding, String> {
        let mut detector: Option<String> = None;
        let mut start: Option<usize> = None;
        let mut end: Option<usize> = None;

        self.parse_object(|parser, key| match key {
            "detector" => set_once(&mut detector, parser.parse_string()?, key),
            "start" => set_once(&mut start, parser.parse_usize()?, key),
            "end" => set_once(&mut end, parser.parse_usize()?, key),
            other => Err(format!("unknown key '{other}' in ExpectedFinding")),
        })?;

        Ok(ExpectedFinding {
            detector: detector.ok_or_else(|| "missing 'detector' in ExpectedFinding".to_owned())?,
            start: start.ok_or_else(|| "missing 'start' in ExpectedFinding".to_owned())?,
            end: end.ok_or_else(|| "missing 'end' in ExpectedFinding".to_owned())?,
        })
    }
}

fn set_once<T>(slot: &mut Option<T>, value: T, key: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate JSON key '{key}'"));
    }
    *slot = Some(value);
    Ok(())
}
