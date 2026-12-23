#!/usr/bin/env node
// Generates crates/veilrag-core/src/detectors/common/email/unicode_marks.rs.
//
// Source: Node.js v24.24.0 bundled ICU 78.3 / Unicode 17.0 property data.
// Regenerate from the repository root with:
//   node scripts/generate_email_unicode_marks.mjs

import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const EXPECTED_NODE = "24.24.0";
const EXPECTED_ICU = "78.3";
const EXPECTED_UNICODE = "17.0";
const EXPECTED_SCALARS = 2543;
const EXPECTED_RANGES = 327;

if (process.versions.node !== EXPECTED_NODE) {
  throw new Error(
    `Expected Node.js ${EXPECTED_NODE}, found ${process.versions.node}`,
  );
}
if (process.versions.icu !== EXPECTED_ICU) {
  throw new Error(
    `Expected ICU ${EXPECTED_ICU}, found ${process.versions.icu}`,
  );
}
if (process.versions.unicode !== EXPECTED_UNICODE) {
  throw new Error(
    `Expected Unicode ${EXPECTED_UNICODE}, found ${process.versions.unicode}`,
  );
}

const mark = /\p{Mark}/u;
const scalars = [];
for (let scalar = 0; scalar <= 0x10ffff; scalar += 1) {
  if (scalar >= 0xd800 && scalar <= 0xdfff) {
    continue;
  }
  if (mark.test(String.fromCodePoint(scalar))) {
    scalars.push(scalar);
  }
}

const ranges = [];
for (const scalar of scalars) {
  const previous = ranges.at(-1);
  if (previous !== undefined && previous[1] + 1 === scalar) {
    previous[1] = scalar;
  } else {
    ranges.push([scalar, scalar]);
  }
}

if (scalars.length !== EXPECTED_SCALARS) {
  throw new Error(
    `Expected ${EXPECTED_SCALARS} Mark scalars, found ${scalars.length}`,
  );
}
if (ranges.length !== EXPECTED_RANGES) {
  throw new Error(
    `Expected ${EXPECTED_RANGES} merged Mark ranges, found ${ranges.length}`,
  );
}

const hex = (value) => `0x${value.toString(16).toUpperCase().padStart(4, "0")}`;
const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const target = resolve(
  repoRoot,
  "crates/veilrag-core/src/detectors/common/email/unicode_marks.rs",
);

const lines = [
  "//! Generated Unicode General Category Mark ranges for email adjacency checks.",
  "//!",
  "//! Source: Node.js v24.24.0 bundled ICU 78.3, Unicode 17.0,",
  "//! regex property `\\p{Mark}` (`General_Category=Mark`: Mn, Mc, and Me).",
  "//! Unicode data: <https://www.unicode.org/Public/17.0.0/ucd/UnicodeData.txt>.",
  "//! License reference: <https://www.unicode.org/license.txt>.",
  "//!",
  "//! Regenerate from the repository root with:",
  "//! `node scripts/generate_email_unicode_marks.mjs`",
  "//!",
  "//! The generated table covers 2543 scalars in 327 sorted, merged, inclusive",
  "//! ranges. The Unicode data is distributed under the Unicode License V3; see",
  "//! the full `UNICODE_LICENSE.txt` notice in this directory (from the Node.js",
  "//! v24.24.0 LICENSE, ICU section).",
  "",
  "pub(super) const MARK_RANGES: &[(u32, u32)] = &[",
  ...ranges.map(([start, end]) => `    (${hex(start)}, ${hex(end)}),`),
  "];",
  "",
  "pub(super) fn is_mark(ch: char) -> bool {",
  "    let scalar = ch as u32;",
  "    MARK_RANGES",
  "        .binary_search_by(|&(start, end)| {",
  "            if scalar < start {",
  "                std::cmp::Ordering::Greater",
  "            } else if scalar > end {",
  "                std::cmp::Ordering::Less",
  "            } else {",
  "                std::cmp::Ordering::Equal",
  "            }",
  "        })",
  "        .is_ok()",
  "}",
  "",
];

mkdirSync(dirname(target), { recursive: true });
writeFileSync(target, lines.join("\n"), "utf8");
console.log(
  `Wrote ${scalars.length} scalars in ${ranges.length} ranges to ${target}`,
);
