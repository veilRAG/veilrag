# Spanish identifier coverage: DNI and NIE

## Scope and baseline

This document characterizes the existing `dni` and `nie` detector behavior against the clean `origin/main` baseline `2b7820b50ebb1ff6ebc257c9f66e5e1b0f88f6cc` (2026-12-16). It records the behavior already exercised by the production detectors and pairs it with synthetic hand-labeled fixtures and external expectations. It does not change detection rules, fixtures from earlier tasks, or overlap behavior.

## Supported NIF variants and detector mapping

Current NIF-related coverage is limited to the two personal-identifier variants below, and each standalone variant maps to exactly one detector. Entity CIF/NIF variants are not implemented and remain outside this characterization.

| Variant | Detector ID | Current accepted form | Validation | Notes |
| --- | --- | --- | --- | --- |
| DNI | `dni` | `[0-9]{8}-?[A-Za-z]` | Parse exactly 8 ASCII digits, preserving leading zeros. The expected uppercase letter is the mod-23 table entry `TRWAGMYFPDXBNJZSQVHLCKE[number % 23]`. The input letter is compared ASCII case-insensitively. | One optional ASCII hyphen is allowed between the digits and the letter. Severity is `high`. |
| NIE | `nie` | `[XYZxyz]-?[0-9]{7}-?[A-Za-z]` | Normalize the prefix `X`/`x` to `0`, `Y`/`y` to `1`, and `Z`/`z` to `2`; preserve leading zeros in the 7 digits to form an 8-digit number; apply the same mod-23 letter table and case-insensitive comparison. | One optional ASCII hyphen is allowed after the prefix and before the final letter. Only the `X`, `Y`, and `Z` prefixes are accepted. Severity is `high`. |

The mod-23 check-letter table has 23 letters and excludes `I`, `Ñ`, `O`, and `U`. Token contents are ASCII: whitespace, dots, and repeated hyphens inside a token do not match.

### Explicitly not claimed here

- Entity NIF/CIF rules, including numeric, alphabetic, and either-form control characters, are pending T08.2. This document makes no claim about entity NIF/CIF syntax, validation, or how it should be mapped to `dni` or `nie`.
- NUSS rules are pending T08.3. No NUSS behavior is characterized or claimed here.
- NIE prefixes beyond `X`, `Y`, and `Z` are not current supported variants. Rules for prefixes such as `K`, `L`, or `M` remain pending reconciliation and are not specified or claimed in this document.
- Structured-text extraction is outside this characterization.

## Current boundary, Unicode, and overlap behavior

### Token boundaries and Unicode normalization

The detectors are ASCII-only inside a candidate token, but they classify neighboring characters as Unicode scalar values with Rust's `char::is_alphanumeric` behavior and perform no Unicode normalization.

- A candidate is only considered at the start of a contiguous Unicode alphanumeric run. Therefore a token adjacent on the left to any Unicode alphanumeric character is not a candidate. On the right, the character immediately after the token must be absent or not Unicode alphanumeric.
- Precomposed accented letters such as `é` (U+00E9) are Unicode alphanumeric, so they block both a left-attached identifier and a right-attached identifier.
- A combining mark such as U+0301 is not Unicode alphanumeric under the current boundary check. It therefore acts as a non-alphanumeric boundary separator: an identifier immediately after a combining mark can start a new run, and an identifier immediately before a combining mark satisfies the right boundary. Consequently, the NFD sequence `e` + U+0301 behaves differently from precomposed `é`: attached NFD neighbors can still allow a finding even when the NFC form blocks it. This is a characterization of existing behavior, not a normalization rule.
- The scanner does not convert NFC to NFD or NFD to NFC. It reports half-open UTF-8 byte offsets into the original fixture bytes, so a precomposed `é` (`C3 A9`, 2 bytes) and an NFD `e` + U+0301 (`65 CC 81`, 3 bytes) can shift the same textual token by one byte.

### Cross-detector and within-NIE overlap policy

The two detectors run independently and findings are never deduplicated across detector IDs. The scanner orders findings canonically by `(start, end, detector_id, severity)`.

- **Current policy for fused DNI-to-NIE chains:** when a checksum-valid DNI ending in `-X` is fused at its trailing `X` with a checksum-valid NIE starting with `X-`, both detectors emit their own finding and the spans overlap on the shared `X` byte. Both findings are expected. This fixture intentionally maps to both detectors; it is not a case where one detector suppresses the other.
- **Current policy for reverse NIE-to-DNI chains:** because a DNI starts with digits while a NIE ends with a letter, the two valid identifiers cannot share a boundary byte. With a single hyphen separating their tokens, both detectors emit non-overlapping findings.
- **Current policy within the NIE detector:** after the NIE detector emits a checksum-valid finding, a later NIE candidate that starts before the emitted finding's end is skipped. An earlier checksum-invalid candidate does not suppress a later valid candidate. The `fused_nie_overlap` fixture pins this greedy overlap suppression when two valid NIE interpretations share a letter.

This patch documents and pins the current behavior; it does not change the overlap policy.

## Fixture and expectation conventions

Fixtures live in `tests/corpus/t08-identifiers/`, one file per fixture, with filename `<fixture id>.txt`. Each current fixture is a single line with no trailing newline and no CR or LF byte. Repository `.gitattributes` already pins `tests/corpus/**` to LF if future fixtures add line breaks. All fixture content is synthetic UTF-8.

Expectations live outside the scanned fixture directory in `tests/corpus/expected-results/t08-identifiers.json`. The file uses the same schema and field conventions as the existing corpus expectation files:

- `corpus_version` is `0.1.0-dev`.
- Each fixture has `id`, workspace-root-relative POSIX-style `path`, `format` (`txt`), `provenance` (`synthetic:t08.1-...`), `expected_completeness` (`complete`), and `findings`.
- Each finding has `detector` (`dni` or `nie`), `start`, and `end`. `start` and `end` are decimal half-open UTF-8 raw-byte offsets into the fixture file. No unknown fields are added, so the existing corpus JSON parser conventions remain usable.
- Findings are listed in canonical scanner order `(start, end, detector_id, severity)`. A known negative has an empty `findings` list. There are no duplicate finding entries.
- Closed-world harness comparison: for each fixture ID, read the exact raw UTF-8 bytes, scan with the public scanner registering both `DniDetector` and `NieDetector`, require `ScanStatus::Complete`, and compare expected and actual findings one-to-one on fixture ID, detector ID, start, and end. Require no missing, unexpected, or duplicate predictions. Do not filter out either detector for the chain fixtures. Standalone fixtures expect only their mapped detector and must produce zero findings from the other detector.

## Fixture catalog

Raw content below uses `\u{0301}` to show U+0301 visibly; the fixture file stores its actual UTF-8 bytes `CC 81`.

| Fixture ID | Raw content | Expected findings (`[start, end)` detector -> slice) | Characterization |
| --- | --- | --- | --- |
| `dni_compact_valid` | `DNI 12345678Z` | `[4, 13)` `dni` -> `12345678Z` | Compact DNI with uppercase check letter. |
| `dni_hyphen_lowercase_valid` | `DNI 00123456-s` | `[4, 14)` `dni` -> `00123456-s` | Hyphenated DNI, leading zeros, lowercase check letter. |
| `nie_compact_valid` | `NIE X1234567L` | `[4, 13)` `nie` -> `X1234567L` | Compact NIE with uppercase prefix and check letter; no DNI finding. |
| `nie_hyphen_lowercase_valid` | `NIE y-0000000-z` | `[4, 15)` `nie` -> `y-0000000-z` | Hyphenated NIE, lowercase prefix and check letter, leading zeros; no DNI finding. |
| `identifier_negatives` | `DNI 12345678A NIE X1234567A PREFIX12345678Z 012345678Z X1234567L0` | None | Wrong check letters, alphanumeric prefixes/suffixes, embedded run, and overlength/trailing-digit boundaries produce no findings. |
| `fused_dni_to_nie` | `00000010-X-1234567-L` | `[0, 10)` `dni` -> `00000010-X`; `[9, 20)` `nie` -> `X-1234567-L` | Fused DNI-to-NIE chain. Both are checksum-valid and both are emitted, overlapping on byte 9 (`X`). |
| `fused_nie_to_dni` | `Y-1234567-X-12345678-Z` | `[0, 11)` `nie` -> `Y-1234567-X`; `[12, 22)` `dni` -> `12345678-Z` | Reverse-order NIE followed by DNI with one separating hyphen. Both are emitted without a shared byte. |
| `fused_nie_overlap` | `Y-1234567-X-1234567-L` | `[0, 11)` `nie` -> `Y-1234567-X` | Within-NIE overlap suppression: the valid second interpretation starting at byte 10 is skipped because it overlaps the emitted first NIE ending at byte 11. |
| `unicode_nfc_separated` | `café 12345678Z` (`é` = U+00E9, bytes `C3 A9`) | `[6, 15)` `dni` -> `12345678Z` | NFC neighbor separated by a space. The raw start is byte 6 because `é` occupies two bytes. |
| `unicode_nfd_separated` | `cafe\u{0301} 12345678Z` (bytes `65 CC 81` for the decomposed neighbor) | `[7, 16)` `dni` -> `12345678Z` | NFD equivalent separated by a space. The raw start is byte 7, reflecting the extra combining-mark byte and no normalization. |
| `unicode_nfc_attached` | `café12345678Z caféX1234567L 12345678Zé X1234567Lé` | None | Each attached NFC neighbor touches Unicode alphanumeric `é`: left-attached DNI/NIE tokens do not start a run, and right-attached tokens fail the right boundary. |
| `unicode_nfd_attached` | `cafe\u{0301}X1234567L 12345678Z\u{0301}` (bytes `CC 81` are the U+0301 marks) | `[6, 15)` `nie` -> `X1234567L`; `[16, 25)` `dni` -> `12345678Z` | Attached NFD neighbors are eligible under current boundary behavior because U+0301 is not Unicode alphanumeric: the NIE follows a combining mark and the DNI is followed by one. Raw byte offsets reflect the original bytes. |
