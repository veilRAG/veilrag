# Spanish identifier coverage: DNI, NIE, entity NIF/CIF, and personal NIF K/L/M

## Scope and baseline

This document characterizes the existing `dni` and `nie` detector behavior against the clean `origin/main` baseline `2b7820b50ebb1ff6ebc257c9f66e5e1b0f88f6cc` (2026-12-16). It also freezes the source-backed synthetic fixture labels and target contract for the planned entity NIF/CIF detector (`cif`, severity `medium`) and personal NIF K/L/M detector (`nif`, severity `high`). The planned detectors are not part of the baseline runtime; their fixtures and labels are frozen for T08.2 implementation. This document does not change production detection rules, fixtures from earlier tasks, NUSS behavior, or existing overlap behavior.

The source specifications for the frozen contract are the [Eustat control specification](https://www.eustat.eus/documentos/datos/CT_fusion_cas.pdf#page=25), the [AEAT identifier specification](https://www.caib.es/sites/civitasmanualsisuport/f/41519#page=9), and [RD 1065/2007, arts. 19–20](https://www.boe.es/buscar/act.php?id=BOE-A-2007-15984#a19), as recorded in the [T08 task report](t08-task-report.md).

## Supported variants and detector mapping

The baseline runtime registers `dni` and `nie`. The `cif` and `nif` rows below define the frozen fixture contract for the pending detectors. Each standalone variant maps to exactly one detector.

| Variant | Detector ID | Severity | Accepted form | Validation | Notes |
| --- | --- | --- | --- | --- | --- |
| DNI | `dni` | `high` | `[0-9]{8}-?[A-Za-z]` | Parse exactly 8 ASCII digits, preserving leading zeros. The expected uppercase letter is the mod-23 table entry `TRWAGMYFPDXBNJZSQVHLCKE[number % 23]`. The input letter is compared ASCII case-insensitively. | One optional ASCII hyphen is allowed between the digits and the letter. Current baseline detector. |
| NIE | `nie` | `high` | `[XYZxyz]-?[0-9]{7}-?[A-Za-z]` | Normalize the prefix `X`/`x` to `0`, `Y`/`y` to `1`, and `Z`/`z` to `2`; preserve leading zeros in the 7 digits to form an 8-digit number; apply the same mod-23 letter table and case-insensitive comparison. | One optional ASCII hyphen is allowed after the prefix and before the final letter. Only the `X`, `Y`, and `Z` prefixes are accepted. Current baseline detector. |
| Entity NIF/CIF | `cif` | `medium` | Compact uppercase entity token: entity prefix from the groups below + 7 ASCII digits + one control character | Mod-10 control over the 7 digits; control value maps to numeric `0`–`9` or alphabetic `JABCDEFGHI[value]`. The accepted control form depends on the entity prefix group. | Frozen fixture contract for T08.2. The either-form compatibility policy for `C`/`D`/`F`/`G`/`J`/`U`/`V` differs from the strict published entity table; see below. |
| Personal NIF K/L/M | `nif` | `high` | `[KLMklm]-?[0-9]{7}-?[A-Za-z]` | Take the 7-digit decimal value without any prefix weight; apply the mod-23 table `TRWAGMYFPDXBNJZSQVHLCKE[number % 23]`; compare the final ASCII letter case-insensitively. | Separate detector ID `nif`. One optional ASCII hyphen is allowed after the prefix and before the final letter. Frozen fixture contract for T08.2 and limited to seven ASCII digits. |

The mod-23 check-letter table has 23 letters and excludes `I`, `Ñ`, `O`, and `U`. Token contents are ASCII: whitespace, dots, and repeated hyphens inside a token do not match.

### Entity NIF/CIF rules

Entity NIF/CIF is mapped to `cif` with severity `medium`. A frozen fixture token is a compact uppercase nine-character token: an entity prefix, seven ASCII digits with leading zeros preserved, and one ASCII control character. The control calculation is mod-10:

1. Starting from the seven body digits, keep digits in even 1-based positions (2nd, 4th, and 6th) unchanged.
2. Double digits in odd 1-based positions (1st, 3rd, 5th, and 7th), then sum the decimal digits of each doubled value (`10` contributes `1 + 0 = 1`, `14` contributes `1 + 4 = 5`; equivalently, subtract 9 when the doubled value exceeds 9).
3. Add both sums. The control value is `(10 - (sum mod 10)) mod 10`, a value in `0..=9`.
4. The numeric control is that ASCII digit. The alphabetic control is the character at that index in `JABCDEFGHI`: `0 = J`, `1 = A`, `2 = B`, `3 = C`, `4 = D`, `5 = E`, `6 = F`, `7 = G`, `8 = H`, `9 = I`. Control value zero therefore has numeric form `0` and alphabetic form `J`.

The accepted control form depends on the entity prefix:

| Entity prefixes | Accepted control form |
| --- | --- |
| `A`, `B`, `E`, `H` | Numeric only |
| `N`, `P`, `Q`, `R`, `S`, `W` | Alphabetic only |
| `C`, `D`, `F`, `G`, `J`, `U`, `V` | Either the matching numeric control or the matching alphabetic control |

**Scanner compatibility versus the strict published entity table.** The either-form rule for `C`, `D`, `F`, `G`, `J`, `U`, and `V` is the explicit T08 scanner compatibility policy. The corresponding strict published entity classification uses numeric controls for that group. Accepting the matching alphabetic control for those seven prefixes is therefore an intentional scanner compatibility extension, not a claim that the strict published entity table permits alphabetic controls for them. The fixtures freeze both accepted forms for that group. Conversely, `A`/`B`/`E`/`H` accept only the numeric form, and `N`/`P`/`Q`/`R`/`S`/`W` accept only the alphabetic form; a matching control character in the wrong form is rejected, as is a correct-form control with the wrong mod-10 value.

The frozen CIF labels use compact uppercase tokens only. Lowercase CIF tokens and hyphenated CIF forms are not part of this label contract. Token boundaries, Unicode neighbor handling, and raw-byte offsets follow the same scanner boundary rules documented for DNI and NIE below.

### Personal NIF K/L/M rules

Personal NIF K/L/M is mapped to the separate detector ID `nif` with severity `high`; it is not mapped to `cif`, `dni`, or `nie`. The accepted form is `[KLMklm]-?[0-9]{7}-?[A-Za-z]`: a `K`, `L`, or `M` prefix compared ASCII case-insensitively, exactly seven ASCII digits with leading zeros preserved, and a final ASCII letter compared ASCII case-insensitively. One optional ASCII hyphen is allowed immediately after the prefix and one optional ASCII hyphen immediately before the final letter, matching the NIE hyphen positions. No other separator is accepted. Case handling is ASCII-only; no Unicode normalization or non-ASCII case folding is claimed.

The check letter uses the personal mod-23 table `TRWAGMYFPDXBNJZSQVHLCKE[number % 23]`. The number is the decimal value of the seven digits alone, with no prefix weight or leading prefix digit. Therefore `K`, `L`, and `M` with the same seven digits produce the same check letter, unlike the `X`/`Y`/`Z` prefix normalization used by NIE. The all-zero body `0000000` has remainder zero and expects the control letter `T`.

**Scope limit versus the regulation.** RD 1065/2007 describes the middle characters of these personal identifiers as alphanumeric. This frozen contract follows the AEAT technical specification's verifiable seven-ASCII-digit subset only. It does not claim general acceptance of alphanumeric middle characters, does not claim full regulatory coverage for those forms, and these fixtures must not be cited as coverage for that broader regulatory description.

### Explicitly not claimed here

- Lowercase or hyphenated entity CIF tokens are not pinned by the CIF fixture labels; the frozen labels cover compact uppercase entity forms under the compatibility policy above.
- NUSS rules are pending T08.3. No NUSS policy or fixtures are included this turn because province policy is still being reconciled with official TGSS documentation. No NUSS behavior is characterized or claimed here.
- NIE prefixes beyond `X`, `Y`, and `Z` are not supported variants. `K`, `L`, and `M` belong to the separate `nif` detector and are not accepted as NIE prefixes.
- Personal NIF K/L/M acceptance of alphanumeric middle characters is not claimed; only seven ASCII digits are covered.
- Structured-text extraction is outside this characterization.

## Current boundary, Unicode, and overlap behavior

### Token boundaries and Unicode normalization

The detectors are ASCII-only inside a candidate token, but they classify neighboring characters as Unicode scalar values with Rust's `char::is_alphanumeric` behavior and perform no Unicode normalization.

- A candidate is only considered at the start of a contiguous Unicode alphanumeric run. Therefore a token adjacent on the left to any Unicode alphanumeric character is not a candidate. On the right, the character immediately after the token must be absent or not Unicode alphanumeric.
- Precomposed accented letters such as `é` (U+00E9) are Unicode alphanumeric, so they block both a left-attached identifier and a right-attached identifier.
- A combining mark such as U+0301 is not Unicode alphanumeric under the current boundary check. It therefore acts as a non-alphanumeric boundary separator: an identifier immediately after a combining mark can start a new run, and an identifier immediately before a combining mark satisfies the right boundary. Consequently the NFD sequence `e` + U+0301 behaves differently from precomposed `é`: attached NFD neighbors can still allow a finding even when the NFC form blocks it. This is a characterization of existing behavior, not a normalization rule.
- The scanner does not convert NFC to NFD or NFD to NFC. It reports half-open UTF-8 byte offsets into the original fixture bytes, so a precomposed `é` (`C3 A9`, 2 bytes) and an NFD `e` + U+0301 (`65 CC 81`, 3 bytes) can shift the same textual token by one byte.

The frozen CIF and K/L/M fixtures use these same Unicode alphanumeric boundary rules, including NFC and NFD separated and attached neighbors with raw-byte offsets.

### Cross-detector and within-NIE overlap policy

The detectors run independently and findings are never deduplicated across detector IDs. The scanner orders findings canonically by `(start, end, detector_id, severity)`.

- **Current policy for fused DNI-to-NIE chains:** when a checksum-valid DNI ending in `-X` is fused at its trailing `X` with a checksum-valid NIE starting with `X-`, both detectors emit their own finding and the spans overlap on the shared `X` byte. Both findings are expected. This fixture intentionally maps to both detectors; it is not a case where one detector suppresses the other.
- **Current policy for reverse NIE-to-DNI chains:** because a DNI starts with digits while a NIE ends with a letter, the two valid identifiers cannot share a boundary byte. With a single hyphen separating their tokens, both detectors emit non-overlapping findings.
- **Current policy within the NIE detector:** after the NIE detector emits a checksum-valid finding, a later NIE candidate that starts before the emitted finding's end is skipped. An earlier checksum-invalid candidate does not suppress a later valid candidate. The `fused_nie_overlap` fixture pins this greedy overlap suppression when two valid NIE interpretations share a letter.
- **CIF and K/L/M separation:** entity NIF/CIF (`cif`) and personal NIF K/L/M (`nif`) are separate detector IDs and token families. Entity prefixes `A`/`B`/`E`/`H`, `N`/`P`/`Q`/`R`/`S`/`W`, and `C`/`D`/`F`/`G`/`J`/`U`/`V` belong to `cif`; `K`/`L`/`M` belong to `nif` and are not valid entity CIF prefixes. A standalone CIF token must not also emit `nif`, `dni`, or `nie`, and a standalone K/L/M token must not also emit `cif`, `dni`, or `nie`. Closed-world corpus comparison registers all four detector IDs so a token cannot be double-counted through another detector identity. Existing DNI/NIE overlap behavior above is unchanged.

This patch documents and pins the frozen fixture contract; it does not change the overlap policy or production code.

## Fixture and expectation conventions

Fixtures live in `tests/corpus/t08-identifiers/` for DNI, NIE, and entity NIF/CIF, and in `tests/corpus/nif/` for personal NIF K/L/M. Each fixture is one file named `<fixture id>.txt`. Each current fixture is a single line with no trailing newline and no CR or LF byte. Repository `.gitattributes` already pins `tests/corpus/**` to LF if future fixtures add line breaks. All fixture content is synthetic UTF-8.

Expectations live outside the scanned fixture directories in `tests/corpus/expected-results/t08-identifiers.json` for DNI/NIE/CIF and `tests/corpus/expected-results/nif.json` for personal K/L/M. Both files use the same schema and field conventions as the existing corpus expectation files:

- `corpus_version` is `0.1.0-dev`.
- Each fixture has `id`, workspace-root-relative POSIX-style `path`, `format` (`txt`), `provenance` (`synthetic:t08.1-...`), `expected_completeness` (`complete`), and `findings`.
- Each finding has `detector` (`dni`, `nie`, `cif`, or `nif`), `start`, and `end`. `start` and `end` are decimal half-open UTF-8 raw-byte offsets into the fixture file. No unknown fields are added, so the existing corpus JSON parser conventions remain usable.
- Findings are listed in canonical scanner order `(start, end, detector_id, severity)`. A known negative has an empty `findings` list. There are no duplicate finding entries, and each fixture ID and path is unique.
- Closed-world harness comparison: for each fixture ID, read the exact raw UTF-8 bytes, scan with the public scanner registering the Spanish identifier detectors (`DniDetector`, `NieDetector`, and, once available, the planned `CifDetector` and K/L/M `NifDetector`), require `ScanStatus::Complete`, and compare expected and actual findings one-to-one on fixture ID, detector ID, start, and end. Require no missing, unexpected, or duplicate predictions. Do not filter out other detectors for the chain or cross-detector fixtures. Standalone fixtures expect only their mapped detector and must produce zero findings from the other detectors. The CIF and K/L/M labels are frozen target expectations for the pending T08.2 detectors; the DNI/NIE labels characterize the existing detectors.

## Fixture catalog

Raw content in the tables below uses `\u{0301}` to show U+0301 visibly; the fixture file stores its actual UTF-8 bytes `CC 81`.

### DNI and NIE fixtures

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

### Entity NIF/CIF fixtures

| Fixture ID | Raw content | Expected findings (`[start, end)` detector -> slice) | Characterization |
| --- | --- | --- | --- |
| `cif_numeric_controls_valid` | `CIF A12345674 B12345674 E12345674 H12345674` | `[4, 13)` `cif` -> `A12345674`; `[14, 23)` `cif` -> `B12345674`; `[24, 33)` `cif` -> `E12345674`; `[34, 43)` `cif` -> `H12345674` | Numeric-only prefixes `A`/`B`/`E`/`H` with matching numeric controls. |
| `cif_alphabetic_controls_valid` | `CIF N1234567D P1234567D Q1234567D R1234567D S1234567D W1234567D` | `[4, 13)` `cif` -> `N1234567D`; `[14, 23)` `cif` -> `P1234567D`; `[24, 33)` `cif` -> `Q1234567D`; `[34, 43)` `cif` -> `R1234567D`; `[44, 53)` `cif` -> `S1234567D`; `[54, 63)` `cif` -> `W1234567D` | Alphabetic-only prefixes `N`/`P`/`Q`/`R`/`S`/`W` with matching alphabetic controls. |
| `cif_either_numeric_controls_valid` | `CIF C12345674 D12345674 F12345674 G12345674 J12345674 U12345674 V12345674` | `[4, 13)` `cif` -> `C12345674`; `[14, 23)` `cif` -> `D12345674`; `[24, 33)` `cif` -> `F12345674`; `[34, 43)` `cif` -> `G12345674`; `[44, 53)` `cif` -> `J12345674`; `[54, 63)` `cif` -> `U12345674`; `[64, 73)` `cif` -> `V12345674` | Either-form prefixes `C`/`D`/`F`/`G`/`J`/`U`/`V` with matching numeric controls under the compatibility policy. |
| `cif_either_alphabetic_controls_valid` | `CIF C1234567D D1234567D F1234567D G1234567D J1234567D U1234567D V1234567D` | `[4, 13)` `cif` -> `C1234567D`; `[14, 23)` `cif` -> `D1234567D`; `[24, 33)` `cif` -> `F1234567D`; `[34, 43)` `cif` -> `G1234567D`; `[44, 53)` `cif` -> `J1234567D`; `[54, 63)` `cif` -> `U1234567D`; `[64, 73)` `cif` -> `V1234567D` | Either-form prefixes `C`/`D`/`F`/`G`/`J`/`U`/`V` with matching alphabetic controls as explicit scanner compatibility; the strict published entity table uses numeric controls for this group. |
| `cif_leading_zeros_valid` | `CIF A00001248 N0000124H C00001248 C0000124H` | `[4, 13)` `cif` -> `A00001248`; `[14, 23)` `cif` -> `N0000124H`; `[24, 33)` `cif` -> `C00001248`; `[34, 43)` `cif` -> `C0000124H` | Leading zeros preserved in the body; numeric, alphabetic, and either-form controls (body `0000124` yields control `8`/`H`). |
| `cif_zero_control_valid` | `CIF A00000000 N0000000J C00000000 C0000000J` | `[4, 13)` `cif` -> `A00000000`; `[14, 23)` `cif` -> `N0000000J`; `[24, 33)` `cif` -> `C00000000`; `[34, 43)` `cif` -> `C0000000J` | Zero control value: numeric `0` and alphabetic `J` for an all-zero body. |
| `cif_standalone_valid` | `CIF A12345674` | `[4, 13)` `cif` -> `A12345674` | Standalone compact entity token; only `cif` is expected. |
| `cif_embedded_candidates` | `XA12345674 A12345674X 0A12345674 9A12345674 A12345674Z` | None | Alphanumeric prefix/suffix attachments prevent a candidate run start or right boundary. |
| `cif_wrong_checksum` | `CIF A12345675 N1234567E C12345675 C1234567E` | None | Correct control form but wrong mod-10 value is rejected for numeric-only, alphabetic-only, and either-form prefixes. |
| `cif_wrong_control_type` | `CIF A1234567D N12345674 A0000000J N00000000 B0000000J W00000000` | None | Matching alphabetic control on numeric-only prefixes and matching numeric control on alphabetic-only prefixes are rejected, including zero-control forms. |
| `cif_mutation` | `CIF A12345674 A12345675 A12345684 A1234567D A02345674` | `[4, 13)` `cif` -> `A12345674` | Single-control and single-body-digit mutations of the valid token are rejected; only the unmutated token is emitted. |
| `cif_unicode_nfc_separated` | `café A12345674` (`é` = U+00E9, bytes `C3 A9`) | `[6, 15)` `cif` -> `A12345674` | NFC neighbor separated by a space; raw start is byte 6. |
| `cif_unicode_nfd_separated` | `cafe\u{0301} A12345674` (bytes `65 CC 81` for the decomposed neighbor) | `[7, 16)` `cif` -> `A12345674` | NFD equivalent separated by a space; raw start is byte 7. |
| `cif_unicode_nfc_attached` | `caféA12345674 A12345674é` | None | Attached NFC alphanumeric neighbors block both left and right candidate boundaries. |
| `cif_unicode_nfd_attached` | `cafe\u{0301}A12345674 A12345674\u{0301}` (bytes `CC 81` are the U+0301 marks) | `[6, 15)` `cif` -> `A12345674`; `[16, 25)` `cif` -> `A12345674` | Attached NFD combining-mark neighbors are eligible under current boundary behavior; raw byte offsets reflect the original bytes. |

### Personal NIF K/L/M fixtures

| Fixture ID | Raw content | Expected findings (`[start, end)` detector -> slice) | Characterization |
| --- | --- | --- | --- |
| `nif_klm_compact_valid` | `NIF K1234567L L1234567L M1234567L` | `[4, 13)` `nif` -> `K1234567L`; `[14, 23)` `nif` -> `L1234567L`; `[24, 33)` `nif` -> `M1234567L` | Compact `K`/`L`/`M` prefixes with the same seven digits produce the same mod-23 control letter, showing no prefix weight. |
| `nif_klm_leading_zeros_valid` | `NIF K0000123P L0000123P M0000123P` | `[4, 13)` `nif` -> `K0000123P`; `[14, 23)` `nif` -> `L0000123P`; `[24, 33)` `nif` -> `M0000123P` | Leading zeros preserved; seven-digit value `0000123` has remainder 8 and expects `P`. |
| `nif_klm_zero_value_valid` | `NIF K0000000T L0000000T M0000000T` | `[4, 13)` `nif` -> `K0000000T`; `[14, 23)` `nif` -> `L0000000T`; `[24, 33)` `nif` -> `M0000000T` | Zero body `0000000` has remainder 0 and expects control letter `T` for every prefix. |
| `nif_klm_hyphen_lowercase_valid` | `NIF k-1234567-l L-1234567-l m1234567-L M-1234567l K1234567l` | `[4, 15)` `nif` -> `k-1234567-l`; `[16, 27)` `nif` -> `L-1234567-l`; `[28, 38)` `nif` -> `m1234567-L`; `[39, 49)` `nif` -> `M-1234567l`; `[50, 59)` `nif` -> `K1234567l` | NIE-style optional hyphens after the prefix and before the final letter, with ASCII-insensitive prefix and control letters. |
| `nif_embedded_negatives` | `XK1234567L K1234567L0 1K1234567L K1234567LA AK1234567L K--1234567-L K-1234567--L K 1234567 L K.1234567.L` | None | Alphanumeric attachments, repeated hyphens, spaces, and dots prevent candidate or boundary matches. |
| `nif_prefix_rejections` | `NIF A1234567L T1234567L X1234567A K123456 K12345678L K123456A K1234567 K1234567- K-1234567 K12345674 K-12345674` | None | Unsupported prefixes, wrong lengths, non-digit body characters, missing or digit final controls, and malformed hyphen positions are rejected. |
| `nif_wrong_checksum` | `NIF K1234567T L1234567A M1234567E` | None | Correct syntax but wrong final check letter for each prefix is rejected. |
| `nif_mutation` | `NIF K1234567L K1234568L K1234567A L1234567L L1234568L M1234567E` | `[4, 13)` `nif` -> `K1234567L`; `[34, 43)` `nif` -> `L1234567L` | Single-digit body mutations and single-control mutations are rejected; only the two valid tokens are emitted. |
| `nif_unicode_nfc_separated` | `café K1234567L` (`é` = U+00E9, bytes `C3 A9`) | `[6, 15)` `nif` -> `K1234567L` | NFC neighbor separated by a space; raw start is byte 6. |
| `nif_unicode_nfd_separated` | `cafe\u{0301} K1234567L` (bytes `65 CC 81` for the decomposed neighbor) | `[7, 16)` `nif` -> `K1234567L` | NFD equivalent separated by a space; raw start is byte 7. |
| `nif_unicode_nfc_attached` | `caféK1234567L K1234567Lé` | None | Attached NFC alphanumeric neighbors block both left and right candidate boundaries. |
| `nif_unicode_nfd_attached` | `cafe\u{0301}K1234567L K1234567L\u{0301}` (bytes `CC 81` are the U+0301 marks) | `[6, 15)` `nif` -> `K1234567L`; `[16, 25)` `nif` -> `K1234567L` | Attached NFD combining-mark neighbors are eligible under current boundary behavior; raw byte offsets reflect the original bytes. |
