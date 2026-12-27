//! Bounded base-2 Shannon entropy helper for provider secret suffixes.
//!
//! This module provides an internal supporting signal for provider secret
//! detectors. It evaluates a borrowed suffix in constant stack space without
//! copying, allocating or logging input bytes, and never emits a finding of its
//! own. Provider callers charge budget separately and consume the boolean
//! result internally.

use std::cmp::Ordering;

/// Minimum suffix length (inclusive) admitted for entropy evaluation.
const MIN_SAMPLE_LEN: usize = 24;

/// Maximum suffix length (inclusive) admitted for entropy evaluation.
const MAX_SAMPLE_LEN: usize = 256;

/// Exact Shannon base-2 threshold in bits per byte (`7 / 2`).
const ENTROPY_THRESHOLD_BITS: f64 = 3.5;

/// Margin around `0.0` (in scaled `N * (H - 3.5)` units) within which floating-
/// point evaluation defers to exact integer arithmetic. For `N <= 256` and at
/// most 64 distinct symbols, IEEE-754 `f64` rounding error in `N * log2(N) -
/// sum(c * log2(c)) - 3.5 * N` is orders of magnitude smaller than `1e-8`.
const EXACT_FALLBACK_EPSILON: f64 = 1e-8;

/// Sentinel index for bytes outside any supported ASCII alphabet.
const INVALID_SYMBOL: u8 = u8::MAX;

/// Number of ASCII alphanumeric symbols (`0-9`, `A-Z`, `a-z`).
const ALNUM_ALPHABET_SIZE: u8 = 62;

/// Number of ASCII alphanumeric plus `_` and `-` symbols.
const ALNUM_UNDERSCORE_HYPHEN_ALPHABET_SIZE: u8 = 64;

/// Largest alphabet cardinality across all candidate classes.
const MAX_ALPHABET_SIZE: usize = ALNUM_UNDERSCORE_HYPHEN_ALPHABET_SIZE as usize;

/// Number of 64-bit limbs for exact `N^(2N) >= 2^(7N) * prod(c^(2c))` comparison.
///
/// For `N <= 256`, `N^(2N) <= 256^512 = 2^4096`, which fits strictly inside
/// `65 * 64 = 4160` bits.
const EXACT_LIMBS: usize = 65;

/// Static byte-to-symbol lookup table:
/// - `0..62`: ASCII digits and letters (`0-9`, `A-Z`, `a-z`)
/// - `62`: `_`
/// - `63`: `-`
/// - `INVALID_SYMBOL`: all other bytes
const SYMBOL_INDEX: [u8; 256] = build_symbol_index();

const fn build_symbol_index() -> [u8; 256] {
    let mut table = [INVALID_SYMBOL; 256];
    let mut idx = 0u8;

    let mut byte = b'0';
    while byte <= b'9' {
        table[byte as usize] = idx;
        idx += 1;
        byte += 1;
    }

    let mut byte = b'A';
    while byte <= b'Z' {
        table[byte as usize] = idx;
        idx += 1;
        byte += 1;
    }

    let mut byte = b'a';
    while byte <= b'z' {
        table[byte as usize] = idx;
        idx += 1;
        byte += 1;
    }

    table[b'_' as usize] = idx;
    idx += 1;
    table[b'-' as usize] = idx;

    table
}

/// Provider candidate class determining the declared suffix alphabet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Class {
    /// OpenAI suffixes: ASCII letters, digits, `_` and `-`.
    OpenAi,
    /// Anthropic suffixes: ASCII letters, digits, `_` and `-`.
    Anthropic,
    /// Stripe suffixes: ASCII letters and digits only.
    Stripe,
    /// GitHub suffixes: ASCII letters and digits only.
    Github,
}

impl Class {
    const fn alphabet_limit(self) -> u8 {
        match self {
            Self::OpenAi | Self::Anthropic => ALNUM_UNDERSCORE_HYPHEN_ALPHABET_SIZE,
            Self::Stripe | Self::Github => ALNUM_ALPHABET_SIZE,
        }
    }
}

/// Returns whether `suffix` satisfies the length bounds (`24..=256`), belongs
/// entirely to `class`'s declared ASCII alphabet, and has exact base-2 Shannon
/// entropy of at least `3.5` bits per byte.
///
/// Rejects out-of-range lengths and invalid alphabet bytes before scoring
/// entropy. Borrows `suffix` in constant stack space without copying or
/// logging any bytes.
pub(super) fn supports(class: Class, suffix: &[u8]) -> bool {
    let len = suffix.len();
    if !(MIN_SAMPLE_LEN..=MAX_SAMPLE_LEN).contains(&len) {
        return false;
    }

    let limit = class.alphabet_limit();
    let mut counts = [0u16; MAX_ALPHABET_SIZE];
    for &byte in suffix {
        let idx = SYMBOL_INDEX[usize::from(byte)];
        if idx >= limit {
            return false;
        }
        counts[usize::from(idx)] += 1;
    }

    // Count-weighted base-2 Shannon entropy:
    //   H = log2(N) - (1 / N) * sum_{c > 0}(c * log2(c))
    //   H >= 3.5  <=>  N * log2(N) - sum_{c > 1}(c * log2(c)) - 3.5 * N >= 0
    let len_f = len as f64;
    let mut weighted_log_sum = 0.0_f64;
    for &count in &counts {
        if count > 1 {
            let count_f = f64::from(count);
            weighted_log_sum += count_f * count_f.log2();
        }
    }

    let margin = (len_f * len_f.log2() - weighted_log_sum) - ENTROPY_THRESHOLD_BITS * len_f;
    if margin > EXACT_FALLBACK_EPSILON {
        return true;
    }
    if margin < -EXACT_FALLBACK_EPSILON {
        return false;
    }

    exact_meets_threshold(len, &counts)
}

/// Multiplies a little-endian multi-limb unsigned integer by `factor` in place.
/// Returns `true` if the product overflowed `EXACT_LIMBS` limbs.
fn mul_u64(limbs: &mut [u64; EXACT_LIMBS], factor: u64) -> bool {
    let mut carry = 0u128;
    let factor = u128::from(factor);
    for limb in limbs.iter_mut() {
        let product = u128::from(*limb) * factor + carry;
        *limb = product as u64;
        carry = product >> 64;
    }
    carry != 0
}

/// Evaluates `H(counts) >= 7/2` bits/byte with exact integer arithmetic:
/// `N^(2N) >= 2^(7N) * prod(c^(2c))`.
fn exact_meets_threshold(len: usize, counts: &[u16; MAX_ALPHABET_SIZE]) -> bool {
    let mut lhs = [0u64; EXACT_LIMBS];
    lhs[0] = 1;
    let n_sq = (len as u64) * (len as u64);
    for _ in 0..len {
        // `len <= 256` implies `len^(2*len) <= 2^4096 < 2^4160`, so `lhs` never overflows.
        let _ = mul_u64(&mut lhs, n_sq);
    }

    let mut rhs = [0u64; EXACT_LIMBS];
    let shift = 7 * len;
    rhs[shift / 64] = 1u64 << (shift % 64);
    for &count in counts {
        if count > 1 {
            let c_sq = u64::from(count) * u64::from(count);
            for _ in 0..count {
                if mul_u64(&mut rhs, c_sq) {
                    // `rhs >= 2^4160 > 2^4096 >= lhs`, so `H < 3.5`.
                    return false;
                }
            }
        }
    }

    for i in (0..EXACT_LIMBS).rev() {
        match lhs[i].cmp(&rhs[i]) {
            Ordering::Greater => return true,
            Ordering::Less => return false,
            Ordering::Equal => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::{Class, MAX_ALPHABET_SIZE, exact_meets_threshold, supports};

    const ALL_CLASSES: [Class; 4] = [
        Class::OpenAi,
        Class::Anthropic,
        Class::Stripe,
        Class::Github,
    ];

    const ALNUM_ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    fn build_from_spec(spec: &[(u8, usize)]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(byte, count) in spec {
            out.extend(std::iter::repeat_n(byte, count));
        }
        out
    }

    fn build_valid_high_entropy(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ALNUM_ALPHABET[i % ALNUM_ALPHABET.len()])
            .collect()
    }

    fn counts_from_spec(spec: &[(usize, u16)]) -> [u16; MAX_ALPHABET_SIZE] {
        let mut counts = [0u16; MAX_ALPHABET_SIZE];
        for &(slot, count) in spec {
            counts[slot] = count;
        }
        counts
    }

    #[test]
    fn frozen_64_byte_vectors() {
        // 1. Constant A: 64 * 'A', H = 0.0 -> false.
        let constant_a = vec![b'A'; 64];

        // 2. 8 equally frequent symbols: 8 * 8 = 64, H = 3.0 -> false.
        let eight_equal = build_from_spec(&[
            (b'A', 8),
            (b'B', 8),
            (b'C', 8),
            (b'D', 8),
            (b'E', 8),
            (b'F', 8),
            (b'G', 8),
            (b'H', 8),
        ]);

        // 3. 4 symbols * 8 + 8 symbols * 4 = 64, H = 3.5 exact -> true.
        let exact_threshold = build_from_spec(&[
            (b'A', 8),
            (b'B', 8),
            (b'C', 8),
            (b'D', 8),
            (b'E', 4),
            (b'F', 4),
            (b'G', 4),
            (b'H', 4),
            (b'I', 4),
            (b'J', 4),
            (b'K', 4),
            (b'L', 4),
        ]);

        // Interleaved permutation of the exact-3.5 vector to confirm order invariance.
        let mut exact_interleaved = Vec::with_capacity(64);
        for _ in 0..4 {
            exact_interleaved.extend_from_slice(b"AABBCCDDEFGHIJKL");
        }

        // 4. 16 equally frequent symbols: 16 * 4 = 64, H = 4.0 -> true.
        let sixteen_equal = build_from_spec(&[
            (b'0', 4),
            (b'1', 4),
            (b'2', 4),
            (b'3', 4),
            (b'4', 4),
            (b'5', 4),
            (b'6', 4),
            (b'7', 4),
            (b'8', 4),
            (b'9', 4),
            (b'A', 4),
            (b'B', 4),
            (b'C', 4),
            (b'D', 4),
            (b'E', 4),
            (b'F', 4),
        ]);

        let cases: &[(&str, &[u8], bool)] = &[
            ("frozen_constant_a", &constant_a, false),
            ("frozen_8_equal", &eight_equal, false),
            ("frozen_exact_3_5_grouped", &exact_threshold, true),
            ("frozen_exact_3_5_interleaved", &exact_interleaved, true),
            ("frozen_16_equal", &sixteen_equal, true),
        ];

        for &(case_id, sample, expected) in cases {
            assert_eq!(sample.len(), 64, "case={case_id}");
            for class in ALL_CLASSES {
                assert_eq!(
                    supports(class, sample),
                    expected,
                    "case={case_id} class={class:?} len={}",
                    sample.len()
                );
            }
        }
    }

    #[test]
    fn length_boundaries_23_24_256_257() {
        let cases: &[(&str, usize, bool)] = &[
            ("len_0", 0, false),
            ("len_23_below_min", 23, false),
            ("len_24_at_min", 24, true),
            ("len_256_at_max", 256, true),
            ("len_257_above_max", 257, false),
        ];

        for &(case_id, len, expected) in cases {
            let sample = build_valid_high_entropy(len);
            for class in ALL_CLASSES {
                assert_eq!(
                    supports(class, &sample),
                    expected,
                    "case={case_id} class={class:?} len={len}"
                );
            }
        }

        // Valid boundary lengths with below-threshold entropy must still return false
        // (and len=256 with a single symbol verifies count=256 fits without u16 overflow).
        for &(case_id, len) in &[("len_24_constant", 24), ("len_256_constant", 256)] {
            let sample = vec![b'Z'; len];
            for class in ALL_CLASSES {
                assert!(
                    !supports(class, &sample),
                    "case={case_id} class={class:?} len={len}"
                );
            }
        }
    }

    #[test]
    fn declared_alphabets_exhaustive_all_256_bytes() {
        // 23 distinct alnum bytes + 1 candidate byte always has H >= 4.50 > 3.5,
        // so `supports` returns true iff the 24th byte is in the class alphabet.
        let mut buf = [0u8; 24];
        buf[..23].copy_from_slice(&ALNUM_ALPHABET[..23]);

        for byte in 0u8..=u8::MAX {
            buf[23] = byte;
            let is_alnum = byte.is_ascii_alphanumeric();
            let is_extended = is_alnum || byte == b'_' || byte == b'-';

            for class in ALL_CLASSES {
                let expected = match class {
                    Class::OpenAi | Class::Anthropic => is_extended,
                    Class::Stripe | Class::Github => is_alnum,
                };
                assert_eq!(
                    supports(class, &buf),
                    expected,
                    "case=exhaustive_byte class={class:?} byte_hex=0x{byte:02x}"
                );
            }
        }
    }

    #[test]
    fn illegal_byte_rejected_at_start_middle_and_end() {
        let base = build_valid_high_entropy(32);
        let illegal_bytes: &[(&str, u8)] = &[
            ("nul", 0x00),
            ("space", b' '),
            ("newline", b'\n'),
            ("plus", b'+'),
            ("slash", b'/'),
            ("equals", b'='),
            ("dot", b'.'),
            ("del", 0x7F),
            ("non_ascii_80", 0x80),
            ("non_ascii_ff", 0xFF),
        ];

        for &(label, bad_byte) in illegal_bytes {
            for pos in [0, 15, 31] {
                let mut sample = base.clone();
                sample[pos] = bad_byte;
                for class in ALL_CLASSES {
                    assert!(
                        !supports(class, &sample),
                        "case=illegal_{label} pos={pos} class={class:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn underscore_and_hyphen_alphabet_split_at_exact_threshold() {
        // Exact 3.5 entropy using `_` and `-` among the 12 symbols.
        let sample = build_from_spec(&[
            (b'_', 8),
            (b'-', 8),
            (b'A', 8),
            (b'B', 8),
            (b'C', 4),
            (b'D', 4),
            (b'E', 4),
            (b'F', 4),
            (b'0', 4),
            (b'1', 4),
            (b'2', 4),
            (b'3', 4),
        ]);

        assert!(
            supports(Class::OpenAi, &sample),
            "case=ext_exact_3_5 class=OpenAi"
        );
        assert!(
            supports(Class::Anthropic, &sample),
            "case=ext_exact_3_5 class=Anthropic"
        );
        assert!(
            !supports(Class::Stripe, &sample),
            "case=ext_exact_3_5 class=Stripe"
        );
        assert!(
            !supports(Class::Github, &sample),
            "case=ext_exact_3_5 class=Github"
        );
    }

    #[test]
    fn exact_threshold_non_power_of_two_and_near_boundary_cases() {
        // Exact H = 3.5 for non-power-of-two lengths where naive f64 count-weighted
        // logarithms can round below 3.5 (notably len=112 and len=208).
        let exact_cases: &[(&str, Vec<u8>)] = &[
            (
                "exact_3_5_non_dyadic_48",
                build_from_spec(&[
                    (b'A', 3),
                    (b'B', 3),
                    (b'C', 9),
                    (b'D', 3),
                    (b'E', 3),
                    (b'F', 8),
                    (b'G', 3),
                    (b'H', 3),
                    (b'I', 3),
                    (b'J', 1),
                    (b'K', 3),
                    (b'L', 3),
                    (b'M', 3),
                ]),
            ),
            (
                "exact_3_5_len_48",
                build_from_spec(&[
                    (b'A', 6),
                    (b'B', 6),
                    (b'C', 6),
                    (b'D', 6),
                    (b'E', 3),
                    (b'F', 3),
                    (b'G', 3),
                    (b'H', 3),
                    (b'I', 3),
                    (b'J', 3),
                    (b'K', 3),
                    (b'L', 3),
                ]),
            ),
            (
                // 2*9 + 4*3 + 1*8 + 10*1 = 48; 48^48 / (9^18 * 3^12 * 8^8) = 2^168 = 2^(3.5*48).
                "exact_3_5_len_48_mixed",
                build_from_spec(&[
                    (b'A', 9),
                    (b'B', 9),
                    (b'C', 3),
                    (b'D', 3),
                    (b'E', 3),
                    (b'F', 3),
                    (b'G', 8),
                    (b'0', 1),
                    (b'1', 1),
                    (b'2', 1),
                    (b'3', 1),
                    (b'4', 1),
                    (b'5', 1),
                    (b'6', 1),
                    (b'7', 1),
                    (b'8', 1),
                    (b'9', 1),
                ]),
            ),
            (
                "exact_3_5_len_112",
                build_from_spec(&[
                    (b'A', 14),
                    (b'B', 14),
                    (b'C', 14),
                    (b'D', 14),
                    (b'E', 7),
                    (b'F', 7),
                    (b'G', 7),
                    (b'H', 7),
                    (b'I', 7),
                    (b'J', 7),
                    (b'K', 7),
                    (b'L', 7),
                ]),
            ),
            (
                "exact_3_5_len_208",
                build_from_spec(&[
                    (b'A', 26),
                    (b'B', 26),
                    (b'C', 26),
                    (b'D', 26),
                    (b'E', 13),
                    (b'F', 13),
                    (b'G', 13),
                    (b'H', 13),
                    (b'I', 13),
                    (b'J', 13),
                    (b'K', 13),
                    (b'L', 13),
                ]),
            ),
            (
                "exact_3_5_len_256",
                build_from_spec(&[
                    (b'A', 32),
                    (b'B', 32),
                    (b'C', 32),
                    (b'D', 32),
                    (b'E', 16),
                    (b'F', 16),
                    (b'G', 16),
                    (b'H', 16),
                    (b'I', 16),
                    (b'J', 16),
                    (b'K', 16),
                    (b'L', 16),
                ]),
            ),
        ];

        for (case_id, sample) in exact_cases {
            for class in ALL_CLASSES {
                assert!(
                    supports(class, sample),
                    "case={case_id} class={class:?} len={}",
                    sample.len()
                );
            }
        }

        // Single-byte perturbations around exact 3.5 at len=64 and len=256.
        let below_64 = build_from_spec(&[
            (b'A', 9),
            (b'B', 8),
            (b'C', 8),
            (b'D', 8),
            (b'E', 4),
            (b'F', 4),
            (b'G', 4),
            (b'H', 4),
            (b'I', 4),
            (b'J', 4),
            (b'K', 4),
            (b'L', 3),
        ]);
        let above_64 = build_from_spec(&[
            (b'A', 8),
            (b'B', 8),
            (b'C', 8),
            (b'D', 7),
            (b'E', 5),
            (b'F', 4),
            (b'G', 4),
            (b'H', 4),
            (b'I', 4),
            (b'J', 4),
            (b'K', 4),
            (b'L', 4),
        ]);
        let below_256 = build_from_spec(&[
            (b'A', 33),
            (b'B', 32),
            (b'C', 32),
            (b'D', 32),
            (b'E', 16),
            (b'F', 16),
            (b'G', 16),
            (b'H', 16),
            (b'I', 16),
            (b'J', 16),
            (b'K', 16),
            (b'L', 15),
        ]);
        let above_256 = build_from_spec(&[
            (b'A', 32),
            (b'B', 32),
            (b'C', 32),
            (b'D', 31),
            (b'E', 17),
            (b'F', 16),
            (b'G', 16),
            (b'H', 16),
            (b'I', 16),
            (b'J', 16),
            (b'K', 16),
            (b'L', 16),
        ]);
        // Distinct-symbol threshold: 11 uniform symbols (log2(11) ~= 3.459) vs
        // 12 uniform symbols (log2(12) ~= 3.585).
        let eleven_uniform = build_from_spec(&[
            (b'A', 4),
            (b'B', 4),
            (b'C', 4),
            (b'D', 4),
            (b'E', 4),
            (b'F', 4),
            (b'G', 4),
            (b'H', 4),
            (b'I', 4),
            (b'J', 4),
            (b'K', 4),
        ]);
        let twelve_uniform = build_from_spec(&[
            (b'A', 2),
            (b'B', 2),
            (b'C', 2),
            (b'D', 2),
            (b'E', 2),
            (b'F', 2),
            (b'G', 2),
            (b'H', 2),
            (b'I', 2),
            (b'J', 2),
            (b'K', 2),
            (b'L', 2),
        ]);
        // Tight non-exact neighbors: H ~= 3.499989 (below) and H ~= 3.500023 (above).
        let tight_below = build_from_spec(&[
            (b'A', 15),
            (b'B', 15),
            (b'C', 3),
            (b'D', 3),
            (b'E', 3),
            (b'F', 3),
            (b'G', 3),
            (b'H', 3),
            (b'I', 3),
            (b'J', 3),
            (b'K', 3),
            (b'0', 1),
            (b'1', 1),
            (b'2', 1),
            (b'3', 1),
            (b'4', 1),
            (b'5', 1),
            (b'6', 1),
        ]);
        let tight_above = build_from_spec(&[
            (b'A', 37),
            (b'B', 37),
            (b'C', 37),
            (b'D', 37),
            (b'E', 15),
            (b'F', 15),
            (b'G', 9),
            (b'H', 9),
            (b'I', 9),
            (b'J', 9),
            (b'K', 9),
            (b'L', 9),
            (b'M', 9),
            (b'N', 9),
        ]);

        let boundary_cases: &[(&str, &[u8], bool)] = &[
            ("below_64", &below_64, false),
            ("above_64", &above_64, true),
            ("below_256", &below_256, false),
            ("above_256", &above_256, true),
            ("eleven_uniform", &eleven_uniform, false),
            ("twelve_uniform", &twelve_uniform, true),
            ("tight_below_64", &tight_below, false),
            ("tight_above_250", &tight_above, true),
        ];

        for &(case_id, sample, expected) in boundary_cases {
            for class in ALL_CLASSES {
                assert_eq!(
                    supports(class, sample),
                    expected,
                    "case={case_id} class={class:?} len={}",
                    sample.len()
                );
            }
        }
    }

    #[test]
    fn exact_integer_comparator_branches() {
        // Exact equality at max length (len=256: 4*32 + 8*16, H = 3.5).
        let exact_256 = counts_from_spec(&[
            (0, 32),
            (1, 32),
            (2, 32),
            (3, 32),
            (4, 16),
            (5, 16),
            (6, 16),
            (7, 16),
            (8, 16),
            (9, 16),
            (10, 16),
            (11, 16),
        ]);
        assert!(exact_meets_threshold(256, &exact_256), "case=exact_256");

        // Tight strictly-above (len=250: 4*37 + 2*15 + 8*9, H > 3.5).
        let above_250 = counts_from_spec(&[
            (0, 37),
            (1, 37),
            (2, 37),
            (3, 37),
            (4, 15),
            (5, 15),
            (6, 9),
            (7, 9),
            (8, 9),
            (9, 9),
            (10, 9),
            (11, 9),
            (12, 9),
            (13, 9),
        ]);
        assert!(
            exact_meets_threshold(250, &above_250),
            "case=exact_above_250"
        );

        // Tight strictly-below (len=64: 2*15 + 9*3 + 7*1, H < 3.5).
        let below_64 = counts_from_spec(&[
            (0, 15),
            (1, 15),
            (2, 3),
            (3, 3),
            (4, 3),
            (5, 3),
            (6, 3),
            (7, 3),
            (8, 3),
            (9, 3),
            (10, 3),
            (11, 1),
            (12, 1),
            (13, 1),
            (14, 1),
            (15, 1),
            (16, 1),
            (17, 1),
        ]);
        assert!(!exact_meets_threshold(64, &below_64), "case=exact_below_64");

        // Constant len=256 triggers RHS limb overflow early return (`rhs > 2^4160 > lhs`).
        let constant_256 = counts_from_spec(&[(0, 256)]);
        assert!(
            !exact_meets_threshold(256, &constant_256),
            "case=exact_rhs_overflow_256"
        );
    }
}
