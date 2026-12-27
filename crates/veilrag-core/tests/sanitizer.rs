use veilrag_core::sanitizer::{Action, Mode, Plan, PlanError, Token, plan};

const TEN_MIB: usize = 10 * 1024 * 1024;
const MAX_ACTIONS: usize = 10_000;
const MAX_DECODED_VIEWS: usize = 100_000;

fn apply_plan(source: &str, plan: &Plan) -> String {
    let mut out = String::with_capacity(plan.output_len());
    let mut cursor = 0usize;
    for edit in plan.edits() {
        let range = edit.range();
        out.push_str(&source[cursor..range.start]);
        match edit.token() {
            Token::Mask => out.push_str("[REDACTED]"),
            Token::Numbered(n) => out.push_str(&format!("[REDACTED_{n:05}]")),
        }
        cursor = range.end;
    }
    out.push_str(&source[cursor..]);
    assert_eq!(out.len(), plan.output_len());
    out
}

#[test]
fn empty_source_and_empty_actions_succeed_in_both_modes() -> Result<(), PlanError> {
    for mode in [Mode::Mask, Mode::Pseudonymize] {
        let empty = plan("", &[], &[], mode)?;
        assert!(empty.edits().is_empty());
        assert_eq!(empty.output_len(), 0);
        assert_eq!(empty.mapping_count(), 0);
        assert_eq!(apply_plan("", &empty), "");

        let untouched = "plain [REDACTED] and [REDACTED_00001]\r\n";
        let no_actions = plan(untouched, &[], &[], mode)?;
        assert!(no_actions.edits().is_empty());
        assert_eq!(no_actions.output_len(), untouched.len());
        assert_eq!(no_actions.mapping_count(), 0);
        assert_eq!(apply_plan(untouched, &no_actions), untouched);
    }
    Ok(())
}

#[test]
fn unicode_multibyte_and_crlf_byte_ranges_preserve_exact_bytes() -> Result<(), PlanError> {
    // 'C'(1) 'a'(1) 'f'(1) 'é'(2) ' '(1) '€'(3) '😀'(4) ' '(1) = 14 bytes
    let source = "Café €😀 12345678Z\r\nNext 😀 12345678Z\r\n";
    let first_start = 14;
    let first_end = first_start + 9;
    let second_start = source.rfind("12345678Z").ok_or(PlanError::InvalidInput)?;
    let second_end = second_start + 9;
    let actions = [
        Action {
            range: first_start..first_end,
            decoded: "12345678Z",
        },
        Action {
            range: second_start..second_end,
            decoded: "12345678Z",
        },
    ];

    let masked = plan(source, &[], &actions, Mode::Mask)?;
    assert_eq!(masked.mapping_count(), 0);
    assert_eq!(
        apply_plan(source, &masked),
        "Café €😀 [REDACTED]\r\nNext 😀 [REDACTED]\r\n"
    );

    let pseudo = plan(source, &[], &actions, Mode::Pseudonymize)?;
    assert_eq!(pseudo.mapping_count(), 1);
    assert_eq!(
        apply_plan(source, &pseudo),
        "Café €😀 [REDACTED_00001]\r\nNext 😀 [REDACTED_00001]\r\n"
    );
    Ok(())
}

#[test]
fn out_of_order_actions_assign_ordinals_in_ascending_source_order() -> Result<(), PlanError> {
    let source = "BETA ALPHA BETA GAMMA ALPHA";
    // Ranges: BETA 0..4, ALPHA 5..10, BETA 11..15, GAMMA 16..21, ALPHA 22..27
    let actions_shuffled = [
        Action {
            range: 22..27,
            decoded: "ALPHA",
        },
        Action {
            range: 11..15,
            decoded: "BETA",
        },
        Action {
            range: 16..21,
            decoded: "GAMMA",
        },
        Action {
            range: 5..10,
            decoded: "ALPHA",
        },
        Action {
            range: 0..4,
            decoded: "BETA",
        },
    ];
    let actions_sorted = [
        Action {
            range: 0..4,
            decoded: "BETA",
        },
        Action {
            range: 5..10,
            decoded: "ALPHA",
        },
        Action {
            range: 11..15,
            decoded: "BETA",
        },
        Action {
            range: 16..21,
            decoded: "GAMMA",
        },
        Action {
            range: 22..27,
            decoded: "ALPHA",
        },
    ];

    let from_shuffled = plan(source, &[], &actions_shuffled, Mode::Pseudonymize)?;
    let from_sorted = plan(source, &[], &actions_sorted, Mode::Pseudonymize)?;
    assert_eq!(from_shuffled, from_sorted);
    assert_eq!(from_shuffled.mapping_count(), 3);
    assert_eq!(
        apply_plan(source, &from_shuffled),
        "[REDACTED_00001] [REDACTED_00002] [REDACTED_00001] [REDACTED_00003] [REDACTED_00002]"
    );
    Ok(())
}

#[test]
fn existing_raw_and_escaped_placeholders_reserved_before_earlier_tokens() -> Result<(), PlanError> {
    // Raw source contains untouched [REDACTED], later [REDACTED_00001], and JSON-escaped
    // [REDACTED_00003] whose decoded form is supplied in decoded_views.
    let source = r#"{"a":"FIRST","b":"SECOND","c":"[REDACTED]","d":"[REDACTED_00001]","e":"\u005bREDACTED_00003\u005d"}"#;
    let first_start = source.find("FIRST").ok_or(PlanError::InvalidInput)?;
    let second_start = source.find("SECOND").ok_or(PlanError::InvalidInput)?;
    let decoded_views = [
        "FIRST",
        "SECOND",
        "[REDACTED]",
        "[REDACTED_00001]",
        "[REDACTED_00003]",
    ];
    let actions = [
        Action {
            range: first_start..first_start + 5,
            decoded: "FIRST",
        },
        Action {
            range: second_start..second_start + 6,
            decoded: "SECOND",
        },
    ];

    let pseudo = plan(source, &decoded_views, &actions, Mode::Pseudonymize)?;
    assert_eq!(pseudo.mapping_count(), 2);
    assert_eq!(pseudo.edits().len(), 2);
    assert_eq!(pseudo.edits()[0].token(), Token::Numbered(2));
    assert_eq!(pseudo.edits()[1].token(), Token::Numbered(4));
    assert_eq!(
        apply_plan(source, &pseudo),
        r#"{"a":"[REDACTED_00002]","b":"[REDACTED_00004]","c":"[REDACTED]","d":"[REDACTED_00001]","e":"\u005bREDACTED_00003\u005d"}"#
    );

    // Mask mode preserves untouched fixed and numbered placeholder text without reserving.
    let masked = plan(source, &decoded_views, &actions, Mode::Mask)?;
    assert_eq!(masked.mapping_count(), 0);
    assert_eq!(masked.edits()[0].token(), Token::Mask);
    assert_eq!(masked.edits()[1].token(), Token::Mask);

    // Multibyte-adjacent and back-to-back numbered placeholders are all reserved.
    let multibyte_src = "é[REDACTED_00001][REDACTED_00002]😀 X";
    let x_start = multibyte_src.rfind('X').ok_or(PlanError::InvalidInput)?;
    let mb_plan = plan(
        multibyte_src,
        &[],
        &[Action {
            range: x_start..x_start + 1,
            decoded: "X",
        }],
        Mode::Pseudonymize,
    )?;
    assert_eq!(mb_plan.edits()[0].token(), Token::Numbered(3));
    Ok(())
}

#[test]
fn raw_and_escaped_forms_with_same_decoded_value_share_token() -> Result<(), PlanError> {
    let source = r#"{"raw":"12345678Z","esc":"1234\u0035678Z"}"#;
    let raw_start = source.find("12345678Z").ok_or(PlanError::InvalidInput)?;
    let esc_text = r"1234\u0035678Z";
    let esc_start = source.find(esc_text).ok_or(PlanError::InvalidInput)?;
    let actions = [
        Action {
            range: raw_start..raw_start + "12345678Z".len(),
            decoded: "12345678Z",
        },
        Action {
            range: esc_start..esc_start + esc_text.len(),
            decoded: "12345678Z",
        },
    ];

    let pseudo = plan(
        source,
        &["raw", "12345678Z", "esc", "12345678Z"],
        &actions,
        Mode::Pseudonymize,
    )?;
    assert_eq!(pseudo.mapping_count(), 1);
    assert_eq!(pseudo.edits().len(), 2);
    assert_eq!(pseudo.edits()[0].token(), Token::Numbered(1));
    assert_eq!(pseudo.edits()[1].token(), Token::Numbered(1));
    assert_eq!(
        apply_plan(source, &pseudo),
        r#"{"raw":"[REDACTED_00001]","esc":"[REDACTED_00001]"}"#
    );
    Ok(())
}

#[test]
fn overlapping_nested_identical_crossing_chains_and_adjacent_spans() -> Result<(), PlanError> {
    // 0..10 nested, 11..15 identical, 16..26 crossing chain, 27..31 + 31..35 adjacent
    let source = "0123456789 SAME 0123456789 AAAABBBB";
    let actions = [
        // Nested: 0..10 and 2..7
        Action {
            range: 0..10,
            decoded: "OUTER",
        },
        Action {
            range: 2..7,
            decoded: "INNER",
        },
        // Identical consistent spans: 11..15 twice with same decoded value
        Action {
            range: 11..15,
            decoded: "SAME",
        },
        Action {
            range: 11..15,
            decoded: "SAME",
        },
        // Crossing chain: 16..20, 19..23, 22..26 -> union 16..26
        Action {
            range: 16..20,
            decoded: "C1",
        },
        Action {
            range: 19..23,
            decoded: "C2",
        },
        Action {
            range: 22..26,
            decoded: "C3",
        },
        // Adjacent distinct spans: 27..31 and 31..35
        Action {
            range: 27..31,
            decoded: "AAAA",
        },
        Action {
            range: 31..35,
            decoded: "BBBB",
        },
    ];

    let pseudo = plan(source, &[], &actions, Mode::Pseudonymize)?;
    assert_eq!(pseudo.mapping_count(), 2);
    assert_eq!(pseudo.edits().len(), 5);
    assert_eq!(pseudo.edits()[0].range(), 0..10);
    assert_eq!(pseudo.edits()[0].token(), Token::Mask);
    assert_eq!(pseudo.edits()[1].range(), 11..15);
    assert_eq!(pseudo.edits()[1].token(), Token::Mask);
    assert_eq!(pseudo.edits()[2].range(), 16..26);
    assert_eq!(pseudo.edits()[2].token(), Token::Mask);
    assert_eq!(pseudo.edits()[3].range(), 27..31);
    assert_eq!(pseudo.edits()[3].token(), Token::Numbered(1));
    assert_eq!(pseudo.edits()[4].range(), 31..35);
    assert_eq!(pseudo.edits()[4].token(), Token::Numbered(2));
    assert_eq!(
        apply_plan(source, &pseudo),
        "[REDACTED] [REDACTED] [REDACTED] [REDACTED_00001][REDACTED_00002]"
    );

    let masked = plan(source, &[], &actions, Mode::Mask)?;
    assert_eq!(masked.mapping_count(), 0);
    assert_eq!(masked.edits().len(), 5);
    assert_eq!(
        apply_plan(source, &masked),
        "[REDACTED] [REDACTED] [REDACTED] [REDACTED][REDACTED]"
    );
    Ok(())
}

#[test]
fn overlap_before_isolated_values_consumes_no_ordinal_or_mapping() -> Result<(), PlanError> {
    let source = "DUP_SPAN DUP_SPAN OTHER";
    // Identical consistent spans on 0..8, followed by isolated 9..17 with the SAME value
    // "DUP_SPAN" and isolated 18..23 with "OTHER".
    let actions = [
        Action {
            range: 0..8,
            decoded: "DUP_SPAN",
        },
        Action {
            range: 0..8,
            decoded: "DUP_SPAN",
        },
        Action {
            range: 9..17,
            decoded: "DUP_SPAN",
        },
        Action {
            range: 18..23,
            decoded: "OTHER",
        },
    ];

    let pseudo = plan(source, &[], &actions, Mode::Pseudonymize)?;
    assert_eq!(pseudo.mapping_count(), 2);
    assert_eq!(pseudo.edits().len(), 3);
    assert_eq!(pseudo.edits()[0].token(), Token::Mask);
    assert_eq!(pseudo.edits()[1].token(), Token::Numbered(1));
    assert_eq!(pseudo.edits()[2].token(), Token::Numbered(2));
    assert_eq!(
        apply_plan(source, &pseudo),
        "[REDACTED] [REDACTED_00001] [REDACTED_00002]"
    );
    Ok(())
}

#[test]
fn invalid_inputs_rejected_in_both_modes() {
    let source = "Café €😀 text";
    // 'é' occupies 3..5, '€' occupies 6..9, '😀' occupies 9..13.
    let invalid_cases: Vec<Vec<Action<'_>>> = vec![
        // Empty range
        vec![Action {
            range: 0..0,
            decoded: "x",
        }],
        // Inverted range
        vec![Action {
            range: std::ops::Range { start: 3, end: 1 },
            decoded: "x",
        }],
        // End out of bounds
        vec![Action {
            range: 0..source.len() + 1,
            decoded: "x",
        }],
        // Start and end out of bounds
        vec![Action {
            range: source.len() + 1..source.len() + 2,
            decoded: "x",
        }],
        // Non-UTF-8 start boundary (inside 'é')
        vec![Action {
            range: 4..5,
            decoded: "x",
        }],
        // Non-UTF-8 end boundary (inside '€')
        vec![Action {
            range: 6..8,
            decoded: "x",
        }],
        // Non-UTF-8 boundaries inside 4-byte emoji
        vec![Action {
            range: 10..12,
            decoded: "x",
        }],
        // Empty decoded match
        vec![Action {
            range: 0..3,
            decoded: "",
        }],
        // Duplicate range with conflicting decoded values
        vec![
            Action {
                range: 0..3,
                decoded: "Caf",
            },
            Action {
                range: 0..3,
                decoded: "CAF",
            },
        ],
        // Conflicting duplicate range nested inside an enclosing span
        vec![
            Action {
                range: 0..5,
                decoded: "Café",
            },
            Action {
                range: 0..3,
                decoded: "Caf",
            },
            Action {
                range: 0..3,
                decoded: "Other",
            },
        ],
        // Conflicting duplicate range interleaved with a same-start different-end span
        vec![
            Action {
                range: 0..3,
                decoded: "Caf",
            },
            Action {
                range: 0..5,
                decoded: "Café",
            },
            Action {
                range: 0..3,
                decoded: "Other",
            },
        ],
    ];

    for mode in [Mode::Mask, Mode::Pseudonymize] {
        for actions in &invalid_cases {
            assert_eq!(
                plan(source, &[], actions, mode),
                Err(PlanError::InvalidInput),
                "mode={mode:?} actions={actions:?}"
            );
        }
    }
}

#[test]
fn per_call_reset_produces_independent_document_ordinals() -> Result<(), PlanError> {
    let doc_a = "SECRET_A";
    let doc_b = "SECRET_B";
    let act_a = [Action {
        range: 0..doc_a.len(),
        decoded: "SECRET_A",
    }];
    let act_b = [Action {
        range: 0..doc_b.len(),
        decoded: "SECRET_B",
    }];

    let plan_a1 = plan(doc_a, &[], &act_a, Mode::Pseudonymize)?;
    let plan_b = plan(doc_b, &[], &act_b, Mode::Pseudonymize)?;
    let plan_a2 = plan(doc_a, &[], &act_a, Mode::Pseudonymize)?;

    assert_eq!(plan_a1.edits()[0].token(), Token::Numbered(1));
    assert_eq!(plan_b.edits()[0].token(), Token::Numbered(1));
    assert_eq!(plan_a1, plan_a2);
    Ok(())
}

#[test]
fn last_ordinal_allocation_reuse_and_exhaustion() -> Result<(), PlanError> {
    // Reserve 1..=99_998 in source (~1.6 MiB, well under 10 MiB), leaving only 99_999 free.
    let mut reserved_prefix = String::with_capacity(99_998 * 16 + 32);
    for ord in 1..=99_998u32 {
        use std::fmt::Write as _;
        let _ = write!(reserved_prefix, "[REDACTED_{ord:05}]");
    }
    let a1_start = reserved_prefix.len();
    reserved_prefix.push_str("VAL_ONE ");
    let a2_start = reserved_prefix.len();
    reserved_prefix.push_str("VAL_ONE ");
    let b_start = reserved_prefix.len();
    reserved_prefix.push_str("VAL_TWO");

    // Repeated value reuses the last ordinal 99_999.
    let reusable = [
        Action {
            range: a1_start..a1_start + 7,
            decoded: "VAL_ONE",
        },
        Action {
            range: a2_start..a2_start + 7,
            decoded: "VAL_ONE",
        },
    ];
    let ok_plan = plan(&reserved_prefix, &[], &reusable, Mode::Pseudonymize)?;
    assert_eq!(ok_plan.mapping_count(), 1);
    assert_eq!(ok_plan.edits()[0].token(), Token::Numbered(99_999));
    assert_eq!(ok_plan.edits()[1].token(), Token::Numbered(99_999));

    // A second distinct value exhausts the ordinal space.
    let exhausted = [
        Action {
            range: a1_start..a1_start + 7,
            decoded: "VAL_ONE",
        },
        Action {
            range: b_start..b_start + 7,
            decoded: "VAL_TWO",
        },
    ];
    assert_eq!(
        plan(&reserved_prefix, &[], &exhausted, Mode::Pseudonymize),
        Err(PlanError::TokenExhausted)
    );

    // Mask mode ignores numbered token exhaustion.
    let mask_ok = plan(&reserved_prefix, &[], &exhausted, Mode::Mask)?;
    assert_eq!(mask_ok.mapping_count(), 0);
    assert_eq!(mask_ok.edits().len(), 2);

    // All 99_999 reserved still succeeds when only overlapping spans exist.
    let all_reserved_view = "[REDACTED_99999]";
    let overlap_only = [
        Action {
            range: a1_start..a1_start + 7,
            decoded: "VAL_ONE",
        },
        Action {
            range: a1_start..a1_start + 7,
            decoded: "VAL_ONE",
        },
    ];
    let overlap_plan = plan(
        &reserved_prefix,
        &[all_reserved_view],
        &overlap_only,
        Mode::Pseudonymize,
    )?;
    assert_eq!(overlap_plan.mapping_count(), 0);
    assert_eq!(overlap_plan.edits().len(), 1);
    assert_eq!(overlap_plan.edits()[0].token(), Token::Mask);
    Ok(())
}

#[test]
fn mapping_and_action_limits_at_9999_10000_and_10001() -> Result<(), PlanError> {
    let mut source = String::with_capacity(10_001 * 8);
    let mut ranges = Vec::with_capacity(10_001);
    for i in 0..10_001usize {
        use std::fmt::Write as _;
        let start = source.len();
        let _ = write!(source, "V{i:05}");
        let end = source.len();
        ranges.push(start..end);
        source.push(' ');
    }

    let make_actions = |count: usize| -> Vec<Action<'_>> {
        ranges[..count]
            .iter()
            .map(|r| Action {
                range: r.clone(),
                decoded: &source[r.clone()],
            })
            .collect()
    };

    let actions_9999 = make_actions(9_999);
    let plan_9999 = plan(&source, &[], &actions_9999, Mode::Pseudonymize)?;
    assert_eq!(plan_9999.mapping_count(), 9_999);
    assert_eq!(plan_9999.edits().len(), 9_999);
    assert_eq!(plan_9999.edits()[9_998].token(), Token::Numbered(9_999));

    let actions_10000 = make_actions(MAX_ACTIONS);
    let plan_10000 = plan(&source, &[], &actions_10000, Mode::Pseudonymize)?;
    assert_eq!(plan_10000.mapping_count(), MAX_ACTIONS);
    assert_eq!(plan_10000.edits().len(), MAX_ACTIONS);
    assert_eq!(plan_10000.edits()[9_999].token(), Token::Numbered(10_000));

    let actions_10001 = make_actions(MAX_ACTIONS + 1);
    assert_eq!(
        plan(&source, &[], &actions_10001, Mode::Pseudonymize),
        Err(PlanError::MappingLimit)
    );
    assert_eq!(
        plan(&source, &[], &actions_10001, Mode::Mask),
        Err(PlanError::MappingLimit)
    );

    // 10_001 actions even with a single repeated decoded value reject before sorting.
    let repeated_10001: Vec<Action<'_>> = ranges
        .iter()
        .map(|r| Action {
            range: r.clone(),
            decoded: "SAME",
        })
        .collect();
    assert_eq!(
        plan(&source, &[], &repeated_10001, Mode::Pseudonymize),
        Err(PlanError::MappingLimit)
    );
    Ok(())
}

#[test]
fn byte_limits_at_ten_mib_minus_one_exact_and_plus_one() -> Result<(), PlanError> {
    // Original size boundaries with empty actions.
    let exact_src = "a".repeat(TEN_MIB);
    let over_src = "a".repeat(TEN_MIB + 1);
    for mode in [Mode::Mask, Mode::Pseudonymize] {
        let ok_minus = plan(&exact_src[..TEN_MIB - 1], &[], &[], mode)?;
        assert_eq!(ok_minus.output_len(), TEN_MIB - 1);

        let ok_exact = plan(&exact_src, &[], &[], mode)?;
        assert_eq!(ok_exact.output_len(), TEN_MIB);

        assert_eq!(plan(&over_src, &[], &[], mode), Err(PlanError::ByteLimit));
        // Even a shrinking edit cannot rescue an over-limit original source.
        assert_eq!(
            plan(
                &over_src,
                &[],
                &[Action {
                    range: 0..100,
                    decoded: &over_src[0..100],
                }],
                mode,
            ),
            Err(PlanError::ByteLimit)
        );
    }

    // Final output size boundaries in Mask mode (+9 bytes for replacing 1 byte with [REDACTED]).
    let one_byte = [Action {
        range: 0..1,
        decoded: "a",
    }];
    let mask_minus = plan(&exact_src[..TEN_MIB - 10], &[], &one_byte, Mode::Mask)?;
    assert_eq!(mask_minus.output_len(), TEN_MIB - 1);
    let mask_exact = plan(&exact_src[..TEN_MIB - 9], &[], &one_byte, Mode::Mask)?;
    assert_eq!(mask_exact.output_len(), TEN_MIB);
    assert_eq!(
        plan(&exact_src[..TEN_MIB - 8], &[], &one_byte, Mode::Mask),
        Err(PlanError::ByteLimit)
    );

    // Final output size boundaries in Pseudonymize mode (+15 bytes for replacing 1 byte with [REDACTED_00001]).
    let pseudo_minus = plan(
        &exact_src[..TEN_MIB - 16],
        &[],
        &one_byte,
        Mode::Pseudonymize,
    )?;
    assert_eq!(pseudo_minus.output_len(), TEN_MIB - 1);
    let pseudo_exact = plan(
        &exact_src[..TEN_MIB - 15],
        &[],
        &one_byte,
        Mode::Pseudonymize,
    )?;
    assert_eq!(pseudo_exact.output_len(), TEN_MIB);
    assert_eq!(
        plan(
            &exact_src[..TEN_MIB - 14],
            &[],
            &one_byte,
            Mode::Pseudonymize
        ),
        Err(PlanError::ByteLimit)
    );

    // Overlapping union in Pseudonymize mode uses fixed Mask length (10), fitting at exact 10 MiB
    // where an isolated numbered token (16) would exceed 10 MiB.
    let identical_one_byte = [
        Action {
            range: 0..1,
            decoded: "a",
        },
        Action {
            range: 0..1,
            decoded: "a",
        },
    ];
    let overlap_exact = plan(
        &exact_src[..TEN_MIB - 9],
        &[],
        &identical_one_byte,
        Mode::Pseudonymize,
    )?;
    assert_eq!(overlap_exact.output_len(), TEN_MIB);
    assert_eq!(overlap_exact.mapping_count(), 0);
    assert_eq!(overlap_exact.edits()[0].token(), Token::Mask);
    Ok(())
}

#[test]
fn decoded_views_respect_structured_segment_and_byte_limits() -> Result<(), PlanError> {
    let source = "ok";
    let exact_views = vec![""; MAX_DECODED_VIEWS];
    let over_views = vec![""; MAX_DECODED_VIEWS + 1];
    for mode in [Mode::Mask, Mode::Pseudonymize] {
        let ok = plan(source, &exact_views, &[], mode)?;
        assert_eq!(ok.output_len(), 2);
        assert_eq!(
            plan(source, &over_views, &[], mode),
            Err(PlanError::InvalidInput)
        );
    }

    let half = "x".repeat(TEN_MIB / 2);
    let half_plus_one = "x".repeat(TEN_MIB / 2 + 1);
    for mode in [Mode::Mask, Mode::Pseudonymize] {
        let ok = plan(source, &[&half, &half], &[], mode)?;
        assert_eq!(ok.output_len(), 2);
        assert_eq!(
            plan(source, &[&half, &half_plus_one], &[], mode),
            Err(PlanError::ByteLimit)
        );
    }

    // Individual decoded action value > 10 MiB is rejected with ByteLimit.
    let over_decoded = "y".repeat(TEN_MIB + 1);
    for mode in [Mode::Mask, Mode::Pseudonymize] {
        assert_eq!(
            plan(
                source,
                &[],
                &[Action {
                    range: 0..1,
                    decoded: &over_decoded,
                }],
                mode,
            ),
            Err(PlanError::ByteLimit)
        );
    }
    Ok(())
}

#[test]
fn canonically_equivalent_unicode_spellings_are_distinct() -> Result<(), PlanError> {
    let nfc = "caf\u{00E9}";
    let nfd = "cafe\u{0301}";
    assert_ne!(nfc.as_bytes(), nfd.as_bytes());
    let source = format!("{nfc} {nfd} {nfc} {nfd}");
    let r0 = 0..nfc.len();
    let r1 = (r0.end + 1)..(r0.end + 1 + nfd.len());
    let r2 = (r1.end + 1)..(r1.end + 1 + nfc.len());
    let r3 = (r2.end + 1)..(r2.end + 1 + nfd.len());
    let actions = [
        Action {
            range: r0,
            decoded: nfc,
        },
        Action {
            range: r1,
            decoded: nfd,
        },
        Action {
            range: r2,
            decoded: nfc,
        },
        Action {
            range: r3,
            decoded: nfd,
        },
    ];

    let pseudo = plan(&source, &[], &actions, Mode::Pseudonymize)?;
    assert_eq!(pseudo.mapping_count(), 2);
    assert_eq!(pseudo.edits()[0].token(), Token::Numbered(1));
    assert_eq!(pseudo.edits()[1].token(), Token::Numbered(2));
    assert_eq!(pseudo.edits()[2].token(), Token::Numbered(1));
    assert_eq!(pseudo.edits()[3].token(), Token::Numbered(2));
    assert_eq!(
        apply_plan(&source, &pseudo),
        "[REDACTED_00001] [REDACTED_00002] [REDACTED_00001] [REDACTED_00002]"
    );
    Ok(())
}

#[test]
fn debug_and_display_outputs_never_leak_sensitive_text() -> Result<(), PlanError> {
    let source_marker = "SYNTH_SOURCE_SECRET_777";
    let view_marker = "SYNTH_VIEW_SECRET_888";
    let decoded_marker = "SYNTH_DECODED_SECRET_999";

    let source = format!("prefix {source_marker} suffix");
    let start = 7;
    let end = start + source_marker.len();
    let action = Action {
        range: start..end,
        decoded: decoded_marker,
    };
    let result = plan(
        &source,
        &[view_marker],
        std::slice::from_ref(&action),
        Mode::Pseudonymize,
    )?;

    let channels = [
        format!("{result:?}"),
        format!("{result:#?}"),
        format!("{:?}", result.edits()[0]),
        format!("{:#?}", result.edits()[0]),
        format!("{action:?}"),
        format!("{action:#?}"),
    ];
    for channel in &channels {
        assert!(!channel.contains(source_marker));
        assert!(!channel.contains(view_marker));
        assert!(!channel.contains(decoded_marker));
    }
    Ok(())
}
