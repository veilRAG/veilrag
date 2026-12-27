#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use veilrag_extract::DocumentFormat::{Csv, Dotenv, Json, Markdown, Text};
use veilrag_extract::rewrite::{Edit, FieldKind, Replacement, RewriteError, prepare};
use veilrag_extract::{StructuredFormat, StructuredSegment, parse_structured};

fn mask(start: usize, end: usize) -> Edit {
    Edit {
        range: start..end,
        replacement: Replacement::Mask,
    }
}

fn numbered(start: usize, end: usize, ordinal: u32) -> Edit {
    Edit {
        range: start..end,
        replacement: Replacement::Numbered(ordinal),
    }
}

#[test]
fn plain_text_and_markdown_preserve_untouched_bytes_unicode_and_crlf() -> Result<(), RewriteError> {
    for format in [Text, Markdown] {
        let source = "\u{FEFF}# Title é😀\r\nline1 SECRET_A\r\n```txt\nSECRET_B\n```\r\n";
        let doc = prepare(format, source)?;
        let fields: Vec<_> = doc.fields().collect();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].kind(), FieldKind::Text);
        assert_eq!(fields[0].as_str(), source);
        assert_eq!(fields[0].source_range(), 0..source.len());

        let no_edit = doc.rewrite(&[])?;
        assert_eq!(no_edit.as_bytes(), source.as_bytes());

        let pos_a = source
            .find("SECRET_A")
            .ok_or(RewriteError::InvalidMapping)?;
        let pos_b = source
            .find("SECRET_B")
            .ok_or(RewriteError::InvalidMapping)?;
        assert_eq!(
            fields[0].map_range(pos_a..pos_a + 8),
            Some(pos_a..pos_a + 8)
        );

        let out = doc.rewrite(&[numbered(pos_a, pos_a + 8, 1), mask(pos_b, pos_b + 8)])?;
        let expected = source.replacen("SECRET_A", "[REDACTED_00001]", 1).replacen(
            "SECRET_B",
            "[REDACTED]",
            1,
        );
        assert_eq!(out.as_bytes(), expected.as_bytes());

        // Splitting multibyte UTF-8 scalar fails with InvalidMapping.
        let e_pos = source.find('é').ok_or(RewriteError::InvalidMapping)?;
        assert_eq!(fields[0].map_range(e_pos + 1..e_pos + 2), None);
        assert_eq!(
            doc.rewrite(&[mask(e_pos + 1, e_pos + 2)]).err(),
            Some(RewriteError::InvalidMapping)
        );

        // Empty input yields one empty Text field and empty output.
        let empty = prepare(format, "")?;
        let empty_fields: Vec<_> = empty.fields().collect();
        assert_eq!(empty_fields.len(), 1);
        assert_eq!(empty_fields[0].kind(), FieldKind::Text);
        assert_eq!(empty_fields[0].as_str(), "");
        assert_eq!(empty_fields[0].source_range(), 0..0);
        assert_eq!(empty_fields[0].map_range(0..0), None);
        assert!(empty.rewrite(&[])?.is_empty());
    }
    Ok(())
}

#[test]
fn csv_preserves_empty_cells_records_multiline_crlf_and_doubled_quotes() -> Result<(), RewriteError>
{
    // X08: empty cells, trailing comma, empty record, quoted embedded CRLF.
    let source = "a,,b,\r\n\r\n\"line1\r\n\"\"q\"\"\",tail\r\n";
    let doc = prepare(Csv, source)?;
    let fields: Vec<_> = doc.fields().collect();
    assert_eq!(fields.len(), 7);
    assert!(fields.iter().all(|f| f.kind() == FieldKind::CsvCell));
    let texts: Vec<_> = fields.iter().map(|f| f.as_str()).collect();
    assert_eq!(texts, vec!["a", "", "b", "", "", "line1\r\n\"q\"", "tail"]);
    assert_eq!(doc.rewrite(&[])?.as_bytes(), source.as_bytes());

    // Map doubled quote inside multiline quoted cell.
    let cell = fields[5];
    let quote_mapped = cell.map_range(7..8).ok_or(RewriteError::InvalidMapping)?;
    assert_eq!(&source[quote_mapped.clone()], "\"\"");
    let out = doc.rewrite(&[
        mask(0, 1),
        numbered(quote_mapped.start, quote_mapped.end, 7),
    ])?;
    assert_eq!(
        out.as_str(),
        "[REDACTED],,b,\r\n\r\n\"line1\r\n[REDACTED_00007]q\"\"\",tail\r\n"
    );

    // Splitting doubled quote, crossing fields or touching structural quotes/commas fails.
    assert_eq!(
        doc.rewrite(&[mask(quote_mapped.start, quote_mapped.start + 1)])
            .err(),
        Some(RewriteError::InvalidMapping)
    );
    assert_eq!(
        doc.rewrite(&[mask(0, 2)]).err(),
        Some(RewriteError::InvalidMapping)
    );
    assert_eq!(
        doc.rewrite(&[mask(1, 2)]).err(),
        Some(RewriteError::InvalidMapping)
    );

    // Empty CSV yields zero fields.
    let empty = prepare(Csv, "")?;
    assert_eq!(empty.fields().len(), 0);
    assert!(empty.rewrite(&[])?.is_empty());
    Ok(())
}

#[test]
fn json_surrogate_pairs_escape_atoms_and_complex_structure() -> Result<(), RewriteError> {
    // X07: JSON surrogate pair "\uD83D\uDE00".
    let pair_src = r#""\uD83D\uDE00""#;
    let pair_doc = prepare(Json, pair_src)?;
    let pair_fields: Vec<_> = pair_doc.fields().collect();
    assert_eq!(pair_fields.len(), 1);
    assert_eq!(pair_fields[0].kind(), FieldKind::JsonString);
    assert_eq!(pair_fields[0].as_str(), "😀");
    assert_eq!(pair_fields[0].source_range(), 1..13);
    assert_eq!(pair_fields[0].map_range(0..4), Some(1..13));
    assert_eq!(pair_fields[0].map_range(0..2), None);
    assert_eq!(pair_fields[0].map_range(2..4), None);

    assert_eq!(
        pair_doc.rewrite(&[mask(1, 13)])?.as_str(),
        r#""[REDACTED]""#
    );
    for split in [
        mask(1, 7),
        mask(7, 13),
        mask(1, 6),
        mask(2, 13),
        mask(0, 13),
    ] {
        assert_eq!(
            pair_doc.rewrite(&[split]).err(),
            Some(RewriteError::InvalidMapping)
        );
    }

    // X09: nested arrays, repeated keys, numeric exponent, booleans, null, untouched escapes.
    let complex = r#"{"k":"\u0041","k":"EDIT_ME","arr":[1,-0.25e+02,true,false,null,["\u00e9"]]}"#;
    let doc = prepare(Json, complex)?;
    let fields: Vec<_> = doc.fields().collect();
    assert_eq!(
        fields.iter().map(|f| f.kind()).collect::<Vec<_>>(),
        vec![
            FieldKind::JsonKey,
            FieldKind::JsonString,
            FieldKind::JsonKey,
            FieldKind::JsonString,
            FieldKind::JsonKey,
            FieldKind::JsonNumber,
            FieldKind::JsonNumber,
            FieldKind::JsonString,
        ]
    );
    let edit_range = fields[3].source_range();
    let rewritten = doc.rewrite(&[numbered(edit_range.start, edit_range.end, 42)])?;
    assert_eq!(
        rewritten.as_str(),
        r#"{"k":"\u0041","k":"[REDACTED_00042]","arr":[1,-0.25e+02,true,false,null,["\u00e9"]]}"#
    );

    // UnsafeField on JSON keys (including escaped keys) and numbers.
    let escaped_key_doc = prepare(Json, r#"{"\u006b":"v","n":-1.5E-3}"#)?;
    let ek_fields: Vec<_> = escaped_key_doc.fields().collect();
    assert_eq!(ek_fields[0].kind(), FieldKind::JsonKey);
    assert_eq!(ek_fields[0].as_str(), "k");
    assert_eq!(ek_fields[0].map_range(0..1), Some(2..8));
    assert_eq!(
        escaped_key_doc.rewrite(&[mask(2, 8)]).err(),
        Some(RewriteError::UnsafeField)
    );
    assert_eq!(
        escaped_key_doc.rewrite(&[mask(3, 8)]).err(),
        Some(RewriteError::InvalidMapping)
    );
    let num_range = ek_fields[3].source_range();
    assert_eq!(
        escaped_key_doc
            .rewrite(&[mask(num_range.start, num_range.end)])
            .err(),
        Some(RewriteError::UnsafeField)
    );

    // Editing a JSON literal (`true`) is outside all fields -> InvalidMapping.
    let lit_pos = complex.find("true").ok_or(RewriteError::InvalidMapping)?;
    assert_eq!(
        doc.rewrite(&[mask(lit_pos, lit_pos + 4)]).err(),
        Some(RewriteError::InvalidMapping)
    );

    // Empty JSON is Syntax.
    assert_eq!(prepare(Json, "").err(), Some(RewriteError::Syntax));
    assert_eq!(prepare(Json, "   \n").err(), Some(RewriteError::Syntax));
    Ok(())
}

#[test]
fn dotenv_export_quoting_comments_and_escapes() -> Result<(), RewriteError> {
    // X10: export A='ab', B=a#b, C= #note, double-quoted escape, export as key.
    let source = concat!(
        "# top comment\n",
        "export A='ab\\n'\n",
        "B=a#b\n",
        "C= #note\r\n",
        "D=\"x\\ny\" #tail\n",
        "export=literal\n",
    );
    let doc = prepare(Dotenv, source)?;
    let fields: Vec<_> = doc.fields().collect();
    let summary: Vec<_> = fields.iter().map(|f| (f.kind(), f.as_str())).collect();
    assert_eq!(
        summary,
        vec![
            (FieldKind::DotenvComment, " top comment"),
            (FieldKind::DotenvKey, "A"),
            (FieldKind::DotenvValue, "ab\\n"),
            (FieldKind::DotenvKey, "B"),
            (FieldKind::DotenvValue, "a#b"),
            (FieldKind::DotenvKey, "C"),
            (FieldKind::DotenvValue, ""),
            (FieldKind::DotenvComment, "note"),
            (FieldKind::DotenvKey, "D"),
            (FieldKind::DotenvValue, "x\ny"),
            (FieldKind::DotenvComment, "tail"),
            (FieldKind::DotenvKey, "export"),
            (FieldKind::DotenvValue, "literal"),
        ]
    );

    // Single-quoted value keeps `\n` literal (4 bytes); double-quoted value decodes `\n` (3 bytes).
    let a_val = fields[2].source_range();
    let b_val = fields[4].source_range();
    let d_esc = fields[9]
        .map_range(1..2)
        .ok_or(RewriteError::InvalidMapping)?;
    assert_eq!(&source[d_esc.clone()], "\\n");
    let exp_val = fields[12].source_range();

    let out = doc.rewrite(&[
        mask(a_val.start, a_val.end),
        numbered(b_val.start, b_val.start + 1, 1),
        mask(d_esc.start, d_esc.end),
        numbered(exp_val.start, exp_val.end, 2),
    ])?;
    assert_eq!(
        out.as_str(),
        concat!(
            "# top comment\n",
            "export A='[REDACTED]'\n",
            "B=[REDACTED_00001]#b\n",
            "C= #note\r\n",
            "D=\"x[REDACTED]y\" #tail\n",
            "export=[REDACTED_00002]\n",
        )
    );

    // Splitting double-quoted escape -> InvalidMapping.
    assert_eq!(
        doc.rewrite(&[mask(d_esc.start, d_esc.start + 1)]).err(),
        Some(RewriteError::InvalidMapping)
    );

    // Editing keys or comments -> UnsafeField.
    for idx in [0, 1, 3, 5, 7, 8, 10, 11] {
        let range = fields[idx].source_range();
        assert_eq!(
            doc.rewrite(&[mask(range.start, range.end)]).err(),
            Some(RewriteError::UnsafeField)
        );
    }

    // Empty dotenv yields zero fields.
    let empty = prepare(Dotenv, "")?;
    assert_eq!(empty.fields().len(), 0);
    assert!(empty.rewrite(&[])?.is_empty());
    Ok(())
}

#[test]
fn bom_preserved_byte_for_byte_across_all_five_formats() -> Result<(), RewriteError> {
    // X11: BOM in all supported grammars with no edits -> exact byte equality.
    for (format, source) in [
        (Text, "\u{FEFF}hello\r\n"),
        (Markdown, "\u{FEFF}# hi\n"),
        (Csv, "\u{FEFF}a,\"b\"\r\n"),
        (Json, "\u{FEFF}{\"a\":\"b\"}"),
        (Dotenv, "\u{FEFF}#c\nA=1\r\n"),
    ] {
        let doc = prepare(format, source)?;
        assert_eq!(doc.rewrite(&[])?.as_bytes(), source.as_bytes());
    }
    Ok(())
}

#[test]
fn ten_mib_output_limit_minus_one_exact_and_plus_one() -> Result<(), RewriteError> {
    // X12: 10 MiB limit -1 / exact / +1 using a 1-byte Mask expansion (+9 bytes).
    const TEN_MIB: usize = 10 * 1024 * 1024;

    let minus_one = "a".repeat(TEN_MIB - 10);
    let exact = "a".repeat(TEN_MIB - 9);
    let plus_one = "a".repeat(TEN_MIB - 8);

    let out_m1 = prepare(Text, &minus_one)?.rewrite(&[mask(0, 1)])?;
    assert_eq!(out_m1.len(), TEN_MIB - 1);
    assert!(out_m1.as_str().starts_with("[REDACTED]a"));

    let out_exact = prepare(Text, &exact)?.rewrite(&[mask(0, 1)])?;
    assert_eq!(out_exact.len(), TEN_MIB);
    assert!(out_exact.as_str().starts_with("[REDACTED]a"));

    assert_eq!(
        prepare(Text, &plus_one)?.rewrite(&[mask(0, 1)]).err(),
        Some(RewriteError::Limit)
    );

    // Source limit: exact 10 MiB succeeds, 10 MiB + 1 fails at prepare.
    let exact_src = "a".repeat(TEN_MIB);
    let over_src = "a".repeat(TEN_MIB + 1);
    assert_eq!(prepare(Text, &exact_src)?.rewrite(&[])?.len(), TEN_MIB);
    assert_eq!(prepare(Text, &over_src).err(), Some(RewriteError::Limit));
    Ok(())
}

#[test]
fn public_structured_and_edit_limits_enforce_exact_caps() -> Result<(), RewriteError> {
    // X13: 10,000 edits ok, 10,001 -> Limit.
    let text_src = "a".repeat(10_001);
    let text_doc = prepare(Text, &text_src)?;
    let edits_exact: Vec<_> = (0..10_000).map(|i| mask(i, i + 1)).collect();
    let edits_over: Vec<_> = (0..10_001).map(|i| mask(i, i + 1)).collect();
    assert_eq!(text_doc.rewrite(&edits_exact)?.len(), 100_001);
    assert_eq!(
        text_doc.rewrite(&edits_over).err(),
        Some(RewriteError::Limit)
    );

    // 100,000 CSV cells ok, 100,001 -> Limit.
    let csv_exact = format!("{}a", "a,".repeat(99_999));
    let csv_over = format!("{}a", "a,".repeat(100_000));
    assert_eq!(prepare(Csv, &csv_exact)?.fields().len(), 100_000);
    assert_eq!(prepare(Csv, &csv_over).err(), Some(RewriteError::Limit));

    // JSON depth 128 ok (including rewrite inside deepest array), 129 -> Limit.
    let json_128 = format!("{}\"x\"{}", "[".repeat(128), "]".repeat(128));
    let json_129 = format!("{}{}", "[".repeat(129), "]".repeat(129));
    let doc_128 = prepare(Json, &json_128)?;
    assert_eq!(doc_128.fields().len(), 1);
    let out_128 = doc_128.rewrite(&[mask(129, 130)])?;
    assert_eq!(
        out_128.as_str(),
        format!("{}\"[REDACTED]\"{}", "[".repeat(128), "]".repeat(128))
    );
    assert_eq!(prepare(Json, &json_129).err(), Some(RewriteError::Limit));

    // Checkpoints 65,536 ok, 65,537 -> Limit.
    let cp_exact = format!("\"{}\"", "\\n".repeat(65_536));
    let cp_over = format!("\"{}\"", "\\n".repeat(65_537));
    let cp_doc = prepare(Json, &cp_exact)?;
    assert_eq!(cp_doc.fields().len(), 1);
    assert_eq!(prepare(Json, &cp_over).err(), Some(RewriteError::Limit));
    Ok(())
}

#[test]
fn debug_and_error_diagnostics_never_disclose_source_markers() -> Result<(), RewriteError> {
    // X15: distinct synthetic source markers must never appear in Debug or Display output.
    let marker_a = "SYNTH_PRIVATE_MARKER_ALPHA_98765";
    let marker_b = "SYNTH_PRIVATE_MARKER_BETA_54321";
    let source = format!(r#"{{"{marker_a}":"{marker_b}\n"}}"#);
    let doc = prepare(Json, &source)?;
    let doc_debug = format!("{doc:?}");
    assert!(!doc_debug.contains(marker_a));
    assert!(!doc_debug.contains(marker_b));

    for field in doc.fields() {
        let field_debug = format!("{field:?}");
        assert!(!field_debug.contains(marker_a));
        assert!(!field_debug.contains(marker_b));
    }

    let out = doc.rewrite(&[])?;
    let out_debug = format!("{out:?}");
    assert!(!out_debug.contains(marker_a));
    assert!(!out_debug.contains(marker_b));

    for err in [
        RewriteError::Syntax,
        RewriteError::Limit,
        RewriteError::InvalidMapping,
        RewriteError::UnsafeField,
        RewriteError::InvalidToken,
        RewriteError::StructureChanged,
        RewriteError::AllocationFailed,
    ] {
        let rendered = format!("{err:?} {err}");
        assert!(!rendered.contains(marker_a));
        assert!(!rendered.contains(marker_b));
    }
    Ok(())
}

#[test]
fn legacy_parse_structured_dotenv_still_emits_values_only() -> Result<(), RewriteError> {
    // X16: ensure parse_structured preserves legacy behavior (dotenv keys & comments omitted).
    let source = "#head\nexport A=\"x#y\" #tail\nB=plain\n";
    let mut legacy = Vec::new();
    let legacy_res = parse_structured(
        StructuredFormat::Dotenv,
        source,
        false,
        &mut |segment: &StructuredSegment| {
            legacy.push((segment.as_str().to_owned(), segment.source_range()));
            Ok(())
        },
    );
    assert_eq!(legacy_res, Ok(()));
    assert_eq!(
        legacy,
        vec![("x#y".to_owned(), 16..19), ("plain".to_owned(), 29..34)]
    );

    // Compare against rewrite::prepare which emits all 6 fields (comment, key, value, comment, key, value).
    let doc = prepare(Dotenv, source)?;
    assert_eq!(doc.fields().len(), 6);
    Ok(())
}

#[test]
fn malformed_inputs_and_invalid_edit_ordering_and_token_bounds() -> Result<(), RewriteError> {
    for (format, bad) in [
        (Json, ""),
        (Json, r#"{"a":"x",}"#),
        (Json, r#""\uD800""#),
        (Json, r#""\uDC00""#),
        (Json, r#""\uD800\u0041""#),
        (Json, "/* comment */ {}"),
        (Json, "01"),
        (Csv, "\"unfinished"),
        (Csv, "\"a\"junk"),
        (Csv, "a\rb"),
        (Csv, "a\"b"),
        (Dotenv, "A=\"bad\\q\""),
        (Dotenv, "A='unterminated"),
        (Dotenv, "A=\"line1\nline2\""),
        (Dotenv, "1BAD=val"),
        (Dotenv, "NO_EQUALS"),
        (Dotenv, "A=ok\rB=2"),
    ] {
        assert_eq!(
            prepare(format, bad).err(),
            Some(RewriteError::Syntax),
            "format={format:?} bad={bad:?}"
        );
    }

    let doc = prepare(Text, "abcd")?;
    for bad_edits in [
        vec![mask(0, 0)],
        vec![mask(2, 2)],
        vec![mask(3, 1)],
        vec![mask(0, 5)],
        vec![mask(2, 4), mask(0, 1)],
        vec![mask(0, 3), mask(2, 4)],
        vec![mask(1, 2), mask(1, 2)],
    ] {
        assert_eq!(
            doc.rewrite(&bad_edits).err(),
            Some(RewriteError::InvalidMapping)
        );
    }

    for invalid_ordinal in [0, 100_000, u32::MAX] {
        assert_eq!(
            doc.rewrite(&[numbered(0, 1, invalid_ordinal)]).err(),
            Some(RewriteError::InvalidToken)
        );
    }

    assert_eq!(
        doc.rewrite(&[numbered(0, 1, 1), numbered(1, 2, 99_999)])?
            .as_str(),
        "[REDACTED_00001][REDACTED_99999]cd"
    );
    assert_eq!(
        doc.rewrite(&[mask(0, 2), mask(2, 4)])?.as_str(),
        "[REDACTED][REDACTED]"
    );
    Ok(())
}

#[test]
fn multiple_edits_inside_same_escaped_field_and_bom_edits() -> Result<(), RewriteError> {
    // JSON string with multiple adjacent and separated escapes.
    let json_src = "\u{FEFF}{\"s\":\"a\\u0041\\uD83D\\uDE00b\\nc\"}";
    let json_doc = prepare(Json, json_src)?;
    let fields: Vec<_> = json_doc.fields().collect();
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[1].as_str(), "aA😀b\nc");
    let r_a = fields[1]
        .map_range(1..2)
        .ok_or(RewriteError::InvalidMapping)?;
    let r_emoji = fields[1]
        .map_range(2..6)
        .ok_or(RewriteError::InvalidMapping)?;
    let r_nl = fields[1]
        .map_range(7..8)
        .ok_or(RewriteError::InvalidMapping)?;
    assert_eq!(&json_src[r_a.clone()], "\\u0041");
    assert_eq!(&json_src[r_emoji.clone()], "\\uD83D\\uDE00");
    assert_eq!(&json_src[r_nl.clone()], "\\n");
    let out = json_doc.rewrite(&[
        numbered(r_a.start, r_a.end, 1),
        mask(r_emoji.start, r_emoji.end),
        numbered(r_nl.start, r_nl.end, 2),
    ])?;
    assert_eq!(
        out.as_str(),
        "\u{FEFF}{\"s\":\"a[REDACTED_00001][REDACTED]b[REDACTED_00002]c\"}"
    );
    // Attempting to edit the BOM bytes in JSON/CSV/Dotenv is outside any field.
    assert_eq!(
        json_doc.rewrite(&[mask(0, 3)]).err(),
        Some(RewriteError::InvalidMapping)
    );

    // Dotenv edge cases: empty comment, `#` immediately after closing quote, no space before `#` on empty value.
    let env_src = "\u{FEFF}#\nA=\"ok\"#c1\nB='hi' #c2\nC=#c3\n";
    let env_doc = prepare(Dotenv, env_src)?;
    let env_fields: Vec<_> = env_doc.fields().collect();
    assert_eq!(
        env_fields
            .iter()
            .map(|f| (f.kind(), f.as_str()))
            .collect::<Vec<_>>(),
        vec![
            (FieldKind::DotenvComment, ""),
            (FieldKind::DotenvKey, "A"),
            (FieldKind::DotenvValue, "ok"),
            (FieldKind::DotenvComment, "c1"),
            (FieldKind::DotenvKey, "B"),
            (FieldKind::DotenvValue, "hi"),
            (FieldKind::DotenvComment, "c2"),
            (FieldKind::DotenvKey, "C"),
            (FieldKind::DotenvValue, ""),
            (FieldKind::DotenvComment, "c3"),
        ]
    );
    let a_range = env_fields[2].source_range();
    let b_range = env_fields[5].source_range();
    assert_eq!(
        env_doc
            .rewrite(&[
                mask(a_range.start, a_range.end),
                numbered(b_range.start, b_range.end, 3),
            ])?
            .as_str(),
        "\u{FEFF}#\nA=\"[REDACTED]\"#c1\nB='[REDACTED_00003]' #c2\nC=#c3\n"
    );

    // Combined 4 MiB metadata bound: 100,000 fields (2.8 MiB) + 65,536 checkpoints (2.0 MiB) > 4 MiB.
    let mut over_meta = String::from("[");
    for _ in 0..99_999 {
        over_meta.push_str("1,");
    }
    over_meta.push('"');
    for _ in 0..50_000 {
        over_meta.push_str("\\n");
    }
    over_meta.push_str("\"]");
    assert_eq!(prepare(Json, &over_meta).err(), Some(RewriteError::Limit));
    Ok(())
}
