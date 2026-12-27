#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::OsString;
use std::path::Path;

use common::{RunOutput, TempDir, assert_bytes_unchanged, run_veilrag};

const PARENT_MARKER: &str = "SYNTH_T14_PARENT_9KM";
const FILE_MARKER: &str = "SYNTH_T14_FILE_4QX";
const VALUE_MARKER: &str = "SYNTH_T14_VALUE_6LN";

const AWS_KEY: &str = "AKIAABCDEFGHIJKLMNOP";
const JWT_TOKEN: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456";
const PEM_KEY: &str =
    "-----BEGIN PRIVATE KEY-----\nQUJDREVGR0hJSktMTU5P\n-----END PRIVATE KEY-----";
const CONN_STR: &str = "postgres://user:pass@example.com/example";

fn openai_key() -> String {
    format!("sk-proj-{}", "a".repeat(48))
}

fn anthropic_key() -> String {
    format!("sk-ant-api03-{}", "b".repeat(80))
}

fn stripe_key() -> String {
    format!("sk_live_{}", "c".repeat(24))
}

fn github_key() -> String {
    format!("ghp_{}", "d".repeat(36))
}

fn scan(path: &Path, flags: &[&str]) -> Result<RunOutput, Box<dyn Error>> {
    let mut args = Vec::with_capacity(flags.len() + 2);
    args.push(OsString::from("scan"));
    args.extend(flags.iter().map(OsString::from));
    args.push(path.as_os_str().to_os_string());
    run_veilrag(args, None)
}

fn assert_private(case_id: &str, output: &RunOutput, extra: &[&str]) {
    let mut markers = vec![
        PARENT_MARKER,
        FILE_MARKER,
        VALUE_MARKER,
        AWS_KEY,
        JWT_TOKEN,
        "QUJDREVGR0hJSktMTU5P",
        CONN_STR,
        "pass@example.com",
    ];
    markers.extend_from_slice(extra);
    for (idx, marker) in markers.iter().enumerate() {
        assert!(
            !output.stdout.contains(marker),
            "stdout disclosed marker idx={idx} case={case_id}"
        );
        assert!(
            !output.stderr.contains(marker),
            "stderr disclosed marker idx={idx} case={case_id}"
        );
    }
}

fn legacy_header(discovered: usize, analyzed: usize, review: usize, advisory: usize) -> String {
    let mut out = format!(
        "Files discovered: {discovered}\n\
Files analyzed: {analyzed}\n\
Files requiring review: {review}\n"
    );
    if advisory != 0 {
        out.push_str(&format!("Files requiring advisory review: {advisory}\n"));
    }
    out.push_str(
        "Files unreadable: 0\n\
Files unsupported: 0\n\
Files truncated: 0\n\
DNI: 0\n\
Email: 0\n\
Spanish phone: 0\n\
IBAN: 0\n\
NIE: 0\n\
Payment card: 0\n",
    );
    out
}

#[test]
fn t14_2_cli_all_five_formats_advisory_thresholds_and_privacy() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t142-five-formats")?;
    let fixtures: [(&str, String, &str); 5] = [
        (
            ".txt",
            format!("salary={VALUE_MARKER}\n"),
            "Employment context",
        ),
        (
            ".md",
            format!("# Note\r\n  diagn\u{00F3}stico: {VALUE_MARKER}\r\n"),
            "Health context",
        ),
        (
            ".csv",
            format!("\"header\r\nplantilla biom\u{00E9}trica: {VALUE_MARKER}\",col\r\n"),
            "Biometric context",
        ),
        (
            ".json",
            format!(r#"{{"note":"line1\nprueba gen\u00e9tica: {VALUE_MARKER}"}}"#),
            "Genetic context",
        ),
        (
            ".env",
            format!("NOTE=\"line1\\nAfiliaci\u{00F3}n sindical: {VALUE_MARKER}\"\n"),
            "Union membership context",
        ),
    ];

    for (suffix, body, row_label) in fixtures {
        let rel = format!("{PARENT_MARKER}/{FILE_MARKER}{suffix}");
        let bytes = body.into_bytes();
        let path = temp.write(&rel, &bytes)?;
        let expected = format!(
            "{}{row_label}: 1\nTotal findings: 1\nStatus: COMPLETE\n",
            legacy_header(1, 1, 0, 1)
        );

        for (flags, expected_code) in [
            (&[][..], 0),
            (&["--fail-on", "low"][..], 1),
            (&["--fail-on", "medium"][..], 0),
            (&["--fail-on", "high"][..], 0),
            (&["--fail-on", "critical"][..], 0),
        ] {
            let output = scan(&path, flags)?;
            assert_eq!(
                output.code,
                Some(expected_code),
                "suffix={suffix} flags={flags:?}"
            );
            assert_eq!(output.stdout, expected, "suffix={suffix} flags={flags:?}");
            assert!(
                output.stderr.is_empty(),
                "advisory must not emit stderr warning suffix={suffix}"
            );
            assert_private(suffix, &output, &[]);
        }
        assert_bytes_unchanged(suffix, &path, &bytes)?;
    }

    Ok(())
}

#[test]
fn t14_2_cli_exact_order_for_all_13_new_detectors_and_suppression() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t142-all-new-detectors")?;
    let openai = openai_key();
    let anthropic = anthropic_key();
    let stripe = stripe_key();
    let github = github_key();

    let content = format!(
        "{openai}\n\
{anthropic}\n\
{AWS_KEY}\n\
{stripe}\n\
{github}\n\
{JWT_TOKEN}\n\
{PEM_KEY}\n\
{CONN_STR}\n\
diagnosis: {VALUE_MARKER}\n\
union membership: {VALUE_MARKER}\n\
genetic test: {VALUE_MARKER}\n\
biometric template: {VALUE_MARKER}\n\
salary: {VALUE_MARKER}\n"
    );
    let bytes = content.into_bytes();
    let path = temp.write(&format!("{PARENT_MARKER}/{FILE_MARKER}_all.txt"), &bytes)?;

    let expected = format!(
        "{}\
OpenAI secret: 1\n\
Anthropic secret: 1\n\
AWS access key ID: 1\n\
Stripe secret: 1\n\
GitHub secret: 1\n\
JWT: 1\n\
PEM private key: 1\n\
Connection string: 1\n\
Health context: 1\n\
Union membership context: 1\n\
Genetic context: 1\n\
Biometric context: 1\n\
Employment context: 1\n\
Total findings: 14\n\
Status: COMPLETE\n",
        legacy_header(1, 1, 0, 1).replace("Email: 0\n", "Email: 1\n")
    );

    let output = scan(&path, &["--fail-on", "critical"])?;
    assert_eq!(output.code, Some(1));
    assert_eq!(output.stdout, expected);
    assert!(output.stderr.is_empty());
    assert_private(
        "all_13_new",
        &output,
        &[&openai, &anthropic, &stripe, &github],
    );
    assert_bytes_unchanged("all_13_new", &path, &bytes)?;

    // Secret-only high-severity JWT: exits 1 on high, 0 on critical, suppresses advisory row.
    let jwt_path = temp.write(&format!("{PARENT_MARKER}/jwt.txt"), JWT_TOKEN.as_bytes())?;
    let jwt_expected = format!(
        "{}JWT: 1\nTotal findings: 1\nStatus: COMPLETE\n",
        legacy_header(1, 1, 0, 0)
    );
    let jwt_high = scan(&jwt_path, &["--fail-on", "high"])?;
    assert_eq!(jwt_high.code, Some(1));
    assert_eq!(jwt_high.stdout, jwt_expected);
    assert!(jwt_high.stderr.is_empty());
    assert_private("jwt_high", &jwt_high, &[]);

    let jwt_crit = scan(&jwt_path, &["--fail-on", "critical"])?;
    assert_eq!(jwt_crit.code, Some(0));
    assert_eq!(jwt_crit.stdout, jwt_expected);
    assert!(jwt_crit.stderr.is_empty());

    // Unpaired structured fields and negated context values suppress all 14 new rows.
    let clean_json = temp.write(
        &format!("{PARENT_MARKER}/clean.json"),
        format!(
            r#"{{"salary":"{VALUE_MARKER}","note":"diagnosis: none","es":"salario: ninguno"}}"#
        )
        .as_bytes(),
    )?;
    let clean_expected = format!(
        "{}Total findings: 0\nStatus: COMPLETE\n",
        legacy_header(1, 1, 0, 0)
    );
    let clean_out = scan(&clean_json, &["--fail-on", "low"])?;
    assert_eq!(clean_out.code, Some(0));
    assert_eq!(clean_out.stdout, clean_expected);
    assert!(clean_out.stderr.is_empty());
    assert_private("clean_json", &clean_out, &[]);
    Ok(())
}

#[test]
fn t14_2_cli_incomplete_advisory_status_precedence_and_allow_incomplete()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t142-incomplete-status")?;
    let content = format!(
        r#"{{"note":"salary: {VALUE_MARKER}","second":"diagnosis: {VALUE_MARKER}","broken":"#
    );
    let bytes = content.into_bytes();
    let path = temp.write(
        &format!("{PARENT_MARKER}/{FILE_MARKER}_partial.json"),
        &bytes,
    )?;

    let expected_stdout = format!(
        "{}Health context: 1\nEmployment context: 1\nTotal findings: 2\nStatus: INCOMPLETE\n",
        legacy_header(1, 0, 1, 1)
    );
    let expected_stderr = "Warning: incomplete scan - structured syntax error.\n";

    for (flags, code) in [
        (&[][..], 3),
        (&["--fail-on", "low"][..], 3),
        (&["--fail-on", "critical"][..], 3),
        (&["--allow-incomplete"][..], 0),
        (&["--allow-incomplete", "--fail-on", "low"][..], 1),
        (&["--allow-incomplete", "--fail-on", "medium"][..], 0),
    ] {
        let output = scan(&path, flags)?;
        assert_eq!(output.code, Some(code), "flags={flags:?}");
        assert_eq!(output.stdout, expected_stdout, "flags={flags:?}");
        assert_eq!(output.stderr, expected_stderr, "flags={flags:?}");
        assert_private("incomplete_advisory", &output, &[]);
    }

    assert_bytes_unchanged("incomplete_advisory", &path, &bytes)?;
    Ok(())
}

#[test]
fn t14_2_cli_result_and_candidate_limits_with_advisory_retention() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t142-limits")?;

    // 1. Default 10,000 result limit boundary: 9,999 / 10,000 / 10,001 advisory lines.
    for size in [9_999usize, 10_000, 10_001] {
        let body = "salary: sample\n".repeat(size);
        let bytes = body.into_bytes();
        let path = temp.write(&format!("{PARENT_MARKER}/res_{size}.txt"), &bytes)?;
        let incomplete = size > 10_000;
        let kept = size.min(10_000);
        let expected_stdout = format!(
            "{}Employment context: {kept}\nTotal findings: {kept}\nStatus: {}\n",
            legacy_header(1, usize::from(!incomplete), usize::from(incomplete), 1),
            if incomplete { "INCOMPLETE" } else { "COMPLETE" }
        );
        let expected_stderr = if incomplete {
            "Warning: incomplete scan - result budget exhausted.\n"
        } else {
            ""
        };

        let out_default = scan(&path, &[])?;
        assert_eq!(
            out_default.code,
            Some(if incomplete { 3 } else { 0 }),
            "size={size}"
        );
        assert_eq!(out_default.stdout, expected_stdout, "size={size}");
        assert_eq!(out_default.stderr, expected_stderr, "size={size}");

        let out_allow_low = scan(&path, &["--allow-incomplete", "--fail-on", "low"])?;
        assert_eq!(out_allow_low.code, Some(1), "size={size}");
        assert_eq!(out_allow_low.stdout, expected_stdout, "size={size}");
        assert_eq!(out_allow_low.stderr, expected_stderr, "size={size}");

        assert_bytes_unchanged(&format!("res_{size}"), &path, &bytes)?;
    }

    for size in [99_999, 100_000, 100_001] {
        let bytes = "salary\n".repeat(size).into_bytes();
        let path = temp.write(&format!("{PARENT_MARKER}/bare_{size}.txt"), &bytes)?;
        let incomplete = size > 100_000;
        let expected_stdout = format!(
            "{}Total findings: 0\nStatus: {}\n",
            legacy_header(1, usize::from(!incomplete), usize::from(incomplete), 0),
            if incomplete { "INCOMPLETE" } else { "COMPLETE" },
        );
        let expected_stderr = if incomplete {
            "Warning: incomplete scan - candidate budget exhausted.\n"
        } else {
            ""
        };
        let output = scan(&path, &[])?;
        assert_eq!(output.code, Some(if incomplete { 3 } else { 0 }));
        assert_eq!(output.stdout, expected_stdout);
        assert_eq!(output.stderr, expected_stderr);
        assert_bytes_unchanged(&format!("bare_{size}"), &path, &bytes)?;
    }

    // 2. Default 100,000 candidate limit boundary using suppressed advisory lines
    //    (each "salary: none\n" charges 1 candidate and emits 0 findings), paired with
    //    one matched biometric line (`context_biometric` runs before `context_employment`
    //    in canonical ID order) so retained finding + advisory_review are preserved.
    let mut cand_body = String::from("biometric template: sample\n");
    cand_body.push_str(&"salary: none\n".repeat(100_000));
    let cand_bytes = cand_body.into_bytes();
    let cand_path = temp.write(&format!("{PARENT_MARKER}/cand_over.txt"), &cand_bytes)?;
    let cand_stdout = format!(
        "{}Biometric context: 1\nTotal findings: 1\nStatus: INCOMPLETE\n",
        legacy_header(1, 0, 1, 1)
    );
    let cand_stderr = "Warning: incomplete scan - candidate budget exhausted.\n";

    let cand_default = scan(&cand_path, &[])?;
    assert_eq!(cand_default.code, Some(3));
    assert_eq!(cand_default.stdout, cand_stdout);
    assert_eq!(cand_default.stderr, cand_stderr);

    let cand_allow = scan(&cand_path, &["--allow-incomplete", "--fail-on", "low"])?;
    assert_eq!(cand_allow.code, Some(1));
    assert_eq!(cand_allow.stdout, cand_stdout);
    assert_eq!(cand_allow.stderr, cand_stderr);

    assert_bytes_unchanged("cand_over", &cand_path, &cand_bytes)?;
    Ok(())
}

#[test]
fn t14_2_cli_truncated_structured_advisory_prefix_pem_escapes_and_usage_precedence()
-> Result<(), Box<dyn Error>> {
    const FILE_BYTE_LIMIT: usize = 10 * 1024 * 1024;
    let temp = TempDir::new("t142-truncated-pem-usage")?;

    // 1. Truncated JSON (>10 MiB) retaining an advisory finding from its prefix:
    //    must count Files requiring advisory review once, warn only about truncated file,
    //    and honor status precedence 3 > 1 > 0 with/without --allow-incomplete.
    let mut trunc_bytes = Vec::with_capacity(FILE_BYTE_LIMIT + 1);
    trunc_bytes
        .extend_from_slice(format!(r#"{{"note":"salary: {VALUE_MARKER}","pad":""#).as_bytes());
    trunc_bytes.resize(FILE_BYTE_LIMIT - 2, b'x');
    trunc_bytes.extend_from_slice(b"\"}\n");
    assert_eq!(trunc_bytes.len(), FILE_BYTE_LIMIT + 1);

    let trunc_path = temp.write(
        &format!("{PARENT_MARKER}/{FILE_MARKER}_trunc.json"),
        &trunc_bytes,
    )?;
    let trunc_stdout = format!(
        "{}Employment context: 1\nTotal findings: 1\nStatus: INCOMPLETE\n",
        legacy_header(1, 0, 1, 1).replace("Files truncated: 0\n", "Files truncated: 1\n")
    );
    let trunc_stderr = "Warning: incomplete scan - truncated file.\n";

    for (flags, expected_code) in [
        (&[][..], 3),
        (&["--fail-on", "low"][..], 3),
        (&["--allow-incomplete"][..], 0),
        (&["--allow-incomplete", "--fail-on", "low"][..], 1),
        (&["--allow-incomplete", "--fail-on", "medium"][..], 0),
    ] {
        let output = scan(&trunc_path, flags)?;
        assert_eq!(output.code, Some(expected_code), "flags={flags:?}");
        assert_eq!(output.stdout, trunc_stdout, "flags={flags:?}");
        assert_eq!(output.stderr, trunc_stderr, "flags={flags:?}");
        assert_private("truncated_advisory_prefix", &output, &[]);
    }
    assert_bytes_unchanged("truncated_advisory_prefix", &trunc_path, &trunc_bytes)?;

    // 2. Multiline PEM private key in escaped JSON (\n) and quoted CRLF CSV.
    let pem_json = format!(
        r#"{{"key":"-----BEGIN PRIVATE KEY-----\nQUJDREVGR0hJSktMTU5P\n-----END PRIVATE KEY-----","tag":"{VALUE_MARKER}"}}"#
    );
    let pem_csv = format!(
        "\"-----BEGIN PRIVATE KEY-----\r\nQUJDREVGR0hJSktMTU5P\r\n-----END PRIVATE KEY-----\",{VALUE_MARKER}\r\n"
    );
    let pem_dir = temp.create_dir(&format!("{PARENT_MARKER}/pem_formats"))?;
    let pem_json_path = temp.write(
        &format!("{PARENT_MARKER}/pem_formats/a.json"),
        pem_json.as_bytes(),
    )?;
    let pem_csv_path = temp.write(
        &format!("{PARENT_MARKER}/pem_formats/b.csv"),
        pem_csv.as_bytes(),
    )?;
    let pem_stdout = format!(
        "{}PEM private key: 2\nTotal findings: 2\nStatus: COMPLETE\n",
        legacy_header(2, 2, 0, 0)
    );
    let pem_out = scan(&pem_dir, &["--fail-on", "critical"])?;
    assert_eq!(pem_out.code, Some(1));
    assert_eq!(pem_out.stdout, pem_stdout);
    assert!(pem_out.stderr.is_empty());
    assert_private("pem_formats", &pem_out, &[]);
    assert_bytes_unchanged("pem_json", &pem_json_path, pem_json.as_bytes())?;
    assert_bytes_unchanged("pem_csv", &pem_csv_path, pem_csv.as_bytes())?;

    // 3. Invalid root retains status 2 even when paired with --allow-incomplete and --fail-on low.
    let missing = temp.join(&format!("{PARENT_MARKER}/missing.txt"));
    let missing_out = scan(&missing, &["--allow-incomplete", "--fail-on", "low"])?;
    assert_eq!(missing_out.code, Some(2));
    assert!(missing_out.stdout.is_empty());
    assert_eq!(missing_out.stderr, "Error: invalid scan root.\n");
    assert_private("missing_root_status_2", &missing_out, &[]);

    Ok(())
}
