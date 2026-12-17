#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::io::ErrorKind;
use std::path::Path;

use common::TestDir;
use veilrag_extract::{
    ExtractionConfig, ExtractionOutcome, IncompletenessSignals, RootError, TraversalBudget,
    TraversalCounters, traverse_root, visit_root,
};

fn default_budget() -> TraversalBudget {
    TraversalBudget::default()
}

fn collect_visit(
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
) -> Result<
    (
        Vec<ExtractionOutcome>,
        TraversalCounters,
        IncompletenessSignals,
    ),
    RootError,
> {
    let mut outcomes = Vec::new();
    let (counters, signals) = visit_root(root, extraction, budget, |outcome| {
        outcomes.push(outcome);
    })?;
    Ok((outcomes, counters, signals))
}

fn assert_parity(
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
) -> Result<(), Box<dyn Error>> {
    let report = traverse_root(root, extraction, budget)?;
    let (outcomes, counters, signals) = collect_visit(root, extraction, budget)?;
    assert_eq!(outcomes, report.outcomes());
    assert_eq!(counters, report.counters());
    assert_eq!(signals, report.signals());
    Ok(())
}

#[test]
fn t06_5_visit_root_matches_traverse_root_for_nested_files_and_root_forms()
-> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    dir.write("root/b.txt", b"b")?;
    dir.write("root/a.txt", b"a")?;
    dir.write("root/empty.txt", b"")?;
    dir.write("root/unsupported.bin", b"SYNTHETIC_UNSUPPORTED_MARKER")?;
    dir.write("root/notes.md", b"# Heading\r\n")?;
    dir.write("root/invalid.txt", &[b'a', 0xFF, b'b'])?;
    dir.write("root/sub/z.txt", b"z")?;
    dir.write("root/sub/a.txt", b"sub-a")?;
    dir.write("root/sub/deep/m.txt", b"m")?;
    let root = dir.create_dir("root")?;

    assert_parity(&root, ExtractionConfig::default(), default_budget())?;
    assert_parity(
        &dir.path("root/a.txt"),
        ExtractionConfig::default(),
        default_budget(),
    )?;
    assert_parity(
        &dir.path("root/unsupported.bin"),
        ExtractionConfig::default(),
        default_budget(),
    )?;
    assert_parity(
        &dir.path("root/notes.md"),
        ExtractionConfig::default(),
        default_budget(),
    )?;
    let empty_root = dir.create_dir("empty-root")?;
    assert_parity(&empty_root, ExtractionConfig::default(), default_budget())?;

    let missing = dir.path("SYNTHETIC_ROOT_MARKER/missing");
    let report_error = match traverse_root(&missing, ExtractionConfig::default(), default_budget())
    {
        Ok(_) => return Err("expected traversal root error".into()),
        Err(error) => error,
    };
    let mut called = false;
    let visit_error = match visit_root(
        &missing,
        ExtractionConfig::default(),
        default_budget(),
        |_| {
            called = true;
        },
    ) {
        Ok(_) => return Err("expected visit root error".into()),
        Err(error) => error,
    };
    assert_eq!(report_error, visit_error);
    assert_eq!(visit_error, RootError::Io(ErrorKind::NotFound));
    assert!(!called);
    Ok(())
}

#[test]
fn t06_5_visit_root_matches_traverse_root_for_limits_and_read_limits() -> Result<(), Box<dyn Error>>
{
    let dir = TestDir::new()?;
    dir.write("root/a.txt", b"a")?;
    dir.write("root/b.txt", b"b")?;
    dir.write("root/c.txt", b"c")?;
    dir.write("root/d1/one.txt", b"one")?;
    dir.write("root/d1/d2/two.txt", b"two")?;
    let root = dir.create_dir("root")?;

    assert_parity(
        &root,
        ExtractionConfig::default(),
        default_budget().with_max_files(0),
    )?;
    assert_parity(
        &root,
        ExtractionConfig::default(),
        default_budget().with_max_files(3),
    )?;
    assert_parity(
        &root,
        ExtractionConfig::default(),
        default_budget().with_max_files(5),
    )?;
    assert_parity(
        &root,
        ExtractionConfig::default(),
        default_budget().with_max_depth(0),
    )?;
    assert_parity(
        &root,
        ExtractionConfig::default(),
        default_budget().with_max_depth(1),
    )?;
    assert_parity(
        &root,
        ExtractionConfig::default(),
        default_budget().with_max_directory_entries(3),
    )?;
    assert_parity(
        &root,
        ExtractionConfig::default(),
        default_budget().with_max_directory_entries(5),
    )?;
    assert_parity(
        &root,
        ExtractionConfig::default(),
        default_budget().with_max_directory_entries(7),
    )?;
    assert_parity(&root, ExtractionConfig::new(2), default_budget())?;

    let single = dir.path("root/a.txt");
    assert_parity(
        &single,
        ExtractionConfig::default(),
        default_budget().with_max_files(0),
    )?;
    assert_parity(&single, ExtractionConfig::new(0), default_budget())?;
    Ok(())
}

#[test]
fn t06_5_visit_root_callback_owns_and_can_drop_each_outcome() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    dir.write("root/a.txt", b"alpha")?;
    dir.write("root/b.txt", b"")?;
    dir.write("root/sub/c.txt", b"charlie")?;
    let root = dir.create_dir("root")?;

    let mut seen = 0usize;
    let mut extracted_bytes = 0usize;
    let (counters, signals) = visit_root(
        &root,
        ExtractionConfig::default(),
        default_budget(),
        |outcome| {
            seen += 1;
            if let Some(text) = outcome.text() {
                extracted_bytes += text.len();
            }
            drop(outcome);
        },
    )?;
    assert_eq!(seen, 3);
    assert_eq!(extracted_bytes, "alpha".len() + "charlie".len());
    assert_eq!(counters.files_discovered(), 3);
    assert_eq!(counters.files_extracted(), 2);
    assert_eq!(counters.files_empty(), 1);
    assert_eq!(counters.files_analyzed(), 3);
    assert!(signals.is_complete());
    Ok(())
}

#[cfg(unix)]
#[test]
fn t06_5_visit_root_matches_traverse_root_for_unix_links() -> Result<(), Box<dyn Error>> {
    let mut dir = TestDir::new()?;
    dir.create_dir("root")?;
    dir.create_dir("outside")?;
    dir.write("root/inside.txt", b"INSIDE_MARKER")?;
    dir.write("outside/secret.txt", b"EXTERNAL_SECRET_MARKER")?;
    dir.create_dir_link("root/outside_dir", &dir.path("outside"))?;
    dir.create_file_link("root/outside_file.txt", &dir.path("outside/secret.txt"))?;
    dir.create_dir_link("root/cycle_link", &dir.path("root"))?;
    dir.create_dir_link("root_link", &dir.path("root"))?;
    let root = dir.path("root");
    assert_parity(&root, ExtractionConfig::default(), default_budget())?;

    let mut called = false;
    let result = visit_root(
        &dir.path("root_link"),
        ExtractionConfig::default(),
        default_budget(),
        |_| called = true,
    );
    match result {
        Ok(_) => return Err("expected root link rejection".into()),
        Err(error) => assert_eq!(error, RootError::RejectedLink),
    }
    assert!(!called);
    Ok(())
}

#[cfg(windows)]
#[test]
fn t06_5_visit_root_matches_traverse_root_for_windows_junctions() -> Result<(), Box<dyn Error>> {
    let mut dir = TestDir::new()?;
    dir.create_dir("root")?;
    dir.create_dir("outside")?;
    dir.write("root/inside.txt", b"INSIDE_MARKER")?;
    dir.write("outside/secret.txt", b"EXTERNAL_SECRET_MARKER")?;
    dir.create_dir_link("root/outside_link", &dir.path("outside"))?;
    dir.create_dir_link("root/cycle_link", &dir.path("root"))?;
    dir.create_dir_link("root_link", &dir.path("root"))?;
    let root = dir.path("root");
    assert_parity(&root, ExtractionConfig::default(), default_budget())?;

    let mut called = false;
    let result = visit_root(
        &dir.path("root_link"),
        ExtractionConfig::default(),
        default_budget(),
        |_| called = true,
    );
    match result {
        Ok(_) => return Err("expected root junction rejection".into()),
        Err(error) => assert_eq!(error, RootError::RejectedLink),
    }
    assert!(!called);
    Ok(())
}
