#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::fs;
use std::io::ErrorKind;

use common::TestDir;
use veilrag_extract::{
    ExtractionConfig, ExtractionOutcome, RootError, TraversalBudget, TraversalReport,
    UnreadableReason, extract_file, traverse_root,
};

fn default_budget() -> TraversalBudget {
    TraversalBudget::default()
}

fn texts(report: &TraversalReport) -> Vec<Option<&str>> {
    report
        .outcomes()
        .iter()
        .map(|outcome| outcome.text())
        .collect()
}

#[test]
fn t05_1_root_file_traversal_and_root_errors_do_not_leak_paths() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;

    let root_file = dir.write("single.txt", b"single-content")?;
    let report = traverse_root(&root_file, ExtractionConfig::default(), default_budget())?;
    assert_eq!(texts(&report), vec![Some("single-content")]);
    assert!(report.is_complete());
    assert_eq!(report.counters().files_discovered(), 1);
    assert_eq!(report.counters().directories_visited(), 0);

    let unsupported_root = dir.write("root.bin", b"SYNTHETIC_ROOT_CONTENT")?;
    let report = traverse_root(
        &unsupported_root,
        ExtractionConfig::default(),
        default_budget(),
    )?;
    assert_eq!(report.outcomes(), &[ExtractionOutcome::Unsupported]);
    assert!(report.is_incomplete());
    assert!(report.signals().unsupported_file);
    assert_eq!(report.counters().files_discovered(), 1);
    assert_eq!(report.counters().files_unsupported(), 1);
    let debug = format!("{report:?}");
    assert!(!debug.contains("SYNTHETIC_ROOT_CONTENT"));
    assert!(!debug.contains("root.bin"));

    let missing_root = dir.path("SYNTHETIC_ROOT_MARKER/missing");
    let error = traverse_root(&missing_root, ExtractionConfig::default(), default_budget());
    let Err(error) = error else {
        return Err("expected root error".into());
    };
    assert_eq!(error, RootError::Io(ErrorKind::NotFound));
    let debug = format!("{error:?}");
    let display = format!("{error}");
    assert!(!debug.contains("SYNTHETIC_ROOT_MARKER"));
    assert!(!display.contains("SYNTHETIC_ROOT_MARKER"));

    let empty_root = dir.create_dir("empty-root")?;
    let report = traverse_root(&empty_root, ExtractionConfig::default(), default_budget())?;
    assert!(report.outcomes().is_empty());
    assert!(report.is_complete());
    assert_eq!(report.counters().directories_visited(), 1);

    Ok(())
}

#[test]
fn t05_5_nested_directory_order_is_stable_depth_first_and_each_file_visited_once()
-> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    dir.write("root/b.txt", b"b")?;
    dir.write("root/a.txt", b"a")?;
    dir.write("root/.hidden.txt", b"hidden")?;
    dir.write("root/sub/z.txt", b"z")?;
    dir.write("root/sub/a.txt", b"sub-a")?;
    dir.write("root/sub/deep/m.txt", b"m")?;
    let root = dir.create_dir("root")?;

    let before: Vec<_> = fs::read_dir(&root)?
        .map(|entry| entry.map(|value| value.path()))
        .collect::<Result<Vec<_>, _>>()?;
    let report = traverse_root(&root, ExtractionConfig::default(), default_budget())?;
    assert_eq!(
        texts(&report),
        vec![
            Some("hidden"),
            Some("a"),
            Some("b"),
            Some("sub-a"),
            Some("m"),
            Some("z")
        ]
    );
    assert!(report.is_complete());
    let counters = report.counters();
    assert_eq!(counters.files_discovered(), 6);
    assert_eq!(counters.files_extracted(), 6);
    assert_eq!(counters.files_analyzed(), 6);
    assert_eq!(report.outcomes()[0].text(), Some("hidden"));
    let after: Vec<_> = fs::read_dir(&root)?
        .map(|entry| entry.map(|value| value.path()))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(before.len(), after.len());
    assert_eq!(fs::read(dir.path("root/a.txt"))?, b"a");

    let single = traverse_root(
        &dir.path("root/a.txt"),
        ExtractionConfig::default(),
        default_budget(),
    )?;
    assert_eq!(texts(&single), vec![Some("a")]);
    assert!(single.is_complete());

    Ok(())
}

#[test]
fn t05_5_unsupported_files_are_counted_and_reconcile_totals() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    dir.write("root/a.txt", b"aaa")?;
    dir.write("root/b.bin", b"SYNTHETIC_UNSUPPORTED_MARKER")?;
    dir.write("root/sub/c.txt", b"ccc")?;
    let root = dir.create_dir("root")?;

    let report = traverse_root(&root, ExtractionConfig::default(), default_budget())?;
    assert_eq!(texts(&report), vec![Some("aaa"), None, Some("ccc")]);
    assert_eq!(report.outcomes()[1], ExtractionOutcome::Unsupported);
    let counters = report.counters();
    assert_eq!(counters.files_discovered(), 3);
    assert_eq!(counters.files_extracted(), 2);
    assert_eq!(counters.files_empty(), 0);
    assert_eq!(counters.files_truncated(), 0);
    assert_eq!(counters.files_unreadable(), 0);
    assert_eq!(counters.files_unsupported(), 1);
    assert_eq!(counters.files_analyzed(), 2);
    assert_eq!(
        counters.files_discovered(),
        counters.files_extracted()
            + counters.files_empty()
            + counters.files_truncated()
            + counters.files_unreadable()
            + counters.files_unsupported()
    );
    assert_eq!(
        counters.files_analyzed(),
        counters.files_extracted() + counters.files_empty()
    );
    assert!(report.is_incomplete());
    assert!(report.signals().unsupported_file);
    let debug = format!("{report:?}");
    assert!(!debug.contains("SYNTHETIC_UNSUPPORTED_MARKER"));
    assert!(!debug.contains("b.bin"));

    Ok(())
}

#[test]
fn t08_4_markdown_files_are_scanned_directly_and_through_nested_traversal()
-> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    let heading = "# Heading\r\n\r\nParagraph\r\n";
    let fence = "```text\r\nFenced\r\n```\r\n";
    let direct = dir.write("root/z-direct.md", heading.as_bytes())?;
    dir.write("root/a-plain.txt", b"plain")?;
    let nested = dir.write("root/nested/notes.md", fence.as_bytes())?;
    let upper = dir.write("root/nested/UPPER.MD", b"# Upper\r\n")?;
    let root = dir.create_dir("root")?;

    let report = traverse_root(&root, ExtractionConfig::default(), default_budget())?;
    assert_eq!(
        texts(&report),
        vec![
            Some("plain"),
            Some("# Upper\r\n"),
            Some(fence),
            Some(heading)
        ]
    );
    assert!(report.is_complete());
    let counters = report.counters();
    assert_eq!(counters.files_discovered(), 4);
    assert_eq!(counters.files_extracted(), 4);
    assert_eq!(counters.files_analyzed(), 4);
    assert_eq!(fs::read(&direct)?, heading.as_bytes());
    assert_eq!(fs::read(&nested)?, fence.as_bytes());
    assert_eq!(fs::read(&upper)?, b"# Upper\r\n");

    let single = traverse_root(&direct, ExtractionConfig::default(), default_budget())?;
    assert_eq!(texts(&single), vec![Some(heading)]);
    assert!(single.is_complete());
    assert_eq!(single.counters().files_discovered(), 1);
    assert_eq!(single.counters().files_extracted(), 1);
    assert_eq!(fs::read(&direct)?, heading.as_bytes());

    Ok(())
}

#[test]
fn t08_4_markdown_traversal_applies_utf8_and_limit_outcomes() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    let bytes = b"# Limit\r\n";
    let markdown = dir.write("notes.md", bytes)?;

    let exact = traverse_root(
        &markdown,
        ExtractionConfig::new(bytes.len()),
        default_budget(),
    )?;
    assert_eq!(texts(&exact), vec![Some("# Limit\r\n")]);
    assert!(exact.is_complete());

    let truncated = traverse_root(
        &markdown,
        ExtractionConfig::new(bytes.len() - 1),
        default_budget(),
    )?;
    assert_eq!(
        truncated.outcomes(),
        &[ExtractionOutcome::Truncated {
            limit: bytes.len() - 1,
            bytes_read: bytes.len()
        }]
    );
    assert!(truncated.is_incomplete());
    assert!(truncated.signals().truncated_file);
    assert_eq!(truncated.counters().files_truncated(), 1);

    let invalid = dir.write("invalid.md", b"# Invalid \xFF")?;
    let report = traverse_root(&invalid, ExtractionConfig::default(), default_budget())?;
    assert_eq!(
        report.outcomes(),
        &[ExtractionOutcome::Unreadable(UnreadableReason::InvalidUtf8)]
    );
    assert!(report.is_incomplete());
    assert!(report.signals().unreadable_file);
    assert_eq!(report.counters().files_unreadable(), 1);
    assert_eq!(fs::read(&markdown)?, bytes);
    assert_eq!(fs::read(&invalid)?, b"# Invalid \xFF");

    Ok(())
}

#[cfg(unix)]
#[test]
fn t05_6_unix_symlinks_outside_file_dir_and_cycle_are_rejected_without_reading()
-> Result<(), Box<dyn Error>> {
    let mut dir = TestDir::new()?;
    dir.create_dir("root")?;
    dir.create_dir("outside")?;
    let inside_path = dir.write("root/inside.txt", b"INSIDE_MARKER")?;
    let outside_path = dir.write("outside/secret.txt", b"EXTERNAL_SECRET_MARKER")?;
    dir.create_dir_link("root/outside_dir", &dir.path("outside"))?;
    dir.create_file_link("root/outside_file.txt", &outside_path)?;
    dir.create_dir_link("root/cycle_link", &dir.path("root"))?;
    dir.create_dir_link("root_link", &dir.path("root"))?;

    let before_inside = fs::read(&inside_path)?;
    let before_outside = fs::read(&outside_path)?;
    let root = dir.path("root");
    let report = traverse_root(&root, ExtractionConfig::default(), default_budget())?;
    assert_eq!(texts(&report), vec![Some("INSIDE_MARKER")]);
    assert!(report.is_incomplete());
    assert!(report.signals().rejected_link);
    assert_eq!(report.counters().skipped_symlinks(), 3);
    let debug = format!("{report:?}");
    assert!(!debug.contains("EXTERNAL_SECRET_MARKER"));
    assert!(!debug.contains("outside_file.txt"));
    assert_eq!(fs::read(&inside_path)?, before_inside);
    assert_eq!(fs::read(&outside_path)?, before_outside);
    assert!(fs::read_dir(dir.path("outside"))?.any(|entry| match entry {
        Ok(value) => value.path() == outside_path,
        Err(_) => false,
    }));

    let root_link = dir.path("root_link");
    let error = traverse_root(&root_link, ExtractionConfig::default(), default_budget());
    let Err(error) = error else {
        return Err("expected root link rejection".into());
    };
    assert_eq!(error, RootError::RejectedLink);
    assert_eq!(
        extract_file(&root_link, ExtractionConfig::default()),
        ExtractionOutcome::Unreadable(UnreadableReason::RejectedLink)
    );

    Ok(())
}

#[cfg(windows)]
#[test]
fn t05_6_windows_junctions_outside_and_cycle_are_rejected_without_reading()
-> Result<(), Box<dyn Error>> {
    let mut dir = TestDir::new()?;
    dir.create_dir("root")?;
    dir.create_dir("outside")?;
    let inside_path = dir.write("root/inside.txt", b"INSIDE_MARKER")?;
    let outside_path = dir.write("outside/secret.txt", b"EXTERNAL_SECRET_MARKER")?;
    dir.create_dir_link("root/outside_link", &dir.path("outside"))?;
    dir.create_dir_link("root/cycle_link", &dir.path("root"))?;
    dir.create_dir_link("root_link", &dir.path("root"))?;

    let before_inside = fs::read(&inside_path)?;
    let before_outside = fs::read(&outside_path)?;
    let report = traverse_root(
        &dir.path("root"),
        ExtractionConfig::default(),
        default_budget(),
    )?;
    assert_eq!(texts(&report), vec![Some("INSIDE_MARKER")]);
    assert!(report.is_incomplete());
    assert!(report.signals().rejected_link);
    assert_eq!(report.counters().skipped_symlinks(), 2);
    let debug = format!("{report:?}");
    assert!(!debug.contains("EXTERNAL_SECRET_MARKER"));
    assert!(!debug.contains("outside_link"));
    assert_eq!(fs::read(&inside_path)?, before_inside);
    assert_eq!(fs::read(&outside_path)?, before_outside);
    assert!(fs::read_dir(dir.path("outside"))?.any(|entry| match entry {
        Ok(value) => value.path() == outside_path,
        Err(_) => false,
    }));

    let root_link = dir.path("root_link");
    let error = traverse_root(&root_link, ExtractionConfig::default(), default_budget());
    let Err(error) = error else {
        return Err("expected root junction rejection".into());
    };
    assert_eq!(error, RootError::RejectedLink);
    assert_eq!(
        extract_file(&root_link, ExtractionConfig::default()),
        ExtractionOutcome::Unreadable(UnreadableReason::RejectedLink)
    );

    Ok(())
}

#[test]
fn t05_7_depth_budget_boundaries_direct_children_are_depth_zero() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    dir.write("root/direct.txt", b"d0")?;
    dir.write("root/d1/one.txt", b"d1")?;
    dir.write("root/d1/d2/deep.txt", b"d2")?;
    let root = dir.create_dir("root")?;

    let depth_zero = traverse_root(
        &root,
        ExtractionConfig::default(),
        default_budget().with_max_depth(0),
    )?;
    assert_eq!(texts(&depth_zero), vec![Some("d0")]);
    assert!(depth_zero.is_incomplete());
    assert!(depth_zero.signals().max_depth_exceeded);
    assert_eq!(depth_zero.counters().skipped_over_depth(), 1);

    let depth_one = traverse_root(
        &root,
        ExtractionConfig::default(),
        default_budget().with_max_depth(1),
    )?;
    assert_eq!(texts(&depth_one), vec![Some("d1"), Some("d0")]);
    assert!(depth_one.signals().max_depth_exceeded);
    assert_eq!(depth_one.counters().skipped_over_depth(), 1);

    let depth_two = traverse_root(
        &root,
        ExtractionConfig::default(),
        default_budget().with_max_depth(2),
    )?;
    assert_eq!(texts(&depth_two), vec![Some("d2"), Some("d1"), Some("d0")]);
    assert!(depth_two.is_complete());

    Ok(())
}

#[test]
fn t05_7_file_count_budget_boundaries_below_at_and_above() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    dir.write("one/a.txt", b"a")?;
    let one_root = dir.path("one");
    let one = traverse_root(
        &one_root,
        ExtractionConfig::default(),
        default_budget().with_max_files(2),
    )?;
    assert_eq!(one.outcomes().len(), 1);
    assert!(one.is_complete());

    dir.write("two/a.txt", b"a")?;
    dir.write("two/b.txt", b"b")?;
    let two_root = dir.path("two");
    let two = traverse_root(
        &two_root,
        ExtractionConfig::default(),
        default_budget().with_max_files(2),
    )?;
    assert_eq!(two.outcomes().len(), 2);
    assert!(two.is_complete());

    dir.write("three/a.txt", b"a")?;
    dir.write("three/b.txt", b"b")?;
    dir.write("three/c.txt", b"c")?;
    let three_root = dir.path("three");
    let three = traverse_root(
        &three_root,
        ExtractionConfig::default(),
        default_budget().with_max_files(2),
    )?;
    assert_eq!(texts(&three), vec![Some("a"), Some("b")]);
    assert!(three.is_incomplete());
    assert!(three.signals().max_files_exceeded);
    assert_eq!(three.counters().skipped_over_file_limit(), 1);

    Ok(())
}

#[test]
fn t05_7_directory_entry_cap_boundaries_and_wide_empty_tree() -> Result<(), Box<dyn Error>> {
    assert_eq!(default_budget().max_files(), 10_000);
    assert_eq!(default_budget().max_depth(), 32);
    assert_eq!(default_budget().max_directory_entries(), 50_000);

    let dir = TestDir::new()?;
    dir.write("files/a.txt", b"a")?;
    dir.write("files/b.txt", b"b")?;
    dir.write("files/c.txt", b"c")?;
    let files_root = dir.path("files");
    let at_limit = traverse_root(
        &files_root,
        ExtractionConfig::default(),
        default_budget().with_max_directory_entries(3),
    )?;
    assert!(at_limit.is_complete());
    assert_eq!(at_limit.outcomes().len(), 3);

    let over_limit = traverse_root(
        &files_root,
        ExtractionConfig::default(),
        default_budget().with_max_directory_entries(2),
    )?;
    assert!(over_limit.is_incomplete());
    assert!(over_limit.signals().max_directory_entries_exceeded);
    assert!(over_limit.outcomes().is_empty());
    assert_eq!(over_limit.counters().directory_entries(), 2);
    let over_limit_repeat = traverse_root(
        &files_root,
        ExtractionConfig::default(),
        default_budget().with_max_directory_entries(2),
    )?;
    assert_eq!(over_limit, over_limit_repeat);

    dir.create_dir("wide/d1")?;
    dir.create_dir("wide/d2")?;
    dir.create_dir("wide/d3")?;
    dir.create_dir("wide/d4")?;
    let wide_root = dir.path("wide");
    let wide_exact = traverse_root(
        &wide_root,
        ExtractionConfig::default(),
        default_budget().with_max_directory_entries(4),
    )?;
    assert!(wide_exact.is_complete());
    assert!(wide_exact.outcomes().is_empty());

    let wide_over = traverse_root(
        &wide_root,
        ExtractionConfig::default(),
        default_budget().with_max_directory_entries(3),
    )?;
    assert!(wide_over.is_incomplete());
    assert!(wide_over.signals().max_directory_entries_exceeded);
    assert!(wide_over.outcomes().is_empty());
    assert_eq!(wide_over.counters().directory_entries(), 3);

    Ok(())
}
