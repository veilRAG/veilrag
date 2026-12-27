#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;

use common::TestDir;

#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
)))]
use veilrag_extract::{
    ArtifactDestination, ArtifactOutputConfig, OutputDirectory, OutputDirectoryConfig,
    OutputPreflightError,
};

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
use std::fs;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
use std::path::Path;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
use veilrag_extract::{
    ArtifactDestination, ArtifactOutputConfig, CommittedState, OutputDirectory,
    OutputDirectoryConfig, OutputPreflightError, OutputRuntimeErrorKind,
};

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
fn entry_mode(path: &Path) -> Result<u32, Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::symlink_metadata(path)?.mode() & 0o7777)
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
fn entry_nlink(path: &Path) -> Result<u64, Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::symlink_metadata(path)?.nlink())
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
fn dir_entries(dir: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
)))]
#[test]
fn t12_3_unsupported_platform_preflight_returns_2_without_writes() -> Result<(), Box<dyn Error>> {
    let tree = TestDir::new()?;
    let src = tree.create_dir("src")?;
    let out_dir = tree.path("out_dir");
    let out_file = tree.path("report.json");

    let dir_err =
        OutputDirectory::preflight(&out_dir, &[src.as_path()], OutputDirectoryConfig::default())
            .err();
    assert_eq!(dir_err, Some(OutputPreflightError::UnsupportedPlatform));
    assert_eq!(OutputPreflightError::UnsupportedPlatform.exit_code(), 2);

    let file_err = ArtifactDestination::preflight(
        &out_file,
        &[src.as_path()],
        ArtifactOutputConfig::default(),
    )
    .err();
    assert_eq!(file_err, Some(OutputPreflightError::UnsupportedPlatform));
    assert_eq!(OutputPreflightError::UnsupportedPlatform.exit_code(), 2);

    assert!(!out_dir.exists());
    assert!(!out_file.exists());
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
#[test]
fn t12_3_disjoint_fresh_destinations_enforce_0700_dir_and_0600_files_at_creation()
-> Result<(), Box<dyn Error>> {
    let tree = TestDir::new()?;
    let src = tree.create_dir("source_docs")?;
    let src_file = tree.write("source_docs/input.txt", b"ORIGINAL_SOURCE_BYTES")?;
    let out_dir_path = tree.path("sanitized");
    let manifest_path = tree.path("processed.json");

    let preflight_dir = OutputDirectory::preflight(
        &out_dir_path,
        &[src.as_path()],
        OutputDirectoryConfig::default(),
    )?;
    let mut manifest = ArtifactDestination::preflight(
        &manifest_path,
        &[src.as_path()],
        ArtifactOutputConfig::default(),
    )?;
    manifest.ensure_disjoint_from_preflighted_dir(&preflight_dir)?;

    // Preflight must not mutate the filesystem.
    assert!(!out_dir_path.exists());
    assert!(!manifest_path.exists());

    let mut out_dir = preflight_dir.create()?;
    assert_eq!(entry_mode(&out_dir_path)?, 0o700);
    manifest.ensure_disjoint_from_output_dir(&out_dir)?;

    // Stage a file and inspect the on-disk staging file mode before publication.
    let mut staged = out_dir.begin_stage("00001.txt")?;
    let active_entries = dir_entries(&out_dir_path)?;
    assert_eq!(active_entries.len(), 1);
    let stage_path = out_dir_path.join(&active_entries[0]);
    assert!(active_entries[0].starts_with(".veilrag-stage-"));
    assert_eq!(entry_mode(&stage_path)?, 0o600);
    assert_eq!(entry_nlink(&stage_path)?, 1);

    staged.write_staged(b"ID [REDACTED]\n")?;
    assert_eq!(staged.staged_bytes(), b"ID [REDACTED]\n");
    let published = staged.publish()?;

    assert_eq!(published.bytes_written(), 14);
    assert_eq!(published.sha256_hex().len(), 64);
    assert_eq!(out_dir.published_count(), 1);
    assert!(out_dir.has_committed("00001.txt"));
    assert_eq!(dir_entries(&out_dir_path)?, vec!["00001.txt".to_string()]);
    let copy_path = out_dir_path.join("00001.txt");
    assert_eq!(entry_mode(&copy_path)?, 0o600);
    assert_eq!(entry_nlink(&copy_path)?, 1);
    assert_eq!(fs::read(&copy_path)?, b"ID [REDACTED]\n");

    // Empty file publication checks independent SHA-256 of empty bytes.
    let empty_staged = out_dir.begin_stage("00002.txt")?;
    let empty_pub = empty_staged.publish()?;
    assert_eq!(empty_pub.bytes_written(), 0);
    assert_eq!(
        empty_pub.sha256_hex(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(entry_mode(&out_dir_path.join("00002.txt"))?, 0o600);

    // Publish disjoint single-file manifest with 0600 permissions.
    let manifest_bytes = b"{\"artifact_kind\":\"processed_inventory\"}\n";
    let manifest_pub = manifest.stage_and_publish(manifest_bytes)?;
    assert_eq!(manifest_pub.bytes_written(), manifest_bytes.len());
    assert!(manifest.is_committed());
    assert_eq!(entry_mode(&manifest_path)?, 0o600);
    assert_eq!(entry_nlink(&manifest_path)?, 1);
    assert_eq!(fs::read(&manifest_path)?, manifest_bytes);

    // Source tree remains completely untouched.
    assert_eq!(fs::read(&src_file)?, b"ORIGINAL_SOURCE_BYTES");
    assert_eq!(dir_entries(&src)?, vec!["input.txt".to_string()]);
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
#[test]
fn t12_3_preflight_rejects_prior_entries_overlapping_trees_and_invalid_paths()
-> Result<(), Box<dyn Error>> {
    let tree = TestDir::new()?;
    let src = tree.create_dir("source")?;
    let nested_src = tree.create_dir("source/nested")?;
    let existing_file = tree.write("existing.json", b"KEEP_EXISTING_FILE")?;
    let existing_dir = tree.create_dir("existing_dir")?;
    let existing_child = tree.write("existing_dir/prior.txt", b"KEEP_PRIOR_CHILD")?;
    let empty_existing_dir = tree.create_dir("empty_existing_dir")?;

    // Prior entries rejected for both file and directory destinations.
    for (dest, expected) in [
        (
            existing_file.as_path(),
            OutputPreflightError::DestinationExists,
        ),
        (
            existing_dir.as_path(),
            OutputPreflightError::DestinationExists,
        ),
        (
            empty_existing_dir.as_path(),
            OutputPreflightError::DestinationExists,
        ),
    ] {
        let dir_err =
            OutputDirectory::preflight(dest, &[src.as_path()], OutputDirectoryConfig::default())
                .err();
        assert_eq!(dir_err, Some(expected));
        assert_eq!(expected.exit_code(), 2);

        let file_err =
            ArtifactDestination::preflight(dest, &[src.as_path()], ArtifactOutputConfig::default())
                .err();
        assert_eq!(file_err, Some(expected));
    }

    // Overlapping destinations: equal to source, inside source, nested inside source, ancestor of source.
    for dest in [
        src.clone(),
        src.join("out.json"),
        nested_src.join("out.json"),
        tree.path(""),
    ] {
        let file_err = ArtifactDestination::preflight(
            &dest,
            &[src.as_path()],
            ArtifactOutputConfig::default(),
        )
        .err();
        assert!(
            matches!(
                file_err,
                Some(
                    OutputPreflightError::OverlappingDestination
                        | OutputPreflightError::InvalidPath
                )
            ),
            "unexpected error for {dest:?}: {file_err:?}"
        );
    }

    // Output dir inside source and equal to source.
    assert_eq!(
        OutputDirectory::preflight(
            &src.join("sanitized"),
            &[src.as_path()],
            OutputDirectoryConfig::default()
        )
        .err(),
        Some(OutputPreflightError::OverlappingDestination)
    );
    assert_eq!(
        OutputDirectory::preflight(&src, &[src.as_path()], OutputDirectoryConfig::default()).err(),
        Some(OutputPreflightError::OverlappingDestination)
    );

    // Mutual overlap between preflighted OutputDirectory and ArtifactDestination.
    let out_dir = tree.path("fresh_out");
    let preflight_dir =
        OutputDirectory::preflight(&out_dir, &[src.as_path()], OutputDirectoryConfig::default())?;
    let same_as_dir = ArtifactDestination::preflight(
        &out_dir,
        &[src.as_path()],
        ArtifactOutputConfig::default(),
    )?;
    assert_eq!(
        same_as_dir.ensure_disjoint_from_preflighted_dir(&preflight_dir),
        Err(OutputPreflightError::OverlappingDestination)
    );

    // Manifest inside created OutputDirectory rejected.
    let created_dir = preflight_dir.create()?;
    let inside_dir = ArtifactDestination::preflight(
        &out_dir.join("manifest.json"),
        &[src.as_path()],
        ArtifactOutputConfig::default(),
    )?;
    assert_eq!(
        inside_dir.ensure_disjoint_from_output_dir(&created_dir),
        Err(OutputPreflightError::OverlappingDestination)
    );

    // Traversal (`..`), missing parent, non-dir parent, trailing `/` on file, reserved stage prefix, empty roots.
    assert_eq!(
        ArtifactDestination::preflight(
            &src.join("../escaped.json"),
            &[src.as_path()],
            ArtifactOutputConfig::default()
        )
        .err(),
        Some(OutputPreflightError::TraversalRejected)
    );
    assert_eq!(
        OutputDirectory::preflight(
            &src.join("../escaped_dir"),
            &[src.as_path()],
            OutputDirectoryConfig::default()
        )
        .err(),
        Some(OutputPreflightError::TraversalRejected)
    );
    assert_eq!(
        ArtifactDestination::preflight(
            &tree.path("missing_parent/out.json"),
            &[src.as_path()],
            ArtifactOutputConfig::default()
        )
        .err(),
        Some(OutputPreflightError::ParentNotFound)
    );
    assert_eq!(
        ArtifactDestination::preflight(
            &existing_file.join("child.json"),
            &[src.as_path()],
            ArtifactOutputConfig::default()
        )
        .err(),
        Some(OutputPreflightError::InvalidDestination)
    );
    assert_eq!(
        ArtifactDestination::preflight(
            Path::new(&format!("{}/out.json/", tree.path("").display())),
            &[src.as_path()],
            ArtifactOutputConfig::default()
        )
        .err(),
        Some(OutputPreflightError::InvalidPath)
    );
    assert_eq!(
        ArtifactDestination::preflight(
            &tree.path(".veilrag-stage-collide.tmp"),
            &[src.as_path()],
            ArtifactOutputConfig::default()
        )
        .err(),
        Some(OutputPreflightError::InvalidPath)
    );
    assert_eq!(
        ArtifactDestination::preflight(&tree.path("ok.json"), &[], ArtifactOutputConfig::default())
            .err(),
        Some(OutputPreflightError::InvalidProtectedRoot)
    );

    // Preexisting entries remained completely untouched.
    assert_eq!(fs::read(&existing_file)?, b"KEEP_EXISTING_FILE");
    assert_eq!(fs::read(&existing_child)?, b"KEEP_PRIOR_CHILD");
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
#[test]
fn t12_3_preflight_rejects_symlinks_dangling_links_and_source_aliases() -> Result<(), Box<dyn Error>>
{
    let mut tree = TestDir::new()?;
    let real_src = tree.create_dir("real_src/sub")?;
    let outside = tree.create_dir("outside")?;
    let outside_file = tree.write("outside/secret.txt", b"OUTSIDE_UNTOUCHED")?;

    let dir_link = tree.create_dir_link("link_to_outside", &outside)?;
    let src_alias = tree.create_dir_link("alias_to_real_src", &tree.path("real_src"))?;
    let file_link = tree.create_file_link("link_to_file.json", &outside_file)?;
    let dangling_link = tree.create_file_link("dangling.json", &tree.path("does_not_exist"))?;

    // Symlink in destination ancestor.
    assert_eq!(
        ArtifactDestination::preflight(
            &dir_link.join("out.json"),
            &[real_src.as_path()],
            ArtifactOutputConfig::default()
        )
        .err(),
        Some(OutputPreflightError::RejectedLink)
    );
    assert_eq!(
        OutputDirectory::preflight(
            &dir_link.join("out_dir"),
            &[real_src.as_path()],
            OutputDirectoryConfig::default()
        )
        .err(),
        Some(OutputPreflightError::RejectedLink)
    );

    // Symlink as destination itself (file, dir, dangling, trailing slash).
    assert_eq!(
        ArtifactDestination::preflight(
            &file_link,
            &[real_src.as_path()],
            ArtifactOutputConfig::default()
        )
        .err(),
        Some(OutputPreflightError::RejectedLink)
    );
    assert_eq!(
        ArtifactDestination::preflight(
            &dangling_link,
            &[real_src.as_path()],
            ArtifactOutputConfig::default()
        )
        .err(),
        Some(OutputPreflightError::RejectedLink)
    );
    assert_eq!(
        OutputDirectory::preflight(
            Path::new(&format!("{}/", dir_link.display())),
            &[real_src.as_path()],
            OutputDirectoryConfig::default()
        )
        .err(),
        Some(OutputPreflightError::RejectedLink)
    );

    // Symlink as protected root (with and without trailing slash).
    assert_eq!(
        ArtifactDestination::preflight(
            &tree.path("ok.json"),
            &[src_alias.as_path()],
            ArtifactOutputConfig::default()
        )
        .err(),
        Some(OutputPreflightError::RejectedLink)
    );
    assert_eq!(
        ArtifactDestination::preflight(
            &tree.path("ok.json"),
            &[Path::new(&format!("{}/", src_alias.display()))],
            ArtifactOutputConfig::default()
        )
        .err(),
        Some(OutputPreflightError::RejectedLink)
    );

    // Protected root accessed via symlink ancestor aliased by canonical destination path.
    let aliased_src_sub = src_alias.join("sub");
    assert_eq!(
        ArtifactDestination::preflight(
            &real_src.join("out.json"),
            &[aliased_src_sub.as_path()],
            ArtifactOutputConfig::default()
        )
        .err(),
        Some(OutputPreflightError::OverlappingDestination)
    );

    assert_eq!(fs::read(&outside_file)?, b"OUTSIDE_UNTOUCHED");
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
#[test]
fn t12_3_changed_destinations_after_preflight_preserve_preexisting_data_and_clean_stage()
-> Result<(), Box<dyn Error>> {
    let mut tree = TestDir::new()?;
    let src = tree.create_dir("src")?;
    let outside_file = tree.write("outside.txt", b"OUTSIDE_ORIGINAL")?;

    // 1. Entry created at OutputDirectory path between preflight and create().
    let out_dir_path = tree.path("raced_dir");
    let preflight_dir = OutputDirectory::preflight(
        &out_dir_path,
        &[src.as_path()],
        OutputDirectoryConfig::default(),
    )?;
    fs::write(&out_dir_path, b"PREEXISTING_AFTER_PREFLIGHT")?;
    let create_err = match preflight_dir.create() {
        Ok(_) => return Err("expected DestinationChanged on dir create".into()),
        Err(err) => err,
    };
    assert_eq!(create_err.exit_code(), 4);
    assert_eq!(
        create_err.kind(),
        OutputRuntimeErrorKind::DestinationChanged
    );
    assert_eq!(create_err.committed_state(), CommittedState::NotCommitted);
    assert_eq!(fs::read(&out_dir_path)?, b"PREEXISTING_AFTER_PREFLIGHT");

    // 2. Target file planted between begin_stage() and publish() -> no clobber, stage cleaned!
    let out_dir2_path = tree.path("out2");
    let mut out_dir2 = OutputDirectory::preflight(
        &out_dir2_path,
        &[src.as_path()],
        OutputDirectoryConfig::default(),
    )?
    .create()?;

    let mut staged = out_dir2.begin_stage("00001.txt")?;
    staged.write_staged(b"NEW_DATA_MUST_NOT_CLOBBER")?;
    fs::write(out_dir2_path.join("00001.txt"), b"PLANTED_EXISTING")?;

    let pub_err = match staged.publish() {
        Ok(_) => return Err("expected DestinationChanged on target file collision".into()),
        Err(err) => err,
    };
    assert_eq!(pub_err.exit_code(), 4);
    assert_eq!(pub_err.kind(), OutputRuntimeErrorKind::DestinationChanged);
    assert!(!pub_err.is_committed());
    assert_eq!(
        fs::read(out_dir2_path.join("00001.txt"))?,
        b"PLANTED_EXISTING"
    );
    assert_eq!(dir_entries(&out_dir2_path)?, vec!["00001.txt".to_string()]);

    // 3. Symlink planted at target path between begin_stage() and publish() -> no follow, stage cleaned!
    let mut staged_sym = out_dir2.begin_stage("00002.txt")?;
    staged_sym.write_staged(b"MUST_NOT_FOLLOW_SYMLINK")?;
    std::os::unix::fs::symlink(&outside_file, out_dir2_path.join("00002.txt"))?;
    let sym_err = match staged_sym.publish() {
        Ok(_) => return Err("expected DestinationChanged on symlink target".into()),
        Err(err) => err,
    };
    assert_eq!(sym_err.exit_code(), 4);
    assert_eq!(sym_err.kind(), OutputRuntimeErrorKind::DestinationChanged);
    assert!(!sym_err.is_committed());
    assert_eq!(fs::read(&outside_file)?, b"OUTSIDE_ORIGINAL");
    assert_eq!(
        dir_entries(&out_dir2_path)?,
        vec!["00001.txt".to_string(), "00002.txt".to_string()]
    );

    // 4. Output directory permissions weakened externally after create() -> exit 4, stage cleaned!
    let out_dir3_path = tree.path("out3");
    let mut out_dir3 = OutputDirectory::preflight(
        &out_dir3_path,
        &[src.as_path()],
        OutputDirectoryConfig::default(),
    )?
    .create()?;
    let mut staged_perm = out_dir3.begin_stage("00001.txt")?;
    staged_perm.write_staged(b"SENSITIVE_STAGED")?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&out_dir3_path, fs::Permissions::from_mode(0o755))?;
    }
    let perm_err = match staged_perm.publish() {
        Ok(_) => return Err("expected PermissionEnforcementFailed".into()),
        Err(err) => err,
    };
    assert_eq!(perm_err.exit_code(), 4);
    assert_eq!(
        perm_err.kind(),
        OutputRuntimeErrorKind::PermissionEnforcementFailed
    );
    assert!(!perm_err.is_committed());
    assert!(dir_entries(&out_dir3_path)?.is_empty());

    // 5. Output directory renamed externally and replaced with symlink -> publish rejected,
    //    swapped target untouched, AND stage file in moved dir still cleaned via retained handle!
    let out_dir4_path = tree.path("out4");
    let moved_path = tree.path("out4_moved");
    let replacement_dir = tree.create_dir("replacement_outside")?;
    let mut out_dir4 = OutputDirectory::preflight(
        &out_dir4_path,
        &[src.as_path()],
        OutputDirectoryConfig::default(),
    )?
    .create()?;
    let mut staged_swap = out_dir4.begin_stage("00001.txt")?;
    staged_swap.write_staged(b"SHOULD_NOT_ESCAPE_SWAP")?;
    fs::rename(&out_dir4_path, &moved_path)?;
    tree.create_dir_link("out4", &replacement_dir)?;

    let swap_err = match staged_swap.publish() {
        Ok(_) => return Err("expected DestinationChanged on swapped dir".into()),
        Err(err) => err,
    };
    assert_eq!(swap_err.exit_code(), 4);
    assert_eq!(swap_err.kind(), OutputRuntimeErrorKind::DestinationChanged);
    assert!(!swap_err.is_committed());
    assert!(dir_entries(&replacement_dir)?.is_empty());
    // Anchored cleanup removed the staging file inside the original (now moved) directory!
    assert!(dir_entries(&moved_path)?.is_empty());

    // 6. Stage file permissions weakened externally before publish() -> rejected and cleaned!
    let out_dir5_path = tree.path("out5");
    let mut out_dir5 = OutputDirectory::preflight(
        &out_dir5_path,
        &[src.as_path()],
        OutputDirectoryConfig::default(),
    )?
    .create()?;
    let mut staged_file_perm = out_dir5.begin_stage("00001.txt")?;
    staged_file_perm.write_staged(b"STAGE_PERM_WEAKENED")?;
    let stage_names = dir_entries(&out_dir5_path)?;
    assert_eq!(stage_names.len(), 1);
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            out_dir5_path.join(&stage_names[0]),
            fs::Permissions::from_mode(0o644),
        )?;
    }
    let stage_perm_err = match staged_file_perm.publish() {
        Ok(_) => return Err("expected PermissionEnforcementFailed on stage file".into()),
        Err(err) => err,
    };
    assert_eq!(stage_perm_err.exit_code(), 4);
    assert_eq!(
        stage_perm_err.kind(),
        OutputRuntimeErrorKind::PermissionEnforcementFailed
    );
    assert!(!stage_perm_err.is_committed());
    assert!(dir_entries(&out_dir5_path)?.is_empty());

    // 7. Single ArtifactDestination changed between preflight and begin_stage, and during staging.
    let art_dir = tree.create_dir("art_dir")?;
    let art_path_before = art_dir.join("before.json");
    let mut art_before = ArtifactDestination::preflight(
        &art_path_before,
        &[src.as_path()],
        ArtifactOutputConfig::default(),
    )?;
    fs::write(&art_path_before, b"PREEXISTING_BEFORE_STAGE")?;
    let err_before = match art_before.begin_stage() {
        Ok(_) => return Err("expected DestinationChanged before stage".into()),
        Err(err) => err,
    };
    assert_eq!(err_before.exit_code(), 4);
    assert_eq!(
        err_before.kind(),
        OutputRuntimeErrorKind::DestinationChanged
    );
    assert!(!err_before.is_committed());
    assert_eq!(fs::read(&art_path_before)?, b"PREEXISTING_BEFORE_STAGE");

    let art_path_during = art_dir.join("during.json");
    let mut art_during = ArtifactDestination::preflight(
        &art_path_during,
        &[src.as_path()],
        ArtifactOutputConfig::default(),
    )?;
    let mut staged_art = art_during.begin_stage()?;
    staged_art.write_staged(b"NEW_ARTIFACT_MUST_NOT_CLOBBER")?;
    fs::write(&art_path_during, b"PREEXISTING_DURING_STAGE")?;
    let err_during = match staged_art.publish() {
        Ok(_) => return Err("expected DestinationChanged during publish".into()),
        Err(err) => err,
    };
    assert_eq!(err_during.exit_code(), 4);
    assert_eq!(
        err_during.kind(),
        OutputRuntimeErrorKind::DestinationChanged
    );
    assert!(!err_during.is_committed());
    assert!(!art_during.is_committed());
    assert_eq!(fs::read(&art_path_during)?, b"PREEXISTING_DURING_STAGE");
    assert_eq!(
        dir_entries(&art_dir)?,
        vec!["before.json".to_string(), "during.json".to_string()]
    );

    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
#[test]
fn t12_3_abort_abandoned_stages_and_boundary_limits_clean_up_reliably() -> Result<(), Box<dyn Error>>
{
    let tree = TestDir::new()?;
    let src = tree.create_dir("src")?;
    let out_dir_path = tree.path("out");

    let mut out_dir = OutputDirectory::preflight(
        &out_dir_path,
        &[src.as_path()],
        OutputDirectoryConfig::new(8, 2),
    )?
    .create()?;

    // Invalid child names inside OutputDirectory rejected without creating files.
    for bad in [
        "",
        ".",
        "..",
        "sub/00001.txt",
        "../escape.txt",
        "bad\\name.txt",
        ".veilrag-stage-x.tmp",
        "ctrl\nname.txt",
    ] {
        let err = match out_dir.begin_stage(bad) {
            Ok(_) => return Err(format!("expected InvalidFileName for {bad:?}").into()),
            Err(err) => err,
        };
        assert_eq!(err.kind(), OutputRuntimeErrorKind::InvalidFileName);
    }
    assert!(dir_entries(&out_dir_path)?.is_empty());

    // Limit - 1 (7 bytes) succeeds.
    let mut s1 = out_dir.begin_stage("00001.txt")?;
    s1.write_staged(b"1234567")?;
    s1.publish()?;

    // Explicit abort cleans up staging file and does not consume copy limit.
    let mut aborted = out_dir.begin_stage("00002.txt")?;
    aborted.write_staged(b"WITHHELD")?;
    aborted.abort()?;
    assert_eq!(dir_entries(&out_dir_path)?, vec!["00001.txt".to_string()]);
    assert_eq!(out_dir.published_count(), 1);

    // Abandoned stage (dropped on early return) cleans up staging file.
    {
        let mut abandoned = out_dir.begin_stage("00002.txt")?;
        abandoned.write_staged(b"EARLY")?;
    }
    assert_eq!(dir_entries(&out_dir_path)?, vec!["00001.txt".to_string()]);

    // Limit + 1 (9 bytes) rejected with StageLimitExceeded; dropping cleans stage file.
    {
        let mut over = out_dir.begin_stage("00002.txt")?;
        let err = match over.write_staged(b"123456789") {
            Ok(()) => return Err("expected StageLimitExceeded".into()),
            Err(err) => err,
        };
        assert_eq!(err.exit_code(), 4);
        assert_eq!(
            err.kind(),
            OutputRuntimeErrorKind::StageLimitExceeded { limit: 8 }
        );
        assert!(!err.is_committed());
    }
    assert_eq!(dir_entries(&out_dir_path)?, vec!["00001.txt".to_string()]);

    // Exact limit (8 bytes) succeeds and reaches max_files == 2.
    let mut exact = out_dir.begin_stage("00002.txt")?;
    exact.write_staged(b"12345678")?;
    exact.publish()?;
    assert_eq!(out_dir.published_count(), 2);

    // Duplicate committed name rejected.
    let dup = match out_dir.begin_stage("00001.txt") {
        Ok(_) => return Err("expected DuplicateFileName".into()),
        Err(err) => err,
    };
    assert_eq!(dup.kind(), OutputRuntimeErrorKind::DuplicateFileName);

    // Copy limit + 1 (3rd file when max_files == 2) rejected with CopyLimitExceeded.
    let cap_err = match out_dir.begin_stage("00003.txt") {
        Ok(_) => return Err("expected CopyLimitExceeded".into()),
        Err(err) => err,
    };
    assert_eq!(cap_err.exit_code(), 4);
    assert_eq!(
        cap_err.kind(),
        OutputRuntimeErrorKind::CopyLimitExceeded { limit: 2 }
    );
    assert_eq!(
        dir_entries(&out_dir_path)?,
        vec!["00001.txt".to_string(), "00002.txt".to_string()]
    );
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
#[test]
fn t12_3_debug_and_display_never_disclose_paths_filenames_or_staged_markers()
-> Result<(), Box<dyn Error>> {
    let tree = TestDir::new()?;
    let parent_marker = "SYNTH_PARENT_MARKER_9911";
    let file_marker = "SYNTH_FILE_MARKER_8822.json";
    let content_marker = "SYNTH_CONTENT_MARKER_7733";

    let src = tree.create_dir("src")?;
    let marked_parent = tree.create_dir(parent_marker)?;
    let marked_target = marked_parent.join(file_marker);

    let mut artifact = ArtifactDestination::preflight(
        &marked_target,
        &[src.as_path()],
        ArtifactOutputConfig::new(16),
    )?;
    let artifact_debug = format!("{artifact:?}");
    let mut staged = artifact.begin_stage()?;
    let limit_err = match staged.write_staged(content_marker.as_bytes()) {
        Ok(()) => return Err("expected StageLimitExceeded".into()),
        Err(err) => err,
    };

    let channels = [
        artifact_debug,
        format!("{staged:?}"),
        format!("{limit_err:?}"),
        format!("{limit_err}"),
    ];
    for channel in &channels {
        assert!(
            !channel.contains(parent_marker),
            "leaked parent marker: {channel}"
        );
        assert!(
            !channel.contains(file_marker),
            "leaked file marker: {channel}"
        );
        assert!(
            !channel.contains(content_marker),
            "leaked content marker: {channel}"
        );
    }
    staged.abort()?;

    // Also verify preflight error diagnostics omit markers.
    let preflight_err = match ArtifactDestination::preflight(
        &src.join(file_marker),
        &[src.as_path()],
        ArtifactOutputConfig::default(),
    ) {
        Ok(_) => return Err("expected OverlappingDestination".into()),
        Err(err) => err,
    };
    for channel in [format!("{preflight_err:?}"), format!("{preflight_err}")] {
        assert!(
            !channel.contains(file_marker),
            "leaked file marker: {channel}"
        );
        assert!(!channel.contains("src"), "leaked src name: {channel}");
    }
    Ok(())
}
