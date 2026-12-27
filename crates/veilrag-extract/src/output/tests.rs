use std::cell::RefCell;
use std::collections::BTreeSet;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use crate::buffer::{DropObserver, GrowthObserver, ResetObserver};

use super::backend::{
    AnchoredDir, EntryStat, FileIdentity, OutputBackend, PlatformContext, StageFile,
    SystemOutputBackend, WalkError,
};
use super::{
    ArtifactDestination, ArtifactOutputConfig, CommittedState, OutputDirectory,
    OutputDirectoryConfig, OutputPreflightError, OutputRuntimeErrorKind,
};

static UNIT_TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

struct TempTree {
    root: PathBuf,
}

impl TempTree {
    fn new() -> Result<Self, Box<dyn Error>> {
        let id = UNIT_TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("veilrag-output-unit-{}-{id}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn create_dir(&self, rel: &str) -> Result<PathBuf, Box<dyn Error>> {
        let path = self.path(rel);
        fs::create_dir_all(&path)?;
        Ok(path)
    }

    fn write(&self, rel: &str, bytes: &[u8]) -> Result<PathBuf, Box<dyn Error>> {
        let path = self.path(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, bytes)?;
        Ok(path)
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[derive(Default)]
struct FaultPlan {
    unsupported_platform: bool,
    dir_create_error: Option<ErrorKind>,
    dir_stat_override_mode: Option<u32>,
    stage_stat_override_mode: Option<u32>,
    write_fail_after_bytes: Option<(usize, ErrorKind)>,
    write_interrupted_once: bool,
    flush_error: Option<ErrorKind>,
    sync_file_error: Option<ErrorKind>,
    sync_dir_error: Option<ErrorKind>,
    hard_link_error: Option<ErrorKind>,
    unlink_error: Option<ErrorKind>,
    unlink_fail_on_call: Option<usize>,
    unlink_calls: usize,
    hard_link_calls: usize,
    stage_create_calls: usize,
}

struct FaultInjectingStageFile {
    inner: Box<dyn StageFile>,
    plan: Arc<Mutex<FaultPlan>>,
    written: usize,
    interrupted_used: bool,
}

impl StageFile for FaultInjectingStageFile {
    fn write_chunk(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let guard = self
            .plan
            .lock()
            .map_err(|_| io::Error::from(ErrorKind::Other))?;
        if guard.write_interrupted_once && !self.interrupted_used {
            self.interrupted_used = true;
            return Err(io::Error::from(ErrorKind::Interrupted));
        }
        if let Some((limit, kind)) = guard.write_fail_after_bytes {
            if self.written >= limit {
                return Err(io::Error::from(kind));
            }
            let allowed = (limit - self.written).min(bytes.len());
            drop(guard);
            let count = self.inner.write_chunk(&bytes[..allowed])?;
            self.written += count;
            return Ok(count);
        }
        drop(guard);
        let count = self.inner.write_chunk(bytes)?;
        self.written += count;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        let err = self
            .plan
            .lock()
            .map_err(|_| io::Error::from(ErrorKind::Other))?
            .flush_error;
        if let Some(kind) = err {
            return Err(io::Error::from(kind));
        }
        self.inner.flush()
    }

    fn sync_all(&self) -> io::Result<()> {
        let err = self
            .plan
            .lock()
            .map_err(|_| io::Error::from(ErrorKind::Other))?
            .sync_file_error;
        if let Some(kind) = err {
            return Err(io::Error::from(kind));
        }
        self.inner.sync_all()
    }

    fn stat(&self) -> io::Result<EntryStat> {
        let mut stat = self.inner.stat()?;
        let override_mode = self
            .plan
            .lock()
            .map_err(|_| io::Error::from(ErrorKind::Other))?
            .stage_stat_override_mode;
        if let Some(mode) = override_mode {
            stat.mode = (stat.mode & !0o7777) | (mode & 0o7777);
        }
        Ok(stat)
    }
}

struct FaultInjectingBackend {
    inner: SystemOutputBackend,
    plan: Arc<Mutex<FaultPlan>>,
}

impl FaultInjectingBackend {
    fn new(plan: FaultPlan) -> (Arc<Self>, Arc<Mutex<FaultPlan>>) {
        let plan = Arc::new(Mutex::new(plan));
        let backend = Arc::new(Self {
            inner: SystemOutputBackend,
            plan: Arc::clone(&plan),
        });
        (backend, plan)
    }
}

impl OutputBackend for FaultInjectingBackend {
    fn verify_platform(&self) -> Result<PlatformContext, OutputPreflightError> {
        let unsupported = self
            .plan
            .lock()
            .map_err(|_| OutputPreflightError::Io(ErrorKind::Other))?
            .unsupported_platform;
        if unsupported {
            return Err(OutputPreflightError::UnsupportedPlatform);
        }
        self.inner.verify_platform()
    }

    fn open_dir_walk(
        &self,
        is_absolute: bool,
        components: &[OsString],
    ) -> Result<AnchoredDir, WalkError> {
        self.inner.open_dir_walk(is_absolute, components)
    }

    fn open_child_dir(&self, parent: &AnchoredDir, name: &OsStr) -> Result<AnchoredDir, WalkError> {
        self.inner.open_child_dir(parent, name)
    }

    fn verify_dir_anchor(&self, dir: &AnchoredDir) -> io::Result<()> {
        self.inner.verify_dir_anchor(dir)
    }

    fn dir_stat(&self, dir: &AnchoredDir) -> io::Result<EntryStat> {
        let mut stat = self.inner.dir_stat(dir)?;
        let override_mode = self
            .plan
            .lock()
            .map_err(|_| io::Error::from(ErrorKind::Other))?
            .dir_stat_override_mode;
        if let Some(mode) = override_mode {
            stat.mode = (stat.mode & !0o7777) | (mode & 0o7777);
        }
        Ok(stat)
    }

    fn sync_dir(&self, dir: &AnchoredDir) -> io::Result<()> {
        let err = self
            .plan
            .lock()
            .map_err(|_| io::Error::from(ErrorKind::Other))?
            .sync_dir_error;
        if let Some(kind) = err {
            return Err(io::Error::from(kind));
        }
        self.inner.sync_dir(dir)
    }

    fn canonical_dir_path(&self, dir: &AnchoredDir) -> io::Result<PathBuf> {
        self.inner.canonical_dir_path(dir)
    }

    fn ancestor_identities(&self, dir: &AnchoredDir) -> io::Result<BTreeSet<FileIdentity>> {
        self.inner.ancestor_identities(dir)
    }

    fn inspect_protected_root(
        &self,
        path: &Path,
    ) -> Result<(PathBuf, FileIdentity), OutputPreflightError> {
        self.inner.inspect_protected_root(path)
    }

    fn symlink_stat_in_dir(&self, dir: &AnchoredDir, name: &OsStr) -> io::Result<EntryStat> {
        self.inner.symlink_stat_in_dir(dir, name)
    }

    fn create_private_dir_in_dir(&self, parent: &AnchoredDir, name: &OsStr) -> io::Result<()> {
        let err = self
            .plan
            .lock()
            .map_err(|_| io::Error::from(ErrorKind::Other))?
            .dir_create_error;
        if let Some(kind) = err {
            return Err(io::Error::from(kind));
        }
        self.inner.create_private_dir_in_dir(parent, name)
    }

    fn remove_dir_in_dir(
        &self,
        parent: &AnchoredDir,
        name: &OsStr,
        expected: FileIdentity,
    ) -> io::Result<()> {
        self.inner.remove_dir_in_dir(parent, name, expected)
    }

    fn create_private_stage_file(
        &self,
        dir: &AnchoredDir,
        name: &OsStr,
    ) -> io::Result<Box<dyn StageFile>> {
        {
            let mut guard = self
                .plan
                .lock()
                .map_err(|_| io::Error::from(ErrorKind::Other))?;
            guard.stage_create_calls += 1;
        }
        let inner = self.inner.create_private_stage_file(dir, name)?;
        Ok(Box::new(FaultInjectingStageFile {
            inner,
            plan: Arc::clone(&self.plan),
            written: 0,
            interrupted_used: false,
        }))
    }

    fn hard_link_in_dir(
        &self,
        dir: &AnchoredDir,
        stage_name: &OsStr,
        target_name: &OsStr,
    ) -> io::Result<()> {
        let err = {
            let mut guard = self
                .plan
                .lock()
                .map_err(|_| io::Error::from(ErrorKind::Other))?;
            guard.hard_link_calls += 1;
            guard.hard_link_error
        };
        if let Some(kind) = err {
            return Err(io::Error::from(kind));
        }
        self.inner.hard_link_in_dir(dir, stage_name, target_name)
    }

    fn unlink_file_in_dir(
        &self,
        dir: &AnchoredDir,
        name: &OsStr,
        expected: FileIdentity,
    ) -> io::Result<()> {
        let should_fail = {
            let mut guard = self
                .plan
                .lock()
                .map_err(|_| io::Error::from(ErrorKind::Other))?;
            guard.unlink_calls += 1;
            match (guard.unlink_fail_on_call, guard.unlink_error) {
                (Some(call), Some(kind)) if guard.unlink_calls == call => Some(kind),
                (None, Some(kind)) => Some(kind),
                _ => None,
            }
        };
        if let Some(kind) = should_fail {
            return Err(io::Error::from(kind));
        }
        self.inner.unlink_file_in_dir(dir, name, expected)
    }
}

#[derive(Default)]
struct WipeObservations {
    resets: Vec<(usize, bool)>,
    growths: Vec<(usize, usize, bool)>,
    drops: Vec<(usize, bool)>,
}

fn attach_wipe_observers(staged: &mut super::StagedOutput<'_>) -> Rc<RefCell<WipeObservations>> {
    let obs = Rc::new(RefCell::new(WipeObservations::default()));

    let drop_obs_ref = Rc::clone(&obs);
    let drop_observer: DropObserver = Box::new(move |bytes: &[u8]| {
        drop_obs_ref
            .borrow_mut()
            .drops
            .push((bytes.len(), bytes.iter().all(|b| *b == 0)));
    });

    let growth_obs_ref = Rc::clone(&obs);
    let growth_observer: GrowthObserver = Box::new(move |old: &[u8], old_len: usize| {
        growth_obs_ref
            .borrow_mut()
            .growths
            .push((old.len(), old_len, old.iter().all(|b| *b == 0)));
    });

    let reset_obs_ref = Rc::clone(&obs);
    let reset_observer: ResetObserver = Box::new(move |bytes: &[u8]| {
        reset_obs_ref
            .borrow_mut()
            .resets
            .push((bytes.len(), bytes.iter().all(|b| *b == 0)));
    });

    staged.set_staging_observers(
        Some(drop_observer),
        Some(growth_observer),
        Some(reset_observer),
    );
    obs
}

fn list_entry_names(dir: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

#[test]
fn t12_3_unsupported_platform_rejected_at_preflight_with_exit_2_and_no_writes()
-> Result<(), Box<dyn Error>> {
    let tree = TempTree::new()?;
    let src = tree.create_dir("src")?;
    let out_dir = tree.path("out_dir");
    let out_file = tree.path("report.json");

    let (backend, _) = FaultInjectingBackend::new(FaultPlan {
        unsupported_platform: true,
        ..FaultPlan::default()
    });

    let dir_err = OutputDirectory::preflight_with_backend(
        backend.clone(),
        &out_dir,
        &[src.as_path()],
        OutputDirectoryConfig::default(),
    )
    .err();
    assert_eq!(dir_err, Some(OutputPreflightError::UnsupportedPlatform));
    assert_eq!(OutputPreflightError::UnsupportedPlatform.exit_code(), 2);

    let file_err = ArtifactDestination::preflight_with_backend(
        backend,
        &out_file,
        &[src.as_path()],
        ArtifactOutputConfig::default(),
    )
    .err();
    assert_eq!(file_err, Some(OutputPreflightError::UnsupportedPlatform));

    assert!(!out_dir.exists());
    assert!(!out_file.exists());
    Ok(())
}

#[test]
fn t12_3_injected_write_failure_cleans_stage_wipes_memory_and_publishes_nothing()
-> Result<(), Box<dyn Error>> {
    let tree = TempTree::new()?;
    let src = tree.create_dir("src")?;
    let out_dir = tree.path("out");

    let (backend, plan) = FaultInjectingBackend::new(FaultPlan {
        write_fail_after_bytes: Some((5, ErrorKind::StorageFull)),
        ..FaultPlan::default()
    });

    let preflight = OutputDirectory::preflight_with_backend(
        backend,
        &out_dir,
        &[src.as_path()],
        OutputDirectoryConfig::default(),
    )?;
    let mut dir = preflight.create()?;

    let mut staged = dir.begin_stage("00001.txt")?;
    let obs = attach_wipe_observers(&mut staged);
    staged.write_staged(b"SYNTHETIC_SECRET_PAYLOAD_01")?;
    staged.write_staged(b"_MORE_DATA_FORCING_GROWTH")?;
    let expected_len = staged.staged_len();

    let err = match staged.publish() {
        Ok(_) => return Err("expected write failure".into()),
        Err(err) => err,
    };

    assert_eq!(err.exit_code(), 4);
    assert_eq!(
        err.kind(),
        OutputRuntimeErrorKind::WriteFailed(ErrorKind::StorageFull)
    );
    assert!(!err.is_committed());
    assert_eq!(err.committed_state(), CommittedState::NotCommitted);
    assert_eq!(err.cleanup_error(), None);
    assert_eq!(dir.published_count(), 0);
    assert!(list_entry_names(&out_dir)?.is_empty());

    let guard = plan.lock().map_err(|_| "lock poisoned")?;
    assert_eq!(guard.hard_link_calls, 0);
    assert_eq!(guard.unlink_calls, 1);
    drop(guard);

    let obs = obs.borrow();
    assert!(
        obs.resets
            .iter()
            .any(|&(len, zeroed)| len == expected_len && zeroed)
    );
    assert!(!obs.growths.is_empty());
    assert!(obs.growths.iter().all(|&(_, _, zeroed)| zeroed));
    assert!(!obs.drops.is_empty());
    assert!(obs.drops.iter().all(|&(_, zeroed)| zeroed));
    Ok(())
}

#[test]
fn t12_3_write_interrupted_recovers_and_publishes_exact_bytes() -> Result<(), Box<dyn Error>> {
    let tree = TempTree::new()?;
    let src = tree.create_dir("src")?;
    let out_file = tree.path("scan.json");

    let (backend, _) = FaultInjectingBackend::new(FaultPlan {
        write_interrupted_once: true,
        ..FaultPlan::default()
    });

    let mut artifact = ArtifactDestination::preflight_with_backend(
        backend,
        &out_file,
        &[src.as_path()],
        ArtifactOutputConfig::default(),
    )?;

    let payload = b"{\"status\":\"complete\"}";
    let published = artifact.stage_and_publish(payload)?;
    assert_eq!(published.bytes_written(), payload.len());
    let expected_digest: [u8; 32] = Sha256::digest(payload).into();
    assert_eq!(published.sha256(), &expected_digest);
    assert_eq!(fs::read(&out_file)?, payload);
    assert!(artifact.is_committed());
    Ok(())
}

#[test]
fn t12_3_injected_flush_and_sync_failures_clean_stage_and_wipe_memory() -> Result<(), Box<dyn Error>>
{
    for (case, flush_error, sync_file_error) in [
        ("flush", Some(ErrorKind::BrokenPipe), None),
        ("sync", None, Some(ErrorKind::StorageFull)),
    ] {
        let tree = TempTree::new()?;
        let src = tree.create_dir("src")?;
        let out_file = tree.path("artifact.json");

        let (backend, plan) = FaultInjectingBackend::new(FaultPlan {
            flush_error,
            sync_file_error,
            ..FaultPlan::default()
        });

        let mut artifact = ArtifactDestination::preflight_with_backend(
            backend,
            &out_file,
            &[src.as_path()],
            ArtifactOutputConfig::default(),
        )?;

        let mut staged = artifact.begin_stage()?;
        let obs = attach_wipe_observers(&mut staged);
        staged.write_staged(b"SYNTHETIC_FLUSH_FAIL_BUFFER")?;
        let len = staged.staged_len();

        let err = match staged.publish() {
            Ok(_) => return Err(format!("case={case}: expected flush/sync failure").into()),
            Err(err) => err,
        };

        let expected_kind = flush_error.or(sync_file_error).unwrap_or(ErrorKind::Other);
        assert_eq!(err.exit_code(), 4, "case={case}");
        assert_eq!(
            err.kind(),
            OutputRuntimeErrorKind::FlushFailed(expected_kind),
            "case={case}"
        );
        assert!(!err.is_committed(), "case={case}");
        assert_eq!(err.cleanup_error(), None, "case={case}");
        assert!(!artifact.is_committed(), "case={case}");
        assert!(!out_file.exists(), "case={case}");
        assert_eq!(
            list_entry_names(&tree.root)?,
            vec!["src".to_string()],
            "case={case}"
        );

        let guard = plan.lock().map_err(|_| "lock poisoned")?;
        assert_eq!(guard.hard_link_calls, 0, "case={case}");
        assert_eq!(guard.unlink_calls, 1, "case={case}");
        drop(guard);

        let obs = obs.borrow();
        assert!(
            obs.resets
                .iter()
                .any(|&(seen, zeroed)| seen == len && zeroed),
            "case={case}"
        );
        assert!(obs.drops.iter().all(|&(_, zeroed)| zeroed), "case={case}");
    }
    Ok(())
}

#[test]
fn t12_3_injected_publication_failure_cleans_stage_wipes_memory_and_preserves_target()
-> Result<(), Box<dyn Error>> {
    for (injected, expected_kind) in [
        (
            ErrorKind::AlreadyExists,
            OutputRuntimeErrorKind::DestinationChanged,
        ),
        (
            ErrorKind::PermissionDenied,
            OutputRuntimeErrorKind::PublicationFailed(ErrorKind::PermissionDenied),
        ),
    ] {
        let tree = TempTree::new()?;
        let src = tree.create_dir("src")?;
        let out_dir = tree.path("out");

        let (backend, plan) = FaultInjectingBackend::new(FaultPlan {
            hard_link_error: Some(injected),
            ..FaultPlan::default()
        });

        let preflight = OutputDirectory::preflight_with_backend(
            backend,
            &out_dir,
            &[src.as_path()],
            OutputDirectoryConfig::default(),
        )?;
        let mut dir = preflight.create()?;

        let mut staged = dir.begin_stage("00001.txt")?;
        let obs = attach_wipe_observers(&mut staged);
        staged.write_staged(b"SYNTHETIC_PUB_FAIL_BYTES")?;
        let len = staged.staged_len();

        let err = match staged.publish() {
            Ok(_) => return Err("expected publication failure".into()),
            Err(err) => err,
        };

        assert_eq!(err.exit_code(), 4);
        assert_eq!(err.kind(), expected_kind);
        assert!(!err.is_committed());
        assert_eq!(err.cleanup_error(), None);
        assert_eq!(dir.published_count(), 0);
        assert!(!dir.has_committed("00001.txt"));
        assert!(list_entry_names(&out_dir)?.is_empty());

        let guard = plan.lock().map_err(|_| "lock poisoned")?;
        assert_eq!(guard.hard_link_calls, 1);
        assert_eq!(guard.unlink_calls, 1);
        drop(guard);

        let obs = obs.borrow();
        assert!(
            obs.resets
                .iter()
                .any(|&(seen, zeroed)| seen == len && zeroed)
        );
        assert!(obs.drops.iter().all(|&(_, zeroed)| zeroed));
    }
    Ok(())
}

#[test]
fn t12_3_post_publication_cleanup_failure_retains_committed_output_reports_committed_and_blocks_republish()
-> Result<(), Box<dyn Error>> {
    let tree = TempTree::new()?;
    let src = tree.create_dir("src")?;
    let out_dir = tree.path("out");
    let preexisting = tree.write("keep.txt", b"PREEXISTING_UNTOUCHED")?;

    let (backend, _plan) = FaultInjectingBackend::new(FaultPlan {
        unlink_error: Some(ErrorKind::PermissionDenied),
        ..FaultPlan::default()
    });

    let preflight = OutputDirectory::preflight_with_backend(
        backend,
        &out_dir,
        &[src.as_path()],
        OutputDirectoryConfig::default(),
    )?;
    let mut dir = preflight.create()?;

    let payload = b"COMMITTED_SANITIZED_BYTES";
    let expected_digest: [u8; 32] = Sha256::digest(payload).into();
    let mut staged = dir.begin_stage("00001.txt")?;
    let obs = attach_wipe_observers(&mut staged);
    staged.write_staged(payload)?;

    let err = match staged.publish() {
        Ok(_) => return Err("expected post-publication cleanup failure".into()),
        Err(err) => err,
    };

    // Operational failure (4) with explicit committed-state indicator!
    assert_eq!(err.exit_code(), 4);
    assert_eq!(
        err.kind(),
        OutputRuntimeErrorKind::CleanupFailed(ErrorKind::PermissionDenied)
    );
    assert!(err.is_committed());
    assert_eq!(err.cleanup_error(), Some(ErrorKind::PermissionDenied));
    let Some(receipt) = err.committed_receipt() else {
        return Err("expected committed receipt".into());
    };
    assert_eq!(receipt.bytes_written(), payload.len());
    assert_eq!(receipt.sha256(), &expected_digest);
    assert!(!format!("{err:?}").contains(&receipt.sha256_hex()));

    // Committed output MUST remain intact on disk with mode 0600!
    let target_path = out_dir.join("00001.txt");
    assert_eq!(fs::read(&target_path)?, payload);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::symlink_metadata(&target_path)?.mode() & 0o7777, 0o600);
    }

    // Staging memory was wiped even though stage unlink failed.
    let obs = obs.borrow();
    assert!(
        obs.resets
            .iter()
            .any(|&(len, zeroed)| len == payload.len() && zeroed)
    );
    assert!(obs.drops.iter().all(|&(_, zeroed)| zeroed));

    // Directory records the commit and refuses republishing to the same name.
    assert_eq!(dir.published_count(), 1);
    assert!(dir.has_committed("00001.txt"));
    let republish_err = match dir.begin_stage("00001.txt") {
        Ok(_) => return Err("expected duplicate rejection".into()),
        Err(err) => err,
    };
    assert_eq!(republish_err.exit_code(), 4);
    assert_eq!(
        republish_err.kind(),
        OutputRuntimeErrorKind::DuplicateFileName
    );
    assert_eq!(fs::read(&target_path)?, payload);
    assert_eq!(fs::read(&preexisting)?, b"PREEXISTING_UNTOUCHED");
    Ok(())
}

#[test]
fn t12_3_artifact_post_publication_cleanup_failure_retains_output_and_blocks_republish()
-> Result<(), Box<dyn Error>> {
    let tree = TempTree::new()?;
    let src = tree.create_dir("src")?;
    let artifact_path = tree.path("scan.json");

    let (backend, _) = FaultInjectingBackend::new(FaultPlan {
        unlink_error: Some(ErrorKind::PermissionDenied),
        ..FaultPlan::default()
    });

    let mut dest = ArtifactDestination::preflight_with_backend(
        backend,
        &artifact_path,
        &[src.as_path()],
        ArtifactOutputConfig::default(),
    )?;

    let payload = b"{\"kind\":\"scan_inventory\"}";
    let err = match dest.stage_and_publish(payload) {
        Ok(_) => return Err("expected cleanup failure".into()),
        Err(err) => err,
    };

    assert_eq!(err.exit_code(), 4);
    assert_eq!(
        err.kind(),
        OutputRuntimeErrorKind::CleanupFailed(ErrorKind::PermissionDenied)
    );
    assert!(err.is_committed());
    assert!(dest.is_committed());
    assert_eq!(fs::read(&artifact_path)?, payload);

    // Attempting to republish the same ArtifactDestination is rejected without touching output.
    let republish = match dest.begin_stage() {
        Ok(_) => return Err("expected AlreadyCommitted".into()),
        Err(err) => err,
    };
    assert_eq!(republish.exit_code(), 4);
    assert_eq!(republish.kind(), OutputRuntimeErrorKind::AlreadyCommitted);
    assert!(republish.is_committed());
    assert_eq!(fs::read(&artifact_path)?, payload);
    Ok(())
}

#[test]
fn t12_3_post_publication_dir_sync_failure_reports_committed_state() -> Result<(), Box<dyn Error>> {
    let tree = TempTree::new()?;
    let src = tree.create_dir("src")?;
    let artifact_path = tree.path("manifest.json");

    let (backend, _) = FaultInjectingBackend::new(FaultPlan {
        sync_dir_error: Some(ErrorKind::Other),
        ..FaultPlan::default()
    });

    let mut dest = ArtifactDestination::preflight_with_backend(
        backend,
        &artifact_path,
        &[src.as_path()],
        ArtifactOutputConfig::default(),
    )?;

    let payload = b"{\"kind\":\"processed_inventory\"}";
    let err = match dest.stage_and_publish(payload) {
        Ok(_) => return Err("expected dir sync failure".into()),
        Err(err) => err,
    };

    assert_eq!(err.exit_code(), 4);
    assert_eq!(
        err.kind(),
        OutputRuntimeErrorKind::FlushFailed(ErrorKind::Other)
    );
    assert!(err.is_committed());
    assert_eq!(err.cleanup_error(), None);
    assert_eq!(fs::read(&artifact_path)?, payload);
    assert_eq!(
        list_entry_names(&tree.root)?,
        vec!["manifest.json".to_string(), "src".to_string()]
    );
    Ok(())
}

#[test]
fn t12_3_permission_enforcement_mismatch_at_dir_and_file_creation_cleans_up_without_chmod()
-> Result<(), Box<dyn Error>> {
    // Case 1: Newly created directory has unexpected mode 0755 -> removed and rejected with 4.
    let tree_dir = TempTree::new()?;
    let src_dir = tree_dir.create_dir("src")?;
    let out_dir = tree_dir.path("out");

    let (backend_dir, _) = FaultInjectingBackend::new(FaultPlan {
        dir_stat_override_mode: Some(0o755),
        ..FaultPlan::default()
    });
    let preflight = OutputDirectory::preflight_with_backend(
        backend_dir,
        &out_dir,
        &[src_dir.as_path()],
        OutputDirectoryConfig::default(),
    )?;
    let err = match preflight.create() {
        Ok(_) => return Err("expected permission enforcement failure on dir".into()),
        Err(err) => err,
    };
    assert_eq!(err.exit_code(), 4);
    assert_eq!(
        err.kind(),
        OutputRuntimeErrorKind::PermissionEnforcementFailed
    );
    assert!(!err.is_committed());
    assert!(!out_dir.exists());

    // Case 2: Newly created stage file has unexpected mode 0644 -> unlinked and rejected with 4.
    let tree_file = TempTree::new()?;
    let src_file = tree_file.create_dir("src")?;
    let artifact_path = tree_file.path("scan.json");

    let (backend_file, plan_file) = FaultInjectingBackend::new(FaultPlan {
        stage_stat_override_mode: Some(0o644),
        ..FaultPlan::default()
    });
    let mut dest = ArtifactDestination::preflight_with_backend(
        backend_file,
        &artifact_path,
        &[src_file.as_path()],
        ArtifactOutputConfig::default(),
    )?;
    let err = match dest.begin_stage() {
        Ok(_) => return Err("expected permission enforcement failure on stage file".into()),
        Err(err) => err,
    };
    assert_eq!(err.exit_code(), 4);
    assert_eq!(
        err.kind(),
        OutputRuntimeErrorKind::PermissionEnforcementFailed
    );
    assert!(!err.is_committed());
    assert!(!artifact_path.exists());
    assert_eq!(list_entry_names(&tree_file.root)?, vec!["src".to_string()]);
    let guard = plan_file.lock().map_err(|_| "lock poisoned")?;
    assert_eq!(guard.unlink_calls, 1);
    Ok(())
}

#[test]
fn t12_3_wipe_hooks_confirm_memory_wiped_on_publish_abort_and_abandoned_drop()
-> Result<(), Box<dyn Error>> {
    let tree = TempTree::new()?;
    let src = tree.create_dir("src")?;
    let out_dir = tree.path("out");

    let mut dir =
        OutputDirectory::preflight(&out_dir, &[src.as_path()], OutputDirectoryConfig::default())?
            .create()?;

    // 1. Publish path (including buffer growth)
    let obs_pub = {
        let mut staged = dir.begin_stage("00001.txt")?;
        let obs = attach_wipe_observers(&mut staged);
        staged.write_staged(b"SYNTHETIC_CHUNK_1")?;
        staged.write_staged(b"_SYNTHETIC_CHUNK_2_FOR_GROWTH")?;
        let published = staged.publish()?;
        assert_eq!(published.bytes_written(), 46);
        obs
    };
    {
        let obs = obs_pub.borrow();
        assert!(obs.resets.iter().any(|&(len, zeroed)| len == 46 && zeroed));
        assert!(!obs.growths.is_empty());
        assert!(obs.growths.iter().all(|&(_, _, zeroed)| zeroed));
        assert!(!obs.drops.is_empty());
        assert!(obs.drops.iter().all(|&(_, zeroed)| zeroed));
    }

    // 2. Explicit abort path
    let obs_abort = {
        let mut staged = dir.begin_stage("00002.txt")?;
        let obs = attach_wipe_observers(&mut staged);
        staged.write_staged(b"WITHHELD_SYNTHETIC_SECRET")?;
        staged.abort()?;
        obs
    };
    {
        let obs = obs_abort.borrow();
        assert!(obs.resets.iter().any(|&(len, zeroed)| len == 25 && zeroed));
        assert!(obs.drops.iter().all(|&(_, zeroed)| zeroed));
    }
    assert!(!out_dir.join("00002.txt").exists());

    // 3. Abandoned stage (early return / drop without publish or abort)
    let obs_drop = {
        let mut staged = dir.begin_stage("00003.txt")?;
        let obs = attach_wipe_observers(&mut staged);
        staged.write_staged(b"ABANDONED_STAGE_BUFFER")?;
        obs
    };
    {
        let obs = obs_drop.borrow();
        assert!(obs.resets.iter().any(|&(len, zeroed)| len == 22 && zeroed));
        assert!(obs.drops.iter().all(|&(_, zeroed)| zeroed));
    }
    assert!(!out_dir.join("00003.txt").exists());
    assert_eq!(list_entry_names(&out_dir)?, vec!["00001.txt".to_string()]);
    Ok(())
}

#[test]
fn t12_3_abort_cleanup_failure_still_wipes_memory_and_reports_operational_failure()
-> Result<(), Box<dyn Error>> {
    let tree = TempTree::new()?;
    let src = tree.create_dir("src")?;
    let out_dir = tree.path("out");

    let (backend, _) = FaultInjectingBackend::new(FaultPlan {
        unlink_error: Some(ErrorKind::PermissionDenied),
        ..FaultPlan::default()
    });
    let mut dir = OutputDirectory::preflight_with_backend(
        backend,
        &out_dir,
        &[src.as_path()],
        OutputDirectoryConfig::default(),
    )?
    .create()?;

    let mut staged = dir.begin_stage("00001.txt")?;
    let obs = attach_wipe_observers(&mut staged);
    staged.write_staged(b"ABORT_CLEANUP_FAILURE_DATA")?;

    let err = match staged.abort() {
        Ok(()) => return Err("expected abort cleanup failure".into()),
        Err(err) => err,
    };

    assert_eq!(err.exit_code(), 4);
    assert_eq!(
        err.kind(),
        OutputRuntimeErrorKind::CleanupFailed(ErrorKind::PermissionDenied)
    );
    assert!(!err.is_committed());
    assert!(!out_dir.join("00001.txt").exists());

    let obs = obs.borrow();
    assert!(obs.resets.iter().any(|&(len, zeroed)| len == 26 && zeroed));
    assert!(obs.drops.iter().all(|&(_, zeroed)| zeroed));
    Ok(())
}
