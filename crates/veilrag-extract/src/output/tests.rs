#![cfg(all(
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
    AnchoredDir, CreatedStage, CreationError, EntryStat, FileIdentity, OutputBackend,
    PlatformContext, StageFile, SystemOutputBackend, WalkError,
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
    dir_open_child_error: Option<WalkError>,
    dir_stat_error: Option<ErrorKind>,
    canonical_path_error: Option<ErrorKind>,
    canonical_path_fail_on_call: Option<usize>,
    canonical_path_calls: usize,
    dir_identity_override: Option<FileIdentity>,
    ancestor_identities_extra: Option<FileIdentity>,
    remove_dir_error: Option<ErrorKind>,
    swap_created_dir_on_open: bool,
    dir_stat_override_mode: Option<u32>,
    stage_stat_error: Option<ErrorKind>,
    stage_stat_override_mode: Option<u32>,
    replace_stage_after_create: bool,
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
        let (stat_error, override_mode) = {
            let guard = self
                .plan
                .lock()
                .map_err(|_| io::Error::from(ErrorKind::Other))?;
            (guard.stage_stat_error, guard.stage_stat_override_mode)
        };
        if let Some(kind) = stat_error {
            return Err(kind.into());
        }
        let mut stat = self.inner.stat()?;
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
        let (error, swap) = {
            let mut guard = self
                .plan
                .lock()
                .map_err(|_| WalkError::Io(ErrorKind::Other))?;
            (
                guard.dir_open_child_error,
                std::mem::take(&mut guard.swap_created_dir_on_open),
            )
        };
        if swap {
            let parent_path = self
                .inner
                .canonical_dir_path(parent)
                .map_err(|err| WalkError::Io(err.kind()))?;
            let created_path = parent_path.join(name);
            let mut moved_name = name.to_os_string();
            moved_name.push("-moved");
            let moved_path = parent_path.join(moved_name);
            fs::rename(&created_path, &moved_path).map_err(|err| WalkError::Io(err.kind()))?;
            fs::create_dir(&created_path).map_err(|err| WalkError::Io(err.kind()))?;
        }
        if let Some(error) = error {
            return Err(error);
        }
        self.inner.open_child_dir(parent, name)
    }

    fn verify_dir_anchor(&self, dir: &AnchoredDir) -> io::Result<()> {
        self.inner.verify_dir_anchor(dir)
    }

    fn dir_identity(&self, dir: &AnchoredDir) -> FileIdentity {
        self.plan
            .lock()
            .ok()
            .and_then(|guard| guard.dir_identity_override)
            .unwrap_or_else(|| self.inner.dir_identity(dir))
    }

    fn dir_stat(&self, dir: &AnchoredDir) -> io::Result<EntryStat> {
        let (stat_error, override_mode) = {
            let guard = self
                .plan
                .lock()
                .map_err(|_| io::Error::from(ErrorKind::Other))?;
            (guard.dir_stat_error, guard.dir_stat_override_mode)
        };
        if let Some(kind) = stat_error {
            return Err(kind.into());
        }
        let mut stat = self.inner.dir_stat(dir)?;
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
        let should_fail = {
            let mut guard = self
                .plan
                .lock()
                .map_err(|_| io::Error::from(ErrorKind::Other))?;
            guard.canonical_path_calls += 1;
            let call = guard.canonical_path_calls;
            guard.canonical_path_error.is_some()
                && guard
                    .canonical_path_fail_on_call
                    .is_none_or(|target| target == call)
        };
        if should_fail {
            let kind = self
                .plan
                .lock()
                .map_err(|_| io::Error::from(ErrorKind::Other))?
                .canonical_path_error
                .unwrap_or(ErrorKind::Other);
            return Err(kind.into());
        }
        self.inner.canonical_dir_path(dir)
    }

    fn ancestor_identities(&self, dir: &AnchoredDir) -> io::Result<BTreeSet<FileIdentity>> {
        let mut identities = self.inner.ancestor_identities(dir)?;
        let extra = self
            .plan
            .lock()
            .map_err(|_| io::Error::from(ErrorKind::Other))?
            .ancestor_identities_extra;
        if let Some(identity) = extra {
            identities.insert(identity);
        }
        Ok(identities)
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

    fn create_private_dir_in_dir(
        &self,
        parent: &AnchoredDir,
        name: &OsStr,
    ) -> Result<FileIdentity, CreationError> {
        let err = self
            .plan
            .lock()
            .map_err(|_| CreationError::not_created(ErrorKind::Other))?
            .dir_create_error;
        if let Some(kind) = err {
            return Err(CreationError::not_created(kind));
        }
        self.inner.create_private_dir_in_dir(parent, name)
    }

    fn remove_dir_in_dir(
        &self,
        parent: &AnchoredDir,
        name: &OsStr,
        expected: FileIdentity,
    ) -> io::Result<()> {
        let error = self
            .plan
            .lock()
            .map_err(|_| io::Error::from(ErrorKind::Other))?
            .remove_dir_error;
        if let Some(kind) = error {
            return Err(kind.into());
        }
        self.inner.remove_dir_in_dir(parent, name, expected)
    }

    fn create_private_stage_file(
        &self,
        dir: &AnchoredDir,
        name: &OsStr,
    ) -> Result<CreatedStage, CreationError> {
        let replace = {
            let mut guard = self
                .plan
                .lock()
                .map_err(|_| CreationError::not_created(ErrorKind::Other))?;
            guard.stage_create_calls += 1;
            std::mem::take(&mut guard.replace_stage_after_create)
        };
        let CreatedStage {
            file: inner_file,
            identity,
        } = self.inner.create_private_stage_file(dir, name)?;
        if replace {
            self.inner
                .unlink_file_in_dir(dir, name, identity)
                .map_err(|err| CreationError::created_unverified(err.kind()))?;
            let replacement = self
                .inner
                .create_private_stage_file(dir, name)
                .map_err(|err| CreationError::created_unverified(err.kind))?;
            drop(replacement.file);
        }
        Ok(CreatedStage {
            file: Box::new(FaultInjectingStageFile {
                inner: inner_file,
                plan: Arc::clone(&self.plan),
                written: 0,
                interrupted_used: false,
            }),
            identity,
        })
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

#[test]
fn t12_3_directory_creation_early_failures_remove_owned_directory() -> Result<(), Box<dyn Error>> {
    let cases = [
        (
            "child_open_permission",
            FaultPlan {
                dir_open_child_error: Some(WalkError::PermissionDenied),
                ..FaultPlan::default()
            },
            OutputRuntimeErrorKind::DirectoryCreateFailed(ErrorKind::PermissionDenied),
        ),
        (
            "child_open_missing",
            FaultPlan {
                dir_open_child_error: Some(WalkError::NotFound),
                ..FaultPlan::default()
            },
            OutputRuntimeErrorKind::DestinationChanged,
        ),
        (
            "dir_stat_error",
            FaultPlan {
                dir_stat_error: Some(ErrorKind::Other),
                ..FaultPlan::default()
            },
            OutputRuntimeErrorKind::AnchorUnavailable,
        ),
        (
            "canonical_path_error",
            FaultPlan {
                canonical_path_error: Some(ErrorKind::Other),
                canonical_path_fail_on_call: Some(2),
                ..FaultPlan::default()
            },
            OutputRuntimeErrorKind::AnchorUnavailable,
        ),
    ];

    for (case, plan, expected_kind) in cases {
        let tree = TempTree::new()?;
        let src = tree.create_dir("src")?;
        let out_dir = tree.path("out");
        let (backend, _) = FaultInjectingBackend::new(plan);
        let preflight = OutputDirectory::preflight_with_backend(
            backend,
            &out_dir,
            &[src.as_path()],
            OutputDirectoryConfig::default(),
        )?;
        let err = match preflight.create() {
            Ok(_) => return Err(format!("case={case}: expected create failure").into()),
            Err(err) => err,
        };
        assert_eq!(err.exit_code(), 4, "case={case}");
        assert_eq!(err.kind(), expected_kind, "case={case}");
        assert_eq!(err.cleanup_error(), None, "case={case}");
        assert!(!err.is_committed(), "case={case}");
        assert!(!out_dir.exists(), "case={case}");
        assert_eq!(
            list_entry_names(&tree.root)?,
            vec!["src".to_string()],
            "case={case}"
        );
    }
    Ok(())
}

#[test]
fn t12_3_directory_creation_cleanup_failure_and_replacement_are_reported_without_unlinking()
-> Result<(), Box<dyn Error>> {
    // Cleanup failure leaves the owned empty 0700 directory and reports the
    // secondary cleanup error with the primary creation failure.
    let tree = TempTree::new()?;
    let src = tree.create_dir("src")?;
    let out_dir = tree.path("out");
    let (backend, _) = FaultInjectingBackend::new(FaultPlan {
        dir_open_child_error: Some(WalkError::PermissionDenied),
        remove_dir_error: Some(ErrorKind::PermissionDenied),
        ..FaultPlan::default()
    });
    let preflight = OutputDirectory::preflight_with_backend(
        backend,
        &out_dir,
        &[src.as_path()],
        OutputDirectoryConfig::default(),
    )?;
    let err = match preflight.create() {
        Ok(_) => return Err("expected directory create failure".into()),
        Err(err) => err,
    };
    assert_eq!(err.exit_code(), 4);
    assert_eq!(
        err.kind(),
        OutputRuntimeErrorKind::DirectoryCreateFailed(ErrorKind::PermissionDenied)
    );
    assert_eq!(err.cleanup_error(), Some(ErrorKind::PermissionDenied));
    assert!(!err.is_committed());
    assert!(out_dir.is_dir());
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::symlink_metadata(&out_dir)?.mode() & 0o7777, 0o700);
    }
    assert_eq!(
        list_entry_names(&tree.root)?,
        vec!["out".to_string(), "src".to_string()]
    );

    // A replacement directory swapped in before open verification is never
    // unlinked during cleanup, and the unresolved ownership is reported.
    for (case, open_error, expected_kind) in [
        (
            "swap_open_ok",
            None,
            OutputRuntimeErrorKind::DestinationChanged,
        ),
        (
            "swap_open_error",
            Some(WalkError::PermissionDenied),
            OutputRuntimeErrorKind::DirectoryCreateFailed(ErrorKind::PermissionDenied),
        ),
    ] {
        let tree = TempTree::new()?;
        let src = tree.create_dir("src")?;
        let out_dir = tree.path("out");
        let moved_dir = tree.path("out-moved");
        let (backend, _) = FaultInjectingBackend::new(FaultPlan {
            swap_created_dir_on_open: true,
            dir_open_child_error: open_error,
            ..FaultPlan::default()
        });
        let preflight = OutputDirectory::preflight_with_backend(
            backend,
            &out_dir,
            &[src.as_path()],
            OutputDirectoryConfig::default(),
        )?;
        let err = match preflight.create() {
            Ok(_) => return Err(format!("case={case}: expected create failure").into()),
            Err(err) => err,
        };
        assert_eq!(err.exit_code(), 4, "case={case}");
        assert_eq!(err.kind(), expected_kind, "case={case}");
        assert_eq!(err.cleanup_error(), Some(ErrorKind::Other), "case={case}");
        assert!(!err.is_committed(), "case={case}");
        assert!(out_dir.is_dir(), "case={case}: replacement must remain");
        assert!(moved_dir.is_dir(), "case={case}: moved original remains");
        assert_eq!(
            list_entry_names(&tree.root)?,
            vec![
                "out".to_string(),
                "out-moved".to_string(),
                "src".to_string()
            ],
            "case={case}"
        );
    }
    Ok(())
}

#[test]
fn t12_3_initial_stage_stat_failure_cleans_owned_temp_or_reports_unverified_cleanup()
-> Result<(), Box<dyn Error>> {
    // Initial stat failure still removes the owned 0600 staging file.
    let tree = TempTree::new()?;
    let src = tree.create_dir("src")?;
    let out_dir = tree.path("out");
    let (backend, plan) = FaultInjectingBackend::new(FaultPlan {
        stage_stat_error: Some(ErrorKind::PermissionDenied),
        ..FaultPlan::default()
    });
    let mut dir = OutputDirectory::preflight_with_backend(
        backend,
        &out_dir,
        &[src.as_path()],
        OutputDirectoryConfig::default(),
    )?
    .create()?;
    let err = match dir.begin_stage("00001.txt") {
        Ok(_) => return Err("expected initial stage stat failure".into()),
        Err(err) => err,
    };
    assert_eq!(err.exit_code(), 4);
    assert_eq!(
        err.kind(),
        OutputRuntimeErrorKind::StageCreateFailed(ErrorKind::PermissionDenied)
    );
    assert_eq!(err.cleanup_error(), None);
    assert!(!err.is_committed());
    assert!(list_entry_names(&out_dir)?.is_empty());
    assert!(!out_dir.join("00001.txt").exists());
    let guard = plan.lock().map_err(|_| "lock poisoned")?;
    assert_eq!(guard.unlink_calls, 1);
    drop(guard);

    // Cleanup failure leaves only the empty 0600 temp and reports the secondary
    // cleanup error.
    let tree = TempTree::new()?;
    let src = tree.create_dir("src")?;
    let out_dir = tree.path("out");
    let (backend, _) = FaultInjectingBackend::new(FaultPlan {
        stage_stat_error: Some(ErrorKind::PermissionDenied),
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
    let err = match dir.begin_stage("00001.txt") {
        Ok(_) => return Err("expected initial stage stat failure".into()),
        Err(err) => err,
    };
    assert_eq!(err.exit_code(), 4);
    assert_eq!(
        err.kind(),
        OutputRuntimeErrorKind::StageCreateFailed(ErrorKind::PermissionDenied)
    );
    assert_eq!(err.cleanup_error(), Some(ErrorKind::PermissionDenied));
    let entries = list_entry_names(&out_dir)?;
    assert_eq!(entries.len(), 1);
    assert!(entries[0].starts_with(".veilrag-stage-"));
    let temp_path = out_dir.join(&entries[0]);
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(&temp_path)?;
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert_eq!(meta.len(), 0);
    }

    // A replacement staging entry is never unlinked by identity-based cleanup.
    let tree = TempTree::new()?;
    let src = tree.create_dir("src")?;
    let out_dir = tree.path("out");
    let (backend, _) = FaultInjectingBackend::new(FaultPlan {
        stage_stat_error: Some(ErrorKind::PermissionDenied),
        replace_stage_after_create: true,
        ..FaultPlan::default()
    });
    let mut dir = OutputDirectory::preflight_with_backend(
        backend,
        &out_dir,
        &[src.as_path()],
        OutputDirectoryConfig::default(),
    )?
    .create()?;
    let err = match dir.begin_stage("00001.txt") {
        Ok(_) => return Err("expected initial stage stat failure".into()),
        Err(err) => err,
    };
    assert_eq!(err.exit_code(), 4);
    assert_eq!(
        err.kind(),
        OutputRuntimeErrorKind::StageCreateFailed(ErrorKind::PermissionDenied)
    );
    assert_eq!(err.cleanup_error(), Some(ErrorKind::Other));
    let entries = list_entry_names(&out_dir)?;
    assert_eq!(entries.len(), 1);
    assert!(entries[0].starts_with(".veilrag-stage-"));
    assert!(out_dir.join(&entries[0]).is_file());
    assert!(!out_dir.join("00001.txt").exists());
    Ok(())
}

#[test]
fn t12_3_destination_disjointness_checks_anchored_identity_aliases() -> Result<(), Box<dyn Error>> {
    // Two different canonical parent paths that resolve to the same directory
    // identity collide when planning the same final entry name, while distinct
    // sibling names remain allowed.
    let tree = TempTree::new()?;
    let src = tree.create_dir("src")?;
    let parent_a = tree.create_dir("parent_a")?;
    let parent_b = tree.create_dir("parent_b")?;
    let synthetic_parent = FileIdentity {
        dev: 99,
        ino: 9_999,
    };
    let (backend, _) = FaultInjectingBackend::new(FaultPlan {
        dir_identity_override: Some(synthetic_parent),
        ..FaultPlan::default()
    });
    let preflight_dir = OutputDirectory::preflight_with_backend(
        backend.clone(),
        &parent_a.join("out"),
        &[src.as_path()],
        OutputDirectoryConfig::default(),
    )?;
    let alias_collision = ArtifactDestination::preflight_with_backend(
        backend.clone(),
        &parent_b.join("out"),
        &[src.as_path()],
        ArtifactOutputConfig::default(),
    )?;
    assert_eq!(
        alias_collision.ensure_disjoint_from_preflighted_dir(&preflight_dir),
        Err(OutputPreflightError::OverlappingDestination)
    );
    let sibling_artifact = ArtifactDestination::preflight_with_backend(
        backend,
        &parent_b.join("manifest.json"),
        &[src.as_path()],
        ArtifactOutputConfig::default(),
    )?;
    assert_eq!(
        sibling_artifact.ensure_disjoint_from_preflighted_dir(&preflight_dir),
        Ok(())
    );

    // An artifact whose parent ancestry contains the created output directory
    // identity is rejected even when canonical paths differ.
    let tree = TempTree::new()?;
    let src = tree.create_dir("src")?;
    let out_dir_path = tree.path("out");
    let other_parent = tree.create_dir("other_parent")?;
    let (backend, plan) = FaultInjectingBackend::new(FaultPlan::default());
    let out_dir = OutputDirectory::preflight_with_backend(
        backend.clone(),
        &out_dir_path,
        &[src.as_path()],
        OutputDirectoryConfig::default(),
    )?
    .create()?;
    let output_identity = out_dir.dir.identity();
    let artifact = ArtifactDestination::preflight_with_backend(
        backend,
        &other_parent.join("manifest.json"),
        &[src.as_path()],
        ArtifactOutputConfig::default(),
    )?;
    assert_eq!(artifact.ensure_disjoint_from_output_dir(&out_dir), Ok(()));
    {
        let mut guard = plan.lock().map_err(|_| "lock poisoned")?;
        guard.ancestor_identities_extra = Some(output_identity);
    }
    assert_eq!(
        artifact.ensure_disjoint_from_output_dir(&out_dir),
        Err(OutputPreflightError::OverlappingDestination)
    );
    Ok(())
}
