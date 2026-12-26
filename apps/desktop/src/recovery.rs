//! Separate crash-recovery copies. This module never receives a user project path.
use eframe::egui;
use netlab_project_format::{Opened, Project};
use netlab_topology::lease_hints::LeaseHints;
use std::{
    fs,
    path::{Path, PathBuf},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const INTERVAL: Duration = Duration::from_secs(30);
const MAX_CANDIDATES: usize = 8;

pub struct Recovery {
    directory: Option<PathBuf>,
    active: Option<PathBuf>,
    candidates: Vec<PathBuf>,
    written: Option<(Project, LeaseHints)>,
    next_write: Option<Instant>,
    pending: Option<Pending>,
}

struct Pending {
    path: PathBuf,
    topology: Project,
    leases: LeaseHints,
    worker: JoinHandle<bool>,
    retired: bool,
}

impl Recovery {
    pub fn new() -> Self {
        match crate::preview_profile::PreviewProfile::resolve() {
            crate::preview_profile::PreviewProfile::Isolated(directory) => {
                return Self::at(Some(directory.join("Recovery")));
            }
            crate::preview_profile::PreviewProfile::Disabled => return Self::at(None),
            crate::preview_profile::PreviewProfile::Standard => {}
        }
        // The isolated dev bundle uses its own recovery area during native QA.
        // Release builds always use the standard per-user location.
        #[cfg(debug_assertions)]
        if let Some(directory) = std::env::var_os("NETLAB_DEV_RECOVERY_DIR").map(PathBuf::from)
            && directory.is_absolute()
        {
            return Self::at(Some(directory));
        }
        let directory = std::env::var_os("HOME").map(|home| {
            PathBuf::from(home).join("Library/Application Support/CardBoard NetLab/Recovery")
        });
        Self::at(directory)
    }

    pub(super) fn at(directory: Option<PathBuf>) -> Self {
        let candidates = directory.as_deref().map_or_else(Vec::new, recent);
        Self {
            directory,
            active: None,
            candidates,
            written: None,
            next_write: None,
            pending: None,
        }
    }

    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }

    pub fn has_candidate(&self) -> bool {
        !self.candidates.is_empty()
    }

    /// Probe only on explicit restore. Each attempt uses the normal bounded CNL
    /// parser; unreadable drafts remain on disk.
    #[cfg(test)]
    pub fn restore_candidate(&self) -> Option<(PathBuf, Project)> {
        self.restore_candidate_with_leases()
            .map(|(path, opened)| (path, opened.project))
    }
    pub fn restore_candidate_with_leases(&self) -> Option<(PathBuf, Opened)> {
        self.candidates.iter().find_map(|path| {
            if !fs::symlink_metadata(path).ok()?.is_file() {
                return None;
            }
            let opened = netlab_project_format::open(path).ok()?;
            Some((path.clone(), opened))
        })
    }

    /// Retire the current draft after discard, save, or exact return to saved state.
    pub fn clear_current(&mut self) {
        if let Some(path) = self.active.take() {
            if let Some(pending) = &mut self.pending
                && pending.path == path
            {
                pending.retired = true;
            } else {
                let _ = fs::remove_file(path);
            }
        }
        self.written = None;
        self.next_write = None;
    }

    #[cfg(test)]
    pub fn adopt(&mut self, path: PathBuf, loaded: &Project) {
        self.adopt_with_leases(path, loaded, &LeaseHints::default());
    }
    pub fn adopt_with_leases(&mut self, path: PathBuf, loaded: &Project, leases: &LeaseHints) {
        self.active = Some(path);
        self.candidates.clear();
        self.written = Some((loaded.clone(), leases.clone()));
        self.next_write = Some(Instant::now() + INTERVAL);
    }

    /// Poll an off-thread, atomic write; never wait for disk on the GUI thread.
    #[cfg(test)]
    pub fn tick(&mut self, ctx: &egui::Context, dirty: bool, topology: &Project) -> bool {
        self.tick_with_leases(ctx, dirty, topology, &LeaseHints::default())
    }
    pub fn tick_with_leases(
        &mut self,
        ctx: &egui::Context,
        dirty: bool,
        topology: &Project,
        leases: &LeaseHints,
    ) -> bool {
        self.tick_at_with_leases(ctx, dirty, topology, leases, Instant::now())
    }

    #[cfg(test)]
    fn tick_at(
        &mut self,
        ctx: &egui::Context,
        dirty: bool,
        topology: &Project,
        now: Instant,
    ) -> bool {
        self.tick_at_with_leases(ctx, dirty, topology, &LeaseHints::default(), now)
    }
    fn tick_at_with_leases(
        &mut self,
        ctx: &egui::Context,
        dirty: bool,
        topology: &Project,
        leases: &LeaseHints,
        now: Instant,
    ) -> bool {
        let mut failed = false;
        if self
            .pending
            .as_ref()
            .is_some_and(|job| job.worker.is_finished())
            && let Some(job) = self.pending.take()
        {
            let saved = job.worker.join().unwrap_or(false);
            if job.retired {
                let _ = fs::remove_file(job.path);
            } else if saved {
                self.written = Some((job.topology, job.leases));
            } else {
                failed = true;
            }
        }
        if self.pending.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
            return failed;
        }
        if !dirty
            || self
                .written
                .as_ref()
                .is_some_and(|(saved, saved_leases)| saved == topology && saved_leases == leases)
        {
            return failed;
        }
        let Some(dir) = self.directory.clone() else {
            return true;
        };
        // Preserve the first dirty edit immediately, then coalesce subsequent
        // changes at the documented 30-second recovery interval.
        if let Some(next) = self.next_write
            && now < next
        {
            ctx.request_repaint_after(next.duration_since(now));
            return failed;
        }
        self.next_write = Some(now + INTERVAL);
        let path = self.active.get_or_insert_with(|| draft_path(&dir)).clone();
        let data = topology.clone();
        let worker_path = path.clone();
        let worker_data = data.clone();
        let lease_data = leases.clone();
        let worker_leases = lease_data.clone();
        match thread::Builder::new()
            .name("netlab-recovery".into())
            .spawn(move || {
                fs::create_dir_all(dir).is_ok()
                    && netlab_project_format::save_with_lease_hints(
                        &worker_path,
                        &worker_data,
                        &worker_leases,
                    )
                    .is_ok()
            }) {
            Ok(worker) => {
                self.pending = Some(Pending {
                    worker,
                    path,
                    topology: data,
                    leases: lease_data,
                    retired: false,
                });
                ctx.request_repaint_after(Duration::from_millis(100));
            }
            Err(_) => {
                failed = true;
                ctx.request_repaint_after(INTERVAL);
            }
        }
        failed
    }
}

fn draft_path(directory: &Path) -> PathBuf {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    directory.join(format!(
        "draft-{:032}-{}.cnl",
        timestamp,
        std::process::id()
    ))
}

fn recent(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut latest = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        if !entry.file_type().is_ok_and(|kind| kind.is_file())
            || !entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("draft-") && name.ends_with(".cnl"))
        {
            continue;
        }
        let Ok(modified) = entry.metadata().and_then(|meta| meta.modified()) else {
            continue;
        };
        let key = (modified, entry.path());
        // Latest first; lexical path is deterministic for equal times.
        let at = latest.partition_point(|known| known > &key);
        if at < MAX_CANDIDATES {
            if latest.len() == MAX_CANDIDATES {
                latest.pop();
            }
            latest.insert(at, key);
        }
    }
    latest.into_iter().map(|(_, path)| path).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Command, Position, Profile};

    #[test]
    fn dirty_recovery_coalesces_writes_at_thirty_seconds_and_rearms_after_clear() {
        let root = tempfile::tempdir().unwrap();
        let ctx = egui::Context::default();
        let t0 = Instant::now();
        let mut recovery = Recovery::at(Some(root.path().to_path_buf()));
        let mut project = Project::default();
        assert!(!recovery.tick_at(&ctx, false, &project, t0));
        assert!(recovery.active.is_none());
        let netlab_topology::Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile: Profile::Computer,
                name: "Synthetic PC".into(),
                position: Position { x: 7, y: 8 },
            })
            .unwrap()
        else {
            panic!("expected a new device");
        };
        let baseline = project.clone();
        assert!(!recovery.tick_at(&ctx, true, &project, t0));
        assert!(recovery.busy());
        let original_draft = recovery.active.clone().unwrap();
        let await_worker = |recovery: &mut Recovery, at: Instant, current: &Project| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while recovery.busy() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
                assert!(!recovery.tick_at(&ctx, true, current, at));
            }
            assert!(!recovery.busy());
        };
        await_worker(&mut recovery, t0, &project);
        project
            .apply(Command::Move {
                node,
                position: Position { x: -7, y: 8 },
            })
            .unwrap();
        let just_before = t0 + Duration::from_millis(29_999);
        assert!(!recovery.tick_at(&ctx, true, &project, just_before));
        assert!(!recovery.busy());
        assert_eq!(
            netlab_project_format::open(&original_draft)
                .unwrap()
                .project,
            baseline
        );

        let next = t0 + Duration::from_secs(30);
        assert!(!recovery.tick_at(&ctx, true, &project, next));
        assert!(recovery.busy());
        await_worker(&mut recovery, next, &project);
        assert_eq!(
            netlab_project_format::open(&original_draft)
                .unwrap()
                .project,
            project
        );
        assert!(!recovery.tick_at(&ctx, true, &project, next + Duration::from_secs(31)));
        assert!(!recovery.busy(), "unchanged draft must not be rewritten");

        recovery.clear_current();
        assert!(!original_draft.exists());
        assert!(!recovery.tick_at(&ctx, true, &baseline, next));
        assert!(recovery.busy(), "a new edit starts a new recovery cycle");
        await_worker(&mut recovery, next, &baseline);
        recovery.clear_current();
        assert!(recent(root.path()).is_empty());
    }

    #[test]
    fn recovery_falls_back_to_the_latest_valid_draft_and_tracks_the_adopted_path() {
        let root = tempfile::tempdir().unwrap();
        let oldest = root.path().join("draft-001.cnl");
        let verified = root.path().join("draft-002.cnl");
        let damaged = root.path().join("draft-003.cnl");
        let mut project = Project::default();
        netlab_project_format::save(&oldest, &project).unwrap();
        project
            .apply(Command::Add {
                profile: Profile::Computer,
                name: "Fallback PC".into(),
                position: Position { x: 7, y: 8 },
            })
            .unwrap();
        netlab_project_format::save(&verified, &project).unwrap();
        fs::write(&damaged, b"truncated virtual project").unwrap();
        for path in [&oldest, &verified, &damaged] {
            fs::File::open(path)
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(100)))
                .unwrap();
        }

        let mut recovery = Recovery::at(Some(root.path().to_path_buf()));
        assert!(recovery.has_candidate());
        assert_eq!(
            recovery.candidates,
            [damaged.clone(), verified.clone(), oldest.clone()]
        );
        let (chosen, restored) = recovery.restore_candidate().unwrap();
        assert_eq!(chosen, verified);
        assert_eq!(restored, project);
        recovery.adopt(chosen, &restored);
        recovery.clear_current();
        assert!(oldest.is_file());
        assert!(!verified.exists());
        assert_eq!(fs::read(&damaged).unwrap(), b"truncated virtual project");
    }

    #[test]
    fn recovery_attempts_are_bounded_and_all_invalid_drafts_stay_on_disk() {
        let root = tempfile::tempdir().unwrap();
        let excluded = root.path().join("draft-old.cnl");
        netlab_project_format::save(&excluded, &Project::default()).unwrap();
        fs::File::open(&excluded)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(100)))
            .unwrap();
        for i in 0..MAX_CANDIDATES + 2 {
            fs::write(root.path().join(format!("draft-new-{i}.cnl")), b"invalid").unwrap();
        }
        let recovery = Recovery::at(Some(root.path().to_path_buf()));
        assert_eq!(recovery.candidates.len(), MAX_CANDIDATES);
        assert!(recovery.restore_candidate().is_none());
        assert_eq!(
            fs::read_dir(root.path()).unwrap().count(),
            MAX_CANDIDATES + 3
        );
    }

    #[test]
    fn separate_draft_survives_relaunch_and_is_removed_on_explicit_clear() {
        let root = draft_path(&std::env::temp_dir());
        let mut recovery = Recovery::at(Some(root.clone()));
        let mut topology = Project::default();
        topology
            .apply(Command::Add {
                profile: Profile::Computer,
                name: "Synthetic PC".into(),
                position: Position { x: 7, y: 8 },
            })
            .unwrap();
        let context = egui::Context::default();
        assert!(!recovery.tick(&context, true, &topology));
        let deadline = Instant::now() + Duration::from_secs(5);
        while recovery.busy() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
            assert!(!recovery.tick(&context, true, &topology));
        }
        assert!(!recovery.busy());
        drop(recovery);
        let mut new_session = Recovery::at(Some(root.clone()));
        let (path, restored) = new_session.restore_candidate().unwrap();
        assert_eq!(restored, topology);
        new_session.adopt(path, &restored);
        new_session.clear_current();
        assert!(recent(&root).is_empty());
        fs::remove_dir(root).unwrap();
    }
}
