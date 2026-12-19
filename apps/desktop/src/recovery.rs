//! Separate crash-recovery copies. This module never receives a user project path.
use eframe::egui;
use netlab_project_format::Project;
use std::{
    fs,
    path::{Path, PathBuf},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const INTERVAL: Duration = Duration::from_secs(2);

pub struct Recovery {
    directory: Option<PathBuf>,
    active: Option<PathBuf>,
    candidate: Option<PathBuf>,
    written: Option<Project>,
    next_write: Instant,
    pending: Option<Pending>,
}

struct Pending {
    path: PathBuf,
    topology: Project,
    worker: JoinHandle<bool>,
    retired: bool,
}

impl Recovery {
    pub fn new() -> Self {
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

    fn at(directory: Option<PathBuf>) -> Self {
        let candidate = directory.as_deref().and_then(newest);
        Self {
            directory,
            active: None,
            candidate,
            written: None,
            next_write: Instant::now(),
            pending: None,
        }
    }

    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }

    pub fn candidate(&self) -> Option<&Path> {
        self.candidate.as_deref()
    }

    /// Retire the draft only after explicit discard or successful project save.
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
    }

    pub fn adopt(&mut self, loaded: &Project) {
        self.active = self.candidate.take();
        self.written = Some(loaded.clone());
    }

    /// Poll an off-thread, atomic write; never wait for disk on the GUI thread.
    pub fn tick(&mut self, ctx: &egui::Context, dirty: bool, topology: &Project) -> bool {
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
                self.written = Some(job.topology);
            } else {
                failed = true;
            }
        }
        if self.pending.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
            return failed;
        }
        if !dirty || self.written.as_ref() == Some(topology) {
            return failed;
        }
        let Some(dir) = self.directory.clone() else {
            return true;
        };
        let now = Instant::now();
        if now < self.next_write {
            ctx.request_repaint_after(self.next_write.duration_since(now));
            return failed;
        }
        self.next_write = now + INTERVAL;
        let path = self.active.get_or_insert_with(|| draft_path(&dir)).clone();
        let data = topology.clone();
        let worker_path = path.clone();
        let worker_data = data.clone();
        match thread::Builder::new()
            .name("netlab-recovery".into())
            .spawn(move || {
                fs::create_dir_all(dir).is_ok()
                    && netlab_project_format::save(&worker_path, &worker_data).is_ok()
            }) {
            Ok(worker) => {
                self.pending = Some(Pending {
                    worker,
                    path,
                    topology: data,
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

fn newest(directory: &Path) -> Option<PathBuf> {
    fs::read_dir(directory)
        .ok()?
        .filter_map(Result::ok)
        .filter(|entry| {
            entry.file_type().is_ok_and(|kind| kind.is_file())
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with("draft-") && name.ends_with(".cnl"))
        })
        .filter_map(|entry| Some((entry.metadata().ok()?.modified().ok()?, entry.path())))
        .max()
        .map(|(_, path)| path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Command, Position, Profile};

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
        let restored = netlab_project_format::open(new_session.candidate().unwrap())
            .unwrap()
            .project;
        assert_eq!(restored, topology);
        new_session.adopt(&restored);
        new_session.clear_current();
        assert!(newest(&root).is_none());
        fs::remove_dir(root).unwrap();
    }
}
