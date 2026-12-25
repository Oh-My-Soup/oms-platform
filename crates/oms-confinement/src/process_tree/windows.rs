//! Process trees on Windows: the child and all its descendants are in one job object.

mod job;
mod leader;

use std::{
    fs::File,
    io,
    os::windows::process::{ChildExt, CommandExt},
    sync::{Mutex, MutexGuard, PoisonError},
};

use tokio::process::Command;
use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, CREATE_SUSPENDED};

pub(super) use self::leader::is_running;
pub(crate) use self::{
    job::{Job, JobLimits},
    leader::{Leader, resume_thread},
};

/// Held while a process is created, and while handles for only one process can be inherited.
static PROCESS_CREATION: Mutex<()> = Mutex::new(());

/// Keep every other [`ProcessTree`](crate::ProcessTree) and sandboxed program from starting.
pub(crate) fn lock_process_creation() -> MutexGuard<'static, ()> {
    PROCESS_CREATION
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// The job object of a leader.
#[derive(Debug)]
pub(crate) struct Tree {
    job: Job,
    /// Open while the tree exists, to show other programs that its sandbox is in use.
    _sandbox_lease: Option<File>,
}

impl Tree {
    /// The processes in `job`, which must have the leader in it, and the open lease of their sandbox.
    pub(crate) fn sandboxed(job: Job, lease: File) -> Self {
        Self {
            job,
            _sandbox_lease: Some(lease),
        }
    }

    /// The job knows its processes, so it does not matter whether the leader still exists.
    pub(super) fn kill(&self, _leader_reaped: bool) -> io::Result<()> {
        self.job.terminate()
    }

    /// The job object already terminated every descendant; no post-reap verification is needed.
    #[expect(
        clippy::unnecessary_wraps,
        clippy::unused_self,
        reason = "same signature as on Linux, where session teardown re-checks after leader reap"
    )]
    pub(super) fn finish_kill_after_reap(&self) -> io::Result<()> {
        Ok(())
    }

    /// Let the processes outlive this program.
    pub(super) fn release(&self) -> io::Result<()> {
        self.job.keep_running_after_close()
    }
}

/// Start `command` in a new job. It is suspended until it is in there, so nothing that it starts
/// can be missed.
pub(super) fn spawn_tree(command: &mut Command) -> io::Result<(Leader, Tree)> {
    let job = Job::new(&JobLimits::default())?;
    let creation = lock_process_creation();
    let result = command
        .as_std_mut()
        .creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW)
        .spawn();
    drop(creation);
    let mut child = result?;
    let started = job
        .assign(&child)
        .and_then(|()| resume_thread(child.main_thread_handle()));
    if let Err(error) = started {
        // The child has not run yet and may not be in the job.
        child.kill()?;
        return Err(error);
    }
    let leader = Leader::from_child(child)?;
    let tree = Tree {
        job,
        _sandbox_lease: None,
    };
    Ok((leader, tree))
}
