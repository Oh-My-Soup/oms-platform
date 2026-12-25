//! Children that are the root of their own process tree, and the kill of that whole tree.

#[cfg(target_os = "linux")]
mod linux_session;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::{ffi::OsStr, io, path::Path, process::ExitStatus};

use tokio::process::{ChildStderr, ChildStdin, ChildStdout, Command};

#[cfg(unix)]
pub(crate) use self::unix::Tree;
#[cfg(unix)]
pub use self::unix::kill_process_group;
#[cfg(unix)]
use self::unix::{Leader, is_running, spawn_tree};
#[cfg(windows)]
pub(crate) use self::windows::{
    Job, JobLimits, Leader, Tree, lock_process_creation, resume_thread,
};
#[cfg(windows)]
use self::windows::{is_running, spawn_tree};
use crate::{child_env::system_variables, policy::StdioConfig};

/// Spawn an unconfined child as its own process tree, with only the variables in `env` and those
/// of [`system_variables`] that it lacks.
///
/// The child inherits the caller's working directory if `working_dir` is `None`.
///
/// # Errors
///
/// Returns the unchanged spawn error.
pub fn spawn_clean_env<I, S>(
    program: &Path,
    args: I,
    working_dir: Option<&Path>,
    env: &[(String, String)],
    streams: StdioConfig,
) -> io::Result<ProcessTree>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let (stdin, stdout, stderr) = streams.into_triplet();
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr)
        .env_clear();
    for (name, value) in &system_variables() {
        command.env(name, value);
    }
    for (name, value) in env {
        command.env(name, value);
    }
    if let Some(dir) = working_dir {
        command.current_dir(dir);
    }
    ProcessTree::spawn(&mut command)
}

/// Whether a process with this ID exists and has not ended. A zombie has ended.
///
/// The ID can belong to another process if the one that is meant was already reaped, so this is
/// for reports and tests, not for decisions about what to kill.
pub fn process_is_running(pid: u32) -> bool {
    is_running(pid)
}

/// A running child with everything it starts: a process group on Unix, a job object on Windows.
///
/// Its methods and its drop kill the whole tree, but only while the child itself, the leader, was
/// not waited for. After that, processes that it left in the background keep running. On Windows
/// the tree also dies if this program ends without dropping it.
///
/// On Unix, a process that moves to another process group leaves the tree.
#[derive(Debug)]
pub struct ProcessTree {
    leader: Leader,
    tree: Tree,
    killed: bool,
    detached: bool,
}

impl ProcessTree {
    /// Start `command` as the leader of a new tree.
    ///
    /// On Windows this sets the creation flags of `command`, and the child gets no console window.
    /// `kill_on_drop` is not needed, dropping the tree kills it.
    ///
    /// # Errors
    ///
    /// Returns the unchanged spawn error. If the child cannot be put into its own tree, it is
    /// killed before it runs.
    pub fn spawn(command: &mut Command) -> io::Result<Self> {
        let (leader, tree) = spawn_tree(command)?;
        Ok(Self::new(leader, tree))
    }

    /// Take over `leader`, which must already be the leader of `tree`.
    pub(crate) fn new(leader: Leader, tree: Tree) -> Self {
        Self {
            leader,
            tree,
            killed: false,
            detached: false,
        }
    }

    /// Process ID of the leader (`None` after it was waited for).
    pub fn id(&self) -> Option<u32> {
        self.leader.id()
    }

    /// Take ownership of the leader's piped `stdin`.
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.leader.stdin.take()
    }

    /// Take ownership of the leader's piped `stdout`.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.leader.stdout.take()
    }

    /// Take ownership of the leader's piped `stderr`.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.leader.stderr.take()
    }

    pub(crate) fn leader_mut(&mut self) -> &mut Leader {
        &mut self.leader
    }

    /// Check without blocking whether the leader ended, and reap it if so.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.leader.try_wait()
    }

    /// Wait for the leader to exit and reap it. Later calls return the same status.
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        self.leader.wait().await
    }

    /// Kill the whole tree without waiting for the leader.
    ///
    /// Does nothing after the leader was waited for: on Unix its number could then belong to
    /// another process group.
    pub fn start_kill(&mut self) -> io::Result<()> {
        if self.leader.id().is_none() {
            return Ok(());
        }
        self.start_kill_even_if_reaped()
    }

    /// Kill the whole tree once, even if the leader was already waited for, and the leader itself
    /// if it was not.
    ///
    /// After the reap, a Unix kernel keeps the group number only as long as a process of the group
    /// is alive, so this is for trees that must not leave anything behind.
    pub(crate) fn start_kill_even_if_reaped(&mut self) -> io::Result<()> {
        let leader_reaped = self.leader.id().is_none();
        if !self.killed {
            self.tree.kill(leader_reaped)?;
            self.killed = true;
        }
        if leader_reaped {
            return Ok(());
        }
        // The leader is outside the group if it moved itself to another one.
        self.leader.start_kill()
    }

    /// Kill the whole tree as [`Self::start_kill`] does and wait for the leader.
    ///
    /// # Errors
    ///
    /// Returns without waiting if the kill failed.
    pub async fn kill(&mut self) -> io::Result<ExitStatus> {
        let was_live = self.leader.id().is_some();
        self.start_kill()?;
        let status = self.wait().await?;
        if was_live {
            self.tree.finish_kill_after_reap()?;
        }
        Ok(status)
    }

    /// Kill the whole tree (even if the leader was already reaped) and wait for the leader.
    ///
    /// On Linux, when the leader was still live at the start of the call, runs a post-reap
    /// session verification pass once `wait()` has reaped the leader so `fcntl(F_SETOWN)` can
    /// confirm no relay-forking descendant survived.
    ///
    /// # Errors
    ///
    /// Returns without waiting if the initial kill failed, or returns any post-reap cleanup error.
    pub(crate) async fn kill_even_if_reaped(&mut self) -> io::Result<ExitStatus> {
        let was_live = self.leader.id().is_some();
        self.start_kill_even_if_reaped()?;
        let status = self.wait().await?;
        if was_live {
            self.tree.finish_kill_after_reap()?;
        }
        Ok(status)
    }

    /// Give the tree up without killing it. The leader and everything it started keep running,
    /// also after this program ends.
    ///
    /// # Errors
    ///
    /// If the system does not release the tree, it is killed and the error is returned.
    pub fn detach(mut self) -> io::Result<()> {
        self.tree.release()?;
        self.detached = true;
        Ok(())
    }
}

impl AsMut<Self> for ProcessTree {
    fn as_mut(&mut self) -> &mut Self {
        self
    }
}

impl Drop for ProcessTree {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "drop cannot return an error, so the kill and the release are best effort here"
    )]
    fn drop(&mut self) {
        if self.detached {
            return;
        }
        if self.leader.id().is_some() {
            let _ = self.start_kill();
        } else if !self.killed {
            let _ = self.tree.release();
        }
    }
}
