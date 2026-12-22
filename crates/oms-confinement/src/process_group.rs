//! Children that lead their own process group, and the kill of that whole group.

#[cfg(target_os = "linux")]
mod session;
mod unix;

use std::{ffi::OsStr, io, path::Path, process::ExitStatus};

use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};

pub use self::unix::kill_process_group;
use self::unix::lead_own_group;
use crate::policy::StdioConfig;

/// Spawn an unconfined child in its own process group, with only the variables in `env`.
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
) -> io::Result<ProcessGroupChild>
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
    for (name, value) in env {
        command.env(name, value);
    }
    if let Some(dir) = working_dir {
        command.current_dir(dir);
    }
    lead_own_group(&mut command);

    let leader = command.spawn()?;
    let leader_pid = leader
        .id()
        .ok_or_else(|| io::Error::other("spawned child did not report a PID"))?;
    Ok(ProcessGroupChild::new(leader, leader_pid))
}

/// A running child that leads its own process group, started by [`spawn_clean_env`].
///
/// Its methods and its drop kill the whole group, but only while the leader is not reaped. After
/// the leader exited and was waited for, processes that it left in the background keep running.
#[derive(Debug)]
pub struct ProcessGroupChild {
    leader: Child,
    leader_pid: u32,
    group_killed: bool,
    /// Whether the leader also leads a session whose other groups are killed with it.
    #[cfg(target_os = "linux")]
    leads_session: bool,
}

impl ProcessGroupChild {
    /// Take over `leader`, which must already lead the group with the number `leader_pid`.
    pub(crate) fn new(leader: Child, leader_pid: u32) -> Self {
        Self {
            leader,
            leader_pid,
            group_killed: false,
            #[cfg(target_os = "linux")]
            leads_session: false,
        }
    }

    /// Record that the leader also leads a session, so that a kill covers all groups in it.
    #[cfg(target_os = "linux")]
    pub(crate) fn mark_session_leader(&mut self) {
        self.leads_session = true;
    }

    /// OS process ID of the leader (`None` after it was reaped).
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

    pub(crate) fn leader(&self) -> &Child {
        &self.leader
    }

    pub(crate) fn leader_mut(&mut self) -> &mut Child {
        &mut self.leader
    }

    /// Non-blocking poll for termination of the leader, which reaps it.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.leader.try_wait()
    }

    /// Wait for the leader to exit and reap it. Later calls return the same status.
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        self.leader.wait().await
    }

    /// Send `SIGKILL` to the whole group without waiting for the leader.
    ///
    /// Does nothing after the leader was reaped, because its pid could then belong to another group.
    pub fn start_kill_group(&mut self) -> io::Result<()> {
        if self.leader.id().is_none() {
            return Ok(());
        }
        self.start_kill_group_even_if_reaped()
    }

    /// Send `SIGKILL` to the whole group once, even if the leader was already reaped, and to the
    /// leader itself if it was not.
    ///
    /// After the reap, the kernel keeps the group number only as long as a process of the group is
    /// alive, so this is for groups that must not leave anything behind.
    pub(crate) fn start_kill_group_even_if_reaped(&mut self) -> io::Result<()> {
        if !self.group_killed {
            kill_process_group(self.leader_pid)?;
            #[cfg(target_os = "linux")]
            if self.leads_session {
                session::kill_session(self.leader_pid, self.leader.id().is_none())?;
            }
            self.group_killed = true;
        }
        if self.leader.id().is_none() {
            return Ok(());
        }
        // The leader is outside the group if it moved itself to another one.
        self.leader.start_kill()
    }

    /// Kill the whole group as [`Self::start_kill_group`] does and reap the leader.
    ///
    /// # Errors
    ///
    /// Returns without waiting if the kill failed.
    pub async fn kill_group(&mut self) -> io::Result<ExitStatus> {
        self.start_kill_group()?;
        self.wait().await
    }
}

impl AsMut<Self> for ProcessGroupChild {
    fn as_mut(&mut self) -> &mut Self {
        self
    }
}

impl Drop for ProcessGroupChild {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "drop cannot return an error, so the kill is best effort here"
    )]
    fn drop(&mut self) {
        let _ = self.start_kill_group();
    }
}
