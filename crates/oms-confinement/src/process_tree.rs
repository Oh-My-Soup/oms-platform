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

/// How far teardown of a [`ProcessTree`] has progressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KillState {
    /// Neither the tree kill nor post-reap verification has succeeded yet.
    NotKilled,
    /// The tree was killed while the leader was still live; post-reap verification has not yet
    /// succeeded.
    KilledUnchecked,
    /// The tree was killed after the leader was reaped, or post-reap verification succeeded after
    /// the leader was reaped.
    Checked,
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
    kill_state: KillState,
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
            kill_state: KillState::NotKilled,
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
    /// Does nothing if the leader was waited for before any kill started: on Unix its number could
    /// then belong to another process group. If a kill started while the leader was live and the
    /// leader has since been reaped, runs any remaining post-reap verification.
    pub fn start_kill(&mut self) -> io::Result<()> {
        if self.leader.id().is_none() && self.kill_state != KillState::KilledUnchecked {
            return Ok(());
        }
        self.start_kill_even_if_reaped()
    }

    /// Kill the whole tree, even if the leader was already waited for, and the leader itself
    /// if it was not.
    ///
    /// After the reap, a Unix kernel keeps the group number only as long as a process of the group
    /// is alive, so this is for trees that must not leave anything behind. If the initial kill ran
    /// while the leader was live, calling this again once the leader is reaped runs post-reap
    /// verification and only marks teardown complete once that check succeeds.
    pub(crate) fn start_kill_even_if_reaped(&mut self) -> io::Result<()> {
        self.start_kill_even_if_reaped_with(Tree::finish_kill_after_reap)
    }

    fn start_kill_even_if_reaped_with(
        &mut self,
        finish_after_reap: impl FnOnce(&Tree) -> io::Result<()>,
    ) -> io::Result<()> {
        let leader_reaped = self.leader.id().is_none();
        match (self.kill_state, leader_reaped) {
            (KillState::NotKilled, false) => {
                self.tree.kill(false)?;
                self.kill_state = KillState::KilledUnchecked;
            }
            (KillState::NotKilled, true) => {
                self.tree.kill(true)?;
                self.kill_state = KillState::Checked;
            }
            (KillState::KilledUnchecked, true) => {
                finish_after_reap(&self.tree)?;
                self.kill_state = KillState::Checked;
            }
            (KillState::KilledUnchecked, false) | (KillState::Checked, _) => {}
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
    /// Returns without waiting if the initial kill failed, or returns any post-reap cleanup error
    /// (leaving teardown unchecked so a subsequent call or `Drop` retries it).
    pub async fn kill(&mut self) -> io::Result<ExitStatus> {
        self.start_kill()?;
        let status = self.wait().await?;
        self.start_kill()?;
        Ok(status)
    }

    /// Kill the whole tree (even if the leader was already reaped) and wait for the leader.
    ///
    /// On Linux, when the initial kill ran while the leader was still live, runs a post-reap
    /// session verification pass once `wait()` has reaped the leader so `fcntl(F_SETOWN)` can
    /// confirm no relay-forking descendant survived. If that verification fails, teardown remains
    /// unchecked so calling this again (for example via `RevocableChildren::revoke`) or dropping
    /// the child retries the check.
    ///
    /// # Errors
    ///
    /// Returns without waiting if the initial kill failed, or returns any post-reap cleanup error.
    pub(crate) async fn kill_even_if_reaped(&mut self) -> io::Result<ExitStatus> {
        self.start_kill_even_if_reaped()?;
        let status = self.wait().await?;
        self.start_kill_even_if_reaped()?;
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
        if self.leader.id().is_some() || self.kill_state == KillState::KilledUnchecked {
            let _ = self.start_kill();
        } else if self.kill_state == KillState::NotKilled {
            let _ = self.tree.release();
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{fs, process::Stdio, time::Duration};

    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

    use super::*;

    async fn spawn_reaped_session_with_live_member() -> io::Result<(Leader, u32, u32, ChildStdout)>
    {
        let mut command = Command::new("setsid");
        command
            .args([
                "/bin/sh",
                "-c",
                "exec 3>&1; /bin/sleep 30 </dev/null >&3 2>/dev/null & echo $!; exit 0",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut leader = command.spawn()?;
        let leader_pid = leader
            .id()
            .ok_or_else(|| io::Error::other("spawned setsid leader had no pid"))?;
        let mut stdout = leader
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing leader stdout pipe"))?;

        let mut pid_line = String::new();
        {
            let mut reader = BufReader::new(&mut stdout);
            tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut pid_line))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "reading member pid"))??;
        }
        let member_pid: u32 = pid_line
            .trim()
            .parse()
            .map_err(|err| io::Error::other(format!("invalid member pid `{pid_line}`: {err}")))?;

        let status = tokio::time::timeout(Duration::from_secs(5), leader.wait())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "waiting for session leader"))??;
        assert!(status.success(), "session leader failed: {status}");
        assert_eq!(leader.id(), None, "session leader must be reaped");
        assert!(
            is_running(member_pid),
            "surviving session member {member_pid} should still be running"
        );
        let member_stat = fs::read(format!("/proc/{member_pid}/stat"))
            .ok()
            .and_then(|bytes| linux_session::parse_stat(&bytes))
            .ok_or_else(|| io::Error::other("failed to read member /proc stat"))?;
        assert_eq!(
            member_stat.session, leader_pid,
            "member {member_pid} must belong to reaped leader session {leader_pid}"
        );
        Ok((leader, leader_pid, member_pid, stdout))
    }

    #[tokio::test]
    async fn kill_even_if_reaped_checks_and_retries_after_failed_post_reap_check() -> io::Result<()>
    {
        let (leader, leader_pid, member_pid, mut stdout) =
            spawn_reaped_session_with_live_member().await?;
        let mut tree = ProcessTree {
            leader,
            tree: Tree::session(leader_pid),
            kill_state: KillState::KilledUnchecked,
            detached: false,
        };

        // Simulate a transient post-reap verification failure (such as EMFILE): teardown must stay
        // in `KilledUnchecked` so the caller can retry.
        let err = match tree
            .start_kill_even_if_reaped_with(|_| Err(io::Error::from_raw_os_error(libc::EMFILE)))
        {
            Ok(()) => return Err(io::Error::other("simulated post-reap failure succeeded")),
            Err(err) => err,
        };
        assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
        assert_eq!(tree.kill_state, KillState::KilledUnchecked);
        assert!(
            is_running(member_pid),
            "surviving member {member_pid} should still be alive before retry"
        );

        // Retrying `kill_even_if_reaped` runs the real post-reap verification, kills the surviving
        // session member, and transitions to `Checked`.
        let status = tree.kill_even_if_reaped().await?;
        assert!(status.success());
        assert_eq!(tree.kill_state, KillState::Checked);

        let mut remaining = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stdout.read_to_end(&mut remaining))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "stdout did not reach EOF; surviving session member outlived post-reap check",
                )
            })??;
        assert!(
            !is_running(member_pid),
            "surviving session member {member_pid} outlived post-reap check"
        );

        // Subsequent calls in `Checked` state are idempotent no-ops.
        let second = tree.kill_even_if_reaped().await?;
        assert_eq!(second, status);
        assert_eq!(tree.kill_state, KillState::Checked);
        Ok(())
    }

    #[tokio::test]
    async fn start_kill_then_wait_runs_post_reap_check_on_later_kill_even_if_reaped()
    -> io::Result<()> {
        let mut command = Command::new("setsid");
        command
            .args(["/bin/sleep", "30"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let leader = command.spawn()?;
        let leader_pid = leader
            .id()
            .ok_or_else(|| io::Error::other("spawned setsid sleeper had no pid"))?;
        let mut tree = ProcessTree::new(leader, Tree::session(leader_pid));

        tree.start_kill_even_if_reaped()?;
        assert_eq!(tree.kill_state, KillState::KilledUnchecked);

        let status = tokio::time::timeout(Duration::from_secs(5), tree.wait())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "waiting for killed leader"))??;
        assert!(!status.success());
        assert_eq!(tree.id(), None);
        assert_eq!(
            tree.kill_state,
            KillState::KilledUnchecked,
            "wait() alone must leave teardown unchecked until post-reap verification runs"
        );

        let second = tree.kill_even_if_reaped().await?;
        assert_eq!(second, status);
        assert_eq!(tree.kill_state, KillState::Checked);
        Ok(())
    }
}
