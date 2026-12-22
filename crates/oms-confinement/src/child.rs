//! The handle of a confined child process.

use std::{io, process::ExitStatus};

use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout};

use crate::{policy::AppliedConfinement, process_group::ProcessGroupChild};

/// A running OS-confined child process with dedicated process-group cleanup and
/// authorization-domain tagging.
///
/// Dropping a `ConfinedChild` immediately sends `SIGKILL` to its entire process group
/// (`-pgid`) unless the process group has already been signaled, ensuring neither
/// the leader nor any orphaned grandchildren can outlive supervision.
#[derive(Debug)]
pub struct ConfinedChild {
    group: ProcessGroupChild,
    applied: AppliedConfinement,
}

impl ConfinedChild {
    #[cfg(target_os = "linux")]
    pub(crate) fn new(group: ProcessGroupChild, applied: AppliedConfinement) -> Self {
        Self { group, applied }
    }

    /// OS process ID of the confined child (`None` after the process has been reaped).
    pub fn id(&self) -> Option<u32> {
        self.group.id()
    }

    /// Process group ID (`pgid`) created via `setpgid(0, 0)` for whole-tree cleanup.
    pub fn pgid(&self) -> i32 {
        self.applied.pgid
    }

    /// Authorization domain identifier bound to this confined process (RFC-0001 §4.3, B5).
    pub fn authorization_domain_id(&self) -> &str {
        &self.applied.authorization_domain_id
    }

    /// Returns `true` iff this process belongs to `domain_id` (guard against cross-domain reuse).
    pub fn matches_domain(&self, domain_id: &str) -> bool {
        self.applied.authorization_domain_id == domain_id
    }

    /// Verified confinement metadata applied to this child process.
    pub fn applied_confinement(&self) -> &AppliedConfinement {
        &self.applied
    }

    /// Borrow the child's piped `stdin`, if present.
    pub fn stdin(&mut self) -> Option<&mut ChildStdin> {
        self.group.leader_mut().stdin.as_mut()
    }

    /// Borrow the child's piped `stdout`, if present.
    pub fn stdout(&mut self) -> Option<&mut ChildStdout> {
        self.group.leader_mut().stdout.as_mut()
    }

    /// Borrow the child's piped `stderr`, if present.
    pub fn stderr(&mut self) -> Option<&mut ChildStderr> {
        self.group.leader_mut().stderr.as_mut()
    }

    /// Take ownership of the child's piped `stdin` (e.g. to hand to an `oms-wire` writer task).
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.group.take_stdin()
    }

    /// Take ownership of the child's piped `stdout` (e.g. to hand to an `oms-wire` reader task).
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.group.take_stdout()
    }

    /// Take ownership of the child's piped `stderr`.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.group.take_stderr()
    }

    /// Immutable reference to the underlying `tokio::process::Child`.
    pub fn inner(&self) -> &Child {
        self.group.leader()
    }

    /// Mutable reference to the underlying `tokio::process::Child`.
    pub fn inner_mut(&mut self) -> &mut Child {
        self.group.leader_mut()
    }

    /// Non-blocking poll for child termination.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.group.try_wait()
    }

    /// Wait asynchronously for the confined child to exit and reap it.
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        self.group.wait().await
    }

    /// Immediately send `SIGKILL` to the child's entire process group (`-pgid`) without awaiting reap.
    ///
    /// The group is signaled even if the leader process was already reaped via `wait()` /
    /// `try_wait()`, so orphaned grandchildren are still killed. A group that was killed before is
    /// not signaled again.
    pub fn start_kill_tree(&mut self) -> io::Result<()> {
        self.group.start_kill_group_even_if_reaped()
    }

    /// Send `SIGKILL` to the entire confined process group (`-pgid`) and cleanly reap the child.
    ///
    /// Always signals `-pgid` once (even if `wait()`/`try_wait()` already reaped the leader child),
    /// and remains idempotent across subsequent calls.
    pub async fn kill_tree(&mut self) -> io::Result<ExitStatus> {
        self.start_kill_tree()?;
        self.wait().await
    }
}

/// Access for [`capture_output`](crate::capture_output), which handles both kinds of children.
impl AsMut<ProcessGroupChild> for ConfinedChild {
    fn as_mut(&mut self) -> &mut ProcessGroupChild {
        &mut self.group
    }
}

impl Drop for ConfinedChild {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "drop cannot return an error, so the kill is best effort here"
    )]
    fn drop(&mut self) {
        let _ = self.start_kill_tree();
    }
}
