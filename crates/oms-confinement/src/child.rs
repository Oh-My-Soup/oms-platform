//! The handle of a confined child process.

use std::{io, process::ExitStatus};

use tokio::process::{ChildStderr, ChildStdin, ChildStdout};

use crate::{applied::AppliedConfinement, process_tree::ProcessTree};

/// A running OS-confined child process with cleanup of its whole process tree and
/// authorization-domain tagging.
///
/// Dropping a `ConfinedChild` immediately kills its whole process tree (the process group on Unix,
/// the job object on Windows) unless that was already done, ensuring neither the leader nor any
/// orphaned grandchildren can outlive supervision.
#[derive(Debug)]
pub struct ConfinedChild {
    tree: ProcessTree,
    applied: AppliedConfinement,
}

impl ConfinedChild {
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos", windows)),
        expect(dead_code, reason = "nothing is started without a sandbox")
    )]
    pub(crate) fn new(tree: ProcessTree, applied: AppliedConfinement) -> Self {
        Self { tree, applied }
    }

    /// OS process ID of the confined child (`None` after the process has been reaped).
    pub fn id(&self) -> Option<u32> {
        self.tree.id()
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
        self.tree.leader_mut().stdin.as_mut()
    }

    /// Borrow the child's piped `stdout`, if present.
    pub fn stdout(&mut self) -> Option<&mut ChildStdout> {
        self.tree.leader_mut().stdout.as_mut()
    }

    /// Borrow the child's piped `stderr`, if present.
    pub fn stderr(&mut self) -> Option<&mut ChildStderr> {
        self.tree.leader_mut().stderr.as_mut()
    }

    /// Take ownership of the child's piped `stdin` (e.g. to hand to an `oms-wire` writer task).
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.tree.take_stdin()
    }

    /// Take ownership of the child's piped `stdout` (e.g. to hand to an `oms-wire` reader task).
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.tree.take_stdout()
    }

    /// Take ownership of the child's piped `stderr`.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.tree.take_stderr()
    }

    /// Non-blocking poll for child termination.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.tree.try_wait()
    }

    /// Wait asynchronously for the confined child to exit and reap it.
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        self.tree.wait().await
    }

    /// Immediately kill the child's whole process tree without awaiting reap.
    ///
    /// The tree is killed even if the leader process was already reaped via `wait()` /
    /// `try_wait()`, so orphaned grandchildren are still killed. If the initial kill ran while the
    /// leader was still live, calling this again once the leader is reaped runs post-reap
    /// verification; once verification succeeds, further calls are no-ops.
    pub fn start_kill_tree(&mut self) -> io::Result<()> {
        self.tree.start_kill_even_if_reaped()
    }

    /// Kill the entire confined process tree and cleanly reap the child.
    ///
    /// Always kills the tree once (even if `wait()`/`try_wait()` already reaped the leader child),
    /// and remains idempotent across subsequent calls.
    pub async fn kill_tree(&mut self) -> io::Result<ExitStatus> {
        self.tree.kill_even_if_reaped().await
    }
}

/// Access for [`capture_output`](crate::capture_output), which handles both kinds of children.
impl AsMut<ProcessTree> for ConfinedChild {
    fn as_mut(&mut self) -> &mut ProcessTree {
        &mut self.tree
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
