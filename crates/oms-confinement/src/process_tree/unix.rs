//! Process trees on Unix: the child leads its own process group.

#[cfg(target_os = "linux")]
use std::fs;
use std::io;

use tokio::process::{Child, Command};

#[cfg(target_os = "linux")]
use super::linux_session;
#[cfg(target_os = "macos")]
use super::macos::group_has_running_member;
#[cfg(target_os = "macos")]
pub(super) use super::macos::is_running;
#[cfg(target_os = "macos")]
use crate::macos::SandboxedTree;

pub(crate) type Leader = Child;

/// The process group of a leader.
#[derive(Debug)]
pub(crate) struct Tree {
    leader_pid: u32,
    /// Set for a sandbox, whose group is not led by the program.
    #[cfg(target_os = "macos")]
    sandboxed: Option<SandboxedTree>,
    /// Whether the leader also leads a session whose other groups are killed with it.
    #[cfg(target_os = "linux")]
    leads_session: bool,
}

impl Tree {
    /// The process group that the process `leader_pid` leads.
    pub(crate) fn group(leader_pid: u32) -> Self {
        Self {
            leader_pid,
            #[cfg(target_os = "macos")]
            sandboxed: None,
            #[cfg(target_os = "linux")]
            leads_session: false,
        }
    }

    /// The processes of a sandbox.
    #[cfg(target_os = "macos")]
    pub(crate) fn sandboxed(tree: SandboxedTree) -> Self {
        Self {
            leader_pid: tree.group(),
            sandboxed: Some(tree),
        }
    }

    /// The session that the process `leader_pid` leads, with all groups in it.
    #[cfg(target_os = "linux")]
    pub(crate) fn session(leader_pid: u32) -> Self {
        Self {
            leader_pid,
            leads_session: true,
        }
    }

    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            unused_variables,
            reason = "only the search for the processes of a session needs it"
        )
    )]
    pub(super) fn kill(&self, leader_reaped: bool) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        if let Some(tree) = &self.sandboxed {
            return tree.kill();
        }
        kill_process_group(self.leader_pid)?;
        #[cfg(target_os = "linux")]
        if self.leads_session {
            linux_session::kill_session(self.leader_pid, leader_reaped)?;
        }
        Ok(())
    }

    /// Re-run Linux session cleanup after the leader has been reaped so `fcntl(F_SETOWN)` can
    /// verify that no relay-forking descendant survived the pre-reap pass.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            clippy::unnecessary_wraps,
            clippy::unused_self,
            reason = "post-reap session verification applies only on Linux"
        )
    )]
    pub(super) fn finish_kill_after_reap(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if self.leads_session {
            linux_session::kill_session(self.leader_pid, true)?;
        }
        Ok(())
    }

    /// Nothing ties a process group to this program, so there is nothing to release.
    #[expect(
        clippy::unnecessary_wraps,
        clippy::unused_self,
        reason = "same signature as on Windows, where it can fail"
    )]
    pub(super) fn release(&self) -> io::Result<()> {
        Ok(())
    }
}

/// Start `command` as the leader of a new process group.
pub(super) fn spawn_tree(command: &mut Command) -> io::Result<(Leader, Tree)> {
    let leader = command.process_group(0).spawn()?;
    let leader_pid = leader
        .id()
        .ok_or_else(|| io::Error::other("spawned child did not report a PID"))?;
    Ok((leader, Tree::group(leader_pid)))
}

/// Send `SIGKILL` to every process in the group led by `leader_pid`.
///
/// This is for unconfined children started with `Command::process_group(0)`, which makes the child
/// the leader of its own group. Prefer [`ProcessTree`](crate::ProcessTree) or
/// [`ConfinedChild`](crate::ConfinedChild), which keep track of the pid themselves.
///
/// Pass the pid that spawn returned, and call this only while that child has not been reaped. Until
/// then the kernel cannot give the number to another process or group. For a Tokio child, use the
/// value of `Child::id()` at the time of the call, because it is `None` once the child was reaped.
///
/// A descendant that moved to another group or session is not killed. It is not an error if the
/// group does not exist or, on macOS, if it only has processes that ended or are ending.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] for 0 and 1, which `kill(2)` would treat as the caller's
/// own group and as every process, and for a value that is not a valid pid.
pub fn kill_process_group(leader_pid: u32) -> io::Result<()> {
    let group = i32::try_from(leader_pid)
        .ok()
        .filter(|group| *group > 1)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{leader_pid} is not a process group that can be killed"),
            )
        })?;

    #[expect(unsafe_code, reason = "calls killpg(3) through libc")]
    // SAFETY: `killpg` takes two integers and accesses no caller memory.
    let ret = unsafe { libc::killpg(group, libc::SIGKILL) };
    if ret != 0 {
        let error = io::Error::last_os_error();
        let nothing_to_kill = match error.raw_os_error() {
            Some(libc::ESRCH) => true,
            #[cfg(target_os = "macos")]
            Some(libc::EPERM) => !group_has_running_member(group),
            _ => false,
        };
        if !nothing_to_kill {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn is_running(pid: u32) -> bool {
    fs::read(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|bytes| linux_session::parse_stat(&bytes))
        .is_some_and(|stat| !stat.dead)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[expect(unsafe_code, reason = "calls kill(2) through libc")]
pub(super) fn is_running(pid: u32) -> bool {
    libc::pid_t::try_from(pid).is_ok_and(|pid| {
        // SAFETY: signal 0 only checks that the process exists, and `kill` takes two integers.
        pid > 0 && unsafe { libc::kill(pid, 0) } == 0
    })
}
