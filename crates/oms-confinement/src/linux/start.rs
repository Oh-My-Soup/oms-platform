//! What a child does between `fork` and `exec`: it applies the whole sandbox to itself.

#![expect(
    unsafe_code,
    reason = "installs a pre_exec hook, and makes process group and prctl(2) calls in it"
)]

use std::{io, os::fd::RawFd};

use tokio::process::Command;

use super::{fd_hygiene, landlock, seccomp};
use crate::rlimits::PreparedRlimits;

/// Everything that the child applies. It is computed before the fork, because the child of a
/// program with several threads must not allocate memory or take a lock.
pub(super) struct Confinement {
    /// Must stay open in the parent until the child was started.
    pub(super) ruleset_fd: RawFd,
    pub(super) allow_proc_self_status: bool,
    pub(super) limits: PreparedRlimits,
    pub(super) seccomp: seccomp::PreparedSeccomp,
    /// Whether the child leads a session. Otherwise it leads a process group.
    pub(super) leads_session: bool,
}

/// Let the child of `command` apply `confinement` before it runs any code of the program. If a step
/// fails, the program is not started.
pub(super) fn prepare_start(command: &mut Command, mut confinement: Confinement) {
    // SAFETY: `getpid` takes no arguments, accesses no caller memory and cannot fail.
    let parent_pid = unsafe { libc::getpid() };
    let hook = move || confinement.apply_in_child(parent_pid);
    // SAFETY: the hook only makes system calls and works on memory that was reserved before the
    // fork. It does not allocate and takes no lock.
    unsafe {
        command.pre_exec(hook);
    }
}

impl Confinement {
    fn apply_in_child(&mut self, parent_pid: libc::pid_t) -> io::Result<()> {
        lead_group_or_session(self.leads_session)?;
        die_with_parent(parent_pid)?;
        // SAFETY: this is the forked child, which uses no descriptor above stderr except the one
        // that reports a failure, and that one stays open until `exec`.
        unsafe { fd_hygiene::mark_fds_above_stdio_cloexec() }?;
        self.limits.apply_all_but_open_files()?;
        deny_new_privileges()?;
        // SAFETY: `ruleset_fd` is open, because the parent keeps it open until the child was
        // started, and the child does not use its copy again.
        unsafe { landlock::enforce_in_child(self.ruleset_fd, self.allow_proc_self_status) }?;
        // Only now, because the steps before open descriptors.
        self.limits.apply_open_files()?;
        // Last, because the filter denies calls that the steps before need.
        // SAFETY: `getpid` takes no arguments, accesses no caller memory and cannot fail.
        let own_pid = unsafe { libc::getpid() };
        self.seccomp.set_own_pid(own_pid.cast_unsigned());
        self.seccomp.install_in_child()
    }
}

/// Let the host kill the program with everything that it starts. If its processes may form groups
/// of their own, a session keeps them together, because the filter denies `setsid`.
fn lead_group_or_session(session: bool) -> io::Result<()> {
    let status = if session {
        // SAFETY: `setsid` takes no arguments and accesses no caller memory.
        unsafe { libc::setsid() }
    } else {
        // SAFETY: `setpgid` takes only integers and accesses no caller memory.
        unsafe { libc::setpgid(0, 0) }
    };
    check(status >= 0)
}

fn die_with_parent(parent_pid: libc::pid_t) -> io::Result<()> {
    // SAFETY: PR_SET_PDEATHSIG takes only integers and accesses no caller memory.
    let status = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) };
    check(status == 0)?;
    // The parent can have died before the call, and then no signal comes.
    // SAFETY: `getppid` takes no arguments and accesses no caller memory.
    if unsafe { libc::getppid() } != parent_pid {
        return Err(io::Error::from_raw_os_error(libc::EPIPE));
    }
    Ok(())
}

/// Landlock and seccomp both need this from a program without privileges.
fn deny_new_privileges() -> io::Result<()> {
    // SAFETY: PR_SET_NO_NEW_PRIVS takes only integers and accesses no caller memory.
    let status = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    check(status == 0)?;
    // SAFETY: PR_GET_NO_NEW_PRIVS takes only integers and accesses no caller memory.
    if unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1 {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    Ok(())
}

/// The error of the last system call, unless it succeeded.
fn check(succeeded: bool) -> io::Result<()> {
    if succeeded {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
