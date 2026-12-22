//! Unix process groups: starting a child as the leader of its own group, and killing a group.

use std::io;

use tokio::process::Command;

/// Make the child of `command` the leader of a new process group.
pub(super) fn lead_own_group(command: &mut Command) {
    command.process_group(0);
}

/// Send `SIGKILL` to every process in the group led by `leader_pid`.
///
/// This is for unconfined children started with `Command::process_group(0)`, which makes the child
/// the leader of its own group. Prefer [`ProcessGroupChild`](crate::ProcessGroupChild) or
/// [`ConfinedChild`](crate::ConfinedChild), which keep track of the pid themselves.
///
/// Pass the pid that spawn returned, and call this only while that child has not been reaped. Until
/// then the kernel cannot give the number to another process or group. For a Tokio child, use the
/// value of `Child::id()` at the time of the call, because it is `None` once the child was reaped.
///
/// A descendant that moved to another group or session is not killed. It is not an error if the
/// group does not exist.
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

    #[expect(unsafe_code, reason = "calls kill(2) through libc")]
    // SAFETY: `kill` takes two integers and accesses no caller memory. `group` is at least 2,
    // so negating it cannot overflow and never yields 0 or -1.
    let ret = unsafe { libc::kill(-group, libc::SIGKILL) };
    if ret != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }
    Ok(())
}
