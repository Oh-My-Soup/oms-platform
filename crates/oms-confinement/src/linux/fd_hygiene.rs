//! Keeps the descriptors of the host out of a confined program.

#![expect(unsafe_code, reason = "wraps the close_range(2) system call")]

use std::io;

// Linux `close_range(2)` syscall number (identical on x86_64 and aarch64).
const SYS_CLOSE_RANGE: libc::c_long = 436;
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;

/// Mark every descriptor above stderr with `FD_CLOEXEC`, also those that the host opened without
/// `O_CLOEXEC`, so that `execve` closes them. They stay open until then, because Rust reports a
/// failed `execve` through one of them.
///
/// The flag is as old as Linux 5.11, and Landlock, without which nothing is started, as Linux 5.13.
/// So a kernel or a container that refuses the call gets no slower replacement, but an error.
///
/// Only one system call and no allocation, so this can run between `fork` and `exec`.
///
/// # Safety
///
/// Must run in a forked child before `exec`, because it changes descriptors that belong to other
/// code of the calling process.
pub(super) unsafe fn mark_fds_above_stdio_cloexec() -> io::Result<()> {
    // SAFETY: the call takes only integers and accesses no caller memory. It closes nothing, and
    // the caller guarantees that no other code of this process depends on the flags.
    let status = unsafe {
        libc::syscall(
            SYS_CLOSE_RANGE,
            3 as libc::c_uint,
            libc::c_uint::MAX,
            CLOSE_RANGE_CLOEXEC,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
