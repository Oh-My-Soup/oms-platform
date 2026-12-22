//! Closes everything above stderr when a child starts its program.

#![expect(
    unsafe_code,
    reason = "wraps proc_pidinfo(3) and fcntl(2), which run between fork and exec"
)]

use std::{io, ptr};

/// Room for descriptors that other threads open before the fork.
const SPARE_ENTRIES: usize = 256;
const ENTRY_BYTES: usize = size_of::<libc::proc_fdinfo>();

/// Memory for the list of open descriptors. The child cannot allocate it itself.
pub(super) struct DescriptorList {
    entries: Vec<libc::proc_fdinfo>,
}

impl DescriptorList {
    /// Reserve room for twice the descriptors that this process has now.
    pub(super) fn reserve() -> Self {
        // SAFETY: a null buffer of size 0 only asks for the size of the list.
        let size =
            unsafe { libc::proc_pidinfo(own_pid(), libc::PROC_PIDLISTFDS, 0, ptr::null_mut(), 0) };
        let open = usize::try_from(size).unwrap_or(0) / ENTRY_BYTES;
        let entries = vec![
            libc::proc_fdinfo {
                proc_fd: 0,
                proc_fdtype: 0,
            };
            open.saturating_mul(2).saturating_add(SPARE_ENTRIES)
        ];
        Self { entries }
    }

    /// Mark all descriptors above stderr of the calling process, so that `exec` closes them. They
    /// stay open until then, because Rust reports a failed `exec` through one of them.
    ///
    /// Only system calls, no allocation, so this can run between `fork` and `exec`.
    ///
    /// # Errors
    ///
    /// Returns an error if the list does not fit or a descriptor cannot be marked.
    pub(super) fn close_on_exec(&mut self) -> io::Result<()> {
        let size = libc::c_int::try_from(size_of_val(self.entries.as_slice()))
            .map_err(|_| io::Error::from_raw_os_error(libc::EMFILE))?;
        // SAFETY: `entries` is live and writable for the whole call, and `size` is its size in
        // bytes.
        let written = unsafe {
            libc::proc_pidinfo(
                own_pid(),
                libc::PROC_PIDLISTFDS,
                0,
                self.entries.as_mut_ptr().cast(),
                size,
            )
        };
        if written <= 0 {
            return Err(io::Error::last_os_error());
        }
        if written == size {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        }
        let count = usize::try_from(written).unwrap_or(0) / ENTRY_BYTES;
        for entry in self.entries.iter().take(count) {
            if entry.proc_fd > libc::STDERR_FILENO {
                mark_close_on_exec(entry.proc_fd)?;
            }
        }
        Ok(())
    }
}

/// `std::process::id` as the type that `libproc` takes.
fn own_pid() -> libc::pid_t {
    // SAFETY: `getpid` takes no arguments and accesses no caller memory.
    unsafe { libc::getpid() }
}

fn mark_close_on_exec(descriptor: libc::c_int) -> io::Result<()> {
    // SAFETY: `F_GETFD` takes only integers and accesses no caller memory.
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::FD_CLOEXEC != 0 {
        return Ok(());
    }
    // SAFETY: `F_SETFD` takes only integers and accesses no caller memory. The descriptor stays
    // open, so its owner is not affected.
    if unsafe { libc::fcntl(descriptor, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
