//! What a child does between `fork` and `exec`.

#![expect(unsafe_code, reason = "installs a pre_exec hook")]

use std::io;

use tokio::process::Command;

use super::descriptors::DescriptorList;
use crate::rlimits::PreparedRlimits;

/// Let the child of `command` close all descriptors above stderr, and set `limits`.
///
/// The child stops if this program is already gone. It has joined its process group by then, so
/// that a later end of this program reaches it through the watcher of the group.
pub(super) fn prepare_start(command: &mut Command, limits: Option<PreparedRlimits>) {
    let mut descriptors = DescriptorList::reserve();
    // SAFETY: `getpid` takes no arguments and accesses no caller memory.
    let own_pid = unsafe { libc::getpid() };
    let hook = move || {
        // SAFETY: `getppid` takes no arguments and accesses no caller memory.
        if unsafe { libc::getppid() } != own_pid {
            return Err(io::Error::from_raw_os_error(libc::EPIPE));
        }
        descriptors.close_on_exec()?;
        if let Some(limits) = &limits {
            // SAFETY: this runs in the forked child, and both calls only use `setrlimit`.
            unsafe {
                limits.apply_pre_in_pre_exec()?;
                limits.apply_nofile_in_pre_exec()?;
            }
        }
        Ok(())
    };
    // SAFETY: the hook only makes system calls and works on memory that was reserved before the
    // fork. It does not allocate and takes no lock.
    unsafe {
        command.pre_exec(hook);
    }
}
