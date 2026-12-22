//! Opens one name below a directory on macOS.

#![expect(
    unsafe_code,
    reason = "calls renameatx_np and reads the location of errno"
)]

use std::{
    ffi::CStr,
    io,
    os::fd::{AsRawFd as _, BorrowedFd, OwnedFd},
};

use super::unix::{OpenStrategy, openat_nofollow};

/// Opens `name` with `openat(2)` and `O_NOFOLLOW`.
///
/// `name` is one component, so this refuses every symlink. `O_NOFOLLOW_ANY` would add nothing, and
/// the kernel refuses it together with `O_NOFOLLOW` (`EINVAL`).
pub(super) fn open_beneath(
    dir: BorrowedFd<'_>,
    name: &CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
    _strategy: OpenStrategy,
) -> io::Result<OwnedFd> {
    openat_nofollow(dir, name, flags, mode)
}

/// Renames without replacing an existing file. Returns `false` if the file system cannot do that in
/// one step.
pub(super) fn rename_noreplace(
    old_dir: BorrowedFd<'_>,
    old_name: &CStr,
    new_dir: BorrowedFd<'_>,
    new_name: &CStr,
) -> io::Result<bool> {
    loop {
        // SAFETY: Both directories are open for the whole call, and both names are NUL-terminated
        // single path components.
        let result = unsafe {
            libc::renameatx_np(
                old_dir.as_raw_fd(),
                old_name.as_ptr(),
                new_dir.as_raw_fd(),
                new_name.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if result == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EINTR) => {}
            Some(libc::ENOTSUP | libc::EINVAL) => return Ok(false),
            _ => return Err(error),
        }
    }
}

/// The calling thread's `errno`.
pub(super) fn errno_location() -> *mut libc::c_int {
    // SAFETY: `__error()` has no preconditions.
    unsafe { libc::__error() }
}
