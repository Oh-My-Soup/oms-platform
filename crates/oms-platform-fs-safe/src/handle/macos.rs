//! Opens one name below a directory on macOS.

#![expect(unsafe_code, reason = "reads the location of errno")]

use std::{
    ffi::CStr,
    io,
    os::fd::{BorrowedFd, OwnedFd},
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

/// The calling thread's `errno`.
pub(super) fn errno_location() -> *mut libc::c_int {
    // SAFETY: `__error()` has no preconditions.
    unsafe { libc::__error() }
}
