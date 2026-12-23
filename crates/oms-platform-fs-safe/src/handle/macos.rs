//! Opens and renames one name below a directory on macOS.

#![expect(
    unsafe_code,
    reason = "wraps renameatx_np(2) and reads the location of errno"
)]

use std::{
    ffi::CStr,
    io,
    os::fd::{AsRawFd, BorrowedFd, OwnedFd},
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

/// Atomically renames `old_name` beneath `old_dir` to `new_name` beneath `new_dir`, failing with
/// `EEXIST` if `new_name` already exists (`renameatx_np(RENAME_EXCL)`).
///
/// Returns `Ok(true)` if the file system handled it, `Ok(false)` if it does not support
/// `RENAME_EXCL` and the caller should fall back safely. APFS and HFS+ support it.
pub(super) fn rename_noreplace(
    old_dir: BorrowedFd<'_>,
    old_name: &CStr,
    new_dir: BorrowedFd<'_>,
    new_name: &CStr,
) -> io::Result<bool> {
    loop {
        // SAFETY: `old_dir` and `new_dir` are valid open directory fds; `old_name` and `new_name`
        // are valid NUL-terminated single path components.
        let status = unsafe {
            libc::renameatx_np(
                old_dir.as_raw_fd(),
                old_name.as_ptr(),
                new_dir.as_raw_fd(),
                new_name.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if status == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EINTR) => {}
            Some(code) if is_unsupported(code) => return Ok(false),
            _ => return Err(error),
        }
    }
}

/// Whether `renameatx_np` failed because the file system does not support `RENAME_EXCL`. macFUSE
/// reports that as `ENOSYS`.
fn is_unsupported(code: libc::c_int) -> bool {
    matches!(code, libc::ENOTSUP | libc::EINVAL | libc::ENOSYS)
}

/// The calling thread's `errno`.
pub(super) fn errno_location() -> *mut libc::c_int {
    // SAFETY: `__error()` has no preconditions.
    unsafe { libc::__error() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_system_without_exclusive_rename_leads_to_the_fallback() {
        for code in [libc::ENOTSUP, libc::EINVAL, libc::ENOSYS] {
            assert!(is_unsupported(code), "{code}");
        }
        for code in [libc::EEXIST, libc::EACCES, libc::ENOENT] {
            assert!(!is_unsupported(code), "{code}");
        }
    }
}
