//! Opens one name below a directory with `openat2(2)`.

#![expect(unsafe_code, reason = "wraps the openat2(2) system call")]

use std::{
    ffi::CStr,
    io,
    os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
};

use super::unix::{OpenStrategy, openat_nofollow};

/// `RESOLVE_*` flags of `<linux/openat2.h>`.
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;
const CONFINED_RESOLVE_FLAGS: u64 = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;

/// Kernel ABI structure for `openat2(2)` (`struct open_how`, 24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Opens `name` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, or with
/// `openat(2)` and `O_NOFOLLOW` if the kernel does not have `openat2(2)`.
pub(super) fn open_beneath(
    dir: BorrowedFd<'_>,
    name: &CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
    strategy: OpenStrategy,
) -> io::Result<OwnedFd> {
    if strategy == OpenStrategy::Auto {
        match openat2(dir, name, flags, mode) {
            Err(error) if error.raw_os_error() == Some(libc::ENOSYS) => {}
            opened => return opened,
        }
    }
    openat_nofollow(dir, name, flags, mode)
}

fn openat2(
    dir: BorrowedFd<'_>,
    name: &CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> io::Result<OwnedFd> {
    let open_flags = flags | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    #[expect(
        clippy::cast_sign_loss,
        reason = "open_flags is a union of non-negative libc O_* bits"
    )]
    let how = OpenHow {
        flags: open_flags as u64,
        // Linux openat2(2) requires `how.mode == 0` unless O_CREAT or
        // O_TMPFILE is specified; otherwise it fails with EINVAL.
        mode: if (open_flags & libc::O_CREAT) != 0 {
            u64::from(mode & 0o7777)
        } else {
            0
        },
        resolve: CONFINED_RESOLVE_FLAGS,
    };
    loop {
        // SAFETY: `dir` is a valid open directory fd; `name` is a valid
        // NUL-terminated C string; `how` points to an initialized `OpenHow`
        // struct whose exact byte size is passed as the fourth argument.
        let raw_res = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dir.as_raw_fd(),
                name.as_ptr(),
                &raw const how,
                size_of::<OpenHow>(),
            )
        };
        if raw_res >= 0 {
            let raw_fd = raw_res as RawFd;
            // SAFETY: `openat2(2)` succeeded and returned a fresh owned fd.
            return Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) });
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINTR) {
            return Err(error);
        }
    }
}

/// Linux `<linux/fs.h>` `RENAME_NOREPLACE` flag for `renameat2(2)`.
const RENAME_NOREPLACE: libc::c_uint = 1;

/// Atomically renames `old_name` beneath `old_dir` to `new_name` beneath `new_dir`, failing with
/// `EEXIST` if `new_name` already exists (`renameat2(RENAME_NOREPLACE)`).
///
/// Returns `Ok(true)` if the kernel handled `renameat2`, `Ok(false)` if the kernel or filesystem
/// does not support `RENAME_NOREPLACE` and the caller should fall back safely.
pub(super) fn rename_noreplace(
    old_dir: BorrowedFd<'_>,
    old_name: &CStr,
    new_dir: BorrowedFd<'_>,
    new_name: &CStr,
) -> io::Result<bool> {
    loop {
        // SAFETY: `old_dir` and `new_dir` are valid open directory fds; `old_name` and `new_name`
        // are valid NUL-terminated single path components.
        let raw_res = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                old_dir.as_raw_fd(),
                old_name.as_ptr(),
                new_dir.as_raw_fd(),
                new_name.as_ptr(),
                RENAME_NOREPLACE,
            )
        };
        if raw_res == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if matches!(
            error.raw_os_error(),
            Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
        ) {
            return Ok(false);
        }
        return Err(error);
    }
}

/// The calling thread's `errno`.
pub(super) fn errno_location() -> *mut libc::c_int {
    // SAFETY: `__errno_location()` has no preconditions.
    unsafe { libc::__errno_location() }
}

/// `openat2(2)` alone, for a path of several names, so that a test sees what the kernel refuses.
#[cfg(test)]
pub(crate) fn raw_openat2_probe(
    dir: BorrowedFd<'_>,
    rel_path: &str,
) -> Result<OwnedFd, libc::c_int> {
    let path = std::ffi::CString::new(rel_path).map_err(|_| libc::EINVAL)?;
    openat2(dir, &path, libc::O_RDONLY, 0).map_err(|error| error.raw_os_error().unwrap_or(-1))
}
