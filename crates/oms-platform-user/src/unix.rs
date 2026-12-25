//! Identity of the current user on Unix.

#![expect(unsafe_code, reason = "wraps geteuid and faccessat")]

use std::{env, ffi::CString, fs, os::unix::ffi::OsStrExt as _, path::Path};

/// The effective user ID of this process.
#[must_use]
pub fn effective_user_id() -> u32 {
    // SAFETY: geteuid takes no arguments, touches no memory of this process and cannot fail.
    unsafe { libc::geteuid() }
}

/// Returns `true` if `path` resolves to an existing regular file that the effective user has
/// execute permission for (`faccessat(AT_FDCWD, path, X_OK, AT_EACCESS)`).
#[must_use]
pub(crate) fn is_executable_file(path: &Path) -> bool {
    if !fs::metadata(path).is_ok_and(|meta| meta.is_file()) {
        return false;
    }
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a live NUL-terminated path string; `faccessat` with `AT_FDCWD` and
    // `X_OK | AT_EACCESS` only queries kernel permissions for the effective user.
    unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            libc::X_OK,
            libc::AT_EACCESS,
        ) == 0
    }
}

/// Login name of the current user from `USER` or `LOGNAME`, or `None` if both are missing or blank.
#[must_use]
pub fn user_name() -> Option<String> {
    ["USER", "LOGNAME"]
        .into_iter()
        .filter_map(|variable| env::var(variable).ok())
        .find(|name| !name.trim().is_empty())
}
