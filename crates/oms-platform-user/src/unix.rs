//! Identity of the current user on Unix.

#![expect(unsafe_code, reason = "wraps geteuid")]

use std::env;

/// The effective user ID of this process.
#[must_use]
pub fn effective_user_id() -> u32 {
    // SAFETY: geteuid takes no arguments, touches no memory of this process and cannot fail.
    unsafe { libc::geteuid() }
}

/// Login name of the current user from `USER` or `LOGNAME`, or `None` if both are missing or blank.
#[must_use]
pub fn user_name() -> Option<String> {
    ["USER", "LOGNAME"]
        .into_iter()
        .filter_map(|variable| env::var(variable).ok())
        .find(|name| !name.trim().is_empty())
}
