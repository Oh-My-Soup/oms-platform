//! Where the current user keeps configuration and data.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::{ffi::OsString, path::PathBuf};

#[cfg(unix)]
use self::unix as system;
#[cfg(windows)]
use self::windows as system;

/// Home directory of the current user: `HOME` on Unix, the profile directory on Windows.
///
/// Returns `None` if it is unknown or not absolute.
#[must_use]
pub fn home_dir() -> Option<PathBuf> {
    system::home_dir()
}

/// Directory that holds one configuration directory per program: `$XDG_CONFIG_HOME` or `~/.config`
/// on Unix, `%APPDATA%` on Windows.
///
/// A relative path in a variable is ignored. Returns `None` if no absolute path is known. Callers
/// must not fall back to a temporary directory, where another user could create the files first.
#[must_use]
pub fn config_home() -> Option<PathBuf> {
    system::config_home()
}

/// Directory that holds one data directory per program: `$XDG_DATA_HOME` or `~/.local/share` on
/// Unix, `%LOCALAPPDATA%` on Windows. The rules of [`config_home`] apply.
#[must_use]
pub fn data_home() -> Option<PathBuf> {
    system::data_home()
}

fn absolute(raw: OsString) -> Option<PathBuf> {
    Some(PathBuf::from(raw)).filter(|path| path.is_absolute())
}
