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

/// Shared OMS directory name below [`data_home`] and [`config_home`] holding cross-program state
/// (such as the shared grant store and vault lock or fallback files).
pub const SHARED_DIR_NAME: &str = "oms";

/// Per-program OMS directory names below [`data_home`] and [`config_home`].
///
/// Programs store session databases and configuration under these directories, and historically
/// held separate grant stores before [`SHARED_DIR_NAME`] existed.
pub const PROGRAM_DIR_NAMES: [&str; 2] = ["oms-v2", "oms-next"];

/// Iterate over every OMS directory name ([`SHARED_DIR_NAME`] followed by [`PROGRAM_DIR_NAMES`])
/// located below [`data_home`] and [`config_home`].
pub fn oms_dir_names() -> impl Iterator<Item = &'static str> {
    std::iter::once(SHARED_DIR_NAME).chain(PROGRAM_DIR_NAMES)
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oms_dir_names_lists_shared_and_program_directories() {
        let names: Vec<&str> = oms_dir_names().collect();
        assert_eq!(names, vec!["oms", "oms-v2", "oms-next"]);
        assert_eq!(SHARED_DIR_NAME, "oms");
        assert_eq!(PROGRAM_DIR_NAMES, ["oms-v2", "oms-next"]);
    }
}
