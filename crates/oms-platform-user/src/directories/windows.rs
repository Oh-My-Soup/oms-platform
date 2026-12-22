//! Known folders of the user profile.

use std::{env, path::PathBuf};

use super::absolute;

/// `HOME` is not read: Git Bash sets it to a path that Windows programs cannot open.
pub(super) fn home_dir() -> Option<PathBuf> {
    env::home_dir().filter(|path| path.is_absolute())
}

pub(super) fn config_home() -> Option<PathBuf> {
    env::var_os("APPDATA").and_then(absolute)
}

pub(super) fn data_home() -> Option<PathBuf> {
    env::var_os("LOCALAPPDATA").and_then(absolute)
}
