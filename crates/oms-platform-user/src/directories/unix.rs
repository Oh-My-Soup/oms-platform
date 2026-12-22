//! XDG base directories. macOS uses the same ones, so that both systems share their documentation.

use std::{env, ffi::OsString, path::PathBuf};

use super::absolute;

pub(super) fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME").and_then(absolute)
}

pub(super) fn config_home() -> Option<PathBuf> {
    base_dir(env::var_os("XDG_CONFIG_HOME"), home_dir(), ".config")
}

pub(super) fn data_home() -> Option<PathBuf> {
    base_dir(env::var_os("XDG_DATA_HOME"), home_dir(), ".local/share")
}

fn base_dir(
    variable: Option<OsString>,
    home: Option<PathBuf>,
    below_home: &str,
) -> Option<PathBuf> {
    variable
        .and_then(absolute)
        .or_else(|| home.map(|dir| dir.join(below_home)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_directories_need_an_absolute_path() {
        let os = |raw: &str| Some(OsString::from(raw));
        let home = || os("/home/user").and_then(absolute);
        assert_eq!(
            base_dir(os("/xdg"), home(), ".config"),
            Some(PathBuf::from("/xdg"))
        );
        for ignored in [None, os(""), os("relative")] {
            assert_eq!(
                base_dir(ignored, home(), ".local/share"),
                Some(PathBuf::from("/home/user/.local/share"))
            );
        }
        assert_eq!(base_dir(None, None, ".config"), None);
        assert_eq!(os("").and_then(absolute), None);
        assert_eq!(os("relative").and_then(absolute), None);
    }
}
