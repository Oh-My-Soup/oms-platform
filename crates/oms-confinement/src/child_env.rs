//! What the cleared environment of a child process needs on each system.

use std::env;

/// Locale with UTF-8 text and otherwise neutral rules, for `LANG` and `LC_ALL`.
pub const CHILD_LOCALE: &str = if cfg!(target_os = "macos") {
    // Older versions of macOS have no `C.UTF-8`.
    "en_US.UTF-8"
} else {
    "C.UTF-8"
};

/// Variables that lead Windows programs to system files, to the folders of the user and to a
/// temporary folder. Without `SystemRoot`, sockets and cryptography do not work.
const WINDOWS_VARIABLES: &[&str] = &[
    "ALLUSERSPROFILE",
    "APPDATA",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "COMPUTERNAME",
    "ComSpec",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "PUBLIC",
    "SystemDrive",
    "SystemRoot",
    "TEMP",
    "TMP",
    "USERDOMAIN",
    "USERNAME",
    "USERPROFILE",
    "windir",
];

/// Variables that programs of this system need in every environment, with the values of this
/// process. Empty on Linux. None of them holds a secret.
pub fn system_variables() -> Vec<(String, String)> {
    let names: &[&str] = if cfg!(windows) {
        WINDOWS_VARIABLES
    } else if cfg!(target_os = "macos") {
        // The temporary folder of the user. Programs would use the one of all users without it.
        &["TMPDIR"]
    } else {
        &[]
    };
    names
        .iter()
        .filter_map(|name| Some(((*name).to_owned(), env::var(name).ok()?)))
        .collect()
}

/// The `PATH` of a child that has no other: the usual system folders, and on macOS those of
/// Homebrew. Windows has no usual folders, so there it is the absolute folders of the host `PATH`.
pub fn default_search_path() -> String {
    if cfg!(windows) {
        absolute_folders(&env::var("PATH").unwrap_or_default())
    } else if cfg!(target_os = "macos") {
        "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
            .to_owned()
    } else {
        "/usr/local/bin:/usr/bin:/bin".to_owned()
    }
}

/// The search path without relative folders, which would mean the working directory of the child.
fn absolute_folders(search_path: &str) -> String {
    let folders = env::split_paths(search_path).filter(|folder| folder.is_absolute());
    env::join_paths(folders)
        .ok()
        .and_then(|joined| joined.into_string().ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_folders_are_not_searched() {
        let absolute = env::temp_dir();
        let host = env::join_paths([
            "relative".into(),
            absolute.clone(),
            std::path::PathBuf::new(),
        ])
        .unwrap();
        assert_eq!(
            absolute_folders(host.to_str().unwrap()),
            absolute.to_str().unwrap()
        );
    }

    #[test]
    fn the_default_search_path_is_absolute() {
        let search_path = default_search_path();
        assert_ne!(search_path, "");
        assert!(env::split_paths(&search_path).all(|folder| folder.is_absolute()));
    }

    #[cfg(windows)]
    #[test]
    fn windows_programs_find_the_system_folder() {
        assert!(
            system_variables()
                .iter()
                .any(|(name, value)| name == "SystemRoot" && !value.is_empty())
        );
    }
}
