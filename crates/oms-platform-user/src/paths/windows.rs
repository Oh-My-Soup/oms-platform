//! Path prefixes, and renames while other programs have files open.

use std::{
    ffi::{OsStr, OsString},
    fs, io,
    path::{self, Component, Path, PathBuf, Prefix},
    thread,
    time::Duration,
};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION,
};

use crate::windows::to_wide;

/// Waits between the attempts to change a file that is open, about one second in total.
const RETRY_DELAYS: [Duration; 7] = [
    Duration::from_millis(5),
    Duration::from_millis(10),
    Duration::from_millis(25),
    Duration::from_millis(60),
    Duration::from_millis(150),
    Duration::from_millis(300),
    Duration::from_millis(450),
];

pub(super) fn shell_path(path: &Path) -> PathBuf {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return path.to_path_buf();
    };
    let root = match prefix.kind() {
        Prefix::VerbatimDisk(letter) => OsString::from(format!("{}:\\", char::from(letter))),
        Prefix::VerbatimUNC(server, share) => {
            let mut root = OsString::from(r"\\");
            root.push(server);
            root.push(r"\");
            root.push(share);
            root.push(r"\");
            root
        }
        _ => return path.to_path_buf(),
    };
    let mut plain = PathBuf::from(root);
    for component in components {
        match component {
            Component::RootDir => {}
            Component::Normal(name) if is_plain_name(name) => plain.push(name),
            _ => return path.to_path_buf(),
        }
    }
    plain
}

/// Whether Windows takes the name literally in a path without prefix.
fn is_plain_name(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    if name.ends_with(['.', ' ']) || name.contains('/') {
        return false;
    }
    let stem = name.split(['.', ':']).next().unwrap_or(&name).trim_end();
    !is_device_name(stem)
}

fn is_device_name(stem: &str) -> bool {
    const DEVICES: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
    if DEVICES
        .iter()
        .any(|device| stem.eq_ignore_ascii_case(device))
    {
        return true;
    }
    let mut characters = stem.chars();
    let Some(number) = characters.next_back() else {
        return false;
    };
    let port = characters.as_str();
    (port.eq_ignore_ascii_case("COM") || port.eq_ignore_ascii_case("LPT"))
        && matches!(number, '0'..='9' | '¹' | '²' | '³')
}

pub(super) fn rename(from: &Path, to: &Path) -> io::Result<()> {
    retry_while_open(|| fs::rename(from, to))
}

pub(super) fn hard_link(from: &Path, to: &Path) -> io::Result<()> {
    retry_while_open(|| fs::hard_link(from, to))
}

pub(super) fn remove_file(path: &Path) -> io::Result<()> {
    retry_while_open(|| fs::remove_file(path))
}

/// Repeats `change` for up to about one second while it fails because another program, such as a
/// virus scanner, has a file open. This blocks the thread.
///
/// A real lack of permission also reports "access denied" and is returned after the last attempt.
pub fn retry_while_open<T>(mut change: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for delay in RETRY_DELAYS {
        match change() {
            Err(error) if is_blocked_by_open_file(&error) => thread::sleep(delay),
            finished => return finished,
        }
    }
    change()
}

fn is_blocked_by_open_file(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| {
        [
            ERROR_ACCESS_DENIED,
            ERROR_SHARING_VIOLATION,
            ERROR_LOCK_VIOLATION,
        ]
        .contains(&code.cast_unsigned())
    })
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "flushing a directory fails on Unix"
)]
pub(super) fn sync_directory(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// The absolute path for a system call, with a closing null and with the prefix that lifts the
/// limit of 260 characters.
pub fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let absolute = path::absolute(path)?;
    let Some(Component::Prefix(prefix)) = absolute.components().next() else {
        return to_wide(absolute.as_os_str());
    };
    let text = absolute.as_os_str();
    let mut long = OsString::new();
    match prefix.kind() {
        Prefix::Disk(_) => {
            long.push(r"\\?\");
            long.push(text);
        }
        Prefix::UNC(server, share) => {
            long.push(r"\\?\UNC\");
            long.push(server);
            long.push(r"\");
            long.push(share);
            for component in absolute.components().skip(2) {
                long.push(r"\");
                long.push(component);
            }
        }
        _ => long.push(text),
    }
    to_wide(&long)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_prefix_is_removed_where_the_meaning_stays() {
        for (canonical, plain) in [
            (r"\\?\C:\", r"C:\"),
            (r"\\?\C:\Users\me\ü.txt", r"C:\Users\me\ü.txt"),
            (r"\\?\UNC\server\share\dir", r"\\server\share\dir"),
            (r"C:\work", r"C:\work"),
            (r"\\server\share\dir", r"\\server\share\dir"),
            (r"relative\dir", r"relative\dir"),
            (r"\\?\C:\console\com10", r"C:\console\com10"),
        ] {
            assert_eq!(shell_path(Path::new(canonical)).as_os_str(), plain);
        }
        for kept in [
            r"\\?\C:\work\nul",
            r"\\?\C:\work\Com1.txt",
            r"\\?\C:\work\LPT²",
            r"\\?\C:\work\dir.",
            r"\\?\C:\work \file",
            r"\\?\Volume{0a1b}\file",
        ] {
            assert_eq!(shell_path(Path::new(kept)).as_os_str(), kept);
        }
    }

    #[test]
    fn system_calls_get_long_paths() {
        let long = |path: &str| {
            let mut wide = wide_path(Path::new(path)).unwrap();
            assert_eq!(wide.pop(), Some(0));
            String::from_utf16(&wide).unwrap()
        };
        assert_eq!(long(r"C:\work\file"), r"\\?\C:\work\file");
        assert_eq!(
            long(r"\\server\share\dir\file"),
            r"\\?\UNC\server\share\dir\file"
        );
        assert_eq!(long(r"\\?\C:\work"), r"\\?\C:\work");
        assert!(wide_path(Path::new("C:\\a\0b")).is_err());
    }
}
