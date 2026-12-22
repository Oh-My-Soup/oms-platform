//! Names and links that only exist on Windows.
//!
//! Wine has no reparse points and no data streams, so the parts that need them run on Windows only.

#![expect(unsafe_code, reason = "asks Windows for the short name of a file")]

use std::{
    ffi::OsStr,
    fs,
    os::windows::{ffi::OsStrExt, fs::symlink_file},
    path::Path,
    process::Command,
};

use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

use super::{TarGzBuilder, TempTestDir};
use crate::{
    ConfinedRoot, EntryKind, ExtractLimits, FsSafeError, extract_tar_gz_confined,
    validate_relative_path,
};

/// `ERROR_PRIVILEGE_NOT_HELD`: only administrators and developer mode may create symlinks.
const PRIVILEGE_NOT_HELD: i32 = 1314;

fn is_wine() -> bool {
    Path::new(r"C:\windows\system32\winecfg.exe").exists()
}

/// Creates a symlink to a file. `false` without the privilege for that, and on Wine.
pub(super) fn link_file(target: &Path, link: &Path) -> bool {
    if is_wine() {
        return false;
    }
    match symlink_file(target, link) {
        Ok(()) => true,
        Err(error) if error.raw_os_error() == Some(PRIVILEGE_NOT_HELD) => false,
        Err(error) => panic!("create symlink: {error}"),
    }
}

/// Creates a junction, which needs no privilege. `false` on Wine.
pub(crate) fn link_dir(target: &Path, link: &Path) -> bool {
    if is_wine() {
        return false;
    }
    let made = Command::new("cmd")
        .args(["/d", "/c", "mklink", "/j"])
        .args([link, target])
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    true
}

/// The short name that Windows gave to a file, `None` if this drive has none.
fn short_name(path: &Path) -> Option<String> {
    let long: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut short = [0_u16; 1024];
    // SAFETY: `long` ends in NUL, and `short` has room for the given number of characters.
    let length = unsafe { GetShortPathNameW(long.as_ptr(), short.as_mut_ptr(), 1024) };
    let short = String::from_utf16(&short[..usize::try_from(length).unwrap()]).unwrap();
    let name = short.rsplit('\\').next().unwrap();
    (OsStr::new(name) != path.file_name().unwrap()).then(|| name.to_owned())
}

#[test]
fn a_short_name_opens_nothing() {
    let tmp = TempTestDir::new("short-name");
    let secrets = tmp.path().join("secret-directory");
    fs::create_dir(&secrets).unwrap();
    fs::write(secrets.join("private-key.pem"), b"key").unwrap();
    let Some(short_dir) = short_name(&secrets) else {
        assert!(!is_wine(), "Wine has short names");
        return;
    };
    let short_file = short_name(&secrets.join("private-key.pem")).unwrap();

    let root = ConfinedRoot::open(tmp.path()).unwrap();
    for rel in [
        format!("{short_dir}/private-key.pem"),
        format!("secret-directory/{short_file}"),
        format!("secret-directory/{}", short_file.to_lowercase()),
    ] {
        for refused in [
            root.read_file_bounded(&rel, 10).map(drop),
            root.stat_entry(&rel).map(drop),
            root.alternate_streams(&rel).map(drop),
        ] {
            assert!(
                matches!(refused, Err(FsSafeError::PathEscape { .. })),
                "{rel}: {refused:?}"
            );
        }
    }
    assert!(matches!(
        root.list_dir_bounded(&short_dir, 10),
        Err(FsSafeError::PathEscape { .. })
    ));

    let mut builder = TarGzBuilder::default();
    builder.push_file(&format!("{short_dir}/planted.txt"), 0o644, b"x");
    assert!(matches!(
        extract_tar_gz_confined(&builder.finish_gz(), tmp.path(), ExtractLimits::default()),
        Err(FsSafeError::PathEscape { .. })
    ));
    assert!(!secrets.join("planted.txt").exists());

    // A long name may look like a short one, and case does not matter.
    fs::write(tmp.path().join("notes~1.txt"), b"notes").unwrap();
    for rel in ["notes~1.txt", "NOTES~1.TXT"] {
        assert_eq!(root.read_file_bounded(rel, 10).unwrap().bytes, b"notes");
    }
}

#[test]
fn a_name_that_windows_does_not_take_literally_is_refused() {
    for rel in [
        "file.txt:hidden",
        "file.txt::$DATA",
        "dir::$INDEX_ALLOCATION/file.txt",
        "dir:x/file.txt",
        "what?",
        "a*",
        "a|b",
        "a<b",
        "a>b",
        "a\"b",
        "NUL",
        "nul.txt",
        "COM\u{b9}",
        "CONIN$",
        "file.txt.",
        "file.txt ",
    ] {
        assert!(
            matches!(
                validate_relative_path(rel),
                Err(FsSafeError::InvalidPath { .. })
            ),
            "{rel}"
        );
    }
}

#[test]
fn alternate_streams_are_reported() {
    if is_wine() {
        return;
    }
    let tmp = TempTestDir::new("streams");
    fs::create_dir(tmp.path().join("dir")).unwrap();
    fs::write(tmp.path().join("dir/file.txt"), b"data").unwrap();
    fs::write(tmp.path().join("dir/file.txt:hidden"), b"x").unwrap();
    for index in 0..200 {
        fs::write(tmp.path().join(format!("dir:stream-{index}")), b"x").unwrap();
    }

    let root = ConfinedRoot::open(tmp.path()).unwrap();
    assert_eq!(root.alternate_streams("dir/file.txt").unwrap(), ["hidden"]);
    assert_eq!(root.alternate_streams("dir").unwrap().len(), 200);
    assert_eq!(root.alternate_streams("").unwrap(), [""; 0]);
    let listed = root.list_dir_bounded("dir", 10).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].kind, EntryKind::File);
}
