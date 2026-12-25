//! Behaviour that is the same on every system. The modes and access rules are tested next to the
//! code of each system.

#![allow(clippy::unwrap_used, reason = "test code")]

use std::{
    fs,
    io::{ErrorKind, Read, Write},
    path::Path,
};

use oms_platform_user::{
    canonicalize, config_home, data_home, home_dir, private, rename, replace_public_file,
    shell_path, sync_directory,
};
use tempfile::TempDir;

fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// `false` if this account may not create symlinks, which Windows only allows in developer mode.
/// Wine 10 reports success and creates nothing.
fn link_dir(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(target, link);
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_dir(target, link);
    linked.is_ok() && link.is_symlink()
}

#[test]
fn directories_are_created_with_their_parents_and_kept() {
    let root = TempDir::new().unwrap();
    let dir = root.path().join("parent").join("private");
    private::create_dir_all(&dir).unwrap();
    fs::write(dir.join("file"), "content").unwrap();
    private::create_dir_all(&dir).unwrap();
    private::create_trusted_dir(&dir).unwrap();
    assert_eq!(names_in(&dir), ["file"]);

    let error = private::create_dir_all(&dir.join("file")).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotADirectory);
}

#[test]
fn a_new_file_never_replaces_another_one() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("file");
    private::create_new_file(&path)
        .unwrap()
        .write_all(b"first")
        .unwrap();
    let error = private::create_new_file(&path).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AlreadyExists);

    let mut content = String::new();
    private::open_or_create_file(&path)
        .unwrap()
        .read_to_string(&mut content)
        .unwrap();
    assert_eq!(content, "first");
    let error = private::create_new_file(&root.path().join("missing").join("file")).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound);
}

#[test]
fn replacing_a_file_leaves_no_temporary_files() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("file");
    private::replace_file(&path, b"first").unwrap();
    private::replace_file(&path, b"second").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"second");
    replace_public_file(&path, b"third").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"third");

    // The rename fails, because a file cannot replace a directory.
    let dir = root.path().join("dir");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("kept"), "").unwrap();
    assert!(private::replace_file(&dir, b"content").is_err());
    assert_eq!(names_in(root.path()), ["dir", "file"]);

    let error = private::replace_file(&root.path().join("missing").join("file"), b"").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound);
}

#[test]
fn creating_a_file_if_absent_never_overwrites_and_leaves_no_temporary_files() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("exclusive");
    assert!(private::create_file_if_absent(&path, b"first").unwrap());
    assert_eq!(fs::read(&path).unwrap(), b"first");
    assert_eq!(names_in(root.path()), ["exclusive"]);

    assert!(!private::create_file_if_absent(&path, b"second").unwrap());
    assert_eq!(fs::read(&path).unwrap(), b"first");
    assert_eq!(names_in(root.path()), ["exclusive"]);

    let error =
        private::create_file_if_absent(&root.path().join("missing").join("file"), b"").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound);
}

#[test]
fn links_are_refused() {
    let root = TempDir::new().unwrap();
    let real = root.path().join("real");
    let link = root.path().join("link");
    fs::create_dir(&real).unwrap();
    if !link_dir(&real, &link) {
        return;
    }
    assert!(private::create_dir_all(&link).is_err());
    assert!(private::create_trusted_dir(&link).is_err());
    assert_eq!(
        private::check_owner_only(&link).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        private::check_private(&link).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert!(private::restrict_existing(&link).is_err());
    assert!(private::replace_file(&link, b"content").is_err());
    assert!(private::replace_file(&link.join("file"), b"content").is_err());
    assert!(private::create_file_if_absent(&link, b"content").is_err());
    assert!(private::create_file_if_absent(&link.join("file"), b"content").is_err());
    assert_eq!(names_in(&real), [""; 0]);
    assert!(link.is_symlink());
}

#[test]
fn renames_and_flushes_work_on_directories() {
    let root = TempDir::new().unwrap();
    let from = root.path().join("from");
    let to = root.path().join("to");
    fs::create_dir(&from).unwrap();
    fs::write(from.join("file"), "content").unwrap();
    rename(&from, &to).unwrap();
    sync_directory(root.path()).unwrap();
    assert_eq!(fs::read(to.join("file")).unwrap(), b"content");
}

#[test]
fn canonical_paths_have_no_prefix() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("file");
    fs::write(&path, "content").unwrap();
    let canonical = canonicalize(&path).unwrap();
    assert!(!canonical.to_string_lossy().contains(r"\\?\"));
    assert_eq!(fs::read(&canonical).unwrap(), b"content");
    assert_eq!(shell_path(&canonical), canonical);
    assert_eq!(
        fs::canonicalize(&canonical).unwrap(),
        fs::canonicalize(&path).unwrap()
    );
}

#[test]
fn known_directories_are_absolute() {
    for dir in [home_dir(), config_home(), data_home()]
        .into_iter()
        .flatten()
    {
        assert!(dir.is_absolute(), "{}", dir.display());
    }
}
