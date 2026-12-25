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

#[test]
fn sqlite_helpers_prepare_private_files_and_harden_sidecars() {
    let root = TempDir::new().unwrap();
    let db_dir = root.path().join("state").join("db");
    let db_path = db_dir.join("store.sqlite");

    // Creates missing private parent directory and private database file.
    private::prepare_private_sqlite_file(&db_path).unwrap();
    assert!(db_path.is_file());
    // Calling again on an existing file succeeds without overwriting contents.
    fs::write(&db_path, b"sqlite-data").unwrap();
    private::prepare_private_sqlite_file(&db_path).unwrap();
    assert_eq!(fs::read(&db_path).unwrap(), b"sqlite-data");

    // Create WAL and SHM sidecar files and harden the database + sidecars.
    let wal_path = db_dir.join("store.sqlite-wal");
    let shm_path = db_dir.join("store.sqlite-shm");
    fs::write(&wal_path, b"wal").unwrap();
    fs::write(&shm_path, b"shm").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        // Loosen permissions on directory, database, and sidecars.
        fs::set_permissions(&db_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&shm_path, fs::Permissions::from_mode(0o644)).unwrap();

        // prepare tightens owned non-shared existing parent directory back to 0700.
        private::prepare_private_sqlite_file(&db_path).unwrap();
        assert_eq!(fs::symlink_metadata(&db_dir).unwrap().mode() & 0o777, 0o700);

        // harden restricts database and regular -wal/-shm sidecars to 0600.
        private::harden_sqlite_db_files(&db_path).unwrap();
        assert_eq!(
            fs::symlink_metadata(&db_path).unwrap().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(&wal_path).unwrap().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(&shm_path).unwrap().mode() & 0o777,
            0o600
        );
    }

    #[cfg(not(unix))]
    {
        private::harden_sqlite_db_files(&db_path).unwrap();
    }

    // Concurrent prepare calls on a fresh path serialize cleanly under CREATE_LOCK.
    let race_path = root.path().join("concurrent").join("race.sqlite");
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let path = race_path.clone();
            std::thread::spawn(move || private::prepare_private_sqlite_file(&path).unwrap())
        })
        .collect();
    for handle in threads {
        handle.join().unwrap();
    }
    assert!(race_path.is_file());
}

#[test]
fn sqlite_helpers_refuse_symlinked_database_parent_and_skip_symlinked_sidecars() {
    let root = TempDir::new().unwrap();
    let real_dir = root.path().join("real");
    let link_dir_path = root.path().join("link-dir");
    fs::create_dir(&real_dir).unwrap();
    if !link_dir(&real_dir, &link_dir_path) {
        return;
    }

    // Symlinked parent directory is rejected.
    let err = private::prepare_private_sqlite_file(&link_dir_path.join("db.sqlite")).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // Symlinked database file is rejected, and symlinked -wal sidecar is never followed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

        let outside = root.path().join("outside.txt");
        fs::write(&outside, b"outside").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o644)).unwrap();

        let linked_db = real_dir.join("linked.sqlite");
        symlink(&outside, &linked_db).unwrap();
        let err = private::prepare_private_sqlite_file(&linked_db).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);

        let real_db = real_dir.join("real.sqlite");
        private::prepare_private_sqlite_file(&real_db).unwrap();
        let linked_wal = real_dir.join("real.sqlite-wal");
        symlink(&outside, &linked_wal).unwrap();

        private::harden_sqlite_db_files(&real_db).unwrap();
        assert_eq!(
            fs::symlink_metadata(&outside).unwrap().mode() & 0o777,
            0o644,
            "harden_sqlite_db_files must not chmod the target of a symlinked -wal sidecar"
        );
    }
}
