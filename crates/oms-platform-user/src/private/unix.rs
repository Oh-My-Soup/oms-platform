//! File modes and owners.

use std::{
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    io::{self, ErrorKind},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

use crate::{
    atomic_file::{refuse_link, symlink_refused},
    unix::effective_user_id,
};

const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
const PUBLIC_FILE_MODE: u32 = 0o644;
const WRITABLE_BY_GROUP: u32 = 0o020;
const WRITABLE_BY_OTHERS: u32 = 0o002;

pub(super) fn create_dir(dir: &Path) -> io::Result<()> {
    DirBuilder::new().mode(DIRECTORY_MODE).create(dir)
}

pub(super) fn trust_dir(dir: &Path) -> io::Result<()> {
    check_owner_only(dir)?;
    let mode = fs::symlink_metadata(dir)?.mode();
    if mode & WRITABLE_BY_GROUP != 0 {
        let narrowed = mode & 0o7777 & !WRITABLE_BY_GROUP;
        fs::set_permissions(dir, Permissions::from_mode(narrowed))?;
    }
    Ok(())
}

pub(super) fn create_new_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(path)
}

/// The mode is set again because the umask can take read permission away.
pub(super) fn create_public_file(path: &Path) -> io::Result<File> {
    let file = create_new_file(path)?;
    file.set_permissions(Permissions::from_mode(PUBLIC_FILE_MODE))?;
    Ok(file)
}

pub(super) fn open_or_create_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(FILE_MODE)
        .open(path)
}

/// Uses the path and no file descriptor: closing a descriptor of a SQLite database would drop the
/// locks that this process holds on it.
pub(super) fn restrict_existing(path: &Path) -> io::Result<()> {
    refuse_link(path)?;
    let mode = if fs::symlink_metadata(path)?.is_dir() {
        DIRECTORY_MODE
    } else {
        FILE_MODE
    };
    fs::set_permissions(path, Permissions::from_mode(mode))
}

pub(super) fn check_owner_only(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(symlink_refused(path));
    }
    check_owner_and_mode(meta.uid(), effective_user_id(), meta.mode())
}
pub(super) fn check_private(path: &Path) -> io::Result<()> {
    const ACCESSIBLE_BY_OTHERS: u32 = 0o077;

    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(symlink_refused(path));
    }
    check_owner_and_mode(meta.uid(), effective_user_id(), meta.mode())?;
    if meta.mode() & ACCESSIBLE_BY_OTHERS != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "other users can access it",
        ));
    }
    Ok(())
}

fn check_owner_and_mode(owner: u32, user: u32, mode: u32) -> io::Result<()> {
    let problem = if owner != user {
        format!("it belongs to user {owner}, not to user {user}")
    } else if mode & WRITABLE_BY_OTHERS != 0 {
        "every user can write to it".to_owned()
    } else {
        return Ok(());
    };
    Err(io::Error::new(ErrorKind::PermissionDenied, problem))
}

pub(super) fn is_owned_by_user(path: &Path) -> io::Result<bool> {
    Ok(fs::symlink_metadata(path)?.uid() == effective_user_id())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use tempfile::TempDir;

    use super::*;
    use crate::{private, replace_public_file};

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o777
    }

    #[test]
    fn foreign_or_world_writable_files_are_refused() {
        assert!(check_owner_and_mode(1000, 1000, 0o40700).is_ok());
        assert!(check_owner_and_mode(1000, 1000, 0o40755).is_ok());
        assert!(check_owner_and_mode(1000, 1000, 0o40707).is_err());
        let error = check_owner_and_mode(1001, 1000, 0o40700).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        assert_eq!(
            error.to_string(),
            "it belongs to user 1001, not to user 1000"
        );

        let root = TempDir::new().unwrap();
        let open_dir = root.path().join("open");
        fs::create_dir(&open_dir).unwrap();
        fs::set_permissions(&open_dir, Permissions::from_mode(0o777)).unwrap();
        let error = private::create_trusted_dir(&open_dir).unwrap_err();
        assert_eq!(error.to_string(), "every user can write to it");
    }
    #[test]
    fn files_readable_by_other_users_are_not_private() {
        let root = TempDir::new().unwrap();
        let private_file = root.path().join("private-file");
        fs::write(&private_file, "secret").unwrap();
        fs::set_permissions(&private_file, Permissions::from_mode(0o640)).unwrap();
        let error = private::check_private(&private_file).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "other users can access it");
        fs::set_permissions(&private_file, Permissions::from_mode(0o600)).unwrap();
        private::check_private(&private_file).unwrap();
    }

    #[test]
    fn links_are_not_private() {
        let root = TempDir::new().unwrap();
        let target = root.path().join("target");
        fs::write(&target, "secret").unwrap();
        fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();
        let link = root.path().join("link");
        symlink(&target, &link).unwrap();
        // Links have their own mode on macOS, and this one would pass the check of the mode.
        #[cfg(target_os = "macos")]
        {
            let changed = std::process::Command::new("/bin/chmod")
                .args(["-h", "700"])
                .arg(&link)
                .status()
                .unwrap();
            assert!(changed.success());
            assert_eq!(mode_of(&link), 0o700);
        }

        let error = private::check_private(&link).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            format!("`{}` is a symlink", link.display())
        );
    }

    #[test]
    fn links_are_not_owner_only() {
        let root = TempDir::new().unwrap();
        let target = root.path().join("target");
        fs::write(&target, "content").unwrap();
        fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();
        let link = root.path().join("link");
        symlink(&target, &link).unwrap();
        // Links have their own mode on macOS, and 0o755 would pass the mode check.
        #[cfg(target_os = "macos")]
        {
            let changed = std::process::Command::new("/bin/chmod")
                .args(["-h", "755"])
                .arg(&link)
                .status()
                .unwrap();
            assert!(changed.success());
            assert_eq!(mode_of(&link), 0o755);
        }

        let error = private::check_owner_only(&link).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            format!("`{}` is a symlink", link.display())
        );
    }

    #[test]
    fn group_write_permission_is_removed_and_the_rest_is_kept() {
        let root = TempDir::new().unwrap();
        let dir = root.path().join("data");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o775)).unwrap();
        private::create_trusted_dir(&dir).unwrap();
        assert_eq!(mode_of(&dir), 0o755);
    }

    #[test]
    fn modes_are_exact() {
        let root = TempDir::new().unwrap();
        let dir = root.path().join("private");
        private::create_dir_all(&dir).unwrap();
        assert_eq!(mode_of(&dir), 0o700);

        let created = dir.join("created");
        drop(private::create_new_file(&created).unwrap());
        let opened = dir.join("opened");
        drop(private::open_or_create_file(&opened).unwrap());
        let replaced = dir.join("replaced");
        fs::write(&replaced, "old").unwrap();
        private::replace_file(&replaced, b"new").unwrap();
        for path in [&created, &opened, &replaced] {
            assert_eq!(mode_of(path), 0o600, "{}", path.display());
        }
        replace_public_file(&replaced, b"public").unwrap();
        assert_eq!(mode_of(&replaced), 0o644);

        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        private::restrict_existing(&dir).unwrap();
        private::restrict_existing(&replaced).unwrap();
        assert_eq!(mode_of(&dir), 0o700);
        assert_eq!(mode_of(&replaced), 0o600);
    }
}
