//! File modes and owners.

use std::{
    ffi::CString,
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    io::{self, ErrorKind},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

use crate::{atomic_file::symlink_refused, unix::effective_user_id};

const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
const FILE_MODE_T: libc::mode_t = 0o600;
const PUBLIC_FILE_MODE: u32 = 0o644;
const WRITABLE_BY_GROUP: u32 = 0o020;
const WRITABLE_BY_OTHERS: u32 = 0o002;

/// Linux `fchmodat2(2)` syscall number (`__NR_fchmodat2`), or `None` on architectures whose
/// number is not listed here (which fail closed as if the kernel returned `ENOSYS`).
///
/// Defined locally instead of referencing `libc::SYS_fchmodat2` because `libc` <= 0.2.191 omits
/// `SYS_fchmodat2` on `aarch64-unknown-linux-gnu` and several other Linux targets.
#[cfg(target_os = "linux")]
const SYS_FCHMODAT2: Option<libc::c_long> =
    fchmodat2_syscall_number(std::env::consts::ARCH, usize::BITS);

#[cfg(target_os = "linux")]
const fn fchmodat2_syscall_number(arch: &str, pointer_bits: u32) -> Option<libc::c_long> {
    const UNIFIED_NR: libc::c_long = 452;
    const X32_SYSCALL_BIT: libc::c_long = 0x4000_0000;

    match (arch.as_bytes(), pointer_bits) {
        (b"x86_64", 64)
        | (
            b"aarch64" | b"arm" | b"loongarch64" | b"m68k" | b"powerpc" | b"powerpc64" | b"riscv32"
            | b"riscv64" | b"s390x" | b"sparc" | b"sparc64" | b"x86",
            _,
        ) => Some(UNIFIED_NR),
        (b"x86_64", 32) => X32_SYSCALL_BIT.checked_add(UNIFIED_NR),
        _ => None,
    }
}

pub(super) fn create_dir(dir: &Path) -> io::Result<()> {
    DirBuilder::new().mode(DIRECTORY_MODE).create(dir)
}

pub(super) fn trust_dir(dir: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() {
        return Err(symlink_refused(dir));
    }
    let user = effective_user_id();
    check_owner_and_mode(meta.uid(), user, meta.mode())?;
    if meta.mode() & WRITABLE_BY_GROUP != 0 {
        let handle = open_dir_nofollow(dir)?;
        let open_meta = handle.metadata()?;
        check_owner_and_mode(open_meta.uid(), user, open_meta.mode())?;
        if open_meta.mode() & WRITABLE_BY_GROUP != 0 {
            let narrowed = open_meta.mode() & 0o7777 & !WRITABLE_BY_GROUP;
            handle.set_permissions(Permissions::from_mode(narrowed))?;
        }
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

/// Restricts an existing directory via an `O_NOFOLLOW` descriptor, and an existing regular file
/// without opening a file descriptor (closing any descriptor of a SQLite database would drop the
/// POSIX `fcntl` locks that this process holds on it).
pub(super) fn restrict_existing(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(symlink_refused(path));
    }
    let user = effective_user_id();
    check_owner(meta.uid(), user)?;
    if meta.is_dir() {
        restrict_existing_dir(path, user)
    } else {
        restrict_existing_file(path)
    }
}

fn open_dir_nofollow(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| {
            if error.raw_os_error() == Some(libc::ELOOP)
                || (error.raw_os_error() == Some(libc::ENOTDIR) && path.is_symlink())
            {
                symlink_refused(path)
            } else {
                error
            }
        })
}

fn restrict_existing_dir(path: &Path, user: u32) -> io::Result<()> {
    let dir = open_dir_nofollow(path)?;
    let meta = dir.metadata()?;
    check_owner(meta.uid(), user)?;
    dir.set_permissions(Permissions::from_mode(DIRECTORY_MODE))
}

#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "calls fchmodat2(2) with AT_SYMLINK_NOFOLLOW to avoid opening a file descriptor"
)]
fn fchmodat2_nofollow(path: &Path) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "the path contains a null byte"))?;
    let Some(syscall_number) = SYS_FCHMODAT2 else {
        return Err(io::Error::from_raw_os_error(libc::ENOSYS));
    };
    // SAFETY: `c_path` is a live NUL-terminated path for the whole call.
    let ret = unsafe {
        libc::syscall(
            syscall_number,
            libc::AT_FDCWD,
            c_path.as_ptr(),
            FILE_MODE_T,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn restrict_existing_file(path: &Path) -> io::Result<()> {
    restrict_existing_file_with(path, fchmodat2_nofollow)
}

#[cfg(target_os = "linux")]
fn restrict_existing_file_with<F>(path: &Path, chmod_nofollow: F) -> io::Result<()>
where
    F: FnOnce(&Path) -> io::Result<()>,
{
    match chmod_nofollow(path) {
        Ok(()) => Ok(()),
        Err(error) => match error.raw_os_error() {
            // Linux `fchmodat2(..., AT_SYMLINK_NOFOLLOW)` rejects symlinks with EOPNOTSUPP.
            Some(libc::EOPNOTSUPP)
                if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) =>
            {
                Err(symlink_refused(path))
            }
            // Fail closed when `fchmodat2(2)` is unavailable (Linux < 6.6 or unlisted arch):
            // path-following `chmod(2)` would follow a swapped symlink, and opening a file
            // descriptor would release SQLite's POSIX `fcntl` locks when closed.
            Some(libc::ENOSYS) => Err(io::Error::new(
                ErrorKind::Unsupported,
                format!(
                    "cannot restrict `{}` without following symlinks: fchmodat2(2) is unavailable",
                    path.display()
                ),
            )),
            _ => Err(error),
        },
    }
}

#[cfg(not(target_os = "linux"))]
#[expect(
    unsafe_code,
    reason = "calls fchmodat(2) with AT_SYMLINK_NOFOLLOW to avoid opening a file descriptor"
)]
fn restrict_existing_file(path: &Path) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "the path contains a null byte"))?;
    // SAFETY: `c_path` is a live NUL-terminated path for the whole call.
    let ret = unsafe {
        libc::fchmodat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            FILE_MODE_T,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    // Confirm the entry was not swapped to a symlink before `fchmodat` ran.
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(symlink_refused(path));
    }
    Ok(())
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

fn check_owner(owner: u32, user: u32) -> io::Result<()> {
    if owner != user {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("it belongs to user {owner}, not to user {user}"),
        ));
    }
    Ok(())
}

fn check_owner_and_mode(owner: u32, user: u32, mode: u32) -> io::Result<()> {
    check_owner(owner, user)?;
    if mode & WRITABLE_BY_OTHERS != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "every user can write to it",
        ));
    }
    Ok(())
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

    #[test]
    fn restrict_existing_refuses_foreign_owner_and_symlinks() {
        let user = effective_user_id();
        if user != 0 {
            let error = private::restrict_existing(Path::new("/")).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied);
            assert_eq!(error.raw_os_error(), None);
            assert_eq!(
                error.to_string(),
                format!("it belongs to user 0, not to user {user}")
            );
        }

        let root = TempDir::new().unwrap();
        let target_file = root.path().join("target-file");
        fs::write(&target_file, "content").unwrap();
        fs::set_permissions(&target_file, Permissions::from_mode(0o644)).unwrap();
        let file_link = root.path().join("file-link");
        symlink(&target_file, &file_link).unwrap();

        let target_dir = root.path().join("target-dir");
        fs::create_dir(&target_dir).unwrap();
        fs::set_permissions(&target_dir, Permissions::from_mode(0o755)).unwrap();
        let dir_link = root.path().join("dir-link");
        symlink(&target_dir, &dir_link).unwrap();

        for link in [&file_link, &dir_link] {
            let error = private::restrict_existing(link).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert_eq!(
                error.to_string(),
                format!("`{}` is a symlink", link.display())
            );
        }
        assert_eq!(mode_of(&target_file), 0o644);
        assert_eq!(mode_of(&target_dir), 0o755);

        // Even if swapped to a symlink after the initial metadata check, opening the directory
        // with O_NOFOLLOW still refuses the link without touching the target.
        let dir_error = restrict_existing_dir(&dir_link, user).unwrap_err();
        assert_eq!(dir_error.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            dir_error.to_string(),
            format!("`{}` is a symlink", dir_link.display())
        );
        assert_eq!(mode_of(&target_dir), 0o755);

        // Ownership is also re-checked against the open directory descriptor.
        let wrong_user = user.wrapping_add(1);
        let owner_error = restrict_existing_dir(&target_dir, wrong_user).unwrap_err();
        assert_eq!(owner_error.kind(), ErrorKind::PermissionDenied);
        assert_eq!(
            owner_error.to_string(),
            format!("it belongs to user {user}, not to user {wrong_user}")
        );
        assert_eq!(mode_of(&target_dir), 0o755);
    }

    #[cfg(target_os = "linux")]
    fn kernel_supports_fchmodat2(missing_path: &Path) -> bool {
        !matches!(
            fchmodat2_nofollow(missing_path),
            Err(error) if error.raw_os_error() == Some(libc::ENOSYS)
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fchmodat2_syscall_number_matches_supported_linux_architectures_and_falls_back_otherwise() {
        assert_eq!(fchmodat2_syscall_number("x86_64", 64), Some(452));
        assert_eq!(fchmodat2_syscall_number("aarch64", 64), Some(452));
        assert_eq!(fchmodat2_syscall_number("aarch64", 32), Some(452));
        assert_eq!(fchmodat2_syscall_number("riscv64", 64), Some(452));
        assert_eq!(fchmodat2_syscall_number("x86_64", 32), Some(0x4000_01c4));
        assert_eq!(fchmodat2_syscall_number("mips64", 64), None);
        assert_eq!(fchmodat2_syscall_number("unknown-arch", 64), None);

        #[cfg(target_arch = "aarch64")]
        assert_eq!(SYS_FCHMODAT2, Some(452));
        #[cfg(all(
            any(target_env = "gnu", target_env = "musl"),
            any(target_arch = "x86_64", target_arch = "x86")
        ))]
        assert_eq!(SYS_FCHMODAT2, Some(libc::SYS_fchmodat2));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restrict_existing_file_fails_closed_when_fchmodat2_returns_enosys() {
        let root = TempDir::new().unwrap();
        let target_file = root.path().join("target-file");
        fs::write(&target_file, "content").unwrap();
        fs::set_permissions(&target_file, Permissions::from_mode(0o644)).unwrap();
        let file_link = root.path().join("file-link");
        symlink(&target_file, &file_link).unwrap();

        let enosys = |_: &Path| Err(io::Error::from_raw_os_error(libc::ENOSYS));

        let link_error = restrict_existing_file_with(&file_link, enosys).unwrap_err();
        assert_eq!(link_error.kind(), ErrorKind::Unsupported);
        assert!(
            link_error
                .to_string()
                .contains("fchmodat2(2) is unavailable")
        );
        assert_eq!(mode_of(&target_file), 0o644);

        let file_error = restrict_existing_file_with(&target_file, enosys).unwrap_err();
        assert_eq!(file_error.kind(), ErrorKind::Unsupported);
        assert!(
            file_error
                .to_string()
                .contains("fchmodat2(2) is unavailable")
        );
        assert_eq!(mode_of(&target_file), 0o644);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn restrict_existing_file_refuses_symlink_without_changing_target() {
        let root = TempDir::new().unwrap();
        let target_file = root.path().join("target-file");
        fs::write(&target_file, "content").unwrap();
        fs::set_permissions(&target_file, Permissions::from_mode(0o644)).unwrap();
        let file_link = root.path().join("file-link");
        symlink(&target_file, &file_link).unwrap();

        #[cfg(target_os = "linux")]
        if !kernel_supports_fchmodat2(&root.path().join("missing-fchmodat2-probe")) {
            let link_error = restrict_existing_file(&file_link).unwrap_err();
            assert_eq!(link_error.kind(), ErrorKind::Unsupported);
            assert_eq!(mode_of(&target_file), 0o644);
            let file_error = restrict_existing_file(&target_file).unwrap_err();
            assert_eq!(file_error.kind(), ErrorKind::Unsupported);
            assert_eq!(mode_of(&target_file), 0o644);
            return;
        }

        // Bypass `restrict_existing`'s upfront `symlink_metadata` check to exercise the
        // AT_SYMLINK_NOFOLLOW defense directly as if the path were swapped to a symlink mid-call.
        let error = restrict_existing_file(&file_link).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            format!("`{}` is a symlink", file_link.display())
        );
        assert_eq!(mode_of(&target_file), 0o644);

        restrict_existing_file(&target_file).unwrap();
        assert_eq!(mode_of(&target_file), 0o600);
    }
}
