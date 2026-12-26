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
#[cfg(target_os = "linux")]
use std::{
    mem::MaybeUninit,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use crate::{atomic_file::symlink_refused, unix::effective_user_id};

const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
const FILE_MODE_T: libc::mode_t = 0o600;
const PUBLIC_FILE_MODE: u32 = 0o644;
const WRITABLE_BY_GROUP: u32 = 0o020;
const WRITABLE_BY_OTHERS: u32 = 0o002;

/// Linux `fchmodat2(2)` syscall number (`__NR_fchmodat2`), or `None` on architectures whose
/// number is not listed here (which fall back to the `O_PATH` no-follow path as if the kernel
/// returned `ENOSYS`).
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

pub(super) fn create_new_read_write_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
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
/// without opening a normal file descriptor (closing a non-`O_PATH` descriptor of a SQLite
/// database would drop the POSIX `fcntl` locks that this process holds on it).
pub(super) fn restrict_existing(path: &Path) -> io::Result<()> {
    restrict_existing_with(path, restrict_existing_file)
}

fn restrict_existing_with<F>(path: &Path, restrict_file: F) -> io::Result<()>
where
    F: FnOnce(&Path, u32) -> io::Result<()>,
{
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(symlink_refused(path));
    }
    let user = effective_user_id();
    check_owner(meta.uid(), user)?;
    if meta.is_dir() {
        restrict_existing_dir(path, user)
    } else if meta.is_file() && (meta.mode() & 0o7777) == FILE_MODE {
        Ok(())
    } else {
        restrict_file(path, user)
    }
}

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "the path contains a null byte"))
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
    let raw_path = c_path(path)?;
    let Some(syscall_number) = SYS_FCHMODAT2 else {
        return Err(io::Error::from_raw_os_error(libc::ENOSYS));
    };
    // SAFETY: `raw_path` is a live NUL-terminated path for the whole call.
    let ret = unsafe {
        libc::syscall(
            syscall_number,
            libc::AT_FDCWD,
            raw_path.as_ptr(),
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

/// Restricts an existing regular file without following symlinks and without releasing POSIX
/// `fcntl` locks held by this process.
///
/// Opening with `O_PATH | O_NOFOLLOW | O_CLOEXEC` pins the entry without opening it for I/O, so
/// closing the descriptor skips `locks_remove_posix` in Linux `filp_close`. Calling `fstat(2)` on
/// the pinned descriptor rejects symlinks, non-regular files and foreign owners before `chmod(2)`
/// updates `/proc/self/fd/{fd}`.
#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "pins the entry with O_PATH|O_NOFOLLOW, checks fstat(2), and chmods /proc/self/fd without disturbing POSIX locks"
)]
fn restrict_existing_file_via_opath(path: &Path, user: u32) -> io::Result<()> {
    let raw_path = c_path(path)?;
    // SAFETY: `raw_path` is a live NUL-terminated path for the whole call; `O_PATH` does not
    // create a file so no mode argument is read.
    let raw_fd = unsafe {
        libc::openat(
            libc::AT_FDCWD,
            raw_path.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ELOOP)
            && fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
        {
            return Err(symlink_refused(path));
        }
        return Err(error);
    }
    // SAFETY: `raw_fd` was just returned by `openat(2)` and is exclusively owned here.
    let descriptor = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `descriptor` is an open file descriptor and `stat` points to valid writable storage.
    if unsafe { libc::fstat(descriptor.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstat(2)` succeeded and initialized `stat`.
    let stat = unsafe { stat.assume_init() };

    let file_type = stat.st_mode & libc::S_IFMT;
    if file_type == libc::S_IFLNK {
        return Err(symlink_refused(path));
    }
    if file_type != libc::S_IFREG {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("`{}` is not a regular file", path.display()),
        ));
    }
    check_owner(stat.st_uid, user)?;
    if (stat.st_mode & 0o7777) == FILE_MODE_T {
        return Ok(());
    }

    let proc_path =
        CString::new(format!("/proc/self/fd/{}", descriptor.as_raw_fd())).map_err(|_| {
            io::Error::new(
                ErrorKind::InvalidInput,
                "descriptor path contains a null byte",
            )
        })?;
    // SAFETY: `proc_path` is a live NUL-terminated path for the whole call and `descriptor`
    // stays open until after `chmod(2)` returns.
    if unsafe { libc::chmod(proc_path.as_ptr(), FILE_MODE_T) } != 0 {
        return Err(io::Error::last_os_error());
    }
    drop(descriptor);
    Ok(())
}

#[cfg(target_os = "linux")]
fn restrict_existing_file(path: &Path, user: u32) -> io::Result<()> {
    restrict_existing_file_with(path, user, fchmodat2_nofollow)
}

#[cfg(target_os = "linux")]
fn restrict_existing_file_with<F>(path: &Path, user: u32, chmod_nofollow: F) -> io::Result<()>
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
            // Linux < 6.6 (or an unlisted architecture / seccomp filter) returns ENOSYS for
            // `fchmodat2(2)`. Fall back to `O_PATH | O_NOFOLLOW` + `fstat` + `/proc/self/fd`
            // chmod so symlinks are never followed and SQLite POSIX `fcntl` locks stay intact.
            Some(libc::ENOSYS) => restrict_existing_file_via_opath(path, user),
            _ => Err(error),
        },
    }
}

#[cfg(not(target_os = "linux"))]
#[expect(
    unsafe_code,
    reason = "calls fchmodat(2) with AT_SYMLINK_NOFOLLOW to avoid opening a file descriptor"
)]
fn restrict_existing_file(path: &Path, user: u32) -> io::Result<()> {
    let raw_path = c_path(path)?;
    // SAFETY: `raw_path` is a live NUL-terminated path for the whole call.
    let ret = unsafe {
        libc::fchmodat(
            libc::AT_FDCWD,
            raw_path.as_ptr(),
            FILE_MODE_T,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    // Confirm the entry was not swapped to a symlink or foreign file before `fchmodat` ran.
    let after = fs::symlink_metadata(path)?;
    if after.file_type().is_symlink() {
        return Err(symlink_refused(path));
    }
    check_owner(after.uid(), user)?;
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
    fn restrict_existing_file_uses_opath_fallback_when_fchmodat2_returns_enosys() {
        let user = effective_user_id();
        let root = TempDir::new().unwrap();
        let target_file = root.path().join("target-file");
        fs::write(&target_file, "content").unwrap();
        fs::set_permissions(&target_file, Permissions::from_mode(0o644)).unwrap();

        let unreadable_file = root.path().join("unreadable-file");
        fs::write(&unreadable_file, "secret").unwrap();
        fs::set_permissions(&unreadable_file, Permissions::from_mode(0o000)).unwrap();

        let target_dir = root.path().join("target-dir");
        fs::create_dir(&target_dir).unwrap();
        fs::set_permissions(&target_dir, Permissions::from_mode(0o755)).unwrap();

        let file_link = root.path().join("file-link");
        symlink(&target_file, &file_link).unwrap();

        let enosys = |_: &Path| Err(io::Error::from_raw_os_error(libc::ENOSYS));

        let link_error = restrict_existing_file_with(&file_link, user, enosys).unwrap_err();
        assert_eq!(link_error.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            link_error.to_string(),
            format!("`{}` is a symlink", file_link.display())
        );
        assert_eq!(mode_of(&target_file), 0o644);

        let dir_error = restrict_existing_file_with(&target_dir, user, enosys).unwrap_err();
        assert_eq!(dir_error.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            dir_error.to_string(),
            format!("`{}` is not a regular file", target_dir.display())
        );
        assert_eq!(mode_of(&target_dir), 0o755);

        let wrong_user = user.wrapping_add(1);
        let owner_error =
            restrict_existing_file_with(&target_file, wrong_user, enosys).unwrap_err();
        assert_eq!(owner_error.kind(), ErrorKind::PermissionDenied);
        assert_eq!(
            owner_error.to_string(),
            format!("it belongs to user {user}, not to user {wrong_user}")
        );
        assert_eq!(mode_of(&target_file), 0o644);

        restrict_existing_file_with(&target_file, user, enosys).unwrap();
        assert_eq!(mode_of(&target_file), 0o600);

        restrict_existing_file_with(&unreadable_file, user, enosys).unwrap();
        assert_eq!(mode_of(&unreadable_file), 0o600);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn restrict_existing_file_refuses_symlink_without_changing_target() {
        let user = effective_user_id();
        let root = TempDir::new().unwrap();
        let target_file = root.path().join("target-file");
        fs::write(&target_file, "content").unwrap();
        fs::set_permissions(&target_file, Permissions::from_mode(0o644)).unwrap();
        let file_link = root.path().join("file-link");
        symlink(&target_file, &file_link).unwrap();

        // Bypass `restrict_existing`'s upfront `symlink_metadata` check to exercise the
        // no-follow defense directly as if the path were swapped to a symlink mid-call.
        let error = restrict_existing_file(&file_link, user).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            format!("`{}` is a symlink", file_link.display())
        );
        assert_eq!(mode_of(&target_file), 0o644);

        restrict_existing_file(&target_file, user).unwrap();
        assert_eq!(mode_of(&target_file), 0o600);
    }

    fn lock_field<T>(value: T) -> libc::c_short
    where
        libc::c_short: TryFrom<T>,
        <libc::c_short as TryFrom<T>>::Error: std::fmt::Debug,
    {
        libc::c_short::try_from(value).unwrap()
    }

    #[expect(
        unsafe_code,
        reason = "acquires a POSIX fcntl(2) write lock to verify restrict_existing preserves it"
    )]
    fn acquire_fcntl_write_lock(file: &File) {
        use std::os::fd::AsRawFd as _;

        // SAFETY: `libc::flock` is a plain C struct where all-zero is a valid initial state.
        let mut lock: libc::flock = unsafe { std::mem::zeroed() };
        lock.l_type = lock_field(libc::F_WRLCK);
        lock.l_whence = lock_field(libc::SEEK_SET);
        lock.l_start = 0;
        lock.l_len = 0;
        // SAFETY: `file` is an open writable descriptor and `lock` is valid `flock` storage.
        let ret = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &raw const lock) };
        assert_eq!(
            ret,
            0,
            "fcntl(F_SETLK) failed: {}",
            io::Error::last_os_error()
        );
    }

    #[expect(
        unsafe_code,
        reason = "forks an async-signal-safe probe process to inspect the parent's POSIX fcntl(2) lock"
    )]
    fn process_holds_fcntl_write_lock(path: &Path) -> bool {
        let raw_path = c_path(path).unwrap();
        // SAFETY: `getpid(2)` takes no arguments and accesses no caller memory.
        let parent_pid = unsafe { libc::getpid() };
        let write_lock = lock_field(libc::F_WRLCK);
        let seek_set = lock_field(libc::SEEK_SET);

        // SAFETY: the child branch performs only async-signal-safe syscalls (`open`, `fcntl`,
        // `close`, `_exit`) without allocating or touching Rust runtime state.
        let child_pid = unsafe { libc::fork() };
        assert!(
            child_pid >= 0,
            "fork failed: {}",
            io::Error::last_os_error()
        );
        if child_pid == 0 {
            // SAFETY: `raw_path` is a live NUL-terminated path inherited from the parent.
            let raw_fd = unsafe { libc::open(raw_path.as_ptr(), libc::O_RDWR) };
            if raw_fd < 0 {
                // SAFETY: async-signal-safe process termination.
                unsafe { libc::_exit(2) };
            }
            // SAFETY: `libc::flock` is a plain C struct where all-zero is a valid initial state.
            let mut probe: libc::flock = unsafe { std::mem::zeroed() };
            probe.l_type = write_lock;
            probe.l_whence = seek_set;
            probe.l_start = 0;
            probe.l_len = 0;
            // SAFETY: `raw_fd` is open and `probe` points to valid writable `flock` storage.
            let ret = unsafe { libc::fcntl(raw_fd, libc::F_GETLK, &raw mut probe) };
            // SAFETY: closes the child's own descriptor.
            unsafe { libc::close(raw_fd) };
            if ret != 0 {
                // SAFETY: async-signal-safe process termination.
                unsafe { libc::_exit(3) };
            }
            let held = probe.l_type == write_lock && probe.l_pid == parent_pid;
            // SAFETY: async-signal-safe process termination.
            unsafe { libc::_exit(i32::from(!held)) };
        }

        let mut status: libc::c_int = 0;
        loop {
            // SAFETY: `child_pid` is our child and `status` is valid writable storage.
            let waited = unsafe { libc::waitpid(child_pid, &raw mut status, 0) };
            if waited == child_pid {
                break;
            }
            let error = io::Error::last_os_error();
            assert_eq!(
                error.raw_os_error(),
                Some(libc::EINTR),
                "waitpid failed: {error}"
            );
        }
        assert!(
            libc::WIFEXITED(status),
            "lock probe exited abnormally: {status}"
        );
        let code = libc::WEXITSTATUS(status);
        assert!(
            code == 0 || code == 1,
            "lock probe failed with exit code {code}"
        );
        code == 0
    }

    #[test]
    fn restrict_existing_file_preserves_posix_fcntl_write_lock() {
        let root = TempDir::new().unwrap();
        let locked_path = root.path().join("database.sqlite");
        fs::write(&locked_path, "sqlite-header").unwrap();
        fs::set_permissions(&locked_path, Permissions::from_mode(0o644)).unwrap();

        let locked = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&locked_path)
            .unwrap();
        acquire_fcntl_write_lock(&locked);
        assert!(
            process_holds_fcntl_write_lock(&locked_path),
            "expected parent process to hold POSIX write lock"
        );

        #[cfg(target_os = "linux")]
        {
            let user = effective_user_id();
            let enosys = |_: &Path| Err(io::Error::from_raw_os_error(libc::ENOSYS));
            restrict_existing_file_with(&locked_path, user, enosys).unwrap();
            assert_eq!(mode_of(&locked_path), 0o600);
            assert!(
                process_holds_fcntl_write_lock(&locked_path),
                "O_PATH fallback released parent's POSIX fcntl write lock"
            );

            // Reset mode via `fchmod(2)` on the existing locked handle so no descriptor is closed.
            locked
                .set_permissions(Permissions::from_mode(0o644))
                .unwrap();
            assert!(process_holds_fcntl_write_lock(&locked_path));
        }

        private::restrict_existing(&locked_path).unwrap();
        assert_eq!(mode_of(&locked_path), 0o600);
        assert!(
            process_holds_fcntl_write_lock(&locked_path),
            "restrict_existing released parent's POSIX fcntl write lock"
        );

        drop(locked);
        assert!(
            !process_holds_fcntl_write_lock(&locked_path),
            "lock probe should observe release after closing the locked file"
        );
    }

    #[test]
    fn restrict_existing_skips_chmod_for_already_private_regular_files() {
        let root = TempDir::new().unwrap();
        let private_file = root.path().join("already-private");
        drop(private::create_new_file(&private_file).unwrap());
        assert_eq!(mode_of(&private_file), 0o600);

        restrict_existing_with(&private_file, |_, _| {
            panic!("restrict_existing must not invoke chmod on an already-0600 regular file")
        })
        .unwrap();
        assert_eq!(mode_of(&private_file), 0o600);

        // Symlinks pointing at a 0600 file must still fail closed without short-circuiting.
        let link = root.path().join("private-link");
        symlink(&private_file, &link).unwrap();
        let link_err = restrict_existing_with(&link, |_, _| {
            panic!("symlink must be rejected before restrict_file")
        })
        .unwrap_err();
        assert_eq!(link_err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            link_err.to_string(),
            format!("`{}` is a symlink", link.display())
        );

        // Loose permissions must still invoke the file-restriction callback and tighten to 0600.
        for loose_mode in [0o644_u32, 0o640] {
            fs::set_permissions(&private_file, Permissions::from_mode(loose_mode)).unwrap();
            let mut called = false;
            restrict_existing_with(&private_file, |path, user| {
                called = true;
                restrict_existing_file(path, user)
            })
            .unwrap();
            assert!(
                called,
                "expected restrict_file to run for mode {loose_mode:o}"
            );
            assert_eq!(
                fs::symlink_metadata(&private_file).unwrap().mode() & 0o7777,
                0o600
            );
        }
        // Special bits (e.g. sticky bit) must also bypass the 0600 fast path when supported.
        if fs::set_permissions(&private_file, Permissions::from_mode(0o1600)).is_ok()
            && (fs::symlink_metadata(&private_file).unwrap().mode() & 0o7777) == 0o1600
        {
            let mut called = false;
            restrict_existing_with(&private_file, |path, user| {
                called = true;
                restrict_existing_file(path, user)
            })
            .unwrap();
            assert!(called, "expected restrict_file to strip sticky bit");
            assert_eq!(
                fs::symlink_metadata(&private_file).unwrap().mode() & 0o7777,
                0o600
            );
        }
    }
}
