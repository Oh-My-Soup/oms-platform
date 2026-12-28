//! Identity of the current user and handle-relative filesystem primitives on Unix.

#![expect(
    unsafe_code,
    reason = "wraps Unix identity, directory-handle, and inode-bound commit syscalls"
)]

mod commit;
#[cfg(test)]
mod tests;

use std::{
    env,
    ffi::{CStr, CString, OsStr},
    fmt::Write as _,
    fs::{self, File},
    io::{self, ErrorKind, Write as _},
    mem::MaybeUninit,
    os::{
        fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd},
        unix::ffi::OsStrExt as _,
    },
    path::Path,
};

pub(crate) use self::commit::commit_verified_file_in_dir;
use crate::atomic_file::symlink_refused;

const PRIVATE_DIR_MODE: libc::mode_t = 0o700;
const PRIVATE_FILE_MODE: libc::c_uint = 0o600;
const MAX_TEMP_NAME_ATTEMPTS: usize = 8;

/// The effective user ID of this process.
#[must_use]
pub fn effective_user_id() -> u32 {
    // SAFETY: geteuid takes no arguments, touches no memory of this process and cannot fail.
    unsafe { libc::geteuid() }
}

/// Returns `true` if `path` resolves to an existing regular file that the effective user has
/// execute permission for (`faccessat(AT_FDCWD, path, X_OK, AT_EACCESS)`).
#[must_use]
pub(crate) fn is_executable_file(path: &Path) -> bool {
    if !fs::metadata(path).is_ok_and(|meta| meta.is_file()) {
        return false;
    }
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a live NUL-terminated path string; `faccessat` with `AT_FDCWD` and
    // `X_OK | AT_EACCESS` only queries kernel permissions for the effective user.
    unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            libc::X_OK,
            libc::AT_EACCESS,
        ) == 0
    }
}

/// Login name of the current user from `USER` or `LOGNAME`, or `None` if both are missing or blank.
#[must_use]
pub fn user_name() -> Option<String> {
    ["USER", "LOGNAME"]
        .into_iter()
        .filter_map(|variable| env::var(variable).ok())
        .find(|name| !name.trim().is_empty())
}

/// Raw POSIX `stat` snapshot queried from a file descriptor or handle-relative `fstatat(2)`.
pub(crate) struct Stat(libc::stat);

impl Stat {
    pub(crate) const fn is_symlink(&self) -> bool {
        (self.0.st_mode & libc::S_IFMT) == libc::S_IFLNK
    }

    pub(crate) const fn is_regular_file(&self) -> bool {
        (self.0.st_mode & libc::S_IFMT) == libc::S_IFREG
    }

    pub(crate) const fn is_dir(&self) -> bool {
        (self.0.st_mode & libc::S_IFMT) == libc::S_IFDIR
    }

    pub(crate) const fn has_single_link(&self) -> bool {
        self.0.st_nlink == 1
    }

    #[cfg(target_os = "linux")]
    pub(crate) const fn has_two_links(&self) -> bool {
        self.0.st_nlink == 2
    }

    #[cfg(target_os = "macos")]
    pub(crate) const fn has_zero_links(&self) -> bool {
        self.0.st_nlink == 0
    }

    pub(crate) const fn is_owned_by(&self, uid: u32) -> bool {
        self.0.st_uid == uid
    }

    pub(crate) const fn is_accessible_by_others(&self) -> bool {
        (self.0.st_mode & 0o077) != 0
    }

    pub(crate) const fn is_writable_by_others(&self) -> bool {
        (self.0.st_mode & 0o002) != 0
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) const fn same_mode_bits(&self, other: &Self) -> bool {
        (self.0.st_mode & 0o777) == (other.0.st_mode & 0o777)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) const fn same_size(&self, other: &Self) -> bool {
        self.0.st_size == other.0.st_size
    }

    pub(crate) const fn same_inode(&self, other: &Self) -> bool {
        self.0.st_dev == other.0.st_dev && self.0.st_ino == other.0.st_ino
    }
}

fn retry_eintr(mut call: impl FnMut() -> libc::c_int) -> libc::c_int {
    loop {
        let result = call();
        if result == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return result;
    }
}

fn path_cstr(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "the path contains a null byte"))
}

pub(super) fn single_component_cstr(name: &OsStr) -> io::Result<CString> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "path component must be a single normal filename",
        ));
    }
    CString::new(bytes).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "path component contains a null byte",
        )
    })
}

fn random_temp_cstr(prefix: &str) -> io::Result<CString> {
    let mut random_bytes = [0_u8; 16];
    getrandom::fill(&mut random_bytes).map_err(|error| {
        io::Error::other(format!(
            "failed to generate temporary filename entropy: {error}"
        ))
    })?;
    let mut name = String::with_capacity(prefix.len().saturating_add(32));
    name.push_str(prefix);
    for byte in random_bytes {
        write!(&mut name, "{byte:02x}").map_err(io::Error::other)?;
    }
    CString::new(name).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "generated temporary filename contains a null byte",
        )
    })
}

pub(crate) fn fstat_fd(descriptor: BorrowedFd<'_>) -> io::Result<Stat> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    let result = retry_eintr(|| {
        // SAFETY: `descriptor` is an open file descriptor and `stat` is writable storage.
        unsafe { libc::fstat(descriptor.as_raw_fd(), stat.as_mut_ptr()) }
    });
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstat(2)` succeeded and initialized `stat`.
    Ok(Stat(unsafe { stat.assume_init() }))
}

pub(super) fn fstatat_nofollow_cstr(dir: BorrowedFd<'_>, name: &CStr) -> io::Result<Stat> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    let result = retry_eintr(|| {
        // SAFETY: `dir` is an open directory fd, `name` is a live NUL-terminated component, and
        // `stat` is valid writable storage.
        unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        }
    });
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatat(2)` succeeded and initialized `stat`.
    Ok(Stat(unsafe { stat.assume_init() }))
}

pub(crate) fn fstatat_nofollow(dir: &File, name: &OsStr) -> io::Result<Stat> {
    let c_name = single_component_cstr(name)?;
    fstatat_nofollow_cstr(dir.as_fd(), &c_name)
}

/// Opens `path` as a directory descriptor without following a symlink at its final component.
pub(crate) fn open_dir_nofollow(path: &Path) -> io::Result<File> {
    let c_path = path_cstr(path)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw_fd = retry_eintr(|| {
        // SAFETY: `c_path` is a live NUL-terminated path; `O_CREAT` is unset so no mode is read.
        unsafe { libc::open(c_path.as_ptr(), flags) }
    });
    if raw_fd < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ELOOP)
            || (error.raw_os_error() == Some(libc::ENOTDIR)
                && fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()))
        {
            return Err(symlink_refused(path));
        }
        return Err(error);
    }
    // SAFETY: `open(2)` succeeded and returned a newly owned file descriptor.
    let dir = File::from(unsafe { OwnedFd::from_raw_fd(raw_fd) });
    if !fstat_fd(dir.as_fd())?.is_dir() {
        return Err(io::Error::new(
            ErrorKind::NotADirectory,
            format!("`{}` is not a directory", path.display()),
        ));
    }
    Ok(dir)
}

/// Opens a single child directory component beneath `parent` without following symlinks.
pub(crate) fn open_dir_at(parent: &File, name: &OsStr, full_path: &Path) -> io::Result<File> {
    let c_name = single_component_cstr(name)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw_fd = retry_eintr(|| {
        // SAFETY: `parent` is an open directory fd and `c_name` is a live single-component CStr.
        unsafe { libc::openat(parent.as_raw_fd(), c_name.as_ptr(), flags) }
    });
    if raw_fd < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ELOOP)
            || (error.raw_os_error() == Some(libc::ENOTDIR)
                && fstatat_nofollow_cstr(parent.as_fd(), &c_name)
                    .is_ok_and(|stat| stat.is_symlink()))
        {
            return Err(symlink_refused(full_path));
        }
        return Err(error);
    }
    // SAFETY: `openat(2)` succeeded and returned a newly owned file descriptor.
    let dir = File::from(unsafe { OwnedFd::from_raw_fd(raw_fd) });
    if !fstat_fd(dir.as_fd())?.is_dir() {
        return Err(io::Error::new(
            ErrorKind::NotADirectory,
            format!("`{}` is not a directory", full_path.display()),
        ));
    }
    Ok(dir)
}

/// Creates a private (`0o700`) single child directory directly beneath `parent`.
pub(crate) fn mkdir_private_at(parent: &File, name: &OsStr) -> io::Result<()> {
    let c_name = single_component_cstr(name)?;
    let result = retry_eintr(|| {
        // SAFETY: `parent` is an open directory fd and `c_name` is a live single-component CStr.
        unsafe { libc::mkdirat(parent.as_raw_fd(), c_name.as_ptr(), PRIVATE_DIR_MODE) }
    });
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Creates a new private (`0o600`) regular file beneath `parent` (`O_CREAT | O_EXCL | O_NOFOLLOW`).
pub(crate) fn create_new_private_file_at(
    parent: &File,
    name: &OsStr,
    read_write: bool,
) -> io::Result<File> {
    let c_name = single_component_cstr(name)?;
    create_new_private_file_cstr(parent.as_fd(), &c_name, read_write)
}

fn create_new_private_file_cstr(
    parent: BorrowedFd<'_>,
    name: &CStr,
    read_write: bool,
) -> io::Result<File> {
    let access = if read_write {
        libc::O_RDWR
    } else {
        libc::O_WRONLY
    };
    let flags = access | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw_fd = retry_eintr(|| {
        // SAFETY: `parent` is an open directory fd, `name` is a live single-component CStr, and
        // `PRIVATE_FILE_MODE` is passed as `c_uint` matching variadic `openat(2)` ABI.
        unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags, PRIVATE_FILE_MODE) }
    });
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat(2)` succeeded and returned a newly owned file descriptor.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(raw_fd) }))
}

/// Opens an existing non-symlink file directly beneath `parent` without blocking on FIFOs.
pub(crate) fn open_regular_nofollow_at(
    parent: &File,
    name: &OsStr,
    writable: bool,
    full_path: &Path,
) -> io::Result<File> {
    let c_name = single_component_cstr(name)?;
    let access = if writable {
        libc::O_RDWR
    } else {
        libc::O_RDONLY
    };
    let flags = access | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    let raw_fd = retry_eintr(|| {
        // SAFETY: `parent` is an open directory fd and `c_name` is a live single-component CStr.
        unsafe { libc::openat(parent.as_raw_fd(), c_name.as_ptr(), flags) }
    });
    if raw_fd < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ELOOP) {
            return Err(symlink_refused(full_path));
        }
        if error.raw_os_error() == Some(libc::EISDIR) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("`{}` is not a regular file", full_path.display()),
            ));
        }
        return Err(error);
    }
    // SAFETY: `openat(2)` succeeded and returned a newly owned file descriptor.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(raw_fd) }))
}

pub(super) fn unlinkat_cstr(parent: BorrowedFd<'_>, name: &CStr) -> io::Result<()> {
    let result = retry_eintr(|| {
        // SAFETY: `parent` is an open directory fd and `name` is a live single-component CStr.
        unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) }
    });
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Unlinks a single file entry directly beneath `parent`.
pub(crate) fn unlink_file_at(parent: &File, name: &OsStr) -> io::Result<()> {
    let c_name = single_component_cstr(name)?;
    unlinkat_cstr(parent.as_fd(), &c_name)
}

fn renameat_cstr(parent: BorrowedFd<'_>, from: &CStr, to: &CStr) -> io::Result<()> {
    let result = retry_eintr(|| {
        // SAFETY: `parent` is an open directory fd and `from`/`to` are live single-component CStrs.
        unsafe {
            libc::renameat(
                parent.as_raw_fd(),
                from.as_ptr(),
                parent.as_raw_fd(),
                to.as_ptr(),
            )
        }
    });
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Atomically writes `content` to a private temporary file beneath `parent` and renames it to
/// `name`, refusing symlinks and syncing both the file and `parent`.
pub(crate) fn replace_private_file_at(
    parent: &File,
    name: &OsStr,
    content: &[u8],
    full_path: &Path,
) -> io::Result<()> {
    let c_target = single_component_cstr(name)?;
    verify_target_slot_at(parent.as_fd(), &c_target, full_path)?;

    let mut created = None;
    for _ in 0..MAX_TEMP_NAME_ATTEMPTS {
        let temp_name = random_temp_cstr(".tmp-meta-")?;
        match create_new_private_file_cstr(parent.as_fd(), &temp_name, false) {
            Ok(file) => {
                created = Some((file, temp_name));
                break;
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    let Some((mut temp_file, temp_name)) = created else {
        return Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate unique temporary metadata filename",
        ));
    };

    let publish_result = (|| -> io::Result<()> {
        temp_file.write_all(content)?;
        temp_file.sync_all()?;
        drop(temp_file);
        verify_target_slot_at(parent.as_fd(), &c_target, full_path)?;
        renameat_cstr(parent.as_fd(), &temp_name, &c_target)
    })();

    if publish_result.is_err() {
        drop(unlinkat_cstr(parent.as_fd(), &temp_name));
    }
    publish_result?;
    parent.sync_all()
}

pub(super) fn verify_target_slot_at(
    parent_dir: BorrowedFd<'_>,
    target_name: &CStr,
    target_path: &Path,
) -> io::Result<()> {
    match fstatat_nofollow_cstr(parent_dir, target_name) {
        Ok(stat) => {
            if stat.is_symlink() {
                return Err(symlink_refused(target_path));
            }
            if !stat.is_regular_file() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("`{}` is not a regular file", target_path.display()),
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "linux")]
pub(super) fn link_fd_to_target_linux(
    parent_dir: BorrowedFd<'_>,
    proc_path: &CStr,
    target_name: &CStr,
) -> io::Result<()> {
    let result = retry_eintr(|| {
        // SAFETY: `proc_path` and `target_name` are live NUL-terminated CStrs, `parent_dir` is an
        // open directory fd, and the staged file descriptor referenced by `proc_path` remains open
        // across the call. `AT_SYMLINK_FOLLOW` resolves only the kernel `/proc/self/fd/<fd>` link
        // to the verified open inode; `target_name` is never followed and fails with `EEXIST` if
        // any entry (including a symlink) already exists.
        unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                proc_path.as_ptr(),
                parent_dir.as_raw_fd(),
                target_name.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        }
    });
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
pub(super) fn clone_fd_to_target_macos(
    file: BorrowedFd<'_>,
    parent_dir: BorrowedFd<'_>,
    target_name: &CStr,
) -> io::Result<()> {
    let result = retry_eintr(|| {
        // SAFETY: `file` is an open regular file descriptor, `parent_dir` is an open directory
        // descriptor, `target_name` is a live single-component NUL-terminated CStr, and
        // `flags == 0` atomically creates a copy-on-write clone directly from `file`'s vnode at
        // `target_name`, failing with `EEXIST` without following symlinks if `target_name` exists.
        unsafe {
            libc::fclonefileat(
                file.as_raw_fd(),
                parent_dir.as_raw_fd(),
                target_name.as_ptr(),
                0,
            )
        }
    });
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
