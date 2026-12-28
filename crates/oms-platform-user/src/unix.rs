//! Identity of the current user and handle-relative filesystem primitives on Unix.

#![expect(
    unsafe_code,
    reason = "wraps Unix identity, directory-handle, and inode-bound commit syscalls"
)]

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

    pub(crate) const fn is_owned_by(&self, uid: u32) -> bool {
        self.0.st_uid == uid
    }

    pub(crate) const fn is_accessible_by_others(&self) -> bool {
        (self.0.st_mode & 0o077) != 0
    }

    pub(crate) const fn is_writable_by_others(&self) -> bool {
        (self.0.st_mode & 0o002) != 0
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

fn single_component_cstr(name: &OsStr) -> io::Result<CString> {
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

fn fstatat_nofollow_cstr(dir: BorrowedFd<'_>, name: &CStr) -> io::Result<Stat> {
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

fn unlinkat_cstr(parent: BorrowedFd<'_>, name: &CStr) -> io::Result<()> {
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

/// Commits the verified, open, exclusively locked staging handle `file` from `staged_name` to
/// `target_name` strictly relative to the stable directory handle `parent_dir`.
///
/// Re-verifies ownership, private mode, single-link count, and exact `(dev, ino)` binding between
/// `file` and `staged_name` inside `parent_dir` before publishing, and refuses symlink or
/// non-regular targets. On Linux, materializes a secret hard link directly from `/proc/self/fd`
/// so the committed inode is bound by the kernel to `file` even against concurrent name swaps.
pub(crate) fn commit_verified_file_in_dir(
    parent_dir: &File,
    file: File,
    staged_name: &OsStr,
    target_name: &OsStr,
    staged_path: &Path,
    target_path: &Path,
) -> io::Result<()> {
    let outcome = commit_verified_file_inner(
        parent_dir,
        &file,
        staged_name,
        target_name,
        staged_path,
        target_path,
    );
    drop(file.unlock());
    drop(file);
    outcome
}

struct CommitNames<'a> {
    staged_name: &'a CStr,
    target_name: &'a CStr,
    staged_path: &'a Path,
    target_path: &'a Path,
}

fn commit_verified_file_inner(
    parent_dir: &File,
    file: &File,
    staged_name: &OsStr,
    target_name: &OsStr,
    staged_path: &Path,
    target_path: &Path,
) -> io::Result<()> {
    if staged_name == target_name {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "staged and target file names must differ",
        ));
    }
    let c_staged = single_component_cstr(staged_name)?;
    let c_target = single_component_cstr(target_name)?;
    let names = CommitNames {
        staged_name: &c_staged,
        target_name: &c_target,
        staged_path,
        target_path,
    };
    let user = effective_user_id();

    let parent_stat = fstat_fd(parent_dir.as_fd())?;
    if !parent_stat.is_dir() {
        return Err(io::Error::new(
            ErrorKind::NotADirectory,
            "commit parent handle is not a directory",
        ));
    }
    if !parent_stat.is_owned_by(user) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "commit parent directory belongs to another user",
        ));
    }
    if parent_stat.is_writable_by_others() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "commit parent directory is writable by other users",
        ));
    }

    file.sync_all()?;

    let file_stat = fstat_fd(file.as_fd())?;
    verify_opened_file_stat(&file_stat, user)?;
    verify_staged_entry_matches(
        parent_dir.as_fd(),
        names.staged_name,
        &file_stat,
        names.staged_path,
    )?;
    verify_target_slot_at(parent_dir.as_fd(), names.target_name, names.target_path)?;

    #[cfg(target_os = "linux")]
    {
        if !publish_bound_linux(parent_dir.as_fd(), file.as_fd(), &file_stat, &names)? {
            publish_via_renameat(parent_dir.as_fd(), file.as_fd(), user, &names)?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    publish_via_renameat(parent_dir.as_fd(), file.as_fd(), user, &names)?;

    parent_dir.sync_all()
}

fn publish_via_renameat(
    parent_dir: BorrowedFd<'_>,
    file: BorrowedFd<'_>,
    user: u32,
    names: &CommitNames<'_>,
) -> io::Result<()> {
    let recheck_stat = fstat_fd(file)?;
    verify_opened_file_stat(&recheck_stat, user)?;
    verify_staged_entry_matches(
        parent_dir,
        names.staged_name,
        &recheck_stat,
        names.staged_path,
    )?;
    verify_target_slot_at(parent_dir, names.target_name, names.target_path)?;
    renameat_cstr(parent_dir, names.staged_name, names.target_name)
}

fn verify_opened_file_stat(stat: &Stat, expected_uid: u32) -> io::Result<()> {
    if !stat.is_regular_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "verified staging handle is not a regular file",
        ));
    }
    if !stat.is_owned_by(expected_uid) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "verified staging handle belongs to another user",
        ));
    }
    if stat.is_accessible_by_others() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "verified staging handle is accessible by other users",
        ));
    }
    if !stat.has_single_link() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "verified staging handle was unlinked or hard-linked before commit",
        ));
    }
    Ok(())
}

fn verify_staged_entry_matches(
    parent_dir: BorrowedFd<'_>,
    staged_name: &CStr,
    file_stat: &Stat,
    staged_path: &Path,
) -> io::Result<()> {
    let entry_stat = fstatat_nofollow_cstr(parent_dir, staged_name)?;
    if entry_stat.is_symlink() {
        return Err(symlink_refused(staged_path));
    }
    if !entry_stat.is_regular_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("`{}` is not a regular file", staged_path.display()),
        ));
    }
    if !entry_stat.same_inode(file_stat) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "staged file entry no longer matches verified handle",
        ));
    }
    if !entry_stat.has_single_link() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "staged file entry has multiple hard links",
        ));
    }
    Ok(())
}

fn verify_target_slot_at(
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
fn publish_bound_linux(
    parent_dir: BorrowedFd<'_>,
    file: BorrowedFd<'_>,
    file_stat: &Stat,
    names: &CommitNames<'_>,
) -> io::Result<bool> {
    let proc_path = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd())).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "descriptor path contains a null byte",
        )
    })?;

    let mut temp_name = None;
    for _ in 0..MAX_TEMP_NAME_ATTEMPTS {
        let candidate = random_temp_cstr(".tmp-commit-")?;
        let result = retry_eintr(|| {
            // SAFETY: `proc_path` and `candidate` are live NUL-terminated CStrs, `parent_dir` is
            // an open directory fd, and `file` remains open across the call.
            unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    proc_path.as_ptr(),
                    parent_dir.as_raw_fd(),
                    candidate.as_ptr(),
                    libc::AT_SYMLINK_FOLLOW,
                )
            }
        });
        if result == 0 {
            temp_name = Some(candidate);
            break;
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EEXIST) => {}
            Some(
                libc::EPERM
                | libc::EACCES
                | libc::EOPNOTSUPP
                | libc::ENOSYS
                | libc::EXDEV
                | libc::EMLINK,
            ) => return Ok(false),
            Some(libc::ENOENT) if !Path::new("/proc/self/fd").exists() => return Ok(false),
            _ => return Err(error),
        }
    }

    let Some(bound_name) = temp_name else {
        return Ok(false);
    };

    let published = (|| -> io::Result<()> {
        if !fstat_fd(file)?.has_two_links() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "verified staging handle link count changed unexpectedly before commit",
            ));
        }
        let staged_stat = fstatat_nofollow_cstr(parent_dir, names.staged_name)?;
        if staged_stat.is_symlink() {
            return Err(symlink_refused(names.staged_path));
        }
        if !staged_stat.same_inode(file_stat) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "staged file entry was replaced before commit",
            ));
        }
        verify_target_slot_at(parent_dir, names.target_name, names.target_path)?;

        // Remove the predictable `.part` entry first while keeping the secret kernel-bound link
        // alive, then assert `nlink == 1` to prove no other alias (including a concurrent move of
        // `.part`) survives before atomically installing `target_name`.
        unlinkat_cstr(parent_dir, names.staged_name)?;
        if !fstat_fd(file)?.has_single_link() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "verified staging handle retained an unexpected alias before commit",
            ));
        }
        verify_target_slot_at(parent_dir, names.target_name, names.target_path)?;
        renameat_cstr(parent_dir, &bound_name, names.target_name)
    })();

    if published.is_err() {
        drop(unlinkat_cstr(parent_dir, &bound_name));
    }
    published?;
    Ok(true)
}
