//! Minimal, rigorously audited OS syscall wrapper for confined directory-FD
//! traversal using Linux `openat2(2)` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
//! RESOLVE_NO_MAGICLINKS`) with automatic fallback to `O_NOFOLLOW`
//! component-by-component `openat(2)` traversal.
//!
//! This is the ONLY module in `oms-platform-fs-safe` permitted to contain
//! `unsafe` blocks; the crate root enforces `#![deny(unsafe_code)]`.

#![expect(
    unsafe_code,
    reason = "wraps the libc file descriptor, directory stream and openat2(2) system calls"
)]

use std::{
    ffi::{CStr, CString, OsStr},
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
};

use crate::{
    error::FsSafeError,
    root::{DirEntryInfo, EntryKind},
};

/// Linux `<linux/openat2.h>` `RESOLVE_*` flags.
#[cfg(target_os = "linux")]
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
#[cfg(target_os = "linux")]
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
#[cfg(target_os = "linux")]
const RESOLVE_BENEATH: u64 = 0x08;
#[cfg(target_os = "linux")]
const CONFINED_RESOLVE_FLAGS: u64 = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;

/// Kernel ABI structure for `openat2(2)` (`struct open_how`, 24 bytes).
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Strategy controlling whether `openat2(2)` is attempted before `openat(2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenStrategy {
    /// Prefer Linux `openat2(2)` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
    /// RESOLVE_NO_MAGICLINKS`, falling back to `openat(2)` with `O_NOFOLLOW`
    /// only if the kernel returns `ENOSYS`.
    Auto,
    /// Force the `O_NOFOLLOW` component-by-component `openat(2)` fallback path
    /// (used by security tests to verify fallback behavior explicitly).
    #[cfg(test)]
    ForceOpenatFallback,
}

/// Parsed POSIX `stat` classification for an opened descriptor or entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StatInfo {
    pub(crate) kind: EntryKind,
    pub(crate) kind_label: &'static str,
    pub(crate) size_bytes: u64,
    pub(crate) mode: u32,
}

/// Opens `root_dir` as an `OwnedFd` directory handle, rejecting symlinks at the
/// root path itself (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`).
pub(crate) fn open_root_dir(root_dir: &Path) -> Result<OwnedFd, FsSafeError> {
    let display = root_dir.display().to_string();
    let c_path = path_to_cstring(root_dir, &display)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;

    let fd = retry_eintr(|| {
        // SAFETY: `c_path` is a valid NUL-terminated path pointer; `O_CREAT` is
        // not set so no mode argument is read by the kernel.
        unsafe { libc::open(c_path.as_ptr(), flags) }
    });
    if fd < 0 {
        let err = io::Error::last_os_error();
        return Err(map_open_errno_root(err, &c_path, &display));
    }

    // SAFETY: `fd` is a newly opened, valid file descriptor returned by `open(2)`.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let stat = fstat_fd(owned.as_fd(), &display)?;
    if stat.kind != EntryKind::Directory {
        return Err(FsSafeError::NotADirectory { path: display });
    }
    Ok(owned)
}

/// Creates a single leaf directory at `dir_path` with restricted mode `mode`
/// (non-recursive; fails with `AlreadyExists` if a directory or symlink already
/// exists at `dir_path`).
pub(crate) fn create_root_dir_strict(
    dir_path: &Path,
    mode: libc::mode_t,
) -> Result<(), FsSafeError> {
    let display = dir_path.display().to_string();
    let c_path = path_to_cstring(dir_path, &display)?;
    let rc = retry_eintr(|| {
        // SAFETY: `c_path` is a valid NUL-terminated path pointer.
        unsafe { libc::mkdir(c_path.as_ptr(), mode) }
    });
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    Err(map_common_errno(err, &display, "mkdir"))
}

/// Removes an empty directory at `dir_path` (used only for rollback cleanup when
/// `extract_tar_gz_confined` itself created `dest_root`).
pub(crate) fn remove_empty_dir_strict(dir_path: &Path) -> io::Result<()> {
    let c_path = CString::new(dir_path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let rc = retry_eintr(|| {
        // SAFETY: `c_path` is a valid NUL-terminated path pointer.
        unsafe { libc::rmdir(c_path.as_ptr()) }
    });
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Opens a single validated path component relative to `dir_fd`, confining
/// resolution beneath `dir_fd` and rejecting symlinks and magiclinks.
pub(crate) fn open_component_confined(
    dir_fd: BorrowedFd<'_>,
    component: &str,
    flags: libc::c_int,
    mode: libc::mode_t,
    full_path: &str,
    strategy: OpenStrategy,
) -> Result<OwnedFd, FsSafeError> {
    let c_name = component_to_cstring(component, full_path)?;
    open_cstr_confined(dir_fd, &c_name, flags, mode, full_path, strategy)
}

/// Opens a fresh independent directory file description for `dir_fd` itself
/// (via `"."`), suitable for passing to `fdopendir` without altering or closing
/// `dir_fd`.
pub(crate) fn open_self_dir_dup(
    dir_fd: BorrowedFd<'_>,
    path_label: &str,
    strategy: OpenStrategy,
) -> Result<OwnedFd, FsSafeError> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    open_cstr_confined(dir_fd, c".", flags, 0, path_label, strategy)
}

fn open_cstr_confined(
    dir_fd: BorrowedFd<'_>,
    c_name: &CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
    full_path: &str,
    strategy: OpenStrategy,
) -> Result<OwnedFd, FsSafeError> {
    let open_flags = flags | libc::O_CLOEXEC | libc::O_NOFOLLOW;

    #[cfg(target_os = "linux")]
    if strategy == OpenStrategy::Auto {
        #[expect(
            clippy::cast_sign_loss,
            reason = "open_flags is a union of non-negative libc O_* bits"
        )]
        let how = OpenHow {
            flags: open_flags as u64,
            // Linux openat2(2) requires `how.mode == 0` unless O_CREAT or
            // O_TMPFILE is specified; otherwise it fails with EINVAL.
            mode: if (open_flags & libc::O_CREAT) != 0 {
                u64::from(mode & 0o7777)
            } else {
                0
            },
            resolve: CONFINED_RESOLVE_FLAGS,
        };
        let raw_res = retry_eintr_long(|| {
            // SAFETY: `dir_fd` is a valid open directory fd; `c_name` is a valid
            // NUL-terminated C string; `how` points to an initialized `OpenHow`
            // struct whose exact byte size is passed as the fourth argument.
            unsafe {
                libc::syscall(
                    libc::SYS_openat2,
                    dir_fd.as_raw_fd(),
                    c_name.as_ptr(),
                    &raw const how,
                    size_of::<OpenHow>(),
                )
            }
        });
        if raw_res >= 0 {
            let raw_fd = raw_res as RawFd;
            // SAFETY: `openat2(2)` succeeded and returned a fresh owned fd.
            return Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) });
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOSYS) {
            return Err(map_openat_errno(err, dir_fd, c_name, full_path));
        }
        // Kernel does not support openat2(2) (ENOSYS): fall through to
        // O_NOFOLLOW component-by-component openat(2) fallback.
    }

    #[cfg(not(target_os = "linux"))]
    let _ = strategy;

    let raw_fd = retry_eintr(|| {
        // SAFETY: `dir_fd` is a valid open directory fd; `c_name` is a valid
        // NUL-terminated C string; `mode` is passed as `c_uint` per variadic
        // `openat(2)` ABI when `O_CREAT` is set.
        unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                open_flags,
                mode as libc::c_uint,
            )
        }
    });
    if raw_fd >= 0 {
        // SAFETY: `openat(2)` succeeded and returned a fresh owned fd.
        Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
    } else {
        let err = io::Error::last_os_error();
        Err(map_openat_errno(err, dir_fd, c_name, full_path))
    }
}

/// Creates a single directory component directly beneath `dir_fd` with `mode`.
pub(crate) fn mkdir_component_confined(
    dir_fd: BorrowedFd<'_>,
    component: &str,
    mode: libc::mode_t,
    full_path: &str,
) -> Result<(), FsSafeError> {
    let c_name = component_to_cstring(component, full_path)?;
    let rc = retry_eintr(|| {
        // SAFETY: `dir_fd` is a valid open directory fd; `c_name` is a valid
        // NUL-terminated single path component.
        unsafe { libc::mkdirat(dir_fd.as_raw_fd(), c_name.as_ptr(), mode) }
    });
    if rc == 0 {
        Ok(())
    } else {
        let err = io::Error::last_os_error();
        Err(map_common_errno(err, full_path, "mkdirat"))
    }
}

/// Sets file or directory permissions directly on an open descriptor (immune to
/// path TOCTOU and process `umask`).
pub(crate) fn fchmod_fd(
    fd: BorrowedFd<'_>,
    mode: libc::mode_t,
    full_path: &str,
) -> Result<(), FsSafeError> {
    let rc = retry_eintr(|| {
        // SAFETY: `fd` is a valid open file or directory descriptor.
        unsafe { libc::fchmod(fd.as_raw_fd(), mode) }
    });
    if rc == 0 {
        Ok(())
    } else {
        let err = io::Error::last_os_error();
        Err(map_common_errno(err, full_path, "fchmod"))
    }
}

/// Unlinks a single file or empty directory directly beneath `dir_fd` (used for
/// extraction rollback on OS errors).
pub(crate) fn unlink_component_confined(
    dir_fd: BorrowedFd<'_>,
    component: &str,
    is_dir: bool,
) -> io::Result<()> {
    let c_name = CString::new(component.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "component contains NUL"))?;
    let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
    let rc = retry_eintr(|| {
        // SAFETY: `dir_fd` is a valid open directory fd; `c_name` is a valid
        // NUL-terminated component name.
        unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_name.as_ptr(), flags) }
    });
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Calls `fstat(2)` on an open descriptor and classifies its file type.
pub(crate) fn fstat_fd(fd: BorrowedFd<'_>, path_label: &str) -> Result<StatInfo, FsSafeError> {
    // SAFETY: `libc::stat` is a plain C POD struct; zero-initialization is valid
    // and overwritten by `fstat(2)` on success.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = retry_eintr(|| {
        // SAFETY: `fd` is a valid open file descriptor; `st` is writable.
        unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) }
    });
    if rc != 0 {
        let err = io::Error::last_os_error();
        return Err(map_common_errno(err, path_label, "fstat"));
    }
    Ok(classify_stat(&st))
}

/// Calls `fstatat(2)` with `AT_SYMLINK_NOFOLLOW` on a single component relative
/// to `dir_fd`.
pub(crate) fn fstatat_nofollow(
    dir_fd: BorrowedFd<'_>,
    component: &str,
    path_label: &str,
) -> Result<StatInfo, FsSafeError> {
    let c_name = component_to_cstring(component, path_label)?;
    fstatat_cstr_nofollow(dir_fd, &c_name, path_label)
}

fn fstatat_cstr_nofollow(
    dir_fd: BorrowedFd<'_>,
    c_name: &CStr,
    path_label: &str,
) -> Result<StatInfo, FsSafeError> {
    // SAFETY: `libc::stat` is a plain C POD struct; zero-initialization is valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = retry_eintr(|| {
        // SAFETY: `dir_fd` is a valid open directory fd; `c_name` is a valid
        // NUL-terminated component; `st` is writable.
        unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                &raw mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        }
    });
    if rc != 0 {
        let err = io::Error::last_os_error();
        return Err(map_common_errno(err, path_label, "fstatat"));
    }
    Ok(classify_stat(&st))
}

/// RAII guard ensuring a `libc::DIR` stream opened via `fdopendir` is always
/// closed via `closedir`.
struct DirStreamGuard {
    ptr: *mut libc::DIR,
}

impl Drop for DirStreamGuard {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was returned non-null by `fdopendir` and is closed
        // exactly once here.
        unsafe {
            libc::closedir(self.ptr);
        }
    }
}

/// Lists at most `max_entries` directory entries directly from `dir_fd` (taking
/// ownership of the fresh directory descriptor), reporting `(entries, truncated)`.
///
/// Entries `.` and `..` are skipped. Metadata is gathered via `fstatat` with
/// `AT_SYMLINK_NOFOLLOW` so symlinks are never dereferenced.
pub(crate) fn read_dir_fd_bounded(
    dir_fd: OwnedFd,
    max_entries: usize,
    path_label: &str,
) -> Result<(Vec<DirEntryInfo>, bool), FsSafeError> {
    let raw_fd = dir_fd.into_raw_fd();
    // SAFETY: `raw_fd` is a valid owned open directory fd. On success,
    // `fdopendir` takes ownership of `raw_fd`; on failure, we close it below.
    let dir_ptr = unsafe { libc::fdopendir(raw_fd) };
    if dir_ptr.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so we still own `raw_fd` and must close it.
        unsafe {
            libc::close(raw_fd);
        }
        return Err(map_common_errno(err, path_label, "fdopendir"));
    }
    let guard = DirStreamGuard { ptr: dir_ptr };

    // SAFETY: `guard.ptr` is a valid open `DIR*` stream.
    let stream_fd = unsafe { libc::dirfd(guard.ptr) };
    if stream_fd < 0 {
        let err = io::Error::last_os_error();
        return Err(map_common_errno(err, path_label, "dirfd"));
    }
    // SAFETY: `stream_fd` remains open for the lifetime of `guard`.
    let borrowed_dir = unsafe { BorrowedFd::borrow_raw(stream_fd) };

    let mut entries = Vec::new();
    let mut truncated = false;

    loop {
        set_errno(0);
        // SAFETY: `guard.ptr` is exclusively owned by this function and valid
        // for the lifetime of `guard`.
        let dirent_ptr = unsafe { libc::readdir(guard.ptr) };
        if dirent_ptr.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error().unwrap_or(0) != 0 {
                return Err(map_common_errno(err, path_label, "readdir"));
            }
            break;
        }

        // SAFETY: `dirent_ptr` is non-null and points to a valid `libc::dirent`
        // whose `d_name` field is NUL-terminated.
        let c_name = unsafe { CStr::from_ptr((*dirent_ptr).d_name.as_ptr()) };
        let name_bytes = c_name.to_bytes();
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }

        if entries.len() >= max_entries {
            truncated = true;
            break;
        }

        let name = OsStr::from_bytes(name_bytes).to_string_lossy().into_owned();
        let entry_label = if path_label.is_empty() {
            name.clone()
        } else {
            format!("{path_label}/{name}")
        };
        let stat = fstatat_cstr_nofollow(borrowed_dir, c_name, &entry_label)?;
        let size_bytes = (stat.kind == EntryKind::File).then_some(stat.size_bytes);
        entries.push(DirEntryInfo {
            name,
            kind: stat.kind,
            size_bytes,
        });
    }

    entries.sort_by(|left, right| left.name.cmp(&right.name));
    Ok((entries, truncated))
}

#[allow(
    clippy::useless_conversion,
    reason = "mode_t is u32 on Linux but u16 on macOS, iOS and FreeBSD"
)]
fn classify_stat(st: &libc::stat) -> StatInfo {
    let file_type = st.st_mode & libc::S_IFMT;
    let (kind, kind_label) = match file_type {
        libc::S_IFREG => (EntryKind::File, "regular_file"),
        libc::S_IFDIR => (EntryKind::Directory, "directory"),
        libc::S_IFLNK => (EntryKind::Symlink, "symlink"),
        libc::S_IFIFO => (EntryKind::Other, "fifo"),
        libc::S_IFCHR => (EntryKind::Other, "char_device"),
        libc::S_IFBLK => (EntryKind::Other, "block_device"),
        libc::S_IFSOCK => (EntryKind::Other, "socket"),
        _ => (EntryKind::Other, "special"),
    };
    StatInfo {
        kind,
        kind_label,
        size_bytes: u64::try_from(st.st_size).unwrap_or(0),
        mode: u32::from(st.st_mode),
    }
}

fn path_to_cstring(path: &Path, display: &str) -> Result<CString, FsSafeError> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| FsSafeError::InvalidPath {
        path: display.to_owned(),
        reason: "path must not contain NUL bytes".to_owned(),
    })
}

fn component_to_cstring(component: &str, full_path: &str) -> Result<CString, FsSafeError> {
    CString::new(component.as_bytes()).map_err(|_| FsSafeError::InvalidPath {
        path: full_path.to_owned(),
        reason: "component must not contain NUL bytes".to_owned(),
    })
}

fn map_open_errno_root(err: io::Error, c_path: &CStr, display: &str) -> FsSafeError {
    match err.raw_os_error() {
        Some(libc::ELOOP) => FsSafeError::SymlinkBlocked {
            path: display.to_owned(),
        },
        Some(libc::ENOTDIR) => {
            // Check lstat to distinguish a symlink root from a non-directory file.
            // SAFETY: `libc::stat` is POD and overwritten by `lstat` on success.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `c_path` is a valid NUL-terminated path pointer.
            if unsafe { libc::lstat(c_path.as_ptr(), &raw mut st) } == 0
                && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
            {
                return FsSafeError::SymlinkBlocked {
                    path: display.to_owned(),
                };
            }
            FsSafeError::NotADirectory {
                path: display.to_owned(),
            }
        }
        _ => map_common_errno(err, display, "open_root"),
    }
}

fn map_openat_errno(
    err: io::Error,
    dir_fd: BorrowedFd<'_>,
    c_name: &CStr,
    full_path: &str,
) -> FsSafeError {
    match err.raw_os_error() {
        Some(libc::ELOOP) => FsSafeError::SymlinkBlocked {
            path: full_path.to_owned(),
        },
        Some(libc::EXDEV) => FsSafeError::PathEscape {
            path: full_path.to_owned(),
        },
        Some(libc::ENOTDIR) => {
            // On some Unix systems O_DIRECTORY | O_NOFOLLOW on a symlink returns
            // ENOTDIR instead of ELOOP; inspect via AT_SYMLINK_NOFOLLOW to report
            // SymlinkBlocked accurately.
            if let Ok(info) = fstatat_cstr_nofollow(dir_fd, c_name, full_path)
                && info.kind == EntryKind::Symlink
            {
                return FsSafeError::SymlinkBlocked {
                    path: full_path.to_owned(),
                };
            }
            FsSafeError::NotADirectory {
                path: full_path.to_owned(),
            }
        }
        Some(libc::EISDIR) => FsSafeError::NotARegularFile {
            path: full_path.to_owned(),
            kind: "directory".to_owned(),
        },
        _ => map_common_errno(err, full_path, "openat"),
    }
}

fn map_common_errno(err: io::Error, path: &str, context: &str) -> FsSafeError {
    match err.raw_os_error() {
        Some(libc::ENOENT) => FsSafeError::NotFound {
            path: path.to_owned(),
        },
        Some(libc::EEXIST) => FsSafeError::AlreadyExists {
            path: path.to_owned(),
        },
        Some(libc::EACCES | libc::EPERM) => FsSafeError::PermissionDenied {
            path: path.to_owned(),
        },
        Some(libc::ENOTDIR) => FsSafeError::NotADirectory {
            path: path.to_owned(),
        },
        Some(libc::ELOOP) => FsSafeError::SymlinkBlocked {
            path: path.to_owned(),
        },
        Some(libc::EXDEV) => FsSafeError::PathEscape {
            path: path.to_owned(),
        },
        _ => FsSafeError::Io {
            context: format!("{context} '{path}'"),
            source: err,
        },
    }
}

fn retry_eintr(mut call: impl FnMut() -> libc::c_int) -> libc::c_int {
    loop {
        let rc = call();
        if rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return rc;
    }
}

#[cfg(target_os = "linux")]
fn retry_eintr_long(mut call: impl FnMut() -> libc::c_long) -> libc::c_long {
    loop {
        let rc = call();
        if rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return rc;
    }
}

fn set_errno(val: libc::c_int) {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `__errno_location()` returns the calling thread's writable
        // thread-local `errno` pointer.
        unsafe {
            *libc::__errno_location() = val;
        }
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "ios"))]
    {
        // SAFETY: `__error()` returns the calling thread's writable thread-local
        // `errno` pointer.
        unsafe {
            *libc::__error() = val;
        }
    }
}

/// Test-only helper creating a POSIX FIFO (`mkfifo(2)`) so security tests can
/// verify `ConfinedRoot::read_file_bounded` rejects FIFOs immediately without
/// blocking.
#[cfg(test)]
pub(crate) fn create_fifo_for_test(path: &Path) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let rc = retry_eintr(|| {
        // SAFETY: `c_path` is a valid NUL-terminated path pointer.
        unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }
    });
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Test-only raw Linux `openat2(2)` probe returning `Ok(OwnedFd)` or the raw
/// kernel `errno`, used to confirm `SYS_openat2` is active on this Linux kernel
/// and enforces `EXDEV` / `ELOOP` directly.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn raw_linux_openat2_probe(
    dir_fd: BorrowedFd<'_>,
    rel_path: &str,
) -> Result<OwnedFd, libc::c_int> {
    let c_path = CString::new(rel_path).map_err(|_| libc::EINVAL)?;
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64,
        mode: 0,
        resolve: CONFINED_RESOLVE_FLAGS,
    };
    let res = retry_eintr_long(|| {
        // SAFETY: `dir_fd` is valid, `c_path` is NUL-terminated, `how` is a valid
        // 24-byte `OpenHow` struct matching Linux `openat2(2)` ABI.
        unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dir_fd.as_raw_fd(),
                c_path.as_ptr(),
                &raw const how,
                size_of::<OpenHow>(),
            )
        }
    });
    if res >= 0 {
        // SAFETY: `openat2(2)` succeeded and returned an owned fd.
        Ok(unsafe { OwnedFd::from_raw_fd(res as RawFd) })
    } else {
        Err(io::Error::last_os_error().raw_os_error().unwrap_or(-1))
    }
}
