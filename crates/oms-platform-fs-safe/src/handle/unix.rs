//! Directory handles on Unix: `openat(2)` and its relatives, one name per call.
//!
//! Only opening differs between the systems, see `linux.rs` and `macos.rs`.

#![expect(
    unsafe_code,
    reason = "wraps the libc file descriptor and directory stream calls"
)]

use std::{
    ffi::{CStr, CString, OsStr},
    fs::File,
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
};

#[cfg(target_os = "linux")]
use super::linux as system;
#[cfg(target_os = "macos")]
use super::macos as system;
use super::{RawDirEntry, StatInfo};
use crate::{error::FsSafeError, root::EntryKind};

/// Mode of every directory and executable file that archive extraction creates.
const PRIVATE_DIR_MODE: libc::mode_t = 0o700;
/// Mode of every other file that archive extraction creates.
const PRIVATE_FILE_MODE: libc::mode_t = 0o600;
/// Default mode of new workspace directories created on demand by `write_file_atomic` / `rename_file`.
const WORKSPACE_DIR_MODE: libc::mode_t = 0o755;
/// Default mode of new workspace files created by `write_file_atomic`.
const WORKSPACE_FILE_MODE: libc::mode_t = 0o644;

/// Which system call opens a name. macOS has one way only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenStrategy {
    /// Linux: `openat2(2)`, and `openat(2)` with `O_NOFOLLOW` if the kernel returns `ENOSYS`.
    Auto,
    /// Always `openat(2)` with `O_NOFOLLOW`, so that tests cover that path too.
    #[cfg(test)]
    ForceOpenatFallback,
}

/// An open directory.
#[derive(Debug)]
pub(crate) struct DirHandle {
    fd: OwnedFd,
    strategy: OpenStrategy,
}

impl DirHandle {
    /// Opens the directory at `root_dir`. Fails if `root_dir` itself is a symlink.
    pub(crate) fn open_root(root_dir: &Path) -> Result<Self, FsSafeError> {
        Ok(Self {
            fd: open_root_dir(root_dir)?,
            strategy: OpenStrategy::Auto,
        })
    }

    /// Like [`Self::open_root`], but never uses `openat2(2)` below it.
    #[cfg(test)]
    pub(crate) fn open_root_with_fallback(root_dir: &Path) -> Result<Self, FsSafeError> {
        Ok(Self {
            fd: open_root_dir(root_dir)?,
            strategy: OpenStrategy::ForceOpenatFallback,
        })
    }

    /// Creates the directory `root_dir` for the current user only. Its parent must exist.
    pub(crate) fn create_root(root_dir: &Path) -> Result<(), FsSafeError> {
        create_root_dir_strict(root_dir, PRIVATE_DIR_MODE)?;
        let restricted = open_root_dir(root_dir).and_then(|fd| {
            fchmod_fd(
                fd.as_fd(),
                PRIVATE_DIR_MODE,
                &root_dir.display().to_string(),
            )
        });
        if restricted.is_err() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup; the first error is returned"
            )]
            let _ = Self::remove_root(root_dir);
        }
        restricted
    }

    /// Removes the empty directory `root_dir`.
    pub(crate) fn remove_root(root_dir: &Path) -> io::Result<()> {
        remove_empty_dir_strict(root_dir)
    }

    /// Opens the directory `name`.
    pub(crate) fn open_dir(&self, name: &str, full_path: &str) -> Result<Self, FsSafeError> {
        let fd = self.open(name, libc::O_RDONLY | libc::O_DIRECTORY, 0, full_path)?;
        let stat = fstat_fd(fd.as_fd(), full_path)?;
        if stat.kind != EntryKind::Directory {
            return Err(FsSafeError::NotADirectory {
                path: full_path.to_owned(),
            });
        }
        Ok(Self {
            fd,
            strategy: self.strategy,
        })
    }

    /// Opens the regular file `name` for reading, and returns it with its size.
    pub(crate) fn open_file(
        &self,
        name: &str,
        full_path: &str,
    ) -> Result<(File, u64), FsSafeError> {
        // Open with O_NONBLOCK so a FIFO raced into place returns immediately
        // instead of hanging forever before fstat(2) rejects it. Regular files
        // ignore O_NONBLOCK for subsequent reads.
        let fd = self.open(name, libc::O_RDONLY | libc::O_NONBLOCK, 0, full_path)?;
        let stat = fstat_fd(fd.as_fd(), full_path)?;
        if stat.kind != EntryKind::File {
            return Err(FsSafeError::NotARegularFile {
                path: full_path.to_owned(),
                kind: stat.kind_label.to_owned(),
            });
        }
        Ok((File::from(fd), stat.size_bytes))
    }

    /// Creates and opens the directory `name` for the current user only.
    pub(crate) fn create_dir(&self, name: &str, full_path: &str) -> Result<Self, FsSafeError> {
        mkdir_component_confined(self.fd.as_fd(), name, PRIVATE_DIR_MODE, full_path)?;
        let created = self.open_dir(name, full_path).and_then(|created| {
            fchmod_fd(created.fd.as_fd(), PRIVATE_DIR_MODE, full_path)?;
            Ok(created)
        });
        if created.is_err() {
            self.discard(name, true);
        }
        created
    }

    /// Creates the file `name` for the current user only and opens it for writing. Never opens a
    /// file that exists (`O_CREAT | O_EXCL`).
    pub(crate) fn create_file(
        &self,
        name: &str,
        executable: bool,
        full_path: &str,
    ) -> Result<File, FsSafeError> {
        let mode = if executable {
            PRIVATE_DIR_MODE
        } else {
            PRIVATE_FILE_MODE
        };
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
        let fd = self.open(name, flags, mode, full_path)?;
        // Enforce exact restricted permissions independent of process umask.
        if let Err(error) = fchmod_fd(fd.as_fd(), mode, full_path) {
            self.discard(name, false);
            return Err(error);
        }
        Ok(File::from(fd))
    }

    /// Looks at the entry `name` without opening it.
    pub(crate) fn stat(&self, name: &str, full_path: &str) -> Result<StatInfo, FsSafeError> {
        let c_name = component_to_cstring(name, full_path)?;
        fstatat_cstr_nofollow(self.fd.as_fd(), &c_name, full_path)
    }

    /// Opens this directory again, for [`Self::into_entries`].
    pub(crate) fn reopen(&self, full_path: &str) -> Result<Self, FsSafeError> {
        let flags = libc::O_RDONLY | libc::O_DIRECTORY;
        Ok(Self {
            fd: self.open_cstr(c".", flags, 0, full_path)?,
            strategy: self.strategy,
        })
    }

    /// Lists at most `max_entries` entries with mtime metadata, sorted by name, and whether there
    /// are more.
    pub(crate) fn into_entries_with_meta(
        self,
        max_entries: usize,
        full_path: &str,
    ) -> Result<(Vec<RawDirEntry>, bool), FsSafeError> {
        read_dir_fd_bounded(self.fd, max_entries, full_path)
    }

    /// Named data streams of the entry `name`, or of this directory. Unix has none.
    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the Windows side needs the handle and can fail"
    )]
    pub(crate) fn alternate_streams(
        &self,
        _name: Option<&str>,
        _full_path: &str,
    ) -> Result<Vec<String>, FsSafeError> {
        Ok(Vec::new())
    }

    /// Creates and opens the directory `name` for workspace writes (`0o755`).
    pub(crate) fn create_dir_workspace(
        &self,
        name: &str,
        full_path: &str,
    ) -> Result<Self, FsSafeError> {
        mkdir_component_confined(self.fd.as_fd(), name, WORKSPACE_DIR_MODE, full_path)?;
        self.open_dir(name, full_path)
    }

    /// Creates a unique sibling temporary file (`O_CREAT | O_EXCL | O_NOFOLLOW`) for atomic
    /// workspace writes and applies `unix_mode` (or `0o644` when creating a new file).
    pub(crate) fn create_temp_file_for_write(
        &self,
        name: &str,
        unix_mode: Option<u32>,
        full_path: &str,
    ) -> Result<File, FsSafeError> {
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
        let fd = self.open(name, flags, PRIVATE_FILE_MODE, full_path)?;
        let target_mode = unix_mode.map_or(WORKSPACE_FILE_MODE, |bits| {
            libc::mode_t::try_from(bits & 0o777).unwrap_or(WORKSPACE_FILE_MODE)
        });
        if let Err(error) = fchmod_fd(fd.as_fd(), target_mode, full_path) {
            self.discard(name, false);
            return Err(error);
        }
        Ok(File::from(fd))
    }

    /// Atomically renames `old_name` beneath this directory to `new_name` beneath `dest_dir`
    /// without following symlinks.
    pub(crate) fn rename_entry(
        &self,
        old_name: &str,
        dest_dir: &Self,
        new_name: &str,
        replace_existing: bool,
        old_full_path: &str,
        new_full_path: &str,
    ) -> Result<(), FsSafeError> {
        let c_old = component_to_cstring(old_name, old_full_path)?;
        let c_new = component_to_cstring(new_name, new_full_path)?;

        if !replace_existing {
            match system::rename_noreplace(self.fd.as_fd(), &c_old, dest_dir.fd.as_fd(), &c_new) {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    match fstatat_cstr_nofollow(dest_dir.fd.as_fd(), &c_new, new_full_path) {
                        Ok(_) => {
                            return Err(FsSafeError::AlreadyExists {
                                path: new_full_path.to_owned(),
                            });
                        }
                        Err(FsSafeError::NotFound { .. }) => {}
                        Err(other) => return Err(other),
                    }
                }
                Err(error) => {
                    return Err(map_common_errno(error, new_full_path, "exclusive rename"));
                }
            }
        }

        let rc = retry_eintr(|| {
            // SAFETY: `self.fd` and `dest_dir.fd` are valid open directory fds; `c_old` and
            // `c_new` are valid NUL-terminated single path components.
            unsafe {
                libc::renameat(
                    self.fd.as_raw_fd(),
                    c_old.as_ptr(),
                    dest_dir.fd.as_raw_fd(),
                    c_new.as_ptr(),
                )
            }
        });
        if rc == 0 {
            Ok(())
        } else {
            let err = io::Error::last_os_error();
            Err(map_common_errno(err, new_full_path, "renameat"))
        }
    }

    /// Unlinks the regular file `name`, mapping OS errors into [`FsSafeError`].
    pub(crate) fn remove_file_checked(
        &self,
        name: &str,
        full_path: &str,
    ) -> Result<(), FsSafeError> {
        self.remove(name, false)
            .map_err(|err| map_common_errno(err, full_path, "unlinkat"))
    }

    /// Best-effort `fsync(2)` on this open directory descriptor.
    pub(crate) fn sync_dir_best_effort(&self) {
        let _ = retry_eintr(|| {
            // SAFETY: `self.fd` is a valid open directory descriptor.
            unsafe { libc::fsync(self.fd.as_raw_fd()) }
        });
    }

    /// Removes the file or the empty directory `name`.
    pub(crate) fn remove(&self, name: &str, is_dir: bool) -> io::Result<()> {
        unlink_component_confined(self.fd.as_fd(), name, is_dir)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort cleanup; the caller returns the first error"
    )]
    fn discard(&self, name: &str, is_dir: bool) {
        let _ = self.remove(name, is_dir);
    }

    fn open(
        &self,
        name: &str,
        flags: libc::c_int,
        mode: libc::mode_t,
        full_path: &str,
    ) -> Result<OwnedFd, FsSafeError> {
        let c_name = component_to_cstring(name, full_path)?;
        self.open_cstr(&c_name, flags, mode, full_path)
    }

    fn open_cstr(
        &self,
        c_name: &CStr,
        flags: libc::c_int,
        mode: libc::mode_t,
        full_path: &str,
    ) -> Result<OwnedFd, FsSafeError> {
        let dir = self.fd.as_fd();
        system::open_beneath(dir, c_name, flags, mode, self.strategy)
            .map_err(|error| map_openat_errno(error, dir, c_name, full_path))
    }
}

/// `openat(2)` with `O_NOFOLLOW`. Safe only for a name of one component.
pub(super) fn openat_nofollow(
    dir: BorrowedFd<'_>,
    name: &CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> io::Result<OwnedFd> {
    let open_flags = flags | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let raw_fd = retry_eintr(|| {
        // SAFETY: `dir` is a valid open directory fd; `name` is a valid
        // NUL-terminated C string; `mode` is passed as `c_uint` per variadic
        // `openat(2)` ABI when `O_CREAT` is set.
        unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                open_flags,
                libc::c_uint::from(mode),
            )
        }
    });
    if raw_fd >= 0 {
        // SAFETY: `openat(2)` succeeded and returned a fresh owned fd.
        Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Opens `root_dir` as an `OwnedFd` directory handle, rejecting symlinks at the
/// root path itself (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`).
fn open_root_dir(root_dir: &Path) -> Result<OwnedFd, FsSafeError> {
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
fn create_root_dir_strict(dir_path: &Path, mode: libc::mode_t) -> Result<(), FsSafeError> {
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
fn remove_empty_dir_strict(dir_path: &Path) -> io::Result<()> {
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

/// Creates a single directory component directly beneath `dir_fd` with `mode`.
fn mkdir_component_confined(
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
fn fchmod_fd(fd: BorrowedFd<'_>, mode: libc::mode_t, full_path: &str) -> Result<(), FsSafeError> {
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
fn unlink_component_confined(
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
fn fstat_fd(fd: BorrowedFd<'_>, path_label: &str) -> Result<StatInfo, FsSafeError> {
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
fn read_dir_fd_bounded(
    dir_fd: OwnedFd,
    max_entries: usize,
    path_label: &str,
) -> Result<(Vec<RawDirEntry>, bool), FsSafeError> {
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

        // SAFETY: `dirent_ptr` is non-null and points to an entry that stays valid until the next
        // `readdir`. This takes only an address and makes no reference, because the memory of an
        // entry can end before that of a whole `libc::dirent` would.
        let name_ptr = unsafe { &raw const (*dirent_ptr).d_name };
        // SAFETY: the name is a NUL-terminated string inside the entry, see above.
        let c_name = unsafe { CStr::from_ptr(name_ptr.cast()) };
        let name_bytes = c_name.to_bytes();
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }

        if entries.len() >= max_entries {
            truncated = true;
            break;
        }

        let name = OsStr::from_bytes(name_bytes).to_string_lossy().into_owned();
        let has_exact_name = name.as_bytes() == name_bytes;
        let entry_label = if path_label.is_empty() {
            name.clone()
        } else {
            format!("{path_label}/{name}")
        };
        let stat = match fstatat_cstr_nofollow(borrowed_dir, c_name, &entry_label) {
            // Another program removed the entry after `readdir` returned it.
            Err(FsSafeError::NotFound { .. }) => continue,
            stat => stat?,
        };
        let size_bytes = if stat.kind == EntryKind::File {
            stat.size_bytes
        } else {
            0
        };
        entries.push(RawDirEntry {
            name,
            kind: stat.kind,
            size_bytes,
            modified_unix_secs: stat.modified_unix_secs,
            has_exact_name,
        });
    }

    entries.sort_by(|left, right| left.name.cmp(&right.name));
    Ok((entries, truncated))
}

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
    #[cfg_attr(
        target_os = "linux",
        expect(
            clippy::useless_conversion,
            reason = "libc::mode_t is u32 on Linux, but u16 on macOS"
        )
    )]
    let unix_mode = Some(u32::from(st.st_mode));
    StatInfo {
        kind,
        kind_label,
        size_bytes: u64::try_from(st.st_size).unwrap_or(0),
        unix_mode,
        modified_unix_secs: u64::try_from(st.st_mtime).ok(),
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
        Some(libc::EISDIR) => FsSafeError::NotARegularFile {
            path: path.to_owned(),
            kind: "directory".to_owned(),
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

fn set_errno(val: libc::c_int) {
    // SAFETY: the pointer is the calling thread's own writable `errno`.
    unsafe {
        *system::errno_location() = val;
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
