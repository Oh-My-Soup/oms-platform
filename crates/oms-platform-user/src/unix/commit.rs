//! Direct inode-bound Unix commit orchestration relative to a pinned directory handle.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`); delegates raw POSIX/Linux/macOS syscalls to
//! [`super`].

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use std::{ffi::CString, os::fd::AsRawFd as _};
use std::{
    ffi::{CStr, OsStr},
    fs::File,
    io::{self, ErrorKind},
    os::fd::{AsFd as _, BorrowedFd},
    path::Path,
};

#[cfg(target_os = "macos")]
use super::clone_fd_to_target_macos;
#[cfg(target_os = "linux")]
use super::link_fd_to_target_linux;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::unlinkat_cstr;
use super::{
    Stat, effective_user_id, fstat_fd, fstatat_nofollow_cstr, single_component_cstr,
    verify_target_slot_at,
};
use crate::atomic_file::symlink_refused;

/// Commits the verified, open, exclusively locked staging handle `file` from `staged_name` to
/// `target_name` strictly relative to the stable directory handle `parent_dir`.
///
/// Re-verifies ownership, private mode, single-link count, and exact `(dev, ino)` binding between
/// `file` and `staged_name` inside `parent_dir` before publishing, and refuses symlink or
/// non-regular targets. Publication binds the open `file` inode directly into `target_name` with
/// no intermediate temporary filename and no name-based `renameat(2)`:
/// - On Linux, directly hard-links `/proc/self/fd/<fd>` to `target_name` via `linkat(2)`.
/// - On macOS, directly creates a copy-on-write clone from `file` at `target_name` via
///   `fclonefileat(2)`.
/// - When `target_name` already exists (`EEXIST`), re-verifies `file`, `staged_name`, and that
///   `target_name` is a regular non-symlink file, unlinks `target_name`, and immediately invokes
///   the direct inode-bound `linkat(2)` / `fclonefileat(2)` into `target_name`, failing closed
///   (`AlreadyExists`) if a concurrent writer recreates `target_name` in between.
/// - Whenever an inode-bound publication primitive is unavailable on the host filesystem or OS,
///   fails closed with [`ErrorKind::Unsupported`] rather than falling back to name-based
///   `renameat(2)`.
pub(crate) fn commit_verified_file_in_dir(
    parent_dir: &File,
    file: File,
    staged_name: &OsStr,
    target_name: &OsStr,
    staged_path: &Path,
    target_path: &Path,
) -> io::Result<()> {
    let request = CommitRequest {
        parent_dir,
        file: &file,
        staged_name,
        target_name,
        staged_path,
        target_path,
    };
    let outcome = commit_verified_file_with_hooks(
        &request,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut NoopCommitHooks,
    );
    drop(file.unlock());
    drop(file);
    outcome
}

pub(super) struct CommitRequest<'a> {
    pub(super) parent_dir: &'a File,
    pub(super) file: &'a File,
    pub(super) staged_name: &'a OsStr,
    pub(super) target_name: &'a OsStr,
    pub(super) staged_path: &'a Path,
    pub(super) target_path: &'a Path,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct CommitContext<'a> {
    parent_dir: BorrowedFd<'a>,
    file: BorrowedFd<'a>,
    file_stat: &'a Stat,
    user: u32,
    staged_name: &'a CStr,
    target_name: &'a CStr,
    staged_path: &'a Path,
    target_path: &'a Path,
}

pub(super) trait CommitBoundaryHooks {
    fn before_publish(&mut self) {}
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn after_unlink_target(&mut self) {}
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn before_unlink_staged(&mut self) {}
}

struct NoopCommitHooks;

impl CommitBoundaryHooks for NoopCommitHooks {}

pub(super) fn commit_verified_file_with_hooks(
    request: &CommitRequest<'_>,
    #[cfg(target_os = "linux")] proc_fd_dir: &str,
    hooks: &mut impl CommitBoundaryHooks,
) -> io::Result<()> {
    if request.staged_name == request.target_name {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "staged and target file names must differ",
        ));
    }
    let c_staged = single_component_cstr(request.staged_name)?;
    let c_target = single_component_cstr(request.target_name)?;
    let user = effective_user_id();

    let parent_stat = fstat_fd(request.parent_dir.as_fd())?;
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

    request.file.sync_all()?;

    let file_stat = fstat_fd(request.file.as_fd())?;
    verify_opened_file_stat(&file_stat, user)?;
    verify_staged_entry_matches(
        request.parent_dir.as_fd(),
        &c_staged,
        &file_stat,
        request.staged_path,
    )?;
    verify_target_slot_at(request.parent_dir.as_fd(), &c_target, request.target_path)?;

    hooks.before_publish();

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let ctx = CommitContext {
        parent_dir: request.parent_dir.as_fd(),
        file: request.file.as_fd(),
        file_stat: &file_stat,
        user,
        staged_name: &c_staged,
        target_name: &c_target,
        staged_path: request.staged_path,
        target_path: request.target_path,
    };

    #[cfg(target_os = "linux")]
    publish_bound_linux(&ctx, proc_fd_dir, hooks)?;
    #[cfg(target_os = "macos")]
    publish_bound_macos(&ctx, hooks)?;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    publish_bound_unsupported()?;

    request.parent_dir.sync_all()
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn verify_private_regular_handle(
    current: &Stat,
    baseline: &Stat,
    expected_uid: u32,
) -> io::Result<()> {
    if !current.is_regular_file()
        || !current.is_owned_by(expected_uid)
        || current.is_accessible_by_others()
        || !current.same_inode(baseline)
        || !current.same_mode_bits(baseline)
        || !current.same_size(baseline)
    {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "verified staging handle metadata changed unexpectedly during commit",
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn verify_target_entry_inode(
    ctx: &CommitContext<'_>,
    expected_stat: &Stat,
    mismatch_message: &'static str,
) -> io::Result<Stat> {
    let target_stat = fstatat_nofollow_cstr(ctx.parent_dir, ctx.target_name)?;
    if target_stat.is_symlink() {
        return Err(symlink_refused(ctx.target_path));
    }
    if !target_stat.is_regular_file() || !target_stat.same_inode(expected_stat) {
        return Err(io::Error::new(ErrorKind::InvalidInput, mismatch_message));
    }
    Ok(target_stat)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn prepare_target_replacement(ctx: &CommitContext<'_>) -> io::Result<()> {
    // Re-verify the staging handle and `.part` binding before unlinking an existing target so any
    // pre-publish tampering fails closed while preserving the previous target file.
    let pre_replace_stat = fstat_fd(ctx.file)?;
    verify_opened_file_stat(&pre_replace_stat, ctx.user)?;
    verify_private_regular_handle(&pre_replace_stat, ctx.file_stat, ctx.user)?;
    verify_staged_entry_matches(
        ctx.parent_dir,
        ctx.staged_name,
        ctx.file_stat,
        ctx.staged_path,
    )?;
    verify_target_slot_at(ctx.parent_dir, ctx.target_name, ctx.target_path)?;
    match unlinkat_cstr(ctx.parent_dir, ctx.target_name) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unlink_verified_staged_entry(ctx: &CommitContext<'_>) -> io::Result<()> {
    let staged_stat = match fstatat_nofollow_cstr(ctx.parent_dir, ctx.staged_name) {
        Ok(stat) => stat,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "verified staging handle retained an unexpected alias during commit",
            ));
        }
        Err(err) => return Err(err),
    };
    if staged_stat.is_symlink() {
        return Err(symlink_refused(ctx.staged_path));
    }
    if !staged_stat.same_inode(ctx.file_stat) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "verified staging handle retained an unexpected alias during commit",
        ));
    }
    match unlinkat_cstr(ctx.parent_dir, ctx.staged_name) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rollback_target_if_inode_matches(
    parent_dir: BorrowedFd<'_>,
    target_name: &CStr,
    expected_stat: &Stat,
) {
    if fstatat_nofollow_cstr(parent_dir, target_name).is_ok_and(|stat| {
        !stat.is_symlink() && stat.is_regular_file() && stat.same_inode(expected_stat)
    }) {
        drop(unlinkat_cstr(parent_dir, target_name));
    }
}

#[cfg(target_os = "linux")]
pub(super) fn map_linux_linkat_failure(error: io::Error, proc_fd_dir: &str) -> io::Error {
    match error.raw_os_error() {
        Some(
            libc::EPERM
            | libc::EACCES
            | libc::EOPNOTSUPP
            | libc::ENOSYS
            | libc::EXDEV
            | libc::EMLINK,
        ) => io::Error::new(
            ErrorKind::Unsupported,
            format!(
                "inode-bound atomic commit requires hard-link support via {proc_fd_dir}: {error}"
            ),
        ),
        Some(libc::ENOENT) if !Path::new(proc_fd_dir).exists() => io::Error::new(
            ErrorKind::Unsupported,
            format!("inode-bound atomic commit requires {proc_fd_dir}: {error}"),
        ),
        _ => error,
    }
}

#[cfg(target_os = "linux")]
fn publish_bound_linux(
    ctx: &CommitContext<'_>,
    proc_fd_dir: &str,
    hooks: &mut impl CommitBoundaryHooks,
) -> io::Result<()> {
    let proc_path =
        CString::new(format!("{proc_fd_dir}/{}", ctx.file.as_raw_fd())).map_err(|_| {
            io::Error::new(
                ErrorKind::InvalidInput,
                "descriptor path contains a null byte",
            )
        })?;

    match link_fd_to_target_linux(ctx.parent_dir, &proc_path, ctx.target_name) {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
            prepare_target_replacement(ctx)?;
            hooks.after_unlink_target();
            link_fd_to_target_linux(ctx.parent_dir, &proc_path, ctx.target_name)
                .map_err(|err| map_linux_linkat_failure(err, proc_fd_dir))?;
        }
        Err(error) => return Err(map_linux_linkat_failure(error, proc_fd_dir)),
    }

    let finalized = (|| -> io::Result<()> {
        let post_link_stat = fstat_fd(ctx.file)?;
        verify_private_regular_handle(&post_link_stat, ctx.file_stat, ctx.user)?;
        if !post_link_stat.has_two_links() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "verified staging handle link count changed unexpectedly during commit",
            ));
        }
        verify_target_entry_inode(
            ctx,
            ctx.file_stat,
            "target entry no longer matches verified handle after publish",
        )?;

        let staged_stat = fstatat_nofollow_cstr(ctx.parent_dir, ctx.staged_name)?;
        if staged_stat.is_symlink() {
            return Err(symlink_refused(ctx.staged_path));
        }
        if !staged_stat.same_inode(ctx.file_stat) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "staged file entry was replaced before commit completed",
            ));
        }

        hooks.before_unlink_staged();

        if fstat_fd(ctx.file)?.has_two_links() {
            unlink_verified_staged_entry(ctx)?;
        }

        let final_fd_stat = fstat_fd(ctx.file)?;
        verify_private_regular_handle(&final_fd_stat, ctx.file_stat, ctx.user)?;
        if !final_fd_stat.has_single_link() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "verified staging handle retained an unexpected alias after commit",
            ));
        }
        verify_target_entry_inode(
            ctx,
            ctx.file_stat,
            "target entry was replaced during commit finalization",
        )?;
        Ok(())
    })();

    if finalized.is_err() {
        rollback_target_if_inode_matches(ctx.parent_dir, ctx.target_name, ctx.file_stat);
    }
    finalized
}

#[cfg(target_os = "macos")]
pub(super) fn map_macos_clone_failure(error: io::Error) -> io::Error {
    match error.raw_os_error() {
        Some(
            libc::ENOTSUP
            | libc::EOPNOTSUPP
            | libc::ENOSYS
            | libc::EXDEV
            | libc::EPERM
            | libc::EACCES,
        ) => io::Error::new(
            ErrorKind::Unsupported,
            format!("inode-bound atomic commit requires APFS fclonefileat support: {error}"),
        ),
        _ => error,
    }
}

#[cfg(target_os = "macos")]
fn publish_bound_macos(
    ctx: &CommitContext<'_>,
    hooks: &mut impl CommitBoundaryHooks,
) -> io::Result<()> {
    match clone_fd_to_target_macos(ctx.file, ctx.parent_dir, ctx.target_name) {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
            prepare_target_replacement(ctx)?;
            hooks.after_unlink_target();
            clone_fd_to_target_macos(ctx.file, ctx.parent_dir, ctx.target_name)
                .map_err(map_macos_clone_failure)?;
        }
        Err(error) => return Err(map_macos_clone_failure(error)),
    }

    let target_stat = fstatat_nofollow_cstr(ctx.parent_dir, ctx.target_name)?;
    if target_stat.is_symlink() {
        return Err(symlink_refused(ctx.target_path));
    }
    verify_opened_file_stat(&target_stat, ctx.user)?;
    if !target_stat.same_mode_bits(ctx.file_stat) || !target_stat.same_size(ctx.file_stat) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "cloned commit entry metadata does not match verified staging handle",
        ));
    }

    let finalized = (|| -> io::Result<()> {
        let post_clone_stat = fstat_fd(ctx.file)?;
        verify_opened_file_stat(&post_clone_stat, ctx.user)?;
        verify_private_regular_handle(&post_clone_stat, ctx.file_stat, ctx.user)?;
        verify_staged_entry_matches(
            ctx.parent_dir,
            ctx.staged_name,
            ctx.file_stat,
            ctx.staged_path,
        )?;

        hooks.before_unlink_staged();

        let pre_unlink_fd_stat = fstat_fd(ctx.file)?;
        if !pre_unlink_fd_stat.has_zero_links() {
            if !pre_unlink_fd_stat.has_single_link() {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "verified staging handle retained an unexpected alias during commit",
                ));
            }
            unlink_verified_staged_entry(ctx)?;
        }

        if !fstat_fd(ctx.file)?.has_zero_links() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "verified staging handle retained an unexpected alias after commit",
            ));
        }

        let final_target_stat = verify_target_entry_inode(
            ctx,
            &target_stat,
            "target entry was replaced during commit finalization",
        )?;
        verify_opened_file_stat(&final_target_stat, ctx.user)?;
        Ok(())
    })();

    if finalized.is_err() {
        rollback_target_if_inode_matches(ctx.parent_dir, ctx.target_name, &target_stat);
    }
    finalized
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn publish_bound_unsupported() -> io::Result<()> {
    Err(io::Error::new(
        ErrorKind::Unsupported,
        "inode-bound atomic commit is not supported on this Unix platform",
    ))
}
