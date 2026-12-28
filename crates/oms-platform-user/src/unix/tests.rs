//! Check-to-rename adversarial boundary race and fail-closed inode-bound commit regressions.

use std::{
    ffi::OsStr,
    fs::{self, File},
    io::{ErrorKind, Write as _},
    os::unix::fs::PermissionsExt as _,
    path::Path,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::{io, os::unix::fs::MetadataExt as _};

use tempfile::TempDir;

#[cfg(target_os = "linux")]
use super::map_linux_linkat_failure;
#[cfg(target_os = "macos")]
use super::map_macos_clone_failure;
use super::{
    CommitBoundaryHooks, CommitRequest, commit_verified_file_with_hooks,
    create_new_private_file_at, open_dir_nofollow,
};
use crate::private;

struct ScriptedCommitHooks<F1, F2, F3> {
    materialize: F1,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    unlink_staged: F2,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    rename_bound: F3,
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    _unused: (F2, F3),
}

impl<F1, F2, F3> CommitBoundaryHooks for ScriptedCommitHooks<F1, F2, F3>
where
    F1: FnMut(),
    F2: FnMut(),
    F3: FnMut(),
{
    fn before_materialize(&mut self) {
        (self.materialize)();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn before_unlink_staged(&mut self) {
        (self.unlink_staged)();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn before_rename_bound(&mut self) {
        (self.rename_bound)();
    }
}

fn new_hooks<F1, F2, F3>(
    materialize: F1,
    unlink_staged: F2,
    rename_bound: F3,
) -> ScriptedCommitHooks<F1, F2, F3>
where
    F1: FnMut(),
    F2: FnMut(),
    F3: FnMut(),
{
    ScriptedCommitHooks {
        materialize,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        unlink_staged,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        rename_bound,
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        _unused: (unlink_staged, rename_bound),
    }
}

fn assert_no_commit_temp_leftovers(dir: &Path) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let lossy = name.to_string_lossy();
        assert!(
            !lossy.starts_with(".tmp-commit-"),
            "unexpected leftover commit temp file `{lossy}` in {}",
            dir.display()
        );
    }
}

fn write_private_evil_replacement(path: &Path) {
    fs::write(path, b"EVIL-UNVERIFIED-BYTES").unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn stage_verified_file(parent_handle: &File, staged_name: &OsStr, bytes: &[u8], mode: u32) -> File {
    let mut staged = create_new_private_file_at(parent_handle, staged_name, true).unwrap();
    staged.try_lock().unwrap();
    staged.write_all(bytes).unwrap();
    staged.flush().unwrap();
    staged
        .set_permissions(fs::Permissions::from_mode(mode))
        .unwrap();
    staged
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn check_to_publish_boundary_move_swap_fails_closed_without_publishing_unverified_bytes() {
    let root = TempDir::new().unwrap();
    let parent_dir = root.path().join("stage");
    private::create_trusted_dir(&parent_dir).unwrap();
    let parent_handle = open_dir_nofollow(&parent_dir).unwrap();

    let target_name = OsStr::new("artifact.bin");
    let staged_name = OsStr::new("artifact.bin.part");
    let target = parent_dir.join(target_name);
    let staged = parent_dir.join(staged_name);
    let moved = parent_dir.join("artifact.bin.part.moved");

    private::replace_file(&target, b"trusted-old").unwrap();
    let verified = stage_verified_file(&parent_handle, staged_name, b"verified-new", 0o600);

    let mut swapped = false;
    let request = CommitRequest {
        parent_dir: &parent_handle,
        file: &verified,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut hooks = new_hooks(
        || {
            swapped = true;
            fs::rename(&staged, &moved).unwrap();
            write_private_evil_replacement(&staged);
        },
        || {},
        || {},
    );

    let err = commit_verified_file_with_hooks(
        &request,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut hooks,
    )
    .unwrap_err();
    drop(verified.unlock());
    drop(verified);

    assert!(swapped);
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(fs::read(&target).unwrap(), b"trusted-old");
    assert_no_commit_temp_leftovers(&parent_dir);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn check_to_publish_boundary_unlink_swap_fails_closed_without_publishing_unverified_bytes() {
    let root = TempDir::new().unwrap();
    let parent_dir = root.path().join("stage");
    private::create_trusted_dir(&parent_dir).unwrap();
    let parent_handle = open_dir_nofollow(&parent_dir).unwrap();

    let target_name = OsStr::new("artifact.bin");
    let staged_name = OsStr::new("artifact.bin.part");
    let target = parent_dir.join(target_name);
    let staged = parent_dir.join(staged_name);

    private::replace_file(&target, b"trusted-old").unwrap();
    let verified = stage_verified_file(&parent_handle, staged_name, b"verified-new", 0o600);

    let mut swapped = false;
    let request = CommitRequest {
        parent_dir: &parent_handle,
        file: &verified,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut hooks = new_hooks(
        || {
            swapped = true;
            fs::remove_file(&staged).unwrap();
            write_private_evil_replacement(&staged);
        },
        || {},
        || {},
    );

    let err = commit_verified_file_with_hooks(
        &request,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut hooks,
    )
    .unwrap_err();
    drop(verified.unlock());
    drop(verified);

    assert!(swapped);
    assert!(
        matches!(
            err.kind(),
            ErrorKind::NotFound | ErrorKind::PermissionDenied | ErrorKind::InvalidInput
        ),
        "expected NotFound, PermissionDenied, or InvalidInput on unlinked-and-replaced staging file, got {err:?}"
    );
    assert_eq!(fs::read(&target).unwrap(), b"trusted-old");
    assert_no_commit_temp_leftovers(&parent_dir);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn pre_unlink_and_pre_rename_boundary_swaps_never_publish_unverified_bytes() {
    let root = TempDir::new().unwrap();
    let parent_dir = root.path().join("stage");
    private::create_trusted_dir(&parent_dir).unwrap();
    let parent_handle = open_dir_nofollow(&parent_dir).unwrap();

    let target_name = OsStr::new("artifact.bin");
    let staged_name = OsStr::new("artifact.bin.part");
    let target = parent_dir.join(target_name);
    let staged = parent_dir.join(staged_name);
    let moved = parent_dir.join("artifact.bin.part.moved");

    // 1. Move + replace `.part` right before `unlinkat(staged_name)` -> lingering alias caught by
    //    link-count assertion (`nlink == 1` on Linux, `nlink == 0` on macOS) -> fails closed.
    private::replace_file(&target, b"trusted-old").unwrap();
    let verified_move = stage_verified_file(&parent_handle, staged_name, b"verified-new", 0o600);
    let mut moved_at_unlink = false;
    let request_move = CommitRequest {
        parent_dir: &parent_handle,
        file: &verified_move,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut hooks_move = new_hooks(
        || {},
        || {
            moved_at_unlink = true;
            fs::rename(&staged, &moved).unwrap();
            write_private_evil_replacement(&staged);
        },
        || {},
    );
    let err = commit_verified_file_with_hooks(
        &request_move,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut hooks_move,
    )
    .unwrap_err();
    drop(verified_move.unlock());
    drop(verified_move);
    assert!(moved_at_unlink);
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert_eq!(fs::read(&target).unwrap(), b"trusted-old");
    assert_no_commit_temp_leftovers(&parent_dir);
    fs::remove_file(&moved).unwrap();

    // 2. Unlink + replace `.part` right before `unlinkat(staged_name)` -> `bound_name` already
    //    refers to the verified inode, so publication installs only verified bytes, never evil.
    let verified_unlink = stage_verified_file(&parent_handle, staged_name, b"verified-two", 0o600);
    let mut unlinked_at_unlink = false;
    let request_unlink = CommitRequest {
        parent_dir: &parent_handle,
        file: &verified_unlink,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut hooks_unlink = new_hooks(
        || {},
        || {
            unlinked_at_unlink = true;
            fs::remove_file(&staged).unwrap();
            write_private_evil_replacement(&staged);
        },
        || {},
    );
    commit_verified_file_with_hooks(
        &request_unlink,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut hooks_unlink,
    )
    .unwrap();
    drop(verified_unlink.unlock());
    drop(verified_unlink);
    assert!(unlinked_at_unlink);
    assert_eq!(fs::read(&target).unwrap(), b"verified-two");
    assert_no_commit_temp_leftovers(&parent_dir);

    // 3. Re-create `.part` with evil bytes right before final `renameat(&bound_name, target)` ->
    //    final rename operates only on the kernel-bound secret name and publishes verified bytes.
    let verified_final = stage_verified_file(&parent_handle, staged_name, b"verified-exec", 0o700);
    let mut recreated_at_rename = false;
    let request_final = CommitRequest {
        parent_dir: &parent_handle,
        file: &verified_final,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut hooks_final = new_hooks(
        || {},
        || {},
        || {
            recreated_at_rename = true;
            write_private_evil_replacement(&staged);
        },
    );
    commit_verified_file_with_hooks(
        &request_final,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut hooks_final,
    )
    .unwrap();
    drop(verified_final.unlock());
    drop(verified_final);
    assert!(recreated_at_rename);
    assert_eq!(fs::read(&target).unwrap(), b"verified-exec");
    assert_eq!(fs::symlink_metadata(&target).unwrap().mode() & 0o777, 0o700);
    assert_no_commit_temp_leftovers(&parent_dir);
    fs::remove_file(&staged).unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn inode_bound_commit_handles_empty_files_and_preserves_private_and_executable_modes() {
    let root = TempDir::new().unwrap();
    let parent_dir = root.path().join("stage");
    private::create_trusted_dir(&parent_dir).unwrap();
    let parent_handle = open_dir_nofollow(&parent_dir).unwrap();

    let target_name = OsStr::new("empty.bin");
    let staged_name = OsStr::new("empty.bin.part");
    let target = parent_dir.join(target_name);
    let staged = parent_dir.join(staged_name);

    // Empty 0-byte private file (0o600).
    let empty_file = stage_verified_file(&parent_handle, staged_name, b"", 0o600);
    let request = CommitRequest {
        parent_dir: &parent_handle,
        file: &empty_file,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut hooks = new_hooks(|| {}, || {}, || {});
    commit_verified_file_with_hooks(
        &request,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut hooks,
    )
    .unwrap();
    drop(empty_file.unlock());
    drop(empty_file);
    assert_eq!(fs::read(&target).unwrap(), b"");
    assert_eq!(fs::symlink_metadata(&target).unwrap().mode() & 0o777, 0o600);
    assert!(!staged.exists());
    assert_no_commit_temp_leftovers(&parent_dir);

    // Replace existing target with private executable (0o700).
    let exec_file = stage_verified_file(&parent_handle, staged_name, b"#!/bin/sh\n", 0o700);
    let exec_request = CommitRequest {
        parent_dir: &parent_handle,
        file: &exec_file,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut exec_hooks = new_hooks(|| {}, || {}, || {});
    commit_verified_file_with_hooks(
        &exec_request,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut exec_hooks,
    )
    .unwrap();
    drop(exec_file.unlock());
    drop(exec_file);
    assert_eq!(fs::read(&target).unwrap(), b"#!/bin/sh\n");
    assert_eq!(fs::symlink_metadata(&target).unwrap().mode() & 0o777, 0o700);
    assert!(!staged.exists());
    assert_no_commit_temp_leftovers(&parent_dir);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_unavailable_proc_fd_fails_closed_instead_of_falling_back_to_name_renameat() {
    let root = TempDir::new().unwrap();
    let parent_dir = root.path().join("stage");
    private::create_trusted_dir(&parent_dir).unwrap();
    let parent_handle = open_dir_nofollow(&parent_dir).unwrap();

    let target_name = OsStr::new("fallback.bin");
    let staged_name = OsStr::new("fallback.bin.part");
    let target = parent_dir.join(target_name);
    let staged = parent_dir.join(staged_name);
    let moved = parent_dir.join("fallback.bin.part.moved");
    let missing_proc = root.path().join("nonexistent-proc-self-fd");
    let missing_proc_str = missing_proc.to_str().unwrap();

    private::replace_file(&target, b"trusted-old").unwrap();

    // 1. Even with an intact `.part`, unavailable `/proc/self/fd` fails closed (`Unsupported`)
    //    instead of silently falling back to name-based `renameat(staged_name, target_name)`.
    let intact = stage_verified_file(&parent_handle, staged_name, b"verified-new", 0o600);
    let request_intact = CommitRequest {
        parent_dir: &parent_handle,
        file: &intact,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut noop = new_hooks(|| {}, || {}, || {});
    let err =
        commit_verified_file_with_hooks(&request_intact, missing_proc_str, &mut noop).unwrap_err();
    drop(intact.unlock());
    drop(intact);
    assert_eq!(err.kind(), ErrorKind::Unsupported);
    assert_eq!(fs::read(&target).unwrap(), b"trusted-old");
    assert!(staged.exists());
    fs::remove_file(&staged).unwrap();

    // 2. With a check-to-publish `.part` swap and unavailable `/proc/self/fd`, fails closed and
    //    never publishes the replacement bytes.
    let swapped_file = stage_verified_file(&parent_handle, staged_name, b"verified-new", 0o600);
    let mut swapped = false;
    let request_swapped = CommitRequest {
        parent_dir: &parent_handle,
        file: &swapped_file,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut swap_hooks = new_hooks(
        || {
            swapped = true;
            fs::rename(&staged, &moved).unwrap();
            write_private_evil_replacement(&staged);
        },
        || {},
        || {},
    );
    let err = commit_verified_file_with_hooks(&request_swapped, missing_proc_str, &mut swap_hooks)
        .unwrap_err();
    drop(swapped_file.unlock());
    drop(swapped_file);
    assert!(swapped);
    assert_eq!(err.kind(), ErrorKind::Unsupported);
    assert_eq!(fs::read(&target).unwrap(), b"trusted-old");
    assert_no_commit_temp_leftovers(&parent_dir);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_hardlink_error_mapper_fails_closed_for_all_unsupported_errnos() {
    let missing_dir = "/nonexistent-oms-proc-fd-mapper-check";
    for errno in [
        libc::EPERM,
        libc::EACCES,
        libc::EOPNOTSUPP,
        libc::ENOSYS,
        libc::EXDEV,
        libc::EMLINK,
    ] {
        let mapped = map_linux_linkat_failure(io::Error::from_raw_os_error(errno), "/proc/self/fd");
        assert_eq!(
            mapped.kind(),
            ErrorKind::Unsupported,
            "errno {errno} must map to Unsupported fail-closed error"
        );
    }

    let missing_proc_err =
        map_linux_linkat_failure(io::Error::from_raw_os_error(libc::ENOENT), missing_dir);
    assert_eq!(missing_proc_err.kind(), ErrorKind::Unsupported);

    let live_proc_enoent =
        map_linux_linkat_failure(io::Error::from_raw_os_error(libc::ENOENT), "/proc/self/fd");
    assert_eq!(live_proc_enoent.kind(), ErrorKind::NotFound);

    let enospc =
        map_linux_linkat_failure(io::Error::from_raw_os_error(libc::ENOSPC), "/proc/self/fd");
    assert_ne!(enospc.kind(), ErrorKind::Unsupported);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_clone_error_mapper_fails_closed_for_all_unsupported_errnos() {
    for errno in [
        libc::ENOTSUP,
        libc::EOPNOTSUPP,
        libc::ENOSYS,
        libc::EXDEV,
        libc::EPERM,
        libc::EACCES,
    ] {
        let mapped = map_macos_clone_failure(io::Error::from_raw_os_error(errno));
        assert_eq!(
            mapped.kind(),
            ErrorKind::Unsupported,
            "errno {errno} must map to Unsupported fail-closed error"
        );
    }

    let enospc = map_macos_clone_failure(io::Error::from_raw_os_error(libc::ENOSPC));
    assert_ne!(enospc.kind(), ErrorKind::Unsupported);
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[test]
fn unsupported_unix_platform_fails_closed_without_name_renameat() {
    let root = TempDir::new().unwrap();
    let parent_dir = root.path().join("stage");
    private::create_trusted_dir(&parent_dir).unwrap();
    let parent_handle = open_dir_nofollow(&parent_dir).unwrap();

    let target_name = OsStr::new("unsupported.bin");
    let staged_name = OsStr::new("unsupported.bin.part");
    let target = parent_dir.join(target_name);
    let staged = parent_dir.join(staged_name);

    private::replace_file(&target, b"trusted-old").unwrap();
    let verified = stage_verified_file(&parent_handle, staged_name, b"verified-new", 0o600);
    let mut swapped = false;
    let request = CommitRequest {
        parent_dir: &parent_handle,
        file: &verified,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut hooks = new_hooks(
        || {
            swapped = true;
            write_private_evil_replacement(&staged);
        },
        || {},
        || {},
    );
    let err = commit_verified_file_with_hooks(&request, &mut hooks).unwrap_err();
    drop(verified.unlock());
    drop(verified);

    assert!(swapped);
    assert_eq!(err.kind(), ErrorKind::Unsupported);
    assert_eq!(fs::read(&target).unwrap(), b"trusted-old");
    assert_no_commit_temp_leftovers(&parent_dir);
}
