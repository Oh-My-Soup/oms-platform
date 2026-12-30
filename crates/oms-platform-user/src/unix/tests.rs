//! Direct inode-bound Unix commit boundary-race and fail-closed regression tests.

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
use super::commit::map_linux_linkat_failure;
#[cfg(target_os = "macos")]
use super::commit::map_macos_clone_failure;
use super::{
    commit::{CommitBoundaryHooks, CommitRequest, commit_verified_file_with_hooks},
    create_new_private_file_at, open_dir_nofollow,
};
use crate::private;

struct ScriptedCommitHooks<F1, F2, F3> {
    publish: F1,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    before_replace_target: F2,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    unlink_staged: F3,
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    _unused: (F2, F3),
}

impl<F1, F2, F3> CommitBoundaryHooks for ScriptedCommitHooks<F1, F2, F3>
where
    F1: FnMut(),
    F2: FnMut(),
    F3: FnMut(),
{
    fn before_publish(&mut self) {
        (self.publish)();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn before_replace_target(&mut self) {
        (self.before_replace_target)();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn before_unlink_staged(&mut self) {
        (self.unlink_staged)();
    }
}

fn new_hooks<F1, F2, F3>(
    publish: F1,
    before_replace_target: F2,
    unlink_staged: F3,
) -> ScriptedCommitHooks<F1, F2, F3>
where
    F1: FnMut(),
    F2: FnMut(),
    F3: FnMut(),
{
    ScriptedCommitHooks {
        publish,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        before_replace_target,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        unlink_staged,
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        _unused: (before_replace_target, unlink_staged),
    }
}

fn assert_no_commit_temp_entries(dir: &Path) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let lossy = name.to_string_lossy();
        assert!(
            !lossy.starts_with(".tmp-"),
            "unexpected commit temp entry `{lossy}` in {}",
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

    // 1. Existing target is preserved when `.part` is moved + replaced right before publish.
    private::replace_file(&target, b"trusted-old").unwrap();
    let verified_existing =
        stage_verified_file(&parent_handle, staged_name, b"verified-new", 0o600);
    let mut swapped_existing = false;
    let request_existing = CommitRequest {
        parent_dir: &parent_handle,
        file: &verified_existing,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut hooks_existing = new_hooks(
        || {
            swapped_existing = true;
            assert_no_commit_temp_entries(&parent_dir);
            fs::rename(&staged, &moved).unwrap();
            write_private_evil_replacement(&staged);
        },
        || {},
        || {},
    );
    let err = commit_verified_file_with_hooks(
        &request_existing,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut hooks_existing,
    )
    .unwrap_err();
    drop(verified_existing.unlock());
    drop(verified_existing);
    assert!(swapped_existing);
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(fs::read(&target).unwrap(), b"trusted-old");
    assert_no_commit_temp_entries(&parent_dir);
    fs::remove_file(&staged).unwrap();
    fs::remove_file(&moved).unwrap();

    // 2. Absent target is rolled back (never left aliased or evil) on `.part` move + replace.
    fs::remove_file(&target).unwrap();
    let verified_absent = stage_verified_file(&parent_handle, staged_name, b"verified-new", 0o600);
    let mut swapped_absent = false;
    let request_absent = CommitRequest {
        parent_dir: &parent_handle,
        file: &verified_absent,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut hooks_absent = new_hooks(
        || {
            swapped_absent = true;
            assert_no_commit_temp_entries(&parent_dir);
            fs::rename(&staged, &moved).unwrap();
            write_private_evil_replacement(&staged);
        },
        || {},
        || {},
    );
    let err = commit_verified_file_with_hooks(
        &request_absent,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut hooks_absent,
    )
    .unwrap_err();
    drop(verified_absent.unlock());
    drop(verified_absent);
    assert!(swapped_absent);
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert!(!target.exists());
    assert_no_commit_temp_entries(&parent_dir);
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

    // 1. Existing target is preserved when `.part` is unlinked + replaced right before publish.
    private::replace_file(&target, b"trusted-old").unwrap();
    let verified_existing =
        stage_verified_file(&parent_handle, staged_name, b"verified-new", 0o600);
    let mut swapped_existing = false;
    let request_existing = CommitRequest {
        parent_dir: &parent_handle,
        file: &verified_existing,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut hooks_existing = new_hooks(
        || {
            swapped_existing = true;
            assert_no_commit_temp_entries(&parent_dir);
            fs::remove_file(&staged).unwrap();
            write_private_evil_replacement(&staged);
        },
        || {},
        || {},
    );
    let err = commit_verified_file_with_hooks(
        &request_existing,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut hooks_existing,
    )
    .unwrap_err();
    drop(verified_existing.unlock());
    drop(verified_existing);
    assert!(swapped_existing);
    assert!(
        matches!(
            err.kind(),
            ErrorKind::NotFound | ErrorKind::PermissionDenied | ErrorKind::InvalidInput
        ),
        "expected NotFound, PermissionDenied, or InvalidInput, got {err:?}"
    );
    assert_eq!(fs::read(&target).unwrap(), b"trusted-old");
    assert_no_commit_temp_entries(&parent_dir);
    fs::remove_file(&staged).unwrap();

    // 2. Absent target stays absent (never evil) on `.part` unlink + replace before publish.
    fs::remove_file(&target).unwrap();
    let verified_absent = stage_verified_file(&parent_handle, staged_name, b"verified-new", 0o600);
    let mut swapped_absent = false;
    let request_absent = CommitRequest {
        parent_dir: &parent_handle,
        file: &verified_absent,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut hooks_absent = new_hooks(
        || {
            swapped_absent = true;
            assert_no_commit_temp_entries(&parent_dir);
            fs::remove_file(&staged).unwrap();
            write_private_evil_replacement(&staged);
        },
        || {},
        || {},
    );
    let err = commit_verified_file_with_hooks(
        &request_absent,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut hooks_absent,
    )
    .unwrap_err();
    drop(verified_absent.unlock());
    drop(verified_absent);
    assert!(swapped_absent);
    assert!(
        matches!(
            err.kind(),
            ErrorKind::NotFound | ErrorKind::PermissionDenied | ErrorKind::InvalidInput
        ),
        "expected NotFound, PermissionDenied, or InvalidInput, got {err:?}"
    );
    assert!(!target.exists());
    assert_no_commit_temp_entries(&parent_dir);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn existing_target_replacement_preserves_old_bytes_on_unsupported_race_and_panic() {
    const OLD_BYTES: &[u8] = b"trusted-old";
    let root = TempDir::new().unwrap();
    let parent_dir = root.path().join("stage");
    private::create_trusted_dir(&parent_dir).unwrap();
    let parent_handle = open_dir_nofollow(&parent_dir).unwrap();

    let target_name = OsStr::new("artifact.bin");
    let staged_name = OsStr::new("artifact.bin.part");
    let target = parent_dir.join(target_name);
    let staged = parent_dir.join(staged_name);
    let moved = parent_dir.join("artifact.bin.part.moved");

    // 1. The create-only fd-bound primitive reports EEXIST, replacement fails closed with a typed
    //    Unsupported error, and the old target remains byte-identical at every hook boundary.
    private::replace_file(&target, OLD_BYTES).unwrap();
    let verified = stage_verified_file(&parent_handle, staged_name, b"verified-new", 0o600);
    let mut saw_publish = false;
    let mut saw_replace = false;
    let mut reached_staged_cleanup = false;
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
            saw_publish = true;
            assert_eq!(fs::read(&target).unwrap(), OLD_BYTES);
            assert_no_commit_temp_entries(&parent_dir);
        },
        || {
            saw_replace = true;
            assert_eq!(fs::read(&target).unwrap(), OLD_BYTES);
            assert_no_commit_temp_entries(&parent_dir);
        },
        || reached_staged_cleanup = true,
    );
    let error = commit_verified_file_with_hooks(
        &request,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut hooks,
    )
    .unwrap_err();
    drop(verified.unlock());
    drop(verified);
    assert!(saw_publish && saw_replace);
    assert!(!reached_staged_cleanup);
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    assert_eq!(fs::read(&target).unwrap(), OLD_BYTES);
    assert_eq!(fs::read(&staged).unwrap(), b"verified-new");
    assert_no_commit_temp_entries(&parent_dir);
    fs::remove_file(&staged).unwrap();

    // 2. A `.part` substitution at the final replacement boundary is detected while the old
    //    target remains continuously readable and unchanged.
    let raced = stage_verified_file(&parent_handle, staged_name, b"verified-race", 0o600);
    let request_raced = CommitRequest {
        parent_dir: &parent_handle,
        file: &raced,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut raced_hook = false;
    let mut race_hooks = new_hooks(
        || {},
        || {
            raced_hook = true;
            assert_eq!(fs::read(&target).unwrap(), OLD_BYTES);
            fs::rename(&staged, &moved).unwrap();
            write_private_evil_replacement(&staged);
            assert_eq!(fs::read(&target).unwrap(), OLD_BYTES);
        },
        || {},
    );
    let error = commit_verified_file_with_hooks(
        &request_raced,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut race_hooks,
    )
    .unwrap_err();
    drop(raced.unlock());
    drop(raced);
    assert!(raced_hook);
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert_eq!(fs::read(&target).unwrap(), OLD_BYTES);
    fs::remove_file(&staged).unwrap();
    fs::remove_file(&moved).unwrap();

    // 3. A panic at the final replacement boundary models abrupt unwinding/crash. No target
    //    mutation has happened, so recovery observes the complete old file rather than NotFound.
    let panicking = stage_verified_file(&parent_handle, staged_name, b"verified-panic", 0o600);
    let request_panicking = CommitRequest {
        parent_dir: &parent_handle,
        file: &panicking,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut panic_hooks = new_hooks(
        || {},
        || {
            assert_eq!(fs::read(&target).unwrap(), OLD_BYTES);
            panic!("simulated abrupt failure before replacement");
        },
        || {},
    );
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        drop(commit_verified_file_with_hooks(
            &request_panicking,
            #[cfg(target_os = "linux")]
            "/proc/self/fd",
            &mut panic_hooks,
        ));
    }));
    drop(panicking.unlock());
    drop(panicking);
    assert!(unwind.is_err());
    assert_eq!(fs::read(&target).unwrap(), OLD_BYTES);
    assert_eq!(fs::read(&staged).unwrap(), b"verified-panic");
    assert_no_commit_temp_entries(&parent_dir);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn pre_unlink_staged_boundary_attacks_never_publish_unverified_bytes() {
    let root = TempDir::new().unwrap();
    let parent_dir = root.path().join("stage");
    private::create_trusted_dir(&parent_dir).unwrap();
    let parent_handle = open_dir_nofollow(&parent_dir).unwrap();

    let target_name = OsStr::new("artifact.bin");
    let staged_name = OsStr::new("artifact.bin.part");
    let target = parent_dir.join(target_name);
    let staged = parent_dir.join(staged_name);
    let moved = parent_dir.join("artifact.bin.part.moved");
    let alias = parent_dir.join("artifact.bin.part.alias");

    // 1. Move + replace `.part` right before unlinking `staged_name` -> lingering alias caught,
    //    `target` rolled back, attacker's replacement `.part` left untouched, fails closed.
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
        || {},
        || {
            moved_at_unlink = true;
            assert_no_commit_temp_entries(&parent_dir);
            fs::rename(&staged, &moved).unwrap();
            write_private_evil_replacement(&staged);
        },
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
    assert!(!target.exists());
    assert_eq!(fs::read(&staged).unwrap(), b"EVIL-UNVERIFIED-BYTES");
    fs::remove_file(&staged).unwrap();
    fs::remove_file(&moved).unwrap();

    // 2. Unlink + replace `.part` right before unlinking `staged_name` -> `target` already binds
    //    directly to the sole verified inode, so commit finishes with verified bytes and never
    //    publishes evil bytes.
    let verified_unlink = stage_verified_file(&parent_handle, staged_name, b"verified-two", 0o700);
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
        || {},
        || {
            unlinked_at_unlink = true;
            fs::remove_file(&staged).unwrap();
            write_private_evil_replacement(&staged);
        },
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
    assert_eq!(fs::symlink_metadata(&target).unwrap().mode() & 0o777, 0o700);
    assert_eq!(fs::symlink_metadata(&target).unwrap().nlink(), 1);
    fs::remove_file(&staged).unwrap();

    // 3. With an initially absent target, replace the newly published target with evil bytes right
    //    before unlinking `staged_name`; final inode verification catches the replacement.
    fs::remove_file(&target).unwrap();
    let verified_target_swap =
        stage_verified_file(&parent_handle, staged_name, b"verified-three", 0o600);
    let mut swapped_target = false;
    let request_target_swap = CommitRequest {
        parent_dir: &parent_handle,
        file: &verified_target_swap,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut hooks_target_swap = new_hooks(
        || {},
        || {},
        || {
            swapped_target = true;
            fs::remove_file(&target).unwrap();
            write_private_evil_replacement(&target);
        },
    );
    let err = commit_verified_file_with_hooks(
        &request_target_swap,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut hooks_target_swap,
    )
    .unwrap_err();
    drop(verified_target_swap.unlock());
    drop(verified_target_swap);
    assert!(swapped_target);
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    fs::remove_file(&target).unwrap();
    drop(fs::remove_file(&staged));

    // 4. Hard-link `.part` right before unlinking `staged_name` -> extra alias caught, `target`
    //    rolled back, fails closed with `PermissionDenied`.
    let verified_alias = stage_verified_file(&parent_handle, staged_name, b"verified-four", 0o600);
    let mut added_alias = false;
    let request_alias = CommitRequest {
        parent_dir: &parent_handle,
        file: &verified_alias,
        staged_name,
        target_name,
        staged_path: &staged,
        target_path: &target,
    };
    let mut hooks_alias = new_hooks(
        || {},
        || {},
        || {
            added_alias = true;
            fs::hard_link(&staged, &alias).unwrap();
        },
    );
    let err = commit_verified_file_with_hooks(
        &request_alias,
        #[cfg(target_os = "linux")]
        "/proc/self/fd",
        &mut hooks_alias,
    )
    .unwrap_err();
    drop(verified_alias.unlock());
    drop(verified_alias);
    assert!(added_alias);
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert!(!target.exists());
    assert_no_commit_temp_entries(&parent_dir);
    fs::remove_file(&alias).unwrap();
    drop(fs::remove_file(&staged));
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
    assert_eq!(fs::symlink_metadata(&target).unwrap().nlink(), 1);
    assert!(!staged.exists());
    assert_no_commit_temp_entries(&parent_dir);

    // A second absent-target publication preserves private executable mode (0o700).
    fs::remove_file(&target).unwrap();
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
    assert_eq!(fs::symlink_metadata(&target).unwrap().nlink(), 1);
    assert!(!staged.exists());
    assert_no_commit_temp_entries(&parent_dir);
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

    // 1. Even with an intact `.part` and existing target, unavailable `/proc/self/fd` fails closed
    //    (`Unsupported`) and preserves `trusted-old` without touching `target`.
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
    assert_no_commit_temp_entries(&parent_dir);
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

    let eexist =
        map_linux_linkat_failure(io::Error::from_raw_os_error(libc::EEXIST), "/proc/self/fd");
    assert_eq!(eexist.kind(), ErrorKind::AlreadyExists);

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

    let eexist = map_macos_clone_failure(io::Error::from_raw_os_error(libc::EEXIST));
    assert_eq!(eexist.kind(), ErrorKind::AlreadyExists);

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
    assert_no_commit_temp_entries(&parent_dir);
}
