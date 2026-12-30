//! Exclusively locked `.part` staging acquisition, handle-bound atomic commit, and staging
//! cleanup helpers for [`super::VerifiedDownloader`].

#[cfg(unix)]
use std::os::{fd::AsFd as _, unix::fs::PermissionsExt as _};
use std::{
    fs::{self, File},
    io::{self, ErrorKind},
    path::Path,
};

#[cfg(not(any(unix, windows)))]
use super::staging::open_regular_nofollow;
#[cfg(not(unix))]
use super::staging::verify_destination_slot;
#[cfg(windows)]
use super::staging::verify_no_reparse_ancestors;
#[cfg(unix)]
use super::staging::{expected_unix_mode, verify_regular_slot_at, verify_targets_unchanged_unix};
use super::{
    DownloadError, DownloadFileMode,
    sidecar::remove_validator_meta,
    staging::{StagedPartFile, VerifiedTargets, map_platform_error, verify_opened_private_regular},
};
use crate::atomic_file::{self, CommitParentDir};
#[cfg(unix)]
use crate::unix;
#[cfg(not(unix))]
use crate::{paths, private};

/// Maximum retries when opening `.part` races with concurrent creation, deletion, or commit.
const MAX_STAGING_OPEN_ATTEMPTS: usize = 8;

/// Opens an existing verified private `.part` file or creates a fresh private `.part` file,
/// acquiring a non-blocking exclusive OS lock before inspecting file metadata or size, and
/// confirming handle-relative path-to-inode identity on Unix so a committed or replaced inode is
/// never mutated.
pub(super) fn open_or_create_staging_file(
    targets: &VerifiedTargets,
    max_bytes: u64,
) -> Result<StagedPartFile, DownloadError> {
    let part_path = &targets.part_path;

    for _ in 0..MAX_STAGING_OPEN_ATTEMPTS {
        let Some(file) = open_or_create_staging_handle(targets)? else {
            continue;
        };

        lock_staging_file(part_path, &file)?;

        let opened_meta = match verify_opened_private_regular(part_path, &file) {
            Ok(meta) => meta,
            Err(error) => {
                drop(file.unlock());
                drop(file);
                return Err(error);
            }
        };

        match confirm_locked_path_identity(targets, &file)? {
            PathIdentity::Matched => {}
            PathIdentity::Stale => {
                drop(file.unlock());
                drop(file);
                continue;
            }
        }

        let existing_len = opened_meta.len();
        if existing_len > max_bytes {
            drop(file.unlock());
            drop(file);
            return Err(DownloadError::SizeLimitExceeded {
                limit: max_bytes,
                observed: existing_len,
            });
        }
        return Ok(StagedPartFile { file, existing_len });
    }

    Err(DownloadError::Io {
        context: "open staging file",
        source: io::Error::new(
            ErrorKind::NotFound,
            "staging file moved or vanished concurrently while opening",
        ),
    })
}

fn open_or_create_staging_handle(targets: &VerifiedTargets) -> Result<Option<File>, DownloadError> {
    let part_path = &targets.part_path;

    #[cfg(unix)]
    {
        match unix::create_new_private_file_at(&targets.parent_dir_handle, &targets.part_name, true)
        {
            Ok(file) => Ok(Some(file)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                let stat =
                    match unix::fstatat_nofollow(&targets.parent_dir_handle, &targets.part_name) {
                        Ok(stat) => stat,
                        Err(meta_err) if meta_err.kind() == ErrorKind::NotFound => return Ok(None),
                        Err(source) => {
                            return Err(DownloadError::Io {
                                context: "inspect existing staging file",
                                source,
                            });
                        }
                    };
                if stat.is_symlink() {
                    return Err(DownloadError::SymlinkRefused {
                        path: part_path.clone(),
                    });
                }
                if !stat.is_regular_file() {
                    return Err(DownloadError::InvalidPath {
                        path: part_path.clone(),
                        reason: "staging path exists and is not a regular file",
                    });
                }
                let expected_uid = unix::effective_user_id();
                if !stat.is_owned_by(expected_uid) {
                    return Err(DownloadError::InsecurePermissions {
                        path: part_path.clone(),
                        reason: format!("staging file does not belong to user {expected_uid}"),
                    });
                }
                if stat.is_accessible_by_others() {
                    return Err(DownloadError::InsecurePermissions {
                        path: part_path.clone(),
                        reason: "other users can access it".to_owned(),
                    });
                }

                match unix::open_regular_nofollow_at(
                    &targets.parent_dir_handle,
                    &targets.part_name,
                    true,
                    part_path,
                ) {
                    Ok(file) => Ok(Some(file)),
                    Err(open_err) if open_err.kind() == ErrorKind::NotFound => Ok(None),
                    Err(open_err) => Err(map_platform_error(
                        part_path,
                        "open download file",
                        open_err,
                    )),
                }
            }
            Err(error) => Err(map_platform_error(part_path, "create staging file", error)),
        }
    }

    #[cfg(windows)]
    {
        match targets.pinned_parent.create_staging(&targets.part_name) {
            Ok(file) => Ok(Some(file)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                match targets.pinned_parent.open_staging(&targets.part_name) {
                    Ok(file) => {
                        private::check_private_handle(&file).map_err(|error| {
                            map_platform_error(part_path, "verify staging file permissions", error)
                        })?;
                        Ok(Some(file))
                    }
                    Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
                    Err(error) => Err(map_platform_error(
                        part_path,
                        "open download file relative to pinned parent",
                        error,
                    )),
                }
            }
            Err(error) => Err(map_platform_error(part_path, "create staging file", error)),
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        match private::create_new_read_write_file(part_path) {
            Ok(file) => Ok(Some(file)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                let meta = match fs::symlink_metadata(part_path) {
                    Ok(meta) => meta,
                    Err(meta_err) if meta_err.kind() == ErrorKind::NotFound => return Ok(None),
                    Err(source) => {
                        return Err(DownloadError::Io {
                            context: "inspect existing staging file",
                            source,
                        });
                    }
                };
                if atomic_file::is_link_or_reparse_point(&meta) {
                    return Err(DownloadError::SymlinkRefused {
                        path: part_path.clone(),
                    });
                }
                if !meta.is_file() {
                    return Err(DownloadError::InvalidPath {
                        path: part_path.clone(),
                        reason: "staging path exists and is not a regular file",
                    });
                }
                private::check_private(part_path).map_err(|err| {
                    map_platform_error(part_path, "verify staging file permissions", err)
                })?;

                match open_regular_nofollow(part_path, true) {
                    Ok(file) => Ok(Some(file)),
                    Err(DownloadError::Io { source, .. })
                        if source.kind() == ErrorKind::NotFound =>
                    {
                        Ok(None)
                    }
                    Err(err) => Err(err),
                }
            }
            Err(error) => Err(map_platform_error(part_path, "create staging file", error)),
        }
    }
}

enum PathIdentity {
    Matched,
    Stale,
}

fn confirm_locked_path_identity(
    targets: &VerifiedTargets,
    file: &File,
) -> Result<PathIdentity, DownloadError> {
    let part_path = &targets.part_path;

    #[cfg(unix)]
    {
        let opened_stat = unix::fstat_fd(file.as_fd()).map_err(|source| DownloadError::Io {
            context: "stat locked staging handle",
            source,
        })?;
        let path_stat = match unix::fstatat_nofollow(&targets.parent_dir_handle, &targets.part_name)
        {
            Ok(stat) => stat,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(PathIdentity::Stale),
            Err(source) => {
                return Err(DownloadError::Io {
                    context: "re-stat locked staging path",
                    source,
                });
            }
        };
        if path_stat.is_symlink() {
            return Err(DownloadError::SymlinkRefused {
                path: part_path.clone(),
            });
        }
        if !path_stat.is_regular_file() {
            return Err(DownloadError::InvalidPath {
                path: part_path.clone(),
                reason: "staging path is no longer a regular file",
            });
        }
        if !opened_stat.same_inode(&path_stat) {
            return Ok(PathIdentity::Stale);
        }
        Ok(PathIdentity::Matched)
    }

    #[cfg(windows)]
    {
        match targets
            .pinned_parent
            .name_identifies_file(&targets.part_name, file)
        {
            Ok(true) => Ok(PathIdentity::Matched),
            Ok(false) => Ok(PathIdentity::Stale),
            Err(error) => Err(map_platform_error(
                part_path,
                "re-stat locked staging path relative to pinned parent",
                error,
            )),
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        let path_meta = match fs::symlink_metadata(part_path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(PathIdentity::Stale),
            Err(source) => {
                return Err(DownloadError::Io {
                    context: "re-stat locked staging path",
                    source,
                });
            }
        };
        if atomic_file::is_link_or_reparse_point(&path_meta) {
            return Err(DownloadError::SymlinkRefused {
                path: part_path.clone(),
            });
        }
        if !path_meta.is_file() {
            return Err(DownloadError::InvalidPath {
                path: part_path.clone(),
                reason: "staging path is no longer a regular file",
            });
        }
        Ok(PathIdentity::Matched)
    }
}

fn lock_staging_file(part_path: &Path, file: &File) -> Result<(), DownloadError> {
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(fs::TryLockError::WouldBlock) => Err(DownloadError::ConcurrentTransferInProgress {
            path: part_path.to_path_buf(),
        }),
        Err(fs::TryLockError::Error(source)) => Err(DownloadError::Io {
            context: "acquire exclusive lock on staging file",
            source,
        }),
    }
}

#[cfg(windows)]
fn is_commit_path_race(error: &io::Error) -> bool {
    crate::windows::download_commit::is_path_race(error)
}

#[cfg(not(windows))]
const fn is_commit_path_race(_error: &io::Error) -> bool {
    false
}
/// Applies final permissions on the verified staging handle, re-verifies directory integrity, and
/// atomically commits `.part` into the destination path through the pinned parent directory.
pub(super) fn commit_verified_staging(
    part_file: File,
    targets: &VerifiedTargets,
    file_mode: DownloadFileMode,
) -> Result<(), DownloadError> {
    #[cfg(unix)]
    {
        verify_targets_unchanged_unix(targets)?;
        verify_regular_slot_at(
            &targets.parent_dir_handle,
            &targets.file_name,
            &targets.destination_path,
            "destination path exists and is not a regular file",
        )?;
        part_file
            .set_permissions(fs::Permissions::from_mode(expected_unix_mode(file_mode)))
            .map_err(|source| DownloadError::Io {
                context: "set permissions on verified staging file",
                source,
            })?;
    }
    #[cfg(not(unix))]
    {
        let _ = file_mode;
        #[cfg(windows)]
        verify_no_reparse_ancestors(&targets.parent_dir)?;
        verify_destination_slot(&targets.destination_path)?;
    }

    let parent = CommitParentDir {
        path: &targets.parent_dir,
        #[cfg(unix)]
        handle: &targets.parent_dir_handle,
        #[cfg(windows)]
        handle: &targets.pinned_parent,
    };
    atomic_file::commit_staged_file(
        parent,
        part_file,
        &targets.part_path,
        &targets.destination_path,
    )
    .map_err(|error| {
        if atomic_file::is_path_link_or_reparse_point(&targets.destination_path) {
            DownloadError::SymlinkRefused {
                path: targets.destination_path.clone(),
            }
        } else if atomic_file::is_path_link_or_reparse_point(&targets.parent_dir) {
            DownloadError::SymlinkRefused {
                path: targets.parent_dir.clone(),
            }
        } else if atomic_file::is_path_link_or_reparse_point(&targets.part_path) {
            DownloadError::SymlinkRefused {
                path: targets.part_path.clone(),
            }
        } else if is_commit_path_race(&error) {
            DownloadError::PathRace {
                path: targets.destination_path.clone(),
                source: error,
            }
        } else if error.kind() == ErrorKind::Unsupported {
            DownloadError::AtomicCommitUnsupported {
                path: targets.destination_path.clone(),
                source: error,
            }
        } else {
            map_platform_error(
                &targets.destination_path,
                "atomically commit verified download",
                error,
            )
        }
    })?;

    drop(remove_validator_meta(targets));
    #[cfg(unix)]
    {
        targets
            .parent_dir_handle
            .sync_all()
            .map_err(|source| DownloadError::Io {
                context: "sync download parent directory after commit",
                source,
            })
    }
    #[cfg(not(unix))]
    {
        paths::sync_directory(&targets.parent_dir).map_err(|source| DownloadError::Io {
            context: "sync download parent directory after commit",
            source,
        })
    }
}

/// Removes `.part` and `.part.meta` cleanly; on Unix unlinks `.part` relative to the pinned parent
/// directory handle while still holding the exclusive lock (after confirming inode identity)
/// before releasing and closing the handle.
pub(super) fn cleanup_staging_files(part_file: File, targets: &VerifiedTargets) {
    #[cfg(unix)]
    {
        if matches!(
            confirm_locked_path_identity(targets, &part_file),
            Ok(PathIdentity::Matched)
        ) {
            drop(unix::unlink_file_at(
                &targets.parent_dir_handle,
                &targets.part_name,
            ));
        }
        drop(part_file.unlock());
        drop(part_file);
        drop(remove_validator_meta(targets));
        drop(targets.parent_dir_handle.sync_all());
    }
    #[cfg(windows)]
    {
        if matches!(
            confirm_locked_path_identity(targets, &part_file),
            Ok(PathIdentity::Matched)
        ) {
            drop(
                targets
                    .pinned_parent
                    .remove_staging_if_identical(&targets.part_name, &part_file),
            );
        }
        drop(part_file.unlock());
        drop(part_file);
        drop(remove_validator_meta(targets));
        drop(paths::sync_directory(&targets.parent_dir));
    }
    #[cfg(not(any(unix, windows)))]
    {
        drop(part_file.unlock());
        drop(part_file);
        if fs::symlink_metadata(&targets.part_path)
            .is_ok_and(|meta| !atomic_file::is_link_or_reparse_point(&meta) && meta.is_file())
        {
            drop(paths::remove_file(&targets.part_path));
        }
        drop(remove_validator_meta(targets));
        drop(paths::sync_directory(&targets.parent_dir));
    }
}
