//! Private `.part.meta` HTTP resumption validator sidecar I/O and staging reset helpers for
//! [`super::VerifiedDownloader`].

#[cfg(not(unix))]
use std::fs;
use std::{
    fs::File,
    io::{ErrorKind, Read as _, Seek as _, SeekFrom},
};

#[cfg(not(unix))]
use super::staging::open_regular_nofollow;
#[cfg(windows)]
use super::staging::verify_no_reparse_ancestors;
#[cfg(unix)]
use super::staging::verify_regular_slot_at;
use super::{
    DownloadError,
    staging::{
        StagingValidators, VerifiedTargets, map_platform_error, sanitize_validator,
        verify_opened_private_regular,
    },
};
#[cfg(unix)]
use crate::unix;
#[cfg(not(unix))]
use crate::{atomic_file, paths, private};

/// Maximum permitted size of the `.part.meta` validator sidecar file.
const MAX_META_FILE_BYTES: u64 = 2048;

/// Format header line written to `.part.meta`.
const META_FORMAT_VERSION: &str = "v1";

/// Outcome of reading a `.part.meta` sidecar file.
pub(super) enum ValidatorMetaState {
    Absent,
    Present(StagingValidators),
    Corrupt,
}

/// Truncates the locked `.part` file to `0` bytes, rewinds to offset `0`, and removes `.part.meta`.
pub(super) fn reset_staging_to_zero(
    part_file: &mut File,
    targets: &VerifiedTargets,
) -> Result<(), DownloadError> {
    part_file.set_len(0).map_err(|source| DownloadError::Io {
        context: "truncate staging file to zero",
        source,
    })?;
    part_file
        .seek(SeekFrom::Start(0))
        .map_err(|source| DownloadError::Io {
            context: "seek truncated staging file to zero",
            source,
        })?;
    remove_validator_meta(targets)
}

/// Reads optional HTTP resumption validators from a private `.part.meta` sidecar.
pub(super) fn read_validator_meta(
    targets: &VerifiedTargets,
) -> Result<ValidatorMetaState, DownloadError> {
    let meta_path = &targets.meta_path;

    #[cfg(unix)]
    let file = {
        let stat = match unix::fstatat_nofollow(&targets.parent_dir_handle, &targets.meta_name) {
            Ok(stat) => stat,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(ValidatorMetaState::Absent);
            }
            Err(source) => {
                return Err(DownloadError::Io {
                    context: "inspect staging metadata sidecar",
                    source,
                });
            }
        };
        if stat.is_symlink() {
            return Err(DownloadError::SymlinkRefused {
                path: meta_path.clone(),
            });
        }
        if !stat.is_regular_file() {
            return Err(DownloadError::InvalidPath {
                path: meta_path.clone(),
                reason: "staging metadata path is not a regular file",
            });
        }
        let expected_uid = unix::effective_user_id();
        if !stat.is_owned_by(expected_uid) || stat.is_accessible_by_others() {
            return Err(DownloadError::InsecurePermissions {
                path: meta_path.clone(),
                reason: "staging metadata sidecar is not private to the current user".to_owned(),
            });
        }
        match unix::open_regular_nofollow_at(
            &targets.parent_dir_handle,
            &targets.meta_name,
            false,
            meta_path,
        ) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(ValidatorMetaState::Absent);
            }
            Err(error) => {
                return Err(map_platform_error(
                    meta_path,
                    "open staging metadata sidecar",
                    error,
                ));
            }
        }
    };

    #[cfg(not(unix))]
    let file = {
        #[cfg(windows)]
        verify_no_reparse_ancestors(&targets.parent_dir)?;
        let meta = match fs::symlink_metadata(meta_path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(ValidatorMetaState::Absent);
            }
            Err(source) => {
                return Err(DownloadError::Io {
                    context: "inspect staging metadata sidecar",
                    source,
                });
            }
        };
        if atomic_file::is_link_or_reparse_point(&meta) {
            return Err(DownloadError::SymlinkRefused {
                path: meta_path.clone(),
            });
        }
        if !meta.is_file() {
            return Err(DownloadError::InvalidPath {
                path: meta_path.clone(),
                reason: "staging metadata path is not a regular file",
            });
        }
        private::check_private(meta_path).map_err(|error| {
            map_platform_error(meta_path, "verify staging metadata permissions", error)
        })?;
        open_regular_nofollow(meta_path, false)?
    };

    verify_opened_private_regular(meta_path, &file)?;

    let limit = MAX_META_FILE_BYTES.saturating_add(1);
    let mut raw = Vec::new();
    file.take(limit)
        .read_to_end(&mut raw)
        .map_err(|source| DownloadError::Io {
            context: "read staging metadata sidecar",
            source,
        })?;
    let raw_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    if raw_len > MAX_META_FILE_BYTES {
        return Ok(ValidatorMetaState::Corrupt);
    }
    let Ok(text) = String::from_utf8(raw) else {
        return Ok(ValidatorMetaState::Corrupt);
    };

    let mut lines = text.lines();
    if lines.next() != Some(META_FORMAT_VERSION) {
        return Ok(ValidatorMetaState::Corrupt);
    }
    let mut validators = StagingValidators::default();
    for line in lines {
        if let Some(value) = line.strip_prefix("etag=") {
            validators.etag = sanitize_validator(Some(value));
        } else if let Some(value) = line.strip_prefix("last_modified=") {
            validators.last_modified = sanitize_validator(Some(value));
        } else if !line.is_empty() {
            return Ok(ValidatorMetaState::Corrupt);
        }
    }
    Ok(ValidatorMetaState::Present(validators))
}

/// Atomically persists HTTP resumption validators to the private `.part.meta` sidecar.
pub(super) fn write_validator_meta(
    targets: &VerifiedTargets,
    validators: &StagingValidators,
) -> Result<(), DownloadError> {
    let meta_path = &targets.meta_path;
    let mut encoded = String::from(META_FORMAT_VERSION);
    encoded.push('\n');
    if let Some(etag) = &validators.etag {
        encoded.push_str("etag=");
        encoded.push_str(etag);
        encoded.push('\n');
    }
    if let Some(last_modified) = &validators.last_modified {
        encoded.push_str("last_modified=");
        encoded.push_str(last_modified);
        encoded.push('\n');
    }

    #[cfg(unix)]
    {
        unix::replace_private_file_at(
            &targets.parent_dir_handle,
            &targets.meta_name,
            encoded.as_bytes(),
            meta_path,
        )
        .map_err(|error| map_platform_error(meta_path, "write staging metadata sidecar", error))
    }

    #[cfg(not(unix))]
    {
        #[cfg(windows)]
        verify_no_reparse_ancestors(&targets.parent_dir)?;
        if let Ok(meta) = fs::symlink_metadata(meta_path) {
            if atomic_file::is_link_or_reparse_point(&meta) {
                return Err(DownloadError::SymlinkRefused {
                    path: meta_path.clone(),
                });
            }
            if !meta.is_file() {
                return Err(DownloadError::InvalidPath {
                    path: meta_path.clone(),
                    reason: "staging metadata path is not a regular file",
                });
            }
        }
        private::replace_file(meta_path, encoded.as_bytes())
            .map_err(|error| map_platform_error(meta_path, "write staging metadata sidecar", error))
    }
}

/// Removes `.part.meta` if present as a regular file, refusing symlinks and junctions.
pub(super) fn remove_validator_meta(targets: &VerifiedTargets) -> Result<(), DownloadError> {
    let meta_path = &targets.meta_path;

    #[cfg(unix)]
    {
        verify_regular_slot_at(
            &targets.parent_dir_handle,
            &targets.meta_name,
            meta_path,
            "staging metadata path is not a regular file",
        )?;
        match unix::unlink_file_at(&targets.parent_dir_handle, &targets.meta_name) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(source) => Err(DownloadError::Io {
                context: "remove staging metadata sidecar",
                source,
            }),
        }
    }

    #[cfg(not(unix))]
    {
        match fs::symlink_metadata(meta_path) {
            Ok(meta) => {
                if atomic_file::is_link_or_reparse_point(&meta) {
                    return Err(DownloadError::SymlinkRefused {
                        path: meta_path.clone(),
                    });
                }
                if !meta.is_file() {
                    return Err(DownloadError::InvalidPath {
                        path: meta_path.clone(),
                        reason: "staging metadata path is not a regular file",
                    });
                }
                match paths::remove_file(meta_path) {
                    Ok(()) => Ok(()),
                    Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
                    Err(source) => Err(DownloadError::Io {
                        context: "remove staging metadata sidecar",
                        source,
                    }),
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(source) => Err(DownloadError::Io {
                context: "inspect staging metadata sidecar before removal",
                source,
            }),
        }
    }
}
