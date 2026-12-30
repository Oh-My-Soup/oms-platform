//! Bounded streaming SHA-256 verification and existing-destination reuse checks for
//! [`super::VerifiedDownloader`].

#[cfg(not(unix))]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::{
    fs::File,
    io::{ErrorKind, Read as _, Seek as _, SeekFrom},
    time::{Duration, Instant},
};

use sha2::{Digest as _, Sha256};

#[cfg(unix)]
use super::staging::expected_unix_mode;
#[cfg(not(unix))]
use super::staging::open_regular_nofollow;
#[cfg(windows)]
use super::staging::verify_no_reparse_ancestors;
use super::{
    DownloadCancellationToken, DownloadError, DownloadFileMode, Sha256Digest,
    staging::{VerifiedTargets, map_platform_error, verify_opened_private_regular},
};
#[cfg(unix)]
use crate::unix;
#[cfg(not(unix))]
use crate::{atomic_file, private};

/// Fixed streaming read buffer size (64 KiB) used when computing SHA-256 over staged files.
const HASH_BUFFER_BYTES: usize = 64 * 1024;

/// Verifies whether an existing private regular destination file matches `file_mode` and
/// `expected_sha256` within `max_bytes` without following symlinks or Windows junctions.
///
/// Fails closed with [`DownloadError::InsecurePermissions`] if the existing destination is
/// accessible by other users, owned by another user, or has multiple hard links. Returns
/// `Ok(None)` if the file is missing, differs in requested owner mode, or differs in digest.
pub(super) fn verify_existing_destination_digest(
    targets: &VerifiedTargets,
    expected_sha256: &Sha256Digest,
    max_bytes: u64,
    file_mode: DownloadFileMode,
    cancellation: &DownloadCancellationToken,
    deadline: Option<(Instant, Duration)>,
) -> Result<Option<u64>, DownloadError> {
    let destination_path = &targets.destination_path;

    #[cfg(unix)]
    let mut file = {
        let stat = match unix::fstatat_nofollow(&targets.parent_dir_handle, &targets.file_name) {
            Ok(stat) => stat,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(DownloadError::Io {
                    context: "inspect existing destination for reuse",
                    source,
                });
            }
        };
        if stat.is_symlink() {
            return Err(DownloadError::SymlinkRefused {
                path: destination_path.clone(),
            });
        }
        if !stat.is_regular_file() {
            return Err(DownloadError::InvalidPath {
                path: destination_path.clone(),
                reason: "destination path exists and is not a regular file",
            });
        }
        let expected_uid = unix::effective_user_id();
        if !stat.is_owned_by(expected_uid) {
            return Err(DownloadError::InsecurePermissions {
                path: destination_path.clone(),
                reason: format!("destination file does not belong to user {expected_uid}"),
            });
        }
        if stat.is_accessible_by_others() {
            return Err(DownloadError::InsecurePermissions {
                path: destination_path.clone(),
                reason: "other users can access it".to_owned(),
            });
        }

        match unix::open_regular_nofollow_at(
            &targets.parent_dir_handle,
            &targets.file_name,
            false,
            destination_path,
        ) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(map_platform_error(
                    destination_path,
                    "open existing destination for reuse",
                    error,
                ));
            }
        }
    };

    #[cfg(not(unix))]
    let mut file = {
        #[cfg(windows)]
        verify_no_reparse_ancestors(&targets.parent_dir)?;
        let meta = match fs::symlink_metadata(destination_path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(DownloadError::Io {
                    context: "inspect existing destination for reuse",
                    source,
                });
            }
        };
        if atomic_file::is_link_or_reparse_point(&meta) {
            return Err(DownloadError::SymlinkRefused {
                path: destination_path.clone(),
            });
        }
        if !meta.is_file() {
            return Err(DownloadError::InvalidPath {
                path: destination_path.clone(),
                reason: "destination path exists and is not a regular file",
            });
        }
        private::check_private(destination_path).map_err(|error| {
            map_platform_error(
                destination_path,
                "verify existing destination permissions",
                error,
            )
        })?;

        open_regular_nofollow(destination_path, false)?
    };

    let opened_meta = verify_opened_private_regular(destination_path, &file)?;

    #[cfg(unix)]
    {
        if (opened_meta.mode() & 0o777) != expected_unix_mode(file_mode) {
            return Ok(None);
        }
    }
    #[cfg(not(unix))]
    let _ = file_mode;

    if opened_meta.len() > max_bytes {
        return Ok(None);
    }

    match hash_open_file_bounded(&mut file, max_bytes, cancellation, deadline) {
        Ok((digest, len)) if digest.ct_eq(expected_sha256) => Ok(Some(len)),
        Ok(_) | Err(DownloadError::SizeLimitExceeded { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Computes the SHA-256 digest of `file` from offset `0` in bounded streaming chunks, rejecting
/// files exceeding `max_bytes` and aborting promptly on cancellation or overall deadline expiry.
pub(super) fn hash_open_file_bounded(
    file: &mut File,
    max_bytes: u64,
    cancellation: &DownloadCancellationToken,
    deadline: Option<(Instant, Duration)>,
) -> Result<(Sha256Digest, u64), DownloadError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|source| DownloadError::Io {
            context: "rewind file for SHA-256 verification",
            source,
        })?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; HASH_BUFFER_BYTES];
    let mut total_read = 0_u64;

    loop {
        if cancellation.is_cancelled() {
            return Err(DownloadError::Cancelled);
        }
        if let Some((started_at, overall_timeout)) = deadline
            && started_at.elapsed() >= overall_timeout
        {
            return Err(DownloadError::TimedOut {
                stage: "SHA-256 verification",
            });
        }
        let bytes_read = file.read(&mut buffer).map_err(|source| DownloadError::Io {
            context: "read file for SHA-256 verification",
            source,
        })?;
        if bytes_read == 0 {
            break;
        }
        let read_u64 =
            u64::try_from(bytes_read).map_err(|_| DownloadError::ArithmeticOverflow {
                context: "hashed chunk length",
            })?;
        let next_total =
            total_read
                .checked_add(read_u64)
                .ok_or(DownloadError::ArithmeticOverflow {
                    context: "hashed total bytes",
                })?;
        if next_total > max_bytes {
            return Err(DownloadError::SizeLimitExceeded {
                limit: max_bytes,
                observed: next_total,
            });
        }
        let slice = buffer
            .get(..bytes_read)
            .ok_or(DownloadError::ArithmeticOverflow {
                context: "hash buffer slice bounds",
            })?;
        hasher.update(slice);
        total_read = next_total;
    }

    if cancellation.is_cancelled() {
        return Err(DownloadError::Cancelled);
    }
    let raw_digest: [u8; 32] = hasher.finalize().into();
    Ok((Sha256Digest::from_bytes(raw_digest), total_read))
}
