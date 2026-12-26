//! Symlink-safe path validation, private `.part` staging, streaming SHA-256 hashing, validator
//! sidecar persistence, and atomic file commit helpers for [`super::VerifiedDownloader`].

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt as _;
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Read as _, Seek as _, SeekFrom},
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

use sha2::{Digest as _, Sha256};

use super::{DownloadCancellationToken, DownloadError, DownloadFileMode, Sha256Digest};
use crate::{atomic_file, paths, private};

/// Standard single-component filename limit across Linux, macOS, and Windows.
const MAX_FS_COMPONENT_BYTES: usize = 255;

/// Worst-case byte overhead added by `private::replace_file` (`.tmp-` + `-<u32 pid>-<u64 seq>`).
const MAX_TEMP_WRAPPER_OVERHEAD: usize = crate::TEMP_FILE_PREFIX
    .len()
    .saturating_add(1)
    .saturating_add(10)
    .saturating_add(1)
    .saturating_add(20);

/// Suffix for per-target staging files.
const PART_SUFFIX: &str = ".part";

/// Suffix for private validator sidecar metadata files.
const META_SUFFIX: &str = ".part.meta";

/// Fixed streaming read buffer size (64 KiB) used when computing SHA-256 over staged files.
const HASH_BUFFER_BYTES: usize = 64 * 1024;

/// Maximum serialized length of a single validator header (`ETag` or `Last-Modified`).
const MAX_VALIDATOR_HEADER_BYTES: usize = 512;

/// Maximum permitted size of the `.part.meta` validator sidecar file.
const MAX_META_FILE_BYTES: u64 = 2048;

/// Format header line written to `.part.meta`.
const META_FORMAT_VERSION: &str = "v1";

/// Validated filesystem paths for a single download target.
pub(super) struct VerifiedTargets {
    pub(super) parent_dir: PathBuf,
    pub(super) destination_path: PathBuf,
    pub(super) part_path: PathBuf,
    pub(super) meta_path: PathBuf,
}

/// Open, exclusively locked private `.part` staging handle.
pub(super) struct StagedPartFile {
    pub(super) file: File,
    pub(super) existing_len: u64,
}

/// Optional HTTP resumption validators recorded for a staged `.part` file.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct StagingValidators {
    pub(super) etag: Option<String>,
    pub(super) last_modified: Option<String>,
}

/// Outcome of reading a `.part.meta` sidecar file.
pub(super) enum ValidatorMetaState {
    Absent,
    Present(StagingValidators),
    Corrupt,
}

impl StagingValidators {
    pub(super) fn from_headers(etag: Option<&str>, last_modified: Option<&str>) -> Self {
        Self {
            etag: sanitize_validator(etag),
            last_modified: sanitize_validator(last_modified),
        }
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.etag.is_none() && self.last_modified.is_none()
    }

    pub(super) fn matches_resume(&self, response: &Self) -> bool {
        if let Some(expected_etag) = &self.etag
            && response.etag.as_deref() != Some(expected_etag.as_str())
        {
            return false;
        }
        if let Some(expected_lm) = &self.last_modified
            && response.last_modified.as_deref() != Some(expected_lm.as_str())
        {
            return false;
        }
        true
    }
}

fn sanitize_validator(value: Option<&str>) -> Option<String> {
    let trimmed = value?.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_VALIDATOR_HEADER_BYTES {
        return None;
    }
    if trimmed.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Syntactically validates `destination_dir` and `relative_path` and computes the `.part` path.
pub(super) fn resolve_part_path_syntactic(
    destination_dir: &Path,
    relative_path: &Path,
) -> Result<PathBuf, DownloadError> {
    validate_destination_dir_syntax(destination_dir)?;
    let segments = validate_relative_segments(relative_path)?;
    let (file_name, parent_segments) =
        segments
            .split_last()
            .ok_or_else(|| DownloadError::InvalidPath {
                path: relative_path.to_path_buf(),
                reason: "relative path must include a file name",
            })?;
    let mut parent_dir = destination_dir.to_path_buf();
    for segment in parent_segments {
        parent_dir.push(segment);
    }
    Ok(parent_dir.join(append_suffix(file_name, PART_SUFFIX)))
}

/// Validates all path components, ensures `destination_dir` and intermediate directories exist as
/// non-symlink trusted directories, and verifies the destination is not a symlink or directory.
pub(super) fn prepare_verified_targets(
    destination_dir: &Path,
    relative_path: &Path,
) -> Result<VerifiedTargets, DownloadError> {
    validate_destination_dir_syntax(destination_dir)?;
    let segments = validate_relative_segments(relative_path)?;
    let (file_name, parent_segments) =
        segments
            .split_last()
            .ok_or_else(|| DownloadError::InvalidPath {
                path: relative_path.to_path_buf(),
                reason: "relative path must include a file name",
            })?;

    ensure_verified_directory(destination_dir)?;

    let mut current_dir = destination_dir.to_path_buf();
    for segment in parent_segments {
        current_dir.push(segment);
        ensure_verified_directory(&current_dir)?;
    }

    let destination_path = current_dir.join(file_name);
    verify_destination_slot(&destination_path)?;

    let part_path = current_dir.join(append_suffix(file_name, PART_SUFFIX));
    let meta_path = current_dir.join(append_suffix(file_name, META_SUFFIX));
    verify_staging_slot_not_symlink(&part_path)?;
    verify_staging_slot_not_symlink(&meta_path)?;

    Ok(VerifiedTargets {
        parent_dir: current_dir,
        destination_path,
        part_path,
        meta_path,
    })
}

fn verify_staging_slot_not_symlink(path: &Path) -> Result<(), DownloadError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DownloadError::SymlinkRefused {
                    path: path.to_path_buf(),
                });
            }
            if !meta.is_file() {
                return Err(DownloadError::InvalidPath {
                    path: path.to_path_buf(),
                    reason: "staging path exists and is not a regular file",
                });
            }
            Ok(())
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(DownloadError::Io {
            context: "inspect staging slot",
            source,
        }),
    }
}

fn validate_destination_dir_syntax(destination_dir: &Path) -> Result<(), DownloadError> {
    if destination_dir.as_os_str().is_empty() {
        return Err(DownloadError::InvalidPath {
            path: destination_dir.to_path_buf(),
            reason: "destination directory must not be empty",
        });
    }
    for component in destination_dir.components() {
        if matches!(component, Component::ParentDir) {
            return Err(DownloadError::InvalidPath {
                path: destination_dir.to_path_buf(),
                reason: "destination directory must not contain '..'",
            });
        }
    }
    Ok(())
}

fn validate_relative_segments(relative_path: &Path) -> Result<Vec<OsString>, DownloadError> {
    if relative_path.as_os_str().is_empty() {
        return Err(DownloadError::InvalidPath {
            path: relative_path.to_path_buf(),
            reason: "relative path must not be empty",
        });
    }
    if relative_path.is_absolute() {
        return Err(DownloadError::InvalidPath {
            path: relative_path.to_path_buf(),
            reason: "relative path must not be absolute",
        });
    }

    let mut segments = Vec::new();
    for component in relative_path.components() {
        match component {
            Component::Normal(segment) => {
                validate_path_segment(relative_path, segment)?;
                segments.push(segment.to_os_string());
            }
            Component::ParentDir => {
                return Err(DownloadError::InvalidPath {
                    path: relative_path.to_path_buf(),
                    reason: "relative path must not contain '..'",
                });
            }
            Component::CurDir => {
                return Err(DownloadError::InvalidPath {
                    path: relative_path.to_path_buf(),
                    reason: "relative path must not contain '.'",
                });
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(DownloadError::InvalidPath {
                    path: relative_path.to_path_buf(),
                    reason: "relative path must not be absolute",
                });
            }
        }
    }

    let Some(file_name) = segments.last() else {
        return Err(DownloadError::InvalidPath {
            path: relative_path.to_path_buf(),
            reason: "relative path must contain at least one file name component",
        });
    };
    let meta_len = file_name
        .as_encoded_bytes()
        .len()
        .checked_add(META_SUFFIX.len())
        .and_then(|len| len.checked_add(MAX_TEMP_WRAPPER_OVERHEAD))
        .ok_or(DownloadError::ArithmeticOverflow {
            context: "staging metadata filename length",
        })?;
    if meta_len > MAX_FS_COMPONENT_BYTES {
        return Err(DownloadError::InvalidPath {
            path: relative_path.to_path_buf(),
            reason: "target filename exceeds maximum length for atomic staging files",
        });
    }

    Ok(segments)
}

fn validate_path_segment(full_path: &Path, segment: &OsStr) -> Result<(), DownloadError> {
    let bytes = segment.as_encoded_bytes();
    if bytes.is_empty() || bytes.len() > MAX_FS_COMPONENT_BYTES {
        return Err(DownloadError::InvalidPath {
            path: full_path.to_path_buf(),
            reason: "path component length is outside permitted bounds",
        });
    }
    if bytes.iter().any(|&byte| byte < 0x20 || byte == 0x7F) {
        return Err(DownloadError::InvalidPath {
            path: full_path.to_path_buf(),
            reason: "path component must not contain control characters",
        });
    }
    Ok(())
}

fn append_suffix(base: &OsStr, suffix: &str) -> OsString {
    let mut name = base.to_os_string();
    name.push(suffix);
    name
}

fn ensure_verified_directory(dir: &Path) -> Result<(), DownloadError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DownloadError::SymlinkRefused {
                    path: dir.to_path_buf(),
                });
            }
            if !meta.is_dir() {
                return Err(DownloadError::InvalidPath {
                    path: dir.to_path_buf(),
                    reason: "directory component exists and is not a directory",
                });
            }
            private::check_owner_only(dir)
                .map_err(|error| map_platform_error(dir, "verify download directory", error))?;
            Ok(())
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            private::create_trusted_dir(dir)
                .map_err(|err| map_platform_error(dir, "create download directory", err))?;
            let meta = fs::symlink_metadata(dir).map_err(|source| DownloadError::Io {
                context: "stat newly created download directory",
                source,
            })?;
            if meta.file_type().is_symlink() {
                return Err(DownloadError::SymlinkRefused {
                    path: dir.to_path_buf(),
                });
            }
            if !meta.is_dir() {
                return Err(DownloadError::InvalidPath {
                    path: dir.to_path_buf(),
                    reason: "created directory path is not a directory",
                });
            }
            Ok(())
        }
        Err(source) => Err(DownloadError::Io {
            context: "inspect download directory",
            source,
        }),
    }
}

fn verify_destination_slot(destination_path: &Path) -> Result<(), DownloadError> {
    match fs::symlink_metadata(destination_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DownloadError::SymlinkRefused {
                    path: destination_path.to_path_buf(),
                });
            }
            if !meta.is_file() {
                return Err(DownloadError::InvalidPath {
                    path: destination_path.to_path_buf(),
                    reason: "destination path exists and is not a regular file",
                });
            }
            Ok(())
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(DownloadError::Io {
            context: "inspect download destination",
            source,
        }),
    }
}

/// Maximum retries when opening `.part` races with concurrent creation, deletion, or commit.
const MAX_STAGING_OPEN_ATTEMPTS: usize = 8;

#[cfg(unix)]
const fn expected_unix_mode(file_mode: DownloadFileMode) -> u32 {
    match file_mode {
        DownloadFileMode::Private => 0o600,
        DownloadFileMode::PrivateExecutable => 0o700,
    }
}

/// Verifies whether an existing private regular destination file matches `file_mode` and
/// `expected_sha256` within `max_bytes` without following symlinks.
///
/// Fails closed with [`DownloadError::InsecurePermissions`] if the existing destination is
/// accessible by other users, owned by another user, or has multiple hard links. Returns
/// `Ok(None)` if the file is missing, differs in requested owner mode, or differs in digest.
pub(super) fn verify_existing_destination_digest(
    destination_path: &Path,
    expected_sha256: &Sha256Digest,
    max_bytes: u64,
    file_mode: DownloadFileMode,
    cancellation: &DownloadCancellationToken,
    deadline: Option<(Instant, Duration)>,
) -> Result<Option<u64>, DownloadError> {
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
    if meta.file_type().is_symlink() {
        return Err(DownloadError::SymlinkRefused {
            path: destination_path.to_path_buf(),
        });
    }
    if !meta.is_file() {
        return Err(DownloadError::InvalidPath {
            path: destination_path.to_path_buf(),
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

    let mut file = open_regular_nofollow(destination_path, false)?;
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

/// Opens an existing verified private `.part` file or creates a fresh private `.part` file,
/// acquiring a non-blocking exclusive OS lock before inspecting file metadata or size, and
/// confirming path-to-inode identity on Unix so a committed or replaced inode is never mutated.
pub(super) fn open_or_create_staging_file(
    part_path: &Path,
    max_bytes: u64,
) -> Result<StagedPartFile, DownloadError> {
    for _ in 0..MAX_STAGING_OPEN_ATTEMPTS {
        let file = match private::create_new_read_write_file(part_path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                let meta = match fs::symlink_metadata(part_path) {
                    Ok(meta) => meta,
                    Err(meta_err) if meta_err.kind() == ErrorKind::NotFound => continue,
                    Err(source) => {
                        return Err(DownloadError::Io {
                            context: "inspect existing staging file",
                            source,
                        });
                    }
                };
                if meta.file_type().is_symlink() {
                    return Err(DownloadError::SymlinkRefused {
                        path: part_path.to_path_buf(),
                    });
                }
                if !meta.is_file() {
                    return Err(DownloadError::InvalidPath {
                        path: part_path.to_path_buf(),
                        reason: "staging path exists and is not a regular file",
                    });
                }
                private::check_private(part_path).map_err(|err| {
                    map_platform_error(part_path, "verify staging file permissions", err)
                })?;

                match open_regular_nofollow(part_path, true) {
                    Ok(file) => file,
                    Err(DownloadError::Io { source, .. })
                        if source.kind() == ErrorKind::NotFound =>
                    {
                        continue;
                    }
                    Err(err) => return Err(err),
                }
            }
            Err(error) => {
                return Err(map_platform_error(part_path, "create staging file", error));
            }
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

        match confirm_locked_path_identity(part_path, &opened_meta)? {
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

enum PathIdentity {
    Matched,
    Stale,
}

fn confirm_locked_path_identity(
    part_path: &Path,
    opened_meta: &fs::Metadata,
) -> Result<PathIdentity, DownloadError> {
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
    if path_meta.file_type().is_symlink() {
        return Err(DownloadError::SymlinkRefused {
            path: part_path.to_path_buf(),
        });
    }
    if !path_meta.is_file() {
        return Err(DownloadError::InvalidPath {
            path: part_path.to_path_buf(),
            reason: "staging path is no longer a regular file",
        });
    }
    #[cfg(unix)]
    {
        if opened_meta.dev() != path_meta.dev() || opened_meta.ino() != path_meta.ino() {
            return Ok(PathIdentity::Stale);
        }
    }
    #[cfg(not(unix))]
    let _ = opened_meta;
    Ok(PathIdentity::Matched)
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

fn open_regular_nofollow(path: &Path, writable: bool) -> Result<File, DownloadError> {
    let mut options = OpenOptions::new();
    options.read(true);
    if writable {
        options.write(true);
    }
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    #[cfg(windows)]
    options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);

    options.open(path).map_err(|error| {
        #[cfg(unix)]
        if error.raw_os_error() == Some(libc::ELOOP) || path.is_symlink() {
            return DownloadError::SymlinkRefused {
                path: path.to_path_buf(),
            };
        }
        map_platform_error(path, "open download file", error)
    })
}

fn verify_opened_private_regular(path: &Path, file: &File) -> Result<fs::Metadata, DownloadError> {
    let meta = file.metadata().map_err(|source| DownloadError::Io {
        context: "stat opened staging file",
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(DownloadError::SymlinkRefused {
            path: path.to_path_buf(),
        });
    }
    if !meta.is_file() {
        return Err(DownloadError::InvalidPath {
            path: path.to_path_buf(),
            reason: "opened staging target is not a regular file",
        });
    }
    #[cfg(unix)]
    {
        const ACCESSIBLE_BY_OTHERS: u32 = 0o077;
        let expected_uid = crate::unix::effective_user_id();
        if meta.uid() != expected_uid {
            return Err(DownloadError::InsecurePermissions {
                path: path.to_path_buf(),
                reason: format!(
                    "opened staging file belongs to user {}, not {expected_uid}",
                    meta.uid()
                ),
            });
        }
        if meta.mode() & ACCESSIBLE_BY_OTHERS != 0 {
            return Err(DownloadError::InsecurePermissions {
                path: path.to_path_buf(),
                reason: "opened staging file is accessible by other users".to_owned(),
            });
        }
        if meta.nlink() != 1 {
            return Err(DownloadError::InsecurePermissions {
                path: path.to_path_buf(),
                reason: format!("opened file has {} hard links; expected 1", meta.nlink()),
            });
        }
    }
    Ok(meta)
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

/// Truncates the locked `.part` file to `0` bytes, rewinds to offset `0`, and removes `.part.meta`.
pub(super) fn reset_staging_to_zero(
    part_file: &mut File,
    meta_path: &Path,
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
    remove_validator_meta(meta_path)
}

/// Reads optional HTTP resumption validators from a private `.part.meta` sidecar.
pub(super) fn read_validator_meta(meta_path: &Path) -> Result<ValidatorMetaState, DownloadError> {
    let meta = match fs::symlink_metadata(meta_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(ValidatorMetaState::Absent),
        Err(source) => {
            return Err(DownloadError::Io {
                context: "inspect staging metadata sidecar",
                source,
            });
        }
    };
    if meta.file_type().is_symlink() {
        return Err(DownloadError::SymlinkRefused {
            path: meta_path.to_path_buf(),
        });
    }
    if !meta.is_file() {
        return Err(DownloadError::InvalidPath {
            path: meta_path.to_path_buf(),
            reason: "staging metadata path is not a regular file",
        });
    }
    private::check_private(meta_path).map_err(|error| {
        map_platform_error(meta_path, "verify staging metadata permissions", error)
    })?;

    let file = open_regular_nofollow(meta_path, false)?;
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

/// Atomically persists HTTP resumption validators to the private `.part.meta` sidecar via
/// [`private::replace_file`].
pub(super) fn write_validator_meta(
    meta_path: &Path,
    validators: &StagingValidators,
) -> Result<(), DownloadError> {
    if let Ok(meta) = fs::symlink_metadata(meta_path) {
        if meta.file_type().is_symlink() {
            return Err(DownloadError::SymlinkRefused {
                path: meta_path.to_path_buf(),
            });
        }
        if !meta.is_file() {
            return Err(DownloadError::InvalidPath {
                path: meta_path.to_path_buf(),
                reason: "staging metadata path is not a regular file",
            });
        }
    }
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
    private::replace_file(meta_path, encoded.as_bytes())
        .map_err(|error| map_platform_error(meta_path, "write staging metadata sidecar", error))
}

/// Removes `.part.meta` if present as a regular file, refusing symlinks.
pub(super) fn remove_validator_meta(meta_path: &Path) -> Result<(), DownloadError> {
    match fs::symlink_metadata(meta_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DownloadError::SymlinkRefused {
                    path: meta_path.to_path_buf(),
                });
            }
            if !meta.is_file() {
                return Err(DownloadError::InvalidPath {
                    path: meta_path.to_path_buf(),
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

/// Applies final permissions on the verified staging handle, unlocks it, and atomically commits
/// `.part` into the destination path, removing `.part.meta` and syncing the parent directory.
pub(super) fn commit_verified_staging(
    part_file: File,
    targets: &VerifiedTargets,
    file_mode: DownloadFileMode,
) -> Result<(), DownloadError> {
    verify_destination_slot(&targets.destination_path)?;

    #[cfg(unix)]
    {
        part_file
            .set_permissions(fs::Permissions::from_mode(expected_unix_mode(file_mode)))
            .map_err(|source| DownloadError::Io {
                context: "set permissions on verified staging file",
                source,
            })?;
    }
    #[cfg(not(unix))]
    let _ = file_mode;

    atomic_file::commit_staged_file(part_file, &targets.part_path, &targets.destination_path)
        .map_err(|error| {
            if targets.destination_path.is_symlink() {
                DownloadError::SymlinkRefused {
                    path: targets.destination_path.clone(),
                }
            } else if targets.parent_dir.is_symlink() {
                DownloadError::SymlinkRefused {
                    path: targets.parent_dir.clone(),
                }
            } else if targets.part_path.is_symlink() {
                DownloadError::SymlinkRefused {
                    path: targets.part_path.clone(),
                }
            } else {
                map_platform_error(
                    &targets.destination_path,
                    "atomically commit verified download",
                    error,
                )
            }
        })?;

    drop(remove_validator_meta(&targets.meta_path));
    paths::sync_directory(&targets.parent_dir).map_err(|source| DownloadError::Io {
        context: "sync download parent directory after commit",
        source,
    })
}

/// Removes `.part` and `.part.meta` cleanly; on Unix unlinks `.part` while still holding the
/// exclusive lock (after confirming inode identity) before releasing and closing the handle.
pub(super) fn cleanup_staging_files(part_file: File, targets: &VerifiedTargets) {
    #[cfg(unix)]
    {
        if let Ok(opened_meta) = part_file.metadata()
            && matches!(
                confirm_locked_path_identity(&targets.part_path, &opened_meta),
                Ok(PathIdentity::Matched)
            )
        {
            drop(paths::remove_file(&targets.part_path));
        }
        drop(part_file.unlock());
        drop(part_file);
    }
    #[cfg(not(unix))]
    {
        drop(part_file.unlock());
        drop(part_file);
        if fs::symlink_metadata(&targets.part_path).is_ok_and(|meta| meta.is_file()) {
            drop(paths::remove_file(&targets.part_path));
        }
    }
    drop(remove_validator_meta(&targets.meta_path));
    drop(paths::sync_directory(&targets.parent_dir));
}

fn map_platform_error(path: &Path, context: &'static str, error: io::Error) -> DownloadError {
    if error.kind() == ErrorKind::InvalidInput
        && (path.is_symlink() || error.to_string().contains("is a symlink"))
    {
        return DownloadError::SymlinkRefused {
            path: path.to_path_buf(),
        };
    }
    match error.kind() {
        ErrorKind::PermissionDenied => DownloadError::InsecurePermissions {
            path: path.to_path_buf(),
            reason: error.to_string(),
        },
        ErrorKind::NotADirectory | ErrorKind::InvalidInput => DownloadError::InvalidPath {
            path: path.to_path_buf(),
            reason: "path failed filesystem safety validation",
        },
        _ => DownloadError::Io {
            context,
            source: error,
        },
    }
}
