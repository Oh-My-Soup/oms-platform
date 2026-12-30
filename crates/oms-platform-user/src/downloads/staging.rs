//! Symlink- and junction-safe path validation, directory handle pinning, and HTTP resumption
//! validator matching for [`super::VerifiedDownloader`].

#[cfg(not(unix))]
use std::fs::OpenOptions;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt as _;
#[cfg(unix)]
use std::os::{fd::AsFd as _, unix::fs::MetadataExt as _};
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, ErrorKind},
    path::{Component, Path, PathBuf},
};

use super::DownloadError;
#[cfg(unix)]
use super::DownloadFileMode;
#[cfg(unix)]
use crate::unix;
use crate::{atomic_file, private};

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

/// Maximum serialized length of a single validator header (`ETag` or `Last-Modified`).
const MAX_VALIDATOR_HEADER_BYTES: usize = 512;

/// Validated filesystem paths and stable directory handles for a single download target.
pub(super) struct VerifiedTargets {
    #[cfg(unix)]
    pub(super) destination_dir: PathBuf,
    #[cfg(unix)]
    pub(super) parent_segments: Vec<OsString>,
    pub(super) parent_dir: PathBuf,
    #[cfg(unix)]
    pub(super) file_name: OsString,
    #[cfg(any(unix, windows))]
    pub(super) part_name: OsString,
    #[cfg(unix)]
    pub(super) meta_name: OsString,
    pub(super) destination_path: PathBuf,
    pub(super) part_path: PathBuf,
    pub(super) meta_path: PathBuf,
    #[cfg(unix)]
    pub(super) root_dir_handle: File,
    #[cfg(unix)]
    pub(super) parent_dir_handle: File,
    #[cfg(windows)]
    pub(super) pinned_parent: crate::windows::download_commit::PinnedDownloadParent,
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

    /// Returns `true` unless `response` presents a validator that contradicts a stored validator.
    ///
    /// Omitting `ETag` or `Last-Modified` on a valid `206 Partial Content` response does not force
    /// a restart; the final pinned SHA-256 verification still gates commit.
    pub(super) fn matches_resume(&self, response: &Self) -> bool {
        if let (Some(expected_etag), Some(actual_etag)) = (&self.etag, &response.etag)
            && actual_etag != expected_etag
        {
            return false;
        }
        if let (Some(expected_lm), Some(actual_lm)) = (&self.last_modified, &response.last_modified)
            && actual_lm != expected_lm
        {
            return false;
        }
        true
    }

    /// Backfills any validator missing from `self` using non-contradictory values from `response`,
    /// preserving stored validators when `response` omits them.
    pub(super) fn merge_missing(&mut self, response: &Self) -> bool {
        let mut updated = false;
        if self.etag.is_none()
            && let Some(etag) = &response.etag
        {
            self.etag = Some(etag.clone());
            updated = true;
        }
        if self.last_modified.is_none()
            && let Some(last_modified) = &response.last_modified
        {
            self.last_modified = Some(last_modified.clone());
            updated = true;
        }
        updated
    }
}

pub(super) fn sanitize_validator(value: Option<&str>) -> Option<String> {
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
/// non-symlink/non-junction trusted directories, pins directory handles on Unix, and verifies the
/// destination and staging slots are not symlinks, junctions, or directories.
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

    #[cfg(unix)]
    {
        let root_dir_handle = ensure_verified_root_directory_unix(destination_dir)?;
        let mut current_handle =
            root_dir_handle
                .try_clone()
                .map_err(|source| DownloadError::Io {
                    context: "clone verified root directory handle",
                    source,
                })?;
        let mut current_dir = destination_dir.to_path_buf();
        for segment in parent_segments {
            current_dir.push(segment);
            current_handle =
                ensure_verified_child_directory_unix(&current_handle, segment, &current_dir)?;
        }

        let part_name = append_suffix(file_name, PART_SUFFIX);
        let meta_name = append_suffix(file_name, META_SUFFIX);
        let destination_path = current_dir.join(file_name);
        let part_path = current_dir.join(&part_name);
        let meta_path = current_dir.join(&meta_name);

        verify_regular_slot_at(
            &current_handle,
            file_name,
            &destination_path,
            "destination path exists and is not a regular file",
        )?;
        verify_regular_slot_at(
            &current_handle,
            &part_name,
            &part_path,
            "staging path exists and is not a regular file",
        )?;
        verify_regular_slot_at(
            &current_handle,
            &meta_name,
            &meta_path,
            "staging path exists and is not a regular file",
        )?;

        Ok(VerifiedTargets {
            destination_dir: destination_dir.to_path_buf(),
            parent_segments: parent_segments.to_vec(),
            parent_dir: current_dir,
            file_name: file_name.clone(),
            part_name,
            meta_name,
            destination_path,
            part_path,
            meta_path,
            root_dir_handle,
            parent_dir_handle: current_handle,
        })
    }

    #[cfg(not(unix))]
    {
        ensure_verified_directory(destination_dir)?;

        let mut current_dir = destination_dir.to_path_buf();
        for segment in parent_segments {
            current_dir.push(segment);
            ensure_verified_directory(&current_dir)?;
        }

        let destination_path = current_dir.join(file_name);
        #[cfg(windows)]
        let pinned_parent = crate::windows::download_commit::PinnedDownloadParent::open(
            destination_dir,
            parent_segments,
        )
        .map_err(|error| {
            if error.kind() == ErrorKind::Unsupported {
                DownloadError::AtomicCommitUnsupported {
                    path: destination_path.clone(),
                    source: error,
                }
            } else {
                map_platform_error(&current_dir, "pin download parent directory chain", error)
            }
        })?;

        verify_destination_slot(&destination_path)?;

        let part_name = append_suffix(file_name, PART_SUFFIX);
        let part_path = current_dir.join(&part_name);
        let meta_path = current_dir.join(append_suffix(file_name, META_SUFFIX));
        verify_staging_slot_not_symlink(&part_path)?;
        verify_staging_slot_not_symlink(&meta_path)?;

        Ok(VerifiedTargets {
            parent_dir: current_dir,
            #[cfg(windows)]
            part_name,
            destination_path,
            part_path,
            meta_path,
            #[cfg(windows)]
            pinned_parent,
        })
    }
}

#[cfg(unix)]
fn ensure_verified_root_directory_unix(dir: &Path) -> Result<File, DownloadError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if atomic_file::is_link_or_reparse_point(&meta) {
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
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            private::create_trusted_dir(dir)
                .map_err(|err| map_platform_error(dir, "create download directory", err))?;
        }
        Err(source) => {
            return Err(DownloadError::Io {
                context: "inspect download directory",
                source,
            });
        }
    }

    let handle = unix::open_dir_nofollow(dir)
        .map_err(|error| map_platform_error(dir, "open verified download directory", error))?;
    verify_dir_handle_owner_only(dir, &handle)?;
    Ok(handle)
}

#[cfg(unix)]
fn ensure_verified_child_directory_unix(
    parent: &File,
    segment: &OsStr,
    full_path: &Path,
) -> Result<File, DownloadError> {
    let handle = match unix::open_dir_at(parent, segment, full_path) {
        Ok(dir) => dir,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            match unix::mkdir_private_at(parent, segment) {
                Ok(()) => {}
                Err(mkdir_err) if mkdir_err.kind() == ErrorKind::AlreadyExists => {}
                Err(mkdir_err) => {
                    return Err(map_platform_error(
                        full_path,
                        "create download directory",
                        mkdir_err,
                    ));
                }
            }
            unix::open_dir_at(parent, segment, full_path).map_err(|open_err| {
                map_platform_error(full_path, "open newly created download directory", open_err)
            })?
        }
        Err(error) => {
            return Err(map_platform_error(
                full_path,
                "verify download directory",
                error,
            ));
        }
    };
    verify_dir_handle_owner_only(full_path, &handle)?;
    Ok(handle)
}

#[cfg(unix)]
fn verify_dir_handle_owner_only(path: &Path, handle: &File) -> Result<(), DownloadError> {
    let stat = unix::fstat_fd(handle.as_fd()).map_err(|source| DownloadError::Io {
        context: "stat download directory handle",
        source,
    })?;
    if !stat.is_dir() {
        return Err(DownloadError::InvalidPath {
            path: path.to_path_buf(),
            reason: "directory component exists and is not a directory",
        });
    }
    let expected_uid = unix::effective_user_id();
    if !stat.is_owned_by(expected_uid) {
        return Err(DownloadError::InsecurePermissions {
            path: path.to_path_buf(),
            reason: format!("download directory does not belong to user {expected_uid}"),
        });
    }
    if stat.is_writable_by_others() {
        return Err(DownloadError::InsecurePermissions {
            path: path.to_path_buf(),
            reason: "every user can write to it".to_owned(),
        });
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn verify_regular_slot_at(
    parent: &File,
    name: &OsStr,
    full_path: &Path,
    non_regular_reason: &'static str,
) -> Result<(), DownloadError> {
    match unix::fstatat_nofollow(parent, name) {
        Ok(stat) => {
            if stat.is_symlink() {
                return Err(DownloadError::SymlinkRefused {
                    path: full_path.to_path_buf(),
                });
            }
            if !stat.is_regular_file() {
                return Err(DownloadError::InvalidPath {
                    path: full_path.to_path_buf(),
                    reason: non_regular_reason,
                });
            }
            Ok(())
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(DownloadError::Io {
            context: "inspect download slot",
            source,
        }),
    }
}

/// Re-walks from `destination_dir` through every parent segment without following symlinks and
/// confirms both the root and parent directory handles still match the live path inodes.
#[cfg(unix)]
pub(super) fn verify_targets_unchanged_unix(
    targets: &VerifiedTargets,
) -> Result<(), DownloadError> {
    let live_root = unix::open_dir_nofollow(&targets.destination_dir).map_err(|error| {
        map_platform_error(
            &targets.destination_dir,
            "re-verify download destination directory",
            error,
        )
    })?;
    let expected_root_stat =
        unix::fstat_fd(targets.root_dir_handle.as_fd()).map_err(|source| DownloadError::Io {
            context: "stat pinned destination directory handle",
            source,
        })?;
    let live_root_stat = unix::fstat_fd(live_root.as_fd()).map_err(|source| DownloadError::Io {
        context: "stat live destination directory handle",
        source,
    })?;
    if !live_root_stat.same_inode(&expected_root_stat) {
        return Err(DownloadError::InvalidPath {
            path: targets.destination_dir.clone(),
            reason: "download destination directory was moved or replaced before commit",
        });
    }

    let mut current_handle = live_root;
    let mut current_path = targets.destination_dir.clone();
    for segment in &targets.parent_segments {
        current_path.push(segment);
        current_handle =
            unix::open_dir_at(&current_handle, segment, &current_path).map_err(|error| {
                if error.kind() == ErrorKind::NotFound {
                    DownloadError::InvalidPath {
                        path: current_path.clone(),
                        reason: "download parent directory was moved or replaced before commit",
                    }
                } else {
                    map_platform_error(&current_path, "re-verify download parent directory", error)
                }
            })?;
    }

    let expected_parent_stat =
        unix::fstat_fd(targets.parent_dir_handle.as_fd()).map_err(|source| DownloadError::Io {
            context: "stat pinned parent directory handle",
            source,
        })?;
    let live_parent_stat =
        unix::fstat_fd(current_handle.as_fd()).map_err(|source| DownloadError::Io {
            context: "stat live parent directory handle",
            source,
        })?;
    if !live_parent_stat.same_inode(&expected_parent_stat) {
        return Err(DownloadError::InvalidPath {
            path: targets.parent_dir.clone(),
            reason: "download parent directory was moved or replaced before commit",
        });
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn verify_no_reparse_ancestors(dir: &Path) -> Result<(), DownloadError> {
    match atomic_file::check_dir_components_no_reparse(dir) {
        Ok(None) => Ok(()),
        Ok(Some(atomic_file::DirComponentDefect::ReparsePoint(path))) => {
            Err(DownloadError::SymlinkRefused { path })
        }
        Ok(Some(atomic_file::DirComponentDefect::NotADirectory(path))) => {
            Err(DownloadError::InvalidPath {
                path,
                reason: "directory component exists and is not a directory",
            })
        }
        Err(source) => Err(DownloadError::Io {
            context: "inspect download directory component",
            source,
        }),
    }
}

#[cfg(not(unix))]
fn verify_staging_slot_not_symlink(path: &Path) -> Result<(), DownloadError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if atomic_file::is_link_or_reparse_point(&meta) {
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

#[cfg(not(unix))]
fn ensure_verified_directory(dir: &Path) -> Result<(), DownloadError> {
    #[cfg(windows)]
    verify_no_reparse_ancestors(dir)?;

    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if atomic_file::is_link_or_reparse_point(&meta) {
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
            #[cfg(windows)]
            verify_no_reparse_ancestors(dir)?;
            let meta = fs::symlink_metadata(dir).map_err(|source| DownloadError::Io {
                context: "stat newly created download directory",
                source,
            })?;
            if atomic_file::is_link_or_reparse_point(&meta) {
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

#[cfg(not(unix))]
pub(super) fn verify_destination_slot(destination_path: &Path) -> Result<(), DownloadError> {
    match fs::symlink_metadata(destination_path) {
        Ok(meta) => {
            if atomic_file::is_link_or_reparse_point(&meta) {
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

#[cfg(unix)]
pub(super) const fn expected_unix_mode(file_mode: DownloadFileMode) -> u32 {
    match file_mode {
        DownloadFileMode::Private => 0o600,
        DownloadFileMode::PrivateExecutable => 0o700,
    }
}

#[cfg(not(unix))]
pub(super) fn open_regular_nofollow(path: &Path, writable: bool) -> Result<File, DownloadError> {
    let mut options = OpenOptions::new();
    options.read(true);
    if writable {
        options.write(true);
    }
    #[cfg(windows)]
    options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);

    options
        .open(path)
        .map_err(|error| map_platform_error(path, "open download file", error))
}

pub(super) fn verify_opened_private_regular(
    path: &Path,
    file: &File,
) -> Result<fs::Metadata, DownloadError> {
    let meta = file.metadata().map_err(|source| DownloadError::Io {
        context: "stat opened staging file",
        source,
    })?;
    if atomic_file::is_link_or_reparse_point(&meta) {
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
        let expected_uid = unix::effective_user_id();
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

pub(super) fn map_platform_error(
    path: &Path,
    context: &'static str,
    error: io::Error,
) -> DownloadError {
    if error.kind() == ErrorKind::InvalidInput
        && (atomic_file::is_path_link_or_reparse_point(path)
            || error.to_string().contains("is a symlink"))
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

#[cfg(test)]
mod tests {
    use super::StagingValidators;

    #[test]
    fn resume_validators_allow_omissions_and_reject_only_contradictions() {
        let stored =
            StagingValidators::from_headers(Some("\"v1\""), Some("Fri, 25 Dec 2026 00:00:00 GMT"));

        assert!(stored.matches_resume(&StagingValidators::from_headers(None, None)));
        assert!(stored.matches_resume(&StagingValidators::from_headers(Some("\"v1\""), None)));
        assert!(stored.matches_resume(&StagingValidators::from_headers(
            None,
            Some("Fri, 25 Dec 2026 00:00:00 GMT"),
        )));
        assert!(!stored.matches_resume(&StagingValidators::from_headers(Some("\"v2\""), None)));
        assert!(!stored.matches_resume(&StagingValidators::from_headers(
            None,
            Some("Sat, 26 Dec 2026 00:00:00 GMT"),
        )));

        let mut partial = StagingValidators::from_headers(Some("\"v1\""), None);
        assert!(!partial.merge_missing(&StagingValidators::from_headers(None, None)));
        assert_eq!(partial.etag.as_deref(), Some("\"v1\""));
        assert!(partial.merge_missing(&StagingValidators::from_headers(
            None,
            Some("Fri, 25 Dec 2026 00:00:00 GMT"),
        )));
        assert_eq!(partial, stored);
    }
}
