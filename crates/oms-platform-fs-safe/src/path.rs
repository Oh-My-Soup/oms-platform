//! Rules for the text of relative paths, checked before the file system is asked.

use crate::{
    error::FsSafeError,
    names::{
        has_windows_special_character, is_git_dir_name, is_portable_name, is_windows_device_name,
        name_key,
    },
};

/// Maximum UTF-8 byte length of any single path component.
pub const MAX_COMPONENT_BYTES: usize = 255;

/// Default maximum path component depth accepted by [`validate_relative_path`].
pub const MAX_PATH_DEPTH: usize = 64;

/// Default maximum overall relative path length accepted by [`validate_relative_path`].
pub const MAX_PATH_BYTES: usize = 4096;

/// Reserved host/store/VCS metadata component names rejected during archive
/// extraction (matched case-insensitively). Names that start with
/// [`RESERVED_METADATA_PREFIX`] are rejected too.
pub const RESERVED_METADATA_NAMES: &[&str] = &[".git", ".oms"];

/// Prefix of the reserved host metadata component names, such as `.oms-meta.json`
/// (matched case-insensitively).
pub const RESERVED_METADATA_PREFIX: &str = ".oms-";

/// Strictly validates a relative path according to OMS lexical containment rules.
///
/// Rejects:
/// - Empty paths
/// - NUL (`\0`) or ASCII control characters (`0x00..=0x1F`, `0x7F`)
/// - Leading or trailing `/` and consecutive `//`
/// - Backslashes (`\`) and UNC/drive prefixes (`C:`, `C:foo`, etc.)
/// - Current-directory (`.`) and parent-directory (`..`) components
/// - Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`,
///   `COM1`..`COM9`, `LPT1`..`LPT9`, with or without extensions)
/// - Components ending in trailing space or trailing dot (cross-platform hazard)
/// - On Windows: components with `:`, which starts a data stream name, or `< > " | ? *`
/// - Components longer than [`MAX_COMPONENT_BYTES`], depth > [`MAX_PATH_DEPTH`],
///   or total byte length > [`MAX_PATH_BYTES`]
pub fn validate_relative_path(rel: &str) -> Result<Vec<String>, FsSafeError> {
    let invalid = |reason: String| FsSafeError::InvalidPath {
        // A NUL would cut the path off where the message is shown.
        path: rel.replace('\0', "\\0"),
        reason,
    };
    let absolute = || FsSafeError::AbsolutePathNotAllowed {
        path: rel.to_owned(),
    };
    if rel.is_empty() {
        return Err(invalid("path must not be empty".to_owned()));
    }
    if rel.len() > MAX_PATH_BYTES {
        return Err(invalid(format!(
            "path exceeds maximum length of {MAX_PATH_BYTES} bytes"
        )));
    }
    if rel.contains('\0') {
        return Err(invalid("path must not contain NUL bytes".to_owned()));
    }
    if rel.contains(|character: char| character.is_ascii_control()) {
        return Err(invalid(
            "path must not contain ASCII control characters".to_owned(),
        ));
    }
    if rel.starts_with('/') {
        return Err(absolute());
    }
    if rel.contains('\\') {
        return Err(invalid(
            "backslashes are not allowed in relative paths".to_owned(),
        ));
    }
    if has_windows_drive_prefix(rel) {
        return Err(absolute());
    }
    if rel.ends_with('/') {
        return Err(invalid("trailing slash is not allowed".to_owned()));
    }

    let mut components = Vec::new();
    for segment in rel.split('/') {
        if segment == ".." {
            return Err(FsSafeError::PathTraversal {
                path: rel.to_owned(),
            });
        }
        check_component(segment).map_err(invalid)?;
        components.push(segment.to_owned());
    }
    if components.len() > MAX_PATH_DEPTH {
        return Err(invalid(format!(
            "path depth exceeds maximum of {MAX_PATH_DEPTH}"
        )));
    }
    Ok(components)
}

/// The reason why `segment` cannot be a component of a path.
fn check_component(segment: &str) -> Result<(), String> {
    if segment.is_empty() {
        return Err("empty path component ('//') is not allowed".to_owned());
    }
    if segment == "." {
        return Err("current-directory component '.' is not allowed".to_owned());
    }
    if segment.len() > MAX_COMPONENT_BYTES {
        return Err(format!(
            "component '{segment}' exceeds maximum length of {MAX_COMPONENT_BYTES} bytes"
        ));
    }
    if segment.ends_with([' ', '.']) {
        return Err(format!(
            "component '{segment}' must not end with a trailing space or dot"
        ));
    }
    if is_windows_device_name(segment) {
        return Err(format!("component '{segment}' is a reserved device name"));
    }
    if cfg!(windows) && has_windows_special_character(segment) {
        return Err(format!(
            "component '{segment}' has a character that Windows reserves"
        ));
    }
    Ok(())
}

/// Like [`validate_relative_path`], and every component must be a name that means the same file on
/// every system, so an archive is accepted or refused no matter where it is unpacked.
pub(crate) fn validate_archive_path(rel: &str) -> Result<Vec<String>, FsSafeError> {
    let components = validate_relative_path(rel)?;
    if let Some(name) = components.iter().find(|name| !is_portable_name(name)) {
        return Err(FsSafeError::InvalidPath {
            path: rel.to_owned(),
            reason: format!("component '{name}' is not a valid file name on every system"),
        });
    }
    Ok(components)
}

/// Returns `true` if `component` matches any entry in [`RESERVED_METADATA_NAMES`]
/// or starts with [`RESERVED_METADATA_PREFIX`], in any spelling that some file system accepts.
///
/// Refuses every name that `is_builtin_reserved_name` in `oms-store-kernel` refuses. That one
/// compares ASCII letters only.
#[must_use]
pub fn is_reserved_metadata_component(component: &str) -> bool {
    let key = name_key(component);
    RESERVED_METADATA_NAMES.contains(&key.as_str())
        || key.starts_with(RESERVED_METADATA_PREFIX)
        || is_git_dir_name(component)
}

fn has_windows_drive_prefix(rel: &str) -> bool {
    matches!(rel.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
}
