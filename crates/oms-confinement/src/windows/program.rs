//! The program file.

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
};

use crate::error::ConfinementError;

/// The program with links resolved. Scripts are refused, because `cmd.exe` would run them with
/// quoting rules of its own.
pub(super) fn resolve(exec_path: &Path) -> Result<PathBuf, ConfinementError> {
    let invalid = |path: &Path, reason: String| ConfinementError::InvalidExecPath {
        path: path.to_path_buf(),
        reason,
    };
    let resolved = oms_platform_user::canonicalize(exec_path).map_err(|error| {
        invalid(
            exec_path,
            format!("cannot canonicalize executable: {error}"),
        )
    })?;
    if !resolved.is_file() {
        return Err(invalid(
            &resolved,
            "executable path is not a regular file".to_owned(),
        ));
    }
    let is_script = resolved
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|extension| {
            ["bat", "cmd"]
                .iter()
                .any(|script| extension.eq_ignore_ascii_case(script))
        });
    if is_script {
        return Err(invalid(
            &resolved,
            "scripts for cmd.exe cannot run in the sandbox".to_owned(),
        ));
    }
    Ok(resolved)
}
