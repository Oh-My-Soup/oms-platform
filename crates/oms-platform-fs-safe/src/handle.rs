//! Open directories, and the only code of this crate that calls the operating system.
//!
//! [`DirHandle`] has the same methods and guarantees on every system. Each method opens, creates
//! or removes one name directly inside the directory that the handle refers to, so moving or
//! replacing a parent directory cannot redirect it. No method follows a link:
//!
//! - `open_root`, `create_root`, `remove_root`: the confined root itself, by path.
//! - `open_dir`, `open_file`: open an existing entry of this kind.
//! - `create_dir`, `create_file`: create an entry that does not exist yet, for the current user
//!   only.
//! - `stat`, `reopen`, `into_entries`, `alternate_streams`: look at an entry or the directory.
//! - `remove`: remove a file or an empty directory.
//!
//! Callers check names with [`validate_relative_path`](crate::validate_relative_path) first.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(all(test, target_os = "linux"))]
pub(crate) use linux::raw_openat2_probe;
#[cfg(unix)]
pub(crate) use unix::DirHandle;
#[cfg(all(test, unix))]
pub(crate) use unix::create_fifo_for_test;
#[cfg(windows)]
pub(crate) use windows::DirHandle;

use crate::root::EntryKind;

/// Kind, size, optional Unix permission bits, and optional mtime of an entry, without following a
/// link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StatInfo {
    pub(crate) kind: EntryKind,
    pub(crate) kind_label: &'static str,
    pub(crate) size_bytes: u64,
    pub(crate) unix_mode: Option<u32>,
    pub(crate) modified_unix_secs: Option<u64>,
}

/// Raw directory entry returned by [`DirHandle::into_entries_with_meta`], carrying `size_bytes`
/// and `modified_unix_secs` without breaking the public [`crate::DirEntryInfo`] layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawDirEntry {
    pub(crate) name: String,
    pub(crate) kind: EntryKind,
    pub(crate) size_bytes: u64,
    pub(crate) modified_unix_secs: Option<u64>,
    /// `false` if parts of the name that are not Unicode were replaced, so that `name` does not
    /// open this entry.
    pub(crate) has_exact_name: bool,
}

/// Converts a Windows `FILETIME` (100-nanosecond ticks since 1601-01-01 UTC) to whole seconds
/// since the Unix epoch (1970-01-01 UTC). Returns `None` for non-positive or pre-1970 timestamps.
#[cfg(any(windows, test))]
pub(crate) fn windows_filetime_to_unix_secs(ticks_100ns: i64) -> Option<u64> {
    const TICKS_PER_SEC: i64 = 10_000_000;
    const WINDOWS_TO_UNIX_EPOCH_SECS: i64 = 11_644_473_600;

    if ticks_100ns <= 0 {
        return None;
    }
    let secs_since_1601 = ticks_100ns.checked_div(TICKS_PER_SEC)?;
    let unix_secs = secs_since_1601.checked_sub(WINDOWS_TO_UNIX_EPOCH_SECS)?;
    u64::try_from(unix_secs).ok()
}

#[cfg(test)]
mod tests {
    use super::windows_filetime_to_unix_secs;

    #[test]
    fn windows_filetime_conversion_matches_unix_epoch_and_rejects_pre_epoch() {
        assert_eq!(windows_filetime_to_unix_secs(0), None);
        assert_eq!(windows_filetime_to_unix_secs(-1), None);
        // 1970-01-01T00:00:00Z in Windows FILETIME ticks.
        assert_eq!(
            windows_filetime_to_unix_secs(116_444_736_000_000_000),
            Some(0)
        );
        // 1970-01-01T00:00:00Z minus 1 second.
        assert_eq!(windows_filetime_to_unix_secs(116_444_735_990_000_000), None);
        // 2023-11-14T22:13:20Z (1_700_000_000 seconds since Unix epoch).
        assert_eq!(
            windows_filetime_to_unix_secs(133_444_736_000_000_000),
            Some(1_700_000_000)
        );
    }
}
