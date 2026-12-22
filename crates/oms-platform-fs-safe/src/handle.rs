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

/// Kind, size, and optional Unix permission bits of an entry, without following a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StatInfo {
    pub(crate) kind: EntryKind,
    pub(crate) kind_label: &'static str,
    pub(crate) size_bytes: u64,
    pub(crate) unix_mode: Option<u32>,
}
