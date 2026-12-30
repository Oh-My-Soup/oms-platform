//! Folders, files and process events that belong to the current user, on Linux, macOS and Windows.
//!
//! - [`home_dir`], [`config_home`], [`data_home`] and [`user_name`] say who and where the user is.
//! - [`private`] creates files and directories that only the user can access.
//! - [`downloads`] stages resumable downloads, verifies SHA-256 digests in constant time, and
//!   commits verified files atomically.
//! - [`vault`] stores 256-bit master keys in OS keychains or hardened private files.
//! - [`Termination`] waits for the event that ends the program.
//! - [`canonicalize`], [`shell_path`], [`rename`] and [`sync_directory`] hide differences between
//!   the file systems.

#![deny(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

mod atomic_file;
mod directories;
pub mod downloads;
mod paths;
pub mod private;
mod termination;
#[cfg(unix)]
pub mod unix;
pub mod vault;
#[cfg(windows)]
pub mod windows;

#[cfg(unix)]
pub use self::unix::user_name;
#[cfg(windows)]
pub use self::windows::user_name;
pub use self::{
    atomic_file::{TEMP_FILE_PREFIX, replace_public_file},
    directories::{
        PROGRAM_DIR_NAMES, SHARED_DIR_NAME, config_home, data_home, home_dir, oms_dir_names,
    },
    paths::{canonicalize, rename, shell_path, sync_directory},
    termination::Termination,
};
