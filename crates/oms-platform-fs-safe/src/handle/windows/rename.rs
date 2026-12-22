//! Renames an open file with `NtSetInformationFile`, so that no path is resolved again.

#![expect(unsafe_code, reason = "wraps NtSetInformationFile")]

use std::{io, mem::offset_of, os::windows::io::OwnedHandle};

use windows_sys::{
    Wdk::Storage::FileSystem::{
        FILE_INFORMATION_CLASS, FILE_RENAME_IGNORE_READONLY_ATTRIBUTE, FILE_RENAME_INFORMATION,
        FILE_RENAME_INFORMATION_0, FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS,
        FileRenameInformation, FileRenameInformationEx, NtSetInformationFile,
    },
    Win32::{Foundation::HANDLE, System::IO::IO_STATUS_BLOCK},
};

use super::{check_status, raw, wide_component};
use crate::path::MAX_COMPONENT_BYTES;

/// Room for every checked name, because UTF-16 never needs more units than UTF-8 needs bytes.
const MAX_NAME_UNITS: usize = MAX_COMPONENT_BYTES;

/// `FILE_RENAME_INFORMATION` with room for a whole name behind its first unit. Windows refuses a
/// structure that is smaller than `FILE_RENAME_INFORMATION` itself, however short the name is.
#[repr(C)]
struct RenameInformation {
    mode: FILE_RENAME_INFORMATION_0,
    directory: HANDLE,
    name_bytes: u32,
    name: [u16; MAX_NAME_UNITS],
}

const _: () = assert!(
    offset_of!(RenameInformation, directory) == offset_of!(FILE_RENAME_INFORMATION, RootDirectory)
        && offset_of!(RenameInformation, name_bytes)
            == offset_of!(FILE_RENAME_INFORMATION, FileNameLength)
        && offset_of!(RenameInformation, name) == offset_of!(FILE_RENAME_INFORMATION, FileName)
);

/// Renames the open file `file`, which needs the right `DELETE`, to `new_name` in `directory`.
pub(super) fn rename(
    file: &OwnedHandle,
    directory: &OwnedHandle,
    new_name: &str,
    replace_existing: bool,
) -> io::Result<()> {
    let units = wide_component(new_name)?;
    let mut name = [0; MAX_NAME_UNITS];
    name.get_mut(..units.len())
        .ok_or(io::ErrorKind::InvalidFilename)?
        .copy_from_slice(&units);
    let mut information = RenameInformation {
        mode: FILE_RENAME_INFORMATION_0 {
            Flags: if replace_existing {
                FILE_RENAME_POSIX_SEMANTICS
                    | FILE_RENAME_REPLACE_IF_EXISTS
                    | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE
            } else {
                FILE_RENAME_POSIX_SEMANTICS
            },
        },
        directory: raw(directory),
        name_bytes: u32::try_from(size_of_val(units.as_slice())).map_err(io::Error::other)?,
        name,
    };
    set_name(file, &information, FileRenameInformationEx).or_else(|_| {
        // FAT and some network file systems do not know the call above.
        information.mode = FILE_RENAME_INFORMATION_0 {
            ReplaceIfExists: replace_existing,
        };
        set_name(file, &information, FileRenameInformation)
    })
}

/// `class` must be one of the two classes for renames, whose structure is the same.
fn set_name(
    file: &OwnedHandle,
    information: &RenameInformation,
    class: FILE_INFORMATION_CLASS,
) -> io::Result<()> {
    let size = u32::try_from(size_of_val(information)).map_err(io::Error::other)?;
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: `file` and the directory in `information` are open for the whole call, and
    // `information` is a structure of `size` readable bytes that begins with the layout of
    // `FILE_RENAME_INFORMATION`, followed by the rest of the name. `status_block` is writable.
    let status = unsafe {
        NtSetInformationFile(
            raw(file),
            &raw mut status_block,
            (&raw const *information).cast(),
            size,
            class,
        )
    };
    check_status(status)
}
