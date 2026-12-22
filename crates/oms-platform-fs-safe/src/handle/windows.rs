//! Directory handles on Windows: `NtCreateFile` with one name relative to the parent handle.
//!
//! Every entry is opened with `FILE_OPEN_REPARSE_POINT`, so the handle refers to the entry itself
//! and never to the target of a link. What it is gets decided on that handle:
//!
//! - A reparse point whose tag has the name-surrogate bit (symlink, junction, WSL symlink) stands
//!   for another file and is refused.
//! - Other reparse points, such as files that a cloud provider keeps online, hold their own data,
//!   which only a driver can read. They are opened again without the flag, and the second handle
//!   must refer to the same file.
//! - A name that opens a file with another long name is a short name (`SECRET~1`) and is refused.

#![expect(
    unsafe_code,
    reason = "wraps NtCreateFile and the calls that read and set information of a handle"
)]

use std::{
    ffi::c_void,
    fs::{File, OpenOptions},
    io,
    mem::offset_of,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr,
    sync::OnceLock,
};

use oms_platform_user::private::OwnerOnlyDescriptor;
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
            FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_RENAME_INFORMATION_0,
            FILE_SYNCHRONOUS_IO_NONALERT, FileRenameInformation, FileRenameInformationEx,
            NTCREATEFILE_CREATE_DISPOSITION, NTCREATEFILE_CREATE_OPTIONS, NtCreateFile,
            NtSetInformationFile,
        },
    },
    Win32::{
        Foundation::{
            ERROR_CANT_ACCESS_FILE, ERROR_HANDLE_EOF, ERROR_MORE_DATA, ERROR_NO_MORE_FILES, HANDLE,
            OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, STATUS_SUCCESS, UNICODE_STRING,
        },
        Storage::FileSystem::{
            DELETE, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_DISPOSITION_FLAG_DELETE,
            FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
            FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_FULL_DIR_INFO, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, FILE_ID_INFO, FILE_INFO_BY_HANDLE_CLASS, FILE_LIST_DIRECTORY,
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, FILE_STANDARD_INFO, FILE_STREAM_INFO, FILE_TRAVERSE, FILE_TYPE_DISK,
            FileAttributeTagInfo, FileDispositionInfo, FileDispositionInfoEx,
            FileFullDirectoryInfo, FileFullDirectoryRestartInfo, FileIdInfo, FileStandardInfo,
            FileStreamInfo, GetFileInformationByHandleEx, GetFileType, GetFinalPathNameByHandleW,
            GetVolumeInformationByHandleW, SYNCHRONIZE, SetFileInformationByHandle,
            VOLUME_NAME_NONE,
        },
        System::{
            IO::IO_STATUS_BLOCK,
            SystemServices::{
                FILE_NAMED_STREAMS, IO_REPARSE_TAG_AF_UNIX, IO_REPARSE_TAG_APPEXECLINK,
                IO_REPARSE_TAG_NFS,
            },
        },
    },
};

use super::StatInfo;
use crate::{
    error::FsSafeError,
    names::{fits_short_name, name_key},
    root::{DirEntryInfo, EntryKind},
};

/// Other programs may read, change, rename and delete what is open here, as on Unix.
const SHARE_ALL: FILE_SHARE_MODE = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// Access that listing a directory and opening its entries needs.
const DIRECTORY_ACCESS: FILE_ACCESS_RIGHTS =
    FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

const STAT_ACCESS: FILE_ACCESS_RIGHTS = FILE_READ_ATTRIBUTES | SYNCHRONIZE;

/// Bit of a reparse tag that says that the entry stands for another file.
const NAME_SURROGATE: u32 = 0x2000_0000;

/// Flags for `NtSetInformationFile(..., FileRenameInformationEx)`.
const FILE_RENAME_FLAG_REPLACE_IF_EXISTS: u32 = 0x0000_0001;
const FILE_RENAME_FLAG_POSIX_SEMANTICS: u32 = 0x0000_0002;
const FILE_RENAME_FLAG_IGNORE_READONLY_ATTRIBUTE: u32 = 0x0000_0040;

/// Tags of the special files of WSL: FIFO, character device and block device.
const IO_REPARSE_TAG_LX_FIFO: u32 = 0x8000_0024;
const IO_REPARSE_TAG_LX_CHR: u32 = 0x8000_0025;
const IO_REPARSE_TAG_LX_BLK: u32 = 0x8000_0026;

/// Size of the buffer for directory entries, in `u64`.
const LISTING_BUFFER_LEN: usize = 8 * 1024;
/// First and largest size of the buffer for the streams of one file, in `u64`.
const STREAM_BUFFER_LEN: usize = 512;
const MAX_STREAM_BUFFER_LEN: usize = 512 * 1024;

/// An open directory.
#[derive(Debug)]
pub(crate) struct DirHandle {
    handle: OwnedHandle,
}

impl DirHandle {
    /// Opens the directory at `root_dir`. Fails if `root_dir` itself is a link.
    pub(crate) fn open_root(root_dir: &Path) -> Result<Self, FsSafeError> {
        let display = root_dir.display().to_string();
        let open = |flags| {
            OpenOptions::new()
                .access_mode(DIRECTORY_ACCESS)
                .share_mode(SHARE_ALL)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | flags)
                .open(root_dir)
                .map(OwnedHandle::from)
                .map_err(|error| map_error(error, &display, "open_root"))
        };
        let entry = open(FILE_FLAG_OPEN_REPARSE_POINT)?;
        // SAFETY: the handle is open for the whole call.
        if unsafe { GetFileType(raw(&entry)) } != FILE_TYPE_DISK {
            return Err(FsSafeError::NotADirectory { path: display });
        }
        let (handle, stat) = resolve_reparse_point(entry, &display, || open(0))?;
        into_directory(handle, stat, &display)
    }

    /// Creates the directory `root_dir` for the current user only. Its parent must exist.
    pub(crate) fn create_root(root_dir: &Path) -> Result<(), FsSafeError> {
        let display = root_dir.display().to_string();
        let (Some(parent), Some(name)) = (root_dir.parent(), root_dir.file_name()) else {
            return Err(FsSafeError::AlreadyExists { path: display });
        };
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        // The parent may be reached through links, as with `mkdir(2)`.
        let parent = OpenOptions::new()
            .access_mode(DIRECTORY_ACCESS)
            .share_mode(SHARE_ALL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(parent)
            .map_err(|error| map_error(error, &display, "mkdir"))?;
        let name = name.to_str().ok_or_else(|| FsSafeError::InvalidPath {
            path: display.clone(),
            reason: "path is not valid Unicode".to_owned(),
        })?;
        Self {
            handle: parent.into(),
        }
        .create_dir(name, &display)
        .map(drop)
    }

    /// Removes the empty directory `root_dir`.
    pub(crate) fn remove_root(root_dir: &Path) -> io::Result<()> {
        std::fs::remove_dir(root_dir)
    }

    /// Opens the directory `name`.
    pub(crate) fn open_dir(&self, name: &str, full_path: &str) -> Result<Self, FsSafeError> {
        let (handle, stat) = self.open_entry(name, DIRECTORY_ACCESS, full_path)?;
        into_directory(handle, stat, full_path)
    }

    /// Opens the regular file `name` for reading, and returns it with its size.
    pub(crate) fn open_file(
        &self,
        name: &str,
        full_path: &str,
    ) -> Result<(File, u64), FsSafeError> {
        let (handle, stat) = self.open_entry(name, FILE_GENERIC_READ, full_path)?;
        if stat.kind != EntryKind::File {
            return Err(FsSafeError::NotARegularFile {
                path: full_path.to_owned(),
                kind: stat.kind_label.to_owned(),
            });
        }
        Ok((File::from(handle), stat.size_bytes))
    }

    /// Creates and opens the directory `name` for the current user only.
    pub(crate) fn create_dir(&self, name: &str, full_path: &str) -> Result<Self, FsSafeError> {
        static DESCRIPTOR: OnceLock<OwnerOnlyDescriptor> = OnceLock::new();
        self.create(
            name,
            DIRECTORY_ACCESS,
            FILE_DIRECTORY_FILE,
            descriptor(&DESCRIPTOR, OwnerOnlyDescriptor::new_directory),
        )
        .map(|handle| Self { handle })
        .map_err(|error| map_error(error, full_path, "create directory"))
    }

    /// Creates the file `name` for the current user only and opens it for writing. Never opens a
    /// file that exists (`FILE_CREATE`). Windows has no executable files as such.
    pub(crate) fn create_file(
        &self,
        name: &str,
        _executable: bool,
        full_path: &str,
    ) -> Result<File, FsSafeError> {
        static DESCRIPTOR: OnceLock<OwnerOnlyDescriptor> = OnceLock::new();
        self.create(
            name,
            FILE_GENERIC_WRITE,
            FILE_NON_DIRECTORY_FILE,
            descriptor(&DESCRIPTOR, OwnerOnlyDescriptor::new_file),
        )
        .map(File::from)
        .map_err(|error| map_error(error, full_path, "create file"))
    }

    /// Looks at the entry `name` without reading its data.
    pub(crate) fn stat(&self, name: &str, full_path: &str) -> Result<StatInfo, FsSafeError> {
        let handle = self
            .open(name, STAT_ACCESS, FILE_OPEN_REPARSE_POINT)
            .map_err(|error| map_error(error, full_path, "open"))?;
        check_long_name(&handle, name, full_path)?;
        let (attributes, tag) = attributes_and_tag(&handle, full_path)?;
        stat_info(&handle, attributes, tag, full_path)
    }

    /// Opens this directory again, for [`Self::into_entries`].
    pub(crate) fn reopen(&self, full_path: &str) -> Result<Self, FsSafeError> {
        // An empty name opens the directory of the handle itself.
        self.open_dir("", full_path)
    }

    /// Lists at most `max_entries` entries, sorted by name, and whether there are more.
    pub(crate) fn into_entries(
        self,
        max_entries: usize,
        full_path: &str,
    ) -> Result<(Vec<DirEntryInfo>, bool), FsSafeError> {
        let mut buffer = vec![0_u64; LISTING_BUFFER_LEN];
        let mut class = FileFullDirectoryRestartInfo;
        let mut entries = Vec::new();
        let mut truncated = false;
        'listing: loop {
            match query(&self.handle, class, &mut buffer) {
                Ok(()) => {}
                Err(error) if is_code(&error, ERROR_NO_MORE_FILES) => break,
                Err(error) => return Err(map_error(error, full_path, "list directory")),
            }
            class = FileFullDirectoryInfo;
            for record in Records::new(bytes_of(&buffer)) {
                let entry = RawEntry::parse(record).ok_or_else(|| malformed(full_path))?;
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                if entries.len() >= max_entries {
                    truncated = true;
                    break 'listing;
                }
                match self.describe(entry, full_path) {
                    // Another program removed the entry after it was listed.
                    Err(FsSafeError::NotFound { .. }) => {}
                    described => entries.push(described?),
                }
            }
        }
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        Ok((entries, truncated))
    }

    /// Named data streams of the entry `name`, or of this directory.
    pub(crate) fn alternate_streams(
        &self,
        name: Option<&str>,
        full_path: &str,
    ) -> Result<Vec<String>, FsSafeError> {
        let opened = name
            .map(|name| self.open_entry(name, STAT_ACCESS, full_path))
            .transpose()?;
        let handle = opened.as_ref().map_or(&self.handle, |(handle, _)| handle);
        named_streams(handle).map_err(|error| map_error(error, full_path, "list streams"))
    }

    /// Creates and opens the directory `name` for workspace writes, inheriting the parent ACL.
    pub(crate) fn create_dir_workspace(
        &self,
        name: &str,
        full_path: &str,
    ) -> Result<Self, FsSafeError> {
        nt_create_file(
            &self.handle,
            name,
            DIRECTORY_ACCESS,
            FILE_CREATE,
            FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
            None,
        )
        .map(|handle| Self { handle })
        .map_err(|error| map_error(error, full_path, "create directory"))
    }

    /// Creates a unique sibling temporary file (`FILE_CREATE`) for atomic workspace writes.
    pub(crate) fn create_temp_file_for_write(
        &self,
        name: &str,
        _unix_mode: Option<u32>,
        full_path: &str,
    ) -> Result<File, FsSafeError> {
        nt_create_file(
            &self.handle,
            name,
            FILE_GENERIC_WRITE | DELETE,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
            None,
        )
        .map(File::from)
        .map_err(|error| map_error(error, full_path, "create temporary file"))
    }

    /// Atomically renames `old_name` beneath this directory to `new_name` beneath `dest_dir`
    /// using handle-relative `NtSetInformationFile(FileRenameInformationEx)` (no path joining).
    pub(crate) fn rename_entry(
        &self,
        old_name: &str,
        dest_dir: &Self,
        new_name: &str,
        replace_existing: bool,
        old_full_path: &str,
        new_full_path: &str,
    ) -> Result<(), FsSafeError> {
        if new_name.contains(['\\', '/', ':', '\0']) {
            return Err(FsSafeError::InvalidPath {
                path: new_full_path.to_owned(),
                reason: "rename target must be a single path component".to_owned(),
            });
        }
        let handle = self
            .open(
                old_name,
                DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_OPEN_REPARSE_POINT | FILE_NON_DIRECTORY_FILE,
            )
            .map_err(|error| map_error(error, old_full_path, "open for rename"))?;
        check_long_name(&handle, old_name, old_full_path)?;

        let name_units: Vec<u16> = new_name.encode_utf16().collect();
        let name_byte_len = u32::try_from(size_of_val(name_units.as_slice())).map_err(|_| {
            FsSafeError::InvalidPath {
                path: new_full_path.to_owned(),
                reason: "rename target name is too long".to_owned(),
            }
        })?;
        let header_prefix = offset_of!(FILE_RENAME_INFORMATION, FileName);
        let total_bytes = header_prefix
            .checked_add(usize::try_from(name_byte_len).unwrap_or(usize::MAX))
            .ok_or_else(|| FsSafeError::InvalidPath {
                path: new_full_path.to_owned(),
                reason: "rename buffer length overflow".to_owned(),
            })?;
        let total_u32 = u32::try_from(total_bytes).map_err(|_| FsSafeError::InvalidPath {
            path: new_full_path.to_owned(),
            reason: "rename buffer exceeds u32".to_owned(),
        })?;

        let word_count = total_bytes
            .max(size_of::<FILE_RENAME_INFORMATION>())
            .div_ceil(size_of::<u64>());
        let mut buffer = vec![0_u64; word_count];

        let ex_flags = FILE_RENAME_FLAG_POSIX_SEMANTICS
            | if replace_existing {
                FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_IGNORE_READONLY_ATTRIBUTE
            } else {
                0
            };

        let run_rename =
            |buf: &mut [u64], anon: FILE_RENAME_INFORMATION_0, class| -> io::Result<()> {
                let header = FILE_RENAME_INFORMATION {
                    Anonymous: anon,
                    RootDirectory: raw(&dest_dir.handle),
                    FileNameLength: name_byte_len,
                    FileName: [0],
                };
                // SAFETY: `buf` is `u64`-aligned and sized to at least `max(size_of::<FILE_RENAME_INFORMATION>(), total_bytes)`.
                unsafe {
                    ptr::write(buf.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>(), header);
                    let name_dst = buf
                        .as_mut_ptr()
                        .cast::<u16>()
                        .add(header_prefix / size_of::<u16>());
                    ptr::copy_nonoverlapping(name_units.as_ptr(), name_dst, name_units.len());
                }
                let mut status_block = IO_STATUS_BLOCK::default();
                // SAFETY: `handle` and `dest_dir.handle` stay open for the entire call, and `buf`
                // holds a valid `FILE_RENAME_INFORMATION` payload of `total_u32` bytes.
                let status = unsafe {
                    NtSetInformationFile(
                        raw(&handle),
                        &raw mut status_block,
                        buf.as_ptr().cast(),
                        total_u32,
                        class,
                    )
                };
                if status == STATUS_SUCCESS {
                    Ok(())
                } else {
                    // SAFETY: `RtlNtStatusToDosError` translates an NTSTATUS integer without side effects.
                    let code = unsafe { RtlNtStatusToDosError(status) };
                    Err(io::Error::from_raw_os_error(code.cast_signed()))
                }
            };

        run_rename(
            &mut buffer,
            FILE_RENAME_INFORMATION_0 { Flags: ex_flags },
            FileRenameInformationEx,
        )
        .or_else(|_| {
            run_rename(
                &mut buffer,
                FILE_RENAME_INFORMATION_0 {
                    ReplaceIfExists: replace_existing,
                },
                FileRenameInformation,
            )
        })
        .map_err(|error| map_error(error, new_full_path, "rename"))
    }

    /// Removes the regular file `name`, mapping OS errors into [`FsSafeError`].
    pub(crate) fn remove_file_checked(
        &self,
        name: &str,
        full_path: &str,
    ) -> Result<(), FsSafeError> {
        self.remove(name, false)
            .map_err(|error| map_error(error, full_path, "remove file"))
    }

    /// No-op on Windows (NTFS metadata operations are journaled by the filesystem).
    #[expect(
        clippy::unused_self,
        reason = "Unix calls fsync on the directory handle"
    )]
    pub(crate) fn sync_dir_best_effort(&self) {}

    /// Removes the file or the empty directory `name`.
    pub(crate) fn remove(&self, name: &str, is_dir: bool) -> io::Result<()> {
        let kind = if is_dir {
            FILE_DIRECTORY_FILE
        } else {
            FILE_NON_DIRECTORY_FILE
        };
        let handle = self.open(
            name,
            DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_OPEN_REPARSE_POINT | kind,
        )?;
        // The name is free at once, even if another program still has the file open.
        let posix = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_FLAG_DELETE
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        };
        // SAFETY: `FILE_DISPOSITION_INFO_EX` is the structure of this information class.
        unsafe { set_information(&handle, FileDispositionInfoEx, &posix) }.or_else(|_| {
            // FAT and some network file systems do not know the call above.
            let plain = FILE_DISPOSITION_INFO { DeleteFile: true };
            // SAFETY: `FILE_DISPOSITION_INFO` is the structure of this information class.
            unsafe { set_information(&handle, FileDispositionInfo, &plain) }
        })
    }

    /// Opens the existing entry `name` itself, or this directory again if `name` is empty.
    fn open_entry(
        &self,
        name: &str,
        access: FILE_ACCESS_RIGHTS,
        full_path: &str,
    ) -> Result<(OwnedHandle, StatInfo), FsSafeError> {
        let open = |options| {
            self.open(name, access, options)
                .map_err(|error| map_error(error, full_path, "open"))
        };
        let entry = open(FILE_OPEN_REPARSE_POINT)?;
        check_long_name(&entry, name, full_path)?;
        resolve_reparse_point(entry, full_path, || open(0))
    }

    fn open(
        &self,
        name: &str,
        access: FILE_ACCESS_RIGHTS,
        options: NTCREATEFILE_CREATE_OPTIONS,
    ) -> io::Result<OwnedHandle> {
        nt_create_file(&self.handle, name, access, FILE_OPEN, options, None)
    }

    fn create(
        &self,
        name: &str,
        access: FILE_ACCESS_RIGHTS,
        kind: NTCREATEFILE_CREATE_OPTIONS,
        security: io::Result<&OwnerOnlyDescriptor>,
    ) -> io::Result<OwnedHandle> {
        nt_create_file(
            &self.handle,
            name,
            access,
            FILE_CREATE,
            kind | FILE_OPEN_REPARSE_POINT,
            Some(security?),
        )
    }

    fn describe(&self, entry: RawEntry, full_path: &str) -> Result<DirEntryInfo, FsSafeError> {
        let is_reparse_point = entry.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
        let (kind, size_bytes) = if is_reparse_point && entry.tag == 0 {
            // Not every file system fills in the tag.
            let label = if full_path.is_empty() {
                entry.name.clone()
            } else {
                format!("{full_path}/{}", entry.name)
            };
            let stat = self.stat(&entry.name, &label)?;
            (stat.kind, stat.size_bytes)
        } else {
            (classify(entry.attributes, entry.tag).0, entry.size_bytes)
        };
        Ok(DirEntryInfo {
            name: entry.name,
            kind,
            size_bytes: (kind == EntryKind::File).then_some(size_bytes),
        })
    }
}

fn into_directory(
    handle: OwnedHandle,
    stat: StatInfo,
    full_path: &str,
) -> Result<DirHandle, FsSafeError> {
    if stat.kind == EntryKind::Directory {
        Ok(DirHandle { handle })
    } else {
        Err(FsSafeError::NotADirectory {
            path: full_path.to_owned(),
        })
    }
}

/// Refuses a link, and turns the handle of a reparse point that holds its own data into one that
/// can read the data. `open_data` opens the same name without `FILE_OPEN_REPARSE_POINT`.
fn resolve_reparse_point(
    entry: OwnedHandle,
    full_path: &str,
    open_data: impl FnOnce() -> Result<OwnedHandle, FsSafeError>,
) -> Result<(OwnedHandle, StatInfo), FsSafeError> {
    let (attributes, tag) = attributes_and_tag(&entry, full_path)?;
    let stat = stat_info(&entry, attributes, tag, full_path)?;
    if stat.kind == EntryKind::Symlink {
        return Err(FsSafeError::SymlinkBlocked {
            path: full_path.to_owned(),
        });
    }
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 || stat.kind == EntryKind::Other {
        return Ok((entry, stat));
    }
    let data = match open_data() {
        // No driver on this computer handles the tag.
        Err(FsSafeError::Io { source, .. }) if is_code(&source, ERROR_CANT_ACCESS_FILE) => {
            let other = StatInfo {
                kind: EntryKind::Other,
                kind_label: "special",
                size_bytes: 0,
                unix_mode: None,
            };
            return Ok((entry, other));
        }
        opened => opened?,
    };
    // The name may have been replaced by a link in between, or the driver may redirect it.
    let map = |error| map_error(error, full_path, "identify");
    if file_id(&entry).map_err(map)? != file_id(&data).map_err(map)? {
        return Err(FsSafeError::SymlinkBlocked {
            path: full_path.to_owned(),
        });
    }
    let stat = StatInfo {
        size_bytes: size_of_file(&data).map_err(map)?,
        ..stat
    };
    Ok((data, stat))
}

fn stat_info(
    handle: &OwnedHandle,
    attributes: u32,
    tag: u32,
    full_path: &str,
) -> Result<StatInfo, FsSafeError> {
    let (kind, kind_label) = classify(attributes, tag);
    let size_bytes = if kind == EntryKind::File {
        size_of_file(handle).map_err(|error| map_error(error, full_path, "stat"))?
    } else {
        0
    };
    Ok(StatInfo {
        kind,
        kind_label,
        size_bytes,
        unix_mode: None,
    })
}

fn classify(attributes: u32, tag: u32) -> (EntryKind, &'static str) {
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        if tag & NAME_SURROGATE != 0 {
            return (EntryKind::Symlink, "symlink");
        }
        if matches!(
            tag,
            IO_REPARSE_TAG_AF_UNIX
                | IO_REPARSE_TAG_APPEXECLINK
                | IO_REPARSE_TAG_NFS
                | IO_REPARSE_TAG_LX_FIFO
                | IO_REPARSE_TAG_LX_CHR
                | IO_REPARSE_TAG_LX_BLK
        ) {
            return (EntryKind::Other, "special");
        }
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        (EntryKind::Directory, "directory")
    } else {
        (EntryKind::File, "regular_file")
    }
}

/// Fails if `name` is only an alias of the opened entry, such as `SECRET~1` for `secrets`.
fn check_long_name(handle: &OwnedHandle, name: &str, full_path: &str) -> Result<(), FsSafeError> {
    if name.is_empty() || !fits_short_name(name) {
        return Ok(());
    }
    let is_long_name = match long_name(handle) {
        Ok(long_name) => name_key(&long_name) == name_key(name),
        // Some drivers cannot tell the name. The short names that Windows makes have a `~`.
        Err(_) => !name.contains('~'),
    };
    if is_long_name {
        Ok(())
    } else {
        Err(FsSafeError::PathEscape {
            path: full_path.to_owned(),
        })
    }
}

/// The name of the opened entry as its directory lists it.
fn long_name(handle: &OwnedHandle) -> io::Result<String> {
    let mut path = vec![0_u16; 512];
    loop {
        let capacity = u32::try_from(path.len()).map_err(io::Error::other)?;
        // SAFETY: the handle is open, and `path` has room for `capacity` characters.
        let length = unsafe {
            GetFinalPathNameByHandleW(raw(handle), path.as_mut_ptr(), capacity, VOLUME_NAME_NONE)
        };
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        let length = usize::try_from(length).map_err(io::Error::other)?;
        // The length includes the final NUL only if the buffer is too small.
        if let Some(written) = path.get(..length).filter(|_| length < path.len()) {
            let name = written
                .rsplit(|unit| *unit == u16::from(b'\\'))
                .next()
                .unwrap_or(written);
            return String::from_utf16(name).map_err(io::Error::other);
        }
        path.resize(length + 1, 0);
    }
}

fn attributes_and_tag(handle: &OwnedHandle, full_path: &str) -> Result<(u32, u32), FsSafeError> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: `FILE_ATTRIBUTE_TAG_INFO` is the structure of this information class.
    unsafe { get_information(handle, FileAttributeTagInfo, &mut info) }
        .map_err(|error| map_error(error, full_path, "stat"))?;
    Ok((info.FileAttributes, info.ReparseTag))
}

fn size_of_file(handle: &OwnedHandle) -> io::Result<u64> {
    let mut info = FILE_STANDARD_INFO::default();
    // SAFETY: `FILE_STANDARD_INFO` is the structure of this information class.
    unsafe { get_information(handle, FileStandardInfo, &mut info) }?;
    u64::try_from(info.EndOfFile).map_err(io::Error::other)
}

/// Volume and number of a file. No two files on one computer have the same.
fn file_id(handle: &OwnedHandle) -> io::Result<(u64, [u8; 16])> {
    let mut info = FILE_ID_INFO::default();
    // SAFETY: `FILE_ID_INFO` is the structure of this information class.
    unsafe { get_information(handle, FileIdInfo, &mut info) }?;
    Ok((info.VolumeSerialNumber, info.FileId.Identifier))
}

fn named_streams(handle: &OwnedHandle) -> io::Result<Vec<String>> {
    if !volume_has_streams(handle)? {
        return Ok(Vec::new());
    }
    let mut buffer = vec![0_u64; STREAM_BUFFER_LEN];
    loop {
        match query(handle, FileStreamInfo, &mut buffer) {
            Ok(()) => break,
            // A directory without named streams has no stream at all.
            Err(error) if is_code(&error, ERROR_HANDLE_EOF) => return Ok(Vec::new()),
            Err(error)
                if is_code(&error, ERROR_MORE_DATA) && buffer.len() < MAX_STREAM_BUFFER_LEN =>
            {
                buffer = vec![0; buffer.len() * 2];
            }
            Err(error) => return Err(error),
        }
    }
    let mut names = Vec::new();
    for record in Records::new(bytes_of(&buffer)) {
        let name = read_u32(record, offset_of!(FILE_STREAM_INFO, StreamNameLength))
            .and_then(|length| read_name(record, offset_of!(FILE_STREAM_INFO, StreamName), length))
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        // `:name:$DATA`, or `::$DATA` for the content of the file.
        let name = name.strip_prefix(':').unwrap_or(&name);
        let name = name.strip_suffix(":$DATA").unwrap_or(name);
        if !name.is_empty() {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

fn volume_has_streams(handle: &OwnedHandle) -> io::Result<bool> {
    let mut flags = 0;
    // SAFETY: the handle is open, `flags` is writable, and the other results are optional.
    let done = unsafe {
        GetVolumeInformationByHandleW(
            raw(handle),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut flags,
            ptr::null_mut(),
            0,
        )
    };
    check(done)?;
    Ok(flags & FILE_NAMED_STREAMS != 0)
}

/// One record of a directory listing.
struct RawEntry {
    name: String,
    attributes: u32,
    /// The reparse tag, which Windows returns in place of the size of the extended attributes.
    tag: u32,
    size_bytes: u64,
}

impl RawEntry {
    fn parse(record: &[u8]) -> Option<Self> {
        let length = read_u32(record, offset_of!(FILE_FULL_DIR_INFO, FileNameLength))?;
        let size = record
            .get(offset_of!(FILE_FULL_DIR_INFO, EndOfFile)..)?
            .first_chunk()?;
        Some(Self {
            name: read_name(record, offset_of!(FILE_FULL_DIR_INFO, FileName), length)?,
            attributes: read_u32(record, offset_of!(FILE_FULL_DIR_INFO, FileAttributes))?,
            tag: read_u32(record, offset_of!(FILE_FULL_DIR_INFO, EaSize))?,
            size_bytes: u64::from_ne_bytes(*size),
        })
    }
}

/// The records of a buffer. Each one starts with the distance to the next one, 0 in the last.
struct Records<'a> {
    rest: Option<&'a [u8]>,
}

impl<'a> Records<'a> {
    fn new(buffer: &'a [u8]) -> Self {
        Self { rest: Some(buffer) }
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let record = self.rest.take()?;
        self.rest = match read_u32(record, 0) {
            None | Some(0) => None,
            Some(distance) => usize::try_from(distance)
                .ok()
                .and_then(|distance| record.get(distance..)),
        };
        Some(record)
    }
}

fn read_u32(record: &[u8], offset: usize) -> Option<u32> {
    record
        .get(offset..)?
        .first_chunk()
        .map(|bytes| u32::from_ne_bytes(*bytes))
}

/// A name of `length` bytes. As on Unix, a part that is not Unicode is replaced: such a name can
/// be seen but not opened.
fn read_name(record: &[u8], offset: usize, length: u32) -> Option<String> {
    let bytes = record.get(offset..)?.get(..usize::try_from(length).ok()?)?;
    let (units, _) = bytes.as_chunks();
    let units: Vec<u16> = units.iter().map(|unit| u16::from_ne_bytes(*unit)).collect();
    Some(String::from_utf16_lossy(&units))
}

fn malformed(full_path: &str) -> FsSafeError {
    FsSafeError::Io {
        context: format!("list directory '{full_path}'"),
        source: io::ErrorKind::InvalidData.into(),
    }
}

/// The descriptor of the current user, made once.
fn descriptor(
    cell: &'static OnceLock<OwnerOnlyDescriptor>,
    make: fn() -> io::Result<OwnerOnlyDescriptor>,
) -> io::Result<&'static OwnerOnlyDescriptor> {
    if let Some(descriptor) = cell.get() {
        return Ok(descriptor);
    }
    let descriptor = make()?;
    Ok(cell.get_or_init(|| descriptor))
}

/// Opens or creates `name`, which must be a single component, directly in `parent`.
fn nt_create_file(
    parent: &OwnedHandle,
    name: &str,
    access: FILE_ACCESS_RIGHTS,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    options: NTCREATEFILE_CREATE_OPTIONS,
    security: Option<&OwnerOnlyDescriptor>,
) -> io::Result<OwnedHandle> {
    // A separator would open more than one component, and a colon a data stream.
    if name.contains(['\\', '/', ':', '\0']) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut name: Vec<u16> = name.encode_utf16().collect();
    let length = u16::try_from(size_of_val(name.as_slice()))
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidFilename))?;
    let object_name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: name.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>()
            .try_into()
            .map_err(io::Error::other)?,
        RootDirectory: raw(parent),
        ObjectName: &raw const object_name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: security.map_or(ptr::null(), |security| security.as_ptr().cast()),
        SecurityQualityOfService: ptr::null(),
    };
    let mut handle: HANDLE = ptr::null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: `attributes` points to `object_name`, `name`, the open handle of `parent` and the
    // security descriptor, which all live until the call returns. The results are writable, and
    // the optional size and attribute list are absent.
    let status = unsafe {
        NtCreateFile(
            &raw mut handle,
            access,
            &raw const attributes,
            &raw mut status_block,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            SHARE_ALL,
            disposition,
            options | FILE_SYNCHRONOUS_IO_NONALERT,
            ptr::null(),
            0,
        )
    };
    if status != STATUS_SUCCESS {
        // SAFETY: the function only translates a number.
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(code.cast_signed()));
    }
    // SAFETY: the call succeeded, so `handle` is a new handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Fills `buffer` with records of a variable length.
fn query(
    handle: &OwnedHandle,
    class: FILE_INFO_BY_HANDLE_CLASS,
    buffer: &mut [u64],
) -> io::Result<()> {
    let size = u32::try_from(size_of_val(buffer)).map_err(io::Error::other)?;
    // SAFETY: the handle is open, and `buffer` is writable for `size` bytes and aligned for every
    // information class.
    check(unsafe {
        GetFileInformationByHandleEx(raw(handle), class, buffer.as_mut_ptr().cast(), size)
    })
}

/// Reads the information `class` of a handle.
///
/// # Safety
///
/// `T` must be the structure that Windows documents for `class`.
unsafe fn get_information<T>(
    handle: &OwnedHandle,
    class: FILE_INFO_BY_HANDLE_CLASS,
    info: &mut T,
) -> io::Result<()> {
    let size = u32::try_from(size_of::<T>()).map_err(io::Error::other)?;
    let info: *mut c_void = ptr::from_mut(info).cast();
    // SAFETY: the handle is open, and `info` is a writable structure of `size` bytes that fits
    // `class`, as the caller promises.
    check(unsafe { GetFileInformationByHandleEx(raw(handle), class, info, size) })
}

/// Sets the information `class` of a handle.
///
/// # Safety
///
/// `T` must be the structure that Windows documents for `class`.
unsafe fn set_information<T>(
    handle: &OwnedHandle,
    class: FILE_INFO_BY_HANDLE_CLASS,
    info: &T,
) -> io::Result<()> {
    let size = u32::try_from(size_of::<T>()).map_err(io::Error::other)?;
    let info: *const c_void = ptr::from_ref(info).cast();
    // SAFETY: the handle is open, and `info` is a structure of `size` bytes that fits `class`, as
    // the caller promises.
    check(unsafe { SetFileInformationByHandle(raw(handle), class, info, size) })
}

fn bytes_of(buffer: &[u64]) -> &[u8] {
    // SAFETY: the bytes of initialized integers can be read as `u8`, which has no alignment, and
    // the result borrows `buffer`.
    unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast(), size_of_val(buffer)) }
}

fn raw(handle: &OwnedHandle) -> HANDLE {
    handle.as_raw_handle()
}

fn check(result: windows_sys::core::BOOL) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn is_code(error: &io::Error, code: u32) -> bool {
    error.raw_os_error() == Some(code.cast_signed())
}

fn map_error(error: io::Error, path: &str, context: &str) -> FsSafeError {
    let path = path.to_owned();
    match error.kind() {
        io::ErrorKind::NotFound => FsSafeError::NotFound { path },
        io::ErrorKind::AlreadyExists => FsSafeError::AlreadyExists { path },
        io::ErrorKind::PermissionDenied => FsSafeError::PermissionDenied { path },
        io::ErrorKind::NotADirectory => FsSafeError::NotADirectory { path },
        _ => FsSafeError::Io {
            context: format!("{context} '{path}'"),
            source: error,
        },
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::System::SystemServices::{
        IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_CLOUD_6, IO_REPARSE_TAG_DEDUP,
        IO_REPARSE_TAG_GLOBAL_REPARSE, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_ONEDRIVE,
        IO_REPARSE_TAG_SYMLINK,
    };

    use super::*;

    #[test]
    fn only_reparse_points_that_stand_for_another_file_are_links() {
        const IO_REPARSE_TAG_LX_SYMLINK: u32 = 0xa000_001d;
        let link = FILE_ATTRIBUTE_REPARSE_POINT;
        for tag in [
            IO_REPARSE_TAG_SYMLINK,
            IO_REPARSE_TAG_MOUNT_POINT,
            IO_REPARSE_TAG_LX_SYMLINK,
            IO_REPARSE_TAG_GLOBAL_REPARSE,
        ] {
            for attributes in [link, link | FILE_ATTRIBUTE_DIRECTORY] {
                assert_eq!(classify(attributes, tag).0, EntryKind::Symlink, "{tag:x}");
            }
        }
        for tag in [
            IO_REPARSE_TAG_CLOUD,
            IO_REPARSE_TAG_CLOUD_6,
            IO_REPARSE_TAG_ONEDRIVE,
            IO_REPARSE_TAG_DEDUP,
        ] {
            assert_eq!(classify(link, tag).0, EntryKind::File, "{tag:x}");
            assert_eq!(
                classify(link | FILE_ATTRIBUTE_DIRECTORY, tag).0,
                EntryKind::Directory,
                "{tag:x}"
            );
        }
        for tag in [IO_REPARSE_TAG_AF_UNIX, IO_REPARSE_TAG_LX_FIFO] {
            assert_eq!(classify(link, tag).0, EntryKind::Other, "{tag:x}");
        }
        // Without the attribute the field holds the size of the extended attributes.
        assert_eq!(classify(0, NAME_SURROGATE).0, EntryKind::File);
    }

    #[test]
    fn a_name_of_several_components_is_not_opened() {
        let dir = DirHandle::open_root(&std::env::temp_dir()).unwrap();
        for name in [r"a\b", r"..\a", "a/b", "a:b"] {
            let error = dir
                .open(name, STAT_ACCESS, FILE_OPEN_REPARSE_POINT)
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name}");
        }
    }
}
