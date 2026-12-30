//! Descriptor-relative Windows download staging and atomic publication.

#![expect(
    unsafe_code,
    reason = "wraps NtCreateFile, NtSetInformationFile, and handle metadata queries"
)]

use std::{
    ffi::{OsStr, c_void},
    fs::{File, OpenOptions},
    io,
    mem::{offset_of, size_of, size_of_val},
    os::windows::{
        ffi::OsStrExt as _,
        fs::OpenOptionsExt as _,
        io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr,
};

use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_CREATE, FILE_INFORMATION_CLASS, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
            FILE_OPEN_REPARSE_POINT, FILE_RENAME_IGNORE_READONLY_ATTRIBUTE,
            FILE_RENAME_INFORMATION, FILE_RENAME_INFORMATION_0, FILE_RENAME_POSIX_SEMANTICS,
            FILE_RENAME_REPLACE_IF_EXISTS, FILE_SYNCHRONOUS_IO_NONALERT, FileRenameInformation,
            FileRenameInformationEx, NTCREATEFILE_CREATE_DISPOSITION, NTCREATEFILE_CREATE_OPTIONS,
            NtCreateFile, NtSetInformationFile,
        },
    },
    Win32::{
        Foundation::{
            HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, UNICODE_STRING,
        },
        Storage::FileSystem::{
            DELETE, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_INFO,
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, FILE_TRAVERSE, FileAttributeTagInfo, FileIdInfo,
            GetFileInformationByHandleEx, SYNCHRONIZE,
        },
        System::IO::IO_STATUS_BLOCK,
    },
};

use crate::private::OwnerOnlyDescriptor;

const SHARE_ALL: FILE_SHARE_MODE = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
const DIRECTORY_ACCESS: FILE_ACCESS_RIGHTS = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
const STAGING_ACCESS: FILE_ACCESS_RIGHTS =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE;
const MAX_NAME_UNITS: usize = 255;

/// A final download parent reached through and retained with stable handles for every component
/// below the filesystem or current-directory anchor.
pub(crate) struct PinnedDownloadParent {
    anchor_path: PathBuf,
    segments: Box<[Box<OsStr>]>,
    handles: Box<[OwnedHandle]>,
}

impl PinnedDownloadParent {
    /// Pins every component of the destination root and relative parent chain without following a
    /// reparse point.
    pub(crate) fn open(root_path: &Path, segments: &[std::ffi::OsString]) -> io::Result<Self> {
        let (anchor_path, mut pinned_segments) = anchor_and_components(root_path)?;
        pinned_segments.extend(
            segments
                .iter()
                .map(|segment| segment.clone().into_boxed_os_str()),
        );

        let anchor = open_anchor(&anchor_path)?;
        require_plain_directory(&anchor)?;
        let mut handles = Vec::with_capacity(pinned_segments.len().saturating_add(1));
        handles.push(anchor);
        for segment in &pinned_segments {
            let child = open_relative(
                handles
                    .last()
                    .ok_or_else(|| io::Error::other("missing pinned path anchor"))?,
                segment,
                DIRECTORY_ACCESS,
                FILE_OPEN,
                windows_sys::Wdk::Storage::FileSystem::FILE_DIRECTORY_FILE
                    | FILE_OPEN_REPARSE_POINT,
                None,
            )?;
            require_plain_directory(&child)?;
            handles.push(child);
        }
        Ok(Self {
            anchor_path,
            segments: pinned_segments.into_boxed_slice(),
            handles: handles.into_boxed_slice(),
        })
    }

    /// Creates a private staging file relative to the pinned final parent.
    pub(crate) fn create_staging(&self, name: &OsStr) -> io::Result<File> {
        let descriptor = OwnerOnlyDescriptor::new_file()?;
        let handle = open_relative(
            self.parent()?,
            name,
            STAGING_ACCESS,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
            Some(&descriptor),
        )?;
        require_plain_file(&handle)?;
        Ok(File::from(handle))
    }

    /// Opens an existing staging file relative to the pinned final parent.
    pub(crate) fn open_staging(&self, name: &OsStr) -> io::Result<File> {
        let handle = open_relative(
            self.parent()?,
            name,
            STAGING_ACCESS,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
            None,
        )?;
        require_plain_file(&handle)?;
        Ok(File::from(handle))
    }

    /// Whether `name` still identifies `file` beneath the pinned parent.
    pub(crate) fn name_identifies_file(&self, name: &OsStr, file: &File) -> io::Result<bool> {
        let named = match open_relative(
            self.parent()?,
            name,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
            None,
        ) {
            Ok(handle) => handle,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        require_plain_file(&named)?;
        Ok(file_id(file.as_raw_handle())? == file_id(named.as_raw_handle())?)
    }

    /// Deletes `name` only when it still identifies `file`.
    pub(crate) fn remove_staging_if_identical(&self, name: &OsStr, file: &File) -> io::Result<()> {
        if !self.name_identifies_file(name, file)? {
            return Err(path_race(
                "staging name no longer identifies the locked file",
            ));
        }
        let opened = open_relative(
            self.parent()?,
            name,
            DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
            None,
        )?;
        delete_open_file(&opened)
    }

    fn parent(&self) -> io::Result<&OwnedHandle> {
        self.handles
            .last()
            .ok_or_else(|| io::Error::other("missing pinned download parent"))
    }

    fn verify_live_chain(&self) -> io::Result<()> {
        let live_anchor = open_anchor(&self.anchor_path)
            .map_err(|error| path_race_with("download path anchor changed", &error))?;
        require_plain_directory(&live_anchor)
            .map_err(|error| path_race_with("download path anchor is not a directory", &error))?;
        if file_id(live_anchor.as_raw_handle())?
            != file_id(
                self.handles
                    .first()
                    .ok_or_else(|| io::Error::other("missing pinned path anchor"))?
                    .as_raw_handle(),
            )?
        {
            return Err(path_race("download path anchor identity changed"));
        }

        let mut live_parent = live_anchor;
        for (index, segment) in self.segments.iter().enumerate() {
            let live_child = open_relative(
                &live_parent,
                segment,
                DIRECTORY_ACCESS,
                FILE_OPEN,
                windows_sys::Wdk::Storage::FileSystem::FILE_DIRECTORY_FILE
                    | FILE_OPEN_REPARSE_POINT,
                None,
            )
            .map_err(|error| path_race_with("download parent component changed", &error))?;
            require_plain_directory(&live_child).map_err(|error| {
                path_race_with("download parent component became a reparse point", &error)
            })?;
            let expected = self
                .handles
                .get(index.saturating_add(1))
                .ok_or_else(|| io::Error::other("missing pinned parent component"))?;
            if file_id(live_child.as_raw_handle())? != file_id(expected.as_raw_handle())? {
                return Err(path_race("download parent component identity changed"));
            }
            live_parent = live_child;
        }
        Ok(())
    }
}

/// Boundary callbacks used only by Windows adversarial regression tests.
pub(crate) trait PublicationBoundaryHooks {
    fn after_validation(&mut self) {}
}

struct NoopHooks;
impl PublicationBoundaryHooks for NoopHooks {}

/// Publishes the exact verified open staging handle into the pinned final parent.
pub(crate) fn publish_verified(
    parent: &PinnedDownloadParent,
    file: &File,
    staged_name: &OsStr,
    target_name: &OsStr,
) -> io::Result<()> {
    publish_verified_with_hooks(parent, file, staged_name, target_name, &mut NoopHooks)
}

pub(crate) fn publish_verified_with_hooks(
    parent: &PinnedDownloadParent,
    file: &File,
    staged_name: &OsStr,
    target_name: &OsStr,
    hooks: &mut impl PublicationBoundaryHooks,
) -> io::Result<()> {
    file.sync_all()?;
    parent.verify_live_chain()?;
    if !parent.name_identifies_file(staged_name, file)? {
        return Err(path_race(
            "staging name no longer identifies the verified file",
        ));
    }
    inspect_target(parent.parent()?, target_name)?;

    hooks.after_validation();

    // Close both validation-to-publication windows deterministically. A later source-name race is
    // harmless because NtSetInformationFile publishes `file`, never a name lookup.
    parent.verify_live_chain()?;
    if !parent.name_identifies_file(staged_name, file)? {
        return Err(path_race(
            "staging file was replaced after publication validation",
        ));
    }
    inspect_target(parent.parent()?, target_name)?;
    rename_open_file(file, parent.parent()?, target_name, true)
}

/// Whether an I/O error denotes a detected path-identity race.
pub(crate) fn is_path_race(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.downcast_ref::<PathRaceError>().is_some())
}

#[derive(Debug)]
struct PathRaceError(String);

impl std::fmt::Display for PathRaceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for PathRaceError {}

fn path_race(message: &str) -> io::Error {
    io::Error::other(PathRaceError(message.to_owned()))
}

fn path_race_with(message: &str, source: &io::Error) -> io::Error {
    path_race(&format!("{message}: {source}"))
}

fn anchor_and_components(path: &Path) -> io::Result<(PathBuf, Vec<Box<OsStr>>)> {
    use std::path::Component;

    let mut components = path.components();
    let mut anchor = PathBuf::new();
    let mut segments = Vec::new();
    match components.next() {
        Some(Component::Prefix(prefix)) => {
            anchor.push(prefix.as_os_str());
            let Some(Component::RootDir) = components.next() else {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "drive-relative Windows download roots cannot be pinned safely",
                ));
            };
            anchor.push(Path::new("\\"));
        }
        Some(Component::RootDir) => anchor.push(Path::new("\\")),
        Some(Component::CurDir) => anchor.push(Path::new(".")),
        Some(Component::Normal(segment)) => {
            anchor.push(Path::new("."));
            segments.push(segment.to_os_string().into_boxed_os_str());
        }
        Some(Component::ParentDir) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Windows download root contains a parent component",
            ));
        }
        None => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Windows download root is empty",
            ));
        }
    }
    for component in components {
        match component {
            Component::Normal(segment) => {
                segments.push(segment.to_os_string().into_boxed_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Windows download root contains an invalid component",
                ));
            }
        }
    }
    Ok((anchor, segments))
}

fn open_anchor(path: &Path) -> io::Result<OwnedHandle> {
    OpenOptions::new()
        .access_mode(DIRECTORY_ACCESS)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map(OwnedHandle::from)
}

fn inspect_target(parent: &OwnedHandle, name: &OsStr) -> io::Result<()> {
    match open_relative(
        parent,
        name,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
        None,
    ) {
        Ok(handle) => require_plain_file(&handle),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn require_plain_directory(handle: &OwnedHandle) -> io::Result<()> {
    let attributes = attributes(handle.as_raw_handle())?;
    if attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is a reparse point or is not a directory",
        ));
    }
    Ok(())
}

fn require_plain_file(handle: &OwnedHandle) -> io::Result<()> {
    let attributes = attributes(handle.as_raw_handle())?;
    if attributes.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is a reparse point or is not a regular file",
        ));
    }
    Ok(())
}

fn attributes(handle: HANDLE) -> io::Result<FILE_ATTRIBUTE_TAG_INFO> {
    let mut information = FILE_ATTRIBUTE_TAG_INFO::default();
    let size = u32::try_from(size_of::<FILE_ATTRIBUTE_TAG_INFO>()).map_err(io::Error::other)?;
    // SAFETY: `information` is writable and `handle` remains open for the call.
    if unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            (&raw mut information).cast(),
            size,
        )
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(information)
    }
}

fn file_id(handle: HANDLE) -> io::Result<(u64, [u8; 16])> {
    let mut information = FILE_ID_INFO::default();
    let size = u32::try_from(size_of::<FILE_ID_INFO>()).map_err(io::Error::other)?;
    // SAFETY: `information` is writable and `handle` remains open for the call.
    if unsafe {
        GetFileInformationByHandleEx(handle, FileIdInfo, (&raw mut information).cast(), size)
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok((
            information.VolumeSerialNumber,
            information.FileId.Identifier,
        ))
    }
}

fn open_relative(
    parent: &OwnedHandle,
    name: &OsStr,
    access: FILE_ACCESS_RIGHTS,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    options: NTCREATEFILE_CREATE_OPTIONS,
    security: Option<&OwnerOnlyDescriptor>,
) -> io::Result<OwnedHandle> {
    let mut name = wide_component(name)?;
    let length = u16::try_from(size_of_val(name.as_slice()))
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidFilename))?;
    let object_name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: name.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).map_err(io::Error::other)?,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &raw const object_name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: security.map_or(ptr::null(), |value| value.as_ptr().cast()),
        SecurityQualityOfService: ptr::null(),
    };
    let mut handle: HANDLE = ptr::null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: all pointers reference live input or writable output for the whole call.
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
    check_status(status)?;
    // SAFETY: NtCreateFile succeeded and returned a new owned handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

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

fn rename_open_file(
    file: &File,
    parent: &OwnedHandle,
    target_name: &OsStr,
    replace_existing: bool,
) -> io::Result<()> {
    let units = wide_component(target_name)?;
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
        directory: parent.as_raw_handle(),
        name_bytes: u32::try_from(size_of_val(units.as_slice())).map_err(io::Error::other)?,
        name,
    };
    match set_name(file, &information, FileRenameInformationEx) {
        Ok(()) => Ok(()),
        Err(extended_error) => {
            information.mode = FILE_RENAME_INFORMATION_0 {
                ReplaceIfExists: replace_existing,
            };
            set_name(file, &information, FileRenameInformation).map_err(|basic_error| {
                if matches!(
                    basic_error.kind(),
                    io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
                ) {
                    io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!(
                            "descriptor-relative atomic rename is unavailable: {extended_error}; {basic_error}"
                        ),
                    )
                } else {
                    basic_error
                }
            })
        }
    }
}

fn set_name(
    file: &File,
    information: &RenameInformation,
    class: FILE_INFORMATION_CLASS,
) -> io::Result<()> {
    let size = u32::try_from(size_of_val(information)).map_err(io::Error::other)?;
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: all handles and buffers remain live for the duration of the call.
    let status = unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            &raw mut status_block,
            ptr::from_ref(information).cast::<c_void>(),
            size,
            class,
        )
    };
    check_status(status)
}

fn delete_open_file(file: &OwnedHandle) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX, FileDispositionInfoEx,
        SetFileInformationByHandle,
    };

    let information = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    let size = u32::try_from(size_of::<FILE_DISPOSITION_INFO_EX>()).map_err(io::Error::other)?;
    // SAFETY: the structure matches the information class and the handle has DELETE access.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            (&raw const information).cast(),
            size,
        )
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn wide_component(name: &OsStr) -> io::Result<Vec<u16>> {
    let units: Vec<u16> = name.encode_wide().collect();
    if units.is_empty()
        || units.len() > MAX_NAME_UNITS
        || units.iter().any(|unit| {
            *unit == 0
                || *unit == u16::from(b'\\')
                || *unit == u16::from(b'/')
                || *unit == u16::from(b':')
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected one non-empty Windows path component",
        ));
    }
    Ok(units)
}

fn check_status(status: NTSTATUS) -> io::Result<()> {
    if status >= 0 {
        Ok(())
    } else {
        // SAFETY: RtlNtStatusToDosError accepts every NTSTATUS value.
        let code = unsafe { RtlNtStatusToDosError(status) };
        Err(io::Error::from_raw_os_error(
            i32::try_from(code).unwrap_or(i32::MAX),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        fs,
        io::{self, Write as _},
        process::Command,
    };

    use tempfile::tempdir;

    use super::*;
    use crate::private;

    struct Hook<F>(Option<F>);

    impl<F: FnOnce()> PublicationBoundaryHooks for Hook<F> {
        fn after_validation(&mut self) {
            if let Some(action) = self.0.take() {
                action();
            }
        }
    }

    #[test]
    fn staging_replacement_after_validation_is_a_path_race_and_preserves_target() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("downloads");
        private::create_trusted_dir(&root).unwrap();
        let pinned = PinnedDownloadParent::open(&root, &[]).unwrap();
        let mut staged = pinned.create_staging(OsStr::new("tool.part")).unwrap();
        staged.write_all(b"verified").unwrap();
        let target = root.join("tool");
        private::replace_file(&target, b"trusted-old").unwrap();
        let part = root.join("tool.part");
        let moved = root.join("tool.part.moved");
        let mut hooks = Hook(Some(|| {
            fs::rename(&part, &moved).unwrap();
            private::replace_file(&part, b"unverified").unwrap();
        }));

        let error = publish_verified_with_hooks(
            &pinned,
            &staged,
            OsStr::new("tool.part"),
            OsStr::new("tool"),
            &mut hooks,
        )
        .unwrap_err();
        assert!(is_path_race(&error), "{error:?}");
        assert_eq!(fs::read(target).unwrap(), b"trusted-old");
    }

    #[test]
    fn parent_junction_replacement_after_validation_is_a_path_race() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("downloads");
        private::create_trusted_dir(&root).unwrap();
        let nested = root.join("nested");
        private::create_trusted_dir(&nested).unwrap();
        let outside = tmp.path().join("outside");
        private::create_trusted_dir(&outside).unwrap();
        let pinned = PinnedDownloadParent::open(&root, &["nested".into()]).unwrap();
        let mut staged = pinned.create_staging(OsStr::new("tool.part")).unwrap();
        staged.write_all(b"verified").unwrap();
        let moved = root.join("nested-moved");
        let rename_blocked = Cell::new(false);
        let mut hooks = Hook(Some(|| match fs::rename(&nested, &moved) {
            Ok(()) => {
                let made = Command::new("cmd")
                    .args(["/d", "/c", "mklink", "/j"])
                    .args([&nested, &outside])
                    .output()
                    .unwrap();
                assert!(made.status.success(), "{made:?}");
            }
            Err(error) => {
                assert_eq!(
                    error.kind(),
                    io::ErrorKind::PermissionDenied,
                    "stable parent handles may only block rename with access denied: {error:?}"
                );
                rename_blocked.set(true);
            }
        }));

        let result = publish_verified_with_hooks(
            &pinned,
            &staged,
            OsStr::new("tool.part"),
            OsStr::new("tool"),
            &mut hooks,
        );

        if rename_blocked.get() {
            result.unwrap();
            assert_eq!(fs::read(nested.join("tool")).unwrap(), b"verified");
            assert!(!outside.join("tool").exists());
            assert!(!moved.exists());
        } else {
            let error = result.unwrap_err();
            assert!(is_path_race(&error), "{error:?}");
            assert!(!outside.join("tool").exists());
            assert!(!moved.join("tool").exists());
        }
    }
}
