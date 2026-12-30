//! Descriptor-relative owner-private directory operations for platform security boundaries.

use std::{fs::File, io, path::Path};

/// A directory pinned by an operating-system handle.
pub struct PinnedParent(platform::PinnedParent);

/// An owner-only child directory pinned by an operating-system handle.
pub struct PinnedPrivateDir(platform::PinnedPrivateDir);

impl PinnedParent {
    /// Open and pin a real directory without following a link at the leaf.
    pub fn open(path: &Path) -> io::Result<Self> {
        platform::PinnedParent::open(path).map(Self)
    }

    /// Create an exclusive owner-only identity marker directly beneath this handle.
    pub fn create_identity_marker(&self) -> io::Result<(String, File)> {
        self.0.create_identity_marker()
    }

    /// Remove a regular child file directly beneath this handle.
    pub fn remove_file(&self, name: &str) -> io::Result<()> {
        self.0.remove_file(name)
    }

    /// Create or open an owner-only real child directory.
    pub fn ensure_private_child(
        &self,
        name: &str,
        before_create: Option<&dyn Fn()>,
        before_harden: Option<&dyn Fn()>,
    ) -> io::Result<PinnedPrivateDir> {
        self.0
            .ensure_private_child(name, before_create, before_harden)
            .map(PinnedPrivateDir)
    }

    /// Validate ownership and apply owner-only permissions to this pinned directory.
    pub fn harden(&self) -> io::Result<()> {
        self.0.harden()
    }

    /// Unix device/inode identity of this pinned directory.
    #[cfg(unix)]
    pub fn unix_identity(&self) -> io::Result<(u64, u64)> {
        self.0.unix_identity()
    }
}

impl PinnedPrivateDir {
    /// Name of the exclusive identity marker created inside this directory.
    pub fn marker_name(&self) -> &str {
        self.0.marker_name()
    }

    /// Open identity marker used to compare directory bindings.
    pub fn marker_file(&self) -> &File {
        self.0.marker_file()
    }

    /// Remove the identity marker relative to the pinned directory.
    pub fn remove_marker(&mut self) -> io::Result<()> {
        self.0.remove_marker()
    }

    /// Unix device/inode identity of this pinned directory.
    #[cfg(unix)]
    pub fn unix_identity(&self) -> io::Result<(u64, u64)> {
        self.0.unix_identity()
    }
}

/// Whether two open handles identify the exact same file.
pub fn same_file(left: &File, right: &File) -> io::Result<bool> {
    platform::same_file(left, right)
}

#[cfg(unix)]
mod platform {
    #![expect(
        unsafe_code,
        reason = "wraps descriptor-relative Unix directory and file operations"
    )]

    use std::{
        ffi::CString,
        fs::{File, OpenOptions},
        io,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::{MetadataExt, OpenOptionsExt},
        },
        path::Path,
        process,
        sync::atomic::{AtomicU64, Ordering},
    };

    const PRIVATE_DIR_MODE: libc::mode_t = 0o700;
    const PRIVATE_FILE_MODE: libc::mode_t = 0o600;
    const MARKER_ATTEMPTS: usize = 32;
    static NEXT_MARKER: AtomicU64 = AtomicU64::new(1);

    pub(super) struct PinnedParent {
        dir: File,
    }

    pub(super) struct PinnedPrivateDir {
        dir: File,
        marker_name: String,
        marker: File,
        marker_removed: bool,
    }

    impl PinnedParent {
        pub(super) fn open(path: &Path) -> io::Result<Self> {
            let dir = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)?;
            validate_directory(&dir)?;
            Ok(Self { dir })
        }

        pub(super) fn create_identity_marker(&self) -> io::Result<(String, File)> {
            create_marker(&self.dir)
        }

        pub(super) fn remove_file(&self, name: &str) -> io::Result<()> {
            unlinkat_file(&self.dir, name)
        }

        pub(super) fn ensure_private_child(
            &self,
            name: &str,
            before_create: Option<&dyn Fn()>,
            before_harden: Option<&dyn Fn()>,
        ) -> io::Result<PinnedPrivateDir> {
            let dir = match open_child_dir(&self.dir, name) {
                Ok(dir) => dir,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if let Some(hook) = before_create {
                        hook();
                    }
                    let name_c = component(name)?;
                    // SAFETY: the parent is open and `name_c` is a live single component.
                    let created = unsafe {
                        libc::mkdirat(self.dir.as_raw_fd(), name_c.as_ptr(), PRIVATE_DIR_MODE)
                    };
                    if created != 0 {
                        let create_err = io::Error::last_os_error();
                        if create_err.kind() != io::ErrorKind::AlreadyExists {
                            return Err(create_err);
                        }
                    }
                    open_child_dir(&self.dir, name)?
                }
                Err(err) => return Err(err),
            };
            validate_owner(&dir)?;
            if let Some(hook) = before_harden {
                hook();
            }
            harden_dir(&dir)?;
            let (marker_name, marker) = create_marker(&dir)?;
            Ok(PinnedPrivateDir {
                dir,
                marker_name,
                marker,
                marker_removed: false,
            })
        }

        pub(super) fn harden(&self) -> io::Result<()> {
            validate_owner(&self.dir)?;
            harden_dir(&self.dir)
        }

        pub(super) fn unix_identity(&self) -> io::Result<(u64, u64)> {
            let meta = self.dir.metadata()?;
            Ok((meta.dev(), meta.ino()))
        }
    }

    impl PinnedPrivateDir {
        pub(super) fn marker_name(&self) -> &str {
            &self.marker_name
        }

        pub(super) fn marker_file(&self) -> &File {
            &self.marker
        }

        pub(super) fn remove_marker(&mut self) -> io::Result<()> {
            unlinkat_file(&self.dir, &self.marker_name)?;
            self.marker_removed = true;
            Ok(())
        }

        pub(super) fn unix_identity(&self) -> io::Result<(u64, u64)> {
            let meta = self.dir.metadata()?;
            Ok((meta.dev(), meta.ino()))
        }
    }

    impl Drop for PinnedPrivateDir {
        fn drop(&mut self) {
            if !self.marker_removed {
                drop(unlinkat_file(&self.dir, &self.marker_name));
            }
        }
    }

    pub(super) fn same_file(left: &File, right: &File) -> io::Result<bool> {
        let left = left.metadata()?;
        let right = right.metadata()?;
        Ok(left.dev() == right.dev() && left.ino() == right.ino())
    }

    fn open_child_dir(parent: &File, name: &str) -> io::Result<File> {
        openat_file(
            parent,
            name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
    }

    fn validate_directory(dir: &File) -> io::Result<()> {
        if !dir.metadata()?.is_dir() {
            return Err(io::Error::other("private path is not a directory"));
        }
        Ok(())
    }

    fn validate_owner(dir: &File) -> io::Result<()> {
        validate_directory(dir)?;
        let meta = dir.metadata()?;
        // SAFETY: `geteuid` has no preconditions.
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "directory belongs to another user",
            ));
        }
        if meta.mode() & 0o002 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "directory is writable by other users",
            ));
        }
        Ok(())
    }

    fn harden_dir(dir: &File) -> io::Result<()> {
        // SAFETY: `dir` is a live descriptor opened as a real directory without following links.
        if unsafe { libc::fchmod(dir.as_raw_fd(), PRIVATE_DIR_MODE) } != 0 {
            return Err(io::Error::last_os_error());
        }
        validate_owner(dir)?;
        if dir.metadata()?.mode() & 0o777 != 0o700 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "directory could not be restricted to mode 0700",
            ));
        }
        Ok(())
    }

    fn create_marker(parent: &File) -> io::Result<(String, File)> {
        for _ in 0..MARKER_ATTEMPTS {
            let nonce = NEXT_MARKER.fetch_add(1, Ordering::Relaxed);
            let name = format!(".sqlite-dir-bind-{}-{nonce}", process::id());
            match openat_file(
                parent,
                &name,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                PRIVATE_FILE_MODE,
            ) {
                Ok(marker) => {
                    // SAFETY: `marker` is a newly-created regular file owned by this process.
                    if unsafe { libc::fchmod(marker.as_raw_fd(), PRIVATE_FILE_MODE) } != 0 {
                        let err = io::Error::last_os_error();
                        drop(unlinkat_file(parent, &name));
                        return Err(err);
                    }
                    return Ok((name, marker));
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted directory identity marker attempts",
        ))
    }

    fn openat_file(parent: &File, name: &str, flags: i32, mode: libc::mode_t) -> io::Result<File> {
        let name = component(name)?;
        // SAFETY: `parent` is open, `name` is live and NUL-terminated, and flags/mode are valid.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                flags,
                libc::c_uint::from(mode),
            )
        };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            // SAFETY: `openat` returned a new descriptor owned by this call.
            Ok(unsafe { File::from_raw_fd(fd) })
        }
    }

    fn unlinkat_file(parent: &File, name: &str) -> io::Result<()> {
        let name = component(name)?;
        // SAFETY: `parent` is open and `name` is a live single component.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn component(name: &str) -> io::Result<CString> {
        if name.is_empty() || name.as_bytes().contains(&b'/') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected one non-empty path component",
            ));
        }
        CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
    }

    #[cfg(test)]
    mod tests {
        use std::{
            fs,
            os::unix::fs::{PermissionsExt, symlink},
        };

        use tempfile::tempdir;

        use super::*;

        #[test]
        fn create_stays_relative_to_parent_pinned_before_live_path_swap() {
            let tmp = tempdir().unwrap();
            let workspace = tmp.path().join("workspace");
            fs::create_dir(&workspace).unwrap();
            let parent = PinnedParent::open(&workspace).unwrap();
            let moved = tmp.path().join("moved-workspace");
            let outside = tmp.path().join("outside");
            fs::create_dir(&outside).unwrap();

            let mut child = parent
                .ensure_private_child(
                    ".oms",
                    Some(&|| {
                        fs::rename(&workspace, &moved).unwrap();
                        symlink(&outside, &workspace).unwrap();
                    }),
                    None,
                )
                .unwrap();
            child.remove_marker().unwrap();

            assert!(moved.join(".oms").is_dir());
            assert!(fs::read_dir(&outside).unwrap().next().is_none());
        }

        #[test]
        fn hardening_stays_on_open_child_after_leaf_swap() {
            let tmp = tempdir().unwrap();
            let workspace = tmp.path().join("workspace");
            let child_path = workspace.join(".oms");
            fs::create_dir_all(&child_path).unwrap();
            fs::set_permissions(&child_path, fs::Permissions::from_mode(0o770)).unwrap();
            let parent = PinnedParent::open(&workspace).unwrap();
            let moved = tmp.path().join("moved-oms");
            let outside = tmp.path().join("outside");
            fs::create_dir(&outside).unwrap();
            fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();

            let mut child = parent
                .ensure_private_child(
                    ".oms",
                    None,
                    Some(&|| {
                        fs::rename(&child_path, &moved).unwrap();
                        symlink(&outside, &child_path).unwrap();
                    }),
                )
                .unwrap();
            child.remove_marker().unwrap();

            assert_eq!(
                fs::metadata(&moved).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
                0o755
            );
            assert!(fs::read_dir(&outside).unwrap().next().is_none());
        }
    }
}

#[cfg(windows)]
mod platform {
    #![expect(
        unsafe_code,
        reason = "wraps descriptor-relative Windows file and security operations"
    )]

    use std::{
        ffi::c_void,
        fs::{File, OpenOptions},
        io,
        mem::{size_of, size_of_val},
        os::windows::{
            fs::OpenOptionsExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        path::Path,
        process, ptr,
        sync::atomic::{AtomicU64, Ordering},
    };

    use oms_platform_user::{private::OwnerOnlyDescriptor, windows::Sid};
    use windows_sys::{
        Wdk::{
            Foundation::OBJECT_ATTRIBUTES,
            Storage::FileSystem::{
                FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
                FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
                NTCREATEFILE_CREATE_DISPOSITION, NTCREATEFILE_CREATE_OPTIONS, NtCreateFile,
            },
        },
        Win32::{
            Foundation::{
                ERROR_SUCCESS, HANDLE, LocalFree, NTSTATUS, OBJ_CASE_INSENSITIVE,
                RtlNtStatusToDosError, UNICODE_STRING,
            },
            Security::{
                Authorization::{GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo},
                DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, OWNER_SECURITY_INFORMATION,
                PROTECTED_DACL_SECURITY_INFORMATION,
            },
            Storage::FileSystem::{
                DELETE, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
                FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
                FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
                FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX,
                FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
                FILE_GENERIC_WRITE, FILE_ID_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
                FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE,
                FILE_TRAVERSE, FileAttributeTagInfo, FileDispositionInfoEx, FileIdInfo,
                GetFileInformationByHandleEx, READ_CONTROL, SYNCHRONIZE,
                SetFileInformationByHandle, WRITE_DAC,
            },
            System::IO::IO_STATUS_BLOCK,
        },
    };

    const SHARE_ALL: FILE_SHARE_MODE = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    const DIRECTORY_ACCESS: FILE_ACCESS_RIGHTS =
        FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    const MARKER_ATTEMPTS: usize = 32;
    static NEXT_MARKER: AtomicU64 = AtomicU64::new(1);

    pub(super) struct PinnedParent {
        dir: OwnedHandle,
    }

    pub(super) struct PinnedPrivateDir {
        dir: OwnedHandle,
        marker_name: String,
        marker: File,
        marker_removed: bool,
    }

    impl PinnedParent {
        pub(super) fn open(path: &Path) -> io::Result<Self> {
            let dir = OpenOptions::new()
                .access_mode(DIRECTORY_ACCESS)
                .share_mode(SHARE_ALL)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
                .map(OwnedHandle::from)?;
            require_plain_directory(&dir)?;
            Ok(Self { dir })
        }

        pub(super) fn create_identity_marker(&self) -> io::Result<(String, File)> {
            create_marker(&self.dir)
        }

        pub(super) fn remove_file(&self, name: &str) -> io::Result<()> {
            remove_relative_file(&self.dir, name)
        }

        pub(super) fn ensure_private_child(
            &self,
            name: &str,
            before_create: Option<&dyn Fn()>,
            before_harden: Option<&dyn Fn()>,
        ) -> io::Result<PinnedPrivateDir> {
            let descriptor = OwnerOnlyDescriptor::new_directory()?;
            let access = DIRECTORY_ACCESS | READ_CONTROL | WRITE_DAC;
            let dir = match nt_create_file(
                &self.dir,
                name,
                access,
                FILE_OPEN,
                FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
                None,
            ) {
                Ok(dir) => dir,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if let Some(hook) = before_create {
                        hook();
                    }
                    nt_create_file(
                        &self.dir,
                        name,
                        access,
                        FILE_OPEN_IF,
                        FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
                        Some(&descriptor),
                    )?
                }
                Err(err) => return Err(err),
            };
            require_plain_directory(&dir)?;
            require_trusted_owner(&dir)?;
            if let Some(hook) = before_harden {
                hook();
            }
            apply_owner_only_acl(&dir, &descriptor)?;
            require_trusted_owner(&dir)?;
            let (marker_name, marker) = create_marker(&dir)?;
            Ok(PinnedPrivateDir {
                dir,
                marker_name,
                marker,
                marker_removed: false,
            })
        }

        pub(super) fn harden(&self) -> io::Result<()> {
            let writable = nt_create_file(
                &self.dir,
                "",
                DIRECTORY_ACCESS | READ_CONTROL | WRITE_DAC,
                FILE_OPEN,
                FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
                None,
            )?;
            require_plain_directory(&writable)?;
            require_trusted_owner(&writable)?;
            let descriptor = OwnerOnlyDescriptor::new_directory()?;
            apply_owner_only_acl(&writable, &descriptor)
        }
    }

    impl PinnedPrivateDir {
        pub(super) fn marker_name(&self) -> &str {
            &self.marker_name
        }

        pub(super) fn marker_file(&self) -> &File {
            &self.marker
        }

        pub(super) fn remove_marker(&mut self) -> io::Result<()> {
            remove_relative_file(&self.dir, &self.marker_name)?;
            self.marker_removed = true;
            Ok(())
        }
    }

    impl Drop for PinnedPrivateDir {
        fn drop(&mut self) {
            if !self.marker_removed {
                drop(remove_relative_file(&self.dir, &self.marker_name));
            }
        }
    }

    pub(super) fn same_file(left: &File, right: &File) -> io::Result<bool> {
        Ok(file_id(left.as_raw_handle())? == file_id(right.as_raw_handle())?)
    }

    fn open_relative_file(parent: &OwnedHandle, name: &str, access: u32) -> io::Result<File> {
        let handle = nt_create_file(
            parent,
            name,
            access,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
            None,
        )?;
        require_plain_file(&handle)?;
        Ok(File::from(handle))
    }

    fn create_marker(parent: &OwnedHandle) -> io::Result<(String, File)> {
        for _ in 0..MARKER_ATTEMPTS {
            let nonce = NEXT_MARKER.fetch_add(1, Ordering::Relaxed);
            let name = format!(".sqlite-dir-bind-{}-{nonce}", process::id());
            let descriptor = OwnerOnlyDescriptor::new_file()?;
            match nt_create_file(
                parent,
                &name,
                FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE | SYNCHRONIZE,
                FILE_CREATE,
                FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
                Some(&descriptor),
            ) {
                Ok(marker) => {
                    require_plain_file(&marker)?;
                    return Ok((name, File::from(marker)));
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted directory identity marker attempts",
        ))
    }

    fn remove_relative_file(parent: &OwnedHandle, name: &str) -> io::Result<()> {
        let file = open_relative_file(parent, name, DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES)?;
        delete_open_file(&file)
    }

    fn require_plain_directory(handle: &OwnedHandle) -> io::Result<()> {
        let attrs = attributes(handle.as_raw_handle())?;
        if attrs.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || attrs.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        {
            return Err(io::Error::other(
                "private path is a reparse point or is not a directory",
            ));
        }
        Ok(())
    }

    fn require_plain_file(handle: &OwnedHandle) -> io::Result<()> {
        let attrs = attributes(handle.as_raw_handle())?;
        if attrs.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(io::Error::other(
                "identity marker is a reparse point or is not a regular file",
            ));
        }
        Ok(())
    }

    fn require_trusted_owner(handle: &OwnedHandle) -> io::Result<()> {
        let mut owner = ptr::null_mut();
        let mut descriptor = ptr::null_mut();
        // SAFETY: the handle is open with READ_CONTROL and all requested outputs are writable.
        let status = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &raw mut owner,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(status).unwrap_or(i32::MAX),
            ));
        }
        let owner_text = sid_text(owner);
        // SAFETY: GetSecurityInfo allocated `descriptor` with LocalAlloc.
        unsafe { LocalFree(descriptor) };
        let owner_text = owner_text?;
        let current = Sid::current_user()?.to_string();
        if owner_text == current || matches!(owner_text.as_str(), "S-1-5-18" | "S-1-5-32-544") {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "directory belongs to another user",
            ))
        }
    }

    fn sid_text(sid: *mut c_void) -> io::Result<String> {
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;

        let mut text = ptr::null_mut();
        // SAFETY: `sid` comes from GetSecurityInfo and `text` is writable.
        if unsafe { ConvertSidToStringSidW(sid, &raw mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0usize;
        // SAFETY: ConvertSidToStringSidW returned a NUL-terminated allocation.
        while unsafe { *text.add(len) } != 0 {
            len = len.saturating_add(1);
        }
        // SAFETY: the allocation contains `len` initialized UTF-16 units.
        let result = String::from_utf16(unsafe { std::slice::from_raw_parts(text, len) })
            .map_err(io::Error::other);
        // SAFETY: Windows allocated `text` with LocalAlloc.
        unsafe { LocalFree(text.cast()) };
        result
    }

    fn apply_owner_only_acl(
        handle: &OwnedHandle,
        descriptor: &OwnerOnlyDescriptor,
    ) -> io::Result<()> {
        let mut present = 0;
        let mut rules = ptr::null_mut();
        let mut defaulted = 0;
        // SAFETY: the descriptor is live and all outputs are writable.
        if unsafe {
            GetSecurityDescriptorDacl(
                descriptor.as_ptr(),
                &raw mut present,
                &raw mut rules,
                &raw mut defaulted,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || rules.is_null() {
            return Err(io::Error::other(
                "owner-only descriptor has no access rules",
            ));
        }
        // SAFETY: the handle has WRITE_DAC and `rules` points into the live descriptor.
        let status = unsafe {
            SetSecurityInfo(
                handle.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                rules,
                ptr::null(),
            )
        };
        if status == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(
                i32::try_from(status).unwrap_or(i32::MAX),
            ))
        }
    }

    fn delete_open_file(file: &File) -> io::Result<()> {
        let info = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_FLAG_DELETE
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        };
        let size =
            u32::try_from(size_of::<FILE_DISPOSITION_INFO_EX>()).map_err(io::Error::other)?;
        // SAFETY: `info` is the documented structure for FileDispositionInfoEx.
        if unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfoEx,
                (&raw const info).cast(),
                size,
            )
        } == 0
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn attributes(handle: HANDLE) -> io::Result<FILE_ATTRIBUTE_TAG_INFO> {
        let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
        let size = u32::try_from(size_of::<FILE_ATTRIBUTE_TAG_INFO>()).map_err(io::Error::other)?;
        // SAFETY: `info` is the documented structure for FileAttributeTagInfo.
        if unsafe {
            GetFileInformationByHandleEx(handle, FileAttributeTagInfo, (&raw mut info).cast(), size)
        } == 0
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(info)
        }
    }

    fn file_id(handle: HANDLE) -> io::Result<(u64, [u8; 16])> {
        let mut info = FILE_ID_INFO::default();
        let size = u32::try_from(size_of::<FILE_ID_INFO>()).map_err(io::Error::other)?;
        // SAFETY: `info` is the documented structure for FileIdInfo.
        if unsafe { GetFileInformationByHandleEx(handle, FileIdInfo, (&raw mut info).cast(), size) }
            == 0
        {
            Err(io::Error::last_os_error())
        } else {
            Ok((info.VolumeSerialNumber, info.FileId.Identifier))
        }
    }

    fn nt_create_file(
        parent: &OwnedHandle,
        name: &str,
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
        // SAFETY: every pointer references live input or writable output for the duration of call.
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

    fn wide_component(name: &str) -> io::Result<Vec<u16>> {
        if name.contains(['\\', '/', ':', '\0']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected one non-empty path component",
            ));
        }
        Ok(name.encode_utf16().collect())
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
        use std::fs;

        use tempfile::tempdir;

        use super::*;

        #[test]
        fn create_stays_relative_to_parent_pinned_before_live_path_swap() {
            let tmp = tempdir().unwrap();
            let workspace = tmp.path().join("workspace");
            fs::create_dir(&workspace).unwrap();
            let parent = PinnedParent::open(&workspace).unwrap();
            let moved = tmp.path().join("moved-workspace");

            let mut child = parent
                .ensure_private_child(
                    ".oms",
                    Some(&|| {
                        fs::rename(&workspace, &moved).unwrap();
                        fs::create_dir(&workspace).unwrap();
                    }),
                    None,
                )
                .unwrap();
            child.remove_marker().unwrap();

            assert!(moved.join(".oms").is_dir());
            assert!(fs::read_dir(&workspace).unwrap().next().is_none());
        }

        #[test]
        fn hardening_and_marker_stay_on_open_child_after_leaf_swap() {
            let tmp = tempdir().unwrap();
            let workspace = tmp.path().join("workspace");
            let child_path = workspace.join(".oms");
            fs::create_dir_all(&child_path).unwrap();
            let parent = PinnedParent::open(&workspace).unwrap();
            let moved = tmp.path().join("moved-oms");

            let mut child = parent
                .ensure_private_child(
                    ".oms",
                    None,
                    Some(&|| {
                        fs::rename(&child_path, &moved).unwrap();
                        fs::create_dir(&child_path).unwrap();
                    }),
                )
                .unwrap();
            child.remove_marker().unwrap();

            oms_platform_user::private::check_private(&moved).unwrap();
            assert!(fs::read_dir(&child_path).unwrap().next().is_none());
        }
    }
}
