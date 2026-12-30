//! Access rules that admit only the current user and the system account.

#![expect(unsafe_code, reason = "wraps the Windows file and security API")]

use std::{
    ffi::c_void,
    fs::{File, OpenOptions},
    io::{self, ErrorKind},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr,
};

use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::{SE_FILE_OBJECT, SetSecurityInfo},
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL,
        FILE_CREATION_DISPOSITION, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_FLAGS_AND_ATTRIBUTES, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_ALWAYS, READ_CONTROL, WRITE_DAC,
    },
};

use crate::{
    atomic_file::{is_link_or_reparse_point, symlink_refused},
    paths::wide_path,
    windows::{LocalDescriptor, ObjectSecurity, Sid, error_from},
};

/// Security descriptor for something that belongs to the current user and that only this user and
/// the system account can access. It ignores the rules of the parent directory.
///
/// Give it to a function that creates an object, so that no other user can open it in between.
pub struct OwnerOnlyDescriptor(LocalDescriptor);

impl OwnerOnlyDescriptor {
    /// For a file, a named pipe or another object without children.
    pub fn new_file() -> io::Result<Self> {
        Self::new("")
    }

    /// For a directory. Files and directories in it inherit the rules.
    pub fn new_directory() -> io::Result<Self> {
        Self::new("OICI")
    }

    fn new(inheritance: &str) -> io::Result<Self> {
        let user = Sid::current_user()?;
        LocalDescriptor::parse(&format!(
            "O:{user}D:P(A;{inheritance};FA;;;{user})(A;{inheritance};FA;;;SY)"
        ))
        .map(Self)
    }

    /// Points to a `SECURITY_DESCRIPTOR` that is valid as long as this value.
    #[must_use]
    pub fn as_ptr(&self) -> *mut c_void {
        self.0.as_ptr()
    }

    /// The same as `SECURITY_ATTRIBUTES` for a handle that child processes do not inherit. Valid
    /// as long as this value.
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the structure has 24 bytes"
        )]
        let length = size_of::<SECURITY_ATTRIBUTES>() as u32;
        SECURITY_ATTRIBUTES {
            nLength: length,
            lpSecurityDescriptor: self.as_ptr(),
            bInheritHandle: 0,
        }
    }
}

pub(super) fn create_dir(dir: &Path) -> io::Result<()> {
    let path = wide_path(dir)?;
    let descriptor = OwnerOnlyDescriptor::new_directory()?;
    // SAFETY: `path` ends with a null, and the attributes point to `descriptor`, which is alive.
    if unsafe { CreateDirectoryW(path.as_ptr(), &descriptor.attributes()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn trust_dir(dir: &Path) -> io::Result<()> {
    check_owner_only(dir)
}

/// The flag keeps a symlink at the path from being followed.
pub(super) fn create_new_file(path: &Path) -> io::Result<File> {
    create_file(
        path,
        GENERIC_WRITE,
        CREATE_NEW,
        FILE_FLAG_OPEN_REPARSE_POINT,
    )
}

pub(super) fn create_public_file(path: &Path) -> io::Result<File> {
    File::create_new(path)
}

pub(super) fn open_or_create_file(path: &Path) -> io::Result<File> {
    create_file(path, GENERIC_READ | GENERIC_WRITE, OPEN_ALWAYS, 0)
}

fn create_file(
    path: &Path,
    access: u32,
    disposition: FILE_CREATION_DISPOSITION,
    flags: FILE_FLAGS_AND_ATTRIBUTES,
) -> io::Result<File> {
    let path = wide_path(path)?;
    let descriptor = OwnerOnlyDescriptor::new_file()?;
    // SAFETY: `path` ends with a null, and the attributes point to `descriptor`, which is alive.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &descriptor.attributes(),
            disposition,
            FILE_ATTRIBUTE_NORMAL | flags,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW succeeded, so this is an open handle that nothing else owns.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(handle) }))
}

/// Opens a file or directory itself, not the target of a link, to read or change its rules.
fn open_for_rules(path: &Path, access: u32) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(access | READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

pub(super) fn restrict_existing(path: &Path) -> io::Result<()> {
    let file = open_for_rules(path, WRITE_DAC)?;
    let meta = file.metadata()?;
    if is_link_or_reparse_point(&meta) {
        return Err(symlink_refused(path));
    }
    // Another owner could change the rules back.
    if !ObjectSecurity::of_file(file.as_handle())?.has_trusted_owner(&Sid::current_user()?)? {
        return Err(foreign_owner());
    }
    let descriptor = if meta.is_dir() {
        OwnerOnlyDescriptor::new_directory()
    } else {
        OwnerOnlyDescriptor::new_file()
    }?;
    set_rules(&file, &descriptor.0)
}

/// Replaces the access rules and keeps the ones of the parent directory out. Windows passes the
/// new rules on to files that inherit theirs from a directory.
fn set_rules(file: &File, descriptor: &LocalDescriptor) -> io::Result<()> {
    let mut present = 0;
    let mut rules = ptr::null_mut();
    let mut defaulted = 0;
    // SAFETY: the descriptor is valid, and the three outputs are writable.
    let status = unsafe {
        GetSecurityDescriptorDacl(
            descriptor.as_ptr(),
            &raw mut present,
            &raw mut rules,
            &raw mut defaulted,
        )
    };
    if status == 0 {
        return Err(io::Error::last_os_error());
    }
    // A missing list would open the file to everyone.
    if present == 0 || rules.is_null() {
        return Err(io::Error::other("the new access rules are empty"));
    }
    // SAFETY: the handle is open with WRITE_DAC, and `rules` points into `descriptor`, which is
    // alive. The other parts are not set and may be null.
    let status = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            rules,
            ptr::null(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(error_from(status));
    }
    Ok(())
}

pub(super) fn check_owner_only(path: &Path) -> io::Result<()> {
    let file = open_for_rules(path, 0)?;
    if is_link_or_reparse_point(&file.metadata()?) {
        return Err(symlink_refused(path));
    }
    let user = Sid::current_user()?;
    let security = ObjectSecurity::of_file(file.as_handle())?;
    if !security.has_trusted_owner(&user)? {
        return Err(foreign_owner());
    }
    if security.is_writable_by_others(&user)? {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "other users can write to it",
        ));
    }
    Ok(())
}
pub(super) fn check_private_handle(file: &File) -> io::Result<()> {
    if is_link_or_reparse_point(&file.metadata()?) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "opened file is a reparse point",
        ));
    }
    let user = Sid::current_user()?;
    let security = ObjectSecurity::of_file(file.as_handle())?;
    if !security.has_trusted_owner(&user)? {
        return Err(foreign_owner());
    }
    if security.is_accessible_by_others(&user)? {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "other users can access it",
        ));
    }
    Ok(())
}

pub(super) fn check_private(path: &Path) -> io::Result<()> {
    let file = open_for_rules(path, 0)?;
    if is_link_or_reparse_point(&file.metadata()?) {
        return Err(symlink_refused(path));
    }
    let user = Sid::current_user()?;
    let security = ObjectSecurity::of_file(file.as_handle())?;
    if !security.has_trusted_owner(&user)? {
        return Err(foreign_owner());
    }
    if security.is_accessible_by_others(&user)? {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "other users can access it",
        ));
    }
    Ok(())
}

fn foreign_owner() -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, "it belongs to another user")
}

pub(super) fn is_owned_by_user(path: &Path) -> io::Result<bool> {
    ObjectSecurity::of_file(open_for_rules(path, 0)?.as_handle())?
        .has_trusted_owner(&Sid::current_user()?)
}

#[cfg(test)]
mod tests {
    use std::{fs, os::windows::fs::symlink_file, process::Command};

    use tempfile::TempDir;
    use windows_sys::Win32::{
        Foundation::ERROR_PRIVILEGE_NOT_HELD, Storage::FileSystem::FILE_ALL_ACCESS,
    };

    use super::*;
    use crate::private;

    /// Wine turns the rules of files into Unix modes and back, so they are not exact there.
    fn has_exact_rules() -> bool {
        !Path::new(r"C:\windows\system32\winecfg.exe").exists()
    }

    /// Gives a file or directory exactly these access rules.
    fn give_rules(path: &Path, rules: &str) {
        let file = open_for_rules(path, WRITE_DAC).unwrap();
        set_rules(&file, &LocalDescriptor::parse(rules).unwrap()).unwrap();
    }

    /// The accounts that a file or directory admits, with their rights.
    fn rules_of(path: &Path) -> Vec<(String, u32)> {
        ObjectSecurity::of_file(open_for_rules(path, 0).unwrap().as_handle())
            .unwrap()
            .allowed_accounts()
            .unwrap()
            .into_iter()
            .map(|(account, rights)| (account.to_string(), rights))
            .collect()
    }

    fn owner_only() -> Vec<(String, u32)> {
        let user = Sid::current_user().unwrap().to_string();
        vec![
            (user, FILE_ALL_ACCESS),
            ("S-1-5-18".to_owned(), FILE_ALL_ACCESS),
        ]
    }

    #[test]
    fn new_files_and_directories_admit_only_the_user_and_the_system() {
        let root = TempDir::new().unwrap();
        give_rules(root.path(), "D:P(A;OICI;FA;;;WD)");

        let dir = root.path().join("private");
        private::create_dir_all(&dir).unwrap();
        let created = root.path().join("created");
        drop(private::create_new_file(&created).unwrap());
        let opened = root.path().join("opened");
        drop(private::open_or_create_file(&opened).unwrap());
        let replaced = root.path().join("replaced");
        fs::write(&replaced, "old").unwrap();
        private::replace_file(&replaced, b"new").unwrap();

        for path in [&dir, &created, &opened, &replaced] {
            if has_exact_rules() {
                assert_eq!(rules_of(path), owner_only(), "{}", path.display());
            }
            private::check_owner_only(path).unwrap();
            assert!(private::is_owned_by_user(path).unwrap());
            private::check_private(path).unwrap();
        }
    }

    #[test]
    fn foreign_rights_to_write_are_refused_and_can_be_removed() {
        let root = TempDir::new().unwrap();
        let user = Sid::current_user().unwrap();
        let dir = root.path().join("dir");
        fs::create_dir(&dir).unwrap();
        let file = root.path().join("file");
        fs::write(&file, "content").unwrap();

        for path in [&dir, &file] {
            give_rules(path, &format!("D:P(A;;FA;;;{user})(A;;FW;;;WD)"));
            let error = private::check_owner_only(path).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied);
            assert_eq!(error.to_string(), "other users can write to it");

            private::restrict_existing(path).unwrap();
            private::check_owner_only(path).unwrap();
            if has_exact_rules() {
                assert_eq!(rules_of(path), owner_only());
            }
        }
        private::create_trusted_dir(&dir).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"content");
    }

    #[test]
    fn foreign_rights_to_read_are_refused_for_private_files() {
        let root = TempDir::new().unwrap();
        let user = Sid::current_user().unwrap();
        let path = root.path().join("secret");
        fs::write(&path, "content").unwrap();
        give_rules(&path, &format!("O:{user}D:P(A;;FA;;;{user})(A;;FR;;;BU)"));

        private::check_owner_only(&path).unwrap();
        let error = private::check_private(&path).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "other users can access it");
    }

    #[test]
    fn a_sqlite_sidecar_that_cannot_be_restricted_is_an_error() {
        let root = TempDir::new().unwrap();
        let database = root.path().join("store.sqlite");
        private::prepare_private_sqlite_file(&database).unwrap();
        let sidecar = root.path().join("store.sqlite-wal");
        fs::write(&sidecar, "wal").unwrap();

        // Rules for the owner role take away the right to change the rules. Wine and shells with
        // the restore privilege ignore that.
        give_rules(&sidecar, "D:P(A;;FR;;;OW)");
        if private::restrict_existing(&sidecar).is_ok() {
            return;
        }

        let error = private::harden_sqlite_db_files(&database).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    }

    /// The links inherit the rules of the private directory, so only their kind gives them away.
    #[test]
    fn links_are_not_private() {
        // Wine has no reparse points.
        if !has_exact_rules() {
            return;
        }
        let root = TempDir::new().unwrap();
        let dir = root.path().join("private");
        private::create_dir_all(&dir).unwrap();
        let open_dir = root.path().join("open");
        fs::create_dir(&open_dir).unwrap();
        give_rules(&open_dir, "D:P(A;OICI;FA;;;WD)");
        let open_file = open_dir.join("file");
        fs::write(&open_file, "secret").unwrap();

        let assert_refused = |link: &Path| {
            let checks: [fn(&Path) -> io::Result<()>; 2] =
                [private::check_private, private::check_owner_only];
            for check in checks {
                let error = check(link).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::InvalidInput);
                assert_eq!(
                    error.to_string(),
                    format!("`{}` is a symlink", link.display())
                );
            }
        };

        // A junction needs no privilege.
        let junction = dir.join("junction");
        let made = Command::new("cmd")
            .args(["/d", "/c", "mklink", "/j"])
            .args([&junction, &open_dir])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        assert_refused(&junction);

        let link = dir.join("link");
        match symlink_file(&open_file, &link) {
            Ok(()) => assert_refused(&link),
            // Only administrators and developer mode may create symlinks.
            Err(error) if error.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD.cast_signed()) => {}
            Err(error) => panic!("create symlink: {error}"),
        }
    }

    /// A user can open a file below a directory without access to the directory itself. The new
    /// rules must therefore reach the files that are already in it.
    #[test]
    fn restricting_a_directory_restricts_the_files_that_inherit_from_it() {
        if !has_exact_rules() {
            return;
        }
        let root = TempDir::new().unwrap();
        let dir = root.path().join("dir");
        fs::create_dir(&dir).unwrap();
        give_rules(&dir, "D:P(A;OICI;FA;;;WD)");
        let file = dir.join("file");
        fs::write(&file, "content").unwrap();
        assert_eq!(rules_of(&file), [("S-1-1-0".to_owned(), FILE_ALL_ACCESS)]);
        private::restrict_existing(&dir).unwrap();
        assert_eq!(rules_of(&file), owner_only());
    }
}
