//! What the token of a process may access, asked without letting the process run.

#![expect(unsafe_code, reason = "wraps the access check of Windows")]

use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::Path,
    ptr,
};

use oms_platform_user::windows::{LocalDescriptor, wide_path};
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, LocalFree},
    Security::{
        AccessCheck,
        Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT},
        DACL_SECURITY_INFORMATION, DuplicateToken, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION,
        LABEL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PRIVILEGE_SET,
        PSECURITY_DESCRIPTOR, SecurityIdentification, TOKEN_DUPLICATE, TOKEN_QUERY,
    },
    Storage::FileSystem::{
        FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    },
    System::Threading::OpenProcessToken,
};

/// Rights of an object that exists only for a question. The first one is for reading.
const QUESTION_RIGHTS: GENERIC_MAPPING = GENERIC_MAPPING {
    GenericRead: 1,
    GenericWrite: 2,
    GenericExecute: 4,
    GenericAll: 7,
};

const FILE_RIGHTS: GENERIC_MAPPING = GENERIC_MAPPING {
    GenericRead: FILE_GENERIC_READ,
    GenericWrite: FILE_GENERIC_WRITE,
    GenericExecute: FILE_GENERIC_EXECUTE,
    GenericAll: FILE_ALL_ACCESS,
};

/// The token of `process`, open for questions.
pub(super) fn open_token(process: &impl AsRawHandle) -> io::Result<OwnedHandle> {
    let mut token = ptr::null_mut();
    // SAFETY: the process handle is open, because it is borrowed, and `token` is writable.
    let status = unsafe {
        OpenProcessToken(
            process.as_raw_handle(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &raw mut token,
        )
    };
    check_status(status)?;
    // SAFETY: OpenProcessToken succeeded, so this is an open handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// A copy of a token in the form that an access check needs.
pub(super) struct AccessQuestions(OwnedHandle);

impl AccessQuestions {
    /// `token` must come from [`open_token`].
    pub(super) fn new(token: &OwnedHandle) -> io::Result<Self> {
        let mut copy = ptr::null_mut();
        // SAFETY: the token is open for duplication, and `copy` is writable.
        let status =
            unsafe { DuplicateToken(token.as_raw_handle(), SecurityIdentification, &raw mut copy) };
        check_status(status)?;
        // SAFETY: DuplicateToken succeeded, so this is an open handle that nothing else owns.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(copy) }))
    }

    /// Whether an object with the access rules `definition` grants the right 1.
    pub(super) fn is_granted(&self, definition: &str) -> io::Result<bool> {
        let descriptor = LocalDescriptor::parse(definition)?;
        // SAFETY: the descriptor is valid and alive.
        unsafe { self.check(descriptor.as_ptr(), 1, &QUESTION_RIGHTS) }
    }

    /// Whether the file can be read and executed.
    pub(super) fn can_run(&self, file: &Path) -> io::Result<bool> {
        let path = wide_path(file)?;
        let mut descriptor = ptr::null_mut();
        // SAFETY: the path ends with a null, `descriptor` is writable, and the pointers to its
        // parts may be null.
        let status = unsafe {
            GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | GROUP_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | LABEL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status.cast_signed()));
        }
        // SAFETY: GetNamedSecurityInfoW succeeded, so the descriptor is valid.
        let result = unsafe {
            self.check(
                descriptor,
                FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
                &FILE_RIGHTS,
            )
        };
        // SAFETY: Windows allocated the descriptor for `LocalFree`, and it is not used again.
        unsafe { LocalFree(descriptor) };
        result
    }

    /// Whether all of `rights` are granted.
    ///
    /// # Safety
    ///
    /// `descriptor` must point to a valid security descriptor with an owner and a group.
    unsafe fn check(
        &self,
        descriptor: PSECURITY_DESCRIPTOR,
        rights: u32,
        mapping: &GENERIC_MAPPING,
    ) -> io::Result<bool> {
        let mut privileges = PRIVILEGE_SET::default();
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the structure has 20 bytes"
        )]
        let mut privileges_size = size_of_val(&privileges) as u32;
        let (mut granted, mut allowed) = (0, 0);
        // SAFETY: the caller guarantees the descriptor, the token is one for access checks, and all
        // output pointers are writable. `privileges` has the given size.
        let status = unsafe {
            AccessCheck(
                descriptor,
                self.0.as_raw_handle(),
                rights,
                ptr::from_ref(mapping),
                &raw mut privileges,
                &raw mut privileges_size,
                &raw mut granted,
                &raw mut allowed,
            )
        };
        check_status(status)?;
        Ok(allowed != 0)
    }
}

pub(super) fn check_status(status: windows_sys::core::BOOL) -> io::Result<()> {
    if status == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        env, fs, process,
        process::{Command, Stdio},
    };

    use super::*;

    #[test]
    fn answers_follow_the_access_rules() {
        // The child has the token of this process and ends at once.
        let mut child = Command::new(env::current_exe().expect("own path"))
            .arg("--list")
            .stdout(Stdio::null())
            .spawn()
            .expect("start a process");
        let token = open_token(&child).expect("open the token");
        let questions = AccessQuestions::new(&token).expect("copy the token");
        child.wait().expect("wait");

        for (rule, expected) in [("(A;;1;;;WD)", true), ("(A;;2;;;WD)", false), ("", false)] {
            let answer = questions.is_granted(&format!("O:SYG:SYD:{rule}"));
            assert_eq!(answer.expect("access check"), expected, "{rule:?}");
        }

        let file = env::temp_dir().join(format!("oms-access-{}", process::id()));
        fs::write(&file, "content").expect("write");
        let answer = questions.can_run(&file);
        fs::remove_file(&file).expect("remove");
        assert!(answer.expect("access check"), "the user owns the file");
        questions
            .can_run(&file)
            .expect_err("a missing file has no rules");
    }
}
