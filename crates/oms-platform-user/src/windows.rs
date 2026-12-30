//! Identity of the current user on Windows, and who owns and may change an object.

#![expect(unsafe_code, reason = "wraps the Windows security API")]

pub(crate) mod download_commit;

use std::{
    ffi::{OsStr, OsString, c_void},
    fmt, io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    ptr,
};

use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, GENERIC_ALL, GENERIC_WRITE, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
            SE_FILE_OBJECT, SE_KERNEL_OBJECT, SE_OBJECT_TYPE,
        },
        CopySid,
        Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
        DACL_SECURITY_INFORMATION, GetAce, GetLengthSid, GetTokenInformation,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
        FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
    },
    System::{
        SystemServices::{
            ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
            ACCESS_DENIED_CALLBACK_ACE_TYPE,
        },
        Threading::{GetCurrentProcess, OpenProcessToken},
        WindowsProgramming::GetUserNameW,
    },
};

pub use crate::paths::{retry_while_open, wide_path};

/// Every right that lets an account change an object, its contents or its access rules.
const WRITE_RIGHTS: u32 = GENERIC_ALL
    | GENERIC_WRITE
    | FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER;

/// The system account and the administrators. Both can take over every object anyway.
const ADMINISTRATIVE_SIDS: [&str; 2] = ["S-1-5-18", "S-1-5-32-544"];

/// "Creator owner" and "owner rights": rules for whoever owns the object, which is checked
/// separately.
const OWNER_SIDS: [&str; 2] = ["S-1-3-0", "S-1-3-4"];

/// Login name of the current user, without the domain.
#[must_use]
pub fn user_name() -> Option<String> {
    // UNLEN is 256, plus the closing null.
    let mut buffer = [0u16; 257];
    let mut length = 257;
    // SAFETY: `buffer` has `length` writable UTF-16 units.
    if unsafe { GetUserNameW(buffer.as_mut_ptr(), &raw mut length) } == 0 {
        return None;
    }
    // `length` includes the closing null.
    let name = buffer.get(..usize::try_from(length).ok()?.checked_sub(1)?)?;
    let name = OsString::from_wide(name).into_string().ok()?;
    Some(name).filter(|name| !name.trim().is_empty())
}

/// Security identifier (SID) of an account.
#[derive(Clone, PartialEq, Eq)]
pub struct Sid {
    /// The binary form, whose length is always a multiple of four bytes.
    words: Box<[u32]>,
}

impl Sid {
    /// The user that this process runs as, also while a thread impersonates another one.
    pub fn current_user() -> io::Result<Self> {
        let mut token = ptr::null_mut();
        // SAFETY: the function takes no arguments and returns a pseudo handle that is always valid.
        let process = unsafe { GetCurrentProcess() };
        // SAFETY: `process` is valid, and `token` is writable.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: OpenProcessToken succeeded, so `token` is an open handle that nothing else owns.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        Self::of_token(token.as_handle())
    }

    /// The user of an access token, which must be open with `TOKEN_QUERY`.
    pub fn of_token(token: BorrowedHandle<'_>) -> io::Result<Self> {
        // TOKEN_USER has 16 bytes and points to a SID of at most 68 bytes behind it.
        let mut buffer = [0u64; 16];
        let mut length = 0;
        // SAFETY: the buffer is writable, has the given 128 bytes and is aligned for TOKEN_USER.
        let status = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                buffer.as_mut_ptr().cast(),
                128,
                &raw mut length,
            )
        };
        if status == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: GetTokenInformation succeeded and wrote a TOKEN_USER to the start of the buffer.
        let user = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User };
        // SAFETY: the SID lies in the same buffer, which is still alive.
        unsafe { Self::copy_from(user.Sid) }
    }

    /// # Safety
    ///
    /// `sid` must point to a valid SID.
    unsafe fn copy_from(sid: PSID) -> io::Result<Self> {
        // SAFETY: the caller guarantees a valid SID.
        let length = unsafe { GetLengthSid(sid) };
        let mut words = vec![0u32; length.div_ceil(4) as usize].into_boxed_slice();
        // SAFETY: `words` has at least `length` writable bytes, and the caller guarantees `sid`.
        if unsafe { CopySid(length, words.as_mut_ptr().cast(), sid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { words })
    }
}

/// Writes the usual form, such as `S-1-5-18`.
impl fmt::Display for Sid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [header, authority_low, sub_authorities @ ..] = &*self.words else {
            return Err(fmt::Error);
        };
        // One byte revision, one byte count, then the authority as six bytes in network order.
        let [revision, _count, authority_high @ ..] = header.to_ne_bytes();
        let authority = u64::from(u16::from_be_bytes(authority_high)) << 32
            | u64::from(u32::from_be(*authority_low));
        write!(formatter, "S-{revision}-{authority}")?;
        for sub_authority in sub_authorities {
            write!(formatter, "-{sub_authority}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Sid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

/// The account that owns a kernel object, such as a named pipe. The handle needs `READ_CONTROL`,
/// which opening for reading includes.
pub fn object_owner(object: BorrowedHandle<'_>) -> io::Result<Sid> {
    ObjectSecurity::read(object, SE_KERNEL_OBJECT)?.owner()
}

/// A security descriptor that Windows allocated.
pub struct LocalDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is plain memory that this value owns and nothing changes.
unsafe impl Send for LocalDescriptor {}
// SAFETY: as above, shared access only reads it.
unsafe impl Sync for LocalDescriptor {}

impl LocalDescriptor {
    /// Parses the security descriptor definition language (SDDL).
    pub fn parse(definition: &str) -> io::Result<Self> {
        let definition = to_wide(OsStr::new(definition))?;
        let mut descriptor = ptr::null_mut();
        // SAFETY: `definition` ends with a null, and `descriptor` is writable. The size is
        // optional.
        let status = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                definition.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                ptr::null_mut(),
            )
        };
        if status == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    /// Points to a `SECURITY_DESCRIPTOR` that is valid as long as this value.
    #[must_use]
    pub fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }
}

impl Drop for LocalDescriptor {
    fn drop(&mut self) {
        // SAFETY: Windows allocated the descriptor with LocalAlloc, and only this value owns it.
        unsafe { LocalFree(self.0) };
    }
}

/// Owner and access rules of an open object.
pub(crate) struct ObjectSecurity {
    owner: PSID,
    access_rules: *mut ACL,
    /// Holds the memory that the two pointers point to.
    _descriptor: LocalDescriptor,
}

impl ObjectSecurity {
    /// Reads them from a file handle that has `READ_CONTROL`.
    pub(crate) fn of_file(file: BorrowedHandle<'_>) -> io::Result<Self> {
        Self::read(file, SE_FILE_OBJECT)
    }

    fn read(object: BorrowedHandle<'_>, kind: SE_OBJECT_TYPE) -> io::Result<Self> {
        let mut owner = ptr::null_mut();
        let mut access_rules = ptr::null_mut();
        let mut descriptor = ptr::null_mut();
        // SAFETY: the handle is open, and all four output pointers are writable or null, which is
        // allowed for the parts that are not requested.
        let status = unsafe {
            GetSecurityInfo(
                object.as_raw_handle(),
                kind,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner,
                ptr::null_mut(),
                &raw mut access_rules,
                ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(error_from(status));
        }
        Ok(Self {
            owner,
            access_rules,
            _descriptor: LocalDescriptor(descriptor),
        })
    }

    pub(crate) fn owner(&self) -> io::Result<Sid> {
        if self.owner.is_null() {
            return Err(io::Error::other("the object has no owner"));
        }
        // SAFETY: GetSecurityInfo returned the SID inside the descriptor that `self` keeps alive.
        unsafe { Sid::copy_from(self.owner) }
    }

    /// Whether the object belongs to `user`, or to an account that can take it over anyway.
    pub(crate) fn has_trusted_owner(&self, user: &Sid) -> io::Result<bool> {
        let owner = self.owner()?;
        Ok(owner == *user || is_listed(&owner, &ADMINISTRATIVE_SIDS))
    }

    /// Whether an account other than `user`, the owner and the administrative ones may change the
    /// object.
    pub(crate) fn is_writable_by_others(&self, user: &Sid) -> io::Result<bool> {
        Ok(self.allowed_accounts()?.iter().any(|(account, rights)| {
            rights & WRITE_RIGHTS != 0
                && account != user
                && !is_listed(account, &ADMINISTRATIVE_SIDS)
                && !is_listed(account, &OWNER_SIDS)
        }))
    }

    /// Whether an account other than `user`, the owner and the administrative ones may access the
    /// object at all.
    pub(crate) fn is_accessible_by_others(&self, user: &Sid) -> io::Result<bool> {
        Ok(self.allowed_accounts()?.iter().any(|(account, rights)| {
            *rights != 0
                && account != user
                && !is_listed(account, &ADMINISTRATIVE_SIDS)
                && !is_listed(account, &OWNER_SIDS)
        }))
    }

    /// The accounts that the rules admit, with their rights. Rules that take rights away are left
    /// out. Fails if the object has no rules, which opens it to everyone, or an unknown kind.
    pub(crate) fn allowed_accounts(&self) -> io::Result<Vec<(Sid, u32)>> {
        if self.access_rules.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "every user has access to it",
            ));
        }
        // SAFETY: GetSecurityInfo returned the list inside the descriptor that `self` keeps alive.
        let count = u32::from(unsafe { (*self.access_rules).AceCount });
        let mut accounts = Vec::new();
        for index in 0..count {
            let mut rule: *mut c_void = ptr::null_mut();
            // SAFETY: the list is valid as above, and `rule` is writable.
            if unsafe { GetAce(self.access_rules, index, &raw mut rule) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: GetAce succeeded, and every entry starts with an ACE_HEADER.
            let kind = u32::from(unsafe { (*rule.cast::<ACE_HEADER>()).AceType });
            match kind {
                ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {}
                ACCESS_DENIED_ACE_TYPE | ACCESS_DENIED_CALLBACK_ACE_TYPE => continue,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("it has an access rule of unknown kind {kind}"),
                    ));
                }
            }
            let rule = rule.cast::<ACCESS_ALLOWED_ACE>();
            // SAFETY: both kinds start with the layout of ACCESS_ALLOWED_ACE.
            let rights = unsafe { (*rule).Mask };
            // SAFETY: as above. This takes only an address and makes no reference, because the SID
            // is longer than the field.
            let sid = unsafe { &raw mut (*rule).SidStart };
            // SAFETY: the SID of the entry starts at `SidStart`.
            let account = unsafe { Sid::copy_from(sid.cast()) }?;
            accounts.push((account, rights));
        }
        Ok(accounts)
    }
}

fn is_listed(sid: &Sid, list: &[&str]) -> bool {
    list.contains(&sid.to_string().as_str())
}

/// UTF-16 with a closing null. Fails if the text contains a null.
pub fn to_wide(text: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = text.encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the text contains a null character",
        ));
    }
    wide.push(0);
    Ok(wide)
}

/// Converts the error that some functions return directly instead of through `GetLastError`.
pub(crate) fn error_from(status: u32) -> io::Error {
    io::Error::from_raw_os_error(status.cast_signed())
}

/// RAII owner of a `CRYPT_INTEGER_BLOB` allocated by Windows DPAPI (`LocalAlloc`).
struct LocalCryptoBlob {
    blob: CRYPT_INTEGER_BLOB,
    zeroize_on_drop: bool,
}

impl LocalCryptoBlob {
    fn as_slice(&self) -> io::Result<&[u8]> {
        let len = usize::try_from(self.blob.cbData).map_err(io::Error::other)?;
        if len == 0 {
            return Ok(&[]);
        }
        if self.blob.pbData.is_null() {
            return Err(io::Error::other(
                "DPAPI returned null buffer with non-zero length",
            ));
        }
        // SAFETY: `pbData` is a non-null `LocalAlloc` buffer of `cbData` initialized bytes owned
        // exclusively by `self` until `Drop`.
        Ok(unsafe { std::slice::from_raw_parts(self.blob.pbData, len) })
    }
}

impl Drop for LocalCryptoBlob {
    fn drop(&mut self) {
        if !self.blob.pbData.is_null() {
            if self.zeroize_on_drop
                && let Ok(len) = usize::try_from(self.blob.cbData)
                && len > 0
            {
                // SAFETY: `pbData` is exclusively owned writable memory of `len` bytes.
                let bytes = unsafe { std::slice::from_raw_parts_mut(self.blob.pbData, len) };
                zeroize::Zeroize::zeroize(bytes);
            }
            // SAFETY: `pbData` was allocated by Windows DPAPI via `LocalAlloc` and is freed once.
            unsafe { LocalFree(self.blob.pbData.cast()) };
        }
    }
}

/// Encrypts `plaintext` with Windows DPAPI bound to the current user and `entropy`.
pub(crate) fn dpapi_protect(plaintext: &[u8], entropy: &[u8]) -> io::Result<Vec<u8>> {
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "DPAPI plaintext exceeds u32")
        })?,
        pbData: plaintext.as_ptr().cast_mut(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "DPAPI entropy exceeds u32")
        })?,
        pbData: entropy.as_ptr().cast_mut(),
    };
    let mut data_out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: `data_in` and `entropy_blob` reference live byte slices that `CryptProtectData` only
    // reads; `data_out` is a writable out-parameter populated via `LocalAlloc` on success.
    let ok = unsafe {
        CryptProtectData(
            &raw const data_in,
            ptr::null(),
            &raw const entropy_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut data_out,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = LocalCryptoBlob {
        blob: data_out,
        zeroize_on_drop: false,
    };
    Ok(guard.as_slice()?.to_vec())
}

/// Decrypts a Windows DPAPI `ciphertext` blob bound to the current user and `entropy`.
pub(crate) fn dpapi_unprotect(ciphertext: &[u8], entropy: &[u8]) -> io::Result<Vec<u8>> {
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "DPAPI ciphertext exceeds u32")
        })?,
        pbData: ciphertext.as_ptr().cast_mut(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "DPAPI entropy exceeds u32")
        })?,
        pbData: entropy.as_ptr().cast_mut(),
    };
    let mut data_out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: `data_in` and `entropy_blob` reference live byte slices that `CryptUnprotectData`
    // only reads; `data_out` is a writable out-parameter populated via `LocalAlloc` on success.
    let ok = unsafe {
        CryptUnprotectData(
            &raw const data_in,
            ptr::null_mut(),
            &raw const entropy_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut data_out,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = LocalCryptoBlob {
        blob: data_out,
        zeroize_on_drop: true,
    };
    Ok(guard.as_slice()?.to_vec())
}

#[cfg(test)]
mod tests {
    use std::{
        process,
        sync::atomic::{AtomicU32, Ordering},
    };

    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Security::SECURITY_ATTRIBUTES,
        Storage::FileSystem::{FILE_ALL_ACCESS, PIPE_ACCESS_DUPLEX},
        System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE},
    };

    use super::*;
    use crate::private::OwnerOnlyDescriptor;

    /// Reads back the rules of a new named pipe. A pipe has the same rights as a file, and unlike
    /// files it has exact rules on Wine too.
    fn security_with(descriptor: PSECURITY_DESCRIPTOR) -> ObjectSecurity {
        static NEXT_PIPE: AtomicU32 = AtomicU32::new(0);
        let name = to_wide(OsStr::new(&format!(
            r"\\.\pipe\oms-test-{}-{}",
            process::id(),
            NEXT_PIPE.fetch_add(1, Ordering::Relaxed)
        )))
        .unwrap();
        let attributes = SECURITY_ATTRIBUTES {
            nLength: 24,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        // SAFETY: the name ends with a null, and the caller keeps the descriptor alive.
        let pipe = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE,
                1,
                0,
                0,
                0,
                &raw const attributes,
            )
        };
        assert_ne!(pipe, INVALID_HANDLE_VALUE, "{}", io::Error::last_os_error());
        // SAFETY: CreateNamedPipeW succeeded, so this is an open handle that nothing else owns.
        let pipe = unsafe { OwnedHandle::from_raw_handle(pipe) };
        ObjectSecurity::read(pipe.as_handle(), SE_KERNEL_OBJECT).unwrap()
    }

    #[test]
    fn owner_only_descriptors_admit_the_user_and_the_system() {
        let user = Sid::current_user().unwrap();
        for descriptor in [
            OwnerOnlyDescriptor::new_file().unwrap(),
            OwnerOnlyDescriptor::new_directory().unwrap(),
        ] {
            let security = security_with(descriptor.as_ptr());
            assert_eq!(security.owner().unwrap(), user);
            let accounts: Vec<_> = security
                .allowed_accounts()
                .unwrap()
                .into_iter()
                .map(|(account, rights)| (account.to_string(), rights))
                .collect();
            assert_eq!(
                accounts,
                [
                    (user.to_string(), FILE_ALL_ACCESS),
                    ("S-1-5-18".to_owned(), FILE_ALL_ACCESS)
                ]
            );
            assert!(!security.is_writable_by_others(&user).unwrap());
        }
    }

    #[test]
    fn only_foreign_rights_to_write_count() {
        let user = Sid::current_user().unwrap();
        let is_writable = |rule: &str| {
            let rules = format!("O:{user}D:P(A;;FA;;;{user}){rule}");
            let descriptor = LocalDescriptor::parse(&rules).unwrap();
            security_with(descriptor.as_ptr()).is_writable_by_others(&user)
        };
        for rights in ["FW", "FA", "WD", "WO", "SD", "DC"] {
            assert!(
                is_writable(&format!("(A;;{rights};;;WD)")).unwrap(),
                "{rights}"
            );
            assert!(
                is_writable(&format!("(A;;{rights};;;BU)")).unwrap(),
                "{rights}"
            );
        }
        for accepted in [
            "",
            "(A;;FR;;;WD)",
            "(A;;FA;;;BA)",
            "(D;;FW;;;WD)",
            "(A;;FA;;;CO)",
        ] {
            assert!(!is_writable(accepted).unwrap(), "{accepted}");
        }
    }

    #[test]
    fn a_foreign_owner_is_not_trusted() {
        let user = Sid::current_user().unwrap();
        let everyone = Sid {
            words: Box::new([
                u32::from_ne_bytes([1, 1, 0, 0]),
                u32::from_ne_bytes([0, 0, 0, 1]),
                0,
            ]),
        };
        let own = LocalDescriptor::parse(&format!("O:{user}D:P(A;;FA;;;{user})")).unwrap();
        let security = security_with(own.as_ptr());
        assert!(security.has_trusted_owner(&user).unwrap());
        assert!(!security.has_trusted_owner(&everyone).unwrap());
    }

    #[test]
    fn sids_have_their_usual_text_form() {
        let system = Sid {
            words: Box::new([
                u32::from_ne_bytes([1, 1, 0, 0]),
                u32::from_ne_bytes([0, 0, 0, 5]),
                18,
            ]),
        };
        assert_eq!(system.to_string(), "S-1-5-18");
        let user = Sid::current_user().unwrap();
        assert!(user.to_string().starts_with("S-1-5-"), "{user}");
        assert_eq!(user, Sid::current_user().unwrap());
    }

    #[test]
    fn the_user_has_a_name() {
        assert!(user_name().is_some());
    }
}
