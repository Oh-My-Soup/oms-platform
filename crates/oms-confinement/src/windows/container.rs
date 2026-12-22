//! The `AppContainer` of a program: its name, its identity and its capabilities.

#![expect(
    unsafe_code,
    reason = "wraps the AppContainer and SID functions of Windows"
)]

use std::{
    ffi::{OsStr, OsString},
    fmt::{self, Write},
    io,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::Path,
    ptr,
};

use oms_platform_user::windows::to_wide;
use sha2::{Digest, Sha256};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, LocalFree},
    Security::{
        Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW},
        FreeSid,
        Isolation::{
            CreateAppContainerProfile, DeleteAppContainerProfile,
            DeriveAppContainerSidFromAppContainerName, GetAppContainerFolderPath,
        },
        PSID, SID_AND_ATTRIBUTES,
    },
    System::{Com::CoTaskMemFree, SystemServices::SE_GROUP_ENABLED},
};

use super::{setup_failed, storage::lock_registration};
use crate::{error::ConfinementError, policy::ConfinementPolicy};

/// Start of the name of every sandbox. With the 56 digits after it, the name has 60 of the 64
/// characters that Windows allows.
pub(super) const NAME_PREFIX: &str = "oms.";
const NAME_DIGEST_BYTES: usize = 28;

/// `internetClientServer` and `privateNetworkClientServer`.
const NETWORK_CAPABILITIES: [&str; 2] = ["S-1-15-3-2", "S-1-15-3-3"];

/// `registryRead`, the right to read what the registry shows to other containers. The socket library
/// reads its settings there, and without it `CreateProcessW` denies every start of a process.
const REGISTRY_CAPABILITY: &str = "S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681";

/// A registered container. Windows keeps a folder for it, the only one the program can write to.
pub(super) struct AppContainer {
    sid: PackageSid,
    capabilities: Vec<CapabilitySid>,
}

impl AppContainer {
    /// Register the container `name` with the capabilities for `policy`, or use the one that exists.
    ///
    /// The caller must hold the lease of its folder, or a cleanup could remove the registration.
    pub(super) fn create(name: &str, policy: &ConfinementPolicy) -> Result<Self, ConfinementError> {
        let sid = register(name).map_err(setup_failed("create the AppContainer"))?;
        let network = NETWORK_CAPABILITIES
            .into_iter()
            .filter(|_| policy.allow_network);
        let registry =
            (policy.allow_network || policy.allow_subprocess).then_some(REGISTRY_CAPABILITY);
        let capabilities = network
            .chain(registry)
            .map(CapabilitySid::parse)
            .collect::<io::Result<_>>()
            .map_err(setup_failed("prepare the capabilities"))?;
        Ok(Self { sid, capabilities })
    }

    pub(super) fn sid(&self) -> &PackageSid {
        &self.sid
    }

    /// The capabilities in the form that Windows wants. Valid as long as `self`.
    pub(super) fn capabilities(&self) -> Vec<SID_AND_ATTRIBUTES> {
        self.capabilities
            .iter()
            .map(|capability| SID_AND_ATTRIBUTES {
                Sid: capability.0,
                Attributes: SE_GROUP_ENABLED.cast_unsigned(),
            })
            .collect()
    }
}

/// Name of the container for the authorization domain and the program of `policy`.
pub(super) fn name_for(policy: &ConfinementPolicy, exec_path: &Path) -> String {
    container_name(
        &policy.authorization_domain_id,
        policy.artifact_digest.as_deref(),
        exec_path,
    )
}

/// The same domain and program always give the same name, and different ones never do. Without a
/// digest, the program is named by its path.
fn container_name(domain: &str, artifact_digest: Option<&str>, exec_path: &Path) -> String {
    let mut hash = Sha256::new();
    // The length keeps the end of the domain and the start of the rest apart.
    hash.update((domain.len() as u64).to_le_bytes());
    hash.update(domain);
    if let Some(digest) = artifact_digest {
        hash.update(b"digest:");
        hash.update(digest);
    } else {
        hash.update(b"path:");
        for unit in exec_path.as_os_str().encode_wide() {
            hash.update(unit.to_le_bytes());
        }
    }
    let mut name = NAME_PREFIX.to_owned();
    for byte in hash.finalize().iter().take(NAME_DIGEST_BYTES) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "writing to a string cannot fail"
        )]
        let _ = write!(name, "{byte:02x}");
    }
    name
}

fn register(name: &str) -> io::Result<PackageSid> {
    let name = to_wide(OsStr::new(name))?;
    let _lock = lock_registration()?;
    if let Some(sid) = create_profile(&name)? {
        return Ok(sid);
    }
    let sid = derive_sid(&name)?;
    if has_folder(&sid)? {
        return Ok(sid);
    }
    // An OMS that was killed while it registered the container left it without a folder.
    // SAFETY: the name ends with a null.
    check_hresult(unsafe { DeleteAppContainerProfile(name.as_ptr()) })?;
    create_profile(&name)?.ok_or_else(|| io::Error::from(io::ErrorKind::AlreadyExists))
}

/// Create the registration and the folder of a container, or return `None` if it is registered.
/// `name` must end with a null.
fn create_profile(name: &[u16]) -> io::Result<Option<PackageSid>> {
    let display_name = to_wide(OsStr::new("OMS sandbox"))?;
    let mut sid = ptr::null_mut();
    // SAFETY: the strings end with a null, there are no capabilities, and `sid` is writable.
    let result = unsafe {
        CreateAppContainerProfile(
            name.as_ptr(),
            display_name.as_ptr(),
            display_name.as_ptr(),
            ptr::null(),
            0,
            &raw mut sid,
        )
    };
    if result == hresult_from(ERROR_ALREADY_EXISTS) {
        return Ok(None);
    }
    check_hresult(result)?;
    Ok(Some(PackageSid(sid)))
}

/// The identity that belongs to a name, which must end with a null.
fn derive_sid(name: &[u16]) -> io::Result<PackageSid> {
    let mut sid = ptr::null_mut();
    // SAFETY: the name ends with a null, and `sid` is writable.
    check_hresult(unsafe {
        DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &raw mut sid)
    })?;
    Ok(PackageSid(sid))
}

/// Whether the folder of a registered container exists.
fn has_folder(sid: &PackageSid) -> io::Result<bool> {
    let sid = to_wide(OsStr::new(&sid.to_string()))?;
    let mut path = ptr::null_mut();
    // SAFETY: the SID ends with a null, and `path` is writable.
    let result = unsafe { GetAppContainerFolderPath(sid.as_ptr(), &raw mut path) };
    if result == hresult_from(ERROR_FILE_NOT_FOUND) {
        return Ok(false);
    }
    check_hresult(result)?;
    // SAFETY: the call succeeded, so `path` is a valid string.
    let folder = unsafe { read_wide(path) };
    // SAFETY: the function allocated `path` for `CoTaskMemFree`, and it is not used again.
    unsafe { CoTaskMemFree(path.cast()) };
    Ok(Path::new(&folder).is_dir())
}

/// Copy a string that ends with a null.
///
/// # Safety
///
/// Every unit of `text` up to the null must be readable.
unsafe fn read_wide(text: *const u16) -> OsString {
    let mut end = text;
    // SAFETY: the caller guarantees that every unit up to the null can be read.
    while unsafe { end.read() } != 0 {
        // SAFETY: the unit at `end` is not the null, so the next one belongs to the string too.
        end = unsafe { end.add(1) };
    }
    // SAFETY: both pointers are in the same string, and `end` is not before `text`.
    let length = unsafe { end.offset_from_unsigned(text) };
    // SAFETY: as above, `length` units can be read, and nothing changes them.
    OsString::from_wide(unsafe { std::slice::from_raw_parts(text, length) })
}

/// Remove the registration and the folder of a container that no process uses.
pub(super) fn unregister(name: &str) -> io::Result<()> {
    let name = to_wide(OsStr::new(name))?;
    let _lock = lock_registration()?;
    // SAFETY: the name ends with a null.
    check_hresult(unsafe { DeleteAppContainerProfile(name.as_ptr()) })
}

/// The form in which COM functions return a Windows error code.
const fn hresult_from(error: u32) -> i32 {
    (error | 0x8007_0000).cast_signed()
}

fn check_hresult(result: i32) -> io::Result<()> {
    if result >= 0 {
        return Ok(());
    }
    let code = result.cast_unsigned();
    Err(io::Error::from_raw_os_error(
        if code & 0xffff_0000 == 0x8007_0000 {
            (code & 0xffff).cast_signed()
        } else {
            result
        },
    ))
}

/// Identity of a container.
pub(super) struct PackageSid(PSID);

impl PackageSid {
    /// Valid as long as `self`.
    pub(super) fn as_ptr(&self) -> PSID {
        self.0
    }
}

impl Drop for PackageSid {
    fn drop(&mut self) {
        // SAFETY: the functions in `register` allocate the SID for `FreeSid`, and only this value
        // owns it.
        unsafe { FreeSid(self.0) };
    }
}

/// The usual form, such as `S-1-15-2-1`.
impl fmt::Display for PackageSid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = ptr::null_mut();
        // SAFETY: the SID is valid, and `text` is writable.
        if unsafe { ConvertSidToStringSidW(self.0, &raw mut text) } == 0 {
            return Err(fmt::Error);
        }
        // SAFETY: the function succeeded, so `text` is a valid string.
        let result = write!(f, "{}", unsafe { read_wide(text) }.display());
        // SAFETY: the function allocated `text` for `LocalFree`, and it is not used again.
        unsafe { LocalFree(text.cast()) };
        result
    }
}

/// Identity of a capability.
struct CapabilitySid(PSID);

impl CapabilitySid {
    fn parse(text: &str) -> io::Result<Self> {
        let text = to_wide(OsStr::new(text))?;
        let mut sid = ptr::null_mut();
        // SAFETY: the text ends with a null, and `sid` is writable.
        if unsafe { ConvertStringSidToSidW(text.as_ptr(), &raw mut sid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sid))
    }
}

impl Drop for CapabilitySid {
    fn drop(&mut self) {
        // SAFETY: ConvertStringSidToSidW allocated the SID for `LocalFree`, and only this value
        // owns it.
        unsafe { LocalFree(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_belongs_to_one_domain_and_one_program() {
        let path = Path::new(r"C:\module.exe");
        let name = container_name("domain", Some("aa"), path);
        assert_eq!(name.len(), 60);
        assert_eq!(
            name,
            container_name("domain", Some("aa"), Path::new(r"C:\other.exe")),
            "the digest names the program, wherever it is"
        );
        for other in [
            container_name("domain", Some("ab"), path),
            container_name("domain2", Some("aa"), path),
            container_name("domain", None, path),
            container_name("domain", None, Path::new(r"C:\other.exe")),
        ] {
            assert_ne!(name, other);
        }
    }

    #[test]
    fn capabilities_are_valid() {
        for capability in NETWORK_CAPABILITIES
            .into_iter()
            .chain([REGISTRY_CAPABILITY])
        {
            CapabilitySid::parse(capability).expect("valid SID");
        }
    }

    #[test]
    fn error_codes_survive_the_conversion() {
        let error = check_hresult(hresult_from(ERROR_ALREADY_EXISTS)).expect_err("an error");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(check_hresult(0).is_ok());
    }
}
