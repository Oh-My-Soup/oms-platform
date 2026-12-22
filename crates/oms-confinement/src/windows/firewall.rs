//! Check of the services that keep an `AppContainer` off the network.

#![expect(unsafe_code, reason = "asks the Windows service manager")]

use std::{ffi::OsStr, io, ptr};

use oms_platform_user::windows::to_wide;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_HANDLE,
    SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
};

use crate::error::ConfinementError;

/// The filtering engine and the firewall, which gives it the rules for containers. Without them a
/// container without network capabilities can still connect.
const SERVICES: [&str; 2] = ["BFE", "mpssvc"];

pub(super) fn check_running() -> Result<(), ConfinementError> {
    are_running(&SERVICES).map_err(|source| ConfinementError::Unavailable {
        feature: "the Windows firewall service, which blocks the network of the sandbox,",
        source,
    })
}

fn are_running(names: &[&str]) -> io::Result<()> {
    // SAFETY: null pointers stand for this computer and the default database.
    let manager = ServiceHandle::new(unsafe {
        OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT)
    })?;
    for name in names {
        let wide_name = to_wide(OsStr::new(name))?;
        // SAFETY: the manager is open, and the name ends with a null.
        let service = ServiceHandle::new(unsafe {
            OpenServiceW(manager.0, wide_name.as_ptr(), SERVICE_QUERY_STATUS)
        })?;
        let mut status = SERVICE_STATUS::default();
        // SAFETY: the service is open for this query, and `status` is writable.
        if unsafe { QueryServiceStatus(service.0, &raw mut status) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if status.dwCurrentState != SERVICE_RUNNING {
            return Err(io::Error::other(format!(
                "the service {name} is not running"
            )));
        }
    }
    Ok(())
}

struct ServiceHandle(SC_HANDLE);

impl ServiceHandle {
    /// Take over the result of an open call.
    fn new(handle: SC_HANDLE) -> io::Result<Self> {
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }
}

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is open, and only this value owns it.
        unsafe { CloseServiceHandle(self.0) };
    }
}
