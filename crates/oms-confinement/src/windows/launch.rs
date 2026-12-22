//! Creation of the suspended process.

#![expect(unsafe_code, reason = "wraps CreateProcessW and its attribute list")]

use std::{
    ffi::OsString,
    io,
    marker::PhantomData,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::Path,
    ptr,
};

use oms_platform_user::windows::to_wide;
use windows_sys::Win32::{
    Security::SECURITY_CAPABILITIES,
    System::{
        Threading::{
            CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
            DETACHED_PROCESS, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
            InitializeProcThreadAttributeList,
            PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
            STARTUPINFOEXW, UpdateProcThreadAttribute,
        },
        WindowsProgramming::{
            PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT,
            PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
        },
    },
};

use super::{
    access::check_status, container::AppContainer, environment, setup_failed, storage,
    streams::Streams,
};
use crate::{error::ConfinementError, policy::ConfinementPolicy, process_tree::Job};

// Mitigations from winbase.h that `windows-sys` does not have. Each takes four bits, of which the
// value 1 means always on.
/// Data cannot be executed.
const MITIGATION_DEP: u64 = 1;
/// A corrupted heap ends the process.
const MITIGATION_HEAP_TERMINATE: u64 = 1 << 12;
/// Memory addresses are random.
const MITIGATION_BOTTOM_UP_ASLR: u64 = 1 << 16;
const MITIGATION_HIGH_ENTROPY_ASLR: u64 = 1 << 20;
/// No window system, whose part in the kernel is a common way out of sandboxes.
const MITIGATION_WIN32K_DISABLE: u64 = 1 << 28;
/// No old plug-in mechanisms that load libraries into every process.
const MITIGATION_EXTENSION_POINT_DISABLE: u64 = 1 << 32;
/// No fonts from memory or files.
const MITIGATION_FONT_DISABLE: u64 = 1 << 48;
/// No libraries from other computers or with a low integrity label, which files of a container have.
const MITIGATION_IMAGE_LOAD_NO_REMOTE: u64 = 1 << 52;
const MITIGATION_IMAGE_LOAD_NO_LOW_LABEL: u64 = 1 << 56;

const MITIGATIONS: u64 = MITIGATION_DEP
    | MITIGATION_HEAP_TERMINATE
    | MITIGATION_BOTTOM_UP_ASLR
    | MITIGATION_HIGH_ENTROPY_ASLR
    | MITIGATION_EXTENSION_POINT_DISABLE
    | MITIGATION_FONT_DISABLE
    | MITIGATION_IMAGE_LOAD_NO_REMOTE
    | MITIGATION_IMAGE_LOAD_NO_LOW_LABEL;

/// What to start, apart from the file of the program.
pub(super) struct Request<'sandbox> {
    pub(super) policy: &'sandbox ConfinementPolicy,
    pub(super) args: &'sandbox [OsString],
    pub(super) container: &'sandbox AppContainer,
    pub(super) job: &'sandbox Job,
    pub(super) streams: &'sandbox Streams,
}

/// A process whose first thread is suspended.
pub(super) struct LaunchedProgram {
    pub(super) process: OwnedHandle,
    pub(super) thread: OwnedHandle,
    pub(super) pid: u32,
}

/// Create the process of the file `program` in the container and the job of `request`.
///
/// # Errors
///
/// `SpawnFailed` if Windows refused to create the process.
pub(super) fn launch(
    request: &Request<'_>,
    program: &Path,
) -> Result<LaunchedProgram, ConfinementError> {
    let policy = request.policy;
    let system_root = environment::system_root()?;
    let environment = environment::block(
        &policy.allowed_env,
        &system_root,
        &storage::local_app_data()?,
    );
    let failed = || setup_failed("prepare the process");
    let mut command_line =
        environment::command_line(&policy.exec_path, request.args).map_err(failed())?;
    let program = to_wide(program.as_os_str()).map_err(failed())?;
    let working_dir = to_wide(system_root.as_os_str()).map_err(failed())?;

    let mut capabilities = request.container.capabilities();
    let security = SECURITY_CAPABILITIES {
        AppContainerSid: request.container.sid().as_ptr(),
        Capabilities: if capabilities.is_empty() {
            ptr::null_mut()
        } else {
            capabilities.as_mut_ptr()
        },
        CapabilityCount: u32::try_from(capabilities.len()).unwrap_or(u32::MAX),
        Reserved: 0,
    };
    let jobs = [request.job.as_raw_handle()];
    let handles = request.streams.inheritable();
    let (mitigations, console) = if policy.allow_subprocess {
        // Children get the hidden console of the program, and its host process needs the window
        // system.
        (MITIGATIONS, CREATE_NO_WINDOW)
    } else {
        // A console would need a second process.
        (MITIGATIONS | MITIGATION_WIN32K_DISABLE, DETACHED_PROCESS)
    };

    let mut attributes = AttributeList::new(6).map_err(failed())?;
    let mut set_attributes = || {
        attributes.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &security)?;
        attributes.set(
            PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
            &PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT,
        )?;
        attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigations)?;
        if !handles.is_empty() {
            attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles.as_slice())?;
        }
        if !policy.allow_subprocess {
            attributes.set(
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                &PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
            )?;
        }
        Ok(())
    };
    set_attributes().map_err(failed())?;

    let mut startup = STARTUPINFOEXW::default();
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the structure has 112 bytes"
    )]
    let startup_size = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.cb = startup_size;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    [
        startup.StartupInfo.hStdInput,
        startup.StartupInfo.hStdOutput,
        startup.StartupInfo.hStdError,
    ] = request.streams.standard_handles();
    startup.lpAttributeList = attributes.as_mut_ptr();

    let mut created = PROCESS_INFORMATION::default();
    let inheritable = request.streams.make_inheritable().map_err(failed())?;
    // SAFETY: the program, the command line and the directory end with a null and the environment
    // with two. Only the command line has to be writable. The attribute list and all that it points
    // to are alive, and with EXTENDED_STARTUPINFO_PRESENT the startup information is the start of a
    // STARTUPINFOEXW. The handle list limits inheritance to the streams. If there are none, nothing
    // is inherited.
    let status = unsafe {
        CreateProcessW(
            program.as_ptr(),
            command_line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            i32::from(!handles.is_empty()),
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT | console,
            environment.as_ptr().cast(),
            working_dir.as_ptr(),
            (&raw const startup).cast(),
            &raw mut created,
        )
    };
    // Asked before the guard is dropped, which calls Windows again.
    let result = check_status(status);
    drop(inheritable);
    result.map_err(|source| ConfinementError::SpawnFailed { source })?;
    // SAFETY: CreateProcessW succeeded, so both are open handles that nothing else owns.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(created.hProcess),
            OwnedHandle::from_raw_handle(created.hThread),
        )
    };
    Ok(LaunchedProgram {
        process,
        thread,
        pid: created.dwProcessId,
    })
}

/// The extra attributes of a new process. It points to values that live at least as long.
struct AttributeList<'values> {
    /// Memory in units that are aligned for pointers.
    memory: Box<[usize]>,
    values: PhantomData<&'values ()>,
}

impl<'values> AttributeList<'values> {
    /// An empty list with room for `count` attributes.
    fn new(count: u32) -> io::Result<Self> {
        let mut bytes = 0;
        // SAFETY: a null list only asks for the size, which is written to `bytes`. The call then
        // reports an error although it did what it should.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &raw mut bytes) };
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut memory = vec![0usize; bytes.div_ceil(size_of::<usize>())].into_boxed_slice();
        // SAFETY: `memory` has at least `bytes` writable bytes.
        let status = unsafe {
            InitializeProcThreadAttributeList(memory.as_mut_ptr().cast(), count, 0, &raw mut bytes)
        };
        check_status(status)?;
        Ok(Self {
            memory,
            values: PhantomData,
        })
    }

    /// Add `attribute`, whose type must be `Value`.
    fn set<Value: ?Sized>(&mut self, attribute: u32, value: &'values Value) -> io::Result<()> {
        // SAFETY: the list is initialized, and `value` has the given size and outlives the list,
        // which only keeps the pointer.
        let status = unsafe {
            UpdateProcThreadAttribute(
                self.as_mut_ptr(),
                0,
                attribute as usize,
                ptr::from_ref(value).cast(),
                size_of_val(value),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        check_status(status)
    }

    fn as_mut_ptr(&mut self) -> *mut core::ffi::c_void {
        self.memory.as_mut_ptr().cast()
    }
}

impl Drop for AttributeList<'_> {
    fn drop(&mut self) {
        // SAFETY: `new` initialized the list, and it is not used again.
        unsafe { DeleteProcThreadAttributeList(self.as_mut_ptr()) };
    }
}
