//! Check of a suspended process: Windows must really have built the sandbox that was asked for.

#![expect(unsafe_code, reason = "reads the token and the policies of a process")]

use std::{
    ffi::c_void,
    io,
    os::windows::io::{AsRawHandle, OwnedHandle},
};

use windows_sys::Win32::{
    Security::{
        EqualSid, GetTokenInformation, TOKEN_APPCONTAINER_INFORMATION, TOKEN_GROUPS,
        TOKEN_INFORMATION_CLASS, TokenAppContainerSid, TokenCapabilities, TokenIsAppContainer,
    },
    System::Threading::{
        GetProcessMitigationPolicy, PROCESS_MITIGATION_POLICY, ProcessChildProcessPolicy,
        ProcessSystemCallDisablePolicy,
    },
};

use super::{
    access::{AccessQuestions, check_status, open_token},
    container::AppContainer,
    setup_failed,
};
use crate::{error::ConfinementError, policy::ConfinementPolicy, process_tree::Job};

/// Room for a token with the few capabilities that OMS gives, in units aligned for pointers.
const TOKEN_BUFFER_UNITS: usize = 128;

pub(super) fn check(
    process: &OwnedHandle,
    job: &Job,
    container: &AppContainer,
    policy: &ConfinementPolicy,
) -> Result<(), ConfinementError> {
    find_missing(process, job, container, policy)
        .and_then(|missing| match missing {
            Some(missing) => Err(io::Error::other(format!("Windows did not apply {missing}"))),
            None => Ok(()),
        })
        .map_err(setup_failed("check the sandbox"))
}

/// Name the first part of the sandbox that is missing.
fn find_missing(
    process: &OwnedHandle,
    job: &Job,
    container: &AppContainer,
    policy: &ConfinementPolicy,
) -> io::Result<Option<&'static str>> {
    let token = open_token(process)?;
    if !is_app_container(&token, container)? {
        return Ok(Some("the AppContainer"));
    }
    if capability_count(&token)? != container.capabilities().len() {
        return Ok(Some("the capabilities"));
    }
    // There is no documented question for less privilege. So ask for its effect: a rule for all
    // containers must not count, while one for this container does.
    let questions = AccessQuestions::new(&token)?;
    let own_rule = format!("O:SYG:SYD:(A;;1;;;WD)(A;;1;;;{})", container.sid());
    if !questions.is_granted(&own_rule)?
        || questions.is_granted("O:SYG:SYD:(A;;1;;;WD)(A;;1;;;AC)")?
    {
        return Ok(Some("the lower privilege"));
    }
    if !job.contains(process)? {
        return Ok(Some("the job object"));
    }
    if !policy.allow_subprocess {
        if !has_policy(process, ProcessChildProcessPolicy)? {
            return Ok(Some("the ban on child processes"));
        }
        if !has_policy(process, ProcessSystemCallDisablePolicy)? {
            return Ok(Some("the ban on the window system"));
        }
    }
    Ok(None)
}

/// An answer of `GetTokenInformation`. Pointers in it point into the same buffer, so it is filled in
/// place.
struct TokenAnswer([u64; TOKEN_BUFFER_UNITS]);

impl TokenAnswer {
    const fn new() -> Self {
        Self([0; TOKEN_BUFFER_UNITS])
    }

    /// Fill the buffer with the structure that belongs to `class`, and point to its start.
    fn ask(
        &mut self,
        token: &OwnedHandle,
        class: TOKEN_INFORMATION_CLASS,
    ) -> io::Result<*const c_void> {
        let mut length = 0;
        #[expect(clippy::cast_possible_truncation, reason = "the buffer has 1024 bytes")]
        let size = size_of_val(&self.0) as u32;
        // SAFETY: the token is open, and the buffer has `size` writable bytes.
        let status = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                class,
                self.0.as_mut_ptr().cast(),
                size,
                &raw mut length,
            )
        };
        check_status(status)?;
        Ok(self.0.as_ptr().cast())
    }
}

fn is_app_container(token: &OwnedHandle, container: &AppContainer) -> io::Result<bool> {
    let mut answer = TokenAnswer::new();
    let is_container = answer.ask(token, TokenIsAppContainer)?.cast::<u32>();
    // SAFETY: the call succeeded, so the buffer, which is still alive, starts with a number.
    if unsafe { *is_container } == 0 {
        return Ok(false);
    }
    let mut answer = TokenAnswer::new();
    let information = answer
        .ask(token, TokenAppContainerSid)?
        .cast::<TOKEN_APPCONTAINER_INFORMATION>();
    // SAFETY: the call succeeded, so the buffer, which is still alive, starts with this structure.
    let sid = unsafe { (*information).TokenAppContainer };
    // SAFETY: a SID in the answer is valid while the buffer is, and that of the container always.
    Ok(!sid.is_null() && unsafe { EqualSid(sid, container.sid().as_ptr()) } != 0)
}

fn capability_count(token: &OwnedHandle) -> io::Result<usize> {
    let mut answer = TokenAnswer::new();
    let groups = answer.ask(token, TokenCapabilities)?.cast::<TOKEN_GROUPS>();
    // SAFETY: the call succeeded, so the buffer, which is still alive, starts with this structure.
    Ok(unsafe { (*groups).GroupCount } as usize)
}

/// Whether the first switch of a mitigation policy is on. For the policies used here, it is the one
/// that denies everything.
fn has_policy(process: &OwnedHandle, policy: PROCESS_MITIGATION_POLICY) -> io::Result<bool> {
    let mut flags = 0u32;
    // SAFETY: the process handle is open, and these policies are structures of 32 bits of flags.
    let status = unsafe {
        GetProcessMitigationPolicy(
            process.as_raw_handle(),
            policy,
            (&raw mut flags).cast(),
            size_of_val(&flags),
        )
    };
    check_status(status)?;
    Ok(flags & 1 != 0)
}
