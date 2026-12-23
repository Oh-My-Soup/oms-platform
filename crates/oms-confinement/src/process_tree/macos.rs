//! Questions about processes that macOS answers through `libproc`.

#![expect(unsafe_code, reason = "wraps the libproc calls")]

use std::{io, mem, ptr};

/// Free entries for processes that start between counting and listing.
const SPARE_ENTRIES: usize = 16;

/// `PROC_FLAG_INEXIT` from `sys/proc_info.h`: the process is ending and runs no more of its code.
const IN_EXIT: u32 = 4;

/// Whether the process exists and has not ended. The ID 0 is the kernel itself.
pub(super) fn is_running(pid: u32) -> bool {
    libc::pid_t::try_from(pid).is_ok_and(|pid| pid > 0 && running_flags(query(pid)).is_some())
}

/// Ask the kernel about a process. It answers this short query for processes of other users too,
/// and fails with `ESRCH` for a zombie.
fn query(pid: libc::pid_t) -> io::Result<libc::proc_bsdshortinfo> {
    // SAFETY: `proc_bsdshortinfo` is a C struct made only of integers and integer arrays, so
    // all-zero bytes are a valid value.
    let mut info: libc::proc_bsdshortinfo = unsafe { mem::zeroed() };
    let size = libc::c_int::try_from(size_of_val(&info)).map_err(io::Error::other)?;
    // SAFETY: `info` is live and writable for the whole call, and `size` is its size.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDT_SHORTBSDINFO,
            0,
            (&raw mut info).cast(),
            size,
        )
    };
    if written == size {
        Ok(info)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The flags of a process, or `None` if it has ended. If the kernel refuses to answer, the process
/// can still run, so it counts as running without any flag.
fn running_flags(answer: io::Result<libc::proc_bsdshortinfo>) -> Option<u32> {
    match answer {
        Ok(info) => (info.pbsi_status != libc::SZOMB).then_some(info.pbsi_flags),
        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => None,
        Err(_) => Some(0),
    }
}

/// Whether a process that neither ended nor is ending belongs to the process group. Also true if
/// the kernel does not tell.
pub(super) fn group_has_running_member(group: libc::pid_t) -> bool {
    // SAFETY: a null buffer of size 0 only asks for the number of entries.
    let count = unsafe { libc::proc_listpgrppids(group, ptr::null_mut(), 0) };
    // The kernel counts the processes of all groups here, so only a failed call returns 0.
    let Some(count) = usize::try_from(count).ok().filter(|count| *count > 0) else {
        return true;
    };
    let mut members: Vec<libc::pid_t> = vec![0; count.saturating_add(SPARE_ENTRIES)];
    let Ok(size) = libc::c_int::try_from(size_of_val(members.as_slice())) else {
        return true;
    };
    // SAFETY: `members` is live and writable for the whole call, and `size` is its size in bytes.
    unsafe { libc::proc_listpgrppids(group, members.as_mut_ptr().cast(), size) };
    // Entries that were not filled in stay 0, which is no member.
    members
        .into_iter()
        .filter(|pid| *pid > 0)
        .filter_map(|pid| running_flags(query(pid)))
        .any(|flags| flags & IN_EXIT == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_of_another_user_is_running() {
        // `launchd` always runs, belongs to root and leads its own group.
        assert!(is_running(1));
        assert!(group_has_running_member(1));
    }

    #[test]
    fn only_a_missing_process_counts_as_ended() {
        let flags_after = |code| running_flags(Err(io::Error::from_raw_os_error(code)));
        assert_eq!(flags_after(libc::ESRCH), None);
        assert_eq!(flags_after(libc::EPERM), Some(0));
    }
}
