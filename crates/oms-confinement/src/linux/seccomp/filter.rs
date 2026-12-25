//! The seccomp-BPF policy program, the kernel support probe and the `pre_exec` installation.

#![expect(unsafe_code, reason = "wraps the raw seccomp(2) syscall")]

use std::io;

use super::bpf::{BpfBuilder, JumpTarget, Label, SockFilter};
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use super::syscalls::arch;
use crate::{error::ConfinementError, policy::ConfinementPolicy};

// seccomp(2) operations
const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
const SECCOMP_GET_ACTION_AVAIL: libc::c_uint = 2;

// seccomp BPF return actions
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

const RET_EPERM: u32 = SECCOMP_RET_ERRNO | (libc::EPERM as u32 & 0xffff);
const RET_ENOSYS: u32 = SECCOMP_RET_ERRNO | (libc::ENOSYS as u32 & 0xffff);

// Offsets into `struct seccomp_data` (little-endian x86_64 / aarch64)
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARG0_LO: u32 = 16;
const OFFSET_ARG0_HI: u32 = 20;
const OFFSET_ARG1_LO: u32 = 24;
const OFFSET_ARG1_HI: u32 = 28;
const OFFSET_ARG2_LO: u32 = 32;

// clone(2) flags (<linux/sched.h>)
const CLONE_NEWTIME: u32 = 0x0000_0080;
const CLONE_THREAD: u32 = 0x0001_0000;
const CLONE_NEWNS: u32 = 0x0002_0000;
const CLONE_NEWCGROUP: u32 = 0x0200_0000;
const CLONE_NEWUTS: u32 = 0x0400_0000;
const CLONE_NEWIPC: u32 = 0x0800_0000;
const CLONE_NEWUSER: u32 = 0x1000_0000;
const CLONE_NEWPID: u32 = 0x2000_0000;
const CLONE_NEWNET: u32 = 0x4000_0000;

const CLONE_NAMESPACE_MASK: u32 = CLONE_NEWTIME
    | CLONE_NEWNS
    | CLONE_NEWCGROUP
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET;

// prctl(2) operations blocked inside confined children (<linux/prctl.h>)
const PR_SET_PDEATHSIG: u32 = 1;
const PR_SET_DUMPABLE: u32 = 4;
const PR_SET_PTRACER: u32 = 0x5961_6d61;

const AF_UNIX_U32: u32 = libc::AF_UNIX as u32;

/// Set in `SOCK_DGRAM` and `SOCK_RAW`, but not in `SOCK_STREAM` and `SOCK_SEQPACKET`.
const SOCK_DGRAM_BIT: u32 = 2;

// setpriority(2) and ioprio_set(2) target selectors (<sys/resource.h>, <linux/ioprio.h>)
const PRIO_PROCESS: u32 = libc::PRIO_PROCESS;
const IOPRIO_WHO_PROCESS: u32 = 1;

// open(2) flags
const O_WRONLY: u32 = libc::O_WRONLY as u32;
const O_RDWR: u32 = libc::O_RDWR as u32;
const O_TRUNC: u32 = libc::O_TRUNC as u32;

// fcntl(2) commands and ioctl(2) requests that choose which process gets the signals of a file
const F_SETOWN: u32 = 8;
const F_SETOWN_EX: u32 = 15;
const FIOSETOWN: u32 = 0x8901;
const SIOCSPGRP: u32 = 0x8902;

// ioctl(2) requests that change inode flags through a descriptor opened for reading
const FS_IOC_SETFLAGS: u32 = 0x4008_6602;
const FS_IOC_FSSETXATTR: u32 = 0x401c_5820;

/// First Landlock ABI that controls truncation.
const LANDLOCK_ABI_TRUNCATE: u32 = 3;
/// First Landlock ABI that keeps signals inside the sandbox.
const LANDLOCK_ABI_SIGNAL_SCOPE: u32 = 6;

/// Binary representation of Linux `struct sock_fprog`.
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// Probe whether the running kernel supports `SECCOMP_SET_MODE_FILTER` with
/// `SECCOMP_RET_ERRNO` and `SECCOMP_RET_KILL_PROCESS` without mutating process state.
pub(crate) fn probe_seccomp_support() -> Result<(), ConfinementError> {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        return Err(ConfinementError::UnsupportedArchitecture {
            arch: std::env::consts::ARCH,
        });
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        for action in [SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS] {
            // SAFETY: SECCOMP_GET_ACTION_AVAIL only reads one `u32` through the pointer, and
            // `action` is a live `u32` for the whole call.
            let ret = unsafe {
                libc::syscall(
                    libc::SYS_seccomp,
                    SECCOMP_GET_ACTION_AVAIL,
                    0usize,
                    &raw const action,
                )
            };
            if ret != 0 {
                return Err(ConfinementError::SeccompUnavailable {
                    source: io::Error::last_os_error(),
                });
            }
        }
        Ok(())
    }
}

/// Pre-assembled seccomp-BPF filter program ready for zero-allocation installation in `pre_exec`.
pub(crate) struct PreparedSeccomp {
    insns: Vec<SockFilter>,
    own_pid_checks: Vec<usize>,
}

impl PreparedSeccomp {
    /// Build the filter for `policy`. It covers what Landlock with `landlock_abi` does not.
    pub(crate) fn build(
        policy: &ConfinementPolicy,
        landlock_abi: u32,
    ) -> Result<Self, ConfinementError> {
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let _ = (policy, landlock_abi);
            return Err(ConfinementError::UnsupportedArchitecture {
                arch: std::env::consts::ARCH,
            });
        }

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let allow_network = policy.allow_network;
            let allow_subprocess = policy.allow_subprocess;
            let restrict_unix_sockets = !allow_network || !policy.allow_unix_sockets;
            let read_only = policy.read_write_paths.is_empty();
            let mut builder = BpfBuilder::new();

            // 1. Validate syscall architecture (prevent 32-bit/compat syscall number bypasses) and
            //    block x32 ABI syscalls on x86_64. Place `Label::Kill` right here so conditional
            //    jumps to it never exceed classic BPF's `u8::MAX` offset as the denylist grows.
            builder.ld_abs(OFFSET_ARCH);
            if let Some(x32_bit) = arch::X32_SYSCALL_BIT {
                builder.jeq(
                    arch::EXPECTED_AUDIT_ARCH,
                    JumpTarget::Next,
                    JumpTarget::Label(Label::Kill),
                );
                builder.ld_abs(OFFSET_NR);
                builder.jge(
                    x32_bit,
                    JumpTarget::Label(Label::Kill),
                    JumpTarget::Label(Label::ArchOk),
                );
                builder.bind(Label::Kill);
                builder.ret(SECCOMP_RET_KILL_PROCESS);
                builder.bind(Label::ArchOk);
            } else {
                builder.jeq(
                    arch::EXPECTED_AUDIT_ARCH,
                    JumpTarget::Label(Label::ArchOk),
                    JumpTarget::Label(Label::Kill),
                );
                builder.bind(Label::Kill);
                builder.ret(SECCOMP_RET_KILL_PROCESS);
                builder.bind(Label::ArchOk);
                builder.ld_abs(OFFSET_NR);
            }

            // 3. Unconditionally blocked dangerous kernel/escape syscalls -> EPERM.
            deny_all(&mut builder, arch::ALWAYS_DENIED);
            if !policy.allow_process_groups {
                deny_all(&mut builder, &[arch::SYS_SETPGID]);
            }

            // 4. Subprocess spawning syscalls when `!allow_subprocess` -> EPERM.
            if !allow_subprocess {
                deny_all(&mut builder, arch::SUBPROCESS_DENIED);
            }

            // 5. Network syscalls when `!allow_network` -> EPERM. A program that starts others may
            //    talk to them over a socketpair. No other socket can exist then, because `socket`
            //    is denied and no descriptor above stderr is inherited.
            if !allow_network {
                deny_all(&mut builder, arch::NETWORK_DENIED);
                if !allow_subprocess {
                    deny_all(&mut builder, arch::SOCKET_IO);
                }
            }

            // Landlock has no right for metadata, so a process that may not write any file may not
            // change metadata either. The descriptor based calls work on files opened for reading.
            if read_only {
                deny_all(&mut builder, arch::METADATA_DENIED);
            }

            // truncate(2) works on a path. Landlock checks it only since ABI 3.
            if read_only || landlock_abi < LANDLOCK_ABI_TRUNCATE {
                deny_all(&mut builder, &[arch::SYS_TRUNCATE]);
            }
            if landlock_abi < LANDLOCK_ABI_TRUNCATE {
                deny_truncating_open_for_reading(&mut builder);
            }

            let unscoped_signals = landlock_abi < LANDLOCK_ABI_SIGNAL_SCOPE;
            if unscoped_signals {
                restrict_signals_to_own_process(&mut builder);
            }
            deny_ioctl_requests(&mut builder, read_only, unscoped_signals);

            // 6. Always return ENOSYS for clone3 so glibc pthread_create falls back to clone(2),
            //    allowing BPF inspection of clone flags (namespace flags + CLONE_THREAD).
            builder.jeq(
                arch::SYS_CLONE3,
                JumpTarget::Label(Label::Enosys),
                JumpTarget::Next,
            );

            // 7. Inspect clone(flags, ...):
            //    - Always reject non-zero high 32 bits and any CLONE_NEW* namespace flag.
            //    - When `!allow_subprocess`, require CLONE_THREAD (threads OK, fork-via-clone denied).
            builder.jeq(
                arch::SYS_CLONE,
                JumpTarget::Next,
                JumpTarget::Label(Label::SkipClone),
            );
            builder.ld_abs(OFFSET_ARG0_HI);
            builder.jeq(0, JumpTarget::Next, JumpTarget::Label(Label::Eperm));
            builder.ld_abs(OFFSET_ARG0_LO);
            builder.jset(
                CLONE_NAMESPACE_MASK,
                JumpTarget::Label(Label::Eperm),
                JumpTarget::Next,
            );
            if allow_subprocess {
                builder.ja(Label::Allow);
            } else {
                builder.jset(
                    CLONE_THREAD,
                    JumpTarget::Label(Label::Allow),
                    JumpTarget::Label(Label::Eperm),
                );
            }
            builder.bind(Label::SkipClone);

            // 8. When local sockets are off limits, restrict socketpair(domain, type, ...) to
            //    AF_UNIX pairs that stay connected to each other. A datagram socket could still
            //    send to the path of any socket.
            if restrict_unix_sockets {
                builder.jeq(
                    arch::SYS_SOCKETPAIR,
                    JumpTarget::Next,
                    JumpTarget::Label(Label::SkipSocketpair),
                );
                builder.ld_abs(OFFSET_ARG0_HI);
                builder.jeq(0, JumpTarget::Next, JumpTarget::Label(Label::Eperm));
                builder.ld_abs(OFFSET_ARG0_LO);
                builder.jeq(
                    AF_UNIX_U32,
                    JumpTarget::Next,
                    JumpTarget::Label(Label::Eperm),
                );
                builder.ld_abs(OFFSET_ARG1_LO);
                builder.jset(
                    SOCK_DGRAM_BIT,
                    JumpTarget::Label(Label::Eperm),
                    JumpTarget::Label(Label::Allow),
                );
                builder.bind(Label::SkipSocketpair);
            }

            // With network access, socket(domain, ...) must not reach local services such as D-Bus,
            // which can start programs outside the sandbox.
            if allow_network && restrict_unix_sockets {
                builder.jeq(
                    arch::SYS_SOCKET,
                    JumpTarget::Next,
                    JumpTarget::Label(Label::SkipSocket),
                );
                builder.ld_abs(OFFSET_ARG0_LO);
                builder.jeq(
                    AF_UNIX_U32,
                    JumpTarget::Label(Label::Eperm),
                    JumpTarget::Label(Label::Allow),
                );
                builder.bind(Label::SkipSocket);
            }

            // 9. Inspect prctl(option, ...): block PR_SET_PDEATHSIG (1), PR_SET_DUMPABLE (4),
            //    and PR_SET_PTRACER (0x59616d61), as well as any non-zero high 32 bits in arg0.
            builder.jeq(
                arch::SYS_PRCTL,
                JumpTarget::Next,
                JumpTarget::Label(Label::SkipPrctl),
            );
            builder.ld_abs(OFFSET_ARG0_HI);
            builder.jeq(0, JumpTarget::Next, JumpTarget::Label(Label::Eperm));
            builder.ld_abs(OFFSET_ARG0_LO);
            builder.jeq(
                PR_SET_PDEATHSIG,
                JumpTarget::Label(Label::Eperm),
                JumpTarget::Next,
            );
            builder.jeq(
                PR_SET_DUMPABLE,
                JumpTarget::Label(Label::Eperm),
                JumpTarget::Next,
            );
            builder.jeq(
                PR_SET_PTRACER,
                JumpTarget::Label(Label::Eperm),
                JumpTarget::Label(Label::Allow),
            );
            builder.bind(Label::SkipPrctl);

            // 10. Allow prlimit64 and scheduling/priority setters only on the calling process or
            //     thread (`pid == 0`, `PRIO_PROCESS`/`IOPRIO_WHO_PROCESS` with `who == 0`). Any
            //     other target could change limits, scheduling, CPU affinity or priorities of
            //     another process of the same user.
            for &nr in arch::SELF_PID_ARG0 {
                builder.jeq(
                    nr,
                    JumpTarget::Label(Label::CheckArg0Zero),
                    JumpTarget::Next,
                );
            }
            builder.jeq(
                arch::SYS_SETPRIORITY,
                JumpTarget::Label(Label::CheckSetpriority),
                JumpTarget::Next,
            );
            builder.jeq(
                arch::SYS_IOPRIO_SET,
                JumpTarget::Label(Label::CheckIoprioSet),
                JumpTarget::Label(Label::Allow),
            );

            builder.bind(Label::CheckSetpriority);
            builder.ld_abs(OFFSET_ARG0_HI);
            builder.jeq(0, JumpTarget::Next, JumpTarget::Label(Label::Eperm));
            builder.ld_abs(OFFSET_ARG0_LO);
            builder.jeq(
                PRIO_PROCESS,
                JumpTarget::Label(Label::CheckArg1Zero),
                JumpTarget::Label(Label::Eperm),
            );

            builder.bind(Label::CheckIoprioSet);
            builder.ld_abs(OFFSET_ARG0_HI);
            builder.jeq(0, JumpTarget::Next, JumpTarget::Label(Label::Eperm));
            builder.ld_abs(OFFSET_ARG0_LO);
            builder.jeq(
                IOPRIO_WHO_PROCESS,
                JumpTarget::Next,
                JumpTarget::Label(Label::Eperm),
            );

            builder.bind(Label::CheckArg1Zero);
            builder.ld_abs(OFFSET_ARG1_HI);
            builder.jeq(0, JumpTarget::Next, JumpTarget::Label(Label::Eperm));
            builder.ld_abs(OFFSET_ARG1_LO);
            builder.jeq(
                0,
                JumpTarget::Label(Label::Allow),
                JumpTarget::Label(Label::Eperm),
            );

            builder.bind(Label::CheckArg0Zero);
            builder.ld_abs(OFFSET_ARG0_HI);
            builder.jeq(0, JumpTarget::Next, JumpTarget::Label(Label::Eperm));
            builder.ld_abs(OFFSET_ARG0_LO);
            builder.jeq(
                0,
                JumpTarget::Label(Label::Allow),
                JumpTarget::Label(Label::Eperm),
            );

            // Terminal outcomes.
            builder.bind(Label::Allow);
            builder.ret(SECCOMP_RET_ALLOW);

            builder.bind(Label::Eperm);
            builder.ret(RET_EPERM);

            builder.bind(Label::Enosys);
            builder.ret(RET_ENOSYS);

            let program = builder.finish()?;
            Ok(Self {
                insns: program.insns,
                own_pid_checks: program.own_pid_checks,
            })
        }
    }

    /// Fill in the pid of the confined process. Async-signal-safe, so that the child can call it
    /// between fork and exec.
    pub(crate) fn set_own_pid(&mut self, pid: u32) {
        for position in &self.own_pid_checks {
            if let Some(insn) = self.insns.get_mut(*position) {
                insn.operand = pid;
            }
        }
    }

    /// Install the filter on the calling process, which cannot remove it again.
    ///
    /// Only one system call and no allocation, so this can run between `fork` and `exec`. Fails
    /// unless `PR_SET_NO_NEW_PRIVS` is set.
    pub(crate) fn install_in_child(&self) -> io::Result<()> {
        let len = u16::try_from(self.insns.len())
            .map_err(|_| io::Error::from_raw_os_error(libc::E2BIG))?;
        let prog = SockFprog {
            len,
            filter: self.insns.as_ptr(),
        };
        // SAFETY: `prog` is a live `#[repr(C)]` sock_fprog whose `filter` points to `len`
        // initialized instructions of `self`, and the kernel copies them during the call.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                0usize,
                &raw const prog,
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Return `EPERM` if the loaded value, a syscall number or an ioctl request, is in `denied`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn deny_all(builder: &mut BpfBuilder, denied: &[u32]) {
    for &value in denied {
        builder.jeq(value, JumpTarget::Label(Label::Eperm), JumpTarget::Next);
    }
}

/// Deny `O_TRUNC` in an open that is not for writing. Before ABI 3, Landlock only checks the right
/// to read for it, although the file is emptied.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn deny_truncating_open_for_reading(builder: &mut BpfBuilder) {
    // The flags of openat2 are in a struct that the filter cannot read. Callers fall back to openat.
    builder.jeq(
        arch::SYS_OPENAT2,
        JumpTarget::Label(Label::Enosys),
        JumpTarget::Next,
    );
    if let Some(open) = arch::SYS_OPEN {
        builder.jeq(open, JumpTarget::Next, JumpTarget::Label(Label::SkipOpen));
        builder.ld_abs(OFFSET_ARG1_LO);
        builder.ja(Label::OpenFlags);
        builder.bind(Label::SkipOpen);
    }
    builder.jeq(
        arch::SYS_OPENAT,
        JumpTarget::Next,
        JumpTarget::Label(Label::SkipOpenat),
    );
    builder.ld_abs(OFFSET_ARG2_LO);
    builder.bind(Label::OpenFlags);
    builder.jset(O_TRUNC, JumpTarget::Next, JumpTarget::Label(Label::Allow));
    // Only O_WRONLY and O_RDWR alone need the right to write. Both together open a file without
    // any right, but still truncate it.
    builder.jset(
        O_WRONLY,
        JumpTarget::Label(Label::OpenForWriting),
        JumpTarget::Next,
    );
    builder.jset(
        O_RDWR,
        JumpTarget::Label(Label::Allow),
        JumpTarget::Label(Label::Eperm),
    );
    builder.bind(Label::OpenForWriting);
    builder.jset(
        O_RDWR,
        JumpTarget::Label(Label::Eperm),
        JumpTarget::Label(Label::Allow),
    );
    builder.bind(Label::SkipOpenat);
}

/// Let the confined process send signals only to itself and to its process group. Every process of
/// that group is confined. The pid stays reserved as long as the group exists.
///
/// Processes that it starts have another pid, so they can only signal the whole group.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn restrict_signals_to_own_process(builder: &mut BpfBuilder) {
    builder.jeq(
        arch::SYS_KILL,
        JumpTarget::Next,
        JumpTarget::Label(Label::SkipKill),
    );
    builder.ld_abs(OFFSET_ARG0_LO);
    builder.jeq(0, JumpTarget::Label(Label::Allow), JumpTarget::Next);
    builder.jeq_own_pid(
        JumpTarget::Label(Label::Allow),
        JumpTarget::Label(Label::Eperm),
    );
    builder.bind(Label::SkipKill);

    for &nr in arch::SIGNAL_SENDERS {
        builder.jeq(nr, JumpTarget::Label(Label::OwnPid), JumpTarget::Next);
    }
    builder.ja(Label::SkipOwnPid);
    builder.bind(Label::OwnPid);
    builder.ld_abs(OFFSET_ARG0_LO);
    builder.jeq_own_pid(
        JumpTarget::Label(Label::Allow),
        JumpTarget::Label(Label::Eperm),
    );
    builder.bind(Label::SkipOwnPid);

    // The owner of a file gets a signal of the caller's choice when the file is ready.
    builder.jeq(
        arch::SYS_FCNTL,
        JumpTarget::Next,
        JumpTarget::Label(Label::SkipFcntl),
    );
    builder.ld_abs(OFFSET_ARG1_LO);
    builder.jeq(F_SETOWN, JumpTarget::Label(Label::Eperm), JumpTarget::Next);
    builder.jeq(
        F_SETOWN_EX,
        JumpTarget::Label(Label::Eperm),
        JumpTarget::Label(Label::Allow),
    );
    builder.bind(Label::SkipFcntl);
}

/// Deny the ioctl requests that do the same as calls which are denied elsewhere.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn deny_ioctl_requests(builder: &mut BpfBuilder, inode_flags: bool, signal_owner: bool) {
    if !inode_flags && !signal_owner {
        return;
    }
    builder.jeq(
        arch::SYS_IOCTL,
        JumpTarget::Next,
        JumpTarget::Label(Label::SkipIoctl),
    );
    builder.ld_abs(OFFSET_ARG1_LO);
    if inode_flags {
        deny_all(builder, &[FS_IOC_SETFLAGS, FS_IOC_FSSETXATTR]);
    }
    if signal_owner {
        deny_all(builder, &[FIOSETOWN, SIOCSPGRP]);
    }
    builder.ja(Label::Allow);
    builder.bind(Label::SkipIoctl);
}

#[cfg(test)]
mod tests;
