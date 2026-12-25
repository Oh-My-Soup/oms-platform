//! Runs the filter program in a small BPF interpreter to check every branch.

#![allow(clippy::arithmetic_side_effects, reason = "test code")]

use super::*;
use crate::linux::seccomp::bpf::{
    BPF_JMP_JA, BPF_JMP_JEQ_K, BPF_JMP_JGE_K, BPF_JMP_JSET_K, BPF_LD_W_ABS, BPF_RET_K,
};

/// A Landlock ABI that covers truncation and signals.
const RECENT_ABI: u32 = 6;

fn build(allow_network: bool, allow_subprocess: bool) -> PreparedSeccomp {
    let policy = ConfinementPolicy::new("/bin/true", "filter-test")
        .with_allow_network(allow_network)
        .with_allow_subprocess(allow_subprocess);
    PreparedSeccomp::build(&policy, RECENT_ABI).unwrap()
}

/// Result of one syscall of the native architecture.
fn eval_native(filter: &PreparedSeccomp, nr: u32, args: [u64; 6]) -> u32 {
    eval_bpf(&filter.insns, arch::EXPECTED_AUDIT_ARCH, nr, args)
}

/// Minimal classic-BPF VM over `struct seccomp_data` to verify every filter branch.
fn eval_bpf(prog: &[SockFilter], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
    let mut data = [0u8; 64];
    data[0..4].copy_from_slice(&nr.to_ne_bytes());
    data[4..8].copy_from_slice(&arch.to_ne_bytes());
    for (index, arg) in args.iter().enumerate() {
        let off = 16 + index * 8;
        data[off..off + 8].copy_from_slice(&arg.to_ne_bytes());
    }

    let mut acc: u32 = 0;
    let mut pc: usize = 0;
    let mut steps = 0;
    while pc < prog.len() {
        steps += 1;
        assert!(steps <= prog.len() + 1, "infinite loop in BPF program");
        let insn = prog[pc];
        match insn.code {
            BPF_LD_W_ABS => {
                let off = insn.operand as usize;
                acc = u32::from_ne_bytes(data[off..off + 4].try_into().unwrap());
                pc += 1;
            }
            BPF_JMP_JA => {
                pc += 1 + insn.operand as usize;
            }
            BPF_JMP_JEQ_K => {
                pc += 1 + if acc == insn.operand {
                    insn.jt as usize
                } else {
                    insn.jf as usize
                };
            }
            BPF_JMP_JGE_K => {
                pc += 1 + if acc >= insn.operand {
                    insn.jt as usize
                } else {
                    insn.jf as usize
                };
            }
            BPF_JMP_JSET_K => {
                pc += 1 + if (acc & insn.operand) != 0 {
                    insn.jt as usize
                } else {
                    insn.jf as usize
                };
            }
            BPF_RET_K => return insn.operand,
            other => panic!("unsupported BPF opcode 0x{other:x}"),
        }
    }
    panic!("BPF program fell off end without RET");
}

#[test]
fn seccomp_blocks_wrong_arch_and_x32() {
    let filter = build(false, false);
    let prog = &filter.insns;

    // Wrong architecture (e.g. i386 compat) -> KILL_PROCESS
    assert_eq!(
        eval_bpf(prog, 0x4000_0003, 1, [0; 6]),
        SECCOMP_RET_KILL_PROCESS
    );

    // x32 ABI syscall bit on x86_64 -> KILL_PROCESS
    if let Some(x32) = arch::X32_SYSCALL_BIT {
        assert_eq!(
            eval_bpf(prog, arch::EXPECTED_AUDIT_ARCH, x32 | 1, [0; 6]),
            SECCOMP_RET_KILL_PROCESS
        );
    }
}

#[test]
fn seccomp_default_policy_enforces_network_subprocess_and_dangerous_syscalls() {
    let filter = build(false, false);
    let prog = &filter.insns;
    let audit_arch = arch::EXPECTED_AUDIT_ARCH;

    // Every always-denied syscall -> EPERM
    for &nr in arch::ALWAYS_DENIED {
        assert_eq!(
            eval_bpf(prog, audit_arch, nr, [0; 6]),
            RET_EPERM,
            "syscall {nr}"
        );
    }

    // Subprocess syscalls -> EPERM
    for &nr in arch::SUBPROCESS_DENIED {
        assert_eq!(
            eval_bpf(prog, audit_arch, nr, [0; 6]),
            RET_EPERM,
            "syscall {nr}"
        );
    }

    // Network syscalls -> EPERM
    for &nr in arch::NETWORK_DENIED.iter().chain(arch::SOCKET_IO) {
        assert_eq!(
            eval_bpf(prog, audit_arch, nr, [0; 6]),
            RET_EPERM,
            "syscall {nr}"
        );
    }

    // clone3 -> ENOSYS (glibc pthread fallback)
    assert_eq!(
        eval_bpf(prog, audit_arch, arch::SYS_CLONE3, [0; 6]),
        RET_ENOSYS
    );

    // clone with CLONE_THREAD -> ALLOW
    assert_eq!(
        eval_bpf(
            prog,
            audit_arch,
            arch::SYS_CLONE,
            [u64::from(CLONE_THREAD), 0, 0, 0, 0, 0]
        ),
        SECCOMP_RET_ALLOW
    );

    // clone without CLONE_THREAD (fork-like) -> EPERM
    assert_eq!(
        eval_bpf(
            prog,
            audit_arch,
            arch::SYS_CLONE,
            [libc::SIGCHLD as u64, 0, 0, 0, 0, 0]
        ),
        RET_EPERM
    );

    // clone with CLONE_THREAD | CLONE_NEWUSER -> EPERM
    assert_eq!(
        eval_bpf(
            prog,
            audit_arch,
            arch::SYS_CLONE,
            [u64::from(CLONE_THREAD | CLONE_NEWUSER), 0, 0, 0, 0, 0]
        ),
        RET_EPERM
    );

    // clone with high bits set -> EPERM
    assert_eq!(
        eval_bpf(
            prog,
            audit_arch,
            arch::SYS_CLONE,
            [(1u64 << 32) | u64::from(CLONE_THREAD), 0, 0, 0, 0, 0]
        ),
        RET_EPERM
    );

    // socketpair(AF_UNIX) -> ALLOW, socketpair(AF_INET) -> EPERM
    assert_eq!(
        eval_bpf(
            prog,
            audit_arch,
            arch::SYS_SOCKETPAIR,
            [u64::from(AF_UNIX_U32), 0, 0, 0, 0, 0]
        ),
        SECCOMP_RET_ALLOW
    );
    assert_eq!(
        eval_bpf(
            prog,
            audit_arch,
            arch::SYS_SOCKETPAIR,
            [libc::AF_INET as u64, 0, 0, 0, 0, 0]
        ),
        RET_EPERM
    );

    // clone with CLONE_NEWTIME -> EPERM
    assert_eq!(
        eval_bpf(
            prog,
            audit_arch,
            arch::SYS_CLONE,
            [u64::from(CLONE_THREAD | CLONE_NEWTIME), 0, 0, 0, 0, 0]
        ),
        RET_EPERM
    );

    // prctl(PR_SET_PDEATHSIG / PR_SET_DUMPABLE / PR_SET_PTRACER) -> EPERM; benign prctl -> ALLOW
    for blocked_op in [PR_SET_PDEATHSIG, PR_SET_DUMPABLE, PR_SET_PTRACER] {
        assert_eq!(
            eval_bpf(
                prog,
                audit_arch,
                arch::SYS_PRCTL,
                [u64::from(blocked_op), 0, 0, 0, 0, 0]
            ),
            RET_EPERM,
            "prctl op {blocked_op:#x} must be EPERM"
        );
    }
    assert_eq!(
        eval_bpf(
            prog,
            audit_arch,
            arch::SYS_PRCTL,
            [(1u64 << 32) | u64::from(PR_SET_PDEATHSIG), 0, 0, 0, 0, 0]
        ),
        RET_EPERM
    );
    assert_eq!(
        eval_bpf(
            prog,
            audit_arch,
            arch::SYS_PRCTL,
            [libc::PR_GET_NO_NEW_PRIVS as u64, 0, 0, 0, 0, 0]
        ),
        SECCOMP_RET_ALLOW
    );

    // Normal read/write/execve allowed
    assert_eq!(
        eval_bpf(
            prog,
            audit_arch,
            u32::try_from(libc::SYS_read).unwrap(),
            [0; 6]
        ),
        SECCOMP_RET_ALLOW
    );
    assert_eq!(
        eval_bpf(
            prog,
            audit_arch,
            u32::try_from(libc::SYS_execve).unwrap(),
            [0; 6]
        ),
        SECCOMP_RET_ALLOW
    );
}

#[test]
fn seccomp_allows_prlimit64_only_on_the_calling_process() {
    let prlimit64 = u32::try_from(libc::SYS_prlimit64).unwrap();
    for (allow_network, allow_subprocess) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let filter = build(allow_network, allow_subprocess);
        for (pid, expected) in [
            (0, SECCOMP_RET_ALLOW),
            (1234, RET_EPERM),
            (1 << 32, RET_EPERM),
            (u64::MAX, RET_EPERM),
        ] {
            assert_eq!(
                eval_bpf(
                    &filter.insns,
                    arch::EXPECTED_AUDIT_ARCH,
                    prlimit64,
                    [pid, 0, 0, 0, 0, 0]
                ),
                expected,
                "pid={pid:#x} allow_network={allow_network} allow_subprocess={allow_subprocess}"
            );
        }
    }
}

#[test]
fn seccomp_allow_network_and_subprocess_still_blocks_escape_syscalls() {
    let filter = build(true, true);
    let prog = &filter.insns;
    let audit_arch = arch::EXPECTED_AUDIT_ARCH;

    // Always-denied escape syscalls STILL blocked
    for &nr in arch::ALWAYS_DENIED {
        assert_eq!(
            eval_bpf(prog, audit_arch, nr, [0; 6]),
            RET_EPERM,
            "syscall {nr}"
        );
    }
    // clone with namespace flag STILL blocked
    assert_eq!(
        eval_bpf(
            prog,
            audit_arch,
            arch::SYS_CLONE,
            [u64::from(CLONE_NEWNET), 0, 0, 0, 0, 0]
        ),
        RET_EPERM
    );
    // clone without CLONE_THREAD (fork) now allowed
    assert_eq!(
        eval_bpf(
            prog,
            audit_arch,
            arch::SYS_CLONE,
            [libc::SIGCHLD as u64, 0, 0, 0, 0, 0]
        ),
        SECCOMP_RET_ALLOW
    );
    // socket now allowed
    assert_eq!(
        eval_bpf(
            prog,
            audit_arch,
            u32::try_from(libc::SYS_socket).unwrap(),
            [libc::AF_INET as u64, 0, 0, 0, 0, 0]
        ),
        SECCOMP_RET_ALLOW
    );
}

#[test]
fn metadata_changes_and_truncation_need_a_write_path() {
    let read_only = ConfinementPolicy::new("/bin/true", "metadata").with_read_only_path("/usr");
    let writing = read_only.clone().with_read_write_path("/tmp");
    let ioctl = |request: u32| [3, u64::from(request), 0, 0, 0, 0];

    for abi in [1, 2, 3, 6, 9] {
        let filter = PreparedSeccomp::build(&read_only, abi).unwrap();
        for &nr in arch::METADATA_DENIED.iter().chain(&[arch::SYS_TRUNCATE]) {
            assert_eq!(
                eval_native(&filter, nr, [0; 6]),
                RET_EPERM,
                "{nr}, ABI {abi}"
            );
        }
        for request in [FS_IOC_SETFLAGS, FS_IOC_FSSETXATTR] {
            assert_eq!(
                eval_native(&filter, arch::SYS_IOCTL, ioctl(request)),
                RET_EPERM
            );
        }

        let filter = PreparedSeccomp::build(&writing, abi).unwrap();
        for &nr in arch::METADATA_DENIED {
            assert_eq!(
                eval_native(&filter, nr, [0; 6]),
                SECCOMP_RET_ALLOW,
                "{nr}, ABI {abi}"
            );
        }
        assert_eq!(
            eval_native(&filter, arch::SYS_IOCTL, ioctl(FS_IOC_SETFLAGS)),
            SECCOMP_RET_ALLOW
        );
    }
}

#[test]
fn truncation_is_covered_before_landlock_does_it() {
    let policy = ConfinementPolicy::new("/bin/true", "truncate").with_read_write_path("/tmp");
    let open_calls = |flags: u32| {
        let flags = u64::from(flags);
        let open = arch::SYS_OPEN.map(|nr| (nr, [0, flags, 0, 0, 0, 0]));
        open.into_iter()
            .chain([(arch::SYS_OPENAT, [0, 0, flags, 0, 0, 0])])
    };

    for abi in [1, 2] {
        let filter = PreparedSeccomp::build(&policy, abi).unwrap();
        assert_eq!(eval_native(&filter, arch::SYS_TRUNCATE, [0; 6]), RET_EPERM);
        assert_eq!(eval_native(&filter, arch::SYS_OPENAT2, [0; 6]), RET_ENOSYS);
        for (flags, expected) in [
            (0, SECCOMP_RET_ALLOW),
            (O_WRONLY, SECCOMP_RET_ALLOW),
            (O_WRONLY | O_TRUNC, SECCOMP_RET_ALLOW),
            (O_RDWR | O_TRUNC, SECCOMP_RET_ALLOW),
            (O_TRUNC, RET_EPERM),
            (O_WRONLY | O_RDWR | O_TRUNC, RET_EPERM),
        ] {
            for (nr, args) in open_calls(flags) {
                assert_eq!(
                    eval_native(&filter, nr, args),
                    expected,
                    "syscall {nr}, flags {flags:#o}, ABI {abi}"
                );
            }
        }
    }

    let filter = PreparedSeccomp::build(&policy, 3).unwrap();
    for (nr, args) in
        open_calls(O_TRUNC).chain([(arch::SYS_TRUNCATE, [0; 6]), (arch::SYS_OPENAT2, [0; 6])])
    {
        assert_eq!(eval_native(&filter, nr, args), SECCOMP_RET_ALLOW, "{nr}");
    }
}

#[test]
fn signals_stay_in_the_sandbox_before_landlock_does_it() {
    const OWN_PID: u32 = 4321;
    let own = u64::from(OWN_PID);

    for (abi, allow_subprocess) in [(1, false), (5, false), (5, true)] {
        let policy =
            ConfinementPolicy::new("/bin/true", "signals").with_allow_subprocess(allow_subprocess);
        let mut filter = PreparedSeccomp::build(&policy, abi).unwrap();
        assert_eq!(
            eval_native(&filter, arch::SYS_KILL, [own, 0, 0, 0, 0, 0]),
            RET_EPERM,
            "no pid is allowed before the own one is known"
        );
        filter.set_own_pid(OWN_PID);

        for &nr in arch::SIGNAL_SENDERS.iter().chain(&[arch::SYS_KILL]) {
            assert_eq!(
                eval_native(&filter, nr, [own, 0, 0, 0, 0, 0]),
                SECCOMP_RET_ALLOW,
                "syscall {nr}"
            );
            // The kernel reads the pid as an i32, so -1 may arrive with or without its high bits.
            for other in [
                1,
                own + 1,
                u64::from(u32::MAX),
                u64::MAX,
                u64::MAX - own + 1,
            ] {
                assert_eq!(
                    eval_native(&filter, nr, [other, 0, 0, 0, 0, 0]),
                    RET_EPERM,
                    "syscall {nr}, pid {other:#x}"
                );
            }
        }
        assert_eq!(
            eval_native(&filter, arch::SYS_KILL, [0; 6]),
            SECCOMP_RET_ALLOW,
            "the own process group"
        );

        for (nr, commands) in [
            (arch::SYS_FCNTL, [F_SETOWN, F_SETOWN_EX]),
            (arch::SYS_IOCTL, [FIOSETOWN, SIOCSPGRP]),
        ] {
            for command in commands {
                assert_eq!(
                    eval_native(&filter, nr, [3, u64::from(command), 1, 0, 0, 0]),
                    RET_EPERM
                );
            }
            assert_eq!(
                eval_native(&filter, nr, [3, 1, 0, 0, 0, 0]),
                SECCOMP_RET_ALLOW
            );
        }
    }

    // Landlock does it from here on.
    let filter = build(false, true);
    for &nr in arch::SIGNAL_SENDERS.iter().chain(&[arch::SYS_KILL]) {
        assert_eq!(
            eval_native(&filter, nr, [1, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
    }
}

#[test]
fn a_program_without_network_talks_to_its_children_only_over_connected_pairs() {
    let filter = build(false, true);
    for &nr in arch::SOCKET_IO {
        assert_eq!(eval_native(&filter, nr, [0; 6]), SECCOMP_RET_ALLOW, "{nr}");
    }
    for &nr in arch::NETWORK_DENIED {
        assert_eq!(eval_native(&filter, nr, [0; 6]), RET_EPERM, "{nr}");
    }
    for (kind, expected) in [
        (libc::SOCK_STREAM, SECCOMP_RET_ALLOW),
        (libc::SOCK_STREAM | libc::SOCK_CLOEXEC, SECCOMP_RET_ALLOW),
        (libc::SOCK_SEQPACKET, SECCOMP_RET_ALLOW),
        (libc::SOCK_DGRAM, RET_EPERM),
        (libc::SOCK_RAW | libc::SOCK_NONBLOCK, RET_EPERM),
    ] {
        let args = [
            u64::from(AF_UNIX_U32),
            u64::try_from(kind).unwrap(),
            0,
            0,
            0,
            0,
        ];
        assert_eq!(
            eval_native(&filter, arch::SYS_SOCKETPAIR, args),
            expected,
            "type {kind:#x}"
        );
    }
}

#[test]
fn network_access_can_exclude_local_sockets() {
    let policy = ConfinementPolicy::new("/bin/true", "unix").with_allow_network(true);
    let socket = |family: i32| [u64::try_from(family).unwrap(), 1, 0, 0, 0, 0];

    let all = PreparedSeccomp::build(&policy, RECENT_ABI).unwrap();
    let remote_only =
        PreparedSeccomp::build(&policy.with_allow_unix_sockets(false), RECENT_ABI).unwrap();
    for (family, expected) in [
        (libc::AF_INET, SECCOMP_RET_ALLOW),
        (libc::AF_INET6, SECCOMP_RET_ALLOW),
        (libc::AF_NETLINK, SECCOMP_RET_ALLOW),
        (libc::AF_UNIX, RET_EPERM),
    ] {
        assert_eq!(
            eval_native(&all, arch::SYS_SOCKET, socket(family)),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_native(&remote_only, arch::SYS_SOCKET, socket(family)),
            expected,
            "family {family}"
        );
    }
    let datagram_pair = [u64::from(AF_UNIX_U32), libc::SOCK_DGRAM as u64, 0, 0, 0, 0];
    assert_eq!(
        eval_native(&remote_only, arch::SYS_SOCKETPAIR, datagram_pair),
        RET_EPERM
    );
}

#[test]
fn process_groups_are_denied_unless_the_policy_allows_them() {
    let policy = ConfinementPolicy::new("/bin/true", "groups").with_allow_subprocess(true);
    let denied = PreparedSeccomp::build(&policy, RECENT_ABI).unwrap();
    let allowed =
        PreparedSeccomp::build(&policy.with_allow_process_groups(true), RECENT_ABI).unwrap();
    assert_eq!(eval_native(&denied, arch::SYS_SETPGID, [0; 6]), RET_EPERM);
    assert_eq!(
        eval_native(&allowed, arch::SYS_SETPGID, [0; 6]),
        SECCOMP_RET_ALLOW
    );
    let setsid = u32::try_from(libc::SYS_setsid).unwrap();
    assert_eq!(eval_native(&allowed, setsid, [0; 6]), RET_EPERM);
}

#[test]
fn sysv_ipc_syscalls_are_denied() {
    let sysv_ipc = [
        libc::SYS_shmget,
        libc::SYS_shmat,
        libc::SYS_shmctl,
        libc::SYS_shmdt,
        libc::SYS_semget,
        libc::SYS_semop,
        libc::SYS_semctl,
        libc::SYS_semtimedop,
        libc::SYS_msgget,
        libc::SYS_msgsnd,
        libc::SYS_msgrcv,
        libc::SYS_msgctl,
    ];
    for (allow_network, allow_subprocess) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let filter = build(allow_network, allow_subprocess);
        for nr in sysv_ipc {
            let nr = u32::try_from(nr).unwrap();
            assert_eq!(
                eval_native(&filter, nr, [0; 6]),
                RET_EPERM,
                "SysV IPC syscall {nr} must be denied (allow_network={allow_network}, allow_subprocess={allow_subprocess})"
            );
        }
    }
}

#[test]
fn scheduling_and_priority_syscalls_are_limited_to_calling_process() {
    let pid_arg0 = [
        libc::SYS_sched_setparam,
        libc::SYS_sched_setscheduler,
        libc::SYS_sched_setaffinity,
        libc::SYS_sched_setattr,
    ];
    for (allow_network, allow_subprocess) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let filter = build(allow_network, allow_subprocess);
        for nr in pid_arg0 {
            let nr = u32::try_from(nr).unwrap();
            for (pid, expected) in [
                (0, SECCOMP_RET_ALLOW),
                (1234, RET_EPERM),
                (1 << 32, RET_EPERM),
                (u64::MAX, RET_EPERM),
            ] {
                assert_eq!(
                    eval_native(&filter, nr, [pid, 0, 0, 0, 0, 0]),
                    expected,
                    "syscall {nr} pid={pid:#x}"
                );
            }
        }

        let setpriority = u32::try_from(libc::SYS_setpriority).unwrap();
        for (which, who, expected) in [
            (u64::from(libc::PRIO_PROCESS), 0, SECCOMP_RET_ALLOW),
            (u64::from(libc::PRIO_PROCESS), 1234, RET_EPERM),
            (u64::from(libc::PRIO_PROCESS), 1 << 32, RET_EPERM),
            ((1 << 32) | u64::from(libc::PRIO_PROCESS), 0, RET_EPERM),
            (u64::from(libc::PRIO_PGRP), 0, RET_EPERM),
            (u64::from(libc::PRIO_USER), 0, RET_EPERM),
        ] {
            assert_eq!(
                eval_native(&filter, setpriority, [which, who, 0, 0, 0, 0]),
                expected,
                "setpriority which={which:#x} who={who:#x}"
            );
        }

        let ioprio_set = u32::try_from(libc::SYS_ioprio_set).unwrap();
        for (which, who, expected) in [
            (1, 0, SECCOMP_RET_ALLOW),
            (1, 1234, RET_EPERM),
            (1, 1 << 32, RET_EPERM),
            ((1 << 32) | 1, 0, RET_EPERM),
            (2, 0, RET_EPERM),
            (3, 0, RET_EPERM),
        ] {
            assert_eq!(
                eval_native(&filter, ioprio_set, [which, who, 0, 0, 0, 0]),
                expected,
                "ioprio_set which={which:#x} who={who:#x}"
            );
        }
    }
}

#[test]
fn filter_builds_across_all_policy_and_abi_combinations() {
    for abi in [1, 2, 3, 5, 6] {
        for allow_network in [false, true] {
            for allow_subprocess in [false, true] {
                for allow_process_groups in [false, true] {
                    for allow_unix_sockets in [false, true] {
                        for read_only in [false, true] {
                            let mut policy = ConfinementPolicy::new("/bin/true", "all-combos")
                                .with_allow_network(allow_network)
                                .with_allow_subprocess(allow_subprocess)
                                .with_allow_process_groups(allow_process_groups)
                                .with_allow_unix_sockets(allow_unix_sockets);
                            if !read_only {
                                policy = policy.with_read_write_path("/tmp");
                            }
                            let filter = PreparedSeccomp::build(&policy, abi).unwrap();
                            assert_eq!(
                                eval_bpf(&filter.insns, 0x4000_0003, 1, [0; 6]),
                                SECCOMP_RET_KILL_PROCESS
                            );
                        }
                    }
                }
            }
        }
    }
}
