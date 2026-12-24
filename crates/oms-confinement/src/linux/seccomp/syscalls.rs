//! Syscall numbers that the filter checks, per CPU architecture.

// Syscall numbers not always present in older libc bindings:
#[cfg(target_arch = "x86_64")]
pub(super) mod arch {
    pub(in crate::linux::seccomp) const EXPECTED_AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
    pub(in crate::linux::seccomp) const X32_SYSCALL_BIT: Option<u32> = Some(0x4000_0000);

    pub(in crate::linux::seccomp) const SYS_CLONE: u32 = 56;
    pub(in crate::linux::seccomp) const SYS_CLONE3: u32 = 435;
    pub(in crate::linux::seccomp) const SYS_SOCKETPAIR: u32 = 53;
    pub(in crate::linux::seccomp) const SYS_PRCTL: u32 = 157;
    pub(in crate::linux::seccomp) const SYS_SETPRIORITY: u32 = 141;
    pub(in crate::linux::seccomp) const SYS_IOPRIO_SET: u32 = 251;
    pub(in crate::linux::seccomp) const SYS_SETPGID: u32 = 109;
    pub(in crate::linux::seccomp) const SYS_SOCKET: u32 = 41;
    pub(in crate::linux::seccomp) const SYS_IOCTL: u32 = 16;
    pub(in crate::linux::seccomp) const SYS_FCNTL: u32 = 72;
    pub(in crate::linux::seccomp) const SYS_OPEN: Option<u32> = Some(2);
    pub(in crate::linux::seccomp) const SYS_OPENAT: u32 = 257;
    pub(in crate::linux::seccomp) const SYS_OPENAT2: u32 = 437;
    pub(in crate::linux::seccomp) const SYS_TRUNCATE: u32 = 76;
    pub(in crate::linux::seccomp) const SYS_KILL: u32 = 62;

    pub(in crate::linux::seccomp) const ALWAYS_DENIED: &[u32] = &[
        29,  // shmget
        30,  // shmat
        31,  // shmctl
        64,  // semget
        65,  // semop
        66,  // semctl
        67,  // shmdt
        68,  // msgget
        69,  // msgsnd
        70,  // msgrcv
        71,  // msgctl
        101, // ptrace
        103, // syslog
        112, // setsid
        134, // uselib
        135, // personality
        154, // modify_ldt
        155, // pivot_root
        161, // chroot
        163, // acct
        165, // mount
        166, // umount2
        167, // swapon
        168, // swapoff
        169, // reboot
        170, // sethostname
        171, // setdomainname
        175, // init_module
        176, // delete_module
        179, // quotactl
        180, // nfsservctl
        212, // lookup_dcookie
        220, // semtimedop
        246, // kexec_load
        248, // add_key
        249, // request_key
        250, // keyctl
        272, // unshare
        298, // perf_event_open
        303, // name_to_handle_at
        304, // open_by_handle_at
        308, // setns
        310, // process_vm_readv
        311, // process_vm_writev
        312, // kcmp
        313, // finit_module
        320, // kexec_file_load
        321, // bpf
        323, // userfaultfd
        424, // pidfd_send_signal
        425, // io_uring_setup
        426, // io_uring_enter
        427, // io_uring_register
        428, // open_tree
        429, // move_mount
        430, // fsopen
        431, // fsconfig
        432, // fsmount
        433, // fspick
        434, // pidfd_open
        438, // pidfd_getfd
        440, // process_madvise
        442, // mount_setattr
        448, // process_mrelease
        467, // open_tree_attr
    ];

    pub(in crate::linux::seccomp) const SUBPROCESS_DENIED: &[u32] = &[
        57,  // fork
        58,  // vfork
        322, // execveat
    ];

    pub(in crate::linux::seccomp) const NETWORK_DENIED: &[u32] = &[
        41,  // socket
        42,  // connect
        43,  // accept
        49,  // bind
        50,  // listen
        288, // accept4
        299, // recvmmsg
        307, // sendmmsg
    ];

    /// Reading and writing a socket that is already open.
    pub(in crate::linux::seccomp) const SOCKET_IO: &[u32] = &[
        44, // sendto
        45, // recvfrom
        46, // sendmsg
        47, // recvmsg
    ];

    /// Changes of mode, owner, timestamps, extended attributes and inode flags.
    pub(in crate::linux::seccomp) const METADATA_DENIED: &[u32] = &[
        90,  // chmod
        91,  // fchmod
        92,  // chown
        93,  // fchown
        94,  // lchown
        132, // utime
        188, // setxattr
        189, // lsetxattr
        190, // fsetxattr
        197, // removexattr
        198, // lremovexattr
        199, // fremovexattr
        235, // utimes
        260, // fchownat
        261, // futimesat
        268, // fchmodat
        280, // utimensat
        452, // fchmodat2
        463, // setxattrat
        466, // removexattrat
        469, // file_setattr
    ];

    /// Calls that target the process or thread in their first argument and are allowed only for
    /// `pid == 0` (the calling process or thread).
    pub(in crate::linux::seccomp) const SELF_PID_ARG0: &[u32] = &[
        142, // sched_setparam
        144, // sched_setscheduler
        203, // sched_setaffinity
        302, // prlimit64
        314, // sched_setattr
    ];

    /// Calls that send a signal to the process or thread in their first argument, except `kill`.
    pub(in crate::linux::seccomp) const SIGNAL_SENDERS: &[u32] = &[
        129, // rt_sigqueueinfo
        200, // tkill
        234, // tgkill
        297, // rt_tgsigqueueinfo
    ];
}

#[cfg(target_arch = "aarch64")]
pub(super) mod arch {
    pub(in crate::linux::seccomp) const EXPECTED_AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64
    pub(in crate::linux::seccomp) const X32_SYSCALL_BIT: Option<u32> = None;

    pub(in crate::linux::seccomp) const SYS_CLONE: u32 = 220;
    pub(in crate::linux::seccomp) const SYS_CLONE3: u32 = 435;
    pub(in crate::linux::seccomp) const SYS_SOCKETPAIR: u32 = 199;
    pub(in crate::linux::seccomp) const SYS_PRCTL: u32 = 167;
    pub(in crate::linux::seccomp) const SYS_SETPRIORITY: u32 = 140;
    pub(in crate::linux::seccomp) const SYS_IOPRIO_SET: u32 = 30;
    pub(in crate::linux::seccomp) const SYS_SETPGID: u32 = 154;
    pub(in crate::linux::seccomp) const SYS_SOCKET: u32 = 198;
    pub(in crate::linux::seccomp) const SYS_IOCTL: u32 = 29;
    pub(in crate::linux::seccomp) const SYS_FCNTL: u32 = 25;
    pub(in crate::linux::seccomp) const SYS_OPEN: Option<u32> = None;
    pub(in crate::linux::seccomp) const SYS_OPENAT: u32 = 56;
    pub(in crate::linux::seccomp) const SYS_OPENAT2: u32 = 437;
    pub(in crate::linux::seccomp) const SYS_TRUNCATE: u32 = 45;
    pub(in crate::linux::seccomp) const SYS_KILL: u32 = 129;

    pub(in crate::linux::seccomp) const ALWAYS_DENIED: &[u32] = &[
        117, // ptrace
        116, // syslog
        157, // setsid
        92,  // personality
        41,  // pivot_root
        51,  // chroot
        89,  // acct
        40,  // mount
        39,  // umount2
        224, // swapon
        225, // swapoff
        142, // reboot
        161, // sethostname
        162, // setdomainname
        105, // init_module
        106, // delete_module
        60,  // quotactl
        18,  // lookup_dcookie
        104, // kexec_load
        217, // add_key
        218, // request_key
        219, // keyctl
        97,  // unshare
        241, // perf_event_open
        186, // msgget
        187, // msgctl
        188, // msgrcv
        189, // msgsnd
        190, // semget
        191, // semctl
        192, // semtimedop
        193, // semop
        194, // shmget
        195, // shmctl
        196, // shmat
        197, // shmdt
        264, // name_to_handle_at
        265, // open_by_handle_at
        268, // setns
        270, // process_vm_readv
        271, // process_vm_writev
        272, // kcmp
        273, // finit_module
        294, // kexec_file_load
        280, // bpf
        282, // userfaultfd
        424, // pidfd_send_signal
        425, // io_uring_setup
        426, // io_uring_enter
        427, // io_uring_register
        428, // open_tree
        429, // move_mount
        430, // fsopen
        431, // fsconfig
        432, // fsmount
        433, // fspick
        434, // pidfd_open
        438, // pidfd_getfd
        440, // process_madvise
        442, // mount_setattr
        448, // process_mrelease
        467, // open_tree_attr
    ];

    pub(in crate::linux::seccomp) const SUBPROCESS_DENIED: &[u32] = &[
        281, // execveat
    ];

    pub(in crate::linux::seccomp) const NETWORK_DENIED: &[u32] = &[
        198, // socket
        203, // connect
        202, // accept
        200, // bind
        201, // listen
        242, // accept4
        243, // recvmmsg
        269, // sendmmsg
    ];

    /// Reading and writing a socket that is already open.
    pub(in crate::linux::seccomp) const SOCKET_IO: &[u32] = &[
        206, // sendto
        207, // recvfrom
        211, // sendmsg
        212, // recvmsg
    ];

    /// Changes of mode, owner, timestamps, extended attributes and inode flags.
    pub(in crate::linux::seccomp) const METADATA_DENIED: &[u32] = &[
        5,   // setxattr
        6,   // lsetxattr
        7,   // fsetxattr
        14,  // removexattr
        15,  // lremovexattr
        16,  // fremovexattr
        52,  // fchmod
        53,  // fchmodat
        54,  // fchownat
        55,  // fchown
        88,  // utimensat
        452, // fchmodat2
        463, // setxattrat
        466, // removexattrat
        469, // file_setattr
    ];

    /// Calls that target the process or thread in their first argument and are allowed only for
    /// `pid == 0` (the calling process or thread).
    pub(in crate::linux::seccomp) const SELF_PID_ARG0: &[u32] = &[
        118, // sched_setparam
        119, // sched_setscheduler
        122, // sched_setaffinity
        261, // prlimit64
        274, // sched_setattr
    ];

    /// Calls that send a signal to the process or thread in their first argument, except `kill`.
    pub(in crate::linux::seccomp) const SIGNAL_SENDERS: &[u32] = &[
        130, // tkill
        131, // tgkill
        138, // rt_sigqueueinfo
        240, // rt_tgsigqueueinfo
    ];
}
