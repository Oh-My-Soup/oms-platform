//! Denied syscall numbers per CPU architecture.

// Syscall numbers not always present in older libc bindings:
#[cfg(target_arch = "x86_64")]
pub(super) mod arch {
    pub(in crate::seccomp) const EXPECTED_AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
    pub(in crate::seccomp) const X32_SYSCALL_BIT: Option<u32> = Some(0x4000_0000);

    pub(in crate::seccomp) const SYS_CLONE: u32 = 56;
    pub(in crate::seccomp) const SYS_CLONE3: u32 = 435;
    pub(in crate::seccomp) const SYS_SOCKETPAIR: u32 = 53;
    pub(in crate::seccomp) const SYS_PRCTL: u32 = 157;
    pub(in crate::seccomp) const SYS_PRLIMIT64: u32 = 302;

    pub(in crate::seccomp) const ALWAYS_DENIED: &[u32] = &[
        101, // ptrace
        103, // syslog
        109, // setpgid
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
    ];

    pub(in crate::seccomp) const SUBPROCESS_DENIED: &[u32] = &[
        57,  // fork
        58,  // vfork
        322, // execveat
    ];

    pub(in crate::seccomp) const NETWORK_DENIED: &[u32] = &[
        41,  // socket
        42,  // connect
        43,  // accept
        44,  // sendto
        45,  // recvfrom
        46,  // sendmsg
        47,  // recvmsg
        49,  // bind
        50,  // listen
        288, // accept4
        299, // recvmmsg
        307, // sendmmsg
    ];
}

#[cfg(target_arch = "aarch64")]
pub(super) mod arch {
    pub(in crate::seccomp) const EXPECTED_AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64
    pub(in crate::seccomp) const X32_SYSCALL_BIT: Option<u32> = None;

    pub(in crate::seccomp) const SYS_CLONE: u32 = 220;
    pub(in crate::seccomp) const SYS_CLONE3: u32 = 435;
    pub(in crate::seccomp) const SYS_SOCKETPAIR: u32 = 199;
    pub(in crate::seccomp) const SYS_PRCTL: u32 = 167;
    pub(in crate::seccomp) const SYS_PRLIMIT64: u32 = 261;

    pub(in crate::seccomp) const ALWAYS_DENIED: &[u32] = &[
        117, // ptrace
        116, // syslog
        154, // setpgid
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
    ];

    pub(in crate::seccomp) const SUBPROCESS_DENIED: &[u32] = &[
        281, // execveat
    ];

    pub(in crate::seccomp) const NETWORK_DENIED: &[u32] = &[
        198, // socket
        203, // connect
        202, // accept
        206, // sendto
        207, // recvfrom
        211, // sendmsg
        212, // recvmsg
        200, // bind
        201, // listen
        242, // accept4
        243, // recvmmsg
        269, // sendmmsg
    ];
}
