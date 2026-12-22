//! Linux seccomp-BPF filter: its assembly, the probe for kernel support and its installation.

mod bpf;
mod filter;
mod syscalls;

pub(crate) use filter::{PreparedSeccomp, probe_seccomp_support};
