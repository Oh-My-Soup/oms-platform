//! Linux seccomp-BPF filter assembly, probing, and async-signal-safe `pre_exec` installation.

mod bpf;
mod filter;
mod syscalls;

pub(crate) use filter::{PreparedSeccomp, install_in_pre_exec, probe_seccomp_support};
