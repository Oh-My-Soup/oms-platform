//! What a sandbox guarantees, in the same terms on every operating system.

use std::{collections::BTreeMap, fmt, path::PathBuf};

use serde::{Deserialize, Serialize};

/// One protection that a sandbox can give.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Guarantee {
    /// Only the granted files can be read, written or run.
    FileAccess,
    /// No network connections.
    NetworkDenied,
    /// The program cannot start other processes.
    SubprocessesDenied,
    /// Processes outside the sandbox cannot be signalled, inspected or debugged.
    OtherProcessesProtected,
    /// Kernel interfaces that are only useful to escape or to attack the kernel are closed.
    KernelInterfacesReduced,
    /// The program cannot gain privileges, for example by starting a setuid program.
    PrivilegeGainDenied,
    /// The process, with all that it started, can be killed as a whole.
    TreeCleanup,
    /// The program and everything it started die when the program that started it dies.
    DiesWithHost,
    /// Only the granted environment variables and those the system needs are visible.
    CleanEnvironment,
    /// No handle or file descriptor except the standard streams is inherited.
    CleanHandles,
    /// Limit on memory.
    MemoryLimit,
    /// Limit on processor time.
    CpuTimeLimit,
    /// Limit on the size of written files.
    FileSizeLimit,
    /// Limit on open files or handles.
    OpenFilesLimit,
    /// Limit on the number of processes.
    ProcessCountLimit,
    /// No memory dumps after a crash.
    CoreDumpsDisabled,
}

impl Guarantee {
    /// Every guarantee, in the order of reports.
    pub const ALL: [Self; 16] = [
        Self::FileAccess,
        Self::NetworkDenied,
        Self::SubprocessesDenied,
        Self::OtherProcessesProtected,
        Self::KernelInterfacesReduced,
        Self::PrivilegeGainDenied,
        Self::TreeCleanup,
        Self::DiesWithHost,
        Self::CleanEnvironment,
        Self::CleanHandles,
        Self::MemoryLimit,
        Self::CpuTimeLimit,
        Self::FileSizeLimit,
        Self::OpenFilesLimit,
        Self::ProcessCountLimit,
        Self::CoreDumpsDisabled,
    ];
}

/// Whether a [`Guarantee`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuaranteeStatus {
    /// The operating system enforces it.
    Enforced,
    /// The policy does not ask for it, for example because it allows the network.
    NotRequested,
    /// This operating system cannot enforce it.
    NotAvailable,
}

/// One entry for every [`Guarantee`].
pub type Guarantees = BTreeMap<Guarantee, GuaranteeStatus>;

/// Build the full report by asking `status` about every guarantee.
pub(crate) fn guarantees(status: impl Fn(Guarantee) -> GuaranteeStatus) -> Guarantees {
    Guarantee::ALL
        .into_iter()
        .map(|guarantee| (guarantee, status(guarantee)))
        .collect()
}

/// The system facility that enforces a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "name")]
#[non_exhaustive]
pub enum ConfinementBackend {
    /// Linux: Landlock with the ABI version in use (at least 1), together with seccomp.
    Landlock { abi_version: u32 },
    /// macOS: Seatbelt.
    Seatbelt,
    /// Windows: `AppContainer`, together with a job object.
    AppContainer,
}

impl fmt::Display for ConfinementBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Landlock { abi_version } => write!(f, "Landlock ABI {abi_version} and seccomp"),
            Self::Seatbelt => f.write_str("Seatbelt"),
            Self::AppContainer => f.write_str("AppContainer and job object"),
        }
    }
}

/// The sandbox that was applied to a [`ConfinedChild`](crate::ConfinedChild).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedConfinement {
    pub authorization_domain_id: String,
    /// The program, with symbolic links resolved.
    pub exec_path: PathBuf,
    /// Process ID of the child. On Linux it is also the number of its process group.
    pub pid: u32,
    pub allow_network: bool,
    pub allow_subprocess: bool,
    pub backend: ConfinementBackend,
    /// What holds for this child. `NotAvailable` is only possible for limits,
    /// [`Guarantee::KernelInterfacesReduced`] and [`Guarantee::DiesWithHost`]. If anything else is
    /// missing, the program is not started.
    pub guarantees: Guarantees,
}

impl AppliedConfinement {
    /// Whether the operating system enforces `guarantee` for this child.
    pub fn is_enforced(&self, guarantee: Guarantee) -> bool {
        self.guarantees.get(&guarantee) == Some(&GuaranteeStatus::Enforced)
    }
}

/// What [`probe_confinement_support`](crate::probe_confinement_support) found on this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfinementCapabilities {
    pub backend: ConfinementBackend,
    /// What the sandbox can guarantee here to a policy that asks for it.
    pub guarantees: Guarantees,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_has_one_entry_for_every_guarantee() {
        let report = guarantees(|_| GuaranteeStatus::Enforced);
        assert_eq!(report.len(), Guarantee::ALL.len());
    }
}
