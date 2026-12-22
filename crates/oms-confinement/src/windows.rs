//! Windows backend: a less privileged `AppContainer` in a job object.
//!
//! The program is created suspended. It only runs after its token, its job and its policies were
//! checked, so a system that accepts a request without following it is noticed.

mod access;
mod container;
mod environment;
mod firewall;
mod launch;
mod program;
mod storage;
mod streams;
mod verify;

use std::{
    ffi::OsString,
    io,
    os::windows::io::AsHandle,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use self::{
    access::{AccessQuestions, open_token},
    container::AppContainer,
    launch::{LaunchedProgram, launch},
    storage::SandboxStorage,
    streams::Streams,
};
use crate::{
    applied::{
        AppliedConfinement, ConfinementBackend, ConfinementCapabilities, Guarantee,
        GuaranteeStatus, guarantees,
    },
    child::ConfinedChild,
    error::ConfinementError,
    policy::{ConfinementPolicy, StdioConfig, StdioMode},
    process_tree::{Job, JobLimits, Leader, ProcessTree, Tree, resume_thread},
};

/// Start a system program in the sandbox, check it and end it before it runs.
pub(crate) fn probe() -> Result<ConfinementCapabilities, ConfinementError> {
    firewall::check_running()?;
    // The job kills the program when it is dropped.
    drop(suspend_system_program()?);
    Ok(ConfinementCapabilities {
        backend: ConfinementBackend::AppContainer,
        guarantees: guarantees(available),
    })
}

pub(crate) fn spawn(
    policy: &ConfinementPolicy,
    args: &[OsString],
    stdio: StdioConfig,
) -> Result<ConfinedChild, ConfinementError> {
    let Suspended {
        program,
        job,
        storage,
        streams,
        exec_path,
    } = create_suspended(policy, args, stdio)?;

    let pid = program.pid;
    let mut leader = Leader::new(program.process, pid);
    streams
        .attach_to(&mut leader)
        .and_then(|()| resume_thread(program.thread.as_handle()))
        .map_err(|source| ConfinementError::SpawnFailed { source })?;

    let applied = AppliedConfinement {
        authorization_domain_id: policy.authorization_domain_id.clone(),
        exec_path,
        pid,
        allow_network: policy.allow_network,
        allow_subprocess: policy.allow_subprocess,
        backend: ConfinementBackend::AppContainer,
        guarantees: guarantees(|guarantee| {
            if policy.requests(guarantee) {
                available(guarantee)
            } else {
                GuaranteeStatus::NotRequested
            }
        }),
    };
    let tree = Tree::sandboxed(job, storage.into_lease());
    Ok(ConfinedChild::new(ProcessTree::new(leader, tree), applied))
}

/// What the finished sandbox enforces. All of it was applied and checked, or nothing runs.
///
/// Windows has no filter for system calls, and no limit for the size of files or the number of
/// handles.
fn available(guarantee: Guarantee) -> GuaranteeStatus {
    match guarantee {
        Guarantee::KernelInterfacesReduced
        | Guarantee::FileSizeLimit
        | Guarantee::OpenFilesLimit => GuaranteeStatus::NotAvailable,
        _ => GuaranteeStatus::Enforced,
    }
}

/// A checked program that has not run yet. Dropping it ends the program.
struct Suspended {
    program: LaunchedProgram,
    job: Job,
    storage: SandboxStorage,
    streams: Streams,
    exec_path: PathBuf,
}

fn create_suspended(
    policy: &ConfinementPolicy,
    args: &[OsString],
    stdio: StdioConfig,
) -> Result<Suspended, ConfinementError> {
    refuse_unenforceable(policy)?;
    let exec_path = program::resolve(&policy.exec_path)?;
    if !policy.allow_network {
        firewall::check_running()?;
    }

    let place = if can_container_run(&exec_path)? {
        ProgramPlace::Original
    } else {
        ProgramPlace::Copy
    };
    suspend(policy, args, stdio, exec_path, place)
}

/// Which file of the program runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProgramPlace {
    Original,
    /// The one in the folder of the sandbox, because the container cannot read the original.
    /// Whether Windows would start the original anyway depends on its version, and the program
    /// could then not open or start its own file.
    Copy,
}

/// Create the process of a policy that was checked.
fn suspend(
    policy: &ConfinementPolicy,
    args: &[OsString],
    stdio: StdioConfig,
    exec_path: PathBuf,
    place: ProgramPlace,
) -> Result<Suspended, ConfinementError> {
    let container_name = container::name_for(policy, &exec_path);
    // The lease comes first. It keeps a cleanup from removing the container.
    let storage = SandboxStorage::open(&container_name)?;
    let container = AppContainer::create(&container_name, policy)?;
    let copy = match place {
        ProgramPlace::Original => None,
        ProgramPlace::Copy => Some(storage.copy_program(&exec_path, &container)?),
    };
    let job = Job::new(&job_limits(policy)).map_err(setup_failed("create the job object"))?;
    let streams = Streams::open(stdio).map_err(setup_failed("open the standard streams"))?;

    let request = launch::Request {
        policy,
        args,
        container: &container,
        job: &job,
        streams: &streams,
    };
    let program = launch(&request, copy.as_deref().unwrap_or(&exec_path))?;
    verify::check(&program.process, &job, &container, policy)?;
    Ok(Suspended {
        program,
        job,
        storage,
        streams,
        exec_path,
    })
}

/// A program that every container can read, in the strictest sandbox.
fn suspend_system_program() -> Result<Suspended, ConfinementError> {
    let program = environment::system_root()?.join(r"System32\cmd.exe");
    let policy = ConfinementPolicy::new(&program, "oms-confinement-probe");
    let no_streams = StdioConfig::Custom {
        stdin: StdioMode::Null,
        stdout: StdioMode::Null,
        stderr: StdioMode::Null,
    };
    suspend(&policy, &[], no_streams, program, ProgramPlace::Original)
}

/// Whether a container can read and run the file where it is. If its access rules cannot be read,
/// the answer is no, because a copy always works.
///
/// Every container gets the same answer, because only OMS gives rights to a single one, and only on
/// its copies. So the token of one container that never runs serves all questions.
fn can_container_run(file: &Path) -> Result<bool, ConfinementError> {
    static QUESTIONS: OnceLock<AccessQuestions> = OnceLock::new();

    let questions = if let Some(questions) = QUESTIONS.get() {
        questions
    } else {
        let suspended = suspend_system_program()?;
        let questions = open_token(&suspended.program.process)
            .and_then(|token| AccessQuestions::new(&token))
            .map_err(setup_failed("ask what the sandbox can read"))?;
        QUESTIONS.get_or_init(|| questions)
    };
    Ok(questions.can_run(file).unwrap_or(false))
}

/// Refuse what an `AppContainer` could only do with new access rules on the files of the user, and
/// what it cannot do at all.
fn refuse_unenforceable(policy: &ConfinementPolicy) -> Result<(), ConfinementError> {
    let grants = [
        &policy.read_only_paths,
        &policy.executable_paths,
        &policy.read_write_paths,
    ];
    let reason = if let Some(path) = grants.into_iter().flatten().next() {
        format!(
            "direct access to '{}' is not possible on Windows, files are only available through \
             the host",
            path.display()
        )
    } else if let Some(dir) = &policy.working_dir {
        format!(
            "'{}' cannot be the working directory on Windows, because the sandbox has no access \
             to it",
            dir.display()
        )
    } else if !policy.include_system_libs {
        "on Windows every program can read the system libraries".to_owned()
    } else {
        return Ok(());
    };
    Err(ConfinementError::UnsupportedPolicy { reason })
}

fn job_limits(policy: &ConfinementPolicy) -> JobLimits {
    let limits = &policy.rlimits;
    JobLimits {
        active_processes: if policy.allow_subprocess {
            limits
                .max_processes
                .map(|count| u32::try_from(count).unwrap_or(u32::MAX))
        } else {
            Some(1)
        },
        process_memory_bytes: limits
            .max_address_space_bytes
            .map(|bytes| usize::try_from(bytes).unwrap_or(usize::MAX)),
        process_cpu_seconds: limits.max_cpu_seconds,
        die_on_crash: limits.disable_core_dumps,
    }
}

fn setup_failed(context: &'static str) -> impl FnOnce(io::Error) -> ConfinementError {
    move |source| ConfinementError::SetupFailed {
        context,
        path: None,
        source,
    }
}
