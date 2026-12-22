//! The processes of one sandbox, and the watcher that ends them if this program dies.
//!
//! macOS cannot kill a child when its parent dies. The process group of the sandbox is therefore
//! led by a small shell outside the sandbox. It waits for the end of a pipe that only this program
//! holds open, and then kills its own group. The program in the sandbox joins that group and cannot
//! signal the watcher. While the watcher is not reaped, the number of the group cannot be reused.

use std::{
    io::{self, PipeWriter},
    process::Stdio,
};

use tokio::process::{Child, Command};

use super::{run_marker::RunMarker, start::prepare_start};
use crate::process_tree::kill_process_group;

const SHELL: &str = "/bin/sh";
/// `read` returns when the last writer of the pipe is gone. Both commands are part of the shell.
const WATCH: &str = "read -r line; kill -KILL 0";

/// The process group of a sandbox, and its processes in other groups.
#[derive(Debug)]
pub(crate) struct SandboxedTree {
    /// Closed when this is dropped or this program ends, which kills the group.
    _lifeline: PipeWriter,
    _watcher: Child,
    group: u32,
    /// Set if the sandbox can have processes outside the group.
    marker: Option<RunMarker>,
}

impl SandboxedTree {
    /// Start the watcher. The program must then join [`Self::group`].
    pub(super) fn start(marker: Option<RunMarker>) -> io::Result<Self> {
        let (end_of_program, lifeline) = io::pipe()?;
        let mut command = Command::new(SHELL);
        command
            .args(["-c", WATCH])
            .stdin(end_of_program)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env_clear()
            .current_dir("/")
            .process_group(0);
        // Without this, the watcher could keep pipes of other children open.
        prepare_start(&mut command, None);
        let watcher = command.spawn()?;
        let group = watcher
            .id()
            .ok_or_else(|| io::Error::other("the watcher did not report a PID"))?;
        Ok(Self {
            _lifeline: lifeline,
            _watcher: watcher,
            group,
            marker,
        })
    }

    /// The number of the process group.
    pub(crate) fn group(&self) -> u32 {
        self.group
    }

    /// Kill the group and every other process of the sandbox.
    pub(crate) fn kill(&self) -> io::Result<()> {
        let group_killed = kill_process_group(self.group);
        let others_killed = self
            .marker
            .as_ref()
            .map_or(Ok(()), |marker| marker.kill_members(self.group));
        group_killed.and(others_killed)
    }
}
