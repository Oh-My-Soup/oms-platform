//! The sandbox of the operating system this is built for.
//!
//! Every backend is a module with the same two functions:
//!
//! - `probe() -> Result<ConfinementCapabilities, ConfinementError>` checks that this machine can
//!   enforce every guarantee that a policy cannot do without.
//! - `spawn(&ConfinementPolicy, &[OsString], StdioConfig) -> Result<ConfinedChild,
//!   ConfinementError>` starts a program in the sandbox. The policy was validated before. If any
//!   step fails, no code of the program has run and an error is returned.

#[cfg(target_os = "linux")]
pub(crate) use crate::linux::{probe, spawn};
#[cfg(target_os = "macos")]
pub(crate) use crate::macos::{probe, spawn};
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) use crate::unsupported::{probe, spawn};
#[cfg(windows)]
pub(crate) use crate::windows::{probe, spawn};
