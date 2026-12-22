//! The events that end a program.

#![allow(clippy::unwrap_used, reason = "test code")]
#![expect(unsafe_code, reason = "sends signals and console events")]

#[cfg(unix)]
#[path = "termination/unix.rs"]
mod unix;
#[cfg(windows)]
#[path = "termination/windows.rs"]
mod windows;
