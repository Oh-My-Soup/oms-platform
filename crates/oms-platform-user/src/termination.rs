//! Waits for the event that ends the program.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::io;

#[cfg(unix)]
use self::unix as system;
#[cfg(windows)]
use self::windows as system;

/// Listens for the events that end the program: SIGINT, SIGTERM and SIGHUP on Unix; Ctrl-C,
/// Ctrl-Break, closing the console, logoff and shutdown on Windows.
///
/// A signal that is already ignored, for example under `nohup`, stays ignored. While this value
/// exists and also after it is dropped, the events no longer end the process by themselves. After
/// the console was closed, Windows ends the process within about five seconds.
#[derive(Debug)]
pub struct Termination(system::Events);

impl Termination {
    /// Starts to listen. Events are kept from now on, also before [`Self::received`] is called.
    ///
    /// Must run inside a Tokio runtime with I/O enabled. Fails if a handler cannot be installed.
    pub fn listen() -> io::Result<Self> {
        system::Events::listen().map(Self)
    }

    /// Waits for the first event.
    pub async fn received(&mut self) {
        self.0.received().await;
    }
}
