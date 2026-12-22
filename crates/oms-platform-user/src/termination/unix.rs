//! SIGINT, SIGTERM and SIGHUP.

#![expect(unsafe_code, reason = "reads signal actions with sigaction")]

use std::{future::pending, io, mem::MaybeUninit, ptr};

use tokio::signal::unix::{Signal, SignalKind, signal};

/// `None` stands for an ignored signal.
#[derive(Debug)]
pub(super) struct Events {
    interrupt: Option<Signal>,
    terminate: Option<Signal>,
    hangup: Option<Signal>,
}

impl Events {
    pub(super) fn listen() -> io::Result<Self> {
        Ok(Self {
            interrupt: listen_unless_ignored(SignalKind::interrupt())?,
            terminate: listen_unless_ignored(SignalKind::terminate())?,
            hangup: listen_unless_ignored(SignalKind::hangup())?,
        })
    }

    pub(super) async fn received(&mut self) {
        tokio::select! {
            () = next(&mut self.interrupt) => {}
            () = next(&mut self.terminate) => {}
            () = next(&mut self.hangup) => {}
        }
    }
}

fn listen_unless_ignored(kind: SignalKind) -> io::Result<Option<Signal>> {
    if is_ignored(kind)? {
        return Ok(None);
    }
    signal(kind).map(Some)
}

/// Waits for the signal, or forever if it is ignored.
async fn next(listener: &mut Option<Signal>) {
    match listener {
        Some(listener) => {
            listener.recv().await;
        }
        None => pending().await,
    }
}

fn is_ignored(kind: SignalKind) -> io::Result<bool> {
    let mut action = MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: a null new action only queries, and `action` is a writable buffer of the right type.
    let status = unsafe { libc::sigaction(kind.as_raw_value(), ptr::null(), action.as_mut_ptr()) };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: sigaction succeeded and therefore filled `action`.
    let action = unsafe { action.assume_init() };
    Ok(action.sa_sigaction == libc::SIG_IGN)
}
