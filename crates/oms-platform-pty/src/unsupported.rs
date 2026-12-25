//! Unsupported-platform fallback backend for `oms-platform-pty`.

#![expect(
    clippy::unused_self,
    reason = "stub backend matches Unix/Windows method signatures"
)]

use std::{
    io::{self, ErrorKind},
    process::{Command, Stdio},
};

use crate::{PtyCommand, PtyError, PtyExitStatus, PtySize};

const REASON: &str = "pseudoterminals are only supported on Unix and Windows";

#[derive(Debug)]
pub(crate) struct Master;

#[derive(Debug)]
pub(crate) struct Reader;

#[derive(Debug)]
pub(crate) struct Writer;

#[derive(Debug)]
pub(crate) struct Slave;

#[derive(Debug)]
pub(crate) struct ChildProcess;

pub(crate) fn open_pty(_size: PtySize) -> Result<(Master, Slave), PtyError> {
    Err(PtyError::UnsupportedPlatform { reason: REASON })
}

impl Master {
    pub(crate) fn resize(&self, _size: PtySize) -> Result<(), PtyError> {
        Err(PtyError::UnsupportedPlatform { reason: REASON })
    }

    pub(crate) fn size(&self) -> Result<PtySize, PtyError> {
        Err(PtyError::UnsupportedPlatform { reason: REASON })
    }

    pub(crate) fn set_nonblocking(&self, _nonblocking: bool) -> Result<(), PtyError> {
        Err(PtyError::UnsupportedPlatform { reason: REASON })
    }

    pub(crate) fn is_nonblocking(&self) -> Result<bool, PtyError> {
        Err(PtyError::UnsupportedPlatform { reason: REASON })
    }

    pub(crate) fn try_clone_reader(&self) -> Result<Reader, PtyError> {
        Err(PtyError::UnsupportedPlatform { reason: REASON })
    }

    pub(crate) fn try_clone_writer(&self) -> Result<Writer, PtyError> {
        Err(PtyError::UnsupportedPlatform { reason: REASON })
    }

    pub(crate) fn read_bytes(&self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(ErrorKind::Unsupported, REASON))
    }

    pub(crate) fn write_bytes(&self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(ErrorKind::Unsupported, REASON))
    }

    pub(crate) fn flush_bytes(&self) -> io::Result<()> {
        Err(io::Error::new(ErrorKind::Unsupported, REASON))
    }
}

impl Reader {
    pub(crate) fn read_bytes(&self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(ErrorKind::Unsupported, REASON))
    }
}

impl Writer {
    pub(crate) fn write_bytes(&self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(ErrorKind::Unsupported, REASON))
    }

    pub(crate) fn flush_bytes(&self) -> io::Result<()> {
        Err(io::Error::new(ErrorKind::Unsupported, REASON))
    }
}

impl Slave {
    pub(crate) fn try_clone(&self) -> Result<Self, PtyError> {
        Err(PtyError::UnsupportedPlatform { reason: REASON })
    }

    pub(crate) fn into_stdio(self) -> Result<Stdio, PtyError> {
        Err(PtyError::UnsupportedPlatform { reason: REASON })
    }

    pub(crate) fn into_stdio_triplet(self) -> Result<(Stdio, Stdio, Stdio), PtyError> {
        Err(PtyError::UnsupportedPlatform { reason: REASON })
    }

    pub(crate) fn spawn(self, _command: &PtyCommand) -> Result<ChildProcess, PtyError> {
        Err(PtyError::UnsupportedPlatform { reason: REASON })
    }

    pub(crate) fn spawn_command(self, _command: &mut Command) -> Result<ChildProcess, PtyError> {
        Err(PtyError::UnsupportedPlatform { reason: REASON })
    }

    pub(crate) fn read_bytes(&self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(ErrorKind::Unsupported, REASON))
    }

    pub(crate) fn write_bytes(&self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(ErrorKind::Unsupported, REASON))
    }

    pub(crate) fn flush_bytes(&self) -> io::Result<()> {
        Err(io::Error::new(ErrorKind::Unsupported, REASON))
    }
}

impl ChildProcess {
    pub(crate) fn id(&self) -> u32 {
        0
    }

    pub(crate) fn wait(&mut self) -> Result<PtyExitStatus, PtyError> {
        Err(PtyError::UnsupportedPlatform { reason: REASON })
    }

    pub(crate) fn try_wait(&mut self) -> Result<Option<PtyExitStatus>, PtyError> {
        Err(PtyError::UnsupportedPlatform { reason: REASON })
    }

    pub(crate) fn kill(&mut self) -> Result<(), PtyError> {
        Err(PtyError::UnsupportedPlatform { reason: REASON })
    }
}
