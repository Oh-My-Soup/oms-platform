//! Unix sockets with mode `0600` in a directory with mode `0700`.

use std::{
    fs::{self, Permissions},
    io::{self, ErrorKind},
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
};

use oms_platform_user::{private, unix::effective_user_id};
use tokio::net::{UnixListener, UnixStream, unix::UCred};

use crate::Peer;

pub(crate) type Stream = UnixStream;

/// Size of `sockaddr_un.sun_path`, which includes a closing null byte.
const ADDRESS_BYTES: usize = if cfg!(target_os = "linux") { 108 } else { 104 };

#[derive(Debug)]
pub(crate) struct Listener {
    socket: UnixListener,
    path: PathBuf,
}

impl Listener {
    pub(crate) fn bind(path: &Path) -> io::Result<Self> {
        check_length(path)?;
        prepare_parent(path)?;
        remove_old_socket(path)?;
        let socket = UnixListener::bind(path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot create socket `{}`: {error}", path.display()),
            )
        })?;
        // Removes the socket if the next step fails.
        let listener = Self {
            socket,
            path: path.to_path_buf(),
        };
        fs::set_permissions(path, Permissions::from_mode(0o600)).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot make socket `{}` private: {error}", path.display()),
            )
        })?;
        Ok(listener)
    }

    pub(crate) async fn accept(&mut self) -> io::Result<(Stream, Peer)> {
        loop {
            let (stream, _address) = self.socket.accept().await?;
            // The credentials are only missing if the client is already gone.
            if let Ok(credentials) = stream.peer_cred()
                && is_current_user(&credentials)
            {
                let process_id = credentials.pid().and_then(|pid| u32::try_from(pid).ok());
                return Ok((stream, Peer { process_id }));
            }
        }
    }
}

impl Drop for Listener {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort cleanup: bind removes a leftover socket"
    )]
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(crate) async fn connect(path: &Path) -> io::Result<Stream> {
    check_length(path)?;
    let stream = UnixStream::connect(path).await?;
    if !is_current_user(&stream.peer_cred()?) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "another user listens on this socket",
        ));
    }
    Ok(stream)
}

fn is_current_user(credentials: &UCred) -> bool {
    credentials.uid() == effective_user_id()
}

fn check_length(path: &Path) -> io::Result<()> {
    let length = path.as_os_str().len();
    let longest = ADDRESS_BYTES - 1;
    if length > longest {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "socket path `{}` has {length} bytes, but this system allows at most {longest}; choose a shorter one",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn prepare_parent(path: &Path) -> io::Result<()> {
    let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) else {
        return Ok(());
    };
    private::create_dir_all(parent)
        .and_then(|()| private::restrict_existing(parent))
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "cannot use `{}` as private socket directory: {error}",
                    parent.display()
                ),
            )
        })
}

/// Removes the socket that an ended listener left behind. Anything else stays.
fn remove_old_socket(path: &Path) -> io::Result<()> {
    let file_type = match fs::symlink_metadata(path) {
        Ok(meta) => meta.file_type(),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!("cannot inspect socket path `{}`: {error}", path.display()),
            ));
        }
    };
    if !file_type.is_socket() {
        return Err(io::Error::new(
            ErrorKind::AlreadyExists,
            format!(
                "refusing to replace `{}`, which is not a socket",
                path.display()
            ),
        ));
    }
    fs::remove_file(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot remove old socket `{}`: {error}", path.display()),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_length_limit_leaves_room_for_the_null_byte() {
        let longest = PathBuf::from("x".repeat(ADDRESS_BYTES - 1));
        assert!(check_length(&longest).is_ok());
        assert!(std::os::unix::net::SocketAddr::from_pathname(&longest).is_ok());

        let too_long = PathBuf::from("x".repeat(ADDRESS_BYTES));
        let error = check_length(&too_long).unwrap_err().to_string();
        assert!(
            error.contains(&format!("at most {}", ADDRESS_BYTES - 1)),
            "{error}"
        );
        assert!(std::os::unix::net::SocketAddr::from_pathname(&too_long).is_err());
    }
}
