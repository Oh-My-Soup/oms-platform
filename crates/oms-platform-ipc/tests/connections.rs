//! Connections between a listener and clients of the same user.

use std::{fs, io::ErrorKind, time::Duration};

use oms_platform_ipc::{LocalListener, LocalStream};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(20);

#[tokio::test]
async fn both_sides_exchange_data_and_see_the_end() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("run").join("test.sock");
    let mut listener = LocalListener::bind(&path).unwrap();

    let (accepted, connected) = tokio::join!(listener.accept(), LocalStream::connect(&path));
    let (mut server, peer) = accepted.unwrap();
    let mut client = connected.unwrap();
    assert_eq!(peer.process_id(), Some(std::process::id()));

    // More than a pipe buffer holds, so that both sides must run at the same time.
    let request = vec![7; 1 << 20];
    let mut received = vec![0; request.len()];
    let (sent, read) = tokio::join!(client.write_all(&request), server.read_exact(&mut received));
    sent.unwrap();
    read.unwrap();
    assert!(received == request);

    server.write_all(b"last words").await.unwrap();
    drop(server);
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).await.unwrap();
    assert_eq!(answer, b"last words");
}

#[tokio::test]
async fn a_waiting_read_does_not_block_writes() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("test.sock");
    let mut listener = LocalListener::bind(&path).unwrap();
    let (accepted, connected) = tokio::join!(listener.accept(), LocalStream::connect(&path));
    let (server, _peer) = accepted.unwrap();
    let mut client = connected.unwrap();

    let (mut reader, mut writer) = tokio::io::split(server);
    let end = tokio::spawn(async move { reader.read_to_end(&mut Vec::new()).await });
    writer.write_all(b"x").await.unwrap();
    assert_eq!(client.read_u8().await.unwrap(), b'x');
    drop(client);
    let read = timeout(LIMIT, end).await.unwrap().unwrap();
    assert!(read.is_ok_and(|length| length == 0));
}

#[tokio::test]
async fn many_clients_at_once_are_all_served() {
    const CLIENTS: u8 = 40;
    let root = TempDir::new().unwrap();
    let path = root.path().join("test.sock");
    let mut listener = LocalListener::bind(&path).unwrap();
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _peer) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let byte = stream.read_u8().await.unwrap();
                stream.write_u8(byte).await.unwrap();
            });
        }
    });
    let clients: Vec<_> = (0..CLIENTS)
        .map(|number| {
            let path = path.clone();
            tokio::spawn(async move {
                let mut stream = LocalStream::connect(&path).await.unwrap();
                stream.write_u8(number).await.unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), number);
            })
        })
        .collect();
    for client in clients {
        timeout(LIMIT, client).await.unwrap().unwrap();
    }
    server.abort();
}

#[tokio::test]
async fn a_client_that_left_early_does_not_stop_the_listener() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("test.sock");
    let mut listener = LocalListener::bind(&path).unwrap();
    drop(LocalStream::connect(&path).await.unwrap());

    let server = tokio::spawn(async move {
        loop {
            // The first client may or may not be returned, depending on the system.
            if let Ok((mut stream, _peer)) = listener.accept().await
                && stream.read_u8().await.is_ok_and(|byte| byte == 1)
            {
                break;
            }
        }
    });
    let mut client = LocalStream::connect(&path).await.unwrap();
    client.write_u8(1).await.unwrap();
    timeout(LIMIT, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn an_abandoned_accept_loses_no_client() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("test.sock");
    let mut listener = LocalListener::bind(&path).unwrap();
    tokio::select! {
        biased;
        _ = listener.accept() => panic!("nobody connected"),
        () = std::future::ready(()) => {}
    }
    let (accepted, connected) = tokio::join!(listener.accept(), LocalStream::connect(&path));
    accepted.unwrap();
    connected.unwrap();
}

#[tokio::test]
async fn the_address_is_free_after_the_listener_is_gone() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("test.sock");
    let missing = LocalStream::connect(&path).await.unwrap_err();
    assert_eq!(missing.kind(), ErrorKind::NotFound);

    drop(LocalListener::bind(&path).unwrap());
    assert!(fs::symlink_metadata(&path).is_err());
    let gone = LocalStream::connect(&path).await.unwrap_err();
    assert_eq!(gone.kind(), ErrorKind::NotFound);
    drop(LocalListener::bind(&path).unwrap());
}

#[tokio::test]
async fn an_existing_file_is_refused_and_kept() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("file");
    fs::write(&path, "content").unwrap();
    let error = LocalListener::bind(&path).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&path).unwrap(), b"content");
}

/// Unix sockets are files. Pipes are not, and Windows refuses a second listener instead.
#[cfg(unix)]
#[tokio::test]
async fn socket_and_directory_are_private_and_an_old_socket_is_replaced() {
    use std::os::unix::{
        fs::{PermissionsExt, symlink},
        net::UnixListener,
    };

    let root = TempDir::new().unwrap();
    let dir = root.path().join("run");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let path = dir.join("test.sock");
    drop(UnixListener::bind(&path).unwrap());
    let listener = LocalListener::bind(&path).unwrap();
    let mode_of = |path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode_of(&dir), 0o700);
    assert_eq!(mode_of(&path), 0o600);
    drop(listener);

    let link = dir.join("link.sock");
    symlink(&path, &link).unwrap();
    assert!(LocalListener::bind(&link).is_err());
    assert!(link.is_symlink());
    let linked_dir = root.path().join("linked");
    symlink(&dir, &linked_dir).unwrap();
    assert!(LocalListener::bind(&linked_dir.join("test.sock")).is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn a_live_listener_refuses_a_second_listener_on_the_same_path() {
    use std::os::unix::net::UnixListener;

    let root = TempDir::new().unwrap();
    let path = root.path().join("live.sock");
    let mut first = LocalListener::bind(&path).unwrap();

    let second = LocalListener::bind(&path).unwrap_err();
    assert_eq!(second.kind(), ErrorKind::AddrInUse);

    let (accepted, connected) = tokio::join!(first.accept(), LocalStream::connect(&path));
    accepted.unwrap();
    connected.unwrap();

    drop(first);
    assert_eq!(
        fs::read_dir(root.path()).unwrap().count(),
        0,
        "dropping the listener must remove both the socket and its lock file"
    );
    drop(LocalListener::bind(&path).unwrap());

    // A live listener started outside LocalListener holds no lock file and must also not be unlinked.
    let external = UnixListener::bind(&path).unwrap();
    let conflict = LocalListener::bind(&path).unwrap_err();
    assert_eq!(conflict.kind(), ErrorKind::AddrInUse);
    assert!(fs::symlink_metadata(&path).is_ok());
    drop(external);
}

#[cfg(unix)]
#[tokio::test]
async fn dropping_a_displaced_listener_keeps_a_replacement_socket() {
    use std::os::unix::net::{UnixListener, UnixStream};

    let root = TempDir::new().unwrap();
    let path = root.path().join("displaced.sock");
    let first = LocalListener::bind(&path).unwrap();

    fs::remove_file(&path).unwrap();
    let replacement = UnixListener::bind(&path).unwrap();

    drop(first);

    assert!(
        fs::symlink_metadata(&path).is_ok(),
        "dropping the displaced listener removed the replacement socket"
    );
    let _client = UnixStream::connect(&path).unwrap();
    let _accepted = replacement.accept().unwrap();
}

/// See the test above for Unix. Wine 10 ignores the flag for the first pipe instance.
#[cfg(windows)]
#[tokio::test]
async fn one_path_has_one_listener_in_every_spelling() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("Test.sock");
    let mut listener = LocalListener::bind(&path).unwrap();
    let other = root.path().join(".").join("tEST.SOCK");
    if !std::path::Path::new(r"C:\windows\system32\winecfg.exe").exists() {
        let error = LocalListener::bind(&other).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::AddrInUse);
    }
    let (accepted, connected) = tokio::join!(listener.accept(), LocalStream::connect(&other));
    accepted.unwrap();
    connected.unwrap();
}
