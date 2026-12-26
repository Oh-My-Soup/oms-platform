//! Adversarial security, concurrency, and protocol regression tests for verified downloads.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test assertions"
)]

use std::{
    collections::VecDeque,
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use oms_platform_user::{
    downloads::{
        DownloadBoxFuture, DownloadCancellationToken, DownloadChunkStream, DownloadError,
        DownloadRequest, DownloadResolution, DownloadRetryPolicy, DownloadSpec,
        DownloadStreamResponse, DownloadStreamStatus, DownloadTransportError,
        DownloadTransportPort, Sha256Digest, VerifiedDownloader,
    },
    private,
};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;

fn sha256_of(bytes: &[u8]) -> Sha256Digest {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    Sha256Digest::from_bytes(digest)
}

fn trusted_dest_dir(root: &TempDir) -> PathBuf {
    let dir = root.path().join("downloads");
    private::create_trusted_dir(&dir).unwrap();
    dir
}

struct VecStream(VecDeque<Vec<u8>>);

impl VecStream {
    fn from_slices(slices: &[&[u8]]) -> Box<dyn DownloadChunkStream> {
        Box::new(Self(slices.iter().map(|slice| (*slice).to_vec()).collect()))
    }
}

impl DownloadChunkStream for VecStream {
    fn next_chunk(
        &mut self,
    ) -> DownloadBoxFuture<'_, Result<Option<Vec<u8>>, DownloadTransportError>> {
        let next = self.0.pop_front();
        Box::pin(async move { Ok(next) })
    }
}

type OpenHandler = Box<
    dyn FnMut(&DownloadRequest) -> Result<DownloadStreamResponse, DownloadTransportError> + Send,
>;

struct QueueTransport {
    requests: Arc<Mutex<Vec<DownloadRequest>>>,
    handlers: Mutex<VecDeque<OpenHandler>>,
}

impl QueueTransport {
    fn new(handlers: Vec<OpenHandler>) -> Self {
        Self {
            requests: Arc::new(Mutex::new(Vec::new())),
            handlers: Mutex::new(VecDeque::from(handlers)),
        }
    }

    fn request_count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

impl DownloadTransportPort for QueueTransport {
    fn open_stream<'a>(
        &'a self,
        request: &'a DownloadRequest,
    ) -> DownloadBoxFuture<'a, Result<DownloadStreamResponse, DownloadTransportError>> {
        self.requests.lock().unwrap().push(request.clone());
        let response = {
            let mut queue = self.handlers.lock().unwrap();
            match queue.pop_front() {
                Some(mut handler) => handler(request),
                None => Err(DownloadTransportError::Permanent {
                    message: "unexpected extra transport call".to_owned(),
                }),
            }
        };
        Box::pin(async move { response })
    }
}

#[cfg(unix)]
#[tokio::test]
async fn hard_linked_staging_file_is_refused_and_cannot_corrupt_aliased_target() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let alias_target = dest_dir.join("already-committed");
    private::replace_file(&alias_target, b"trusted-live-file").unwrap();

    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/hardlink.bin",
        &dest_dir,
        "hardlink.bin",
        sha256_of(b"new-payload"),
        1024,
    );
    let part_path = spec.part_path().unwrap();
    fs::hard_link(&alias_target, &part_path).unwrap();

    let downloader = VerifiedDownloader::new(QueueTransport::new(vec![]));
    let err = downloader.download(&spec).await.unwrap_err();
    assert!(matches!(err, DownloadError::InsecurePermissions { .. }));
    assert_eq!(downloader.transport().request_count(), 0);
    assert_eq!(fs::read(&alias_target).unwrap(), b"trusted-live-file");
}

#[cfg(unix)]
#[tokio::test]
async fn skip_if_verified_rejects_insecure_permissions_and_replaces_wrong_file_mode() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    use oms_platform_user::downloads::DownloadFileMode;

    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let payload = b"verified-tool-binary-bytes";
    let expected = sha256_of(payload);
    let dest_path = dest_dir.join("tool");

    // 1. Loose permissions (0o644) must fail closed even when SHA-256 matches.
    fs::write(&dest_path, payload).unwrap();
    fs::set_permissions(&dest_path, fs::Permissions::from_mode(0o644)).unwrap();

    let loose_spec = DownloadSpec::new(
        "https://downloads.example.invalid/tool",
        &dest_dir,
        "tool",
        expected,
        1024,
    )
    .with_skip_if_verified(true);

    let err = VerifiedDownloader::new(QueueTransport::new(vec![]))
        .download(&loose_spec)
        .await
        .unwrap_err();
    assert!(matches!(err, DownloadError::InsecurePermissions { .. }));

    // 2. Hard-linked private destination (nlink > 1) must fail closed even when mode is 0o600.
    fs::set_permissions(&dest_path, fs::Permissions::from_mode(0o600)).unwrap();
    let extra_link = dest_dir.join("tool-alias");
    fs::hard_link(&dest_path, &extra_link).unwrap();
    let err = VerifiedDownloader::new(QueueTransport::new(vec![]))
        .download(&loose_spec)
        .await
        .unwrap_err();
    assert!(matches!(err, DownloadError::InsecurePermissions { .. }));
    fs::remove_file(&extra_link).unwrap();

    // 3. Private 0o600 file when PrivateExecutable (0o700) is requested must NOT be reused;
    //    downloader must re-stage and atomically commit with mode 0o700.
    let exec_spec = loose_spec
        .clone()
        .with_file_mode(DownloadFileMode::PrivateExecutable);
    let transport = QueueTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(payload.len() as u64),
            content_length: Some(payload.len() as u64),
            etag: None,
            last_modified: None,
            stream: VecStream::from_slices(&[payload]),
        })
    })]);
    let outcome = VerifiedDownloader::new(transport)
        .download(&exec_spec)
        .await
        .unwrap();
    assert_eq!(outcome.resolution, DownloadResolution::Fresh);
    assert_eq!(outcome.attempts, 1);
    assert_eq!(
        fs::symlink_metadata(&dest_path).unwrap().mode() & 0o777,
        0o700
    );

    // 4. Now that mode matches 0o700, PrivateExecutable skip_if_verified reuses cleanly.
    let reused = VerifiedDownloader::new(QueueTransport::new(vec![]))
        .download(&exec_spec)
        .await
        .unwrap();
    assert_eq!(reused.resolution, DownloadResolution::ReusedExisting);
    assert_eq!(reused.attempts, 0);

    // 5. Private 0o700 file when Private (0o600) is requested must NOT be reused.
    let private_transport = QueueTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(payload.len() as u64),
            content_length: Some(payload.len() as u64),
            etag: None,
            last_modified: None,
            stream: VecStream::from_slices(&[payload]),
        })
    })]);
    let downgraded = VerifiedDownloader::new(private_transport)
        .download(&loose_spec)
        .await
        .unwrap();
    assert_eq!(downgraded.resolution, DownloadResolution::Fresh);
    assert_eq!(
        fs::symlink_metadata(&dest_path).unwrap().mode() & 0o777,
        0o600
    );
}

#[tokio::test]
async fn full_content_and_offset_zero_restarts_enforce_max_restarts_and_oversized_206_fails_fast() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let payload = b"0123456789abcdef";
    let expected = sha256_of(payload);

    // 1. max_restarts == 0 refuses a 200 OK restart when `.part` already has staged bytes.
    let spec_zero_restarts = DownloadSpec::new(
        "https://downloads.example.invalid/no-restart.bin",
        &dest_dir,
        "no-restart.bin",
        expected,
        1024,
    )
    .with_retry_policy(DownloadRetryPolicy {
        max_retries: 2,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(5),
        max_restarts: 0,
    });
    private::replace_file(&spec_zero_restarts.part_path().unwrap(), b"prefix").unwrap();
    let transport_200 = QueueTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(payload.len() as u64),
            content_length: Some(payload.len() as u64),
            etag: None,
            last_modified: None,
            stream: VecStream::from_slices(&[payload]),
        })
    })]);
    let err = VerifiedDownloader::new(transport_200)
        .download(&spec_zero_restarts)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DownloadError::RestartLimitExceeded { max_restarts: 0 }
    ));

    // 2. max_restarts == 0 also refuses PartialContent { offset: 0 } restart.
    private::replace_file(&spec_zero_restarts.part_path().unwrap(), b"prefix").unwrap();
    let transport_206_zero = QueueTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::PartialContent { offset: 0 },
            total_bytes: Some(payload.len() as u64),
            content_length: Some(payload.len() as u64),
            etag: None,
            last_modified: None,
            stream: VecStream::from_slices(&[payload]),
        })
    })]);
    let err = VerifiedDownloader::new(transport_206_zero)
        .download(&spec_zero_restarts)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DownloadError::RestartLimitExceeded { max_restarts: 0 }
    ));

    // 3. Oversized 206 with mismatched offset fails immediately with SizeLimitExceeded in 1 call.
    let spec_capped = DownloadSpec::new(
        "https://downloads.example.invalid/oversized-206.bin",
        &dest_dir,
        "oversized-206.bin",
        expected,
        32,
    );
    private::replace_file(&spec_capped.part_path().unwrap(), b"prefix").unwrap();
    let oversized_206_transport = QueueTransport::new(vec![Box::new(|_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::PartialContent { offset: 2 },
            total_bytes: Some(128),
            content_length: Some(126),
            etag: None,
            last_modified: None,
            stream: VecStream::from_slices(&[]),
        })
    })]);
    let downloader = VerifiedDownloader::new(oversized_206_transport);
    let err = downloader.download(&spec_capped).await.unwrap_err();
    assert!(matches!(
        err,
        DownloadError::SizeLimitExceeded {
            limit: 32,
            observed: 128
        }
    ));
    assert_eq!(downloader.transport().request_count(), 1);
}

#[tokio::test]
async fn chunked_short_read_with_total_bytes_resumes_and_short_full_content_length_is_rejected() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let payload = b"first-chunk-of-chunked-body::second-chunk-of-chunked-body";
    let split = 29_usize;
    let expected = sha256_of(payload);

    // 1. total_bytes announced with content_length: None; clean early EOF triggers resume.
    let chunked_transport = QueueTransport::new(vec![
        Box::new(move |req| {
            assert_eq!(req.range_start, 0);
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::FullContent,
                total_bytes: Some(payload.len() as u64),
                content_length: None,
                etag: Some("\"chunked-v1\"".to_owned()),
                last_modified: None,
                stream: VecStream::from_slices(&[&payload[..split]]),
            })
        }),
        Box::new(move |req| {
            assert_eq!(req.range_start, split as u64);
            assert_eq!(req.if_range_etag.as_deref(), Some("\"chunked-v1\""));
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::PartialContent {
                    offset: split as u64,
                },
                total_bytes: Some(payload.len() as u64),
                content_length: None,
                etag: Some("\"chunked-v1\"".to_owned()),
                last_modified: None,
                stream: VecStream::from_slices(&[&payload[split..]]),
            })
        }),
    ]);

    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/chunked.bin",
        &dest_dir,
        "chunked.bin",
        expected,
        1024,
    )
    .with_retry_policy(DownloadRetryPolicy {
        max_retries: 2,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(5),
        max_restarts: 1,
    });

    let outcome = VerifiedDownloader::new(chunked_transport)
        .download(&spec)
        .await
        .unwrap();
    assert_eq!(outcome.attempts, 2);
    assert_eq!(
        outcome.resolution,
        DownloadResolution::Resumed {
            resumed_offset: split as u64
        }
    );
    assert_eq!(fs::read(&outcome.destination_path).unwrap(), payload);

    // 2. FullContent with content_length < total_bytes is rejected immediately as ProtocolViolation.
    let bad_header_transport = QueueTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(100),
            content_length: Some(50),
            etag: None,
            last_modified: None,
            stream: VecStream::from_slices(&[]),
        })
    })]);
    let bad_spec = DownloadSpec::new(
        "https://downloads.example.invalid/bad-len.bin",
        &dest_dir,
        "bad-len.bin",
        expected,
        1024,
    );
    let err = VerifiedDownloader::new(bad_header_transport)
        .download(&bad_spec)
        .await
        .unwrap_err();
    assert!(matches!(err, DownloadError::ProtocolViolation { .. }));
}

#[tokio::test]
async fn pre_completed_staging_verification_aborts_promptly_when_cancelled_or_timed_out() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let payload = vec![0xAB_u8; 256 * 1024];
    let expected = sha256_of(&payload);

    // Pre-seed a `.part` file whose hash check would run if not cancelled/timed out.
    let token = DownloadCancellationToken::new();
    token.cancel();
    let cancelled_spec = DownloadSpec::new(
        "https://downloads.example.invalid/hash-cancel.bin",
        &dest_dir,
        "hash-cancel.bin",
        expected,
        1024 * 1024,
    )
    .with_cancellation(token);
    private::replace_file(&cancelled_spec.part_path().unwrap(), &payload).unwrap();
    let err = VerifiedDownloader::new(QueueTransport::new(vec![]))
        .download(&cancelled_spec)
        .await
        .unwrap_err();
    assert!(matches!(err, DownloadError::Cancelled));

    // Tiny overall_timeout expires during multi-chunk SHA-256 verification.
    let timed_spec = DownloadSpec::new(
        "https://downloads.example.invalid/hash-timeout.bin",
        &dest_dir,
        "hash-timeout.bin",
        expected,
        1024 * 1024,
    )
    .with_timeouts(Duration::from_nanos(1), Duration::from_nanos(1));
    private::replace_file(&timed_spec.part_path().unwrap(), &payload).unwrap();
    let err = VerifiedDownloader::new(QueueTransport::new(vec![]))
        .download(&timed_spec)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DownloadError::TimedOut {
            stage: "SHA-256 verification"
        }
    ));
}

#[tokio::test]
async fn concurrent_downloads_for_same_target_never_corrupt_committed_destination() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let payload = b"concurrent-verified-payload-bytes-0123456789";
    let expected = sha256_of(payload);

    let make_transport = || {
        let bytes = payload.to_vec();
        QueueTransport::new(vec![Box::new(move |_| {
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::FullContent,
                total_bytes: Some(bytes.len() as u64),
                content_length: Some(bytes.len() as u64),
                etag: Some("\"concurrent-v1\"".to_owned()),
                last_modified: None,
                stream: VecStream::from_slices(&[&bytes[..16], &bytes[16..]]),
            })
        })])
    };

    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/raced.bin",
        &dest_dir,
        "raced.bin",
        expected,
        1024,
    );

    let mut handles = Vec::new();
    for _ in 0..6 {
        let task_spec = spec.clone();
        let downloader = VerifiedDownloader::new(make_transport());
        handles.push(tokio::spawn(async move {
            downloader.download(&task_spec).await
        }));
    }

    let mut successes = 0_usize;
    for handle in handles {
        match handle.await.unwrap() {
            Ok(outcome) => {
                assert_eq!(outcome.sha256, expected);
                successes += 1;
            }
            Err(DownloadError::ConcurrentTransferInProgress { .. }) => {}
            Err(other) => panic!("unexpected concurrent download error: {other:?}"),
        }
    }

    assert!(successes >= 1);
    assert_eq!(fs::read(dest_dir.join("raced.bin")).unwrap(), payload);
    assert!(!spec.part_path().unwrap().exists());
}
