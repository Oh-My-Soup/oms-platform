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
async fn skip_if_verified_rejects_insecure_permissions_and_reports_unsupported_atomic_replacement()
{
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

    // 3. A mode mismatch requires replacement. Unix cannot perform descriptor-bound atomic
    //    overwrite, so the typed error is explicit and the old file remains byte-identical.
    let exec_spec = loose_spec
        .clone()
        .with_file_mode(DownloadFileMode::PrivateExecutable);
    let exec_transport = QueueTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(payload.len() as u64),
            content_length: Some(payload.len() as u64),
            etag: None,
            last_modified: None,
            stream: VecStream::from_slices(&[payload]),
        })
    })]);
    let err = VerifiedDownloader::new(exec_transport)
        .download(&exec_spec)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DownloadError::AtomicCommitUnsupported { ref path, .. } if path == &dest_path
    ));
    assert_eq!(fs::read(&dest_path).unwrap(), payload);
    assert_eq!(
        fs::symlink_metadata(&dest_path).unwrap().mode() & 0o777,
        0o600
    );

    // 4. Descriptor-bound publication to an absent path succeeds and preserves executable mode.
    fs::remove_file(&dest_path).unwrap();
    fs::remove_file(exec_spec.part_path().unwrap()).unwrap();
    let fresh_exec_transport = QueueTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(payload.len() as u64),
            content_length: Some(payload.len() as u64),
            etag: None,
            last_modified: None,
            stream: VecStream::from_slices(&[payload]),
        })
    })]);
    let outcome = VerifiedDownloader::new(fresh_exec_transport)
        .download(&exec_spec)
        .await
        .unwrap();
    assert_eq!(outcome.resolution, DownloadResolution::Fresh);
    assert_eq!(
        fs::symlink_metadata(&dest_path).unwrap().mode() & 0o777,
        0o700
    );

    // 5. Matching executable mode is reused without publication.
    let reused = VerifiedDownloader::new(QueueTransport::new(vec![]))
        .download(&exec_spec)
        .await
        .unwrap();
    assert_eq!(reused.resolution, DownloadResolution::ReusedExisting);
    assert_eq!(reused.attempts, 0);

    // 6. Downgrading the existing mode also reports the typed replacement limitation and leaves
    //    the complete executable target intact.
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
    let err = VerifiedDownloader::new(private_transport)
        .download(&loose_spec)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DownloadError::AtomicCommitUnsupported { ref path, .. } if path == &dest_path
    ));
    assert_eq!(fs::read(&dest_path).unwrap(), payload);
    assert_eq!(
        fs::symlink_metadata(&dest_path).unwrap().mode() & 0o777,
        0o700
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
            Err(DownloadError::AtomicCommitUnsupported { path, .. }) => {
                assert_eq!(path, dest_dir.join("raced.bin"));
            }
            Err(other) => panic!("unexpected concurrent download error: {other:?}"),
        }
    }

    assert!(successes >= 1);
    assert_eq!(fs::read(dest_dir.join("raced.bin")).unwrap(), payload);
    let part_path = spec.part_path().unwrap();
    if part_path.exists() {
        assert_eq!(fs::read(&part_path).unwrap(), payload);
        fs::remove_file(part_path).unwrap();
    }
}

enum FailOnceChunk {
    Bytes(Vec<u8>),
    Error(DownloadTransportError),
}

struct FailOnceStream(VecDeque<FailOnceChunk>);

impl FailOnceStream {
    fn from_items(items: Vec<FailOnceChunk>) -> Box<dyn DownloadChunkStream> {
        Box::new(Self(VecDeque::from(items)))
    }
}

impl DownloadChunkStream for FailOnceStream {
    fn next_chunk(
        &mut self,
    ) -> DownloadBoxFuture<'_, Result<Option<Vec<u8>>, DownloadTransportError>> {
        let next = self.0.pop_front();
        Box::pin(async move {
            match next {
                None => Ok(None),
                Some(FailOnceChunk::Bytes(bytes)) => Ok(Some(bytes)),
                Some(FailOnceChunk::Error(error)) => Err(error),
            }
        })
    }
}

#[tokio::test]
async fn omitted_validators_on_206_resume_continue_without_restart_and_sha256_still_gates_commit() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let payload = b"chunk-one-012345::chunk-two-6789ab::chunk-three-cdef";
    let split1 = 18_usize;
    let split2 = 36_usize;
    let expected = sha256_of(payload);

    // 1. Multiple interruptions where 206 omits both ETag and Last-Modified (or one of them)
    //    must resume cleanly with max_restarts == 0 and keep stored validators for If-Range.
    let transport = QueueTransport::new(vec![
        Box::new(move |req| {
            assert_eq!(req.range_start, 0);
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::FullContent,
                total_bytes: Some(payload.len() as u64),
                content_length: Some(payload.len() as u64),
                etag: Some("\"etag-stable-v1\"".to_owned()),
                last_modified: Some("Fri, 25 Dec 2026 00:00:00 GMT".to_owned()),
                stream: FailOnceStream::from_items(vec![
                    FailOnceChunk::Bytes(payload[..split1].to_vec()),
                    FailOnceChunk::Error(DownloadTransportError::Transient {
                        message: "drop #1".to_owned(),
                    }),
                ]),
            })
        }),
        Box::new(move |req| {
            assert_eq!(req.range_start, split1 as u64);
            assert_eq!(req.if_range_etag.as_deref(), Some("\"etag-stable-v1\""));
            assert_eq!(
                req.if_range_last_modified.as_deref(),
                Some("Fri, 25 Dec 2026 00:00:00 GMT")
            );
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::PartialContent {
                    offset: split1 as u64,
                },
                total_bytes: Some(payload.len() as u64),
                content_length: Some((payload.len() - split1) as u64),
                etag: None,
                last_modified: None,
                stream: FailOnceStream::from_items(vec![
                    FailOnceChunk::Bytes(payload[split1..split2].to_vec()),
                    FailOnceChunk::Error(DownloadTransportError::Transient {
                        message: "drop #2".to_owned(),
                    }),
                ]),
            })
        }),
        Box::new(move |req| {
            assert_eq!(req.range_start, split2 as u64);
            assert_eq!(req.if_range_etag.as_deref(), Some("\"etag-stable-v1\""));
            assert_eq!(
                req.if_range_last_modified.as_deref(),
                Some("Fri, 25 Dec 2026 00:00:00 GMT")
            );
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::PartialContent {
                    offset: split2 as u64,
                },
                total_bytes: Some(payload.len() as u64),
                content_length: Some((payload.len() - split2) as u64),
                etag: Some("\"etag-stable-v1\"".to_owned()),
                last_modified: None,
                stream: VecStream::from_slices(&[&payload[split2..]]),
            })
        }),
    ]);

    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/omitted-validators.bin",
        &dest_dir,
        "omitted-validators.bin",
        expected,
        1024,
    )
    .with_retry_policy(DownloadRetryPolicy {
        max_retries: 3,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(5),
        max_restarts: 0,
    });

    let outcome = VerifiedDownloader::new(transport)
        .download(&spec)
        .await
        .unwrap();
    assert_eq!(outcome.attempts, 3);
    assert_eq!(outcome.bytes_total, payload.len() as u64);
    assert_eq!(outcome.sha256, expected);
    assert_eq!(
        outcome.resolution,
        DownloadResolution::Resumed {
            resumed_offset: split1 as u64
        }
    );
    assert_eq!(fs::read(&outcome.destination_path).unwrap(), payload);

    // 2. If the server silently altered bytes while omitting validators on 206, final pinned
    //    SHA-256 verification still rejects the transfer and preserves any existing destination.
    let guarded_dest = dest_dir.join("tampered-omitted.bin");
    private::replace_file(&guarded_dest, b"existing-good-copy").unwrap();
    let tampered_transport = QueueTransport::new(vec![
        Box::new(move |_| {
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::FullContent,
                total_bytes: Some(payload.len() as u64),
                content_length: Some(payload.len() as u64),
                etag: Some("\"etag-v1\"".to_owned()),
                last_modified: Some("Fri, 25 Dec 2026 00:00:00 GMT".to_owned()),
                stream: FailOnceStream::from_items(vec![
                    FailOnceChunk::Bytes(payload[..split1].to_vec()),
                    FailOnceChunk::Error(DownloadTransportError::Transient {
                        message: "drop".to_owned(),
                    }),
                ]),
            })
        }),
        Box::new(move |_| {
            let mut altered = payload[split1..].to_vec();
            altered[0] ^= 0xFF;
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::PartialContent {
                    offset: split1 as u64,
                },
                total_bytes: Some(payload.len() as u64),
                content_length: Some(altered.len() as u64),
                etag: None,
                last_modified: None,
                stream: FailOnceStream::from_items(vec![FailOnceChunk::Bytes(altered)]),
            })
        }),
    ]);

    let tampered_spec = DownloadSpec::new(
        "https://downloads.example.invalid/tampered-omitted.bin",
        &dest_dir,
        "tampered-omitted.bin",
        expected,
        1024,
    )
    .with_retry_policy(DownloadRetryPolicy {
        max_retries: 2,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(5),
        max_restarts: 0,
    });

    let err = VerifiedDownloader::new(tampered_transport)
        .download(&tampered_spec)
        .await
        .unwrap_err();
    assert!(matches!(err, DownloadError::DigestMismatch { .. }));
    assert_eq!(fs::read(&guarded_dest).unwrap(), b"existing-good-copy");
    assert!(!tampered_spec.part_path().unwrap().exists());
}

#[tokio::test]
async fn contradictory_validators_on_206_force_restart_even_when_other_validator_is_omitted() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let payload_v2 = b"fresh-v2-payload-after-contradictory-validator";
    let expected_v2 = sha256_of(payload_v2);
    let prefix = b"stale-v1-prefix-";

    // Case 1: 206 omits ETag but sends a contradictory Last-Modified -> must restart from 0.
    let lm_contradict_transport = QueueTransport::new(vec![
        Box::new(move |req| {
            assert_eq!(req.range_start, 0);
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::FullContent,
                total_bytes: Some(64),
                content_length: Some(64),
                etag: Some("\"v1\"".to_owned()),
                last_modified: Some("Fri, 25 Dec 2026 00:00:00 GMT".to_owned()),
                stream: FailOnceStream::from_items(vec![
                    FailOnceChunk::Bytes(prefix.to_vec()),
                    FailOnceChunk::Error(DownloadTransportError::Transient {
                        message: "eof".to_owned(),
                    }),
                ]),
            })
        }),
        Box::new(move |req| {
            assert_eq!(req.range_start, prefix.len() as u64);
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::PartialContent {
                    offset: prefix.len() as u64,
                },
                total_bytes: Some(payload_v2.len() as u64),
                content_length: Some((payload_v2.len() - prefix.len()) as u64),
                etag: None,
                last_modified: Some("Sat, 26 Dec 2026 00:00:00 GMT".to_owned()),
                stream: VecStream::from_slices(&[b"must-be-discarded"]),
            })
        }),
        Box::new(move |req| {
            assert_eq!(req.range_start, 0);
            assert!(req.if_range_etag.is_none());
            assert!(req.if_range_last_modified.is_none());
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::FullContent,
                total_bytes: Some(payload_v2.len() as u64),
                content_length: Some(payload_v2.len() as u64),
                etag: Some("\"v2\"".to_owned()),
                last_modified: Some("Sat, 26 Dec 2026 00:00:00 GMT".to_owned()),
                stream: VecStream::from_slices(&[payload_v2]),
            })
        }),
    ]);

    let spec_lm = DownloadSpec::new(
        "https://downloads.example.invalid/contradict-lm.bin",
        &dest_dir,
        "contradict-lm.bin",
        expected_v2,
        1024,
    )
    .with_retry_policy(DownloadRetryPolicy {
        max_retries: 2,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(5),
        max_restarts: 1,
    });
    let outcome_lm = VerifiedDownloader::new(lm_contradict_transport)
        .download(&spec_lm)
        .await
        .unwrap();
    assert_eq!(outcome_lm.resolution, DownloadResolution::RestartedFromZero);
    assert_eq!(outcome_lm.attempts, 3);
    assert_eq!(fs::read(&outcome_lm.destination_path).unwrap(), payload_v2);

    // Case 2: 206 sends a contradictory ETag while omitting Last-Modified -> must restart from 0.
    let etag_contradict_transport = QueueTransport::new(vec![
        Box::new(move |_| {
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::FullContent,
                total_bytes: Some(64),
                content_length: Some(64),
                etag: Some("\"v1\"".to_owned()),
                last_modified: Some("Fri, 25 Dec 2026 00:00:00 GMT".to_owned()),
                stream: FailOnceStream::from_items(vec![
                    FailOnceChunk::Bytes(prefix.to_vec()),
                    FailOnceChunk::Error(DownloadTransportError::Transient {
                        message: "eof".to_owned(),
                    }),
                ]),
            })
        }),
        Box::new(move |req| {
            assert_eq!(req.range_start, prefix.len() as u64);
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::PartialContent {
                    offset: prefix.len() as u64,
                },
                total_bytes: Some(payload_v2.len() as u64),
                content_length: Some((payload_v2.len() - prefix.len()) as u64),
                etag: Some("\"v2\"".to_owned()),
                last_modified: None,
                stream: VecStream::from_slices(&[b"must-be-discarded"]),
            })
        }),
        Box::new(move |req| {
            assert_eq!(req.range_start, 0);
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::FullContent,
                total_bytes: Some(payload_v2.len() as u64),
                content_length: Some(payload_v2.len() as u64),
                etag: Some("\"v2\"".to_owned()),
                last_modified: None,
                stream: VecStream::from_slices(&[payload_v2]),
            })
        }),
    ]);

    let spec_etag = DownloadSpec::new(
        "https://downloads.example.invalid/contradict-etag.bin",
        &dest_dir,
        "contradict-etag.bin",
        expected_v2,
        1024,
    )
    .with_retry_policy(DownloadRetryPolicy {
        max_retries: 2,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(5),
        max_restarts: 1,
    });
    let outcome_etag = VerifiedDownloader::new(etag_contradict_transport)
        .download(&spec_etag)
        .await
        .unwrap();
    assert_eq!(
        outcome_etag.resolution,
        DownloadResolution::RestartedFromZero
    );
    assert_eq!(outcome_etag.attempts, 3);
    assert_eq!(
        fs::read(&outcome_etag.destination_path).unwrap(),
        payload_v2
    );
}

#[cfg(unix)]
#[tokio::test]
async fn adversarial_source_swap_before_commit_never_publishes_unverified_bytes() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let existing_dest = dest_dir.join("tool.bin");
    private::replace_file(&existing_dest, b"existing-trusted-version").unwrap();

    let payload = b"verified-new-version-payload";
    let expected = sha256_of(payload);
    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/tool.bin",
        &dest_dir,
        "tool.bin",
        expected,
        1024,
    );
    let part_path = spec.part_path().unwrap();
    let moved_part = dest_dir.join("tool.bin.part.moved");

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

    let mut swapped = false;
    let err = VerifiedDownloader::new(transport)
        .download_with_progress(&spec, |progress| {
            if !swapped && progress.bytes_written == payload.len() as u64 {
                swapped = true;
                // Rename away the exclusively locked `.part` and substitute another private
                // regular file containing unverified bytes right before SHA-256 + commit.
                fs::rename(&part_path, &moved_part).unwrap();
                fs::write(&part_path, b"EVIL-UNVERIFIED-BYTES").unwrap();
                fs::set_permissions(&part_path, fs::Permissions::from_mode(0o600)).unwrap();
            }
        })
        .await
        .unwrap_err();

    assert!(swapped);
    assert!(
        matches!(err, DownloadError::InvalidPath { .. }),
        "expected InvalidPath on source swap, got {err:?}"
    );
    assert_eq!(
        fs::read(&existing_dest).unwrap(),
        b"existing-trusted-version"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn concurrent_parent_writer_replacing_part_during_commit_never_publishes_unverified_bytes() {
    use std::{
        os::unix::fs::PermissionsExt as _,
        sync::{
            Condvar,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
    };

    const ITERATIONS: usize = 32;
    const TRUSTED_OLD: &[u8] = b"existing-trusted-version";
    const VERIFIED_NEW: &[u8] = b"verified-concurrent-commit-payload-0123456789";
    const EVIL_BYTES: &[u8] = b"EVIL-UNVERIFIED-CONCURRENT-BYTES";

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum AttackerPhase {
        Idle,
        Attacking,
        Stop,
    }

    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let existing_dest = dest_dir.join("raced-commit.bin");
    let expected = sha256_of(VERIFIED_NEW);
    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/raced-commit.bin",
        &dest_dir,
        "raced-commit.bin",
        expected,
        1024,
    );
    let part_path = spec.part_path().unwrap();
    let moved_part = dest_dir.join("raced-commit.bin.part.moved");
    let evil_stage = root.path().join("evil-stage");

    let phase_sync = Arc::new((Mutex::new(AttackerPhase::Idle), Condvar::new()));
    let attacker_active = Arc::new((Mutex::new(false), Condvar::new()));
    let swaps_performed = Arc::new(AtomicUsize::new(0));

    let attacker_phase = Arc::clone(&phase_sync);
    let attacker_active_flag = Arc::clone(&attacker_active);
    let attacker_swaps = Arc::clone(&swaps_performed);
    let attacker_part = part_path.clone();
    let attacker_moved = moved_part.clone();
    let attacker_evil = evil_stage.clone();

    let attacker = thread::spawn(move || {
        let mut round = 0_usize;
        loop {
            let phase = {
                let (lock, cv) = &*attacker_phase;
                let mut guard = lock.lock().unwrap();
                while *guard == AttackerPhase::Idle {
                    guard = cv.wait(guard).unwrap();
                }
                *guard
            };
            if phase == AttackerPhase::Stop {
                break;
            }

            {
                let (lock, cv) = &*attacker_active_flag;
                let mut active = lock.lock().unwrap();
                *active = true;
                cv.notify_all();
            }

            while *attacker_phase.0.lock().unwrap() == AttackerPhase::Attacking {
                let removed_or_moved = if round.is_multiple_of(2) {
                    fs::rename(&attacker_part, &attacker_moved).is_ok()
                } else {
                    fs::remove_file(&attacker_part).is_ok()
                };
                if removed_or_moved {
                    fs::write(&attacker_evil, EVIL_BYTES).unwrap();
                    fs::set_permissions(&attacker_evil, fs::Permissions::from_mode(0o600)).unwrap();
                    if fs::rename(&attacker_evil, &attacker_part).is_ok() {
                        attacker_swaps.fetch_add(1, Ordering::Relaxed);
                    }
                }
                round = round.wrapping_add(1);
                thread::yield_now();
            }

            {
                let (lock, cv) = &*attacker_active_flag;
                let mut active = lock.lock().unwrap();
                *active = false;
                cv.notify_all();
            }
        }
    });

    for _ in 0..ITERATIONS {
        drop(fs::remove_file(&part_path));
        drop(fs::remove_file(&moved_part));
        drop(fs::remove_file(&evil_stage));
        private::replace_file(&existing_dest, TRUSTED_OLD).unwrap();

        let transport = QueueTransport::new(vec![Box::new(move |_| {
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::FullContent,
                total_bytes: Some(VERIFIED_NEW.len() as u64),
                content_length: Some(VERIFIED_NEW.len() as u64),
                etag: None,
                last_modified: None,
                stream: VecStream::from_slices(&[VERIFIED_NEW]),
            })
        })]);

        let phase_for_progress = Arc::clone(&phase_sync);
        let active_for_progress = Arc::clone(&attacker_active);
        let mut armed = false;
        let result = VerifiedDownloader::new(transport)
            .download_with_progress(&spec, |progress| {
                if !armed && progress.bytes_written == VERIFIED_NEW.len() as u64 {
                    armed = true;
                    {
                        let (lock, cv) = &*phase_for_progress;
                        let mut guard = lock.lock().unwrap();
                        *guard = AttackerPhase::Attacking;
                        cv.notify_all();
                    }
                    // Wait until the attacker thread is actively spinning before entering
                    // verification and commit.
                    let (lock, cv) = &*active_for_progress;
                    let mut active = lock.lock().unwrap();
                    while !*active {
                        active = cv.wait(active).unwrap();
                    }
                }
            })
            .await;

        {
            let (lock, cv) = &*phase_sync;
            let mut guard = lock.lock().unwrap();
            *guard = AttackerPhase::Idle;
            cv.notify_all();
        }
        {
            let (lock, cv) = &*attacker_active;
            let mut active = lock.lock().unwrap();
            while *active {
                active = cv.wait(active).unwrap();
            }
        }

        match result {
            Ok(outcome) => {
                assert_eq!(outcome.sha256, expected);
                assert_eq!(fs::read(&existing_dest).unwrap().as_slice(), VERIFIED_NEW);
            }
            Err(_) => {
                assert_eq!(
                    fs::read(&existing_dest).unwrap().as_slice(),
                    TRUSTED_OLD,
                    "failed replacement must leave the old target continuously readable"
                );
            }
        }
    }

    {
        let (lock, cv) = &*phase_sync;
        let mut guard = lock.lock().unwrap();
        *guard = AttackerPhase::Stop;
        cv.notify_all();
    }
    attacker.join().unwrap();

    assert!(
        swaps_performed.load(Ordering::Relaxed) > 0,
        "adversarial concurrent thread must perform at least one real `.part` replacement"
    );
    for entry in fs::read_dir(&dest_dir).unwrap() {
        let name = entry.unwrap().file_name();
        assert!(
            !name.to_string_lossy().starts_with(".tmp-"),
            "unexpected leftover commit temp file: {name:?}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn concurrent_parent_writer_enumerating_directory_and_racing_target_never_publishes_unverified_bytes()
 {
    use std::{
        fs::OpenOptions,
        io::Write as _,
        os::unix::fs::PermissionsExt as _,
        sync::{
            Condvar,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
    };

    const ITERATIONS: usize = 48;
    const TRUSTED_OLD: &[u8] = b"existing-trusted-version";
    const VERIFIED_NEW: &[u8] = b"verified-directory-wide-race-payload-0123456789";
    const EVIL_BYTES: &[u8] = b"EVIL-DIRECTORY-ENUMERATION-BYTES";

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum AttackerMode {
        Idle,
        AttackFresh,
        AttackOverwrite,
        Stop,
    }

    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let target_name = "enumerated-commit.bin";
    let target_path = dest_dir.join(target_name);
    let expected = sha256_of(VERIFIED_NEW);
    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/enumerated-commit.bin",
        &dest_dir,
        target_name,
        expected,
        1024,
    );
    let moved_dir = root.path().join("moved-entries");
    fs::create_dir(&moved_dir).unwrap();
    let evil_stage = root.path().join("evil-dir-stage");

    let mode_sync = Arc::new((Mutex::new(AttackerMode::Idle), Condvar::new()));
    let attacker_active = Arc::new((Mutex::new(false), Condvar::new()));
    let swaps_performed = Arc::new(AtomicUsize::new(0));
    let observed_commit_temps = Arc::new(AtomicUsize::new(0));
    let target_gap_wins = Arc::new(AtomicUsize::new(0));

    let attacker_mode = Arc::clone(&mode_sync);
    let attacker_active_flag = Arc::clone(&attacker_active);
    let attacker_swaps = Arc::clone(&swaps_performed);
    let attacker_commit_temps = Arc::clone(&observed_commit_temps);
    let attacker_gap_wins = Arc::clone(&target_gap_wins);
    let attacker_dest_dir = dest_dir.clone();
    let attacker_target = target_path.clone();
    let attacker_moved_dir = moved_dir.clone();
    let attacker_evil = evil_stage.clone();

    let attacker = thread::spawn(move || {
        let mut round = 0_usize;
        loop {
            let mode = {
                let (lock, cv) = &*attacker_mode;
                let mut guard = lock.lock().unwrap();
                while *guard == AttackerMode::Idle {
                    guard = cv.wait(guard).unwrap();
                }
                *guard
            };
            if mode == AttackerMode::Stop {
                break;
            }

            {
                let (lock, cv) = &*attacker_active_flag;
                let mut active = lock.lock().unwrap();
                *active = true;
                cv.notify_all();
            }

            while {
                let current = *attacker_mode.0.lock().unwrap();
                current == AttackerMode::AttackFresh || current == AttackerMode::AttackOverwrite
            } {
                let current_mode = *attacker_mode.0.lock().unwrap();
                if let Ok(entries) = fs::read_dir(&attacker_dest_dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        let lossy = name.to_string_lossy();
                        if lossy.starts_with(".tmp-commit-") {
                            attacker_commit_temps.fetch_add(1, Ordering::Relaxed);
                        }
                        if lossy == target_name {
                            continue;
                        }
                        let entry_path = entry.path();
                        let moved_path = attacker_moved_dir.join(format!("moved-{round}"));
                        let removed_or_moved = if round.is_multiple_of(2) {
                            fs::rename(&entry_path, &moved_path).is_ok()
                        } else {
                            fs::remove_file(&entry_path).is_ok()
                        };
                        if removed_or_moved {
                            fs::write(&attacker_evil, EVIL_BYTES).unwrap();
                            fs::set_permissions(&attacker_evil, fs::Permissions::from_mode(0o600))
                                .unwrap();
                            if fs::rename(&attacker_evil, &entry_path).is_ok() {
                                attacker_swaps.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        round = round.wrapping_add(1);
                    }
                }

                // On overwrite rounds, also attempt an exclusive create at `target_name`. An
                // unlink-before-publish implementation exposes a gap that this writer can win;
                // descriptor-bound fail-closed replacement must leave no such opening.
                if current_mode == AttackerMode::AttackOverwrite
                    && let Ok(mut planted) = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&attacker_target)
                {
                    drop(planted.write_all(EVIL_BYTES));
                    drop(planted.set_permissions(fs::Permissions::from_mode(0o600)));
                    attacker_gap_wins.fetch_add(1, Ordering::Relaxed);
                }

                thread::yield_now();
            }

            {
                let (lock, cv) = &*attacker_active_flag;
                let mut active = lock.lock().unwrap();
                *active = false;
                cv.notify_all();
            }
        }
    });

    for iteration in 0..ITERATIONS {
        for entry in fs::read_dir(&dest_dir).unwrap() {
            drop(fs::remove_file(entry.unwrap().path()));
        }
        drop(fs::remove_file(&evil_stage));

        let overwrite_round = iteration.is_multiple_of(2);
        if overwrite_round {
            private::replace_file(&target_path, TRUSTED_OLD).unwrap();
        }
        let gap_wins_before = target_gap_wins.load(Ordering::Relaxed);

        let transport = QueueTransport::new(vec![Box::new(move |_| {
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::FullContent,
                total_bytes: Some(VERIFIED_NEW.len() as u64),
                content_length: Some(VERIFIED_NEW.len() as u64),
                etag: None,
                last_modified: None,
                stream: VecStream::from_slices(&[VERIFIED_NEW]),
            })
        })]);

        let mode_for_progress = Arc::clone(&mode_sync);
        let active_for_progress = Arc::clone(&attacker_active);
        let attack_mode = if overwrite_round {
            AttackerMode::AttackOverwrite
        } else {
            AttackerMode::AttackFresh
        };
        let mut armed = false;
        let result = VerifiedDownloader::new(transport)
            .download_with_progress(&spec, |progress| {
                if !armed && progress.bytes_written == VERIFIED_NEW.len() as u64 {
                    armed = true;
                    {
                        let (lock, cv) = &*mode_for_progress;
                        let mut guard = lock.lock().unwrap();
                        *guard = attack_mode;
                        cv.notify_all();
                    }
                    let (lock, cv) = &*active_for_progress;
                    let mut active = lock.lock().unwrap();
                    while !*active {
                        active = cv.wait(active).unwrap();
                    }
                }
            })
            .await;

        {
            let (lock, cv) = &*mode_sync;
            let mut guard = lock.lock().unwrap();
            *guard = AttackerMode::Idle;
            cv.notify_all();
        }
        {
            let (lock, cv) = &*attacker_active;
            let mut active = lock.lock().unwrap();
            while *active {
                active = cv.wait(active).unwrap();
            }
        }

        assert_eq!(
            target_gap_wins.load(Ordering::Relaxed),
            gap_wins_before,
            "commit must never expose a create-new window at an existing target"
        );
        if overwrite_round {
            assert!(result.is_err());
            assert_eq!(
                fs::read(&target_path).unwrap().as_slice(),
                TRUSTED_OLD,
                "failed overwrite must preserve the complete old target"
            );
        } else {
            match result {
                Ok(outcome) => {
                    assert_eq!(outcome.sha256, expected);
                    assert_eq!(fs::read(&target_path).unwrap().as_slice(), VERIFIED_NEW);
                }
                Err(_) => {
                    if let Ok(bytes) = fs::read(&target_path) {
                        assert_ne!(
                            bytes.as_slice(),
                            EVIL_BYTES,
                            "commit must never publish attacker bytes from replaced staging entries"
                        );
                    }
                }
            }
        }
    }

    {
        let (lock, cv) = &*mode_sync;
        let mut guard = lock.lock().unwrap();
        *guard = AttackerMode::Stop;
        cv.notify_all();
    }
    attacker.join().unwrap();
    assert_eq!(
        target_gap_wins.load(Ordering::Relaxed),
        0,
        "existing-target publication must not expose a NotFound window"
    );

    assert_eq!(
        observed_commit_temps.load(Ordering::Relaxed),
        0,
        "direct inode-bound commit must never create any `.tmp-commit-*` file"
    );
    assert!(
        swaps_performed.load(Ordering::Relaxed) > 0,
        "directory-enumerating attacker must perform real replacements"
    );
    for entry in fs::read_dir(&dest_dir).unwrap() {
        let name = entry.unwrap().file_name();
        assert!(
            !name.to_string_lossy().starts_with(".tmp-"),
            "unexpected leftover commit temp file: {name:?}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn adversarial_ancestor_swap_before_commit_refuses_symlink_and_replaced_directory() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let payload = b"verified-ancestor-swap-payload";
    let expected = sha256_of(payload);

    // 1. Intermediate relative_path ancestor swapped to a symlink pointing outside the tree.
    let outside_dir = root.path().join("outside");
    let outside_nested = outside_dir.join("nested");
    fs::create_dir_all(&outside_nested).unwrap();
    let outside_sentinel = outside_nested.join("tool.bin");
    fs::write(&outside_sentinel, b"outside-sentinel").unwrap();

    let spec_symlink_ancestor = DownloadSpec::new(
        "https://downloads.example.invalid/ancestor-symlink",
        &dest_dir,
        "sub/nested/tool.bin",
        expected,
        1024,
    );
    let transport_symlink = QueueTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(payload.len() as u64),
            content_length: Some(payload.len() as u64),
            etag: None,
            last_modified: None,
            stream: VecStream::from_slices(&[payload]),
        })
    })]);
    let sub_dir = dest_dir.join("sub");
    let moved_sub = dest_dir.join("sub.moved");
    let decoy_part = outside_nested.join("tool.bin.part");
    let mut swapped_symlink = false;
    let err = VerifiedDownloader::new(transport_symlink)
        .download_with_progress(&spec_symlink_ancestor, |progress| {
            if !swapped_symlink && progress.bytes_written == payload.len() as u64 {
                swapped_symlink = true;
                fs::rename(&sub_dir, &moved_sub).unwrap();
                symlink(&outside_dir, &sub_dir).unwrap();
                fs::write(&decoy_part, b"EVIL-OUTSIDE-BYTES").unwrap();
                fs::set_permissions(&decoy_part, fs::Permissions::from_mode(0o600)).unwrap();
            }
        })
        .await
        .unwrap_err();
    assert!(swapped_symlink);
    assert!(
        matches!(err, DownloadError::SymlinkRefused { .. }),
        "expected SymlinkRefused on ancestor symlink swap, got {err:?}"
    );
    assert_eq!(fs::read(&outside_sentinel).unwrap(), b"outside-sentinel");
    assert!(!moved_sub.join("nested/tool.bin").exists());

    // 2. Intermediate relative_path ancestor swapped to a fresh real directory tree.
    let spec_real_ancestor = DownloadSpec::new(
        "https://downloads.example.invalid/ancestor-real",
        &dest_dir,
        "real_sub/nested/tool.bin",
        expected,
        1024,
    );
    let transport_real = QueueTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(payload.len() as u64),
            content_length: Some(payload.len() as u64),
            etag: None,
            last_modified: None,
            stream: VecStream::from_slices(&[payload]),
        })
    })]);
    let real_sub = dest_dir.join("real_sub");
    let moved_real_sub = dest_dir.join("real_sub.moved");
    let mut swapped_real = false;
    let err = VerifiedDownloader::new(transport_real)
        .download_with_progress(&spec_real_ancestor, |progress| {
            if !swapped_real && progress.bytes_written == payload.len() as u64 {
                swapped_real = true;
                fs::rename(&real_sub, &moved_real_sub).unwrap();
                let replacement_nested = real_sub.join("nested");
                private::create_trusted_dir(&replacement_nested).unwrap();
                let replacement_part = replacement_nested.join("tool.bin.part");
                fs::write(&replacement_part, b"EVIL-REPLACED-DIR").unwrap();
                fs::set_permissions(&replacement_part, fs::Permissions::from_mode(0o600)).unwrap();
            }
        })
        .await
        .unwrap_err();
    assert!(swapped_real);
    assert!(
        matches!(err, DownloadError::InvalidPath { .. }),
        "expected InvalidPath on replaced ancestor directory, got {err:?}"
    );
    assert!(!real_sub.join("nested/tool.bin").exists());
    assert!(!moved_real_sub.join("nested/tool.bin").exists());

    // 3. Ancestor above destination_dir itself swapped to a symlink before commit.
    let jail = root.path().join("jail");
    let jail_downloads = jail.join("downloads");
    private::create_trusted_dir(&jail_downloads).unwrap();
    let outside_jail = root.path().join("outside-jail");
    let outside_jail_downloads = outside_jail.join("downloads");
    private::create_trusted_dir(&outside_jail_downloads).unwrap();
    let outside_jail_sentinel = outside_jail_downloads.join("tool.bin");
    fs::write(&outside_jail_sentinel, b"outside-jail-sentinel").unwrap();

    let spec_above_root = DownloadSpec::new(
        "https://downloads.example.invalid/above-root",
        &jail_downloads,
        "tool.bin",
        expected,
        1024,
    );
    let transport_above_root = QueueTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(payload.len() as u64),
            content_length: Some(payload.len() as u64),
            etag: None,
            last_modified: None,
            stream: VecStream::from_slices(&[payload]),
        })
    })]);
    let moved_jail = root.path().join("jail.moved");
    let outside_jail_decoy = outside_jail_downloads.join("tool.bin.part");
    let mut swapped_above = false;
    let err = VerifiedDownloader::new(transport_above_root)
        .download_with_progress(&spec_above_root, |progress| {
            if !swapped_above && progress.bytes_written == payload.len() as u64 {
                swapped_above = true;
                fs::rename(&jail, &moved_jail).unwrap();
                symlink(&outside_jail, &jail).unwrap();
                fs::write(&outside_jail_decoy, b"EVIL-JAIL-ESCAPE").unwrap();
                fs::set_permissions(&outside_jail_decoy, fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
        })
        .await
        .unwrap_err();
    assert!(swapped_above);
    assert!(
        matches!(err, DownloadError::InvalidPath { .. }),
        "expected InvalidPath on above-root ancestor swap, got {err:?}"
    );
    assert_eq!(
        fs::read(&outside_jail_sentinel).unwrap(),
        b"outside-jail-sentinel"
    );
    assert!(!moved_jail.join("downloads/tool.bin").exists());
}

#[cfg(windows)]
#[tokio::test]
async fn windows_directory_junctions_are_refused_for_root_ancestor_and_relative_components() {
    use std::{path::Path, process::Command};

    // Wine does not support NTFS reparse points.
    if Path::new(r"C:\windows\system32\winecfg.exe").exists() {
        return;
    }

    let root = TempDir::new().unwrap();
    let outside_dir = root.path().join("outside");
    let outside_existing_sub = outside_dir.join("existing_sub");
    fs::create_dir_all(&outside_existing_sub).unwrap();
    let expected = sha256_of(b"safe-payload");

    let make_junction = |junction: &Path, target: &Path| {
        let output = Command::new("cmd")
            .args(["/d", "/c", "mklink", "/j"])
            .args([junction, target])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    };

    // 1. Junction as destination_dir itself, and as an intermediate ancestor of destination_dir
    //    (both for a missing child directory and an existing child directory).
    let junc_root = root.path().join("junc-root");
    make_junction(&junc_root, &outside_dir);

    for dest_dir in [
        junc_root.clone(),
        junc_root.join("missing_sub"),
        junc_root.join("existing_sub"),
    ] {
        let downloader = VerifiedDownloader::new(QueueTransport::new(vec![]));
        let spec = DownloadSpec::new(
            "https://downloads.example.invalid/junc-root.bin",
            &dest_dir,
            "file.bin",
            expected,
            1024,
        );
        let err = downloader.download(&spec).await.unwrap_err();
        assert!(
            matches!(err, DownloadError::SymlinkRefused { .. }),
            "expected SymlinkRefused for destination_dir {}, got {err:?}",
            dest_dir.display()
        );
        assert_eq!(downloader.transport().request_count(), 0);
    }
    assert!(!outside_dir.join("missing_sub").exists());

    // 2. Junction as a relative_path directory component and as the destination slot itself.
    let dest_root = trusted_dest_dir(&root);
    let junc_sub = dest_root.join("junc-sub");
    make_junction(&junc_sub, &outside_dir);

    for rel_path in ["junc-sub/file.bin", "junc-sub/missing/file.bin", "junc-sub"] {
        let downloader = VerifiedDownloader::new(QueueTransport::new(vec![]));
        let spec = DownloadSpec::new(
            "https://downloads.example.invalid/junc-rel.bin",
            &dest_root,
            rel_path,
            expected,
            1024,
        );
        let err = downloader.download(&spec).await.unwrap_err();
        assert!(
            matches!(err, DownloadError::SymlinkRefused { .. }),
            "expected SymlinkRefused for relative_path {rel_path:?}, got {err:?}"
        );
        assert_eq!(downloader.transport().request_count(), 0);
    }
    assert!(!outside_dir.join("missing").exists());
    assert!(!outside_dir.join("file.bin").exists());
    assert!(!outside_existing_sub.join("file.bin").exists());
}
