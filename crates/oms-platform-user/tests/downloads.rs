//! Behavior-driven tests for resumable SHA-256-verified downloads and filesystem hardening.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test assertions"
)]

use std::{
    collections::VecDeque,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use oms_platform_user::{
    downloads::{
        DownloadBoxFuture, DownloadCancellationToken, DownloadChunkStream, DownloadError,
        DownloadFileMode, DownloadProgress, DownloadRequest, DownloadResolution,
        DownloadRetryPolicy, DownloadSpec, DownloadStreamResponse, DownloadStreamStatus,
        DownloadTransportError, DownloadTransportPort, Sha256Digest, VerifiedDownloader,
    },
    private,
};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;

fn sha256_of(bytes: &[u8]) -> Sha256Digest {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    Sha256Digest::from_bytes(digest)
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn trusted_dest_dir(root: &TempDir) -> PathBuf {
    let dir = root.path().join("downloads");
    private::create_trusted_dir(&dir).unwrap();
    dir
}

enum ScriptedChunk {
    Bytes(Vec<u8>),
    Error(DownloadTransportError),
    DelayThenBytes(Duration, Vec<u8>),
    CancelThenPending(DownloadCancellationToken),
}

struct ScriptedStream {
    chunks: VecDeque<ScriptedChunk>,
}

impl ScriptedStream {
    fn from_items(items: Vec<ScriptedChunk>) -> Box<dyn DownloadChunkStream> {
        Box::new(Self {
            chunks: VecDeque::from(items),
        })
    }

    fn from_slices(slices: &[&[u8]]) -> Box<dyn DownloadChunkStream> {
        let items = slices
            .iter()
            .map(|slice| ScriptedChunk::Bytes((*slice).to_vec()))
            .collect();
        Self::from_items(items)
    }
}

impl DownloadChunkStream for ScriptedStream {
    fn next_chunk(
        &mut self,
    ) -> DownloadBoxFuture<'_, Result<Option<Vec<u8>>, DownloadTransportError>> {
        let next_item = self.chunks.pop_front();
        Box::pin(async move {
            match next_item {
                None => Ok(None),
                Some(ScriptedChunk::Bytes(bytes)) => Ok(Some(bytes)),
                Some(ScriptedChunk::Error(error)) => Err(error),
                Some(ScriptedChunk::DelayThenBytes(delay, bytes)) => {
                    tokio::time::sleep(delay).await;
                    Ok(Some(bytes))
                }
                Some(ScriptedChunk::CancelThenPending(token)) => {
                    token.cancel();
                    std::future::pending::<Result<Option<Vec<u8>>, DownloadTransportError>>().await
                }
            }
        })
    }
}

type OpenHandler = Box<
    dyn FnMut(&DownloadRequest) -> Result<DownloadStreamResponse, DownloadTransportError> + Send,
>;

struct ScriptedTransport {
    requests: Arc<Mutex<Vec<DownloadRequest>>>,
    handlers: Mutex<VecDeque<OpenHandler>>,
}

impl ScriptedTransport {
    fn new(handlers: Vec<OpenHandler>) -> Self {
        Self {
            requests: Arc::new(Mutex::new(Vec::new())),
            handlers: Mutex::new(VecDeque::from(handlers)),
        }
    }

    fn recorded_requests(&self) -> Vec<DownloadRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl DownloadTransportPort for ScriptedTransport {
    fn open_stream<'a>(
        &'a self,
        request: &'a DownloadRequest,
    ) -> DownloadBoxFuture<'a, Result<DownloadStreamResponse, DownloadTransportError>> {
        self.requests.lock().unwrap().push(request.clone());
        let outcome = {
            let mut queue = self.handlers.lock().unwrap();
            match queue.pop_front() {
                Some(mut handler) => handler(request),
                None => Err(DownloadTransportError::Permanent {
                    message: "unexpected extra open_stream call".to_owned(),
                }),
            }
        };
        Box::pin(async move { outcome })
    }
}

fn fast_retry_policy(max_retries: u32) -> DownloadRetryPolicy {
    DownloadRetryPolicy {
        max_retries,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(5),
        max_restarts: 2,
    }
}

#[tokio::test]
async fn fresh_verified_download_commits_atomically_with_requested_permissions() {
    let root = TempDir::new().unwrap();
    let dest_dir = root.path().join("downloads");
    let payload = b"verified-model-artifact-payload-0123456789";
    let expected = sha256_of(payload);

    let transport = ScriptedTransport::new(vec![Box::new(move |req| {
        assert_eq!(req.range_start, 0);
        assert!(req.if_range_etag.is_none());
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(payload.len() as u64),
            content_length: Some(payload.len() as u64),
            etag: Some("\"etag-fresh-v1\"".to_owned()),
            last_modified: None,
            stream: ScriptedStream::from_slices(&[&payload[..16], &payload[16..]]),
        })
    })]);

    let downloader = VerifiedDownloader::new(transport);
    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/bin/helper",
        &dest_dir,
        "nested/bin/helper",
        expected,
        1024,
    )
    .with_file_mode(DownloadFileMode::PrivateExecutable)
    .with_retry_policy(fast_retry_policy(1));

    let mut progress_events: Vec<DownloadProgress> = Vec::new();
    let outcome = downloader
        .download_with_progress(&spec, |event| progress_events.push(event))
        .await
        .unwrap();

    assert_eq!(outcome.destination_path, dest_dir.join("nested/bin/helper"));
    assert_eq!(outcome.bytes_total, payload.len() as u64);
    assert_eq!(outcome.bytes_downloaded, payload.len() as u64);
    assert_eq!(outcome.sha256, expected);
    assert_eq!(outcome.attempts, 1);
    assert_eq!(outcome.resolution, DownloadResolution::Fresh);

    assert_eq!(fs::read(&outcome.destination_path).unwrap(), payload);
    assert_eq!(names_in(&dest_dir.join("nested/bin")), ["helper"]);
    assert!(progress_events.len() >= 3);
    assert_eq!(
        progress_events.last().unwrap().bytes_written,
        payload.len() as u64
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let mode = fs::symlink_metadata(&outcome.destination_path)
            .unwrap()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }

    // Default private file mode produces 0o600 on Unix.
    let private_payload = b"private-config-bytes";
    let private_expected = sha256_of(private_payload);
    let private_transport = ScriptedTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(private_payload.len() as u64),
            content_length: Some(private_payload.len() as u64),
            etag: None,
            last_modified: None,
            stream: ScriptedStream::from_slices(&[private_payload]),
        })
    })]);
    let private_downloader = VerifiedDownloader::new(private_transport);
    let private_spec = DownloadSpec::new(
        "https://downloads.example.invalid/private.dat",
        &dest_dir,
        "private.dat",
        private_expected,
        1024,
    );
    let private_outcome = private_downloader.download(&private_spec).await.unwrap();
    assert_eq!(
        fs::read(&private_outcome.destination_path).unwrap(),
        private_payload
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let mode = fs::symlink_metadata(&private_outcome.destination_path)
            .unwrap()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[tokio::test]
async fn interrupted_transfer_resumes_via_range_offset_and_commits_verified_file() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let payload = b"first-half-of-weights::second-half-of-weights";
    let split = 23_usize;
    let expected = sha256_of(payload);

    // First call interrupts mid-stream with no retries, leaving a verified private `.part` file.
    let first_transport = ScriptedTransport::new(vec![Box::new(move |req| {
        assert_eq!(req.range_start, 0);
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(payload.len() as u64),
            content_length: Some(payload.len() as u64),
            etag: Some("\"etag-resume-1\"".to_owned()),
            last_modified: Some("Fri, 25 Dec 2026 00:00:00 GMT".to_owned()),
            stream: ScriptedStream::from_items(vec![
                ScriptedChunk::Bytes(payload[..split].to_vec()),
                ScriptedChunk::Error(DownloadTransportError::Transient {
                    message: "connection reset by peer".to_owned(),
                }),
            ]),
        })
    })]);
    let first_downloader = VerifiedDownloader::new(first_transport);
    let first_spec = DownloadSpec::new(
        "https://downloads.example.invalid/weights.bin",
        &dest_dir,
        "weights.bin",
        expected,
        1024,
    )
    .with_retry_policy(DownloadRetryPolicy::no_retries());

    let first_err = first_downloader.download(&first_spec).await.unwrap_err();
    assert!(matches!(
        first_err,
        DownloadError::RetryExhausted { attempts: 1, .. }
    ));
    assert!(!dest_dir.join("weights.bin").exists());
    assert_eq!(
        fs::read(first_spec.part_path().unwrap()).unwrap(),
        &payload[..split]
    );

    // Second call resumes cleanly from `split` with matching ETag and commits atomically.
    let second_transport = ScriptedTransport::new(vec![Box::new(move |req| {
        assert_eq!(req.range_start, split as u64);
        assert_eq!(req.if_range_etag.as_deref(), Some("\"etag-resume-1\""));
        assert_eq!(
            req.if_range_last_modified.as_deref(),
            Some("Fri, 25 Dec 2026 00:00:00 GMT")
        );
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::PartialContent {
                offset: split as u64,
            },
            total_bytes: Some(payload.len() as u64),
            content_length: Some((payload.len() - split) as u64),
            etag: Some("\"etag-resume-1\"".to_owned()),
            last_modified: Some("Fri, 25 Dec 2026 00:00:00 GMT".to_owned()),
            stream: ScriptedStream::from_slices(&[&payload[split..]]),
        })
    })]);
    let second_downloader = VerifiedDownloader::new(second_transport);
    let outcome = second_downloader.download(&first_spec).await.unwrap();

    assert_eq!(outcome.bytes_total, payload.len() as u64);
    assert_eq!(outcome.bytes_downloaded, (payload.len() - split) as u64);
    assert_eq!(outcome.attempts, 1);
    assert_eq!(
        outcome.resolution,
        DownloadResolution::Resumed {
            resumed_offset: split as u64
        }
    );
    assert_eq!(fs::read(&outcome.destination_path).unwrap(), payload);
    assert_eq!(names_in(&dest_dir), ["weights.bin"]);
}

#[tokio::test]
async fn server_ignoring_range_with_200_restarts_cleanly_from_offset_zero() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let payload = b"complete-full-body-served-after-200-ok";
    let expected = sha256_of(payload);

    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/archive.tar.gz",
        &dest_dir,
        "archive.tar.gz",
        expected,
        1024,
    )
    .with_retry_policy(fast_retry_policy(1));

    // Seed a private `.part` file with stale prefix bytes.
    let part_path = spec.part_path().unwrap();
    private::replace_file(&part_path, b"stale-prefix-bytes").unwrap();

    let transport = ScriptedTransport::new(vec![Box::new(move |req| {
        assert_eq!(req.range_start, b"stale-prefix-bytes".len() as u64);
        // Server ignores `Range` and responds with HTTP 200 FullContent.
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(payload.len() as u64),
            content_length: Some(payload.len() as u64),
            etag: Some("\"etag-200\"".to_owned()),
            last_modified: None,
            stream: ScriptedStream::from_slices(&[&payload[..12], &payload[12..]]),
        })
    })]);

    let downloader = VerifiedDownloader::new(transport);
    let outcome = downloader.download(&spec).await.unwrap();

    assert_eq!(outcome.resolution, DownloadResolution::RestartedFromZero);
    assert_eq!(outcome.bytes_total, payload.len() as u64);
    assert_eq!(outcome.bytes_downloaded, payload.len() as u64);
    assert_eq!(outcome.attempts, 1);
    assert_eq!(fs::read(&outcome.destination_path).unwrap(), payload);
    assert_eq!(names_in(&dest_dir), ["archive.tar.gz"]);
}

#[tokio::test]
async fn mismatched_etag_on_resume_discards_stale_prefix_and_restarts_from_zero() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let payload_v2 = b"updated-artifact-v2-payload-bytes";
    let expected_v2 = sha256_of(payload_v2);

    let transport = ScriptedTransport::new(vec![
        // Attempt 1 writes partial v1 bytes with ETag v1 then disconnects.
        Box::new(move |req| {
            assert_eq!(req.range_start, 0);
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::FullContent,
                total_bytes: Some(40),
                content_length: Some(40),
                etag: Some("\"v1\"".to_owned()),
                last_modified: None,
                stream: ScriptedStream::from_items(vec![
                    ScriptedChunk::Bytes(b"old-v1-prefix-".to_vec()),
                    ScriptedChunk::Error(DownloadTransportError::Transient {
                        message: "eof".to_owned(),
                    }),
                ]),
            })
        }),
        // Attempt 2 attempts resume with v1 ETag, but server replies 206 with ETag v2.
        Box::new(move |req| {
            assert_eq!(req.range_start, b"old-v1-prefix-".len() as u64);
            assert_eq!(req.if_range_etag.as_deref(), Some("\"v1\""));
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::PartialContent {
                    offset: b"old-v1-prefix-".len() as u64,
                },
                total_bytes: Some(payload_v2.len() as u64),
                content_length: Some((payload_v2.len() - b"old-v1-prefix-".len()) as u64),
                etag: Some("\"v2\"".to_owned()),
                last_modified: None,
                stream: ScriptedStream::from_slices(&[b"should-be-discarded"]),
            })
        }),
        // Attempt 3 restarts cleanly from offset 0 and fetches complete v2 payload.
        Box::new(move |req| {
            assert_eq!(req.range_start, 0);
            assert!(req.if_range_etag.is_none());
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::FullContent,
                total_bytes: Some(payload_v2.len() as u64),
                content_length: Some(payload_v2.len() as u64),
                etag: Some("\"v2\"".to_owned()),
                last_modified: None,
                stream: ScriptedStream::from_slices(&[payload_v2]),
            })
        }),
    ]);

    let downloader = VerifiedDownloader::new(transport);
    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/tool.bin",
        &dest_dir,
        "tool.bin",
        expected_v2,
        1024,
    )
    .with_retry_policy(fast_retry_policy(2));

    let outcome = downloader.download(&spec).await.unwrap();
    assert_eq!(outcome.resolution, DownloadResolution::RestartedFromZero);
    assert_eq!(outcome.attempts, 3);
    assert_eq!(fs::read(&outcome.destination_path).unwrap(), payload_v2);
    assert_eq!(names_in(&dest_dir), ["tool.bin"]);
}

#[tokio::test]
async fn sha256_mismatch_fails_closed_deletes_staging_and_preserves_existing_destination() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let existing_dest = dest_dir.join("binary");
    private::replace_file(&existing_dest, b"existing-trusted-version").unwrap();

    let expected = sha256_of(b"expected-good-version");
    let corrupt_payload = b"tampered-bad-version";
    let actual = sha256_of(corrupt_payload);

    let transport = ScriptedTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(corrupt_payload.len() as u64),
            content_length: Some(corrupt_payload.len() as u64),
            etag: Some("\"etag-corrupt\"".to_owned()),
            last_modified: None,
            stream: ScriptedStream::from_slices(&[corrupt_payload]),
        })
    })]);

    let downloader = VerifiedDownloader::new(transport);
    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/binary",
        &dest_dir,
        "binary",
        expected,
        1024,
    );

    let err = downloader.download(&spec).await.unwrap_err();
    match err {
        DownloadError::DigestMismatch {
            expected: err_expected,
            actual: err_actual,
        } => {
            assert_eq!(err_expected, expected);
            assert_eq!(err_actual, actual);
        }
        other => panic!("expected DigestMismatch, got {other:?}"),
    }

    assert_eq!(
        fs::read(&existing_dest).unwrap(),
        b"existing-trusted-version"
    );
    assert_eq!(names_in(&dest_dir), ["binary"]);
}

#[tokio::test]
async fn max_bytes_cap_rejects_pre_announced_and_streaming_overflows_without_writing_destination() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let expected = sha256_of(b"0123456789");

    // Case 1: server announces total_bytes above cap before any chunks are read.
    let announced_transport = ScriptedTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(64),
            content_length: Some(64),
            etag: None,
            last_modified: None,
            stream: ScriptedStream::from_items(vec![ScriptedChunk::Error(
                DownloadTransportError::Permanent {
                    message: "stream must never be polled after header cap rejection".to_owned(),
                },
            )]),
        })
    })]);
    let announced_downloader = VerifiedDownloader::new(announced_transport);
    let spec_announced = DownloadSpec::new(
        "https://downloads.example.invalid/oversized-header.bin",
        &dest_dir,
        "oversized-header.bin",
        expected,
        32,
    );
    let err = announced_downloader
        .download(&spec_announced)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DownloadError::SizeLimitExceeded {
            limit: 32,
            observed: 64
        }
    ));
    assert_eq!(names_in(&dest_dir), [""; 0]);

    // Case 2: server omits Content-Length and streams chunks that cross max_bytes.
    let streaming_transport = ScriptedTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: None,
            content_length: None,
            etag: None,
            last_modified: None,
            stream: ScriptedStream::from_slices(&[b"0123456789", b"abcdefghijk"]),
        })
    })]);
    let streaming_downloader = VerifiedDownloader::new(streaming_transport);
    let spec_streaming = DownloadSpec::new(
        "https://downloads.example.invalid/oversized-stream.bin",
        &dest_dir,
        "oversized-stream.bin",
        expected,
        16,
    );
    let err = streaming_downloader
        .download(&spec_streaming)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DownloadError::SizeLimitExceeded {
            limit: 16,
            observed: 21
        }
    ));
    assert_eq!(names_in(&dest_dir), [""; 0]);

    // Case 3: pre-existing `.part` already exceeds max_bytes -> rejected without hitting transport.
    let part_path = spec_streaming.part_path().unwrap();
    private::replace_file(&part_path, &[b'x'; 24]).unwrap();
    let idle_transport = ScriptedTransport::new(vec![]);
    let idle_downloader = VerifiedDownloader::new(idle_transport);
    let err = idle_downloader.download(&spec_streaming).await.unwrap_err();
    assert!(matches!(
        err,
        DownloadError::SizeLimitExceeded {
            limit: 16,
            observed: 24
        }
    ));
    assert_eq!(idle_downloader.transport().recorded_requests().len(), 0);
}

#[tokio::test]
async fn symlink_destination_parent_part_and_traversal_paths_are_refused() {
    let root = TempDir::new().unwrap();
    let expected = sha256_of(b"safe");

    // Path traversal, `.`, and absolute relative_path are rejected before any transport call.
    for bad_rel in ["../escape", "sub/../escape", "./dot", "/abs/path", ""] {
        let downloader = VerifiedDownloader::new(ScriptedTransport::new(vec![]));
        let spec = DownloadSpec::new(
            "https://downloads.example.invalid/file",
            root.path(),
            bad_rel,
            expected,
            1024,
        );
        let err = downloader.download(&spec).await.unwrap_err();
        assert!(
            matches!(err, DownloadError::InvalidPath { .. }),
            "expected InvalidPath for {bad_rel:?}, got {err:?}"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside_file = root.path().join("outside-target");
        fs::write(&outside_file, b"untouched").unwrap();
        let outside_dir = root.path().join("outside-dir");
        fs::create_dir(&outside_dir).unwrap();

        let dest_root = root.path().join("downloads");
        private::create_trusted_dir(&dest_root).unwrap();

        // 1. Symlink destination file is refused without modifying the link target.
        let symlink_dest = dest_root.join("linked-dest");
        symlink(&outside_file, &symlink_dest).unwrap();
        let downloader = VerifiedDownloader::new(ScriptedTransport::new(vec![]));
        let spec_dest = DownloadSpec::new(
            "https://downloads.example.invalid/linked-dest",
            &dest_root,
            "linked-dest",
            expected,
            1024,
        );
        assert!(matches!(
            downloader.download(&spec_dest).await.unwrap_err(),
            DownloadError::SymlinkRefused { .. }
        ));
        assert_eq!(fs::read(&outside_file).unwrap(), b"untouched");

        // 2. Symlink `.part` staging file is refused without following or unlinking target.
        let symlink_part = dest_root.join("target-with-linked-part.part");
        symlink(&outside_file, &symlink_part).unwrap();
        let downloader = VerifiedDownloader::new(ScriptedTransport::new(vec![]));
        let spec_part = DownloadSpec::new(
            "https://downloads.example.invalid/target-with-linked-part",
            &dest_root,
            "target-with-linked-part",
            expected,
            1024,
        );
        assert!(matches!(
            downloader.download(&spec_part).await.unwrap_err(),
            DownloadError::SymlinkRefused { .. }
        ));
        assert!(symlink_part.is_symlink());
        assert_eq!(fs::read(&outside_file).unwrap(), b"untouched");

        // 3. Symlink parent directory beneath destination_dir is refused.
        let symlink_parent = dest_root.join("linked-sub");
        symlink(&outside_dir, &symlink_parent).unwrap();
        let downloader = VerifiedDownloader::new(ScriptedTransport::new(vec![]));
        let spec_parent = DownloadSpec::new(
            "https://downloads.example.invalid/nested",
            &dest_root,
            "linked-sub/file.bin",
            expected,
            1024,
        );
        assert!(matches!(
            downloader.download(&spec_parent).await.unwrap_err(),
            DownloadError::SymlinkRefused { .. }
        ));
        assert_eq!(names_in(&outside_dir), [""; 0]);

        // 4. Symlink destination_dir itself is refused.
        let symlink_root = root.path().join("linked-root");
        symlink(&outside_dir, &symlink_root).unwrap();
        let downloader = VerifiedDownloader::new(ScriptedTransport::new(vec![]));
        let spec_root = DownloadSpec::new(
            "https://downloads.example.invalid/root",
            &symlink_root,
            "file.bin",
            expected,
            1024,
        );
        assert!(matches!(
            downloader.download(&spec_root).await.unwrap_err(),
            DownloadError::SymlinkRefused { .. }
        ));
        assert_eq!(names_in(&outside_dir), [""; 0]);

        // 5. Existing `.part` with loose permissions (0o644) is refused fail-closed.
        let loose_part = dest_root.join("loose.bin.part");
        fs::write(&loose_part, b"partial").unwrap();
        fs::set_permissions(
            &loose_part,
            std::os::unix::fs::PermissionsExt::from_mode(0o644),
        )
        .unwrap();
        let downloader = VerifiedDownloader::new(ScriptedTransport::new(vec![]));
        let spec_loose = DownloadSpec::new(
            "https://downloads.example.invalid/loose",
            &dest_root,
            "loose.bin",
            expected,
            1024,
        );
        assert!(matches!(
            downloader.download(&spec_loose).await.unwrap_err(),
            DownloadError::InsecurePermissions { .. }
        ));

        // 6. World-writable destination directory (0o777) is refused fail-closed.
        let open_dir = root.path().join("world-writable");
        fs::create_dir(&open_dir).unwrap();
        fs::set_permissions(
            &open_dir,
            std::os::unix::fs::PermissionsExt::from_mode(0o777),
        )
        .unwrap();
        let downloader = VerifiedDownloader::new(ScriptedTransport::new(vec![]));
        let spec_open = DownloadSpec::new(
            "https://downloads.example.invalid/open",
            &open_dir,
            "file.bin",
            expected,
            1024,
        );
        assert!(matches!(
            downloader.download(&spec_open).await.unwrap_err(),
            DownloadError::InsecurePermissions { .. }
        ));
    }
}

#[tokio::test]
async fn cancellation_aborts_in_flight_stream_and_cleans_up_staging_files() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let existing = dest_dir.join("model.bin");
    private::replace_file(&existing, b"keep-existing").unwrap();

    let token = DownloadCancellationToken::new();
    let cancel_handle = token.clone();
    let transport = ScriptedTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(100),
            content_length: Some(100),
            etag: Some("\"etag-cancel\"".to_owned()),
            last_modified: None,
            stream: ScriptedStream::from_items(vec![
                ScriptedChunk::Bytes(b"partial-before-abort".to_vec()),
                ScriptedChunk::CancelThenPending(cancel_handle.clone()),
            ]),
        })
    })]);

    let downloader = VerifiedDownloader::new(transport);
    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/model.bin",
        &dest_dir,
        "model.bin",
        sha256_of(b"never-completed"),
        1024,
    )
    .with_cancellation(token);

    let err = downloader.download(&spec).await.unwrap_err();
    assert!(matches!(err, DownloadError::Cancelled));
    assert_eq!(fs::read(&existing).unwrap(), b"keep-existing");
    assert_eq!(names_in(&dest_dir), ["model.bin"]);
}

#[tokio::test]
async fn cancellation_during_retry_backoff_aborts_immediately_and_cleans_up() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let token = DownloadCancellationToken::new();
    let token_for_task = token.clone();

    let transport = ScriptedTransport::new(vec![Box::new(move |_| {
        Ok(DownloadStreamResponse {
            status: DownloadStreamStatus::FullContent,
            total_bytes: Some(100),
            content_length: Some(100),
            etag: Some("\"etag-backoff\"".to_owned()),
            last_modified: None,
            stream: ScriptedStream::from_items(vec![
                ScriptedChunk::Bytes(b"staged".to_vec()),
                ScriptedChunk::Error(DownloadTransportError::Transient {
                    message: "temporary disconnect".to_owned(),
                }),
            ]),
        })
    })]);

    let downloader = VerifiedDownloader::new(transport);
    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/backoff.bin",
        &dest_dir,
        "backoff.bin",
        sha256_of(b"payload"),
        1024,
    )
    .with_retry_policy(DownloadRetryPolicy {
        max_retries: 3,
        initial_backoff: Duration::from_secs(30),
        max_backoff: Duration::from_secs(30),
        max_restarts: 1,
    })
    .with_cancellation(token);

    let cancel_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        token_for_task.cancel();
    });

    let err = tokio::time::timeout(Duration::from_secs(2), downloader.download(&spec))
        .await
        .expect("cancellation must wake backoff sleep promptly")
        .unwrap_err();
    cancel_task.await.unwrap();

    assert!(matches!(err, DownloadError::Cancelled));
    assert_eq!(names_in(&dest_dir), [""; 0]);
}

#[tokio::test]
async fn retry_exhaustion_stops_at_configured_limit_and_permanent_errors_do_not_retry() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let expected = sha256_of(b"unreachable");

    // 1. Transient HTTP 503 retries up to max_retries (2 retries => 3 total attempts).
    let transport = ScriptedTransport::new(vec![
        Box::new(|_| {
            Err(DownloadTransportError::HttpStatus {
                status: 503,
                message: "service unavailable #1".to_owned(),
            })
        }),
        Box::new(|_| {
            Err(DownloadTransportError::HttpStatus {
                status: 503,
                message: "service unavailable #2".to_owned(),
            })
        }),
        Box::new(|_| {
            Err(DownloadTransportError::HttpStatus {
                status: 503,
                message: "service unavailable #3".to_owned(),
            })
        }),
    ]);
    let downloader = VerifiedDownloader::new(transport);
    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/flaky.bin",
        &dest_dir,
        "flaky.bin",
        expected,
        1024,
    )
    .with_retry_policy(fast_retry_policy(2));

    let err = downloader.download(&spec).await.unwrap_err();
    assert!(matches!(
        err,
        DownloadError::RetryExhausted { attempts: 3, .. }
    ));
    assert_eq!(downloader.transport().recorded_requests().len(), 3);
    assert_eq!(names_in(&dest_dir), [""; 0]);

    // 2. Non-retryable HTTP 404 fails immediately on attempt 1 without retrying.
    let not_found_transport = ScriptedTransport::new(vec![Box::new(|_| {
        Err(DownloadTransportError::HttpStatus {
            status: 404,
            message: "not found".to_owned(),
        })
    })]);
    let not_found_downloader = VerifiedDownloader::new(not_found_transport);
    let err = not_found_downloader.download(&spec).await.unwrap_err();
    assert!(matches!(
        err,
        DownloadError::Transport(DownloadTransportError::HttpStatus { status: 404, .. })
    ));
    assert_eq!(
        not_found_downloader.transport().recorded_requests().len(),
        1
    );
}

#[tokio::test]
async fn range_not_satisfiable_416_and_skip_if_verified_and_backoff_bounds_work() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let payload = b"recovered-after-416";
    let expected = sha256_of(payload);

    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/recover.bin",
        &dest_dir,
        "recover.bin",
        expected,
        1024,
    )
    .with_retry_policy(fast_retry_policy(1))
    .with_skip_if_verified(true);

    // Seed `.part` longer than remote resource (still within max_bytes).
    private::replace_file(&spec.part_path().unwrap(), &[b'z'; 64]).unwrap();

    let transport = ScriptedTransport::new(vec![
        Box::new(|req| {
            assert_eq!(req.range_start, 64);
            Err(DownloadTransportError::HttpStatus {
                status: 416,
                message: "range not satisfiable".to_owned(),
            })
        }),
        Box::new(move |req| {
            assert_eq!(req.range_start, 0);
            Ok(DownloadStreamResponse {
                status: DownloadStreamStatus::FullContent,
                total_bytes: Some(payload.len() as u64),
                content_length: Some(payload.len() as u64),
                etag: None,
                last_modified: None,
                stream: ScriptedStream::from_items(vec![ScriptedChunk::DelayThenBytes(
                    Duration::from_millis(1),
                    payload.to_vec(),
                )]),
            })
        }),
    ]);

    let downloader = VerifiedDownloader::new(transport);
    let outcome = downloader.download(&spec).await.unwrap();
    assert_eq!(outcome.resolution, DownloadResolution::RestartedFromZero);
    assert_eq!(outcome.attempts, 2);
    assert_eq!(fs::read(&outcome.destination_path).unwrap(), payload);

    // Calling again with skip_if_verified reuses destination without invoking transport.
    let idle_downloader = VerifiedDownloader::new(ScriptedTransport::new(vec![]));
    let reused = idle_downloader.download(&spec).await.unwrap();
    assert_eq!(reused.resolution, DownloadResolution::ReusedExisting);
    assert_eq!(reused.attempts, 0);
    assert_eq!(reused.bytes_downloaded, 0);
    assert_eq!(reused.bytes_total, payload.len() as u64);

    // Digest parsing and constant-time equality checks.
    let parsed_upper = Sha256Digest::from_hex(&expected.to_hex().to_uppercase()).unwrap();
    assert!(parsed_upper.ct_eq(&expected));
    assert!(matches!(
        Sha256Digest::from_hex("short"),
        Err(DownloadError::InvalidDigest { .. })
    ));
    assert!(matches!(
        Sha256Digest::from_hex(&"g".repeat(64)),
        Err(DownloadError::InvalidDigest { .. })
    ));

    // Exponential backoff never overflows and clamps cleanly at max_backoff.
    let policy = DownloadRetryPolicy {
        max_retries: 8,
        initial_backoff: Duration::from_millis(100),
        max_backoff: Duration::from_secs(5),
        max_restarts: 2,
    };
    assert_eq!(policy.backoff_for_retry(0), Duration::from_millis(100));
    assert_eq!(policy.backoff_for_retry(1), Duration::from_millis(200));
    assert_eq!(policy.backoff_for_retry(2), Duration::from_millis(400));
    assert_eq!(policy.backoff_for_retry(u32::MAX), Duration::from_secs(5));
}

#[tokio::test]
async fn concurrent_download_on_locked_staging_file_fails_closed() {
    let root = TempDir::new().unwrap();
    let dest_dir = trusted_dest_dir(&root);
    let spec = DownloadSpec::new(
        "https://downloads.example.invalid/locked.bin",
        &dest_dir,
        "locked.bin",
        sha256_of(b"payload"),
        1024,
    );
    let holder = private::open_or_create_file(&spec.part_path().unwrap()).unwrap();
    holder.try_lock().unwrap();
    let err = VerifiedDownloader::new(ScriptedTransport::new(vec![]))
        .download(&spec)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DownloadError::ConcurrentTransferInProgress { .. }
    ));
    holder.unlock().unwrap();
}
