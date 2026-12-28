//! Verified, resumable, streaming file downloads with private staging and atomic commit.
//!
//! [`VerifiedDownloader`] streams bytes from a pluggable [`DownloadTransportPort`] into a private,
//! exclusively locked `.part` file inside a verified directory, enforces a hard `max_bytes`
//! ceiling before writing each chunk, verifies the complete staged file against a mandatory
//! [`Sha256Digest`] in constant time, and only then atomically commits the verified file into its
//! destination path.
//!
//! On Unix, publishing to an absent destination is descriptor-bound and atomic. Linux and macOS do
//! not provide an unprivileged descriptor-bound atomic-overwrite syscall, so an existing
//! destination is preserved and reported as [`DownloadError::AtomicCommitUnsupported`] rather than
//! being unlinked first or replaced through an attacker-mutable temporary source name.
//!
//! Security invariants enforced by this module:
//! - Pure safe Rust (`#![forbid(unsafe_code)]`).
//! - Refuses absolute relative targets, `..` traversal, `.` components, NUL/control characters,
//!   and symlinks or junctions on destination directories, intermediate parents, destinations,
//!   staging `.part` files, and validator sidecar metadata.
//! - Enforces both pre-announced and cumulative `max_bytes` limits before writing any chunk.
//! - Requires a pinned [`Sha256Digest`] and compares digests in constant time via
//!   [`subtle::ConstantTimeEq`]; on mismatch, the corrupt staging file is deleted and any existing
//!   destination remains completely untouched.
//! - Resumes existing verified private `.part` files via `Range` offsets, falling back cleanly to
//!   offset `0` if the server ignores `Range` (`200 OK`), returns `416`, or reports a mismatched
//!   `ETag` / `Last-Modified` validator.

#![forbid(unsafe_code)]

mod commit;
mod sidecar;
mod staging;
mod types;
mod verify;

use std::{
    fs::File,
    future::Future,
    io::{Seek as _, SeekFrom, Write as _},
    time::{Duration, Instant},
};

pub use self::types::{
    DEFAULT_CHUNK_TIMEOUT, DEFAULT_MAX_DOWNLOAD_BYTES, DEFAULT_OVERALL_TIMEOUT, DownloadBoxFuture,
    DownloadCancellationToken, DownloadChunkStream, DownloadError, DownloadFileMode,
    DownloadOutcome, DownloadProgress, DownloadRequest, DownloadResolution, DownloadRetryPolicy,
    DownloadSpec, DownloadStreamResponse, DownloadStreamStatus, DownloadTransportError,
    DownloadTransportPort, MAX_ALLOWED_RESTARTS, MAX_ALLOWED_RETRIES, SHA256_DIGEST_LEN,
    Sha256Digest,
};
use self::{
    commit::{cleanup_staging_files, commit_verified_staging, open_or_create_staging_file},
    sidecar::{
        ValidatorMetaState, read_validator_meta, remove_validator_meta, reset_staging_to_zero,
        write_validator_meta,
    },
    staging::{StagingValidators, VerifiedTargets, prepare_verified_targets},
    verify::{hash_open_file_bounded, verify_existing_destination_digest},
};

/// Maximum consecutive zero-byte chunks tolerated before treating a stream as stalled.
const MAX_CONSECUTIVE_EMPTY_CHUNKS: u32 = 64;

/// Resumable, SHA-256-verified, atomically-committing downloader parameterized by a pluggable
/// [`DownloadTransportPort`].
#[derive(Debug, Clone)]
pub struct VerifiedDownloader<T> {
    transport: T,
}

impl<T: DownloadTransportPort> VerifiedDownloader<T> {
    /// Creates a [`VerifiedDownloader`] backed by `transport`.
    #[must_use]
    pub const fn new(transport: T) -> Self {
        Self { transport }
    }

    /// Borrows the underlying transport port.
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Downloads, verifies, and atomically commits the file described by `spec`.
    ///
    /// On Unix, returns [`DownloadError::AtomicCommitUnsupported`] without changing an existing
    /// destination when the platform cannot atomically replace it from the verified open handle.
    /// Must run inside a Tokio runtime with timers enabled.
    pub async fn download(&self, spec: &DownloadSpec) -> Result<DownloadOutcome, DownloadError> {
        self.download_with_progress(spec, |_| {}).await
    }

    /// Downloads, verifies, and atomically commits the file described by `spec`, invoking
    /// `on_progress` as chunks are staged.
    ///
    /// On Unix, returns [`DownloadError::AtomicCommitUnsupported`] without changing an existing
    /// destination when the platform cannot atomically replace it from the verified open handle.
    /// Must run inside a Tokio runtime with timers enabled.
    pub async fn download_with_progress<F>(
        &self,
        spec: &DownloadSpec,
        mut on_progress: F,
    ) -> Result<DownloadOutcome, DownloadError>
    where
        F: FnMut(DownloadProgress),
    {
        spec.validate()?;
        if spec.cancellation.is_cancelled() {
            return Err(DownloadError::Cancelled);
        }

        let started_at = Instant::now();
        let targets = prepare_verified_targets(&spec.destination_dir, &spec.relative_path)?;
        if spec.skip_if_verified
            && let Some(bytes_total) = verify_existing_destination_digest(
                &targets,
                &spec.expected_sha256,
                spec.max_bytes,
                spec.file_mode,
                &spec.cancellation,
                Some((started_at, spec.overall_timeout)),
            )?
        {
            return Ok(DownloadOutcome {
                destination_path: targets.destination_path,
                bytes_total,
                bytes_downloaded: 0,
                sha256: spec.expected_sha256,
                attempts: 0,
                resolution: DownloadResolution::ReusedExisting,
            });
        }

        let mut staged = open_or_create_staging_file(&targets, spec.max_bytes)?;
        let initial_existing_len = staged.existing_len;
        let mut validators = if initial_existing_len > 0 {
            match read_validator_meta(&targets)? {
                ValidatorMetaState::Present(parsed) => parsed,
                ValidatorMetaState::Absent => StagingValidators::default(),
                ValidatorMetaState::Corrupt => {
                    // Fail closed on corrupt validator metadata: discard untrusted prefix.
                    reset_staging_to_zero(&mut staged.file, &targets)?;
                    staged.existing_len = 0;
                    StagingValidators::default()
                }
            }
        } else {
            remove_validator_meta(&targets)?;
            StagingValidators::default()
        };

        // If a previous run wrote every byte into `.part` and crashed right before atomic commit,
        // verify and commit immediately without issuing a `Range` request past EOF.
        if staged.existing_len > 0 {
            let (existing_digest, hashed_len) = match hash_open_file_bounded(
                &mut staged.file,
                spec.max_bytes,
                &spec.cancellation,
                Some((started_at, spec.overall_timeout)),
            ) {
                Ok(result) => result,
                Err(error) => {
                    if matches!(
                        error,
                        DownloadError::Cancelled | DownloadError::SizeLimitExceeded { .. }
                    ) {
                        cleanup_staging_files(staged.file, &targets);
                    } else {
                        drop(staged.file.unlock());
                        drop(staged.file);
                    }
                    return Err(error);
                }
            };
            if hashed_len == staged.existing_len && existing_digest.ct_eq(&spec.expected_sha256) {
                if spec.cancellation.is_cancelled() {
                    cleanup_staging_files(staged.file, &targets);
                    return Err(DownloadError::Cancelled);
                }
                commit_verified_staging(staged.file, &targets, spec.file_mode)?;
                return Ok(DownloadOutcome {
                    destination_path: targets.destination_path,
                    bytes_total: hashed_len,
                    bytes_downloaded: 0,
                    sha256: existing_digest,
                    attempts: 0,
                    resolution: DownloadResolution::Resumed {
                        resumed_offset: hashed_len,
                    },
                });
            }
            staged
                .file
                .seek(SeekFrom::Start(staged.existing_len))
                .map_err(|source| DownloadError::Io {
                    context: "seek staging file to resume offset",
                    source,
                })?;
        }

        let mut state = TransferState {
            current_len: staged.existing_len,
            bytes_downloaded: 0,
            attempts: 0,
            retries: 0,
            restarts: 0,
            resumed_offset: None,
            restarted_from_zero: initial_existing_len > 0 && staged.existing_len == 0,
        };

        let mut session = TransferSession {
            spec,
            targets: &targets,
            part_file: &mut staged.file,
            validators: &mut validators,
            state: &mut state,
            started_at,
            on_progress: &mut on_progress,
        };
        let transfer_result = self.execute_transfer_loop(&mut session).await;

        if let Err(error) = transfer_result {
            if state.current_len == 0
                || matches!(
                    error,
                    DownloadError::Cancelled
                        | DownloadError::SizeLimitExceeded { .. }
                        | DownloadError::ProtocolViolation { .. }
                        | DownloadError::RestartLimitExceeded { .. }
                )
            {
                cleanup_staging_files(staged.file, &targets);
            } else {
                drop(staged.file.flush());
                drop(staged.file.sync_data());
                drop(staged.file.unlock());
                drop(staged.file);
            }
            return Err(error);
        }

        if spec.cancellation.is_cancelled() {
            cleanup_staging_files(staged.file, &targets);
            return Err(DownloadError::Cancelled);
        }

        staged.file.flush().map_err(|source| DownloadError::Io {
            context: "flush staged download before verification",
            source,
        })?;
        let (actual_digest, verified_len) = match hash_open_file_bounded(
            &mut staged.file,
            spec.max_bytes,
            &spec.cancellation,
            Some((started_at, spec.overall_timeout)),
        ) {
            Ok(result) => result,
            Err(error) => {
                if matches!(
                    error,
                    DownloadError::Cancelled | DownloadError::SizeLimitExceeded { .. }
                ) {
                    cleanup_staging_files(staged.file, &targets);
                } else {
                    drop(staged.file.unlock());
                    drop(staged.file);
                }
                return Err(error);
            }
        };
        if verified_len != state.current_len || !actual_digest.ct_eq(&spec.expected_sha256) {
            cleanup_staging_files(staged.file, &targets);
            return Err(DownloadError::DigestMismatch {
                expected: spec.expected_sha256,
                actual: actual_digest,
            });
        }

        commit_verified_staging(staged.file, &targets, spec.file_mode)?;

        let resolution = if state.restarted_from_zero {
            DownloadResolution::RestartedFromZero
        } else if let Some(offset) = state.resumed_offset {
            DownloadResolution::Resumed {
                resumed_offset: offset,
            }
        } else {
            DownloadResolution::Fresh
        };

        Ok(DownloadOutcome {
            destination_path: targets.destination_path,
            bytes_total: verified_len,
            bytes_downloaded: state.bytes_downloaded,
            sha256: actual_digest,
            attempts: state.attempts,
            resolution,
        })
    }

    async fn execute_transfer_loop<F>(
        &self,
        session: &mut TransferSession<'_, F>,
    ) -> Result<(), DownloadError>
    where
        F: FnMut(DownloadProgress),
    {
        loop {
            if session.spec.cancellation.is_cancelled() {
                return Err(DownloadError::Cancelled);
            }
            let remaining = remaining_budget(session.started_at, session.spec.overall_timeout)
                .ok_or(DownloadError::TimedOut {
                    stage: "overall download deadline",
                })?;
            let open_budget = session.spec.chunk_timeout.min(remaining);

            let request = DownloadRequest {
                source_uri: session.spec.source_uri.clone(),
                range_start: session.state.current_len,
                max_bytes: session.spec.max_bytes,
                if_range_etag: if session.state.current_len > 0 {
                    session.validators.etag.clone()
                } else {
                    None
                },
                if_range_last_modified: if session.state.current_len > 0 {
                    session.validators.last_modified.clone()
                } else {
                    None
                },
                cancellation: session.spec.cancellation.clone(),
            };
            session.state.attempts = session.state.attempts.saturating_add(1);

            let open_outcome = race_cancel_and_timeout(
                &session.spec.cancellation,
                open_budget,
                self.transport.open_stream(&request),
            )
            .await;

            let mut response = match open_outcome {
                RacedOutcome::Cancelled => return Err(DownloadError::Cancelled),
                RacedOutcome::TimedOut => {
                    Self::wait_retry_backoff(
                        session.spec,
                        session.state,
                        session.started_at,
                        DownloadTransportError::Timeout {
                            message: "timed out waiting for response stream".to_owned(),
                        },
                    )
                    .await?;
                    continue;
                }
                RacedOutcome::Ready(Ok(response)) => response,
                RacedOutcome::Ready(Err(DownloadTransportError::Cancelled)) => {
                    return Err(DownloadError::Cancelled);
                }
                RacedOutcome::Ready(Err(DownloadTransportError::HttpStatus {
                    status: 416,
                    ..
                })) if session.state.current_len > 0 => {
                    trigger_full_restart(
                        session.spec,
                        session.targets,
                        session.part_file,
                        session.validators,
                        session.state,
                    )?;
                    continue;
                }
                RacedOutcome::Ready(Err(error)) if error.is_retryable() => {
                    Self::wait_retry_backoff(
                        session.spec,
                        session.state,
                        session.started_at,
                        error,
                    )
                    .await?;
                    continue;
                }
                RacedOutcome::Ready(Err(error)) => return Err(DownloadError::Transport(error)),
            };

            if let Some(total) = response.total_bytes
                && total > session.spec.max_bytes
            {
                return Err(DownloadError::SizeLimitExceeded {
                    limit: session.spec.max_bytes,
                    observed: total,
                });
            }

            match reconcile_response_status(
                session.spec,
                session.targets,
                session.part_file,
                session.validators,
                session.state,
                &response,
            )? {
                StatusAction::RestartFromZero => {
                    drop(response.stream);
                    continue;
                }
                StatusAction::Proceed => {}
            }

            validate_announced_limits(session.spec, session.state.current_len, &response)?;

            let progress_total = response.total_bytes.or_else(|| {
                response
                    .content_length
                    .and_then(|remaining_len| session.state.current_len.checked_add(remaining_len))
            });
            (session.on_progress)(DownloadProgress {
                bytes_written: session.state.current_len,
                total_bytes: progress_total,
                attempt: session.state.attempts,
                resumed: session.state.resumed_offset.is_some(),
            });

            match stream_response_chunks(session, &mut response, progress_total).await? {
                StreamOutcome::Complete => return Ok(()),
                StreamOutcome::RetryableFailure(error) => {
                    session
                        .part_file
                        .flush()
                        .map_err(|source| DownloadError::Io {
                            context: "flush staging file after interrupted stream",
                            source,
                        })?;
                    session
                        .part_file
                        .sync_data()
                        .map_err(|source| DownloadError::Io {
                            context: "sync staging file after interrupted stream",
                            source,
                        })?;
                    Self::wait_retry_backoff(
                        session.spec,
                        session.state,
                        session.started_at,
                        error,
                    )
                    .await?;
                }
            }
        }
    }

    async fn wait_retry_backoff(
        spec: &DownloadSpec,
        state: &mut TransferState,
        started_at: Instant,
        error: DownloadTransportError,
    ) -> Result<(), DownloadError> {
        if state.retries >= spec.retry_policy.max_retries {
            return Err(DownloadError::RetryExhausted {
                attempts: state.attempts,
                last_error: Box::new(error),
            });
        }
        let delay = spec.retry_policy.backoff_for_retry(state.retries);
        state.retries = state.retries.saturating_add(1);
        if delay.is_zero() {
            if spec.cancellation.is_cancelled() {
                return Err(DownloadError::Cancelled);
            }
            return Ok(());
        }
        let remaining =
            remaining_budget(started_at, spec.overall_timeout).ok_or(DownloadError::TimedOut {
                stage: "retry backoff overall deadline",
            })?;
        if delay >= remaining {
            return Err(DownloadError::TimedOut {
                stage: "retry backoff exceeded overall deadline",
            });
        }
        tokio::select! {
            biased;
            () = spec.cancellation.cancelled() => Err(DownloadError::Cancelled),
            () = tokio::time::sleep(delay) => Ok(()),
        }
    }
}

struct TransferSession<'a, F> {
    spec: &'a DownloadSpec,
    targets: &'a VerifiedTargets,
    part_file: &'a mut File,
    validators: &'a mut StagingValidators,
    state: &'a mut TransferState,
    started_at: Instant,
    on_progress: &'a mut F,
}

struct TransferState {
    current_len: u64,
    bytes_downloaded: u64,
    attempts: u32,
    retries: u32,
    restarts: u32,
    resumed_offset: Option<u64>,
    restarted_from_zero: bool,
}

enum RacedOutcome<T> {
    Cancelled,
    TimedOut,
    Ready(T),
}

async fn race_cancel_and_timeout<F, T>(
    cancellation: &DownloadCancellationToken,
    timeout: Duration,
    future: F,
) -> RacedOutcome<T>
where
    F: Future<Output = T>,
{
    tokio::select! {
        biased;
        () = cancellation.cancelled() => RacedOutcome::Cancelled,
        result = tokio::time::timeout(timeout, future) => match result {
            Ok(value) => RacedOutcome::Ready(value),
            Err(_) => RacedOutcome::TimedOut,
        },
    }
}

fn remaining_budget(started_at: Instant, overall_timeout: Duration) -> Option<Duration> {
    let elapsed = started_at.elapsed();
    overall_timeout
        .checked_sub(elapsed)
        .filter(|rem| !rem.is_zero())
}

enum StatusAction {
    Proceed,
    RestartFromZero,
}

fn trigger_full_restart(
    spec: &DownloadSpec,
    targets: &VerifiedTargets,
    part_file: &mut File,
    validators: &mut StagingValidators,
    state: &mut TransferState,
) -> Result<(), DownloadError> {
    state.restarts = state.restarts.saturating_add(1);
    if state.restarts > spec.retry_policy.max_restarts {
        return Err(DownloadError::RestartLimitExceeded {
            max_restarts: spec.retry_policy.max_restarts,
        });
    }
    reset_staging_to_zero(part_file, targets)?;
    *validators = StagingValidators::default();
    state.current_len = 0;
    state.resumed_offset = None;
    state.restarted_from_zero = true;
    Ok(())
}

fn reconcile_response_status(
    spec: &DownloadSpec,
    targets: &VerifiedTargets,
    part_file: &mut File,
    validators: &mut StagingValidators,
    state: &mut TransferState,
    response: &DownloadStreamResponse,
) -> Result<StatusAction, DownloadError> {
    let response_validators = StagingValidators::from_headers(
        response.etag.as_deref(),
        response.last_modified.as_deref(),
    );

    match response.status {
        DownloadStreamStatus::FullContent => {
            if state.current_len > 0 {
                trigger_full_restart(spec, targets, part_file, validators, state)?;
            }
            *validators = response_validators;
            persist_validators(targets, validators)?;
            Ok(StatusAction::Proceed)
        }
        DownloadStreamStatus::PartialContent { offset } => {
            if state.current_len == 0 {
                if offset != 0 {
                    return Err(DownloadError::ProtocolViolation {
                        reason: format!(
                            "server returned partial content at offset {offset} for fresh request"
                        ),
                    });
                }
                *validators = response_validators;
                persist_validators(targets, validators)?;
                return Ok(StatusAction::Proceed);
            }

            if offset == 0 {
                trigger_full_restart(spec, targets, part_file, validators, state)?;
                *validators = response_validators;
                persist_validators(targets, validators)?;
                return Ok(StatusAction::Proceed);
            }

            let offset_mismatch = offset != state.current_len;
            let total_mismatch = response
                .total_bytes
                .is_some_and(|total| total < state.current_len);
            let validator_mismatch = !validators.matches_resume(&response_validators);

            if offset_mismatch || total_mismatch || validator_mismatch {
                trigger_full_restart(spec, targets, part_file, validators, state)?;
                return Ok(StatusAction::RestartFromZero);
            }

            if state.resumed_offset.is_none() {
                state.resumed_offset = Some(state.current_len);
            }
            if validators.merge_missing(&response_validators) {
                persist_validators(targets, validators)?;
            }
            part_file
                .seek(SeekFrom::Start(state.current_len))
                .map_err(|source| DownloadError::Io {
                    context: "seek staging file to verified resume offset",
                    source,
                })?;
            Ok(StatusAction::Proceed)
        }
    }
}

fn persist_validators(
    targets: &VerifiedTargets,
    validators: &StagingValidators,
) -> Result<(), DownloadError> {
    if validators.is_empty() {
        remove_validator_meta(targets)
    } else {
        write_validator_meta(targets, validators)
    }
}

fn validate_announced_limits(
    spec: &DownloadSpec,
    current_len: u64,
    response: &DownloadStreamResponse,
) -> Result<(), DownloadError> {
    if let Some(total) = response.total_bytes
        && total > spec.max_bytes
    {
        return Err(DownloadError::SizeLimitExceeded {
            limit: spec.max_bytes,
            observed: total,
        });
    }
    if let Some(content_len) = response.content_length {
        let declared_end =
            current_len
                .checked_add(content_len)
                .ok_or(DownloadError::ArithmeticOverflow {
                    context: "declared response end offset",
                })?;
        if declared_end > spec.max_bytes {
            return Err(DownloadError::SizeLimitExceeded {
                limit: spec.max_bytes,
                observed: declared_end,
            });
        }
        if let Some(total) = response.total_bytes {
            if declared_end > total {
                return Err(DownloadError::ProtocolViolation {
                    reason: format!(
                        "declared response end {declared_end} exceeds total length {total}"
                    ),
                });
            }
            if matches!(response.status, DownloadStreamStatus::FullContent) && content_len < total {
                return Err(DownloadError::ProtocolViolation {
                    reason: format!(
                        "FullContent Content-Length ({content_len}) is shorter than total length ({total})"
                    ),
                });
            }
        }
    }
    Ok(())
}

enum StreamOutcome {
    Complete,
    RetryableFailure(DownloadTransportError),
}

async fn stream_response_chunks<F>(
    session: &mut TransferSession<'_, F>,
    response: &mut DownloadStreamResponse,
    progress_total: Option<u64>,
) -> Result<StreamOutcome, DownloadError>
where
    F: FnMut(DownloadProgress),
{
    let mut stream_bytes_read = 0_u64;
    let mut consecutive_empty = 0_u32;

    loop {
        if session.spec.cancellation.is_cancelled() {
            return Err(DownloadError::Cancelled);
        }
        let remaining = remaining_budget(session.started_at, session.spec.overall_timeout).ok_or(
            DownloadError::TimedOut {
                stage: "overall download deadline",
            },
        )?;
        let chunk_budget = session.spec.chunk_timeout.min(remaining);

        let next = race_cancel_and_timeout(
            &session.spec.cancellation,
            chunk_budget,
            response.stream.next_chunk(),
        )
        .await;

        let chunk = match next {
            RacedOutcome::Cancelled => return Err(DownloadError::Cancelled),
            RacedOutcome::TimedOut => {
                return Ok(StreamOutcome::RetryableFailure(
                    DownloadTransportError::Timeout {
                        message: "timed out waiting for next download chunk".to_owned(),
                    },
                ));
            }
            RacedOutcome::Ready(Ok(Some(bytes))) => bytes,
            RacedOutcome::Ready(Ok(None)) => {
                if let Some(expected_len) = response.content_length
                    && stream_bytes_read < expected_len
                {
                    return Ok(StreamOutcome::RetryableFailure(
                        DownloadTransportError::Transient {
                            message: format!(
                                "stream ended prematurely after {stream_bytes_read} of {expected_len} bytes"
                            ),
                        },
                    ));
                }
                if let Some(expected_total) = response.total_bytes
                    && session.state.current_len < expected_total
                {
                    return Ok(StreamOutcome::RetryableFailure(
                        DownloadTransportError::Transient {
                            message: format!(
                                "stream ended prematurely at {} of {expected_total} total bytes",
                                session.state.current_len
                            ),
                        },
                    ));
                }
                return Ok(StreamOutcome::Complete);
            }
            RacedOutcome::Ready(Err(DownloadTransportError::Cancelled)) => {
                return Err(DownloadError::Cancelled);
            }
            RacedOutcome::Ready(Err(error)) if error.is_retryable() => {
                return Ok(StreamOutcome::RetryableFailure(error));
            }
            RacedOutcome::Ready(Err(error)) => return Err(DownloadError::Transport(error)),
        };

        if chunk.is_empty() {
            consecutive_empty = consecutive_empty.saturating_add(1);
            if consecutive_empty > MAX_CONSECUTIVE_EMPTY_CHUNKS {
                return Err(DownloadError::ProtocolViolation {
                    reason: "stream produced excessive consecutive empty chunks".to_owned(),
                });
            }
            continue;
        }
        consecutive_empty = 0;

        let chunk_len =
            u64::try_from(chunk.len()).map_err(|_| DownloadError::ArithmeticOverflow {
                context: "chunk length",
            })?;
        let next_len = session.state.current_len.checked_add(chunk_len).ok_or(
            DownloadError::ArithmeticOverflow {
                context: "cumulative staged byte count",
            },
        )?;
        if next_len > session.spec.max_bytes {
            return Err(DownloadError::SizeLimitExceeded {
                limit: session.spec.max_bytes,
                observed: next_len,
            });
        }
        let next_stream_read =
            stream_bytes_read
                .checked_add(chunk_len)
                .ok_or(DownloadError::ArithmeticOverflow {
                    context: "stream byte count",
                })?;
        if let Some(expected_len) = response.content_length
            && next_stream_read > expected_len
        {
            return Err(DownloadError::ProtocolViolation {
                reason: format!(
                    "stream exceeded declared Content-Length ({next_stream_read} > {expected_len})"
                ),
            });
        }
        if let Some(expected_total) = response.total_bytes
            && next_len > expected_total
        {
            return Err(DownloadError::ProtocolViolation {
                reason: format!(
                    "stream exceeded declared total length ({next_len} > {expected_total})"
                ),
            });
        }

        session
            .part_file
            .write_all(&chunk)
            .map_err(|source| DownloadError::Io {
                context: "write download chunk to staging file",
                source,
            })?;
        session.state.current_len = next_len;
        stream_bytes_read = next_stream_read;
        session.state.bytes_downloaded = session
            .state
            .bytes_downloaded
            .checked_add(chunk_len)
            .ok_or(DownloadError::ArithmeticOverflow {
                context: "total bytes downloaded",
            })?;

        (session.on_progress)(DownloadProgress {
            bytes_written: session.state.current_len,
            total_bytes: progress_total,
            attempt: session.state.attempts,
            resumed: session.state.resumed_offset.is_some(),
        });
    }
}
