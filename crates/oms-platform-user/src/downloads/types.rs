//! Public specifications, digests, cancellation, retry policy, transport ports, and typed errors
//! for [`super::VerifiedDownloader`].

use std::{
    fmt,
    future::Future,
    io,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use subtle::ConstantTimeEq as _;
use thiserror::Error;

use super::staging;

/// Exact byte length of a SHA-256 digest.
pub const SHA256_DIGEST_LEN: usize = 32;

/// Default hard byte ceiling for a single download (512 MiB).
pub const DEFAULT_MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;

/// Default timeout for opening a stream or receiving the next chunk.
pub const DEFAULT_CHUNK_TIMEOUT: Duration = Duration::from_mins(1);

/// Default overall wall-clock timeout for a complete download including retries.
pub const DEFAULT_OVERALL_TIMEOUT: Duration = Duration::from_mins(30);

/// Hard upper bound on configured retries in [`DownloadRetryPolicy`].
pub const MAX_ALLOWED_RETRIES: u32 = 32;

/// Hard upper bound on full-restart fallbacks in [`DownloadRetryPolicy`].
pub const MAX_ALLOWED_RESTARTS: u32 = 8;

/// Boxed future alias returned by [`DownloadTransportPort`] and [`DownloadChunkStream`] methods.
pub type DownloadBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Pinned 256-bit SHA-256 digest with constant-time equality comparison.
#[derive(Clone, Copy)]
pub struct Sha256Digest {
    bytes: [u8; SHA256_DIGEST_LEN],
}

impl Sha256Digest {
    /// Wraps raw 32-byte SHA-256 digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SHA256_DIGEST_LEN]) -> Self {
        Self { bytes }
    }

    /// Parses an exact 64-character ASCII hexadecimal SHA-256 digest (case-insensitive).
    pub fn from_hex(hex: &str) -> Result<Self, DownloadError> {
        let raw = hex.as_bytes();
        if raw.len() != SHA256_DIGEST_LEN.saturating_mul(2) {
            return Err(DownloadError::InvalidDigest {
                reason: "SHA-256 hex digest must be exactly 64 ASCII hex characters",
            });
        }
        let mut bytes = [0_u8; SHA256_DIGEST_LEN];
        let (pairs, remainder) = raw.as_chunks::<2>();
        if !remainder.is_empty() {
            return Err(DownloadError::InvalidDigest {
                reason: "SHA-256 hex digest length must be even",
            });
        }
        for (slot, &[hi_raw, lo_raw]) in bytes.iter_mut().zip(pairs) {
            let high = hex_nibble(hi_raw).ok_or(DownloadError::InvalidDigest {
                reason: "SHA-256 hex digest contains non-hexadecimal characters",
            })?;
            let low = hex_nibble(lo_raw).ok_or(DownloadError::InvalidDigest {
                reason: "SHA-256 hex digest contains non-hexadecimal characters",
            })?;
            *slot = high.wrapping_shl(4) | low;
        }
        Ok(Self { bytes })
    }

    /// Borrows the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SHA256_DIGEST_LEN] {
        &self.bytes
    }

    /// Encodes the digest as a 64-character lowercase ASCII hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(SHA256_DIGEST_LEN.saturating_mul(2));
        for byte in self.bytes {
            let high = usize::from(byte >> 4);
            let low = usize::from(byte & 0x0F);
            if let Some(&hi_ch) = HEX.get(high) {
                output.push(char::from(hi_ch));
            }
            if let Some(&lo_ch) = HEX.get(low) {
                output.push(char::from(lo_ch));
            }
        }
        output
    }

    /// Compares two SHA-256 digests in constant time using [`subtle::ConstantTimeEq`].
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.ct_eq(&other.bytes))
    }
}

impl PartialEq for Sha256Digest {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for Sha256Digest {}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Sha256Digest(\"{}\")", self.to_hex())
    }
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

/// File permission mode applied to the committed destination file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DownloadFileMode {
    /// Private regular file (`0o600` on Unix; owner-only ACL on Windows).
    #[default]
    Private,
    /// Private executable file (`0o700` on Unix; owner-only ACL on Windows).
    PrivateExecutable,
}

/// Cooperative cancellation signal for aborting in-flight downloads cleanly.
#[derive(Debug, Clone, Default)]
pub struct DownloadCancellationToken {
    inner: Arc<CancellationState>,
}

#[derive(Debug, Default)]
struct CancellationState {
    cancelled: AtomicBool,
    notify: tokio::sync::Notify,
}

impl DownloadCancellationToken {
    /// Creates a new uncancelled token.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Signals cancellation and wakes every waiting download or transport future.
    pub fn cancel(&self) {
        if !self.inner.cancelled.swap(true, Ordering::Release) {
            self.inner.notify.notify_waiters();
        }
    }

    /// Returns `true` if [`Self::cancel`] has been called.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    /// Completes once [`Self::cancel`] has been called (immediately if already cancelled).
    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let notified = self.inner.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

/// Bounded retry and exponential backoff policy for transient download failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadRetryPolicy {
    /// Maximum number of retries after the initial attempt (`0` disables retries).
    pub max_retries: u32,
    /// Initial delay before the first retry.
    pub initial_backoff: Duration,
    /// Hard upper bound on the delay between retries.
    pub max_backoff: Duration,
    /// Maximum number of full restarts from offset `0` allowed within one download call.
    pub max_restarts: u32,
}

impl Default for DownloadRetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 3,
            initial_backoff: Duration::from_millis(250),
            max_backoff: Duration::from_secs(8),
            max_restarts: 2,
        }
    }
}

impl DownloadRetryPolicy {
    /// Creates a retry policy with no retries.
    #[must_use]
    pub const fn no_retries() -> Self {
        Self {
            max_retries: 0,
            initial_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
            max_restarts: 2,
        }
    }

    /// Computes the bounded exponential backoff delay for zero-based `retry_index`.
    #[must_use]
    pub fn backoff_for_retry(&self, retry_index: u32) -> Duration {
        let initial_ms = self.initial_backoff.as_millis();
        let cap_ms = self.max_backoff.as_millis();
        if initial_ms == 0 || cap_ms == 0 {
            return Duration::ZERO;
        }
        let shift = retry_index.min(62);
        let multiplier = 1_u128.checked_shl(shift).unwrap_or(u128::MAX);
        let scaled_ms = initial_ms.saturating_mul(multiplier).min(cap_ms);
        let clamped_ms = u64::try_from(scaled_ms).unwrap_or(u64::MAX);
        Duration::from_millis(clamped_ms)
    }
}

/// Specification for a single verified download.
#[derive(Debug, Clone)]
pub struct DownloadSpec {
    /// Logical source URI or identifier passed to [`DownloadTransportPort`].
    pub source_uri: String,
    /// Verified destination root directory (created privately if absent; symlinks refused).
    pub destination_dir: PathBuf,
    /// Relative destination file path beneath `destination_dir` (must not be absolute or use `..`).
    pub relative_path: PathBuf,
    /// Mandatory expected SHA-256 digest of the complete file.
    pub expected_sha256: Sha256Digest,
    /// Hard maximum total byte ceiling enforced before writing any chunk.
    pub max_bytes: u64,
    /// Permission mode applied atomically to the committed file (defaults to private `0o600`).
    pub file_mode: DownloadFileMode,
    /// Retry and backoff policy for transient failures.
    pub retry_policy: DownloadRetryPolicy,
    /// Per-open and per-chunk wait deadline.
    pub chunk_timeout: Duration,
    /// Overall wall-clock deadline covering the entire download and all retries.
    pub overall_timeout: Duration,
    /// When `true`, reuse an existing verified destination file matching `expected_sha256`.
    pub skip_if_verified: bool,
    /// Cooperative cancellation token for aborting the download cleanly.
    pub cancellation: DownloadCancellationToken,
}

impl DownloadSpec {
    /// Creates a new [`DownloadSpec`] with conservative private defaults and a mandatory SHA-256.
    #[must_use]
    pub fn new(
        source_uri: impl Into<String>,
        destination_dir: impl Into<PathBuf>,
        relative_path: impl Into<PathBuf>,
        expected_sha256: Sha256Digest,
        max_bytes: u64,
    ) -> Self {
        Self {
            source_uri: source_uri.into(),
            destination_dir: destination_dir.into(),
            relative_path: relative_path.into(),
            expected_sha256,
            max_bytes,
            file_mode: DownloadFileMode::Private,
            retry_policy: DownloadRetryPolicy::default(),
            chunk_timeout: DEFAULT_CHUNK_TIMEOUT,
            overall_timeout: DEFAULT_OVERALL_TIMEOUT,
            skip_if_verified: false,
            cancellation: DownloadCancellationToken::new(),
        }
    }

    /// Sets the target file permission mode.
    #[must_use]
    pub const fn with_file_mode(mut self, file_mode: DownloadFileMode) -> Self {
        self.file_mode = file_mode;
        self
    }

    /// Sets the retry and backoff policy.
    #[must_use]
    pub const fn with_retry_policy(mut self, retry_policy: DownloadRetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    /// Sets the per-chunk and overall transfer deadlines.
    #[must_use]
    pub const fn with_timeouts(
        mut self,
        chunk_timeout: Duration,
        overall_timeout: Duration,
    ) -> Self {
        self.chunk_timeout = chunk_timeout;
        self.overall_timeout = overall_timeout;
        self
    }

    /// Enables or disables reusing an already-verified destination file without contacting the
    /// transport.
    #[must_use]
    pub const fn with_skip_if_verified(mut self, skip_if_verified: bool) -> Self {
        self.skip_if_verified = skip_if_verified;
        self
    }

    /// Attaches a [`DownloadCancellationToken`] to abort this download cleanly.
    #[must_use]
    pub fn with_cancellation(mut self, cancellation: DownloadCancellationToken) -> Self {
        self.cancellation = cancellation;
        self
    }

    /// Computes the staging `.part` file path that will be used for this specification after
    /// validating path syntax (without touching the filesystem).
    pub fn part_path(&self) -> Result<PathBuf, DownloadError> {
        staging::resolve_part_path_syntactic(&self.destination_dir, &self.relative_path)
    }

    pub(super) fn validate(&self) -> Result<(), DownloadError> {
        if self.source_uri.is_empty() {
            return Err(DownloadError::InvalidSpec {
                reason: "source_uri must not be empty",
            });
        }
        if self
            .source_uri
            .bytes()
            .any(|byte| byte < 0x20 || byte == 0x7F)
        {
            return Err(DownloadError::InvalidSpec {
                reason: "source_uri must not contain ASCII control characters",
            });
        }
        if self.retry_policy.max_retries > MAX_ALLOWED_RETRIES {
            return Err(DownloadError::InvalidSpec {
                reason: "retry_policy.max_retries exceeds hard limit of 32",
            });
        }
        if self.retry_policy.max_restarts > MAX_ALLOWED_RESTARTS {
            return Err(DownloadError::InvalidSpec {
                reason: "retry_policy.max_restarts exceeds hard limit of 8",
            });
        }
        if self.retry_policy.initial_backoff > self.retry_policy.max_backoff {
            return Err(DownloadError::InvalidSpec {
                reason: "retry_policy.initial_backoff must not exceed retry_policy.max_backoff",
            });
        }
        if self.chunk_timeout.is_zero() {
            return Err(DownloadError::InvalidSpec {
                reason: "chunk_timeout must be non-zero",
            });
        }
        if self.overall_timeout.is_zero() {
            return Err(DownloadError::InvalidSpec {
                reason: "overall_timeout must be non-zero",
            });
        }
        Ok(())
    }
}

/// Request passed to [`DownloadTransportPort::open_stream`].
#[derive(Debug, Clone)]
pub struct DownloadRequest {
    /// Logical source URI or identifier from [`DownloadSpec::source_uri`].
    pub source_uri: String,
    /// Starting byte offset requested (`0` for a fresh transfer, `> 0` for `Range` resumption).
    pub range_start: u64,
    /// Hard total byte ceiling configured for this download.
    pub max_bytes: u64,
    /// Previously observed `ETag` validator for the staged prefix, if any (for `If-Range`).
    pub if_range_etag: Option<String>,
    /// Previously observed `Last-Modified` validator for the staged prefix, if any.
    pub if_range_last_modified: Option<String>,
    /// Cooperative cancellation token that the transport may observe to cancel in-flight I/O.
    pub cancellation: DownloadCancellationToken,
}

/// Whether a transport stream starts at offset `0` or a resumed byte offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadStreamStatus {
    /// Full representation starting at byte offset `0` (HTTP `200 OK`).
    FullContent,
    /// Partial representation starting at `offset` (HTTP `206 Partial Content`).
    PartialContent {
        /// Byte offset at which the stream begins (`Content-Range` start).
        offset: u64,
    },
}

/// Response metadata and streaming chunk reader returned by [`DownloadTransportPort::open_stream`].
pub struct DownloadStreamResponse {
    /// Whether the server returned the full file (`200`) or a partial range (`206`).
    pub status: DownloadStreamStatus,
    /// Complete resource length in bytes, when announced (`Content-Length` on `200` or total length
    /// from `Content-Range` on `206`).
    pub total_bytes: Option<u64>,
    /// Length of this specific response body in bytes, when announced.
    pub content_length: Option<u64>,
    /// Optional `ETag` validator returned by the server.
    pub etag: Option<String>,
    /// Optional `Last-Modified` validator returned by the server.
    pub last_modified: Option<String>,
    /// Async byte-chunk stream for this response body.
    pub stream: Box<dyn DownloadChunkStream>,
}

impl fmt::Debug for DownloadStreamResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DownloadStreamResponse")
            .field("status", &self.status)
            .field("total_bytes", &self.total_bytes)
            .field("content_length", &self.content_length)
            .field("etag", &self.etag)
            .field("last_modified", &self.last_modified)
            .finish_non_exhaustive()
    }
}

/// Progress snapshot emitted while streaming a verified download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadProgress {
    /// Cumulative bytes staged in the `.part` file so far.
    pub bytes_written: u64,
    /// Total expected bytes when announced by the transport.
    pub total_bytes: Option<u64>,
    /// 1-based attempt number currently in progress.
    pub attempt: u32,
    /// `true` when this transfer appended onto a previously staged `.part` prefix.
    pub resumed: bool,
}

/// How the verified destination file was produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadResolution {
    /// Downloaded cleanly from offset `0` without reusing a prior partial file.
    Fresh,
    /// Resumed from an existing `.part` file at `resumed_offset` via `206 Partial Content`.
    Resumed {
        /// Non-zero byte offset at which resumption appended bytes.
        resumed_offset: u64,
    },
    /// Discarded an existing `.part` prefix and restarted from offset `0` (for example because the
    /// server ignored `Range` with `200 OK`, returned `416`, or reported a mismatched validator).
    RestartedFromZero,
    /// Reused an already-verified destination file without invoking the transport.
    ReusedExisting,
}

/// Summary returned after SHA-256 verification and atomic destination commit succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadOutcome {
    /// Final committed destination path.
    pub destination_path: PathBuf,
    /// Total verified byte length of the destination file.
    pub bytes_total: u64,
    /// Bytes transferred from the remote transport during this call.
    pub bytes_downloaded: u64,
    /// Verified SHA-256 digest of the destination file.
    pub sha256: Sha256Digest,
    /// Total transport open attempts executed during this call.
    pub attempts: u32,
    /// Resolution strategy that produced the verified file.
    pub resolution: DownloadResolution,
}

/// Errors reported by a [`DownloadTransportPort`] implementation.
#[derive(Debug, Error)]
pub enum DownloadTransportError {
    /// Transient network or upstream failure eligible for retry.
    #[error("transient transport error: {message}")]
    Transient {
        /// Human-readable error summary (must not contain secrets).
        message: String,
    },
    /// Permanent transport or protocol failure that must not be retried.
    #[error("permanent transport error: {message}")]
    Permanent {
        /// Human-readable error summary (must not contain secrets).
        message: String,
    },
    /// Upstream HTTP status error.
    #[error("HTTP status {status}: {message}")]
    HttpStatus {
        /// Numeric HTTP status code (for example `404`, `416`, `429`, `503`).
        status: u16,
        /// Human-readable status summary.
        message: String,
    },
    /// Transport timed out waiting for response headers or body bytes.
    #[error("transport timed out: {message}")]
    Timeout {
        /// Human-readable timeout detail.
        message: String,
    },
    /// Transport observed caller cancellation.
    #[error("transport cancelled")]
    Cancelled,
}

impl DownloadTransportError {
    /// Returns `true` when this error is transient and eligible for bounded retry.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        match self {
            Self::Transient { .. } | Self::Timeout { .. } => true,
            Self::HttpStatus { status, .. } => matches!(*status, 408 | 429 | 500..=599),
            Self::Permanent { .. } | Self::Cancelled => false,
        }
    }
}

/// Errors returned by [`super::VerifiedDownloader`] and download validation routines.
#[derive(Debug, Error)]
pub enum DownloadError {
    /// Download specification failed validation.
    #[error("invalid download specification: {reason}")]
    InvalidSpec {
        /// Why the specification was rejected.
        reason: &'static str,
    },
    /// Malformed SHA-256 hex digest.
    #[error("invalid SHA-256 digest: {reason}")]
    InvalidDigest {
        /// Why the digest string was rejected.
        reason: &'static str,
    },
    /// Destination, parent, or staging path failed validation.
    #[error("invalid download path `{path}`: {reason}")]
    InvalidPath {
        /// Rejected path.
        path: PathBuf,
        /// Why the path was rejected.
        reason: &'static str,
    },
    /// Refused to follow, inspect, write, or replace a symlink or junction.
    #[error("refused symlink at `{path}`")]
    SymlinkRefused {
        /// Path that resolved to a symlink or junction.
        path: PathBuf,
    },
    /// Existing directory or staging file failed private permission or ownership checks.
    #[error("insecure permissions or ownership at `{path}`: {reason}")]
    InsecurePermissions {
        /// Path that failed permission or ownership checks.
        path: PathBuf,
        /// Details reported by the platform security check.
        reason: String,
    },
    /// Another active download holds an exclusive OS lock on the `.part` staging file.
    #[error("concurrent download already in progress for `{path}`")]
    ConcurrentTransferInProgress {
        /// Locked `.part` file path.
        path: PathBuf,
    },
    /// Announced or observed byte count exceeded [`DownloadSpec::max_bytes`].
    #[error("download size {observed} bytes exceeds configured limit of {limit} bytes")]
    SizeLimitExceeded {
        /// Configured hard byte limit.
        limit: u64,
        /// Announced or cumulative byte count that exceeded `limit`.
        observed: u64,
    },
    /// Computed SHA-256 digest of the staged file did not match [`DownloadSpec::expected_sha256`].
    #[error("SHA-256 digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch {
        /// Expected pinned digest.
        expected: Sha256Digest,
        /// Actual digest computed over the staged file.
        actual: Sha256Digest,
    },
    /// Remote transport violated HTTP range or streaming framing invariants.
    #[error("download transport protocol violation: {reason}")]
    ProtocolViolation {
        /// Human-readable description of the protocol violation.
        reason: String,
    },
    /// Remote transport returned a non-retryable failure.
    #[error("download transport failed: {0}")]
    Transport(#[from] DownloadTransportError),
    /// Retryable failures persisted across all configured retries.
    #[error("download failed after {attempts} attempt(s): {last_error}")]
    RetryExhausted {
        /// Total attempts executed before exhausting retries.
        attempts: u32,
        /// Last transport error observed.
        #[source]
        last_error: Box<DownloadTransportError>,
    },
    /// Transfer restarted from offset `0` more times than [`DownloadRetryPolicy::max_restarts`].
    #[error("download exceeded maximum full-restart limit ({max_restarts})")]
    RestartLimitExceeded {
        /// Configured maximum full restarts.
        max_restarts: u32,
    },
    /// Chunk wait or overall download deadline elapsed.
    #[error("download timed out during {stage}")]
    TimedOut {
        /// Stage where the deadline elapsed.
        stage: &'static str,
    },
    /// Download was cancelled via [`DownloadCancellationToken`].
    #[error("download cancelled")]
    Cancelled,
    /// Checked arithmetic overflowed while computing byte offsets or limits.
    #[error("arithmetic overflow while computing {context}")]
    ArithmeticOverflow {
        /// Description of the calculation that overflowed.
        context: &'static str,
    },
    /// A previously validated staging name or parent directory no longer identifies the pinned
    /// object at the descriptor-bound publication boundary.
    #[error("download path identity changed before commit at `{path}`: {source}")]
    PathRace {
        /// Destination whose stable publication context diverged from the live path.
        path: PathBuf,
        /// Platform detail describing the changed identity.
        #[source]
        source: io::Error,
    },
    /// The platform cannot atomically publish the verified open handle without a mutable source
    /// name or an unlink-before-publish visibility gap.
    #[error("atomic commit is unsupported for `{path}`: {source}")]
    AtomicCommitUnsupported {
        /// Destination that could not be published safely.
        path: PathBuf,
        /// Platform error describing the unavailable exact publication primitive.
        #[source]
        source: io::Error,
    },
    /// Underlying filesystem I/O failure.
    #[error("download I/O error ({context}): {source}")]
    Io {
        /// Operation context.
        context: &'static str,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
}

/// Async streaming chunk source returned by [`DownloadTransportPort::open_stream`].
pub trait DownloadChunkStream: Send {
    /// Reads the next chunk of bytes from the remote stream, returning `Ok(None)` at EOF.
    fn next_chunk(
        &mut self,
    ) -> DownloadBoxFuture<'_, Result<Option<Vec<u8>>, DownloadTransportError>>;
}

/// Pluggable transport abstraction for [`super::VerifiedDownloader`].
///
/// Callers inject brokered or pinned HTTP stream implementations without coupling
/// `oms-platform-user` to HTTP client crates.
pub trait DownloadTransportPort: Send + Sync {
    /// Opens a fresh (`range_start == 0`) or resumed (`range_start > 0`) byte stream.
    fn open_stream<'a>(
        &'a self,
        request: &'a DownloadRequest,
    ) -> DownloadBoxFuture<'a, Result<DownloadStreamResponse, DownloadTransportError>>;
}

impl<T: DownloadTransportPort + ?Sized> DownloadTransportPort for Arc<T> {
    fn open_stream<'a>(
        &'a self,
        request: &'a DownloadRequest,
    ) -> DownloadBoxFuture<'a, Result<DownloadStreamResponse, DownloadTransportError>> {
        (**self).open_stream(request)
    }
}

impl<T: DownloadTransportPort + ?Sized> DownloadTransportPort for &T {
    fn open_stream<'a>(
        &'a self,
        request: &'a DownloadRequest,
    ) -> DownloadBoxFuture<'a, Result<DownloadStreamResponse, DownloadTransportError>> {
        (**self).open_stream(request)
    }
}
