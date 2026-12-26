//! IPC Client for communicating with the daemon
//!
//! Uses `LengthDelimitedCodec` and bitcode for maximum IPC performance.
//! Only available on Unix platforms (uses Unix domain sockets).

use anyhow::{Context, Result};
use std::path::PathBuf;
use std::time::Duration;

use crate::core::paths;

/// Per-operation timeout budget for one daemon request (send *and* receive).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Prompt counters should fall back to the package database promptly.
pub const PROMPT_COUNTER_TIMEOUT: Duration = Duration::from_millis(500);

#[cfg(unix)]
use futures::sink::SinkExt;
#[cfg(unix)]
use futures::stream::StreamExt;
#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(unix)]
use tokio_util::codec::{Framed, LengthDelimitedCodec};

#[cfg(unix)]
use crate::daemon::protocol::{
    DetailedPackageInfo, MAX_FRAME_SIZE, Request, Response, ResponseResult, SearchResult,
    SecurityAuditResult, StatusResult, UpdateEntry,
};
#[cfg(unix)]
use std::os::unix::net::UnixStream as SyncUnixStream;

/// Validate a daemon socket parent directory, refusing symlinked,
/// foreign-owned, or group/world-accessible parents with one shared message.
pub fn validate_socket_with_context(socket_path: &std::path::Path) -> Result<()> {
    paths::validate_socket_parent(socket_path).with_context(|| {
        format!(
            "Refusing insecure daemon socket directory for {}",
            socket_path.display()
        )
    })
}

/// Poll until the daemon answers a ping or the overall budget expires. The
/// daemon needs time to build its in-memory index and bind the socket.
pub fn wait_for_daemon_ready(
    socket_path: &std::path::Path,
    attempts: u32,
    interval: Duration,
) -> bool {
    if attempts == 0 || DaemonClient::daemon_disabled() {
        return false;
    }
    let total_budget = interval.saturating_mul(attempts).max(interval);
    let deadline = std::time::Instant::now() + total_budget;
    for attempt in 0..attempts {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        if attempt > 0 {
            std::thread::sleep(interval.min(remaining));
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if !remaining.is_zero()
            && socket_path.exists()
            && let Ok(mut client) = SyncDaemonClient::acquire_at(socket_path, remaining)
            && client.ping().is_ok()
        {
            return true;
        }
    }
    false
}

/// Verify kernel-attested daemon peer UID (`unix(7)` / `SO_PEERCRED`) matches
/// our effective UID so neither sync nor async clients talk to another user's socket.
fn verify_daemon_peer_uid(peer_uid: std::io::Result<u32>, expected_uid: u32) -> Result<()> {
    let peer_uid = peer_uid.context("Failed to verify daemon peer credentials")?;
    anyhow::ensure!(
        peer_uid == expected_uid,
        "Refusing daemon socket owned by unexpected UID {peer_uid} (expected {expected_uid})"
    );
    Ok(())
}

/// Read kernel-attested peer UID from a connected synchronous Unix stream
/// via Linux `SO_PEERCRED` (`unix(7)`).
#[cfg(target_os = "linux")]
fn sync_stream_peer_uid(stream: &SyncUnixStream) -> std::io::Result<u32> {
    use std::os::unix::io::AsRawFd as _;

    let mut cred = nix::libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<nix::libc::ucred>() as nix::libc::socklen_t;
    // SAFETY: `stream` owns a valid Unix socket fd; `cred` is a valid, aligned
    // `libc::ucred` writable for `len` bytes, and `len` is initialized to
    // `size_of::<ucred>()` per getsockopt(2) / unix(7).
    #[expect(
        unsafe_code,
        reason = "std::os::unix::net::UnixStream::peer_cred is unstable; Linux SO_PEERCRED requires getsockopt(2)"
    )]
    let rc = unsafe {
        nix::libc::getsockopt(
            stream.as_raw_fd(),
            nix::libc::SOL_SOCKET,
            nix::libc::SO_PEERCRED,
            std::ptr::from_mut(&mut cred).cast::<nix::libc::c_void>(),
            &raw mut len,
        )
    };
    parse_peer_cred_result(rc, len, cred.uid)
}

#[cfg(target_os = "linux")]
fn parse_peer_cred_result(
    rc: nix::libc::c_int,
    len: nix::libc::socklen_t,
    uid: u32,
) -> std::io::Result<u32> {
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<nix::libc::ucred>() {
        return Err(std::io::Error::other(format!(
            "SO_PEERCRED returned unexpected credential length {len}"
        )));
    }
    Ok(uid)
}

#[cfg(not(target_os = "linux"))]
fn sync_stream_peer_uid(stream: &SyncUnixStream) -> std::io::Result<u32> {
    use std::os::unix::io::AsRawFd as _;

    let mut euid: nix::libc::uid_t = 0;
    let mut egid: nix::libc::gid_t = 0;
    // SAFETY: `stream` owns a valid Unix socket fd; `euid` and `egid` are valid
    // writable out-pointers for getpeereid(3).
    #[expect(
        unsafe_code,
        reason = "std::os::unix::net::UnixStream has no stable peer_cred; BSD/macOS uses getpeereid(3)"
    )]
    let rc = unsafe { nix::libc::getpeereid(stream.as_raw_fd(), &raw mut euid, &raw mut egid) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(euid)
}

/// Create a new sync connection to the daemon at a specific socket path.
fn connect_sync_stream_at(
    socket_path: &std::path::Path,
    timeout: Duration,
) -> Result<SyncUnixStream> {
    tracing::debug!("Connecting to daemon...");

    validate_socket_with_context(socket_path)?;
    let stream = SyncUnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to daemon at {}", socket_path.display()))?;

    let expected_uid = nix::unistd::geteuid().as_raw();
    verify_daemon_peer_uid(sync_stream_peer_uid(&stream), expected_uid)?;

    stream
        .set_read_timeout(Some(timeout))
        .context("Failed to set daemon read timeout")?;
    stream
        .set_write_timeout(Some(timeout))
        .context("Failed to set daemon write timeout")?;

    Ok(stream)
}

/// Get the default socket path
#[must_use]
pub fn default_socket_path() -> PathBuf {
    crate::core::paths::socket_path()
}

/// Asynchronous IPC client. Synchronous callers use [`SyncDaemonClient`].
///
/// Transport mismatches are rejected at compile time rather than after connecting:
///
/// ```compile_fail
/// use omg_lib::core::client::DaemonClient;
/// use omg_lib::daemon::protocol::Request;
/// fn wrong_transport(client: &mut DaemonClient) {
///     let _ = client.call_sync(&Request::Ping { id: 1 });
/// }
/// ```
pub struct DaemonClient {
    framed: Option<Framed<UnixStream, LengthDelimitedCodec>>,
    request_id: u64,
}

fn next_id(counter: &mut u64) -> u64 {
    let id = *counter;
    *counter = id.wrapping_add(1);
    id
}

fn is_truthy_env_value(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

impl DaemonClient {
    pub(crate) fn daemon_disabled() -> bool {
        std::env::var("OMG_DISABLE_DAEMON")
            .as_deref()
            .is_ok_and(is_truthy_env_value)
            || paths::test_mode()
    }

    /// Connect to the daemon
    pub async fn connect() -> Result<Self> {
        if Self::daemon_disabled() {
            anyhow::bail!("Daemon disabled by environment");
        }
        Self::connect_to(default_socket_path()).await
    }

    /// Connect to daemon at specific socket path with fast retry on transient errors.
    ///
    /// Retries up to 2 times on `ECONNREFUSED` (daemon restarting) and `EAGAIN`
    /// (temporary resource exhaustion). Does NOT retry on `ENOENT` (socket missing)
    /// or `EACCES` (permission denied).
    pub async fn connect_to(socket_path: PathBuf) -> Result<Self> {
        if Self::daemon_disabled() {
            anyhow::bail!("Daemon disabled by environment");
        }
        Self::connect_socket(socket_path).await
    }

    /// Connect directly to a daemon socket without consulting `OMG_DISABLE_DAEMON`
    /// or `OMG_TEST_MODE`. Used by `omgd` startup to probe whether a pre-lock
    /// legacy daemon is still serving the socket before treating it as stale.
    pub async fn probe_socket(socket_path: PathBuf) -> Result<Self> {
        Self::connect_socket(socket_path).await
    }

    async fn connect_socket(socket_path: PathBuf) -> Result<Self> {
        validate_socket_with_context(&socket_path)?;
        tracing::debug!("Connecting to daemon at {:?}", socket_path);

        const CONNECT_BACKOFF_MS: [u64; 2] = [25, 50];
        let mut attempt = 0;
        loop {
            match UnixStream::connect(&socket_path).await {
                Ok(stream) => {
                    let expected_uid = nix::unistd::geteuid().as_raw();
                    verify_daemon_peer_uid(stream.peer_cred().map(|c| c.uid()), expected_uid)?;
                    if attempt > 0 {
                        tracing::debug!("Connected to daemon after {} retries", attempt);
                    } else {
                        tracing::debug!("Connected to daemon");
                    }
                    let framed = Framed::new(
                        stream,
                        LengthDelimitedCodec::builder()
                            .max_frame_length(MAX_FRAME_SIZE)
                            .new_codec(),
                    );
                    return Ok(Self {
                        framed: Some(framed),
                        request_id: 1,
                    });
                }
                Err(e) => {
                    let retryable = matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::WouldBlock
                    );
                    if !retryable || attempt >= CONNECT_BACKOFF_MS.len() {
                        let suffix = if attempt >= CONNECT_BACKOFF_MS.len() {
                            " after retries"
                        } else {
                            ""
                        };
                        return Err(anyhow::Error::new(e).context(format!(
                            "Failed to connect to daemon at {}{suffix}",
                            socket_path.display()
                        )));
                    }

                    let backoff_ms = CONNECT_BACKOFF_MS[attempt];
                    tracing::debug!(
                        "Connect attempt {} failed ({}), retrying in {}ms",
                        attempt + 1,
                        e,
                        backoff_ms
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                    attempt += 1;
                }
            }
        }
    }

    /// Send a request and get response
    pub async fn call(&mut self, request: Request) -> Result<ResponseResult> {
        let id = request.id();

        let request_bytes =
            crate::daemon::protocol::encode_frame(&request).context("Failed to encode request")?;
        // The in-flight call owns the stream so cancellation also closes it.
        // Only a decoded, correlated reply makes this connection reusable.
        let mut framed = self.framed.take().ok_or_else(|| {
            anyhow::anyhow!("Daemon connection interrupted; reconnect before another request")
        })?;
        let deadline = tokio::time::Instant::now() + REQUEST_TIMEOUT;
        tokio::time::timeout_at(deadline, framed.send(request_bytes.into()))
            .await
            .context("Timed out sending request to daemon")??;

        let response_bytes = tokio::time::timeout_at(deadline, framed.next())
            .await
            .context("Timed out waiting for daemon response")?
            .ok_or_else(|| anyhow::anyhow!("Daemon disconnected"))??;
        let response = decode_correlated_response(&response_bytes, id)?;
        self.framed = Some(framed);
        response_result(response)
    }

    /// Ping the daemon
    pub async fn ping(&mut self) -> Result<String> {
        let id = next_id(&mut self.request_id);
        let response = self.call(Request::Ping { id }).await?;
        extract_response(response, id, as_ping)
    }

    /// Search for packages
    pub async fn search(&mut self, query: &str, limit: Option<usize>) -> Result<SearchResult> {
        let id = next_id(&mut self.request_id);
        let response = self
            .call(Request::Search {
                id,
                query: query.to_string(),
                limit,
            })
            .await?;
        extract_response(response, id, as_search)
    }

    /// Get package info
    pub async fn info(&mut self, package: &str) -> Result<DetailedPackageInfo> {
        let id = next_id(&mut self.request_id);
        let response = self
            .call(Request::Info {
                id,
                package: package.to_string(),
            })
            .await?;
        extract_response(response, id, as_info)
    }

    /// List available package updates via daemon (uses hot ALPM worker)
    pub async fn list_updates(&mut self) -> Result<Vec<UpdateEntry>> {
        let id = next_id(&mut self.request_id);
        let response = self.call(Request::ListUpdates { id }).await?;
        extract_response(response, id, as_updates)
    }

    /// Rebuild the daemon's immutable package index after a database sync.
    pub async fn refresh_index(&mut self) -> Result<usize> {
        let id = next_id(&mut self.request_id);
        match self.call(Request::RefreshIndex { id }).await? {
            ResponseResult::IndexRefreshed { packages } => Ok(packages),
            other => anyhow::bail!("Unexpected response to RefreshIndex request {id}: {other:?}"),
        }
    }

    /// Trigger a security audit
    pub async fn security_audit(&mut self) -> Result<SecurityAuditResult> {
        let id = next_id(&mut self.request_id);
        let response = self.call(Request::SecurityAudit { id }).await?;
        let result = extract_response(response, id, as_audit)?;
        result.validate().context("Invalid daemon security audit")?;
        Ok(result)
    }

    /// Get fuzzy suggestions for a package name
    pub async fn suggest(&mut self, query: &str, limit: Option<usize>) -> Result<Vec<String>> {
        let id = next_id(&mut self.request_id);
        let response = self
            .call(Request::Suggest {
                id,
                query: query.to_string(),
                limit,
            })
            .await?;
        extract_response(response, id, as_suggest)
    }

    /// Fetch live daemon metrics snapshot
    pub async fn metrics(&mut self) -> Result<crate::daemon::protocol::MetricsSnapshot> {
        let id = next_id(&mut self.request_id);
        match self.call(Request::Metrics { id }).await? {
            ResponseResult::Metrics(snapshot) => Ok(snapshot),
            other => anyhow::bail!("Unexpected response to Metrics request {id}: {other:?}"),
        }
    }
}

/// Rebuild a running daemon's ALPM snapshot after this process wrote catalogs.
///
/// Mutations stay in the privileged omg child. This only asks omgd to drop a
/// frozen libalpm handle. A missing daemon is normal for users who disabled it.
pub async fn refresh_daemon_after_catalog_write() -> Result<()> {
    match DaemonClient::connect().await {
        Ok(mut client) => {
            client.refresh_index().await.context(
                "ALPM databases changed, but the daemon could not reload them from disk",
            )?;
        }
        Err(error) => {
            tracing::debug!("Daemon unavailable after ALPM catalog write: {error}");
        }
    }
    Ok(())
}

/// Decode one received frame into the [`Response`] answering
/// `expected_id`. Shared by the async [`DaemonClient::call`] path and the
/// sync roundtrip so both wire paths enforce identical protocol rules:
/// version check, bitcode deserialization, ID correlation, and error
/// propagation all live here instead of being duplicated per transport.
fn decode_correlated_response(frame: &[u8], expected_id: u64) -> Result<Response> {
    let (_, payload) = crate::daemon::protocol::split_frame(frame)
        .map_err(|e| anyhow::anyhow!("Daemon protocol error: {e}"))?;
    let response: Response = bitcode::deserialize(payload)
        .map_err(|e| anyhow::anyhow!("Failed to deserialize daemon response: {e}"))?;

    let resp_id = match &response {
        Response::Success { id, .. } | Response::Error { id, .. } => *id,
    };
    if resp_id != expected_id {
        anyhow::bail!("Request ID mismatch: sent {expected_id}, got {resp_id}");
    }
    Ok(response)
}

fn response_result(response: Response) -> Result<ResponseResult> {
    match response {
        Response::Success { result, .. } => Ok(result),
        Response::Error { code, message, .. } => {
            anyhow::bail!("Daemon error ({code}): {message}");
        }
    }
}

fn extract_response<T>(
    response: ResponseResult,
    request_id: u64,
    extract: fn(ResponseResult) -> Option<T>,
) -> Result<T> {
    extract(response)
        .ok_or_else(|| anyhow::anyhow!("Invalid response type for request {request_id}"))
}

fn as_ping(response: ResponseResult) -> Option<String> {
    if let ResponseResult::Ping(value) = response {
        Some(value)
    } else {
        None
    }
}

fn as_info(response: ResponseResult) -> Option<DetailedPackageInfo> {
    if let ResponseResult::Info(value) = response {
        Some(value)
    } else {
        None
    }
}

fn as_search(response: ResponseResult) -> Option<SearchResult> {
    if let ResponseResult::Search(value) = response {
        Some(value)
    } else {
        None
    }
}

fn as_status(response: ResponseResult) -> Option<StatusResult> {
    if let ResponseResult::Status(value) = response {
        Some(value)
    } else {
        None
    }
}

fn as_updates(response: ResponseResult) -> Option<Vec<UpdateEntry>> {
    if let ResponseResult::ListUpdates(value) = response {
        Some(value)
    } else {
        None
    }
}

fn as_audit(response: ResponseResult) -> Option<SecurityAuditResult> {
    if let ResponseResult::SecurityAudit(value) = response {
        Some(value)
    } else {
        None
    }
}

fn as_suggest(response: ResponseResult) -> Option<Vec<String>> {
    if let ResponseResult::Suggest(value) = response {
        Some(value)
    } else {
        None
    }
}

/// Serialize `request`, exchange one length-delimited frame with the daemon,
/// and validate the response ID for [`SyncDaemonClient`].
fn sync_roundtrip(stream: &mut SyncUnixStream, request: &Request) -> Result<Response> {
    let id = request.id();
    let request_bytes = crate::daemon::protocol::encode_frame(request)
        .context("Failed to encode daemon request")?;
    crate::daemon::protocol::write_frame(stream, &request_bytes)
        .context("Failed to write request to daemon socket")?;
    let resp_bytes = crate::daemon::protocol::read_frame(stream)
        .context("Failed to read response from daemon")?;
    decode_correlated_response(&resp_bytes, id)
}

/// Synchronous client for non-async contexts
pub struct SyncDaemonClient {
    stream: Option<SyncUnixStream>,
    request_id: u64,
}

impl SyncDaemonClient {
    /// Create a new sync connection to the daemon
    pub fn acquire() -> Result<Self> {
        Self::acquire_with_timeout(REQUEST_TIMEOUT)
    }

    /// Connect synchronously with caller-specific socket read and write timeouts.
    pub fn acquire_with_timeout(timeout: Duration) -> Result<Self> {
        Self::acquire_at(&default_socket_path(), timeout)
    }

    /// Connect synchronously to a specific daemon socket path.
    pub(crate) fn acquire_at(socket_path: &std::path::Path, timeout: Duration) -> Result<Self> {
        if DaemonClient::daemon_disabled() {
            anyhow::bail!("Daemon disabled by environment");
        }
        Ok(Self {
            stream: Some(connect_sync_stream_at(socket_path, timeout)?),
            request_id: 1,
        })
    }

    /// Send a request and get response
    pub fn call(&mut self, request: &Request) -> Result<ResponseResult> {
        // Partial I/O or an invalid reply leaves this framed stream unusable.
        // Restore ownership only after decoding a correlated response.
        let mut stream = self.stream.take().ok_or_else(|| {
            anyhow::anyhow!("Daemon connection interrupted; reconnect before another request")
        })?;
        let response = sync_roundtrip(&mut stream, request)?;
        self.stream = Some(stream);
        response_result(response)
    }

    /// Ping the daemon without an async runtime.
    pub fn ping(&mut self) -> Result<String> {
        let id = next_id(&mut self.request_id);
        let response = self.call(&Request::Ping { id })?;
        extract_response(response, id, as_ping)
    }

    /// Get package info
    pub fn info(&mut self, package: &str) -> Result<DetailedPackageInfo> {
        let id = next_id(&mut self.request_id);
        let response = self.call(&Request::Info {
            id,
            package: package.to_string(),
        })?;
        extract_response(response, id, as_info)
    }

    /// Search packages
    pub fn search(&mut self, query: &str, limit: Option<usize>) -> Result<SearchResult> {
        let id = next_id(&mut self.request_id);
        let response = self.call(&Request::Search {
            id,
            query: query.to_string(),
            limit,
        })?;
        extract_response(response, id, as_search)
    }

    /// Get system status
    pub fn status(&mut self) -> Result<StatusResult> {
        let id = next_id(&mut self.request_id);
        let response = self.call(&Request::Status { id })?;
        extract_response(response, id, as_status)
    }
}

#[cfg(test)]
mod tests {
    use super::is_truthy_env_value;

    #[tokio::test]
    async fn security_audit_refuses_inconsistent_totals_from_a_valid_frame() {
        use super::{SinkExt, StreamExt};
        for (total, high, valid) in [
            (0, 0, false),
            (2, 1, false),
            (1, 0, false),
            (1, 2, false),
            (1, 1, true),
        ] {
            let identity =
                serde_json::json!({"name":"fixture", "version":"1-1", "architecture":null});
            let audit = serde_json::from_value(serde_json::json!({
                "coverage": { "status": "reported", "assessed": [identity], "unassessed": [],
                    "sources": [{"kind":"osv", "ecosystem":"Arch Linux:fixture"}] },
                "total_vulnerabilities": total, "high_severity": high,
                "vulnerabilities": [["fixture", [{ "id": "CVE-2026-1234", "summary": "known issue", "score": "9.8", "affected_installed": [identity] }]]]
            })).expect("valid audit wire shape");
            let (mut client, mut server) = stream_pair();
            let responder = async move {
                let frame = server.next().await.unwrap().unwrap();
                let (_, payload) = crate::daemon::protocol::split_frame(&frame).unwrap();
                let request: super::Request = bitcode::deserialize(payload).unwrap();
                assert!(matches!(request, super::Request::SecurityAudit { id: 1 }));
                let response = crate::daemon::protocol::encode_frame(&super::Response::Success {
                    id: 1,
                    result: super::ResponseResult::SecurityAudit(audit),
                })
                .unwrap();
                server.send(response.into()).await.unwrap();
            };
            let (answer, ()) = tokio::join!(client.security_audit(), responder);
            if valid {
                let audit = answer.expect("consistent audit must remain readable");
                assert_eq!(audit.total_vulnerabilities, 1);
                assert_eq!(audit.high_severity, 1);
            } else {
                let error =
                    answer.expect_err("inconsistent totals must not become a successful scan");
                assert!(format!("{error:#}").contains("mismatch"), "{error:#}");
            }
        }
    }

    fn stream_pair() -> (
        super::DaemonClient,
        super::Framed<super::UnixStream, super::LengthDelimitedCodec>,
    ) {
        let (client, server) = super::UnixStream::pair().unwrap();
        (
            super::DaemonClient {
                framed: Some(super::Framed::new(
                    client,
                    super::LengthDelimitedCodec::new(),
                )),
                request_id: 1,
            },
            super::Framed::new(server, super::LengthDelimitedCodec::new()),
        )
    }

    fn reply(id: u64) -> Vec<u8> {
        crate::daemon::protocol::encode_frame(&super::Response::Success {
            id,
            result: super::ResponseResult::Ping("pong".to_owned()),
        })
        .unwrap()
    }

    fn sync_stream_pair() -> (super::SyncDaemonClient, super::SyncUnixStream) {
        let (client, server) = super::SyncUnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_millis(100)))
            .unwrap();
        client
            .set_write_timeout(Some(std::time::Duration::from_millis(100)))
            .unwrap();
        server
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        (
            super::SyncDaemonClient {
                stream: Some(client),
                request_id: 1,
            },
            server,
        )
    }

    fn read_sync_request(server: &mut super::SyncUnixStream) -> super::Request {
        let frame = crate::daemon::protocol::read_frame(server).unwrap();
        let (_, payload) = crate::daemon::protocol::split_frame(&frame).unwrap();
        bitcode::deserialize(payload).unwrap()
    }

    #[test]
    fn sync_interrupted_partial_response_requires_reconnect_without_second_request() {
        use std::io::Write as _;
        for prefix_length in [2, 6] {
            let (mut client, mut server) = sync_stream_pair();
            let responder = std::thread::spawn(move || {
                assert!(matches!(
                    read_sync_request(&mut server),
                    super::Request::Ping { id: 1 }
                ));
                let payload = reply(1);
                let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
                frame.extend(payload);
                server.write_all(&frame[..prefix_length]).unwrap();
                crate::daemon::protocol::read_frame(&mut server)
            });
            let interrupted = client.ping().unwrap_err();
            assert!(
                interrupted.to_string().contains("Failed to read response"),
                "{interrupted:#}"
            );
            let second = client.ping().unwrap_err();
            let next_request = responder.join().unwrap();
            assert!(second.to_string().contains("reconnect"), "{second:#}");
            assert_eq!(
                next_request.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        }
    }

    #[test]
    fn sync_invalid_or_uncorrelated_reply_requires_reconnect_without_second_request() {
        for payload in [vec![0xff], reply(999)] {
            let (mut client, mut server) = sync_stream_pair();
            let responder = std::thread::spawn(move || {
                assert!(matches!(
                    read_sync_request(&mut server),
                    super::Request::Ping { id: 1 }
                ));
                crate::daemon::protocol::write_frame(&mut server, &payload).unwrap();
                crate::daemon::protocol::read_frame(&mut server)
            });
            assert!(client.ping().is_err());
            let second = client.ping().unwrap_err();
            let next_request = responder.join().unwrap();
            assert!(second.to_string().contains("reconnect"), "{second:#}");
            assert_eq!(
                next_request.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        }
    }

    #[test]
    fn sync_valid_daemon_error_allows_reuse_and_fresh_connection_returns_pong() {
        let (mut client, mut server) = sync_stream_pair();
        let responder = std::thread::spawn(move || {
            assert!(matches!(
                read_sync_request(&mut server),
                super::Request::Ping { id: 1 }
            ));
            let error = crate::daemon::protocol::encode_frame(&super::Response::Error {
                id: 1,
                code: 42,
                message: "refused".to_owned(),
            })
            .unwrap();
            crate::daemon::protocol::write_frame(&mut server, &error).unwrap();
            for id in [2, 3] {
                assert_eq!(read_sync_request(&mut server).id(), id);
                crate::daemon::protocol::write_frame(&mut server, &reply(id)).unwrap();
            }
        });
        assert_eq!(
            client.ping().unwrap_err().to_string(),
            "Daemon error (42): refused"
        );
        assert_eq!(client.ping().unwrap(), "pong");
        assert_eq!(client.ping().unwrap(), "pong");
        responder.join().unwrap();

        let (mut fresh, mut server) = sync_stream_pair();
        let responder = std::thread::spawn(move || {
            assert!(matches!(
                read_sync_request(&mut server),
                super::Request::Ping { id: 1 }
            ));
            crate::daemon::protocol::write_frame(&mut server, &reply(1)).unwrap();
        });
        assert_eq!(fresh.ping().unwrap(), "pong");
        responder.join().unwrap();
    }

    async fn refuses_interrupted_stream(client: &mut super::DaemonClient) {
        let err = tokio::time::timeout(std::time::Duration::from_secs(1), client.ping())
            .await
            .unwrap()
            .unwrap_err();
        assert!(err.to_string().contains("reconnect"), "{err:#}");
    }

    #[tokio::test(start_paused = true)]
    async fn interrupted_stream_read_timeout_refuses_late_response_reuse() {
        use super::{SinkExt, StreamExt};
        let (mut client, mut server) = stream_pair();
        {
            let call = client.call(super::Request::Ping { id: 100 });
            tokio::pin!(call);
            tokio::select! {
                received = server.next() => { received.unwrap().unwrap(); }
                result = &mut call => panic!("request completed before its reply: {result:?}"),
            }
            tokio::time::advance(super::REQUEST_TIMEOUT).await;
            assert!(
                call.await
                    .unwrap_err()
                    .to_string()
                    .contains("Timed out waiting")
            );
        }
        let _late_delivery = server.send(reply(100).into()).await;
        refuses_interrupted_stream(&mut client).await;
    }

    #[tokio::test(start_paused = true)]
    async fn interrupted_stream_cancelled_read_requires_fresh_connection() {
        use super::{SinkExt, StreamExt};
        let (mut client, mut server) = stream_pair();
        {
            let call = client.call(super::Request::Ping { id: 100 });
            tokio::pin!(call);
            tokio::select! {
                received = server.next() => { received.unwrap().unwrap(); }
                result = &mut call => panic!("request completed before cancellation: {result:?}"),
            }
        }
        let _late_delivery = server.send(reply(100).into()).await;
        refuses_interrupted_stream(&mut client).await;
        let (mut fresh, mut server) = stream_pair();
        let responder = async move {
            server.next().await.unwrap().unwrap();
            server.send(reply(1).into()).await.unwrap();
        };
        let (answer, ()) = tokio::join!(fresh.ping(), responder);
        assert_eq!(answer.unwrap(), "pong");
    }

    #[tokio::test(start_paused = true)]
    async fn interrupted_stream_send_timeout_refuses_reuse() {
        let (mut client, _server) = stream_pair();
        let request = super::Request::Search {
            id: 100,
            query: "x".repeat(super::MAX_FRAME_SIZE / 2),
            limit: None,
        };
        let err = client.call(request).await.unwrap_err();
        assert!(err.to_string().contains("Timed out sending"), "{err:#}");
        refuses_interrupted_stream(&mut client).await;
    }

    #[tokio::test(start_paused = true)]
    async fn slow_send_uses_part_of_the_reply_timeout() {
        use super::StreamExt;
        let (mut client, mut server) = stream_pair();
        let mut call = Box::pin(client.call(super::Request::Search {
            id: 100,
            query: "x".repeat(super::MAX_FRAME_SIZE / 2),
            limit: None,
        }));
        assert!(futures::poll!(&mut call).is_pending());
        tokio::time::advance(super::REQUEST_TIMEOUT / 2).await;
        tokio::time::resume();
        tokio::select! {
            received = server.next() => { received.unwrap().unwrap(); }
            result = &mut call => panic!("request completed before its reply: {result:?}"),
        }
        tokio::time::pause();
        tokio::time::advance(super::REQUEST_TIMEOUT / 2).await;
        let error = tokio::time::timeout(std::time::Duration::from_secs(1), call)
            .await
            .expect("the reply should have timed out with the original request")
            .unwrap_err();
        assert!(error.to_string().contains("Timed out waiting"), "{error:#}");
    }

    #[tokio::test(start_paused = true)]
    async fn interrupted_stream_cancelled_partial_send_refuses_reuse() {
        let (mut client, server) = stream_pair();
        {
            let mut call = Box::pin(client.call(super::Request::Search {
                id: 100,
                query: "x".repeat(super::MAX_FRAME_SIZE / 2),
                limit: None,
            }));
            tokio::select! {
                ready = server.get_ref().readable() => { ready.unwrap(); }
                result = &mut call => panic!("request completed before partial-send cancellation: {result:?}"),
            }
        }
        let mut prefix = [0_u8; 64];
        assert!(server.get_ref().try_read(&mut prefix).unwrap() > 0);
        refuses_interrupted_stream(&mut client).await;
    }

    #[tokio::test(start_paused = true)]
    async fn interrupted_stream_invalid_or_missing_reply_refuses_reuse() {
        use super::{SinkExt, StreamExt};
        for malformed in [Some(vec![0xff]), Some(reply(999)), None] {
            let (mut client, mut server) = stream_pair();
            let responder = async move {
                server.next().await.unwrap().unwrap();
                if let Some(bytes) = malformed {
                    server.send(bytes.into()).await.unwrap();
                }
            };
            let (answer, ()) = tokio::join!(client.ping(), responder);
            assert!(answer.is_err());
            refuses_interrupted_stream(&mut client).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn interrupted_stream_valid_daemon_error_and_success_allow_reuse() {
        use super::{SinkExt, StreamExt};
        let (mut client, mut server) = stream_pair();
        let responder = async move {
            server.next().await.unwrap().unwrap();
            let error = crate::daemon::protocol::encode_frame(&super::Response::Error {
                id: 1,
                code: 42,
                message: "refused".to_owned(),
            })
            .unwrap();
            server.send(error.into()).await.unwrap();
            for id in [2, 3] {
                server.next().await.unwrap().unwrap();
                server.send(reply(id).into()).await.unwrap();
            }
        };
        let operations = async {
            assert!(
                client
                    .ping()
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("Daemon error (42)")
            );
            assert_eq!(client.ping().await.unwrap(), "pong");
            assert_eq!(client.ping().await.unwrap(), "pong");
        };
        tokio::join!(operations, responder);
    }

    #[tokio::test(start_paused = true)]
    async fn interrupted_stream_unpolled_call_keeps_connection_usable() {
        use super::{SinkExt, StreamExt};
        let (mut client, mut server) = stream_pair();
        drop(client.call(super::Request::Ping { id: 100 }));
        let responder = async move {
            server.next().await.unwrap().unwrap();
            server.send(reply(1).into()).await.unwrap();
        };
        let (answer, ()) = tokio::join!(client.ping(), responder);
        assert_eq!(answer.unwrap(), "pong");
    }

    #[test]
    fn daemon_disable_values_are_case_insensitive_and_explicit() {
        for value in ["1", "true", "TRUE", "True", " yes ", "ON"] {
            assert!(
                is_truthy_env_value(value),
                "{value:?} should disable daemon use"
            );
        }
        for value in ["", "0", "false", "no", "off", "enabled"] {
            assert!(
                !is_truthy_env_value(value),
                "{value:?} should not disable daemon use"
            );
        }
    }

    #[serial_test::serial]
    #[test]
    fn wait_for_daemon_ready_honors_socket_path_and_returns_immediately() {
        use std::io::{Read, Write};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        use std::time::Duration;

        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("restrict socket dir");
        let missing = dir.path().join("missing.sock");
        assert!(!super::wait_for_daemon_ready(
            &missing,
            2,
            Duration::from_millis(1)
        ));

        let socket_path = dir.path().join("ready.sock");
        let listener = UnixListener::bind(&socket_path).expect("bind unix socket");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).expect("read frame len");
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut req_buf = vec![0u8; len];
            stream.read_exact(&mut req_buf).expect("read request");
            let payload = reply(1);
            let resp_len = u32::try_from(payload.len()).expect("frame fits u32");
            stream
                .write_all(&resp_len.to_be_bytes())
                .expect("write resp len");
            stream.write_all(&payload).expect("write resp payload");
        });

        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None::<&str>),
                ("OMG_DISABLE_DAEMON", None::<&str>),
            ],
            || {
                assert!(super::wait_for_daemon_ready(
                    &socket_path,
                    2,
                    Duration::from_millis(50)
                ));
            },
        );
        server.join().expect("server thread");
    }

    #[test]
    fn verify_daemon_peer_uid_rejects_mismatch_and_io_error() {
        assert!(super::verify_daemon_peer_uid(Ok(1000), 1000).is_ok());

        let mismatch = super::verify_daemon_peer_uid(Ok(1001), 1000).unwrap_err();
        assert!(
            mismatch
                .to_string()
                .contains("unexpected UID 1001 (expected 1000)"),
            "{mismatch:#}"
        );

        let io_err = super::verify_daemon_peer_uid(
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            1000,
        )
        .unwrap_err();
        assert!(
            io_err
                .to_string()
                .contains("Failed to verify daemon peer credentials"),
            "{io_err:#}"
        );
    }

    #[test]
    fn sync_stream_peer_uid_reads_current_euid() {
        let (client, _server) = super::SyncUnixStream::pair().expect("unix stream pair");
        let uid = super::sync_stream_peer_uid(&client).expect("SO_PEERCRED / getpeereid");
        assert_eq!(uid, nix::unistd::geteuid().as_raw());
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn probe_socket_ignores_omg_disable_daemon() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("restrict socket dir");
        let socket_path = dir.path().join("legacy.sock");
        let _listener = tokio::net::UnixListener::bind(&socket_path).expect("bind unix socket");

        let previous = std::env::var_os("OMG_DISABLE_DAEMON");
        // SAFETY: serialized by #[serial_test::serial]; restored before return.
        #[expect(unsafe_code, reason = "serialized test toggles OMG_DISABLE_DAEMON")]
        unsafe {
            std::env::set_var("OMG_DISABLE_DAEMON", "1");
        }
        let disabled_err = super::DaemonClient::connect_to(socket_path.clone()).await;
        let probe_ok = super::DaemonClient::probe_socket(socket_path).await;
        #[expect(unsafe_code, reason = "serialized test restores OMG_DISABLE_DAEMON")]
        unsafe {
            match previous {
                Some(val) => std::env::set_var("OMG_DISABLE_DAEMON", val),
                None => std::env::remove_var("OMG_DISABLE_DAEMON"),
            }
        }

        assert!(disabled_err.is_err());
        assert!(probe_ok.is_ok());
    }

    #[test]
    fn wait_for_daemon_ready_handles_zero_attempts_and_zero_budget() {
        let dir = tempfile::tempdir().expect("temp dir");
        let sock = dir.path().join("absent.sock");
        assert!(!super::wait_for_daemon_ready(
            &sock,
            0,
            std::time::Duration::from_millis(1)
        ));
        assert!(!super::wait_for_daemon_ready(
            &sock,
            2,
            std::time::Duration::ZERO
        ));
    }

    #[serial_test::serial]
    #[test]
    fn wait_for_daemon_ready_short_circuits_when_daemon_disabled() {
        let dir = tempfile::tempdir().expect("temp dir");
        let sock = dir.path().join("disabled.sock");
        temp_env::with_var("OMG_DISABLE_DAEMON", Some("1"), || {
            let start = std::time::Instant::now();
            assert!(!super::wait_for_daemon_ready(
                &sock,
                5,
                std::time::Duration::from_secs(10),
            ));
            assert!(
                start.elapsed() < std::time::Duration::from_secs(1),
                "wait_for_daemon_ready must not sleep when daemon is disabled"
            );
        });
    }

    #[tokio::test]
    async fn daemon_client_search_suggest_and_metrics_roundtrip() {
        use super::{SinkExt, StreamExt};

        let (mut client, mut server) = stream_pair();
        let responder = async move {
            let expected = [
                super::ResponseResult::Search(super::SearchResult {
                    packages: vec![],
                    total: 0,
                }),
                super::ResponseResult::Suggest(vec!["ripgrep".to_string()]),
                super::ResponseResult::Metrics(crate::daemon::protocol::MetricsSnapshot {
                    requests_total: 3,
                    requests_failed: 0,
                    rate_limit_hits: 0,
                    validation_failures: 0,
                    active_connections: 1,
                    security_audit_requests: 0,
                    bytes_received: 10,
                    bytes_sent: 10,
                    cache_hits: 0,
                    cache_misses: 0,
                    search_requests: 1,
                    info_requests: 0,
                    status_requests: 0,
                }),
                super::ResponseResult::Ping("wrong".to_string()),
                super::ResponseResult::IndexRefreshed { packages: 42 },
            ];
            for (index, result) in expected.into_iter().enumerate() {
                let frame = server.next().await.expect("frame").expect("bytes");
                let (_, payload) = crate::daemon::protocol::split_frame(&frame).expect("split");
                let _request: super::Request = bitcode::deserialize(payload).expect("deserialize");
                let response = crate::daemon::protocol::encode_frame(&super::Response::Success {
                    id: (index as u64) + 1,
                    result,
                })
                .expect("encode");
                server.send(response.into()).await.expect("send");
            }
        };

        let requester = async move {
            let search = client.search("ripgrep", Some(5)).await.expect("search");
            assert_eq!(search.total, 0);
            let suggestions = client.suggest("rg", Some(5)).await.expect("suggest");
            assert_eq!(suggestions, vec!["ripgrep"]);
            let metrics = client.metrics().await.expect("metrics");
            assert_eq!(metrics.requests_total, 3);
            assert!(client.metrics().await.is_err());
            assert_eq!(client.refresh_index().await.expect("refresh"), 42);
        };

        tokio::join!(requester, responder);
    }

    #[test]
    fn wait_for_socket_ready_and_peer_cred_error_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(!super::wait_for_daemon_ready(
            &dir.path().join("missing.sock"),
            2,
            std::time::Duration::ZERO,
        ));
        #[cfg(target_os = "linux")]
        {
            assert!(super::parse_peer_cred_result(-1, 0, 0).is_err());
            assert!(super::parse_peer_cred_result(0, 0, 0).is_err());
            assert_eq!(
                super::parse_peer_cred_result(
                    0,
                    std::mem::size_of::<nix::libc::ucred>() as nix::libc::socklen_t,
                    1000,
                )
                .expect("valid cred"),
                1000
            );
        }
    }
}
