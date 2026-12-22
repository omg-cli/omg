//! Daemon server implementation with Unix socket IPC
//!
//! Uses `LengthDelimitedCodec` and bitcode for maximum IPC performance.

use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use futures::sink::SinkExt;
use futures::stream::StreamExt;
use governor::{Quota, RateLimiter};
use tokio::net::UnixListener;
use tokio_util::codec::{FramedWrite, LengthDelimitedCodec};
use tokio_util::sync::CancellationToken;

use super::handlers::{DaemonState, handle_request};
use super::protocol::{Request, Response, error_codes};
use crate::core::metrics::GLOBAL_METRICS;
use crate::core::security::{AuditEventType, AuditSeverity, audit_log_nonblocking};

/// Request handling timeout (30 seconds should be sufficient for most operations)
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Status refresh interval (5 minutes)
const STATUS_REFRESH_INTERVAL: Duration = Duration::from_mins(5);

/// Memory cleanup interval (30 minutes) - matches mmap TTL
const MEMORY_CLEANUP_INTERVAL: Duration = Duration::from_mins(30);

/// Socket health check interval (60 seconds) - detect deleted socket files
const SOCKET_HEALTH_CHECK_INTERVAL: Duration = Duration::from_mins(1);

/// Close clients that hold a connection without sending a complete frame.
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_mins(1);

/// Bound response writes so a local client that stops reading cannot retain a
/// connection permit indefinitely.
const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-connection rate limit (requests per second)
const CLIENT_RATE_LIMIT_HZ: u32 = 50;
/// Per-connection burst size
const CLIENT_BURST_SIZE: u32 = 100;

/// Upper bound on concurrently served client connections. Each connection
/// holds framed buffers and a rate limiter; without a cap a local client can
/// exhaust memory/file descriptors before the accept-loop EMFILE backoff
/// ever triggers.
const MAX_CONCURRENT_CONNECTIONS: usize = 128;

#[derive(Debug, PartialEq, Eq)]
enum BackgroundEvent {
    Shutdown,
    Maintenance,
    SocketHealth,
}

/// Own the worker's deadlines independently of the work performed at each tick.
struct BackgroundSchedule {
    maintenance: tokio::time::Interval,
    socket_health: tokio::time::Interval,
}

impl BackgroundSchedule {
    fn new() -> Self {
        let now = tokio::time::Instant::now();
        let mut maintenance =
            tokio::time::interval_at(now + STATUS_REFRESH_INTERVAL, STATUS_REFRESH_INTERVAL);
        maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut socket_health = tokio::time::interval_at(
            now + SOCKET_HEALTH_CHECK_INTERVAL,
            SOCKET_HEALTH_CHECK_INTERVAL,
        );
        socket_health.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self {
            maintenance,
            socket_health,
        }
    }

    async fn next(&mut self, shutdown: &CancellationToken) -> BackgroundEvent {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => BackgroundEvent::Shutdown,
            // Interval ticks retain their deadlines when another branch wins.
            _ = self.maintenance.tick() => BackgroundEvent::Maintenance,
            _ = self.socket_health.tick() => BackgroundEvent::SocketHealth,
        }
    }
}

async fn wait_for_termination_signal() -> Result<()> {
    let mut signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    signal
        .recv()
        .await
        .context("SIGTERM listener closed unexpectedly")?;
    Ok(())
}

fn fast_status_path_for_socket(socket_path: &std::path::Path) -> Result<PathBuf> {
    let status_path = socket_path.with_file_name("omg.status");
    anyhow::ensure!(
        status_path != socket_path,
        "Fast-status path {} collides with daemon socket path",
        status_path.display()
    );
    Ok(status_path)
}

/// Run the daemon server
pub async fn run(
    listener: UnixListener,
    state: Arc<DaemonState>,
    socket_path: PathBuf,
) -> Result<()> {
    crate::core::security::audit::init_audit_logger_in(&state.audit_log_path)?;
    let fast_status_path = fast_status_path_for_socket(&socket_path)?;
    run_with_status_path(listener, state, socket_path, fast_status_path).await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SocketIdentity {
    dev: u64,
    ino: u64,
}

fn socket_identity(path: &std::path::Path) -> std::io::Result<Option<SocketIdentity>> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => Ok(Some(SocketIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        })),
        Ok(_) => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Verify kernel-attested `SO_PEERCRED` peer UID against the daemon's own UID
/// (`unix(7)` / `SO_PEERCRED`).
fn verify_peer_uid(peer_uid: std::io::Result<u32>, expected_uid: u32) -> Result<()> {
    match peer_uid {
        Ok(uid) if uid == expected_uid => Ok(()),
        Ok(uid) => anyhow::bail!(
            "Refusing daemon socket connection from unexpected UID {uid} (expected {expected_uid})"
        ),
        Err(error) => Err(error).context("Failed to verify daemon socket peer credentials"),
    }
}

fn accept_peer_authorized(peer_uid: std::io::Result<u32>, expected_uid: u32) -> bool {
    match verify_peer_uid(peer_uid, expected_uid) {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!("{error:#}");
            false
        }
    }
}

fn evaluate_socket_health(
    socket_path: &std::path::Path,
    expected: SocketIdentity,
    outcome: std::result::Result<std::io::Result<Option<SocketIdentity>>, tokio::task::JoinError>,
) -> bool {
    match outcome {
        Ok(Ok(Some(current))) => current == expected,
        Ok(Ok(None)) => false,
        Ok(Err(error)) => {
            let display_path = socket_path.display();
            tracing::warn!(
                %error,
                path = %display_path,
                "Failed to inspect daemon socket during health check"
            );
            false
        }
        Err(error) => {
            tracing::error!(%error, "Socket health inspection task panicked");
            false
        }
    }
}

fn persist_status_if_current(
    state: &DaemonState,
    index: &Arc<super::index::PackageIndex>,
    cache_gen: u64,
    res_arc: &Arc<super::protocol::StatusResult>,
) {
    let updated = state.with_current_index_at(index, cache_gen, || {
        state.cache.update_status(Arc::clone(res_arc));
    });
    if updated {
        state.with_current_disk_cache_at(index, cache_gen, || {
            if let Err(error) = state.persistent.set_status(res_arc) {
                tracing::warn!("Failed to persist status cache: {error}");
            }
        });
    }
}

fn log_status_persist_join(outcome: std::result::Result<(), tokio::task::JoinError>) {
    if let Err(error) = outcome {
        tracing::error!("Status persistence task panicked: {error}");
    }
}

/// Compute `(request_deadline, handler_deadline)` within one combined timeout
/// budget, reserving a bounded flush window (`min(1s, write_cap)`) so a timed-out
/// request can still deliver its error envelope before `request_deadline`.
fn request_timeout_budget(
    started_at: tokio::time::Instant,
    total: Duration,
    write_cap: Duration,
) -> (tokio::time::Instant, tokio::time::Instant) {
    let request_deadline = started_at + total;
    let handler_grace = Duration::from_secs(1).min(write_cap).min(total);
    let handler_deadline = request_deadline
        .checked_sub(handler_grace)
        .unwrap_or(started_at);
    (request_deadline, handler_deadline)
}

async fn write_fast_status_async(
    status: crate::core::fast_status::FastStatus,
    path: PathBuf,
    state: Arc<DaemonState>,
    index: Arc<super::index::PackageIndex>,
    cache_gen: u64,
) -> Result<bool> {
    let published = tokio::task::spawn_blocking(move || {
        let mut result = Ok(());
        let published = state.with_current_disk_cache_at(&index, cache_gen, || {
            result = status.write_to_file(state.remember_fast_status_path(path));
        });
        result.map(|()| published)
    })
    .await
    .context("Fast-status writer panicked")??;
    Ok(published)
}

fn validate_signal_result(result: std::io::Result<()>, signal: &str) -> Result<()> {
    result.with_context(|| format!("Failed to listen for {signal}"))
}

fn daemon_shutdown_result(internal_failure: Option<String>) -> Result<()> {
    match internal_failure {
        Some(failure) => anyhow::bail!(failure),
        None => Ok(()),
    }
}

/// Common queries pre-warmed into the search cache on startup and maintenance.
/// Empty queries are short-circuited in `handle_request` and never read from cache.
const PREWARM_SEARCH_QUERIES: &[&str] = &["linux", "python", "node", "firefox", "git"];

/// Pre-compute caches for instant first queries.
///
/// Independent of status publication while the daemon is active:
/// a failed scan must not prevent cache warming. Shutdown stops new work.
async fn prewarm_caches(state: &Arc<DaemonState>, shutdown: &CancellationToken) {
    if shutdown.is_cancelled() {
        return;
    }
    // Pre-compute explicit package list for instant first query.
    // The state owns the backend choice so isolated daemons never
    // fall through to a host package database.
    if state.caches_explicit_packages() {
        let explicit_index = state.index_snapshot();
        let explicit_cache_gen = state.cache_generation();
        match state.explicit_packages().await {
            Ok(packages) => {
                state.with_current_index_at(&explicit_index, explicit_cache_gen, || {
                    state.cache.update_explicit(packages);
                });
                tracing::debug!("Pre-warmed explicit package cache");
            }
            Err(error) => {
                tracing::warn!("Failed to pre-warm explicit package cache: {error}");
            }
        }
    }

    let index = state.index_snapshot();
    let cache_gen = state.cache_generation();
    for query in PREWARM_SEARCH_QUERIES {
        if shutdown.is_cancelled() {
            return;
        }
        let results =
            match super::handlers::search_index_blocking(Arc::clone(&index), query.to_string())
                .await
            {
                Ok(results) => Arc::new(results),
                Err(error) => {
                    tracing::warn!("Search cache pre-warm failed: {error}");
                    return;
                }
            };
        if !state.with_current_index_at(&index, cache_gen, || {
            state.cache.insert_arc(query.to_string(), results);
        }) {
            return;
        }
    }
}

async fn run_with_status_path(
    listener: UnixListener,
    state: Arc<DaemonState>,
    socket_path: PathBuf,
    fast_status_path: PathBuf,
) -> Result<()> {
    state.remember_fast_status_path(fast_status_path.clone());
    let socket_path_for_id = socket_path.clone();
    let expected_socket_id =
        tokio::task::spawn_blocking(move || socket_identity(&socket_path_for_id))
            .await
            .context("Socket identity inspection task panicked")?
            .with_context(|| format!("Failed to inspect daemon socket {}", socket_path.display()))?
            .with_context(|| {
                format!(
                    "Daemon socket {} is missing or not a Unix socket",
                    socket_path.display()
                )
            })?;
    let shutdown_token = CancellationToken::new();
    let _cancel_on_drop = shutdown_token.clone().drop_guard();
    let mut workers = tokio::task::JoinSet::new();
    let mut connections = tokio::task::JoinSet::new();
    let (internal_failure_tx, mut internal_failure_rx) =
        tokio::sync::mpsc::unbounded_channel::<String>();

    // Budget for concurrent client connections; permits are released when a
    // connection task ends.
    let connection_permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

    let state_worker = Arc::clone(&state);
    let worker_token = shutdown_token.child_token();
    // Clone the parent token so the health check can trigger a full shutdown
    let shutdown_trigger = shutdown_token.clone();
    let health_failure_tx = internal_failure_tx.clone();

    workers.spawn(async move {
        tracing::info!("Background status worker started");

        async fn refresh_status(
            state: &Arc<DaemonState>,
            fast_status_path: &std::path::Path,
            shutdown: &CancellationToken,
        ) {
            if shutdown.is_cancelled() {
                return;
            }
            let index = state.index_snapshot();
            let cache_gen = state.cache_generation();
            let data_dir = state.runtime_data_dir.clone();
            let versions = match tokio::task::spawn_blocking(move || {
                match crate::cli::runtimes::active_versions_in(&data_dir) {
                    Ok(versions) => versions,
                    Err(error) => {
                        tracing::warn!("Failed to resolve active runtime versions: {error}");
                        Vec::new()
                    }
                }
            })
            .await
            {
                Ok(versions) => versions,
                Err(error) => {
                    tracing::error!("Runtime status task panicked: {error}");
                    return;
                }
            };
            let rpm_catalog = state.uses_rpm_catalog();
            #[cfg(feature = "fedora")]
            let rpm_observation = if rpm_catalog {
                match state.observe_status_rpm_catalog().await {
                    Ok(observation) => Some(observation),
                    Err(error) => {
                        tracing::warn!("Cannot observe RPM inventory before status refresh: {error:#}");
                        return;
                    }
                }
            } else {
                None
            };
            // Fedora's status API reads maintenance counts live. The worker
            // only needs current installed counts to bind advisory coverage.
            let status = state.package_manager.get_status(rpm_catalog).await;
            state
                .runtime_versions
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone_from(&versions);

            let (total, explicit, orphans, updates) = match status {
                Ok(status) => status,
                Err(error) => {
                    tracing::warn!("Failed to refresh package status: {error}");
                    return;
                }
            };
            if !rpm_catalog {
                let fast_status =
                    crate::core::fast_status::FastStatus::new(total, explicit, orphans, updates);
                match write_fast_status_async(
                    fast_status,
                    fast_status_path.to_path_buf(),
                    Arc::clone(state),
                    Arc::clone(&index),
                    cache_gen,
                )
                .await
                {
                    Ok(false) => return,
                    Ok(true) => {}
                    Err(error) => tracing::warn!("Failed to write fast status file: {error}"),
                }
            }

            // Isolated fixtures must explicitly configure their advisory
            // source before enabling unsolicited background network work.
            if !state.background_security_scans || shutdown.is_cancelled() {
                return;
            }
            let previous_vulns = state
                .cache
                .get_status()
                .and_then(|status| status.scanned_vulnerability_summary());
            let scan = tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::debug!("Cancelled background security refresh during shutdown");
                    return;
                }
                result = state.scan_security() => result.and_then(super::status_policy::reported_vulnerability_counts),
            };
            if let Err(error) = &scan {
                tracing::warn!("Vulnerability scan failed during status refresh: {error}");
            }
            let Some(vuln_count) =
                super::status_policy::vulnerability_count_from_scan(&scan, previous_vulns)
            else {
                tracing::warn!("No prior vulnerability count; not publishing a zero-vuln status");
                return;
            };
            let mut res = super::status_policy::status_snapshot(
                total,
                explicit,
                orphans,
                updates,
                versions,
                Some(vuln_count),
            )
            .0;
            if scan.is_err() {
                res.invalidate_security_scope();
            }
            let res_arc = Arc::new(res);
            #[cfg(feature = "fedora")]
            if let Some(observation) = rpm_observation {
                state
                    .publish_observed_status(&index, cache_gen, res_arc, observation)
                    .await;
                return;
            }
            // Update in-memory status under `index` read lock, then persist to
            // disk under `disk_cache_lock` on the blocking pool so `index`
            // RwLock is never held across `fsync` (Tokio docs: spawn_blocking).
            let state_persist = Arc::clone(state);
            log_status_persist_join(
                tokio::task::spawn_blocking(move || {
                    persist_status_if_current(&state_persist, &index, cache_gen, &res_arc);
                })
                .await,
            );
        }

        async fn maintain(
            state: &Arc<DaemonState>,
            fast_status_path: &std::path::Path,
            shutdown: &CancellationToken,
        ) {
            refresh_status(state, fast_status_path, shutdown).await;
            prewarm_caches(state, shutdown).await;
        }

        let mut last_cleanup = tokio::time::Instant::now();
        let mut schedule = BackgroundSchedule::new();
        let mut maintenance = Box::pin(maintain(&state_worker, &fast_status_path, &worker_token));
        let mut maintenance_running = true;

        loop {
            tokio::select! {
            biased;
            event = schedule.next(&worker_token) => match event {
                BackgroundEvent::Shutdown => {
                    tracing::info!("Background worker shutting down");
                    break;
                }
                BackgroundEvent::Maintenance => {
                    if !maintenance_running {
                        maintenance.set(maintain(&state_worker, &fast_status_path, &worker_token));
                        maintenance_running = true;
                    }
                }
                BackgroundEvent::SocketHealth => {
                    // Inspect `(dev, ino)` on the blocking pool (Tokio docs:
                    // avoid blocking `stat(2)` on async worker threads) so both
                    // unlinked and replaced socket nodes trigger shutdown.
                    let path = socket_path.clone();
                    let outcome =
                        tokio::task::spawn_blocking(move || socket_identity(&path)).await;
                    if !evaluate_socket_health(&socket_path, expected_socket_id, outcome) {
                        let failure = format!(
                            "Daemon socket {} was removed externally or replaced",
                            socket_path.display()
                        );
                        tracing::error!("{failure}; initiating shutdown");
                        let _ = health_failure_tx.send(failure);
                        // Cancel the parent shutdown token to stop the accept loop.
                        shutdown_trigger.cancel();
                        break;
                    }
                }
            },
            () = &mut maintenance, if maintenance_running => {
                maintenance_running = false;
                tracing::debug!("Status cache refreshed");
                if last_cleanup.elapsed() >= MEMORY_CLEANUP_INTERVAL {
                    #[cfg(any(feature = "debian", feature = "debian-pure"))]
                    crate::package_managers::debian_db::cleanup_expired_mmaps();
                    last_cleanup = tokio::time::Instant::now();
                }
            }
            }
        }
    });

    drop(internal_failure_tx);

    tracing::info!("Daemon ready, binary IPC enabled");

    // Register signal listeners once. Recreating them after every accepted
    // connection leaves gaps where process signals can be lost.
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let termination_signal = wait_for_termination_signal();
    tokio::pin!(termination_signal);

    let mut internal_failure = None;
    let intake_result: Result<()> = async {
    loop {
        tokio::select! {
            // biased: always check shutdown signal first to avoid accepting
            // new connections after shutdown was requested
            biased;

            Some(failure) = internal_failure_rx.recv() => {
                internal_failure = Some(failure);
                shutdown_token.cancel();
                break;
            }

            result = &mut ctrl_c => {
                validate_signal_result(result, "SIGINT")?;
                tracing::info!("Interrupt signal received, cleaning up...");
                shutdown_token.cancel();
                break;
            }

            result = &mut termination_signal => {
                result.context("Failed to listen for SIGTERM")?;
                tracing::info!("Termination signal received, cleaning up...");
                shutdown_token.cancel();
                break;
            }

            () = shutdown_token.cancelled() => {
                tracing::info!("Shutdown triggered by health monitor, cleaning up...");
                break;
            }

            Some(result) = workers.join_next() => {
                if let Err(error) = result {
                    state.inc_background_worker_failures();
                    internal_failure = Some(format!("Background status worker failed: {error}"));
                } else if !shutdown_token.is_cancelled() {
                    internal_failure = Some("Background status worker stopped unexpectedly".into());
                }
                break;
            }

            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    tracing::error!("Client task failed: {error}");
                }
            }

            result = listener.accept() => {
                let (stream, _addr) = match result {
                    Ok(conn) => conn,
                    Err(e) => {
                        // Classify the error: transient errors should not kill the server
                        let raw_os_error = e.raw_os_error();
                        match e.kind() {
                            // Transient: client disconnected before accept completed, or signal
                            std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::Interrupted => {
                                tracing::warn!("Transient accept error (continuing): {e}");
                                continue;
                            }
                            _ if raw_os_error == Some(24) || raw_os_error == Some(23) => {
                                // EMFILE (24) = per-process fd limit, ENFILE (23) = system-wide
                                tracing::error!(
                                    "File descriptor limit reached (errno {}), backing off: {e}",
                                    raw_os_error.unwrap_or(0)
                                );
                                tokio::time::sleep(Duration::from_millis(100)).await;
                                continue;
                            }
                            _ => {
                                // Truly fatal: propagate to shut down the server
                                return Err(e.into());
                            }
                        }
                    }
                };
                let _ = accept_and_spawn_client(
                    stream,
                    nix::unistd::getuid().as_raw(),
                    &state,
                    &shutdown_token,
                    &connection_permits,
                    &mut connections,
                );
            }
        }
    }

    Ok(())
    }.await;
    drop(listener);
    let shutdown_result = drain_daemon_tasks(
        &shutdown_token,
        &mut workers,
        &mut connections,
        Duration::from_secs(30),
    )
    .await;
    let native_result = state.drain_native_backends(Duration::from_secs(30)).await;
    let audit_result = crate::core::security::audit::drain_audit_queue().await;
    if intake_result.is_err()
        && let Err(error) = &shutdown_result
    {
        tracing::error!("Additional daemon shutdown failure: {error:#}");
    }
    if (intake_result.is_err() || shutdown_result.is_err())
        && let Err(error) = &native_result
    {
        tracing::error!("Additional native backend drain failure: {error:#}");
    }
    if (intake_result.is_err() || shutdown_result.is_err() || native_result.is_err())
        && let Err(error) = &audit_result
    {
        tracing::error!("Additional audit drain failure: {error:#}");
    }
    intake_result?;
    shutdown_result?;
    native_result?;
    audit_result?;
    if internal_failure.is_none() {
        internal_failure = internal_failure_rx.try_recv().ok();
    }
    daemon_shutdown_result(internal_failure)
}

fn accept_and_spawn_client(
    stream: tokio::net::UnixStream,
    expected_uid: u32,
    state: &Arc<DaemonState>,
    shutdown_token: &CancellationToken,
    connection_permits: &Arc<tokio::sync::Semaphore>,
    connections: &mut tokio::task::JoinSet<()>,
) -> bool {
    if !accept_peer_authorized(stream.peer_cred().map(|cred| cred.uid()), expected_uid) {
        return false;
    }
    let state = Arc::clone(state);
    let client_token = shutdown_token.child_token();

    // Acquire before spawning so the number of live connection
    // tasks stays bounded; on saturation, refuse the connection
    // (dropping the stream closes the socket).
    let Ok(permit) = Arc::clone(connection_permits).try_acquire_owned() else {
        tracing::warn!(
            "Connection limit of {MAX_CONCURRENT_CONNECTIONS} reached; refusing new client"
        );
        return false;
    };

    connections.spawn(async move {
        // Held until the task completes; Drop releases the permit.
        let _permit = permit;
        if let Err(error) = handle_client(stream, state, client_token).await {
            tracing::error!("Client error: {error}");
        }
    });
    true
}

async fn drain_daemon_tasks(
    cancellation: &CancellationToken,
    workers: &mut tokio::task::JoinSet<()>,
    connections: &mut tokio::task::JoinSet<()>,
    deadline: Duration,
) -> Result<()> {
    cancellation.cancel();
    let drained = tokio::time::timeout(deadline, async {
        let mut failure = None;
        while let Some(result) = workers.join_next().await {
            if let Err(error) = result {
                tracing::error!(%error, "Daemon background worker failed during shutdown");
                if failure.is_none() {
                    failure = Some(error);
                }
            }
        }
        while let Some(result) = connections.join_next().await {
            if let Err(error) = result {
                tracing::error!(%error, "Daemon connection task failed during shutdown");
                if failure.is_none() {
                    failure = Some(error);
                }
            }
        }
        match failure {
            Some(error) => {
                Err(anyhow::anyhow!(error).context("Daemon task failed during shutdown"))
            }
            None => Ok(()),
        }
    })
    .await;
    if let Ok(result) = drained {
        result
    } else {
        workers.shutdown().await;
        connections.shutdown().await;
        anyhow::bail!(
            "Daemon shutdown exceeded its deadline; nested blocking work may still be running"
        )
    }
}

/// Maximum request size to prevent `DoS` attacks. This also bounds the sole
/// `String` in every `Request` variant: bitcode consumes its bytes directly
/// from the frame before copying them into the decoded value.
/// <https://github.com/SoftbearStudios/bitcode/blob/f41da053c08178189aaee8c62f4c6e738add6eda/src/str.rs>
const MAX_REQUEST_SIZE: usize = 1024 * 1024;

/// Maximum encoded response size (8 MiB). Deliberately distinct from
/// [`MAX_REQUEST_SIZE`] (1 MiB): the two directions carry very different
/// payloads. Requests are small queries, so 1 MiB is a generous cap that
/// also bounds the DoS surface of request parsing; responses may carry up
/// to the daemon's 1000-entry search/audit limits with full descriptions
/// (broad `DebianSearch` or `SecurityAudit` results), which realistically
/// exceeds 1 MiB on large installs.
///
/// The budget sits strictly below the transport ceiling
/// `protocol::MAX_FRAME_SIZE` (10 MiB) that every client-side reader accepts
/// (`read_frame` and the client `Framed` codec). The daemon write codec uses
/// this same budget so an encoded frame can actually leave the socket;
/// inbound frames stay capped at [`MAX_REQUEST_SIZE`]. Responses that overflow
/// it are turned into an explicit `RESPONSE_TOO_LARGE` error by
/// [`encode_bounded_response`], never mapped to `INTERNAL_ERROR`.
const MAX_RESPONSE_SIZE: usize = 8 * 1024 * 1024;

// Guard against a future edit raising the response budget past what the
// transport framing and every client-side reader will accept.
const _: () = assert!(MAX_RESPONSE_SIZE < crate::daemon::protocol::MAX_FRAME_SIZE);

/// RAII guard for tracking active connections
struct ConnectionGuard;

impl ConnectionGuard {
    fn new() -> Self {
        GLOBAL_METRICS.inc_active_connections();
        Self
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        GLOBAL_METRICS.dec_active_connections();
    }
}

async fn await_client_write(
    write: impl std::future::Future<Output = std::io::Result<()>>,
    timeout: Duration,
) -> Result<()> {
    tokio::time::timeout(timeout, write)
        .await
        .map_err(|_| anyhow::anyhow!("Daemon client write timed out after {timeout:?}"))??;
    Ok(())
}

fn encode_bounded_response(response: &Response, request_id: u64) -> Result<Vec<u8>> {
    let response_bytes = crate::daemon::protocol::encode_frame(response)?;
    if response_bytes.len() <= MAX_RESPONSE_SIZE {
        return Ok(response_bytes);
    }

    // The protocol has no partial-result marker. A reduced successful result
    // would misrepresent audit findings, inventory, or available updates.
    tracing::error!(
        request_id,
        response_bytes = response_bytes.len(),
        max_response_bytes = MAX_RESPONSE_SIZE,
        "Daemon response exceeded the response budget"
    );
    GLOBAL_METRICS.inc_requests_failed();
    Ok(crate::daemon::protocol::encode_frame(&Response::Error {
        id: request_id,
        code: error_codes::RESPONSE_TOO_LARGE,
        message: format!(
            "Daemon response of {} bytes exceeds the {MAX_RESPONSE_SIZE}-byte response budget",
            response_bytes.len()
        ),
    })?)
}

async fn send_response_frame_with_timeout<W>(
    framed: &mut FramedWrite<W, LengthDelimitedCodec>,
    response_bytes: Vec<u8>,
    write_timeout: Duration,
) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let response_len = response_bytes.len();
    if let Err(error) = await_client_write(framed.send(response_bytes.into()), write_timeout).await
    {
        GLOBAL_METRICS.inc_requests_failed();
        return Err(error);
    }
    GLOBAL_METRICS.add_bytes_sent(response_len as u64);
    Ok(())
}

/// Propagate failed writes so callers retire a potentially partial frame.
async fn send_error_response<W>(
    framed: &mut FramedWrite<W, LengthDelimitedCodec>,
    id: u64,
    code: i32,
    message: String,
) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let response = Response::Error { id, code, message };
    let bytes = crate::daemon::protocol::encode_frame(&response)?;
    send_response_frame_with_timeout(framed, bytes, CLIENT_WRITE_TIMEOUT).await
}

/// Handle a single client connection.
async fn handle_client(
    stream: tokio::net::UnixStream,
    state: Arc<DaemonState>,
    cancellation: CancellationToken,
) -> Result<()> {
    handle_client_with_idle_timeout(stream, state, CLIENT_IDLE_TIMEOUT, cancellation).await
}

async fn handle_client_with_idle_timeout(
    stream: tokio::net::UnixStream,
    state: Arc<DaemonState>,
    idle_timeout: Duration,
    cancellation: CancellationToken,
) -> Result<()> {
    let _guard = ConnectionGuard::new();

    // LengthDelimitedCodec applies max_frame_length to encode and decode.
    // Keep inbound frames at the request DoS cap; give the write half the
    // response budget so an 8 MiB success frame is not rejected after encode.
    let (read_half, write_half) = tokio::io::split(stream);
    let mut framed_read = LengthDelimitedCodec::builder()
        .max_frame_length(MAX_REQUEST_SIZE)
        .new_read(read_half);
    let mut framed_write = LengthDelimitedCodec::builder()
        .max_frame_length(MAX_RESPONSE_SIZE)
        .new_write(write_half);

    // Rate limit per connection to ensure fairness
    // Const-eval guarantee: the literals above are non-zero; a violation is
    // rejected at compile time, not at runtime.
    const RATE_LIMIT_NZ: NonZeroU32 = NonZeroU32::new(CLIENT_RATE_LIMIT_HZ).unwrap();
    const BURST_SIZE_NZ: NonZeroU32 = NonZeroU32::new(CLIENT_BURST_SIZE).unwrap();
    let quota = Quota::per_second(RATE_LIMIT_NZ).allow_burst(BURST_SIZE_NZ);
    let rate_limiter = RateLimiter::direct(quota);

    tracing::debug!("New binary client connected");

    loop {
        let next_frame = tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            frame = tokio::time::timeout(idle_timeout, framed_read.next()) => frame,
        };
        let request_bytes = match next_frame {
            Ok(Some(request_bytes)) => request_bytes,
            Ok(None) => break,
            Err(_) => {
                tracing::debug!(?idle_timeout, "Closing idle daemon client");
                break;
            }
        };
        // Transport/frame errors (oversize frame, I/O) tear down the
        // connection: the length-prefix stream may be desynchronized, so
        // answering on it would be unsafe.
        let bytes = match request_bytes {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::warn!("Frame decode failed; closing client connection: {error}");
                GLOBAL_METRICS.inc_requests_failed();
                break;
            }
        };

        GLOBAL_METRICS.add_bytes_received(bytes.len() as u64);

        // SECURITY: A malformed payload means we cannot trust anything further
        // from this client. Answer once with the protocol's parse-error code,
        // then close cleanly instead of tearing down silently. Request id 0 is
        // the reserved error-envelope id for requests that never decoded.
        // Reject peers speaking a different protocol version before any
        // decode attempt could silently mis-map same-shaped variants.
        let payload = match crate::daemon::protocol::split_frame(&bytes) {
            Ok((_, payload)) => payload,
            Err(crate::daemon::protocol::FrameError::VersionMismatch { peer, ours }) => {
                tracing::warn!(
                    peer,
                    ours,
                    "rejecting client with mismatched protocol version"
                );
                // Answer once so the client learns WHY instead of hanging for
                // its full timeout, then close — the stream is unusable.
                GLOBAL_METRICS.inc_requests_failed();
                send_error_response(
                    &mut framed_write,
                    0,
                    error_codes::PARSE_ERROR,
                    format!(
                        "unsupported peer protocol version {peer} (this daemon speaks {ours}); update omg"
                    ),
                )
                .await?;
                break;
            }
            Err(e) => {
                tracing::warn!("malformed frame header: {e}");
                GLOBAL_METRICS.inc_requests_failed();
                send_error_response(
                    &mut framed_write,
                    0,
                    error_codes::PARSE_ERROR,
                    format!("malformed frame header: {e}"),
                )
                .await?;
                break;
            }
        };
        let request: Request = match bitcode::deserialize(payload) {
            Ok(request) => request,
            Err(error) => {
                let msg = format!("Failed to deserialize request: {error}");
                tracing::warn!("{msg}");
                audit_log_nonblocking(
                    AuditEventType::PolicyViolation,
                    AuditSeverity::Warning,
                    "daemon_server",
                    &msg,
                );
                GLOBAL_METRICS.inc_validation_failures();
                GLOBAL_METRICS.inc_requests_failed();
                send_error_response(&mut framed_write, 0, error_codes::PARSE_ERROR, msg).await?;
                break;
            }
        };

        let request_id = request.id();

        if rate_limiter.check().is_err() {
            tracing::warn!("Client rate limit exceeded for request {}", request_id);
            audit_log_nonblocking(
                AuditEventType::PolicyViolation,
                AuditSeverity::Warning,
                "daemon_server",
                "Client rate limit exceeded",
            );
            GLOBAL_METRICS.inc_rate_limit_hits();
            GLOBAL_METRICS.inc_requests_failed();

            send_error_response(
                &mut framed_write,
                request_id,
                error_codes::RATE_LIMITED,
                "Rate limit exceeded. Please slow down.".to_string(),
            )
            .await?;
            continue;
        }

        let (request_deadline, handler_deadline) = request_timeout_budget(
            tokio::time::Instant::now(),
            REQUEST_TIMEOUT,
            CLIENT_WRITE_TIMEOUT,
        );
        let mut timed_out = false;
        let response = tokio::time::timeout_at(
            handler_deadline,
            handle_request(Arc::clone(&state), request),
        )
        .await
        .unwrap_or_else(|_| {
            timed_out = true;
            tracing::warn!(
                "Request {} timed out after {:?}",
                request_id,
                REQUEST_TIMEOUT
            );
            GLOBAL_METRICS.inc_requests_failed();
            Response::Error {
                id: request_id,
                code: error_codes::INTERNAL_ERROR,
                message: format!(
                    "Request timed out after {} seconds",
                    REQUEST_TIMEOUT.as_secs()
                ),
            }
        });

        // Large audit responses can spend part of the write budget in encoding.
        let response_bytes = encode_bounded_response(&response, request_id)?;
        let remaining = request_deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(CLIENT_WRITE_TIMEOUT);
        if let Err(error) =
            send_response_frame_with_timeout(&mut framed_write, response_bytes, remaining).await
        {
            if !timed_out {
                return Err(error);
            }
            tracing::debug!(
                %error,
                request_id,
                "Failed to flush timeout error envelope to client"
            );
            break;
        }
    }

    tracing::debug!("Client disconnected");
    Ok(())
}

#[cfg(test)]
mod tests {
    struct PausedAdvisorySource {
        started: tokio::sync::Notify,
        resume: tokio::sync::Notify,
        fail_scan: std::sync::atomic::AtomicBool,
    }

    impl crate::core::security::vulnerability::VulnerabilitySource for PausedAdvisorySource {
        fn assess_packages<'a>(
            &'a self,
            packages: &'a [crate::package_managers::types::SecurityPackage],
            _evidence_use: crate::core::security::vulnerability::AssessmentUse,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = std::result::Result<
                            Vec<crate::core::security::vulnerability::PackageAssessment>,
                            crate::core::security::vulnerability::VulnerabilityError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                self.started.notify_one();
                self.resume.notified().await;
                if self.fail_scan.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(
                        crate::core::security::vulnerability::VulnerabilityError::Unavailable {
                            reason: "fixture advisory provider failed".into(),
                        },
                    );
                }
                Ok(packages
                    .iter()
                    .cloned()
                    .map(
                        |package| crate::core::security::vulnerability::PackageAssessment {
                            package,
                            coverage:
                                crate::core::security::vulnerability::PackageCoverage::Assessed {
                                    provenance:
                                        crate::core::security::scan::AdvisoryProvenance::Osv {
                                            ecosystem: "fixture".into(),
                                        },
                                },
                            findings: Vec::new(),
                        },
                    )
                    .collect())
            })
        }
    }

    async fn daemon_with_paused_scan(
        previous: Option<(usize, usize)>,
    ) -> Result<(
        tempfile::TempDir,
        Arc<DaemonState>,
        Arc<PausedAdvisorySource>,
        PathBuf,
        tokio::task::JoinHandle<Result<()>>,
    )> {
        let directory = tempfile::tempdir()?;
        let backend = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
            "arch",
            directory.path(),
        ));
        backend.set_installed_version("held-package", "1")?;
        let source = Arc::new(PausedAdvisorySource {
            started: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
            fail_scan: std::sync::atomic::AtomicBool::new(false),
        });
        let mut state = DaemonState::new_isolated_with_scanner(
            directory.path(),
            super::super::index::PackageIndex::from_records(&[("held-package", "1", "held")]),
            backend,
            source.clone(),
        )?;
        if let Some(counts) = previous {
            let status =
                crate::daemon::status_policy::status_snapshot(1, 1, 0, 0, vec![], Some(counts)).0;
            state.cache.update_status(Arc::new(status));
        }
        state.background_security_scans = true;
        let state = Arc::new(state);
        let socket = directory.path().join("held.sock");
        let listener = UnixListener::bind(&socket)?;
        let server = tokio::spawn(run_with_status_path(
            listener,
            state.clone(),
            socket.clone(),
            directory.path().join("omg.status"),
        ));
        tokio::time::timeout(Duration::from_secs(5), source.started.notified()).await?;
        Ok((directory, state, source, socket, server))
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn daemon_watchdog_detects_removed_socket_during_initial_scan() -> Result<()> {
        let (_directory, _state, _source, socket, mut server) =
            daemon_with_paused_scan(Some((3, 1))).await?;
        tokio::time::pause();
        std::fs::remove_file(&socket)?;
        tokio::time::advance(SOCKET_HEALTH_CHECK_INTERVAL + Duration::from_secs(1)).await;
        let outcome = tokio::time::timeout(Duration::from_secs(2), &mut server).await;
        server.abort();
        let error = outcome
            .context("socket watchdog waited for the held security scan")??
            .expect_err("removed socket must produce an unsuccessful daemon exit");
        assert!(error.to_string().contains("removed externally"));
        Ok(())
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn daemon_publication_background_scan_cannot_resurrect_a_stale_snapshot() -> Result<()> {
        let (_directory, state, source, _socket, server) =
            daemon_with_paused_scan(Some((3, 1))).await?;
        state.replace_index(
            super::super::index::PackageIndex::empty(),
            #[cfg(feature = "arch")]
            crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH,
        );
        source.resume.notify_one();
        let complete = tokio::time::timeout(Duration::from_secs(5), async {
            while state.cache.get("git").is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        server.abort();
        complete.context("initial maintenance did not finish")?;
        assert!(
            state.cache.get_status().is_none(),
            "old inventory must not be freshly cached"
        );
        assert!(
            state
                .persistent
                .get_status(Duration::from_mins(5))?
                .is_none(),
            "old inventory must not survive refresh on disk"
        );
        Ok(())
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn daemon_scan_error_marks_previous_vulnerabilities_stale() -> Result<()> {
        let (_directory, state, source, _socket, server) =
            daemon_with_paused_scan(Some((3, 1))).await?;
        source
            .fail_scan
            .store(true, std::sync::atomic::Ordering::Release);
        source.resume.notify_one();
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(status) = state
                    .cache
                    .get_status()
                    .filter(|status| !status.vulnerabilities_scanned)
                {
                    break status;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        server.abort();
        let status = result.expect("failed refresh must publish the previous count as stale");
        assert_eq!(status.security_vulnerabilities, 3);
        assert_eq!(status.scanned_vulnerability_summary(), None);
        assert_eq!(status.security_unknown_packages, None);
        Ok(())
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn daemon_initial_scan_error_does_not_publish_a_vulnerability_count() -> Result<()> {
        let (directory, state, source, _socket, server) = daemon_with_paused_scan(None).await?;
        source
            .fail_scan
            .store(true, std::sync::atomic::Ordering::Release);
        source.resume.notify_one();
        let complete = tokio::time::timeout(Duration::from_secs(5), async {
            while state.cache.get("git").is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        server.abort();
        let exit = server.await;
        complete.context("initial maintenance did not finish after the controlled scan error")?;
        assert!(
            matches!(&exit, Err(error) if error.is_cancelled()),
            "daemon exited before fixture cleanup: {exit:?}"
        );
        assert!(directory.path().join("omg.status").is_file());
        assert!(state.cache.get_status().is_none());
        assert!(
            state
                .persistent
                .get_status(Duration::from_mins(5))?
                .is_none()
        );
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_waits_for_owned_work_to_finish() {
        let cancellation = tokio_util::sync::CancellationToken::new();
        let token = cancellation.clone();
        let (release, pending) = tokio::sync::oneshot::channel::<()>();
        let mut workers = tokio::task::JoinSet::new();
        let mut connections = tokio::task::JoinSet::new();
        let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let marker = finished.clone();
        workers.spawn(async move {
            pending.await.unwrap();
            marker.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        connections.spawn(async move { token.cancelled().await });
        let shutdown_token = cancellation.clone();
        let shutdown = tokio::spawn(async move {
            super::drain_daemon_tasks(
                &shutdown_token,
                &mut workers,
                &mut connections,
                std::time::Duration::from_secs(5),
            )
            .await?;
            assert!(workers.is_empty() && connections.is_empty());
            Ok::<_, anyhow::Error>(())
        });
        cancellation.cancelled().await;
        assert!(!shutdown.is_finished());
        release.send(()).unwrap();
        shutdown.await.unwrap().unwrap();
        assert!(finished.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_deadline_is_reported_as_failure() {
        let cancellation = tokio_util::sync::CancellationToken::new();
        let mut workers = tokio::task::JoinSet::new();
        let mut connections = tokio::task::JoinSet::new();
        workers.spawn(std::future::pending::<()>());
        let error = super::drain_daemon_tasks(
            &cancellation,
            &mut workers,
            &mut connections,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("exceeded its deadline"));
        assert!(workers.is_empty() && connections.is_empty());
    }

    use super::super::protocol::{
        PackageInfo, ResponseResult, SearchResult, SecurityAuditResult, WirePackageSource,
    };
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn maintenance_deadline_survives_health_ticks() {
        let start = tokio::time::Instant::now();
        let mut schedule = BackgroundSchedule::new();
        let cancellation = CancellationToken::new();
        let deadline = start + Duration::from_mins(16);
        let mut refreshes = 0;
        let mut checks = 0;
        loop {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => break,
                event = schedule.next(&cancellation) => match event {
                    BackgroundEvent::Maintenance => { refreshes += 1; }
                    BackgroundEvent::SocketHealth => { checks += 1; }
                    BackgroundEvent::Shutdown => panic!("unexpected cancellation"),
                }
            }
        }
        assert_eq!(refreshes, 3);
        assert_eq!(checks, 15);
    }

    #[test]
    fn oversized_security_audit_is_not_reported_as_complete() {
        let vulnerability = super::super::protocol::Vulnerability {
            applicability: crate::core::security::scan::FindingApplicability::Possible,
            id: "CVE-fixture".into(),
            summary: "x".repeat(16_000),
            score: Some("9.8".into()),
            advisory_severity: None,
            native_advisory: None,
            affected_installed: Vec::new(),
        };
        let response = Response::Success {
            id: 91,
            result: ResponseResult::SecurityAudit(SecurityAuditResult {
                coverage: crate::core::security::scan::AuditCoverage::Unreported,
                total_vulnerabilities: 600,
                high_severity: 600,
                vulnerabilities: (0..600)
                    .map(|index| (format!("package-{index}"), vec![vulnerability.clone()]))
                    .collect(),
            }),
        };
        assert!(
            crate::daemon::protocol::encode_frame(&response)
                .unwrap()
                .len()
                > MAX_RESPONSE_SIZE
        );
        let encoded = encode_bounded_response(&response, 91).unwrap();
        let (_, payload) = crate::daemon::protocol::split_frame(&encoded).unwrap();
        let decoded: Response = bitcode::deserialize(payload).unwrap();
        assert!(matches!(
            decoded,
            Response::Error {
                id: 91,
                code: error_codes::RESPONSE_TOO_LARGE,
                ..
            }
        ));
    }

    #[test]
    fn oversized_explicit_and_update_inventories_are_rejected_without_losing_entries() {
        use super::super::protocol::{ExplicitResult, UpdateEntry};
        let results = [
            ResponseResult::Explicit(ExplicitResult {
                packages: vec!["p".repeat(MAX_RESPONSE_SIZE / 2 + 1024); 2],
            }),
            ResponseResult::ListUpdates(vec![
                UpdateEntry {
                    architecture: None,
                    name: "p".repeat(MAX_RESPONSE_SIZE / 2 + 1024),
                    old_version: "1".into(),
                    new_version: "2".into(),
                    repo: "fixture".into(),
                };
                2
            ]),
        ];
        for result in results {
            let response = Response::Success { id: 91, result };
            assert!(
                crate::daemon::protocol::encode_frame(&response)
                    .unwrap()
                    .len()
                    > MAX_RESPONSE_SIZE
            );
            let encoded = encode_bounded_response(&response, 91).unwrap();
            assert!(encoded.len() <= MAX_RESPONSE_SIZE);
            let (_, payload) = crate::daemon::protocol::split_frame(&encoded).unwrap();
            let decoded: Response = bitcode::deserialize(payload).unwrap();
            assert!(matches!(
                decoded,
                Response::Error {
                    id: 91,
                    code: error_codes::RESPONSE_TOO_LARGE,
                    ..
                }
            ));
        }
    }

    #[test]
    fn exhaustive_responses_within_budget_are_preserved_byte_for_byte() {
        use super::super::protocol::{ExplicitResult, UpdateEntry};
        let results = [
            ResponseResult::SecurityAudit(SecurityAuditResult {
                coverage: crate::core::security::scan::AuditCoverage::Unreported,
                total_vulnerabilities: 1,
                high_severity: 1,
                vulnerabilities: vec![(
                    "package".into(),
                    vec![super::super::protocol::Vulnerability {
                        applicability: crate::core::security::scan::FindingApplicability::Possible,
                        id: "CVE-fixture".into(),
                        summary: "fixture".into(),
                        score: Some("9.8".into()),
                        advisory_severity: None,
                        native_advisory: None,
                        affected_installed: Vec::new(),
                    }],
                )],
            }),
            ResponseResult::Explicit(ExplicitResult {
                packages: vec!["package".into()],
            }),
            ResponseResult::ListUpdates(vec![UpdateEntry {
                architecture: None,
                name: "package".into(),
                old_version: "1".into(),
                new_version: "2".into(),
                repo: "fixture".into(),
            }]),
        ];
        for result in results {
            let response = Response::Success { id: 92, result };
            assert_eq!(
                encode_bounded_response(&response, 92).unwrap(),
                crate::daemon::protocol::encode_frame(&response).unwrap()
            );
        }
    }

    #[test]
    fn untruncatable_oversized_responses_use_a_dedicated_limit_error() {
        // Message results carry no truncatable list: a single payload alone
        // exceeds the budget, so the response degrades to the dedicated
        // limit error — never INTERNAL_ERROR.
        let oversized = Response::Success {
            id: 77,
            result: ResponseResult::Message("x".repeat(MAX_RESPONSE_SIZE + 1024)),
        };

        let encoded = encode_bounded_response(&oversized, 77).expect("bounded response");
        assert!(encoded.len() <= MAX_RESPONSE_SIZE);
        let (_, payload) = crate::daemon::protocol::split_frame(&encoded).expect("frame header");
        let decoded: Response = bitcode::deserialize(payload).expect("response payload");
        match decoded {
            Response::Error { id, code, message } => {
                assert_eq!(id, 77);
                assert_eq!(code, error_codes::RESPONSE_TOO_LARGE);
                assert!(message.contains("response budget"));
            }
            Response::Success { .. } => {
                panic!("untruncatable oversized response must become an error")
            }
        }
    }

    #[test]
    fn oversized_debian_search_results_return_a_limit_error() {
        let entry = PackageInfo {
            name: "pkg".to_string(),
            version: "1.0".to_string(),
            description: "d".repeat(16_000),
            source: WirePackageSource::Official,
        };
        // ~600 entries x ~16 KiB ≈ 9.6 MB encoded: over the 8 MiB budget.
        let count = 600;
        let oversized = Response::Success {
            id: 42,
            result: ResponseResult::DebianSearch(vec![entry; count]),
        };
        let raw = crate::daemon::protocol::encode_frame(&oversized).expect("encode oversized");
        assert!(
            raw.len() > MAX_RESPONSE_SIZE,
            "test setup: payload must exceed the budget"
        );

        let encoded = encode_bounded_response(&oversized, 42).expect("bounded response");
        assert!(encoded.len() <= MAX_RESPONSE_SIZE);
        let (_, payload) = crate::daemon::protocol::split_frame(&encoded).expect("frame header");
        let decoded: Response = bitcode::deserialize(payload).expect("limit frame decodes");
        assert!(matches!(
            decoded,
            Response::Error {
                id: 42,
                code: error_codes::RESPONSE_TOO_LARGE,
                ..
            }
        ));
    }

    #[test]
    fn oversized_search_results_return_a_limit_error() {
        let entry = PackageInfo {
            name: "pkg".to_string(),
            version: "1.0".to_string(),
            description: "d".repeat(16_000),
            source: WirePackageSource::Official,
        };
        let count = 600;
        let oversized = Response::Success {
            id: 43,
            result: ResponseResult::Search(SearchResult {
                packages: vec![entry; count],
                total: count,
            }),
        };

        let encoded = encode_bounded_response(&oversized, 43).expect("bounded response");
        assert!(encoded.len() <= MAX_RESPONSE_SIZE);
        let (_, payload) = crate::daemon::protocol::split_frame(&encoded).expect("frame header");
        let decoded: Response = bitcode::deserialize(payload).expect("limit frame decodes");
        assert!(matches!(
            decoded,
            Response::Error {
                id: 43,
                code: error_codes::RESPONSE_TOO_LARGE,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn response_write_codec_accepts_frames_above_the_request_budget() {
        let (mut client, server) = tokio::net::UnixStream::pair().expect("socket pair");
        let payload_len = MAX_REQUEST_SIZE + 1;
        let writer = tokio::spawn(async move {
            let mut framed_write = LengthDelimitedCodec::builder()
                .max_frame_length(MAX_RESPONSE_SIZE)
                .new_write(server);
            framed_write.send(vec![0u8; payload_len].into()).await
        });
        // Drain so the write cannot stall on a full socket buffer.
        let mut remaining = 4 + payload_len;
        let mut buf = vec![0u8; 64 * 1024];
        while remaining > 0 {
            let n = tokio::io::AsyncReadExt::read(&mut client, &mut buf)
                .await
                .expect("drain response frame");
            assert!(n > 0, "writer closed before the frame was fully sent");
            remaining = remaining.saturating_sub(n);
        }
        writer
            .await
            .expect("write task")
            .expect("write codec must accept a frame larger than the request budget");
    }

    #[derive(Debug)]
    enum HandlerFixtureRetirementError {
        Join(tokio::task::JoinError),
        Deadline {
            abort_join: std::result::Result<Result<()>, tokio::task::JoinError>,
        },
    }

    async fn retire_handler_fixture(
        mut task: tokio::task::JoinHandle<Result<()>>,
        deadline: Duration,
    ) -> std::result::Result<Result<()>, HandlerFixtureRetirementError> {
        match tokio::time::timeout(deadline, &mut task).await {
            Ok(Ok(result)) => Ok(result),
            Ok(Err(error)) => Err(HandlerFixtureRetirementError::Join(error)),
            Err(_) => {
                task.abort();
                let abort_join = task.await;
                Err(HandlerFixtureRetirementError::Deadline { abort_join })
            }
        }
    }

    fn check_handler_fixture_write_result(result: &Result<()>) -> Result<()> {
        if let Err(error) = result {
            let expected_cap_rejection =
                error.downcast_ref::<std::io::Error>().is_some_and(|error| {
                    error.kind() == std::io::ErrorKind::InvalidInput
                        && error.to_string() == "frame size too big"
                });
            anyhow::ensure!(
                expected_cap_rejection,
                "HARNESS: unrelated handler error: {error:#}"
            );
            eprintln!("CODEC_WRITE_CAP_REJECTION: {error:#}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn handler_fixture_retirement_preserves_completed_results() {
        let success = tokio::spawn(async { Ok(()) });
        retire_handler_fixture(success, Duration::from_secs(5))
            .await
            .expect("completed task must join")
            .expect("completed successful task must stay successful");

        let failure = tokio::spawn(async { Err(anyhow::anyhow!("fixture completed error")) });
        let error = retire_handler_fixture(failure, Duration::from_secs(5))
            .await
            .expect("completed failed task must join")
            .expect_err("completed task error must be preserved");
        assert_eq!(error.to_string(), "fixture completed error");
    }

    #[tokio::test]
    async fn handler_fixture_retirement_reports_spawned_panics() {
        let task = tokio::spawn(async { panic!("fixture handler panic") });
        let retired = retire_handler_fixture(task, Duration::from_secs(5)).await;
        assert!(matches!(
            retired,
            Err(HandlerFixtureRetirementError::Join(error)) if error.is_panic()
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn handler_fixture_retirement_aborts_and_joins_pending_tasks() {
        struct DropWitness(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for DropWitness {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        for complete in [true, false] {
            let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let task_dropped = Arc::clone(&dropped);
            let (started, ready) = tokio::sync::oneshot::channel();
            let (release, completion) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                let _witness = DropWitness(task_dropped);
                started.send(()).expect("retirement fixture receiver");
                completion.await.expect("retirement fixture release");
                anyhow::Ok(())
            });
            ready.await.expect("task must start before retirement");
            let held_release = if complete {
                release.send(()).expect("completed fixture receiver");
                None
            } else {
                Some(release)
            };
            let retired = retire_handler_fixture(task, Duration::from_secs(5)).await;
            if complete {
                retired
                    .expect("released task must join")
                    .expect("released task must complete successfully");
            } else {
                assert!(matches!(
                    retired,
                    Err(HandlerFixtureRetirementError::Deadline {
                        abort_join: Err(error)
                    }) if error.is_cancelled()
                ));
            }
            assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
            drop(held_release);
        }
    }

    #[tokio::test]
    async fn handler_fixture_write_result_accepts_only_the_typed_codec_cap() {
        check_handler_fixture_write_result(&Ok(())).expect("successful handler result");
        let (_client, server) = tokio::net::UnixStream::pair().expect("private codec pair");
        let mut writer = LengthDelimitedCodec::builder()
            .max_frame_length(MAX_REQUEST_SIZE)
            .new_write(server);
        let error = writer
            .send(vec![0u8; MAX_REQUEST_SIZE + 1].into())
            .await
            .expect_err("actual codec must reject an oversized write");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), "frame size too big");
        check_handler_fixture_write_result(&Err(error.into()))
            .expect("typed codec cap error must reach the delivery assertion");
    }

    #[test]
    fn handler_fixture_write_result_refuses_unrelated_errors() {
        for (error, expected) in [
            (
                anyhow::anyhow!("frame size too big"),
                "HARNESS: unrelated handler error: frame size too big",
            ),
            (
                std::io::Error::other("frame size too big").into(),
                "HARNESS: unrelated handler error: frame size too big",
            ),
            (
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "different error").into(),
                "HARNESS: unrelated handler error: different error",
            ),
        ] {
            let refused = check_handler_fixture_write_result(&Err(error))
                .expect_err("unrelated error must stay a harness failure");
            assert_eq!(refused.to_string(), expected);
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn real_handler_delivers_frames_above_the_request_budget() {
        let directory = tempfile::tempdir().expect("private codec fixture");
        let state = Arc::new(
            DaemonState::new_isolated(
                directory.path(),
                super::super::index::PackageIndex::empty(),
                Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
                    "arch",
                    directory.path(),
                )),
            )
            .expect("isolated codec state"),
        );
        let package = PackageInfo {
            name: "large-fixture".to_string(),
            version: "1.0".to_string(),
            description: "x".repeat(MAX_REQUEST_SIZE + 4096),
            source: WirePackageSource::Official,
        };
        state
            .cache
            .insert_arc("large".to_string(), Arc::new(vec![package.clone()]));
        let expected = Response::Success {
            id: 71,
            result: ResponseResult::Search(SearchResult {
                packages: vec![package],
                total: 1,
            }),
        };
        let expected_frame = crate::daemon::protocol::encode_frame(&expected)
            .expect("encode literal large search fixture");
        assert!(
            expected_frame.len() > MAX_REQUEST_SIZE,
            "fixture must cross request cap"
        );
        assert!(
            expected_frame.len() <= MAX_RESPONSE_SIZE,
            "fixture must fit response cap"
        );
        let request = crate::daemon::protocol::encode_frame(&Request::Search {
            id: 71,
            query: "large".to_string(),
            limit: Some(1),
        })
        .expect("encode tiny request");
        assert!(request.len() < MAX_REQUEST_SIZE);

        let (client, server) = tokio::net::UnixStream::pair().expect("private handler pair");
        let cancellation = CancellationToken::new();
        let task = tokio::spawn(handle_client_with_idle_timeout(
            server,
            state,
            Duration::from_secs(5),
            cancellation.clone(),
        ));
        let mut client = LengthDelimitedCodec::builder()
            .max_frame_length(MAX_RESPONSE_SIZE)
            .new_framed(client);
        let exchange = tokio::time::timeout(Duration::from_secs(5), async {
            client.send(request.into()).await?;
            anyhow::Ok(client.next().await)
        })
        .await;
        cancellation.cancel();
        let handler_result = retire_handler_fixture(task, Duration::from_secs(5))
            .await
            .expect("HARNESS: handler task retirement failed");
        let exchange = exchange
            .expect("HARNESS: large response exchange timed out")
            .expect("HARNESS: request transport failed");
        let frame = exchange.map(|frame| frame.expect("HARNESS: response transport failed"));
        check_handler_fixture_write_result(&handler_result)
            .expect("HARNESS: handler write result must be qualified before delivery");
        assert!(
            frame.is_some(),
            "real handler must deliver a frame above request cap"
        );
        assert_eq!(
            frame.unwrap().as_ref(),
            expected_frame.as_slice(),
            "real handler must deliver the complete literal cached search response"
        );
        handler_result.expect("real handler must finish after cancellation");
    }

    #[tokio::test]
    async fn request_sized_codec_cannot_send_the_response_budget() {
        let (_client, server) = tokio::net::UnixStream::pair().expect("socket pair");
        let mut framed_write = LengthDelimitedCodec::builder()
            .max_frame_length(MAX_REQUEST_SIZE)
            .new_write(server);
        framed_write
            .send(vec![0u8; MAX_REQUEST_SIZE + 1].into())
            .await
            .expect_err("a 1 MiB write cap would reject the new response budget");

        // Pin the documented request cap independently of MAX_REQUEST_SIZE.
        // Reuse the actual configured encoder without writing to a full socket.
        let mut encoded = tokio_util::bytes::BytesMut::new();
        let error = tokio_util::codec::Encoder::encode(
            framed_write.encoder_mut(),
            tokio_util::bytes::Bytes::from(vec![0u8; 1_048_577]),
            &mut encoded,
        )
        .expect_err("configured request codec must reject literal 1 MiB plus one byte");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), "frame size too big");
        assert!(
            encoded.is_empty(),
            "rejected payload must emit no frame bytes"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fast_status_writes_follow_the_published_catalog() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("status.bin");
        let status = crate::core::fast_status::FastStatus::new(10, 4, 1, 2);

        let state = Arc::new(
            DaemonState::new_isolated(
                directory.path(),
                super::super::index::PackageIndex::empty(),
                Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
                    "arch",
                    directory.path(),
                )),
            )
            .expect("isolated fast-status state"),
        );
        let index = state.index_snapshot();
        let cache_gen = state.cache_generation();
        write_fast_status_async(
            status,
            path.clone(),
            Arc::clone(&state),
            Arc::clone(&index),
            cache_gen,
        )
        .await
        .expect("write fast status");

        let persisted =
            crate::core::fast_status::FastStatus::read_from_file(&path).expect("read fast status");
        assert_eq!(persisted.total_packages, 10);
        assert_eq!(persisted.updates_available, 2);

        let refresh = || {
            state.replace_index(
                super::super::index::PackageIndex::empty(),
                #[cfg(feature = "arch")]
                crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH,
            );
        };
        refresh();
        assert!(
            !path.exists(),
            "replaced catalog left its fast status visible"
        );
        refresh();
        assert!(
            !write_fast_status_async(status, path.clone(), Arc::clone(&state), index, cache_gen)
                .await
                .expect("check stale writer")
        );
        assert!(!path.exists(), "stale writer recreated the fast status");
        let fresh = crate::core::fast_status::FastStatus::new(11, 4, 1, 3);
        let index = state.index_snapshot();
        let fresh_gen = state.cache_generation();
        assert!(
            write_fast_status_async(fresh, path.clone(), Arc::clone(&state), index, fresh_gen)
                .await
                .expect("publish new catalog counts")
        );
        let persisted =
            crate::core::fast_status::FastStatus::read_from_file(&path).expect("read fresh status");
        assert_eq!(persisted.total_packages, 11);

        std::fs::remove_file(&path).expect("clear fixture file");
        std::fs::create_dir(&path).expect("substitute directory");
        refresh();
        assert!(
            path.is_dir(),
            "cache invalidation must preserve directories"
        );
    }

    #[test]
    fn signal_listener_failures_are_not_treated_as_shutdown_signals() {
        validate_signal_result(Ok(()), "SIGINT").expect("received signal");
        let error = validate_signal_result(
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "signals unavailable",
            )),
            "SIGINT",
        )
        .expect_err("listener registration failure must propagate");
        assert!(error.to_string().contains("Failed to listen for SIGINT"));
    }

    #[tokio::test]
    async fn background_fast_status_preserves_stale_and_unwritable_paths() -> Result<()> {
        for stale in [true, false] {
            let directory = tempfile::tempdir()?;
            let fast_status = directory.path().join("omg.status");
            if !stale {
                std::fs::create_dir(&fast_status)?;
            }
            let backend = Arc::new(PausedInfoBackend {
                inner: crate::package_managers::mock::MockPackageManager::new_in(
                    "arch",
                    directory.path(),
                ),
                started: tokio::sync::Notify::new(),
                resume: tokio::sync::Notify::new(),
                lookup: PausedLookup::Status,
            });
            let state = Arc::new(DaemonState::new_isolated(
                directory.path(),
                super::super::index::PackageIndex::empty(),
                backend.clone(),
            )?);
            let socket = directory.path().join("omgd.sock");
            let listener = UnixListener::bind(&socket)?;
            let task = tokio::spawn(run_with_status_path(
                listener,
                state.clone(),
                socket,
                fast_status.clone(),
            ));
            let result = tokio::time::timeout(Duration::from_secs(4), async {
                backend.started.notified().await;
                if stale {
                    state.replace_index(
                        super::super::index::PackageIndex::empty(),
                        #[cfg(feature = "arch")]
                        crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH,
                    );
                }
                backend.resume.notify_one();
                while state.cache.get_explicit().is_none() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await;
            task.abort();
            let _ = task.await;
            result
                .context("fast-status refresh must complete before prewarming explicit packages")?;
            if stale {
                assert!(
                    !fast_status.exists(),
                    "stale counts must remain unpublished"
                );
            } else {
                assert!(
                    fast_status.is_dir(),
                    "the obstructing directory must survive"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn internal_daemon_failures_produce_unsuccessful_exit_results() {
        assert!(daemon_shutdown_result(None).is_ok());
        let error = daemon_shutdown_result(Some("worker crashed".to_string()))
            .expect_err("internal failure must make daemon exit unsuccessfully");
        assert_eq!(error.to_string(), "worker crashed");
    }

    #[tokio::test]
    async fn daemon_client_writes_have_a_deadline() {
        let stalled = std::future::pending::<std::io::Result<()>>();
        let error = await_client_write(stalled, Duration::from_millis(1))
            .await
            .expect_err("stalled client write must time out");
        assert!(error.to_string().contains("write timed out"));

        await_client_write(std::future::ready(Ok(())), Duration::from_secs(1))
            .await
            .expect("completed write must succeed");
    }

    #[tokio::test(start_paused = true)]
    async fn partial_rate_limit_frame_propagates_write_timeout() -> Result<()> {
        use tokio::io::AsyncReadExt;

        let (writer, mut peer) = tokio::io::duplex(1);
        let mut framed = FramedWrite::new(writer, LengthDelimitedCodec::new());
        let error = send_error_response(
            &mut framed,
            42,
            error_codes::RATE_LIMITED,
            "slow down".into(),
        )
        .await
        .expect_err("a partial error frame must terminate the connection");
        assert!(error.to_string().contains("write timed out"));
        drop(framed);
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await?;
        assert_eq!(received.len(), 1);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn background_maintenance_survives_intervening_health_ticks() {
        let start = tokio::time::Instant::now();
        let mut schedule = BackgroundSchedule::new();
        let shutdown = CancellationToken::new();

        for minute in 1..5 {
            assert_eq!(
                schedule.next(&shutdown).await,
                BackgroundEvent::SocketHealth
            );
            assert_eq!(start.elapsed(), Duration::from_secs(minute * 60));
        }
        assert_eq!(schedule.next(&shutdown).await, BackgroundEvent::Maintenance);
        assert_eq!(start.elapsed(), STATUS_REFRESH_INTERVAL);

        // A health check due at the same instant must still run afterwards.
        assert_eq!(
            schedule.next(&shutdown).await,
            BackgroundEvent::SocketHealth
        );
        for _ in 6..10 {
            assert_eq!(
                schedule.next(&shutdown).await,
                BackgroundEvent::SocketHealth
            );
        }
        assert_eq!(schedule.next(&shutdown).await, BackgroundEvent::Maintenance);
        assert_eq!(start.elapsed(), STATUS_REFRESH_INTERVAL * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn background_shutdown_takes_priority_over_due_ticks() {
        let mut schedule = BackgroundSchedule::new();
        let shutdown = CancellationToken::new();
        tokio::time::advance(STATUS_REFRESH_INTERVAL).await;
        shutdown.cancel();
        assert_eq!(schedule.next(&shutdown).await, BackgroundEvent::Shutdown);
    }

    #[test]
    fn fast_status_reader_ttl_matches_daemon_writer_cadence() {
        // If the reader TTL is shorter than the writer interval, the
        // zero-IPC fast path rejects every file between daemon refreshes.
        assert_eq!(
            STATUS_REFRESH_INTERVAL,
            Duration::from_secs(crate::core::fast_status::FAST_STATUS_FRESHNESS_SECS),
            "FastStatus TTL must equal the daemon writer interval"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn idle_client_is_closed_and_releases_its_connection_metric() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let data_dir = directory.path().join("data");
        std::fs::create_dir_all(&data_dir)?;
        let state = Arc::new(super::super::handlers::DaemonState::new_isolated(
            &data_dir,
            super::super::index::PackageIndex::empty(),
            Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
                "arch", &data_dir,
            )),
        )?);
        let baseline = GLOBAL_METRICS.snapshot().active_connections;
        let (server, _idle_client) = tokio::net::UnixStream::pair()?;

        let task = tokio::spawn(handle_client_with_idle_timeout(
            server,
            Arc::clone(&state),
            Duration::from_millis(20),
            CancellationToken::new(),
        ));
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .context("idle client did not time out")???;

        assert_eq!(
            GLOBAL_METRICS.snapshot().active_connections,
            baseline,
            "idle timeout must release the active connection guard"
        );

        let (server, _idle_client) = tokio::net::UnixStream::pair()?;
        let cancellation = CancellationToken::new();
        let client_token = cancellation.clone();
        let (started, ready) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            started.send(()).unwrap();
            handle_client(server, state, client_token).await
        });
        ready.await?;
        cancellation.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .context("shutdown did not close the idle connection")???;
        assert_eq!(GLOBAL_METRICS.snapshot().active_connections, baseline);
        Ok(())
    }

    use super::super::handlers::tests::{PausedInfoBackend, PausedLookup};

    #[tokio::test]
    async fn shutdown_after_explicit_inventory_keeps_search_cache_cold() -> Result<()> {
        for cancel_after_inventory in [false, true] {
            let directory = tempfile::tempdir()?;
            let inner =
                crate::package_managers::mock::MockPackageManager::new_in("arch", directory.path());
            inner.set_installed_version("git", "1")?;
            let backend = Arc::new(PausedInfoBackend {
                inner,
                started: tokio::sync::Notify::new(),
                resume: tokio::sync::Notify::new(),
                lookup: PausedLookup::Explicit,
            });
            let state = Arc::new(DaemonState::new_isolated(
                directory.path(),
                super::super::index::PackageIndex::from_records(&[("git", "1", "Git fixture")]),
                backend.clone(),
            )?);
            let cancellation = CancellationToken::new();
            let worker_state = Arc::clone(&state);
            let worker_cancellation = cancellation.clone();
            let mut workers = tokio::task::JoinSet::new();
            workers.spawn(async move {
                prewarm_caches(&worker_state, &worker_cancellation).await;
            });
            tokio::time::timeout(Duration::from_secs(5), backend.started.notified())
                .await
                .context("prewarm did not finish reading explicit inventory")?;
            if cancel_after_inventory {
                cancellation.cancel();
            }
            backend.resume.notify_one();
            tokio::time::timeout(Duration::from_secs(5), workers.join_next())
                .await
                .context("prewarm did not finish after the inventory handoff")?
                .context("prewarm worker was missing")?
                .context("prewarm worker panicked")?;
            assert_eq!(
                state.cache.get_explicit().as_deref().map(Vec::as_slice),
                Some(["git".to_string()].as_slice())
            );
            assert_eq!(state.cache.get_explicit_count(), Some(1));
            for query in PREWARM_SEARCH_QUERIES {
                if cancel_after_inventory {
                    assert!(
                        state.cache.get(query).is_none(),
                        "query {query:?} warmed after shutdown at the inventory handoff"
                    );
                } else {
                    assert!(
                        state.cache.get(query).is_some(),
                        "healthy prewarm omitted query {query:?}"
                    );
                }
            }
            if !cancel_after_inventory {
                let packages = state
                    .cache
                    .get("git")
                    .context("healthy git cache missing")?;
                assert_eq!(packages.len(), 1);
                assert_eq!(packages[0].name, "git");
                assert_eq!(packages[0].version, "1");
                assert_eq!(packages[0].description, "Git fixture");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_prewarm_keeps_caches_cold() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let backend = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
            "arch",
            directory.path(),
        ));
        backend.set_installed_version("git", "1")?;
        let state = Arc::new(DaemonState::new_isolated(
            directory.path(),
            super::super::index::PackageIndex::from_records(&[("git", "1", "Git fixture")]),
            backend,
        )?);
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        prewarm_caches(&state, &cancellation).await;
        assert!(state.cache.get_explicit().is_none());
        for query in PREWARM_SEARCH_QUERIES {
            assert!(
                state.cache.get(query).is_none(),
                "cancelled query {query} warmed"
            );
        }

        prewarm_caches(&state, &CancellationToken::new()).await;
        assert_eq!(
            state.cache.get_explicit().as_deref().map(Vec::as_slice),
            Some(["git".to_string()].as_slice())
        );
        assert!(state.cache.get("git").is_some());
        Ok(())
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn startup_search_prewarming_survives_explicit_inventory_error() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let data_dir = directory.path().join("data");
        std::fs::create_dir_all(&data_dir)?;
        let backend = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
            "macos", &data_dir,
        ));
        let state = Arc::new(DaemonState::new_isolated(
            &data_dir,
            super::super::index::PackageIndex::from_records(&[(
                "python-fixture",
                "1.0",
                "Search prewarming fixture",
            )]),
            backend,
        )?);
        std::fs::write(data_dir.join("mock_state_homebrew.json"), b"invalid json")?;
        let error = state
            .explicit_packages()
            .await
            .expect_err("invalid backend inventory");
        assert!(error.to_string().contains("failed to parse mock state"));
        let socket_path = directory.path().join("prewarm-error.sock");
        let listener = UnixListener::bind(&socket_path)?;
        let server = tokio::spawn(run_with_status_path(
            listener,
            Arc::clone(&state),
            socket_path,
            directory.path().join("omg.status"),
        ));
        let warmed = tokio::time::timeout(Duration::from_secs(5), async {
            while !PREWARM_SEARCH_QUERIES
                .iter()
                .all(|query| state.cache.get(query).is_some())
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        server.abort();
        let cancelled = server
            .await
            .expect_err("test stops the live isolated server");
        assert!(cancelled.is_cancelled());
        warmed.context("search cache warming must continue after explicit inventory failure")?;
        assert!(state.cache.get_explicit().is_none());
        assert!(state.cache.get_explicit_count().is_none());
        let response = handle_request(
            Arc::clone(&state),
            Request::Search {
                id: 1,
                query: "python".to_string(),
                limit: Some(10),
            },
        )
        .await;
        let Response::Success {
            id: 1,
            result: ResponseResult::Search(results),
        } = response
        else {
            anyhow::bail!("the prewarmed search must remain usable after inventory failure");
        };
        assert_eq!(results.total, 1);
        assert_eq!(results.packages.len(), 1);
        assert_eq!(results.packages[0].name, "python-fixture");
        assert!(state.explicit_packages().await.is_err());
        Ok(())
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn startup_prewarms_every_common_search_query() -> Result<()> {
        let names: Vec<_> = (0..120)
            .map(|index| format!("python-package-{index:03}"))
            .collect();
        let records: Vec<_> = names
            .iter()
            .map(|name| (name.as_str(), "1.0", "Python fixture"))
            .collect();
        let index = super::super::index::PackageIndex::from_records(&records);
        let directory = tempfile::tempdir()?;
        let data_dir = directory.path().join("data");
        std::fs::create_dir_all(&data_dir)?;
        let state = Arc::new(super::super::handlers::DaemonState::new_isolated(
            &data_dir,
            index,
            Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
                "arch", &data_dir,
            )),
        )?);
        let socket_path = directory.path().join("prewarm.sock");
        let fast_status_path = directory.path().join("omg.status");
        let listener = UnixListener::bind(&socket_path)?;
        let server = tokio::spawn(run_with_status_path(
            listener,
            Arc::clone(&state),
            socket_path.clone(),
            fast_status_path.clone(),
        ));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if fast_status_path.is_file()
                && PREWARM_SEARCH_QUERIES
                    .iter()
                    .all(|query| state.cache.get(query).is_some())
            {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                server.abort();
                anyhow::bail!("startup did not publish fast status and prewarm all common queries");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            state.cache.get("").is_none(),
            "empty queries are short-circuited and must not occupy cache capacity"
        );

        let response = tokio::time::timeout(Duration::from_secs(5), async {
            let stream = tokio::net::UnixStream::connect(&socket_path).await?;
            let mut framed = LengthDelimitedCodec::builder().new_framed(stream);
            let request = Request::Search {
                id: 1,
                query: "python".to_string(),
                limit: Some(100),
            };
            framed
                .send(crate::daemon::protocol::encode_frame(&request)?.into())
                .await?;
            framed
                .next()
                .await
                .context("daemon closed before returning search results")?
                .context("read search response")
        })
        .await;
        server.abort();
        let frame = response.context("timed out waiting for prewarmed IPC search")??;
        let (_, payload) = crate::daemon::protocol::split_frame(&frame)?;
        let response: Response = bitcode::deserialize(payload)?;
        let Response::Success {
            id: 1,
            result: ResponseResult::Search(results),
        } = response
        else {
            anyhow::bail!("prewarmed IPC search must return the matching successful response");
        };
        assert_eq!(
            results.total, 120,
            "IPC search must report the full inventory"
        );
        assert_eq!(
            results.packages.len(),
            100,
            "IPC search must honor its limit"
        );
        for limit in [75, 120] {
            let response = handle_request(
                Arc::clone(&state),
                Request::Search {
                    id: 1,
                    query: "python".to_string(),
                    limit: Some(limit),
                },
            )
            .await;
            let Response::Success {
                result: ResponseResult::Search(results),
                ..
            } = response
            else {
                anyhow::bail!("prewarmed search must succeed");
            };
            assert_eq!(
                results.total, 120,
                "prewarming must retain the backing inventory"
            );
            assert_eq!(
                results.packages.len(),
                limit,
                "request limits apply after cache lookup"
            );
        }
        Ok(())
    }

    #[test]
    fn verify_peer_uid_accepts_owner_and_rejects_mismatch_or_error() {
        assert!(super::verify_peer_uid(Ok(1000), 1000).is_ok());

        let mismatch = super::verify_peer_uid(Ok(2000), 1000).unwrap_err();
        assert!(
            mismatch
                .to_string()
                .contains("unexpected UID 2000 (expected 1000)"),
            "{mismatch:#}"
        );

        let io_error = super::verify_peer_uid(
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            1000,
        )
        .unwrap_err();
        assert!(
            io_error
                .to_string()
                .contains("Failed to verify daemon socket peer credentials"),
            "{io_error:#}"
        );
    }

    #[test]
    fn request_timeout_budget_reserves_flush_grace_without_overflow() {
        let now = tokio::time::Instant::now();
        let (request_deadline, handler_deadline) =
            super::request_timeout_budget(now, super::REQUEST_TIMEOUT, super::CLIENT_WRITE_TIMEOUT);
        assert_eq!(request_deadline.duration_since(now), super::REQUEST_TIMEOUT);
        assert_eq!(
            request_deadline.duration_since(handler_deadline),
            Duration::from_secs(1)
        );

        // When write_cap is smaller than 1s, grace clamps to write_cap.
        let (req_small, handler_small) =
            super::request_timeout_budget(now, super::REQUEST_TIMEOUT, Duration::from_millis(250));
        assert_eq!(
            req_small.duration_since(handler_small),
            Duration::from_millis(250)
        );

        // When total budget is smaller than 1s, grace clamps to total without underflow.
        let (req_tiny, handler_tiny) = super::request_timeout_budget(
            now,
            Duration::from_millis(100),
            super::CLIENT_WRITE_TIMEOUT,
        );
        assert_eq!(handler_tiny, now);
        assert_eq!(
            req_tiny.duration_since(handler_tiny),
            Duration::from_millis(100)
        );
    }

    #[test]
    fn socket_identity_detects_replacement_and_removal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("health.sock");
        let first_listener = std::os::unix::net::UnixListener::bind(&path)?;
        let first_id = super::socket_identity(&path)?.context("bound socket identity")?;

        std::fs::remove_file(&path)?;
        assert_eq!(super::socket_identity(&path)?, None);

        let second_listener = std::os::unix::net::UnixListener::bind(&path)?;
        let second_id = super::socket_identity(&path)?.context("replacement socket identity")?;
        assert_ne!(first_id, second_id);

        std::fs::remove_file(&path)?;
        std::fs::write(&path, b"not a socket")?;
        assert_eq!(super::socket_identity(&path)?, None);

        drop(first_listener);
        drop(second_listener);
        Ok(())
    }

    #[tokio::test]
    async fn server_health_peer_auth_and_persistence_error_paths() {
        // fast_status_path_for_socket collision error
        let collision = super::fast_status_path_for_socket(std::path::Path::new("/tmp/omg.status"))
            .expect_err("colliding status path must fail");
        assert!(collision.to_string().contains("collides"));

        // socket_identity non-NotFound I/O error (ENOTDIR)
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("regular");
        std::fs::write(&file, b"x").expect("regular file");
        assert!(super::socket_identity(&file.join("child.sock")).is_err());

        // run_with_status_path missing socket error
        let real_sock = dir.path().join("real.sock");
        let listener = UnixListener::bind(&real_sock).expect("bind");
        let pm = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
            "arch",
            dir.path(),
        ));
        let state = Arc::new(
            DaemonState::new_isolated(dir.path(), super::super::index::PackageIndex::empty(), pm)
                .expect("state"),
        );
        let missing_err = super::run_with_status_path(
            listener,
            Arc::clone(&state),
            dir.path().join("missing.sock"),
            dir.path().join("omg.status"),
        )
        .await
        .expect_err("missing socket must fail startup");
        assert!(
            missing_err
                .to_string()
                .contains("missing or not a Unix socket")
        );

        // accept_peer_authorized true & false
        assert!(super::accept_peer_authorized(Ok(1000), 1000));
        assert!(!super::accept_peer_authorized(Ok(2000), 1000));

        // evaluate_socket_health all outcomes
        let id1 = super::SocketIdentity { dev: 1, ino: 10 };
        let id2 = super::SocketIdentity { dev: 1, ino: 20 };
        assert!(super::evaluate_socket_health(
            &real_sock,
            id1,
            Ok(Ok(Some(id1)))
        ));
        assert!(!super::evaluate_socket_health(
            &real_sock,
            id1,
            Ok(Ok(Some(id2)))
        ));
        assert!(!super::evaluate_socket_health(
            &real_sock,
            id1,
            Ok(Ok(None))
        ));
        assert!(!super::evaluate_socket_health(
            &real_sock,
            id1,
            Ok(Err(std::io::Error::other("stat failed")))
        ));
        let join_err =
            tokio::task::spawn_blocking(|| -> std::io::Result<Option<super::SocketIdentity>> {
                panic!("health panic")
            })
            .await
            .expect_err("panic");
        assert!(!super::evaluate_socket_health(
            &real_sock,
            id1,
            Err(join_err)
        ));

        // persist_status_if_current warns on malformed disk cache without panicking
        std::fs::write(dir.path().join("status-cache.json"), b"not json").expect("malformed");
        let status = Arc::new(
            crate::daemon::status_policy::status_snapshot(1, 1, 0, 0, vec![], Some((0, 0))).0,
        );
        super::persist_status_if_current(
            &state,
            &state.index_snapshot(),
            state.cache_generation(),
            &status,
        );

        // log_status_persist_join logs panics cleanly
        super::log_status_persist_join(Ok(()));
        let persist_panic = tokio::task::spawn_blocking(|| panic!("persist panic"))
            .await
            .expect_err("panic");
        super::log_status_persist_join(Err(persist_panic));
    }

    #[tokio::test]
    async fn drain_daemon_tasks_reports_panicked_workers_and_connections() {
        let token = CancellationToken::new();
        let mut workers = tokio::task::JoinSet::new();
        let mut connections = tokio::task::JoinSet::new();
        workers.spawn(async { panic!("worker failure") });
        connections.spawn(async { panic!("connection failure") });
        let err = super::drain_daemon_tasks(
            &token,
            &mut workers,
            &mut connections,
            Duration::from_secs(5),
        )
        .await
        .expect_err("panicked tasks must fail drain");
        assert!(
            err.to_string()
                .contains("Daemon task failed during shutdown")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn handle_client_times_out_and_handles_closed_peer_on_timeout_and_success() {
        use super::super::handlers::tests::{PausedInfoBackend, PausedLookup};
        use super::super::protocol::{encode_frame, split_frame};

        let dir = tempfile::tempdir().expect("tempdir");
        let backend = Arc::new(PausedInfoBackend {
            inner: crate::package_managers::mock::MockPackageManager::new_in("arch", dir.path()),
            started: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
            lookup: PausedLookup::Status,
        });
        let state = Arc::new(
            DaemonState::new_isolated(
                dir.path(),
                super::super::index::PackageIndex::empty(),
                backend.clone(),
            )
            .expect("state"),
        );

        // 1. Request times out and delivers timeout error envelope to client.
        let (client_stream, server_stream) = tokio::net::UnixStream::pair().expect("pair");
        let mut client = tokio_util::codec::Framed::new(
            client_stream,
            LengthDelimitedCodec::builder()
                .max_frame_length(super::super::protocol::MAX_FRAME_SIZE)
                .new_codec(),
        );
        let cancel = CancellationToken::new();
        let server_task = tokio::spawn(super::handle_client_with_idle_timeout(
            server_stream,
            Arc::clone(&state),
            Duration::from_mins(1),
            cancel.clone(),
        ));
        let req = encode_frame(&Request::Status { id: 101 }).expect("encode");
        client.send(req.into()).await.expect("send");
        backend.started.notified().await;
        tokio::time::advance(super::REQUEST_TIMEOUT).await;
        let reply_bytes = client.next().await.expect("frame").expect("ok");
        let (_, payload) = split_frame(&reply_bytes).expect("split");
        let reply: Response = bitcode::deserialize(payload).expect("decode");
        assert!(matches!(
            reply,
            Response::Error {
                id: 101,
                code: error_codes::INTERNAL_ERROR,
                ..
            }
        ));
        drop(client);
        server_task.await.expect("join").expect("clean exit");

        // 2. Client closes socket before timeout fires -> timed_out flush error breaks cleanly.
        let (client_stream, server_stream) = tokio::net::UnixStream::pair().expect("pair");
        let mut client = tokio_util::codec::Framed::new(
            client_stream,
            LengthDelimitedCodec::builder()
                .max_frame_length(super::super::protocol::MAX_FRAME_SIZE)
                .new_codec(),
        );
        let server_task = tokio::spawn(super::handle_client_with_idle_timeout(
            server_stream,
            Arc::clone(&state),
            Duration::from_mins(1),
            cancel.clone(),
        ));
        let req = encode_frame(&Request::Status { id: 102 }).expect("encode");
        client.send(req.into()).await.expect("send");
        backend.started.notified().await;
        drop(client);
        tokio::time::advance(super::REQUEST_TIMEOUT).await;
        server_task
            .await
            .expect("join")
            .expect("timeout flush failure exits cleanly");

        // 3. Client closes socket before successful response -> non-timeout write error propagates.
        let (client_stream, server_stream) = tokio::net::UnixStream::pair().expect("pair");
        let mut client = tokio_util::codec::Framed::new(
            client_stream,
            LengthDelimitedCodec::builder()
                .max_frame_length(super::super::protocol::MAX_FRAME_SIZE)
                .new_codec(),
        );
        let server_task = tokio::spawn(super::handle_client_with_idle_timeout(
            server_stream,
            Arc::clone(&state),
            Duration::from_mins(1),
            cancel,
        ));
        let req = encode_frame(&Request::Status { id: 103 }).expect("encode");
        client.send(req.into()).await.expect("send");
        backend.started.notified().await;
        drop(client);
        backend.resume.notify_one();
        assert!(server_task.await.expect("join").is_err());
    }

    #[tokio::test]
    async fn drain_daemon_tasks_reports_panicked_connection_task() {
        let cancel = CancellationToken::new();
        let mut workers = tokio::task::JoinSet::new();
        let mut connections = tokio::task::JoinSet::new();
        connections.spawn(async {
            panic!("simulated connection task panic");
        });
        let err = super::drain_daemon_tasks(
            &cancel,
            &mut workers,
            &mut connections,
            Duration::from_secs(2),
        )
        .await
        .expect_err("panicked connection task must surface as shutdown error");
        assert!(
            err.to_string()
                .contains("Daemon task failed during shutdown")
        );
    }

    #[tokio::test]
    async fn accept_and_spawn_client_rejects_mismatched_peer_uid() {
        use super::super::handlers::tests::{PausedInfoBackend, PausedLookup};
        use super::super::protocol::encode_frame;

        let dir = tempfile::tempdir().expect("tempdir");
        let backend = Arc::new(PausedInfoBackend {
            inner: crate::package_managers::mock::MockPackageManager::new_in("arch", dir.path()),
            started: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
            lookup: PausedLookup::Status,
        });
        let state = Arc::new(
            DaemonState::new_isolated(
                dir.path(),
                crate::daemon::index::PackageIndex::empty(),
                backend.clone(),
            )
            .expect("isolated state"),
        );
        let cancel = CancellationToken::new();
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let mut connections = tokio::task::JoinSet::new();
        let (_client_stream, server_stream) = tokio::net::UnixStream::pair().expect("pair");
        let wrong_uid = nix::unistd::getuid().as_raw().wrapping_add(1);
        assert!(!super::accept_and_spawn_client(
            server_stream,
            wrong_uid,
            &state,
            &cancel,
            &permits,
            &mut connections,
        ));
        assert!(connections.is_empty());

        // Matching UID spawns client task; closing the peer mid-request causes
        // handle_client to return Err(BrokenPipe) and hit the error-logging branch.
        let (client_stream, server_stream) = tokio::net::UnixStream::pair().expect("pair");
        assert!(super::accept_and_spawn_client(
            server_stream,
            nix::unistd::getuid().as_raw(),
            &state,
            &cancel,
            &permits,
            &mut connections,
        ));
        let mut client = tokio_util::codec::Framed::new(
            client_stream,
            LengthDelimitedCodec::builder()
                .max_frame_length(super::super::protocol::MAX_FRAME_SIZE)
                .new_codec(),
        );
        let req = encode_frame(&Request::Status { id: 104 }).expect("encode");
        client.send(req.into()).await.expect("send");
        backend.started.notified().await;
        drop(client);
        backend.resume.notify_one();
        while let Some(res) = connections.join_next().await {
            res.expect("client task joined");
        }
    }
}
