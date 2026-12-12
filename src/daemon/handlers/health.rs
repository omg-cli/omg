//! Daemon health checks and metrics snapshots.

use super::DaemonState;
use crate::core::metrics::GLOBAL_METRICS;
use crate::daemon::protocol::{HealthStatus, RequestId, Response, ResponseResult};

/// Cache size threshold for "degraded" health status
const HEALTH_DEGRADED_CACHE_THRESHOLD: usize = 50_000;
/// Cache size threshold for "unhealthy" health status
const HEALTH_UNHEALTHY_CACHE_THRESHOLD: usize = 100_000;
/// Failed request threshold for "unhealthy" health status. Compared against
/// failures in the trailing `FAILURE_HEALTH_WINDOW_MS` window, not the
/// lifetime total, so a long-lived daemon recovers once failures stop.
pub(super) const HEALTH_UNHEALTHY_FAILURES_THRESHOLD: u64 = 1000;

/// Pure health-status decision, split out from [`health_snapshot`] so the
/// thresholds are testable without a live daemon.
pub(super) fn health_status(cache_size: usize, recent_failures: u64) -> &'static str {
    if cache_size > HEALTH_UNHEALTHY_CACHE_THRESHOLD
        || recent_failures > HEALTH_UNHEALTHY_FAILURES_THRESHOLD
    {
        "unhealthy"
    } else if cache_size > HEALTH_DEGRADED_CACHE_THRESHOLD {
        "degraded"
    } else {
        "healthy"
    }
}

/// Handle metrics request
pub(super) fn handle_metrics(id: RequestId) -> Response {
    let snapshot = GLOBAL_METRICS.snapshot();

    // Map internal metrics snapshot to protocol snapshot
    // This decouples the internal representation from the wire format
    let protocol_snapshot = crate::daemon::protocol::MetricsSnapshot {
        requests_total: snapshot.requests_total,
        requests_failed: snapshot.requests_failed,
        rate_limit_hits: snapshot.rate_limit_hits,
        validation_failures: snapshot.validation_failures,
        active_connections: snapshot.active_connections,
        security_audit_requests: snapshot.security_audit_requests,
        bytes_received: snapshot.bytes_received,
        bytes_sent: snapshot.bytes_sent,
        cache_hits: snapshot.cache_hits,
        cache_misses: snapshot.cache_misses,
        search_requests: snapshot.search_requests,
        info_requests: snapshot.info_requests,
        status_requests: snapshot.status_requests,
    };

    Response::Success {
        id,
        result: ResponseResult::Metrics(protocol_snapshot),
    }
}

/// Resident memory of the daemon process in MiB, parsed from procfs.
pub(super) fn process_rss_mb() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_process_rss_mb(&status)
}

pub(super) fn parse_process_rss_mb(status: &str) -> Option<u64> {
    let line = status.lines().find(|line| line.starts_with("VmRSS:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb / 1024)
}

pub(super) fn health_snapshot(state: &DaemonState) -> ResponseResult {
    let uptime_seconds = state.start_time.elapsed().as_secs();
    let cache_size = state.cache.stats().size;
    let metrics = GLOBAL_METRICS.snapshot();
    let active_connections = metrics.active_connections;
    let recent_failures = GLOBAL_METRICS.recent_request_failures();

    let memory_usage_mb = process_rss_mb().unwrap_or(0);

    let status = health_status(cache_size, recent_failures).to_string();

    ResponseResult::Health(HealthStatus {
        status,
        uptime_seconds,
        memory_usage_mb,
        cache_size,
        active_connections,
        background_worker_failures: state.background_worker_failures(),
    })
}
