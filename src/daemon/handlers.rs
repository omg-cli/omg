//! Request handlers for the daemon

use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::index::PackageIndex;
#[cfg(feature = "fedora")]
use super::protocol::StatusAdvisorySummary;
use super::protocol::{
    DetailedPackageInfo, ExplicitResult, HealthStatus, PackageInfo, Request, RequestId, Response,
    ResponseResult, SearchResult, StatusMetadata, StatusResult, WirePackageSource, error_codes,
};
use super::state::read_lock;
#[cfg(all(test, feature = "arch"))]
use super::state::retire_alpm_worker;
pub use super::state::{DaemonState, GLOBAL_RATE_LIMIT_BURST, GLOBAL_RATE_LIMIT_HZ};
#[cfg(test)]
use super::state::{REFRESH_DEBOUNCE, RefreshDebounce, SystemBackendAccess};
use crate::core::metrics::GLOBAL_METRICS;
use crate::core::security::{AuditEventType, AuditSeverity, audit_log_nonblocking};
#[cfg(test)]
use crate::package_managers::PackageManager;
use crate::package_managers::VersionDisplay;
#[cfg(feature = "arch")]
use crate::package_managers::aur::{AUR_RPC_URL, info_detailed_at};

const PING_RESPONSE: &str = "pong";
const CACHE_CLEARED_MSG: &str = "cleared";
const DAEMON_INFO_BACKEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(feature = "arch")]
const DAEMON_INFO_AUR_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// Maximum length of search query
const MAX_QUERY_LENGTH: usize = 500;
/// Default search limit
const DEFAULT_SEARCH_LIMIT: usize = 50;
/// Backing cache limit shared by request searches and background prewarming.
pub(super) const MAX_SEARCH_LIMIT: usize = 1000;
/// Default number of suggestions returned
const DEFAULT_SUGGEST_LIMIT: usize = 10;
/// Maximum number of suggestions returned
const MAX_SUGGEST_LIMIT: usize = 50;
/// Cache size threshold for "degraded" health status
const HEALTH_DEGRADED_CACHE_THRESHOLD: usize = 50_000;
/// Cache size threshold for "unhealthy" health status
const HEALTH_UNHEALTHY_CACHE_THRESHOLD: usize = 100_000;
/// Failed request threshold for "unhealthy" health status. Compared against
/// failures in the trailing `FAILURE_HEALTH_WINDOW_MS` window, not the
/// lifetime total, so a long-lived daemon recovers once failures stop.
const HEALTH_UNHEALTHY_FAILURES_THRESHOLD: u64 = 1000;

/// Handle an incoming request
#[tracing::instrument(skip(state, request), fields(request_type = %request.variant_name(), id = request.id()))]
pub async fn handle_request(state: Arc<DaemonState>, request: Request) -> Response {
    GLOBAL_METRICS.inc_requests_total();

    if state.rate_limiter.check().is_err() {
        tracing::warn!("Rate limit exceeded for request");
        audit_log_nonblocking(
            AuditEventType::PolicyViolation,
            AuditSeverity::Warning,
            "daemon_handler",
            "Global rate limit exceeded",
        );
        GLOBAL_METRICS.inc_rate_limit_hits();
        GLOBAL_METRICS.inc_requests_failed();
        return Response::Error {
            id: request.id(),
            code: error_codes::RATE_LIMITED,
            message: "Rate limit exceeded. Please slow down.".to_string(),
        };
    }

    if let Request::Search { id, query, .. }
    | Request::Suggest { id, query, .. }
    | Request::DebianSearch { id, query, .. } = &request
    {
        if query.len() > MAX_QUERY_LENGTH {
            let message = match &request {
                Request::Suggest { .. } => "Query too long".to_string(),
                _ => format!("Query too long (max {MAX_QUERY_LENGTH} characters)"),
            };
            return validation_error(*id, message);
        }
        // These responses are independent of the installed and repository catalogs.
        let empty_result = match &request {
            Request::Search { .. } if query.is_empty() => {
                GLOBAL_METRICS.inc_search_requests();
                Some(ResponseResult::Search(SearchResult {
                    packages: Vec::new(),
                    total: 0,
                }))
            }
            Request::DebianSearch { .. } if query.is_empty() => {
                GLOBAL_METRICS.inc_search_requests();
                Some(ResponseResult::DebianSearch(Vec::new()))
            }
            Request::Suggest { limit, .. } if query.is_empty() || *limit == Some(0) => {
                Some(ResponseResult::Suggest(Vec::new()))
            }
            _ => None,
        };
        if let Some(result) = empty_result {
            return Response::Success { id: *id, result };
        }
        if !matches!(request, Request::DebianSearch { .. })
            && let Err(error) = state.heal_rpm_index_if_changed().await
        {
            return internal_error(
                *id,
                format!("Failed to refresh stale RPM package index: {error:#}"),
            );
        }
    }

    if let Request::Info { id, package } = &request
        && let Err(error) = validate_info_package_name(state.package_manager.name(), package)
    {
        return validation_error(*id, format!("Invalid package name: {error}"));
    }

    // `AlpmWorker::list_updates()` already observes `AlpmCatalogEpoch` and
    // reloads its own handle if needed; avoid a redundant observation and
    // unrelated `PackageIndex` rebuild on `ListUpdates`.
    #[cfg(feature = "arch")]
    let needs_index_heal = request.reads_arch_sync_catalog()
        && !(matches!(request, Request::ListUpdates { .. }) && state.has_alpm_worker());
    #[cfg(feature = "arch")]
    if needs_index_heal && let Err(error) = state.heal_index_if_catalog_changed().await {
        return internal_error(
            request.id(),
            format!("Failed to refresh stale package index: {error:#}"),
        );
    }

    match request {
        Request::Search { id, query, limit } => handle_search(state, id, query, limit).await,
        Request::Info { id, package } => handle_info(state, id, package).await,
        Request::Ping { id } => Response::Success {
            id,
            result: ResponseResult::Ping(PING_RESPONSE.to_string()),
        },
        Request::Status { id } => handle_status(state, id).await,
        Request::Explicit { id } => handle_list_explicit(state, id).await,
        Request::ExplicitCount { id } => handle_explicit_count(state, id).await,
        Request::SecurityAudit { id } => handle_security_audit(state, id).await,
        Request::CacheStats { id } => {
            let stats = state.cache.stats();
            Response::Success {
                id,
                result: ResponseResult::CacheStats {
                    size: stats.size,
                    max_size: stats.max_size,
                },
            }
        }
        Request::CacheClear { id } => handle_cache_clear(state, id).await,
        Request::RefreshIndex { id } => handle_refresh_index(state, id).await,
        Request::Metrics { id } => handle_metrics(id),
        Request::Suggest { id, query, limit } => handle_suggest(state, id, query, limit).await,
        Request::DebianSearch { id, query, limit } => {
            handle_debian_search(state, id, query, limit).await
        }
        Request::Health { id } => handle_health(&state, id),
        Request::ListUpdates { id } => handle_list_updates(state, id).await,
        Request::StatusMetadata { id } => handle_status_metadata(&state, id).await,
    }
}

fn finish_cache_clear(id: RequestId, outcome: Result<(), tokio::task::JoinError>) -> Response {
    match outcome {
        Ok(()) => Response::Success {
            id,
            result: ResponseResult::Message(CACHE_CLEARED_MSG.to_string()),
        },
        Err(error) => internal_error(id, format!("Cache clear task failed: {error}")),
    }
}

/// Clear both in-memory caches and persisted status snapshots on disk.
async fn handle_cache_clear(state: Arc<DaemonState>, id: RequestId) -> Response {
    finish_cache_clear(
        id,
        tokio::task::spawn_blocking(move || state.clear_all_caches()).await,
    )
}

#[cfg(feature = "arch")]
fn resolve_refresh_disk_changed(observation: anyhow::Result<bool>) -> bool {
    match observation {
        Ok(changed) => changed,
        Err(error) => {
            tracing::warn!(
                %error,
                "ALPM catalog observation failed during explicit refresh; forcing refresh"
            );
            true
        }
    }
}

/// Rebuild the package index from synchronized system databases and publish
/// it atomically. Existing requests continue using their previous immutable
/// snapshot until the swap completes.
async fn handle_refresh_index(state: Arc<DaemonState>, id: RequestId) -> Response {
    if !state.uses_production_backends() {
        return validation_error(id, "Index refresh is unavailable in an isolated daemon");
    }

    let observed_generation = state.index_generation.load(Ordering::Acquire);
    let refresh_guard = Arc::clone(&state.refresh_lock).lock_owned().await;
    if state.index_generation.load(Ordering::Acquire) != observed_generation {
        let packages = state.index_snapshot().len();
        tracing::debug!(packages, "Coalesced concurrent package index refresh");
        return Response::Success {
            id,
            result: ResponseResult::IndexRefreshed { packages },
        };
    }
    let can_debounce = {
        #[cfg(feature = "arch")]
        {
            state.has_alpm_worker()
        }
        #[cfg(not(feature = "arch"))]
        {
            false
        }
    };
    if can_debounce
        && state
            .refresh_debounce
            .should_skip(std::time::Instant::now(), false)
    {
        #[cfg(feature = "arch")]
        let disk_newer_than_loaded = resolve_refresh_disk_changed(state.catalog_needs_heal().await);
        #[cfg(not(feature = "arch"))]
        let disk_newer_than_loaded = false;

        if !disk_newer_than_loaded {
            if let Err(error) = state
                .refresh_system_backends(
                    refresh_guard,
                    #[cfg(feature = "arch")]
                    None,
                )
                .await
            {
                return internal_error(
                    id,
                    format!("Failed to refresh package backends: {error:#}"),
                );
            }
            let packages = state.index_snapshot().len();
            tracing::debug!(packages, "Debounced recent package index refresh");
            return Response::Success {
                id,
                result: ResponseResult::IndexRefreshed { packages },
            };
        }
    }

    let packages = match state.rebuild_production_index(refresh_guard).await {
        Ok(packages) => packages,
        Err(error) => {
            return internal_error(id, format!("Failed to rebuild package index: {error:#}"));
        }
    };
    state
        .refresh_debounce
        .record_completion(std::time::Instant::now());
    tracing::info!(packages, "Daemon package index refreshed");
    Response::Success {
        id,
        result: ResponseResult::IndexRefreshed { packages },
    }
}

/// Run an index search on the blocking pool. Both search handlers share
/// this so heavy scans never stall the async executor.
pub(super) async fn search_index_blocking(
    index: Arc<PackageIndex>,
    query: String,
) -> Result<Vec<PackageInfo>, String> {
    tokio::task::spawn_blocking(move || index.search(&query, MAX_SEARCH_LIMIT))
        .await
        .map_err(|error| error.to_string())
}

/// Return up to `limit` packages from an `Arc<Vec<PackageInfo>>` without
/// cloning the full cached vector. Moves in-place when uniquely owned, or
/// clones only the bounded `..limit` slice when shared with the cache
/// (Rust Performance Book: Heap Allocations).
fn take_packages(packages: Arc<Vec<PackageInfo>>, limit: usize) -> Vec<PackageInfo> {
    match Arc::try_unwrap(packages) {
        Ok(mut owned) => {
            owned.truncate(limit);
            owned
        }
        Err(shared) => {
            let count = shared.len().min(limit);
            shared[..count].to_vec()
        }
    }
}

#[derive(Clone, Copy)]
enum CachedSearchKind {
    Official,
    Debian,
}

impl CachedSearchKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Official => "Search",
            Self::Debian => "Debian search",
        }
    }
}

#[expect(clippy::result_large_err)]
fn unwrap_cached_search_results(
    id: RequestId,
    kind: CachedSearchKind,
    outcome: Result<Vec<PackageInfo>, String>,
) -> Result<Vec<PackageInfo>, Response> {
    match outcome {
        Ok(results) => Ok(results),
        Err(error) => Err(internal_error(
            id,
            format!("{} task failed: {error}", kind.label()),
        )),
    }
}

async fn search_cached_index(
    state: &DaemonState,
    id: RequestId,
    query: String,
    limit: Option<usize>,
    kind: CachedSearchKind,
) -> Result<(Vec<PackageInfo>, usize), Response> {
    let limit = limit.unwrap_or(DEFAULT_SEARCH_LIMIT).min(MAX_SEARCH_LIMIT);

    let cached = match kind {
        CachedSearchKind::Official => state.cache.get(&query),
        CachedSearchKind::Debian => state.cache.get_debian(&query),
    };
    if let Some(cached) = cached {
        GLOBAL_METRICS.inc_cache_hits();
        let total = cached.len();
        return Ok((take_packages(cached, limit), total));
    }

    GLOBAL_METRICS.inc_cache_misses();

    // The daemon index is the authoritative, already-loaded package catalog.
    // Cache the full result set and serve truncated views per request limit.
    let index = state.index_snapshot();
    let cache_gen = state.cache_generation();
    let mut results = unwrap_cached_search_results(
        id,
        kind,
        search_index_blocking(Arc::clone(&index), query.clone()).await,
    )?;
    if matches!(kind, CachedSearchKind::Debian) {
        for package in &mut results {
            package.source = WirePackageSource::Apt;
        }
    }
    let results = Arc::new(results);
    let total = results.len();
    state.with_current_index_at(&index, cache_gen, || match kind {
        CachedSearchKind::Official => state.cache.insert_arc(query, Arc::clone(&results)),
        CachedSearchKind::Debian => state.cache.insert_debian_arc(query, Arc::clone(&results)),
    });
    Ok((take_packages(results, limit), total))
}

/// Handle Debian search request
#[tracing::instrument(skip(state, query), fields(query_len = query.len()))]
async fn handle_debian_search(
    state: Arc<DaemonState>,
    id: RequestId,
    query: String,
    limit: Option<usize>,
) -> Response {
    if !crate::core::paths::test_mode()
        && !matches!(state.package_manager.name(), "apt" | "apt-pure")
    {
        return validation_error(
            id,
            format!(
                "Debian search is not supported by active '{}' backend",
                state.package_manager.name()
            ),
        );
    }

    GLOBAL_METRICS.inc_search_requests();

    match search_cached_index(&state, id, query, limit, CachedSearchKind::Debian).await {
        Ok((packages, _)) => Response::Success {
            id,
            result: ResponseResult::DebianSearch(packages),
        },
        Err(response) => response,
    }
}

/// Pure health-status decision, split out from [`handle_health`] so the
/// thresholds are testable without a live daemon.
fn health_status(cache_size: usize, recent_failures: u64) -> &'static str {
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
fn handle_metrics(id: RequestId) -> Response {
    Response::Success {
        id,
        result: ResponseResult::Metrics(GLOBAL_METRICS.snapshot()),
    }
}

fn finish_suggest(id: RequestId, outcome: Result<Vec<String>, tokio::task::JoinError>) -> Response {
    match outcome {
        Ok(results) => Response::Success {
            id,
            result: ResponseResult::Suggest(results),
        },
        Err(error) => internal_error(id, format!("Suggest task failed: {error}")),
    }
}

/// Handle suggest request
async fn handle_suggest(
    state: Arc<DaemonState>,
    id: RequestId,
    query: String,
    limit: Option<usize>,
) -> Response {
    let limit = limit
        .unwrap_or(DEFAULT_SUGGEST_LIMIT)
        .min(MAX_SUGGEST_LIMIT);
    let index = state.index_snapshot();

    // Run fuzzy search in blocking thread
    finish_suggest(
        id,
        tokio::task::spawn_blocking(move || index.suggest(&query, limit)).await,
    )
}

/// Handle search request
#[tracing::instrument(skip(state, query), fields(query_len = query.len()))]
async fn handle_search(
    state: Arc<DaemonState>,
    id: RequestId,
    query: String,
    limit: Option<usize>,
) -> Response {
    GLOBAL_METRICS.inc_search_requests();

    match search_cached_index(&state, id, query, limit, CachedSearchKind::Official).await {
        Ok((packages, total)) => Response::Success {
            id,
            result: ResponseResult::Search(SearchResult { packages, total }),
        },
        Err(response) => response,
    }
}

fn validate_info_package_name(manager_name: &str, package: &str) -> anyhow::Result<()> {
    #[cfg(feature = "fedora")]
    if manager_name == "dnf" {
        return crate::package_managers::DnfPackageManager::validate_query_selector(package);
    }
    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    if matches!(manager_name, "apt" | "apt-pure") {
        return crate::core::security::validation::validate_debian_package_selector(package)
            .map_err(anyhow::Error::from);
    }
    let _ = manager_name;
    crate::core::security::validate_package_name(package).map_err(anyhow::Error::from)
}

fn cache_detailed_info(
    state: &DaemonState,
    index: &Arc<PackageIndex>,
    cache_gen: u64,
    detailed: &Arc<DetailedPackageInfo>,
) {
    state.with_current_index_at(index, cache_gen, || {
        state.cache.insert_info_arc(Arc::clone(detailed));
    });
}

/// Handle info request
#[tracing::instrument(skip(state, package))]
async fn handle_info(state: Arc<DaemonState>, id: RequestId, package: String) -> Response {
    GLOBAL_METRICS.inc_info_requests();

    // DNF resolves installed architecture/build ambiguity against its current RPM
    // snapshot. Repository records and name-keyed daemon caches cannot own that
    // selection, including a canonical name cached by a prior full NEVRA query.
    let cache_info = state.package_manager.name() != "dnf";

    if cache_info && let Some(cached) = state.cache.get_info(&package) {
        GLOBAL_METRICS.inc_cache_hits();
        return Response::Success {
            id,
            result: ResponseResult::Info(Arc::unwrap_or_clone(cached)),
        };
    }

    if cache_info && state.cache.is_info_miss(&package) {
        return not_found_error(id, format!("Package not found: {package}"));
    }

    GLOBAL_METRICS.inc_cache_misses();

    // 2. Try official index (instant hash lookup).
    let index = state.index_snapshot();
    let cache_gen = state.cache_generation();
    if cache_info && let Some(pkg) = index.get(&package) {
        let info = Arc::new(pkg);
        cache_detailed_info(&state, &index, cache_gen, &info);
        return Response::Success {
            id,
            result: ResponseResult::Info(Arc::unwrap_or_clone(info)),
        };
    }

    // 3. Try Package Manager Backend. Only a genuine `Ok(None)` falls through
    // to the next source; backend errors and timeouts are reported explicitly
    // instead of being silently converted into "package not found".
    match tokio::time::timeout(
        DAEMON_INFO_BACKEND_TIMEOUT,
        state.package_manager.info(&package),
    )
    .await
    {
        Ok(Ok(Some(info))) => {
            let detailed = Arc::new(DetailedPackageInfo {
                name: info.name,
                version: info.version.version_string(),
                description: info.description,
                url: String::new(), // info.url not in Package struct currently
                size: 0,
                download_size: 0,
                repo: if !cache_info && info.installed {
                    super::protocol::DNF_SYSTEM_REPO.into()
                } else {
                    String::new()
                },
                depends: Vec::new(),
                licenses: Vec::new(),
                source: WirePackageSource::Official,
            });
            if cache_info {
                cache_detailed_info(&state, &index, cache_gen, &detailed);
            }
            return Response::Success {
                id,
                result: ResponseResult::Info(Arc::unwrap_or_clone(detailed)),
            };
        }
        Ok(Ok(None)) => {}
        Ok(Err(error)) => {
            tracing::warn!("Info backend error for {package}: {error:#}");
            return internal_error(id, format!("Info backend failed for {package}: {error}"));
        }
        Err(_) => {
            tracing::warn!(
                "Info backend timed out after {DAEMON_INFO_BACKEND_TIMEOUT:?} for {package}"
            );
            return internal_error(
                id,
                format!(
                    "Info backend timed out after {} seconds",
                    DAEMON_INFO_BACKEND_TIMEOUT.as_secs()
                ),
            );
        }
    }

    // 4. Try AUR (arch only). AUR is best-effort for availability, but a
    // failed or timed-out lookup is surfaced loudly (mirroring step 3's
    // backend semantics) instead of silently masquerading as "not found".
    // Only an empty exact lookup falls through to the negative cache.
    #[cfg(feature = "arch")]
    if cache_info && state.has_alpm_worker() {
        match tokio::time::timeout(
            DAEMON_INFO_AUR_TIMEOUT,
            info_detailed_at(AUR_RPC_URL, &package),
        )
        .await
        {
            Ok(Ok(Some(pkg))) => {
                let detailed = Arc::new(DetailedPackageInfo {
                    name: pkg.name,
                    version: pkg.version,
                    description: pkg.description.unwrap_or_default(),
                    url: pkg.url.unwrap_or_default(),
                    size: 0,
                    download_size: 0,
                    repo: "aur".to_string(),
                    depends: pkg.depends.unwrap_or_default(),
                    licenses: pkg.license.unwrap_or_default(),
                    source: WirePackageSource::Aur,
                });

                cache_detailed_info(&state, &index, cache_gen, &detailed);
                return Response::Success {
                    id,
                    result: ResponseResult::Info(Arc::unwrap_or_clone(detailed)),
                };
            }
            Ok(Ok(None)) => {}
            Ok(Err(error)) => {
                tracing::warn!("AUR lookup failed for {package}: {error:#}");
                return internal_error(id, format!("AUR lookup failed for {package}: {error}"));
            }
            Err(_) => {
                tracing::warn!(
                    "AUR lookup timed out after {DAEMON_INFO_AUR_TIMEOUT:?} for {package}"
                );
                return internal_error(
                    id,
                    format!(
                        "AUR lookup timed out after {} seconds",
                        DAEMON_INFO_AUR_TIMEOUT.as_secs()
                    ),
                );
            }
        }
    }

    if cache_info {
        state.with_current_index_at(&index, cache_gen, || {
            state.cache.insert_info_miss(&package);
        });
    }

    not_found_error(id, format!("Package not found: {package}"))
}

async fn cached_status(state: &Arc<DaemonState>) -> Option<StatusResult> {
    if let Some(cached) = state.cache.get_status() {
        return Some(Arc::unwrap_or_clone(cached));
    }

    let state_clone = Arc::clone(state);
    let cached_result = tokio::task::spawn_blocking(move || {
        state_clone
            .persistent
            .get_status(state_clone.cache.status_ttl())
    })
    .await;

    match cached_result {
        // A disk hit does not promote the old status into a fresh memory TTL.
        Ok(Ok(cached)) => return cached,
        Ok(Err(error)) => {
            tracing::warn!("Failed to read persisted status cache: {error}");
        }
        Err(error) => {
            tracing::warn!("Status cache task failed: {error}");
        }
    }
    None
}

/// Handle status request
#[tracing::instrument(skip(state))]
async fn handle_status(state: Arc<DaemonState>, id: RequestId) -> Response {
    GLOBAL_METRICS.inc_status_requests();
    let rpm_catalog = state.uses_rpm_catalog();
    if !rpm_catalog && let Some(cached) = cached_status(&state).await {
        GLOBAL_METRICS.inc_cache_hits();
        return Response::Success {
            id,
            result: ResponseResult::Status(cached),
        };
    }

    // METRICS: Cache miss - need to query system
    GLOBAL_METRICS.inc_cache_misses();

    // DNF install reasons and repository metadata can change independently of
    // RPM inventory. Its observation can only carry forward advisory coverage.
    #[cfg(feature = "fedora")]
    let observed_status = if rpm_catalog {
        state.cache.observed_status()
    } else {
        None
    };
    let status_result = state.status_counts().await;

    match status_result {
        Ok((total, explicit, orphans, updates)) => {
            let (res, cacheable) = super::status_policy::status_snapshot(
                total,
                explicit,
                orphans,
                updates,
                read_lock(&state.runtime_versions).clone(),
                None,
            );
            debug_assert!(!cacheable);

            #[cfg(feature = "fedora")]
            let res = if let Some((cached, observation)) = observed_status
                && total == cached.total_packages
                && state
                    .observed_rpm_status_is_current(&cached, observation)
                    .await
            {
                StatusResult {
                    security_vulnerabilities: cached.security_vulnerabilities,
                    security_unknown_packages: cached.security_unknown_packages,
                    vulnerabilities_scanned: cached.vulnerabilities_scanned,
                    ..res
                }
            } else {
                res
            };

            Response::Success {
                id,
                result: ResponseResult::Status(res),
            }
        }
        Err(error) => internal_error(id, format!("Failed to get system status: {error}")),
    }
}

#[cfg_attr(
    not(feature = "fedora"),
    allow(
        clippy::unused_async,
        reason = "RPM observation validation is asynchronous"
    )
)]
async fn handle_status_metadata(state: &DaemonState, id: RequestId) -> Response {
    GLOBAL_METRICS.inc_status_requests();
    #[cfg(feature = "fedora")]
    let rpm_advisories = if state.uses_rpm_catalog()
        && let Some((cached, observation)) = state.cache.observed_status()
        && let Some((findings, unknown_packages)) = cached.scanned_vulnerability_summary()
        && let Some(inventory_fingerprint) = observation.rpm_inventory_fingerprint()
        && state
            .observed_rpm_status_is_current(&cached, observation)
            .await
    {
        Some(StatusAdvisorySummary {
            installed_packages: cached.total_packages,
            inventory_fingerprint,
            findings,
            unknown_packages,
        })
    } else {
        None
    };
    #[cfg(not(feature = "fedora"))]
    let rpm_advisories = None;

    let runtime_versions = read_lock(&state.runtime_versions).clone();
    Response::Success {
        id,
        result: ResponseResult::StatusMetadata(StatusMetadata {
            runtime_versions,
            rpm_advisories,
        }),
    }
}

/// Handle security audit request
async fn handle_security_audit(state: Arc<DaemonState>, id: RequestId) -> Response {
    GLOBAL_METRICS.inc_security_audit_requests();
    match state.scan_security().await {
        Ok(result) => Response::Success {
            id,
            result: ResponseResult::SecurityAudit(result),
        },
        Err(error) => internal_error(id, error.to_string()),
    }
}

/// Handle list explicit request
async fn handle_list_explicit(state: Arc<DaemonState>, id: RequestId) -> Response {
    let use_cache = state.caches_explicit_packages();
    if use_cache && let Some(cached) = state.cache.get_explicit() {
        return Response::Success {
            id,
            result: ResponseResult::Explicit(ExplicitResult {
                packages: Arc::unwrap_or_clone(cached),
            }),
        };
    }

    let index_and_gen = use_cache.then(|| (state.index_snapshot(), state.cache_generation()));
    let packages_result = state.explicit_packages().await;

    match packages_result {
        Ok(packages) => {
            let packages = if let Some((index, cache_gen)) = index_and_gen {
                let shared = Arc::new(packages);
                state.with_current_index_at(&index, cache_gen, || {
                    state.cache.update_explicit_arc(Arc::clone(&shared));
                });
                Arc::unwrap_or_clone(shared)
            } else {
                packages
            };
            Response::Success {
                id,
                result: ResponseResult::Explicit(ExplicitResult { packages }),
            }
        }
        Err(error) => internal_error(id, format!("Failed to list explicit packages: {error}")),
    }
}

/// Handle explicit package count request
async fn handle_explicit_count(state: Arc<DaemonState>, id: RequestId) -> Response {
    let use_cache = state.caches_explicit_packages();
    if use_cache && let Some(cached) = state.cache.get_explicit_count() {
        return Response::Success {
            id,
            result: ResponseResult::ExplicitCount(cached),
        };
    }

    let index_and_gen = use_cache.then(|| (state.index_snapshot(), state.cache_generation()));
    match state.explicit_packages().await {
        Ok(packages) => {
            let count = packages.len();
            if let Some((index, cache_gen)) = index_and_gen {
                let shared = Arc::new(packages);
                state.with_current_index_at(&index, cache_gen, || {
                    state.cache.update_explicit_arc(shared);
                });
            }
            Response::Success {
                id,
                result: ResponseResult::ExplicitCount(count),
            }
        }
        Err(error) => internal_error(id, format!("Failed to count explicit packages: {error}")),
    }
}

/// Create a validation error response with logging and metrics
#[cold]
#[inline(never)]
fn validation_error(id: RequestId, message: impl Into<String>) -> Response {
    let msg = message.into();
    audit_log_nonblocking(
        AuditEventType::PolicyViolation,
        AuditSeverity::Warning,
        "daemon_handler",
        &msg,
    );
    GLOBAL_METRICS.inc_validation_failures();
    GLOBAL_METRICS.inc_requests_failed();
    Response::Error {
        id,
        code: error_codes::INVALID_PARAMS,
        message: msg,
    }
}

/// Resident memory of the daemon process in MiB, parsed from procfs.
/// `/proc/self/status` is a kernel virtual file served from memory (no
/// device I/O), so the synchronous read is effectively free.
fn process_rss_mb() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_process_rss_mb(&status)
}

fn parse_process_rss_mb(status: &str) -> Option<u64> {
    let line = status.lines().find(|line| line.starts_with("VmRSS:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb / 1024)
}

fn handle_health(state: &Arc<DaemonState>, id: RequestId) -> Response {
    let uptime_seconds = state.start_time.elapsed().as_secs();
    // Use O(1) approximate entry count on the Health hot path instead of
    // forcing `moka::sync::Cache::run_pending_tasks()` (moka docs).
    let cache_size = state.cache.approx_stats().size;
    let metrics = GLOBAL_METRICS.snapshot();
    let active_connections = metrics.active_connections;
    let recent_failures = GLOBAL_METRICS.recent_request_failures();

    let memory_usage_mb = process_rss_mb().unwrap_or(0);

    let status = health_status(cache_size, recent_failures).to_string();

    Response::Success {
        id,
        result: ResponseResult::Health(HealthStatus {
            status,
            uptime_seconds,
            memory_usage_mb,
            cache_size,
            active_connections,
            background_worker_failures: state.background_worker_failures(),
        }),
    }
}

// The ALPM worker applies IgnorePkg and IgnoreGroup to its own catalog snapshot.
// Reopening pacman.conf here would mix two generations of configuration.
async fn handle_list_updates(state: Arc<DaemonState>, id: RequestId) -> Response {
    #[cfg(feature = "arch")]
    let updates_result = match state.clone_alpm_worker() {
        Some(worker) => worker.list_updates().await,
        None => state.package_manager.list_updates().await,
    };

    #[cfg(not(feature = "arch"))]
    let updates_result = state.package_manager.list_updates().await;

    match updates_result {
        Ok(updates) => Response::Success {
            id,
            result: ResponseResult::ListUpdates(updates),
        },
        Err(error) => internal_error(id, format!("Failed to list updates: {error}")),
    }
}

/// Create an internal error response with metrics
#[cold]
#[inline(never)]
fn internal_error(id: RequestId, message: impl Into<String>) -> Response {
    GLOBAL_METRICS.inc_requests_failed();
    Response::Error {
        id,
        code: error_codes::INTERNAL_ERROR,
        message: message.into(),
    }
}

/// Create a not found error response
#[cold]
#[inline(never)]
fn not_found_error(id: RequestId, message: impl Into<String>) -> Response {
    Response::Error {
        id,
        code: error_codes::PACKAGE_NOT_FOUND,
        message: message.into(),
    }
}

#[cfg(test)]
#[path = "handlers_tests.rs"]
pub(super) mod tests;

#[cfg(all(test, unix))]
#[path = "audit_transport_tests.rs"]
mod audit_transport_tests;

#[cfg(test)]
mod coverage_tests {
    use super::*;

    #[tokio::test]
    async fn blocking_task_join_errors_map_to_internal_error() {
        let clear_panic = tokio::task::spawn_blocking(|| -> () { panic!("clear boom") })
            .await
            .expect_err("panicking task must return JoinError");
        assert!(matches!(
            finish_cache_clear(7, Err(clear_panic)),
            Response::Error {
                id: 7,
                code: error_codes::INTERNAL_ERROR,
                ..
            }
        ));

        let suggest_panic =
            tokio::task::spawn_blocking(|| -> Vec<String> { panic!("suggest boom") })
                .await
                .expect_err("panicking task must return JoinError");
        assert!(matches!(
            finish_suggest(8, Err(suggest_panic)),
            Response::Error {
                id: 8,
                code: error_codes::INTERNAL_ERROR,
                ..
            }
        ));
    }

    #[cfg(feature = "arch")]
    #[tokio::test]
    async fn arch_refresh_debounce_and_alpm_worker_list_updates_paths() {
        assert!(!resolve_refresh_disk_changed(Ok(false)));
        assert!(resolve_refresh_disk_changed(Ok(true)));
        assert!(resolve_refresh_disk_changed(Err(anyhow::anyhow!(
            "simulated observation failure"
        ))));

        let dir = tempfile::tempdir().expect("tempdir");
        let pm = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
            "arch",
            dir.path(),
        ));
        let state = Arc::new(
            DaemonState::new_isolated(dir.path(), PackageIndex::empty(), pm).expect("state"),
        );

        let (started_tx, _started_rx) = std::sync::mpsc::channel();
        let shutdown_started = Arc::new(tokio::sync::Notify::new());
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let worker = Arc::new(
            crate::package_managers::alpm_worker::worker_with_shutdown_gate(
                started_tx,
                shutdown_started,
                release_rx,
            ),
        );
        {
            let mut backends = super::super::state::write_lock(&state.system_backends);
            *backends = SystemBackendAccess::Production {
                alpm_worker: Some(Arc::clone(&worker)),
            };
        }

        // Exercise `handle_list_updates` taking the `Some(worker)` branch.
        let list_task = tokio::spawn(handle_list_updates(Arc::clone(&state), 91));
        // Exercise debounced `handle_refresh_index` error when `native_tasks` is closed.
        let live_epoch = crate::package_managers::pacman_db::AlpmCatalogEpoch::observe()
            .expect("live ALPM epoch on Arch");
        super::super::state::write_lock(&state.index).epoch = live_epoch;
        state
            .refresh_debounce
            .record_completion(std::time::Instant::now());
        state.native_tasks.close();
        let refresh_resp = handle_refresh_index(Arc::clone(&state), 92).await;
        assert!(matches!(
            refresh_resp,
            Response::Error {
                id: 92,
                code: error_codes::INTERNAL_ERROR,
                ..
            }
        ));

        // Release the worker's shutdown gate and retire it cleanly.
        let _ = release_tx.send(());
        drop(worker);
        {
            let mut backends = super::super::state::write_lock(&state.system_backends);
            *backends = SystemBackendAccess::Isolated;
        }
        let list_resp = list_task.await.expect("list_updates task");
        assert!(matches!(
            list_resp,
            Response::Error {
                id: 91,
                code: error_codes::INTERNAL_ERROR,
                ..
            }
        ));
    }

    #[test]
    fn cached_search_task_errors_include_kind_label() {
        let ok = unwrap_cached_search_results(10, CachedSearchKind::Official, Ok(vec![]))
            .expect("ok results pass through");
        assert!(ok.is_empty());

        let official_err = unwrap_cached_search_results(
            11,
            CachedSearchKind::Official,
            Err("join boom".to_string()),
        )
        .expect_err("official search error must map to Response::Error");
        assert!(matches!(
            official_err,
            Response::Error {
                id: 11,
                code: error_codes::INTERNAL_ERROR,
                message,
            } if message == "Search task failed: join boom"
        ));

        let debian_err = unwrap_cached_search_results(
            12,
            CachedSearchKind::Debian,
            Err("join boom".to_string()),
        )
        .expect_err("debian search error must map to Response::Error");
        assert!(matches!(
            debian_err,
            Response::Error {
                id: 12,
                code: error_codes::INTERNAL_ERROR,
                message,
            } if message == "Debian search task failed: join boom"
        ));
    }

    #[cfg(feature = "arch")]
    #[serial_test::serial]
    #[tokio::test]
    async fn arch_debounced_refresh_index_succeeds_without_rebuilding() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pm = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
            "arch",
            dir.path(),
        ));
        let state = Arc::new(
            DaemonState::new_isolated(dir.path(), PackageIndex::empty(), pm).expect("state"),
        );

        let (started_tx, _started_rx) = std::sync::mpsc::channel();
        let shutdown_started = Arc::new(tokio::sync::Notify::new());
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let worker = Arc::new(
            crate::package_managers::alpm_worker::worker_with_shutdown_gate(
                started_tx,
                shutdown_started,
                release_rx,
            ),
        );
        // Release the mock worker's shutdown gate immediately so retirement during
        // debounced backend refresh completes without blocking.
        let _ = release_tx.send(());
        {
            let mut backends = super::super::state::write_lock(&state.system_backends);
            *backends = SystemBackendAccess::Production {
                alpm_worker: Some(worker),
            };
        }

        let live_epoch = crate::package_managers::pacman_db::AlpmCatalogEpoch::observe()
            .expect("live ALPM epoch on Arch");
        super::super::state::write_lock(&state.index).epoch = live_epoch;
        state
            .refresh_debounce
            .record_completion(std::time::Instant::now());

        let refresh_resp = handle_refresh_index(Arc::clone(&state), 93).await;
        assert!(matches!(
            refresh_resp,
            Response::Success {
                id: 93,
                result: ResponseResult::IndexRefreshed { packages: 0 },
            }
        ));

        state
            .drain_native_backends(std::time::Duration::from_secs(5))
            .await
            .expect("drain live ALPM worker");
    }
}
