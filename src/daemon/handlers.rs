//! Shared daemon state and request dispatch.

mod catalog;
mod health;
mod info;
mod native;
mod search;
mod status;

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anyhow::Context;
use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};

use super::cache::PackageCache;
use super::index::PackageIndex;
use super::protocol::{Request, RequestId, Response, ResponseResult, SearchResult, error_codes};
use crate::core::metrics::GLOBAL_METRICS;
use crate::core::security::{AuditEventType, AuditSeverity, audit_log_nonblocking};
use crate::package_managers::{InstalledCatalogObservation, PackageManager, get_package_manager};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use catalog::{RefreshDebounce, handle_refresh_index, load_observed_index};
use health::{handle_metrics, health_snapshot};
use info::handle_info;
use native::{SystemBackendAccess, handle_list_updates};
pub(super) use search::search_index_blocking;
use search::{MAX_QUERY_LENGTH, handle_debian_search, handle_search, handle_suggest};
use status::{
    handle_explicit_count, handle_list_explicit, handle_security_audit, handle_status,
    handle_status_metadata,
};

const PING_RESPONSE: &str = "pong";
const CACHE_CLEARED_MSG: &str = "cleared";
pub const GLOBAL_RATE_LIMIT_HZ: u32 = 100;
pub const GLOBAL_RATE_LIMIT_BURST: u32 = 200;

/// Serialize blocking work within each budget. Cache requests get a separate
/// budget so a long catalog rebuild cannot starve health probes.
/// Shutdown drains started jobs and a dropped caller cancels queued jobs.
#[derive(Clone)]
struct BlockingWork {
    budget: Arc<tokio::sync::Semaphore>,
    tasks: tokio_util::task::TaskTracker,
}

impl BlockingWork {
    fn new(tasks: tokio_util::task::TaskTracker) -> Self {
        Self {
            budget: Arc::new(tokio::sync::Semaphore::new(1)),
            tasks,
        }
    }

    async fn run<T: Send + 'static>(
        self,
        work: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
    ) -> anyhow::Result<T> {
        let permit = self.budget.acquire_owned().await?;
        let lifecycle = self.tasks.clone();
        anyhow::ensure!(!lifecycle.is_closed(), "Daemon is shutting down");
        let job = self.tasks.spawn_blocking(move || {
            let _permit = permit;
            anyhow::ensure!(!lifecycle.is_closed(), "Daemon is shutting down");
            work()
        });
        tokio_util::task::AbortOnDropHandle::new(job).await?
    }
}

/// Index contents and their source observation are one publication unit.
struct PublishedIndex {
    index: Arc<PackageIndex>,
    installed_observation: Option<Arc<dyn InstalledCatalogObservation>>,
    #[cfg(feature = "arch")]
    epoch: crate::package_managers::pacman_db::AlpmCatalogEpoch,
}

/// Daemon state shared across handlers.
///
/// Fields are visible only to the daemon subtree (`server`, worker tasks);
/// external consumers go through `DaemonState::new` and IPC responses.
pub struct DaemonState {
    pub(super) audit_log_path: PathBuf,
    pub(super) runtime_data_dir: PathBuf,
    pub(super) cache: PackageCache,
    pub(super) persistent: super::db::PersistentCache,
    pub(super) package_manager: Arc<dyn PackageManager>,
    vulnerability_scanner: Arc<dyn crate::core::security::vulnerability::VulnerabilitySource>,
    security_scan_lock: tokio::sync::Mutex<()>,
    pub(super) background_security_scans: bool,
    index: RwLock<PublishedIndex>,
    fast_status_path: OnceLock<PathBuf>,
    /// Locked because RefreshIndex must swap in a fresh AlpmWorker: libalpm
    /// caches loaded syncdbs in memory and never revalidates them on disk, so
    /// a worker that predates `omg sync` serves a frozen update list forever.
    system_backends: Arc<RwLock<SystemBackendAccess>>,
    refresh_lock: Arc<tokio::sync::Mutex<()>>,
    catalog_work: BlockingWork,
    cache_work: BlockingWork,
    native_tasks: tokio_util::task::TaskTracker,
    refresh_debounce: RefreshDebounce,
    index_generation: AtomicU64,
    pub(super) runtime_versions: Arc<RwLock<Vec<(String, String)>>>,
    pub(super) rate_limiter: Arc<RateLimiter<NotKeyed, InMemoryState, DefaultClock>>,
    pub(super) start_time: std::time::Instant,
    background_worker_failures: AtomicU64,
}

impl DaemonState {
    pub(super) fn remember_fast_status_path(&self, path: PathBuf) -> &Path {
        self.fast_status_path.get_or_init(|| path).as_path()
    }

    pub fn new() -> anyhow::Result<Self> {
        let selected_backend = crate::package_managers::resolve_backend()?;
        let data_dir = crate::core::paths::daemon_data_dir();
        let persistent = Self::open_persistent_cache(&data_dir)?;
        let package_manager = get_package_manager()?;
        let load_catalog = || -> anyhow::Result<_> {
            let (index, observation) = if package_manager.name() == "dnf" {
                let manager = Arc::clone(&package_manager);
                std::thread::Builder::new()
                    .name("omg-catalog-init".into())
                    .spawn(move || {
                        let runtime = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()?;
                        runtime.block_on(load_observed_index(
                            manager,
                            BlockingWork::new(tokio_util::task::TaskTracker::new()),
                        ))
                    })?
                    .join()
                    .map_err(|_| {
                        anyhow::anyhow!("Package catalog initialization worker panicked")
                    })??
            } else {
                (PackageIndex::for_package_manager_blocking(Arc::clone(&package_manager))
                    .context("Failed to build package index. Ensure package databases are synced (run 'omg sync').")?, None)
            };
            Ok((index, SystemBackendAccess::production()?, observation))
        };
        #[cfg(feature = "arch")]
        let ((index, system_backends, installed_observation), index_epoch) =
            if selected_backend == crate::package_managers::Backend::Arch {
                crate::package_managers::pacman_db::AlpmCatalogEpoch::load_stable(
                    crate::package_managers::pacman_db::AlpmCatalogEpoch::observe,
                    load_catalog,
                )?
            } else {
                (
                    load_catalog()?,
                    crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH,
                )
            };
        #[cfg(not(feature = "arch"))]
        let _ = selected_backend;
        #[cfg(not(feature = "arch"))]
        let (index, system_backends, installed_observation) = load_catalog()?;

        Ok(Self::from_index(
            crate::core::paths::data_dir(),
            persistent,
            index,
            package_manager,
            system_backends,
            installed_observation,
            #[cfg(feature = "arch")]
            index_epoch,
        ))
    }

    /// Initialize daemon handlers with explicit isolated dependencies.
    ///
    /// # Errors
    ///
    /// Returns an error when the persistent cache cannot be opened at `data_dir`.
    pub fn new_isolated(
        data_dir: &Path,
        index: PackageIndex,
        package_manager: Arc<dyn PackageManager>,
    ) -> anyhow::Result<Self> {
        let persistent = Self::open_persistent_cache(data_dir)?;
        Ok(Self::from_index(
            data_dir.to_path_buf(),
            persistent,
            index,
            package_manager,
            SystemBackendAccess::Isolated,
            None,
            #[cfg(feature = "arch")]
            crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH,
        ))
    }

    /// Initialize an isolated daemon with an explicit vulnerability source.
    /// Production construction always uses the configured native source.
    ///
    /// # Errors
    ///
    /// Returns an error when the persistent cache cannot be opened at `data_dir`.
    pub fn new_isolated_with_scanner(
        data_dir: &Path,
        index: PackageIndex,
        package_manager: Arc<dyn PackageManager>,
        scanner: Arc<dyn crate::core::security::vulnerability::VulnerabilitySource>,
    ) -> anyhow::Result<Self> {
        let mut state = Self::new_isolated(data_dir, index, package_manager)?;
        state.vulnerability_scanner = scanner;
        Ok(state)
    }

    fn open_persistent_cache(data_dir: &Path) -> anyhow::Result<super::db::PersistentCache> {
        tracing::info!("Initializing daemon data directory: {:?}", data_dir);

        super::db::PersistentCache::new(data_dir).with_context(|| {
            format!(
                "Failed to initialize persistent cache at {}. \
                 Check permissions and disk space.",
                data_dir.display()
            )
        })
    }

    fn from_index(
        runtime_data_dir: PathBuf,
        persistent: super::db::PersistentCache,
        index: PackageIndex,
        package_manager: Arc<dyn PackageManager>,
        system_backends: SystemBackendAccess,
        installed_observation: Option<Arc<dyn InstalledCatalogObservation>>,
        #[cfg(feature = "arch")] index_epoch: crate::package_managers::pacman_db::AlpmCatalogEpoch,
    ) -> Self {
        tracing::info!("Package index loaded: {} packages", index.len());

        let cache = PackageCache::default();

        let quota = Quota::per_second(crate::core::safe_ops::nonzero_u32_or_default(
            GLOBAL_RATE_LIMIT_HZ,
            1,
        ))
        .allow_burst(crate::core::safe_ops::nonzero_u32_or_default(
            GLOBAL_RATE_LIMIT_BURST,
            1,
        ));
        let rate_limiter = Arc::new(RateLimiter::direct(quota));

        tracing::info!("Using package manager: {}", package_manager.name());

        // Pre-warm Debian package cache if on Debian/Ubuntu
        #[cfg(any(feature = "debian", feature = "debian-pure"))]
        if system_backends.is_production()
            && !crate::core::paths::test_mode()
            && package_manager.name() == "apt"
        {
            tracing::info!("Pre-warming Debian package cache...");
            let start = std::time::Instant::now();

            // Load the full index
            if let Err(error) = crate::package_managers::debian_db::ensure_index_loaded() {
                tracing::warn!("Failed to pre-warm Debian cache: {error}");
            } else {
                tracing::info!("Debian cache pre-warmed in {:?}", start.elapsed());
            }
        }

        let background_security_scans = system_backends.is_production();
        let native_tasks = tokio_util::task::TaskTracker::new();
        Self {
            audit_log_path: runtime_data_dir.join("audit/audit.jsonl"),
            runtime_data_dir,
            cache,
            persistent,
            package_manager,
            index: RwLock::new(PublishedIndex {
                index: Arc::new(index),
                installed_observation,
                #[cfg(feature = "arch")]
                epoch: index_epoch,
            }),
            fast_status_path: OnceLock::new(),
            vulnerability_scanner: Arc::new(
                crate::core::security::vulnerability::VulnerabilityScanner::new(),
            ),
            security_scan_lock: tokio::sync::Mutex::new(()),
            background_security_scans,
            system_backends: Arc::new(RwLock::new(system_backends)),
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            catalog_work: BlockingWork::new(native_tasks.clone()),
            cache_work: BlockingWork::new(native_tasks.clone()),
            native_tasks,
            refresh_debounce: RefreshDebounce::default(),
            index_generation: AtomicU64::new(0),
            runtime_versions: Arc::new(RwLock::new(Vec::new())),
            rate_limiter,
            start_time: std::time::Instant::now(),
            background_worker_failures: AtomicU64::new(0),
        }
    }

    /// Record one unexpected termination of the singleton status worker.
    pub(super) fn inc_background_worker_failures(&self) {
        self.background_worker_failures
            .fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub(super) fn background_worker_failures(&self) -> u64 {
        self.background_worker_failures.load(Ordering::Relaxed)
    }
}

// NOTE: DaemonState does not implement Default because initialization can fail.
// Use DaemonState::new() which returns Result<Self, anyhow::Error> to handle errors properly.

/// Handle an incoming request
#[tracing::instrument(skip(state), fields(request_type = %request.variant_name()))]
pub async fn handle_request(state: Arc<DaemonState>, request: Request) -> Response {
    // METRICS: Track total requests handled
    GLOBAL_METRICS.inc_requests_total();

    // SECURITY: Enforce rate limiting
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

    if let Request::Search { id, query, .. } | Request::Suggest { id, query, .. } = &request {
        if query.len() > MAX_QUERY_LENGTH {
            let message = match &request {
                Request::Suggest { .. } => "Query too long".to_string(),
                _ => format!("Query too long (max {MAX_QUERY_LENGTH} characters)"),
            };
            return validation_error(request.id(), message);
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
            Request::Suggest { limit, .. } if query.is_empty() || *limit == Some(0) => {
                Some(ResponseResult::Suggest(Vec::new()))
            }
            _ => None,
        };
        if let Some(result) = empty_result {
            return Response::Success { id: *id, result };
        }
        if let Err(error) = state.heal_rpm_index_if_changed().await {
            return internal_error(
                request.id(),
                format!("Failed to refresh stale RPM package index: {error:#}"),
            );
        }
    }

    #[cfg(feature = "arch")]
    if request.reads_arch_sync_catalog()
        && let Err(error) = state.heal_index_if_catalog_changed().await
    {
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
            cache_request(state, id, |state| {
                let stats = state.cache.stats();
                ResponseResult::CacheStats {
                    size: stats.size,
                    max_size: stats.max_size,
                }
            })
            .await
        }
        Request::CacheClear { id } => {
            cache_request(state, id, |state| {
                // Serialize invalidation timestamps with catalog publication.
                // Release the index before running pending cache maintenance.
                let published = state
                    .index
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.cache.invalidate_all();
                drop(published);
                state.cache.sync();
                ResponseResult::Message(CACHE_CLEARED_MSG.to_string())
            })
            .await
        }
        Request::RefreshIndex { id } => handle_refresh_index(state, id).await,
        Request::Metrics { id } => handle_metrics(id),
        Request::Suggest { id, query, limit } => handle_suggest(state, id, query, limit).await,
        Request::DebianSearch { id, query, limit } => {
            handle_debian_search(state, id, query, limit).await
        }
        Request::Health { id } => cache_request(state, id, health_snapshot).await,
        Request::ListUpdates { id } => handle_list_updates(state, id).await,
        Request::StatusMetadata { id } => handle_status_metadata(&state, id).await,
    }
}

/// Cache stats and clear drain Moka's pending tasks synchronously. A health
/// snapshot also reads procfs. Keep both off the request executor.
async fn cache_request(
    state: Arc<DaemonState>,
    id: RequestId,
    operation: fn(&DaemonState) -> ResponseResult,
) -> Response {
    let work = state.cache_work.clone();
    match work.run(move || Ok(operation(&state))).await {
        Ok(result) => Response::Success { id, result },
        Err(error) => internal_error(id, format!("Cache maintenance failed: {error:#}")),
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
pub(super) mod tests;

#[cfg(all(test, unix))]
#[path = "audit_transport_tests.rs"]
mod audit_transport_tests;
