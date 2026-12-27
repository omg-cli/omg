//! Shared daemon state, index publication, and native backend lifecycle.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};

use anyhow::Context;
use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};

use super::cache::PackageCache;
use super::index::PackageIndex;
#[cfg(feature = "fedora")]
use super::protocol::StatusResult;
#[cfg(feature = "arch")]
use crate::package_managers::alpm_worker::AlpmWorker;
use crate::package_managers::{
    InstalledCatalogObservation, PackageManager, manager_for, resolve_backend,
};

pub const GLOBAL_RATE_LIMIT_HZ: u32 = 100;
pub const GLOBAL_RATE_LIMIT_BURST: u32 = 200;
pub(super) const REFRESH_DEBOUNCE: std::time::Duration = std::time::Duration::from_secs(1);
const CATALOG_OBSERVATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

pub(super) fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn lock_mutex<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

async fn observe_catalog(
    manager: Arc<dyn PackageManager>,
    budget: Arc<tokio::sync::Semaphore>,
    observe: impl FnOnce(
        &dyn PackageManager,
    ) -> anyhow::Result<Option<Arc<dyn InstalledCatalogObservation>>>
    + Send
    + 'static,
) -> anyhow::Result<Option<Arc<dyn InstalledCatalogObservation>>> {
    tokio::time::timeout(CATALOG_OBSERVATION_TIMEOUT, async move {
        let permit = budget.acquire_owned().await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            observe(manager.as_ref())
        })
        .await
        .context("Package catalog observation task failed")?
    })
    .await
    .context("Package catalog observation exceeded its deadline")?
}

async fn installed_catalog_is_current(
    observation: Arc<dyn InstalledCatalogObservation>,
    budget: Arc<tokio::sync::Semaphore>,
) -> anyhow::Result<bool> {
    tokio::time::timeout(CATALOG_OBSERVATION_TIMEOUT, async move {
        let permit = budget.acquire_owned().await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            observation.is_current()
        })
        .await
        .context("Installed catalog check task failed")?
    })
    .await
    .context("Installed catalog check exceeded its deadline")?
}

async fn load_observed_index(
    manager: Arc<dyn PackageManager>,
    budget: Arc<tokio::sync::Semaphore>,
) -> anyhow::Result<(PackageIndex, Option<Arc<dyn InstalledCatalogObservation>>)> {
    #[cfg(feature = "fedora")]
    if let Some((packages, observation)) = manager.observed_package_index().await? {
        let name_kind = crate::package_managers::SearchNameKind::for_manager(
            manager.name(),
            crate::core::paths::test_mode(),
        );
        return Ok((
            PackageIndex::from_packages(packages, name_kind),
            Some(observation),
        ));
    }
    for _ in 0..3 {
        let observation = observe_catalog(Arc::clone(&manager), Arc::clone(&budget), |manager| {
            manager.package_index_observation()
        })
        .await?;
        let index = PackageIndex::for_package_manager(Arc::clone(&manager)).await?;
        if let Some(observation) = &observation
            && !installed_catalog_is_current(Arc::clone(observation), Arc::clone(&budget)).await?
        {
            continue;
        }
        return Ok((index, observation));
    }
    anyhow::bail!("Package catalog inputs changed during three package index rebuild attempts")
}

#[derive(Default)]
pub(super) struct RefreshDebounce {
    last_completed: Mutex<Option<std::time::Instant>>,
}

impl RefreshDebounce {
    pub(super) fn should_skip(
        &self,
        now: std::time::Instant,
        disk_newer_than_loaded: bool,
    ) -> bool {
        if disk_newer_than_loaded {
            return false;
        }
        lock_mutex(&self.last_completed)
            .and_then(|completed| now.checked_duration_since(completed))
            .is_some_and(|elapsed| elapsed < REFRESH_DEBOUNCE)
    }

    pub(super) fn record_completion(&self, completed_at: std::time::Instant) {
        *lock_mutex(&self.last_completed) = Some(completed_at);
    }
}

pub(super) enum SystemBackendAccess {
    Isolated,
    Production {
        #[cfg(feature = "arch")]
        alpm_worker: Option<Arc<AlpmWorker>>,
    },
}

impl SystemBackendAccess {
    #[cfg_attr(
        not(feature = "arch"),
        expect(
            clippy::unnecessary_wraps,
            reason = "constructor is fallible when the Arch backend initializes its ALPM worker"
        )
    )]
    pub(super) fn production(#[cfg(feature = "arch")] use_alpm: bool) -> anyhow::Result<Self> {
        Ok(Self::Production {
            #[cfg(feature = "arch")]
            alpm_worker: if use_alpm {
                Some(Arc::new(AlpmWorker::new()?))
            } else {
                None
            },
        })
    }

    pub(super) fn is_production(&self) -> bool {
        matches!(self, Self::Production { .. })
    }

    pub(super) fn retire(self) {
        #[cfg(feature = "arch")]
        if let Self::Production {
            alpm_worker: Some(alpm_worker),
        } = self
        {
            let mut backoff = std::time::Duration::from_millis(1);
            retire_alpm_worker(alpm_worker, || {
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(std::time::Duration::from_millis(50));
            });
        }
        #[cfg(not(feature = "arch"))]
        let _ = self;
    }

    #[cfg(feature = "arch")]
    pub(super) fn has_alpm_worker(&self) -> bool {
        matches!(
            self,
            Self::Production {
                alpm_worker: Some(_)
            }
        )
    }
}

#[cfg(feature = "arch")]
const NATIVE_RETIREMENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(25);

#[cfg(all(test, feature = "arch"))]
pub(super) fn pause_native_retirement() {
    std::thread::sleep(std::time::Duration::from_millis(1));
}

#[cfg(feature = "arch")]
pub(super) fn retire_alpm_worker(alpm_worker: Arc<AlpmWorker>, wait_for_lease: impl FnMut()) {
    let _ =
        retire_alpm_worker_with_deadline(alpm_worker, NATIVE_RETIREMENT_TIMEOUT, wait_for_lease);
}

#[cfg(feature = "arch")]
fn retire_alpm_worker_with_deadline(
    alpm_worker: Arc<AlpmWorker>,
    timeout: std::time::Duration,
    mut wait_for_lease: impl FnMut(),
) -> bool {
    let started = std::time::Instant::now();
    let mut retained = alpm_worker;
    loop {
        match Arc::try_unwrap(retained) {
            Ok(worker) => {
                drop(worker);
                return true;
            }
            Err(shared) => {
                if started.elapsed() >= timeout {
                    tracing::warn!(
                        remaining_leases = Arc::strong_count(&shared).saturating_sub(1),
                        timeout_secs = timeout.as_secs(),
                        "Timed out waiting for ALPM worker leases to release; detaching retirement"
                    );
                    drop(shared);
                    return false;
                }
                // Retain the final owner so an async request releasing its
                // lease cannot inherit the native thread's blocking join.
                retained = shared;
                wait_for_lease();
            }
        }
    }
}

/// Index contents and their source observation are one publication unit.
pub(super) struct PublishedIndex {
    pub(super) index: Arc<PackageIndex>,
    installed_observation: Option<Arc<dyn InstalledCatalogObservation>>,
    #[cfg(feature = "arch")]
    pub(super) epoch: crate::package_managers::pacman_db::AlpmCatalogEpoch,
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
    pub(super) vulnerability_scanner:
        Arc<dyn crate::core::security::vulnerability::VulnerabilitySource>,
    pub(super) security_scan_lock: tokio::sync::Mutex<()>,
    pub(super) background_security_scans: bool,
    pub(super) index: RwLock<PublishedIndex>,
    /// Serializes blocking disk-cache writes (`fsync` / atomic rename) and
    /// disk invalidations so `index` `RwLock` is never held across disk I/O.
    ///
    /// Lock ordering: always acquire `disk_cache_lock` before briefly checking
    /// `index` (never acquire `disk_cache_lock` while holding `index`).
    disk_cache_lock: Arc<Mutex<()>>,
    fast_status_path: OnceLock<PathBuf>,
    /// Locked because RefreshIndex must swap in a fresh AlpmWorker: libalpm
    /// caches loaded syncdbs in memory and never revalidates them on disk, so
    /// a worker that predates `omg sync` serves a frozen update list forever.
    pub(super) system_backends: Arc<RwLock<SystemBackendAccess>>,
    pub(super) refresh_lock: Arc<tokio::sync::Mutex<()>>,
    catalog_observation_budget: Arc<tokio::sync::Semaphore>,
    pub(super) native_tasks: tokio_util::task::TaskTracker,
    pub(super) refresh_debounce: RefreshDebounce,
    pub(super) index_generation: AtomicU64,
    cache_generation: AtomicU64,
    pub(super) runtime_versions: Arc<RwLock<Vec<(String, String)>>>,
    pub(super) rate_limiter: Arc<RateLimiter<NotKeyed, InMemoryState, DefaultClock>>,
    pub(super) start_time: std::time::Instant,
    background_worker_failures: AtomicU64,
    #[cfg(test)]
    pub(super) maintenance_cycles: tokio::sync::watch::Sender<u64>,
    #[cfg(test)]
    heal_lock_wait_notify: Arc<tokio::sync::Notify>,
}

fn log_disk_cache_invalidation_outcome(outcome: Result<(), tokio::task::JoinError>) {
    if let Err(error) = outcome {
        tracing::warn!("Disk cache invalidation task failed: {error}");
    }
}

impl DaemonState {
    /// Clone the current immutable index snapshot without holding the read
    /// lock during searches.
    pub(super) fn index_snapshot(&self) -> Arc<PackageIndex> {
        Arc::clone(&read_lock(&self.index).index)
    }

    pub(super) fn cache_generation(&self) -> u64 {
        self.cache_generation.load(Ordering::Acquire)
    }

    fn is_current_index_at(
        &self,
        snapshot: &Arc<PackageIndex>,
        expected_cache_generation: u64,
    ) -> bool {
        let current = read_lock(&self.index);
        Arc::ptr_eq(&current.index, snapshot)
            && self.cache_generation.load(Ordering::Acquire) == expected_cache_generation
    }

    /// Run `action` only while `snapshot` is still the published index.
    /// Holding the read lock through the action prevents an old in-flight
    /// search from repopulating cache after a refresh clears it.
    #[cfg(test)]
    pub(super) fn with_current_index(
        &self,
        snapshot: &Arc<PackageIndex>,
        action: impl FnOnce(),
    ) -> bool {
        let current = read_lock(&self.index);
        if !Arc::ptr_eq(&current.index, snapshot) {
            return false;
        }
        action();
        true
    }

    /// Like `with_current_index`, but also verifies that no
    /// [`Self::clear_all_caches`] occurred since `expected_cache_generation`.
    /// Intended for fast in-memory cache updates only (never disk I/O).
    pub(super) fn with_current_index_at(
        &self,
        snapshot: &Arc<PackageIndex>,
        expected_cache_generation: u64,
        action: impl FnOnce(),
    ) -> bool {
        let current = read_lock(&self.index);
        if !Arc::ptr_eq(&current.index, snapshot)
            || self.cache_generation.load(Ordering::Acquire) != expected_cache_generation
        {
            return false;
        }
        action();
        true
    }

    /// Run a blocking disk-cache write (`fsync` / atomic rename) only if
    /// `snapshot` and `expected_cache_generation` are still current,
    /// serialized by `disk_cache_lock` so `index` `RwLock` is never held
    /// across disk I/O.
    pub(super) fn with_current_disk_cache_at(
        &self,
        snapshot: &Arc<PackageIndex>,
        expected_cache_generation: u64,
        action: impl FnOnce(),
    ) -> bool {
        let _disk_guard = lock_mutex(&self.disk_cache_lock);
        if !self.is_current_index_at(snapshot, expected_cache_generation) {
            return false;
        }
        action();
        true
    }

    pub(super) fn remember_fast_status_path(&self, path: PathBuf) -> &Path {
        self.fast_status_path.get_or_init(|| path).as_path()
    }

    fn clear_memory_caches_locked(&self) {
        self.cache_generation.fetch_add(1, Ordering::AcqRel);
        self.persistent.mark_invalidated();
        // Per `moka` docs, `invalidate_all()` advances the invalidation
        // watermark synchronously; defer `moka::sync()` (`run_pending_tasks`)
        // until after releasing the `index` write lock.
        self.cache.invalidate_all();
    }

    fn clear_disk_caches_locked(
        disk_cache_lock: &Mutex<()>,
        persistent: &super::db::PersistentCache,
        fast_status_path: Option<&Path>,
    ) {
        let _disk_guard = lock_mutex(disk_cache_lock);
        persistent.invalidate_status();
        if let Some(path) = fast_status_path
            && let Err(error) = std::fs::remove_file(path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                "Failed to invalidate fast status at {}: {error}",
                path.display()
            );
        }
    }

    fn clear_disk_caches(&self) {
        Self::clear_disk_caches_locked(
            &self.disk_cache_lock,
            &self.persistent,
            self.fast_status_path.get().map(PathBuf::as_path),
        );
    }

    /// Clear in-memory caches and invalidate persisted status snapshots on disk.
    ///
    /// Performs synchronous filesystem removals; async callers should run this
    /// on the blocking pool when not already inside a blocking context.
    pub(super) fn clear_all_caches(&self) {
        {
            let _guard = write_lock(&self.index);
            self.clear_memory_caches_locked();
        }
        self.cache.sync();
        self.clear_disk_caches();
    }

    /// Atomically publish a rebuilt index and invalidate derived caches.
    #[cfg(test)]
    pub(super) fn replace_index(
        &self,
        index: PackageIndex,
        #[cfg(feature = "arch")] epoch: crate::package_managers::pacman_db::AlpmCatalogEpoch,
    ) -> usize {
        self.replace_observed_index(
            index,
            None,
            #[cfg(feature = "arch")]
            epoch,
        )
    }

    fn replace_observed_index_memory(
        &self,
        index: PackageIndex,
        installed_observation: Option<Arc<dyn InstalledCatalogObservation>>,
        #[cfg(feature = "arch")] epoch: crate::package_managers::pacman_db::AlpmCatalogEpoch,
    ) -> usize {
        let package_count = index.len();
        let mut current = write_lock(&self.index);
        *current = PublishedIndex {
            index: Arc::new(index),
            installed_observation,
            #[cfg(feature = "arch")]
            epoch,
        };
        self.index_generation.fetch_add(1, Ordering::Release);
        self.clear_memory_caches_locked();
        drop(current);
        self.cache.sync();
        package_count
    }

    #[cfg(test)]
    fn replace_observed_index(
        &self,
        index: PackageIndex,
        installed_observation: Option<Arc<dyn InstalledCatalogObservation>>,
        #[cfg(feature = "arch")] epoch: crate::package_managers::pacman_db::AlpmCatalogEpoch,
    ) -> usize {
        let package_count = self.replace_observed_index_memory(
            index,
            installed_observation,
            #[cfg(feature = "arch")]
            epoch,
        );
        self.clear_disk_caches();
        package_count
    }

    /// Construct a fresh production backend (e.g. a new `AlpmWorker` that
    /// reloads sync databases from disk) without swapping it into live state.
    async fn stage_system_backends(
        &self,
        refresh_guard: tokio::sync::OwnedMutexGuard<()>,
        #[cfg(feature = "arch")] expected_epoch: Option<
            crate::package_managers::pacman_db::AlpmCatalogEpoch,
        >,
    ) -> anyhow::Result<(
        Option<SystemBackendAccess>,
        tokio::sync::OwnedMutexGuard<()>,
    )> {
        anyhow::ensure!(
            !self.native_tasks.is_closed(),
            "Native backends are shutting down"
        );
        if !self.uses_production_backends() {
            return Ok((None, refresh_guard));
        }
        #[cfg(feature = "arch")]
        let backends = Arc::clone(&self.system_backends);
        let lifecycle = self.native_tasks.clone();
        self.native_tasks
            .spawn_blocking(move || {
                #[cfg(feature = "arch")]
                let replacement =
                    SystemBackendAccess::production(read_lock(&backends).has_alpm_worker())?;
                #[cfg(not(feature = "arch"))]
                let replacement = SystemBackendAccess::production()?;
                if lifecycle.is_closed() {
                    replacement.retire();
                    anyhow::bail!("Native backends are shutting down");
                }
                #[cfg(feature = "arch")]
                if let Some(epoch) = expected_epoch
                    && let Err(error) = epoch.ensure_unchanged(
                        crate::package_managers::pacman_db::AlpmCatalogEpoch::observe()?,
                    )
                {
                    replacement.retire();
                    return Err(error);
                }
                Ok((Some(replacement), refresh_guard))
            })
            .await
            .context("Native backend staging task panicked")?
    }

    async fn commit_system_backends(
        &self,
        replacement: SystemBackendAccess,
        refresh_guard: tokio::sync::OwnedMutexGuard<()>,
    ) -> anyhow::Result<tokio::sync::OwnedMutexGuard<()>> {
        let backends = Arc::clone(&self.system_backends);
        let lifecycle = self.native_tasks.clone();
        self.native_tasks
            .spawn_blocking(move || {
                if lifecycle.is_closed() {
                    replacement.retire();
                    anyhow::bail!("Native backends are shutting down");
                }
                let retired = {
                    let mut current = write_lock(&backends);
                    std::mem::replace(&mut *current, replacement)
                };
                retired.retire();
                Ok(refresh_guard)
            })
            .await
            .context("Native backend commit task panicked")?
    }

    async fn retire_staged_backend(
        &self,
        staged: SystemBackendAccess,
        refresh_guard: tokio::sync::OwnedMutexGuard<()>,
    ) {
        let _ = self
            .native_tasks
            .spawn_blocking(move || {
                staged.retire();
                drop(refresh_guard);
            })
            .await;
    }

    /// Swap in freshly constructed system backends so libalpm reloads the
    /// sync databases from disk. Called by debounced RefreshIndex.
    pub(super) async fn refresh_system_backends(
        &self,
        refresh_guard: tokio::sync::OwnedMutexGuard<()>,
        #[cfg(feature = "arch")] expected_epoch: Option<
            crate::package_managers::pacman_db::AlpmCatalogEpoch,
        >,
    ) -> anyhow::Result<tokio::sync::OwnedMutexGuard<()>> {
        let (staged, refresh_guard) = self
            .stage_system_backends(
                refresh_guard,
                #[cfg(feature = "arch")]
                expected_epoch,
            )
            .await?;
        match staged {
            Some(replacement) => {
                self.commit_system_backends(replacement, refresh_guard)
                    .await
            }
            None => Ok(refresh_guard),
        }
    }

    pub(super) async fn drain_native_backends(
        &self,
        deadline: std::time::Duration,
    ) -> anyhow::Result<()> {
        self.native_tasks.close();
        if !self.uses_production_backends() && self.native_tasks.is_empty() {
            return Ok(());
        }
        tokio::time::timeout(deadline, async {
            let refresh_guard = Arc::clone(&self.refresh_lock).lock_owned().await;
            let backends = Arc::clone(&self.system_backends);
            self.native_tasks.spawn_blocking(move || {
                let retired = {
                    let mut current = write_lock(&backends);
                    std::mem::replace(&mut *current, SystemBackendAccess::Isolated)
                };
                retired.retire();
                drop(refresh_guard);
            }).await.context("Native backend retirement task panicked")?;
            self.native_tasks.wait().await;
            anyhow::Ok(())
        }).await.context(
            "Native backend shutdown exceeded its deadline; uninterruptible native work may still be running"
        )?
    }

    pub(super) fn uses_production_backends(&self) -> bool {
        read_lock(&self.system_backends).is_production()
    }

    #[cfg(feature = "arch")]
    pub(super) fn has_alpm_worker(&self) -> bool {
        read_lock(&self.system_backends).has_alpm_worker()
    }

    #[cfg(feature = "arch")]
    pub(super) fn clone_alpm_worker(&self) -> Option<Arc<AlpmWorker>> {
        let backends = read_lock(&self.system_backends);
        match &*backends {
            SystemBackendAccess::Production { alpm_worker } => alpm_worker.as_ref().map(Arc::clone),
            SystemBackendAccess::Isolated => None,
        }
    }

    pub(super) fn uses_rpm_catalog(&self) -> bool {
        self.uses_production_backends() && self.package_manager.name() == "dnf"
    }

    #[cfg(feature = "fedora")]
    pub(super) async fn observe_status_rpm_catalog(
        &self,
    ) -> anyhow::Result<Arc<dyn InstalledCatalogObservation>> {
        observe_catalog(
            Arc::clone(&self.package_manager),
            Arc::clone(&self.catalog_observation_budget),
            |manager| manager.installed_catalog_observation(),
        )
        .await?
        .context("RPM status inventory observation is unavailable")
    }

    #[cfg(feature = "fedora")]
    pub(super) async fn status_rpm_catalog_is_current(
        &self,
        observation: Arc<dyn InstalledCatalogObservation>,
    ) -> bool {
        match installed_catalog_is_current(
            observation,
            Arc::clone(&self.catalog_observation_budget),
        )
        .await
        {
            Ok(current) => current,
            Err(error) => {
                tracing::warn!("Cannot validate cached RPM status: {error:#}");
                false
            }
        }
    }

    #[cfg(feature = "fedora")]
    pub(super) async fn publish_observed_status(
        &self,
        index: &Arc<PackageIndex>,
        cache_generation: u64,
        status: Arc<StatusResult>,
        observation: Arc<dyn InstalledCatalogObservation>,
    ) {
        if self
            .status_rpm_catalog_is_current(Arc::clone(&observation))
            .await
        {
            self.with_current_index_at(index, cache_generation, || {
                self.cache.update_observed_status(status, observation);
            });
        }
    }

    #[cfg(feature = "fedora")]
    pub(super) async fn observed_rpm_status_is_current(
        &self,
        status: &Arc<StatusResult>,
        observation: Arc<dyn InstalledCatalogObservation>,
    ) -> bool {
        self.status_rpm_catalog_is_current(observation).await
            && self
                .cache
                .get_status()
                .is_some_and(|entry| Arc::ptr_eq(&entry, status))
    }

    async fn finalize_staged_backends(
        &self,
        staged_backend: Option<SystemBackendAccess>,
        refresh_guard: tokio::sync::OwnedMutexGuard<()>,
        observation_check: anyhow::Result<()>,
    ) -> anyhow::Result<tokio::sync::OwnedMutexGuard<()>> {
        if let Err(error) = observation_check {
            if let Some(staged) = staged_backend {
                self.retire_staged_backend(staged, refresh_guard).await;
            }
            return Err(error);
        }
        match staged_backend {
            Some(replacement) => {
                self.commit_system_backends(replacement, refresh_guard)
                    .await
            }
            None => Ok(refresh_guard),
        }
    }

    /// Rebuild the published index and reincarnate libalpm while owning refresh
    /// serialization through native work and index publication.
    pub(super) async fn rebuild_production_index(
        &self,
        refresh_guard: tokio::sync::OwnedMutexGuard<()>,
    ) -> anyhow::Result<usize> {
        #[cfg(feature = "arch")]
        let arch_backend = self.has_alpm_worker();
        #[cfg(feature = "arch")]
        let epoch = if arch_backend {
            self.observe_alpm_catalog()
                .await
                .context("Failed to observe ALPM catalog before index rebuild")?
        } else {
            crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH
        };
        let (index, installed_observation) = load_observed_index(
            Arc::clone(&self.package_manager),
            Arc::clone(&self.catalog_observation_budget),
        )
        .await?;
        // Stage the replacement backend without mutating live state so a
        // failed final observation check cannot leave a torn AlpmWorker/index pair.
        let (staged_backend, refresh_guard) = self
            .stage_system_backends(
                refresh_guard,
                #[cfg(feature = "arch")]
                arch_backend.then_some(epoch),
            )
            .await?;
        let observation_check: anyhow::Result<()> = async {
            #[cfg(feature = "arch")]
            if arch_backend {
                let after = self
                    .observe_alpm_catalog()
                    .await
                    .context("Failed to observe ALPM catalog after index and backend rebuild")?;
                epoch.ensure_unchanged(after)?;
            }
            if let Some(observation) = &installed_observation {
                anyhow::ensure!(
                    installed_catalog_is_current(
                        Arc::clone(observation),
                        Arc::clone(&self.catalog_observation_budget)
                    )
                    .await?,
                    "Package catalog inputs changed before index publication"
                );
            }
            Ok(())
        }
        .await;
        let _refresh_guard = self
            .finalize_staged_backends(staged_backend, refresh_guard, observation_check)
            .await?;
        let packages = self.replace_observed_index_memory(
            index,
            installed_observation,
            #[cfg(feature = "arch")]
            epoch,
        );
        let disk_cache_lock = Arc::clone(&self.disk_cache_lock);
        let persistent = self.persistent.clone();
        let fast_status_path = self.fast_status_path.get().cloned();
        log_disk_cache_invalidation_outcome(
            tokio::task::spawn_blocking(move || {
                Self::clear_disk_caches_locked(
                    &disk_cache_lock,
                    &persistent,
                    fast_status_path.as_deref(),
                );
            })
            .await,
        );
        Ok(packages)
    }

    async fn installed_catalog_needs_heal(&self) -> anyhow::Result<bool> {
        let observation = read_lock(&self.index).installed_observation.clone();
        match observation {
            #[cfg(feature = "fedora")]
            Some(ref observation) if observation.search_index_expired() => Ok(true),
            Some(observation) => Ok(!installed_catalog_is_current(
                observation,
                Arc::clone(&self.catalog_observation_budget),
            )
            .await?),
            None => Ok(observe_catalog(
                Arc::clone(&self.package_manager),
                Arc::clone(&self.catalog_observation_budget),
                |manager| manager.package_index_observation(),
            )
            .await?
            .is_some()),
        }
    }

    async fn heal_index_if_needed<F, Fut>(
        &self,
        enabled: bool,
        mut needs_heal: F,
    ) -> anyhow::Result<()>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<bool>>,
    {
        if !enabled || !needs_heal().await? {
            return Ok(());
        }
        #[cfg(test)]
        self.heal_lock_wait_notify.notify_waiters();
        let refresh_guard = Arc::clone(&self.refresh_lock).lock_owned().await;
        if !needs_heal().await? {
            return Ok(());
        }
        self.rebuild_production_index(refresh_guard).await?;
        Ok(())
    }

    pub(super) async fn heal_rpm_index_if_changed(&self) -> anyhow::Result<()> {
        self.heal_index_if_needed(self.uses_rpm_catalog(), || {
            self.installed_catalog_needs_heal()
        })
        .await
    }

    /// Rebuild catalog state when the observed sync/local identity differs
    /// from the loaded index. Isolated daemons are a no-op.
    #[cfg(feature = "arch")]
    pub(super) async fn heal_index_if_catalog_changed(&self) -> anyhow::Result<()> {
        self.heal_index_if_needed(self.uses_production_backends(), || {
            self.catalog_needs_heal()
        })
        .await
    }

    #[cfg(feature = "arch")]
    async fn observe_alpm_catalog(
        &self,
    ) -> anyhow::Result<crate::package_managers::pacman_db::AlpmCatalogEpoch> {
        let budget = Arc::clone(&self.catalog_observation_budget);
        tokio::time::timeout(CATALOG_OBSERVATION_TIMEOUT, async move {
            let permit = budget.acquire_owned().await?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                crate::package_managers::pacman_db::AlpmCatalogEpoch::observe()
            })
            .await
            .context("ALPM catalog observation task failed")?
        })
        .await
        .context("ALPM catalog observation exceeded its deadline")?
    }

    #[cfg(feature = "arch")]
    pub(super) async fn catalog_needs_heal(&self) -> anyhow::Result<bool> {
        if !self.has_alpm_worker() {
            return Ok(false);
        }
        let disk = self.observe_alpm_catalog().await?;
        let loaded = read_lock(&self.index).epoch;
        Ok(disk != loaded)
    }

    pub(super) async fn status_counts(&self) -> anyhow::Result<(usize, usize, usize, usize)> {
        self.package_manager.get_status(false).await
    }

    pub(super) async fn explicit_packages(&self) -> anyhow::Result<Vec<String>> {
        self.package_manager.list_explicit().await
    }

    pub(super) fn caches_explicit_packages(&self) -> bool {
        // DNF can change install reasons without changing the RPM database.
        !self.uses_rpm_catalog()
    }

    pub fn new() -> anyhow::Result<Self> {
        let backend = resolve_backend()?;
        #[cfg(feature = "arch")]
        let use_alpm = backend == crate::package_managers::Backend::Arch;
        let data_dir = crate::core::paths::daemon_data_dir();
        let persistent = Self::open_persistent_cache(&data_dir)?;
        let package_manager = manager_for(backend)?;
        let load_catalog = || -> anyhow::Result<_> {
            let (index, observation) = if package_manager.name() == "dnf" {
                load_dnf_catalog_blocking(Arc::clone(&package_manager))?
            } else {
                let index = PackageIndex::for_package_manager_blocking(Arc::clone(&package_manager))
                    .context("Failed to build package index. Ensure package databases are synced (run 'omg sync').")?;
                (index, None)
            };
            #[cfg(feature = "arch")]
            let backends = SystemBackendAccess::production(use_alpm)?;
            #[cfg(not(feature = "arch"))]
            let backends = SystemBackendAccess::production()?;
            Ok((index, backends, observation))
        };
        #[cfg(feature = "arch")]
        let ((index, system_backends, installed_observation), index_epoch) = if use_alpm {
            use crate::package_managers::pacman_db::AlpmCatalogEpoch;
            AlpmCatalogEpoch::load_stable(AlpmCatalogEpoch::observe, load_catalog)?
        } else {
            (
                load_catalog()?,
                crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH,
            )
        };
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
            disk_cache_lock: Arc::new(Mutex::new(())),
            fast_status_path: OnceLock::new(),
            vulnerability_scanner: Arc::new(
                crate::core::security::vulnerability::VulnerabilityScanner::new(),
            ),
            security_scan_lock: tokio::sync::Mutex::new(()),
            background_security_scans,
            system_backends: Arc::new(RwLock::new(system_backends)),
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            catalog_observation_budget: Arc::new(tokio::sync::Semaphore::new(1)),
            native_tasks: tokio_util::task::TaskTracker::new(),
            refresh_debounce: RefreshDebounce::default(),
            index_generation: AtomicU64::new(0),
            cache_generation: AtomicU64::new(0),
            runtime_versions: Arc::new(RwLock::new(Vec::new())),
            rate_limiter,
            start_time: std::time::Instant::now(),
            background_worker_failures: AtomicU64::new(0),
            #[cfg(test)]
            maintenance_cycles: tokio::sync::watch::channel(0).0,
            #[cfg(test)]
            heal_lock_wait_notify: Arc::new(tokio::sync::Notify::new()),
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

    pub(super) async fn scan_security(
        &self,
    ) -> anyhow::Result<crate::core::security::scan::SecurityAuditResult> {
        // Serialize background and on-demand scans so warmed package results
        // are available before another scan starts fetching the same inventory.
        let _guard = self.security_scan_lock.lock().await;
        crate::core::security::scan::scan_installed_in(
            self.package_manager.as_ref(),
            self.vulnerability_scanner.as_ref(),
            &self.audit_log_path,
        )
        .await
    }
}

// NOTE: DaemonState does not implement Default because initialization can fail.
// Use DaemonState::new() which returns Result<Self, anyhow::Error> to handle errors properly.

fn load_dnf_catalog_blocking(
    manager: Arc<dyn PackageManager>,
) -> anyhow::Result<(PackageIndex, Option<Arc<dyn InstalledCatalogObservation>>)> {
    super::index::run_blocking_init_task(
        "omg-catalog-init",
        load_observed_index(manager, Arc::new(tokio::sync::Semaphore::new(1))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn isolated_state(dir: &Path) -> Arc<DaemonState> {
        let pm = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
            "arch", dir,
        ));
        Arc::new(DaemonState::new_isolated(dir, PackageIndex::empty(), pm).expect("isolated state"))
    }

    #[tokio::test]
    async fn state_isolated_backend_staging_retirement_and_error_paths() {
        let dir = tempfile::tempdir().expect("tempdir");

        // open_persistent_cache error path when target is a regular file.
        let regular_file = dir.path().join("not-a-dir");
        std::fs::write(&regular_file, b"x").expect("regular file");
        let pm = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
            "arch",
            dir.path(),
        ));
        assert!(DaemonState::new_isolated(&regular_file, PackageIndex::empty(), pm).is_err());

        let state = isolated_state(dir.path());

        // inc_background_worker_failures
        state.inc_background_worker_failures();
        assert_eq!(state.background_worker_failures(), 1);

        // Isolated refresh_system_backends -> Ok((None, guard)) -> None branch
        let guard = Arc::clone(&state.refresh_lock).lock_owned().await;
        let guard = state
            .refresh_system_backends(
                guard,
                #[cfg(feature = "arch")]
                None,
            )
            .await
            .expect("isolated refresh succeeds");
        drop(guard);

        // finalize_staged_backends: Err + Some(staged) retires staged backend
        let guard = Arc::clone(&state.refresh_lock).lock_owned().await;
        let err = state
            .finalize_staged_backends(
                Some(SystemBackendAccess::Isolated),
                guard,
                Err(anyhow::anyhow!("catalog changed")),
            )
            .await
            .expect_err("failed observation must return error");
        assert!(err.to_string().contains("catalog changed"));

        // finalize_staged_backends: Ok + None returns guard
        let guard = Arc::clone(&state.refresh_lock).lock_owned().await;
        let guard = state
            .finalize_staged_backends(None, guard, Ok(()))
            .await
            .expect("ok none");
        drop(guard);

        // commit_system_backends when native_tasks is closed
        let guard = Arc::clone(&state.refresh_lock).lock_owned().await;
        state.native_tasks.close();
        let closed_err = state
            .commit_system_backends(SystemBackendAccess::Isolated, guard)
            .await
            .expect_err("closed native_tasks must reject commit");
        assert!(closed_err.to_string().contains("shutting down"));
    }

    #[tokio::test]
    async fn drain_native_backends_times_out_when_refresh_lock_is_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = isolated_state(dir.path());
        *write_lock(&state.system_backends) = SystemBackendAccess::Production {
            #[cfg(feature = "arch")]
            alpm_worker: None,
        };
        #[cfg(feature = "arch")]
        assert!(state.clone_alpm_worker().is_none());

        let _held = Arc::clone(&state.refresh_lock).lock_owned().await;
        let err = state
            .drain_native_backends(std::time::Duration::from_millis(5))
            .await
            .expect_err("held refresh_lock must trigger drain timeout");
        assert!(err.to_string().contains("exceeded its deadline"));
    }

    #[cfg(feature = "arch")]
    #[serial_test::serial]
    #[tokio::test]
    async fn arch_stage_epoch_mismatch_and_heal_index_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = isolated_state(dir.path());
        *write_lock(&state.system_backends) = SystemBackendAccess::Production { alpm_worker: None };

        // stage_system_backends with stale UNIX_EPOCH detects mismatch and retires replacement.
        let guard = Arc::clone(&state.refresh_lock).lock_owned().await;
        let mismatch = state
            .stage_system_backends(
                guard,
                Some(crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH),
            )
            .await;
        assert!(mismatch.is_err());

        // heal_index_if_catalog_changed when catalog_needs_heal is false (alpm_worker: None)
        state
            .heal_index_if_catalog_changed()
            .await
            .expect("no-op without alpm worker");

        // Exercise heal_index_if_catalog_changed with an AlpmWorker and stale UNIX_EPOCH.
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
        *write_lock(&state.system_backends) = SystemBackendAccess::Production {
            alpm_worker: Some(worker),
        };
        write_lock(&state.index).epoch =
            crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH;
        // Release the mock worker's shutdown gate so retirement during heal completes immediately.
        let _ = release_tx.send(());
        state
            .heal_index_if_catalog_changed()
            .await
            .expect("heal rebuilds index and swaps worker");

        // Second check under lock: simulate a concurrent healer updating epoch before we acquire lock.
        write_lock(&state.index).epoch =
            crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH;
        let held = Arc::clone(&state.refresh_lock).lock_owned().await;
        let live_epoch = crate::package_managers::pacman_db::AlpmCatalogEpoch::observe()
            .expect("live ALPM epoch");
        let waiting_for_lock = state.heal_lock_wait_notify.notified();
        tokio::pin!(waiting_for_lock);
        assert!(
            !waiting_for_lock.as_mut().enable(),
            "notify_waiters must not leave a pre-stored permit"
        );
        let state_healer = Arc::clone(&state);
        let waiter =
            tokio::spawn(async move { state_healer.heal_index_if_catalog_changed().await });
        tokio::time::timeout(std::time::Duration::from_secs(5), waiting_for_lock)
            .await
            .expect("healer must complete first catalog check before waiting on refresh_lock");
        write_lock(&state.index).epoch = live_epoch;
        drop(held);
        waiter
            .await
            .expect("join")
            .expect("second catalog_needs_heal check returns early");

        // Cleanly retire live ALPM worker before dropping state.
        state
            .drain_native_backends(std::time::Duration::from_secs(5))
            .await
            .expect("drain live ALPM worker");
    }

    #[cfg(feature = "arch")]
    #[test]
    fn retire_alpm_worker_detaches_when_lease_exceeds_deadline() {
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
        let held_lease = Arc::clone(&worker);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_test_writer()
            .finish();
        let retired = tracing::subscriber::with_default(subscriber, || {
            retire_alpm_worker_with_deadline(worker, std::time::Duration::from_millis(5), || {
                std::thread::sleep(std::time::Duration::from_millis(2));
            })
        });
        assert!(
            !retired,
            "retirement must detach cleanly once deadline expires with held lease"
        );
        // Release shutdown gate and drop held lease so the mock worker thread exits cleanly.
        let _ = release_tx.send(());
        drop(held_lease);
    }

    #[tokio::test]
    async fn dnf_catalog_helpers_and_rpm_heal_no_op_are_covered() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manager: Arc<dyn PackageManager> = Arc::new(
            crate::package_managers::mock::MockPackageManager::new_in("fedora", dir.path()),
        );
        let (index, observation) =
            load_dnf_catalog_blocking(Arc::clone(&manager)).expect("load mock dnf catalog");
        assert!(observation.is_none());

        let state =
            DaemonState::new_isolated(dir.path(), index, manager).expect("isolated fedora state");
        state
            .heal_rpm_index_if_changed()
            .await
            .expect("non-production state skips rpm heal");
        state
            .heal_index_if_needed(true, || state.installed_catalog_needs_heal())
            .await
            .expect("unchanged rpm catalog returns early");
        let mut probe_calls = 0usize;
        state
            .heal_index_if_needed(true, || {
                probe_calls += 1;
                let changed = probe_calls == 1;
                async move { Ok(changed) }
            })
            .await
            .expect("double-checked rpm heal returns early under lock");

        let guard = Arc::clone(&state.refresh_lock).lock_owned().await;
        assert!(
            state
                .finalize_staged_backends(
                    Some(SystemBackendAccess::Isolated),
                    guard,
                    Err(anyhow::anyhow!("simulated observation mismatch")),
                )
                .await
                .is_err()
        );
        let guard2 = Arc::clone(&state.refresh_lock).lock_owned().await;
        assert!(
            state
                .finalize_staged_backends(
                    None,
                    guard2,
                    Err(anyhow::anyhow!(
                        "simulated observation mismatch without staged"
                    )),
                )
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn disk_cache_invalidation_outcome_logs_join_error() {
        let panic_err = tokio::task::spawn_blocking(|| -> () { panic!("disk cache boom") })
            .await
            .expect_err("panicking task must return JoinError");
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_test_writer()
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            log_disk_cache_invalidation_outcome(Ok(()));
            log_disk_cache_invalidation_outcome(Err(panic_err));
        });
    }

    #[test]
    fn default_state_aligns_status_ttl_and_hides_stale_disk_snapshot_on_memory_clear() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = isolated_state(dir.path());
        assert!(
            state.cache.status_ttl()
                >= super::super::server::STATUS_REFRESH_INTERVAL
                    + super::super::server::STATUS_CACHE_TTL_GRACE
        );

        let snapshot =
            super::super::status_policy::status_snapshot(12, 5, 1, 2, vec![], Some((0, 0))).0;
        state
            .persistent
            .set_status(&snapshot)
            .expect("persist snapshot");
        assert!(
            state
                .persistent
                .get_status(state.cache.status_ttl())
                .expect("read persisted snapshot")
                .is_some()
        );

        state.replace_observed_index_memory(
            PackageIndex::empty(),
            None,
            #[cfg(feature = "arch")]
            crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH,
        );
        assert!(
            dir.path().join("status-cache.json").is_file(),
            "disk unlink has not run yet"
        );
        assert!(
            state
                .persistent
                .get_status(state.cache.status_ttl())
                .expect("post-invalidation read")
                .is_none(),
            "memory invalidation must hide pre-refresh disk snapshot immediately"
        );

        state.clear_disk_caches();
        assert!(!dir.path().join("status-cache.json").exists());
    }
}
