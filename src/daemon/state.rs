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
use crate::package_managers::{InstalledCatalogObservation, PackageManager, get_package_manager};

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
    #[allow(
        clippy::unnecessary_wraps,
        reason = "constructor is fallible when the Arch backend initializes its ALPM worker"
    )]
    pub(super) fn production() -> anyhow::Result<Self> {
        Ok(Self::Production {
            #[cfg(feature = "arch")]
            alpm_worker: if crate::package_managers::resolve_backend()?
                == crate::package_managers::Backend::Arch
            {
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
            retire_alpm_worker(alpm_worker, pause_native_retirement);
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
pub(super) fn pause_native_retirement() {
    std::thread::sleep(std::time::Duration::from_millis(1));
}

#[cfg(feature = "arch")]
pub(super) fn retire_alpm_worker(alpm_worker: Arc<AlpmWorker>, mut wait_for_lease: impl FnMut()) {
    let mut retained = alpm_worker;
    loop {
        match Arc::try_unwrap(retained) {
            Ok(worker) => {
                drop(worker);
                break;
            }
            Err(shared) => {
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

    /// Run `action` only while `snapshot` is still the published index.
    /// Holding the read lock through the action prevents an old in-flight
    /// search from repopulating cache after a refresh clears it.
    #[cfg(any(test, feature = "fedora"))]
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

    pub(super) fn remember_fast_status_path(&self, path: PathBuf) -> &Path {
        self.fast_status_path.get_or_init(|| path).as_path()
    }

    fn clear_memory_caches_locked(&self) {
        self.cache_generation.fetch_add(1, Ordering::AcqRel);
        self.cache.clear();
    }

    fn clear_disk_caches(&self) {
        self.persistent.invalidate_status();
        if let Some(path) = self.fast_status_path.get()
            && let Err(error) = std::fs::remove_file(path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                "Failed to invalidate fast status at {}: {error}",
                path.display()
            );
        }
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

    /// Swap in freshly constructed system backends so libalpm reloads the
    /// sync databases from disk. Called by RefreshIndex (after `omg sync`):
    /// without this, a worker created before the sync serves its frozen
    /// in-memory update list until daemon restart.
    pub(super) async fn refresh_system_backends(
        &self,
        refresh_guard: tokio::sync::OwnedMutexGuard<()>,
        #[cfg(feature = "arch")] expected_epoch: Option<
            crate::package_managers::pacman_db::AlpmCatalogEpoch,
        >,
    ) -> anyhow::Result<tokio::sync::OwnedMutexGuard<()>> {
        anyhow::ensure!(
            !self.native_tasks.is_closed(),
            "Native backends are shutting down"
        );
        if !self.uses_production_backends() {
            return Ok(refresh_guard);
        }
        let backends = Arc::clone(&self.system_backends);
        let lifecycle = self.native_tasks.clone();
        self.native_tasks
            .spawn_blocking(move || {
                // This task owns serialization even if its awaiting request is
                // cancelled during uninterruptible native initialization/retirement.
                let replacement = SystemBackendAccess::production()?;
                anyhow::ensure!(!lifecycle.is_closed(), "Native backends are shutting down");
                #[cfg(feature = "arch")]
                if let Some(epoch) = expected_epoch {
                    epoch.ensure_unchanged(
                        crate::package_managers::pacman_db::AlpmCatalogEpoch::observe()?,
                    )?;
                }
                let retired = {
                    let mut current = write_lock(&backends);
                    std::mem::replace(&mut *current, replacement)
                };
                retired.retire();
                Ok(refresh_guard)
            })
            .await
            .context("Native backend refresh task panicked")?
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
        status: Arc<StatusResult>,
        observation: Arc<dyn InstalledCatalogObservation>,
    ) {
        if self
            .status_rpm_catalog_is_current(Arc::clone(&observation))
            .await
        {
            self.with_current_index(index, || {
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
            crate::package_managers::pacman_db::AlpmCatalogEpoch::observe()
                .context("Failed to observe ALPM catalog before index rebuild")?
        } else {
            crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH
        };
        let (index, installed_observation) = load_observed_index(
            Arc::clone(&self.package_manager),
            Arc::clone(&self.catalog_observation_budget),
        )
        .await?;
        let _refresh_guard = self
            .refresh_system_backends(
                refresh_guard,
                #[cfg(feature = "arch")]
                arch_backend.then_some(epoch),
            )
            .await?;
        #[cfg(feature = "arch")]
        if arch_backend {
            epoch.ensure_unchanged(
                crate::package_managers::pacman_db::AlpmCatalogEpoch::observe()
                    .context("Failed to observe ALPM catalog after index and backend rebuild")?,
            )?;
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
        let packages = self.replace_observed_index_memory(
            index,
            installed_observation,
            #[cfg(feature = "arch")]
            epoch,
        );
        let persistent = self.persistent.clone();
        let fast_status_path = self.fast_status_path.get().cloned();
        if let Err(error) = tokio::task::spawn_blocking(move || {
            persistent.invalidate_status();
            if let Some(path) = fast_status_path
                && let Err(error) = std::fs::remove_file(&path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(
                    "Failed to invalidate fast status at {}: {error}",
                    path.display()
                );
            }
        })
        .await
        {
            tracing::warn!("Disk cache invalidation task failed: {error}");
        }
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

    pub(super) async fn heal_rpm_index_if_changed(&self) -> anyhow::Result<()> {
        if !self.uses_rpm_catalog() {
            return Ok(());
        }
        if !self.installed_catalog_needs_heal().await? {
            return Ok(());
        }
        let guard = Arc::clone(&self.refresh_lock).lock_owned().await;
        if !self.installed_catalog_needs_heal().await? {
            return Ok(());
        }
        self.rebuild_production_index(guard).await?;
        Ok(())
    }

    /// Rebuild catalog state when the observed sync/local identity differs
    /// from the loaded index. Isolated daemons are a no-op.
    #[cfg(feature = "arch")]
    pub(super) async fn heal_index_if_catalog_changed(&self) -> anyhow::Result<()> {
        if !self.uses_production_backends() {
            return Ok(());
        }
        if !self.catalog_needs_heal() {
            return Ok(());
        }
        let refresh_guard = Arc::clone(&self.refresh_lock).lock_owned().await;
        if !self.catalog_needs_heal() {
            return Ok(());
        }
        self.rebuild_production_index(refresh_guard).await?;
        Ok(())
    }

    #[cfg(feature = "arch")]
    pub(super) fn catalog_needs_heal(&self) -> bool {
        if !self.has_alpm_worker() {
            return false;
        }
        match crate::package_managers::pacman_db::AlpmCatalogEpoch::observe() {
            Err(_) => true,
            Ok(disk) => {
                let loaded = read_lock(&self.index).epoch;
                disk != loaded
            }
        }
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
                            Arc::new(tokio::sync::Semaphore::new(1)),
                        ))
                    })?
                    .join()
                    .map_err(|_| {
                        anyhow::anyhow!("Package catalog initialization worker panicked")
                    })??
            } else {
                (
                    PackageIndex::for_package_manager_blocking(Arc::clone(&package_manager))
                        .context(
                            "Failed to build package index. Ensure package databases are synced (run 'omg sync').",
                        )?,
                    None,
                )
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
            catalog_observation_budget: Arc::new(tokio::sync::Semaphore::new(1)),
            native_tasks: tokio_util::task::TaskTracker::new(),
            refresh_debounce: RefreshDebounce::default(),
            index_generation: AtomicU64::new(0),
            cache_generation: AtomicU64::new(0),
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
