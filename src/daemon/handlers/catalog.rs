//! Catalog observation, serialized refresh and atomic index publication.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::Context;

use super::{BlockingWork, DaemonState, PublishedIndex, internal_error, validation_error};
use crate::daemon::index::PackageIndex;
#[cfg(feature = "fedora")]
use crate::daemon::protocol::StatusResult;
use crate::daemon::protocol::{RequestId, Response, ResponseResult};
use crate::package_managers::{InstalledCatalogObservation, PackageManager};

pub(super) const REFRESH_DEBOUNCE: std::time::Duration = std::time::Duration::from_secs(1);
const CATALOG_OBSERVATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

async fn check_catalog<T: Send + 'static>(
    budget: BlockingWork,
    operation: &'static str,
    check: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    tokio::time::timeout(CATALOG_OBSERVATION_TIMEOUT, async move {
        budget
            .run(check)
            .await
            .with_context(|| format!("{operation} task failed"))
    })
    .await
    .with_context(|| format!("{operation} exceeded its deadline"))?
}

async fn observe_catalog(
    manager: Arc<dyn PackageManager>,
    budget: BlockingWork,
    observe: impl FnOnce(
        &dyn PackageManager,
    ) -> anyhow::Result<Option<Arc<dyn InstalledCatalogObservation>>>
    + Send
    + 'static,
) -> anyhow::Result<Option<Arc<dyn InstalledCatalogObservation>>> {
    check_catalog(budget, "Package catalog observation", move || {
        observe(manager.as_ref())
    })
    .await
}

async fn installed_catalog_is_current(
    observation: Arc<dyn InstalledCatalogObservation>,
    budget: BlockingWork,
) -> anyhow::Result<bool> {
    check_catalog(budget, "Installed catalog check", move || {
        observation.is_current()
    })
    .await
}

pub(super) async fn load_observed_index(
    manager: Arc<dyn PackageManager>,
    budget: BlockingWork,
) -> anyhow::Result<(PackageIndex, Option<Arc<dyn InstalledCatalogObservation>>)> {
    #[cfg(feature = "fedora")]
    if let Some((packages, observation)) = manager.observed_package_index().await? {
        let name_kind = crate::package_managers::SearchNameKind::for_manager(
            manager.name(),
            crate::core::paths::test_mode(),
        );
        // Sorting, deduplicating and interning repository rows is CPU-bound.
        let index = budget
            .run(move || Ok(PackageIndex::from_packages(packages, name_kind)))
            .await
            .context("RPM search index construction task failed")?;
        return Ok((index, Some(observation)));
    }
    for _ in 0..3 {
        let observation = observe_catalog(Arc::clone(&manager), budget.clone(), |manager| {
            manager.package_index_observation()
        })
        .await?;
        let index = PackageIndex::for_package_manager(Arc::clone(&manager)).await?;
        if let Some(observation) = &observation
            && !installed_catalog_is_current(Arc::clone(observation), budget.clone()).await?
        {
            continue;
        }
        return Ok((index, observation));
    }
    anyhow::bail!("Package catalog inputs changed during three package index rebuild attempts")
}

#[derive(Default)]
pub(super) struct RefreshDebounce {
    last_completed: std::sync::Mutex<Option<std::time::Instant>>,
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
        self.last_completed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .and_then(|completed| now.checked_duration_since(completed))
            .is_some_and(|elapsed| elapsed < REFRESH_DEBOUNCE)
    }

    pub(super) fn record_completion(&self, completed_at: std::time::Instant) {
        *self
            .last_completed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(completed_at);
    }
}

impl DaemonState {
    /// Disk writes and catalog invalidation share the refresh guard. Keep it
    /// with the blocking job even if the request is dropped mid-commit.
    async fn commit_catalog_change<T: Send + 'static>(
        self: &Arc<Self>,
        refresh_guard: tokio::sync::OwnedMutexGuard<()>,
        commit: impl FnOnce(&Self) -> anyhow::Result<T> + Send + 'static,
    ) -> anyhow::Result<(T, tokio::sync::OwnedMutexGuard<()>)> {
        anyhow::ensure!(!self.native_tasks.is_closed(), "Daemon is shutting down");
        let state = Arc::clone(self);
        let task = self.native_tasks.spawn_blocking(move || {
            anyhow::ensure!(!state.native_tasks.is_closed(), "Daemon is shutting down");
            anyhow::Ok((commit(&state)?, refresh_guard))
        });
        // Queued work can still be cancelled. Shutdown drains running jobs.
        tokio_util::task::AbortOnDropHandle::new(task)
            .await
            .context("Catalog cache publication task failed")?
    }

    pub(in crate::daemon) async fn write_current_status(
        self: &Arc<Self>,
        index: Arc<PackageIndex>,
        write: impl FnOnce(&Self) -> anyhow::Result<()> + Send + 'static,
    ) -> anyhow::Result<bool> {
        let guard = Arc::clone(&self.refresh_lock).lock_owned().await;
        self.commit_catalog_change(guard, move |state| {
            // A rebuild may have finished while this writer waited. The
            // refresh guard keeps the snapshot current throughout the write.
            if !Arc::ptr_eq(&state.index_snapshot(), &index) {
                return Ok(false);
            }
            write(state)?;
            Ok(true)
        })
        .await
        .map(|(written, _guard)| written)
    }

    /// Clone the current immutable index snapshot without holding the read
    /// lock during searches.
    pub(in crate::daemon) fn index_snapshot(&self) -> Arc<PackageIndex> {
        Arc::clone(
            &self
                .index
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .index,
        )
    }

    /// Run `action` only while `snapshot` is still the published index.
    /// Holding the read lock through the action prevents an old in-flight
    /// search from repopulating cache after a refresh clears it.
    pub(in crate::daemon) fn with_current_index(
        &self,
        snapshot: &Arc<PackageIndex>,
        action: impl FnOnce(),
    ) -> bool {
        let current = self
            .index
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !Arc::ptr_eq(&current.index, snapshot) {
            return false;
        }
        action();
        true
    }

    /// Atomically publish a rebuilt index and invalidate derived caches.
    #[cfg(test)]
    pub(in crate::daemon) fn replace_index(
        &self,
        index: PackageIndex,
        #[cfg(feature = "arch")] epoch: crate::package_managers::pacman_db::AlpmCatalogEpoch,
    ) -> usize {
        let _refresh_guard = self.refresh_lock.try_lock().expect("fixture refresh guard");
        self.invalidate_status_files();
        self.replace_observed_index(
            index,
            None,
            #[cfg(feature = "arch")]
            epoch,
        )
    }

    fn replace_observed_index(
        &self,
        index: PackageIndex,
        installed_observation: Option<Arc<dyn InstalledCatalogObservation>>,
        #[cfg(feature = "arch")] epoch: crate::package_managers::pacman_db::AlpmCatalogEpoch,
    ) -> usize {
        let package_count = index.len();
        let mut current = self
            .index
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *current = PublishedIndex {
            index: Arc::new(index),
            installed_observation,
            #[cfg(feature = "arch")]
            epoch,
        };
        self.index_generation.fetch_add(1, Ordering::Release);
        // Invalidate under the publication lock without running Moka maintenance
        // on the async thread or yielding after the final source check.
        self.cache.invalidate_all();
        package_count
    }

    fn invalidate_status_files(&self) {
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

    pub(in crate::daemon) fn uses_rpm_catalog(&self) -> bool {
        self.uses_production_backends() && self.package_manager.name() == "dnf"
    }

    #[cfg(feature = "fedora")]
    pub(in crate::daemon) async fn observe_status_rpm_catalog(
        &self,
    ) -> anyhow::Result<Arc<dyn InstalledCatalogObservation>> {
        observe_catalog(
            Arc::clone(&self.package_manager),
            self.catalog_work.clone(),
            |manager| manager.installed_catalog_observation(),
        )
        .await?
        .context("RPM status inventory observation is unavailable")
    }

    #[cfg(feature = "fedora")]
    pub(in crate::daemon) async fn status_rpm_catalog_is_current(
        &self,
        observation: Arc<dyn InstalledCatalogObservation>,
    ) -> bool {
        match installed_catalog_is_current(observation, self.catalog_work.clone()).await {
            Ok(current) => current,
            Err(error) => {
                tracing::warn!("Cannot validate cached RPM status: {error:#}");
                false
            }
        }
    }

    #[cfg(feature = "fedora")]
    pub(in crate::daemon) async fn publish_observed_status(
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
                .observed_status()
                .is_some_and(|(entry, _)| Arc::ptr_eq(&entry, status))
    }

    /// Rebuild the published index and reincarnate libalpm while owning refresh
    /// serialization through native work and index publication.
    async fn rebuild_production_index(
        self: &Arc<Self>,
        refresh_guard: tokio::sync::OwnedMutexGuard<()>,
    ) -> anyhow::Result<usize> {
        #[cfg(feature = "arch")]
        let arch_backend = self
            .system_backends
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .has_alpm_worker();
        #[cfg(feature = "arch")]
        let epoch = if arch_backend {
            self.observe_alpm_catalog()
                .await
                .context("Failed to observe ALPM catalog before index rebuild")?
        } else {
            crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH
        };
        let (index, installed_observation) =
            load_observed_index(Arc::clone(&self.package_manager), self.catalog_work.clone())
                .await?;
        let refresh_guard = self
            .refresh_system_backends(
                refresh_guard,
                #[cfg(feature = "arch")]
                arch_backend.then_some(epoch),
            )
            .await?;
        self.publish_rebuilt_index(
            refresh_guard,
            index,
            installed_observation,
            #[cfg(feature = "arch")]
            arch_backend.then_some(epoch),
        )
        .await
    }

    async fn publish_rebuilt_index(
        self: &Arc<Self>,
        refresh_guard: tokio::sync::OwnedMutexGuard<()>,
        index: PackageIndex,
        installed_observation: Option<Arc<dyn InstalledCatalogObservation>>,
        #[cfg(feature = "arch")] epoch: Option<
            crate::package_managers::pacman_db::AlpmCatalogEpoch,
        >,
    ) -> anyhow::Result<usize> {
        // Disk cleanup can queue behind other blocking work. Revalidate after
        // it finishes, then swap synchronously without another scheduling gap.
        let ((), _refresh_guard) = self
            .commit_catalog_change(refresh_guard, |state| {
                state.invalidate_status_files();
                Ok(())
            })
            .await?;
        #[cfg(feature = "arch")]
        if let Some(epoch) = epoch {
            epoch.ensure_unchanged(
                self.observe_alpm_catalog()
                    .await
                    .context("Failed to observe ALPM catalog after index and backend rebuild")?,
            )?;
        }
        if let Some(observation) = &installed_observation {
            anyhow::ensure!(
                installed_catalog_is_current(Arc::clone(observation), self.catalog_work.clone())
                    .await?,
                "Package catalog inputs changed before index publication"
            );
        }
        anyhow::ensure!(!self.native_tasks.is_closed(), "Daemon is shutting down");
        Ok(self.replace_observed_index(
            index,
            installed_observation,
            #[cfg(feature = "arch")]
            epoch.unwrap_or(crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH),
        ))
    }

    async fn installed_catalog_needs_heal(&self) -> anyhow::Result<bool> {
        let observation = self
            .index
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .installed_observation
            .clone();
        match observation {
            #[cfg(feature = "fedora")]
            Some(ref observation) if observation.search_index_expired() => Ok(true),
            Some(observation) => {
                Ok(!installed_catalog_is_current(observation, self.catalog_work.clone()).await?)
            }
            None => Ok(observe_catalog(
                Arc::clone(&self.package_manager),
                self.catalog_work.clone(),
                |manager| manager.package_index_observation(),
            )
            .await?
            .is_some()),
        }
    }

    pub(super) async fn heal_rpm_index_if_changed(self: &Arc<Self>) -> anyhow::Result<()> {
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
    pub(super) async fn heal_index_if_catalog_changed(self: &Arc<Self>) -> anyhow::Result<()> {
        if !self.uses_production_backends() {
            return Ok(());
        }
        if !self.catalog_needs_heal().await {
            return Ok(());
        }
        let refresh_guard = Arc::clone(&self.refresh_lock).lock_owned().await;
        if !self.catalog_needs_heal().await {
            return Ok(());
        }
        self.rebuild_production_index(refresh_guard).await?;
        Ok(())
    }

    #[cfg(feature = "arch")]
    async fn observe_alpm_catalog(
        &self,
    ) -> anyhow::Result<crate::package_managers::pacman_db::AlpmCatalogEpoch> {
        check_catalog(
            self.catalog_work.clone(),
            "ALPM catalog observation",
            crate::package_managers::pacman_db::AlpmCatalogEpoch::observe,
        )
        .await
    }

    #[cfg(feature = "arch")]
    async fn catalog_needs_heal(&self) -> bool {
        if !self
            .system_backends
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .has_alpm_worker()
        {
            return false;
        }
        match self.observe_alpm_catalog().await {
            Err(_) => true,
            Ok(disk) => {
                let loaded = self
                    .index
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .epoch;
                disk != loaded
            }
        }
    }
}

/// Rebuild the package index from synchronized system databases and publish
/// it atomically. Existing requests continue using their previous immutable
/// snapshot until the swap completes.
pub(super) async fn handle_refresh_index(state: Arc<DaemonState>, id: RequestId) -> Response {
    if !state
        .system_backends
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_production()
    {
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
    let disk_newer_than_loaded = {
        #[cfg(feature = "arch")]
        {
            state.catalog_needs_heal().await
        }
        #[cfg(not(feature = "arch"))]
        {
            false
        }
    };
    if state
        .refresh_debounce
        .should_skip(std::time::Instant::now(), disk_newer_than_loaded)
        && state.package_manager.name() != "dnf"
    {
        if let Err(error) = state
            .refresh_system_backends(
                refresh_guard,
                #[cfg(feature = "arch")]
                None,
            )
            .await
        {
            return internal_error(id, format!("Failed to refresh package backends: {error:#}"));
        }
        let packages = state.index_snapshot().len();
        tracing::debug!(packages, "Debounced recent package index refresh");
        return Response::Success {
            id,
            result: ResponseResult::IndexRefreshed { packages },
        };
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn isolated_catalog() -> anyhow::Result<(tempfile::TempDir, Arc<DaemonState>)> {
        let directory = tempfile::tempdir()?;
        let state = DaemonState::new_isolated(
            directory.path(),
            PackageIndex::empty(),
            Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
                "arch",
                directory.path(),
            )),
        )?;
        Ok((directory, Arc::new(state)))
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelled_status_writer_keeps_its_guard_until_shutdown_drains_it() -> anyhow::Result<()>
    {
        let (_directory, state) = isolated_catalog()?;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let mut writer = Box::pin(
            state.write_current_status(state.index_snapshot(), move |_| {
                let _ = started_tx.send(std::thread::current().id());
                release_rx.recv_timeout(Duration::from_secs(5))?;
                Ok(())
            }),
        );
        assert!(futures::poll!(writer.as_mut()).is_pending());
        assert_ne!(started_rx.await?, std::thread::current().id());
        drop(writer);
        assert!(state.refresh_lock.try_lock().is_err());
        assert!(!state.native_tasks.is_empty());
        assert!(state.index.try_read().is_ok());
        let mut drain = Box::pin(state.drain_native_backends(Duration::from_secs(5)));
        assert!(futures::poll!(drain.as_mut()).is_pending());
        release_tx.send(())?;
        drain.await?;
        assert!(state.native_tasks.is_empty());
        assert!(state.refresh_lock.try_lock().is_ok());
        let error = state
            .write_current_status(state.index_snapshot(), |_| Ok(()))
            .await
            .expect_err("shutdown must reject new writes");
        assert_eq!(error.to_string(), "Daemon is shutting down");
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn catalog_change_during_disk_cleanup_prevents_publication() -> anyhow::Result<()> {
        // Use removal of the fast status file as a deterministic revision change.
        struct UntilCleanup(std::path::PathBuf);
        impl InstalledCatalogObservation for UntilCleanup {
            fn is_current(&self) -> anyhow::Result<bool> {
                Ok(self.0.try_exists()?)
            }
        }

        let (directory, state) = isolated_catalog()?;
        let marker = state.remember_fast_status_path(directory.path().join("fast-status"));
        std::fs::write(marker, b"old")?;
        let observation = Arc::new(UntilCleanup(marker.to_owned()));
        assert!(observation.is_current()?);
        let old_index = state.index_snapshot();
        let guard = Arc::clone(&state.refresh_lock).lock_owned().await;
        let error = state
            .publish_rebuilt_index(
                guard,
                PackageIndex::empty(),
                Some(observation),
                #[cfg(feature = "arch")]
                None,
            )
            .await
            .expect_err("stale inventory must not advance the published generation");
        assert!(error.to_string().contains("catalog inputs changed"));
        assert!(!marker.try_exists()?);
        assert!(Arc::ptr_eq(&old_index, &state.index_snapshot()));
        assert_eq!(state.index_generation.load(Ordering::Acquire), 0);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn status_writer_rechecks_its_snapshot_after_waiting_for_refresh() -> anyhow::Result<()> {
        let (_directory, state) = isolated_catalog()?;
        let guard = Arc::clone(&state.refresh_lock).lock_owned().await;
        let mut writer = Box::pin(state.write_current_status(state.index_snapshot(), |_| {
            panic!("stale snapshot reached the writer")
        }));
        assert!(futures::poll!(writer.as_mut()).is_pending());
        state
            .publish_rebuilt_index(
                guard,
                PackageIndex::empty(),
                None,
                #[cfg(feature = "arch")]
                None,
            )
            .await?;
        assert!(!writer.await?);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelled_catalog_check_retains_budget_until_blocking_io_finishes()
    -> anyhow::Result<()> {
        let tasks = tokio_util::task::TaskTracker::new();
        let work = BlockingWork::new(tasks.clone());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let request = tokio::spawn(check_catalog(work.clone(), "test observation", move || {
            let _ = started_tx.send(std::thread::current().id());
            release_rx.recv_timeout(std::time::Duration::from_secs(5))?;
            Ok(())
        }));
        assert_ne!(started_rx.await?, std::thread::current().id());
        request.abort();
        assert!(request.await.is_err_and(|error| error.is_cancelled()));
        assert_eq!(work.budget.available_permits(), 0);
        tasks.close();
        assert!(!tasks.is_empty());
        release_tx.send(())?;
        tokio::time::timeout(std::time::Duration::from_secs(5), tasks.wait()).await?;
        assert_eq!(work.budget.available_permits(), 1);
        assert!(work.run(|| Ok(())).await.is_err());
        Ok(())
    }
}
