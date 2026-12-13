use super::catalog::REFRESH_DEBOUNCE;
use super::health::{HEALTH_UNHEALTHY_FAILURES_THRESHOLD, health_status};
#[cfg(target_os = "linux")]
use super::health::{parse_process_rss_mb, process_rss_mb};
#[cfg(feature = "arch")]
use super::native::{pause_native_retirement, retire_alpm_worker};
use super::search::MAX_SEARCH_LIMIT;
use super::*;
use crate::daemon::protocol::{DetailedPackageInfo, PackageInfo, WirePackageSource};

fn isolated_state() -> (tempfile::TempDir, Arc<DaemonState>) {
    let directory = tempfile::tempdir().expect("create temporary daemon directory");
    let package_manager: Arc<dyn PackageManager> = Arc::new(
        crate::package_managers::mock::MockPackageManager::new_in("arch", directory.path()),
    );
    let state = DaemonState::new_isolated(directory.path(), PackageIndex::empty(), package_manager)
        .expect("create isolated daemon state");
    (directory, Arc::new(state))
}

#[test]
fn cache_requests_yield_while_the_blocking_pool_is_busy() -> anyhow::Result<()> {
    let (_directory, state) = isolated_state();
    state.cache.update_explicit_count(7);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let busy = tokio::task::spawn_blocking(move || {
            let _ = started.send(());
            wait.recv_timeout(std::time::Duration::from_secs(5))
        });
        ready.await?;

        let request = |req| handle_request(Arc::clone(&state), req);
        // A disconnected caller must not clear the cache once the worker frees up.
        let mut cancelled = Box::pin(request(Request::CacheClear { id: 10 }));
        assert!(futures::poll!(cancelled.as_mut()).is_pending());
        drop(cancelled);
        let mut stats = Box::pin(request(Request::CacheStats { id: 11 }));
        let mut health = Box::pin(request(Request::Health { id: 12 }));
        let mut clear = Box::pin(request(Request::CacheClear { id: 13 }));
        assert!(futures::poll!(stats.as_mut()).is_pending());
        assert!(futures::poll!(health.as_mut()).is_pending());
        assert!(futures::poll!(clear.as_mut()).is_pending());
        assert_eq!(state.cache.get_explicit_count(), Some(7));
        assert!(matches!(
            request(Request::Ping { id: 14 }).await,
            Response::Success {
                id: 14,
                result: ResponseResult::Ping(_)
            }
        ));

        release.send(())?;
        busy.await??;
        assert!(matches!(
            stats.await,
            Response::Success { id: 11, result: ResponseResult::CacheStats { size: 1, max_size } }
                if max_size > 0
        ));
        assert!(matches!(
            health.await,
            Response::Success { id: 12, result: ResponseResult::Health(snapshot) }
                if snapshot.cache_size == 1
        ));
        assert!(matches!(
            clear.await,
            Response::Success { id: 13, result: ResponseResult::Message(message) }
                if message == "cleared"
        ));
        assert_eq!(state.cache.get_explicit_count(), None);
        assert!(matches!(
            request(Request::CacheStats { id: 15 }).await,
            Response::Success {
                id: 15,
                result: ResponseResult::CacheStats { size: 0, .. }
            }
        ));
        Ok(())
    })
}

#[tokio::test]
async fn cache_requests_cannot_report_success_after_shutdown() {
    let (_directory, state) = isolated_state();
    state.cache.update_explicit_count(7);
    state.native_tasks.close();
    for request in [
        Request::CacheClear { id: 21 },
        Request::CacheStats { id: 22 },
        Request::Health { id: 23 },
    ] {
        let expected = request.id();
        assert!(matches!(
            handle_request(Arc::clone(&state), request).await,
            Response::Error { id, code: error_codes::INTERNAL_ERROR, message }
                if id == expected && message.contains("shutting down")
        ));
    }
    assert_eq!(state.cache.get_explicit_count(), Some(7));
}

#[tokio::test]
async fn explicit_cache_survives_backend_failure_until_cleared() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let backend = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
        "arch",
        directory.path(),
    ));
    backend.set_installed_version("cached-package", "1")?;
    let state = Arc::new(DaemonState::new_isolated(
        directory.path(),
        PackageIndex::empty(),
        backend,
    )?);
    let Response::Success {
        id: 91,
        result: ResponseResult::Explicit(result),
    } = handle_request(Arc::clone(&state), Request::Explicit { id: 91 }).await
    else {
        anyhow::bail!("cold explicit lookup must succeed")
    };
    assert_eq!(result.packages, ["cached-package"]);

    let inventory = directory.path().join("mock_state_pacman.json");
    let broken = b"{invalid mock state";
    std::fs::write(&inventory, broken)?;
    let Response::Success {
        id: 92,
        result: ResponseResult::Explicit(result),
    } = handle_request(Arc::clone(&state), Request::Explicit { id: 92 }).await
    else {
        anyhow::bail!("warm explicit lookup must use the cached snapshot")
    };
    assert_eq!(result.packages, ["cached-package"]);
    assert_eq!(std::fs::read(&inventory)?, broken);

    assert!(matches!(
        handle_request(Arc::clone(&state), Request::CacheClear { id: 93 }).await,
        Response::Success {
            id: 93,
            result: ResponseResult::Message(message),
        } if message == "cleared"
    ));
    let Response::Error {
        id: 94,
        code: error_codes::INTERNAL_ERROR,
        message,
    } = handle_request(state, Request::Explicit { id: 94 }).await
    else {
        anyhow::bail!("cache clear must expose the backend failure")
    };
    assert!(message.contains("Failed to list explicit packages:"));
    assert!(message.contains("failed to parse mock state"));
    assert_eq!(std::fs::read(&inventory)?, broken);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn scan_outlives_counts_only_for_unchanged_inventory() -> anyhow::Result<()> {
    use crate::core::security::scan::{
        AuditCoverage, InstalledIdentity, SecurityAuditResult, UnassessedPackage,
    };
    use crate::core::security::vulnerability::UnknownCoverage;
    use crate::daemon::status_policy::{reported_scan, status_snapshot};
    use std::time::Duration;

    let directory = tempfile::tempdir()?;
    let backend = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
        "arch",
        directory.path(),
    ));
    backend.set_installed_version("widget", "1.0.0")?;
    let state = Arc::new(DaemonState::new_isolated(
        directory.path(),
        PackageIndex::empty(),
        backend.clone(),
    )?);
    let inventory = backend.security_inventory().await?;
    let report = reported_scan(SecurityAuditResult {
        coverage: AuditCoverage::Reported {
            assessed: vec![],
            unassessed: inventory
                .iter()
                .map(|package| UnassessedPackage {
                    package: InstalledIdentity::from(package),
                    reason: UnknownCoverage::SourceNotCovered,
                })
                .collect(),
            sources: vec![],
        },
        total_vulnerabilities: 0,
        high_severity: 0,
        vulnerabilities: vec![],
    })?;
    let status = status_snapshot(1, 1, 0, 99, vec![], Some(report.counts)).0;
    state
        .cache
        .update_status_with_scan(Arc::new(status), Some(report));

    let start = tokio::time::Instant::now();
    for (seconds, version, expected) in [
        (119, "1.0.0", Some((0, 1))),
        (121, "1.0.0", Some((0, 1))),
        (299, "1.0.0", Some((0, 1))),
        (299, "2.0.0", None),
        (300, "1.0.0", None),
    ] {
        tokio::time::advance(Duration::from_secs(seconds).saturating_sub(start.elapsed())).await;
        backend.set_installed_version("widget", version)?;
        let Response::Success {
            result: ResponseResult::Status(result),
            ..
        } = handle_status(Arc::clone(&state), 80).await
        else {
            anyhow::bail!("expected status at {seconds}s");
        };
        assert_eq!(
            result.updates_available,
            if seconds == 119 { 99 } else { 0 }
        );
        assert_eq!(
            result.scanned_vulnerability_summary(),
            expected,
            "at {seconds}s, v{version}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn persisted_status_does_not_restart_memory_ttl() -> anyhow::Result<()> {
    let (directory, initial) = isolated_state();
    let status = super::super::status_policy::status_snapshot(42, 20, 1, 2, vec![], Some((3, 0))).0;
    initial.persistent.set_status(&status)?;
    let state = Arc::new(DaemonState::new_isolated(
        directory.path(),
        PackageIndex::empty(),
        Arc::clone(&initial.package_manager),
    )?);
    assert!(
        state.cache.get_status().is_none(),
        "startup must not reset snapshot age"
    );
    let Response::Success {
        result: ResponseResult::Status(result),
        ..
    } = handle_status(Arc::clone(&state), 81).await
    else {
        panic!("expected cached status")
    };
    assert_eq!(result.total_packages, 42);
    assert!(
        state.cache.get_status().is_none(),
        "disk reads must not reset snapshot age"
    );
    assert!(state.cache.get_explicit_count().is_none());

    std::fs::write(
        directory.path().join("status-cache.json"),
        serde_json::to_vec(&serde_json::json!({"format_version": 1, "status": status}))?,
    )?;
    let Response::Success {
        result: ResponseResult::Status(result),
        ..
    } = handle_status(state, 82).await
    else {
        panic!("expected current backend status")
    };
    assert_eq!(result.total_packages, 0);
    assert!(!result.vulnerabilities_scanned);
    Ok(())
}

#[tokio::test]
async fn persisted_status_honors_configured_zero_ttl() -> anyhow::Result<()> {
    let (_directory, mut state) = isolated_state();
    Arc::get_mut(&mut state).context("unique test state")?.cache =
        PackageCache::new_with_ttls(10, 300, 0);
    let status = super::super::status_policy::status_snapshot(42, 20, 1, 2, vec![], Some((3, 0))).0;
    state.persistent.set_status(&status)?;
    let Response::Success {
        result: ResponseResult::Status(result),
        ..
    } = handle_status(state, 83).await
    else {
        panic!("expected current backend status")
    };
    assert_eq!(result.total_packages, 0);
    assert!(!result.vulnerabilities_scanned);
    Ok(())
}

#[tokio::test]
async fn malformed_status_snapshot_falls_back_to_the_backend() -> anyhow::Result<()> {
    let (directory, state) = isolated_state();
    let cache = directory.path().join("status-cache.json");
    std::fs::write(&cache, b"invalid snapshot")?;

    assert!(matches!(
        handle_status(state, 84).await,
        Response::Success {
            result: ResponseResult::Status(result),
            ..
        } if result.total_packages == 0 && !result.vulnerabilities_scanned
    ));
    assert_eq!(std::fs::read(cache)?, b"invalid snapshot");
    Ok(())
}

#[test]
fn index_refresh_preserves_non_file_fast_status_path() -> anyhow::Result<()> {
    let (directory, state) = isolated_state();
    let path = directory.path().join("fast-status");
    std::fs::create_dir(&path)?;
    let sentinel = path.join("sentinel");
    std::fs::write(&sentinel, b"keep")?;
    state.remember_fast_status_path(path);

    let subscriber = tracing_subscriber::fmt().with_test_writer().finish();
    let published = tracing::subscriber::with_default(subscriber, || {
        state.replace_index(
            PackageIndex::from_records(&[("fresh-package", "2", "fresh snapshot")]),
            #[cfg(feature = "arch")]
            crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH,
        )
    });
    assert_eq!(published, 1);
    assert_eq!(std::fs::read(sentinel)?, b"keep");
    Ok(())
}

type BackendFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<T>> + Send + 'a>>;

enum InfoReply {
    Found(crate::core::Package),
    Failed(&'static str),
}

struct InfoSelectionBackend {
    inner: crate::package_managers::mock::MockPackageManager,
    backend_name: &'static str,
    replies: std::collections::HashMap<&'static str, InfoReply>,
    catalog_revision: Option<Arc<AtomicU64>>,
    catalog_builds: Arc<AtomicU64>,
    catalog_gate: Option<Arc<(tokio::sync::Notify, tokio::sync::Notify)>>,
    catalog_fault: Arc<AtomicU64>,
}

struct MutableCatalogObservation {
    revision: Arc<AtomicU64>,
    observed: u64,
    fault: Arc<AtomicU64>,
}

impl InstalledCatalogObservation for MutableCatalogObservation {
    fn is_current(&self) -> anyhow::Result<bool> {
        anyhow::ensure!(
            self.fault.load(Ordering::Acquire) != 1,
            "inventory unreadable"
        );
        Ok(self.revision.load(Ordering::Acquire) == self.observed)
    }

    #[cfg(feature = "fedora")]
    fn rpm_inventory_fingerprint(&self) -> Option<[u8; 32]> {
        let mut fingerprint = [0; 32];
        fingerprint[..8].copy_from_slice(&self.observed.to_be_bytes());
        Some(fingerprint)
    }
}

impl PackageManager for InfoSelectionBackend {
    fn installed_catalog_observation(
        &self,
    ) -> anyhow::Result<Option<Arc<dyn InstalledCatalogObservation>>> {
        anyhow::ensure!(
            self.catalog_fault.load(Ordering::Acquire) != 1,
            "inventory unreadable"
        );
        Ok(self.catalog_revision.as_ref().map(|revision| {
            Arc::new(MutableCatalogObservation {
                revision: Arc::clone(revision),
                observed: revision.load(Ordering::Acquire),
                fault: Arc::clone(&self.catalog_fault),
            }) as Arc<dyn InstalledCatalogObservation>
        }))
    }
    fn name(&self) -> &'static str {
        self.backend_name
    }
    fn search(&self, query: &str) -> BackendFuture<'_, Vec<crate::core::Package>> {
        self.inner.search(query)
    }
    fn package_index(&self) -> BackendFuture<'_, Vec<crate::core::Package>> {
        Box::pin(async move {
            let previous = self.catalog_builds.fetch_add(1, Ordering::AcqRel);
            let packages = self.inner.search("").await?;
            if previous == 0
                && let Some(gate) = &self.catalog_gate
            {
                gate.0.notify_one();
                gate.1.notified().await;
            }
            if self.catalog_fault.load(Ordering::Acquire) == 2
                && let Some(revision) = &self.catalog_revision
            {
                revision.fetch_add(1, Ordering::AcqRel);
            }
            Ok(packages)
        })
    }
    fn install(&self, packages: &[String]) -> BackendFuture<'_, ()> {
        self.inner.install(packages)
    }
    fn remove(&self, packages: &[String]) -> BackendFuture<'_, ()> {
        self.inner.remove(packages)
    }
    fn update(&self) -> BackendFuture<'_, ()> {
        self.inner.update()
    }
    fn sync(&self) -> BackendFuture<'_, ()> {
        self.inner.sync()
    }
    fn info(&self, package: &str) -> BackendFuture<'_, Option<crate::core::Package>> {
        let result = match self.replies.get(package) {
            Some(InfoReply::Found(info)) => Ok(Some(info.clone())),
            Some(InfoReply::Failed(message)) => Err(anyhow::anyhow!("{message}")),
            None => Ok(None),
        };
        Box::pin(async move { result })
    }
    fn list_installed(&self) -> BackendFuture<'_, Vec<crate::core::Package>> {
        self.inner.list_installed()
    }
    fn get_status(&self, fast: bool) -> BackendFuture<'_, (usize, usize, usize, usize)> {
        self.inner.get_status(fast)
    }
    fn list_explicit(&self) -> BackendFuture<'_, Vec<String>> {
        self.inner.list_explicit()
    }
    fn list_updates(&self) -> BackendFuture<'_, Vec<crate::package_managers::types::UpdateInfo>> {
        self.inner.list_updates()
    }
    fn is_installed(&self, package: &str) -> BackendFuture<'_, bool> {
        self.inner.is_installed(package)
    }
}

fn installed_info(name: &str, version: &str) -> crate::core::Package {
    crate::core::Package {
        name: name.into(),
        version: crate::package_managers::types::parse_version(version)
            .expect("backend info fixture version must parse"),
        description: "Installed RPM metadata".into(),
        source: crate::core::PackageSource::Official,
        installed: true,
    }
}

fn info_selection_state(
    backend_name: &'static str,
    records: &[(&str, &str, &str)],
    replies: impl IntoIterator<Item = (&'static str, InfoReply)>,
) -> anyhow::Result<(tempfile::TempDir, Arc<DaemonState>)> {
    for (_, version, _) in records {
        crate::package_managers::types::parse_version(version)
            .expect("index info fixture version must parse");
    }
    let directory = tempfile::tempdir()?;
    let backend = InfoSelectionBackend {
        inner: crate::package_managers::mock::MockPackageManager::new_in("arch", directory.path()),
        backend_name,
        replies: replies.into_iter().collect(),
        catalog_revision: None,
        catalog_builds: Arc::new(AtomicU64::new(0)),
        catalog_gate: None,
        catalog_fault: Arc::new(AtomicU64::new(0)),
    };
    let state = DaemonState::new_isolated(
        directory.path(),
        PackageIndex::from_records(records),
        Arc::new(backend),
    )?;
    Ok((directory, Arc::new(state)))
}

fn mutable_fedora_catalog(
    observe: bool,
    gate: Option<Arc<(tokio::sync::Notify, tokio::sync::Notify)>>,
) -> anyhow::Result<(
    tempfile::TempDir,
    Arc<DaemonState>,
    crate::package_managers::mock::MockPackageDb,
    Arc<AtomicU64>,
    Arc<AtomicU64>,
    Arc<AtomicU64>,
)> {
    let directory = tempfile::tempdir()?;
    let inner =
        crate::package_managers::mock::MockPackageManager::new_in("fedora", directory.path());
    let database = inner.db.clone();
    database.packages.lock().unwrap().clear();
    database.add_package("retired-tool.x86_64", "1.0-1", "Before", "fedora");
    let revision = Arc::new(AtomicU64::new(0));
    let builds = Arc::new(AtomicU64::new(0));
    let fault = Arc::new(AtomicU64::new(0));
    let backend = InfoSelectionBackend {
        inner,
        backend_name: "dnf",
        replies: std::collections::HashMap::new(),
        catalog_revision: observe.then(|| Arc::clone(&revision)),
        catalog_builds: Arc::clone(&builds),
        catalog_gate: gate,
        catalog_fault: Arc::clone(&fault),
    };
    let state = DaemonState::new_isolated(
        directory.path(),
        PackageIndex::from_records(&[("retired-tool.x86_64", "1.0-1", "Before")]),
        Arc::new(backend),
    )?;
    *state.system_backends.write().unwrap() = SystemBackendAccess::Production {
        #[cfg(feature = "arch")]
        alpm_worker: None,
    };
    Ok((
        directory,
        Arc::new(state),
        database,
        revision,
        builds,
        fault,
    ))
}

#[tokio::test]
async fn fedora_explicit_list_and_count_read_current_dnf_reasons() -> anyhow::Result<()> {
    let (_directory, state, _, revision, _, _) = mutable_fedora_catalog(true, None)?;
    let package = "retired-tool.x86_64".to_owned();
    state
        .package_manager
        .install(std::slice::from_ref(&package))
        .await?;
    state
        .cache
        .update_explicit(vec!["former-explicit".into(), "other".into()]);

    let response = handle_request(Arc::clone(&state), Request::Explicit { id: 1 }).await;
    assert!(
        matches!(
            &response,
            Response::Success {
                result: ResponseResult::Explicit(result),
                ..
            } if result.packages.as_slice() == std::slice::from_ref(&package)
        ),
        "{response:?}"
    );

    let response = handle_request(Arc::clone(&state), Request::ExplicitCount { id: 2 }).await;
    assert!(matches!(
        response,
        Response::Success {
            result: ResponseResult::ExplicitCount(1),
            ..
        }
    ));

    state.cache.clear();
    let _ = handle_request(Arc::clone(&state), Request::Explicit { id: 3 }).await;
    let _ = handle_request(Arc::clone(&state), Request::ExplicitCount { id: 4 }).await;
    assert!(state.cache.get_explicit().is_none());
    assert!(state.cache.get_explicit_count().is_none());
    state.package_manager.remove(&[package]).await?;
    assert_eq!(revision.load(Ordering::Acquire), 0);
    let response = handle_request(state, Request::ExplicitCount { id: 5 }).await;
    assert!(matches!(
        response,
        Response::Success {
            result: ResponseResult::ExplicitCount(0),
            ..
        }
    ));
    Ok(())
}

#[cfg(feature = "fedora")]
#[tokio::test]
async fn fedora_status_refuses_unbound_cached_security_scope() -> anyhow::Result<()> {
    let (_directory, state, _, revision, _, _) = mutable_fedora_catalog(true, None)?;
    let status = super::super::status_policy::status_snapshot(42, 20, 1, 2, vec![], Some((0, 0))).0;
    state.persistent.set_status(&status)?;
    let disk = handle_request(Arc::clone(&state), Request::Status { id: 1 }).await;

    state.cache.update_status(Arc::new(status));
    revision.fetch_add(1, Ordering::AcqRel);
    let memory = handle_request(state, Request::Status { id: 2 }).await;

    for (source, response) in [("disk", disk), ("memory", memory)] {
        let Response::Success {
            result: ResponseResult::Status(status),
            ..
        } = response
        else {
            anyhow::bail!("unbound {source} status should fall back to live package counts");
        };
        assert_ne!(status.total_packages, 42, "unbound {source} counts");
        assert_eq!(
            status.scanned_vulnerability_summary(),
            None,
            "unbound {source} status cannot attest advisory coverage"
        );
    }
    Ok(())
}

#[cfg(feature = "fedora")]
#[tokio::test]
async fn fedora_status_drops_scope_when_inventory_changes() -> anyhow::Result<()> {
    let (_directory, state, _, revision, _, _) = mutable_fedora_catalog(true, None)?;
    let metadata = |state: Arc<DaemonState>| async move {
        match handle_request(state, Request::StatusMetadata { id: 3 }).await {
            Response::Success {
                id: 3,
                result: ResponseResult::StatusMetadata(metadata),
            } => Ok(metadata),
            other => anyhow::bail!("Unexpected status metadata response: {other:?}"),
        }
    };
    state
        .package_manager
        .install(&["retired-tool.x86_64".to_owned()])
        .await?;
    let (total, explicit, orphans, updates) = state.status_counts().await?;
    let observation = state.observe_status_rpm_catalog().await?;
    let index = state.index_snapshot();
    let status = Arc::new(
        super::super::status_policy::status_snapshot(
            total,
            0,
            orphans + 1,
            updates + 1,
            vec![],
            Some((5, 2)),
        )
        .0,
    );
    state
        .publish_observed_status(&index, Arc::clone(&status), Arc::clone(&observation))
        .await;
    let response = handle_request(Arc::clone(&state), Request::Status { id: 1 }).await;
    let Response::Success {
        result: ResponseResult::Status(current),
        ..
    } = response
    else {
        anyhow::bail!("live status should use counts from the package manager");
    };
    assert_eq!(current.explicit_packages, explicit);
    assert_eq!(current.orphan_packages, orphans);
    assert_eq!(current.updates_available, updates);
    assert_eq!(current.scanned_vulnerability_summary(), Some((5, 2)));
    let advisory = metadata(Arc::clone(&state))
        .await?
        .rpm_advisories
        .context("current inventory should carry its advisory summary")?;
    assert_eq!(
        Some(advisory.inventory_fingerprint),
        observation.rpm_inventory_fingerprint()
    );
    assert_eq!(
        (
            advisory.installed_packages,
            advisory.findings,
            advisory.unknown_packages
        ),
        (total, 5, 2)
    );

    revision.fetch_add(1, Ordering::AcqRel);
    let response = handle_request(Arc::clone(&state), Request::Status { id: 2 }).await;
    let Response::Success {
        result: ResponseResult::Status(current),
        ..
    } = response
    else {
        anyhow::bail!("stale observed status should fall back to live package counts");
    };
    assert_eq!(current.total_packages, total);
    assert_eq!(current.scanned_vulnerability_summary(), None);
    assert!(metadata(Arc::clone(&state)).await?.rpm_advisories.is_none());

    state.cache.clear();
    state
        .publish_observed_status(&index, status, observation)
        .await;
    assert!(state.cache.get_status().is_none());
    Ok(())
}

#[cfg(feature = "fedora")]
#[tokio::test]
async fn fedora_catalog_search_observes_external_update_and_removal() -> anyhow::Result<()> {
    let (_directory, state, database, revision, _, _) = mutable_fedora_catalog(true, None)?;
    let search = |query: &str| Request::Search {
        id: 1,
        query: query.into(),
        limit: Some(10),
    };
    let Response::Success {
        result: ResponseResult::Search(before),
        ..
    } = handle_request(Arc::clone(&state), search("retired-tool")).await
    else {
        panic!("initial search failed")
    };
    assert_eq!(
        (
            before.packages[0].name.as_str(),
            before.packages[0].version.as_str()
        ),
        ("retired-tool.x86_64", "1.0-1")
    );
    database.add_package("retired-tool.x86_64", "2.0-1", "After", "fedora");
    revision.fetch_add(1, Ordering::AcqRel);
    let Response::Success {
        result: ResponseResult::Search(updated),
        ..
    } = handle_request(Arc::clone(&state), search("retired-tool")).await
    else {
        panic!("updated search failed")
    };
    assert_eq!(
        (
            updated.packages[0].name.as_str(),
            updated.packages[0].version.as_str(),
            updated.packages[0].description.as_str()
        ),
        ("retired-tool.x86_64", "2.0-1", "After")
    );
    database.packages.lock().unwrap().clear();
    database.add_package("replacement-tool.x86_64", "3.0-1", "Replacement", "fedora");
    revision.fetch_add(1, Ordering::AcqRel);
    let Response::Success {
        result: ResponseResult::Search(removed),
        ..
    } = handle_request(Arc::clone(&state), search("retired-tool")).await
    else {
        panic!("removed search failed")
    };
    assert_eq!(removed.total, 0);
    let Response::Success {
        result: ResponseResult::Search(replacement),
        ..
    } = handle_request(state, search("replacement-tool")).await
    else {
        panic!("replacement search failed")
    };
    assert_eq!(
        (
            replacement.packages[0].name.as_str(),
            replacement.packages[0].version.as_str()
        ),
        ("replacement-tool.x86_64", "3.0-1")
    );
    Ok(())
}

#[cfg(feature = "fedora")]
#[tokio::test]
async fn fedora_catalog_suggest_observes_external_removal() -> anyhow::Result<()> {
    let (_directory, state, database, revision, _, _) = mutable_fedora_catalog(true, None)?;
    let suggest = |query: &str| Request::Suggest {
        id: 1,
        query: query.into(),
        limit: Some(10),
    };
    let Response::Success {
        result: ResponseResult::Suggest(before),
        ..
    } = handle_request(Arc::clone(&state), suggest("retired-tool")).await
    else {
        panic!("initial suggest failed")
    };
    assert_eq!(before, ["retired-tool.x86_64"]);
    database.packages.lock().unwrap().clear();
    database.add_package("replacement-tool.x86_64", "2.0-1", "Replacement", "fedora");
    revision.fetch_add(1, Ordering::AcqRel);
    let Response::Success {
        result: ResponseResult::Suggest(after),
        ..
    } = handle_request(Arc::clone(&state), suggest("retired-tool")).await
    else {
        panic!("removed suggest failed")
    };
    assert_eq!(after, Vec::<String>::new());
    let Response::Success {
        result: ResponseResult::Suggest(replacement),
        ..
    } = handle_request(state, suggest("replacement-tool")).await
    else {
        panic!("replacement suggest failed")
    };
    assert_eq!(replacement, ["replacement-tool.x86_64"]);
    Ok(())
}

#[tokio::test]
async fn fedora_catalog_sequential_refresh_does_not_acknowledge_an_old_catalog()
-> anyhow::Result<()> {
    for observe in [true, false] {
        let (_directory, state, database, revision, _, _) = mutable_fedora_catalog(observe, None)?;
        assert!(matches!(
            handle_request(Arc::clone(&state), Request::RefreshIndex { id: 1 }).await,
            Response::Success {
                result: ResponseResult::IndexRefreshed { packages: 1 },
                ..
            }
        ));
        database.packages.lock().unwrap().clear();
        database.add_package("replacement-tool.x86_64", "2.0-1", "Replacement", "fedora");
        database.add_package("new-dependency.noarch", "1.0-1", "Dependency", "fedora");
        revision.fetch_add(1, Ordering::AcqRel);
        let response = handle_request(Arc::clone(&state), Request::RefreshIndex { id: 2 }).await;
        assert!(
            matches!(
                response,
                Response::Success {
                    result: ResponseResult::IndexRefreshed { packages: 2 },
                    ..
                }
            ),
            "second sequential refresh must publish both current packages: {response:?}, observation={observe}"
        );
        let Response::Success {
            result: ResponseResult::Search(current),
            ..
        } = handle_request(
            state,
            Request::Search {
                id: 3,
                query: "replacement-tool".into(),
                limit: None,
            },
        )
        .await
        else {
            panic!("refreshed search failed")
        };
        assert_eq!(
            (
                current.packages[0].name.as_str(),
                current.packages[0].version.as_str()
            ),
            ("replacement-tool.x86_64", "2.0-1")
        );
    }
    Ok(())
}

#[cfg(feature = "fedora")]
#[tokio::test]
async fn fedora_catalog_concurrent_refreshes_coalesce_one_publication() -> anyhow::Result<()> {
    let gate = Arc::new((tokio::sync::Notify::new(), tokio::sync::Notify::new()));
    let (_directory, state, database, revision, builds, _) =
        mutable_fedora_catalog(true, Some(Arc::clone(&gate)))?;
    let stale_snapshot = state.index_snapshot();
    state.cache.insert_arc(
        "retired-tool".into(),
        Arc::new(stale_snapshot.search("retired-tool", 10)),
    );
    database.packages.lock().unwrap().clear();
    database.add_package("replacement-tool.x86_64", "2.0-1", "Replacement", "fedora");
    revision.fetch_add(1, Ordering::AcqRel);
    let first = tokio::spawn(handle_request(
        Arc::clone(&state),
        Request::RefreshIndex { id: 1 },
    ));
    gate.0.notified().await;
    let mut second = Box::pin(handle_request(
        Arc::clone(&state),
        Request::RefreshIndex { id: 2 },
    ));
    assert!(futures::poll!(second.as_mut()).is_pending());
    gate.1.notify_one();
    for response in [first.await?, second.await] {
        assert!(matches!(
            response,
            Response::Success {
                result: ResponseResult::IndexRefreshed { packages: 1 },
                ..
            }
        ));
    }
    assert_eq!(builds.load(Ordering::Acquire), 1);
    assert!(!state.with_current_index(&stale_snapshot, || {
        state.cache.insert_arc(
            "retired-tool".into(),
            Arc::new(stale_snapshot.search("retired-tool", 10)),
        );
    }));
    let Response::Success {
        result: ResponseResult::Search(removed),
        ..
    } = handle_request(
        Arc::clone(&state),
        Request::Search {
            id: 4,
            query: "retired-tool".into(),
            limit: None,
        },
    )
    .await
    else {
        panic!("removed cache search failed")
    };
    assert_eq!(removed.total, 0);
    let Response::Success {
        result: ResponseResult::Search(current),
        ..
    } = handle_request(
        state,
        Request::Search {
            id: 3,
            query: "replacement-tool".into(),
            limit: None,
        },
    )
    .await
    else {
        panic!("coalesced search failed")
    };
    assert_eq!(
        (
            current.packages[0].name.as_str(),
            current.packages[0].version.as_str()
        ),
        ("replacement-tool.x86_64", "2.0-1")
    );
    Ok(())
}

#[cfg(feature = "fedora")]
#[tokio::test]
async fn fedora_catalog_queued_refresh_coalesces_then_search_observes_later_change()
-> anyhow::Result<()> {
    let gate = Arc::new((tokio::sync::Notify::new(), tokio::sync::Notify::new()));
    let (_directory, state, database, revision, _, _) =
        mutable_fedora_catalog(true, Some(Arc::clone(&gate)))?;
    let first = tokio::spawn(handle_request(
        Arc::clone(&state),
        Request::RefreshIndex { id: 1 },
    ));
    gate.0.notified().await;
    let mut second = Box::pin(handle_request(
        Arc::clone(&state),
        Request::RefreshIndex { id: 2 },
    ));
    assert!(futures::poll!(second.as_mut()).is_pending());
    gate.1.notify_one();
    assert!(matches!(
        first.await?,
        Response::Success {
            result: ResponseResult::IndexRefreshed { packages: 1 },
            ..
        }
    ));
    database.packages.lock().unwrap().clear();
    database.add_package("replacement-tool.x86_64", "5.0-1", "Later", "fedora");
    database.add_package("new-dependency.noarch", "1.0-1", "Dependency", "fedora");
    revision.fetch_add(1, Ordering::AcqRel);
    // The second invocation overlaps the first publication, which is a
    // valid linearization point even if RPM changes before its response.
    assert!(matches!(
        second.await,
        Response::Success {
            result: ResponseResult::IndexRefreshed { packages: 1 },
            ..
        }
    ));
    let Response::Success {
        result: ResponseResult::Search(current),
        ..
    } = handle_request(
        state,
        Request::Search {
            id: 3,
            query: "replacement-tool".into(),
            limit: None,
        },
    )
    .await
    else {
        panic!("queued refresh current search failed")
    };
    assert_eq!(
        (current.total, current.packages[0].version.as_str()),
        (1, "5.0-1")
    );
    Ok(())
}

#[cfg(feature = "fedora")]
#[tokio::test]
async fn fedora_catalog_retries_a_change_during_build_before_publication() -> anyhow::Result<()> {
    let gate = Arc::new((tokio::sync::Notify::new(), tokio::sync::Notify::new()));
    let (_directory, state, database, revision, builds, _) =
        mutable_fedora_catalog(true, Some(Arc::clone(&gate)))?;
    let refresh = tokio::spawn(handle_request(
        Arc::clone(&state),
        Request::RefreshIndex { id: 1 },
    ));
    gate.0.notified().await;
    database.packages.lock().unwrap().clear();
    database.add_package("replacement-tool.x86_64", "4.0-1", "Latest", "fedora");
    revision.fetch_add(1, Ordering::AcqRel);
    gate.1.notify_one();
    assert!(matches!(
        refresh.await?,
        Response::Success {
            result: ResponseResult::IndexRefreshed { packages: 1 },
            ..
        }
    ));
    let Response::Success {
        result: ResponseResult::Search(current),
        ..
    } = handle_request(
        state,
        Request::Search {
            id: 2,
            query: "replacement-tool".into(),
            limit: None,
        },
    )
    .await
    else {
        panic!("stable replacement search failed")
    };
    assert_eq!(
        (
            current.total,
            current.packages[0].name.as_str(),
            current.packages[0].version.as_str()
        ),
        (1, "replacement-tool.x86_64", "4.0-1")
    );
    assert_eq!(builds.load(Ordering::Acquire), 2);
    Ok(())
}

#[tokio::test]
async fn fedora_catalog_refuses_continuous_changes_without_publishing() -> anyhow::Result<()> {
    let (_directory, state, database, _, builds, fault) = mutable_fedora_catalog(true, None)?;
    let previous = state.index_snapshot();
    database.add_package("replacement-tool.x86_64", "4.0-1", "Latest", "fedora");
    fault.store(2, Ordering::Release);
    let response = handle_request(Arc::clone(&state), Request::RefreshIndex { id: 1 }).await;
    assert!(
        matches!(response, Response::Error { code: error_codes::INTERNAL_ERROR, ref message, .. } if message.contains("three package index rebuild attempts"))
    );
    assert!(Arc::ptr_eq(&previous, &state.index_snapshot()));
    assert_eq!(builds.load(Ordering::Acquire), 3);
    fault.store(0, Ordering::Release);
    let Response::Success {
        result: ResponseResult::Search(recovered),
        ..
    } = handle_request(
        state,
        Request::Search {
            id: 2,
            query: "replacement-tool".into(),
            limit: None,
        },
    )
    .await
    else {
        panic!("stable recovery failed")
    };
    assert_eq!(
        (recovered.total, recovered.packages[0].version.as_str()),
        (1, "4.0-1")
    );
    Ok(())
}

#[cfg(feature = "fedora")]
#[tokio::test]
async fn fedora_catalog_unreadable_inventory_refuses_stale_rows_after_validation()
-> anyhow::Result<()> {
    let (_directory, state, _, _, builds, fault) = mutable_fedora_catalog(true, None)?;
    let previous = state.index_snapshot();
    fault.store(1, Ordering::Release);
    let response = handle_request(
        Arc::clone(&state),
        Request::Search {
            id: 1,
            query: "x".repeat(MAX_QUERY_LENGTH + 1),
            limit: None,
        },
    )
    .await;
    assert!(matches!(
        response,
        Response::Error {
            code: error_codes::INVALID_PARAMS,
            ..
        }
    ));
    let Response::Success {
        result: ResponseResult::Search(empty),
        ..
    } = handle_request(
        Arc::clone(&state),
        Request::Search {
            id: 4,
            query: String::new(),
            limit: None,
        },
    )
    .await
    else {
        panic!("empty search should succeed without reading the package catalog");
    };
    assert_eq!(empty.total, 0);
    assert!(empty.packages.is_empty());
    for (query, limit) in [("", None), ("retired", Some(0))] {
        let Response::Success {
            result: ResponseResult::Suggest(empty),
            ..
        } = handle_request(
            Arc::clone(&state),
            Request::Suggest {
                id: 5,
                query: query.into(),
                limit,
            },
        )
        .await
        else {
            panic!("empty suggestions should succeed without reading the package catalog");
        };
        assert!(empty.is_empty());
    }
    for request in [
        Request::Search {
            id: 2,
            query: "retired-tool".into(),
            limit: None,
        },
        Request::Suggest {
            id: 3,
            query: "retired".into(),
            limit: None,
        },
        Request::RefreshIndex { id: 4 },
    ] {
        assert!(
            matches!(handle_request(Arc::clone(&state), request).await, Response::Error { code: error_codes::INTERNAL_ERROR, ref message, .. } if message.contains("inventory unreadable"))
        );
    }
    assert!(Arc::ptr_eq(&previous, &state.index_snapshot()));
    assert_eq!(builds.load(Ordering::Acquire), 0);
    fault.store(0, Ordering::Release);
    let Response::Success {
        result: ResponseResult::Search(healthy),
        ..
    } = handle_request(
        state,
        Request::Search {
            id: 5,
            query: "retired-tool".into(),
            limit: None,
        },
    )
    .await
    else {
        panic!("observable inventory recovery failed")
    };
    assert_eq!(
        (healthy.total, healthy.packages[0].version.as_str()),
        (1, "1.0-1")
    );
    Ok(())
}

#[tokio::test]
async fn dnf_info_uses_installed_identity_over_repository_index() -> anyhow::Result<()> {
    for cache_seed in ["none", "positive", "negative"] {
        let (_directory, state) = info_selection_state(
            "dnf",
            &[
                ("bash", "5.4-1", "Repository candidate"),
                ("bash.x86_64", "5.2-1", "Stale installed index"),
            ],
            ["bash", "bash.x86_64", "bash-5.3.9-3.x86_64"].map(|query| {
                (
                    query,
                    InfoReply::Found(installed_info("bash.x86_64", "5.3.9-3")),
                )
            }),
        )?;
        match cache_seed {
            "positive" => {
                state
                    .cache
                    .insert_info(state.index_snapshot().get("bash").unwrap());
                state
                    .cache
                    .insert_info(state.index_snapshot().get("bash.x86_64").unwrap());
            }
            "negative" => {
                state.cache.insert_info_miss("bash");
                state.cache.insert_info_miss("bash.x86_64");
            }
            _ => {}
        }
        for query in ["bash", "bash", "bash.x86_64", "bash-5.3.9-3.x86_64"] {
            let Response::Success {
                result: ResponseResult::Info(info),
                ..
            } = handle_info(Arc::clone(&state), 1, query.into()).await
            else {
                panic!("installed info must succeed for {query} with {cache_seed} cache");
            };
            assert_eq!(info.name, "bash.x86_64", "{query}/{cache_seed}");
            assert_eq!(info.version, "5.3.9-3", "{query}/{cache_seed}");
            assert_eq!(info.description, "Installed RPM metadata");
            assert_eq!(info.source, WirePackageSource::Official);
            assert_eq!(info.repo, crate::daemon::protocol::DNF_SYSTEM_REPO);
        }
    }
    Ok(())
}

#[cfg(feature = "fedora")]
#[tokio::test]
async fn dnf_info_accepts_native_epoch_selectors_at_request_boundary() -> anyhow::Result<()> {
    for query in [
        "widget-0:2.0-1.fc43.x86_64",
        "widget-1:2.0_git-1.fc43.x86_64",
        "widget-1:2.0^a-1_git.x86_64",
    ] {
        let (_directory, state) = info_selection_state(
            "dnf",
            &[],
            [(
                query,
                InfoReply::Found(installed_info("widget.x86_64", "1:2.0-1.fc43")),
            )],
        )?;
        let response = handle_info(state, 1, query.into()).await;
        let Response::Success {
            result: ResponseResult::Info(info),
            ..
        } = response
        else {
            panic!("native selector must reach backend: {query}: {response:?}");
        };
        assert_eq!(
            (info.name.as_str(), info.version.as_str()),
            ("widget.x86_64", "1:2.0-1.fc43")
        );
    }
    Ok(())
}

#[cfg(feature = "fedora")]
#[tokio::test]
async fn info_native_selector_validation_preserves_other_backends_and_rejects_injection()
-> anyhow::Result<()> {
    for (backend, query) in [
        ("pacman", "widget-1:2.0-1.x86_64"),
        ("apt", "widget-1:2.0-1.x86_64"),
        ("dnf", "widget-1:2.0;id-1.x86_64"),
        ("dnf", "--config=untrusted"),
        ("dnf", "widget-x:2-1.x86_64"),
    ] {
        let (_directory, state) = info_selection_state(
            backend,
            &[],
            [(
                query,
                InfoReply::Found(installed_info("widget.x86_64", "1:2.0-1.fc43")),
            )],
        )?;
        let Response::Error { code, message, .. } = handle_info(state, 1, query.into()).await
        else {
            panic!("invalid selector must be rejected before backend lookup: {backend}/{query}");
        };
        assert_eq!(code, error_codes::INVALID_PARAMS);
        assert!(message.starts_with("Invalid package name:"), "{message}");
    }
    Ok(())
}

#[tokio::test]
async fn dnf_info_uses_available_backend_metadata_after_installed_miss() -> anyhow::Result<()> {
    let available = crate::core::Package {
        installed: false,
        description: "Current available repository metadata".into(),
        ..installed_info("available-tool", "2.0-2")
    };
    let (_directory, state) = info_selection_state(
        "dnf",
        &[("available-tool", "1.0-1", "Stale repository metadata")],
        [("available-tool", InfoReply::Found(available))],
    )?;
    for _ in 0..2 {
        let Response::Success {
            result: ResponseResult::Info(info),
            ..
        } = handle_info(Arc::clone(&state), 1, "available-tool".into()).await
        else {
            panic!("an available package must succeed after an installed-package miss");
        };
        assert_eq!(info.name, "available-tool");
        assert_eq!(info.version, "2.0-2");
        assert_eq!(info.description, "Current available repository metadata");
        assert_eq!(info.source, WirePackageSource::Official);
        assert!(info.repo.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn dnf_info_reports_ambiguity_after_nevra_lookup() -> anyhow::Result<()> {
    let cause = "Package has multiple installed builds; specify the full NEVRA";
    let (_directory, state) = info_selection_state(
        "dnf",
        &[
            ("kernel-core", "6.19-1", "Repository candidate"),
            ("kernel-core.x86_64", "6.18-1", "First installed build"),
        ],
        [
            ("kernel-core", InfoReply::Failed(cause)),
            ("kernel-core.x86_64", InfoReply::Failed(cause)),
            (
                "kernel-core-6.18-1.x86_64",
                InfoReply::Found(installed_info("kernel-core.x86_64", "6.18-1")),
            ),
        ],
    )?;
    assert!(matches!(
        handle_info(Arc::clone(&state), 1, "kernel-core-6.18-1.x86_64".into()).await,
        Response::Success {
            result: ResponseResult::Info(_),
            ..
        }
    ));
    for query in ["kernel-core.x86_64", "kernel-core"] {
        let Response::Error { code, message, .. } =
            handle_info(Arc::clone(&state), 2, query.into()).await
        else {
            panic!("ambiguous {query} must refuse after a full NEVRA lookup");
        };
        assert_eq!(code, error_codes::INTERNAL_ERROR);
        assert!(message.contains(cause), "{message}");
    }
    Ok(())
}

#[tokio::test]
async fn dnf_info_preserves_native_errors_and_misses_over_index() -> anyhow::Result<()> {
    for fails in [false, true] {
        let replies = if fails {
            vec![("bash", InfoReply::Failed("RPM database unavailable"))]
        } else {
            Vec::new()
        };
        let (_directory, state) =
            info_selection_state("dnf", &[("bash", "5.3-1", "Old repository index")], replies)?;
        state
            .cache
            .insert_info(state.index_snapshot().get("bash").unwrap());
        let Response::Error { code, message, .. } =
            handle_info(Arc::clone(&state), 1, "bash".into()).await
        else {
            panic!("cached repository metadata must not hide a native error or miss");
        };
        if fails {
            assert_eq!(code, error_codes::INTERNAL_ERROR);
            assert!(message.contains("RPM database unavailable"));
        } else {
            assert_eq!(code, error_codes::PACKAGE_NOT_FOUND);
        }
    }
    Ok(())
}

#[cfg(feature = "debian")]
#[tokio::test]
async fn apt_architecture_alias_keeps_the_full_repository_record() -> anyhow::Result<()> {
    let native = crate::core::Package {
        description: "Backend summary".into(),
        ..installed_info("bash", "5.3")
    };
    let (_directory, state) = info_selection_state(
        "apt",
        &[("bash", "5.3", "Repository metadata")],
        [("bash:amd64", InfoReply::Found(native))],
    )?;
    for (query, expected) in [
        ("bash:amd64", "Backend summary"),
        ("bash", "Repository metadata"),
    ] {
        let Response::Success {
            result: ResponseResult::Info(info),
            ..
        } = handle_info(Arc::clone(&state), 1, query.into()).await
        else {
            panic!("expected APT metadata for {query}");
        };
        assert_eq!(info.name, "bash");
        assert_eq!(info.description, expected);
    }
    Ok(())
}

#[tokio::test]
async fn non_dnf_info_retains_index_and_cache_fast_paths() -> anyhow::Result<()> {
    for backend_name in ["pacman", "apt", "brew"] {
        let (_directory, state) = info_selection_state(
            backend_name,
            &[("bash", "5.3", "Repository metadata")],
            [("bash", InfoReply::Failed("Backend should not be queried"))],
        )?;
        let Response::Success {
            result: ResponseResult::Info(info),
            ..
        } = handle_info(Arc::clone(&state), 1, "bash".into()).await
        else {
            panic!("{backend_name} index fast path must remain available");
        };
        assert_eq!(info.name, "bash");
        assert_eq!(info.description, "Repository metadata");
        state.cache.insert_info(DetailedPackageInfo {
            version: "cached-version".into(),
            ..info
        });
        let Response::Success {
            result: ResponseResult::Info(cached),
            ..
        } = handle_info(Arc::clone(&state), 2, "bash".into()).await
        else {
            panic!("{backend_name} cached fast path must remain available");
        };
        assert_eq!(cached.version, "cached-version");
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(in crate::daemon) enum PausedLookup {
    Info,
    Explicit,
    Status,
}

pub(in crate::daemon) struct PausedInfoBackend {
    pub(in crate::daemon) inner: crate::package_managers::mock::MockPackageManager,
    pub(in crate::daemon) started: tokio::sync::Notify,
    pub(in crate::daemon) resume: tokio::sync::Notify,
    pub(in crate::daemon) lookup: PausedLookup,
}

impl PackageManager for PausedInfoBackend {
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn search(&self, query: &str) -> BackendFuture<'_, Vec<crate::core::Package>> {
        self.inner.search(query)
    }
    fn install(&self, packages: &[String]) -> BackendFuture<'_, ()> {
        self.inner.install(packages)
    }
    fn remove(&self, packages: &[String]) -> BackendFuture<'_, ()> {
        self.inner.remove(packages)
    }
    fn update(&self) -> BackendFuture<'_, ()> {
        self.inner.update()
    }
    fn sync(&self) -> BackendFuture<'_, ()> {
        self.inner.sync()
    }
    fn info(&self, package: &str) -> BackendFuture<'_, Option<crate::core::Package>> {
        let lookup = self.inner.info(package);
        Box::pin(async move {
            let result = lookup.await;
            if matches!(self.lookup, PausedLookup::Info) {
                self.started.notify_one();
                self.resume.notified().await;
            }
            result
        })
    }
    fn list_installed(&self) -> BackendFuture<'_, Vec<crate::core::Package>> {
        self.inner.list_installed()
    }
    fn get_status(&self, fast: bool) -> BackendFuture<'_, (usize, usize, usize, usize)> {
        Box::pin(async move {
            let result = self.inner.get_status(fast).await;
            if matches!(self.lookup, PausedLookup::Status) {
                self.started.notify_one();
                self.resume.notified().await;
            }
            result
        })
    }
    fn list_explicit(&self) -> BackendFuture<'_, Vec<String>> {
        Box::pin(async move {
            let result = self.inner.list_explicit().await;
            if matches!(self.lookup, PausedLookup::Explicit) {
                self.started.notify_one();
                self.resume.notified().await;
            }
            result
        })
    }
    fn list_updates(&self) -> BackendFuture<'_, Vec<crate::package_managers::types::UpdateInfo>> {
        self.inner.list_updates()
    }
    fn is_installed(&self, package: &str) -> BackendFuture<'_, bool> {
        self.inner.is_installed(package)
    }
}

#[tokio::test]
async fn info_fallback_cannot_repopulate_cache_after_index_refresh() {
    for package in ["git", "new-package"] {
        let directory = tempfile::tempdir().expect("temporary daemon directory");
        let backend = Arc::new(PausedInfoBackend {
            inner: crate::package_managers::mock::MockPackageManager::new_in(
                "arch",
                directory.path(),
            ),
            started: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
            lookup: PausedLookup::Info,
        });
        let state = Arc::new(
            DaemonState::new_isolated(directory.path(), PackageIndex::empty(), backend.clone())
                .expect("isolated daemon"),
        );
        let request_state = state.clone();
        let request = tokio::spawn(async move {
            handle_request(
                request_state,
                Request::Info {
                    id: 1,
                    package: package.to_string(),
                },
            )
            .await
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            backend.started.notified(),
        )
        .await
        .expect("backend lookup started");
        state.replace_index(
            PackageIndex::from_records(&[(package, "99.0", "fresh metadata")]),
            #[cfg(feature = "arch")]
            crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH,
        );
        backend.resume.notify_one();
        let response = tokio::time::timeout(std::time::Duration::from_secs(5), request)
            .await
            .expect("lookup resumed")
            .expect("lookup task completed");
        if package == "git" {
            assert!(matches!(
                response,
                Response::Success {
                    result: ResponseResult::Info(_),
                    ..
                }
            ));
        } else {
            assert!(matches!(
                response,
                Response::Error {
                    code: error_codes::PACKAGE_NOT_FOUND,
                    ..
                }
            ));
        }
        assert!(
            state.cache.get_info(package).is_none(),
            "stale positive cache for {package}"
        );
        assert!(
            !state.cache.is_info_miss(package),
            "stale negative cache for {package}"
        );
        let current = handle_request(
            state,
            Request::Info {
                id: 2,
                package: package.to_string(),
            },
        )
        .await;
        let Response::Success {
            result: ResponseResult::Info(info),
            ..
        } = current
        else {
            panic!("fresh indexed package must be visible, got {current:?}");
        };
        assert_eq!(info.version, "99.0");
    }
}

fn paused_explicit_state()
-> anyhow::Result<(tempfile::TempDir, Arc<DaemonState>, Arc<PausedInfoBackend>)> {
    let directory = tempfile::tempdir()?;
    let backend = Arc::new(PausedInfoBackend {
        inner: crate::package_managers::mock::MockPackageManager::new_in("arch", directory.path()),
        started: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
        lookup: PausedLookup::Explicit,
    });
    backend.inner.set_installed_version("old-package", "1")?;
    let state = Arc::new(DaemonState::new_isolated(
        directory.path(),
        PackageIndex::from_records(&[("old-package", "1", "old snapshot")]),
        backend.clone(),
    )?);
    Ok((directory, state, backend))
}

#[tokio::test]
async fn daemon_publication_explicit_list_cannot_resurrect_a_stale_cache() -> anyhow::Result<()> {
    let (_directory, state, backend) = paused_explicit_state()?;
    let request_state = Arc::clone(&state);
    let request = tokio::spawn(async move { handle_list_explicit(request_state, 1).await });
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        backend.started.notified(),
    )
    .await?;
    let counts =
        tokio::time::timeout(std::time::Duration::from_secs(5), state.status_counts()).await??;
    assert_eq!(counts, (1, 1, 0, 0));
    backend.inner.remove(&["old-package".into()]).await?;
    backend.inner.set_installed_version("fresh-package", "2")?;
    state.replace_index(
        PackageIndex::from_records(&[("fresh-package", "2", "fresh snapshot")]),
        #[cfg(feature = "arch")]
        crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH,
    );
    backend.resume.notify_one();
    let response = request.await?;
    assert!(matches!(response, Response::Success { .. }));
    assert!(
        state.cache.get_explicit().is_none(),
        "old list must not regain a fresh TTL"
    );
    assert!(state.cache.get_explicit_count().is_none());
    backend.resume.notify_one();
    let Response::Success {
        result: ResponseResult::Explicit(result),
        ..
    } = handle_list_explicit(Arc::clone(&state), 2).await
    else {
        panic!("fresh lookup must succeed")
    };
    assert_eq!(result.packages, ["fresh-package"]);
    Ok(())
}

#[tokio::test]
async fn daemon_publication_explicit_count_cannot_resurrect_a_stale_cache() -> anyhow::Result<()> {
    let (_directory, state, backend) = paused_explicit_state()?;
    let request_state = Arc::clone(&state);
    let request = tokio::spawn(async move { handle_explicit_count(request_state, 3).await });
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        backend.started.notified(),
    )
    .await?;
    backend.inner.remove(&["old-package".into()]).await?;
    state.replace_index(
        PackageIndex::empty(),
        #[cfg(feature = "arch")]
        crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH,
    );
    backend.resume.notify_one();
    let response = request.await?;
    assert!(matches!(response, Response::Success { .. }));
    assert!(
        state.cache.get_explicit_count().is_none(),
        "old count must not regain a fresh TTL"
    );
    backend.resume.notify_one();
    let Response::Success {
        result: ResponseResult::ExplicitCount(count),
        ..
    } = handle_explicit_count(Arc::clone(&state), 4).await
    else {
        panic!("fresh count must succeed")
    };
    assert_eq!(count, 0);
    Ok(())
}

#[cfg(feature = "arch")]
fn release_native_configuration_fixture(config: &Path) -> anyhow::Result<()> {
    use std::io::Write;
    // Pair with the blocked native reader first. Publish the same bytes as
    // a regular file before releasing it so later freshness reads need no
    // additional writer. The gate tests executor/lifetime behavior, rather
    // than depending on how many times native initialization reads config.
    let mut gate = std::fs::OpenOptions::new().write(true).open(config)?;
    let mut replacement =
        tempfile::NamedTempFile::new_in(config.parent().context("fixture configuration parent")?)?;
    replacement.write_all(NATIVE_FIXTURE_CONFIG.as_bytes())?;
    replacement.persist(config).map_err(|error| error.error)?;
    gate.write_all(NATIVE_FIXTURE_CONFIG.as_bytes())?;
    Ok(())
}

#[test]
#[cfg(feature = "arch")]
#[serial_test::serial]
fn daemon_native_initializer_does_not_block_the_async_executor() -> anyhow::Result<()> {
    const NAME: &str =
        "daemon::handlers::tests::daemon_native_initializer_does_not_block_the_async_executor";
    if crate::config::Settings::rerun_test_unprivileged(NAME) {
        return Ok(());
    }
    if crate::core::testing::run_isolated_test(NAME) {
        return Ok(());
    }
    assert!(!crate::core::is_root(), "fixture must run as ordinary user");
    with_native_backend_fixture(|state, directory| {
        let config = directory.join("pacman.conf");
        std::fs::remove_file(&config)?;
        nix::unistd::mkfifo(&config, nix::sys::stat::Mode::S_IRWXU)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async move {
            let (tick, ticks) = std::sync::mpsc::channel();
            let controller = std::thread::spawn(move || -> anyhow::Result<bool> {
                let responsive = ticks
                    .recv_timeout(std::time::Duration::from_secs(2))
                    .is_ok();
                release_native_configuration_fixture(&config)?;
                Ok(responsive)
            });
            let ticker = tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                let _ = tick.send(());
            });
            tokio::task::yield_now().await;
            let refresh_guard = Arc::clone(&state.refresh_lock).lock_owned().await;
            let refreshed = state.refresh_system_backends(refresh_guard, None).await;
            let responsive = controller.join().expect("fixture controller completed")?;
            refreshed?;
            ticker.await?;
            assert!(
                responsive,
                "native initialization prevented an unrelated timer from running"
            );
            Ok(())
        })
    })
}

#[test]
#[cfg(feature = "arch")]
#[serial_test::serial]
fn daemon_native_retirement_releases_backend_lock_and_executor() -> anyhow::Result<()> {
    const NAME: &str =
        "daemon::handlers::tests::daemon_native_retirement_releases_backend_lock_and_executor";
    if crate::config::Settings::rerun_test_unprivileged(NAME) {
        return Ok(());
    }
    if crate::core::testing::run_isolated_test(NAME) {
        return Ok(());
    }
    assert!(!crate::core::is_root(), "fixture must run as ordinary user");
    with_native_backend_fixture(|state, _directory| {
        let (started, shutdown_started) = std::sync::mpsc::channel();
        let notify = Arc::new(tokio::sync::Notify::new());
        let (release, released) = std::sync::mpsc::channel();
        let worker = crate::package_managers::alpm_worker::worker_with_shutdown_gate(
            started,
            Arc::clone(&notify),
            released,
        );
        *state.system_backends.write().expect("fixture backend lock") =
            SystemBackendAccess::Production {
                alpm_worker: Some(Arc::new(worker)),
            };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async move {
            let (tick, ticks) = std::sync::mpsc::channel();
            let observed_state = Arc::clone(&state);
            let controller = std::thread::spawn(move || -> anyhow::Result<(bool, bool)> {
                shutdown_started.recv_timeout(std::time::Duration::from_secs(5))?;
                let lock_free = observed_state.system_backends.try_read().is_ok();
                let responsive = ticks
                    .recv_timeout(std::time::Duration::from_secs(2))
                    .is_ok();
                release.send(())?;
                Ok((lock_free, responsive))
            });
            let ticker = tokio::spawn(async move {
                notify.notified().await;
                let _ = tick.send(());
            });
            let refresh_guard = Arc::clone(&state.refresh_lock).lock_owned().await;
            let refreshed = state.refresh_system_backends(refresh_guard, None).await;
            let (lock_free, responsive) =
                controller.join().expect("fixture controller completed")?;
            refreshed?;
            ticker.await?;
            assert!(
                lock_free,
                "retired worker was destroyed while holding the backend write lock"
            );
            assert!(
                responsive,
                "native destruction blocked an unrelated async task"
            );
            Ok(())
        })
    })
}

#[cfg(feature = "arch")]
const NATIVE_FIXTURE_CONFIG: &str = "[options]\nSigLevel = Optional TrustAll\n\n[core]\nServer = https://example.invalid/$repo/os/$arch\n";

#[test]
#[cfg(feature = "arch")]
#[serial_test::serial]
fn daemon_native_cancelled_request_retains_serialization_until_work_finishes() -> anyhow::Result<()>
{
    const NAME: &str = "daemon::handlers::tests::daemon_native_cancelled_request_retains_serialization_until_work_finishes";
    if crate::config::Settings::rerun_test_unprivileged(NAME) {
        return Ok(());
    }
    if crate::core::testing::run_isolated_test(NAME) {
        return Ok(());
    }
    assert!(!crate::core::is_root(), "fixture must run as ordinary user");
    with_native_backend_fixture(|state, directory| {
        let config = directory.join("pacman.conf");
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let spawn_request = |request_state: Arc<DaemonState>| {
                    tokio::spawn(async move {
                        let guard = Arc::clone(&request_state.refresh_lock).lock_owned().await;
                        request_state.refresh_system_backends(guard, None).await
                    })
                };
                let wait_for_tracker_empty = async |expected: bool| {
                    tokio::time::timeout(std::time::Duration::from_secs(5), async {
                        while state.native_tasks.is_empty() != expected {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await
                };
                let completed = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    spawn_request(Arc::clone(&state)),
                )
                .await?;
                drop(completed??);
                wait_for_tracker_empty(true).await?;
                assert!(
                    state.refresh_lock.try_lock().is_ok(),
                    "completed refresh must release its serialization lease"
                );
                std::fs::remove_file(&config)?;
                nix::unistd::mkfifo(&config, nix::sys::stat::Mode::S_IRWXU)?;
                let request = spawn_request(Arc::clone(&state));
                wait_for_tracker_empty(false).await?;
                request.abort();
                assert!(
                    request
                        .await
                        .expect_err("request was cancelled")
                        .is_cancelled()
                );
                assert!(
                    state.refresh_lock.try_lock().is_err(),
                    "request cancellation must not admit another native replacement"
                );
                let controller = std::thread::spawn(move || -> anyhow::Result<()> {
                    release_native_configuration_fixture(&config)
                });
                state
                    .drain_native_backends(std::time::Duration::from_secs(5))
                    .await?;
                controller.join().expect("fixture writer completed")?;
                assert!(
                    state.native_tasks.is_empty(),
                    "shutdown must join cancelled request's native work"
                );
                Ok(())
            })
    })
}

#[test]
#[cfg(feature = "arch")]
fn native_retirement_retains_the_owner_while_a_request_lease_is_held() -> anyhow::Result<()> {
    let (started, shutdown_started) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    let worker = Arc::new(
        crate::package_managers::alpm_worker::worker_with_shutdown_gate(
            started,
            Arc::new(tokio::sync::Notify::new()),
            released,
        ),
    );
    let retired = Arc::clone(&worker);
    let (waiting, waited) = std::sync::mpsc::channel();
    let (resume, resumed) = std::sync::mpsc::channel();
    let retirement = std::thread::spawn(move || {
        retire_alpm_worker(retired, || {
            waiting.send(()).expect("lease observer is alive");
            resumed
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("request lease is released");
            pause_native_retirement();
        });
    });
    let observed = waited.recv_timeout(std::time::Duration::from_secs(5));
    let owners = Arc::strong_count(&worker);
    let premature_shutdown = shutdown_started.try_recv();
    // Release both gates before asserting, so a broken retirement path can
    // fail without stranding either native thread during fixture cleanup.
    release.send(())?;
    drop(worker);
    let resumed = resume.send(());
    retirement.join().expect("native retirement completed");
    shutdown_started.recv_timeout(std::time::Duration::from_secs(5))?;
    observed?;
    resumed?;
    assert_eq!(
        owners, 2,
        "native retirement must retain its ownership beside the request lease"
    );
    assert!(matches!(
        premature_shutdown,
        Err(std::sync::mpsc::TryRecvError::Empty)
    ));
    Ok(())
}

#[test]
#[cfg(feature = "arch")]
#[serial_test::serial]
fn daemon_native_retirement_keeps_final_join_off_the_request_executor() -> anyhow::Result<()> {
    const NAME: &str = "daemon::handlers::tests::daemon_native_retirement_keeps_final_join_off_the_request_executor";
    if crate::config::Settings::rerun_test_unprivileged(NAME) {
        return Ok(());
    }
    if crate::core::testing::run_isolated_test(NAME) {
        return Ok(());
    }
    assert!(!crate::core::is_root(), "fixture must run as ordinary user");
    with_native_backend_fixture(|state, _directory| {
        let (started, shutdown_started) = std::sync::mpsc::channel();
        let notify = Arc::new(tokio::sync::Notify::new());
        let (release, released) = std::sync::mpsc::channel();
        let worker = Arc::new(
            crate::package_managers::alpm_worker::worker_with_shutdown_gate(
                started,
                Arc::clone(&notify),
                released,
            ),
        );
        *state.system_backends.write().expect("fixture backend lock") =
            SystemBackendAccess::Production {
                alpm_worker: Some(Arc::clone(&worker)),
            };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let (tick, ticks) = std::sync::mpsc::channel();
                let controller = std::thread::spawn(move || -> anyhow::Result<bool> {
                    shutdown_started.recv_timeout(std::time::Duration::from_secs(5))?;
                    let responsive = ticks
                        .recv_timeout(std::time::Duration::from_secs(2))
                        .is_ok();
                    release.send(())?;
                    Ok(responsive)
                });
                let ticker = tokio::spawn(async move {
                    notify.notified().await;
                    let _ = tick.send(());
                });
                let request_state = Arc::clone(&state);
                let refresh = tokio::spawn(async move {
                    let guard = Arc::clone(&request_state.refresh_lock).lock_owned().await;
                    request_state.refresh_system_backends(guard, None).await
                });
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    loop {
                        let old_is_published = {
                            let current =
                                state.system_backends.read().expect("fixture backend lock");
                            matches!(&*current, SystemBackendAccess::Production { alpm_worker: Some(alpm_worker) }
                            if Arc::ptr_eq(alpm_worker, &worker))
                        };
                        if !old_is_published {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await?;
                drop(worker);
                drop(refresh.await??);
                ticker.await?;
                assert!(
                    controller.join().expect("fixture controller completed")?,
                    "last request lease inherited the native thread's blocking join"
                );
                state
                    .drain_native_backends(std::time::Duration::from_secs(5))
                    .await?;
                Ok(())
            })
    })
}

#[cfg(feature = "arch")]
fn with_native_backend_fixture(
    run: impl FnOnce(Arc<DaemonState>, &Path) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path().join("root");
    let database = directory.path().join("db");
    let config = directory.path().join("pacman.conf");
    let omg_config = directory.path().join("omg-config");
    std::fs::create_dir(&root)?;
    std::fs::create_dir(&omg_config)?;
    std::fs::create_dir_all(database.join("local"))?;
    std::fs::create_dir_all(database.join("sync"))?;
    std::fs::write(&config, NATIVE_FIXTURE_CONFIG)?;
    // libalpm creates its database-version marker on first open. Bootstrap
    // this private database before the production epoch-stability bracket.
    drop(alpm::Alpm::new::<&str>(
        root.to_string_lossy().as_ref(),
        database.to_string_lossy().as_ref(),
    )?);
    temp_env::with_vars(
        [
            ("OMG_CONFIG_DIR", Some(omg_config.as_os_str())),
            ("OMG_TEST_MODE", None),
            ("OMG_PACMAN_ROOT", Some(root.as_os_str())),
            ("OMG_PACMAN_DB_DIR", Some(database.as_os_str())),
            ("OMG_PACMAN_CONF", Some(config.as_os_str())),
        ],
        || {
            let state = Arc::new(DaemonState::new_isolated(
                directory.path(),
                PackageIndex::empty(),
                Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
                    "arch",
                    directory.path(),
                )),
            )?);
            let backend = SystemBackendAccess::production()?;
            anyhow::ensure!(
                backend.has_alpm_worker(),
                "fixture requires a native ALPM worker"
            );
            *state.system_backends.write().expect("fixture backend lock") = backend;
            run(state, directory.path())
        },
    )
}

#[test]
fn refresh_debounce_skips_only_recent_completed_refreshes() {
    let debounce = RefreshDebounce::default();
    let completed_at = std::time::Instant::now();

    assert!(!debounce.should_skip(completed_at, false));
    debounce.record_completion(completed_at);
    assert!(debounce.should_skip(completed_at, false));
    assert!(debounce.should_skip(completed_at + std::time::Duration::from_millis(999), false));
    assert!(!debounce.should_skip(completed_at + REFRESH_DEBOUNCE, false));
    assert!(!debounce.should_skip(completed_at, true));
}

#[test]
fn vulnerability_score_parses_osv_cvss_vectors() {
    use crate::core::security::vulnerability::parse_severity_score as vulnerability_score;

    assert_eq!(vulnerability_score("7.5"), Some(7.5));
    assert_eq!(
        vulnerability_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        Some(9.8)
    );
    assert_eq!(vulnerability_score("not-a-score"), None);
}

#[cfg(feature = "arch")]
#[test]
fn replacing_index_publishes_its_source_identity() -> anyhow::Result<()> {
    use crate::package_managers::pacman_db::{AlpmCatalogEpoch, LocalDbEpoch, SyncDbEpoch};
    let (directory, state) = isolated_state();
    let epoch = AlpmCatalogEpoch {
        sync: SyncDbEpoch::from_sync_dir(directory.path())?,
        local: LocalDbEpoch::UNIX_EPOCH,
    };
    let previous = state.index.read().expect("snapshot lock");
    let previous_epoch = previous.epoch;
    let previous_index = Arc::clone(&previous.index);
    assert_ne!(previous_epoch, epoch);
    std::thread::scope(|scope| {
        let (ready, started) = std::sync::mpsc::sync_channel(0);
        let state = &state;
        let writer = scope.spawn(move || {
            ready.send(()).expect("reader is waiting");
            state.replace_index(
                PackageIndex::from_records(&[("fresh", "2", "fresh package")]),
                epoch,
            )
        });
        started.recv().expect("writer started");
        assert_eq!(previous.epoch, previous_epoch);
        assert!(Arc::ptr_eq(&previous.index, &previous_index));
        drop(previous);
        assert_eq!(writer.join().expect("writer completed"), 1);
    });
    let published = state.index.read().expect("snapshot lock");
    assert!(published.index.get("fresh").is_some());
    assert_eq!(
        published.epoch, epoch,
        "replacement must not expose a new index with the previous identity"
    );
    Ok(())
}

#[test]
fn replacing_index_publishes_snapshot_and_clears_derived_cache() {
    let (_directory, state) = isolated_state();
    state.cache.insert_arc(
        "cached".to_string(),
        Arc::new(vec![PackageInfo {
            name: "stale".to_string(),
            version: "1".to_string(),
            description: String::new(),
            source: WirePackageSource::Official,
        }]),
    );
    assert!(state.cache.get("cached").is_some());
    state.cache.update_explicit_count(4);
    let stale_snapshot = state.index_snapshot();
    assert_eq!(state.index_generation.load(Ordering::Acquire), 0);

    let replacement = PackageIndex::from_records(&[("fresh", "2", "fresh package")]);
    assert_eq!(
        state.replace_index(
            replacement,
            #[cfg(feature = "arch")]
            crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH,
        ),
        1
    );
    assert_eq!(state.index_generation.load(Ordering::Acquire), 1);
    let current_snapshot = state.index_snapshot();
    assert!(current_snapshot.get("fresh").is_some());
    assert!(state.cache.get("cached").is_none());
    assert_eq!(state.cache.get_explicit_count(), None);
    assert_eq!(state.cache.stats().size, 0);
    assert!(!state.with_current_index(&stale_snapshot, || {
        panic!("stale snapshot action must not run");
    }));
    assert!(state.with_current_index(&current_snapshot, || {}));
}

#[tokio::test]
async fn isolated_suggest_uses_the_injected_index() {
    let directory = tempfile::tempdir().expect("create isolated suggest directory");
    let package_manager: Arc<dyn PackageManager> = Arc::new(
        crate::package_managers::mock::MockPackageManager::new_in("arch", directory.path()),
    );
    let index = PackageIndex::from_records(&[("firefox", "1.0", "web browser")]);
    let state = Arc::new(
        DaemonState::new_isolated(directory.path(), index, package_manager)
            .expect("create isolated daemon state"),
    );

    let response = handle_request(
        state,
        Request::Suggest {
            id: 7,
            query: "fire".to_string(),
            limit: Some(5),
        },
    )
    .await;
    let Response::Success {
        result: ResponseResult::Suggest(names),
        ..
    } = response
    else {
        panic!("isolated suggest must succeed, got {response:?}");
    };
    assert!(names.iter().any(|name| name == "firefox"), "got {names:?}");
}

#[tokio::test]
async fn fedora_search_request_ranks_before_cache_limits_and_refresh() {
    let directory = tempfile::tempdir().unwrap();
    let manager: Arc<dyn PackageManager> = Arc::new(
        crate::package_managers::mock::MockPackageManager::new_in("fedora", directory.path()),
    );
    let records = [
        ("tree2.i686", "1", "prefix"),
        ("tree.x86_64", "2", "exact RPM basename"),
    ];
    let index = PackageIndex::from_rpm_records(&records);
    let state = Arc::new(DaemonState::new_isolated(directory.path(), index, manager).unwrap());
    for (id, limit) in [(1, 1), (2, 1), (3, 10)] {
        let response = handle_request(
            Arc::clone(&state),
            Request::Search {
                id,
                query: "tree".into(),
                limit: Some(limit),
            },
        )
        .await;
        let Response::Success {
            result: ResponseResult::Search(results),
            ..
        } = response
        else {
            panic!("search response: {response:?}");
        };
        assert_eq!(results.total, 2);
        assert_eq!(results.packages.len(), limit.min(2));
        assert_eq!(results.packages[0].name, "tree.x86_64");
        assert_eq!(results.packages[0].version, "2");
        assert_eq!(results.packages[0].description, "exact RPM basename");
    }
    let stale = state.index_snapshot();
    let replacement = PackageIndex::from_records(&records);
    state.replace_index(
        replacement,
        #[cfg(feature = "arch")]
        crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH,
    );
    assert!(state.cache.get("tree").is_none());
    assert!(!state.with_current_index(&stale, || panic!("stale index must not repopulate cache")));
    let response = handle_request(
        state,
        Request::Search {
            id: 4,
            query: "tree".into(),
            limit: Some(1),
        },
    )
    .await;
    let Response::Success {
        result: ResponseResult::Search(results),
        ..
    } = response
    else {
        panic!("refresh response: {response:?}");
    };
    assert_eq!(
        results.packages[0].name, "tree2.i686",
        "fresh literal context must replace RPM context"
    );
}

#[tokio::test]
async fn fedora_search_request_preserves_full_identity_priority_in_cache() {
    let directory = tempfile::tempdir().unwrap();
    let manager: Arc<dyn PackageManager> = Arc::new(
        crate::package_managers::mock::MockPackageManager::new_in("fedora", directory.path()),
    );
    let index = PackageIndex::from_rpm_records(&[
        ("tree.x86_64.aarch64", "1", "colliding RPM basename"),
        ("tree.x86_64", "2", "literal full identity"),
        ("tree.x86_64-extra.noarch", "3", "prefix"),
    ]);
    let state = Arc::new(DaemonState::new_isolated(directory.path(), index, manager).unwrap());
    for (id, limit) in [(1, 1), (2, 1), (3, 10)] {
        let response = handle_request(
            Arc::clone(&state),
            Request::Search {
                id,
                query: "tree.x86_64".into(),
                limit: Some(limit),
            },
        )
        .await;
        let Response::Success {
            result: ResponseResult::Search(results),
            ..
        } = response
        else {
            panic!("search response: {response:?}");
        };
        assert_eq!(results.total, 3);
        assert_eq!(results.packages.len(), limit.min(3));
        assert_eq!(results.packages[0].name, "tree.x86_64");
        assert_eq!(results.packages[0].version, "2");
        if limit > 1 {
            assert_eq!(results.packages[1].name, "tree.x86_64.aarch64");
        }
    }
}

#[tokio::test]
async fn debian_search_cache_preserves_results_for_larger_limits() {
    let directory = tempfile::tempdir().expect("create isolated search directory");
    let package_manager: Arc<dyn PackageManager> = Arc::new(
        crate::package_managers::mock::MockPackageManager::new_in("arch", directory.path()),
    );
    let index = PackageIndex::from_records(&[
        ("pkg-alpha", "1.0", "alpha"),
        ("pkg-beta", "1.0", "beta"),
        ("pkg-gamma", "1.0", "gamma"),
    ]);
    let state = Arc::new(
        DaemonState::new_isolated(directory.path(), index, package_manager)
            .expect("create isolated daemon state"),
    );

    let request = |id, limit| Request::DebianSearch {
        id,
        query: "pkg".to_string(),
        limit: Some(limit),
    };
    let first = handle_request(state.clone(), request(1, 1)).await;
    let second = handle_request(state, request(2, 3)).await;

    let Response::Success {
        result: ResponseResult::DebianSearch(first),
        ..
    } = first
    else {
        panic!("first Debian search must succeed");
    };
    let Response::Success {
        result: ResponseResult::DebianSearch(second),
        ..
    } = second
    else {
        panic!("second Debian search must succeed");
    };

    assert_eq!(first.len(), 1);
    assert_eq!(second.len(), 3);
}

#[tokio::test]
async fn refresh_index_rejects_isolated_daemons() {
    let (_directory, state) = isolated_state();
    let response = handle_request(state, Request::RefreshIndex { id: 41 }).await;
    assert!(matches!(
        response,
        Response::Error {
            id: 41,
            code: error_codes::INVALID_PARAMS,
            ..
        }
    ));
}

#[tokio::test]
async fn isolated_queries_use_the_injected_package_manager() {
    let directory = tempfile::tempdir().expect("create temporary package state");
    let package_manager = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
        "arch",
        directory.path(),
    ));
    package_manager
        .install(&["firefox".to_string()])
        .await
        .expect("seed isolated package state");
    let state = DaemonState::new_isolated(directory.path(), PackageIndex::empty(), package_manager)
        .expect("create isolated daemon state");

    assert_eq!(
        state.status_counts().await.expect("status counts"),
        (1, 1, 0, 0)
    );
    assert_eq!(
        state.explicit_packages().await.expect("explicit packages"),
        vec!["firefox".to_string()]
    );
}

#[cfg(not(feature = "arch"))]
#[tokio::test]
async fn production_queries_use_the_selected_backend() {
    for distro in ["fedora", "macos"] {
        let directory = tempfile::tempdir().unwrap();
        let manager = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
            distro,
            directory.path(),
        ));
        manager.install(&["git".into()]).await.unwrap();
        let mut state =
            DaemonState::new_isolated(directory.path(), PackageIndex::empty(), manager).unwrap();
        state.system_backends = Arc::new(RwLock::new(SystemBackendAccess::Production {}));
        assert_eq!(state.status_counts().await.unwrap(), (1, 1, 0, 0));
        assert_eq!(state.explicit_packages().await.unwrap(), vec!["git"]);
    }
}

#[tokio::test]
async fn backend_status_errors_do_not_become_healthy_counts() {
    let directory = tempfile::tempdir().unwrap();
    let manager = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
        "fedora",
        directory.path(),
    ));
    let state = Arc::new(
        DaemonState::new_isolated(directory.path(), PackageIndex::empty(), manager).unwrap(),
    );
    std::fs::write(
        directory.path().join("mock_state_dnf.json"),
        b"invalid json",
    )
    .unwrap();
    assert!(state.status_counts().await.is_err());
    assert!(matches!(
        handle_request(Arc::clone(&state), Request::Status { id: 83 }).await,
        Response::Error { id: 83, code: error_codes::INTERNAL_ERROR, message, .. }
            if message.contains("Failed to get system status:")
    ));
    assert!(state.cache.get_status().is_none());
}

#[tokio::test]
async fn backend_inventory_errors_do_not_become_empty_lists() {
    let directory = tempfile::tempdir().unwrap();
    let manager = Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
        "macos",
        directory.path(),
    ));
    let state =
        DaemonState::new_isolated(directory.path(), PackageIndex::empty(), manager).unwrap();
    std::fs::write(
        directory.path().join("mock_state_homebrew.json"),
        b"invalid json",
    )
    .unwrap();
    assert!(state.explicit_packages().await.is_err());
}

#[test]
#[cfg(target_os = "linux")]
fn health_reports_resident_memory_from_procfs() {
    let rss_mb = process_rss_mb().expect("VmRSS must be readable on Linux");
    assert!(rss_mb > 0, "a running test process has non-zero RSS");

    assert_eq!(
        parse_process_rss_mb("Name:\tfixture\nVmSize:\t9999999 kB\nVmRSS:\t2048 kB\n"),
        Some(2),
        "procfs RSS is expressed in KiB and health reports whole MiB"
    );
    assert_eq!(parse_process_rss_mb("VmRSS: 3071 kB\n"), Some(2));
    assert_eq!(parse_process_rss_mb("VmRSS: 1023 kB\n"), Some(0));
    assert_eq!(parse_process_rss_mb("VmSize: 2048 kB\n"), None);
    assert_eq!(parse_process_rss_mb("VmRSS: invalid kB\n"), None);
}

#[test]
fn windowed_failures_decide_health_not_lifetime_totals() {
    use crate::core::metrics::{FAILURE_HEALTH_WINDOW_MS, Metrics};

    const EPOCH_MS: u64 = 1_700_000_000_000;
    const SMALL_CACHE: usize = 0;

    // 2000 lifetime failures spread over two hours: one every ~3.6s, so
    // far below the threshold inside any single trailing window.
    // record_request_failure_at maintains the window only; the lifetime
    // counter is covered by inc_requests_failed_counts_lifetime_and_opens_the_window.
    let spread = Metrics::new();
    let step_ms = (2 * 3_600_000) / 2000;
    let mut now = EPOCH_MS;
    for _ in 0..2000 {
        spread.record_request_failure_at(now);
        now += step_ms;
    }
    assert_eq!(
        health_status(SMALL_CACHE, spread.request_failures_within_window(now)),
        "healthy",
        "lifetime failures must not latch health unhealthy"
    );

    // 1001 failures inside one window is a genuine burst and stays red.
    let burst = Metrics::new();
    for _ in 0..=HEALTH_UNHEALTHY_FAILURES_THRESHOLD {
        burst.record_request_failure_at(EPOCH_MS);
    }
    assert_eq!(
        health_status(SMALL_CACHE, burst.request_failures_within_window(EPOCH_MS)),
        "unhealthy"
    );

    // Once the burst leaves the trailing window health recovers.
    assert_eq!(
        health_status(
            SMALL_CACHE,
            burst.request_failures_within_window(EPOCH_MS + FAILURE_HEALTH_WINDOW_MS)
        ),
        "healthy"
    );
}

#[tokio::test]
async fn fedora_search_parity_handler_cold_warm_limits_preserve_rows_and_counters() {
    const CHILD: &str = "OMG_SEARCH_PARITY_HANDLER_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "daemon::handlers::tests::fedora_search_parity_handler_cold_warm_limits_preserve_rows_and_counters", "--nocapture", "--test-threads=1"])
            .env(CHILD, "1").stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            if std::time::Instant::now() >= deadline {
                child.kill().unwrap();
                let _ = child.wait();
                panic!("search parity child exceeded deadline");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    use crate::daemon::index::search_parity_fixture::{EXPECTED, RECORDS};
    let directory = tempfile::tempdir().unwrap();
    let manager: Arc<dyn PackageManager> = Arc::new(
        crate::package_managers::mock::MockPackageManager::new_in("fedora", directory.path()),
    );
    let mut records = RECORDS.to_vec();
    records.reverse();
    let state = Arc::new(
        DaemonState::new_isolated(
            directory.path(),
            PackageIndex::from_rpm_records(&records),
            manager,
        )
        .unwrap(),
    );
    let before = GLOBAL_METRICS.snapshot();
    let mut cached = None;
    for (id, limit) in [(1, 1), (2, 1), (3, 20), (4, MAX_SEARCH_LIMIT)] {
        let response = handle_request(
            Arc::clone(&state),
            Request::Search {
                id,
                query: "tree".into(),
                limit: Some(limit),
            },
        )
        .await;
        let Response::Success {
            id: actual_id,
            result: ResponseResult::Search(result),
        } = response
        else {
            panic!("search response {response:?}");
        };
        assert_eq!(actual_id, id);
        assert_eq!(result.total, RECORDS.len());
        assert_eq!(result.packages.len(), limit.min(RECORDS.len()));
        for (row, &(name, version, description)) in result.packages.iter().zip(EXPECTED) {
            assert_eq!(
                (&*row.name, &*row.version, &*row.description),
                (name, version, description),
                "request{id} limit{limit}"
            );
            assert_eq!(row.source, WirePackageSource::Official);
        }
        let current = state.cache.get("tree").expect("full bounded prefix cached");
        assert_eq!(current.len(), RECORDS.len());
        if let Some(previous) = &cached {
            assert!(
                Arc::ptr_eq(previous, &current),
                "warm request rebuilt cache"
            );
        }
        cached = Some(current);
        println!(
            "SEARCH_PARITY_REQUEST id={id} limit={limit} rows={} total={}",
            result.packages.len(),
            result.total
        );
    }
    let after = GLOBAL_METRICS.snapshot();
    assert_eq!(after.cache_misses - before.cache_misses, 1);
    assert_eq!(after.cache_hits - before.cache_hits, 3);
    assert_eq!(after.search_requests - before.search_requests, 4);
    let stale = state.index_snapshot();
    state.replace_index(
        PackageIndex::from_rpm_records(RECORDS),
        #[cfg(feature = "arch")]
        crate::package_managers::pacman_db::AlpmCatalogEpoch::UNIX_EPOCH,
    );
    assert!(state.cache.get("tree").is_none());
    assert!(!state.with_current_index(&stale, || panic!("stale generation must not publish")));
    let response = handle_request(
        state,
        Request::Search {
            id: 5,
            query: "tree".into(),
            limit: Some(20),
        },
    )
    .await;
    let Response::Success {
        result: ResponseResult::Search(result),
        ..
    } = response
    else {
        panic!("refresh response {response:?}");
    };
    assert_eq!(
        result
            .packages
            .iter()
            .map(|row| row.name.as_str())
            .collect::<Vec<_>>(),
        EXPECTED.iter().map(|row| row.0).collect::<Vec<_>>()
    );
    let refreshed = GLOBAL_METRICS.snapshot();
    assert_eq!(refreshed.cache_misses - before.cache_misses, 2);
    assert_eq!(refreshed.cache_hits - before.cache_hits, 3);
    println!("SEARCH_PARITY_CACHE misses=2 hits=3 refresh=1");
}

#[cfg(feature = "fedora")]
#[tokio::test]
async fn repository_summary_search_has_direct_cold_and_warm_daemon_parity() -> anyhow::Result<()> {
    use crate::package_managers::{SearchNameKind, dnf::search_parity_data};

    let directory = tempfile::tempdir()?;
    let (catalog, _) = search_parity_data("");
    let index = PackageIndex::from_packages(catalog, SearchNameKind::RpmIdentity);
    let state = Arc::new(DaemonState::new_isolated(
        directory.path(),
        index,
        Arc::new(crate::package_managers::mock::MockPackageManager::new_in(
            "fedora",
            directory.path(),
        )),
    )?);
    for query in ["another repository build", "repository keyword"] {
        let (_, direct) = search_parity_data(query);
        assert_eq!(
            direct
                .iter()
                .map(|row| (row.name.as_str(), row.installed))
                .collect::<Vec<_>>(),
            if query == "another repository build" {
                vec![("widget.lib.x86_64", true)]
            } else {
                vec![("widget.lib.i686", false), ("widget.lib.x86_64", true)]
            }
        );
        assert!(state.cache.get(query).is_none());
        let mut cold = None;
        for id in [1, 2] {
            let response = handle_request(
                Arc::clone(&state),
                Request::Search {
                    id,
                    query: query.to_owned(),
                    limit: None,
                },
            )
            .await;
            let Response::Success {
                result: ResponseResult::Search(result),
                ..
            } = response
            else {
                anyhow::bail!("unexpected search response: {response:?}");
            };
            assert_eq!(result.total, direct.len());
            assert_eq!(result.packages.len(), direct.len());
            for (wire, direct) in result.packages.iter().zip(&direct) {
                assert_eq!(wire.name, direct.name);
                assert_eq!(wire.version, direct.version.to_string());
                assert_eq!(wire.description, direct.description);
                assert_eq!(wire.source, WirePackageSource::Official);
            }
            let cached = state.cache.get(query).expect("search populates the cache");
            if let Some(cold) = &cold {
                assert!(Arc::ptr_eq(cold, &cached));
            }
            cold = Some(cached);
        }
    }
    Ok(())
}

#[tokio::test]
async fn fedora_search_parity_handler_scores_late_description_before_cached_cap() {
    let directory = tempfile::tempdir().unwrap();
    let manager: Arc<dyn PackageManager> = Arc::new(
        crate::package_managers::mock::MockPackageManager::new_in("fedora", directory.path()),
    );
    let names: Vec<_> = (0..1200)
        .rev()
        .map(|i| format!("zzztree-i18n-aa{i:04}.noarch"))
        .collect();
    let mut records: Vec<_> = names
        .iter()
        .map(|name| (name.as_str(), "1", "name substring"))
        .collect();
    records.push((
        "t-r-e-e.noarch",
        "7:8-9.fc44",
        "tree viewer from description",
    ));
    let state = Arc::new(
        DaemonState::new_isolated(
            directory.path(),
            PackageIndex::from_rpm_records(&records),
            manager,
        )
        .unwrap(),
    );
    for (id, limit) in [(1, 1), (2, 1), (3, 20), (4, MAX_SEARCH_LIMIT)] {
        let response = handle_request(
            Arc::clone(&state),
            Request::Search {
                id,
                query: "tree".into(),
                limit: Some(limit),
            },
        )
        .await;
        let Response::Success {
            result: ResponseResult::Search(result),
            ..
        } = response
        else {
            panic!("search response {response:?}");
        };
        assert_eq!(
            result.total, MAX_SEARCH_LIMIT,
            "protocol retains its existing bounded-prefix total"
        );
        assert_eq!(result.packages.len(), limit);
        assert_eq!(
            (
                &*result.packages[0].name,
                &*result.packages[0].version,
                &*result.packages[0].description
            ),
            (
                "t-r-e-e.noarch",
                "7:8-9.fc44",
                "tree viewer from description"
            )
        );
        assert_eq!(result.packages[0].source, WirePackageSource::Official);
        assert_eq!(state.cache.get("tree").unwrap().len(), MAX_SEARCH_LIMIT);
    }
}

#[tokio::test]
async fn oversized_suggest_and_debian_search_record_validation_errors() {
    let directory = tempfile::tempdir().unwrap();
    let manager: Arc<dyn PackageManager> = Arc::new(
        crate::package_managers::mock::MockPackageManager::new_in("debian", directory.path()),
    );
    let state = Arc::new(
        DaemonState::new_isolated(directory.path(), PackageIndex::empty(), manager).unwrap(),
    );
    let oversized = "x".repeat(MAX_QUERY_LENGTH + 1);
    let before = GLOBAL_METRICS.snapshot().validation_failures;

    let suggest_resp = handle_request(
        Arc::clone(&state),
        Request::Suggest {
            id: 10,
            query: oversized.clone(),
            limit: None,
        },
    )
    .await;
    assert!(matches!(
        suggest_resp,
        Response::Error {
            code: error_codes::INVALID_PARAMS,
            ..
        }
    ));

    let debian_resp = handle_request(
        state,
        Request::DebianSearch {
            id: 11,
            query: oversized,
            limit: None,
        },
    )
    .await;
    assert!(matches!(
        debian_resp,
        Response::Error {
            code: error_codes::INVALID_PARAMS,
            ..
        }
    ));
    assert!(GLOBAL_METRICS.snapshot().validation_failures >= before + 2);
}
