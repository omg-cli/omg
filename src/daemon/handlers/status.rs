//! Status snapshots, advisory coverage and explicit package inventory.

use std::sync::Arc;

use super::{DaemonState, internal_error};
use crate::core::metrics::GLOBAL_METRICS;
#[cfg(feature = "fedora")]
use crate::daemon::protocol::StatusAdvisorySummary;
use crate::daemon::protocol::{
    ExplicitResult, RequestId, Response, ResponseResult, StatusMetadata, StatusResult,
};

impl DaemonState {
    pub(in crate::daemon) async fn status_counts(
        &self,
    ) -> anyhow::Result<(usize, usize, usize, usize)> {
        self.package_manager.get_status(false).await
    }

    pub(in crate::daemon) async fn explicit_packages(&self) -> anyhow::Result<Vec<String>> {
        self.package_manager.list_explicit().await
    }

    pub(in crate::daemon) fn caches_explicit_packages(&self) -> bool {
        // DNF can change install reasons without changing the RPM database.
        !self.uses_rpm_catalog()
    }

    pub(in crate::daemon) async fn scan_security(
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

async fn cached_status(state: &Arc<DaemonState>) -> Option<StatusResult> {
    if let Some(cached) = state.cache.get_status() {
        return Some(Arc::unwrap_or_clone(cached));
    }
    if state.cache.recent_scan().is_some() {
        // The in-memory publication already outlived its package counts.
        return None;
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
pub(super) async fn handle_status(state: Arc<DaemonState>, id: RequestId) -> Response {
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
            let counts = if !rpm_catalog
                && let Some(scan) = state.cache.recent_scan()
                && let Ok(inventory) = state.package_manager.security_inventory().await
                && inventory.len() == total
                && scan.matches(&inventory)
                && state
                    .cache
                    .recent_scan()
                    .is_some_and(|current| Arc::ptr_eq(&current, &scan))
            {
                Some(scan.counts)
            } else {
                None
            };
            let (res, _) = crate::daemon::status_policy::status_snapshot(
                total,
                explicit,
                orphans,
                updates,
                state
                    .runtime_versions
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone(),
                counts,
            );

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
pub(super) async fn handle_status_metadata(state: &DaemonState, id: RequestId) -> Response {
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

    let runtime_versions = state
        .runtime_versions
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    Response::Success {
        id,
        result: ResponseResult::StatusMetadata(StatusMetadata {
            runtime_versions,
            rpm_advisories,
        }),
    }
}

/// Handle security audit request
pub(super) async fn handle_security_audit(state: Arc<DaemonState>, id: RequestId) -> Response {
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
pub(super) async fn handle_list_explicit(state: Arc<DaemonState>, id: RequestId) -> Response {
    let use_cache = state.caches_explicit_packages();
    if use_cache && let Some(cached) = state.cache.get_explicit() {
        return Response::Success {
            id,
            result: ResponseResult::Explicit(ExplicitResult {
                packages: Arc::unwrap_or_clone(cached),
            }),
        };
    }

    let index = use_cache.then(|| state.index_snapshot());
    let packages_result = state.explicit_packages().await;

    match packages_result {
        Ok(packages) => {
            let packages = if let Some(index) = index {
                let shared = Arc::new(packages);
                state.with_current_index(&index, || {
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
pub(super) async fn handle_explicit_count(state: Arc<DaemonState>, id: RequestId) -> Response {
    let use_cache = state.caches_explicit_packages();
    if use_cache && let Some(cached) = state.cache.get_explicit_count() {
        return Response::Success {
            id,
            result: ResponseResult::ExplicitCount(cached),
        };
    }

    let index = use_cache.then(|| state.index_snapshot());
    let count_result = state
        .explicit_packages()
        .await
        .map(|packages| packages.len());

    match count_result {
        Ok(count) => {
            if let Some(index) = index {
                state.with_current_index(&index, || {
                    state.cache.update_explicit_count(count);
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
