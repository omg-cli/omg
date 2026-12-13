//! Resolve package details against the correct backend and index generation.

use std::sync::Arc;

use super::{DaemonState, internal_error, not_found_error, validation_error};
use crate::core::metrics::GLOBAL_METRICS;
use crate::daemon::protocol::{
    DetailedPackageInfo, RequestId, Response, ResponseResult, WirePackageSource,
};
use crate::package_managers::VersionDisplay;
#[cfg(feature = "arch")]
use crate::package_managers::search_detailed;

const DAEMON_INFO_BACKEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(feature = "arch")]
const DAEMON_INFO_AUR_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// Handle info request
#[tracing::instrument(skip(state))]
pub(super) async fn handle_info(
    state: Arc<DaemonState>,
    id: RequestId,
    package: String,
) -> Response {
    // METRICS: Track info requests
    GLOBAL_METRICS.inc_info_requests();

    // SECURITY: Validate package name to prevent command injection
    let validation = match state.package_manager.name() {
        #[cfg(feature = "debian")]
        "apt" => crate::package_managers::AptPackageManager::validate_query_selector(&package),
        #[cfg(feature = "fedora")]
        "dnf" => crate::package_managers::DnfPackageManager::validate_query_selector(&package),
        _ => crate::core::security::validate_package_name(&package).map_err(anyhow::Error::from),
    };
    if let Err(e) = validation {
        return validation_error(id, format!("Invalid package name: {e}"));
    }

    // DNF resolves installed architecture/build ambiguity against its current RPM
    // snapshot. Repository records and name-keyed daemon caches cannot own that
    // selection, including a canonical name cached by a prior full NEVRA query.
    let cache_info = state.package_manager.name() != "dnf";

    // 1. Check cache first (Arc clone is cheap - just pointer copy)
    if cache_info && let Some(cached) = state.cache.get_info(&package) {
        // METRICS: Cache hit
        GLOBAL_METRICS.inc_cache_hits();
        return Response::Success {
            id,
            result: ResponseResult::Info(Arc::unwrap_or_clone(cached)),
        };
    }

    if cache_info && state.cache.is_info_miss(&package) {
        return not_found_error(id, format!("Package not found: {package}"));
    }

    // METRICS: Cache miss - will fetch package info
    GLOBAL_METRICS.inc_cache_misses();

    // 2. Try official index (instant hash lookup).
    let index = state.index_snapshot();
    if cache_info && let Some(pkg) = index.get(&package) {
        // Clone once, then use Arc for cheap sharing. Cache only while this
        // snapshot is still current; a refresh clears all older entries.
        let info = Arc::new(pkg);
        state.with_current_index(&index, || {
            state.cache.insert_info_arc(Arc::clone(&info));
        });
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
                    crate::daemon::protocol::DNF_SYSTEM_REPO.into()
                } else {
                    String::new()
                },
                depends: Vec::new(),
                licenses: Vec::new(),
                source: WirePackageSource::Official,
            });
            // A native :arch alias resolves to a bare name. Its reduced backend
            // response must not replace the full repository record under that key.
            if cache_info && (state.package_manager.name() != "apt" || detailed.name == package) {
                state.with_current_index(&index, || {
                    state.cache.insert_info_arc(Arc::clone(&detailed));
                });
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
    // Only a genuine miss (empty results or no exact name match) falls
    // through to the negative cache.
    #[cfg(feature = "arch")]
    if cache_info
        && state
            .system_backends
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .has_alpm_worker()
    {
        match tokio::time::timeout(DAEMON_INFO_AUR_TIMEOUT, search_detailed(&package)).await {
            Ok(Ok(details)) => {
                if let Some(pkg) = details.into_iter().find(|p| p.name == package) {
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

                    state.with_current_index(&index, || {
                        state.cache.insert_info_arc(Arc::clone(&detailed));
                    });
                    return Response::Success {
                        id,
                        result: ResponseResult::Info(Arc::unwrap_or_clone(detailed)),
                    };
                }
            }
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
        state.with_current_index(&index, || {
            state.cache.insert_info_miss(&package);
        });
    }

    not_found_error(id, format!("Package not found: {package}"))
}
