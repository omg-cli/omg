//! Search the published package index and cache results independently of request limits.

use std::sync::Arc;

use super::{DaemonState, internal_error, validation_error};
use crate::core::metrics::GLOBAL_METRICS;
use crate::daemon::index::PackageIndex;
use crate::daemon::protocol::{
    PackageInfo, RequestId, Response, ResponseResult, SearchResult, WirePackageSource, error_codes,
};

/// Maximum length of search query
pub(super) const MAX_QUERY_LENGTH: usize = 500;
/// Default search limit
const DEFAULT_SEARCH_LIMIT: usize = 50;
/// Backing cache limit shared by request searches and background prewarming.
pub(in crate::daemon) const MAX_SEARCH_LIMIT: usize = 1000;
/// Default number of suggestions returned
const DEFAULT_SUGGEST_LIMIT: usize = 10;
/// Maximum number of suggestions returned
const MAX_SUGGEST_LIMIT: usize = 50;

/// Run an index search on the blocking pool. Both search handlers share
/// this so heavy scans never stall the async executor.
pub(in crate::daemon) async fn search_index_blocking(
    index: Arc<PackageIndex>,
    query: String,
) -> Result<Vec<PackageInfo>, String> {
    let task_index = Arc::clone(&index);
    tokio::task::spawn_blocking(move || task_index.search(&query, MAX_SEARCH_LIMIT))
        .await
        .map_err(|error| format!("Search task failed: {error}"))
}

/// Handle Debian search request
#[tracing::instrument(skip(state), fields(query_len = query.len()))]
pub(super) async fn handle_debian_search(
    state: Arc<DaemonState>,
    id: RequestId,
    query: String,
    limit: Option<usize>,
) -> Response {
    // METRICS: Track search requests
    GLOBAL_METRICS.inc_search_requests();

    if query.len() > MAX_QUERY_LENGTH {
        return validation_error(
            id,
            format!("Query too long (max {MAX_QUERY_LENGTH} characters)"),
        );
    }

    let limit = limit.unwrap_or(DEFAULT_SEARCH_LIMIT).min(MAX_SEARCH_LIMIT);

    // Check cache first (Arc clone is cheap - just pointer copy)
    if let Some(cached) = state.cache.get_debian(&query) {
        // METRICS: Cache hit
        GLOBAL_METRICS.inc_cache_hits();
        return Response::Success {
            id,
            result: ResponseResult::DebianSearch(cached.iter().take(limit).cloned().collect()),
        };
    }

    // METRICS: Cache miss - will perform search
    GLOBAL_METRICS.inc_cache_misses();

    // The daemon index is the authoritative, already-loaded package catalog.
    // Searching the package database again here duplicated I/O and made request
    // behavior depend on process-global environment state.
    let index = state.index_snapshot();
    let mut results = match search_index_blocking(Arc::clone(&index), query.clone()).await {
        Ok(results) => results,
        Err(error) => return internal_error(id, format!("Debian search task failed: {error}")),
    };
    for package in &mut results {
        package.source = WirePackageSource::Apt;
    }
    let results = Arc::new(results);
    state.with_current_index(&index, || {
        state.cache.insert_debian_arc(query, Arc::clone(&results));
    });
    let response_results = results.iter().take(limit).cloned().collect();
    Response::Success {
        id,
        result: ResponseResult::DebianSearch(response_results),
    }
}

/// Handle suggest request
pub(super) async fn handle_suggest(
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
    let suggestions = tokio::task::spawn_blocking(move || index.suggest(&query, limit)).await;

    match suggestions {
        Ok(results) => Response::Success {
            id,
            result: ResponseResult::Suggest(results),
        },
        Err(e) => Response::Error {
            id,
            code: error_codes::INTERNAL_ERROR,
            message: format!("Suggest task failed: {e}"),
        },
    }
}

/// Handle search request
#[tracing::instrument(skip(state), fields(query_len = query.len()))]
pub(super) async fn handle_search(
    state: Arc<DaemonState>,
    id: RequestId,
    query: String,
    limit: Option<usize>,
) -> Response {
    // METRICS: Track search requests
    GLOBAL_METRICS.inc_search_requests();

    // SECURITY: Validate search query to prevent injection attacks
    // Allow more flexible search queries but limit length
    if query.len() > MAX_QUERY_LENGTH {
        return validation_error(
            id,
            format!("Search query too long (max {MAX_QUERY_LENGTH} characters)"),
        );
    }

    let limit = limit.unwrap_or(DEFAULT_SEARCH_LIMIT).min(MAX_SEARCH_LIMIT); // Cap limit to prevent resource exhaustion

    // Check cache first (Arc clone is cheap - just pointer copy)
    if let Some(cached) = state.cache.get(&query) {
        // METRICS: Cache hit
        GLOBAL_METRICS.inc_cache_hits();
        let total = cached.len();
        let packages: Vec<_> = cached.iter().take(limit).cloned().collect();
        return Response::Success {
            id,
            result: ResponseResult::Search(SearchResult { packages, total }),
        };
    }

    // METRICS: Cache miss - will perform search
    GLOBAL_METRICS.inc_cache_misses();

    // 1. Instant Official Search (Sub-millisecond)
    // Cache the full result set (up to MAX_SEARCH_LIMIT) so subsequent requests
    // with different limits are served correctly from cache.
    let index = state.index_snapshot();
    let official = match search_index_blocking(index.clone(), query.clone()).await {
        Ok(res) => res,
        Err(e) => return internal_error(id, format!("Search task failed: {e}")),
    };

    // Cache the full result set; serve truncated views per request limit
    let official = Arc::new(official);
    let total = official.len();
    state.with_current_index(&index, || {
        state.cache.insert_arc(query, Arc::clone(&official));
    });

    let packages: Vec<_> = official.iter().take(limit).cloned().collect();

    Response::Success {
        id,
        result: ResponseResult::Search(SearchResult { packages, total }),
    }
}
