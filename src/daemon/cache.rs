//! In-memory package cache with LRU eviction

use std::hash::Hash;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use moka::policy::EvictionPolicy;
use moka::sync::Cache;

use super::protocol::{DetailedPackageInfo, PackageInfo, StatusResult};
#[cfg(feature = "fedora")]
use crate::package_managers::InstalledCatalogObservation;

/// Static cache keys (avoids String allocation on every cache access)
const KEY_STATUS: &str = "status";
const KEY_EXPLICIT: &str = "explicit";

fn build_cache<K, V>(max_capacity: u64, ttl: Duration) -> Cache<K, V>
where
    K: Eq + Hash + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    Cache::builder()
        .max_capacity(max_capacity)
        .eviction_policy(EvictionPolicy::lru())
        .time_to_live(ttl)
        .build()
}

const CACHE_BYTES_PER_CONFIGURED_ENTRY: usize = 64 * 1024;

fn weight(bytes: usize) -> u32 {
    u32::try_from(bytes.max(1)).unwrap_or(u32::MAX)
}

fn package_weight(package: &PackageInfo) -> usize {
    package
        .name
        .capacity()
        .saturating_add(package.version.capacity())
        .saturating_add(package.description.capacity())
}

fn search_weight(query_capacity: usize, packages: &Vec<PackageInfo>) -> u32 {
    let storage = packages
        .capacity()
        .saturating_mul(std::mem::size_of::<PackageInfo>())
        .saturating_add(std::mem::size_of_val(packages))
        .saturating_add(std::mem::size_of::<String>());
    let bytes = packages
        .iter()
        .map(package_weight)
        .fold(storage, usize::saturating_add);
    weight(query_capacity.saturating_add(bytes))
}

fn detailed_weight(name: &str, info: &Arc<DetailedPackageInfo>) -> u32 {
    let storage = info
        .depends
        .capacity()
        .saturating_add(info.licenses.capacity())
        .saturating_mul(std::mem::size_of::<String>());
    let vectors = info
        .depends
        .iter()
        .chain(&info.licenses)
        .map(String::capacity)
        .fold(storage, usize::saturating_add);
    weight(
        name.len()
            .saturating_add(info.name.capacity())
            .saturating_add(info.version.capacity())
            .saturating_add(info.description.capacity())
            .saturating_add(info.url.capacity())
            .saturating_add(info.repo.capacity())
            .saturating_add(vectors)
            .saturating_add(std::mem::size_of::<DetailedPackageInfo>()),
    )
}

fn build_search_cache(max_bytes: u64, ttl: Duration) -> Cache<String, Arc<Vec<PackageInfo>>> {
    Cache::builder()
        .max_capacity(max_bytes)
        .weigher(|query: &String, packages: &Arc<Vec<PackageInfo>>| {
            search_weight(query.capacity(), packages)
        })
        .eviction_policy(EvictionPolicy::lru())
        .time_to_live(ttl)
        .build()
}

fn build_detailed_cache(max_bytes: u64, ttl: Duration) -> Cache<String, Arc<DetailedPackageInfo>> {
    Cache::builder()
        .max_capacity(max_bytes)
        .weigher(|name: &String, info: &Arc<DetailedPackageInfo>| detailed_weight(name, info))
        .eviction_policy(EvictionPolicy::lru())
        .time_to_live(ttl)
        .build()
}

#[derive(Clone)]
struct CachedStatus {
    result: Arc<StatusResult>,
    #[cfg(feature = "fedora")]
    rpm_observation: Option<Arc<dyn InstalledCatalogObservation>>,
}

// List and count refreshes can run concurrently under the shared index lock.
// Publish one value so a count can never outlive or contradict its source list.
#[derive(Clone)]
enum CachedExplicit {
    Count(usize),
    Packages(Arc<Vec<String>>),
}

/// LRU cache for package search results
pub struct PackageCache {
    /// Search results cache: query -> packages (Arc for cheap cloning)
    cache: Cache<String, Arc<Vec<PackageInfo>>>,
    /// Lazily initialized Debian search results cache: avoids instantiating a
    /// 64 MiB-budgeted `moka` sub-cache unless `DebianSearch` is actually used.
    debian_cache: OnceLock<Cache<String, Arc<Vec<PackageInfo>>>>,
    /// Detailed info cache: pkgname -> info (Arc for cheap cloning)
    detailed_cache: Cache<String, Arc<DetailedPackageInfo>>,
    /// Negative cache for missing package info
    info_miss_cache: Cache<String, ()>,
    /// Maximum cache size
    max_size: usize,
    /// Byte budget derived from `max_size` for lazily initialized search caches
    byte_capacity: u64,
    /// Search-cache TTL retained for lazy `debian_cache` initialization
    ttl: Duration,
    status_ttl: Duration,
    /// System status cache - uses &'static str keys to avoid allocation
    system_status: Cache<&'static str, CachedStatus>,
    explicit: Cache<&'static str, CachedExplicit>,
}

impl PackageCache {
    /// Create a new cache with given size and TTL
    #[must_use]
    pub fn new(max_size: usize, ttl_secs: u64) -> Self {
        Self::new_with_ttls(max_size, ttl_secs, ttl_secs)
    }

    /// Create a new cache with separate TTLs for search and status
    #[must_use]
    pub fn new_with_ttls(max_size: usize, ttl_secs: u64, status_ttl_secs: u64) -> Self {
        let ttl = Duration::from_secs(ttl_secs);
        let status_ttl = Duration::from_secs(status_ttl_secs);
        let capacity = max_size as u64;
        let byte_capacity =
            u64::try_from(max_size.saturating_mul(CACHE_BYTES_PER_CONFIGURED_ENTRY))
                .unwrap_or(u64::MAX);

        Self {
            cache: build_search_cache(byte_capacity, ttl),
            debian_cache: OnceLock::new(),
            detailed_cache: build_detailed_cache(byte_capacity, ttl),
            info_miss_cache: build_cache(capacity, ttl),
            max_size,
            byte_capacity,
            ttl,
            status_ttl,
            system_status: build_cache(1, status_ttl),
            explicit: build_cache(1, status_ttl),
        }
    }

    pub(super) fn status_ttl(&self) -> Duration {
        self.status_ttl
    }

    /// Get cached system status.
    #[inline]
    #[must_use]
    pub fn get_status(&self) -> Option<Arc<StatusResult>> {
        self.system_status.get(KEY_STATUS).map(|entry| entry.result)
    }

    #[cfg(feature = "fedora")]
    pub(super) fn observed_status(
        &self,
    ) -> Option<(Arc<StatusResult>, Arc<dyn InstalledCatalogObservation>)> {
        let entry = self.system_status.get(KEY_STATUS)?;
        Some((entry.result, entry.rpm_observation?))
    }

    /// Update system status cache (accepts Arc to avoid double-wrapping).
    ///
    /// Also refreshes the explicit-count cache: both values belong to the
    /// same status-refresh epoch and are published together by the worker.
    pub fn update_status(&self, result: Arc<StatusResult>) {
        self.store_status(CachedStatus {
            result,
            #[cfg(feature = "fedora")]
            rpm_observation: None,
        });
    }

    #[cfg(feature = "fedora")]
    pub(super) fn update_observed_status(
        &self,
        result: Arc<StatusResult>,
        rpm_observation: Arc<dyn InstalledCatalogObservation>,
    ) {
        self.store_status(CachedStatus {
            result,
            rpm_observation: Some(rpm_observation),
        });
    }

    fn store_status(&self, entry: CachedStatus) {
        self.update_explicit_count(entry.result.explicit_packages);
        self.system_status.insert(KEY_STATUS, entry);
    }

    /// Get cached explicit packages.
    #[inline]
    #[must_use]
    pub fn get_explicit(&self) -> Option<Arc<Vec<String>>> {
        match self.explicit.get(KEY_EXPLICIT)? {
            CachedExplicit::Packages(packages) => Some(packages),
            CachedExplicit::Count(_) => None,
        }
    }

    /// Get cached explicit package count
    #[inline]
    #[must_use]
    pub fn get_explicit_count(&self) -> Option<usize> {
        Some(match self.explicit.get(KEY_EXPLICIT)? {
            CachedExplicit::Packages(packages) => packages.len(),
            CachedExplicit::Count(count) => count,
        })
    }

    /// Update explicit package cache
    pub fn update_explicit(&self, packages: Vec<String>) {
        self.update_explicit_arc(Arc::new(packages));
    }

    pub fn update_explicit_arc(&self, packages: Arc<Vec<String>>) {
        self.explicit
            .insert(KEY_EXPLICIT, CachedExplicit::Packages(packages));
    }

    /// A count-only refresh cannot confirm that the previous list is still current.
    pub fn update_explicit_count(&self, count: usize) {
        self.explicit
            .insert(KEY_EXPLICIT, CachedExplicit::Count(count));
    }

    /// Get cached results for a query.
    #[inline]
    #[must_use]
    pub fn get(&self, query: &str) -> Option<Arc<Vec<PackageInfo>>> {
        self.cache.get(query)
    }

    /// Store Arc'd results in cache (avoids double-wrapping).
    pub fn insert_arc(&self, query: String, packages: Arc<Vec<PackageInfo>>) {
        self.cache.insert(query, packages);
    }

    /// Get cached Debian search results.
    #[inline]
    #[must_use]
    pub fn get_debian(&self, query: &str) -> Option<Arc<Vec<PackageInfo>>> {
        self.debian_cache.get()?.get(query)
    }

    /// Store Arc'd Debian search results in cache (avoids double-wrapping).
    pub fn insert_debian_arc(&self, query: String, packages: Arc<Vec<PackageInfo>>) {
        self.debian_cache
            .get_or_init(|| build_search_cache(self.byte_capacity, self.ttl))
            .insert(query, packages);
    }

    /// Approximate live entry count across all sub-caches without forcing
    /// `moka::sync::Cache::run_pending_tasks()` on the hot path.
    ///
    /// Per `moka` docs, `entry_count()` is an O(1) eventually-consistent read;
    /// `Health` probes use this to avoid acquiring moka's internal maintenance
    /// locks on every health check.
    #[must_use]
    pub fn approx_stats(&self) -> CacheStats {
        let debian_entries = self.debian_cache.get().map_or(0, Cache::entry_count);
        let total = self
            .cache
            .entry_count()
            .saturating_add(debian_entries)
            .saturating_add(self.detailed_cache.entry_count())
            .saturating_add(self.info_miss_cache.entry_count())
            .saturating_add(self.system_status.entry_count())
            .saturating_add(self.explicit.entry_count());
        CacheStats {
            size: usize::try_from(total).unwrap_or(usize::MAX),
            max_size: self.max_size,
        }
    }

    /// Exact cache statistics after flushing pending moka maintenance tasks.
    ///
    /// `size` is the total live entry count across all sub-caches (search,
    /// Debian search, detailed info, negative-info, status and explicit packages).
    /// `max_size` is the configured entry count used to derive cache budgets.
    #[must_use]
    pub fn stats(&self) -> CacheStats {
        self.sync();
        self.approx_stats()
    }

    /// Immediately invalidate all entries across every sub-cache without
    /// running `moka::sync::Cache::run_pending_tasks()`.
    ///
    /// Per `moka` docs, `invalidate_all()` advances the invalidation watermark
    /// synchronously so prior entries become invisible to `get()` immediately;
    /// callers can then call [`Self::sync`] after releasing outer locks.
    pub fn invalidate_all(&self) {
        self.cache.invalidate_all();
        if let Some(debian_cache) = self.debian_cache.get() {
            debian_cache.invalidate_all();
        }
        self.detailed_cache.invalidate_all();
        self.info_miss_cache.invalidate_all();
        self.system_status.invalidate_all();
        self.explicit.invalidate_all();
    }

    /// Clear the entire cache and flush pending moka maintenance tasks.
    pub fn clear(&self) {
        self.invalidate_all();
        self.sync();
    }

    /// Sync pending cache operations
    /// Moka cache is eventually consistent, this ensures all pending operations complete.
    /// Also used before reporting cache statistics so the returned count
    /// reflects completed writes and invalidations.
    pub fn sync(&self) {
        self.cache.run_pending_tasks();
        if let Some(debian_cache) = self.debian_cache.get() {
            debian_cache.run_pending_tasks();
        }
        self.detailed_cache.run_pending_tasks();
        self.info_miss_cache.run_pending_tasks();
        self.system_status.run_pending_tasks();
        self.explicit.run_pending_tasks();
    }

    /// Get detailed info from cache.
    #[inline]
    #[must_use]
    pub fn get_info(&self, name: &str) -> Option<Arc<DetailedPackageInfo>> {
        self.detailed_cache.get(name)
    }

    /// Check if package info is known to be missing (negative cache).
    #[inline]
    #[must_use]
    pub fn is_info_miss(&self, name: &str) -> bool {
        self.info_miss_cache.get(name).is_some()
    }

    /// Store detailed info in cache (optimized to clone name once)
    pub fn insert_info(&self, info: DetailedPackageInfo) {
        self.insert_info_arc(Arc::new(info));
    }

    /// Store Arc'd detailed info in cache (avoids double-wrapping)
    pub fn insert_info_arc(&self, info: Arc<DetailedPackageInfo>) {
        let name = info.name.clone();
        self.info_miss_cache.invalidate(&name);
        self.detailed_cache.insert(name, info);
    }

    /// Record a missing package info lookup
    pub fn insert_info_miss(&self, name: &str) {
        self.info_miss_cache.insert(name.to_string(), ());
    }
}

/// Cache statistics
#[derive(Debug, Clone)]
pub struct CacheStats {
    pub size: usize,
    pub max_size: usize,
}

/// Default status-cache TTL in seconds: covers `STATUS_REFRESH_INTERVAL` (5 min)
/// plus `STATUS_CACHE_TTL_GRACE` (1 min) so cached status does not expire while
/// the periodic background refresh is running.
pub(super) const DEFAULT_STATUS_TTL_SECS: u64 = super::server::STATUS_REFRESH_INTERVAL.as_secs()
    + super::server::STATUS_CACHE_TTL_GRACE.as_secs();

impl Default for PackageCache {
    fn default() -> Self {
        // 1000 entries, 5 minute TTL for search results.
        // Status cache TTL covers the 5-minute background refresh cadence plus
        // grace so cached status remains warm between scheduled refreshes.
        Self::new_with_ttls(1000, 300, DEFAULT_STATUS_TTL_SECS)
    }
}

#[cfg(test)]
#[path = "cache_tests.rs"]
mod tests;

#[cfg(test)]
mod lazy_debian_tests {
    use super::*;
    use crate::daemon::protocol::WirePackageSource;

    #[test]
    fn debian_cache_is_lazily_allocated_and_default_status_ttl_covers_refresh_cadence() {
        let cache = PackageCache::default();
        assert_eq!(
            cache.status_ttl(),
            Duration::from_secs(DEFAULT_STATUS_TTL_SECS)
        );
        assert!(cache.debian_cache.get().is_none());
        assert!(cache.get_debian("vim").is_none());
        assert_eq!(cache.stats().size, 0);
        cache.clear();
        assert!(cache.debian_cache.get().is_none());

        cache.insert_debian_arc(
            "vim".to_string(),
            Arc::new(vec![PackageInfo {
                name: "vim".to_string(),
                version: "9.1".to_string(),
                description: "editor".to_string(),
                source: WirePackageSource::Apt,
            }]),
        );
        assert!(cache.debian_cache.get().is_some());
        assert_eq!(cache.stats().size, 1);
        let cached = cache.get_debian("vim").expect("cached Debian search hit");
        assert_eq!(cached.len(), 1);
        assert_eq!(cached[0].name, "vim");
        cache.clear();
        assert_eq!(cache.stats().size, 0);
        assert!(cache.get_debian("vim").is_none());
    }
}
