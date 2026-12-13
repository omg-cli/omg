//! Pure Rust pacman database parser.
//!
//! Parses /var/lib/pacman/sync/*.db and /var/lib/pacman/local/ without
//! libalpm via direct tar.gz/tar.zst parsing. First load parses all DBs;
//! subsequent lookups are served from the in-memory cache.

mod dependencies;
mod disk;
mod health;
mod identity;
mod local;
mod queries;
mod records;
mod sync;

use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{RwLock, RwLockReadGuard};
use std::time::SystemTime;

use crate::core::pacman_conf::{PacmanConfig, RepoUsage};
use crate::core::paths;
use disk::{invalidate_derived_cache_files, load_cache_from_disk, persist_cache_best_effort};

pub use dependencies::{
    UnsatisfiedDependency, try_unsatisfied_local_dependencies, unsatisfied_local_dependencies,
};
#[cfg(test)]
pub(crate) use health::check_local_db_health;
pub(crate) use health::{NativeLocalDbHealth, check_native_local_db_health};
pub use identity::{AlpmCatalogEpoch, LocalDbEpoch, SyncDbEpoch};
pub use local::parse_local_db;
pub(crate) use local::{read_local_package, read_local_package_at};
pub use queries::{
    CachedUpdate, check_updates_cached, get_counts_fast, get_detailed_packages, get_explicit_count,
    get_local_package, get_sync_package, list_local_cached,
};
pub(crate) use queries::{compile_package_patterns, get_potential_aur_package_records};
pub use records::{LocalDbPackage, SyncDbPackage};
pub use sync::parse_sync_db;
pub(crate) use sync::parse_sync_db_package;

/// TTL for cache eviction safety net (30 minutes)
const CACHE_TTL_SECS: u64 = 30 * 60;
const MAX_DESC_BYTES: u64 = 16 * 1024 * 1024;
const SYNC_CACHE_NAME: &str = "sync_db_source_v6";
const LOCAL_CACHE_NAME: &str = "local_db_source_v7";

/// Sync database cache, validated against its source identity on reuse.
static SYNC_DB_CACHE: std::sync::LazyLock<RwLock<DbCache>> =
    std::sync::LazyLock::new(|| RwLock::new(DbCache::default()));

/// Global cache for local database
static LOCAL_DB_CACHE: std::sync::LazyLock<RwLock<LocalDbCache>> =
    std::sync::LazyLock::new(|| RwLock::new(LocalDbCache::default()));

#[derive(Default, Serialize, Deserialize)]
struct DbCache {
    packages: Vec<RepositoryPackages>,
    last_modified: Option<SyncDbEpoch>,
    #[serde(skip)]
    last_accessed: Option<SystemTime>,
}

#[derive(Serialize, Deserialize)]
struct RepositoryPackages {
    name: String,
    usage: RepoUsage,
    packages: std::result::Result<HashMap<String, SyncDbPackage>, String>,
}

impl DbCache {
    fn validate_usage(&self, usage: RepoUsage) -> Result<()> {
        for repository in &self.packages {
            if !repository.usage.intersects(usage) {
                continue;
            }
            repository.packages.as_ref().map_err(|error| {
                anyhow::anyhow!(
                    "Repository '{}' is unavailable or incomplete: {error}. Run 'omg sync' and retry",
                    repository.name
                )
            })?;
        }
        Ok(())
    }

    fn get_validated(&self, name: &str, usage: RepoUsage) -> Option<&SyncDbPackage> {
        for repository in &self.packages {
            if !repository.usage.intersects(usage) {
                continue;
            }
            if let Ok(packages) = repository.packages.as_ref()
                && let Some(package) = packages.get(name)
            {
                return Some(package);
            }
        }
        None
    }

    fn select(&self, usage: RepoUsage) -> Result<HashMap<&str, &SyncDbPackage>> {
        let mut selected = HashMap::with_capacity(20_000);
        for repository in &self.packages {
            if !repository.usage.intersects(usage) {
                continue;
            }
            let packages = repository.packages.as_ref().map_err(|error| {
                anyhow::anyhow!(
                    "Repository '{}' is unavailable or incomplete: {error}. Run 'omg sync' and retry",
                    repository.name
                )
            })?;
            for (name, package) in packages {
                selected.entry(name.as_str()).or_insert(package);
            }
        }
        Ok(selected)
    }
}

fn load_sync_packages(sync_dir: &Path) -> Result<Vec<RepositoryPackages>> {
    let config = PacmanConfig::parse(paths::pacman_conf_path())
        .context("Failed to read pacman repository policy")?;
    let available: HashMap<_, _> = collect_sync_db_paths_with_config(sync_dir, &config)?
        .into_iter()
        .map(|(path, name)| (name, path))
        .collect();
    Ok(config
        .repos
        .par_iter()
        .map(|repo| {
            let path = available
                .get(&repo.name)
                .cloned()
                .unwrap_or_else(|| sync_dir.join(format!("{}.db", repo.name)));
            RepositoryPackages {
                name: repo.name.clone(),
                usage: repo.usage,
                packages: parse_sync_db(&path, &repo.name)
                    .map_err(|error| format!("{}: {error:#}", path.display())),
            }
        })
        .collect())
}

#[cfg(test)]
fn collect_sync_db_paths(sync_dir: &Path) -> Result<Vec<(PathBuf, String)>> {
    if !sync_dir.exists() {
        return Ok(Vec::new());
    }
    let config = crate::core::pacman_conf::PacmanConfig::parse(paths::pacman_conf_path())
        .context("Failed to read pacman repository priority")?;
    collect_sync_db_paths_with_config(sync_dir, &config)
}

fn collect_sync_db_paths_with_config(
    sync_dir: &Path,
    config: &PacmanConfig,
) -> Result<Vec<(PathBuf, String)>> {
    if !sync_dir.exists() {
        return Ok(Vec::new());
    }

    let repo_order = config.get_repo_names();
    let mut available = HashMap::with_capacity(repo_order.len());

    for entry in std::fs::read_dir(sync_dir).with_context(|| {
        format!(
            "Failed to read pacman sync directory {}",
            sync_dir.display()
        )
    })? {
        let entry = entry.with_context(|| {
            format!(
                "Failed to read pacman sync directory entry in {}",
                sync_dir.display()
            )
        })?;
        let path = entry.path();
        let meta = entry.metadata().with_context(|| {
            format!(
                "Failed to read pacman sync file metadata {}",
                path.display()
            )
        })?;
        if !meta.is_file() {
            continue;
        }

        // Only process .db files (not .db.sig or other extensions)
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("db"))
        {
            continue;
        }

        if let Some(name) = path.file_stem().and_then(|name| name.to_str()) {
            available.insert(name.to_string(), path);
        }
    }

    Ok(repo_order
        .into_iter()
        .filter_map(|name| available.remove(name).map(|path| (path, name.to_string())))
        .collect())
}

#[derive(Default, Serialize, Deserialize)]
struct LocalDbCache {
    packages: HashMap<String, LocalDbPackage>,
    last_modified: Option<LocalDbEpoch>,
    /// Last access time for TTL-based eviction (30-minute safety net)
    #[serde(skip)]
    last_accessed: Option<SystemTime>,
}

/// Check if cache is expired based on TTL (30-minute safety net)
fn is_cache_expired(last_accessed: Option<SystemTime>) -> bool {
    if let Some(last_access) = last_accessed
        && let Ok(elapsed) = SystemTime::now().duration_since(last_access)
    {
        return elapsed.as_secs() > CACHE_TTL_SECS;
    }
    false
}

fn is_cache_reusable<E: Copy + Eq>(
    cache_epoch: Option<E>,
    current_epoch: E,
    has_packages: bool,
    last_accessed: Option<SystemTime>,
) -> bool {
    cache_epoch == Some(current_epoch) && has_packages && !is_cache_expired(last_accessed)
}

/// Shared access to the fields that both on-disk caches serialize, so a
/// single generic loader serves both timestamp and metadata identities.
/// Each cache's disk namespace identifies its persisted representation.
trait PackageCache: Serialize + for<'de> Deserialize<'de> {
    type Packages;

    fn has_packages(&self) -> bool;
    type Epoch: Copy + Eq;

    fn packages_mut(&mut self) -> &mut Self::Packages;
    fn last_modified(&self) -> Option<Self::Epoch>;
    fn set_last_modified(&mut self, time: Option<Self::Epoch>);
    fn last_accessed(&self) -> Option<SystemTime>;
    fn set_last_accessed(&mut self, time: Option<SystemTime>);
}

impl PackageCache for DbCache {
    type Packages = Vec<RepositoryPackages>;

    fn has_packages(&self) -> bool {
        !self.packages.is_empty()
    }
    type Epoch = SyncDbEpoch;

    fn packages_mut(&mut self) -> &mut Self::Packages {
        &mut self.packages
    }
    fn last_modified(&self) -> Option<SyncDbEpoch> {
        self.last_modified
    }
    fn set_last_modified(&mut self, time: Option<SyncDbEpoch>) {
        self.last_modified = time;
    }
    fn last_accessed(&self) -> Option<SystemTime> {
        self.last_accessed
    }
    fn set_last_accessed(&mut self, time: Option<SystemTime>) {
        self.last_accessed = time;
    }
}

impl PackageCache for LocalDbCache {
    type Packages = HashMap<String, LocalDbPackage>;

    fn has_packages(&self) -> bool {
        !self.packages.is_empty()
    }
    type Epoch = LocalDbEpoch;

    fn packages_mut(&mut self) -> &mut Self::Packages {
        &mut self.packages
    }
    fn last_modified(&self) -> Option<LocalDbEpoch> {
        self.last_modified
    }
    fn set_last_modified(&mut self, time: Option<LocalDbEpoch>) {
        self.last_modified = time;
    }
    fn last_accessed(&self) -> Option<SystemTime> {
        self.last_accessed
    }
    fn set_last_accessed(&mut self, time: Option<SystemTime>) {
        self.last_accessed = time;
    }
}

/// Locking helpers. A panic while holding the cache lock only leaves derived
/// data in an unspecified state; recovering via `PoisonError::into_inner`
/// keeps package operations working instead of poisoning every later call.
/// https://doc.rust-lang.org/std/sync/struct.RwLock.html#poisoning
fn read_lock<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write_lock<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Ensure `cache_lock` holds a cache for `current_epoch`, using (in order of
/// cost) memory, disk, or `load_fresh`. Rechecking after blocking work avoids
/// replacing an already reusable cache; concurrent parses can still occur.
///
/// Expired in-memory entries are not cleared eagerly; they are never reusable
/// (`is_cache_reusable`), so the first load replaces them wholesale.
fn ensure_cache_loaded<C: PackageCache>(
    cache_lock: &RwLock<C>,
    disk_name: &str,
    current_epoch: C::Epoch,
    load_fresh: impl FnOnce() -> Result<C::Packages>,
) -> Result<()> {
    let reusable = |cache: &C| {
        is_cache_reusable(
            cache.last_modified(),
            current_epoch,
            cache.has_packages(),
            cache.last_accessed(),
        )
    };
    let now = || Some(SystemTime::now());

    // Fast path: in-memory hit under shared read lock when recently accessed.
    {
        let cache = read_lock(cache_lock);
        if reusable(&cache)
            && cache
                .last_accessed()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|elapsed| elapsed.as_secs() < 5)
        {
            return Ok(());
        }
    }

    // Refresh TTL under brief write lock on warm hit.
    {
        let mut cache = write_lock(cache_lock);
        if reusable(&cache) {
            cache.set_last_accessed(now());
            return Ok(());
        }
    }

    // Try to load from disk cache first (FAST < 5ms)
    if let Ok(disk_cache) = load_cache_from_disk::<C>(disk_name)
        && reusable(&disk_cache)
    {
        let mut cache = write_lock(cache_lock);
        // Double-check: another thread may have loaded while we were waiting.
        if reusable(&cache) {
            cache.set_last_accessed(now());
            return Ok(());
        }
        *cache = disk_cache;
        cache.set_last_accessed(now());
        return Ok(());
    }

    // Cache miss or stale - need to reload/parse
    let packages = load_fresh()?;

    let mut cache = write_lock(cache_lock);
    // Re-check: another thread may have loaded while we were parsing.
    if reusable(&cache) {
        cache.set_last_accessed(now());
        return Ok(());
    }

    *cache.packages_mut() = packages;
    cache.set_last_modified(Some(current_epoch));
    cache.set_last_accessed(now());

    // Persist for faster restarts; the in-memory cache is authoritative
    // for this process, so a disk write failure is logged, not fatal.
    persist_cache_best_effort(&*cache, disk_name);

    Ok(())
}

/// Ensure sync cache is loaded for an already-observed epoch.
fn ensure_sync_cache_loaded_at(sync_dir: &Path, current_epoch: SyncDbEpoch) -> Result<()> {
    // Older cache generations may contain descriptors accepted before cardinality checks.
    ensure_cache_loaded(&SYNC_DB_CACHE, SYNC_CACHE_NAME, current_epoch, || {
        let packages = load_sync_packages(sync_dir)?;
        anyhow::ensure!(
            current_epoch == SyncDbEpoch::from_configured_sync_dir(sync_dir)?,
            "Package databases or configuration changed while loading; retry the operation"
        );
        Ok(packages)
    })
}

/// Ensure local cache is loaded for an already-observed epoch.
fn ensure_local_cache_loaded_at(local_dir: &Path, current_epoch: LocalDbEpoch) -> Result<()> {
    // Earlier generations could silently discard duplicate package names.
    ensure_cache_loaded(&LOCAL_DB_CACHE, LOCAL_CACHE_NAME, current_epoch, || {
        let packages = parse_local_db(local_dir)?;
        #[cfg(test)]
        AFTER_LOCAL_PARSE.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        anyhow::ensure!(
            current_epoch == LocalDbEpoch::from_local_dir(local_dir)?,
            "Local package database changed while loading; retry the operation"
        );
        Ok(packages)
    })
}

#[cfg(test)]
thread_local! {
    static AFTER_LOCAL_PARSE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

/// Hold both read locks while checking that neither cache was replaced or
/// invalidated between loading and reading. File epochs alone cannot detect that.
fn read_catalog_caches(
    epoch: AlpmCatalogEpoch,
) -> Result<(
    RwLockReadGuard<'static, DbCache>,
    RwLockReadGuard<'static, LocalDbCache>,
)> {
    let sync_dir = paths::pacman_sync_dir_result()?;
    let local_dir = paths::pacman_local_dir_result()?;
    ensure_sync_cache_loaded_at(&sync_dir, epoch.sync)?;
    ensure_local_cache_loaded_at(&local_dir, epoch.local)?;

    let sync = read_lock(&SYNC_DB_CACHE);
    let local = read_lock(&LOCAL_DB_CACHE);
    anyhow::ensure!(
        sync.last_modified == Some(epoch.sync) && local.last_modified == Some(epoch.local),
        "Package caches changed while loading; retry the operation"
    );
    Ok((sync, local))
}

/// Force refresh of all caches (call after sync/install)
pub fn invalidate_caches() -> Result<()> {
    {
        let mut cache = write_lock(&SYNC_DB_CACHE);
        cache.packages.clear();
        cache.last_modified = None;
        cache.last_accessed = None;
    }
    {
        let mut cache = write_lock(&LOCAL_DB_CACHE);
        cache.packages.clear();
        cache.last_modified = None;
        cache.last_accessed = None;
    }
    super::super::alpm_direct::clear_alpm_cache();

    invalidate_derived_cache_files(&paths::cache_dir())
}

#[cfg(test)]
mod native_health_tests;

#[cfg(test)]
#[expect(clippy::unwrap_used, clippy::expect_used)]
// Idiomatic in tests: panics on failure with clear error context
mod tests;
