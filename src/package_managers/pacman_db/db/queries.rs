//! Epoch-checked package lookups, update queries, foreign packages and counts.
use alpm_types::Version;
use anyhow::{Context, Result};
use rayon::prelude::*;
use tracing::instrument;

use super::dependencies::compute_required_names;
use super::{
    AlpmCatalogEpoch, LOCAL_DB_CACHE, LocalDbEpoch, LocalDbPackage, SYNC_DB_CACHE, SyncDbEpoch,
    SyncDbPackage, ensure_local_cache_loaded_at, ensure_sync_cache_loaded_at, read_catalog_caches,
    read_lock,
};
use crate::core::pacman_conf::RepoUsage;
use crate::core::paths;

/// Search-eligible packages, with duplicate names selected by repository priority.
pub fn get_detailed_packages() -> Result<Vec<SyncDbPackage>> {
    let sync_dir = paths::pacman_sync_dir_result()?;
    let epoch = SyncDbEpoch::from_configured_sync_dir(&sync_dir)?;
    ensure_sync_cache_loaded_at(&sync_dir, epoch)?;

    let cache = read_lock(&SYNC_DB_CACHE);
    let packages = cache
        .select(RepoUsage::SEARCH)?
        .into_values()
        .cloned()
        .collect();
    anyhow::ensure!(
        cache.last_modified == Some(SyncDbEpoch::from_configured_sync_dir(&sync_dir)?),
        "Package databases changed while querying; retry the operation"
    );
    Ok(packages)
}

/// A pending update derived from the pure-Rust pacman caches.
#[derive(Debug, Clone)]
pub struct CachedUpdate {
    pub name: String,
    pub old_version: Version,
    pub new_version: Version,
    pub repo: String,
}

/// Cached update check across all configured repositories.
#[instrument]
pub fn check_updates_cached() -> Result<Vec<CachedUpdate>> {
    let before = AlpmCatalogEpoch::observe()?;
    let pacman_config = crate::core::pacman_conf::PacmanConfig::parse(paths::pacman_conf_path())
        .context("Failed to load update filters from pacman.conf")?;
    let ignored_packages = compile_package_patterns(&pacman_config.ignore_pkg, "IgnorePkg")?;
    let ignored_groups = compile_package_patterns(&pacman_config.ignore_group, "IgnoreGroup")?;

    let (sync_cache, local_cache) = read_catalog_caches(before)?;
    sync_cache.validate_usage(RepoUsage::UPGRADE)?;

    // Compare versions - Parallelized with Rayon for <1ms update check on 2000+ pkgs
    // Optimized: filter references first, then clone only needed data at the end
    let updates: Vec<_> = local_cache
        .packages
        .par_iter()
        .filter_map(|(name, local_pkg)| {
            if package_is_ignored(
                &local_pkg.name,
                &local_pkg.groups,
                &ignored_packages,
                &ignored_groups,
            ) {
                return None;
            }
            sync_cache
                .get_validated(name.as_str(), RepoUsage::UPGRADE)
                .filter(|sync_pkg| {
                    !package_is_ignored(
                        &sync_pkg.name,
                        &sync_pkg.groups,
                        &ignored_packages,
                        &ignored_groups,
                    )
                })
                .filter(|sync_pkg| {
                    crate::package_managers::types::compare_versions(
                        &local_pkg.version,
                        &sync_pkg.version,
                    ) == std::cmp::Ordering::Less
                })
                .map(|sync_pkg| (name, local_pkg, sync_pkg))
        })
        .map(|(name, local_pkg, sync_pkg)| {
            // Only clone once at the end
            CachedUpdate {
                name: name.clone(),
                old_version: local_pkg.version.clone(),
                new_version: sync_pkg.version.clone(),
                repo: sync_pkg.repo.clone(),
            }
        })
        .collect();

    anyhow::ensure!(
        before == AlpmCatalogEpoch::observe()?,
        "Package catalogs changed while checking updates; retry the operation"
    );
    Ok(updates)
}

pub(crate) struct PacmanPatterns(Vec<(String, std::ffi::CString)>);

impl PacmanPatterns {
    #[expect(
        unsafe_code,
        reason = "POSIX fnmatch is the native pacman pattern grammar; owned CStrings satisfy its read-only pointer contract"
    )]
    pub(crate) fn matching_pattern(&self, name: &str) -> Option<&str> {
        if self.0.is_empty() {
            return None;
        }
        let name = std::ffi::CString::new(name).ok()?;
        self.0.iter().find_map(|(source, pattern)| {
            // SAFETY: both pointers refer to live NUL-terminated strings; fnmatch only reads them.
            (unsafe { nix::libc::fnmatch(pattern.as_ptr(), name.as_ptr(), 0) } == 0)
                .then_some(source.as_str())
        })
    }

    pub(crate) fn is_match(&self, name: &str) -> bool {
        self.matching_pattern(name).is_some()
    }
}

pub(crate) fn compile_package_patterns(
    patterns: &[String],
    setting: &str,
) -> Result<PacmanPatterns> {
    patterns
        .iter()
        .map(|pattern| {
            let native = std::ffi::CString::new(pattern.as_str())
                .with_context(|| format!("Invalid {setting} pattern {pattern:?}"))?;
            Ok((pattern.clone(), native))
        })
        .collect::<Result<Vec<_>>>()
        .map(PacmanPatterns)
}

pub(super) fn package_is_ignored(
    name: &str,
    groups: &[String],
    ignored_packages: &PacmanPatterns,
    ignored_groups: &PacmanPatterns,
) -> bool {
    ignored_packages.is_match(name) || groups.iter().any(|group| ignored_groups.is_match(group))
}

/// Get a specific local package - FAST (<1ms)
#[inline]
pub fn get_local_package(name: &str) -> Result<Option<LocalDbPackage>> {
    let local_dir = paths::pacman_local_dir_result()?;
    let epoch = LocalDbEpoch::from_local_dir(&local_dir)?;
    ensure_local_cache_loaded_at(&local_dir, epoch)?;

    let cache = read_lock(&LOCAL_DB_CACHE);
    let package = cache.packages.get(name).cloned();
    anyhow::ensure!(
        cache.last_modified == Some(LocalDbEpoch::from_local_dir(&local_dir)?),
        "Local package database changed while querying; retry the operation"
    );
    Ok(package)
}

/// Get the first install-eligible sync package by exact name.
#[inline]
pub fn get_sync_package(name: &str) -> Result<Option<SyncDbPackage>> {
    let sync_dir = paths::pacman_sync_dir_result()?;
    let epoch = SyncDbEpoch::from_configured_sync_dir(&sync_dir)?;
    ensure_sync_cache_loaded_at(&sync_dir, epoch)?;

    let cache = read_lock(&SYNC_DB_CACHE);
    cache.validate_usage(RepoUsage::INSTALL)?;
    let package = cache.get_validated(name, RepoUsage::INSTALL).cloned();
    anyhow::ensure!(
        cache.last_modified == Some(SyncDbEpoch::from_configured_sync_dir(&sync_dir)?),
        "Package databases changed while querying; retry the operation"
    );
    Ok(package)
}

/// List all local packages using cache - FAST (<1ms)
pub fn list_local_cached() -> Result<Vec<LocalDbPackage>> {
    let local_dir = paths::pacman_local_dir_result()?;
    let epoch = LocalDbEpoch::from_local_dir(&local_dir)?;
    ensure_local_cache_loaded_at(&local_dir, epoch)?;

    let cache = read_lock(&LOCAL_DB_CACHE);
    let packages = cache.packages.values().cloned().collect();
    anyhow::ensure!(
        cache.last_modified == Some(LocalDbEpoch::from_local_dir(&local_dir)?),
        "Local package database changed while querying; retry the operation"
    );
    Ok(packages)
}

/// Read foreign identities and metadata from the same epoch-checked cached catalogs.
pub(crate) fn get_potential_aur_package_records() -> Result<Vec<LocalDbPackage>> {
    let before = AlpmCatalogEpoch::observe()?;
    let (sync_cache, local_cache) = read_catalog_caches(before)?;
    sync_cache.validate_usage(RepoUsage::ALL)?;
    let mut potential = Vec::with_capacity(local_cache.packages.len() / 10);
    for package in local_cache.packages.values() {
        if sync_cache
            .get_validated(package.name.as_str(), RepoUsage::ALL)
            .is_none()
        {
            potential.push(package.clone());
        }
    }

    anyhow::ensure!(
        before == AlpmCatalogEpoch::observe()?,
        "Package catalogs changed while classifying foreign packages; retry the operation"
    );
    Ok(potential)
}

/// Get total package counts - INSTANT (<1ms with cache)
///
/// The third element counts orphans under the canonical rule
/// (`types::is_orphan_package`, `pacman -Qdt` semantics): dependencies that
/// no other installed package requires. Reverse dependencies are derived
/// from the cached `%DEPENDS%`/`%PROVIDES%` sets via
/// [`compute_required_names`]; modern pacman never writes `%REQUIREDBY%`
/// into local desc files.
#[inline]
pub fn get_counts_fast() -> Result<(usize, usize, usize)> {
    let local_dir = paths::pacman_local_dir_result()?;
    let epoch = LocalDbEpoch::from_local_dir(&local_dir)?;
    ensure_local_cache_loaded_at(&local_dir, epoch)?;

    let cache = read_lock(&LOCAL_DB_CACHE);
    let total = cache.packages.len();
    let required = compute_required_names(&cache.packages)?;
    let mut explicit = 0;
    let mut orphans = 0;
    for (name, pkg) in &cache.packages {
        if pkg.explicit {
            explicit += 1;
        } else if crate::package_managers::types::is_orphan_package(
            pkg.explicit,
            !required.contains(name),
        ) {
            orphans += 1;
        }
    }

    anyhow::ensure!(
        cache.last_modified == Some(LocalDbEpoch::from_local_dir(&local_dir)?),
        "Local package database changed while counting; retry the operation"
    );
    Ok((total, explicit, orphans))
}

/// Get explicit package count only - INSTANT (skips orphan dependency graph)
#[inline]
pub fn get_explicit_count() -> Result<usize> {
    let local_dir = paths::pacman_local_dir_result()?;
    let epoch = LocalDbEpoch::from_local_dir(&local_dir)?;
    ensure_local_cache_loaded_at(&local_dir, epoch)?;

    let cache = read_lock(&LOCAL_DB_CACHE);
    let explicit = cache.packages.values().filter(|pkg| pkg.explicit).count();

    anyhow::ensure!(
        cache.last_modified == Some(LocalDbEpoch::from_local_dir(&local_dir)?),
        "Local package database changed while counting; retry the operation"
    );
    Ok(explicit)
}
