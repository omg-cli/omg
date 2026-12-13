//! Package search and info lookups over the loaded Debian indexes.

use ahash::AHashSet;
use anyhow::{Context, Result};
use fst::{IntoStreamer, Map, Streamer};
use memchr::memmem;
use rkyv::util::AlignedVec;

use super::apt_lists::find_info_from_apt_lists_fast;
use super::{
    DEBIAN_FST_INDEX, DEBIAN_INDEX_CACHE, DEBIAN_MMAP_INDEX, DebianMmapIndex, DebianPackageIndex,
    archived_package_to_package, ensure_fst_loaded, ensure_index_loaded, ensure_mmap_loaded,
    installed_names, is_installed_fast, package_with_installed_state,
};
use crate::core::{Package, PackageSource};
use crate::package_managers::types::parse_version_or_zero;

pub fn search_fast(query: &str) -> Result<Vec<Package>> {
    if crate::core::paths::test_mode() {
        return Ok(vec![Package {
            name: "apt".to_string(),
            version: parse_version_or_zero("2.6.1"),
            description: "Debian package manager".to_string(),
            source: PackageSource::Official,
            installed: true,
        }]);
    }

    // ULTRA-FAST PATH: FST + mmap (no index loading, no decompression)
    if !query.is_empty() && !query.contains(':') && ensure_mmap_loaded() {
        ensure_fst_loaded();
        let installed_set = installed_names()?;
        // Retain the exact checked pair through the search. Do not reacquire
        // either lock after validation, or reverse the mmap -> FST order.
        let mmap_guard = crate::core::sync::read_cache(&DEBIAN_MMAP_INDEX);
        let fst_guard = crate::core::sync::read_cache(&DEBIAN_FST_INDEX);
        if let Some(mmap) = mmap_guard.as_ref()
            && let Some(fst_index) = fst_guard.as_ref()
            && fst_index.mapping == mmap.fst_mapping
        {
            fst_index.touch();
            mmap.touch();
            return Ok(fst_mmap_search(
                &fst_index.map,
                mmap,
                &query.to_lowercase(),
                &installed_set,
            ));
        }
    }

    // Repository and installed inventories have independent freshness rules.
    ensure_index_loaded()?;
    let installed_set = installed_names()?;

    let guard = crate::core::sync::read_cache(&DEBIAN_INDEX_CACHE);
    let index = guard.index.as_ref().context(
        "Debian package index not loaded. Run 'omg sync' to refresh the package database",
    )?;

    if query.is_empty() {
        return Ok(index
            .packages
            .iter()
            .map(|pkg| package_with_installed_state(pkg, &installed_set))
            .collect());
    }

    // Fast path: check for exact package name match first
    if let Some(exact_pkg) = index.get_query(query) {
        return Ok(vec![package_with_installed_state(
            exact_pkg,
            &installed_set,
        )]);
    }

    let query_lower = query.to_lowercase();
    if query_lower != query
        && let Some(exact_pkg) = index.get_query(&query_lower)
    {
        return Ok(vec![package_with_installed_state(
            exact_pkg,
            &installed_set,
        )]);
    }

    // FST search with in-memory index
    let fst_guard = crate::core::sync::read_cache(&DEBIAN_FST_INDEX);
    if let Some(ref fst_index) = *fst_guard
        && guard.fst_mapping == Some(fst_index.mapping)
    {
        fst_index.touch();
        return Ok(fst_search(
            &fst_index.map,
            index,
            &query_lower,
            &installed_set,
        ));
    }
    drop(fst_guard);

    // Fallback: SIMD search
    Ok(simd_search_fallback(
        index,
        &query_lower,
        &guard.search_buffer,
        &guard.package_offsets,
        &installed_set,
    ))
}

/// FST-based search: `O(query_len)` prefix matching
/// Much faster than full buffer scan for common queries
#[inline]
pub(super) fn fst_search(
    fst_map: &Map<AlignedVec>,
    index: &DebianPackageIndex,
    query_lower: &str,
    installed_set: &AHashSet<String>,
) -> Vec<Package> {
    let query_bytes = query_lower.as_bytes();

    // 1. Try exact match first (fastest - single lookup)
    if let Some(idx) = fst_map.get(query_bytes)
        && let Some(pkg) = index.packages.get(idx as usize)
    {
        return vec![package_with_installed_state(pkg, installed_set)];
    }

    // 2. Prefix search (very fast - early termination)
    let mut prefix_matches = Vec::with_capacity(100);
    let mut stream = fst_map.range().ge(query_bytes).into_stream();

    while let Some((name_bytes, idx)) = stream.next() {
        // Early exit when prefix no longer matches
        if !name_bytes.starts_with(query_bytes) {
            break;
        }

        if let Some(pkg) = index.packages.get(idx as usize) {
            prefix_matches.push(package_with_installed_state(pkg, installed_set));
        }

        if prefix_matches.len() >= 100 {
            break;
        }
    }

    // If we found prefix matches, return them
    if !prefix_matches.is_empty() {
        return prefix_matches;
    }

    // 3. Substring search fallback (slower but comprehensive)
    // Only do this if no prefix matches were found
    let finder = memmem::Finder::new(query_bytes);
    let mut substring_matches = Vec::with_capacity(100);

    let mut stream = fst_map.stream().into_stream();
    while let Some((name_bytes, idx)) = stream.next() {
        // Check if query appears anywhere in the name
        if finder.find(name_bytes).is_some() {
            if let Some(pkg) = index.packages.get(idx as usize) {
                substring_matches.push(package_with_installed_state(pkg, installed_set));
            }

            if substring_matches.len() >= 100 {
                break;
            }
        }
    }

    substring_matches
}

/// FST+mmap search: completely bypasses `ensure_index_loaded()`
/// Uses FST for name matching and mmap for zero-copy package details
#[inline]
pub(super) fn fst_mmap_search(
    fst_map: &Map<AlignedVec>,
    mmap: &DebianMmapIndex,
    query_lower: &str,
    installed_set: &AHashSet<String>,
) -> Vec<Package> {
    let query_bytes = query_lower.as_bytes();

    // 1. Try exact match first
    if let Some(_idx) = fst_map.get(query_bytes)
        && let Ok(Some(pkg)) = mmap.get(query_lower)
    {
        return vec![archived_package_to_package(
            pkg,
            installed_set.contains(pkg.name.as_str()),
        )];
    }

    // 2. Prefix search
    let mut results = Vec::with_capacity(100);
    let mut stream = fst_map.range().ge(query_bytes).into_stream();

    while let Some((name_bytes, _idx)) = stream.next() {
        if !name_bytes.starts_with(query_bytes) {
            break;
        }
        if let Ok(name_str) = std::str::from_utf8(name_bytes)
            && let Ok(Some(pkg)) = mmap.get(name_str)
        {
            results.push(archived_package_to_package(
                pkg,
                installed_set.contains(pkg.name.as_str()),
            ));
        }
        if results.len() >= 100 {
            break;
        }
    }

    if !results.is_empty() {
        return results;
    }

    // 3. Substring search fallback
    let finder = memmem::Finder::new(query_bytes);
    let mut stream = fst_map.stream().into_stream();
    while let Some((name_bytes, _idx)) = stream.next() {
        if finder.find(name_bytes).is_some()
            && let Ok(name_str) = std::str::from_utf8(name_bytes)
            && let Ok(Some(pkg)) = mmap.get(name_str)
        {
            results.push(archived_package_to_package(
                pkg,
                installed_set.contains(pkg.name.as_str()),
            ));
        }
        if results.len() >= 100 {
            break;
        }
    }

    results
}

#[inline]
pub(super) fn simd_search_fallback(
    index: &DebianPackageIndex,
    query_lower: &str,
    search_buffer: &[u8],
    package_offsets: &[usize],
    installed_set: &AHashSet<String>,
) -> Vec<Package> {
    let finder = memmem::Finder::new(query_lower.as_bytes());
    let mut exact_matches = Vec::with_capacity(4);
    let mut prefix_matches = Vec::with_capacity(32);
    let mut substring_matches = Vec::with_capacity(128);
    let mut seen_indices = AHashSet::new();

    for match_idx in finder.find_iter(search_buffer) {
        let pkg_idx = match package_offsets.binary_search(&match_idx) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        if seen_indices.insert(pkg_idx)
            && let Some(pkg) = index.packages.get(pkg_idx)
        {
            let package = package_with_installed_state(pkg, installed_set);

            // Categorize by match type for better relevance
            let name_lower = package.name.to_lowercase();
            if name_lower == query_lower {
                exact_matches.push(package);
            } else if name_lower.starts_with(query_lower) {
                prefix_matches.push(package);
            } else {
                substring_matches.push(package);
            }
        }
        if exact_matches.len() + prefix_matches.len() + substring_matches.len() >= 100 {
            break;
        }
    }

    // Return results in relevance order: exact > prefix > substring
    exact_matches.extend(prefix_matches);
    exact_matches.extend(substring_matches);
    exact_matches
}

// Unqualified queries retain name-only semantics. For an explicit selector
// check the resolved architecture, even when the index fell back by component.
fn info_installed(query: &str, name: &str, architecture: &str) -> Result<bool> {
    if query.contains(':') {
        is_installed_fast(&format!("{name}:{architecture}"))
    } else {
        is_installed_fast(name)
    }
}

pub fn get_info_fast(name: &str) -> Result<Option<Package>> {
    if crate::core::paths::test_mode() {
        return Ok(Some(Package {
            name: name.to_string(),
            version: parse_version_or_zero("1.0.0"),
            description: "Mock package".to_string(),
            source: PackageSource::Official,
            installed: true,
        }));
    }

    // ULTRA-FAST PATH: mmap O(1) lookup (no index loading needed)
    if ensure_mmap_loaded() {
        let mmap_guard = crate::core::sync::read_cache(&DEBIAN_MMAP_INDEX);
        if let Some(ref mmap) = *mmap_guard {
            mmap.touch();
            if let Ok(Some(pkg)) = mmap.get(name) {
                return Ok(Some(archived_package_to_package(
                    pkg,
                    info_installed(name, pkg.name.as_str(), pkg.architecture.as_str())?,
                )));
            }
            // Package not in mmap - still return None without loading full index
            return Ok(None);
        }
    }

    // Fallback: load full index
    if !name.contains(':')
        && let Some(pkg) = find_info_from_apt_lists_fast(name)?
    {
        return Ok(Some(pkg));
    }

    ensure_index_loaded()?;
    let guard = crate::core::sync::read_cache(&DEBIAN_INDEX_CACHE);
    let index = guard.index.as_ref().context(
        "Debian package index not loaded. Run 'omg sync' to refresh the package database",
    )?;
    if let Some(pkg) = index.get_query(name) {
        let mut result = pkg.to_package();
        result.installed = info_installed(name, &pkg.name, &pkg.architecture)?;
        Ok(Some(result))
    } else {
        Ok(None)
    }
}
