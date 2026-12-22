//! Package search and info lookups over the loaded Debian indexes.

use ahash::AHashSet;
use anyhow::{Context, Result};
use fst::automaton::{Automaton, Str};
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

fn is_archived_pkg_installed(
    pkg: &rkyv::Archived<super::DebianPackage>,
    installed_set: &AHashSet<String>,
) -> bool {
    let arch = pkg.architecture.as_str();
    if arch.is_empty() || arch == super::debian_arch() || arch == "all" {
        installed_set.contains(pkg.name.as_str())
    } else {
        installed_set.contains(&format!("{}:{arch}", pkg.name.as_str()))
    }
}

pub(super) fn mmap_qualified_search(
    mmap: &DebianMmapIndex,
    query: &str,
    installed_set: &AHashSet<String>,
) -> Result<Option<Package>> {
    let hit = if let Some(pkg) = mmap.get(query)? {
        Some(pkg)
    } else {
        let query_lower = query.to_lowercase();
        if query_lower == query {
            None
        } else {
            mmap.get(&query_lower)?
        }
    };
    Ok(hit
        .map(|pkg| archived_package_to_package(pkg, is_archived_pkg_installed(pkg, installed_set))))
}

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

    // Mmap fast path: qualified `name:arch[:component]` resolves zero-copy via
    // `DebianMmapIndex::get`; unqualified queries pair the mmap with the FST.
    if !query.is_empty() && ensure_mmap_loaded() {
        let installed_set = installed_names()?;
        if query.contains(':') {
            let mmap_guard = crate::core::sync::read_cache(&DEBIAN_MMAP_INDEX);
            if let Some(mmap) = mmap_guard.as_ref() {
                mmap.touch();
                if let Some(pkg) = mmap_qualified_search(mmap, query, &installed_set)? {
                    return Ok(vec![pkg]);
                }
            }
        } else {
            ensure_fst_loaded();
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
                let matches =
                    fst_mmap_search(&fst_index.map, mmap, &query.to_lowercase(), &installed_set);
                if !matches.is_empty() {
                    return Ok(matches);
                }
            }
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
        let matches = fst_search(&fst_index.map, index, &query_lower, &installed_set);
        if !matches.is_empty() {
            return Ok(matches);
        }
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

/// FST-based exact, prefix, and substring search against the in-memory index.
#[inline]
pub(super) fn fst_search(
    fst_map: &Map<AlignedVec>,
    index: &DebianPackageIndex,
    query_lower: &str,
    installed_set: &AHashSet<String>,
) -> Vec<Package> {
    let query_bytes = query_lower.as_bytes();

    if let Some(idx) = fst_map.get(query_bytes)
        && let Some(pkg) = index.packages.get(idx as usize)
    {
        return vec![package_with_installed_state(pkg, installed_set)];
    }

    let mut prefix_matches = Vec::with_capacity(100);
    let prefix = Str::new(query_lower).starts_with();
    let mut stream = fst_map.search(prefix).into_stream();

    while let Some((_, idx)) = stream.next() {
        if let Some(pkg) = index.packages.get(idx as usize) {
            prefix_matches.push(package_with_installed_state(pkg, installed_set));
        }

        if prefix_matches.len() >= 100 {
            break;
        }
    }

    if !prefix_matches.is_empty() {
        return prefix_matches;
    }

    let finder = memmem::Finder::new(query_bytes);
    let mut substring_matches = Vec::with_capacity(100);

    let mut stream = fst_map.stream().into_stream();
    while let Some((name_bytes, idx)) = stream.next() {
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

/// FST + mmap search bypassing `ensure_index_loaded()`.
#[inline]
pub(super) fn fst_mmap_search(
    fst_map: &Map<AlignedVec>,
    mmap: &DebianMmapIndex,
    query_lower: &str,
    installed_set: &AHashSet<String>,
) -> Vec<Package> {
    let query_bytes = query_lower.as_bytes();
    let packages = &mmap.archive().packages;

    if let Some(idx) = fst_map.get(query_bytes)
        && let Some(pkg) = packages.get(idx as usize)
    {
        return vec![archived_package_to_package(
            pkg,
            is_archived_pkg_installed(pkg, installed_set),
        )];
    }

    let mut results = Vec::with_capacity(100);
    let prefix = Str::new(query_lower).starts_with();
    let mut stream = fst_map.search(prefix).into_stream();

    while let Some((_, idx)) = stream.next() {
        if let Some(pkg) = packages.get(idx as usize) {
            results.push(archived_package_to_package(
                pkg,
                is_archived_pkg_installed(pkg, installed_set),
            ));
        }
        if results.len() >= 100 {
            break;
        }
    }

    if !results.is_empty() {
        return results;
    }

    let finder = memmem::Finder::new(query_bytes);
    let mut stream = fst_map.stream().into_stream();
    while let Some((name_bytes, idx)) = stream.next() {
        if finder.find(name_bytes).is_some()
            && let Some(pkg) = packages.get(idx as usize)
        {
            results.push(archived_package_to_package(
                pkg,
                is_archived_pkg_installed(pkg, installed_set),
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
    const MAX_RESULTS: usize = 100;

    let finder = memmem::Finder::new(query_lower.as_bytes());
    let mut exact_matches = Vec::with_capacity(4);
    let mut prefix_matches = Vec::with_capacity(32);
    let mut substring_matches = Vec::with_capacity(MAX_RESULTS);

    let mut cursor = 0;
    while let Some(rel_idx) = finder.find(&search_buffer[cursor..]) {
        let match_idx = cursor + rel_idx;
        let pkg_idx = match package_offsets.binary_search(&match_idx) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let next_cursor = package_offsets
            .get(pkg_idx + 1)
            .copied()
            .unwrap_or(search_buffer.len());
        cursor = next_cursor.max(match_idx + 1);

        if let Some(pkg) = index.packages.get(pkg_idx) {
            let selector = super::DpkgPackageEntry::selector(pkg.name.clone(), &pkg.architecture);
            let name_lower = selector.to_lowercase();
            if name_lower == query_lower {
                exact_matches.push(package_with_installed_state(pkg, installed_set));
                if exact_matches.len() >= MAX_RESULTS {
                    break;
                }
            } else if name_lower.starts_with(query_lower) {
                if exact_matches.len() + prefix_matches.len() < MAX_RESULTS {
                    prefix_matches.push(package_with_installed_state(pkg, installed_set));
                }
            } else if exact_matches.len() + prefix_matches.len() + substring_matches.len()
                < MAX_RESULTS
            {
                substring_matches.push(package_with_installed_state(pkg, installed_set));
            }
        }
    }

    exact_matches.extend(prefix_matches);
    exact_matches.extend(substring_matches);
    exact_matches.truncate(MAX_RESULTS);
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
