//! Read APT-selected packages for CLI queries and the daemon catalog.

use anyhow::Result;
use rust_apt::cache::PackageSort;

use super::open_cache_inner;
use crate::core::{Package, PackageSource};
use crate::package_managers::types::{PackageInfo, SyncPackage, parse_version_or_zero};

pub(crate) fn is_qualified_query(query: &str) -> bool {
    query.split_once(':').is_some_and(|(name, arch)| {
        super::is_binary_name(name)
            && !matches!(arch, "any" | "native")
            && crate::core::security::validation::validate_debian_package_selector(query).is_ok()
    })
}

/// Search the APT cache via FFI (fallback when the pure index misses).
///
/// Returns at most 100 matches ordered by package iteration order.
pub fn search_sync(query: &str) -> Result<Vec<SyncPackage>> {
    let (_apt_guard, cache) = open_cache_inner(&[], false)?;
    if is_qualified_query(query) {
        let Some(pkg) = cache.get(query) else {
            return Ok(Vec::new());
        };
        let Some(version) = pkg.candidate().or_else(|| pkg.installed()) else {
            return Ok(Vec::new());
        };
        return Ok(vec![SyncPackage {
            name: pkg.fullname(true),
            version: parse_version_or_zero(version.version()),
            description: selected_summary(&version),
            repo: "apt".into(),
            download_size: i64::try_from(version.size()).unwrap_or(i64::MAX),
            installed: pkg.is_installed(),
        }]);
    }
    let mut results = Vec::with_capacity(64);
    let query_lower = query.to_lowercase();

    for pkg in cache.packages(&PackageSort::default()) {
        let name = pkg.name();
        let matched = name.contains(&query_lower)
            || pkg.candidate().is_some_and(|candidate| {
                selected_summary(&candidate)
                    .to_lowercase()
                    .contains(&query_lower)
            });

        if matched {
            let candidate = pkg.candidate();
            let version = parse_version_or_zero(
                &candidate
                    .as_ref()
                    .map(|c| c.version().to_string())
                    .or_else(|| pkg.installed().map(|i| i.version().to_string()))
                    .unwrap_or_else(|| "unknown".to_string()),
            );

            let download_size = candidate
                .as_ref()
                .map_or(0, |v| i64::try_from(v.size()).unwrap_or(i64::MAX));

            let description = candidate.as_ref().map(selected_summary).unwrap_or_default();

            results.push(SyncPackage {
                name: pkg.fullname(true),
                version,
                description,
                repo: "apt".to_string(),
                download_size,
                installed: pkg.is_installed(),
            });
        }

        if results.len() >= 100 {
            break;
        }
    }

    Ok(results)
}

/// APT's translated description can point at another version when several
/// suites publish the same name. Read the selected version's own Packages
/// record first; its first Description line is the short summary.
fn selected_summary(version: &rust_apt::Version<'_>) -> String {
    version
        .get_record("Description")
        .and_then(|description| {
            description
                .lines()
                .next()
                .map(str::trim)
                .filter(|summary| !summary.is_empty())
                .map(str::to_string)
        })
        .or_else(|| version.summary())
        .unwrap_or_default()
}

/// Detailed metadata for one package from the APT cache, if present.
pub fn get_sync_pkg_info(name: &str) -> Result<Option<PackageInfo>> {
    get_sync_pkg_info_selected(name, None, true)
}

/// Resolve either APT's selected candidate or one explicitly requested
/// version. The caller must never grade a different version from the target
/// passed to apt-get.
pub fn get_sync_pkg_info_for_version(
    name: &str,
    requested_version: Option<&str>,
) -> Result<Option<PackageInfo>> {
    get_sync_pkg_info_selected(name, requested_version, false)
}

fn get_sync_pkg_info_selected(
    name: &str,
    requested_version: Option<&str>,
    allow_installed_fallback: bool,
) -> Result<Option<PackageInfo>> {
    let (_apt_guard, cache) = open_cache_inner(&[], false)?;
    let Some(pkg) = cache.get(name) else {
        return Ok(None);
    };

    let version = if let Some(requested) = requested_version {
        pkg.get_version(requested)
    } else {
        pkg.candidate().or_else(|| {
            if allow_installed_fallback {
                pkg.installed()
            } else {
                None
            }
        })
    };
    let Some(version) = version else {
        return Ok(None);
    };

    Ok(Some(package_info(&pkg, &version)))
}

fn package_info(pkg: &rust_apt::Package<'_>, version: &rust_apt::Version<'_>) -> PackageInfo {
    PackageInfo {
        name: pkg.fullname(true),
        version: parse_version_or_zero(version.version()),
        description: selected_summary(version),
        url: None,
        size: version.size(),
        install_size: Some(i64::try_from(version.installed_size()).unwrap_or(i64::MAX)),
        download_size: Some(version.size()),
        repo: "apt".to_string(),
        depends: collect_depends(version),
        licenses: Vec::new(),
        installed: pkg.is_installed(),
    }
}

pub(super) fn candidate_packages_for_names(matches: Vec<Package>) -> Result<Vec<Package>> {
    let (_apt_guard, cache) = open_cache_inner(&[], false)?;
    Ok(matches
        .into_iter()
        .filter_map(|matched| {
            let pkg = cache.get(&matched.name)?;
            let version = pkg.candidate().or_else(|| pkg.installed())?;
            Some(Package {
                name: pkg.fullname(true),
                version: parse_version_or_zero(version.version()),
                description: selected_summary(&version),
                source: PackageSource::Official,
                installed: pkg.is_installed(),
            })
        })
        .collect())
}

/// Build the warm daemon catalog from the same APT-selected versions used by
/// live installs. Index-ranked package metadata can belong to another suite,
/// so its dependencies and sizes must not be paired with a native candidate.
pub(crate) fn candidate_index_packages() -> Result<Vec<PackageInfo>> {
    let (_apt_guard, cache) = open_cache_inner(&[], false)?;
    let mut selected: Vec<_> = cache
        .packages(&PackageSort::default())
        .enumerate()
        .filter_map(|(ordinal, pkg)| {
            let version = pkg.candidate().or_else(|| pkg.installed())?;
            let location = version
                .version_files()
                .next()
                .map(|file| file.record_location());
            Some((location, ordinal, pkg, version))
        })
        .collect();
    // APT restarts compressed-file decoding on a backwards seek. Reading the
    // already selected versions in file order keeps the full catalogue cheap.
    selected.sort_by_key(|(location, ..)| *location);
    let mut packages: Vec<_> = selected
        .into_iter()
        .map(|(_, ordinal, pkg, version)| (ordinal, package_info(&pkg, &version)))
        .collect();
    // Preserve the original native iteration order used by index tie breakers.
    packages.sort_unstable_by_key(|(ordinal, _)| *ordinal);
    let packages: Vec<_> = packages.into_iter().map(|(_, package)| package).collect();
    anyhow::ensure!(!packages.is_empty(), "APT candidate catalog is empty");
    Ok(packages)
}

fn collect_depends(version: &rust_apt::Version<'_>) -> Vec<String> {
    let mut depends = Vec::new();
    if let Some(deps) = version.dependencies() {
        for dep in deps {
            if dep.is_or() {
                for base in dep.iter() {
                    depends.push(base.name().to_string());
                }
            } else {
                let base = dep.first();
                depends.push(base.name().to_string());
            }
        }
    }
    depends
}

pub(super) fn sync_to_packages(sync_pkgs: Vec<SyncPackage>) -> Vec<Package> {
    sync_pkgs
        .into_iter()
        .map(|pkg| Package {
            name: pkg.name,
            version: pkg.version,
            description: pkg.description,
            source: PackageSource::Official,
            installed: pkg.installed,
        })
        .collect()
}
