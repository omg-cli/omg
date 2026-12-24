//! Debian/Ubuntu package manager backend
//!
//! This module provides full Debian/Ubuntu support using `rust-apt` FFI bindings.
//! It requires `libapt-pkg-dev` to be installed on the system.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard};

use anyhow::{Context, Result, anyhow};

use crate::core::is_root;
use crate::core::{Package, PackageSource};
use crate::package_managers::types::{
    LocalPackage, PackageInfo, PackageStatus, SyncPackage, parse_version_or_zero,
};

use rust_apt::Cache;
use rust_apt::cache::{PackageSort, Upgrade};
use rust_apt::progress::{AcquireProgress, InstallProgress};

// libapt uses process-global configuration and is not thread-safe. A cache
// created on a blocking worker must retain this lease through its final use
// AND destruction; locking only Cache::new still permits concurrent FFI.
static APT_CACHE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Default)]
pub struct AptPackageManager;

impl AptPackageManager {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    pub async fn sync_databases(&self) -> Result<()> {
        if !is_root() {
            // Native elevation: run apt-get directly instead of re-executing
            // omg (one prompt, no re-dispatch, no double work).
            crate::core::privilege::run_privileged_program("apt-get", &["update"]).await?;
            return Ok(());
        }

        tokio::task::spawn_blocking(sync_databases_blocking)
            .await
            .context("APT sync task failed")??;
        Ok(())
    }

    pub(crate) async fn replay_removal(
        packages: &[String],
        expected: &[super::types::RemovalPackage],
    ) -> Result<()> {
        validate_removal_selectors(packages)?;
        let packages = packages.to_vec();
        let expected = expected.to_vec();
        tokio::task::spawn_blocking(move || {
            run_audited_operation("remove_blocking", &packages, || {
                remove_blocking_inner(&packages, Some(&expected))
            })
        })
        .await
        .context("APT removal replay task failed")?
    }
}

impl crate::package_managers::PackageManager for AptPackageManager {
    fn security_inventory(
        &self,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Vec<crate::package_managers::types::SecurityPackage>>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async {
            tokio::task::spawn_blocking(crate::package_managers::debian_db::db::security_inventory)
                .await?
        })
    }

    fn name(&self) -> &'static str {
        "apt"
    }

    fn search(
        &self,
        query: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        let query = query.to_string();
        Box::pin(async move {
            // The FST finds names quickly, but its version ranking does not
            // model APT pins or backports. Resolve all hits against one native
            // cache so displayed versions match the install candidate.
            let fast_query = query.clone();
            let fast_results =
                tokio::task::spawn_blocking(move || super::debian_db::search_fast(&fast_query))
                    .await
                    .context("Debian search task failed")?;
            if let Ok(results) = fast_results
                && !results.is_empty()
            {
                let candidates =
                    tokio::task::spawn_blocking(move || candidate_packages_for_names(results))
                        .await
                        .context("APT candidate task failed")??;
                if !candidates.is_empty() {
                    return Ok(candidates);
                }
            }

            let results = tokio::task::spawn_blocking(move || search_sync(&query))
                .await
                .context("APT search task failed")??;

            Ok(sync_to_packages(results))
        })
    }

    fn install(
        &self,
        packages: &[String],
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        let packages = packages.to_vec();
        Box::pin(async move {
            crate::core::security::validate_debian_package_names_or_files(&packages)?;

            crate::core::security::policy::require_native_plan_support("APT")?;
            if !is_root() {
                let mut args = vec!["install", "--allow-local-file", "-y", "--"];
                args.extend(packages.iter().map(String::as_str));
                return crate::core::privilege::run_privileged_child(&args).await;
            }

            tokio::task::spawn_blocking(move || install_blocking(&packages))
                .await
                .context("APT install task failed")??;
            Ok(())
        })
    }

    fn remove(&self, packages: &[String]) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        let packages = packages.to_vec();
        Box::pin(async move {
            validate_removal_selectors(&packages)?;

            if !is_root() {
                // Re-enter the delete-only solver. apt-get remove can also install packages.
                let mut args = vec!["remove", "-y", "--"];
                args.extend(packages.iter().map(String::as_str));
                return crate::core::privilege::run_privileged_child(&args).await;
            }

            tokio::task::spawn_blocking(move || remove_blocking(&packages))
                .await
                .context("APT remove task failed")??;
            Ok(())
        })
    }

    fn removal_plan<'a>(
        &'a self,
        packages: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<super::types::RemovalPackage>>> + Send + 'a>> {
        let packages = packages.to_vec();
        Box::pin(async move {
            validate_removal_selectors(&packages)?;
            tokio::task::spawn_blocking(move || {
                let (_apt_guard, cache) = open_cache(&[])?;
                plan_removal_in_cache(&cache, &packages)
            })
            .await
            .context("APT removal simulation task failed")?
        })
    }

    fn update(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            if !is_root() {
                return crate::core::privilege::run_privileged_child(&[
                    "update",
                    "--no-sync",
                    "-y",
                ])
                .await;
            }

            tokio::task::spawn_blocking(update_blocking)
                .await
                .context("APT update task failed")??;
            Ok(())
        })
    }

    fn sync(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move { self.sync_databases().await })
    }

    fn info(
        &self,
        package: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Package>>> + Send + '_>> {
        let package = package.to_string();
        Box::pin(async move {
            crate::core::security::validation::validate_debian_package_selector(&package)?;

            let info = tokio::task::spawn_blocking(move || get_sync_pkg_info(&package))
                .await
                .context("APT info task failed")??;
            Ok(info.map(|info| Package {
                name: info.name,
                version: info.version,
                description: info.description,
                source: PackageSource::Official,
                installed: info.installed,
            }))
        })
    }

    fn list_installed(&self) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        Box::pin(async move {
            match tokio::task::spawn_blocking(super::debian_db::list_installed_fast)
                .await
                .context("Debian list_installed task failed")?
            {
                Ok(installed) => {
                    return Ok(installed
                        .into_iter()
                        .map(super::debian_db::DpkgPackageEntry::into_package)
                        .collect());
                }
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "Fast Debian installed-package reader failed; falling back to libapt"
                    );
                }
            }
            let installed = tokio::task::spawn_blocking(list_installed_fast)
                .await
                .context("APT installed-package task failed")??;
            Ok(local_to_packages(installed))
        })
    }

    fn get_status(
        &self,
        fast: bool,
    ) -> Pin<Box<dyn Future<Output = Result<(usize, usize, usize, usize)>> + Send + '_>> {
        Box::pin(async move {
            self.get_status_details(fast)
                .await
                .map(PackageStatus::into_counts)
        })
    }

    fn get_status_details(
        &self,
        fast: bool,
    ) -> Pin<Box<dyn Future<Output = Result<PackageStatus>> + Send + '_>> {
        Box::pin(async move {
            let fast_counts = tokio::task::spawn_blocking(super::debian_db::get_counts_fast)
                .await
                .unwrap_or_else(|error| {
                    tracing::warn!("Debian status task failed: {error}");
                    Err(anyhow!("Debian status task failed: {error}"))
                });
            // The accurate fallback walks the full APT cache via FFI; keep it
            // off the executor thread like every other cache walk.
            tokio::task::spawn_blocking(move || {
                super::debian_db::resolve_status_counts(fast, &fast_counts, get_system_status)
            })
            .await
            .context("APT status task failed")?
        })
    }

    fn list_explicit(&self) -> Pin<Box<dyn Future<Output = Result<Vec<String>>> + Send + '_>> {
        Box::pin(async move {
            match tokio::task::spawn_blocking(super::debian_db::list_explicit_fast)
                .await
                .context("Debian list_explicit task failed")?
            {
                Ok(explicit) => return Ok(explicit),
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "Fast Debian explicit-package reader failed; falling back to libapt"
                    );
                }
            }
            tokio::task::spawn_blocking(list_explicit)
                .await
                .context("APT explicit-package task failed")?
        })
    }

    fn list_updates(
        &self,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Vec<crate::package_managers::types::UpdateInfo>>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            // The FFI cache walk is blocking work; keep it off the executor
            // thread like the other trait methods.
            let updates = tokio::task::spawn_blocking(list_updates)
                .await
                .context("APT list_updates task failed")??;
            Ok(updates
                .into_iter()
                .map(
                    |(name, old_ver, new_ver)| crate::package_managers::types::UpdateInfo {
                        architecture: None,
                        name,
                        old_version: old_ver,
                        new_version: new_ver,
                        repo: "apt".to_string(),
                    },
                )
                .collect())
        })
    }

    fn is_installed(
        &self,
        package: &str,
    ) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + '_>> {
        let package = package.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || super::debian_db::is_installed_fast(&package))
                .await
                .context("Debian is_installed task failed")?
        })
    }
}
/// Search the APT cache via FFI (fallback when the pure index misses).
///
/// Returns at most 100 matches ordered by package iteration order.
pub fn search_sync(query: &str) -> Result<Vec<SyncPackage>> {
    let (_apt_guard, cache) = open_cache(&[])?;
    let mut results = Vec::with_capacity(64);
    let query_lower = query.to_lowercase();

    for pkg in cache.packages(&PackageSort::default()) {
        let matched = pkg.name().contains(&query_lower)
            || (query_lower.contains(':') && pkg.fullname(true).contains(&query_lower))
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
    get_sync_pkg_info_selected(name, None, false)
}

/// Resolve either APT's selected candidate or one explicitly requested
/// version. The caller must never grade a different version from the target
/// passed to apt-get.
pub fn get_sync_pkg_info_for_version(
    name: &str,
    requested_version: Option<&str>,
) -> Result<Option<PackageInfo>> {
    get_sync_pkg_info_selected(name, requested_version, true)
}

fn get_sync_pkg_info_selected(
    name: &str,
    requested_version: Option<&str>,
    for_install: bool,
) -> Result<Option<PackageInfo>> {
    let (_apt_guard, cache) = open_cache(&[])?;
    let Some(pkg) = cache.get(name) else {
        return Ok(None);
    };

    let version = if let Some(requested) = requested_version {
        pkg.get_version(requested)
    } else {
        pkg.candidate()
            .or_else(|| if for_install { None } else { pkg.installed() })
    };
    let Some(version) = version else {
        return Ok(None);
    };

    // The install policy looks up advisories by bare package name. User
    // queries need the selector so foreign siblings remain distinguishable.
    let selected_name = if for_install {
        pkg.name().to_string()
    } else {
        pkg.fullname(true)
    };
    Ok(Some(map_package_info(selected_name, &pkg, &version)))
}

fn map_package_info(
    name: String,
    pkg: &rust_apt::Package<'_>,
    version: &rust_apt::Version<'_>,
) -> PackageInfo {
    PackageInfo {
        name,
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

fn candidate_packages_for_names(matches: Vec<Package>) -> Result<Vec<Package>> {
    let (_apt_guard, cache) = open_cache(&[])?;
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
    let (_apt_guard, cache) = open_cache(&[])?;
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
        .map(|(_, ordinal, pkg, version)| {
            (
                ordinal,
                map_package_info(pkg.fullname(true), &pkg, &version),
            )
        })
        .collect();
    // Preserve the original native iteration order used by index tie breakers.
    packages.sort_unstable_by_key(|(ordinal, _)| *ordinal);
    let packages: Vec<_> = packages.into_iter().map(|(_, package)| package).collect();
    anyhow::ensure!(!packages.is_empty(), "APT candidate catalog is empty");
    Ok(packages)
}

/// Installed packages from the APT cache (`rust-apt` FFI path).
pub fn list_installed_fast() -> Result<Vec<LocalPackage>> {
    let (_apt_guard, cache) = open_cache(&[])?;
    let mut packages = Vec::with_capacity(512);

    for pkg in cache.packages(&PackageSort::default()) {
        if pkg.is_installed() {
            packages.push(map_local_package(&pkg));
        }
    }

    Ok(packages)
}

/// Explicitly installed (non-auto) packages, sorted alphabetically.
pub fn list_explicit() -> Result<Vec<String>> {
    let (_apt_guard, cache) = open_cache(&[])?;
    let mut explicit = Vec::with_capacity(256);

    for pkg in cache.packages(&PackageSort::default()) {
        if pkg.is_installed() && !pkg.is_auto_installed() {
            explicit.push(pkg.fullname(true));
        }
    }

    explicit.sort();
    Ok(explicit)
}

/// All available package names across configured repositories, sorted and
/// deduplicated.
pub fn list_all_package_names() -> Result<Vec<String>> {
    let (_apt_guard, cache) = open_cache(&[])?;
    let mut names = Vec::with_capacity(4096);

    for pkg in cache.packages(&PackageSort::default()) {
        names.push(pkg.fullname(true));
    }

    names.sort();
    names.dedup();
    Ok(names)
}

/// Auto-installed packages that no longer have dependents
/// (`apt-get autoremove` candidates).
pub fn list_orphans() -> Result<Vec<String>> {
    let (_apt_guard, cache) = open_cache(&[])?;
    let mut orphans = Vec::with_capacity(32);
    for pkg in cache.packages(&PackageSort::default()) {
        if pkg.is_auto_removable() {
            orphans.push(pkg.fullname(false));
        }
    }
    Ok(orphans)
}

/// Accept exact Debian removal names, including foreign architectures, without version pins.
pub fn validate_removal_selectors(packages: &[String]) -> Result<()> {
    crate::core::security::validate_debian_package_specs(packages)?;
    for name in packages {
        anyhow::ensure!(
            !name.contains(['=', '/', '@', '_']),
            "Expected a Debian removal selector (name or name:arch)"
        );
    }
    Ok(())
}

/// Plan removal of specific orphan package selectors (`name` or `name:arch`)
/// while verifying each target is still auto-removable in APT's native state.
pub(crate) fn plan_orphan_removal(orphans: &[String]) -> Result<Vec<super::types::RemovalPackage>> {
    validate_removal_selectors(orphans)?;
    let (_apt_guard, cache) = open_cache(&[])?;
    plan_orphan_removal_in_cache(&cache, orphans)
}

fn plan_orphan_removal_in_cache(
    cache: &Cache,
    orphans: &[String],
) -> Result<Vec<super::types::RemovalPackage>> {
    anyhow::ensure!(
        !orphans.is_empty(),
        "No orphan packages selected for removal"
    );
    for name in orphans {
        let pkg = cache
            .get(name)
            .with_context(|| format!("Orphan package not found: {name}"))?;
        anyhow::ensure!(
            pkg.is_installed() && pkg.is_auto_removable(),
            "Package '{name}' is no longer an auto-removable orphan; review the updated orphan list"
        );
    }
    let planned = plan_removal_in_cache(cache, orphans)?;
    for removal in &planned {
        let pkg = cache
            .get(&removal.name)
            .with_context(|| format!("Planned orphan removal not found: {}", removal.name))?;
        anyhow::ensure!(
            pkg.is_installed() && pkg.is_auto_removable(),
            "Orphan removal would delete non-orphan package '{}'; aborting for safety",
            removal.name
        );
    }
    Ok(planned)
}

/// Replay an approved orphan removal plan under the native APT transaction lock,
/// revalidating both auto-removable status and the exact removal plan.
pub(crate) async fn replay_orphan_removal(
    orphans: Vec<String>,
    expected: Vec<super::types::RemovalPackage>,
) -> Result<usize> {
    if orphans.is_empty() {
        return Ok(0);
    }
    validate_removal_selectors(&orphans)?;
    let verify_list = orphans.clone();
    tokio::task::spawn_blocking(move || {
        run_audited_operation("remove_orphans_blocking", &orphans, || {
            let (_apt_guard, _native_lock, cache) = open_transaction_cache()?;
            let resolved = plan_orphan_removal_in_cache(&cache, &orphans)?;
            anyhow::ensure!(
                resolved.as_slice() == expected.as_slice(),
                "APT orphan removal changed since confirmation. Review the new transaction."
            );
            commit_cache(cache, "APT commit error")
        })
    })
    .await
    .context("APT orphan removal task failed")??;

    tokio::task::spawn_blocking(move || {
        let (_apt_guard, cache) = open_cache(&[])?;
        for name in &verify_list {
            anyhow::ensure!(
                !cache
                    .get(name)
                    .is_some_and(|package| package.is_installed()),
                "APT reported success but orphan remained installed: {name}"
            );
        }
        Ok(verify_list.len())
    })
    .await
    .context("APT orphan verification task failed")?
}

/// Remove a specific approved list of orphan package selectors (`name:arch`)
/// through the normal APT elevation path.
///
/// Returns the count only after a fresh native APT cache confirms that every
/// selected package is absent.
pub async fn remove_orphan_list(orphans: Vec<String>) -> Result<usize> {
    if orphans.is_empty() {
        return Ok(0);
    }
    anyhow::ensure!(
        is_root(),
        "APT orphan removal requires root privileges so the approved orphan set can be revalidated under the native APT lock; run 'omg clean --orphans'"
    );
    let expected = {
        let orphans = orphans.clone();
        tokio::task::spawn_blocking(move || plan_orphan_removal(&orphans))
            .await
            .context("APT orphan planning task failed")??
    };
    replay_orphan_removal(orphans, expected).await
}

/// Remove all auto-removable orphan packages through the normal APT elevation path.
pub async fn remove_orphans() -> Result<usize> {
    let orphans = tokio::task::spawn_blocking(list_orphans)
        .await
        .context("APT orphan listing task failed")??;
    remove_orphan_list(orphans).await
}

/// Upgradable packages as `(name, installed_version, candidate_version)`.
pub fn list_updates() -> Result<Vec<(String, String, String)>> {
    let (_apt_guard, cache) = open_cache(&[])?;
    let mut updates = Vec::with_capacity(64);

    for pkg in cache.packages(&PackageSort::default()) {
        if pkg.is_upgradable() {
            let name = pkg.fullname(true);
            let old_version = pkg
                .installed()
                .map(|v| v.version().to_string())
                .unwrap_or_default();
            let new_version = pkg
                .candidate()
                .map(|v| v.version().to_string())
                .unwrap_or_default();
            updates.push((name, old_version, new_version));
        }
    }

    Ok(updates)
}

/// Accurate system status:
/// `(installed, explicit, orphans, upgradable)`.
///
/// Walks the full APT cache; pair it with [`crate::package_managers::debian_db::get_counts_fast`]
/// through [`crate::package_managers::debian_db::resolve_status_counts`] so a
/// failed accurate query never masquerades as zero orphans/updates.
pub fn get_system_status() -> Result<(usize, usize, usize, usize)> {
    let (_apt_guard, cache) = open_cache(&[])?;
    let mut installed_count = 0;
    let mut explicit_count = 0;
    let mut orphans_count = 0;
    let mut updates_count = 0;

    for pkg in cache.packages(&PackageSort::default()) {
        if pkg.is_installed() {
            installed_count += 1;
            if !pkg.is_auto_installed() {
                explicit_count += 1;
            }
        }

        if pkg.is_upgradable() {
            updates_count += 1;
        }

        if pkg.is_auto_removable() {
            orphans_count += 1;
        }
    }

    Ok((
        installed_count,
        explicit_count,
        orphans_count,
        updates_count,
    ))
}

fn open_cache(local_files: &[String]) -> Result<(MutexGuard<'static, ()>, Cache)> {
    open_cache_inner(local_files, false)
}

// Both callers hold APT_CACHE_LOCK. Native transactions also hold apt_lock.
fn load_apt_cache(files: &[&str]) -> Result<Cache> {
    let status = rust_apt::config::Config::new().file("Dir::State::status", "/var/lib/dpkg/status");
    super::debian_db::db::with_stable_dpkg_status(std::path::Path::new(&status), || {
        Cache::new(files).map_err(|error| anyhow!("APT cache error: {error:?}"))
    })
}

fn lock_apt_cache() -> Result<MutexGuard<'static, ()>> {
    APT_CACHE_LOCK
        .lock()
        .map_err(|_| anyhow!("APT cache lock poisoned; restart OMG before accessing libapt"))
}

fn commit_cache(cache: Cache, context: &str) -> Result<()> {
    let mut acquire_progress = AcquireProgress::apt();
    let mut install_progress = InstallProgress::apt();
    cache
        .commit(&mut acquire_progress, &mut install_progress)
        .map_err(|error| anyhow!("{context}: {error:?}"))
}

fn open_cache_inner(
    local_files: &[String],
    repair_fetch_dirs: bool,
) -> Result<(MutexGuard<'static, ()>, Cache)> {
    let guard = lock_apt_cache()?;
    if repair_fetch_dirs {
        ensure_apt_fetch_dirs();
    }
    let files: Vec<&str> = local_files.iter().map(String::as_str).collect();
    let cache = load_apt_cache(&files)?;
    // Callers bind the guard first and cache second: reverse local drop order
    // destroys the cache before releasing the process-wide lease.
    Ok((guard, cache))
}

/// Staging directories libapt fetches into. The `apt-get` CLI creates these
/// on demand, but libapt's fetcher does not: images that ship package lists
/// without them fail every fetched commit with ENOENT on
/// `.../partial/*.deb`, which libapt surfaces as the cryptic "ordering was
/// unable to handle the media swap".
const APT_FETCH_DIRS: &[&str] = &[
    "/var/cache/apt/archives/partial",
    "/var/lib/apt/lists/partial",
];

/// Best-effort repair of [`APT_FETCH_DIRS`]. Root-only so read-only callers
/// running unprivileged can never fail here; errors are ignored because a
/// missing dir is only fatal if a later fetch actually needs it.
fn ensure_apt_fetch_dirs() {
    if !is_root() {
        return;
    }
    ensure_fetch_dirs(APT_FETCH_DIRS);
}

fn ensure_fetch_dirs(dirs: &[&str]) {
    for dir in dirs {
        let _ = std::fs::create_dir_all(dir);
    }
}

fn run_audited_operation<F>(operation: &str, targets: &[String], work: F) -> Result<()>
where
    F: FnOnce() -> Result<()>,
{
    crate::core::security::audit::record_operation(operation, targets, "attempt")?;
    let result = work();
    let audit = crate::core::security::audit::record_operation(
        operation,
        targets,
        if result.is_ok() {
            "succeeded"
        } else {
            "failed"
        },
    );
    match (result, audit) {
        (Ok(()), audit) => {
            audit.context("APT completed but its audit outcome could not be recorded")
        }
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(audit)) => {
            tracing::warn!(%audit, "Could not record failed APT operation");
            Err(error)
        }
    }
}

fn install_blocking(packages: &[String]) -> Result<()> {
    run_audited_operation("install_blocking", packages, || {
        install_blocking_inner(packages)
    })
}

// A local archive routes the entire request to apt-get. Never let it divert
// repository targets away from the exact native source-version review.
fn local_archive_request(packages: &[String]) -> Result<bool> {
    let archives = packages
        .iter()
        .filter(|target| crate::core::security::is_local_debian_package_file(target))
        .count();
    anyhow::ensure!(
        archives == 0 || archives == packages.len(),
        "Install Debian archives separately from repository packages so APT can review exact repository versions"
    );
    Ok(archives != 0)
}

fn install_blocking_inner(packages: &[String]) -> Result<()> {
    crate::core::security::policy::require_native_plan_support("APT")?;
    if !local_archive_request(packages)? {
        let (_apt_guard, _native_lock, cache) = open_transaction_cache()?;
        plan_apt_install(&cache, packages)?;
        review_apt_transaction(&cache, "install", packages)?;
        return commit_cache(cache, "APT install error");
    }
    let staged = crate::core::security::artifact::StagedInputs::prepare(packages)?;
    let packages = staged.targets.as_slice();
    let snapshots = packages
        .iter()
        .map(|target| {
            crate::core::security::artifact::ArchiveSnapshot::capture(std::path::Path::new(target))
        })
        .collect::<Result<Vec<_>>>()?;
    let (mut subjects, actions) = simulate_archives(packages)?;
    let context = serde_json::to_string(&(
        "omg-native-apt-local-v2",
        &actions,
        packages,
        snapshots
            .iter()
            .map(crate::core::security::artifact::ArchiveSnapshot::handoff)
            .collect::<Vec<_>>(),
    ))?;
    subjects.push(super::types::SecurityPackage {
        origin: super::types::SecurityOrigin::LocalArchive,
        name: "APT local archive transaction".into(),
        version: "unresolved native solver transaction".into(),
        advisory_source: None,
        architecture: None,
        description: String::new(),
        licenses: Vec::new(),
    });
    let scanner = crate::core::security::VulnerabilityScanner::new();
    let gaps = vec!["OMG checked identifiable repository dependencies. Local Debian archives and the final apt-get resolution have unknown coverage.".into()];
    let review =
        crate::core::security::package_review::review(&subjects, &context, &gaps, &scanner)?;
    let (current, current_actions) = simulate_archives(packages)?;
    anyhow::ensure!(
        actions == current_actions && current == subjects[..subjects.len() - 1],
        "APT archive transaction changed during review"
    );
    review.verify(&scanner)?;
    let mut command = crate::core::privilege::system_command("apt-get")?;
    command.args(["install", "-y", "--"]).args(packages);
    // Keep stdout live for progress, but capture stderr: apt's own
    // diagnosis (not just its exit code) is what a bug report needs.
    command.stdout(std::process::Stdio::inherit());
    let output = command
        .output()
        .context("Failed to run apt-get for Debian package installation")?;

    if !output.status.success() {
        return Err(apt_install_error(&output));
    }

    Ok(())
}

fn split_pin_request(request: &str) -> (&str, Option<&str>) {
    request
        .split_once('=')
        .map_or((request, None), |(name, version)| (name, Some(version)))
}

fn plan_apt_install(cache: &Cache, requests: &[String]) -> Result<()> {
    crate::core::security::validate_debian_package_specs(requests)?;
    // Select every explicit version before automatic dependencies are marked.
    for request in requests {
        let (name, pin) = split_pin_request(request);
        let package = cache
            .get(name)
            .with_context(|| format!("Package not found: {name}"))?;
        if let Some(pin) = pin {
            package
                .get_version(pin)
                .with_context(|| format!("APT version {pin} is not available for {name}"))?
                .set_candidate();
        }
        anyhow::ensure!(package.candidate().is_some(), "No APT candidate for {name}");
    }
    for request in requests {
        let (name, _) = split_pin_request(request);
        let package = cache
            .get(name)
            .with_context(|| format!("Package not found: {name}"))?;
        anyhow::ensure!(
            package.mark_install(true, true),
            "APT could not mark {name} for installation"
        );
        package.protect();
    }
    cache
        .resolve(true)
        .map_err(|error| anyhow!("APT resolve error: {error:?}"))?;
    for request in requests {
        if let (name, Some(pin)) = split_pin_request(request) {
            let selected = cache
                .get(name)
                .and_then(|package| package.install_version())
                .context("APT pinned request lacks resolved installation version")?;
            anyhow::ensure!(
                selected.version() == pin,
                "APT changed the explicitly requested version for {name}"
            );
        }
    }
    Ok(())
}

/// Build the install-failure error, preserving apt's own diagnosis.
/// Pure (no I/O) so the Debian failure path is unit-testable without apt.
fn apt_install_error(output: &std::process::Output) -> anyhow::Error {
    const MAX_TAIL_LINES: usize = 12;
    let status = output.status.code().map_or_else(
        || output.status.to_string(),
        |code| format!("exit code {code}"),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let lines: Vec<&str> = stderr.lines().collect();
    let tail_lines = if lines.len() > MAX_TAIL_LINES {
        &lines[lines.len() - MAX_TAIL_LINES..]
    } else {
        &lines[..]
    };
    let tail = tail_lines
        .iter()
        .map(|line| crate::cli::style::sanitize_terminal_text(line))
        .collect::<Vec<_>>()
        .join("\n");
    anyhow!("apt-get failed to install Debian packages with {status}; apt reported:\n{tail}")
}

fn remove_blocking(packages: &[String]) -> Result<()> {
    run_audited_operation("remove_blocking", packages, || {
        remove_blocking_inner(packages, None)
    })
}

fn remove_blocking_inner(
    packages: &[String],
    expected: Option<&[super::types::RemovalPackage]>,
) -> Result<()> {
    let (_apt_guard, _native_lock, cache) = open_transaction_cache()?;
    let resolved = plan_removal_in_cache(&cache, packages)?;
    if let Some(expected) = expected {
        anyhow::ensure!(
            resolved.as_slice() == expected,
            "APT removal changed since confirmation. Review the new transaction."
        );
    }

    commit_cache(cache, "APT commit error")
}

fn plan_removal_in_cache(
    cache: &Cache,
    packages: &[String],
) -> Result<Vec<super::types::RemovalPackage>> {
    for pkg_name in packages {
        let pkg = cache
            .get(pkg_name)
            .with_context(|| format!("Package not found: {pkg_name}"))?;
        anyhow::ensure!(pkg.is_installed(), "Package '{pkg_name}' is not installed");
        anyhow::ensure!(
            pkg.mark_delete(false),
            "APT could not mark package for removal: {pkg_name}"
        );
        pkg.protect();
    }

    cache
        .resolve(true)
        .map_err(|e| anyhow!("APT resolve error: {e:?}"))?;

    let mut removals = cache
        .get_changes(true)
        .map(|pkg| {
            anyhow::ensure!(
                pkg.marked_delete(),
                "APT removal would also change '{}'; inspect the transaction with apt-get",
                pkg.fullname(false)
            );
            let installed = pkg
                .installed()
                .context("APT removal target has no installed version")?;
            Ok(super::types::RemovalPackage {
                name: pkg.fullname(true),
                version: installed.version().to_owned(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    removals.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    Ok(removals)
}

fn update_blocking() -> Result<()> {
    run_audited_operation("update_blocking", &[], update_blocking_inner)
}

fn update_blocking_inner() -> Result<()> {
    crate::core::security::policy::require_native_plan_support("APT")?;
    let (_apt_guard, _native_lock, cache) = open_transaction_cache()?;
    cache
        .upgrade(Upgrade::SafeUpgrade)
        .map_err(|e| anyhow!("APT upgrade error: {e:?}"))?;
    cache
        .resolve(true)
        .map_err(|e| anyhow!("APT resolve error: {e:?}"))?;

    review_apt_transaction(&cache, "upgrade", &[])?;

    commit_cache(cache, "APT commit error")
}

struct NativeAptLock;

impl Drop for NativeAptLock {
    fn drop(&mut self) {
        rust_apt::util::apt_unlock();
    }
}

fn open_transaction_cache() -> Result<(MutexGuard<'static, ()>, NativeAptLock, Cache)> {
    let guard = lock_apt_cache()?;
    rust_apt::util::apt_lock().map_err(|error| anyhow!("APT transaction lock: {error:?}"))?;
    let native_lock = NativeAptLock;
    ensure_apt_fetch_dirs();
    let cache = load_apt_cache(&[])?;
    Ok((guard, native_lock, cache))
}

fn review_apt_transaction(cache: &Cache, operation: &str, requested: &[String]) -> Result<()> {
    let (inventory, actions, gaps) = apt_transaction_evidence(cache)?;
    if inventory.is_empty() {
        return Ok(());
    }
    let context =
        serde_json::to_string(&("omg-native-apt-resolved-v1", operation, requested, actions))?;
    let scanner = crate::core::security::VulnerabilityScanner::new();
    let review =
        crate::core::security::package_review::review(&inventory, &context, &gaps, &scanner)?;
    review.verify(&scanner)
}

type AptTransactionEvidence = (
    Vec<super::types::SecurityPackage>,
    Vec<serde_json::Value>,
    Vec<String>,
);

#[derive(Debug, Clone, serde::Serialize)]
struct AptRepositoryEvidence {
    origin: Option<String>,
    site: Option<String>,
    archive: Option<String>,
    index_path: Option<String>,
    label: Option<String>,
    downloadable: bool,
    native_trusted: Option<bool>,
    archive_uri: Option<String>,
    sha256: Option<String>,
}

fn apt_repository_matches_vendor(expected: &str, record: &AptRepositoryEvidence) -> bool {
    // IsTrusted also permits configured trusted=yes. The publisher transport
    // must be established independently; other mirrors need signer evidence.
    if !record.downloadable
        || record.native_trusted != Some(true)
        || record.origin.as_deref() != Some(expected)
    {
        return false;
    }
    let Some(uri) = record
        .archive_uri
        .as_deref()
        .and_then(|uri| reqwest::Url::parse(uri).ok())
    else {
        return false;
    };
    if uri.scheme() != "https"
        || !uri.username().is_empty()
        || uri.password().is_some()
        || uri.port_or_known_default() != Some(443)
        || uri.query().is_some()
        || uri.fragment().is_some()
        || record.site.as_deref() != uri.host_str()
    {
        return false;
    }
    let path = uri.path();
    let normalized = path.to_ascii_lowercase();
    if normalized.contains("%2f")
        || normalized.contains("%5c")
        || normalized.contains("%2e")
        || std::path::Path::new(path).extension() != Some(std::ffi::OsStr::new("deb"))
    {
        return false;
    }
    match (expected, uri.host_str()) {
        ("Debian", Some("deb.debian.org")) => {
            path.starts_with("/debian/pool/") || path.starts_with("/debian-security/pool/")
        }
        ("Debian", Some("security.debian.org")) => path.starts_with("/debian-security/pool/"),
        ("Ubuntu", Some("archive.ubuntu.com" | "security.ubuntu.com")) => {
            path.starts_with("/ubuntu/pool/")
        }
        ("Ubuntu", Some("ports.ubuntu.com")) => path.starts_with("/ubuntu-ports/pool/"),
        _ => false,
    }
}

fn apt_archive_identity_matches(records: &[&AptRepositoryEvidence], digest: Option<&str>) -> bool {
    digest.is_some_and(|digest| {
        digest.len() == 64
            && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            && !records.is_empty()
            && records.iter().all(|record| {
                record
                    .sha256
                    .as_deref()
                    .is_some_and(|hash| hash.eq_ignore_ascii_case(digest))
            })
    })
}

fn version_evidence(
    package: &rust_apt::Package<'_>,
    version: &rust_apt::Version<'_>,
) -> (super::types::SecurityPackage, serde_json::Value, bool) {
    use super::types::{SecurityOrigin, SecurityPackage};
    let origins = version
        .version_files()
        .map(|record| {
            let file = record.package_file();
            let downloadable = file.is_downloadable();
            AptRepositoryEvidence {
                origin: file.origin().map(str::to_owned),
                site: file.site().map(str::to_owned),
                archive: file.archive().map(str::to_owned),
                index_path: file.filename().map(str::to_owned),
                label: file.label().map(str::to_owned),
                downloadable,
                native_trusted: downloadable.then(|| file.index_file().is_trusted()),
                archive_uri: downloadable
                    .then(|| file.index_file().archive_uri(&record.lookup().filename()))
                    .filter(|uri| !uri.is_empty()),
                sha256: record.lookup().hash_find("sha256".into()),
            }
        })
        .collect::<Vec<_>>();
    let expected_origin = match crate::core::env::distro::detect_distro() {
        crate::core::env::distro::Distro::Debian => Some("Debian"),
        crate::core::env::distro::Distro::Ubuntu => Some("Ubuntu"),
        _ => None,
    };
    let downloadable = origins
        .iter()
        .filter(|record| record.downloadable)
        .collect::<Vec<_>>();
    let digest = version.sha256();
    let unique_archive = apt_archive_identity_matches(&downloadable, digest.as_deref());
    let native_origin = unique_archive
        && expected_origin.is_some_and(|expected| {
            downloadable
                .iter()
                .all(|record| apt_repository_matches_vendor(expected, record))
        });
    let identity = SecurityPackage {
        origin: if native_origin {
            SecurityOrigin::DistributionPackage
        } else {
            SecurityOrigin::OtherRepository {
                repository: "APT configured repositories".into(),
            }
        },
        name: package.name().to_owned(),
        version: version.version().to_owned(),
        advisory_source: Some((
            version.source_name().to_owned(),
            version.source_version().to_owned(),
        )),
        architecture: Some(version.arch().to_owned()),
        description: version.summary().unwrap_or_default(),
        licenses: Vec::new(),
    };
    let action = serde_json::json!({"install":identity.name,"version":identity.version,"source":identity.advisory_source,"architecture":identity.architecture,"sha256":digest,"uris":origins.iter().filter_map(|record| record.archive_uri.as_ref()).collect::<Vec<_>>(),"repositories":origins});

    (identity, action, unique_archive)
}

/// Parse `Inst <name> [<old>] (<version> ... [<arch>])` lines from
/// `apt-get -s install` into exact `SecurityPackage` coordinates covering
/// both requested packages and their resolved transitive APT dependencies.
pub(crate) fn parse_apt_simulation_inventory(
    stdout: &str,
) -> (Vec<crate::package_managers::types::SecurityPackage>, bool) {
    let mut inventory = Vec::new();
    let mut incomplete = false;
    let mut seen = std::collections::BTreeSet::new();
    for line in stdout.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("Inst") {
            continue;
        }
        let Some(raw_name) = fields.next() else {
            incomplete = true;
            continue;
        };
        let (name, qualifier) = raw_name
            .split_once(':')
            .map_or((raw_name, None), |(base, arch)| (base, Some(arch)));
        let Some((candidate, _)) = line.split_once('(').and_then(|(_, s)| s.rsplit_once(')'))
        else {
            incomplete = true;
            continue;
        };
        let Some(version) = candidate.split_whitespace().next() else {
            incomplete = true;
            continue;
        };
        if name.is_empty() || raw_name.contains('(') {
            incomplete = true;
            continue;
        }
        let architecture = candidate
            .trim_end()
            .strip_suffix(']')
            .and_then(|s| s.rsplit_once('['))
            .map(|(_, arch)| arch.trim())
            .or(qualifier)
            .filter(|arch| !arch.is_empty());
        if !seen.insert((name, version, architecture)) {
            continue;
        }
        inventory.push(crate::package_managers::types::SecurityPackage {
            name: name.to_string(),
            version: version.to_string(),
            description: String::new(),
            origin: crate::package_managers::types::SecurityOrigin::DistributionPackage,
            architecture: architecture.map(str::to_owned),
            advisory_source: None,
            licenses: Vec::new(),
        });
    }
    (inventory, incomplete)
}

pub(crate) fn resolve_simulation_sources(
    mut inventory: Vec<super::types::SecurityPackage>,
) -> Result<Vec<super::types::SecurityPackage>> {
    let (_guard, cache) = open_cache(&[])?;
    match_simulated_versions(&cache, &mut inventory);
    Ok(inventory)
}

fn match_simulated_versions(cache: &Cache, inventory: &mut [super::types::SecurityPackage]) {
    for subject in inventory {
        // An apt-get display line alone never establishes public provenance.
        subject.origin = super::types::SecurityOrigin::Unknown;
        let selector = match subject.architecture.as_deref() {
            Some(arch) if arch != "all" => format!("{}:{arch}", subject.name),
            _ => subject.name.clone(),
        };
        if selector.contains('\0') || subject.version.contains('\0') {
            continue;
        }
        let Some(package) = cache.get(&selector) else {
            continue;
        };
        let Some(candidate) = package.get_version(&subject.version) else {
            continue;
        };
        if candidate.version() == subject.version
            && subject
                .architecture
                .as_deref()
                .is_none_or(|arch| candidate.arch() == arch)
        {
            *subject = version_evidence(&package, &candidate).0;
        }
    }
}

fn simulate_archives(
    packages: &[String],
) -> Result<(Vec<super::types::SecurityPackage>, Vec<String>)> {
    let output = crate::core::privilege::system_command("apt-get")?
        .env("LC_ALL", "C")
        .args(["-s", "install", "-y", "--"])
        .args(packages)
        .output()
        .context("Failed to simulate the staged APT transaction")?;
    if !output.status.success() {
        return Err(apt_install_error(&output));
    }
    let stdout = std::str::from_utf8(&output.stdout)?;
    let (inventory, incomplete) = parse_apt_simulation_inventory(stdout);
    anyhow::ensure!(
        !incomplete,
        "APT simulation contained an unreadable install record"
    );
    let actions = simulation_actions(stdout);
    Ok((resolve_simulation_sources(inventory)?, actions))
}

fn simulation_actions(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim_start)
        .filter(|line| {
            matches!(
                line.split_whitespace().next(),
                Some("Inst" | "Remv" | "Purg")
            )
        })
        .map(str::to_owned)
        .collect()
}

fn apt_transaction_evidence(cache: &Cache) -> Result<AptTransactionEvidence> {
    let mut inventory = Vec::new();
    let mut actions = Vec::new();
    let mut missing_archive_identities = 0;
    let mut unestablished_publishers = 0;
    for package in cache.get_changes(true) {
        if package.marked_delete() {
            actions.push(serde_json::json!({"remove":package.fullname(true),"version":package.installed().map(|version| version.version().to_owned())}));
            continue;
        }
        let version = package
            .install_version()
            .context("APT change lacks resolved installation version")?;
        let (identity, action, unique_archive) = version_evidence(&package, &version);
        missing_archive_identities += usize::from(!unique_archive);
        unestablished_publishers += usize::from(!matches!(
            identity.origin,
            super::types::SecurityOrigin::DistributionPackage
        ));
        actions.push(action);
        inventory.push(identity);
    }
    let mut gaps = Vec::new();
    if missing_archive_identities > 0 {
        gaps.push(format!(
            "{missing_archive_identities} resolved APT packages have missing or conflicting SHA256 archive identities"
        ));
    }
    if unestablished_publishers > 0 {
        gaps.push(format!(
            "Publisher identity is unestablished for {unestablished_publishers} APT packages. Covered distribution mapping requires matching vendor HTTPS archive/site and native index trust. Other mirrors remain Unknown."
        ));
    }
    Ok((inventory, actions, gaps))
}

fn sync_databases_blocking() -> Result<()> {
    let (_apt_guard, cache) = open_cache_inner(&[], true)?;
    let mut progress = AcquireProgress::apt();
    cache
        .update(&mut progress)
        .map_err(|e| anyhow!("APT update error: {e:?}"))?;
    Ok(())
}

fn map_local_package(pkg: &rust_apt::Package<'_>) -> LocalPackage {
    let version = pkg
        .installed()
        .or_else(|| pkg.candidate())
        .map_or_else(|| "unknown".to_string(), |ver| ver.version().to_string());
    let summary = pkg
        .installed()
        .and_then(|ver| ver.summary())
        .or_else(|| pkg.candidate().and_then(|v| v.summary()))
        .unwrap_or_default();
    let reason = if pkg.is_auto_installed() {
        "dependency"
    } else {
        "explicit"
    };
    LocalPackage {
        name: pkg.fullname(true),
        version: parse_version_or_zero(&version),
        description: summary,
        install_size: pkg.installed().map_or(0, |version| {
            i64::try_from(version.installed_size()).unwrap_or(i64::MAX)
        }),
        reason,
        licenses: Vec::new(),
    }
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

fn sync_to_packages(sync_pkgs: Vec<SyncPackage>) -> Vec<Package> {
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

fn local_to_packages(local_pkgs: Vec<LocalPackage>) -> Vec<Package> {
    local_pkgs
        .into_iter()
        .map(|pkg| Package {
            name: pkg.name,
            version: pkg.version,
            description: pkg.description,
            source: PackageSource::Official,
            installed: true,
        })
        .collect()
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::{APT_FETCH_DIRS, apt_install_error, ensure_fetch_dirs};

    fn multiarch_fixture() -> anyhow::Result<tempfile::TempDir> {
        let directory = tempfile::tempdir()?;
        let status = directory.path().join("status");
        let states = directory.path().join("extended_states");
        let sources = directory.path().join("sources.list");
        let record = |arch: &str| {
            format!(
                "Package: libomg-fixture\nStatus: install ok installed\nArchitecture: {arch}\nMulti-Arch: same\nVersion: 1\nDescription: multiarch fixture {arch}\n\n"
            )
        };
        let original = record("amd64") + &record("i386");
        std::fs::write(&status, &original)?;
        std::fs::write(
            &states,
            "Package: libomg-fixture\nArchitecture: i386\nAuto-Installed: 1\n\n",
        )?;
        std::fs::write(&sources, "")?;
        let config = rust_apt::config::Config::new();
        config.set("APT::Architecture", "amd64");
        config.set("APT::Architectures::", "amd64");
        config.set("APT::Architectures::", "i386");
        config.set("Dir::State::status", status.to_str().unwrap());
        config.set("Dir::State::extended_states", states.to_str().unwrap());
        config.set("Dir::Etc::sourcelist", sources.to_str().unwrap());
        config.set("Dir::Etc::sourceparts", directory.path().to_str().unwrap());
        config.set("Dir::Cache::pkgcache", "");
        config.set("Dir::Cache::srcpkgcache", "");

        std::fs::create_dir(directory.path().join("updates"))?;
        Ok(directory)
    }

    #[test]
    fn explicit_list_preserves_multiarch_siblings() -> anyhow::Result<()> {
        if crate::core::testing::run_isolated_test(
            "package_managers::apt::tests::explicit_list_preserves_multiarch_siblings",
        ) {
            return Ok(());
        }
        let directory = multiarch_fixture()?;
        let status = directory.path().join("status");
        let extended = directory.path().join("extended_states");
        let original = std::fs::read(&status)?;
        let native = "libomg-fixture";
        let foreign = "libomg-fixture:i386";
        let pending = directory.path().join("updates/0000");
        std::fs::write(
            &pending,
            b"Package: libomg-fixture\nStatus: install ok unpacked\n",
        )?;
        let error = super::list_explicit().expect_err("libapt must not read a stale status file");
        assert!(
            error.to_string().contains("Pending dpkg database update"),
            "{error}"
        );
        std::fs::remove_file(pending)?;
        let mut installed: Vec<_> = super::list_installed_fast()?
            .into_iter()
            .map(|pkg| pkg.name)
            .collect();
        installed.sort();
        assert_eq!(installed, [native, foreign]);
        let mut catalog: Vec<_> = super::candidate_index_packages()?
            .into_iter()
            .map(|pkg| pkg.name)
            .collect();
        catalog.sort();
        assert_eq!(catalog, [native, foreign]);
        let results = super::search_sync(foreign)?;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, foreign);
        assert_eq!(super::get_sync_pkg_info(foreign)?.unwrap().name, foreign);
        let policy = super::get_sync_pkg_info_for_version(foreign, Some("1"))?.unwrap();
        assert_eq!(policy.name, native);
        for (automatic, expected) in [
            (None, vec![native, foreign]),
            (Some("amd64"), vec![foreign]),
            (Some("i386"), vec![native]),
        ] {
            let state = automatic.map_or_else(String::new, |arch| {
                format!("Package: {native}\nArchitecture: {arch}\nAuto-Installed: 1\n\n")
            });
            std::fs::write(&extended, &state)?;
            assert_eq!(super::list_explicit()?, expected, "{automatic:?}");
            assert_eq!(std::fs::read_to_string(&extended)?, state);
            assert_eq!(std::fs::read(&status)?, original);
        }
        Ok(())
    }

    #[test]
    fn local_archives_cannot_divert_repository_targets_from_native_review() -> anyhow::Result<()> {
        let archive = "./fixture.deb".to_owned();
        let repo = "libc6:i386=2:1.0-1".to_owned();
        assert!(super::local_archive_request(std::slice::from_ref(
            &archive
        ))?);
        assert!(!super::local_archive_request(std::slice::from_ref(&repo))?);
        assert!(super::local_archive_request(&[archive, repo]).is_err());
        Ok(())
    }

    #[test]
    fn archive_simulation_binds_actions_with_leading_spaces_and_tabs() {
        let transcript =
            "\tInst\tpackage (1 stable [amd64])\n   Remv old [1]\nPurg\tobsolete\nInstalled totals";
        assert_eq!(
            super::simulation_actions(transcript),
            [
                "Inst\tpackage (1 stable [amd64])",
                "Remv old [1]",
                "Purg\tobsolete"
            ]
        );
    }

    #[test]
    fn removal_accepts_multiarch_names_but_rejects_pins_and_release_selectors() {
        assert!(super::validate_removal_selectors(&["libc6:i386".into(), "g++".into()]).is_ok());
        for name in [
            "pkg=1",
            "pkg:i386=2",
            "pkg/stable",
            "pkg:amd64:i386",
            "--install",
        ] {
            assert!(super::validate_removal_selectors(&[name.into()]).is_err());
        }
    }

    #[test]
    fn spoofed_release_origin_or_configured_trust_never_establish_vendor_mapping() {
        let official = super::AptRepositoryEvidence {
            origin: Some("Debian".into()),
            site: Some("deb.debian.org".into()),
            archive: Some("stable".into()),
            index_path: Some("/var/lib/apt/lists/controlled_Packages".into()),
            label: Some("Debian".into()),
            downloadable: true,
            native_trusted: Some(true),
            archive_uri: Some(
                "https://deb.debian.org/debian/pool/main/f/fixture/fixture_1-1_amd64.deb".into(),
            ),
            sha256: Some("0".repeat(64)),
        };
        assert!(super::apt_repository_matches_vendor("Debian", &official));
        let digest = official.sha256.as_deref();
        assert!(super::apt_archive_identity_matches(&[&official], digest));
        assert!(!super::apt_archive_identity_matches(&[], digest));
        for sha256 in [None, Some("1".repeat(64))] {
            let alternate = super::AptRepositoryEvidence {
                sha256,
                ..official.clone()
            };
            assert!(!super::apt_archive_identity_matches(
                &[&official, &alternate],
                digest
            ));
        }
        assert!(!super::apt_repository_matches_vendor("Ubuntu", &official));
        for (site, uri, trusted) in [
            (
                "attacker.invalid",
                "https://attacker.invalid/debian/pool/fixture_1.deb",
                true,
            ),
            (
                "deb.debian.org.attacker.invalid",
                "https://deb.debian.org.attacker.invalid/debian/pool/fixture_1.deb",
                true,
            ),
            (
                "deb.debian.org",
                "https://attacker.invalid/debian/pool/fixture_1.deb",
                true,
            ),
            (
                "deb.debian.org",
                "http://deb.debian.org/debian/pool/fixture_1.deb",
                true,
            ),
            (
                "deb.debian.org",
                "https://deb.debian.org/unestablished/fixture_1.deb",
                true,
            ),
            (
                "deb.debian.org",
                "https://deb.debian.org/debian/pool/fixture_1.deb?source=other",
                true,
            ),
            (
                "deb.debian.org",
                "https://deb.debian.org/debian/pool/fixture_1.deb",
                false,
            ),
            (
                "mirror.invalid",
                "https://mirror.invalid/debian/pool/fixture_1.deb",
                true,
            ),
        ] {
            let record = super::AptRepositoryEvidence {
                site: Some(site.into()),
                archive_uri: Some(uri.into()),
                native_trusted: Some(trusted),
                ..official.clone()
            };
            assert!(
                !super::apt_repository_matches_vendor("Debian", &record),
                "Origin spoof mapped: {record:?}"
            );
        }
    }

    #[test]
    fn native_pinned_install_selects_requested_version_architecture_and_dependencies()
    -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let (_guard, baseline) = super::open_cache_inner(&[], false)?;
        let architecture = baseline
            .get("apt")
            .and_then(|package| package.candidate())
            .map(|version| version.arch().to_owned())
            .expect("native APT architecture");
        drop(baseline);
        let packages = directory.path().join("Packages");
        let record = |name: &str, version: &str, dependency: &str, hash: char| {
            format!(
                "Package: {name}\nVersion: {version}\nArchitecture: {architecture}\n{dependency}Filename: pool/{name}_{version}.deb\nSize: 1\nSHA256: {}\nDescription: controlled pinned solver fixture\n\n",
                hash.to_string().repeat(64)
            )
        };
        std::fs::write(
            &packages,
            [
                record(
                    "omg-pin-fixture-app",
                    "2:1.0~rc1-3",
                    "Depends: omg-pin-fixture-dep (= 2:0.9-1)\n",
                    '0',
                ),
                record(
                    "omg-pin-fixture-app",
                    "3:2.0-1",
                    "Depends: omg-pin-fixture-dep (= 3:1.0-1)\n",
                    '1',
                ),
                record("omg-pin-fixture-dep", "2:0.9-1", "", '2'),
                record("omg-pin-fixture-dep", "3:1.0-1", "", '3'),
            ]
            .join(""),
        )?;
        let cache = rust_apt::Cache::new(&[packages.to_string_lossy().as_ref()])
            .map_err(|error| anyhow::anyhow!("native pinned fixture cache: {error:?}"))?;
        assert_eq!(
            cache
                .get("omg-pin-fixture-app")
                .and_then(|package| package.candidate())
                .unwrap()
                .version(),
            "3:2.0-1"
        );
        let root_request = format!("omg-pin-fixture-app:{architecture}=2:1.0~rc1-3");
        // Native APT will not silently select an older dependency candidate.
        // The CLI simulation also refuses this unresolved root-only request.
        assert!(super::plan_apt_install(&cache, std::slice::from_ref(&root_request)).is_err());
        drop(cache);
        let cache = rust_apt::Cache::new(&[packages.to_string_lossy().as_ref()])
            .map_err(|error| anyhow::anyhow!("fresh pinned fixture cache: {error:?}"))?;
        super::plan_apt_install(
            &cache,
            &[
                root_request,
                format!("omg-pin-fixture-dep:{architecture}=2:0.9-1"),
            ],
        )?;
        let (inventory, actions, gaps) = super::apt_transaction_evidence(&cache)?;
        assert_eq!(inventory.len(), 2);
        let (mut simulated, incomplete) = super::parse_apt_simulation_inventory(&format!(
            "Inst omg-pin-fixture-app (2:1.0~rc1-3 fixture [{architecture}])\nInst omg-pin-fixture-dep (1.0-9 fixture [{architecture}])\nInst private-deb (1 local-deb [all])"
        ));
        assert!(!incomplete);
        super::match_simulated_versions(&cache, &mut simulated);
        assert_eq!(simulated[0], inventory[0]);
        assert!(
            simulated[1..]
                .iter()
                .all(|row| row.origin == super::super::types::SecurityOrigin::Unknown)
        );
        assert_eq!(
            (
                &*inventory[0].name,
                &*inventory[0].version,
                inventory[0].architecture.as_deref()
            ),
            (
                "omg-pin-fixture-app",
                "2:1.0~rc1-3",
                Some(architecture.as_str())
            )
        );
        assert_eq!(
            (&*inventory[1].name, &*inventory[1].version),
            ("omg-pin-fixture-dep", "2:0.9-1")
        );
        assert_eq!(actions[0]["sha256"], "0".repeat(64));
        assert!(
            actions[0]["repositories"]
                .as_array()
                .unwrap()
                .iter()
                .all(|record| record.get("native_trusted").is_some()
                    && record.get("archive_uri").is_some())
        );
        assert!(!gaps.is_empty());
        let missing =
            super::plan_apt_install(&cache, &["omg-pin-fixture-app=999.0-1".into()]).unwrap_err();
        assert!(missing.to_string().contains("not available"), "{missing:#}");
        Ok(())
    }

    #[test]
    fn native_solver_admission_includes_dependencies_source_versions_and_archive_hashes()
    -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let packages = directory.path().join("Packages");
        std::fs::write(
            &packages,
            format!(
                "Package: omg-admission-fixture-app\nVersion: 2:1.0~rc1-3\nArchitecture: all\nDepends: omg-admission-fixture-dep (= 2:0.9-1)\nSource: omg-admission-fixture-source (2:0.8-1)\nFilename: pool/app.deb\nSize: 1\nSHA256: {}\nDescription: controlled solver fixture\n\nPackage: omg-admission-fixture-dep\nVersion: 2:0.9-1\nArchitecture: all\nFilename: pool/dep.deb\nSize: 1\nSHA256: {}\nDescription: controlled dependency fixture\n\n",
                "0".repeat(64),
                "1".repeat(64)
            ),
        )?;
        let (_guard, cache) =
            super::open_cache_inner(&[packages.to_string_lossy().into_owned()], false)?;
        let package = cache
            .get("omg-admission-fixture-app")
            .expect("native local package");
        assert!(package.mark_install(true, true));
        package.protect();
        cache
            .resolve(true)
            .map_err(|error| anyhow::anyhow!("native fixture resolve: {error:?}"))?;
        let (inventory, actions, gaps) = super::apt_transaction_evidence(&cache)?;
        assert_eq!(inventory.len(), 2);
        assert_eq!(inventory[0].version, "2:1.0~rc1-3");
        assert_eq!(
            inventory[0].advisory_source,
            Some(("omg-admission-fixture-source".into(), "2:0.8-1".into()))
        );
        assert_eq!(inventory[1].name, "omg-admission-fixture-dep");
        assert_eq!(inventory[1].version, "2:0.9-1");
        assert_eq!(actions[0]["sha256"], "0".repeat(64));
        assert!(
            !gaps.is_empty(),
            "unsigned local Packages fixture must not become distribution coverage"
        );
        assert!(inventory.iter().all(|package| !matches!(
            package.origin,
            super::super::types::SecurityOrigin::DistributionPackage
        )));
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn concurrent_native_status_queries_preserve_consistent_counts() -> anyhow::Result<()> {
        if crate::core::testing::run_isolated_test_with_timeout(
            "package_managers::apt::tests::concurrent_native_status_queries_preserve_consistent_counts",
            std::time::Duration::from_mins(2),
        ) {
            return Ok(());
        }

        // libapt configuration is process-global. Keep all 32 reads on the same
        // real inventory even when another process refreshes the host database.
        let directory = tempfile::tempdir()?;
        let config = rust_apt::config::Config::new();
        let source = config.file("Dir::State::status", "/var/lib/dpkg/status");
        let status = directory.path().join("status");
        std::fs::copy(source, &status)?;
        config.set("Dir::State::status", status.to_str().unwrap());
        let states = directory.path().join("extended_states");
        let source = config.file(
            "Dir::State::extended_states",
            "/var/lib/apt/extended_states",
        );
        match std::fs::copy(source, &states) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::write(&states, "")?;
            }
            Err(error) => return Err(error.into()),
        }
        config.set("Dir::State::extended_states", states.to_str().unwrap());
        let cache = directory.path().join("pkgcache.bin");
        config.set("Dir::Cache::pkgcache", cache.to_str().unwrap());
        // Runner images may not keep a current /var/cache/apt/srcpkgcache.bin,
        // and an unprivileged libapt cannot rebuild it there.
        let source_cache = directory.path().join("srcpkgcache.bin");
        config.set("Dir::Cache::srcpkgcache", source_cache.to_str().unwrap());
        let expected = super::get_system_status().expect("baseline native APT status");
        assert!(
            expected.0 > 0,
            "regression requires a real installed APT database"
        );
        let barrier = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        for _ in 0..8 {
                            assert_eq!(
                                super::get_system_status().expect("concurrent APT query"),
                                expected
                            );
                        }
                    })
                })
                .collect();
            for handle in handles {
                handle.join().expect("native APT query worker");
            }
        });
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn native_cache_retains_exclusive_lease_until_destroyed() {
        let (guard, cache) = super::open_cache(&[]).expect("native cache");
        assert!(super::APT_CACHE_LOCK.try_lock().is_err());
        // Exercise an actual native cache read while the lease is held.
        assert!(
            cache
                .packages(&rust_apt::cache::PackageSort::default())
                .next()
                .is_some()
        );
        drop(cache);
        assert!(super::APT_CACHE_LOCK.try_lock().is_err());
        drop(guard);
        assert!(super::APT_CACHE_LOCK.try_lock().is_ok());
    }

    #[test]
    #[serial_test::serial]
    fn native_removal_plan_includes_reverse_dependencies_without_writing_status()
    -> anyhow::Result<()> {
        let _guard = super::APT_CACHE_LOCK.lock().unwrap();
        let directory = tempfile::tempdir()?;
        let status = directory.path().join("status");
        let original = "Package: application\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.0\nDepends: library\nDescription: application fixture\n\nPackage: library\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\nDescription: library fixture\n";
        std::fs::write(&status, original)?;
        let sources = directory.path().join("sources.list");
        std::fs::write(&sources, "")?;
        let config = rust_apt::config::Config::new();
        let overrides = [
            ("Dir::State::status", status.to_str().unwrap()),
            ("Dir::Etc::sourcelist", sources.to_str().unwrap()),
            ("Dir::Etc::sourceparts", directory.path().to_str().unwrap()),
            ("Dir::Cache::pkgcache", ""),
            ("Dir::Cache::srcpkgcache", ""),
        ];
        struct Restore(Vec<(&'static str, Option<String>)>);
        impl Drop for Restore {
            fn drop(&mut self) {
                let config = rust_apt::config::Config::new();
                for (key, value) in &self.0 {
                    config.clear(key);
                    if let Some(value) = value {
                        config.set(key, value);
                    }
                }
            }
        }
        let _restore = Restore(
            overrides
                .iter()
                .map(|(key, _)| (*key, config.get(key)))
                .collect(),
        );
        for (key, value) in overrides {
            config.set(key, value);
        }
        let cache = rust_apt::Cache::new::<&str>(&[])
            .map_err(|error| anyhow::anyhow!("fixture cache: {error:?}"))?;
        let plan = super::plan_removal_in_cache(&cache, &["library".into()])?;
        assert_eq!(
            plan.iter()
                .map(|package| package.name.as_str())
                .collect::<Vec<_>>(),
            ["application", "library"]
        );
        assert_eq!(std::fs::read_to_string(status)?, original);
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn orphan_removal_revalidates_auto_removable_state_and_exact_plan() -> anyhow::Result<()> {
        if crate::core::testing::run_isolated_test(
            "package_managers::apt::tests::orphan_removal_revalidates_auto_removable_state_and_exact_plan",
        ) {
            return Ok(());
        }
        let directory = multiarch_fixture()?;
        let states = directory.path().join("extended_states");
        let (guard, cache) = super::open_cache(&[])?;
        let orphan_plan =
            super::plan_orphan_removal_in_cache(&cache, &["libomg-fixture:i386".into()])?;
        assert_eq!(orphan_plan.len(), 1);
        assert_eq!(orphan_plan[0].name, "libomg-fixture:i386");
        assert_eq!(orphan_plan[0].version, "1");
        // Manually installed sibling must be refused as an orphan target.
        let manual_error = super::plan_orphan_removal_in_cache(&cache, &["libomg-fixture".into()])
            .expect_err("manual package must not pass orphan revalidation");
        assert!(
            manual_error
                .to_string()
                .contains("no longer an auto-removable orphan"),
            "{manual_error:#}"
        );
        drop(cache);
        drop(guard);

        // Once extended_states marks the foreign sibling manual, revalidation rejects it.
        std::fs::write(&states, "")?;
        let (_guard, cache) = super::open_cache(&[])?;
        let changed_error =
            super::plan_orphan_removal_in_cache(&cache, &["libomg-fixture:i386".into()])
                .expect_err("orphan promoted to manual must be rejected on revalidation");
        assert!(
            changed_error
                .to_string()
                .contains("no longer an auto-removable orphan"),
            "{changed_error:#}"
        );
        Ok(())
    }

    fn failed_output(stderr: &[u8]) -> std::process::Output {
        use std::os::unix::process::ExitStatusExt as _;
        std::process::Output {
            status: std::process::ExitStatus::from_raw(256),
            stdout: Vec::new(),
            stderr: stderr.to_vec(),
        }
    }

    #[test]
    fn install_error_preserves_apt_diagnosis() {
        let error = apt_install_error(&failed_output(
            b"Err: 2 https://deb.debian.org/debian tree amd64 2.1.0-1\n  Could not open partial file\nError: APT commit error: ordering was unable to handle the media swap\n",
        ));
        let message = format!("{error}");
        for needle in [
            "exit code 1",
            "ordering was unable to handle the media swap",
            "Could not open partial file",
        ] {
            assert!(message.contains(needle), "missing {needle:?} in: {message}");
        }
    }

    #[test]
    fn install_error_preserves_signal_termination() {
        use std::os::unix::process::ExitStatusExt as _;
        let mut output = failed_output(b"interrupted\n");
        output.status = std::process::ExitStatus::from_raw(15);
        let message = apt_install_error(&output).to_string();
        assert!(message.contains(&output.status.to_string()));
        assert!(!message.contains("exit code"));
    }

    #[test]
    fn fetch_dir_repair_creates_nested_partial_dirs_idempotently() {
        assert_eq!(
            APT_FETCH_DIRS,
            [
                "/var/cache/apt/archives/partial",
                "/var/lib/apt/lists/partial"
            ]
        );
        let root = tempfile::tempdir().expect("private APT fixture");
        let nested = root.path().join("archives/partial");
        let target = [nested.to_str().expect("temp path must be UTF-8")];
        ensure_fetch_dirs(&target);
        assert!(nested.is_dir(), "repair must create {nested:?}");
        ensure_fetch_dirs(&target);
        assert!(nested.is_dir(), "repair must be idempotent for {nested:?}");
    }

    #[test]
    fn install_error_caps_long_stderr_to_a_tail() {
        let mut stderr = Vec::new();
        for index in 0..30 {
            stderr.extend_from_slice(format!("progress line {index}\n").as_bytes());
        }
        stderr.extend_from_slice(b"final diagnosis\n");
        let message = format!(
            "{error}",
            error = apt_install_error(&failed_output(&stderr))
        );
        assert!(message.contains("final diagnosis"));
        assert!(!message.contains("progress line 18"));
        assert!(message.contains("progress line 19"));
        assert!(message.contains("progress line 29"));
    }

    #[test]
    fn install_error_sanitizes_terminal_controls_from_repository_text() {
        let message = apt_install_error(&failed_output(
            b"repository package \x1b]52;c;secret\x07 failed\nnext line\n",
        ))
        .to_string();
        assert!(
            !message
                .chars()
                .any(|character| character != '\n' && character.is_control())
        );
        assert!(message.contains("repository package ]52;c;secret failed"));
        assert!(message.contains("\nnext line"));
    }
}
