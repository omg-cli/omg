//! Debian/Ubuntu package manager backend
//!
//! This module provides full Debian/Ubuntu support using `rust-apt` FFI bindings.
//! It requires `libapt-pkg-dev` to be installed on the system.

mod candidates;
mod evidence;
mod history;
pub(crate) mod preflight;
mod status;

pub(crate) use candidates::{candidate_index_packages, is_qualified_query};
use candidates::{candidate_packages_for_names, sync_to_packages};
pub use candidates::{get_sync_pkg_info, get_sync_pkg_info_for_version, search_sync};
pub use status::{
    get_system_status, list_all_package_names, list_explicit, list_installed_fast, list_updates,
};

use evidence::apt_transaction_evidence;
use preflight::plan_apt_install;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard};

use anyhow::{Context, Result, anyhow};

use crate::core::is_root;
use crate::core::{Package, PackageSource};
use crate::package_managers::types::{
    LocalPackage, PackageStatus, RemovalPackage, parse_version_or_zero,
};

// Import rust-apt for full package management
use rust_apt::Cache;
use rust_apt::cache::{PackageSort, Upgrade};
use rust_apt::progress::{AcquireProgress, InstallProgress};

// libapt uses process-global configuration and is not thread-safe. A cache
// created on a blocking worker must retain this lease through its final use
// AND destruction; locking only Cache::new still permits concurrent FFI.
static APT_CACHE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Default)]
pub struct AptPackageManager;

fn is_binary_name(name: &str) -> bool {
    name.as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'+' | b'-' | b'.')
        })
}

impl AptPackageManager {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    pub(crate) fn validate_query_selector(name: &str) -> Result<()> {
        if !is_qualified_query(name) {
            crate::core::security::validate_package_name(name)?;
        }
        Ok(())
    }

    /// Accept concrete Debian package identities, without install pins,
    /// release selectors or architecture aliases.
    pub fn validate_removal_selectors(packages: &[String]) -> Result<()> {
        anyhow::ensure!(!packages.is_empty(), "No packages specified");
        crate::core::security::validate_debian_package_specs(packages)
            .context("Invalid package name for APT removal")?;
        for selector in packages {
            let (name, arch) = selector
                .split_once(':')
                .map_or((selector.as_str(), None), |(name, arch)| (name, Some(arch)));
            anyhow::ensure!(
                !selector.contains('=')
                    && !matches!(arch, Some("any" | "native"))
                    && is_binary_name(name),
                "Invalid package name for APT removal. Use a package name or name:architecture"
            );
        }
        Ok(())
    }

    async fn execute_removal(packages: &[String], plan: Vec<RemovalPackage>) -> Result<()> {
        if !is_root() {
            let mut args = vec!["remove", "-y", "--"];
            args.extend(packages.iter().map(String::as_str));
            return crate::core::privilege::run_privileged_program("apt-get", &args).await;
        }

        let packages = packages.to_vec();
        tokio::task::spawn_blocking(move || {
            remove_blocking(&packages, RemovalMode::Requested(plan))
        })
        .await
        .context("APT remove task failed")?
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

    fn transact_with_history<'a>(
        &'a self,
        kind: crate::core::history::TransactionType,
        packages: &'a [String],
        history: Option<&'a crate::core::history::HistoryManager>,
    ) -> Option<Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>> {
        if kind != crate::core::history::TransactionType::Remove {
            return None;
        }
        Some(Box::pin(self.remove_with_history(packages, None, history?)))
    }

    fn search(
        &self,
        query: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        let query = query.to_string();
        Box::pin(async move {
            // The index returns bare package names and can fall back to a
            // different architecture. Ask APT for the exact sibling instead.
            if is_qualified_query(&query) {
                return tokio::task::spawn_blocking(move || {
                    search_sync(&query).map(sync_to_packages)
                })
                .await
                .context("APT architecture lookup failed")?;
            }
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
                let args = elevated_install_args(&packages)?;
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
            let plan = self.removal_plan(&packages).await?;
            Self::execute_removal(&packages, plan).await
        })
    }

    fn removal_plan<'a>(
        &'a self,
        packages: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<super::types::RemovalPackage>>> + Send + 'a>> {
        let packages = packages.to_vec();
        Box::pin(async move {
            Self::validate_removal_selectors(&packages)?;
            tokio::task::spawn_blocking(move || {
                let (_apt_guard, cache) = open_cache_inner(&[], false)?;
                let plan = plan_removal_in_cache(&cache, &packages)?;
                verify_requested_removals(&packages, &plan)?;
                Ok(plan)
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
        Box::pin(async move { AptPackageManager::new().sync_databases().await })
    }

    fn info(
        &self,
        package: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Package>>> + Send + '_>> {
        let package = package.to_string();
        Box::pin(async move {
            Self::validate_query_selector(&package)?;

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
            // Try fast path first
            if let Ok(installed) =
                tokio::task::spawn_blocking(super::debian_db::list_installed_fast)
                    .await
                    .context("Debian list_installed task failed")?
            {
                return Ok(installed
                    .into_iter()
                    .map(|p| Package {
                        name: p.name,
                        // debian_db entries carry raw version strings; the
                        // cross-backend Package expects the parsed type.
                        version: parse_version_or_zero(&p.version),
                        description: p.description,
                        source: PackageSource::Official,
                        installed: true,
                    })
                    .collect());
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
            // A complete status always needs libapt. Avoid a second full
            // status-file scan whose counts would be discarded.
            if !fast {
                return tokio::task::spawn_blocking(get_system_status)
                    .await
                    .context("APT status task failed")?
                    .map(PackageStatus::from);
            }
            let fast_counts = tokio::task::spawn_blocking(super::debian_db::get_counts_fast)
                .await
                .unwrap_or_else(|error| {
                    tracing::warn!("Debian status task failed: {error}");
                    Err(anyhow::anyhow!("Debian status task panicked"))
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
            if let Ok(explicit) = tokio::task::spawn_blocking(super::debian_db::list_explicit_fast)
                .await
                .context("Debian list_explicit task failed")?
            {
                return Ok(explicit);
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
            tokio::task::spawn_blocking(move || {
                if is_qualified_query(&package) {
                    let (_guard, cache) = open_cache_inner(&[], false)?;
                    return Ok(cache.get(&package).is_some_and(|pkg| pkg.is_installed()));
                }
                super::debian_db::is_installed_fast(&package)
            })
            .await
            .context("Debian is_installed task failed")?
        })
    }
}

/// Auto-installed packages that no longer have dependents
/// (`apt-get autoremove` candidates).
pub fn list_orphans() -> Result<Vec<String>> {
    let (_apt_guard, cache) = open_cache_inner(&[], false)?;
    Ok(orphan_selectors(&cache))
}

fn orphan_selectors(cache: &Cache) -> Vec<String> {
    // A bare name resolves to the native sibling when the cache is reopened
    // for removal and verification. Keep the exact architecture for both.
    cache
        .packages(&PackageSort::default())
        .filter(rust_apt::Package::is_auto_removable)
        .map(|package| package.fullname(false))
        .collect()
}

/// Remove all auto-removable orphan packages through the normal APT elevation path.
///
/// Returns the count only after a fresh native APT cache confirms that every
/// selected package is absent.
pub async fn remove_orphans() -> Result<usize> {
    let orphans = tokio::task::spawn_blocking(list_orphans)
        .await
        .context("APT orphan listing task failed")??;
    if orphans.is_empty() {
        return Ok(0);
    }
    if is_root() {
        let selected = orphans.clone();
        tokio::task::spawn_blocking(move || remove_blocking(&selected, RemovalMode::Orphans))
            .await
            .context("APT orphan removal task failed")??;
    } else {
        // Use the same locked, architecture-preserving cleanup path as the CLI.
        crate::core::privilege::run_privileged_child(&["clean", "--orphans", "--yes"]).await?;
    }

    tokio::task::spawn_blocking(move || {
        let (_apt_guard, cache) = open_cache(&[])?;
        for name in &orphans {
            anyhow::ensure!(
                !cache
                    .get(name)
                    .is_some_and(|package| package.is_installed()),
                "APT reported success but orphan remained installed: {name}"
            );
        }
        Ok(orphans.len())
    })
    .await
    .context("APT orphan verification task failed")?
}

fn open_cache(local_files: &[String]) -> Result<(MutexGuard<'static, ()>, Cache)> {
    open_cache_inner(local_files, true)
}

// Both callers hold APT_CACHE_LOCK. Native transactions also hold apt_lock.
fn load_apt_cache(files: &[&str]) -> Result<Cache> {
    let status = rust_apt::config::Config::new().file("Dir::State::status", "/var/lib/dpkg/status");
    super::debian_db::db::with_stable_dpkg_status(std::path::Path::new(&status), || {
        Cache::new(files).map_err(|error| anyhow!("APT cache error: {error:?}"))
    })
}

fn open_cache_inner(
    local_files: &[String],
    repair_fetch_dirs: bool,
) -> Result<(MutexGuard<'static, ()>, Cache)> {
    let guard = APT_CACHE_LOCK
        .lock()
        .map_err(|_| anyhow!("APT cache lock poisoned; restart OMG before accessing libapt"))?;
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

fn elevated_install_args(packages: &[String]) -> Result<Vec<&str>> {
    // The sudo helper reserves a final history marker even after "--".
    // A caller-supplied operand must never be interpreted as that marker.
    anyhow::ensure!(
        !packages
            .iter()
            .any(|name| name == crate::core::privilege::FLOW_PARENT_RECORDS),
        "Reserved internal marker is not an APT package name"
    );
    let mut args = vec!["install"];
    if packages
        .iter()
        .any(|name| crate::core::security::is_local_debian_package_file(name))
    {
        args.push("--allow-local-file");
    }
    args.extend(["-y", "--"]);
    args.extend(packages.iter().map(String::as_str));
    Ok(args)
}

fn install_blocking(packages: &[String]) -> Result<()> {
    crate::core::security::audit::record_operation("install_blocking", packages, "attempt")?;
    let result = install_blocking_inner(packages);
    crate::core::security::audit::record_operation(
        "install_blocking",
        packages,
        if result.is_ok() {
            "succeeded"
        } else {
            "failed"
        },
    )?;
    result
}

fn install_blocking_inner(packages: &[String]) -> Result<()> {
    crate::core::security::policy::require_native_plan_support("APT")?;
    if !packages
        .iter()
        .any(|target| crate::core::security::is_local_debian_package_file(target))
    {
        let (_apt_guard, _native_lock, cache) = open_transaction_cache()?;
        plan_apt_install(&cache, packages)?;
        review_apt_transaction(&cache, "install", packages)?;
        return cache
            .commit(&mut AcquireProgress::apt(), &mut InstallProgress::apt())
            .map_err(|error| anyhow!("APT install error: {error:?}"));
    }
    let staged = crate::core::security::artifact::StagedInputs::prepare(packages)?;
    let packages = staged.targets.as_slice();
    let snapshots = packages
        .iter()
        .filter(|target| crate::core::security::is_local_debian_package_file(target))
        .map(|target| {
            crate::core::security::artifact::ArchiveSnapshot::capture(std::path::Path::new(target))
        })
        .collect::<Result<Vec<_>>>()?;
    let context = serde_json::to_string(&(
        "omg-native-apt-local-v1",
        packages,
        snapshots
            .iter()
            .map(crate::core::security::artifact::ArchiveSnapshot::handoff)
            .collect::<Vec<_>>(),
    ))?;
    let subjects = vec![super::types::SecurityPackage {
        origin: super::types::SecurityOrigin::LocalArchive,
        name: "APT local archive transaction".into(),
        version: "unresolved native solver transaction".into(),
        advisory_source: None,
        architecture: None,
        description: String::new(),
        licenses: Vec::new(),
    }];
    let scanner = crate::core::security::VulnerabilityScanner::new();
    let gaps = vec!["Local Debian archives are sealed, but apt-get's complete proposed dependency versions and artifact identities are not established by this integration. Complete CVE/disclosed-zero-day coverage is unknown. https://manpages.debian.org/apt-get".into()];
    let review =
        crate::core::security::package_review::review(&subjects, &context, &gaps, &scanner)?;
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

/// Build the install-failure error, preserving apt's own diagnosis.
/// Pure (no I/O) so the Debian failure path is unit-testable without apt.
fn apt_install_error(output: &std::process::Output) -> anyhow::Error {
    const MAX_TAIL_LINES: usize = 12;
    let code = output.status.code().unwrap_or(1);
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
    anyhow!(
        "apt-get failed to install Debian packages with exit code {code}; apt reported:\n{tail}"
    )
}

enum RemovalMode {
    Requested(Vec<RemovalPackage>),
    Orphans,
}

fn remove_blocking(packages: &[String], mode: RemovalMode) -> Result<()> {
    crate::core::security::audit::record_operation("remove_blocking", packages, "attempt")?;
    let result = remove_blocking_inner(packages, mode);
    crate::core::security::audit::record_operation(
        "remove_blocking",
        packages,
        if result.is_ok() {
            "succeeded"
        } else {
            "failed"
        },
    )?;
    result
}

fn remove_blocking_inner(packages: &[String], mode: RemovalMode) -> Result<()> {
    let (_apt_guard, _native_lock, cache) = open_transaction_cache()?;
    match mode {
        RemovalMode::Requested(expected) => {
            verify_removal_plan(&expected, &plan_removal_in_cache(&cache, packages)?)?;
        }
        RemovalMode::Orphans => plan_orphan_removal(&cache, packages)?,
    }

    let mut acquire_progress = AcquireProgress::apt();
    let mut install_progress = InstallProgress::apt();
    cache
        .commit(&mut acquire_progress, &mut install_progress)
        .map_err(|e| anyhow!("APT commit error: {e:?}"))?;

    Ok(())
}

fn plan_orphan_removal(cache: &Cache, selected: &[String]) -> Result<()> {
    // Revalidate while holding the native lock. A newly installed dependent
    // can make a package necessary between listing and starting the commit.
    let expected: std::collections::BTreeSet<_> = selected.iter().cloned().collect();
    for name in selected {
        anyhow::ensure!(
            cache
                .get(name)
                .is_some_and(|package| package.is_auto_removable()),
            "Orphan status changed for {name}. Run the cleanup preview again."
        );
    }
    plan_removal_in_cache(cache, selected)?;
    let planned: std::collections::BTreeSet<_> = cache
        .get_changes(true)
        .map(|package| package.fullname(false))
        .collect();
    anyhow::ensure!(
        planned == expected,
        "APT cleanup would remove packages outside the selected orphan set"
    );
    Ok(())
}

fn verify_removal_plan(reviewed: &[RemovalPackage], current: &[RemovalPackage]) -> Result<()> {
    anyhow::ensure!(
        reviewed == current,
        "APT removal plan changed. Review the removal preview again."
    );
    Ok(())
}

fn verify_requested_removals(packages: &[String], plan: &[RemovalPackage]) -> Result<()> {
    // APT may treat :all as the native architecture. Compare the installed
    // build, including architecture, before handing a selector to apt-get.
    for selector in packages {
        anyhow::ensure!(
            plan.iter().any(|row| row.name == *selector
                || row
                    .name
                    .split_once(':')
                    .is_some_and(|(name, _)| name == selector)),
            "APT did not select the requested installed package: {selector}"
        );
    }
    Ok(())
}

fn plan_removal_in_cache(cache: &Cache, packages: &[String]) -> Result<Vec<RemovalPackage>> {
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

    let mut plan = cache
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
            Ok(RemovalPackage {
                // Preserve the installed architecture even for native and
                // architecture-independent packages in removal evidence.
                name: format!("{}:{}", pkg.name(), installed.arch()),
                version: installed.version().to_owned(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    // libapt sorts by package name, which can tie for multiarch siblings.
    plan.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    Ok(plan)
}

fn update_blocking() -> Result<()> {
    crate::core::security::audit::record_operation("update_blocking", &[], "attempt")?;
    let result = update_blocking_inner();
    crate::core::security::audit::record_operation(
        "update_blocking",
        &[],
        if result.is_ok() {
            "succeeded"
        } else {
            "failed"
        },
    )?;
    result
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

    let mut acquire_progress = AcquireProgress::apt();
    let mut install_progress = InstallProgress::apt();
    cache
        .commit(&mut acquire_progress, &mut install_progress)
        .map_err(|e| anyhow!("APT commit error: {e:?}"))?;

    Ok(())
}

struct NativeAptLock;

impl Drop for NativeAptLock {
    fn drop(&mut self) {
        rust_apt::util::apt_unlock();
    }
}

fn open_transaction_cache() -> Result<(MutexGuard<'static, ()>, NativeAptLock, Cache)> {
    let guard = APT_CACHE_LOCK
        .lock()
        .map_err(|_| anyhow!("APT cache lock poisoned"))?;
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

fn sync_databases_blocking() -> Result<()> {
    let (_apt_guard, cache) = open_cache(&[])?;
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
        name: pkg.name().to_string(),
        version: parse_version_or_zero(&version),
        description: summary,
        install_size: pkg.installed().map_or(0, |version| {
            i64::try_from(version.installed_size()).unwrap_or(i64::MAX)
        }),
        reason,
        licenses: Vec::new(),
    }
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
mod tests;
