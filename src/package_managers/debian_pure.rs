//! Pure-Rust Debian package query backend.
//!
//! Package queries read `/var/lib/dpkg/status` and `/var/lib/apt/lists/*_Packages`
//! through [`crate::package_managers::debian_db`] without `libapt-pkg`. List
//! refreshes delegate to `apt-get update`, and all package mutations require
//! the native APT backend (`src/package_managers/apt.rs`).
//!
//! ## Update-detection scope
//!
//! Pure-mode update detection compares installed package versions against
//! repository `Packages` entries using Debian Policy §5.6.12 version ordering
//! and architecture matching (`name:arch` / `all`). Because it does not invoke
//! `libapt-pkg`'s policy solver, it does **not** evaluate:
//! - `dpkg` package holds (`Status: hold`),
//! - APT pin priorities (`/etc/apt/preferences*`), or
//! - phased update rollouts (`Phased-Update-Percentage`).
//!
//! Full hold, pinning, and phased-update semantics require the native `apt`
//! backend.

use std::future::Future;
use std::pin::Pin;

use anyhow::{Context, Result};

use crate::core::Package;
use crate::package_managers::PackageManager;
use crate::package_managers::debian_db;
use crate::package_managers::types::{PackageStatus, UpdateInfo};

#[derive(Debug, Default)]
pub struct PureDebianPackageManager;

/// Publish authenticated package lists through APT's native trust engine.
async fn update_apt_lists(program: &str, needs_elevation: bool) -> Result<()> {
    if needs_elevation {
        return crate::core::privilege::run_privileged_program(program, &["update"]).await;
    }
    run_apt_update(crate::core::privilege::system_command(program)?).await
}

async fn run_apt_update(command: std::process::Command) -> Result<()> {
    let status = tokio::process::Command::from(command)
        .arg("update")
        .status()
        .await
        .context("Failed to run apt-get update")?;
    anyhow::ensure!(status.success(), "apt-get update failed with {status}");
    Ok(())
}

impl PureDebianPackageManager {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

const PURE_DEBIAN_MUTATION_UNSUPPORTED: &str = "Pure Debian mutations are unsupported: use the native APT backend; the user cache is not installation authority";

impl PackageManager for PureDebianPackageManager {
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
        "apt-pure"
    }

    fn search(
        &self,
        query: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        let query = query.to_string();
        Box::pin(async move {
            // Index/mmap loading performs disk I/O; keep it off the executor.
            tokio::task::spawn_blocking(move || debian_db::search_fast(&query))
                .await
                .context("Debian search task failed")?
        })
    }

    fn install(
        &self,
        _packages: &[String],
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async { anyhow::bail!("{PURE_DEBIAN_MUTATION_UNSUPPORTED}") })
    }

    fn remove(
        &self,
        _packages: &[String],
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async { anyhow::bail!("{PURE_DEBIAN_MUTATION_UNSUPPORTED}") })
    }

    fn update(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async { anyhow::bail!("{PURE_DEBIAN_MUTATION_UNSUPPORTED}") })
    }

    fn sync(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move { update_apt_lists("apt-get", !crate::core::is_root()).await })
    }

    fn info(
        &self,
        package: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Package>>> + Send + '_>> {
        let package = package.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || debian_db::get_info_fast(&package))
                .await
                .context("Debian info task failed")?
        })
    }

    fn list_installed(&self) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        Box::pin(async move {
            let installed = tokio::task::spawn_blocking(debian_db::list_installed_fast)
                .await
                .context("Debian list_installed task failed")??;
            Ok(installed
                .into_iter()
                .map(debian_db::DpkgPackageEntry::into_package)
                .collect())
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
            let fast_counts = tokio::task::spawn_blocking(debian_db::get_counts_fast)
                .await
                .unwrap_or_else(|error| {
                    tracing::warn!("Debian status task failed: {error}");
                    Err(anyhow::anyhow!("Debian status task failed: {error}"))
                });
            tokio::task::spawn_blocking(move || {
                debian_db::resolve_status_counts(fast, &fast_counts, accurate_status_counts)
            })
            .await
            .context("Debian status task failed")?
        })
    }

    fn list_explicit(&self) -> Pin<Box<dyn Future<Output = Result<Vec<String>>> + Send + '_>> {
        Box::pin(async move {
            tokio::task::spawn_blocking(debian_db::list_explicit_fast)
                .await
                .context("Debian list_explicit task failed")?
        })
    }

    fn list_updates(&self) -> Pin<Box<dyn Future<Output = Result<Vec<UpdateInfo>>> + Send + '_>> {
        Box::pin(async move {
            // Index/mmap loading plus rayon comparisons are blocking work;
            // run the whole computation on the blocking pool.
            tokio::task::spawn_blocking(compute_updates)
                .await
                .context("Debian list_updates task failed")?
        })
    }

    fn is_installed(
        &self,
        package: &str,
    ) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + '_>> {
        let package = package.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || debian_db::is_installed_fast(&package))
                .await
                .context("Debian is_installed task failed")?
        })
    }
}

/// Accurate status counts with real orphan and update numbers. The fast path
/// (`debian_db::get_counts_fast`) omits both rather than reporting fake zeros;
/// this is the fallback [`debian_db::resolve_status_counts`] uses when callers
/// ask for accurate values.
pub(crate) fn accurate_status_counts() -> Result<(usize, usize, usize, usize)> {
    let installed = debian_db::list_installed_fast()?;
    let total = installed.len();
    let explicit = installed.iter().filter(|p| p.is_explicit).count();
    let orphans = debian_db::list_orphans_fast()?.len();
    let updates = updates_for_installed(&installed)?.len();
    Ok((total, explicit, orphans, updates))
}

/// Build an architecture-qualified installed-version lookup table keyed by
/// borrowed `(name, arch)` slices so repository scans perform zero heap
/// allocations per row.
fn build_installed_map(
    installed: &[debian_db::DpkgPackageEntry],
) -> ahash::AHashMap<(&str, &str), &str> {
    let mut map = ahash::AHashMap::with_capacity(installed.len());
    for pkg in installed {
        map.insert(
            (pkg.name.as_str(), pkg.architecture.as_str()),
            pkg.version.as_str(),
        );
    }
    map
}

/// Packages with an available version newer than the installed one according
/// to Debian Policy §5.6.12 ordering.
///
/// Uses the zero-copy mmap index when loaded, falling back to the full
/// in-memory index; mmap failures are logged instead of silently swallowed.
/// Pure mode does not apply dpkg holds, APT pin priorities, or phased update
/// percentages (see module documentation).
fn compute_updates() -> Result<Vec<UpdateInfo>> {
    updates_for_installed(&debian_db::list_installed_fast()?)
}

fn updates_for_installed(installed: &[debian_db::DpkgPackageEntry]) -> Result<Vec<UpdateInfo>> {
    use rayon::prelude::*;

    if installed.is_empty() {
        return Ok(Vec::new());
    }

    let installed_map = build_installed_map(installed);

    if debian_db::ensure_mmap_loaded() {
        match debian_db::get_updates_from_mmap(&installed_map) {
            Ok(updates) => return Ok(update_info(updates)),
            Err(error) => {
                tracing::warn!(
                    "mmap update comparison failed, falling back to full index: {error}"
                );
            }
        }
    }

    debian_db::ensure_index_loaded()?;
    let index_pkgs = debian_db::get_detailed_packages()?;
    let host_arch = debian_db::debian_arch();

    // Parallel version comparisons using Debian Policy §5.6.12 ordering.
    // Exact string equality short-circuits unchanged packages without parsing.
    let candidates: Vec<_> = index_pkgs
        .par_iter()
        .filter_map(|pkg| {
            let installed_ver = debian_db::db::installed_version_for_arch(
                &installed_map,
                &pkg.name,
                &pkg.architecture,
                host_arch,
            )?;
            if pkg.version == installed_ver {
                return None;
            }
            (crate::package_managers::types::compare_deb_versions(&pkg.version, installed_ver)
                == std::cmp::Ordering::Greater)
                .then(|| {
                    (
                        debian_db::DpkgPackageEntry::selector(pkg.name.clone(), &pkg.architecture),
                        installed_ver.to_string(),
                        pkg.version.clone(),
                    )
                })
        })
        .collect();

    Ok(update_info(debian_db::db::best_update_versions(candidates)))
}

#[cfg(all(test, unix))]
fn updates_from_slices(
    installed: &[debian_db::DpkgPackageEntry],
    available: &[debian_db::DebianPackage],
    host_arch: &str,
) -> Vec<UpdateInfo> {
    if installed.is_empty() {
        return Vec::new();
    }
    let installed_map = build_installed_map(installed);
    let candidates = available.iter().filter_map(|pkg| {
        let installed_ver = debian_db::db::installed_version_for_arch(
            &installed_map,
            &pkg.name,
            &pkg.architecture,
            host_arch,
        )?;
        if pkg.version == installed_ver {
            return None;
        }
        (crate::package_managers::types::compare_deb_versions(&pkg.version, installed_ver)
            == std::cmp::Ordering::Greater)
            .then(|| {
                let name = if !pkg.architecture.is_empty()
                    && pkg.architecture != host_arch
                    && pkg.architecture != "all"
                {
                    format!("{}:{}", pkg.name, pkg.architecture)
                } else {
                    pkg.name.clone()
                };
                (name, installed_ver.to_string(), pkg.version.clone())
            })
    });
    update_info(debian_db::db::best_update_versions(candidates))
}

fn update_info(updates: Vec<(String, String, String)>) -> Vec<UpdateInfo> {
    updates
        .into_iter()
        .map(|(name, old_version, new_version)| UpdateInfo {
            architecture: None,
            name,
            old_version,
            new_version,
            repo: "official".to_string(),
        })
        .collect()
}

#[cfg(all(test, unix))]
mod tests {
    use super::{PureDebianPackageManager, run_apt_update, update_apt_lists};
    use crate::package_managers::PackageManager;
    use std::os::unix::fs::PermissionsExt;

    fn fake_apt_script(body: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let directory = tempfile::tempdir().expect("temporary fake apt directory");
        let program = directory.path().join("apt-get");
        std::fs::write(&program, format!("#!/bin/sh\n{body}\n")).expect("write fake apt-get");
        let mut permissions = std::fs::metadata(&program)
            .expect("fake apt metadata")
            .permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(&program, permissions).expect("make fake apt executable");
        (directory, program)
    }

    #[tokio::test]
    async fn pure_backend_rejects_package_mutations() {
        let manager = PureDebianPackageManager::new();
        let packages = [String::from("omg-fixture")];
        for result in [
            manager.install(&packages).await,
            manager.remove(&packages).await,
            manager.update().await,
        ] {
            let error = result.expect_err("mutations require native APT");
            assert!(error.to_string().contains("use the native APT backend"));
        }
    }

    #[tokio::test]
    async fn native_sync_executes_exact_apt_update_command() {
        let (_directory, program) = fake_apt_script(
            "printf '%s\n' \"$#\" \"$@\" >> \"$0.invocations\"\n[ \"$#\" -eq 1 ] && [ \"$1\" = update ]",
        );
        let invocations = program.with_extension("invocations");
        std::fs::write(&invocations, []).expect("initialize private apt invocation record");

        run_apt_update(std::process::Command::new(&program))
            .await
            .expect("apt update command must succeed");

        assert_eq!(
            std::fs::read(&invocations).expect("read apt invocation record"),
            b"1\nupdate\n",
            "apt must run exactly once with the sole argument update",
        );
    }

    #[tokio::test]
    async fn native_sync_propagates_apt_failure() {
        let (_directory, program) = fake_apt_script("exit 23");

        let error = run_apt_update(std::process::Command::new(&program))
            .await
            .expect_err("apt failure must fail sync");
        let chain = format!("{error:#}");
        assert!(
            chain.contains("exit status: 23"),
            "unexpected apt failure: {chain}"
        );
    }

    #[tokio::test]
    async fn native_sync_checks_bare_and_absolute_paths_before_spawn() {
        let directory = tempfile::tempdir().expect("private APT fixture");
        let missing = directory.path().join("apt-get");
        for program in [
            "omg-nonexistent-apt-get-test",
            missing.to_str().expect("UTF-8 path"),
        ] {
            let error = update_apt_lists(program, false)
                .await
                .expect_err("missing executable must fail trusted path resolution");
            assert_eq!(
                error.to_string(),
                format!("No root-controlled system executable found for {program}")
            );
        }
    }

    #[test]
    fn pure_update_reporting_preserves_multiarch_selectors_without_collisions() {
        let installed = vec![
            crate::package_managers::debian_db::DpkgPackageEntry {
                name: "libssl3".into(),
                version: "3.0.10-1".into(),
                description: String::new(),
                architecture: "amd64".into(),
                is_explicit: true,
            },
            crate::package_managers::debian_db::DpkgPackageEntry {
                name: "libssl3".into(),
                version: "3.0.9-1".into(),
                description: String::new(),
                architecture: "i386".into(),
                is_explicit: false,
            },
            crate::package_managers::debian_db::DpkgPackageEntry {
                name: "ca-certificates".into(),
                version: "20240203".into(),
                description: String::new(),
                architecture: "all".into(),
                is_explicit: true,
            },
        ];
        let pkg = |name: &str, arch: &str, version: &str| {
            crate::package_managers::debian_db::DebianPackage {
                name: name.into(),
                version: version.into(),
                description: String::new(),
                section: String::new(),
                priority: String::new(),
                installed_size: 0,
                maintainer: String::new(),
                architecture: arch.into(),
                depends: vec![],
                filename: String::new(),
                size: 0,
                sha256: String::new(),
                homepage: String::new(),
                component: "main".into(),
                suite: "stable".into(),
                source_key: "fixture".into(),
            }
        };
        let available = vec![
            pkg("libssl3", "amd64", "3.0.11-1"),
            pkg("libssl3", "i386", "3.0.12-1"),
            // Uninstalled arm64 candidate must not match amd64 or i386.
            pkg("libssl3", "arm64", "9.9.9-1"),
            pkg("ca-certificates", "all", "20250419"),
        ];

        let updates = super::updates_from_slices(&installed, &available, "amd64");
        let summary: Vec<_> = updates
            .iter()
            .map(|u| {
                (
                    u.name.as_str(),
                    u.old_version.as_str(),
                    u.new_version.as_str(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                ("ca-certificates", "20240203", "20250419"),
                ("libssl3", "3.0.10-1", "3.0.11-1"),
                ("libssl3:i386", "3.0.9-1", "3.0.12-1"),
            ]
        );
    }
}
