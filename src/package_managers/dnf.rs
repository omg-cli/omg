//! DNF/Fedora package manager backend
//!
//! Reads installed packages directly from the RPM `SQLite` database for
//! fast queries without CLI overhead.
//!
//! ## Architecture
//! 1. Read installed packages from RPM's configured SQLite database
//!    (`rpm -qa` subprocess fallback for BDB/NDB systems)
//! 2. Parse RPM header blobs for metadata extraction
//!
//! ## Known limitation
//!
//! Repository queries and transactions use DNF's configured repository policy.
//! DNF selects upgrades and unneeded packages. A standalone Rust repository
//! index is not implemented yet.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};

use crate::core::{Package, PackageSource, is_root};
use crate::package_managers::PackageManager;
use crate::package_managers::types::{PackageStatus, UpdateInfo, parse_version_or_zero};

mod advisories;
mod catalog;
mod command;
mod history;
mod inventory;
mod observation;
mod repository;
mod rpm;
mod search;
mod transaction;
mod updates;

use advisories::{AdvisoryLookup, InstalledAdvisoryMatch};
#[cfg(test)]
use observation::RpmDatabaseIdentity;
use observation::{FileIdentity, InstalledSnapshot, RpmDatabaseObservation};
use repository::RepositoryQuery;
use rpm::RpmDatabaseSource;
use updates::UPGRADE_QUERY_ARGS;

pub(crate) use repository::{InstalledReasonQuery, InstalledSizeQuery};
pub(crate) use transaction::{DnfCleanup, DnfTransactionPreview, PreparedDnfRemoval};
pub(crate) use updates::ReplacedRpm;

#[cfg(all(test, unix))]
pub(crate) use tests::search_parity_data;

const REQUIRE_ALL_REPOSITORIES: &str = "--setopt=*.skip_if_unavailable=false";

const REPOSITORY_REFRESH_ARGS: [&str; 4] =
    ["--refresh", REQUIRE_ALL_REPOSITORIES, "makecache", "-y"];

/// DNF Package Manager implementation
pub struct DnfPackageManager {
    rpm_database: RpmDatabaseSource,
    /// Complete RPM inventory bound to database/WAL identity and SQLite commits.
    /// Install reasons belong to DNF's separate state and are queried on demand.
    installed_cache: Arc<RwLock<Option<InstalledSnapshot>>>,
}

/// Installed package information from RPM database
#[derive(Debug, Clone)]
struct InstalledPackage {
    name: String,
    version: String,
    release: String,
    architecture: String,
    summary: String,
}

impl InstalledPackage {
    fn identity(&self) -> String {
        if self.architecture.is_empty() {
            self.name.clone()
        } else {
            format!("{}.{}", self.name, self.architecture)
        }
    }

    fn nevra(&self) -> String {
        format!(
            "{}-{}-{}.{}",
            self.name, self.version, self.release, self.architecture
        )
    }

    fn full_nevra(&self) -> String {
        if self.version.contains(':') {
            self.nevra()
        } else {
            format!(
                "{}-0:{}-{}.{}",
                self.name, self.version, self.release, self.architecture
            )
        }
    }

    fn matches_selector(&self, selector: &str) -> bool {
        self.name == selector
            || self.identity() == selector
            || self.nevra() == selector
            || (!self.version.contains(':') && self.full_nevra() == selector)
    }

    fn as_package(&self) -> Package {
        Package {
            name: self.identity(),
            version: parse_version_or_zero(&self.evr()),
            description: self.summary.clone(),
            source: PackageSource::Official,
            installed: true,
        }
    }

    fn evr(&self) -> String {
        format!("{}-{}", self.version, self.release)
    }
}

#[derive(Debug)]
pub(crate) struct InstalledPackageReason {
    pub(crate) identity: String,
    pub(crate) reason: String,
}

#[derive(Debug)]
pub(crate) struct InstalledPackageDetails {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) identity: String,
    pub(crate) reason: String,
}

#[derive(Debug, serde::Deserialize)]
struct NativeTransactionPackage {
    nevra: String,
    action: String,
}

#[derive(Debug)]
pub(crate) struct ReplacementCandidate {
    pub(crate) new_version: String,
    pub(crate) repo: String,
    pub(crate) replaces: Vec<ReplacedRpm>,
}

impl Default for DnfPackageManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DnfPackageManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            rpm_database: RpmDatabaseSource::System,
            installed_cache: Arc::new(RwLock::new(None)),
        }
    }

    /// DNF reports install reasons by package name, while RPM can retain
    /// multiple installed versions of the same name (notably kernels).
    /// Explicit-package APIs are name inventories, so collapse those parallel
    /// versions before returning a listing or count.
    fn explicit_package_names(
        packages: &[InstalledPackage],
        user_installed: Result<HashSet<String>>,
    ) -> Result<Vec<String>> {
        let user_installed = user_installed.context("Could not load DNF install reasons")?;
        Ok(packages
            .iter()
            .map(|package| package.name.as_str())
            .filter(|name| user_installed.contains(*name))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(str::to_owned)
            .collect())
    }

    /// Count installed RPM entries without querying DNF repositories.
    ///
    /// # Errors
    /// Returns an error when the installed RPM inventory cannot be read.
    pub fn installed_count(&self) -> Result<usize> {
        let path = self.rpm_database.sqlite_path()?;
        let (packages, _) = Self::read_rpm_database(path.as_deref(), false)?;
        Ok(packages.len())
    }

    pub(crate) async fn status_with_inventory(
        &self,
        fast: bool,
    ) -> Result<(PackageStatus, Option<[u8; 32]>)> {
        let installed = self.load_installed_packages().await?;
        let inventory_fingerprint = self
            .cache_read()
            .as_ref()
            .filter(|snapshot| Arc::ptr_eq(&snapshot.packages, &installed))
            .map(|snapshot| snapshot.observation.inventory_fingerprint);
        let reasons = Self::current_explicit_package_names(&installed);
        let (explicit, orphans, updates) = if fast {
            (reasons.await?, None, None)
        } else {
            let (explicit, orphans, updates) =
                tokio::try_join!(reasons, Self::orphan_count(), Self::update_count())?;
            (explicit, Some(orphans), Some(updates))
        };
        Ok((
            PackageStatus {
                total: installed.len(),
                explicit: explicit.len(),
                orphans,
                updates,
            },
            inventory_fingerprint,
        ))
    }

    pub(crate) fn is_installed_fast(&self, package: &str) -> Result<bool> {
        Ok(!self.matching_installed_packages(package)?.is_empty())
    }

    fn matching_installed_packages(&self, selector: &str) -> Result<Vec<InstalledPackage>> {
        let path = self.rpm_database.sqlite_path()?;
        if let Some(path) = &path {
            match Self::read_rpm_name_index(path, selector) {
                Ok(packages) if !packages.is_empty() => return Ok(packages),
                Ok(_) => {}
                Err(error) => tracing::debug!("RPM name lookup unavailable: {error:#}"),
            }
        }
        Ok(self
            .load_installed_packages_at(path.as_deref())?
            .iter()
            .filter(|package| package.matches_selector(selector))
            .cloned()
            .collect())
    }

    async fn current_explicit_package_names(packages: &[InstalledPackage]) -> Result<Vec<String>> {
        Self::explicit_package_names(packages, Self::read_user_installed_names().await)
    }

    /// A handle sharing this manager's caches, so blocking workers mutate
    /// the same state as the caller instead of a throwaway copy.
    #[must_use]
    fn cache_handle(&self) -> Self {
        Self {
            rpm_database: self.rpm_database.clone(),
            installed_cache: Arc::clone(&self.installed_cache),
        }
    }
}

impl PackageManager for DnfPackageManager {
    fn installed_catalog_observation(
        &self,
    ) -> Result<Option<Arc<dyn super::InstalledCatalogObservation>>> {
        Ok(Some(self.observe_installed_catalog()?))
    }

    fn observed_package_index(
        &self,
    ) -> Pin<
        Box<dyn Future<Output = Result<Option<super::traits::ObservedPackageIndex>>> + Send + '_>,
    > {
        use super::InstalledCatalogObservation as _;
        Box::pin(async move {
            for _ in 0..3 {
                let (paths, config) =
                    tokio::task::spawn_blocking(Self::search_repository_paths).await??;
                let repos = Self::search_repository_metadata(false).await?;
                let admitted: Vec<_> = repos
                    .iter()
                    .filter(|repo| repo.available_pkgs != 0)
                    .collect();
                if !admitted.is_empty() && !paths.cache_only {
                    // Cache-only repo info can touch metadata. Verify its revision
                    // before observing the read-only index query.
                    let cached = Self::search_repository_metadata(true).await?;
                    if admitted.iter().any(|repo| !cached.contains(repo)) {
                        continue;
                    }
                }
                let refresh_at = if paths.cache_only {
                    None
                } else {
                    catalog::RepositoryMetadata::refresh_at(&repos)?
                };
                let owner = self.cache_handle();
                let observation = tokio::task::spawn_blocking(move || {
                    if config != paths.configuration_stamps()? {
                        return Ok::<_, anyhow::Error>(None);
                    }
                    let rpm = owner.observe_installed_catalog()?;
                    let observation = catalog::PackageCatalog::new(rpm.clone(), paths, refresh_at)?;
                    Ok((observation.configuration_matches(&config)?).then_some((observation, rpm)))
                })
                .await??;
                let Some((observation, rpm)) = observation else {
                    continue;
                };
                let (installed, available) = tokio::try_join!(
                    self.load_observed_packages(rpm),
                    Self::search_cached_repositories(&admitted),
                )?;
                let Some(installed) = installed else {
                    continue;
                };
                let installed = Self::order_installed_search_builds(&installed).await?;
                let packages = Self::search_candidates(installed, available);
                let observation = tokio::task::spawn_blocking(move || {
                    observation
                        .is_current()
                        .map(|current| current.then_some(observation))
                })
                .await??;
                if let Some(observation) = observation {
                    return Ok(Some((
                        packages,
                        Arc::new(observation) as Arc<dyn super::InstalledCatalogObservation>,
                    )));
                }
            }
            anyhow::bail!(
                "Package catalog inputs changed during three package index rebuild attempts"
            )
        })
    }

    fn security_inventory(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<super::types::SecurityPackage>>> + Send + '_>> {
        Box::pin(inventory::read(self.rpm_database.clone()))
    }

    fn sbom_inventory(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<super::types::SbomPackage>>> + Send + '_>> {
        Box::pin(inventory::sbom(self.rpm_database.clone()))
    }

    fn security_audit(
        &self,
    ) -> Option<
        Pin<
            Box<
                dyn Future<Output = Result<crate::core::security::scan::SecurityAuditResult>>
                    + Send
                    + '_,
            >,
        >,
    > {
        Some(Box::pin(async move {
            async {
                let installed = self.security_inventory().await?;
                let (rows, supplemental) =
                    Self::native_advisories(AdvisoryLookup::ArchitectureChanges).await?;
                let affected = Self::affected_installed_packages(
                    rows.iter().map(|(row, _)| row),
                    &installed,
                    InstalledAdvisoryMatch::Exact,
                )
                .await?;
                let possible = Self::affected_installed_packages(
                    supplemental.iter().map(|(row, _)| row),
                    &installed,
                    InstalledAdvisoryMatch::ArchitectureChange,
                )
                .await
                .unwrap_or_else(|error| {
                    tracing::warn!("Could not associate supplemental Fedora advisories: {error:#}");
                    BTreeMap::new()
                });
                let mut after = self.security_inventory().await?;
                let mut before = installed;
                let identity = |package: &super::types::SecurityPackage| {
                    (
                        package.name.clone(),
                        package.version.clone(),
                        package.architecture.clone(),
                    )
                };
                before.sort_by_key(identity);
                after.sort_by_key(identity);
                anyhow::ensure!(
                    before == after,
                    "Installed packages changed during native security audit"
                );
                let mut result = super::dnf_advisory::audit_result(rows)?;
                result.coverage = super::dnf_advisory::installed_coverage(&before, &affected);
                for (_, findings) in &mut result.vulnerabilities {
                    for finding in findings {
                        let native = finding
                            .native_advisory
                            .as_ref()
                            .context("Native advisory evidence missing")?;
                        finding.affected_installed = affected
                            .get(&native.advisory_nevra)
                            .context("Installed advisory identity missing")?
                            .clone();
                    }
                }
                super::dnf_advisory::add_architecture_findings(
                    &mut result,
                    supplemental,
                    &possible,
                )?;
                Ok(result)
            }
            .await
            .context("Failed to query native security advisories")
        }))
    }

    fn name(&self) -> &'static str {
        "dnf"
    }

    fn transact_with_history<'a>(
        &'a self,
        kind: crate::core::history::TransactionType,
        packages: &'a [String],
        history: Option<&'a crate::core::history::HistoryManager>,
    ) -> Option<Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>> {
        use crate::core::history::TransactionType;
        let action = match kind {
            TransactionType::Install => "install",
            TransactionType::Remove => "remove",
            TransactionType::Update => "upgrade",
            TransactionType::Sync => return None,
        };
        Some(Box::pin(async move {
            anyhow::ensure!(
                kind != TransactionType::Update || packages.is_empty(),
                "System updates do not accept package operands"
            );
            if kind == TransactionType::Install {
                Self::validate_install_selectors(packages)?;
            } else {
                Self::validate_package_selectors(packages)?;
            }
            let mut args = vec![action.to_owned(), "-y".to_owned()];
            args.extend_from_slice(packages);
            self.recorded_mutation(kind, args, history)
                .await
                .map(|_| ())
        }))
    }

    fn transact_cached_update_with_history<'a>(
        &'a self,
        history: Option<&'a crate::core::history::HistoryManager>,
    ) -> Option<Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>> {
        Some(Box::pin(async move {
            self.update_with_history(true, history).await.map(|_| ())
        }))
    }

    fn search(
        &self,
        query: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        self.search_with_progress(query, true)
    }

    fn search_quietly(
        &self,
        query: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        self.search_with_progress(query, false)
    }

    fn package_index(&self) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        Box::pin(async move {
            let installed = self.load_installed_packages().await?;
            let (installed, available) = tokio::try_join!(
                Self::order_installed_search_builds(&installed),
                Self::available_packages()
            )?;
            Ok(Self::search_candidates(installed, available))
        })
    }

    fn install(
        &self,
        packages: &[String],
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        let packages = packages.to_vec();
        Box::pin(async move {
            Self::validate_install_selectors(&packages)?;

            let mut args = vec!["install".to_owned(), "-y".to_owned()];
            args.extend(packages);
            self.execute_dnf(args).await
        })
    }

    fn remove(&self, packages: &[String]) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        let packages = packages.to_vec();
        Box::pin(async move {
            Self::validate_package_selectors(&packages)?;

            let mut args = vec!["remove".to_owned(), "-y".to_owned()];
            args.extend(packages);
            self.execute_dnf(args).await
        })
    }

    fn removal_plan<'a>(
        &'a self,
        packages: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<super::types::RemovalPackage>>> + Send + 'a>> {
        Box::pin(Self::simulate_removal(packages))
    }

    fn update(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(self.execute_dnf(vec!["upgrade".to_owned(), "-y".to_owned()]))
    }

    fn sync(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            // Force fresh repository metadata in the caller's cache before
            // list_updates() reads it with --cacheonly. A root-only refresh
            // leaves an unprivileged caller's existing cache stale.
            self.invalidate_installed_cache();

            tokio::task::spawn_blocking({
                let manager = self.cache_handle();
                move || manager.run_dnf(&REPOSITORY_REFRESH_ARGS)
            })
            .await??;

            if !is_root() {
                crate::core::privilege::run_privileged_program("dnf", &REPOSITORY_REFRESH_ARGS)
                    .await?;
            }
            Ok(())
        })
    }

    fn info(
        &self,
        package: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Package>>> + Send + '_>> {
        let package = package.to_string();
        Box::pin(async move {
            Self::validate_query_selector(&package)?;
            let manager = self.cache_handle();
            let selector = package.clone();
            let matches =
                tokio::task::spawn_blocking(move || manager.matching_installed_packages(&selector))
                    .await??;
            if let Some(pkg) =
                Self::select_installed_build(&package, matches, InstalledPackage::full_nevra)?
            {
                return Ok(Some(Package {
                    name: pkg.identity(),
                    version: parse_version_or_zero(&format!("{}-{}", pkg.version, pkg.release)),
                    description: pkg.summary,
                    source: PackageSource::Official,
                    installed: true,
                }));
            }

            Self::available_info(&package).await
        })
    }

    fn list_installed(&self) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        Box::pin(async move {
            let installed = self.load_installed_packages().await?;

            Ok(installed.iter().map(InstalledPackage::as_package).collect())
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
            self.status_with_inventory(fast)
                .await
                .map(|(status, _)| status)
        })
    }

    fn list_explicit(&self) -> Pin<Box<dyn Future<Output = Result<Vec<String>>> + Send + '_>> {
        Box::pin(async {
            let mut names: Vec<_> = Self::read_user_installed_names()
                .await
                .context("Could not load DNF install reasons")?
                .into_iter()
                .collect();
            names.sort_unstable();
            Ok(names)
        })
    }

    fn list_updates(&self) -> Pin<Box<dyn Future<Output = Result<Vec<UpdateInfo>>> + Send + '_>> {
        Box::pin(async move {
            // list honors repository priority. JSON for list requires DNF5 5.4.
            let (installed, upgrades) = tokio::try_join!(
                Self::repository_output(RepositoryQuery::Installed),
                Self::update_listing(&UPGRADE_QUERY_ARGS)
            )?;
            Self::match_updates(
                &Self::parse_versioned_packages(&installed)?,
                &Self::parse_package_listing(&upgrades, "Available upgrades")?,
            )
            .await
        })
    }

    fn is_installed(
        &self,
        package: &str,
    ) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + '_>> {
        let package = package.to_string();
        let manager = self.cache_handle();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || manager.is_installed_fast(&package)).await?
        })
    }
}

#[test]
fn ordinary_rpm_inventory_preserves_epoch() {
    let package =
        DnfPackageManager::parse_rpm_qa_line(b"example\t1.0\t1.fc44\t2\tx86_64\tsummary").unwrap();
    assert_eq!(package.version, "2:1.0");
}

#[cfg(test)]
mod tests;
