//! Direct ALPM (Arch Linux Package Manager) integration.
//!
//! Reads package-info through the Rust ALPM database parsers. Other queries
//! use cached native handles; sync metadata receives fresh native signature checks.

use alpm::{Alpm, PackageReason};
use anyhow::{Context, Result};

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::core::paths;
use crate::package_managers::pacman_db;
use crate::package_managers::types::{
    LocalPackage, PackageInfo, SyncPackage, contains_ignore_case, is_orphan_package, parse_version,
};

static CACHE_EPOCH: AtomicU64 = AtomicU64::new(0);

pub(crate) struct EpochValidatedAlpm {
    handle: Alpm,
    disk_epoch: pacman_db::AlpmCatalogEpoch,
}

impl EpochValidatedAlpm {
    pub(crate) fn load_stable(context: &'static str) -> Result<Self> {
        let (handle, disk_epoch) = pacman_db::AlpmCatalogEpoch::load_stable(
            pacman_db::AlpmCatalogEpoch::observe,
            create_alpm_handle,
        )
        .context(context)?;
        Ok(Self { handle, disk_epoch })
    }

    pub(crate) fn handle(&self) -> &Alpm {
        &self.handle
    }

    pub(crate) fn refresh_if_changed(&mut self, context: &'static str) -> Result<()> {
        let disk_now = pacman_db::AlpmCatalogEpoch::observe()
            .context("Failed to observe ALPM catalog epoch")?;
        if disk_now != self.disk_epoch {
            *self = Self::load_stable(context)?;
        }
        Ok(())
    }

    pub(crate) fn with_stable_read<R>(&self, f: impl FnOnce(&Alpm) -> Result<R>) -> Result<R> {
        let result = f(&self.handle)?;
        self.disk_epoch
            .ensure_unchanged(pacman_db::AlpmCatalogEpoch::observe()?)?;
        Ok(result)
    }
}

struct CachedAlpm {
    validated: EpochValidatedAlpm,
    software_epoch: u64,
}

thread_local! {
    static ALPM_HANDLE: RefCell<Option<CachedAlpm>> = const { RefCell::new(None) };
}

fn cached_alpm_is_reusable(
    software_loaded: u64,
    software_now: u64,
    disk_loaded: pacman_db::AlpmCatalogEpoch,
    disk_now: pacman_db::AlpmCatalogEpoch,
) -> bool {
    software_loaded == software_now && disk_now == disk_loaded
}

pub(crate) fn create_alpm_handle() -> Result<Alpm> {
    use crate::package_managers::alpm_ops::open_default_alpm;
    let mut alpm = open_default_alpm().context("Failed to initialize ALPM handle")?;
    let config = crate::core::pacman_conf::PacmanConfig::parse(paths::pacman_conf_path())
        .context("Failed to load repositories from pacman.conf")?;
    let security_policy = crate::core::security::SecurityPolicy::load_current()?;
    crate::package_managers::alpm_ops::configure_signature_policy_with(
        &mut alpm,
        &config,
        &security_policy,
    )?;
    crate::package_managers::alpm_ops::configure_package_filters(&mut alpm, &config)?;
    crate::package_managers::alpm_ops::register_configured_syncdbs_with(
        &alpm,
        &config,
        &security_policy,
    )
    .context("Failed to register the complete pacman repository set")?;

    Ok(alpm)
}

fn validated_local_pkgs(handle: &Alpm) -> Result<alpm::AlpmList<'_, &alpm::Package>> {
    let localdb = handle.localdb();
    let pkgs = localdb.pkgs();
    localdb
        .is_valid()
        .context("Invalid native local database")?;
    Ok(pkgs)
}

enum DepDemand<'a> {
    /// At least two distinct installed packages unconditionally depend on this
    /// name, so every installed package matching or providing it has another
    /// dependent.
    AnyMultiple,
    /// At most one unconditional dependent plus any version-constrained
    /// dependents.
    Entries {
        unconditional_owner: Option<&'a str>,
        constrained: Vec<(&'a str, &'a alpm::Dep)>,
    },
}

impl<'a> DepDemand<'a> {
    fn record(&mut self, owner: &'a str, dep: &'a alpm::Dep) {
        let Self::Entries {
            unconditional_owner,
            constrained,
        } = self
        else {
            return;
        };
        if matches!(dep.depmodver(), alpm::DepModVer::Any) {
            match *unconditional_owner {
                None => *unconditional_owner = Some(owner),
                Some(prev) if prev != owner => *self = Self::AnyMultiple,
                Some(_) => {}
            }
        } else {
            constrained.push((owner, dep));
        }
    }

    fn is_required_by_other(&self, pkg_name: &str, candidate_version: Option<&alpm::Ver>) -> bool {
        match self {
            Self::AnyMultiple => true,
            Self::Entries {
                unconditional_owner,
                constrained,
            } => {
                unconditional_owner.is_some_and(|owner| owner != pkg_name)
                    || constrained.iter().any(|&(owner, dep)| {
                        owner != pkg_name && dep_matches_version(dep, candidate_version)
                    })
            }
        }
    }
}

fn dep_matches_version(dep: &alpm::Dep, candidate_version: Option<&alpm::Ver>) -> bool {
    match (dep.depmodver(), candidate_version) {
        (alpm::DepModVer::Any, _) => true,
        (_, None) => false,
        (alpm::DepModVer::Eq(ver), Some(cand)) => alpm::vercmp(cand.as_str(), ver.as_str()).is_eq(),
        (alpm::DepModVer::Ge(ver), Some(cand)) => {
            !alpm::vercmp(cand.as_str(), ver.as_str()).is_lt()
        }
        (alpm::DepModVer::Le(ver), Some(cand)) => {
            !alpm::vercmp(cand.as_str(), ver.as_str()).is_gt()
        }
        (alpm::DepModVer::Gt(ver), Some(cand)) => alpm::vercmp(cand.as_str(), ver.as_str()).is_gt(),
        (alpm::DepModVer::Lt(ver), Some(cand)) => alpm::vercmp(cand.as_str(), ver.as_str()).is_lt(),
    }
}

/// Build an O(N + E) reverse-demand index over all installed packages'
/// `depends` and `optdepends`, avoiding libalpm's O(N^2) per-package
/// `required_by()` / `optional_for()` scans.
fn build_dependency_demands<'a>(
    pkgs: alpm::AlpmList<'a, &'a alpm::Package>,
) -> ahash::AHashMap<&'a str, DepDemand<'a>> {
    let mut demands: ahash::AHashMap<&'a str, DepDemand<'a>> =
        ahash::AHashMap::with_capacity(pkgs.len());
    for pkg in pkgs {
        let owner = pkg.name();
        for dep in pkg.depends().into_iter().chain(pkg.optdepends()) {
            demands
                .entry(dep.name())
                .or_insert_with(|| DepDemand::Entries {
                    unconditional_owner: None,
                    constrained: Vec::new(),
                })
                .record(owner, dep);
        }
    }
    demands
}

fn is_required_by_installed(
    demands: &ahash::AHashMap<&str, DepDemand<'_>>,
    pkg: &alpm::Package,
) -> bool {
    let name = pkg.name();
    if demands
        .get(name)
        .is_some_and(|demand| demand.is_required_by_other(name, Some(pkg.version())))
    {
        return true;
    }
    pkg.provides().into_iter().any(|prov| {
        demands
            .get(prov.name())
            .is_some_and(|demand| demand.is_required_by_other(name, prov.version()))
    })
}

fn refresh_cached_handle(cached: &mut Option<CachedAlpm>, current_software: u64) -> Result<()> {
    let disk_now =
        pacman_db::AlpmCatalogEpoch::observe().context("Failed to observe ALPM catalog epoch")?;
    if cached.as_ref().is_some_and(|loaded| {
        cached_alpm_is_reusable(
            loaded.software_epoch,
            current_software,
            loaded.validated.disk_epoch,
            disk_now,
        )
    }) {
        return Ok(());
    }
    let validated = EpochValidatedAlpm::load_stable("Failed to load a stable ALPM handle")?;
    *cached = Some(CachedAlpm {
        validated,
        software_epoch: current_software,
    });
    Ok(())
}

/// Get a cached ALPM handle or create a new one for this thread.
pub fn with_handle<F, R>(f: F) -> Result<R>
where
    F: FnOnce(&Alpm) -> Result<R>,
{
    with_cached_handle(|cached| f(cached.validated.handle()))
}

pub(crate) fn with_stable_handle<R>(f: impl FnOnce(&Alpm) -> Result<R>) -> Result<R> {
    with_cached_handle(|cached| cached.validated.with_stable_read(f))
}

fn with_cached_handle<R>(f: impl FnOnce(&CachedAlpm) -> Result<R>) -> Result<R> {
    ALPM_HANDLE.with(|cell| {
        let current_epoch = CACHE_EPOCH.load(Ordering::Acquire);
        let mut maybe_handle = cell
            .try_borrow_mut()
            .context("Nested ALPM handle access is not supported")?;
        refresh_cached_handle(&mut maybe_handle, current_epoch)?;

        let cached = maybe_handle
            .as_ref()
            .context("ALPM handle initialization failed")?;
        f(cached)
    })
}

/// Invalidate ALPM handles across all threads.
///
/// Increments the global cache epoch, causing all threads to create fresh
/// ALPM handles on their next operation. This is necessary after sync
/// operations that run in a different process (via sudo).
pub fn clear_alpm_cache() {
    CACHE_EPOCH.fetch_add(1, Ordering::Release);
}

/// Search available packages in repositories enabled for search.
pub fn search_sync(query: &str) -> Result<Vec<SyncPackage>> {
    if query.is_empty() {
        return Ok(Vec::new());
    }
    with_stable_handle(|handle| {
        let mut results = Vec::with_capacity(64);
        let _ = validated_local_pkgs(handle)?;
        let local = handle.localdb();

        for db in handle.syncdbs() {
            if !db.usage()?.contains(alpm::Usage::SEARCH) {
                continue;
            }
            super::alpm_ops::validate_sync_database(handle, db)?;
            for pkg in db.pkgs() {
                if contains_ignore_case(pkg.name(), query)
                    || pkg.desc().is_some_and(|d| contains_ignore_case(d, query))
                {
                    let installed = local.pkg(pkg.name()).is_ok();

                    // Skip entries whose version fails strict ALPM parsing.
                    let Some(version) = parse_version(pkg.version()) else {
                        tracing::warn!(
                            "Skipping sync package '{}' with unparseable version '{}'",
                            pkg.name(),
                            pkg.version()
                        );
                        continue;
                    };

                    results.push(SyncPackage {
                        name: pkg.name().to_string(),
                        version,
                        description: pkg.desc().unwrap_or("").to_string(),
                        repo: db.name().to_string(),
                        // Transaction download totals are unset during search.
                        download_size: pkg.size(),
                        installed,
                    });
                }
            }
        }

        Ok(results)
    })
}

/// Read Rust package metadata with native verification for sync repositories.
pub fn get_package_info(name: &str) -> Result<Option<PackageInfo>> {
    let repo_qualified = name.contains('/');
    if !repo_qualified && let Some(pkg) = pacman_db::read_local_package(name)? {
        let install_size = i64::try_from(pkg.size)
            .context("Installed package size exceeds the supported range")?;
        return Ok(Some(PackageInfo {
            name: pkg.name,
            version: pkg.version,
            description: pkg.desc,
            url: pkg.url,
            size: pkg.size,
            install_size: Some(install_size),
            download_size: None,
            repo: "local".to_owned(),
            depends: pkg.depends,
            licenses: pkg.licenses,
            installed: true,
        }));
    }

    let epoch = pacman_db::SyncDbEpoch::observe()?;
    let handle = create_alpm_handle()?;
    let package = super::alpm_ops::get_pkg_info_from_db(&handle, name)?;
    anyhow::ensure!(
        epoch == pacman_db::SyncDbEpoch::observe()?,
        "Package databases or configuration changed while querying; retry the operation"
    );
    anyhow::ensure!(
        repo_qualified || !package.as_ref().is_some_and(|pkg| pkg.installed),
        "Local package state changed while querying; retry the operation"
    );
    Ok(package)
}

/// Preserve native ALPM identities and license metadata for security exports.
pub fn security_inventory() -> Result<Vec<crate::package_managers::types::SecurityPackage>> {
    with_stable_handle(|handle| {
        let packages = validated_local_pkgs(handle)?;
        let local_entries = pacman_db::list_local_cached()?;
        anyhow::ensure!(
            packages.len() == local_entries.len(),
            "Native ALPM inventory is incomplete"
        );
        let local: ahash::AHashMap<&str, &crate::package_managers::types::Version> = local_entries
            .iter()
            .map(|entry| (entry.name.as_str(), &entry.version))
            .collect();
        packages
            .iter()
            .map(|package| {
                let name = package.name().to_owned();
                let version = package.version().to_string();
                anyhow::ensure!(
                    local.get(name.as_str()).is_some_and(|expected| {
                        let normalized = version.strip_prefix("0:").unwrap_or(&version);
                        parse_version(normalized).as_ref() == Some(*expected)
                            || expected.to_string() == normalized
                    }),
                    "Native ALPM inventory disagrees with local metadata for '{name}'"
                );
                let architecture = package
                    .arch()
                    .context("Installed ALPM package lacks architecture")?
                    .to_owned();
                anyhow::ensure!(
                    !name.is_empty() && !version.is_empty() && !architecture.is_empty(),
                    "Incomplete installed ALPM identity"
                );
                Ok(crate::package_managers::types::SecurityPackage {
                    origin: crate::package_managers::types::SecurityOrigin::Unknown,
                    name,
                    version,
                    advisory_source: None,
                    architecture: Some(architecture),
                    description: package.desc().unwrap_or("").to_owned(),
                    licenses: package.licenses().into_iter().map(str::to_owned).collect(),
                })
            })
            .collect()
    })
}

/// List all installed packages.
pub fn list_installed_fast() -> Result<Vec<LocalPackage>> {
    with_stable_handle(|handle| {
        let pkgs = validated_local_pkgs(handle)?;
        let pkg_count = pkgs.len();

        let mut results = Vec::with_capacity(pkg_count);
        results.extend(pkgs.iter().filter_map(|pkg| {
            // Skip entries whose version fails strict ALPM parsing.
            let Some(version) = parse_version(pkg.version()) else {
                tracing::warn!(
                    "Skipping installed package '{}' with unparseable version '{}'",
                    pkg.name(),
                    pkg.version()
                );
                return None;
            };
            Some(LocalPackage {
                name: pkg.name().to_string(),
                version,
                description: pkg.desc().unwrap_or("").to_string(),
                install_size: pkg.isize(),
                reason: match pkg.reason() {
                    PackageReason::Explicit => "explicit",
                    PackageReason::Depend => "dependency",
                },
                licenses: pkg.licenses().into_iter().map(str::to_string).collect(),
            })
        }));

        Ok(results)
    })
}

/// List explicitly installed packages.
pub fn list_explicit_fast() -> Result<Vec<String>> {
    list_explicit_with_cache(pacman_db::list_local_cached())
}

fn list_explicit_with_cache(cached: Result<Vec<pacman_db::LocalDbPackage>>) -> Result<Vec<String>> {
    match cached {
        Ok(packages) => {
            let results: Vec<String> = packages
                .into_iter()
                .filter(|pkg| pkg.explicit)
                .map(|pkg| pkg.name)
                .collect();
            return Ok(results);
        }
        Err(error) => {
            tracing::warn!(
                %error,
                "Failed to read cached local pacman database for explicit packages; falling back to native libalpm"
            );
        }
    }

    with_stable_handle(|handle| {
        let pkgs = validated_local_pkgs(handle)?;
        let results: Vec<String> = pkgs
            .iter()
            .filter(|pkg| pkg.reason() == PackageReason::Explicit)
            .map(|pkg| pkg.name().to_string())
            .collect();

        Ok(results)
    })
}

/// List orphan packages (`pacman -Qdt` semantics) in a single O(N + E) pass.
pub fn list_orphans_fast() -> Result<Vec<String>> {
    with_stable_handle(|handle| {
        let pkgs = validated_local_pkgs(handle)?;
        let demands = build_dependency_demands(pkgs);
        let results = pkgs
            .iter()
            .filter(|pkg| {
                is_orphan_package(
                    pkg.reason() == PackageReason::Explicit,
                    !is_required_by_installed(&demands, pkg),
                )
            })
            .map(|pkg| pkg.name().to_string())
            .collect();

        Ok(results)
    })
}

/// List installed packages with license information for compliance scanning.
pub fn list_installed_with_licenses() -> Result<Vec<(String, String, String)>> {
    with_stable_handle(|handle| {
        let pkgs = validated_local_pkgs(handle)?;
        let mut results = Vec::with_capacity(pkgs.len());
        results.extend(pkgs.iter().map(|pkg| {
            let licenses = pkg.licenses();
            let license_str = if licenses.is_empty() {
                "Unknown".to_string()
            } else {
                licenses.into_iter().collect::<Vec<_>>().join(", ")
            };
            (
                pkg.name().to_string(),
                license_str,
                pkg.version().to_string(),
            )
        }));

        Ok(results)
    })
}

/// Check if a package has an available update.
pub fn has_update(package: &str) -> Result<bool> {
    Ok(pacman_db::check_updates_cached()?
        .iter()
        .any(|update| update.name == package))
}

/// Check whether a package is installed using the cached local database.
#[inline]
pub fn is_installed_fast(name: &str) -> Result<bool> {
    pacman_db::get_local_package(name).map(|package| package.is_some())
}

/// Return the total, explicit and orphan package counts in O(N + E) time.
pub fn get_counts() -> Result<(usize, usize, usize)> {
    with_stable_handle(|handle| {
        let pkgs = validated_local_pkgs(handle)?;
        let total = pkgs.len();
        let demands = build_dependency_demands(pkgs);

        let (explicit, orphans) = pkgs.iter().fold((0, 0), |(mut exp, mut orp), pkg| {
            if pkg.reason() == PackageReason::Explicit {
                exp += 1;
            } else if is_orphan_package(false, !is_required_by_installed(&demands, pkg)) {
                orp += 1;
            }
            (exp, orp)
        });

        Ok((total, explicit, orphans))
    })
}

/// Count explicitly installed packages without collecting their names.
#[inline]
pub fn get_explicit_count_fast() -> Result<usize> {
    with_stable_handle(|handle| {
        let pkgs = validated_local_pkgs(handle)?;
        Ok(pkgs
            .iter()
            .filter(|p| p.reason() == PackageReason::Explicit)
            .count())
    })
}

/// List local and searchable repository package names for completion.
#[inline]
pub fn list_all_package_names() -> Result<Vec<String>> {
    with_stable_handle(|handle| {
        let local_pkgs = validated_local_pkgs(handle)?;
        let mut names = ahash::AHashSet::with_capacity(local_pkgs.len());

        for pkg in local_pkgs {
            names.insert(pkg.name().to_string());
        }

        for db in handle.syncdbs() {
            if !db.usage()?.contains(alpm::Usage::SEARCH) {
                continue;
            }
            super::alpm_ops::validate_sync_database(handle, db)?;
            for pkg in db.pkgs() {
                names.insert(pkg.name().to_string());
            }
        }

        let mut result: Vec<String> = names.into_iter().collect();
        result.sort_unstable();
        Ok(result)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[serial_test::serial]
    fn security_update_eligibility_respects_repository_priority_and_ignore_filters() {
        const NAME: &str = "package_managers::alpm_direct::tests::security_update_eligibility_respects_repository_priority_and_ignore_filters";
        if crate::config::Settings::rerun_test_unprivileged(NAME) {
            return;
        }
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        assert!(!crate::core::is_root(), "fixture must run as ordinary user");
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                crate::core::paths::reset_test_overrides();
                clear_alpm_cache();
            }
        }
        let _restore = Restore;
        for (first_version, filter, expected) in [
            ("1.0-1", "", false),
            ("2.0-1", "IgnorePkg = fixture-*\n", false),
            ("2.0-1", "IgnoreGroup = fixture-group\n", false),
            ("2.0-1", "", true),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path().join("root");
            let database = root.join("var/lib/pacman");
            let local = database.join("local");
            std::fs::create_dir_all(local.join("fixture-package-1.0-1")).unwrap();
            std::fs::write(local.join("ALPM_DB_VERSION"), "9\n").unwrap();
            std::fs::write(
                local.join("fixture-package-1.0-1/desc"),
                "%NAME%\nfixture-package\n\n%VERSION%\n1.0-1\n\n%REASON%\n0\n",
            )
            .unwrap();
            let sync = database.join("sync");
            std::fs::create_dir_all(&sync).unwrap();
            for (repository, version) in [("first", first_version), ("second", "3.0-1")] {
                let content = format!(
                    "%NAME%\nfixture-package\n\n%VERSION%\n{version}\n\n%GROUPS%\nfixture-group\n\n%ARCH%\nx86_64\n"
                );
                let encoder = flate2::write::GzEncoder::new(
                    std::fs::File::create(sync.join(format!("{repository}.db"))).unwrap(),
                    flate2::Compression::fast(),
                );
                let mut archive = tar::Builder::new(encoder);
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                archive
                    .append_data(
                        &mut header,
                        format!("fixture-package-{version}/desc"),
                        content.as_bytes(),
                    )
                    .unwrap();
                archive.into_inner().unwrap().finish().unwrap();
            }
            let config = directory.path().join("pacman.conf");
            std::fs::write(&config, format!("[options]\nSigLevel = Never\n{filter}[first]\nServer = https://first.example/$repo/$arch\n[second]\nServer = https://second.example/$repo/$arch\n")).unwrap();
            clear_alpm_cache();
            paths::set_test_overrides(Some(root), Some(database));
            temp_env::with_vars(
                [
                    ("OMG_PACMAN_CONF", Some(config.to_str().unwrap())),
                    ("OMG_PACMAN_LOCAL_DIR", None),
                    ("OMG_PACMAN_SYNC_DIR", None),
                    ("OMG_CONFIG_DIR", Some(directory.path().to_str().unwrap())),
                    ("OMG_CACHE_DIR", Some(directory.path().to_str().unwrap())),
                ],
                || {
                    assert_eq!(
                        has_update("fixture-package").unwrap(),
                        expected,
                        "first={first_version}, filter={filter:?}"
                    );
                },
            );
        }
    }

    #[test]
    fn security_inventory_matches_native_pacman_identities() {
        let output = crate::core::privilege::system_command("pacman")
            .unwrap()
            .env("LC_ALL", "C")
            .arg("-Qi")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let reference = String::from_utf8(output.stdout).unwrap();
        let mut expected: Vec<_> = reference
            .split("\n\n")
            .filter(|paragraph| !paragraph.trim().is_empty())
            .map(|paragraph| {
                let field = |name| {
                    paragraph
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find_map(|(key, value)| (key.trim() == name).then(|| value.trim()))
                        .unwrap_or_else(|| panic!("pacman record lacks {name}"))
                };
                (
                    field("Name").to_owned(),
                    field("Version").to_owned(),
                    field("Architecture").to_owned(),
                )
            })
            .collect();
        let mut actual: Vec<_> = security_inventory()
            .unwrap()
            .into_iter()
            .map(|package| (package.name, package.version, package.architecture.unwrap()))
            .collect();
        expected.sort();
        actual.sort();
        assert!(
            !expected.is_empty(),
            "native pacman fixture must contain installed packages"
        );
        assert_eq!(
            actual, expected,
            "security inventory changed native package identities"
        );
    }

    fn write_sync_fixture(
        database: &std::path::Path,
        repository: &str,
        packages: &[(&str, &str, &str)],
    ) -> Result<()> {
        let encoder = flate2::write::GzEncoder::new(
            std::fs::File::create(database.join("sync").join(format!("{repository}.db")))?,
            flate2::Compression::fast(),
        );
        let mut archive = tar::Builder::new(encoder);
        for (name, version, fields) in packages {
            let content = format!(
                "%NAME%\n{name}\n\n%VERSION%\n{version}\n\n%DESC%\nfixture {name}\n\n%ARCH%\nx86_64\n\n{fields}"
            );
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive
                .append_data(
                    &mut header,
                    format!("{name}-{version}/desc"),
                    content.as_bytes(),
                )
                .expect("private sync fixture record is writable");
        }
        archive.into_inner()?.finish()?;
        Ok(())
    }

    fn with_private_alpm(name: &str, run: impl FnOnce()) {
        if crate::config::Settings::rerun_test_unprivileged(name) {
            return;
        }
        if crate::core::testing::run_isolated_test(name) {
            return;
        }
        assert!(!crate::core::is_root(), "fixture must run as ordinary user");

        let directory = tempfile::tempdir().expect("private ALPM fixture");
        let root = directory.path().join("root");
        let database = root.join("var/lib/pacman");
        let local = database.join("local");
        let sync = database.join("sync");
        std::fs::create_dir_all(local.join("pacman-1.0-1")).unwrap();
        std::fs::create_dir_all(&sync).unwrap();
        std::fs::write(local.join("ALPM_DB_VERSION"), "9\n").unwrap();
        std::fs::write(
            local.join("pacman-1.0-1/desc"),
            "%NAME%\npacman\n\n%VERSION%\n1.0-1\n\n%DESC%\nfixture package manager\n\n%ARCH%\nx86_64\n\n%REASON%\n0\n",
        )
        .unwrap();
        write_sync_fixture(&database, "core", &[("linux", "6.1.0-1", "")]).unwrap();
        let config = directory.path().join("pacman.conf");
        std::fs::write(&config, "[options]\nSigLevel = Never\n[core]\nServer = https://example.invalid/$repo/os/$arch\n").unwrap();
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                ALPM_HANDLE.with(|cell| *cell.borrow_mut() = None);
                paths::reset_test_overrides();
                clear_alpm_cache();
            }
        }
        let _restore = Restore;
        paths::set_test_overrides(Some(root), Some(database));
        temp_env::with_vars(
            [
                ("OMG_PACMAN_CONF", Some(config.as_os_str())),
                ("OMG_PACMAN_LOCAL_DIR", None),
                ("OMG_PACMAN_SYNC_DIR", None),
                ("OMG_CONFIG_DIR", Some(directory.path().as_os_str())),
                ("OMG_CACHE_DIR", Some(directory.path().as_os_str())),
            ],
            run,
        );
    }

    #[test]
    fn installed_info_reads_rust_metadata_when_sync_configuration_is_unavailable() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(
                    installed_info_reads_rust_metadata_when_sync_configuration_is_unavailable
                )
            ),
            || {
                let database = paths::pacman_db_dir_result().expect("private database");
                let desc = database.join("local/pacman-1.0-1/desc");
                let original = std::fs::read_to_string(&desc).unwrap();
                std::fs::write(
                    &desc,
                    original + "%URL%\nhttps://example.invalid/pacman\n\n%SIZE%\n65536\n\n",
                )
                .unwrap();
                std::fs::remove_file(paths::pacman_conf_path()).unwrap();
                let info = get_package_info("pacman")
                    .expect("installed metadata must not require synchronization configuration")
                    .expect("installed package");
                assert_eq!(info.repo, "local");
                assert!(info.installed);
                assert_eq!(info.url.as_deref(), Some("https://example.invalid/pacman"));
                assert_eq!(
                    (info.size, info.install_size, info.download_size),
                    (65536, Some(65536), None)
                );
            },
        );
    }

    #[test]
    fn installed_info_rejects_invalid_utf8_metadata_without_panicking() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(installed_info_rejects_invalid_utf8_metadata_without_panicking)
            ),
            || {
                let desc = paths::pacman_db_dir_result()
                    .unwrap()
                    .join("local/pacman-1.0-1/desc");
                let original = std::fs::read_to_string(&desc).unwrap();
                let content = original
                    .replace("fixture package manager", "invalid-description")
                    .into_bytes();
                let offset = content
                    .windows(b"invalid-description".len())
                    .position(|part| part == b"invalid-description")
                    .unwrap();
                let mut invalid = content;
                invalid[offset] = 0xff;
                std::fs::write(&desc, invalid).unwrap();
                let error = get_package_info("pacman")
                    .expect_err("invalid metadata must be returned as an error");
                assert!(format!("{error:#}").contains("desc"));
            },
        );
    }

    #[test]
    fn installed_info_refuses_invalid_sizes_and_ambiguous_sources() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(installed_info_refuses_invalid_sizes_and_ambiguous_sources)
            ),
            || {
                let local = paths::pacman_db_dir_result().unwrap().join("local");
                let desc = local.join("pacman-1.0-1/desc");
                let original = std::fs::read_to_string(&desc).unwrap();
                for size in ["-1", "18446744073709551616", "9223372036854775808"] {
                    std::fs::write(&desc, format!("{original}\n%SIZE%\n{size}\n\n")).unwrap();
                    let error = get_package_info("pacman").expect_err("invalid installed size");
                    assert!(format!("{error:#}").to_ascii_lowercase().contains("size"));
                }
                std::fs::write(&desc, &original).unwrap();
                let other = local.join("pacman-tools-1.0-1");
                std::fs::create_dir(&other).unwrap();
                std::fs::write(
                    other.join("desc"),
                    original.replace("pacman", "pacman-tools"),
                )
                .unwrap();
                assert_eq!(get_package_info("pacman").unwrap().unwrap().name, "pacman");
                let duplicate = local.join("pacman-2.0-1");
                std::fs::create_dir(&duplicate).unwrap();
                std::fs::write(duplicate.join("desc"), &original).unwrap();
                let error = get_package_info("pacman").expect_err("ambiguous installed identity");
                assert!(format!("{error:#}").contains("Duplicate local package name"));
                std::fs::remove_dir_all(&duplicate).unwrap();
                std::os::unix::fs::symlink(&other, &duplicate).unwrap();
                let error = get_package_info("pacman").expect_err("redirected local entry");
                assert!(format!("{error:#}").contains("symlink"));
            },
        );
    }

    fn assert_sync_utf8_refusal(test: &str, query: impl Fn() -> Result<Option<PackageInfo>>) {
        with_private_alpm(test, || {
            let database = paths::pacman_db_dir_result().unwrap();
            let content = b"%NAME%\nlinux\n\n%VERSION%\n6.1.0-1\n\n%DESC%\ninvalid-\xff-description\n\n%ARCH%\nx86_64\n\n";
            let encoder = flate2::write::GzEncoder::new(
                std::fs::File::create(database.join("sync/core.db")).unwrap(),
                flate2::Compression::fast(),
            );
            let mut archive = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive
                .append_data(&mut header, "linux-6.1.0-1/desc", content.as_slice())
                .unwrap();
            archive.into_inner().unwrap().finish().unwrap();
            let error = query()
                .expect_err("invalid sync metadata must return an error instead of panicking");
            assert!(format!("{error:#}").contains("UTF-8"));
        });
    }

    #[test]
    fn direct_sync_info_rejects_invalid_utf8_without_panicking() {
        assert_sync_utf8_refusal(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(direct_sync_info_rejects_invalid_utf8_without_panicking)
            ),
            || get_package_info("linux"),
        );
    }

    #[test]
    fn default_sync_info_rejects_invalid_utf8_without_panicking() {
        assert_sync_utf8_refusal(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(default_sync_info_rejects_invalid_utf8_without_panicking)
            ),
            || super::super::alpm_ops::get_sync_pkg_info("linux"),
        );
    }

    #[test]
    fn scoped_sync_info_rejects_invalid_utf8_without_panicking() {
        assert_sync_utf8_refusal(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(scoped_sync_info_rejects_invalid_utf8_without_panicking)
            ),
            || with_handle(|handle| super::super::alpm_ops::get_pkg_info_from_db(handle, "linux")),
        );
    }

    #[test]
    fn sync_info_refuses_invalid_or_overflowing_archive_sizes() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(sync_info_refuses_invalid_or_overflowing_archive_sizes)
            ),
            || {
                let database = paths::pacman_db_dir_result().unwrap();
                for fields in [
                    "%CSIZE%\n-1\n\n",
                    "%ISIZE%\n-1\n\n",
                    "%CSIZE%\n18446744073709551616\n\n",
                    "%ISIZE%\n9223372036854775808\n\n",
                ] {
                    write_sync_fixture(&database, "core", &[("linux", "6.1.0-1", fields)]).unwrap();
                    for query in [get_package_info, super::super::alpm_ops::get_sync_pkg_info] {
                        query("linux").expect_err(
                            "corrupt size metadata must not be clamped into a plausible package",
                        );
                    }
                    with_handle(|handle| {
                        super::super::alpm_ops::get_pkg_info_from_db(handle, "linux")
                    })
                    .expect_err("explicit native scope must refuse corrupt sizes too");
                }
            },
        );
    }

    #[test]
    fn native_info_preserves_dependency_constraints_across_all_query_paths() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(native_info_preserves_dependency_constraints_across_all_query_paths)
            ),
            || {
                let dependencies = [
                    "glibc>=2.40",
                    "runtime=1:2.3-4",
                    "older<3",
                    "upper<=5",
                    "newer>2",
                    "plain",
                    "libfoo.so=2-64",
                    "libfoo.so=3-64",
                ];
                let fields = format!("%DEPENDS%\n{}\n\n", dependencies.join("\n"));
                let database = paths::pacman_db_dir_result().expect("private database");
                let local = database.join("local/pacman-1.0-1/desc");
                let original = std::fs::read_to_string(&local).expect("initial local metadata");
                std::fs::write(&local, original + &fields).expect("local dependency metadata");
                write_sync_fixture(&database, "core", &[("linux", "6.1.0-1", &fields)])
                    .expect("sync dependency metadata");
                clear_alpm_cache();
                pacman_db::invalidate_caches().expect("invalidate private metadata caches");
                let rust_local = pacman_db::get_local_package("pacman").unwrap().unwrap();
                let rust_sync = pacman_db::get_sync_package("linux").unwrap().unwrap();
                assert_eq!(rust_local.depends, dependencies);
                assert_eq!(rust_sync.depends, dependencies);
                let native = [
                    get_package_info("pacman").unwrap().unwrap().depends,
                    get_package_info("linux").unwrap().unwrap().depends,
                    with_handle(|handle| {
                        super::super::alpm_ops::get_pkg_info_from_db(handle, "linux")
                    })
                    .unwrap()
                    .unwrap()
                    .depends,
                ];
                assert_eq!(
                    native,
                    [
                        dependencies.to_vec(),
                        dependencies.to_vec(),
                        dependencies.to_vec()
                    ]
                );
            },
        );
    }

    #[test]
    fn native_sync_info_reports_archive_size_before_transaction_preparation() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(native_sync_info_reports_archive_size_before_transaction_preparation)
            ),
            || {
                let database = paths::pacman_db_dir_result().expect("private database");
                write_sync_fixture(
                    &database,
                    "core",
                    &[("linux", "6.1.0-1", "%CSIZE%\n4096\n\n%ISIZE%\n65536\n\n")],
                )
                .expect("sync size metadata");
                clear_alpm_cache();
                pacman_db::invalidate_caches().expect("invalidate private metadata caches");
                let rust = pacman_db::get_sync_package("linux").unwrap().unwrap();
                assert_eq!((rust.csize, rust.isize), (4096, 65536));
                let search = search_sync("linux").unwrap();
                assert_eq!(search.len(), 1);
                assert_eq!(search[0].download_size, 4096);
                let direct = get_package_info("linux").unwrap().unwrap();
                let shared = with_handle(|handle| {
                    super::super::alpm_ops::get_pkg_info_from_db(handle, "linux")
                })
                .unwrap()
                .unwrap();
                assert_eq!(
                    [direct.download_size, shared.download_size],
                    [Some(rust.csize); 2]
                );
                assert_eq!([direct.install_size, shared.install_size], [Some(65536); 2]);
            },
        );
    }

    #[test]
    fn search_usage_excludes_repository_from_info_search_and_completion() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(search_usage_excludes_repository_from_info_search_and_completion)
            ),
            || {
                let database = paths::pacman_db_dir_result().expect("private database");
                write_sync_fixture(
                    &database,
                    "upgrade-only",
                    &[("linux", "99.0-1", ""), ("hidden-only", "1.0-1", "")],
                )
                .unwrap();
                std::fs::write(
                    paths::pacman_conf_path(),
                    "[options]\nSigLevel = Never\n[upgrade-only]\nUsage = Upgrade\nServer = https://example.invalid/$repo/$arch\n[core]\nUsage = Search\nServer = https://example.invalid/$repo/$arch\n",
                )
                .unwrap();
                clear_alpm_cache();

                let info = get_package_info("linux")
                    .unwrap()
                    .expect("searchable kernel");
                assert_eq!(info.repo, "core");
                assert_eq!(info.version.to_string(), "6.1.0-1");
                assert!(!info.installed);
                assert!(get_package_info("hidden-only").unwrap().is_none());
                let search = search_sync("linux").unwrap();
                assert_eq!(search.len(), 1);
                assert_eq!(search[0].repo, "core");
                assert_eq!(search[0].version.to_string(), "6.1.0-1");
                assert!(search_sync("hidden-only").unwrap().is_empty());
                assert_eq!(list_all_package_names().unwrap(), ["linux", "pacman"]);
            },
        );
    }

    #[test]
    fn exact_info_uses_current_configured_repository_priority_and_search_usage() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(exact_info_uses_current_configured_repository_priority_and_search_usage)
            ),
            || {
                let database = paths::pacman_db_dir_result().expect("private database");
                with_handle(|handle| {
                    assert_eq!(handle.syncdbs().len(), 1);
                    Ok(())
                })
                .expect("prime a configured native handle before changing its source");
                write_sync_fixture(
                    &database,
                    "preferred",
                    &[("linux", "9.0-1", ""), ("preferred-only", "1.0-1", "")],
                )
                .expect("preferred repository fixture");
                let config = paths::pacman_conf_path();
                for (repositories, expected_repo, expected_version, preferred_visible) in [
                    (
                        "[preferred]\nUsage = Upgrade\n[core]\nUsage = Search\n",
                        "core",
                        "6.1.0-1",
                        false,
                    ),
                    (
                        "[preferred]\nUsage = Search\n[core]\nUsage = Search\n",
                        "preferred",
                        "9.0-1",
                        true,
                    ),
                    (
                        "[core]\nUsage = Search\n[preferred]\nUsage = Search\n",
                        "core",
                        "6.1.0-1",
                        true,
                    ),
                ] {
                    std::fs::write(
                        &config,
                        format!("[options]\nSigLevel = Never\n{repositories}"),
                    )
                    .expect("replace current repository order and usage");
                    for query in [get_package_info, super::super::alpm_ops::get_sync_pkg_info] {
                        let info = query("linux")
                            .expect("query current configured repository scope")
                            .expect("selected searchable package");
                        assert_eq!(info.repo, expected_repo);
                        assert_eq!(info.version.to_string(), expected_version);
                        assert_eq!(
                            query("preferred-only")
                                .expect("current Search usage controls visibility")
                                .is_some(),
                            preferred_visible
                        );
                    }
                }
                std::fs::write(
                    &config,
                    "[options]\nSigLevel = NotASignaturePolicy\n[core]\n",
                )
                .expect("invalid current policy fixture");
                for query in [get_package_info, super::super::alpm_ops::get_sync_pkg_info] {
                    let error =
                        query("linux").expect_err("a former handle cannot mask invalid policy");
                    assert!(format!("{error:#}").contains("Invalid pacman SigLevel"));
                }
            },
        );
    }

    #[test]
    fn exact_info_revalidates_current_database_signature_policy_after_priming() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(exact_info_revalidates_current_database_signature_policy_after_priming)
            ),
            || {
                let database = paths::pacman_db_dir_result().expect("private database");
                let keyring = paths::pacman_root_result()
                    .expect("private pacman root")
                    .join("etc/pacman.d/gnupg");
                std::fs::create_dir_all(keyring).expect("private empty keyring");
                let config = paths::pacman_conf_path();
                std::fs::write(&config, "[options]\nSigLevel = Optional\n[core]\n")
                    .expect("optional database signature policy");
                for query in [get_package_info, super::super::alpm_ops::get_sync_pkg_info] {
                    assert!(
                        query("linux")
                            .expect("missing optional signature")
                            .is_some()
                    );
                }
                let signature = database.join("sync/core.db.sig");
                std::fs::write(&signature, b"invalid current signature")
                    .expect("replace signature after successful query");
                for query in [get_package_info, super::super::alpm_ops::get_sync_pkg_info] {
                    let error = query("linux")
                        .expect_err("present invalid signature must not reuse prior validation");
                    assert!(error.downcast_ref::<alpm::Error>().is_some(), "{error:#}");
                }
                std::fs::remove_file(signature).expect("remove invalid signature");
                std::fs::write(&config, "[options]\nSigLevel = Required\n[core]\n")
                    .expect("require current repository signatures");
                for query in [get_package_info, super::super::alpm_ops::get_sync_pkg_info] {
                    let error = query("linux").expect_err(
                        "new required signature policy cannot reuse an optional handle",
                    );
                    assert!(error.downcast_ref::<alpm::Error>().is_some(), "{error:#}");
                }
                std::fs::write(
                    config,
                    "[options]\nSigLevel = Required\n[core]\nSigLevel = DatabaseNever\n",
                )
                .expect("explicit repository database policy override");
                for query in [get_package_info, super::super::alpm_ops::get_sync_pkg_info] {
                    assert!(
                        query("linux")
                            .expect("current repository override")
                            .is_some()
                    );
                }
            },
        );
    }

    #[test]
    fn exact_sync_info_reads_current_local_records_independently_of_native_cache() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(
                    exact_sync_info_reads_current_local_records_independently_of_native_cache
                )
            ),
            || {
                let local = paths::pacman_db_dir_result()
                    .expect("private database")
                    .join("local");
                with_handle(|handle| {
                    assert!(handle.localdb().pkg("linux").is_err());
                    Ok(())
                })
                .expect("prime native local absence before source changes");
                let query_sync = super::super::alpm_ops::get_sync_pkg_info;
                assert!(
                    !query_sync("linux")
                        .expect("initial query")
                        .unwrap()
                        .installed
                );
                let installed = local.join("linux-5.0-1");
                std::fs::create_dir(&installed).expect("new local package directory");
                std::fs::write(
                    installed.join("desc"),
                    "%NAME%\nlinux\n\n%VERSION%\n5.0-1\n\n%DESC%\ninstalled kernel\n\n%ARCH%\nx86_64\n\n",
                )
                .expect("newly installed local package record");
                let sync = query_sync("linux")
                    .expect("observe new local source")
                    .unwrap();
                assert!(sync.installed);
                assert_eq!(sync.repo, "core");
                assert_eq!(sync.version.to_string(), "6.1.0-1");
                let direct = get_package_info("linux")
                    .expect("current local metadata")
                    .unwrap();
                assert_eq!(direct.repo, "local");
                assert_eq!(direct.version.to_string(), "5.0-1");
                std::fs::write(
                    installed.join("desc"),
                    b"%NAME%\nlinux\n\n%VERSION%\n5.0-1\n\n%DESC%\ninvalid-\xff\n",
                )
                .expect("malformed selected local source");
                for query in [get_package_info, query_sync] {
                    let error =
                        query("linux").expect_err("invalid selected local metadata must fail");
                    assert!(format!("{error:#}").contains("UTF-8"));
                }
                std::fs::remove_file(installed.join("desc")).expect("remove local metadata");
                std::fs::remove_dir(installed).expect("remove selected local package");
                for query in [get_package_info, query_sync] {
                    let info = query("linux")
                        .expect("observe current local removal")
                        .unwrap();
                    assert!(!info.installed);
                    assert_eq!(info.repo, "core");
                }
            },
        );
    }

    #[test]
    fn cached_handle_rejects_catalog_removal_and_rollback() -> Result<()> {
        let set_mtime = |path: &std::path::Path, seconds: u64| -> Result<()> {
            std::fs::File::open(path)?
                .set_times(std::fs::FileTimes::new().set_modified(
                    std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds),
                ))?;
            Ok(())
        };
        for removed in ["sync", "local"] {
            let directory = tempfile::tempdir()?;
            let sync = directory.path().join("sync");
            let local = directory.path().join("local");
            std::fs::create_dir(&sync)?;
            std::fs::create_dir(&local)?;
            std::fs::write(sync.join("core.db"), b"catalog")?;
            std::fs::write(local.join("ALPM_DB_VERSION"), b"9\n")?;
            set_mtime(&sync, 20)?;
            set_mtime(&sync.join("core.db"), 20)?;
            set_mtime(&local, 20)?;
            let observe = || -> Result<pacman_db::AlpmCatalogEpoch> {
                Ok(pacman_db::AlpmCatalogEpoch {
                    sync: pacman_db::SyncDbEpoch::from_sync_dir(&sync)?,
                    local: pacman_db::LocalDbEpoch::from_local_dir(&local)?,
                })
            };
            let loaded = observe()?;
            assert!(cached_alpm_is_reusable(1, 1, loaded, loaded));
            set_mtime(if removed == "sync" { &sync } else { &local }, 10)?;
            if removed == "sync" {
                set_mtime(&sync.join("core.db"), 10)?;
            }
            let restored = observe()?;
            assert_ne!(restored, loaded);
            assert!(
                !cached_alpm_is_reusable(1, 1, loaded, restored),
                "restoring an older {removed} timestamp must invalidate the cached handle"
            );
            if removed == "sync" {
                std::fs::remove_file(sync.join("core.db"))?;
            } else {
                std::fs::remove_dir_all(&local)?;
            }
            let current = observe()?;
            assert_ne!(current, loaded);
            assert!(
                !cached_alpm_is_reusable(1, 1, loaded, current),
                "removing {removed} must invalidate the cached handle even when its epoch decreases"
            );
        }
        Ok(())
    }

    #[test]
    fn cached_handle_is_dropped_when_sync_db_epoch_changes() {
        let dir = tempfile::tempdir().expect("temp sync dir");
        let older = pacman_db::AlpmCatalogEpoch::UNIX_EPOCH;
        std::fs::write(dir.path().join("core.db"), b"db").expect("sync db file");
        let newer = pacman_db::AlpmCatalogEpoch {
            sync: pacman_db::SyncDbEpoch::from_sync_dir(dir.path()).expect("observe temp sync dir"),
            local: pacman_db::LocalDbEpoch::UNIX_EPOCH,
        };
        assert_ne!(newer, older);
        assert!(!cached_alpm_is_reusable(1, 1, older, newer));
        assert!(cached_alpm_is_reusable(1, 1, newer, newer));
        assert!(!cached_alpm_is_reusable(1, 2, newer, newer));
        assert!(!cached_alpm_is_reusable(3, 3, newer, older));
    }

    #[test]
    fn nested_handle_access_returns_an_error_instead_of_panicking() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(nested_handle_access_returns_an_error_instead_of_panicking)
            ),
            || {
                let result = with_handle(|_| with_handle(|_| Ok(())));

                let error = result.expect_err("nested ALPM access must fail");
                assert!(error.to_string().contains("Nested ALPM handle access"));
            },
        );
    }

    #[test]
    fn search_sync_returns_results() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(search_sync_returns_results)
            ),
            || {
                let packages = search_sync("linux").expect("search should succeed");
                assert_eq!(packages.len(), 1);
                assert_eq!(packages[0].name, "linux");
                assert_eq!(packages[0].repo, "core");
            },
        );
    }

    #[test]
    fn get_package_info_finds_installed_pacman() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(get_package_info_finds_installed_pacman)
            ),
            || {
                let info = get_package_info("pacman").expect("query should succeed");
                let pkg = info.expect("pacman should be installed");
                assert_eq!(pkg.name, "pacman");
                assert_eq!(pkg.repo, "local");
                assert!(pkg.installed);
            },
        );
    }

    #[test]
    fn get_package_info_returns_none_for_nonexistent() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(get_package_info_returns_none_for_nonexistent)
            ),
            || assert!(get_package_info("missing").unwrap().is_none()),
        );
    }

    #[test]
    fn get_package_info_resolves_installed_repo_qualified_targets() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(get_package_info_resolves_installed_repo_qualified_targets)
            ),
            || {
                let database = paths::pacman_db_dir_result().expect("private database");
                write_sync_fixture(
                    &database,
                    "core",
                    &[("linux", "6.1.0-1", ""), ("pacman", "2.0-1", "")],
                )
                .expect("core sync fixture with installed pacman");
                write_sync_fixture(&database, "extra", &[("pacman", "3.0-1", "")])
                    .expect("extra sync fixture with installed pacman");
                let config = paths::pacman_conf_path();
                let original = std::fs::read_to_string(&config).expect("read pacman.conf");
                std::fs::write(
                    config,
                    original + "[extra]\nServer = https://example.invalid/$repo/os/$arch\n",
                )
                .expect("append extra repository");

                let local = get_package_info("pacman")
                    .expect("unqualified installed query")
                    .expect("local pacman");
                assert_eq!(local.repo, "local");
                assert_eq!(local.version.to_string(), "1.0-1");
                assert!(local.installed);

                let core = get_package_info("core/pacman")
                    .expect("repo-qualified query for installed core/pacman must succeed")
                    .expect("core/pacman entry");
                assert_eq!(core.name, "pacman");
                assert_eq!(core.repo, "core");
                assert_eq!(core.version.to_string(), "2.0-1");
                assert!(core.installed);

                let extra = get_package_info("extra/pacman")
                    .expect("repo-qualified query for installed extra/pacman must succeed")
                    .expect("extra/pacman entry");
                assert_eq!(extra.name, "pacman");
                assert_eq!(extra.repo, "extra");
                assert_eq!(extra.version.to_string(), "3.0-1");
                assert!(extra.installed);

                let sync_only = get_package_info("core/linux")
                    .expect("repo-qualified query for sync-only core/linux")
                    .expect("core/linux entry");
                assert_eq!(sync_only.repo, "core");
                assert!(!sync_only.installed);

                assert!(
                    get_package_info("extra/linux")
                        .expect("wrong repository query")
                        .is_none()
                );
                assert!(
                    get_package_info("core/missing")
                        .expect("missing package in valid repository")
                        .is_none()
                );
            },
        );
    }

    #[test]
    fn list_installed_fast_includes_pacman() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(list_installed_fast_includes_pacman)
            ),
            || {
                let packages = list_installed_fast().expect("list should succeed");
                assert_eq!(packages.len(), 1);
                assert_eq!(packages[0].name, "pacman");
                assert_eq!(packages[0].reason, "explicit");
                assert_eq!(packages[0].description, "fixture package manager");
            },
        );
    }

    #[test]
    fn list_explicit_fast_is_nonempty_on_real_systems() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(list_explicit_fast_is_nonempty_on_real_systems)
            ),
            || {
                let packages = list_explicit_fast().expect("list should succeed");
                assert_eq!(packages, ["pacman"]);
            },
        );
    }

    #[test]
    fn list_orphans_fast_succeeds() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(list_orphans_fast_succeeds)
            ),
            || {
                let local = paths::pacman_db_dir_result().unwrap().join("local");
                let desc = local.join("pacman-1.0-1/desc");
                let original = std::fs::read_to_string(&desc).unwrap();
                std::fs::write(
                    &desc,
                    original + "\n%DEPENDS%\nrequired\n\n%OPTDEPENDS%\noptional: extra feature\n\n",
                )
                .unwrap();
                for name in ["required", "optional", "unused"] {
                    let dir = local.join(format!("{name}-1.0-1"));
                    std::fs::create_dir(&dir).unwrap();
                    std::fs::write(
                        dir.join("desc"),
                        format!("%NAME%\n{name}\n\n%VERSION%\n1.0-1\n\n%ARCH%\nx86_64\n\n%REASON%\n1\n\n"),
                    )
                    .unwrap();
                }
                assert_eq!(list_orphans_fast().unwrap(), ["unused"]);
                assert_eq!(get_counts().unwrap(), (4, 1, 1));
                assert_eq!(list_explicit_fast().unwrap(), ["pacman"]);
            },
        );
    }

    #[test]
    fn orphan_scan_handles_versioned_provides_and_self_dependencies() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(orphan_scan_handles_versioned_provides_and_self_dependencies)
            ),
            || {
                let local = paths::pacman_db_dir_result().unwrap().join("local");
                let desc = local.join("pacman-1.0-1/desc");
                let original = std::fs::read_to_string(&desc).unwrap();
                std::fs::write(
                    &desc,
                    original
                        + "\n%DEPENDS%\nvirt-ok>=2.0\nvirt-mismatch>=3.0\n\n%OPTDEPENDS%\nopt-virt: optional feature\n\n",
                )
                .unwrap();
                for (name, extra) in [
                    ("prov-ok", "%PROVIDES%\nvirt-ok=2.1\n\n"),
                    ("prov-old", "%PROVIDES%\nvirt-mismatch=1.0\n\n"),
                    ("prov-opt", "%PROVIDES%\nopt-virt\n\n"),
                    ("self-dep", "%DEPENDS%\nself-dep\n\n"),
                ] {
                    let dir = local.join(format!("{name}-1.0-1"));
                    std::fs::create_dir(&dir).unwrap();
                    std::fs::write(
                        dir.join("desc"),
                        format!(
                            "%NAME%\n{name}\n\n%VERSION%\n1.0-1\n\n%ARCH%\nx86_64\n\n%REASON%\n1\n\n{extra}"
                        ),
                    )
                    .unwrap();
                }
                let mut orphans = list_orphans_fast().unwrap();
                orphans.sort_unstable();
                assert_eq!(orphans, ["prov-old", "self-dep"]);
                assert_eq!(get_counts().unwrap(), (5, 1, 2));
            },
        );
    }

    #[test]
    fn is_installed_fast_detects_pacman() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(is_installed_fast_detects_pacman)
            ),
            || {
                assert!(
                    is_installed_fast("pacman").expect("query should succeed"),
                    "pacman should be installed"
                );
            },
        );
    }

    #[test]
    fn is_installed_fast_rejects_nonexistent() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(is_installed_fast_rejects_nonexistent)
            ),
            || {
                assert!(!is_installed_fast("linux").unwrap(), "sync-only package");
                assert!(!is_installed_fast("missing").unwrap());
            },
        );
    }

    #[test]
    fn counts_are_consistent() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(counts_are_consistent)
            ),
            || {
                let (total, explicit, orphans) = get_counts().expect("counts should succeed");
                assert_eq!((total, explicit, orphans), (1, 1, 0));
            },
        );
    }

    #[test]
    fn all_package_names_are_sorted_and_include_pacman() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(all_package_names_are_sorted_and_include_pacman)
            ),
            || {
                let names = list_all_package_names().expect("names should succeed");
                assert_eq!(names, ["linux", "pacman"]);
            },
        );
    }

    #[test]
    fn local_packages_have_valid_fields() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(local_packages_have_valid_fields)
            ),
            || {
                let desc = paths::pacman_db_dir_result()
                    .unwrap()
                    .join("local/pacman-1.0-1/desc");
                let original = std::fs::read_to_string(&desc).unwrap();
                std::fs::write(
                    &desc,
                    original.replace("%REASON%\n0", "%REASON%\n1")
                        + "\n%SIZE%\n4096\n\n%LICENSE%\nMIT\nISC\n\n",
                )
                .unwrap();
                let packages = list_installed_fast().unwrap();
                assert_eq!(packages.len(), 1);
                assert_eq!(packages[0].reason, "dependency");
                assert_eq!(packages[0].install_size, 4096);
                assert_eq!(packages[0].licenses, ["MIT", "ISC"]);
            },
        );
    }

    fn native_pacman_query(args: &[&str]) -> Result<String> {
        let output = crate::core::privilege::system_command("pacman")?
            .env("LC_ALL", "C")
            .args(args)
            .output()?;
        anyhow::ensure!(
            output.status.success(),
            "pacman {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        anyhow::ensure!(
            output.stdout.len() <= 16 * 1024 * 1024,
            "pacman output exceeds bound"
        );
        Ok(String::from_utf8(output.stdout)?)
    }

    fn parse_pacman_sync_rows(output: &str) -> Result<Vec<(String, String, String)>> {
        let mut rows = Vec::new();
        for line in output.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            anyhow::ensure!(
                fields.len() == 3
                    || (fields.len() == 4 && fields[3] == "[installed]")
                    || (fields.len() == 5
                        && fields[3] == "[installed:"
                        && fields[4]
                            .strip_suffix(']')
                            .is_some_and(|version| !version.is_empty())),
                "malformed pacman sync row: {line}"
            );
            rows.push((
                fields[0].to_owned(),
                fields[1].to_owned(),
                fields[2].to_owned(),
            ));
        }
        rows.sort();
        Ok(rows)
    }

    #[test]
    fn pacman_sync_rows_preserve_available_identity_in_native_output_shapes() -> Result<()> {
        for line in [
            "core pacman 7.0-1",
            "core pacman 7.0-1 [installed]",
            "core pacman 7.0-1 [installed: 6.1-1]",
        ] {
            assert_eq!(
                parse_pacman_sync_rows(line)?,
                vec![("core".to_owned(), "pacman".to_owned(), "7.0-1".to_owned())]
            );
        }
        Ok(())
    }

    #[test]
    fn pacman_sync_rows_reject_incomplete_and_malformed_rows() {
        for line in [
            " ",
            "core pacman",
            "core pacman 7.0-1 [unknown]",
            "core pacman 7.0-1 [installed: ]",
            "core pacman 7.0-1 [installed: 6.1-1",
            "core pacman 7.0-1 [unknown: 6.1-1]",
            "core pacman 7.0-1 [installed: 6.1-1] extra",
        ] {
            let error = parse_pacman_sync_rows(line).expect_err("malformed native row");
            assert_eq!(
                error.to_string(),
                format!("malformed pacman sync row: {line}")
            );
        }
    }

    #[test]
    fn pacman_sync_rows_sort_without_dropping_repository_duplicates() -> Result<()> {
        assert_eq!(
            parse_pacman_sync_rows("extra pacman 7.0-1\ncore pacman 7.0-1\ncore pacman 7.0-1\n")?,
            vec![
                ("core".to_owned(), "pacman".to_owned(), "7.0-1".to_owned()),
                ("core".to_owned(), "pacman".to_owned(), "7.0-1".to_owned()),
                ("extra".to_owned(), "pacman".to_owned(), "7.0-1".to_owned()),
            ]
        );
        Ok(())
    }

    #[test]
    fn native_pacman_query_rejects_real_option_errors_with_stderr() {
        let error = native_pacman_query(&["--omg-invalid-read-only-fixture-option"])
            .expect_err("pacman must reject an unknown option");
        let message = error.to_string();
        assert!(message.contains("pacman ["), "{message}");
        assert!(message.contains("unrecognized option"), "{message}");
        assert!(
            message.contains("--omg-invalid-read-only-fixture-option"),
            "{message}"
        );
    }

    #[test]
    #[ignore = "requires an explicitly selected native Arch host with local and sync databases"]
    fn native_inventory_and_search_match_pacman() -> Result<()> {
        use crate::package_managers::types::VersionDisplay as _;

        anyhow::ensure!(
            !crate::core::paths::test_mode()
                && !std::env::vars_os()
                    .any(|(key, _)| key.to_string_lossy().starts_with("OMG_PACMAN_")),
            "native comparison requires test mode and pacman overrides to be unset"
        );
        anyhow::ensure!(
            paths::pacman_local_dir_result()?
                .join("ALPM_DB_VERSION")
                .is_file()
                && paths::pacman_sync_dir_result()?.is_dir(),
            "native comparison requires existing local and sync databases"
        );
        let local_rows = |args: &[&str]| -> Result<Vec<(String, String)>> {
            let output = native_pacman_query(args)?;
            let mut rows = Vec::new();
            for line in output.lines() {
                let fields: Vec<_> = line.split_whitespace().collect();
                anyhow::ensure!(fields.len() == 2, "malformed pacman local row: {line}");
                rows.push((fields[0].to_owned(), fields[1].to_owned()));
            }
            rows.sort();
            Ok(rows)
        };
        let sync_rows = || -> Result<Vec<(String, String, String)>> {
            parse_pacman_sync_rows(&native_pacman_query(&["-Sl", "--color", "never"])?)
        };
        let installed = local_rows(&["-Q"])?;
        let explicit = local_rows(&["-Qe"])?;
        let sync = sync_rows()?;
        anyhow::ensure!(
            installed.iter().any(|(name, _)| name == "pacman")
                && !explicit.is_empty()
                && !sync.is_empty(),
            "native pacman inventory is incomplete"
        );
        let expected_search: Vec<_> = sync
            .iter()
            .filter(|(_, name, _)| name.contains("linux"))
            .cloned()
            .collect();
        anyhow::ensure!(
            !expected_search.is_empty(),
            "native sync database has no linux-named package"
        );

        let mut actual_installed: Vec<_> = list_installed_fast()?
            .into_iter()
            .map(|package| (package.name, package.version.version_string()))
            .collect();
        actual_installed.sort();
        let mut actual_explicit = list_explicit_fast()?;
        actual_explicit.sort();
        let mut actual_search: Vec<_> = search_sync("linux")?
            .into_iter()
            .filter(|package| package.name.contains("linux"))
            .map(|package| (package.repo, package.name, package.version.version_string()))
            .collect();
        actual_search.sort();
        let expected_explicit: Vec<_> = explicit.iter().map(|(name, _)| name.clone()).collect();
        let mut expected_names: Vec<_> = installed
            .iter()
            .map(|(name, _)| name.clone())
            .chain(sync.iter().map(|(_, name, _)| name.clone()))
            .collect();
        expected_names.sort();
        expected_names.dedup();
        let (total, explicit_count, _) = get_counts()?;
        let info = get_package_info("pacman")?.context("native pacman package missing")?;
        let pacman_version = installed
            .iter()
            .find(|(name, _)| name == "pacman")
            .context("native pacman package missing")?;
        assert_eq!(actual_installed, installed);
        assert_eq!(actual_explicit, expected_explicit);
        assert_eq!(actual_search, expected_search);
        assert_eq!(list_all_package_names()?, expected_names);
        assert_eq!(total, installed.len());
        assert_eq!(explicit_count, explicit.len());
        assert_eq!(info.name, "pacman");
        assert_eq!(info.version.version_string(), pacman_version.1);
        assert_eq!(info.repo, "local");
        assert!(info.installed);
        assert!(is_installed_fast("pacman")?);
        assert_eq!(
            local_rows(&["-Q"])?,
            installed,
            "native inventory changed during comparison"
        );
        assert_eq!(
            local_rows(&["-Qe"])?,
            explicit,
            "explicit inventory changed during comparison"
        );
        assert_eq!(
            sync_rows()?,
            sync,
            "sync inventory changed during comparison"
        );
        Ok(())
    }

    #[test]
    fn sync_results_carry_repo_names() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(sync_results_carry_repo_names)
            ),
            || {
                let database = paths::pacman_db_dir_result().unwrap();
                write_sync_fixture(&database, "extra", &[("linux", "6.2.0-1", "")]).unwrap();
                let config = paths::pacman_conf_path();
                let original = std::fs::read_to_string(&config).unwrap();
                std::fs::write(
                    config,
                    original + "[extra]\nServer = https://example.invalid/$repo/os/$arch\n",
                )
                .unwrap();
                let packages = search_sync("linux").expect("search should succeed");
                let identities: Vec<_> = packages
                    .iter()
                    .map(|pkg| (pkg.repo.as_str(), pkg.name.as_str()))
                    .collect();
                assert_eq!(identities, [("core", "linux"), ("extra", "linux")]);
            },
        );
    }

    #[test]
    fn dep_demand_and_version_comparisons_cover_all_operators() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("db");
        let local = db.join("local");
        std::fs::create_dir_all(local.join("app-1.0-1")).unwrap();
        std::fs::create_dir_all(local.join("cand-2.0-1")).unwrap();
        std::fs::write(local.join("ALPM_DB_VERSION"), "9\n").unwrap();
        std::fs::write(
            local.join("app-1.0-1/desc"),
            "%NAME%\napp\n\n%VERSION%\n1.0-1\n\n%DEPENDS%\ndep-any\ndep-any\ndep-eq=2.0-1\ndep-ge>=2.0-1\ndep-le<=2.0-1\ndep-gt>1.0-1\ndep-lt<3.0-1\n",
        )
        .unwrap();
        std::fs::write(
            local.join("cand-2.0-1/desc"),
            "%NAME%\ncand\n\n%VERSION%\n2.0-1\n",
        )
        .unwrap();
        let handle =
            Alpm::new(dir.path().to_str().unwrap(), db.to_str().unwrap()).expect("ALPM handle");
        let pkgs = handle.localdb().pkgs();
        let demands = build_dependency_demands(pkgs);
        assert!(demands.contains_key("dep-any"));

        let cand_ver = handle.localdb().pkg("cand").unwrap().version();
        let app = handle.localdb().pkg("app").unwrap();
        let deps: Vec<_> = app.depends().into_iter().collect();
        assert!(dep_matches_version(deps[0], None));
        assert!(!dep_matches_version(deps[2], None));
        assert!(dep_matches_version(deps[2], Some(cand_ver)));
        assert!(dep_matches_version(deps[3], Some(cand_ver)));
        assert!(dep_matches_version(deps[4], Some(cand_ver)));
        assert!(dep_matches_version(deps[5], Some(cand_ver)));
        assert!(dep_matches_version(deps[6], Some(cand_ver)));
    }

    #[test]
    fn empty_search_explicit_count_and_local_cache_fallback() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(empty_search_explicit_count_and_local_cache_fallback)
            ),
            || {
                assert!(search_sync("").expect("empty query").is_empty());
                assert_eq!(get_explicit_count_fast().expect("explicit count"), 1);
                assert_eq!(
                    list_explicit_fast().expect("cached explicit"),
                    vec!["pacman"]
                );
                let explicit =
                    list_explicit_with_cache(Err(anyhow::anyhow!("simulated local cache error")))
                        .expect("fallback to native libalpm");
                assert_eq!(explicit, vec!["pacman"]);
            },
        );
    }

    #[test]
    fn security_inventory_accepts_epoch_zero_versions_and_uses_cached_local_db() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(security_inventory_accepts_epoch_zero_versions_and_uses_cached_local_db)
            ),
            || {
                let local = paths::pacman_db_dir_result().unwrap().join("local");
                let desc = local.join("pacman-1.0-1/desc");
                let original = std::fs::read_to_string(&desc).unwrap();
                std::fs::write(&desc, original.replace("1.0-1", "0:1.0-1")).unwrap();
                clear_alpm_cache();
                pacman_db::invalidate_caches().unwrap();

                let inventory = security_inventory().expect("epoch-0 version should match");
                assert_eq!(inventory.len(), 1);
                assert_eq!(inventory[0].name, "pacman");
                assert_eq!(inventory[0].version, "1.0-1");
            },
        );
    }

    #[test]
    fn epoch_validated_alpm_refreshes_when_catalog_changes() {
        with_private_alpm(
            concat!(
                "package_managers::alpm_direct::tests::",
                stringify!(epoch_validated_alpm_refreshes_when_catalog_changes)
            ),
            || {
                let mut validated =
                    EpochValidatedAlpm::load_stable("load private fixture").unwrap();
                assert_eq!(
                    validated
                        .with_stable_read(|handle| Ok(handle.localdb().pkgs().len()))
                        .unwrap(),
                    1
                );
                validated
                    .refresh_if_changed("refresh unchanged fixture")
                    .unwrap();

                let local = paths::pacman_db_dir_result().unwrap().join("local");
                let extra = local.join("extra-pkg-1.0-1");
                std::fs::create_dir(&extra).unwrap();
                std::fs::write(
                    extra.join("desc"),
                    "%NAME%\nextra-pkg\n\n%VERSION%\n1.0-1\n\n%ARCH%\nx86_64\n\n%REASON%\n0\n",
                )
                .unwrap();

                validated
                    .refresh_if_changed("refresh changed fixture")
                    .unwrap();
                assert_eq!(
                    validated
                        .with_stable_read(|handle| Ok(handle.localdb().pkgs().len()))
                        .unwrap(),
                    2
                );
            },
        );
    }
}
