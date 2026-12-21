//! Immutable views of installed dpkg entries and APT automatic flags.

use ahash::{AHashMap, AHashSet};
use anyhow::{Context, Result};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, RwLock};

use super::native::read_native_text;
use super::status::{parse_security_inventory, read_auto_installed_names};
use super::{CACHE_TTL_SECS, DpkgFileIdentity, debian_arch, is_access_expired, unix_now_secs};

const STATUS_PATH: &str = "/var/lib/dpkg/status";
const EXTENDED_STATES_PATH: &str = "/var/lib/apt/extended_states";

/// One installed-package entry parsed from `/var/lib/dpkg/status`.
///
/// Distinct from [`crate::package_managers::types::LocalPackage`], which is
/// the normalized cross-backend view (parsed `Version`, install size).
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct DpkgPackageEntry {
    pub name: String,
    pub version: String,
    pub description: String,
    pub architecture: String,
    pub is_explicit: bool,
}

impl DpkgPackageEntry {
    pub(crate) fn selector(mut name: String, architecture: &str) -> String {
        if !architecture.is_empty() && architecture != debian_arch() && architecture != "all" {
            name.push(':');
            name.push_str(architecture);
        }
        name
    }

    pub(crate) fn into_package(self) -> crate::core::Package {
        crate::core::Package {
            name: Self::selector(self.name, &self.architecture),
            version: crate::package_managers::types::parse_version_or_zero(&self.version),
            description: self.description,
            source: crate::core::PackageSource::Official,
            installed: true,
        }
    }
}

/// Global cache for dpkg/status to avoid reparsing on every call
static DPKG_STATUS_CACHE: LazyLock<RwLock<DpkgStatusCache>> =
    LazyLock::new(|| RwLock::new(DpkgStatusCache::default()));

/// Cache for /var/lib/dpkg/status to avoid expensive reparsing
struct DpkgStatusCache {
    packages: Arc<[DpkgPackageEntry]>,
    /// Shared installed-name set. `Arc` lets hot readers (`search_fast`,
    /// `is_installed_fast`) take a reference per query without cloning N
    /// strings or holding the writer lock.
    installed_set: Arc<AHashSet<String>>,
    /// O(1) lookup table from `name` (host/`all`) and `name:arch` (including
    /// `all -> host_arch`) to index into `packages`.
    selector_index: AHashMap<String, usize>,
    /// O(1) fallback index for `:any` queries targeting foreign-only packages.
    foreign_any_index: AHashMap<String, usize>,
    status_mtime: std::time::SystemTime,
    extended_states_mtime: Option<std::time::SystemTime>,
    status_identity: Option<DpkgFileIdentity>,
    extended_states_identity: Option<DpkgFileIdentity>,
    loaded_at: Option<std::time::Instant>,
    /// Publication time for TTL eviction; cache hits do not extend its age.
    last_accessed: AtomicU64,
}

impl Default for DpkgStatusCache {
    fn default() -> Self {
        Self {
            packages: Arc::default(),
            installed_set: Arc::new(AHashSet::new()),
            selector_index: AHashMap::new(),
            foreign_any_index: AHashMap::new(),
            status_mtime: std::time::UNIX_EPOCH,
            extended_states_mtime: None,
            status_identity: None,
            extended_states_identity: None,
            loaded_at: None,
            last_accessed: AtomicU64::new(0),
        }
    }
}

fn build_selector_index(
    packages: &[DpkgPackageEntry],
) -> (AHashMap<String, usize>, AHashMap<String, usize>) {
    let host_arch = debian_arch();
    let mut selector_index = AHashMap::with_capacity(packages.len() * 2);
    let mut foreign_any_index = AHashMap::new();

    for (idx, entry) in packages.iter().enumerate() {
        if !entry.architecture.is_empty() {
            selector_index
                .entry(format!("{}:{}", entry.name, entry.architecture))
                .or_insert(idx);
        }
        if entry.architecture == host_arch {
            selector_index.insert(entry.name.clone(), idx);
            selector_index.insert(format!("{}:{host_arch}", entry.name), idx);
        } else if entry.architecture == "all" || entry.architecture.is_empty() {
            selector_index.entry(entry.name.clone()).or_insert(idx);
            selector_index
                .entry(format!("{}:{host_arch}", entry.name))
                .or_insert(idx);
        } else {
            foreign_any_index.entry(entry.name.clone()).or_insert(idx);
        }
    }

    (selector_index, foreign_any_index)
}

fn lookup_installed_index(
    selector_index: &AHashMap<String, usize>,
    foreign_any_index: &AHashMap<String, usize>,
    selector: &str,
) -> Option<usize> {
    if let Some((name, arch)) = selector.split_once(':') {
        match arch {
            "native" => selector_index.get(name).copied(),
            "any" => selector_index
                .get(name)
                .or_else(|| foreign_any_index.get(name))
                .copied(),
            _ => selector_index.get(selector).copied(),
        }
    } else {
        selector_index.get(selector).copied()
    }
}

fn installed_cache_is_current(
    cache: &DpkgStatusCache,
    status_mtime: std::time::SystemTime,
    extended_states_mtime: Option<std::time::SystemTime>,
) -> bool {
    !cache.packages.is_empty()
        && cache.status_mtime == status_mtime
        && cache.extended_states_mtime == extended_states_mtime
        && cache
            .loaded_at
            .is_some_and(|loaded| loaded.elapsed().as_secs() <= CACHE_TTL_SECS)
}

fn installed_cache_matches_sources(
    cache: &DpkgStatusCache,
    status: DpkgFileIdentity,
    extended_states: Option<DpkgFileIdentity>,
) -> bool {
    installed_cache_is_current(
        cache,
        status.modified,
        extended_states.map(|file| file.modified),
    ) && cache.status_identity == Some(status)
        && cache.extended_states_identity == extended_states
}

pub fn list_installed_fast() -> Result<Vec<DpkgPackageEntry>> {
    Ok(installed_packages()?.to_vec())
}

fn installed_packages() -> Result<Arc<[DpkgPackageEntry]>> {
    if crate::core::paths::test_mode() {
        return Ok(Arc::from([DpkgPackageEntry {
            name: "apt".to_string(),
            version: "2.6.1".to_string(),
            description: "Debian package manager".to_string(),
            architecture: "amd64".to_string(),
            is_explicit: true,
        }]));
    }

    list_installed_from_paths(Path::new(STATUS_PATH), Path::new(EXTENDED_STATES_PATH))
}

pub(super) fn list_installed_from_paths(
    status_path: &Path,
    extended_states_path: &Path,
) -> Result<Arc<[DpkgPackageEntry]>> {
    read_snapshot(status_path, extended_states_path, |cache| {
        Arc::clone(&cache.packages)
    })
}

pub(super) fn installed_names() -> Result<Arc<AHashSet<String>>> {
    read_snapshot(
        Path::new(STATUS_PATH),
        Path::new(EXTENDED_STATES_PATH),
        |cache| Arc::clone(&cache.installed_set),
    )
}

// Project one shared handle before releasing the lock. Readers must never
// refresh one snapshot and then pick up a different publication.
fn read_snapshot<T>(
    status_path: &Path,
    extended_states_path: &Path,
    select: impl FnOnce(&DpkgStatusCache) -> T,
) -> Result<T> {
    let status_identity = DpkgFileIdentity::read_status(status_path)?;
    let extended_states_identity = DpkgFileIdentity::read(extended_states_path)?;
    let status_mtime = status_identity.modified;
    let extended_states_mtime = extended_states_identity.map(|file| file.modified);

    // Hits take only the read lock and never extend the snapshot's lifetime.
    {
        let cache = crate::core::sync::read_cache(&DPKG_STATUS_CACHE);
        if installed_cache_matches_sources(&cache, status_identity, extended_states_identity) {
            return Ok(select(&cache));
        }
    }

    // Cache miss - parse from disk
    let status_content = read_native_text(status_path)?;

    let auto_installed = read_auto_installed_names(extended_states_path)?;

    let mut packages = Vec::with_capacity(status_content.len() / 300);
    let mut installed_set = AHashSet::new();

    for package in parse_security_inventory(&status_content)? {
        let architecture = package
            .architecture
            .context("Validated dpkg entry lacks architecture")?;
        let is_explicit = !(auto_installed.contains(&format!("{}:{architecture}", package.name))
            || auto_installed.contains(&package.name)
            || (architecture == "all"
                && auto_installed.contains(&format!("{}:{}", package.name, debian_arch()))));
        installed_set.insert(DpkgPackageEntry::selector(
            package.name.clone(),
            &architecture,
        ));
        packages.push(DpkgPackageEntry {
            name: package.name,
            version: package.version,
            description: package.description,
            architecture,
            is_explicit,
        });
    }

    // Update cache
    anyhow::ensure!(
        DpkgFileIdentity::read_status(status_path)? == status_identity
            && DpkgFileIdentity::read(extended_states_path)? == extended_states_identity,
        "dpkg status or APT extended_states changed while reading the installed inventory"
    );
    let (selector_index, foreign_any_index) = build_selector_index(&packages);
    let packages = Arc::from(packages);
    let mut cache = crate::core::sync::write_cache(&DPKG_STATUS_CACHE);
    // Clear stale entries when the TTL safety net has lapsed so the
    // unbounded-growth protection still applies on refresh paths.
    if is_access_expired(cache.last_accessed.load(Ordering::Relaxed)) {
        *cache = DpkgStatusCache::default();
    }
    cache.packages = packages;
    cache.installed_set = Arc::new(installed_set);
    cache.selector_index = selector_index;
    cache.foreign_any_index = foreign_any_index;
    cache.status_mtime = status_mtime;
    cache.extended_states_mtime = extended_states_mtime;
    cache.status_identity = Some(status_identity);
    cache.extended_states_identity = extended_states_identity;
    cache.loaded_at = Some(std::time::Instant::now());
    cache
        .last_accessed
        .store(unix_now_secs(), Ordering::Relaxed);
    Ok(select(&cache))
}

/// Get info about an installed package from dpkg/status
#[inline]
pub fn get_installed_info_fast(name: &str) -> Result<Option<DpkgPackageEntry>> {
    if crate::core::paths::test_mode() {
        return Ok(Some(DpkgPackageEntry {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            description: "Mock package".to_string(),
            architecture: "amd64".to_string(),
            is_explicit: true,
        }));
    }

    read_snapshot(
        Path::new(STATUS_PATH),
        Path::new(EXTENDED_STATES_PATH),
        |cache| {
            lookup_installed_index(&cache.selector_index, &cache.foreign_any_index, name)
                .map(|idx| cache.packages[idx].clone())
        },
    )
}

#[cfg(test)]
fn installed_entry<'a>(
    packages: &'a [DpkgPackageEntry],
    selector: &str,
) -> Option<&'a DpkgPackageEntry> {
    let host_arch = debian_arch();
    let Some((name, arch)) = selector.split_once(':') else {
        return packages.iter().find(|p| {
            p.name == selector
                && (p.architecture == host_arch
                    || p.architecture == "all"
                    || p.architecture.is_empty())
        });
    };
    match arch {
        "native" => packages.iter().find(|p| {
            p.name == name
                && (p.architecture == host_arch
                    || p.architecture == "all"
                    || p.architecture.is_empty())
        }),
        "any" => packages
            .iter()
            .find(|p| {
                p.name == name
                    && (p.architecture == host_arch
                        || p.architecture == "all"
                        || p.architecture.is_empty())
            })
            .or_else(|| packages.iter().find(|p| p.name == name)),
        _ => packages.iter().find(|p| {
            p.name == name
                && (p.architecture == arch || (p.architecture == "all" && arch == host_arch))
        }),
    }
}

#[inline]
pub fn is_installed_fast(name: &str) -> Result<bool> {
    if crate::core::paths::test_mode() {
        return Ok(matches!(name, "apt" | "git"));
    }

    // `read_snapshot` validates dpkg/status and extended_states mtimes plus
    // the cache TTL before answering in O(1) via `selector_index`.
    read_snapshot(
        Path::new(STATUS_PATH),
        Path::new(EXTENDED_STATES_PATH),
        |cache| {
            lookup_installed_index(&cache.selector_index, &cache.foreign_any_index, name).is_some()
        },
    )
    .with_context(|| format!("failed to determine whether '{name}' is installed"))
}

pub fn list_explicit_fast() -> Result<Vec<String>> {
    if crate::core::paths::test_mode() {
        return Ok(vec!["apt".to_string(), "git".to_string()]);
    }
    Ok(explicit_names(&installed_packages()?))
}

fn explicit_names(installed: &[DpkgPackageEntry]) -> Vec<String> {
    installed
        .iter()
        .filter(|p| p.is_explicit)
        .map(|entry| DpkgPackageEntry::selector(entry.name.clone(), &entry.architecture))
        .collect()
}

/// Fast installed/explicit counts from the dpkg-status cache.
///
/// The orphan and update counts are **always `0`**: computing them requires
/// the full index and a reverse-dependency walk. Callers that must not
/// present zeros as real values should route through
/// [`crate::package_managers::debian_db::resolve_status_counts`] with an
/// accurate fallback (see `apt.rs::get_system_status`).
pub fn get_counts_fast() -> Result<(usize, usize, usize, usize)> {
    let installed = installed_packages()?;

    let total = installed.len();

    let explicit = installed.iter().filter(|p| p.is_explicit).count();

    Ok((total, explicit, 0, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_cache_rejects_changed_dpkg_source_mtimes() {
        let cached_mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(10);
        let current_mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(11);
        let cache = DpkgStatusCache {
            packages: vec![DpkgPackageEntry {
                name: "curl".to_string(),
                version: "1.0".to_string(),
                description: String::new(),
                architecture: "amd64".to_string(),
                is_explicit: true,
            }]
            .into(),
            status_mtime: cached_mtime,
            last_accessed: AtomicU64::new(unix_now_secs()),
            loaded_at: Some(std::time::Instant::now()),
            ..DpkgStatusCache::default()
        };

        assert!(installed_cache_is_current(&cache, cached_mtime, None));
        assert!(!installed_cache_is_current(&cache, current_mtime, None));
    }

    #[test]
    fn installed_snapshot_lifetime_cannot_be_extended_by_hot_accesses() {
        let mut cache = DpkgStatusCache {
            packages: vec![DpkgPackageEntry {
                name: "fixture".into(),
                version: "1".into(),
                description: String::new(),
                architecture: "amd64".into(),
                is_explicit: true,
            }]
            .into(),
            loaded_at: Some(
                std::time::Instant::now()
                    .checked_sub(std::time::Duration::from_secs(CACHE_TTL_SECS + 1))
                    .expect("fixture snapshot age must be representable"),
            ),
            ..DpkgStatusCache::default()
        };
        for _ in 0..20 {
            cache
                .last_accessed
                .store(unix_now_secs(), Ordering::Relaxed);
            assert!(!installed_cache_is_current(
                &cache,
                cache.status_mtime,
                None
            ));
        }
        cache.loaded_at = Some(std::time::Instant::now());
        assert!(installed_cache_is_current(&cache, cache.status_mtime, None));
    }

    #[test]
    #[serial_test::serial]
    fn manual_packages_keep_foreign_selectors_and_previous_snapshots() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let status = dir.path().join("status");
        let states = dir.path().join("extended_states");
        let native = debian_arch();
        let foreign = if native == "i386" { "amd64" } else { "i386" };
        let record = |name: &str, arch: &str| {
            format!(
                "Package: {name}\nStatus: install ok installed\nArchitecture: {arch}\nVersion: 1\n\n"
            )
        };
        let source = record("libexample", native)
            + &record("libexample", foreign)
            + &record("example-doc", "all");
        std::fs::write(&status, &source)?;
        let qualified = format!("libexample:{foreign}");
        let both = list_installed_from_paths(&status, &states)?;
        let selectors: Vec<_> = both
            .iter()
            .cloned()
            .map(|p| p.into_package().name)
            .collect();
        assert_eq!(selectors, ["libexample", qualified.as_str(), "example-doc"]);
        assert_eq!(
            explicit_names(&both),
            ["libexample", qualified.as_str(), "example-doc"]
        );
        assert_eq!(
            installed_entry(&both, &qualified)
                .context("foreign package")?
                .architecture,
            foreign
        );
        assert!(installed_entry(&both[..1], &qualified).is_none());
        assert!(installed_entry(&both, "libexample:missing").is_none());
        assert!(installed_entry(&both, &format!("example-doc:{native}")).is_some());
        assert!(installed_entry(&both, &format!("example-doc:{foreign}")).is_none());
        for (automatic, manual) in [(native, qualified.as_str()), (foreign, "libexample")] {
            std::fs::write(
                &states,
                format!("Package: libexample\nArchitecture: {automatic}\nAuto-Installed: 1\n"),
            )?;
            let current = list_installed_from_paths(&status, &states)?;
            assert_eq!(explicit_names(&current), [manual, "example-doc"]);
            assert_eq!(current.iter().filter(|pkg| pkg.is_explicit).count(), 2);
        }
        assert_eq!(
            explicit_names(&both),
            ["libexample", qualified.as_str(), "example-doc"]
        );
        assert_eq!(std::fs::read_to_string(status)?, source);
        Ok(())
    }

    #[test]
    fn selector_index_matches_linear_lookup_for_multiarch_qualifiers() {
        let host = debian_arch();
        let foreign = if host == "i386" { "amd64" } else { "i386" };
        let entry = |name: &str, arch: &str, version: &str| DpkgPackageEntry {
            name: name.to_owned(),
            version: version.to_owned(),
            description: String::new(),
            architecture: arch.to_owned(),
            is_explicit: true,
        };
        let packages = vec![
            entry("libdual", foreign, "1.0-foreign"),
            entry("libdual", host, "1.0-host"),
            entry("doc-all", "all", "2.0-all"),
            entry("foreign-only", foreign, "3.0-foreign"),
        ];
        let (selector_index, foreign_any_index) = build_selector_index(&packages);

        let queries = [
            "libdual".to_owned(),
            format!("libdual:{host}"),
            format!("libdual:{foreign}"),
            "libdual:native".to_owned(),
            "libdual:any".to_owned(),
            "libdual:missing".to_owned(),
            "doc-all".to_owned(),
            format!("doc-all:{host}"),
            format!("doc-all:{foreign}"),
            "doc-all:all".to_owned(),
            "doc-all:native".to_owned(),
            "doc-all:any".to_owned(),
            "foreign-only".to_owned(),
            format!("foreign-only:{host}"),
            format!("foreign-only:{foreign}"),
            "foreign-only:native".to_owned(),
            "foreign-only:any".to_owned(),
            "absent".to_owned(),
            "absent:any".to_owned(),
        ];

        for query in &queries {
            let expected = installed_entry(&packages, query)
                .map(|e| (e.name.as_str(), e.architecture.as_str(), e.version.as_str()));
            let actual =
                lookup_installed_index(&selector_index, &foreign_any_index, query).map(|idx| {
                    let e = &packages[idx];
                    (e.name.as_str(), e.architecture.as_str(), e.version.as_str())
                });
            assert_eq!(actual, expected, "selector parity mismatch for '{query}'");
        }

        // Spot-check key Multiarch Spec semantics.
        assert_eq!(
            lookup_installed_index(
                &selector_index,
                &foreign_any_index,
                &format!("doc-all:{host}")
            ),
            Some(2)
        );
        assert_eq!(
            lookup_installed_index(
                &selector_index,
                &foreign_any_index,
                &format!("doc-all:{foreign}")
            ),
            None
        );
        assert_eq!(
            lookup_installed_index(&selector_index, &foreign_any_index, "foreign-only:native"),
            None
        );
        assert_eq!(
            lookup_installed_index(&selector_index, &foreign_any_index, "foreign-only:any"),
            Some(3)
        );
        assert_eq!(
            lookup_installed_index(&selector_index, &foreign_any_index, "libdual:native"),
            Some(1)
        );
    }
}
