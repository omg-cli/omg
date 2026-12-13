//! Immutable views of installed dpkg entries and APT automatic flags.

use ahash::AHashSet;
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
            status_mtime: std::time::UNIX_EPOCH,
            extended_states_mtime: None,
            status_identity: None,
            extended_states_identity: None,
            loaded_at: None,
            last_accessed: AtomicU64::new(0),
        }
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
        installed_set.insert(package.name.clone());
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
    let packages = Arc::from(packages);
    let mut cache = crate::core::sync::write_cache(&DPKG_STATUS_CACHE);
    // Clear stale entries when the TTL safety net has lapsed so the
    // unbounded-growth protection still applies on refresh paths.
    if is_access_expired(cache.last_accessed.load(Ordering::Relaxed)) {
        *cache = DpkgStatusCache::default();
    }
    cache.packages = packages;
    cache.installed_set = Arc::new(installed_set);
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

    Ok(installed_entry(&installed_packages()?, name).cloned())
}

fn installed_entry<'a>(
    packages: &'a [DpkgPackageEntry],
    selector: &str,
) -> Option<&'a DpkgPackageEntry> {
    let Some((name, arch)) = selector.split_once(':') else {
        return packages.iter().find(|p| p.name == selector);
    };
    packages.iter().find(|p| {
        p.name == name
            && (p.architecture == arch || (p.architecture == "all" && arch == debian_arch()))
    })
}

#[inline]
pub fn is_installed_fast(name: &str) -> Result<bool> {
    if crate::core::paths::test_mode() {
        return Ok(matches!(name, "apt" | "git"));
    }

    if name.contains(':') {
        return Ok(installed_entry(&installed_packages()?, name).is_some());
    }

    // `installed_names` validates dpkg/status and extended_states mtimes plus
    // the cache TTL before answering. A hot lookup must not outlive a package
    // transaction performed by another process.
    installed_names()
        .map(|installed| installed.contains(name))
        .with_context(|| format!("failed to determine whether '{name}' is installed"))
}

pub fn list_explicit_fast() -> Result<Vec<String>> {
    if crate::core::paths::test_mode() {
        return Ok(vec!["apt".to_string(), "git".to_string()]);
    }
    Ok(explicit_names(&installed_packages()?))
}

fn explicit_names(installed: &[DpkgPackageEntry]) -> Vec<String> {
    let native = debian_arch();
    installed
        .iter()
        .filter(|p| p.is_explicit)
        .map(|entry| {
            if entry.architecture == native || entry.architecture == "all" {
                entry.name.clone()
            } else {
                format!("{}:{}", entry.name, entry.architecture)
            }
        })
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
}
