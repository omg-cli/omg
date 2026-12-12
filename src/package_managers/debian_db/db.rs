//! Pure Rust Debian/Ubuntu Database Parser - ULTRA FAST
//!
//! Parses /var/lib/apt/lists/*_Packages and /var/lib/dpkg/status files directly
//! and provides a high-performance index with zero-copy deserialization via rkyv.
//!
//! Performance features:
//! - Zero-copy rkyv access over owned cache snapshots
//! - SIMD-accelerated search via memchr/memmem
//! - One atomically published snapshot for native and archived views
//! - Parallel parsing via rayon

#![cfg(any(feature = "debian", feature = "debian-pure"))]

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

use ahash::AHashSet;
use anyhow::{Context, Result};
use fst::{IntoStreamer, Map, Streamer};
use memchr::memmem;
use rayon::prelude::*;
use rkyv::util::AlignedVec;
use sha2::{Digest, Sha256};
use std::sync::RwLock;

use crate::core::paths;
use crate::core::{Package, PackageSource};

mod apt_lists;
mod native;
mod sizes;
mod status;

use apt_lists::{
    extract_component_from_path, extract_source_key_from_path, extract_suite_from_path,
    find_info_from_apt_lists_fast, parse_packages_paragraph,
};
use native::{read_packages_file_snapshot, status_paragraphs};

pub(crate) use apt_lists::validate_native_packages;
pub use sizes::{get_all_packages_with_sizes, get_package_size, package_size_tree};
pub use status::{
    DpkgPackageEntry, get_counts_fast, get_installed_info_fast, get_package_dependencies,
    get_package_version, is_installed_fast, is_package_auto_installed, list_explicit_fast,
    list_installed_fast, list_orphans_fast, security_inventory,
};
pub(crate) use status::{installed_version_for_arch, validate_native_status};

/// TTL for cache eviction safety net (30 minutes)
const CACHE_TTL_SECS: u64 = 30 * 60;
const MAX_INDEX_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;

fn read_index_snapshot(path: &Path, limit: u64) -> Result<AlignedVec> {
    use std::os::unix::fs::OpenOptionsExt;

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("Failed to open index snapshot at {}", path.display()))?;
    read_index_snapshot_file(&file, limit)
}

fn read_index_snapshot_file(file: &fs::File, limit: u64) -> Result<AlignedVec> {
    let metadata = file.metadata()?;
    anyhow::ensure!(metadata.is_file(), "Index snapshot must be a regular file");
    anyhow::ensure!(
        metadata.len() <= limit,
        "Index snapshot exceeds {limit} bytes"
    );

    let mut file = file.try_clone()?;
    std::io::Seek::rewind(&mut file)?;
    let mut bytes = AlignedVec::new();
    bytes.extend_from_reader(&mut Read::by_ref(&mut file).take(limit))?;
    let mut extra = [0];
    anyhow::ensure!(
        file.read(&mut extra)? == 0,
        "Index snapshot exceeds {limit} bytes"
    );
    Ok(bytes)
}

/// Current time as unix seconds (`0` if the clock is before the epoch).
fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// TTL check for `unix_now_secs()`-stamped access times (`0` = never accessed).
fn is_access_expired(last_accessed: u64) -> bool {
    let last = if last_accessed == 0 {
        return false; // never accessed: nothing to expire yet
    } else {
        last_accessed
    };
    unix_now_secs().saturating_sub(last) > CACHE_TTL_SECS
}

/// Global cache for Debian package index
static DEBIAN_INDEX_CACHE: LazyLock<RwLock<DebianIndexCache>> =
    LazyLock::new(|| RwLock::new(DebianIndexCache::default()));

/// Global cache for dpkg/status to avoid reparsing on every call
static DPKG_STATUS_CACHE: LazyLock<RwLock<DpkgStatusCache>> =
    LazyLock::new(|| RwLock::new(DpkgStatusCache::default()));

#[derive(Default)]
struct DebianIndexCache {
    index: Option<DebianPackageIndex>,
    fst_mapping: Option<FstMappingId>,
    /// Source set and mtimes used to invalidate the complete index.
    file_mtimes: HashMap<PathBuf, std::time::SystemTime>,
    /// Contiguous search buffer for SIMD search: "name desc\0name desc\0..."
    search_buffer: Vec<u8>,
    /// Offsets into the search buffer
    package_offsets: Vec<usize>,
    /// Last access time for TTL-based eviction (unix seconds; `0` = never)
    last_accessed: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum IndexRefresh {
    Memory,
    Disk,
    Rebuild,
}

impl DebianIndexCache {
    fn refresh_requirement(
        &mut self,
        current_files: &HashMap<PathBuf, std::time::SystemTime>,
    ) -> IndexRefresh {
        let sources_match = self.file_mtimes == *current_files;
        let has_index = self.index.is_some();
        let expired = is_access_expired(self.last_accessed);
        if has_index && sources_match && !expired {
            self.last_accessed = unix_now_secs();
            return IndexRefresh::Memory;
        }
        if expired {
            *self = Self::default();
        }
        // Cold or expired-but-unchanged state may reuse a disk snapshot.
        // An observed change, including removal of the last list, must rebuild.
        if !has_index || sources_match {
            IndexRefresh::Disk
        } else {
            IndexRefresh::Rebuild
        }
    }
}

/// Cache for /var/lib/dpkg/status to avoid expensive reparsing
struct DpkgStatusCache {
    packages: Vec<DpkgPackageEntry>,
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
            packages: Vec::new(),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DpkgFileIdentity {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    size: u64,
    modified: std::time::SystemTime,
    #[cfg(unix)]
    changed: (i64, i64),
}

impl DpkgFileIdentity {
    fn read_status(path: &Path) -> Result<Self> {
        // dpkg-query replays numbered updates that the status file alone omits.
        // Check even on cache hits, when the status inode may be unchanged.
        super::transaction::ensure_no_pending_dpkg_updates_at(&path.with_file_name("updates"))?;
        Self::read(path)?
            .with_context(|| format!("dpkg status file is missing: {}", path.display()))
    }

    fn read(path: &Path) -> Result<Option<Self>> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("Failed to inspect {}", path.display()));
            }
        };
        anyhow::ensure!(
            metadata.is_file(),
            "dpkg cache input must be a regular file: {}",
            path.display()
        );
        Ok(Some(Self {
            #[cfg(unix)]
            device: metadata.dev(),
            #[cfg(unix)]
            inode: metadata.ino(),
            size: metadata.len(),
            modified: metadata.modified()?,
            #[cfg(unix)]
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }))
    }
}

/// Use the same snapshot checks for direct reads and libapt's fallback cache.
pub(crate) fn with_stable_dpkg_status<T>(
    path: &Path,
    read: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let before = DpkgFileIdentity::read_status(path)?;
    let result = read()?;
    anyhow::ensure!(
        DpkgFileIdentity::read_status(path)? == before,
        "dpkg status changed while reading the installed inventory"
    );
    Ok(result)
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

/// Names of all installed packages from the dpkg-status cache.
///
/// Hot path for `search_fast`: returns a shared `Arc` of the cached set after
/// checking the dpkg journal and both source identities. This avoids
/// deep-cloning every installed entry and re-hashing N names.
fn installed_names() -> Result<Arc<AHashSet<String>>> {
    let status_path = Path::new("/var/lib/dpkg/status");
    let status = DpkgFileIdentity::read_status(status_path)?;
    let extended_states = DpkgFileIdentity::read(Path::new("/var/lib/apt/extended_states"))?;

    {
        let cache = crate::core::sync::read_cache(&DPKG_STATUS_CACHE);
        if installed_cache_matches_sources(&cache, status, extended_states) {
            return Ok(Arc::clone(&cache.installed_set));
        }
    }

    // Cold or stale: refresh through the standard path, which rebuilds and
    // swaps in the complete set under one writer acquisition.
    list_installed_fast()?;
    let cache = crate::core::sync::read_cache(&DPKG_STATUS_CACHE);
    Ok(Arc::clone(&cache.installed_set))
}

/// Global owned snapshot of the on-disk mmap-format index.
static DEBIAN_MMAP_INDEX: LazyLock<RwLock<Option<DebianMmapIndex>>> =
    LazyLock::new(|| RwLock::new(None));

/// Global FST index for `O(query_len)` prefix searches
/// FST provides logarithmic complexity for prefix matching vs O(n) full scan
static DEBIAN_FST_INDEX: LazyLock<RwLock<Option<FstIndex>>> = LazyLock::new(|| RwLock::new(None));

/// Canonical name-to-row identity, independent of timestamps and file names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FstMappingId([u8; 32]);

fn sorted_fst_entries<'a>(names: impl IntoIterator<Item = (&'a str, u64)>) -> Vec<(String, u64)> {
    let mut entries: HashMap<String, u64> = HashMap::new();
    for (name, index) in names {
        entries
            .entry(name.to_lowercase())
            .and_modify(|previous| *previous = (*previous).max(index))
            .or_insert(index);
    }
    let mut entries: Vec<_> = entries.into_iter().collect();
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    entries
}

impl FstMappingId {
    fn hash_entry(hash: &mut Sha256, name: &[u8], index: u64) {
        hash.update((name.len() as u64).to_le_bytes());
        hash.update(name);
        hash.update(index.to_le_bytes());
    }

    fn from_names<'a>(names: impl IntoIterator<Item = (&'a str, u64)>) -> Self {
        let mut hash = Sha256::new();
        for (name, index) in sorted_fst_entries(names) {
            Self::hash_entry(&mut hash, name.as_bytes(), index);
        }
        Self(hash.finalize().into())
    }

    fn from_map(map: &Map<AlignedVec>) -> Self {
        let mut hash = Sha256::new();
        let mut stream = map.stream();
        while let Some((name, index)) = stream.next() {
            Self::hash_entry(&mut hash, name, index);
        }
        Self(hash.finalize().into())
    }
}

/// FST-based search index with TTL-based eviction
struct FstIndex {
    map: Map<AlignedVec>,
    /// Identity derived from the validated name-to-row mapping.
    mapping: FstMappingId,
    /// Last access time for TTL-based eviction
    last_accessed: AtomicU64,
}

impl FstIndex {
    /// Open an FST and derive its identity from the actual mapping. Legacy
    /// `.gen` files are not evidence of which bytes an open descriptor owns.
    fn open(path: &Path) -> Result<Self> {
        let bytes = read_index_snapshot(path, MAX_INDEX_SNAPSHOT_BYTES)?;
        let map = Map::new(bytes).map_err(|e| anyhow::anyhow!("Corrupted FST index: {e}"))?;
        map.as_fst().verify().context("Corrupted FST checksum")?;
        let mapping = FstMappingId::from_map(&map);

        Ok(Self {
            map,
            mapping,
            last_accessed: AtomicU64::new(unix_now_secs()),
        })
    }

    /// Check if expired based on TTL
    fn is_expired(&self) -> bool {
        is_access_expired(self.last_accessed.load(Ordering::Relaxed))
    }

    /// Update last accessed time
    fn touch(&self) {
        self.last_accessed.store(unix_now_secs(), Ordering::Relaxed);
    }
}

/// Owned snapshot of the mmap-format Debian index, with zero-copy package access.
pub struct DebianMmapIndex {
    bytes: AlignedVec,
    fst_mapping: FstMappingId,
    last_accessed: AtomicU64,
}

impl DebianMmapIndex {
    /// Open and validate an existing read-only package index.
    pub fn open(path: &Path) -> Result<Self> {
        Self::from_bytes(read_index_snapshot(path, MAX_INDEX_SNAPSHOT_BYTES)?)
    }

    fn from_file(file: &fs::File) -> Result<Self> {
        Self::from_bytes(read_index_snapshot_file(file, MAX_INDEX_SNAPSHOT_BYTES)?)
    }

    fn from_bytes(bytes: AlignedVec) -> Result<Self> {
        let archive =
            rkyv::access::<rkyv::Archived<DebianPackageIndex>, rkyv::rancor::Error>(&bytes)
                .map_err(|error| anyhow::anyhow!("Corrupted Debian package index: {error}"))?;
        let fst_mapping = FstMappingId::from_names(
            archive
                .name_to_idx
                .iter()
                .map(|(name, index)| (name.as_str(), u64::from(u32::from(*index)))),
        );
        Ok(Self {
            bytes,
            fst_mapping,
            last_accessed: AtomicU64::new(unix_now_secs()),
        })
    }

    /// Build the native view from this exact validated inode, not another
    /// pathname that may have been replaced during publication.
    fn deserialize(&self) -> Result<DebianPackageIndex> {
        rkyv::deserialize::<DebianPackageIndex, rkyv::rancor::Error>(self.archive())
            .context("Failed to deserialize Debian snapshot")
    }

    fn archive(&self) -> &rkyv::Archived<DebianPackageIndex> {
        // SAFETY: `open` validates these aligned, owned bytes before construction.
        // No mutable access is exposed, and external writers cannot change them.
        #[expect(unsafe_code)]
        unsafe {
            rkyv::access_unchecked::<rkyv::Archived<DebianPackageIndex>>(&self.bytes)
        }
    }

    /// Resolve `name[:architecture[:component]]` without deserializing the index.
    /// Uses the same fallback order as [`DebianPackageIndex::get_query`].
    pub fn get(&self, query: &str) -> Result<Option<&rkyv::Archived<DebianPackage>>> {
        let archive = self.archive();
        let index = if let Some((name, rest)) = query.split_once(':') {
            if let Some((architecture, _)) = rest.split_once(':') {
                archive
                    .name_arch_component_to_idx
                    .get(query)
                    .or_else(|| {
                        archive
                            .name_arch_to_idx
                            .get(format!("{name}:{architecture}").as_str())
                    })
                    .or_else(|| archive.name_to_idx.get(name))
            } else {
                archive
                    .name_arch_to_idx
                    .get(query)
                    .or_else(|| archive.name_to_idx.get(name))
            }
        } else {
            archive.name_to_idx.get(query)
        };
        let Some(index) = index else {
            return Ok(None);
        };
        Ok(archive.packages.get(u32::from(*index) as usize))
    }

    /// Access all archived packages without deserializing the index.
    pub fn packages(&self) -> Result<&rkyv::vec::ArchivedVec<rkyv::Archived<DebianPackage>>> {
        Ok(&self.archive().packages)
    }

    /// Recorded build time (`updated_at`), in seconds. This metadata is not
    /// a unique snapshot identity or a publication token.
    pub fn generation(&self) -> i64 {
        i64::from(self.archive().updated_at)
    }

    #[must_use]
    pub fn is_expired(&self) -> bool {
        is_access_expired(self.last_accessed.load(Ordering::Relaxed))
    }

    pub fn touch(&self) {
        self.last_accessed.store(unix_now_secs(), Ordering::Relaxed);
    }
}

/// A Debian package entry optimized for zero-copy access
///
/// `suite` and `source_key` record where the entry was parsed from (derived
/// from the apt lists filename) so download URLs can be built against the
/// repository that actually published the package.
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Clone)]
pub struct DebianPackage {
    pub name: String,
    pub version: String,
    pub description: String,
    pub section: String,
    pub priority: String,
    pub installed_size: u64,
    pub maintainer: String,
    pub architecture: String,
    pub depends: Vec<String>,
    pub filename: String,
    pub size: u64,
    pub sha256: String,
    pub homepage: String,
    pub component: String,
    pub suite: String,
    pub source_key: String,
}

use crate::package_managers::types::parse_version_or_zero;

impl DebianPackage {
    #[must_use]
    pub fn to_package(&self) -> Package {
        Package {
            name: self.name.clone(),
            version: parse_version_or_zero(&self.version),
            description: self.description.clone(),
            source: PackageSource::Official,
            installed: false,
        }
    }
}

fn package_with_installed_state(
    package: &DebianPackage,
    installed_set: &AHashSet<String>,
) -> Package {
    let mut result = package.to_package();
    result.installed = installed_set.contains(package.name.as_str());
    result
}

fn archived_package_to_package(
    package: &rkyv::Archived<DebianPackage>,
    installed: bool,
) -> Package {
    Package {
        name: package.name.to_string(),
        version: parse_version_or_zero(package.version.as_str()),
        description: package.description.to_string(),
        source: PackageSource::Official,
        installed,
    }
}

/// In-memory Debian package index with name/arch/component lookup maps.
///
/// Fields are private by design: the lookup maps must only ever be mutated
/// through [`DebianPackageIndex::add_package`], which keeps them consistent
/// with `packages`. Note that the maps deliberately use std `HashMap` for
/// direct rkyv serialization compatibility.
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Debug, Default, Clone)]
pub struct DebianPackageIndex {
    packages: Vec<DebianPackage>,
    name_to_idx: HashMap<String, usize>,
    name_arch_to_idx: HashMap<String, usize>,
    name_arch_component_to_idx: HashMap<String, usize>,
    updated_at: i64,
}

impl DebianPackageIndex {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// All indexed packages in insertion order.
    #[must_use]
    pub fn packages(&self) -> &[DebianPackage] {
        &self.packages
    }

    pub fn add_package(&mut self, pkg: DebianPackage) {
        let idx = self.packages.len();
        let name = pkg.name.clone();
        let arch = pkg.architecture.clone();
        let component = pkg.component.clone();

        if let Some(existing_idx) = self.name_to_idx.get(&name).copied() {
            if let Some(existing_pkg) = self.packages.get(existing_idx)
                && is_better_name_candidate(&pkg, existing_pkg)
            {
                self.name_to_idx.insert(name.clone(), idx);
            }
        } else {
            self.name_to_idx.insert(name.clone(), idx);
        }

        let name_arch_key = format!("{name}:{arch}");
        if let Some(existing_idx) = self.name_arch_to_idx.get(&name_arch_key).copied() {
            if let Some(existing_pkg) = self.packages.get(existing_idx)
                && is_better_arch_candidate(&pkg, existing_pkg)
            {
                self.name_arch_to_idx.insert(name_arch_key.clone(), idx);
            }
        } else {
            self.name_arch_to_idx.insert(name_arch_key, idx);
        }

        let name_arch_component_key = format!("{name}:{arch}:{component}");
        self.name_arch_component_to_idx
            .insert(name_arch_component_key, idx);
        self.packages.push(pkg);
    }

    /// One deterministic best candidate per package name, ordered by name.
    #[must_use]
    pub fn best_candidates(&self) -> Vec<&DebianPackage> {
        let mut names: Vec<&String> = self.name_to_idx.keys().collect();
        names.sort_unstable();
        names
            .into_iter()
            .filter_map(|name| self.name_to_idx.get(name).map(|&idx| &self.packages[idx]))
            .collect()
    }

    #[must_use]
    pub fn get(&self, name: &str) -> Option<&DebianPackage> {
        self.name_to_idx.get(name).map(|&idx| &self.packages[idx])
    }

    #[must_use]
    pub fn get_name_arch(&self, name: &str, arch: &str) -> Option<&DebianPackage> {
        let key = format!("{name}:{arch}");
        self.name_arch_to_idx
            .get(&key)
            .map(|&idx| &self.packages[idx])
    }

    #[must_use]
    pub fn get_name_arch_component(
        &self,
        name: &str,
        arch: &str,
        component: &str,
    ) -> Option<&DebianPackage> {
        let key = format!("{name}:{arch}:{component}");
        self.name_arch_component_to_idx
            .get(&key)
            .map(|&idx| &self.packages[idx])
    }

    #[must_use]
    pub fn get_query(&self, query: &str) -> Option<&DebianPackage> {
        if let Some((name, rest)) = query.split_once(':') {
            if let Some((arch, component)) = rest.split_once(':') {
                return self
                    .get_name_arch_component(name, arch, component)
                    .or_else(|| self.get_name_arch(name, arch))
                    .or_else(|| self.get(name));
            }

            return self.get_name_arch(name, rest).or_else(|| self.get(name));
        }

        self.get(query)
    }
}

/// The Debian architecture name for the running binary (e.g. `x86_64` ->
/// `amd64`). Single source of truth for index scoring, sync URLs, and
/// maintainer-script environments.
#[must_use]
pub fn debian_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "i386",
        "arm" => "armhf",
        other => other,
    }
}

fn name_candidate_score(pkg: &DebianPackage) -> u8 {
    let mut score = 0u8;
    if pkg.architecture == debian_arch() {
        score += 4;
    } else if pkg.architecture == "all" {
        score += 2;
    }
    if pkg.component == "main" {
        score += 1;
    }
    score
}

fn is_better_name_candidate(new_pkg: &DebianPackage, existing_pkg: &DebianPackage) -> bool {
    let new_score = name_candidate_score(new_pkg);
    let existing_score = name_candidate_score(existing_pkg);
    if new_score != existing_score {
        return new_score > existing_score;
    }

    crate::package_managers::types::compare_deb_versions(&new_pkg.version, &existing_pkg.version)
        == std::cmp::Ordering::Greater
}

fn is_better_arch_candidate(new_pkg: &DebianPackage, existing_pkg: &DebianPackage) -> bool {
    if new_pkg.component == "main" && existing_pkg.component != "main" {
        return true;
    }
    if new_pkg.component != "main" && existing_pkg.component == "main" {
        return false;
    }

    crate::package_managers::types::compare_deb_versions(&new_pkg.version, &existing_pkg.version)
        == std::cmp::Ordering::Greater
}

fn apt_lists_from_read_dir(result: std::io::Result<fs::ReadDir>) -> Result<fs::ReadDir> {
    result.context("Failed to read APT lists directory")
}

fn apt_lists_entry(result: std::io::Result<fs::DirEntry>) -> Result<fs::DirEntry> {
    result.context("Failed to read APT lists directory entry")
}

fn required_mtime(path: &Path) -> Result<std::time::SystemTime> {
    fs::metadata(path)
        .and_then(|meta| meta.modified())
        .with_context(|| format!("Failed to read mtime {}", path.display()))
}

fn hydrate_index_cache(
    cache: &mut DebianIndexCache,
    index: DebianPackageIndex,
    file_mtimes: HashMap<PathBuf, std::time::SystemTime>,
) {
    let estimated_size = index
        .packages
        .iter()
        .map(|package| package.name.len() + package.description.len() + 2)
        .sum();
    let mut search_buffer = Vec::with_capacity(estimated_size);
    let mut package_offsets = Vec::with_capacity(index.packages.len() + 1);

    for package in &index.packages {
        package_offsets.push(search_buffer.len());
        search_buffer.extend(package.name.bytes().map(|byte| byte.to_ascii_lowercase()));
        search_buffer.push(b' ');
        search_buffer.extend(
            package
                .description
                .bytes()
                .map(|byte| byte.to_ascii_lowercase()),
        );
        search_buffer.push(0);
    }
    package_offsets.push(search_buffer.len());

    cache.fst_mapping = Some(FstMappingId::from_names(
        index
            .name_to_idx
            .iter()
            .map(|(name, index)| (name.as_str(), *index as u64)),
    ));
    cache.index = Some(index);
    cache.file_mtimes = file_mtimes;
    cache.search_buffer = search_buffer;
    cache.package_offsets = package_offsets;
    cache.last_accessed = unix_now_secs();
}

pub fn ensure_index_loaded() -> Result<()> {
    let lists_dir = Path::new("/var/lib/apt/lists");
    if !lists_dir.exists() {
        *crate::core::sync::write_cache(&DEBIAN_INDEX_CACHE) = DebianIndexCache::default();
        *crate::core::sync::write_cache(&DEBIAN_MMAP_INDEX) = None;
        *crate::core::sync::write_cache(&DEBIAN_FST_INDEX) = None;
        return Ok(());
    }

    // Get current package files and their mtimes
    let mut current_files = HashMap::new();
    let entries = apt_lists_from_read_dir(fs::read_dir(lists_dir))?;
    for entry in entries {
        let entry = apt_lists_entry(entry)?;
        let path = entry.path();
        let Some(filename) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !filename.contains("_Packages")
            || path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("diff"))
        {
            continue;
        }
        let mtime = required_mtime(&path)?;
        current_files.insert(path, mtime);
    }

    let refresh =
        crate::core::sync::write_cache(&DEBIAN_INDEX_CACHE).refresh_requirement(&current_files);
    if refresh == IndexRefresh::Memory {
        return Ok(());
    }

    // The existing v8 mmap is the sole package-metadata snapshot. Legacy LZ4
    // duplicates are neither read nor rewritten. Invalid snapshots rebuild
    // from APT lists after checked archive validation fails.
    let mmap_path = paths::cache_dir().join("debian_index_v8.mmap");
    let snapshot = if refresh == IndexRefresh::Disk && disk_cache_is_fresh(&mmap_path, lists_dir) {
        match DebianMmapIndex::open(&mmap_path)
            .and_then(|mmap| mmap.deserialize().map(|index| (index, mmap)))
        {
            Ok(snapshot) => Some(snapshot),
            Err(error) => {
                tracing::debug!(%error, path = %mmap_path.display(), "Debian snapshot is unusable; rebuilding");
                None
            }
        }
    } else {
        None
    };

    if let Some((index, mmap)) = snapshot {
        tracing::debug!(
            "Mapped snapshot is fresh for the APT directory and {} Packages files, skipping rebuild",
            current_files.len()
        );
        *crate::core::sync::write_cache(&DEBIAN_MMAP_INDEX) = Some(mmap);
        *crate::core::sync::write_cache(&DEBIAN_FST_INDEX) = None;
        let mut cache = crate::core::sync::write_cache(&DEBIAN_INDEX_CACHE);
        hydrate_index_cache(&mut cache, index, current_files);
        return Ok(());
    }

    *crate::core::sync::write_cache(&DEBIAN_MMAP_INDEX) = None;
    *crate::core::sync::write_cache(&DEBIAN_FST_INDEX) = None;
    let all_files: Vec<PathBuf> = current_files.keys().cloned().collect();
    let index = rebuild_package_index(&all_files)?;
    // Release serialization buffers before hydrating in-memory search state.
    {
        if let Some(p) = mmap_path.parent() {
            fs::create_dir_all(p).with_context(|| {
                format!("Failed to create Debian cache directory: {}", p.display())
            })?;
        }
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&index)
            .map_err(|e| anyhow::anyhow!("Serialization error: {e}"))?;

        use std::io::Write;
        use tempfile::NamedTempFile;

        let parent = mmap_path.parent().unwrap_or_else(|| Path::new("."));
        // Atomic write for the sole metadata snapshot
        // CRITICAL: Must use atomic rename to avoid crashing readers holding an mmap
        let mut temp_mmap =
            NamedTempFile::new_in(parent).context("Failed to create temporary mmap file")?;
        temp_mmap
            .write_all(&bytes)
            .context("Failed to write mmap data")?;
        temp_mmap
            .as_file_mut()
            .sync_all()
            .context("Failed to sync Debian mmap index")?;
        // Capture the validated inode before publication. Reopening the path
        // could pair this native index with another writer's replacement.
        let mmap_index = DebianMmapIndex::from_file(temp_mmap.as_file())?;
        temp_mmap
            .persist(&mmap_path)
            .map_err(|error| error.error)
            .context("Failed to persist mmap file")?;
        *crate::core::sync::write_cache(&DEBIAN_MMAP_INDEX) = Some(mmap_index);

        // Build FST index for O(query_len) prefix searches
        // FST requires sorted input, so we need to sort packages by name
        let fst_path = paths::cache_dir().join("debian_index_v8.fst");
        let fst_build_start = std::time::Instant::now();

        let sorted_packages = sorted_fst_entries(
            index
                .name_to_idx
                .iter()
                .map(|(name, index)| (name.as_str(), *index as u64)),
        );

        // Build FST map: lowercased package name -> package index
        let mut fst_builder = fst::MapBuilder::memory();
        for (name, idx) in sorted_packages {
            fst_builder
                .insert(name.as_bytes(), idx)
                .with_context(|| format!("Failed to insert '{name}' into FST"))?;
        }

        let fst_bytes = fst_builder
            .into_inner()
            .context("Failed to build FST index")?;

        // Publish the complete mapping in one rename. Readers fingerprint
        // its contents rather than trusting separately published metadata.
        let mut temp_fst =
            NamedTempFile::new_in(parent).context("Failed to create temporary FST file")?;
        temp_fst
            .write_all(&fst_bytes)
            .context("Failed to write FST data")?;
        temp_fst
            .as_file_mut()
            .sync_all()
            .context("Failed to sync Debian FST index")?;
        temp_fst
            .persist(&fst_path)
            .map_err(|error| error.error)
            .context("Failed to persist FST file")?;

        tracing::debug!(
            "Built FST index with {} entries ({} bytes) in {:?}",
            index.packages.len(),
            fst_bytes.len(),
            fst_build_start.elapsed()
        );

        // Load the FST index
        if let Ok(fst_index) = FstIndex::open(&fst_path) {
            let mut fst_guard = crate::core::sync::write_cache(&DEBIAN_FST_INDEX);
            if fst_guard.is_some() {
                tracing::debug!("Replacing existing Debian FST index with updated version");
            }
            *fst_guard = Some(fst_index);
        }
    }

    let mut cache = crate::core::sync::write_cache(&DEBIAN_INDEX_CACHE);
    hydrate_index_cache(&mut cache, index, current_files);

    Ok(())
}

fn rebuild_package_index(files: &[PathBuf]) -> Result<DebianPackageIndex> {
    let mut remaining = MAX_INDEX_SNAPSHOT_BYTES;
    let mut encoded_remaining = MAX_INDEX_SNAPSHOT_BYTES;
    let mut index = DebianPackageIndex::new();
    for path in files {
        let (content, encoded_bytes) =
            read_packages_file_snapshot(path, encoded_remaining, remaining)?;
        encoded_remaining = encoded_remaining
            .checked_sub(encoded_bytes)
            .context("Encoded APT index set exceeds native byte budget")?;
        remaining = remaining
            .checked_sub(content.len() as u64)
            .context("APT index set exceeds native byte budget")?;
        let component = extract_component_from_path(path);
        let suite = extract_suite_from_path(path);
        let source_key = extract_source_key_from_path(path);
        for paragraph in status_paragraphs(&content) {
            if let Some(package) =
                parse_packages_paragraph(paragraph, &component, &suite, &source_key)?
            {
                index.add_package(package);
            }
        }
    }
    index.updated_at = jiff::Timestamp::now().as_second();
    Ok(index)
}

fn disk_cache_is_fresh(cache_path: &Path, lists_dir: &Path) -> bool {
    let Ok(cache_mtime) = fs::metadata(cache_path).and_then(|metadata| metadata.modified()) else {
        return false;
    };
    // Deletions and renames can leave every surviving file older than the
    // cache. The directory timestamp records those namespace changes.
    let Ok(directory_mtime) = required_mtime(lists_dir) else {
        return false;
    };
    if directory_mtime > cache_mtime {
        return false;
    }
    let Ok(entries) = fs::read_dir(lists_dir) else {
        return false;
    };
    let mut found_package_list = false;
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        let path = entry.path();
        let Some(filename) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !filename.contains("_Packages")
            || path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("diff"))
        {
            continue;
        }
        let Ok(package_mtime) = fs::metadata(&path).and_then(|metadata| metadata.modified()) else {
            return false;
        };
        found_package_list = true;
        if package_mtime > cache_mtime {
            return false;
        }
    }
    found_package_list
}

/// Load an optional FST only when its mapping matches the current mmap.
fn ensure_fst_loaded() {
    let fst_path = paths::cache_dir().join("debian_index_v8.fst");
    if !disk_cache_is_fresh(&fst_path, Path::new("/var/lib/apt/lists")) {
        *crate::core::sync::write_cache(&DEBIAN_FST_INDEX) = None;
        return;
    }

    // Always acquire mmap before FST when holding both locks.
    let mmap_guard = crate::core::sync::read_cache(&DEBIAN_MMAP_INDEX);
    let Some(mmap) = mmap_guard.as_ref() else {
        return;
    };
    {
        let guard = crate::core::sync::read_cache(&DEBIAN_FST_INDEX);
        if let Some(fst) = guard.as_ref()
            && !fst.is_expired()
            && fst.mapping == mmap.fst_mapping
        {
            fst.touch();
            return;
        }
    }
    let candidate = match FstIndex::open(&fst_path) {
        Ok(fst) if fst.mapping == mmap.fst_mapping => Some(fst),
        Ok(_) => None,
        Err(error) => {
            tracing::debug!(%error, "FST cache rejected; using regular search");
            None
        }
    };
    *crate::core::sync::write_cache(&DEBIAN_FST_INDEX) = candidate;
}

/// Ensure the mmap index is loaded from disk (if available).
///
/// Validates the archive and fingerprints its name mapping once on open,
/// without deserializing the full index. Subsequent accesses reuse the mapping.
#[must_use]
pub fn ensure_mmap_loaded() -> bool {
    let mmap_path = paths::cache_dir().join("debian_index_v8.mmap");
    if !disk_cache_is_fresh(&mmap_path, Path::new("/var/lib/apt/lists")) {
        *crate::core::sync::write_cache(&DEBIAN_MMAP_INDEX) = None;
        return false;
    }

    // Check if already loaded
    {
        let guard = crate::core::sync::read_cache(&DEBIAN_MMAP_INDEX);
        if let Some(ref mmap) = *guard {
            if mmap.is_expired() {
                drop(guard);
                let mut write_guard = crate::core::sync::write_cache(&DEBIAN_MMAP_INDEX);
                *write_guard = None;
            } else {
                mmap.touch();
                return true;
            }
        }
    }

    // Try to load from disk
    if let Ok(mmap_index) = DebianMmapIndex::open(&mmap_path) {
        let mut guard = crate::core::sync::write_cache(&DEBIAN_MMAP_INDEX);
        *guard = Some(mmap_index);
        tracing::debug!("Loaded mmap index from disk (zero-copy)");
        true
    } else {
        false
    }
}

pub fn get_detailed_packages() -> Result<Vec<DebianPackage>> {
    if crate::core::paths::test_mode() {
        return Ok(vec![DebianPackage {
            name: "apt".to_string(),
            version: "2.6.1".to_string(),
            description: "Debian package manager".to_string(),
            section: "admin".to_string(),
            priority: "optional".to_string(),
            installed_size: 1024,
            maintainer: "Debian".to_string(),
            architecture: "amd64".to_string(),
            depends: vec![],
            filename: "pool/main/a/apt/apt_2.6.1_amd64.deb".to_string(),
            size: 500,
            sha256: "hash".to_string(),
            homepage: "https://debian.org".to_string(),
            component: "main".to_string(),
            suite: "bookworm".to_string(),
            source_key: "deb.debian.org_debian".to_string(),
        }]);
    }
    ensure_index_loaded()?;
    let guard = crate::core::sync::read_cache(&DEBIAN_INDEX_CACHE);
    let index = guard.index.as_ref().context(
        "Debian package index not loaded. Run 'omg sync' to refresh the package database",
    )?;
    Ok(index.packages.clone())
}

pub fn get_detailed_best_candidates() -> Result<Vec<DebianPackage>> {
    if crate::core::paths::test_mode() {
        return get_detailed_packages();
    }
    ensure_index_loaded()?;
    let guard = crate::core::sync::read_cache(&DEBIAN_INDEX_CACHE);
    let index = guard.index.as_ref().context(
        "Debian package index not loaded. Run 'omg sync' to refresh the package database",
    )?;
    Ok(index.best_candidates().into_iter().cloned().collect())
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
fn fst_search(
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
fn fst_mmap_search(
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
fn simd_search_fallback(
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
                    is_installed_fast(pkg.name.as_str())?,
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
    let installed_set = installed_names()?;
    let guard = crate::core::sync::read_cache(&DEBIAN_INDEX_CACHE);
    let index = guard.index.as_ref().context(
        "Debian package index not loaded. Run 'omg sync' to refresh the package database",
    )?;
    if let Some(pkg) = index.get_query(name) {
        Ok(Some(package_with_installed_state(pkg, &installed_set)))
    } else {
        Ok(None)
    }
}

/// Cleanup expired memory-mapped indices to prevent resource leaks
///
/// Should be called periodically (e.g., every 30 minutes) to free 500MB+ mmaps
/// that haven't been accessed within the TTL window. This is a safety net for
/// long-running daemons that may accumulate stale mmap resources.
pub fn cleanup_expired_mmaps() {
    let mut mmap_guard = crate::core::sync::write_cache(&DEBIAN_MMAP_INDEX);

    if let Some(ref mmap) = *mmap_guard
        && mmap.is_expired()
    {
        let size = mmap.bytes.len();
        tracing::info!(
            "Cleaning up expired Debian mmap index (size: {} MB)",
            size / 1024 / 1024
        );
        *mmap_guard = None;
    }
}

/// Check if the mmap index is available (avoids loading full index into memory)
#[must_use]
pub fn is_mmap_available() -> bool {
    let guard = crate::core::sync::read_cache(&DEBIAN_MMAP_INDEX);
    guard.is_some()
}

/// Get updates using the mmap index with parallel version comparison.
///
/// This is the ultra-fast path that avoids loading the entire index into
/// memory: installed versions are compared against the mmap index with rayon.
#[expect(clippy::implicit_hasher)]
///
/// # Errors
/// Fails when the mmap index is not loaded (call [`ensure_mmap_loaded`]
/// first) or the archived index fails validation.
pub fn get_updates_from_mmap(
    installed_map: &std::collections::HashMap<String, &str>,
) -> Result<Vec<(String, String, String)>> {
    let mmap_guard = crate::core::sync::read_cache(&DEBIAN_MMAP_INDEX);
    let Some(ref mmap) = *mmap_guard else {
        anyhow::bail!("Mmap index not available");
    };

    mmap.touch(); // Update access time for TTL

    // Get zero-copy access to all packages
    let packages = mmap.packages()?;

    // Parallel version comparison using rayon
    let updates: Vec<(String, String, String)> = packages
        .par_iter()
        .filter_map(|pkg| {
            // Convert archived strings to &str using rkyv's archived string access
            let pkg_name: &str = pkg.name.as_str();
            let pkg_version: &str = pkg.version.as_str();

            let installed_ver = installed_version_for_arch(
                installed_map,
                pkg_name,
                pkg.architecture.as_str(),
                debian_arch(),
            )?;
            (crate::package_managers::types::compare_deb_versions(pkg_version, installed_ver)
                == std::cmp::Ordering::Greater)
                .then(|| {
                    (
                        pkg_name.to_string(),
                        (*installed_ver).to_string(),
                        pkg_version.to_string(),
                    )
                })
        })
        .collect();

    Ok(best_update_versions(updates))
}

pub(crate) fn best_update_versions(
    updates: impl IntoIterator<Item = (String, String, String)>,
) -> Vec<(String, String, String)> {
    let mut best = HashMap::<String, (String, String)>::new();
    for (name, old_version, new_version) in updates {
        let replace = best.get(&name).is_none_or(|(_, existing_new)| {
            crate::package_managers::types::compare_deb_versions(&new_version, existing_new)
                == std::cmp::Ordering::Greater
        });
        if replace {
            best.insert(name, (old_version, new_version));
        }
    }
    let mut updates: Vec<_> = best
        .into_iter()
        .map(|(name, (old_version, new_version))| (name, old_version, new_version))
        .collect();
    updates.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    updates
}

/// Clean the APT package cache at `/var/cache/apt/archives/`
///
/// Removes all `.deb` files from:
/// - `/var/cache/apt/archives/`
/// - `/var/cache/apt/archives/partial/`
///
/// Returns `(files_removed, bytes_freed)`
pub fn clean_package_cache() -> Result<(usize, u64)> {
    if crate::core::paths::test_mode() {
        return Ok((5, 50_000_000)); // 5 files, 50 MB
    }

    let cache_dir = Path::new("/var/cache/apt/archives");
    let (removed_main, freed_main) = remove_deb_files(cache_dir)?;
    let (removed_partial, freed_partial) = remove_deb_files(&cache_dir.join("partial"))?;
    Ok((removed_main + removed_partial, freed_main + freed_partial))
}

fn remove_deb_files(dir: &Path) -> Result<(usize, u64)> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Failed to read APT cache directory {}", dir.display()));
        }
    };

    let mut removed = 0;
    let mut freed = 0u64;
    for entry in entries {
        let path = entry
            .with_context(|| format!("Failed to read APT cache directory {}", dir.display()))?
            .path();
        let Some(filename) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !filename
            .rsplit_once('.')
            .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("deb"))
        {
            continue;
        }
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("Failed to inspect APT cache entry {}", path.display()))?;
        if !meta.file_type().is_file() && !meta.file_type().is_symlink() {
            continue;
        }
        fs::remove_file(&path)
            .with_context(|| format!("Failed to remove APT cache file {}", path.display()))?;
        freed += meta.len();
        removed += 1;
    }
    Ok((removed, freed))
}

#[cfg(test)]
mod native_validation_tests;
#[cfg(test)]
mod security_inventory_tests;
#[cfg(test)]
mod tests;
