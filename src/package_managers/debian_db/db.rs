//! Pure Rust Debian/Ubuntu package database parser and index.
//!
//! Parses `/var/lib/apt/lists/*_Packages` and `/var/lib/dpkg/status` directly
//! and provides zero-copy `rkyv` archived lookups with an FST prefix index.

#![cfg(any(feature = "debian", feature = "debian-pure"))]

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

use ahash::{AHashMap, AHashSet};
use anyhow::{Context, Result};
use fst::{Map, Streamer};
use rayon::prelude::*;
use rkyv::util::AlignedVec;
use sha2::{Digest, Sha256};
use std::sync::RwLock;

use crate::core::paths;
use crate::core::{Package, PackageSource};

mod apt_lists;
mod installed;
mod native;
mod search;
mod sizes;
mod status;

use crate::package_managers::types::FileStamp;
#[cfg(test)]
use apt_lists::parse_packages_paragraph;
use apt_lists::{
    extract_component_from_path, extract_source_key_from_path, extract_suite_from_path,
    is_packages_index_name, parse_packages_paragraph_with_scratch,
};
pub(super) use native::read_native_bytes;
use native::{read_packages_file_snapshot, status_paragraphs};

pub(crate) use apt_lists::validate_native_packages;
use installed::installed_names;
pub use installed::{
    DpkgPackageEntry, get_counts_fast, get_installed_info_fast, is_installed_fast,
    list_explicit_fast, list_installed_fast,
};
pub use search::{get_info_fast, search_fast};
pub use sizes::{get_all_packages_with_sizes, get_package_size, get_package_size_tree};
pub use status::{
    get_package_dependencies, get_package_version, is_package_auto_installed, list_orphans_fast,
    lookup_package_dependencies, security_inventory,
};
pub(crate) use status::{installed_version_for_arch, validate_native_status};

/// TTL for cache eviction safety net (30 minutes)
const CACHE_TTL_SECS: u64 = 30 * 60;
const MAX_INDEX_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;

fn read_index_snapshot(path: &Path, limit: u64) -> Result<AlignedVec> {
    read_index_snapshot_file(&open_index_snapshot(path)?, limit)
}

fn open_index_snapshot(path: &Path) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("Failed to open index snapshot at {}", path.display()))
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
    let capacity = usize::try_from(metadata.len()).unwrap_or(0);
    let mut bytes = AlignedVec::with_capacity(capacity);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DpkgFileIdentity {
    stamp: crate::package_managers::types::FileStamp,
    modified: std::time::SystemTime,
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
            stamp: crate::package_managers::types::FileStamp::from_metadata(&metadata),
            modified: metadata.modified()?,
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

/// Global owned snapshot of the on-disk mmap-format index.
static DEBIAN_MMAP_INDEX: LazyLock<RwLock<Option<DebianMmapIndex>>> =
    LazyLock::new(|| RwLock::new(None));

/// Global FST index for `O(query_len)` prefix searches
/// FST provides logarithmic complexity for prefix matching vs O(n) full scan
static DEBIAN_FST_INDEX: LazyLock<RwLock<Option<FstIndex>>> = LazyLock::new(|| RwLock::new(None));

/// Single-flight guard preventing concurrent index rebuilds.
static DEBIAN_INDEX_REBUILD_LOCK: LazyLock<std::sync::Mutex<()>> =
    LazyLock::new(|| std::sync::Mutex::new(()));

/// Canonical name-to-row identity, independent of timestamps and file names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FstMappingId([u8; 32]);

fn sorted_fst_entries_with<'a>(
    names: impl IntoIterator<Item = (&'a str, u64)>,
    is_better: impl Fn(u64, u64) -> bool,
) -> Vec<(String, u64)> {
    let mut entries: AHashMap<String, u64> = AHashMap::new();
    for (name, index) in names {
        entries
            .entry(name.to_lowercase())
            .and_modify(|previous| {
                if is_better(index, *previous) {
                    *previous = index;
                }
            })
            .or_insert(index);
    }
    let mut entries: Vec<_> = entries.into_iter().collect();
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    entries
}

fn sorted_fst_entries(index: &DebianPackageIndex) -> Vec<(String, u64)> {
    sorted_fst_entries_with(
        index
            .name_to_idx
            .iter()
            .map(|(name, idx)| (name.as_str(), *idx as u64)),
        |candidate, current| {
            let Some(new_pkg) = index.packages.get(candidate as usize) else {
                return false;
            };
            let Some(existing_pkg) = index.packages.get(current as usize) else {
                return true;
            };
            if is_better_name_candidate(new_pkg, existing_pkg) {
                true
            } else if is_better_name_candidate(existing_pkg, new_pkg) {
                false
            } else {
                candidate > current
            }
        },
    )
}

fn sorted_archived_fst_entries(archive: &rkyv::Archived<DebianPackageIndex>) -> Vec<(String, u64)> {
    sorted_fst_entries_with(
        archive
            .name_to_idx
            .iter()
            .map(|(name, idx)| (name.as_str(), u64::from(u32::from(*idx)))),
        |candidate, current| {
            let Some(new_pkg) = archive.packages.get(candidate as usize) else {
                return false;
            };
            let Some(existing_pkg) = archive.packages.get(current as usize) else {
                return true;
            };
            if is_better_name_candidate_fields(
                new_pkg.architecture.as_str(),
                new_pkg.component.as_str(),
                new_pkg.version.as_str(),
                existing_pkg.architecture.as_str(),
                existing_pkg.component.as_str(),
                existing_pkg.version.as_str(),
            ) {
                true
            } else if is_better_name_candidate_fields(
                existing_pkg.architecture.as_str(),
                existing_pkg.component.as_str(),
                existing_pkg.version.as_str(),
                new_pkg.architecture.as_str(),
                new_pkg.component.as_str(),
                new_pkg.version.as_str(),
            ) {
                false
            } else {
                candidate > current
            }
        },
    )
}

impl FstMappingId {
    fn hash_entry(hash: &mut Sha256, name: &[u8], index: u64) {
        hash.update((name.len() as u64).to_le_bytes());
        hash.update(name);
        hash.update(index.to_le_bytes());
    }

    fn from_entries(entries: &[(String, u64)]) -> Self {
        let mut hash = Sha256::new();
        for (name, index) in entries {
            Self::hash_entry(&mut hash, name.as_bytes(), *index);
        }
        Self(hash.finalize().into())
    }

    #[cfg(test)]
    fn from_names<'a>(names: impl IntoIterator<Item = (&'a str, u64)>) -> Self {
        Self::from_entries(&sorted_fst_entries_with(names, |candidate, current| {
            candidate > current
        }))
    }

    #[cfg(test)]
    fn from_index(index: &DebianPackageIndex) -> Self {
        Self::from_entries(&sorted_fst_entries(index))
    }

    fn from_archive(archive: &rkyv::Archived<DebianPackageIndex>) -> Self {
        Self::from_entries(&sorted_archived_fst_entries(archive))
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

    fn from_bytes_with_mapping(bytes: AlignedVec, mapping: FstMappingId) -> Result<Self> {
        let map = Map::new(bytes).map_err(|e| anyhow::anyhow!("Corrupted FST index: {e}"))?;
        map.as_fst().verify().context("Corrupted FST checksum")?;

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
    file_identity: FileStamp,
    last_accessed: AtomicU64,
}

impl DebianMmapIndex {
    /// Open and validate an existing read-only package index.
    pub fn open(path: &Path) -> Result<Self> {
        Self::from_file(&open_index_snapshot(path)?)
    }

    fn matches_path(&self, path: &Path) -> bool {
        fs::symlink_metadata(path).is_ok_and(|meta| {
            meta.is_file() && self.file_identity == FileStamp::from_metadata(&meta)
        })
    }

    fn from_file(file: &fs::File) -> Result<Self> {
        let file_identity = FileStamp::from_metadata(&file.metadata()?);
        let bytes = read_index_snapshot_file(file, MAX_INDEX_SNAPSHOT_BYTES)?;
        anyhow::ensure!(
            file_identity == FileStamp::from_metadata(&file.metadata()?),
            "Debian index snapshot changed during read"
        );
        Self::from_bytes(bytes, file_identity)
    }

    fn from_bytes(bytes: AlignedVec, file_identity: FileStamp) -> Result<Self> {
        let archive =
            rkyv::access::<rkyv::Archived<DebianPackageIndex>, rkyv::rancor::Error>(&bytes)
                .map_err(|error| anyhow::anyhow!("Corrupted Debian package index: {error}"))?;
        let fst_mapping = FstMappingId::from_archive(archive);
        Ok(Self {
            bytes,
            fst_mapping,
            file_identity,
            last_accessed: AtomicU64::new(unix_now_secs()),
        })
    }

    fn from_serialized(
        bytes: AlignedVec,
        fst_mapping: FstMappingId,
        file_identity: FileStamp,
    ) -> Result<Self> {
        let _ = rkyv::access::<rkyv::Archived<DebianPackageIndex>, rkyv::rancor::Error>(&bytes)
            .map_err(|error| anyhow::anyhow!("Corrupted Debian package index: {error}"))?;
        Ok(Self {
            bytes,
            fst_mapping,
            file_identity,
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
        let host_arch = debian_arch();
        let index = if let Some((name, rest)) = query.split_once(':') {
            if let Some((architecture, component)) = rest.split_once(':') {
                archive
                    .name_arch_component_to_idx
                    .get(query)
                    .or_else(|| {
                        (architecture == host_arch).then(|| {
                            archive
                                .name_arch_component_to_idx
                                .get(format!("{name}:all:{component}").as_str())
                        })?
                    })
                    .or_else(|| {
                        archive
                            .name_arch_to_idx
                            .get(format!("{name}:{architecture}").as_str())
                    })
                    .or_else(|| {
                        (architecture == host_arch)
                            .then(|| archive.name_arch_to_idx.get(format!("{name}:all").as_str()))?
                    })
            } else {
                archive.name_arch_to_idx.get(query).or_else(|| {
                    (rest == host_arch)
                        .then(|| archive.name_arch_to_idx.get(format!("{name}:all").as_str()))?
                })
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
    /// Installed size in bytes (converted from Debian `Packages` KiB at ingestion).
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
            name: DpkgPackageEntry::selector(self.name.clone(), &self.architecture),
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
    result.installed = installed_set.contains(result.name.as_str());
    result
}

fn archived_package_to_package(
    package: &rkyv::Archived<DebianPackage>,
    installed: bool,
) -> Package {
    Package {
        name: DpkgPackageEntry::selector(package.name.to_string(), package.architecture.as_str()),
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
        if let Some(existing_idx) = self
            .name_arch_component_to_idx
            .get(&name_arch_component_key)
            .copied()
        {
            if let Some(existing_pkg) = self.packages.get(existing_idx)
                && is_better_arch_candidate(&pkg, existing_pkg)
            {
                self.name_arch_component_to_idx
                    .insert(name_arch_component_key, idx);
            }
        } else {
            self.name_arch_component_to_idx
                .insert(name_arch_component_key, idx);
        }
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

    /// One deterministic best candidate per `(name, architecture)` pair, ordered by key.
    #[must_use]
    pub fn best_arch_candidates(&self) -> Vec<&DebianPackage> {
        let mut keys: Vec<&String> = self.name_arch_to_idx.keys().collect();
        keys.sort_unstable();
        keys.into_iter()
            .filter_map(|key| {
                self.name_arch_to_idx
                    .get(key)
                    .map(|&idx| &self.packages[idx])
            })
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
        let host_arch = debian_arch();
        if let Some((name, rest)) = query.split_once(':') {
            if let Some((arch, component)) = rest.split_once(':') {
                return self
                    .get_name_arch_component(name, arch, component)
                    .or_else(|| {
                        (arch == host_arch)
                            .then(|| self.get_name_arch_component(name, "all", component))?
                    })
                    .or_else(|| self.get_name_arch(name, arch))
                    .or_else(|| (arch == host_arch).then(|| self.get_name_arch(name, "all"))?);
            }

            return self
                .get_name_arch(name, rest)
                .or_else(|| (rest == host_arch).then(|| self.get_name_arch(name, "all"))?);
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

fn candidate_score(architecture: &str, component: &str) -> u8 {
    let mut score = 0u8;
    if architecture == debian_arch() {
        score += 4;
    } else if architecture == "all" {
        score += 2;
    }
    if component == "main" {
        score += 1;
    }
    score
}

fn is_better_name_candidate_fields(
    new_arch: &str,
    new_component: &str,
    new_version: &str,
    existing_arch: &str,
    existing_component: &str,
    existing_version: &str,
) -> bool {
    let new_score = candidate_score(new_arch, new_component);
    let existing_score = candidate_score(existing_arch, existing_component);
    if new_score != existing_score {
        return new_score > existing_score;
    }

    crate::package_managers::types::compare_deb_versions(new_version, existing_version)
        == std::cmp::Ordering::Greater
}

fn is_better_name_candidate(new_pkg: &DebianPackage, existing_pkg: &DebianPackage) -> bool {
    is_better_name_candidate_fields(
        &new_pkg.architecture,
        &new_pkg.component,
        &new_pkg.version,
        &existing_pkg.architecture,
        &existing_pkg.component,
        &existing_pkg.version,
    )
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

#[cfg(test)]
fn hydrate_index_cache(
    cache: &mut DebianIndexCache,
    index: DebianPackageIndex,
    file_mtimes: HashMap<PathBuf, std::time::SystemTime>,
) {
    let fst_mapping = FstMappingId::from_index(&index);
    hydrate_index_cache_with_mapping(cache, index, file_mtimes, fst_mapping);
}

fn hydrate_index_cache_with_mapping(
    cache: &mut DebianIndexCache,
    index: DebianPackageIndex,
    file_mtimes: HashMap<PathBuf, std::time::SystemTime>,
    fst_mapping: FstMappingId,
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

    cache.fst_mapping = Some(fst_mapping);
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
        if !is_packages_index_name(filename) {
            continue;
        }
        let mtime = required_mtime(&path)?;
        current_files.insert(path, mtime);
    }

    if crate::core::sync::write_cache(&DEBIAN_INDEX_CACHE).refresh_requirement(&current_files)
        == IndexRefresh::Memory
    {
        return Ok(());
    }

    let _rebuild_guard = DEBIAN_INDEX_REBUILD_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
        let fst_mapping = mmap.fst_mapping;
        *crate::core::sync::write_cache(&DEBIAN_MMAP_INDEX) = Some(mmap);
        *crate::core::sync::write_cache(&DEBIAN_FST_INDEX) = None;
        let mut cache = crate::core::sync::write_cache(&DEBIAN_INDEX_CACHE);
        hydrate_index_cache_with_mapping(&mut cache, index, current_files, fst_mapping);
        return Ok(());
    }

    let all_files: Vec<PathBuf> = current_files.keys().cloned().collect();
    let index = rebuild_package_index(&all_files)?;
    let sorted_packages = sorted_fst_entries(&index);
    let fst_mapping = FstMappingId::from_entries(&sorted_packages);

    let (mmap_index, fst_index) = {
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
        let persisted_mmap = temp_mmap
            .persist(&mmap_path)
            .map_err(|error| error.error)
            .context("Failed to persist mmap file")?;
        let file_identity = FileStamp::from_metadata(&persisted_mmap.metadata()?);
        let mmap_index = DebianMmapIndex::from_serialized(bytes, fst_mapping, file_identity)?;

        // Build FST index for O(query_len) prefix searches
        let fst_path = paths::cache_dir().join("debian_index_v8.fst");
        let fst_build_start = std::time::Instant::now();

        // Build FST map: lowercased package name -> package index
        let mut fst_builder = fst::MapBuilder::memory();
        for (name, idx) in &sorted_packages {
            fst_builder
                .insert(name.as_bytes(), *idx)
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

        let mut fst_aligned = AlignedVec::with_capacity(fst_bytes.len());
        fst_aligned.extend_from_slice(&fst_bytes);
        let fst_index = match FstIndex::from_bytes_with_mapping(fst_aligned, fst_mapping) {
            Ok(fst_index) => Some(fst_index),
            Err(error) => {
                tracing::warn!(
                    %error,
                    path = %fst_path.display(),
                    "Failed to validate freshly built Debian FST index"
                );
                None
            }
        };

        (mmap_index, fst_index)
    };
    drop(sorted_packages);

    *crate::core::sync::write_cache(&DEBIAN_MMAP_INDEX) = Some(mmap_index);
    *crate::core::sync::write_cache(&DEBIAN_FST_INDEX) = fst_index;
    let mut cache = crate::core::sync::write_cache(&DEBIAN_INDEX_CACHE);
    hydrate_index_cache_with_mapping(&mut cache, index, current_files, fst_mapping);

    Ok(())
}

fn rebuild_package_index(files: &[PathBuf]) -> Result<DebianPackageIndex> {
    let mut remaining = MAX_INDEX_SNAPSHOT_BYTES;
    let mut encoded_remaining = MAX_INDEX_SNAPSHOT_BYTES;
    let mut index = DebianPackageIndex::new();
    let mut seen_fields = AHashSet::new();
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
            if let Some(package) = parse_packages_paragraph_with_scratch(
                paragraph,
                &component,
                &suite,
                &source_key,
                &mut seen_fields,
            )? {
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
        if !is_packages_index_name(filename) {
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

    // Check if already loaded and still matches the current on-disk file identity
    {
        let guard = crate::core::sync::read_cache(&DEBIAN_MMAP_INDEX);
        if let Some(ref mmap) = *guard {
            if mmap.is_expired() || !mmap.matches_path(&mmap_path) {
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
    match DebianMmapIndex::open(&mmap_path) {
        Ok(mmap_index) => {
            let mut guard = crate::core::sync::write_cache(&DEBIAN_MMAP_INDEX);
            *guard = Some(mmap_index);
            tracing::debug!("Loaded mmap index from disk (zero-copy)");
            true
        }
        Err(error) => {
            if error
                .downcast_ref::<std::io::Error>()
                .is_none_or(|io| io.kind() != std::io::ErrorKind::NotFound)
            {
                tracing::warn!(
                    %error,
                    path = %mmap_path.display(),
                    "Failed to open Debian mmap index from disk; falling back to full index"
                );
            }
            false
        }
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

pub fn get_detailed_arch_candidates() -> Result<Vec<DebianPackage>> {
    if crate::core::paths::test_mode() {
        return get_detailed_packages();
    }
    ensure_index_loaded()?;
    let guard = crate::core::sync::read_cache(&DEBIAN_INDEX_CACHE);
    let index = guard.index.as_ref().context(
        "Debian package index not loaded. Run 'omg sync' to refresh the package database",
    )?;
    Ok(index.best_arch_candidates().into_iter().cloned().collect())
}

/// Evict expired Debian index caches (`DEBIAN_MMAP_INDEX`, `DEBIAN_FST_INDEX`,
/// and `DEBIAN_INDEX_CACHE`) to prevent unbounded memory retention in
/// long-running daemons.
pub fn cleanup_expired_mmaps() {
    {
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
    {
        let mut fst_guard = crate::core::sync::write_cache(&DEBIAN_FST_INDEX);
        if let Some(ref fst_index) = *fst_guard
            && fst_index.is_expired()
        {
            tracing::info!("Cleaning up expired Debian FST index");
            *fst_guard = None;
        }
    }
    {
        let mut index_guard = crate::core::sync::write_cache(&DEBIAN_INDEX_CACHE);
        if index_guard.index.is_some() && is_access_expired(index_guard.last_accessed) {
            tracing::info!("Cleaning up expired Debian in-memory package index");
            *index_guard = DebianIndexCache::default();
        }
    }
}

/// Check if the mmap index is available (avoids loading full index into memory)
#[must_use]
pub fn is_mmap_available() -> bool {
    let guard = crate::core::sync::read_cache(&DEBIAN_MMAP_INDEX);
    guard.is_some()
}

/// Compare a single available package against the installed map and return
/// `(selector, installed_version, available_version)` when it is an upgrade.
pub(crate) fn update_candidate_for_package(
    installed_map: &AHashMap<(&str, &str), &str>,
    pkg_name: &str,
    pkg_arch: &str,
    pkg_version: &str,
    host_arch: &str,
) -> Option<(String, String, String)> {
    let installed_ver = installed_version_for_arch(installed_map, pkg_name, pkg_arch, host_arch)?;
    if pkg_version == installed_ver {
        return None;
    }
    (crate::package_managers::types::compare_deb_versions(pkg_version, installed_ver)
        == std::cmp::Ordering::Greater)
        .then(|| {
            let selector = if !pkg_arch.is_empty() && pkg_arch != host_arch && pkg_arch != "all" {
                format!("{pkg_name}:{pkg_arch}")
            } else {
                pkg_name.to_string()
            };
            (selector, installed_ver.to_string(), pkg_version.to_string())
        })
}

/// Get updates using the mmap index with parallel version comparison.
///
/// # Errors
/// Fails when the mmap index is not loaded (call [`ensure_mmap_loaded`]
/// first) or the archived index fails validation.
pub fn get_updates_from_mmap(
    installed_map: &AHashMap<(&str, &str), &str>,
) -> Result<Vec<(String, String, String)>> {
    let mmap_guard = crate::core::sync::read_cache(&DEBIAN_MMAP_INDEX);
    let Some(ref mmap) = *mmap_guard else {
        anyhow::bail!("Mmap index not available");
    };

    mmap.touch();

    let packages = mmap.packages()?;
    let host_arch = debian_arch();

    let updates: Vec<(String, String, String)> = packages
        .par_iter()
        .filter_map(|pkg| {
            update_candidate_for_package(
                installed_map,
                pkg.name.as_str(),
                pkg.architecture.as_str(),
                pkg.version.as_str(),
                host_arch,
            )
        })
        .collect();

    Ok(best_update_versions(updates))
}

pub(crate) fn best_update_versions(
    updates: impl IntoIterator<Item = (String, String, String)>,
) -> Vec<(String, String, String)> {
    let mut best = AHashMap::<String, (String, String)>::new();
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
