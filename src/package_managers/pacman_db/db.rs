//! Pure Rust pacman database parser.
//!
//! Parses /var/lib/pacman/sync/*.db and /var/lib/pacman/local/ without
//! libalpm via direct tar.gz/tar.zst parsing. First load parses all DBs;
//! subsequent lookups are served from the in-memory cache.

use crate::package_managers::types::Version;
use ahash::{AHashMap, AHashSet};
use alpm_db;
use alpm_repo_db;
use anyhow::{Context, Result};
use flate2::read::MultiGzDecoder;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{BufReader, Cursor, Read, Seek, Write};
use std::os::unix::{
    ffi::OsStrExt,
    fs::{MetadataExt, OpenOptionsExt},
};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;
use tracing::instrument;

use crate::core::pacman_conf::{PacmanConfig, RepoUsage};
use crate::core::paths;
use crate::runtimes::common::{BudgetedReader, BudgetedSink, BudgetedWriter, decode_xz_to};

/// TTL for cache eviction safety net (30 minutes)
const CACHE_TTL_SECS: u64 = 30 * 60;
const MAX_DESC_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SYNC_ENTRIES: usize = 100_000;
const MAX_DERIVED_CACHE_BYTES: u64 = 512 * 1024 * 1024;
const SYNC_CACHE_NAME: &str = "sync_db_source_v5";
const LOCAL_CACHE_NAME: &str = "local_db_source_v6";

/// Sync database cache, validated against its source identity on reuse.
static SYNC_DB_CACHE: std::sync::LazyLock<RwLock<DbCache>> =
    std::sync::LazyLock::new(|| RwLock::new(DbCache::default()));

/// Local database cache, validated against its source identity on reuse.
static LOCAL_DB_CACHE: std::sync::LazyLock<RwLock<LocalDbCache>> =
    std::sync::LazyLock::new(|| RwLock::new(LocalDbCache::default()));

#[derive(Default, Serialize, Deserialize)]
struct DbCache {
    packages: Vec<RepositoryPackages>,
    last_modified: Option<SyncDbEpoch>,
    /// Unix timestamp in seconds (0 = unset), updated atomically under a read lock.
    #[serde(skip)]
    last_accessed: AtomicU64,
}

#[derive(Serialize, Deserialize)]
struct RepositoryPackages {
    name: String,
    usage: RepoUsage,
    packages: std::result::Result<HashMap<String, SyncDbPackage>, String>,
}

impl DbCache {
    fn validate_usage(&self, usage: RepoUsage) -> Result<()> {
        for repository in &self.packages {
            if !repository.usage.intersects(usage) {
                continue;
            }
            repository.packages.as_ref().map_err(|error| {
                anyhow::anyhow!(
                    "Repository '{}' is unavailable or incomplete: {error}. Run 'omg sync' and retry",
                    repository.name
                )
            })?;
        }
        Ok(())
    }

    fn get_validated(&self, name: &str, usage: RepoUsage) -> Option<&SyncDbPackage> {
        for repository in &self.packages {
            if !repository.usage.intersects(usage) {
                continue;
            }
            if let Ok(packages) = repository.packages.as_ref()
                && let Some(package) = packages.get(name)
            {
                return Some(package);
            }
        }
        None
    }

    fn select(&self, usage: RepoUsage) -> Result<AHashMap<&str, &SyncDbPackage>> {
        let capacity = self
            .packages
            .iter()
            .filter(|repository| repository.usage.intersects(usage))
            .filter_map(|repository| repository.packages.as_ref().ok().map(HashMap::len))
            .sum();
        let mut selected = AHashMap::with_capacity(capacity);
        for repository in &self.packages {
            if !repository.usage.intersects(usage) {
                continue;
            }
            let packages = repository.packages.as_ref().map_err(|error| {
                anyhow::anyhow!(
                    "Repository '{}' is unavailable or incomplete: {error}. Run 'omg sync' and retry",
                    repository.name
                )
            })?;
            for (name, package) in packages {
                selected.entry(name.as_str()).or_insert(package);
            }
        }
        Ok(selected)
    }
}

fn load_sync_packages(sync_dir: &Path) -> Result<Vec<RepositoryPackages>> {
    let config = PacmanConfig::parse(paths::pacman_conf_path())
        .context("Failed to read pacman repository policy")?;
    let available: AHashMap<_, _> = collect_sync_db_paths_with_config(sync_dir, &config)?
        .into_iter()
        .map(|(path, name)| (name, path))
        .collect();
    Ok(config
        .repos
        .par_iter()
        .map(|repo| {
            let path = available
                .get(&repo.name)
                .cloned()
                .unwrap_or_else(|| sync_dir.join(format!("{}.db", repo.name)));
            RepositoryPackages {
                name: repo.name.clone(),
                usage: repo.usage,
                packages: parse_sync_db(&path, &repo.name)
                    .map_err(|error| format!("{}: {error:#}", path.display())),
            }
        })
        .collect())
}

#[cfg(test)]
fn collect_sync_db_paths(sync_dir: &Path) -> Result<Vec<(PathBuf, String)>> {
    if !sync_dir.exists() {
        return Ok(Vec::new());
    }
    let config = crate::core::pacman_conf::PacmanConfig::parse(paths::pacman_conf_path())
        .context("Failed to read pacman repository priority")?;
    collect_sync_db_paths_with_config(sync_dir, &config)
}

fn collect_sync_db_paths_with_config(
    sync_dir: &Path,
    config: &PacmanConfig,
) -> Result<Vec<(PathBuf, String)>> {
    if !sync_dir.exists() {
        return Ok(Vec::new());
    }

    let repo_order = config.get_repo_names();
    let mut available = AHashMap::with_capacity(repo_order.len());

    for entry in std::fs::read_dir(sync_dir).with_context(|| {
        format!(
            "Failed to read pacman sync directory {}",
            sync_dir.display()
        )
    })? {
        let entry = entry.with_context(|| {
            format!(
                "Failed to read pacman sync directory entry in {}",
                sync_dir.display()
            )
        })?;
        let path = entry.path();
        let meta = entry.metadata().with_context(|| {
            format!(
                "Failed to read pacman sync file metadata {}",
                path.display()
            )
        })?;
        if !meta.is_file() {
            continue;
        }

        // Only process .db files (not .db.sig or other extensions; libalpm opens exact `.db`)
        if path.extension() != Some(std::ffi::OsStr::new("db")) {
            continue;
        }

        if let Some(name) = path.file_stem().and_then(|name| name.to_str()) {
            available.insert(name.to_string(), path);
        }
    }

    Ok(repo_order
        .into_iter()
        .filter_map(|name| available.remove(name).map(|path| (path, name.to_string())))
        .collect())
}

#[derive(Default, Serialize, Deserialize)]
struct LocalDbCache {
    packages: HashMap<String, LocalDbPackage>,
    last_modified: Option<LocalDbEpoch>,
    /// Unix timestamp in seconds (0 = unset), updated atomically under a read lock.
    #[serde(skip)]
    last_accessed: AtomicU64,
}

/// A package entry from the sync database
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncDbPackage {
    pub name: String,
    #[serde(deserialize_with = "deserialize_package_version")]
    pub version: Version,
    pub desc: String,
    pub filename: String,
    pub csize: u64, // Compressed size (download size)
    pub isize: u64, // Installed size
    pub url: String,
    pub arch: String,
    pub repo: String,
    pub licenses: Vec<String>,
    pub depends: Vec<String>,
    pub makedepends: Vec<String>,
    pub optdepends: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    pub provides: Vec<String>,
    pub conflicts: Vec<String>,
    pub replaces: Vec<String>,
}

impl Default for SyncDbPackage {
    fn default() -> Self {
        Self {
            name: String::new(),
            version: super::super::types::zero_version(),
            desc: String::new(),
            filename: String::new(),
            csize: 0,
            isize: 0,
            url: String::new(),
            arch: String::new(),
            repo: String::new(),
            licenses: Vec::new(),
            depends: Vec::new(),
            makedepends: Vec::new(),
            optdepends: Vec::new(),
            groups: Vec::new(),
            provides: Vec::new(),
            conflicts: Vec::new(),
            replaces: Vec::new(),
        }
    }
}

/// A package from the local database
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalDbPackage {
    pub name: String,
    #[serde(deserialize_with = "deserialize_package_version")]
    pub version: Version,
    pub desc: String,
    pub install_date: String,
    pub url: Option<String>,
    pub size: u64,
    pub licenses: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    pub explicit: bool, // Explicitly installed vs dependency
    /// Runtime dependencies this package declares (`%DEPENDS%`).
    ///
    /// Reverse dependencies are derived from these sets at query time (see
    /// [`compute_required_names`]): modern pacman never writes
    /// `%REQUIREDBY%`/`%OPTFOR%` sections into local desc files, so trusting
    /// such fields made every non-explicit package look like an orphan.
    pub depends: Vec<String>,
    /// Optional dependencies this package declares (`%OPTDEPENDS%`).
    #[serde(default)]
    pub optdepends: Vec<String>,
    /// Virtual packages/capabilities this package satisfies (`%PROVIDES%`).
    pub provides: Vec<String>,
}

impl Default for LocalDbPackage {
    fn default() -> Self {
        Self {
            name: String::new(),
            version: super::super::types::zero_version(),
            desc: String::new(),
            install_date: String::new(),
            url: None,
            size: 0,
            licenses: Vec::new(),
            groups: Vec::new(),
            explicit: false,
            depends: Vec::new(),
            optdepends: Vec::new(),
            provides: Vec::new(),
        }
    }
}

/// Parse a sync database file (core.db, extra.db, multilib.db)
/// Returns a `HashMap` of package name -> `SyncDbPackage`
pub fn parse_sync_db(path: &Path, repo_name: &str) -> Result<HashMap<String, SyncDbPackage>> {
    let mut packages = HashMap::with_capacity(256);
    parse_sync_db_into(
        path,
        repo_name,
        &|desc| desc.into_package(repo_name),
        &mut |entry, package| {
            anyhow::ensure!(
                packages.insert(package.name.clone(), package).is_none(),
                "Duplicate package identity in {} from repository {repo_name}",
                entry.display()
            );
            Ok(())
        },
    )?;
    Ok(packages)
}

/// Validate the entire catalog while retaining only one requested package.
/// Unrelated metadata, duplicate names and the compressed footer still matter.
pub(crate) fn parse_sync_db_package(
    path: &Path,
    repo_name: &str,
    name: &str,
) -> Result<Option<SyncDbPackage>> {
    let (target_repo, target_name) = name
        .split_once('/')
        .map_or((None, name), |(repo, pkg)| (Some(repo), pkg));
    let repo_matches = target_repo.is_none_or(|repo| repo == repo_name);
    let mut names = AHashSet::with_capacity(256);
    let mut selected = None;
    parse_sync_db_into(
        path,
        repo_name,
        &|desc| {
            let identity = desc.name().to_owned();
            let package =
                (repo_matches && identity == target_name).then(|| desc.into_package(repo_name));
            (identity, package)
        },
        &mut |entry, (identity, package)| {
            anyhow::ensure!(
                names.insert(identity),
                "Duplicate package identity in {} from repository {repo_name}",
                entry.display()
            );
            if let Some(package) = package {
                selected = Some(package);
            }
            Ok(())
        },
    )?;
    Ok(selected)
}

fn parse_sync_db_into<T: Send>(
    path: &Path,
    repo_name: &str,
    project: &(impl Fn(ParsedSyncDesc) -> T + Sync),
    collect: &mut impl FnMut(&Path, T) -> Result<()>,
) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("Failed to open {}", path.display()))?;
    anyhow::ensure!(
        file.metadata()?.is_file(),
        "Pacman sync database is not a regular file: {}",
        path.display()
    );

    let reader: Box<dyn Read> = {
        let mut probe = [0u8; 263];
        let probe_len = file.read(&mut probe)?;
        file.rewind()?;

        if probe.starts_with(&[0x1f, 0x8b]) {
            Box::new(BudgetedReader::new(
                MultiGzDecoder::new(file),
                BudgetedSink::max_budget(),
            ))
        } else if probe.starts_with(b"BZh") {
            Box::new(BudgetedReader::new(
                bzip2::read::MultiBzDecoder::new(file),
                BudgetedSink::max_budget(),
            ))
        } else if probe.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            let decoder = ruzstd::decoding::StreamingDecoder::new(file)
                .map_err(|e| anyhow::anyhow!("zstd init: {e}"))?;
            Box::new(BudgetedReader::new(decoder, BudgetedSink::max_budget()))
        } else if probe.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
            let mut output = BudgetedWriter::new(Vec::new(), BudgetedSink::max_budget());
            decode_xz_to(BufReader::new(file), &mut output)
                .context("Failed to decompress xz pacman database")?;
            Box::new(Cursor::new(output.into_inner()))
        } else if probe.starts_with(&[0x04, 0x22, 0x4d, 0x18]) {
            Box::new(BudgetedReader::new(
                lz4_flex::frame::FrameDecoder::new(file),
                BudgetedSink::max_budget(),
            ))
        } else if probe_len >= 262 && &probe[257..262] == b"ustar" {
            Box::new(BudgetedReader::new(file, BudgetedSink::max_budget()))
        } else {
            anyhow::bail!(
                "Unsupported pacman database compression: {}",
                path.display()
            );
        }
    };

    let mut archive = tar::Archive::new(BufReader::with_capacity(64 * 1024, reader));
    let mut entry_count = 0usize;
    let mut descriptions = Vec::new();
    let mut buffered_bytes = 0usize;

    for entry in archive.entries().with_context(|| {
        format!(
            "Failed to read tar entries from {} (repo: {})",
            path.display(),
            repo_name
        )
    })? {
        entry_count += 1;
        anyhow::ensure!(
            entry_count <= MAX_SYNC_ENTRIES,
            "Pacman sync database has too many entries"
        );
        let entry = entry?;
        if entry.path_bytes().ends_with(b"/desc") {
            let entry_path = entry.path()?.to_path_buf();
            anyhow::ensure!(
                entry.header().entry_type().is_file(),
                "Pacman sync database desc must be a regular file: {}",
                entry_path.display()
            );
            let declared_size = entry.size();
            anyhow::ensure!(
                declared_size <= MAX_DESC_BYTES,
                "Pacman sync database desc exceeds the {MAX_DESC_BYTES}-byte limit"
            );
            let mut raw = Vec::with_capacity(usize::try_from(declared_size).unwrap_or(0));
            entry
                .take(MAX_DESC_BYTES + 1)
                .read_to_end(&mut raw)
                .with_context(|| {
                    format!(
                        "Failed to read desc {} from repo {repo_name}",
                        entry_path.display()
                    )
                })?;
            anyhow::ensure!(
                raw.len() as u64 <= MAX_DESC_BYTES,
                "Pacman sync database desc exceeds the {MAX_DESC_BYTES}-byte limit"
            );
            buffered_bytes += raw.len() + entry_path.as_os_str().len();
            descriptions.push((entry_path, raw));
            if descriptions.len() == 512 || buffered_bytes >= 1024 * 1024 {
                parse_sync_descriptions(&mut descriptions, repo_name, project, collect)?;
                buffered_bytes = 0;
            }
        }
    }

    parse_sync_descriptions(&mut descriptions, repo_name, project, collect)?;

    std::io::copy(&mut archive.into_inner(), &mut std::io::sink()).with_context(|| {
        format!(
            "Failed to finish decoding repository database {}",
            path.display()
        )
    })?;
    Ok(())
}

fn parse_sync_desc(entry_path: &Path, raw: Vec<u8>, repo_name: &str) -> Result<ParsedSyncDesc> {
    let content = String::from_utf8(raw).with_context(|| {
        format!(
            "Invalid UTF-8 in {} from repository {repo_name}",
            entry_path.display()
        )
    })?;
    let pkg = parse_desc_content(&content, repo_name).with_context(|| {
        format!(
            "Malformed desc {} from repository {repo_name}",
            entry_path.display()
        )
    })?;
    anyhow::ensure!(
        !pkg.name().is_empty(),
        "Missing package name in {} from repository {repo_name}",
        entry_path.display()
    );
    let package_version = pkg.canonical_version();
    anyhow::ensure!(
        !package_version.as_bytes().contains(&0),
        "Invalid package version {package_version:?}"
    );
    let directory = entry_path
        .parent()
        .and_then(Path::to_str)
        .context("Invalid sync package directory identity")?;
    anyhow::ensure!(
        !directory.contains('/'),
        "Nested sync package directory identity in {} from repository {repo_name}",
        entry_path.display()
    );
    if matches!(pkg, ParsedSyncDesc::Manual(_)) {
        alpm_types::Name::from_str(pkg.name()).with_context(|| {
            format!(
                "Invalid package name in {} from repository {repo_name}",
                entry_path.display()
            )
        })?;
    }
    let (before_release, _) = directory
        .rsplit_once('-')
        .context("Missing sync package release in directory identity")?;
    let (native_name, _) = before_release
        .rsplit_once('-')
        .context("Missing sync package version in directory identity")?;
    let dir_version = &directory[native_name.len() + 1..];
    let version_matches = dir_version == package_version
        || require_package_version(dir_version)?.to_string() == package_version;
    anyhow::ensure!(
        native_name == pkg.name() && version_matches,
        "Inconsistent package identity in {} from repository {repo_name}",
        entry_path.display()
    );
    Ok(pkg)
}

fn parse_sync_descriptions<T: Send>(
    descriptions: &mut Vec<(PathBuf, Vec<u8>)>,
    repo_name: &str,
    project: &(impl Fn(ParsedSyncDesc) -> T + Sync),
    collect: &mut impl FnMut(&Path, T) -> Result<()>,
) -> Result<()> {
    if descriptions.is_empty() {
        return Ok(());
    }
    let entries = std::mem::take(descriptions);
    let parse = |(path, raw): (PathBuf, Vec<u8>)| {
        let package = parse_sync_desc(&path, raw, repo_name).map(project);
        (path, package)
    };
    let parsed: Vec<_> = if entries.len() < 16 {
        entries.into_iter().map(parse).collect()
    } else {
        let minimum_records = entries.len().div_ceil(4).max(16);
        entries
            .into_par_iter()
            .with_min_len(minimum_records)
            .map(parse)
            .collect()
    };
    for (path, package) in parsed {
        collect(&path, package?)?;
    }
    Ok(())
}

/// Extract a human-readable message from a `catch_unwind` panic payload.
fn panic_message(info: &(dyn std::any::Any + Send)) -> &str {
    info.downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| info.downcast_ref::<&str>().copied())
        .unwrap_or("unknown panic")
}

/// Convert an alpm desc (V1 or V2) into a `SyncDbPackage`.
/// Both desc types expose identical field names, so a macro avoids duplication.
macro_rules! sync_pkg_from_desc {
    ($desc:expr, $repo:expr) => {
        SyncDbPackage {
            name: $desc.name.to_string(),
            version: Version::from($desc.version),
            desc: $desc.description.to_string(),
            filename: $desc.file_name.to_string(),
            csize: $desc.compressed_size,
            isize: $desc.installed_size,
            url: $desc
                .url
                .as_ref()
                .map(std::string::ToString::to_string)
                .unwrap_or_default(),
            arch: $desc.arch.to_string(),
            repo: $repo.to_string(),
            licenses: $desc.license.iter().map(ToString::to_string).collect(),
            depends: $desc
                .dependencies
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            makedepends: $desc
                .make_dependencies
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            optdepends: $desc
                .optional_dependencies
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            groups: $desc
                .groups
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            provides: $desc
                .provides
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            conflicts: $desc
                .conflicts
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            replaces: $desc
                .replaces
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
        }
    };
}

enum ParsedSyncDesc {
    V2(alpm_repo_db::desc::RepoDescFileV2),
    V1(alpm_repo_db::desc::RepoDescFileV1),
    Manual(SyncDbPackage),
}

impl ParsedSyncDesc {
    fn name(&self) -> &str {
        match self {
            Self::V2(desc) => desc.name.as_ref(),
            Self::V1(desc) => desc.name.as_ref(),
            Self::Manual(package) => &package.name,
        }
    }

    fn canonical_version(&self) -> String {
        match self {
            Self::V2(desc) => desc.version.to_string(),
            Self::V1(desc) => desc.version.to_string(),
            Self::Manual(package) => package.version.to_string(),
        }
    }

    fn into_package(self, repo: &str) -> SyncDbPackage {
        match self {
            Self::V2(desc) => sync_pkg_from_desc!(desc, repo),
            Self::V1(desc) => sync_pkg_from_desc!(desc, repo),
            Self::Manual(package) => package,
        }
    }
}

fn parse_desc_content(content: &str, repo: &str) -> Result<ParsedSyncDesc> {
    // Try V2 first (newer format without MD5SUM).
    // Wrap in catch_unwind because alpm_repo_db can panic on corrupted data
    // (e.g., PackageRelation::from_str panics on malformed dependency strings).
    let v2_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        alpm_repo_db::desc::RepoDescFileV2::from_str(content)
    }));

    match v2_result {
        Ok(Ok(desc)) => return Ok(ParsedSyncDesc::V2(desc)),
        Ok(Err(_)) => {}
        Err(panic_info) => {
            tracing::warn!(
                repo = repo,
                error = panic_message(&*panic_info),
                "Corrupted package desc in repo (V2 parse panic), trying V1 fallback"
            );
        }
    }

    // Fallback to V1 (older format with MD5SUM)
    let v1_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        alpm_repo_db::desc::RepoDescFileV1::from_str(content)
    }));

    match v1_result {
        Ok(Ok(desc)) => return Ok(ParsedSyncDesc::V1(desc)),
        Ok(Err(_)) => {}
        Err(panic_info) => {
            tracing::warn!(
                repo = repo,
                error = panic_message(&*panic_info),
                "Corrupted package desc in repo (V1 parse panic), trying manual fallback"
            );
        }
    }

    // Both V2 and V1 failed - use manual lenient parser as final fallback
    // This handles cases like "Unknown Packager" without email (common in custom repos)
    parse_desc_manual(content, repo).map(ParsedSyncDesc::Manual)
}

fn parse_desc_manual(content: &str, repo: &str) -> Result<SyncDbPackage> {
    validate_desc_cardinality(
        content,
        &[
            "%NAME%",
            "%VERSION%",
            "%DESC%",
            "%URL%",
            "%ARCH%",
            "%CSIZE%",
            "%ISIZE%",
            "%FILENAME%",
        ],
    )?;
    let mut pkg = SyncDbPackage {
        repo: repo.to_string(),
        ..SyncDbPackage::default()
    };

    let mut current_section = "";
    let mut has_version = false;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            current_section = "";
            continue;
        }

        if is_desc_section_header(line) {
            current_section = line;
            continue;
        }

        match current_section {
            "%NAME%" => pkg.name = line.to_string(),
            "%VERSION%" => {
                pkg.version = require_package_version(line)?;
                has_version = true;
            }
            "%DESC%" => pkg.desc = line.to_string(),
            "%URL%" => pkg.url = line.to_string(),
            "%ARCH%" => pkg.arch = line.to_string(),
            "%CSIZE%" => {
                pkg.csize = line
                    .parse()
                    .with_context(|| format!("Invalid compressed size in repo {repo}: {line}"))?;
            }
            "%ISIZE%" => {
                pkg.isize = line
                    .parse()
                    .with_context(|| format!("Invalid installed size in repo {repo}: {line}"))?;
            }
            "%FILENAME%" => pkg.filename = line.to_string(),
            "%DEPENDS%" => pkg.depends.push(line.to_string()),
            "%PROVIDES%" => pkg.provides.push(line.to_string()),
            "%CONFLICTS%" => pkg.conflicts.push(line.to_string()),
            "%REPLACES%" => pkg.replaces.push(line.to_string()),
            "%OPTDEPENDS%" => pkg.optdepends.push(line.to_string()),
            "%GROUPS%" => pkg.groups.push(line.to_string()),
            "%MAKEDEPENDS%" => pkg.makedepends.push(line.to_string()),
            "%LICENSE%" => pkg.licenses.push(line.to_string()),
            _ => {}
        }
    }

    anyhow::ensure!(has_version, "Missing package version in repository {repo}");
    Ok(pkg)
}

const fn known_desc_section_bit(section: &str) -> Option<u32> {
    let idx = match section.as_bytes() {
        b"%FILENAME%" => 0,
        b"%NAME%" => 1,
        b"%BASE%" => 2,
        b"%VERSION%" => 3,
        b"%DESC%" => 4,
        b"%GROUPS%" => 5,
        b"%CSIZE%" => 6,
        b"%ISIZE%" => 7,
        b"%MD5SUM%" => 8,
        b"%SHA256SUM%" => 9,
        b"%PGPSIG%" => 10,
        b"%URL%" => 11,
        b"%LICENSE%" => 12,
        b"%ARCH%" => 13,
        b"%BUILDDATE%" => 14,
        b"%INSTALLDATE%" => 15,
        b"%PACKAGER%" => 16,
        b"%SIZE%" => 17,
        b"%REASON%" => 18,
        b"%VALIDATION%" => 19,
        b"%REPLACES%" => 20,
        b"%CONFLICTS%" => 21,
        b"%PROVIDES%" => 22,
        b"%DEPENDS%" => 23,
        b"%OPTDEPENDS%" => 24,
        b"%MAKEDEPENDS%" => 25,
        b"%CHECKDEPENDS%" => 26,
        b"%XDATA%" => 27,
        b"%REQUIREDBY%" => 28,
        b"%OPTFOR%" => 29,
        _ => return None,
    };
    Some(1u32 << idx)
}

fn is_desc_section_header(line: &str) -> bool {
    let Some(inner) = line.strip_prefix('%').and_then(|s| s.strip_suffix('%')) else {
        return false;
    };
    !inner.is_empty()
        && inner.as_bytes()[0].is_ascii_uppercase()
        && inner
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

fn validate_desc_cardinality(content: &str, scalar_sections: &[&str]) -> Result<()> {
    // Sparse vendor records still follow the upstream section cardinality rules.
    let mut seen_known: u32 = 0;
    let mut seen_extra: Option<AHashSet<&str>> = None;
    let mut scalar = None;
    let mut value_seen = false;
    for line in content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        if is_desc_section_header(line) {
            let is_new = if let Some(bit) = known_desc_section_bit(line) {
                let fresh = (seen_known & bit) == 0;
                seen_known |= bit;
                fresh
            } else {
                seen_extra.get_or_insert_with(AHashSet::new).insert(line)
            };
            anyhow::ensure!(
                is_new,
                "Duplicate descriptor section {}",
                crate::cli::style::sanitize_terminal_text(line)
            );
            scalar = scalar_sections.contains(&line).then_some(line);
            value_seen = false;
        } else if let Some(section) = scalar {
            anyhow::ensure!(
                !value_seen,
                "Multiple values in descriptor section {section}"
            );
            value_seen = true;
        }
    }
    Ok(())
}

/// Doctor resolves dependencies from one validated package snapshot.
#[cfg(test)]
pub(crate) fn check_local_db_health(path: &Path) -> Result<(usize, Vec<UnsatisfiedDependency>)> {
    let snapshot = LocalHealthSnapshot::capture(path)?;
    let missing = validate_and_find_unsatisfied_dependencies(&snapshot.packages)?;
    snapshot.revalidate(path)?;
    Ok((snapshot.packages.len(), missing))
}

/// Offline health results from the validated Rust snapshot and native ALPM.
/// No sync databases, transactions, package hooks or external manager are used.
pub(crate) struct NativeLocalDbHealth {
    pub packages: usize,
    pub missing: Vec<UnsatisfiedDependency>,
    pub native: Result<()>,
}

pub(crate) async fn check_native_local_db_health(path: &Path) -> Result<NativeLocalDbHealth> {
    anyhow::ensure!(
        path.is_absolute(),
        "ALPM local database path must be absolute"
    );
    anyhow::ensure!(
        path.file_name() == Some(std::ffi::OsStr::new("local")),
        "Native ALPM check requires a local directory under its database path"
    );
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || check_native_local_db_health_blocking(&path))
        .await
        .context("Native local database health task panicked")?
}

fn check_native_local_db_health_blocking(path: &Path) -> Result<NativeLocalDbHealth> {
    let snapshot = LocalHealthSnapshot::capture(path)?;
    let missing = validate_and_find_unsatisfied_dependencies(&snapshot.packages)?;
    let result = inspect_native_local_database(path, &snapshot);
    snapshot.revalidate(path)?;
    Ok(NativeLocalDbHealth {
        packages: snapshot.packages.len(),
        missing,
        native: result,
    })
}

fn inspect_native_local_database(path: &Path, snapshot: &LocalHealthSnapshot) -> Result<()> {
    let database = path.parent().context("ALPM local database has no parent")?;
    let handle = crate::package_managers::alpm_ops::open_alpm_at(Path::new("/"), database)?;
    handle
        .localdb()
        .is_valid()
        .context("Invalid native local database")?;
    let packages = handle.localdb().pkgs();
    anyhow::ensure!(
        packages.len() == snapshot.packages.len(),
        "Native local database inventory is incomplete"
    );
    for package in packages {
        let observed = snapshot
            .packages
            .get(package.name())
            .context("Native local database inventory differs from the validated snapshot")?;
        // Rust ALPM omits the implied zero epoch, which libalpm can still report.
        let native_version = package.version().as_str();
        let native_version = native_version.strip_prefix("0:").unwrap_or(native_version);
        anyhow::ensure!(
            native_version == observed.version.to_string(),
            "Native local database version differs for {}",
            package.name()
        );
    }
    let empty = std::iter::empty::<&alpm::Pkg>();
    let missing = handle.check_deps(empty.clone(), empty, packages.iter(), false);
    if let Some(dependency) = missing.iter().next() {
        anyhow::bail!(
            "Installed package {} requires {}",
            crate::cli::style::sanitize_terminal_text(dependency.target()),
            crate::cli::style::sanitize_terminal_text(&dependency.depend().to_string())
        );
    }
    let conflicts = handle.check_conflicts(packages.iter());
    if let Some(conflict) = conflicts.iter().next() {
        anyhow::bail!(
            "Installed package conflict: {} and {} ({})",
            crate::cli::style::sanitize_terminal_text(conflict.package1().name()),
            crate::cli::style::sanitize_terminal_text(conflict.package2().name()),
            crate::cli::style::sanitize_terminal_text(&conflict.reason().to_string())
        );
    }
    let mut owners = AHashMap::with_capacity(packages.len() * 16);
    for package in packages {
        for file in package.files().files() {
            let name = file.name();
            if name.ends_with(b"/") {
                continue;
            }
            if let Some(previous) = owners.insert(name, package.name()) {
                anyhow::ensure!(
                    previous == package.name(),
                    "Duplicate installed file ownership: {} and {} own {}",
                    crate::cli::style::sanitize_terminal_text(previous),
                    crate::cli::style::sanitize_terminal_text(package.name()),
                    crate::cli::style::sanitize_terminal_text(&String::from_utf8_lossy(name))
                );
            }
        }
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
enum HealthFingerprint {
    Entry([u8; 64]),
    File([u8; 64], [u8; 32]),
}

struct LocalHealthSnapshot {
    packages: HashMap<String, LocalDbPackage>,
    fingerprints: std::collections::BTreeMap<PathBuf, HealthFingerprint>,
}

fn metadata_identity_bytes(metadata: &fs::Metadata) -> [u8; 64] {
    let mut bytes = [0u8; 64];
    let fields: [[u8; 8]; 8] = [
        metadata.dev().to_le_bytes(),
        metadata.ino().to_le_bytes(),
        metadata.len().to_le_bytes(),
        u64::from(metadata.mode()).to_le_bytes(),
        metadata.mtime().to_le_bytes(),
        metadata.mtime_nsec().to_le_bytes(),
        metadata.ctime().to_le_bytes(),
        metadata.ctime_nsec().to_le_bytes(),
    ];
    for (chunk, field) in bytes.chunks_exact_mut(8).zip(fields) {
        chunk.copy_from_slice(&field);
    }
    bytes
}

fn health_file(path: &Path) -> Result<(Vec<u8>, HealthFingerprint)> {
    let before = fs::symlink_metadata(path)?;
    anyhow::ensure!(
        before.is_file(),
        "Local package file must be regular: {}",
        path.display()
    );
    anyhow::ensure!(
        before.len() <= MAX_DESC_BYTES,
        "Local package file exceeds size limit: {}",
        path.display()
    );
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("Failed to open local package file {}", path.display()))?;
    let identity = metadata_identity_bytes(&before);
    anyhow::ensure!(
        identity == metadata_identity_bytes(&file.metadata()?),
        "Local package file changed: {}",
        path.display()
    );
    let mut bytes = Vec::with_capacity(usize::try_from(before.len()).unwrap_or(0));
    (&file).take(MAX_DESC_BYTES + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_DESC_BYTES,
        "Local package file exceeds size limit: {}",
        path.display()
    );
    anyhow::ensure!(
        identity == metadata_identity_bytes(&file.metadata()?)
            && identity == metadata_identity_bytes(&fs::symlink_metadata(path)?),
        "Local package file changed: {}",
        path.display()
    );
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    Ok((bytes, HealthFingerprint::File(identity, digest)))
}

impl LocalHealthSnapshot {
    fn capture(path: &Path) -> Result<Self> {
        let mut packages = HashMap::new();
        let fingerprints = Self::observe(path, Some(&mut packages))?;
        Ok(Self {
            packages,
            fingerprints,
        })
    }

    fn revalidate(&self, path: &Path) -> Result<()> {
        anyhow::ensure!(
            self.fingerprints == Self::observe(path, None)?,
            "Local package database changed during health inspection"
        );
        Ok(())
    }

    /// Revalidation checks identities and bytes, without another tolerant parse.
    fn observe(
        path: &Path,
        mut packages: Option<&mut HashMap<String, LocalDbPackage>>,
    ) -> Result<std::collections::BTreeMap<PathBuf, HealthFingerprint>> {
        let root = fs::symlink_metadata(path).with_context(|| {
            format!(
                "Failed to observe local package database {}",
                path.display()
            )
        })?;
        anyhow::ensure!(
            root.is_dir(),
            "Local package database must be a nonsymlink directory"
        );
        let root_identity = metadata_identity_bytes(&root);
        let mut fingerprints = std::collections::BTreeMap::new();
        fingerprints.insert(PathBuf::new(), HealthFingerprint::Entry(root_identity));
        let mut directories = 0;
        let mut entries = 0;
        for entry in fs::read_dir(path)
            .with_context(|| format!("Failed to read local package database {}", path.display()))?
        {
            let entry = entry.context("Failed to enumerate local package database")?;
            entries += 1;
            anyhow::ensure!(
                entries <= 20_000,
                "Local package database has too many entries"
            );
            let relative = PathBuf::from(entry.file_name());
            let metadata = fs::symlink_metadata(entry.path())?;
            anyhow::ensure!(
                !metadata.file_type().is_symlink(),
                "Local package entry must not be a symlink"
            );
            let identity = metadata_identity_bytes(&metadata);
            fingerprints.insert(relative.clone(), HealthFingerprint::Entry(identity));
            if !metadata.is_dir() {
                continue;
            }
            directories += 1;
            for required in ["desc", "files"] {
                let file_path = entry.path().join(required);
                let (bytes, fingerprint) = health_file(&file_path).with_context(|| {
                    format!(
                        "Invalid local package entry {} {required}",
                        entry.path().display()
                    )
                })?;
                if required == "desc"
                    && let Some(ref mut packages) = packages
                {
                    let content =
                        std::str::from_utf8(&bytes).context("Local package desc is not UTF-8")?;
                    let package = parse_local_desc_content(content)?;
                    anyhow::ensure!(!package.name.is_empty(), "Local package entry has no name");
                    let key = package.name.clone();
                    if let Some(existing) = packages.insert(key, package) {
                        anyhow::bail!("Duplicate local package name {}", existing.name);
                    }
                }
                fingerprints.insert(relative.join(required), fingerprint);
            }
            anyhow::ensure!(
                identity == metadata_identity_bytes(&fs::symlink_metadata(entry.path())?),
                "Local package directory changed during health inspection"
            );
        }
        anyhow::ensure!(directories > 0, "Local package database is empty");
        anyhow::ensure!(
            root_identity == metadata_identity_bytes(&fs::symlink_metadata(path)?),
            "Local package database changed during health inspection"
        );
        Ok(fingerprints)
    }
}

/// Parse the local package database (/var/lib/pacman/local/)
/// Returns a `HashMap` of package name -> `LocalDbPackage`
pub fn parse_local_db(path: &Path) -> Result<HashMap<String, LocalDbPackage>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to inspect pacman local directory {}",
                    path.display()
                )
            });
        }
    };
    anyhow::ensure!(
        metadata.is_dir(),
        "Pacman local database must be a directory: {}",
        path.display()
    );

    let mut desc_paths = Vec::with_capacity(2000);
    for entry in std::fs::read_dir(path)
        .with_context(|| format!("Failed to read pacman local directory {}", path.display()))?
    {
        let entry =
            entry.with_context(|| format!("Failed to read local entry in {}", path.display()))?;
        let pkg_path = entry.path();
        let meta = entry
            .metadata()
            .with_context(|| format!("Failed to inspect local entry {}", pkg_path.display()))?;
        anyhow::ensure!(
            !meta.is_symlink(),
            "Unexpected symlink in pacman local database: {}",
            pkg_path.display()
        );
        if !meta.is_dir() {
            continue;
        }
        desc_paths.push(pkg_path.join("desc"));
    }

    let parsed: Vec<LocalDbPackage> = desc_paths
        .into_par_iter()
        .map(|desc_path| {
            parse_local_desc(&desc_path)
                .with_context(|| format!("Incomplete local package entry {}", desc_path.display()))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut packages = HashMap::with_capacity(parsed.len());
    for pkg in parsed {
        let key = pkg.name.clone();
        if let Some(existing) = packages.insert(key, pkg) {
            anyhow::bail!("Duplicate local package name {:?}", existing.name);
        }
    }

    Ok(packages)
}

fn require_package_version(raw: &str) -> Result<Version> {
    crate::package_managers::parse_version(raw)
        .with_context(|| format!("Invalid package version {raw:?}"))
}

fn deserialize_package_version<'de, D>(deserializer: D) -> std::result::Result<Version, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let version = alpm_types::Version::deserialize(deserializer)?;
    if version.pkgver.as_ref().as_bytes().contains(&0) {
        return Err(serde::de::Error::custom(format!(
            "Invalid package version {version:?}"
        )));
    }
    #[cfg(feature = "fedora")]
    {
        Ok(Version::Arch(version))
    }
    #[cfg(not(feature = "fedora"))]
    {
        Ok(version)
    }
}

fn parse_local_desc(path: &Path) -> Result<LocalDbPackage> {
    let mut options = fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    let file = options
        .open(path)
        .with_context(|| format!("Failed to open local package desc {}", path.display()))?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file(),
        "Local package desc must be a regular file"
    );
    anyhow::ensure!(
        metadata.len() <= MAX_DESC_BYTES,
        "Local package desc exceeds the {MAX_DESC_BYTES}-byte limit"
    );
    let mut content = String::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.take(MAX_DESC_BYTES + 1)
        .read_to_string(&mut content)
        .with_context(|| format!("Failed to read local package desc {}", path.display()))?;
    anyhow::ensure!(
        content.len() as u64 <= MAX_DESC_BYTES,
        "Local package desc exceeds the {MAX_DESC_BYTES}-byte limit"
    );

    parse_local_desc_content(&content)
}

fn parse_local_desc_content(content: &str) -> Result<LocalDbPackage> {
    use alpm_db::desc::DbDescFile;

    let desc = match DbDescFile::from_str(content) {
        Ok(DbDescFile::V1(desc)) => desc,
        Ok(DbDescFile::V2(desc)) => desc.into(),
        Err(_) => match alpm_db::desc::DbDescFileV1::from_str(content) {
            Ok(desc) => desc,
            Err(_) => return parse_local_desc_manual(content),
        },
    };
    if content.as_bytes().contains(&0) {
        require_package_version(&desc.version.to_string())?;
    }
    Ok(LocalDbPackage {
        name: desc.name.to_string(),
        version: Version::from(desc.version),
        desc: desc.description.to_string(),
        install_date: desc.installdate.to_string(),
        url: desc.url.as_ref().map(ToString::to_string),
        size: desc.size,
        licenses: desc.license.iter().map(ToString::to_string).collect(),
        groups: desc.groups.iter().map(ToString::to_string).collect(),
        explicit: matches!(desc.reason, alpm_types::PackageInstallReason::Explicit),
        depends: desc.depends.iter().map(ToString::to_string).collect(),
        optdepends: desc.optdepends.iter().map(ToString::to_string).collect(),
        provides: desc.provides.iter().map(ToString::to_string).collect(),
    })
}
/// Manual local desc parser as fallback
fn parse_local_desc_manual(content: &str) -> Result<LocalDbPackage> {
    validate_desc_cardinality(
        content,
        &[
            "%NAME%",
            "%VERSION%",
            "%DESC%",
            "%INSTALLDATE%",
            "%URL%",
            "%SIZE%",
            "%REASON%",
        ],
    )?;
    let mut name = String::new();
    let mut version = String::new();
    let mut desc = String::new();
    let mut install_date = String::new();
    let mut url = None;
    let mut size = 0;
    let mut reason = String::new();
    let mut licenses = Vec::new();
    let mut groups = Vec::new();
    let mut depends = Vec::new();
    let mut optdepends = Vec::new();
    let mut provides = Vec::new();
    let mut current_field: Option<&str> = None;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            current_field = None;
            continue;
        }

        if is_desc_section_header(line) {
            current_field = Some(line);
            continue;
        }

        match current_field {
            Some("%NAME%") => name = line.to_string(),
            Some("%VERSION%") => version = line.to_string(),
            Some("%DESC%") => desc = line.to_string(),
            Some("%INSTALLDATE%") => install_date = line.to_string(),
            Some("%URL%") => url = Some(line.to_string()),
            Some("%SIZE%") => {
                size = line.parse().context("Invalid %SIZE% value in local desc")?;
            }
            Some("%REASON%") => reason = line.to_string(),
            Some("%LICENSE%") => licenses.push(line.to_string()),
            Some("%GROUPS%") => groups.push(line.to_string()),
            Some("%DEPENDS%") => depends.push(line.to_string()),
            Some("%OPTDEPENDS%") => optdepends.push(line.to_string()),
            Some("%PROVIDES%") => provides.push(line.to_string()),
            _ => {}
        }
    }

    if name.is_empty() {
        anyhow::bail!("Failed to parse local desc file: no NAME found");
    }
    alpm_types::Name::from_str(&name).context("Invalid local package name")?;

    // pacman writes 0 for explicitly installed and 1 for dependencies.
    // Anything else is malformed; fail loudly instead of guessing.
    let explicit = match reason.as_str() {
        "" | "0" => true,
        "1" => false,
        other => anyhow::bail!("Invalid %REASON% value in local desc: {other}"),
    };

    Ok(LocalDbPackage {
        name,
        version: require_package_version(&version)?,
        desc,
        install_date,
        url,
        size,
        licenses,
        groups,
        explicit,
        depends,
        optdepends,
        provides,
    })
}

/// Save cache to disk in binary format
#[cfg(test)]
fn save_cache_to_disk<T: Serialize>(cache: &T, name: &str) -> Result<()> {
    save_cache_to_disk_in(cache, &paths::cache_dir(), name)
}

fn open_package_cache_directory(path: &Path, create: bool) -> Result<fs::File> {
    use rustix::fs::{Mode, OFlags, mkdirat, open, openat};
    use std::path::Component;

    anyhow::ensure!(
        path.is_absolute(),
        "Package cache directory must be absolute"
    );
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let owner = nix::unistd::geteuid().as_raw();
    let mut directory = fs::File::from(open("/", flags, Mode::empty())?);
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                let next = match openat(&directory, name, flags, Mode::empty()) {
                    Ok(next) => next,
                    Err(rustix::io::Errno::NOENT) if create => {
                        match mkdirat(&directory, name, Mode::RWXU) {
                            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                            Err(error) => return Err(error.into()),
                        }
                        openat(&directory, name, flags, Mode::empty())?
                    }
                    Err(error) => return Err(error.into()),
                };
                let next = fs::File::from(next);
                let metadata = next.metadata()?;
                // Root-owned sticky temporary directories are safe ancestors,
                // but the cache itself must have an exclusive writer below them.
                let sticky_root = metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
                anyhow::ensure!(
                    (metadata.uid() == owner || metadata.uid() == 0)
                        && (metadata.mode() & 0o022 == 0 || sticky_root),
                    "Package cache has an untrusted ancestor: {}",
                    path.display()
                );
                directory = next;
            }
            _ => anyhow::bail!("Package cache path must not traverse parent directories"),
        }
    }
    let metadata = directory.metadata()?;
    anyhow::ensure!(
        metadata.uid() == owner && metadata.mode() & 0o022 == 0,
        "Package cache must be owned by the effective user and not writable by others"
    );
    Ok(directory)
}

#[cfg(test)]
fn save_cache_to_disk_in<T: Serialize>(cache: &T, cache_dir: &Path, name: &str) -> Result<()> {
    let data = bitcode::serialize(cache)?;
    save_encoded_cache_to_disk_in(&data, cache_dir, name)
}

fn save_encoded_cache_to_disk_in(data: &[u8], cache_dir: &Path, name: &str) -> Result<()> {
    use rustix::fs::{Mode, OFlags, openat, renameat};

    let directory = open_package_cache_directory(cache_dir, true)?;
    anyhow::ensure!(
        data.len() as u64 <= MAX_DERIVED_CACHE_BYTES,
        "Package cache exceeds size limit"
    );
    let temporary = format!(".{name}-{}.tmp", uuid::Uuid::new_v4());
    let mut file = fs::File::from(openat(
        &directory,
        &temporary,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    let result = (|| {
        file.write_all(data)?;
        file.sync_all()?;
        renameat(&directory, &temporary, &directory, format!("{name}.bin"))?;
        directory.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        remove_temporary_package_cache(&directory, &temporary);
    }
    result
}

fn remove_temporary_package_cache(directory: &fs::File, temporary: &str) {
    if let Err(error) = rustix::fs::unlinkat(directory, temporary, rustix::fs::AtFlags::empty())
        && error != rustix::io::Errno::NOENT
    {
        tracing::warn!("Failed to remove temporary package cache: {error}");
    }
}

fn persist_encoded_cache_best_effort(data: &[u8], name: &str) {
    if let Err(error) = save_encoded_cache_to_disk_in(data, &paths::cache_dir(), name) {
        tracing::warn!("Failed to persist {name} package cache: {error}");
    }
}

/// Load derived state only through the effective user's trusted cache directory.
fn load_cache_from_disk<T: for<'de> Deserialize<'de>>(name: &str) -> Result<T> {
    load_cache_from_disk_in(&paths::cache_dir(), name)
}

fn load_cache_from_disk_in<T: for<'de> Deserialize<'de>>(
    cache_dir: &Path,
    name: &str,
) -> Result<T> {
    use rustix::fs::{Mode, OFlags, openat};

    let directory = open_package_cache_directory(cache_dir, false)?;
    let file = fs::File::from(openat(
        &directory,
        format!("{name}.bin"),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let before = file.metadata()?;
    anyhow::ensure!(
        before.is_file()
            && before.uid() == nix::unistd::geteuid().as_raw()
            && before.mode() & 0o022 == 0
            && before.nlink() == 1,
        "Derived package cache must be a regular, singly linked file owned by the effective user and not writable by others"
    );
    anyhow::ensure!(
        before.len() <= MAX_DERIVED_CACHE_BYTES,
        "Package cache exceeds size limit"
    );
    let mut data = Vec::with_capacity(usize::try_from(before.len()).unwrap_or(0));
    (&file)
        .take(MAX_DERIVED_CACHE_BYTES + 1)
        .read_to_end(&mut data)?;
    anyhow::ensure!(
        data.len() as u64 <= MAX_DERIVED_CACHE_BYTES,
        "Package cache exceeds size limit"
    );
    anyhow::ensure!(
        metadata_identity_bytes(&before) == metadata_identity_bytes(&file.metadata()?),
        "Package cache changed while reading"
    );
    let cache: T = bitcode::deserialize(&data)?;
    Ok(cache)
}

fn system_time_to_epoch_secs(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn epoch_secs_to_system_time(secs: u64) -> Option<SystemTime> {
    if secs == 0 {
        return None;
    }
    SystemTime::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(secs))
}

fn is_cache_reusable<E: Copy + Eq>(
    cache_epoch: Option<E>,
    current_epoch: E,
    has_packages: bool,
    last_accessed: Option<SystemTime>,
) -> bool {
    // Disk snapshots omit the access time. Start their TTL on first use.
    cache_epoch == Some(current_epoch)
        && has_packages
        && last_accessed.is_none_or(|time| {
            time.elapsed()
                .is_ok_and(|age| age.as_secs() < CACHE_TTL_SECS)
        })
}

/// Shared access to the fields that both on-disk caches serialize, so a
/// single generic loader serves both timestamp and metadata identities.
/// Each cache's disk namespace identifies its persisted representation.
trait PackageCache: Default + Serialize + for<'de> Deserialize<'de> {
    type Packages;
    type Epoch: Copy + Eq;

    fn has_packages(&self) -> bool;
    fn packages_mut(&mut self) -> &mut Self::Packages;
    fn last_modified(&self) -> Option<Self::Epoch>;
    fn set_last_modified(&mut self, time: Option<Self::Epoch>);
    fn last_accessed_atomic(&self) -> &AtomicU64;

    fn last_accessed(&self) -> Option<SystemTime> {
        epoch_secs_to_system_time(self.last_accessed_atomic().load(Ordering::Relaxed))
    }

    fn touch_last_accessed(&self, now_secs: u64) {
        self.last_accessed_atomic()
            .store(now_secs, Ordering::Relaxed);
    }
}

impl PackageCache for DbCache {
    type Packages = Vec<RepositoryPackages>;
    type Epoch = SyncDbEpoch;

    fn has_packages(&self) -> bool {
        !self.packages.is_empty()
    }
    fn packages_mut(&mut self) -> &mut Self::Packages {
        &mut self.packages
    }
    fn last_modified(&self) -> Option<SyncDbEpoch> {
        self.last_modified
    }
    fn set_last_modified(&mut self, time: Option<SyncDbEpoch>) {
        self.last_modified = time;
    }
    fn last_accessed_atomic(&self) -> &AtomicU64 {
        &self.last_accessed
    }
}

impl PackageCache for LocalDbCache {
    type Packages = HashMap<String, LocalDbPackage>;
    type Epoch = LocalDbEpoch;

    fn has_packages(&self) -> bool {
        !self.packages.is_empty()
    }
    fn packages_mut(&mut self) -> &mut Self::Packages {
        &mut self.packages
    }
    fn last_modified(&self) -> Option<LocalDbEpoch> {
        self.last_modified
    }
    fn set_last_modified(&mut self, time: Option<LocalDbEpoch>) {
        self.last_modified = time;
    }
    fn last_accessed_atomic(&self) -> &AtomicU64 {
        &self.last_accessed
    }
}

/// Locking helpers. A panic while holding the cache lock only leaves derived
/// data in an unspecified state; recovering via `PoisonError::into_inner`
/// keeps package operations working instead of poisoning every later call.
/// https://doc.rust-lang.org/std/sync/struct.RwLock.html#poisoning
fn read_lock<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write_lock<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn install_cache_if_stale<C: PackageCache>(
    cache_lock: &RwLock<C>,
    candidate: C,
    reusable: impl Fn(&C) -> bool,
    now: u64,
) -> bool {
    let mut cache = write_lock(cache_lock);
    if reusable(&cache) {
        cache.touch_last_accessed(now);
        return false;
    }
    candidate.touch_last_accessed(now);
    *cache = candidate;
    true
}

/// Ensure `cache_lock` holds a cache for `current_epoch`, using (in order of
/// cost) memory, disk, or `load_fresh`. Rechecking after blocking work avoids
/// replacing an already reusable cache; concurrent parses can still occur.
///
/// Expired in-memory entries are not cleared eagerly; they are never reusable
/// (`is_cache_reusable`), so the first load replaces them wholesale.
fn ensure_cache_loaded<C: PackageCache>(
    cache_lock: &RwLock<C>,
    disk_name: &str,
    current_epoch: C::Epoch,
    load_fresh: impl FnOnce() -> Result<C::Packages>,
) -> Result<()> {
    let reusable = |cache: &C| {
        is_cache_reusable(
            cache.last_modified(),
            current_epoch,
            cache.has_packages(),
            cache.last_accessed(),
        )
    };
    let now_secs = || system_time_to_epoch_secs(SystemTime::now());

    // Fast path: in-memory hit under shared read lock; AtomicU64 refreshes TTL
    // without ever acquiring an exclusive write lock on warm hits.
    {
        let cache = read_lock(cache_lock);
        if reusable(&cache) {
            let now = now_secs();
            let prev = cache.last_accessed_atomic().load(Ordering::Relaxed);
            if now.saturating_sub(prev) >= 5 {
                cache.touch_last_accessed(now);
            }
            return Ok(());
        }
    }

    if let Ok(disk_cache) = load_cache_from_disk::<C>(disk_name)
        && reusable(&disk_cache)
    {
        install_cache_if_stale(cache_lock, disk_cache, reusable, now_secs());
        return Ok(());
    }

    let packages = load_fresh()?;

    // Build and serialize the immutable snapshot off the write lock so readers
    // never block on bitcode serialization or filesystem fsyncs.
    let mut fresh_cache = C::default();
    *fresh_cache.packages_mut() = packages;
    fresh_cache.set_last_modified(Some(current_epoch));
    fresh_cache.touch_last_accessed(now_secs());
    let encoded = bitcode::serialize(&fresh_cache);

    if !install_cache_if_stale(cache_lock, fresh_cache, reusable, now_secs()) {
        return Ok(());
    }

    // Persist for faster restarts; the in-memory cache is authoritative
    // for this process, so a disk write failure is logged, not fatal.
    if let Ok(bytes) = encoded {
        persist_encoded_cache_best_effort(&bytes, disk_name);
    }

    Ok(())
}

/// Ensure sync cache is loaded for an already-observed epoch.
fn ensure_sync_cache_loaded_at(sync_dir: &Path, current_epoch: SyncDbEpoch) -> Result<()> {
    // Older cache generations may contain descriptors accepted before cardinality checks.
    ensure_cache_loaded(&SYNC_DB_CACHE, SYNC_CACHE_NAME, current_epoch, || {
        let packages = load_sync_packages(sync_dir)?;
        anyhow::ensure!(
            current_epoch == SyncDbEpoch::from_configured_sync_dir(sync_dir)?,
            "Package databases or configuration changed while loading; retry the operation"
        );
        Ok(packages)
    })
}

/// Ensure local cache is loaded for an already-observed epoch.
fn ensure_local_cache_loaded_at(local_dir: &Path, current_epoch: LocalDbEpoch) -> Result<()> {
    // Revalidate installed descriptors before using fields from an older generation.
    ensure_cache_loaded(&LOCAL_DB_CACHE, LOCAL_CACHE_NAME, current_epoch, || {
        let packages = parse_local_db(local_dir)?;
        #[cfg(test)]
        AFTER_LOCAL_PARSE.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        anyhow::ensure!(
            current_epoch == LocalDbEpoch::from_local_dir(local_dir)?,
            "Local package database changed while loading; retry the operation"
        );
        Ok(packages)
    })
}

#[cfg(test)]
thread_local! {
    static AFTER_LOCAL_PARSE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

/// Metadata identity of the complete sync directory. Ordering is meaningless:
/// compare identities for equality, never for increasing time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncDbEpoch(Option<[u8; 32]>);

impl SyncDbEpoch {
    /// Sentinel for an absent directory, retained under its existing API name.
    /// An existing empty directory has its own observed identity.
    pub const UNIX_EPOCH: Self = Self(None);

    /// Reads the sync catalog and expanded pacman configuration identity.
    pub fn observe() -> Result<Self> {
        Self::from_configured_sync_dir(&paths::pacman_sync_dir_result()?)
    }

    fn from_configured_sync_dir(sync_dir: &Path) -> Result<Self> {
        let directory = Self::from_sync_dir(sync_dir)?;
        let configuration =
            crate::core::pacman_conf::PacmanConfig::fingerprint(&paths::pacman_conf_path())?;
        let mut hash = Sha256::new();
        hash.update(b"omg-configured-sync-v1");
        match directory.0 {
            Some(identity) => {
                hash.update([1]);
                hash.update(identity);
            }
            None => hash.update([0]),
        }
        hash.update(configuration);
        Ok(Self(Some(hash.finalize().into())))
    }

    /// Observe names and metadata, including symlink targets, without locking writers.
    pub fn from_sync_dir(sync_dir: &Path) -> Result<Self> {
        Ok(Self(DirectoryMetadata::observe(sync_dir)?.fingerprint))
    }
}

struct DirectoryMetadata {
    fingerprint: Option<[u8; 32]>,
    directories: Vec<PathBuf>,
}

impl DirectoryMetadata {
    fn hash_metadata(hash: &mut Sha256, metadata: &fs::Metadata) {
        hash.update(metadata_identity_bytes(metadata));
    }

    fn observe(directory_path: &Path) -> Result<Self> {
        let directory = match fs::symlink_metadata(directory_path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    fingerprint: None,
                    directories: Vec::new(),
                });
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("Failed to observe {}", directory_path.display()));
            }
        };
        let mut entries = fs::read_dir(directory_path)
            .with_context(|| {
                format!(
                    "Failed to read catalog directory {}",
                    directory_path.display()
                )
            })?
            .collect::<std::io::Result<Vec<_>>>()
            .context("Failed to enumerate catalog directory entries")?;
        entries.sort_by_cached_key(fs::DirEntry::file_name);
        let mut hash = Sha256::new();
        Self::hash_metadata(&mut hash, &directory);
        if directory.file_type().is_symlink() {
            Self::hash_metadata(&mut hash, &fs::metadata(directory_path)?);
        }
        let mut directories = Vec::new();
        for entry in entries {
            let name = entry.file_name();
            hash.update((name.as_bytes().len() as u64).to_le_bytes());
            hash.update(name.as_bytes());
            let metadata = entry
                .metadata()
                .with_context(|| format!("Failed to observe {}", entry.path().display()))?;
            Self::hash_metadata(&mut hash, &metadata);
            if metadata.file_type().is_symlink() {
                let target = fs::metadata(entry.path()).with_context(|| {
                    format!("Failed to observe target of {}", entry.path().display())
                })?;
                Self::hash_metadata(&mut hash, &target);
                if target.is_dir() {
                    directories.push(entry.path());
                }
            } else if metadata.is_dir() {
                directories.push(entry.path());
            }
        }
        Ok(Self {
            fingerprint: Some(hash.finalize().into()),
            directories,
        })
    }
}

fn observe_local_package_fingerprint(package: &Path) -> Result<[u8; 32]> {
    DirectoryMetadata::observe(package)?
        .fingerprint
        .with_context(|| format!("Package directory disappeared: {}", package.display()))
}

/// Metadata identity of local/ and the files in each package directory.
/// This is neither chronological ordering nor content authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDbEpoch(Option<[u8; 32]>);

impl LocalDbEpoch {
    /// Sentinel for an absent local database, not a chronological value.
    pub const UNIX_EPOCH: Self = Self(None);

    pub fn observe() -> Result<Self> {
        Self::from_local_dir(&paths::pacman_local_dir_result()?)
    }

    pub fn from_local_dir(local_dir: &Path) -> Result<Self> {
        let root = DirectoryMetadata::observe(local_dir)?;
        let Some(fingerprint) = root.fingerprint else {
            return Ok(Self::UNIX_EPOCH);
        };
        let child_fingerprints = if root.directories.len() >= 32 {
            root.directories
                .into_par_iter()
                .map(|package| observe_local_package_fingerprint(&package))
                .collect::<Result<Vec<_>>>()?
        } else {
            root.directories
                .into_iter()
                .map(|package| observe_local_package_fingerprint(&package))
                .collect::<Result<Vec<_>>>()?
        };
        let mut hash = Sha256::new();
        hash.update(fingerprint);
        // ALPM stores package metadata as files directly inside each package
        // directory. Observe those files, not only the local/ directory entry.
        for child_fingerprint in child_fingerprints {
            hash.update(child_fingerprint);
        }
        Ok(Self(Some(hash.finalize().into())))
    }
}

/// Combined identity for libalpm: configured sync catalogs and the local db.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlpmCatalogEpoch {
    pub(crate) sync: SyncDbEpoch,
    pub(crate) local: LocalDbEpoch,
}

impl AlpmCatalogEpoch {
    /// Bracket construction with observations; discard the value on mismatch.
    /// Equal metadata does not establish a transactionally consistent snapshot.
    pub(crate) fn load_stable<T>(
        mut observe: impl FnMut() -> Result<Self>,
        load: impl FnOnce() -> Result<T>,
    ) -> Result<(T, Self)> {
        let epoch = observe()?;
        let value = load()?;
        epoch.ensure_unchanged(observe()?)?;
        Ok((value, epoch))
    }

    /// Reject observed changes, without claiming to lock external writers.
    pub(crate) fn ensure_unchanged(self, after: Self) -> Result<()> {
        anyhow::ensure!(
            self == after,
            "Package databases changed while loading; retry the operation"
        );
        Ok(())
    }

    pub const UNIX_EPOCH: Self = Self {
        sync: SyncDbEpoch::UNIX_EPOCH,
        local: LocalDbEpoch::UNIX_EPOCH,
    };

    pub fn observe() -> Result<Self> {
        Ok(Self {
            sync: SyncDbEpoch::observe()?,
            local: LocalDbEpoch::observe()?,
        })
    }
}

/// Force refresh of all caches (call after sync/install)
pub fn invalidate_caches() -> Result<()> {
    {
        let mut cache = write_lock(&SYNC_DB_CACHE);
        cache.packages.clear();
        cache.last_modified = None;
        cache.last_accessed.store(0, Ordering::Relaxed);
    }
    {
        let mut cache = write_lock(&LOCAL_DB_CACHE);
        cache.packages.clear();
        cache.last_modified = None;
        cache.last_accessed.store(0, Ordering::Relaxed);
    }
    super::super::alpm_direct::clear_alpm_cache();

    invalidate_derived_cache_files(&paths::cache_dir())
}

fn invalidate_derived_cache_files(cache_dir: &Path) -> Result<()> {
    for name in [
        SYNC_CACHE_NAME,
        "sync_db_source_v4",
        "sync_db_source_v3",
        "sync_db_source_v2",
        LOCAL_CACHE_NAME,
        "local_db_source_v5",
        "local_db_source_v4",
        "local_db_source_v3",
        "local_db_source_v2",
        "sync_db_source_v1",
        "local_db_source_v1",
        "sync_db",
        "local_db_rdeps",
        "local_db",
    ] {
        remove_cache_file(&cache_dir.join(format!("{name}.bin")))?;
    }
    Ok(())
}

fn remove_cache_file(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error)
            .with_context(|| format!("Failed to remove package cache file {}", path.display())),
    }
}

fn with_sync_cache<T>(f: impl FnOnce(&DbCache) -> Result<T>) -> Result<T> {
    let sync_dir = paths::pacman_sync_dir_result()?;
    let epoch = SyncDbEpoch::from_configured_sync_dir(&sync_dir)?;
    ensure_sync_cache_loaded_at(&sync_dir, epoch)?;

    let cache = read_lock(&SYNC_DB_CACHE);
    anyhow::ensure!(
        cache.last_modified == Some(epoch),
        "Package cache was invalidated while querying; retry the operation"
    );
    let result = f(&cache)?;
    anyhow::ensure!(
        cache.last_modified == Some(SyncDbEpoch::from_configured_sync_dir(&sync_dir)?),
        "Package databases changed while querying; retry the operation"
    );
    Ok(result)
}

fn with_local_cache<T>(
    action: &str,
    f: impl FnOnce(&HashMap<String, LocalDbPackage>) -> Result<T>,
) -> Result<T> {
    let local_dir = paths::pacman_local_dir_result()?;
    let epoch = LocalDbEpoch::from_local_dir(&local_dir)?;
    ensure_local_cache_loaded_at(&local_dir, epoch)?;

    let cache = read_lock(&LOCAL_DB_CACHE);
    anyhow::ensure!(
        cache.last_modified == Some(epoch),
        "Local package cache was invalidated while {action}; retry the operation"
    );
    f(&cache.packages)
}

fn with_both_caches<T>(
    action: &str,
    usage: RepoUsage,
    f: impl FnOnce(&DbCache, &HashMap<String, LocalDbPackage>) -> Result<T>,
) -> Result<T> {
    let before = AlpmCatalogEpoch::observe()?;
    let sync_dir = paths::pacman_sync_dir_result()?;
    let local_dir = paths::pacman_local_dir_result()?;

    ensure_sync_cache_loaded_at(&sync_dir, before.sync)?;
    ensure_local_cache_loaded_at(&local_dir, before.local)?;

    let sync_cache = read_lock(&SYNC_DB_CACHE);
    let local_cache = read_lock(&LOCAL_DB_CACHE);
    anyhow::ensure!(
        sync_cache.last_modified == Some(before.sync)
            && local_cache.last_modified == Some(before.local),
        "Package caches were invalidated while {action}; retry the operation"
    );
    sync_cache.validate_usage(usage)?;

    let result = f(&sync_cache, &local_cache.packages)?;

    anyhow::ensure!(
        before == AlpmCatalogEpoch::observe()?,
        "Package catalogs changed while {action}; retry the operation"
    );
    Ok(result)
}

/// Search-eligible packages, with duplicate names selected by repository priority.
pub fn get_detailed_packages() -> Result<Vec<SyncDbPackage>> {
    with_sync_cache(|cache| {
        Ok(cache
            .select(RepoUsage::SEARCH)?
            .into_values()
            .cloned()
            .collect())
    })
}

/// A pending update derived from the pure-Rust pacman caches.
#[derive(Debug, Clone)]
pub struct CachedUpdate {
    pub name: String,
    pub old_version: Version,
    pub new_version: Version,
    pub repo: String,
}

/// Cached update check across all configured repositories.
#[instrument]
pub fn check_updates_cached() -> Result<Vec<CachedUpdate>> {
    with_both_caches(
        "checking updates",
        RepoUsage::UPGRADE,
        |sync_cache, local_packages| {
            let pacman_config =
                crate::core::pacman_conf::PacmanConfig::parse(paths::pacman_conf_path())
                    .context("Failed to load update filters from pacman.conf")?;
            let ignored_packages =
                compile_package_patterns(&pacman_config.ignore_pkg, "IgnorePkg")?;
            let ignored_groups =
                compile_package_patterns(&pacman_config.ignore_group, "IgnoreGroup")?;

            let updates: Vec<_> = local_packages
                .par_iter()
                .filter_map(|(name, local_pkg)| {
                    if package_is_ignored(
                        &local_pkg.name,
                        &local_pkg.groups,
                        &ignored_packages,
                        &ignored_groups,
                    ) {
                        return None;
                    }
                    sync_cache
                        .get_validated(name.as_str(), RepoUsage::UPGRADE)
                        .filter(|sync_pkg| {
                            !package_is_ignored(
                                &sync_pkg.name,
                                &sync_pkg.groups,
                                &ignored_packages,
                                &ignored_groups,
                            )
                        })
                        .filter(|sync_pkg| {
                            crate::package_managers::types::compare_versions(
                                &local_pkg.version,
                                &sync_pkg.version,
                            ) == std::cmp::Ordering::Less
                        })
                        .map(|sync_pkg| (name, local_pkg, sync_pkg))
                })
                .map(|(name, local_pkg, sync_pkg)| CachedUpdate {
                    name: name.clone(),
                    old_version: local_pkg.version.clone(),
                    new_version: sync_pkg.version.clone(),
                    repo: sync_pkg.repo.clone(),
                })
                .collect();
            Ok(updates)
        },
    )
}

pub(crate) struct PacmanPatterns(Vec<(String, std::ffi::CString)>);

impl PacmanPatterns {
    #[expect(
        unsafe_code,
        reason = "POSIX fnmatch is the native pacman pattern grammar; owned CStrings satisfy its read-only pointer contract"
    )]
    pub(crate) fn matching_pattern(&self, name: &str) -> Option<&str> {
        if self.0.is_empty() {
            return None;
        }
        let name = std::ffi::CString::new(name).ok()?;
        self.0.iter().find_map(|(source, pattern)| {
            // SAFETY: both pointers refer to live NUL-terminated strings; fnmatch only reads them.
            (unsafe { nix::libc::fnmatch(pattern.as_ptr(), name.as_ptr(), 0) } == 0)
                .then_some(source.as_str())
        })
    }

    pub(crate) fn is_match(&self, name: &str) -> bool {
        self.matching_pattern(name).is_some()
    }
}

pub(crate) fn compile_package_patterns(
    patterns: &[String],
    setting: &str,
) -> Result<PacmanPatterns> {
    patterns
        .iter()
        .map(|pattern| {
            let native = std::ffi::CString::new(pattern.as_str())
                .with_context(|| format!("Invalid {setting} pattern {pattern:?}"))?;
            Ok((pattern.clone(), native))
        })
        .collect::<Result<Vec<_>>>()
        .map(PacmanPatterns)
}

fn package_is_ignored(
    name: &str,
    groups: &[String],
    ignored_packages: &PacmanPatterns,
    ignored_groups: &PacmanPatterns,
) -> bool {
    ignored_packages.is_match(name) || groups.iter().any(|group| ignored_groups.is_match(group))
}

/// Read installed package-info from its source, without trusting derived caches.
pub(crate) fn read_local_package(name: &str) -> Result<Option<LocalDbPackage>> {
    read_local_package_at(&paths::pacman_local_dir_result()?, name)
}

/// Read an installed record within an explicit local database scope.
pub(crate) fn read_local_package_at(
    local_dir: &Path,
    name: &str,
) -> Result<Option<LocalDbPackage>> {
    let epoch = LocalDbEpoch::from_local_dir(local_dir)?;
    let package = find_local_package(local_dir, name)?;
    anyhow::ensure!(
        epoch == LocalDbEpoch::from_local_dir(local_dir)?,
        "Local package database changed while querying; retry the operation"
    );
    Ok(package)
}

fn local_dir_matches_package_name(dir_name: &std::ffi::OsStr, name: &str) -> bool {
    let Some(dir_name) = dir_name.to_str() else {
        return false;
    };
    let Some(rest) = dir_name
        .strip_prefix(name)
        .and_then(|tail| tail.strip_prefix('-'))
    else {
        return false;
    };
    match rest.split_once('-') {
        None => !rest.is_empty(),
        Some((pkgver, pkgrel)) => !pkgver.is_empty() && !pkgrel.is_empty() && !pkgrel.contains('-'),
    }
}

fn find_local_package(local_dir: &Path, name: &str) -> Result<Option<LocalDbPackage>> {
    let entries = match fs::read_dir(local_dir) {
        Ok(entries) => Some(entries),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("Failed to read local package database"),
    };
    let mut package = None;
    for entry in entries.into_iter().flatten() {
        let entry = entry.context("Failed to enumerate local package database")?;
        if !local_dir_matches_package_name(&entry.file_name(), name) {
            continue;
        }
        let metadata = entry
            .file_type()
            .context("Failed to inspect local package entry")?;
        anyhow::ensure!(
            !metadata.is_symlink(),
            "Local package entry must not be a symlink"
        );
        if !metadata.is_dir() {
            continue;
        }
        let desc = entry.path().join("desc");
        let parsed = parse_local_desc(&desc)
            .with_context(|| format!("Incomplete local package entry {}", desc.display()))?;
        if parsed.name == name {
            anyhow::ensure!(package.is_none(), "Duplicate local package name {name}");
            package = Some(parsed);
        }
    }
    Ok(package)
}

/// Look up an installed package by exact name.
#[inline]
pub fn get_local_package(name: &str) -> Result<Option<LocalDbPackage>> {
    with_local_cache("querying", |packages| Ok(packages.get(name).cloned()))
}

/// Check whether an installed package with the exact `name` exists without cloning its record.
#[inline]
pub fn has_local_package(name: &str) -> Result<bool> {
    with_local_cache("querying", |packages| Ok(packages.contains_key(name)))
}

/// Get the first install-eligible sync package by exact name.
#[inline]
pub fn get_sync_package(name: &str) -> Result<Option<SyncDbPackage>> {
    with_sync_cache(|cache| {
        cache.validate_usage(RepoUsage::INSTALL)?;
        Ok(cache.get_validated(name, RepoUsage::INSTALL).cloned())
    })
}

/// List all installed packages from the local cache.
pub fn list_local_cached() -> Result<Vec<LocalDbPackage>> {
    with_local_cache("querying", |packages| {
        Ok(packages.values().cloned().collect())
    })
}

/// A declared dependency that nothing installed satisfies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsatisfiedDependency {
    /// The installed package that declares the dependency.
    pub package: String,
    /// The complete declared dependency, including its version constraint.
    pub dependency: String,
}

/// Validate declared names, dependencies, and provisions in a single pass and
/// return all required dependencies that nothing installed satisfies.
/// Optional dependencies are excluded. Diagnostics retain the original relation.
fn validate_and_find_unsatisfied_dependencies(
    packages: &HashMap<String, LocalDbPackage>,
) -> Result<Vec<UnsatisfiedDependency>> {
    let mut provided: AHashMap<&str, Vec<HealthRelation<'_>>> =
        AHashMap::with_capacity(packages.len() / 2);
    for package in packages.values() {
        alpm_types::Name::from_str(&package.name).context("Invalid local package name")?;
        for raw in &package.provides {
            let relation = health_relation(raw)
                .with_context(|| format!("Invalid provision declared by {}", package.name))?;
            anyhow::ensure!(
                matches!(relation.operator, "" | "="),
                "Unsupported provision {raw} declared by {}",
                package.name
            );
            provided.entry(relation.name).or_default().push(relation);
        }
    }
    let mut version_strings: AHashMap<&str, String> = AHashMap::new();
    let mut missing = Vec::new();
    for package in packages.values() {
        for raw in &package.depends {
            let required = health_relation(raw)
                .with_context(|| format!("Invalid dependency declared by {}", package.name))?;
            let satisfied = packages.get(required.name).is_some_and(|installed| {
                if required.version.is_none() {
                    true
                } else {
                    let candidate = version_strings
                        .entry(required.name)
                        .or_insert_with(|| installed.version.to_string());
                    required.accepts(Some(candidate.as_str()))
                }
            }) || provided.get(required.name).is_some_and(|providers| {
                providers
                    .iter()
                    .any(|provider| required.accepts(provider.version))
            });
            if !satisfied {
                missing.push(UnsatisfiedDependency {
                    package: package.name.clone(),
                    dependency: raw.clone(),
                });
            }
        }
    }
    missing.sort_by(|a, b| {
        a.package
            .cmp(&b.package)
            .then_with(|| a.dependency.cmp(&b.dependency))
    });
    Ok(missing)
}

struct HealthRelation<'a> {
    name: &'a str,
    operator: &'a str,
    version: Option<&'a str>,
}

fn health_relation(raw: &str) -> Result<HealthRelation<'_>> {
    anyhow::ensure!(
        !raw.as_bytes().contains(&0),
        "NUL in dependency or provision"
    );
    alpm_types::RelationOrSoname::from_str(raw)
        .with_context(|| format!("Invalid required dependency or provision {raw}"))?;
    if let Some(index) = raw.find(['<', '>', '=']) {
        let tail = &raw[index..];
        let width = if tail.starts_with("<=") || tail.starts_with(">=") {
            2
        } else {
            1
        };
        Ok(HealthRelation {
            name: &raw[..index],
            operator: &tail[..width],
            version: Some(&tail[width..]),
        })
    } else {
        Ok(HealthRelation {
            name: raw,
            operator: "",
            version: None,
        })
    }
}

impl HealthRelation<'_> {
    fn accepts(&self, candidate: Option<&str>) -> bool {
        let Some(required) = self.version else {
            return true;
        };
        let Some(candidate) = candidate else {
            return false;
        };
        let comparison = alpm::vercmp(candidate, required);
        match self.operator {
            "=" => comparison.is_eq(),
            ">" => comparison.is_gt(),
            ">=" => !comparison.is_lt(),
            "<" => comparison.is_lt(),
            "<=" => !comparison.is_gt(),
            _ => false,
        }
    }
}

/// Read foreign identities and metadata from the same epoch-checked cached catalogs.
pub(crate) fn get_potential_aur_package_records() -> Result<Vec<LocalDbPackage>> {
    with_both_caches(
        "classifying foreign packages",
        RepoUsage::ALL,
        |sync_cache, local_packages| {
            let mut potential = Vec::with_capacity(local_packages.len() / 10);
            for package in local_packages.values() {
                if sync_cache
                    .get_validated(package.name.as_str(), RepoUsage::ALL)
                    .is_none()
                {
                    potential.push(package.clone());
                }
            }
            Ok(potential)
        },
    )
}

/// Names of installed packages that at least one other installed package
/// requires or optionally requires, derived from the cached `%DEPENDS%`/`%OPTDEPENDS%`/`%PROVIDES%` sets.
///
/// Mirrors libalpm's reverse-dependency resolution (including virtual
/// dependencies satisfied by provisions) so the pure-Rust fast path matches
/// `pacman -Qdt` ("only packages neither required nor optionally required")
/// instead of trusting `%REQUIREDBY%` sections, which modern pacman no longer writes.
fn compute_required_names<'a>(
    packages: &'a HashMap<String, LocalDbPackage>,
) -> Result<AHashSet<&'a str>> {
    // Virtual dependencies ("app depends on virtual-svc") are satisfied by
    // the installed packages whose `%PROVIDES%` name that capability.
    let mut providers: AHashMap<&'a str, Vec<(&'a str, HealthRelation<'a>)>> =
        AHashMap::with_capacity(packages.len() / 2);
    for (name, pkg) in packages {
        for provide in &pkg.provides {
            let relation = health_relation(provide)?;
            anyhow::ensure!(
                matches!(relation.operator, "" | "="),
                "Unsupported provision {provide} declared by {name}"
            );
            providers
                .entry(relation.name)
                .or_default()
                .push((name.as_str(), relation));
        }
    }

    let mut version_strings: AHashMap<&'a str, String> = AHashMap::new();
    let mut required: AHashSet<&'a str> = AHashSet::with_capacity(packages.len());
    for pkg in packages.values() {
        for raw in pkg.depends.iter().chain(&pkg.optdepends) {
            let raw = raw
                .split_once(": ")
                .map_or(raw.as_str(), |(relation, _)| relation);
            let relation = health_relation(raw)
                .with_context(|| format!("Invalid dependency declared by {}", pkg.name))?;
            if let Some(installed) = packages.get(relation.name)
                && installed.name != pkg.name
                && (relation.operator.is_empty() || {
                    let candidate = version_strings
                        .entry(installed.name.as_str())
                        .or_insert_with(|| installed.version.to_string());
                    relation.accepts(Some(candidate.as_str()))
                })
            {
                required.insert(installed.name.as_str());
            }
            if let Some(candidates) = providers.get(relation.name) {
                required.extend(
                    candidates
                        .iter()
                        .filter(|(owner, provided)| {
                            *owner != pkg.name && relation.accepts(provided.version)
                        })
                        .map(|(owner, _)| *owner),
                );
            }
        }
    }

    Ok(required)
}

/// Count installed packages, explicit installs, and orphans.
///
/// The third element counts orphans under the canonical rule
/// (`types::is_orphan_package`, `pacman -Qdt` semantics): dependencies that
/// no other installed package requires. Reverse dependencies are derived
/// from the cached `%DEPENDS%`/`%PROVIDES%` sets via
/// [`compute_required_names`]; modern pacman never writes `%REQUIREDBY%`
/// into local desc files.
#[inline]
pub fn get_counts_fast() -> Result<(usize, usize, usize)> {
    with_local_cache("counting", |packages| {
        let total = packages.len();
        let required = compute_required_names(packages)?;
        let mut explicit = 0;
        let mut orphans = 0;
        for (name, pkg) in packages {
            if pkg.explicit {
                explicit += 1;
            } else if crate::package_managers::types::is_orphan_package(
                pkg.explicit,
                !required.contains(name.as_str()),
            ) {
                orphans += 1;
            }
        }
        Ok((total, explicit, orphans))
    })
}

/// Count explicit installs without computing reverse dependencies.
#[inline]
pub fn get_explicit_count() -> Result<usize> {
    with_local_cache("counting", |packages| {
        Ok(packages.values().filter(|pkg| pkg.explicit).count())
    })
}

#[cfg(test)]
#[expect(clippy::unwrap_used, clippy::expect_used)] // Idiomatic in tests: panics on failure with clear error context
mod tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn official_full_version_conversion_preserves_catalog_versions() {
        for text in [
            "foo-1",
            "1:foo-1",
            "0:1.0-1",
            "2:1.0-01",
            "2026.11.13-1",
            "1.2.3.r45.gabcdef-2.1",
            "42:1.0+git.20261113-3",
        ] {
            let full =
                alpm_types::FullVersion::from_str(text).expect("valid official version fixture");
            let round_trip = require_package_version(&full.to_string()).unwrap();
            let converted = Version::from(full);
            assert!(
                crate::package_managers::types::compare_versions(&converted, &round_trip).is_eq(),
                "version {text}"
            );
            assert_eq!(
                converted.to_string(),
                round_trip.to_string(),
                "version {text}"
            );
        }
    }

    struct TestCatalogGuard;

    impl Drop for TestCatalogGuard {
        fn drop(&mut self) {
            paths::reset_test_overrides();
            *write_lock(&SYNC_DB_CACHE) = DbCache::default();
            *write_lock(&LOCAL_DB_CACHE) = LocalDbCache::default();
            crate::package_managers::alpm_direct::clear_alpm_cache();
            AFTER_LOCAL_PARSE.with(|hook| {
                hook.borrow_mut().take();
            });
        }
    }

    fn write_minimal_sync_db(path: &Path, version: &str) {
        let content = format!("%NAME%\nwidget\n\n%VERSION%\n{version}\n\n");
        let mut archive = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(
                &mut header,
                format!("widget-{version}/desc").replace('\0', "_"),
                content.as_bytes(),
            )
            .unwrap();
        let raw = archive.into_inner().unwrap();
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(&raw).unwrap();
        fs::write(path, gzip.finish().unwrap()).unwrap();
    }

    fn with_isolated_catalog_fixture(test_name: &str, repos: &str, run: impl FnOnce(&Path)) {
        if crate::core::testing::run_isolated_test(test_name)
            || crate::config::Settings::rerun_test_unprivileged(test_name)
        {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "catalog overrides require unprivileged caller"
        );
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let db = root.join("var/lib/pacman");
        fs::create_dir_all(db.join("sync")).unwrap();
        fs::create_dir_all(db.join("local/widget-1")).unwrap();
        fs::write(db.join("local/ALPM_DB_VERSION"), "9\n").unwrap();
        fs::write(
            db.join("local/widget-1/desc"),
            "%NAME%\nwidget\n\n%VERSION%\n1-1\n\n%REASON%\n0\n",
        )
        .unwrap();
        let conf = temp.path().join("pacman.conf");
        fs::write(
            &conf,
            format!("[options]\nSigLevel = Never\nArchitecture = x86_64\n{repos}"),
        )
        .unwrap();
        let cache = temp.path().join("cache");
        let config_dir = temp.path().join("config");
        let _restore = TestCatalogGuard;
        crate::core::paths::set_test_overrides(Some(root), Some(db.clone()));
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None),
                ("OMG_PACMAN_CONF", Some(conf.to_str().unwrap())),
                ("OMG_CACHE_DIR", Some(cache.to_str().unwrap())),
                ("OMG_CONFIG_DIR", Some(config_dir.to_str().unwrap())),
            ],
            || run(&db),
        );
    }

    #[test]
    #[serial_test::serial]
    fn empty_configuration_is_empty_repository_universe() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::empty_configuration_is_empty_repository_universe",
            "",
            |db| {
                write_minimal_sync_db(&db.join("sync/unconfigured.db"), "99-1");
                assert!(check_updates_cached().unwrap().is_empty());
                assert_eq!(
                    get_potential_aur_package_records()
                        .unwrap()
                        .into_iter()
                        .map(|package| package.name)
                        .collect::<Vec<_>>(),
                    ["widget"]
                );
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn foreign_package_records_keep_identity_and_groups_across_cache_refresh() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::foreign_package_records_keep_identity_and_groups_across_cache_refresh",
            "",
            |db| {
                let desc = db.join("local/widget-1/desc");
                fs::write(
                    &desc,
                    "%NAME%\nwidget\n\n%VERSION%\n1-1\n\n%REASON%\n0\n\n%GROUPS%\nreviewed-group\n",
                )
                .expect("write original private package metadata");
                let held = get_potential_aur_package_records().expect("original foreign records");
                assert_eq!(held.len(), 1);
                assert_eq!(held[0].name, "widget");
                assert_eq!(held[0].version.to_string(), "1-1");
                assert_eq!(held[0].groups, ["reviewed-group"]);
                assert_eq!(
                    get_potential_aur_package_records()
                        .unwrap()
                        .into_iter()
                        .map(|package| package.name)
                        .collect::<Vec<_>>(),
                    ["widget"]
                );

                fs::write(
                    &desc,
                    "%NAME%\nwidget\n\n%VERSION%\n2-1\n\n%REASON%\n0\n\n%GROUPS%\nnew-group\n",
                )
                .expect("replace private package metadata");
                invalidate_caches().expect("refresh private package catalogs");
                let fresh = get_potential_aur_package_records().expect("refreshed foreign records");
                assert_eq!(fresh.len(), 1);
                assert_eq!(fresh[0].name, "widget");
                assert_eq!(fresh[0].version.to_string(), "2-1");
                assert_eq!(fresh[0].groups, ["new-group"]);
                assert_eq!(
                    get_potential_aur_package_records()
                        .unwrap()
                        .into_iter()
                        .map(|package| package.name)
                        .collect::<Vec<_>>(),
                    ["widget"]
                );

                assert_eq!(held[0].name, "widget");
                assert_eq!(held[0].version.to_string(), "1-1");
                assert_eq!(held[0].groups, ["reviewed-group"]);
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn native_search_respects_usage() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::native_search_respects_usage",
            "[hidden]\nUsage = Sync Upgrade\n[visible]\nUsage = Search\n",
            |db| {
                write_minimal_sync_db(&db.join("sync/hidden.db"), "9-1");
                write_minimal_sync_db(&db.join("sync/visible.db"), "2-1");
                let matches = crate::package_managers::alpm_direct::search_sync("widget").unwrap();
                assert_eq!(
                    matches.len(),
                    1,
                    "search must exclude repositories without Search usage"
                );
                assert_eq!(matches[0].repo, "visible");
                assert_eq!(get_detailed_packages().unwrap()[0].repo, "visible");
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn unreadable_local_desc_rejects_installed_and_counts() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::unreadable_local_desc_rejects_installed_and_counts",
            "",
            |db| {
                use std::os::unix::fs::PermissionsExt;
                let desc = db.join("local/widget-1/desc");
                fs::set_permissions(&desc, fs::Permissions::from_mode(0o000)).unwrap();
                let installed = crate::package_managers::alpm_direct::is_installed_fast("widget");
                let counts = get_counts_fast();
                fs::set_permissions(&desc, fs::Permissions::from_mode(0o644)).unwrap();
                assert!(
                    installed.is_err(),
                    "unreadable installed package cannot become absence"
                );
                assert!(
                    counts.is_err(),
                    "unreadable local metadata cannot produce complete counts"
                );
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn updates_choose_lower_eligible_repository() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::updates_choose_lower_eligible_repository",
            "[testing]\nUsage = Sync Search\n[stable]\n",
            |db| {
                write_minimal_sync_db(&db.join("sync/testing.db"), "9-1");
                write_minimal_sync_db(&db.join("sync/stable.db"), "2-1");
                let updates = check_updates_cached().unwrap();
                assert_eq!(updates.len(), 1);
                assert_eq!(
                    updates[0].repo, "stable",
                    "Upgrade must select first eligible repository"
                );
                assert_eq!(updates[0].new_version.to_string(), "2-1");
                assert_eq!(get_detailed_packages().unwrap()[0].repo, "testing");
                assert_eq!(get_sync_package("widget").unwrap().unwrap().repo, "stable");
                assert_eq!(check_updates_cached().unwrap()[0].repo, "stable");
                temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
                    let projected = crate::package_managers::alpm_ops::get_update_list()
                        .expect("cached native upgrades");
                    assert_eq!(projected.len(), 1);
                    assert_eq!(projected[0].name, "widget");
                    assert_eq!(projected[0].repo, "stable");
                    assert_eq!(projected[0].new_version, "2-1");
                    assert_eq!(projected[0].architecture, None);
                });
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn missing_required_repository_rejects_updates_and_foreign() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::missing_required_repository_rejects_updates_and_foreign",
            "[core]\n[extra]\n",
            |db| {
                write_minimal_sync_db(&db.join("sync/core.db"), "2-1");
                let updates = check_updates_cached();
                assert!(
                    updates.is_err(),
                    "incomplete update catalog succeeded: {updates:?}"
                );
                let foreign = get_potential_aur_package_records();
                assert!(
                    foreign.is_err(),
                    "incomplete foreign catalog succeeded: {foreign:?}"
                );
                write_minimal_sync_db(&db.join("sync/extra.db"), "3-1");
                assert_eq!(check_updates_cached().unwrap()[0].repo, "core");
                assert!(get_potential_aur_package_records().unwrap().is_empty());
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn missing_ineligible_repository_allows_updates_but_not_foreign() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::missing_ineligible_repository_allows_updates_but_not_foreign",
            "[testing]\nUsage = Search\n[stable]\n",
            |db| {
                write_minimal_sync_db(&db.join("sync/stable.db"), "2-1");
                assert_eq!(check_updates_cached().unwrap()[0].repo, "stable");
                let foreign = get_potential_aur_package_records();
                assert!(
                    foreign.is_err(),
                    "foreign requires every configured repository: {foreign:?}"
                );
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn absent_sync_directory_does_not_block_local_only_queries() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::absent_sync_directory_does_not_block_local_only_queries",
            "[core]\n",
            |db| {
                fs::remove_dir(db.join("sync")).unwrap();
                let installed = get_local_package("widget")
                    .unwrap()
                    .expect("installed widget");
                assert_eq!(installed.version.to_string(), "1-1");
                assert!(get_local_package("wid").unwrap().is_none());
                assert_eq!(get_counts_fast().unwrap(), (1, 1, 0));
                assert!(
                    check_updates_cached().is_err(),
                    "absent sync directory is not a complete configured universe"
                );
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn corrupt_high_priority_sync_entry_is_not_absence() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::corrupt_high_priority_sync_entry_is_not_absence",
            "[first]\n[second]\n",
            |db| {
                write_minimal_sync_db(&db.join("sync/first.db"), "not a version!!!");
                write_minimal_sync_db(&db.join("sync/second.db"), "2-1");
                let result = check_updates_cached();
                assert!(
                    result.is_err(),
                    "corrupt first repository fell through: {result:?}"
                );
            },
        );
    }

    #[test]
    fn corrupt_local_entries_reject_complete_catalog() {
        for desc in [
            None,
            Some("%NAME%\nwidget\n\n%VERSION%\nnot a version!!!\n"),
            Some("%VERSION%\n1-1\n"),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let entry = temp.path().join("widget-1");
            fs::create_dir(&entry).unwrap();
            if let Some(desc) = desc {
                fs::write(entry.join("desc"), desc).unwrap();
            }
            let result = parse_local_db(temp.path());
            assert!(
                result.is_err(),
                "invalid local desc {desc:?} became successful absence: {result:?}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn local_parse_rejects_observed_epoch_change() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::local_parse_rejects_observed_epoch_change",
            "",
            |db| {
                let desc = db.join("local/widget-1/desc");
                AFTER_LOCAL_PARSE.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        fs::write(desc, "%NAME%\nwidget\n\n%VERSION%\n22-1\n\n").unwrap();
                    }));
                });
                let result = get_local_package("widget");
                assert!(
                    result.is_err(),
                    "changed local snapshot was returned: {result:?}"
                );
                assert_eq!(
                    get_local_package("widget")
                        .unwrap()
                        .unwrap()
                        .version
                        .to_string(),
                    "22-1"
                );
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn sync_cache_cannot_reuse_metadata_from_before_complete_stream_validation() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::sync_cache_cannot_reuse_metadata_from_before_complete_stream_validation",
            "[core]\n",
            |db| {
                let source = db.join("sync/core.db");
                write_minimal_sync_db(&source, "2-1");
                let mut damaged = fs::read(&source).unwrap();
                let checksum = damaged.len() - 8;
                damaged[checksum] ^= 1;
                fs::write(&source, damaged).unwrap();
                let old = DbCache {
                    packages: vec![RepositoryPackages {
                        name: "core".to_owned(),
                        usage: RepoUsage::all(),
                        packages: Ok(HashMap::from([(
                            "widget".to_owned(),
                            SyncDbPackage {
                                name: "widget".to_owned(),
                                version: require_package_version("2-1").unwrap(),
                                repo: "core".to_owned(),
                                ..SyncDbPackage::default()
                            },
                        )])),
                    }],
                    last_modified: Some(
                        SyncDbEpoch::from_configured_sync_dir(&db.join("sync")).unwrap(),
                    ),
                    ..DbCache::default()
                };
                let original = bitcode::serialize(&old).unwrap();
                save_cache_to_disk(&old, "sync_db_source_v3").unwrap();
                assert!(
                    check_updates_cached().is_err(),
                    "an older derived cache must not bless a source whose compression checksum has never been checked"
                );
                assert_eq!(
                    fs::read(paths::cache_dir().join("sync_db_source_v3.bin")).unwrap(),
                    original
                );
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn older_caches_cannot_skip_descriptor_cardinality_validation() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::older_caches_cannot_skip_descriptor_cardinality_validation",
            "[core]\n",
            |db| {
                let sync_dir = db.join("sync");
                let sync = "%NAME%\nwidget\n\n%VERSION%\n2-1\n\n%NAME%\nwidget\n\n";
                write_sync_identity_fixture(
                    &sync_dir.join("core.db"),
                    &[("widget-2-1/desc", sync)],
                );
                let old_sync = DbCache {
                    packages: vec![RepositoryPackages {
                        name: "core".into(),
                        usage: RepoUsage::ALL,
                        packages: Ok(HashMap::from([(
                            "widget".into(),
                            SyncDbPackage {
                                name: "widget".into(),
                                version: require_package_version("2-1").unwrap(),
                                repo: "core".into(),
                                ..SyncDbPackage::default()
                            },
                        )])),
                    }],
                    last_modified: Some(SyncDbEpoch::from_configured_sync_dir(&sync_dir).unwrap()),
                    ..DbCache::default()
                };
                save_cache_to_disk(&old_sync, "sync_db_source_v4").unwrap();
                let error =
                    check_updates_cached().expect_err("validate source before showing updates");
                assert!(format!("{error:#}").contains("Duplicate descriptor section %NAME%"));

                let local_dir = db.join("local");
                fs::write(
                    local_dir.join("widget-1/desc"),
                    "%NAME%\nwidget\n\n%VERSION%\n1-1\n\n%NAME%\nwidget\n\n",
                )
                .unwrap();
                let old_local = LocalDbCache {
                    packages: HashMap::from([(
                        "widget".into(),
                        LocalDbPackage {
                            name: "widget".into(),
                            version: require_package_version("1-1").unwrap(),
                            ..LocalDbPackage::default()
                        },
                    )]),
                    last_modified: Some(LocalDbEpoch::from_local_dir(&local_dir).unwrap()),
                    ..LocalDbCache::default()
                };
                save_cache_to_disk(&old_local, "local_db_source_v4").unwrap();
                let error =
                    get_local_package("widget").expect_err("validate installed source metadata");
                assert!(format!("{error:#}").contains("Duplicate descriptor section %NAME%"));
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn installed_info_uses_source_metadata_instead_of_derived_cache() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::installed_info_uses_source_metadata_instead_of_derived_cache",
            "",
            |db| {
                fs::write(
                    db.join("local/widget-1/desc"),
                    "%NAME%\nwidget\n\n%VERSION%\n1-1\n\n%DESC%\nsource description\n\n",
                )
                .unwrap();
                assert_eq!(
                    get_local_package("widget").unwrap().unwrap().desc,
                    "source description"
                );
                write_lock(&LOCAL_DB_CACHE)
                    .packages
                    .get_mut("widget")
                    .unwrap()
                    .desc = "untrusted derived metadata".to_owned();
                let info = crate::package_managers::alpm_direct::get_package_info("widget")
                    .unwrap()
                    .unwrap();
                assert_eq!(info.description, "source description");
                save_cache_to_disk(&*read_lock(&LOCAL_DB_CACHE), LOCAL_CACHE_NAME).unwrap();
                *write_lock(&LOCAL_DB_CACHE) = LocalDbCache::default();
                assert_eq!(
                    get_local_package("widget").unwrap().unwrap().desc,
                    "untrusted derived metadata"
                );
                let info = crate::package_managers::alpm_direct::get_package_info("widget")
                    .unwrap()
                    .unwrap();
                assert_eq!(info.description, "source description");
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn cached_updates_preserve_installed_ignore_groups_across_disk_reuse() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::cached_updates_preserve_installed_ignore_groups_across_disk_reuse",
            "IgnoreGroup = pinned\n[core]\n",
            |db| {
                for (groups, expected) in [("pinned", 0), ("other", 1), ("misc\npinned", 0)] {
                    fs::write(
                        db.join("local/widget-1/desc"),
                        format!(
                            "%NAME%\nwidget\n\n%VERSION%\n1-1\n\n%REASON%\n0\n\n%GROUPS%\n{groups}\n\n"
                        ),
                    )
                    .unwrap();
                    write_minimal_sync_db(&db.join("sync/core.db"), "2-1");
                    invalidate_caches().unwrap();
                    assert_eq!(
                        check_updates_cached().unwrap().len(),
                        expected,
                        "groups {groups:?}"
                    );
                    *write_lock(&LOCAL_DB_CACHE) = LocalDbCache::default();
                    *write_lock(&SYNC_DB_CACHE) = DbCache::default();
                    assert_eq!(
                        check_updates_cached().unwrap().len(),
                        expected,
                        "disk groups {groups:?}"
                    );
                }
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn cached_updates_do_not_reuse_group_unaware_local_cache() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::cached_updates_do_not_reuse_group_unaware_local_cache",
            "IgnoreGroup = pinned\n[core]\n",
            |db| {
                fs::write(
                    db.join("local/widget-1/desc"),
                    "%NAME%\nwidget\n\n%VERSION%\n1-1\n\n%REASON%\n0\n\n%GROUPS%\npinned\n\n",
                )
                .unwrap();
                write_minimal_sync_db(&db.join("sync/core.db"), "2-1");
                let legacy = LocalDbCache {
                    packages: HashMap::from([(
                        "widget".to_owned(),
                        LocalDbPackage {
                            name: "widget".to_owned(),
                            version: Version::from_str("1-1").unwrap(),
                            ..LocalDbPackage::default()
                        },
                    )]),
                    last_modified: Some(LocalDbEpoch::from_local_dir(&db.join("local")).unwrap()),
                    ..LocalDbCache::default()
                };
                let bytes = bitcode::serialize(&legacy).unwrap();
                let cache_dir = paths::cache_dir();
                fs::create_dir_all(&cache_dir).unwrap();
                let old_path = cache_dir.join("local_db_source_v2.bin");
                fs::write(&old_path, &bytes).unwrap();
                assert!(
                    check_updates_cached().unwrap().is_empty(),
                    "old cache must not erase installed IgnoreGroup membership"
                );
                assert_eq!(fs::read(&old_path).unwrap(), bytes);
                assert!(cache_dir.join(format!("{LOCAL_CACHE_NAME}.bin")).is_file());
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn cached_updates_reject_nul_before_native_comparison() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::cached_updates_reject_nul_before_native_comparison",
            "[core]\n",
            |db| {
                for (installed, available) in [("1\0-1", "0:2-1"), ("1-1", "0:2\0-1")] {
                    fs::write(
                        db.join("local/widget-1/desc"),
                        format!("%NAME%\nwidget\n\n%VERSION%\n{installed}\n\n%REASON%\n0\n"),
                    )
                    .unwrap();
                    write_minimal_sync_db(&db.join("sync/core.db"), available);
                    invalidate_caches().unwrap();
                    let error =
                        check_updates_cached().expect_err("malformed versions must fail closed");
                    assert!(
                        format!("{error:#}").contains("Invalid package version"),
                        "installed {installed:?}, available {available:?}: {error:#}"
                    );
                }
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn cached_updates_preserve_optional_epoch_and_release_semantics() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::cached_updates_preserve_optional_epoch_and_release_semantics",
            "[core]\n",
            |db| {
                for (installed, available, expected_count) in [
                    ("0:2.0-1", "3.0-1", 1),
                    ("3.0-1", "0:2.0-1", 0),
                    ("0:1.0-1", "1.0-1", 0),
                    ("1.0-1", "0:1.0-1", 0),
                    ("2.0-1", "0:3.0-1", 1),
                    ("0:3.0-1", "2.0-1", 0),
                    ("9.0-1", "1:1.0-1", 1),
                    ("1:1.0-1", "0:9.0-1", 0),
                    ("1.0", "1.0-1", 0),
                    ("1.0-1", "1.0", 0),
                    ("1.0", "2.0-1", 1),
                    ("2.0-1", "1.0", 0),
                    ("1.0-1", "2.0", 1),
                    ("2.0", "1.0-1", 0),
                ] {
                    fs::write(
                        db.join("local/widget-1/desc"),
                        format!("%NAME%\nwidget\n\n%VERSION%\n{installed}\n\n%REASON%\n0\n"),
                    )
                    .unwrap();
                    write_minimal_sync_db(&db.join("sync/core.db"), available);
                    invalidate_caches().unwrap();

                    let result = check_updates_cached();
                    if !available.contains('-') {
                        assert!(
                            result.is_err(),
                            "a sync archive without a release has no native package identity"
                        );
                        assert_eq!(
                            usize::from(
                                crate::package_managers::types::compare_versions(
                                    &Version::from_str(installed).unwrap(),
                                    &Version::from_str(available).unwrap(),
                                )
                                .is_lt()
                            ),
                            expected_count,
                            "standalone version semantics remain valid for {installed} / {available}"
                        );
                        continue;
                    }
                    let updates = result.unwrap();
                    assert_eq!(
                        updates.len(),
                        expected_count,
                        "installed {installed}, available {available}: {updates:?}"
                    );
                    for update in updates {
                        assert_eq!(update.name, "widget");
                        assert_eq!(
                            update.old_version.to_string(),
                            installed.strip_prefix("0:").unwrap_or(installed)
                        );
                        assert_eq!(
                            update.new_version.to_string(),
                            available.strip_prefix("0:").unwrap_or(available)
                        );
                        assert_eq!(update.repo, "core");
                    }
                }
            },
        );
    }

    /// Regression for ARCH-N1: `alpm_types::Version`'s `Ord` impl unwraps
    /// `parse::<usize>()` on numeric segments above `usize::MAX` and panics
    /// inside comparators reached from `check_updates_cached`. Ordering must
    /// route through `compare_versions`, stay deterministic, and preserve
    /// the upstream ordering for valid versions that fit in `usize`.
    #[test]
    fn version_comparison_with_overflow_numeric_segment_does_not_panic() {
        use std::cmp::Ordering;

        let huge = crate::package_managers::parse_version_or_zero("1.18446744073709551616-1");
        let one = crate::package_managers::parse_version_or_zero("1.0-1");
        let compare =
            |a: &Version, b: &Version| crate::package_managers::types::compare_versions(a, b);

        // Deterministic and antisymmetric on both sides of the overflow.
        assert_eq!(compare(&huge, &one), Ordering::Greater);
        assert_eq!(compare(&one, &huge), Ordering::Less);
        assert_eq!(compare(&huge, &one), compare(&huge, &one));
        assert_eq!(compare(&huge, &huge), Ordering::Equal);

        // Versions without overflowing segments must keep the exact
        // upstream ordering (the helper must be a pure passthrough there).
        let battery = ["1.0-1", "2.0", "1:2.3.4-5", "10.1-2", "1.10", "1.9"];
        for a in battery {
            for b in battery {
                let va = crate::package_managers::parse_version_or_zero(a);
                let vb = crate::package_managers::parse_version_or_zero(b);
                assert_eq!(compare(&va, &vb), alpm::vercmp(a, b), "{a} vs {b}");
            }
        }
    }

    fn write_sync_identity_fixture(path: &Path, entries: &[(&str, &str)]) {
        let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (entry, content) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive
                .append_data(&mut header, entry, content.as_bytes())
                .unwrap();
        }
        fs::write(path, archive.into_inner().unwrap().finish().unwrap()).unwrap();
    }

    #[test]
    fn sync_catalog_remains_readable_when_worker_creation_is_refused() {
        const TEST: &str = "package_managers::pacman_db::db::tests::sync_catalog_remains_readable_when_worker_creation_is_refused";
        if crate::config::Settings::rerun_test_unprivileged(TEST) {
            return;
        }
        if std::env::var_os("OMG_SYNC_THREAD_LIMIT_FIXTURE").is_some() {
            use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
            assert!(
                !nix::unistd::Uid::current().is_root(),
                "run resource-limit checks with the unprivileged fixture runner"
            );
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("core.db");
            write_sync_identity_fixture(
                &path,
                &[("helper-1-1/desc", "%NAME%\nhelper\n\n%VERSION%\n1-1\n")],
            );
            let saved = getrlimit(Resource::Nproc);
            setrlimit(
                Resource::Nproc,
                Rlimit {
                    current: Some(0),
                    maximum: saved.maximum,
                },
            )
            .expect("restrict only the fixture process's worker creation");
            let parsed = std::panic::catch_unwind(|| parse_sync_db(&path, "core"));
            setrlimit(Resource::Nproc, saved).expect("restore fixture process limit");
            let packages = parsed
                .expect("worker creation failure must not panic")
                .expect("metadata must remain readable without workers");
            assert_eq!(packages["helper"].version.to_string(), "1-1");
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "package_managers::pacman_db::db::tests::sync_catalog_remains_readable_when_worker_creation_is_refused",
                "--nocapture",
            ])
            .env("OMG_SYNC_THREAD_LIMIT_FIXTURE", "1")
            .output()
            .expect("isolated resource-limit fixture");
        assert!(output.status.success(), "{output:?}");
    }

    #[test]
    fn long_sync_paths_preserve_early_identity_rejection() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("core.db");
        let long_path = format!("{}-1-1/desc", "a".repeat(1024 * 1024));
        let desc = b"%NAME%\nhelper\n\n%VERSION%\n1-1\n";
        let mut archive = tar::Builder::new(Vec::new());
        for name in [long_path.as_str(), "later-1-1/desc"] {
            let mut header = tar::Header::new_gnu();
            header.set_size(desc.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive
                .append_data(&mut header, name, desc.as_slice())
                .unwrap();
        }
        let mut raw = archive.into_inner().unwrap();
        let later_header = tar::Archive::new(Cursor::new(&raw))
            .entries()
            .unwrap()
            .nth(1)
            .unwrap()
            .unwrap()
            .raw_header_position();
        raw[usize::try_from(later_header).unwrap() + 148] ^= 1;
        fs::write(&path, raw).unwrap();
        let error = parse_sync_db(&path, "core")
            .expect_err("an oversized path must be validated before buffering later records");
        assert!(
            format!("{error:#}").contains("Inconsistent package identity"),
            "long path buffering consumed the damaged later header first: {error:#}"
        );
    }

    #[test]
    fn exact_sync_projection_preserves_complete_typed_and_manual_metadata() {
        let directory = tempfile::tempdir().expect("private mixed-format repository");
        let path = directory.path().join("extra.db");
        let v2 = typed_sync_projection_fixture("typed-v2", "1:2.3-01", false);
        let v1 = typed_sync_projection_fixture("typed-v1", "0:2.3-01", true);
        let manual = "%NAME%\nmanual\n\n%VERSION%\n2.3-01\n\n%PACKAGER%\nUnknown Packager\n\n%ISIZE%\n4096\n\n%CSIZE%\n1024\n\n%DEPENDS%\ntyped-v2>=1\n\n%LICENSE%\nMIT\n\n";
        alpm_repo_db::desc::RepoDescFileV2::from_str(&v2).expect("genuine complete V2 metadata");
        alpm_repo_db::desc::RepoDescFileV1::from_str(&v1).expect("genuine complete V1 metadata");
        assert!(alpm_repo_db::desc::RepoDescFileV2::from_str(&v1).is_err());
        write_sync_identity_fixture(
            &path,
            &[
                ("typed-v2-1:2.3-01/desc", &v2),
                ("typed-v1-0:2.3-01/desc", &v1),
                ("manual-2.3-01/desc", manual),
            ],
        );
        let all = parse_sync_db(&path, "extra").expect("full mixed-format repository");
        assert_eq!(all.len(), 3);
        for name in ["typed-v2", "typed-v1", "manual"] {
            let exact = parse_sync_db_package(&path, "extra", name)
                .expect("exact lookup validates every typed and manual record")
                .expect("selected package");
            assert_eq!(
                serde_json::to_value(&exact).expect("exact complete metadata"),
                serde_json::to_value(&all[name]).expect("original full metadata"),
                "every projected field and canonical version must match for {name}"
            );
            assert!(!exact.depends.is_empty());
            assert!(!exact.licenses.is_empty());
            assert_eq!(exact.repo, "extra");
        }
        assert_eq!(all["typed-v2"].version.to_string(), "1:2.3-1");
        assert_eq!(all["typed-v1"].version.to_string(), "2.3-1");
        assert_eq!(all["typed-v2"].groups, ["fixture-group"]);
        assert_eq!(all["typed-v2"].makedepends, ["cmake>=3"]);
        assert_eq!(all["typed-v2"].optdepends, ["optional: runtime support"]);
        assert_eq!(all["typed-v2"].provides, ["virtual-widget=1"]);
        assert_eq!(all["typed-v2"].conflicts, ["incompatible-widget<2"]);
        assert_eq!(all["typed-v2"].replaces, ["older-widget"]);
        assert!(
            parse_sync_db_package(&path, "extra", "absent")
                .expect("absence requires complete typed/manual validation")
                .is_none()
        );
    }

    fn typed_sync_projection_fixture(name: &str, version: &str, md5: bool) -> String {
        let file_version = version
            .rsplit(':')
            .next()
            .expect("version has a final component");
        let v1_fields = if md5 {
            // V1 requires PGPSIG. This is the pinned upstream schema's example packet.
            concat!(
                "%MD5SUM%\n0123456789abcdef0123456789abcdef\n\n%PGPSIG%\n",
                "iHUEABYKAB0WIQRizHP4hOUpV7L92IObeih9mi7GCAUCaBZuVAAKCRCbeih9mi7GCIlMAP9ws/jU4f580ZRQlTQKvUiLbAZOdcB7mQQj83hD1Nc/GwD/WIHhO1/OQkpMERejUrLo3AgVmY3b4/uGhx9XufWEbgE=\n\n",
            )
        } else {
            ""
        };
        format!(
            "%FILENAME%\n{name}-{file_version}-x86_64.pkg.tar.zst\n\n%NAME%\n{name}\n\n%BASE%\n{name}\n\n%VERSION%\n{version}\n\n%DESC%\nComplete typed metadata\n\n%GROUPS%\nfixture-group\n\n%CSIZE%\n1024\n\n%ISIZE%\n4096\n\n%SHA256SUM%\n0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n\n{v1_fields}%URL%\nhttps://example.invalid/widget\n\n%LICENSE%\nMIT\n\n%ARCH%\nx86_64\n\n%BUILDDATE%\n1700000000\n\n%PACKAGER%\nOMG Fixture <fixture@example.invalid>\n\n%DEPENDS%\nglibc>=2.40\n\n%MAKEDEPENDS%\ncmake>=3\n\n%CHECKDEPENDS%\npytest\n\n%OPTDEPENDS%\noptional: runtime support\n\n%PROVIDES%\nvirtual-widget=1\n\n%CONFLICTS%\nincompatible-widget<2\n\n%REPLACES%\nolder-widget\n\n"
        )
    }

    #[test]
    fn empty_repository_has_no_full_or_exact_package_matches() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("extra.db");
        write_sync_identity_fixture(&path, &[]);
        assert!(parse_sync_db(&path, "extra")?.is_empty());
        assert!(parse_sync_db_package(&path, "extra", "widget")?.is_none());
        Ok(())
    }

    #[test]
    fn repository_fallback_rejects_repeated_descriptor_sections_and_values() {
        let directory = tempfile::tempdir().expect("private repository fixture");
        let path = directory.path().join("extra.db");
        for legacy in [false, true] {
            let descriptor = typed_sync_projection_fixture("widget", "1-1", legacy);
            for (malformed, expected) in [
                (
                    format!("{descriptor}%NAME%\nwidget\n\n"),
                    "Duplicate descriptor section %NAME%",
                ),
                (
                    format!("{descriptor}%LICENSE%\nMIT\n\n"),
                    "Duplicate descriptor section %LICENSE%",
                ),
                (
                    descriptor.replace("%VERSION%\n1-1\n", "%VERSION%\n1-1\n1-1\n"),
                    "Multiple values in descriptor section %VERSION%",
                ),
            ] {
                let upstream_rejected = if legacy {
                    alpm_repo_db::desc::RepoDescFileV1::from_str(&malformed).is_err()
                } else {
                    alpm_repo_db::desc::RepoDescFileV2::from_str(&malformed).is_err()
                };
                assert!(
                    upstream_rejected,
                    "upstream requires a single descriptor section"
                );
                write_sync_identity_fixture(&path, &[("widget-1-1/desc", &malformed)]);
                let all = parse_sync_db(&path, "extra").expect_err(expected);
                assert!(format!("{all:#}").contains(expected));
                let exact = parse_sync_db_package(&path, "extra", "widget").expect_err(expected);
                assert!(format!("{exact:#}").contains(expected));
            }
        }
    }

    #[test]
    fn local_fallback_rejects_repeated_descriptor_sections_and_values() {
        let descriptor = "%NAME%\nwidget\n\n%VERSION%\n1-1\n\n%LICENSE%\nMIT\nBSD-2-Clause\n\n";
        let ordinary =
            parse_local_desc_content(descriptor).expect("valid sparse installed metadata");
        assert_eq!(ordinary.licenses, ["MIT", "BSD-2-Clause"]);
        for (malformed, expected) in [
            (
                format!("{descriptor}%NAME%\nwidget\n\n"),
                "Duplicate descriptor section %NAME%",
            ),
            (
                format!("{descriptor}%LICENSE%\nMIT\n\n"),
                "Duplicate descriptor section %LICENSE%",
            ),
            (
                descriptor.replace("%VERSION%\n1-1\n", "%VERSION%\n1-1\n1-1\n"),
                "Multiple values in descriptor section %VERSION%",
            ),
        ] {
            let error = parse_local_desc_content(&malformed).expect_err(expected);
            assert!(format!("{error:#}").contains(expected));
        }
    }

    #[test]
    fn typed_sync_versions_enforce_the_project_nul_boundary() {
        let directory = tempfile::tempdir().expect("private typed-version repository");
        let path = directory.path().join("extra.db");
        let selected = typed_sync_projection_fixture("selected", "1-1", false);
        for v1 in [false, true] {
            let malformed = typed_sync_projection_fixture("unrelated", "1-1", v1)
                .replace("%VERSION%\n1-1", "%VERSION%\n1\0-1");
            // The pinned native grammar accepts ASCII NUL; OMG's shared
            // version boundary rejects it, including on typed-parser success.
            if v1 {
                alpm_repo_db::desc::RepoDescFileV1::from_str(&malformed)
                    .expect("pinned V1 grammar accepts NUL in pkgver");
            } else {
                alpm_repo_db::desc::RepoDescFileV2::from_str(&malformed)
                    .expect("pinned V2 grammar accepts NUL in pkgver");
            }
            assert!(require_package_version("1\0-1").is_err());
            write_sync_identity_fixture(
                &path,
                &[
                    ("selected-1-1/desc", &selected),
                    ("unrelated-1-1/desc", &malformed),
                ],
            );
            let full = parse_sync_db(&path, "extra")
                .expect_err("typed full catalog must apply the project version boundary");
            let exact = parse_sync_db_package(&path, "extra", "selected")
                .expect_err("selected target must not conceal an invalid typed version");
            assert!(
                format!("{full:#}").contains("Invalid package version"),
                "{full:#}"
            );
            assert_eq!(format!("{exact:#}"), format!("{full:#}"));
        }
    }

    #[test]
    fn exact_sync_projection_rejects_unrelated_typed_failures_in_archive_order() {
        let directory = tempfile::tempdir().expect("private typed-corruption repository");
        let path = directory.path().join("extra.db");
        let selected = typed_sync_projection_fixture("selected", "1-1", false);
        let unrelated = typed_sync_projection_fixture("unrelated", "1-1", true);
        for (entry, content, diagnostic) in [
            (
                "unrelated-1-1/desc",
                unrelated.replace("%ISIZE%\n4096", "%ISIZE%\ninvalid"),
                "Invalid installed size",
            ),
            (
                "unrelated-1-1/desc",
                unrelated.replace("%VERSION%\n1-1", "%VERSION%\n1\0-1"),
                "Invalid package version",
            ),
            (
                "nested/unrelated-1-1/desc",
                unrelated.clone(),
                "Nested sync package directory identity",
            ),
            (
                "unrelated-2-1/desc",
                unrelated,
                "Inconsistent package identity",
            ),
            (
                "selected-1-1/desc",
                selected.clone(),
                "Duplicate package identity",
            ),
        ] {
            write_sync_identity_fixture(
                &path,
                &[("selected-1-1/desc", &selected), (entry, &content)],
            );
            let full = parse_sync_db(&path, "extra").expect_err("invalid full repository");
            let exact = parse_sync_db_package(&path, "extra", "selected")
                .expect_err("found target cannot conceal unrelated typed failure");
            assert!(format!("{exact:#}").contains(diagnostic), "{exact:#}");
            assert_eq!(format!("{exact:#}"), format!("{full:#}"));
        }
    }

    #[test]
    fn exact_sync_lookup_matches_full_metadata_and_reports_absence() {
        let directory = tempfile::tempdir().expect("private exact lookup catalog");
        let path = directory.path().join("core.db");
        write_sync_identity_fixture(
            &path,
            &[
                ("other-1-1/desc", "%NAME%\nother\n\n%VERSION%\n1-1\n\n"),
                (
                    "selected-2:3.4-5/desc",
                    "%NAME%\nselected\n\n%VERSION%\n2:3.4-5\n\n%DESC%\nSelected complete metadata\n\n%ISIZE%\n4096\n\n%CSIZE%\n1024\n\n%DEPENDS%\nother>=1\n\n%LICENSE%\nMIT\n\n%URL%\nhttps://example.invalid/selected\n\n",
                ),
            ],
        );
        let mut all = parse_sync_db(&path, "core").expect("full validated catalog");
        let selected = parse_sync_db_package(&path, "core", "selected")
            .expect("exact validated lookup")
            .expect("selected package");
        assert_eq!(selected.name, "selected");
        assert_eq!(selected.version.to_string(), "2:3.4-5");
        assert_eq!(selected.depends, ["other>=1"]);
        assert_eq!(
            serde_json::to_value(selected).unwrap(),
            serde_json::to_value(all.remove("selected").unwrap()).unwrap()
        );
        assert!(
            parse_sync_db_package(&path, "core", "absent")
                .expect("absence only after the complete valid stream")
                .is_none()
        );
    }

    #[test]
    fn exact_sync_lookup_rejects_unrelated_late_metadata_and_duplicates() {
        let directory = tempfile::tempdir().expect("private late-corruption catalog");
        let path = directory.path().join("core.db");
        let mut records = vec![(
            "selected-1-1/desc".to_owned(),
            "%NAME%\nselected\n\n%VERSION%\n1-1\n\n".to_owned(),
        )];
        records.extend((0..512).map(|index| {
            (
                format!("other-{index}-1-1/desc"),
                format!("%NAME%\nother-{index}\n\n%VERSION%\n1-1\n\n"),
            )
        }));
        for (entry, desc, diagnostic) in [
            (
                "broken-1-1/desc",
                "%NAME%\nbroken\n\n",
                "Missing package version",
            ),
            (
                "nested/broken-1-1/desc",
                "%NAME%\nbroken\n\n%VERSION%\n1-1\n\n",
                "Nested sync package directory identity",
            ),
            (
                "broken-2-1/desc",
                "%NAME%\nbroken\n\n%VERSION%\n1-1\n\n",
                "Inconsistent package identity",
            ),
            (
                "other-0-2-1/desc",
                "%NAME%\nother-0\n\n%VERSION%\n2-1\n\n",
                "Duplicate package identity",
            ),
        ] {
            let mut corrupt = records.clone();
            corrupt.push((entry.to_owned(), desc.to_owned()));
            write_sync_identity_fixture(
                &path,
                &corrupt
                    .iter()
                    .map(|(p, d)| (p.as_str(), d.as_str()))
                    .collect::<Vec<_>>(),
            );
            let error = parse_sync_db_package(&path, "core", "selected")
                .expect_err("a found target cannot conceal later invalid unrelated metadata");
            assert!(
                format!("{error:#}").contains(diagnostic),
                "{entry}: {error:#}"
            );
        }
    }

    #[test]
    fn exact_sync_lookup_checks_late_utf8_and_compression_footer() {
        let directory = tempfile::tempdir().expect("private complete-stream lookup");
        let path = directory.path().join("core.db");
        let target = "%NAME%\nselected\n\n%VERSION%\n1-1\n\n";
        write_sync_identity_fixture(&path, &[("selected-1-1/desc", target)]);
        let mut compressed = fs::read(&path).expect("valid small gzip catalog");
        let crc = compressed.len() - 8;
        compressed[crc] ^= 1;
        fs::write(&path, compressed).expect("corrupt only the gzip footer");
        parse_sync_db_package(&path, "core", "selected")
            .expect_err("TAR termination after target must not conceal corrupt gzip CRC");
        let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (entry, bytes) in [
            ("selected-1-1/desc", target.as_bytes()),
            (
                "broken-1-1/desc",
                b"%NAME%\nbroken\n\n%VERSION%\n1-1\n\n%DESC%\n\xff\n".as_slice(),
            ),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive
                .append_data(&mut header, entry, bytes)
                .expect("small bounded archive member");
        }
        fs::write(&path, archive.into_inner().unwrap().finish().unwrap())
            .expect("late invalid UTF-8 catalog");
        let error = parse_sync_db_package(&path, "core", "selected")
            .expect_err("selected package cannot hide unrelated UTF-8 failure");
        assert!(error.downcast_ref::<std::string::FromUtf8Error>().is_some());
    }

    #[test]
    fn large_sync_catalog_preserves_all_records_and_rejects_late_corruption() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("core.db");
        let entries: Vec<_> = (0..129)
            .map(|index| {
                let name = format!("package-{index}");
                (
                    format!("{name}-1-1/desc"),
                    format!(
                        "%NAME%\n{name}\n\n%VERSION%\n1-1\n\n%DESC%\n{}\n\n",
                        "catalog description ".repeat(900)
                    ),
                )
            })
            .collect();
        let write = |records: &[(String, String)]| {
            write_sync_identity_fixture(
                &path,
                &records
                    .iter()
                    .map(|(path, desc)| (path.as_str(), desc.as_str()))
                    .collect::<Vec<_>>(),
            );
        };
        write(&entries);
        let packages = parse_sync_db(&path, "core").expect("complete large catalog");
        assert_eq!(packages.len(), entries.len());
        for index in 0..entries.len() {
            assert_eq!(
                packages[&format!("package-{index}")].version.to_string(),
                "1-1"
            );
        }

        for (replacement, diagnostic) in [
            (entries[0].clone(), "Duplicate package identity"),
            (
                (
                    "package-128-1-1/desc".into(),
                    "%NAME%\npackage-128\n".into(),
                ),
                "Missing package version",
            ),
            (
                ("nested/package-128-1-1/desc".into(), entries[128].1.clone()),
                "Nested sync package directory identity",
            ),
        ] {
            let mut corrupted = entries.clone();
            corrupted[128] = replacement;
            write(&corrupted);
            let error = parse_sync_db(&path, "core")
                .expect_err("late corruption must reject the entire catalog");
            assert!(format!("{error:#}").contains(diagnostic), "{error:#}");
        }
    }

    #[test]
    fn sync_archive_identity_refuses_conflicting_names_versions_and_duplicates() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("core.db");
        for entries in [
            vec![(
                "nested/actual-1-1/desc",
                "%NAME%\nnested/actual\n\n%VERSION%\n1-1\n",
            )],
            vec![("actual-1-1/desc", "%NAME%\nother\n\n%VERSION%\n1-1\n")],
            vec![("actual-1-1/desc", "%NAME%\nactual\n\n%VERSION%\n2-1\n")],
            vec![
                ("actual-1-1/desc", "%NAME%\nactual\n\n%VERSION%\n1-1\n"),
                ("actual-2-1/desc", "%NAME%\nactual\n\n%VERSION%\n2-1\n"),
            ],
        ] {
            write_sync_identity_fixture(&path, &entries);
            assert!(
                parse_sync_db(&path, "core").is_err(),
                "accepted {entries:?}"
            );
        }
        for version in ["1-1", "1:2-01", "2:1.0-3"] {
            let entry = format!("actual-package-{version}/desc");
            let desc = format!("%NAME%\nactual-package\n\n%VERSION%\n{version}\n");
            write_sync_identity_fixture(&path, &[(&entry, &desc)]);
            assert!(
                parse_sync_db(&path, "core")
                    .unwrap()
                    .contains_key("actual-package")
            );
        }
    }

    #[test]
    fn sync_archive_identity_reports_invalid_package_names_at_the_flat_entry() {
        use std::os::unix::fs::PermissionsExt;

        let owner = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("private sync archive owner");
        let path = owner.path().join("audit-repo.db");
        let entry = "actual-1-1/desc";
        for name in ["bad/name", "bad name"] {
            let description = format!("%NAME%\n{name}\n\n%VERSION%\n1-1\n");
            write_sync_identity_fixture(&path, &[(entry, &description)]);
            let error = parse_sync_db(&path, "audit-repo")
                .expect_err("an invalid package name must refuse the flat sync entry");
            assert_eq!(
                error.to_string(),
                "Invalid package name in actual-1-1/desc from repository audit-repo",
                "invalid name {name:?} must identify its archive entry and repository"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn sync_archive_identity_does_not_reuse_unvalidated_legacy_cache() {
        with_isolated_catalog_fixture(
            "package_managers::pacman_db::db::tests::sync_archive_identity_does_not_reuse_unvalidated_legacy_cache",
            "[core]\n",
            |db| {
                write_sync_identity_fixture(
                    &db.join("sync/core.db"),
                    &[("actual-1-1/desc", "%NAME%\nother\n\n%VERSION%\n1-1\n")],
                );
                let legacy = DbCache {
                    packages: vec![RepositoryPackages {
                        name: "core".to_owned(),
                        usage: RepoUsage::ALL,
                        packages: Ok(HashMap::from([(
                            "widget".to_owned(),
                            SyncDbPackage {
                                name: "widget".to_owned(),
                                repo: "core".to_owned(),
                                version: Version::from_str("2-1").unwrap(),
                                ..SyncDbPackage::default()
                            },
                        )])),
                    }],
                    last_modified: Some(
                        SyncDbEpoch::from_configured_sync_dir(&db.join("sync")).unwrap(),
                    ),
                    ..DbCache::default()
                };
                save_cache_to_disk_in(&legacy, &paths::cache_dir(), "sync_db_source_v2").unwrap();
                assert!(
                    check_updates_cached().is_err(),
                    "old cache must not conceal inconsistent source identities"
                );
            },
        );
    }

    #[test]
    fn sync_database_fifo_is_refused_without_waiting_for_a_writer() {
        const TEST: &str = "package_managers::pacman_db::db::tests::sync_database_fifo_is_refused_without_waiting_for_a_writer";
        if crate::core::testing::run_isolated_test_with_timeout(
            TEST,
            std::time::Duration::from_secs(1),
        ) {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("core.db");
        nix::unistd::mkfifo(
            &path,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .expect("create the nonregular repository database fixture");
        let error = parse_sync_db(&path, "core").expect_err("reject a FIFO with no writer");
        assert!(format!("{error:#}").contains("regular"));
    }

    #[test]
    fn rust_sync_metadata_preserves_native_bzip2_repository_support() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().join("root");
        let database = directory.path().join("db");
        fs::create_dir(&root)?;
        fs::create_dir_all(database.join("local"))?;
        fs::create_dir(database.join("sync"))?;
        fs::write(database.join("local/ALPM_DB_VERSION"), "9\n")?;
        let mut archive = tar::Builder::new(Vec::new());
        let desc = b"%FILENAME%\nfixture-1-1-any.pkg.tar.zst\n\n%NAME%\nfixture\n\n%VERSION%\n1-1\n\n%CSIZE%\n12\n\n%ISIZE%\n34\n\n%DEPENDS%\nglibc>=2\n\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(desc.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive.append_data(&mut header, "fixture-1-1/desc", &desc[..])?;
        let raw_tar = archive.into_inner()?;
        let mut encoder = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
        encoder.write_all(&raw_tar)?;
        let compressed = encoder.finish()?;
        let source = database.join("sync/core.db");
        fs::write(&source, &compressed)?;
        let native = alpm::Alpm::new(root.to_str().unwrap(), database.to_str().unwrap())?;
        let repository = native.register_syncdb("core", alpm::SigLevel::NONE)?;
        assert_eq!(repository.pkg("fixture")?.version().to_string(), "1-1");
        let parsed = parse_sync_db(&source, "core")
            .expect("Rust metadata must preserve native bzip2 database support");
        let package = parsed.get("fixture").unwrap();
        assert_eq!((package.csize, package.isize), (12, 34));
        assert_eq!(package.depends, ["glibc>=2"]);
        let info =
            crate::package_managers::alpm_ops::get_pkg_info_from_db(&native, "fixture")?.unwrap();
        assert_eq!(info.version.to_string(), "1-1");
        assert_eq!(
            (info.download_size, info.install_size),
            (Some(12), Some(34))
        );
        fs::write(&source, &compressed[..compressed.len() - 4])?;
        parse_sync_db(&source, "core")
            .expect_err("truncated bzip2 footer must not hide behind tar EOF");
        let mut raw = Vec::new();
        bzip2::read::MultiBzDecoder::new(compressed.as_slice()).read_to_end(&mut raw)?;
        let mut joined = Vec::new();
        for segment in [&raw[..512], &raw[512..]] {
            let mut member = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
            member.write_all(segment)?;
            joined.extend(member.finish()?);
        }
        fs::write(&source, &joined)?;
        assert_eq!(
            parse_sync_db(&source, "core")?
                .get("fixture")
                .unwrap()
                .csize,
            12
        );
        joined.truncate(joined.len() - 4);
        fs::write(&source, joined)?;
        parse_sync_db(&source, "core")
            .expect_err("each concatenated bzip2 member must finish validation");
        Ok(())
    }

    #[test]
    fn sync_database_checks_compression_footer_after_tar_end() {
        let directory = tempfile::tempdir().unwrap();
        let mut archive = tar::Builder::new(Vec::new());
        let desc = b"%NAME%\nfixture\n\n%VERSION%\n1-1\n\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(desc.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, "fixture-1-1/desc", desc.as_slice())
            .unwrap();
        let raw = archive.into_inner().unwrap();
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(&raw).unwrap();
        let mut compressed = gzip.finish().unwrap();
        let path = directory.path().join("core.db");
        fs::write(&path, &compressed).unwrap();
        assert!(
            parse_sync_db(&path, "core")
                .unwrap()
                .contains_key("fixture")
        );
        let crc = compressed.len() - 8;
        compressed[crc] ^= 1;
        fs::write(&path, compressed).unwrap();
        parse_sync_db(&path, "core")
            .expect_err("a valid tar terminator must not hide a corrupted compression checksum");
    }

    /// Regression: the compression-format probe must rewind the stream before
    /// handing it to a decoder. It previously consumed the first 4 bytes, so
    /// every real sync database failed to parse ("invalid gzip header" /
    /// "zstd init: BadMagicNumber").
    #[test]
    fn parse_sync_db_handles_gzip_and_zstd_after_magic_probe() {
        let temp = tempfile::TempDir::new().unwrap();

        // Modeled on a real core.db desc entry (single-percent sections).
        let desc = b"%FILENAME%\nbash-5.3.15-1-x86_64.pkg.tar.zst\n\n\
%NAME%\nbash\n\n\
%BASE%\nbash\n\n\
%VERSION%\n5.3.15-1\n\n\
%DESC%\nThe GNU Bourne Again shell\n\n\
%CSIZE%\n150821\n\n\
%ISIZE%\n353496\n\n\
%SHA256SUM%\ndca9ec50cf51243b86a67367a55e78b1851d31240b1edaf9c011f8511765d999\n\n\
%URL%\nhttps://www.gnu.org/software/bash/\n\n\
%LICENSE%\nGPL-3.0-or-later\n\n\
%ARCH%\nx86_64\n\n\
%BUILDDATE%\n1700000000\n\n\
%PACKAGER%\nArch Linux <archlinux@archlinux.org>\n\n";

        let build_tar = || -> Vec<u8> {
            let mut tar = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_size(desc.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, "bash-5.3.15-1/desc", &desc[..])
                .unwrap();
            tar.into_inner().unwrap()
        };
        let raw = build_tar();

        let mut gzip_bytes = Vec::new();
        flate2::write::GzEncoder::new(&mut gzip_bytes, flate2::Compression::fast())
            .write_all(&raw)
            .unwrap();
        let gzip_path = temp.path().join("core.db");
        std::fs::write(&gzip_path, &gzip_bytes).unwrap();
        let parsed = parse_sync_db(&gzip_path, "core").expect("gzip db must parse after probe");
        assert!(
            parsed.contains_key("bash"),
            "bash must be found, got keys {:?}",
            parsed.keys()
        );

        let zstd_bytes = zstd::stream::encode_all(&raw[..], 3).unwrap();
        let mut xz_bytes = Vec::new();
        lzma_rs::xz_compress(&mut Cursor::new(&raw), &mut xz_bytes).unwrap();
        let mut lz4_encoder = lz4_flex::frame::FrameEncoder::new(Vec::new());
        lz4_encoder.write_all(&raw).unwrap();
        let lz4_bytes = lz4_encoder.finish().unwrap();
        let mut bzip2 = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        bzip2.write_all(&raw).unwrap();
        let bzip2_bytes = bzip2.finish().unwrap();

        for (name, bytes) in [
            ("bzip2", bzip2_bytes),
            ("zstd", zstd_bytes),
            ("xz", xz_bytes),
            ("lz4", lz4_bytes),
            ("raw tar", raw),
        ] {
            let path = temp.path().join(format!("{name}.db"));
            std::fs::write(&path, bytes).unwrap();
            let parsed = parse_sync_db(&path, "custom")
                .unwrap_or_else(|error| panic!("{name} db must parse: {error:#}"));
            assert!(parsed.contains_key("bash"), "{name} db omitted bash");
        }

        let unknown = temp.path().join("unknown.db");
        std::fs::write(&unknown, b"not an archive").unwrap();
        let error = parse_sync_db(&unknown, "unknown").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Unsupported pacman database compression")
        );
    }

    #[test]
    fn parse_sync_db_accepts_sha256_checked_xz() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("fixture.db");
        std::fs::write(
            &path,
            include_bytes!("../../../tests/data/xz-subset/pacman-sync-sha256.db.xz"),
        )
        .expect("write repository database");
        let packages = parse_sync_db(&path, "fixture").expect("decode SHA-256 checked database");
        assert_eq!(packages.len(), 1);
        assert_eq!(packages["fixture"].name, "fixture");
    }

    #[test]
    fn malformed_sync_package_rejects_incomplete_repository() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("custom.db");
        let invalid = b"%NAME%\nbroken\n\n%VERSION%\nnot a version!!!\n\n";
        let valid = b"%NAME%\ngood\n\n%VERSION%\n1.0-1\n\n";

        let mut tar = tar::Builder::new(Vec::new());
        for (entry_path, content) in [
            ("broken-1/desc", invalid.as_slice()),
            ("good-1.0-1/desc", valid.as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, entry_path, content).unwrap();
        }
        let raw = tar.into_inner().unwrap();
        let mut compressed = Vec::new();
        {
            let mut encoder =
                flate2::write::GzEncoder::new(&mut compressed, flate2::Compression::fast());
            encoder.write_all(&raw).unwrap();
            encoder.finish().unwrap();
        }
        std::fs::write(&path, compressed).unwrap();

        let error = parse_sync_db(&path, "custom").unwrap_err();
        assert_eq!(
            error.to_string(),
            "Malformed desc broken-1/desc from repository custom"
        );
        assert!(format!("{error:#}").contains("broken-1/desc"));
        assert!(format!("{error:#}").contains("Invalid package version"));
    }

    #[test]
    fn malformed_sync_desc_rejects_repository_with_healthy_package() {
        let cases: [(&str, &[u8], &str); 3] = [
            (
                "invalid-utf8",
                b"%NAME%\nbroken\n\n%VERSION%\n1-1\n\n%DESC%\n\xff\n",
                "Invalid UTF-8",
            ),
            (
                "absent-name",
                b"%VERSION%\n1-1\n\n%DESC%\nNameless package\n",
                "Missing package name",
            ),
            (
                "empty-name",
                b"%NAME%\n\n%VERSION%\n1-1\n\n",
                "Missing package name",
            ),
        ];
        let temp = tempfile::tempdir().unwrap();
        let healthy = b"%NAME%\nhealthy\n\n%VERSION%\n1-1\n\n";
        for (case, malformed, diagnostic) in cases {
            let path = temp.path().join(format!("{case}.db"));
            let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::fast(),
            ));
            for (entry, content) in [
                ("healthy-1-1/desc", healthy.as_slice()),
                ("broken-1-1/desc", malformed),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                archive.append_data(&mut header, entry, content).unwrap();
            }
            fs::write(&path, archive.into_inner().unwrap().finish().unwrap()).unwrap();

            let error = parse_sync_db(&path, "custom")
                .expect_err("a healthy package must not conceal malformed repository metadata");
            let message = format!("{error:#}");
            assert!(message.contains(diagnostic), "{case}: {message}");
            assert!(message.contains("broken-1-1/desc"), "{case}: {message}");
            assert!(message.contains("repository custom"), "{case}: {message}");
            if case == "invalid-utf8" {
                assert!(
                    error.downcast_ref::<std::string::FromUtf8Error>().is_some(),
                    "invalid UTF-8 must retain its decoding cause: {message}"
                );
            }
        }
    }

    #[test]
    fn truncated_sync_desc_payload_retains_entry_and_repository_context() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("custom.db");
        let desc = b"%NAME%\nwidget\n\n%VERSION%\n1-1\n\n";
        let mut tar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(desc.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "widget-1/desc", desc.as_slice())
            .unwrap();
        let raw = tar.into_inner().unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let partial_desc_end = header.as_bytes().len() + desc.len() / 2;
        encoder.write_all(&raw[..partial_desc_end]).unwrap();
        encoder.flush().unwrap();
        let truncated_len = encoder.get_ref().len();
        encoder.write_all(&raw[partial_desc_end..]).unwrap();
        let mut compressed = encoder.finish().unwrap();
        compressed.truncate(truncated_len);
        fs::write(&path, compressed).unwrap();

        let error = parse_sync_db(&path, "custom")
            .expect_err("an interrupted desc payload must reject the repository snapshot");
        assert_eq!(
            error.to_string(),
            "Failed to read desc widget-1/desc from repo custom"
        );
        assert!(
            error.chain().any(|cause| cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|cause| cause.kind() == std::io::ErrorKind::UnexpectedEof)),
            "the truncated compressed payload must retain its I/O cause: {error:#}"
        );
    }

    #[test]
    fn utf8_sync_desc_missing_required_version_retains_repository_context() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("custom.db");
        let desc = "%NAME%\nwidget\n\n%DESC%\nValid UTF-8 description\n\n";
        let mut tar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(desc.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "widget-1/desc", desc.as_bytes())
            .unwrap();
        let raw = tar.into_inner().unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&raw).unwrap();
        fs::write(&path, encoder.finish().unwrap()).unwrap();

        let error = parse_sync_db(&path, "custom")
            .expect_err("valid UTF-8 cannot make a desc without a package version complete");
        assert_eq!(
            error.to_string(),
            "Malformed desc widget-1/desc from repository custom"
        );
        assert!(format!("{error:#}").contains("Missing package version in repository custom"));
    }

    #[test]
    fn oversized_sync_and_local_desc_are_rejected_before_materialization() {
        let temp = tempfile::tempdir().unwrap();
        let oversized = vec![b'a'; MAX_DESC_BYTES as usize + 1];
        let mut tar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(oversized.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "oversized-1/desc", oversized.as_slice())
            .unwrap();
        let raw = tar.into_inner().unwrap();
        let mut compressed = Vec::new();
        flate2::write::GzEncoder::new(&mut compressed, flate2::Compression::fast())
            .write_all(&raw)
            .unwrap();
        let sync_path = temp.path().join("oversized.db");
        std::fs::write(&sync_path, compressed).unwrap();
        assert!(
            format!("{:#}", parse_sync_db(&sync_path, "oversized").unwrap_err())
                .contains("desc exceeds")
        );

        let local_path = temp.path().join("desc");
        std::fs::write(&local_path, oversized).unwrap();
        assert!(
            format!("{:#}", parse_local_desc(&local_path).unwrap_err()).contains("desc exceeds")
        );
    }

    #[test]
    fn cached_update_filters_honour_ignored_packages_and_groups() {
        let mut package = SyncDbPackage {
            name: "linux".to_string(),
            groups: vec!["kernel".to_string()],
            ..SyncDbPackage::default()
        };
        let packages = compile_package_patterns(&["linux".to_string()], "IgnorePkg").unwrap();
        let groups = compile_package_patterns(&["kernel".to_string()], "IgnoreGroup").unwrap();
        let none = compile_package_patterns(&[], "empty").unwrap();
        assert!(package_is_ignored(
            &package.name,
            &package.groups,
            &packages,
            &none
        ));
        assert!(package_is_ignored(
            &package.name,
            &package.groups,
            &none,
            &groups
        ));
        let base = compile_package_patterns(&["base".to_string()], "IgnoreGroup").unwrap();
        assert!(!package_is_ignored(
            &package.name,
            &package.groups,
            &none,
            &base
        ));

        package.name = "linux-zen".to_string();
        package.groups = vec!["kernel-zen".to_string()];
        let packages = compile_package_patterns(&["linux-*".to_string()], "IgnorePkg").unwrap();
        let groups = compile_package_patterns(&["kernel-*".to_string()], "IgnoreGroup").unwrap();
        assert!(package_is_ignored(
            &package.name,
            &package.groups,
            &packages,
            &none
        ));
        assert!(package_is_ignored(
            &package.name,
            &package.groups,
            &none,
            &groups
        ));
    }

    #[test]
    #[serial_test::serial]
    fn sync_database_order_follows_pacman_configuration() {
        if crate::core::testing::run_isolated_test(
            "package_managers::pacman_db::db::tests::sync_database_order_follows_pacman_configuration",
        ) {
            return;
        }
        if crate::config::Settings::rerun_test_unprivileged(
            "package_managers::pacman_db::db::tests::sync_database_order_follows_pacman_configuration",
        ) {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "caller path fixture must not run as root"
        );
        let temp_dir = tempfile::tempdir().unwrap();
        std::fs::write(temp_dir.path().join("core.db"), b"core").unwrap();
        std::fs::write(temp_dir.path().join("custom.db"), b"custom").unwrap();
        let config = temp_dir.path().join("pacman.conf");
        std::fs::write(
            &config,
            "[options]\n[custom]\nServer = https://custom.example/$repo/$arch\n[core]\nServer = https://core.example/$repo/$arch\n",
        )
        .unwrap();

        temp_env::with_var("OMG_PACMAN_CONF", Some(config.as_os_str()), || {
            let names = collect_sync_db_paths(temp_dir.path())
                .unwrap()
                .into_iter()
                .map(|(_, name)| name)
                .collect::<Vec<_>>();
            assert_eq!(names, ["custom", "core"]);
        });
    }

    #[test]
    #[serial_test::serial]
    fn test_collect_sync_db_paths_excludes_sig_files() {
        if crate::core::testing::run_isolated_test(
            "package_managers::pacman_db::db::tests::test_collect_sync_db_paths_excludes_sig_files",
        ) {
            return;
        }
        if crate::config::Settings::rerun_test_unprivileged(
            "package_managers::pacman_db::db::tests::test_collect_sync_db_paths_excludes_sig_files",
        ) {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "caller path fixture must not run as root"
        );
        let temp_dir = tempfile::TempDir::new().unwrap();
        let config = temp_dir.path().join("pacman.conf");
        std::fs::write(
            &config,
            "[options]\n[core]\nServer = https://core.example/$repo/$arch\n[extra]\nServer = https://extra.example/$repo/$arch\n[custom-repo]\nServer = https://custom.example/$repo/$arch\n",
        )
        .unwrap();

        std::fs::write(temp_dir.path().join("core.db"), b"dummy").unwrap();
        std::fs::write(temp_dir.path().join("core.db.sig"), b"signature").unwrap();
        std::fs::write(temp_dir.path().join("extra.db"), b"dummy").unwrap();
        std::fs::write(temp_dir.path().join("extra.db.sig"), b"signature").unwrap();
        std::fs::write(temp_dir.path().join("custom-repo.db"), b"dummy").unwrap();
        std::fs::write(temp_dir.path().join("custom-repo.db.sig"), b"signature").unwrap();
        std::fs::write(temp_dir.path().join("not-a-db.txt"), b"text").unwrap();

        let db_paths = temp_env::with_var("OMG_PACMAN_CONF", Some(config.as_os_str()), || {
            collect_sync_db_paths(temp_dir.path()).unwrap()
        });

        let collected_names: Vec<_> = db_paths
            .iter()
            .map(|(path, _)| path.file_name().unwrap().to_str().unwrap())
            .collect();

        assert!(
            collected_names.contains(&"core.db"),
            "Should include core.db"
        );
        assert!(
            collected_names.contains(&"extra.db"),
            "Should include extra.db"
        );
        assert!(
            collected_names.contains(&"custom-repo.db"),
            "Should include custom-repo.db"
        );
        assert!(
            !collected_names.contains(&"core.db.sig"),
            "Should NOT include .sig files"
        );
        assert!(
            !collected_names.contains(&"extra.db.sig"),
            "Should NOT include .sig files"
        );
        assert!(
            !collected_names.contains(&"custom-repo.db.sig"),
            "Should NOT include .sig files"
        );
        assert!(
            !collected_names.contains(&"not-a-db.txt"),
            "Should NOT include non-.db files"
        );
    }

    #[test]
    fn test_collect_sync_db_paths_missing_dir_is_empty() {
        let missing = tempfile::TempDir::new()
            .unwrap()
            .path()
            .join("does-not-exist");
        let db_paths = collect_sync_db_paths(&missing).unwrap();
        assert!(db_paths.is_empty());
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn test_collect_sync_db_paths_unreadable_dir_errors() {
        if crate::core::testing::run_isolated_test(
            "package_managers::pacman_db::db::tests::test_collect_sync_db_paths_unreadable_dir_errors",
        ) {
            return;
        }
        if crate::config::Settings::rerun_test_unprivileged(
            "package_managers::pacman_db::db::tests::test_collect_sync_db_paths_unreadable_dir_errors",
        ) {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "permission fixture must not run as root"
        );
        let config_dir = tempfile::TempDir::new().unwrap();
        let config = config_dir.path().join("pacman.conf");
        std::fs::write(
            &config,
            "[options]\n[core]\nServer = https://core.example/$repo/$arch\n",
        )
        .unwrap();
        let temp_dir = tempfile::TempDir::new().unwrap();
        let original = std::fs::metadata(temp_dir.path()).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o000)).unwrap();
        let denied =
            std::fs::read_dir(temp_dir.path()).expect_err("fixture must enforce permission denial");
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        let result = temp_env::with_var("OMG_PACMAN_CONF", Some(config.as_os_str()), || {
            collect_sync_db_paths(temp_dir.path())
        });
        std::fs::set_permissions(temp_dir.path(), original).expect("restore fixture permissions");
        let error = result.expect_err("unreadable sync dir must fail closed");
        assert!(
            error.chain().any(|cause| cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
            "production must retain the permission denial: {error:#}"
        );
    }

    #[test]
    fn local_identity_missing_dir_is_absent() {
        let missing = tempfile::TempDir::new()
            .unwrap()
            .path()
            .join("does-not-exist");
        assert_eq!(
            LocalDbEpoch::from_local_dir(&missing).unwrap(),
            LocalDbEpoch::UNIX_EPOCH
        );
    }

    #[test]
    fn test_parse_local_db_missing_dir_is_empty() {
        let missing = tempfile::TempDir::new()
            .unwrap()
            .path()
            .join("does-not-exist");
        let packages = parse_local_db(&missing).unwrap();
        assert!(packages.is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn inaccessible_local_database_is_not_an_empty_catalog() {
        use std::os::unix::fs::PermissionsExt;
        const TEST: &str = "package_managers::pacman_db::db::tests::inaccessible_local_database_is_not_an_empty_catalog";
        if crate::config::Settings::rerun_test_unprivileged(TEST) {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let parent = directory.path().join("blocked");
        let local = parent.join("local");
        fs::create_dir_all(&local).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o000)).unwrap();
        let result = parse_local_db(&local);
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        let error =
            result.expect_err("an inaccessible local database must not become an empty catalog");
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(format!("{error:#}").contains(&local.display().to_string()));
    }

    #[test]
    fn test_parse_local_db_missing_desc_is_rejected() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(temp_dir.path().join("vim-9.1.0-1")).unwrap();
        let error = parse_local_db(temp_dir.path()).unwrap_err();
        assert!(format!("{error:#}").contains("vim-9.1.0-1/desc"));
    }

    #[test]
    fn incomplete_local_entry_rejects_snapshot_with_healthy_package() {
        let temp = tempfile::tempdir().unwrap();
        write_local_desc(&temp, "healthy", "0", "");
        let healthy_desc = temp.path().join("healthy/desc");
        let healthy_bytes = fs::read(&healthy_desc).unwrap();
        assert_eq!(parse_local_db(temp.path()).unwrap().len(), 1);

        let incomplete = temp.path().join("incomplete-1");
        fs::create_dir(&incomplete).unwrap();
        for desc in [
            None,
            Some("%NAME%\nincomplete\n\n%VERSION%\ninvalid version\n"),
        ] {
            if let Some(desc) = desc {
                fs::write(incomplete.join("desc"), desc).unwrap();
            }
            let error = parse_local_db(temp.path())
                .expect_err("a healthy package cannot conceal an incomplete local entry");
            assert_eq!(
                error.to_string(),
                format!(
                    "Incomplete local package entry {}",
                    incomplete.join("desc").display()
                )
            );
            assert_eq!(fs::read(&healthy_desc).unwrap(), healthy_bytes);
        }
    }

    #[test]
    fn malformed_local_desc_rejects_snapshot_with_healthy_package() {
        let temp = tempfile::tempdir().unwrap();
        write_local_desc(&temp, "healthy", "0", "");
        let healthy_desc = temp.path().join("healthy/desc");
        let healthy_bytes = fs::read(&healthy_desc).unwrap();
        assert_eq!(parse_local_db(temp.path()).unwrap().len(), 1);
        let broken = temp.path().join("broken-1-1");
        fs::create_dir(&broken).unwrap();
        let cases: [(&str, &[u8]); 4] = [
            ("absent-name", b"%VERSION%\n1-1\n\n%REASON%\n0\n"),
            ("empty-name", b"%NAME%\n\n%VERSION%\n1-1\n\n%REASON%\n0\n"),
            (
                "invalid-name",
                b"%NAME%\ninvalid package name\n\n%VERSION%\n1-1\n\n%REASON%\n0\n",
            ),
            (
                "invalid-utf8",
                b"%NAME%\nbroken\n\n%VERSION%\n1-1\n\n%DESC%\n\xff\n",
            ),
        ];
        for (case, content) in cases {
            fs::write(broken.join("desc"), content).unwrap();
            let error = parse_local_db(temp.path())
                .expect_err("a healthy package must not conceal malformed local metadata");
            let message = format!("{error:#}");
            assert!(
                message.contains("Incomplete local package entry"),
                "{case}: {message}"
            );
            assert!(message.contains("broken-1-1/desc"), "{case}: {message}");
            if case == "invalid-utf8" {
                assert!(
                    error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|cause| { cause.kind() == std::io::ErrorKind::InvalidData }),
                    "invalid UTF-8 must retain its decoding cause: {message}"
                );
            } else if case == "invalid-name" {
                assert!(message.contains("Invalid local package name"), "{message}");
            } else {
                assert!(message.contains("no NAME found"), "{case}: {message}");
            }
            assert_eq!(fs::read(&healthy_desc).unwrap(), healthy_bytes, "{case}");
        }
    }

    #[test]
    fn official_local_desc_formats_preserve_metadata_and_refuse_nul_versions() {
        use std::fmt::Write as _;

        let fields = [
            ("NAME", "widget"),
            ("VERSION", "1:2.3-01"),
            ("BASE", "widget"),
            ("DESC", "Offline metadata fixture"),
            ("URL", "https://example.org/widget"),
            ("ARCH", "x86_64"),
            ("BUILDDATE", "1"),
            ("INSTALLDATE", "2"),
            ("PACKAGER", "Audit Fixture <fixture@example.org>"),
            ("SIZE", "123"),
            ("GROUPS", "pinned\nother"),
            ("REASON", "1"),
            ("LICENSE", "MIT"),
            ("VALIDATION", "pgp"),
            ("REPLACES", "old-widget"),
            ("DEPENDS", "glibc>=2"),
            ("OPTDEPENDS", "extra-widget: optional feature"),
            ("CONFLICTS", "incompatible-widget"),
            ("PROVIDES", "virtual-widget=1"),
        ];
        let mut v1 = String::new();
        for (key, value) in fields {
            writeln!(v1, "%{key}%\n{value}\n").expect("in-memory fixture formatting");
        }
        let v2 = format!("{v1}%XDATA%\npkgtype=pkg\n\n");
        alpm_db::desc::DbDescFileV1::from_str(&v1).expect("complete V1 fixture");
        alpm_db::desc::DbDescFileV2::from_str(&v2).expect("complete V2 fixture");
        let marker = v1
            .replace("Offline metadata fixture", "Literal %XDATA% marker")
            .replace("%INSTALLDATE%\n2\n", "%INSTALLDATE%\n0002\n");
        let explicit = v2.replace("%REASON%\n1\n", "%REASON%\n0\n");
        assert!(matches!(
            alpm_db::desc::DbDescFile::from_str(&v1),
            Ok(alpm_db::desc::DbDescFile::V1(_))
        ));
        assert!(matches!(
            alpm_db::desc::DbDescFile::from_str(&v2),
            Ok(alpm_db::desc::DbDescFile::V2(_))
        ));
        for (body, description, is_explicit) in [
            (&v1, "Offline metadata fixture", false),
            (&v2, "Offline metadata fixture", false),
            (&marker, "Literal %XDATA% marker", false),
            (&explicit, "Offline metadata fixture", true),
        ] {
            let parsed =
                parse_local_desc_content(body).expect("official local metadata must parse");
            assert_eq!(parsed.name, "widget");
            assert_eq!(parsed.desc, description);
            assert_eq!(parsed.version.to_string(), "1:2.3-1");
            assert_eq!(parsed.groups, ["pinned", "other"]);
            assert_eq!(parsed.explicit, is_explicit);
            assert_eq!(parsed.install_date, "2");
            assert_eq!(parsed.url.as_deref(), Some("https://example.org/widget"));
            assert_eq!(parsed.size, 123);
            assert_eq!(parsed.licenses, ["MIT"]);
            assert_eq!(parsed.depends, ["glibc>=2"]);
            assert_eq!(parsed.provides, ["virtual-widget=1"]);
            assert_eq!(parsed.optdepends, ["extra-widget: optional feature"]);
            let malformed = body.replace("1:2.3-01", "1:2\0.3-01");
            let error = parse_local_desc_content(&malformed)
                .expect_err("a NUL version must be refused by either local metadata format");
            assert!(format!("{error:#}").contains("Invalid package version"));
        }
    }

    #[test]
    fn test_parse_local_desc_invalid_version_errors() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let pkg_dir = temp_dir.path().join("vim-bad");
        std::fs::create_dir(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("desc"),
            "%NAME%\nvim\n\n%VERSION%\nnot a version!!!\n\n%DESC%\nVi Improved\n",
        )
        .unwrap();
        let error = parse_local_db(temp_dir.path()).unwrap_err();
        assert!(format!("{error:#}").contains("Invalid package version"));
    }

    #[test]
    fn sync_identity_missing_directory_is_absent() {
        let missing = tempfile::TempDir::new()
            .unwrap()
            .path()
            .join("does-not-exist");
        let identity = SyncDbEpoch::from_sync_dir(&missing).unwrap();
        assert_eq!(identity, SyncDbEpoch::UNIX_EPOCH);
    }

    #[test]
    #[ignore = "bounded filesystem metadata benchmark; run optimized with --ignored --nocapture"]
    fn local_identity_scan_benchmark() -> Result<()> {
        for packages in [100, 1_000, 3_000] {
            let directory = tempfile::tempdir()?;
            for number in 0..packages {
                let package = directory.path().join(format!("fixture-{number}-1"));
                fs::create_dir(&package)?;
                for name in ["desc", "files", "mtree"] {
                    fs::write(package.join(name), b"synthetic metadata")?;
                }
            }
            let expected = LocalDbEpoch::from_local_dir(directory.path())?;
            let mut micros = Vec::new();
            for _ in 0..7 {
                let start = std::time::Instant::now();
                let observed = LocalDbEpoch::from_local_dir(directory.path())?;
                micros.push(start.elapsed().as_micros());
                assert_eq!(observed, expected);
                std::hint::black_box(observed);
            }
            println!(
                "LOCAL_SCAN {}",
                serde_json::json!({
                    "packages": packages, "files_per_package": 3, "microseconds": micros,
                    "cache_state": "one warmup; OS cache not flushed"
                })
            );
        }
        Ok(())
    }

    #[test]
    fn local_identity_tracks_package_symlinks_and_file_removal() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let local = directory.path().join("local");
        let target = directory.path().join("package");
        fs::create_dir(&local)?;
        fs::create_dir(&target)?;
        fs::write(target.join("desc"), b"metadata")?;
        std::os::unix::fs::symlink(&target, local.join("demo-1"))?;
        let before = LocalDbEpoch::from_local_dir(&local)?;
        assert_eq!(before, LocalDbEpoch::from_local_dir(&local)?);
        fs::remove_file(target.join("desc"))?;
        let after = LocalDbEpoch::from_local_dir(&local)?;
        assert_ne!(before, after);
        assert!(!is_cache_reusable(Some(before), after, true, None));
        fs::remove_dir(&target)?;
        assert!(LocalDbEpoch::from_local_dir(&local).is_err());
        Ok(())
    }

    #[test]
    fn local_identity_detects_desc_edits_without_root_changes() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let package = directory.path().join("demo-1");
        fs::create_dir(&package)?;
        let desc = package.join("desc");
        fs::write(&desc, b"%REASON%\n0\n")?;
        let root_mtime = fs::metadata(directory.path())?.modified()?;
        let before = LocalDbEpoch::from_local_dir(directory.path())?;
        fs::write(&desc, b"%REASON%\n1\n")?;
        File::open(&desc)?.set_times(fs::FileTimes::new().set_modified(SystemTime::UNIX_EPOCH))?;
        assert_eq!(fs::metadata(directory.path())?.modified()?, root_mtime);
        assert_ne!(
            before,
            LocalDbEpoch::from_local_dir(directory.path())?,
            "desc changes must invalidate the local source identity"
        );
        Ok(())
    }

    #[test]
    fn catalog_load_preserves_stable_values_and_observation_failures() -> Result<()> {
        let epoch = AlpmCatalogEpoch::UNIX_EPOCH;
        let (value, observed) = AlpmCatalogEpoch::load_stable(|| Ok(epoch), || Ok("snapshot"))?;
        assert_eq!((value, observed), ("snapshot", epoch));
        let called = std::cell::Cell::new(false);
        let result = AlpmCatalogEpoch::load_stable(
            || anyhow::bail!("observation unavailable"),
            || {
                called.set(true);
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(
            !called.get(),
            "do not initialize when the initial observation fails"
        );
        let mut observations = 0;
        let result = AlpmCatalogEpoch::load_stable(
            || {
                observations += 1;
                if observations == 1 {
                    Ok(epoch)
                } else {
                    anyhow::bail!("source disappeared")
                }
            },
            || Ok("unpublishable"),
        );
        assert!(result.is_err());
        assert_eq!(observations, 2);
        Ok(())
    }

    #[test]
    fn catalog_load_rejects_changes_during_construction() -> Result<()> {
        struct Probe<'a>(&'a std::cell::Cell<bool>);
        impl Drop for Probe<'_> {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("core.db");
        fs::write(&database, b"old")?;
        let dropped = std::cell::Cell::new(false);
        let result = AlpmCatalogEpoch::load_stable(
            || {
                Ok(AlpmCatalogEpoch {
                    sync: SyncDbEpoch::from_sync_dir(directory.path())?,
                    local: LocalDbEpoch::UNIX_EPOCH,
                })
            },
            || {
                fs::write(&database, b"new generation")?;
                Ok(Probe(&dropped))
            },
        );
        assert!(
            result.is_err(),
            "a load must not be tagged with a later source identity"
        );
        assert!(dropped.get(), "discard the unpublished loaded resource");
        Ok(())
    }

    #[test]
    fn sync_identity_detects_changes_hidden_by_a_future_timestamp() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let future = directory.path().join("core.db");
        let changed = directory.path().join("extra.db");
        fs::write(&future, b"future")?;
        fs::write(&changed, b"before")?;
        File::open(&future)?.set_times(
            fs::FileTimes::new()
                .set_modified(SystemTime::now() + std::time::Duration::from_hours(24)),
        )?;
        File::open(&changed)?.set_times(
            fs::FileTimes::new()
                .set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(10)),
        )?;
        let before = SyncDbEpoch::from_sync_dir(directory.path())?;
        fs::write(&changed, b"after!")?;
        File::open(&changed)?.set_times(
            fs::FileTimes::new()
                .set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(20)),
        )?;
        let after = SyncDbEpoch::from_sync_dir(directory.path())?;
        assert_ne!(
            before, after,
            "a future-dated neighbor must not mask source changes"
        );
        Ok(())
    }

    #[test]
    fn sync_identity_detects_replacement_with_preserved_mtime() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("core.db");
        fs::write(&path, b"before")?;
        let mtime = fs::metadata(&path)?.modified()?;
        let before = SyncDbEpoch::from_sync_dir(directory.path())?;
        assert_eq!(before, SyncDbEpoch::from_sync_dir(directory.path())?);
        let replacement = directory.path().join("replacement");
        fs::write(&replacement, b"after!")?;
        File::open(&replacement)?.set_times(fs::FileTimes::new().set_modified(mtime))?;
        fs::rename(&replacement, &path)?;
        let after = SyncDbEpoch::from_sync_dir(directory.path())?;
        assert_ne!(before, after);
        assert!(!is_cache_reusable(
            Some(before),
            after,
            true,
            Some(SystemTime::now())
        ));
        assert!(is_cache_reusable(
            Some(after),
            after,
            true,
            Some(SystemTime::now())
        ));
        Ok(())
    }

    #[test]
    fn sync_identity_tracks_symlink_targets_and_rejects_dangling_links() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let sync = directory.path().join("sync");
        fs::create_dir(&sync)?;
        let target = directory.path().join("target.db");
        fs::write(&target, b"one")?;
        std::os::unix::fs::symlink(&target, sync.join("core.db"))?;
        let before = SyncDbEpoch::from_sync_dir(&sync)?;
        fs::write(&target, b"different size")?;
        assert_ne!(before, SyncDbEpoch::from_sync_dir(&sync)?);
        fs::remove_file(&target)?;
        assert!(SyncDbEpoch::from_sync_dir(&sync).is_err());
        Ok(())
    }

    #[test]
    fn persisted_caches_reject_nul_versions_and_accept_healthy_versions() -> Result<()> {
        let directory = tempfile::tempdir()?;
        for raw in ["1\0-1", "0:2-1"] {
            let version = Version::from_str(raw)?;
            let sync = DbCache {
                packages: vec![RepositoryPackages {
                    name: "core".to_owned(),
                    usage: RepoUsage::UPGRADE,
                    packages: Ok(HashMap::from([(
                        "widget".to_owned(),
                        SyncDbPackage {
                            name: "widget".to_owned(),
                            version: version.clone(),
                            ..SyncDbPackage::default()
                        },
                    )])),
                }],
                ..DbCache::default()
            };
            save_cache_to_disk_in(&sync, directory.path(), SYNC_CACHE_NAME)?;
            let loaded_sync: Result<DbCache> =
                load_cache_from_disk_in(directory.path(), SYNC_CACHE_NAME);
            assert_eq!(
                loaded_sync.is_ok(),
                !raw.contains('\0'),
                "sync cache {raw:?}"
            );

            let local = LocalDbCache {
                packages: HashMap::from([(
                    "widget".to_owned(),
                    LocalDbPackage {
                        name: "widget".to_owned(),
                        version,
                        ..LocalDbPackage::default()
                    },
                )]),
                ..LocalDbCache::default()
            };
            save_cache_to_disk_in(&local, directory.path(), LOCAL_CACHE_NAME)?;
            let loaded_local: Result<LocalDbCache> =
                load_cache_from_disk_in(directory.path(), LOCAL_CACHE_NAME);
            assert_eq!(
                loaded_local.is_ok(),
                !raw.contains('\0'),
                "local cache {raw:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn sync_identity_cache_uses_versioned_namespace() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let cache = DbCache {
            last_modified: Some(SyncDbEpoch::from_sync_dir(directory.path())?),
            ..DbCache::default()
        };
        fs::write(directory.path().join("sync_db.bin"), b"legacy cache")?;
        fs::write(
            directory.path().join("sync_db_source_v4.bin"),
            b"older derived cache",
        )
        .expect("write the previous cache namespace sentinel");
        fs::write(
            directory.path().join(format!("{SYNC_CACHE_NAME}.bin")),
            bitcode::serialize(&cache)?,
        )?;
        let decoded: DbCache = load_cache_from_disk_in(directory.path(), SYNC_CACHE_NAME)?;
        assert_eq!(decoded.last_modified, cache.last_modified);
        assert_eq!(
            fs::read(directory.path().join("sync_db_source_v4.bin"))?,
            b"older derived cache"
        );
        assert_eq!(
            fs::read(directory.path().join("sync_db.bin"))?,
            b"legacy cache"
        );
        Ok(())
    }

    #[test]
    fn invalidate_derived_cache_files_removes_live_and_legacy_names() -> Result<()> {
        let directory = tempfile::tempdir()?;
        for name in [
            "local_db_source_v6.bin",
            "sync_db_source_v5.bin",
            "sync_db_source_v4.bin",
            "sync_db_source_v3.bin",
            "sync_db_source_v2.bin",
            "local_db_source_v5.bin",
            "local_db_source_v4.bin",
            "local_db_source_v3.bin",
            "local_db_source_v2.bin",
            "sync_db_source_v1.bin",
            "local_db_source_v1.bin",
            "sync_db.bin",
            "local_db_rdeps.bin",
            "local_db.bin",
            "unrelated.bin",
        ] {
            fs::write(directory.path().join(name), b"cache")?;
        }
        invalidate_derived_cache_files(directory.path())?;
        for name in [
            "local_db_source_v6.bin",
            "sync_db_source_v5.bin",
            "sync_db_source_v4.bin",
            "sync_db_source_v3.bin",
            "sync_db_source_v2.bin",
            "local_db_source_v5.bin",
            "local_db_source_v4.bin",
            "local_db_source_v3.bin",
            "local_db_source_v2.bin",
            "sync_db_source_v1.bin",
            "local_db_source_v1.bin",
            "sync_db.bin",
            "local_db_rdeps.bin",
            "local_db.bin",
        ] {
            assert!(
                !directory.path().join(name).exists(),
                "{name} must be removed"
            );
        }
        assert_eq!(fs::read(directory.path().join("unrelated.bin"))?, b"cache");
        invalidate_derived_cache_files(directory.path())?;
        Ok(())
    }

    #[test]
    fn sync_directory_additions_and_removals_change_cache_identity() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let database = temp_dir.path().join("core.db");
        let empty = SyncDbEpoch::from_sync_dir(temp_dir.path()).unwrap();
        assert_ne!(empty, SyncDbEpoch::UNIX_EPOCH);

        std::fs::write(&database, b"database").unwrap();
        let populated = SyncDbEpoch::from_sync_dir(temp_dir.path()).unwrap();
        assert_ne!(populated, empty);

        std::fs::remove_file(database).unwrap();
        let removed = SyncDbEpoch::from_sync_dir(temp_dir.path()).unwrap();
        assert_ne!(removed, populated);
    }

    fn assert_configuration_change_updates_catalog_epoch(test_name: &str, included: bool) {
        if crate::core::testing::run_isolated_test(test_name) {
            return;
        }
        if crate::config::Settings::rerun_test_unprivileged(test_name) {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "configuration fixture requires ordinary UID"
        );
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("root");
        let db = root.join("var/lib/pacman");
        let sync = db.join("sync");
        std::fs::create_dir_all(&sync).unwrap();
        std::fs::create_dir_all(db.join("local")).unwrap();
        std::fs::write(db.join("local/ALPM_DB_VERSION"), "9\n").unwrap();
        let conf = temp.path().join("pacman.conf");
        let repos = temp.path().join("repositories.conf");
        let first = "[first]\nServer = file:///no-network\n[second]\nServer = file:///no-network\n";
        let second =
            "[second]\nServer = file:///no-network\n[first]\nServer = file:///no-network\n";
        let options = "[options]\nSigLevel = Never\nArchitecture = x86_64\n";
        let changed = if included {
            std::fs::write(&conf, format!("{options}Include = repositories.conf\n")).unwrap();
            std::fs::write(&repos, first).unwrap();
            repos
        } else {
            std::fs::write(&conf, format!("{options}{first}")).unwrap();
            conf.clone()
        };
        let database = soname_fixture_catalog(&db);
        let top_level = std::fs::read(&conf).unwrap();
        let _restore = TestCatalogGuard;
        crate::core::paths::set_test_overrides(Some(root), Some(db.clone()));
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None),
                ("OMG_PACMAN_CONF", Some(conf.to_str().unwrap())),
            ],
            || {
                let metadata = SyncDbEpoch::from_sync_dir(&sync).unwrap();
                let before = AlpmCatalogEpoch::observe().unwrap();
                assert_eq!(
                    before,
                    AlpmCatalogEpoch::observe().unwrap(),
                    "unchanged configuration is stable"
                );
                std::fs::write(
                    &changed,
                    if included {
                        second.to_owned()
                    } else {
                        format!("{options}{second}")
                    },
                )
                .unwrap();
                let after = AlpmCatalogEpoch::observe().unwrap();
                assert_eq!(
                    metadata,
                    SyncDbEpoch::from_sync_dir(&sync).unwrap(),
                    "database metadata is unchanged"
                );
                assert_eq!(
                    soname_fixture_catalog(&db),
                    database,
                    "catalog reads preserve fixture bytes and metadata"
                );
                if included {
                    assert_eq!(
                        std::fs::read(&conf).unwrap(),
                        top_level,
                        "only included file changed"
                    );
                }
                assert_eq!(before.local, after.local, "local catalog did not change");
                assert_ne!(
                    before, after,
                    "repository-order configuration change must invalidate catalog state"
                );
                assert_eq!(
                    after,
                    AlpmCatalogEpoch::observe().unwrap(),
                    "new configuration is stable"
                );
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn catalog_epoch_tracks_repository_order_configuration() {
        assert_configuration_change_updates_catalog_epoch(
            "package_managers::pacman_db::db::tests::catalog_epoch_tracks_repository_order_configuration",
            false,
        );
    }

    #[test]
    #[serial_test::serial]
    fn catalog_epoch_tracks_included_repository_order_configuration() {
        assert_configuration_change_updates_catalog_epoch(
            "package_managers::pacman_db::db::tests::catalog_epoch_tracks_included_repository_order_configuration",
            true,
        );
    }

    #[test]
    fn catalog_epoch_changes_when_local_db_changes() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let older = AlpmCatalogEpoch::UNIX_EPOCH;
        std::fs::write(temp_dir.path().join("ALPM_DB_VERSION"), b"9\n").unwrap();
        let before = LocalDbEpoch::from_local_dir(temp_dir.path()).unwrap();
        assert_eq!(
            before,
            LocalDbEpoch::from_local_dir(temp_dir.path()).unwrap()
        );
        let package = temp_dir.path().join("fixture-1.0-1");
        std::fs::create_dir(&package).unwrap();
        std::fs::write(package.join("desc"), b"%NAME%\nfixture\n").unwrap();
        let newer = AlpmCatalogEpoch {
            sync: SyncDbEpoch::UNIX_EPOCH,
            local: LocalDbEpoch::from_local_dir(temp_dir.path()).unwrap(),
        };
        assert_ne!(
            newer.local, before,
            "local package change must alter the epoch"
        );
        assert_eq!(
            newer.local,
            LocalDbEpoch::from_local_dir(temp_dir.path()).unwrap(),
            "unchanged local database must keep the same epoch"
        );
        assert_ne!(newer, older);
        assert_ne!(newer.local, older.local);
        assert_eq!(newer.sync, older.sync);
    }

    #[cfg(unix)]
    #[test]
    fn sync_identity_unreadable_directory_errors() {
        if crate::config::Settings::rerun_test_unprivileged(
            "package_managers::pacman_db::db::tests::sync_identity_unreadable_directory_errors",
        ) {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "permission fixture must not run as root"
        );
        let temp_dir = tempfile::TempDir::new().unwrap();
        let original = std::fs::metadata(temp_dir.path()).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o000)).unwrap();
        let denied =
            std::fs::read_dir(temp_dir.path()).expect_err("fixture must enforce permission denial");
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        let result = SyncDbEpoch::from_sync_dir(temp_dir.path());
        std::fs::set_permissions(temp_dir.path(), original).expect("restore fixture permissions");
        let error = result.expect_err("unreadable sync dir must fail closed");
        assert!(
            error.chain().any(|cause| cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
            "production must retain the permission denial: {error:#}"
        );
    }

    #[test]
    fn test_remove_cache_file_allows_missing() {
        let missing = tempfile::TempDir::new()
            .unwrap()
            .path()
            .join("does-not-exist.bin");
        remove_cache_file(&missing).unwrap();
    }

    #[test]
    fn test_remove_cache_file_rejects_directory() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let error = remove_cache_file(temp_dir.path()).expect_err("directory is not a cache file");
        assert!(
            error
                .to_string()
                .contains("Failed to remove package cache file"),
            "unexpected error: {error:#}"
        );
    }

    /// Fixture helper: writes local desc files shaped like modern pacman's
    /// output — no `%REQUIREDBY%`/`%OPTFOR%` sections ever — so reverse
    /// dependencies exist only in other packages' `%DEPENDS%`/`%OPTDEPENDS%`
    /// sections, exactly like `pacman -Qdt` sees them.
    fn write_local_desc(temp: &tempfile::TempDir, name: &str, reason: &str, extra: &str) {
        let dir = temp.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("desc"),
            format!("%NAME%\n{name}\n\n%VERSION%\n1.0-1\n\n%REASON%\n{reason}\n{extra}"),
        )
        .unwrap();
    }

    #[test]
    fn doctor_rejects_local_entries_that_package_queries_skip() {
        let temp = tempfile::TempDir::new().unwrap();
        write_local_desc(&temp, "healthy-1.0-1", "0", "");
        let healthy = temp.path().join("healthy-1.0-1");
        std::fs::write(healthy.join("files"), "%FILES%\nusr/bin/healthy\n").unwrap();
        assert_eq!(check_local_db_consistency(temp.path()).unwrap(), 1);

        std::fs::remove_file(healthy.join("files")).unwrap();
        assert!(check_local_db_consistency(temp.path()).is_err());
        std::fs::write(healthy.join("files"), "%FILES%\nusr/bin/healthy\n").unwrap();

        let corrupt = temp.path().join("corrupt-1.0-1");
        std::fs::create_dir(&corrupt).unwrap();
        std::fs::write(corrupt.join("desc"), "%VERSION%\n1.0-1\n").unwrap();
        std::fs::write(corrupt.join("files"), "%FILES%\nusr/bin/corrupt\n").unwrap();
        assert!(check_local_db_consistency(temp.path()).is_err());
    }

    fn health_fixture() -> tempfile::TempDir {
        let temp = tempfile::TempDir::new().unwrap();
        write_local_desc(&temp, "app", "0", "");
        fs::write(temp.path().join("app/files"), "%FILES%\nusr/bin/app\n").unwrap();
        temp
    }

    #[test]
    fn health_observation_healthy_snapshot_and_missing_dependency() {
        let temp = health_fixture();
        assert_eq!(check_local_db_health(temp.path()).unwrap(), (1, Vec::new()));
        write_local_desc(&temp, "app", "0", "\n%DEPENDS%\nabsent\n");
        assert_eq!(
            check_local_db_health(temp.path()).unwrap(),
            (
                1,
                vec![UnsatisfiedDependency {
                    package: "app".into(),
                    dependency: "absent".into()
                }]
            )
        );
    }

    #[test]
    fn health_observation_rejects_missing_empty_and_not_directory() {
        let temp = tempfile::TempDir::new().unwrap();
        assert!(check_local_db_health(temp.path()).is_err());
        assert!(check_local_db_health(&temp.path().join("absent")).is_err());
        let file = temp.path().join("not-directory");
        fs::write(&file, "file").unwrap();
        assert!(check_local_db_health(&file).is_err());
    }

    #[test]
    fn health_observation_rejects_required_file_and_malformed_declaration() {
        let temp = health_fixture();
        fs::remove_file(temp.path().join("app/files")).unwrap();
        assert!(check_local_db_health(temp.path()).is_err());
        fs::write(temp.path().join("app/files"), "").unwrap();
        fs::write(temp.path().join("app/desc"), "%VERSION%\n1.0-1\n").unwrap();
        assert!(check_local_db_health(temp.path()).is_err());
    }

    #[test]
    fn health_observation_rejects_duplicate_package_names() {
        let temp = health_fixture();
        fs::create_dir(temp.path().join("duplicate")).unwrap();
        fs::copy(
            temp.path().join("app/desc"),
            temp.path().join("duplicate/desc"),
        )
        .unwrap();
        fs::write(temp.path().join("duplicate/files"), "").unwrap();
        assert!(
            check_local_db_health(temp.path())
                .unwrap_err()
                .to_string()
                .contains("Duplicate local package name")
        );
        assert!(
            parse_local_db(temp.path())
                .unwrap_err()
                .to_string()
                .contains("Duplicate local package name")
        );
    }

    #[test]
    fn health_observation_rejects_symlinks() {
        let temp = health_fixture();
        let link = temp.path().join("alias");
        std::os::unix::fs::symlink(temp.path().join("app"), &link).unwrap();
        assert!(check_local_db_health(temp.path()).is_err());
        assert!(parse_local_db(temp.path()).is_err());
        assert!(parse_local_db(&link).is_err());
        fs::remove_file(link).unwrap();
        fs::remove_file(temp.path().join("app/files")).unwrap();
        std::os::unix::fs::symlink(temp.path().join("app/desc"), temp.path().join("app/files"))
            .unwrap();
        assert!(check_local_db_health(temp.path()).is_err());
    }

    #[test]
    fn health_observation_rejects_unreadable_declaring_entry() {
        use std::os::unix::fs::PermissionsExt;
        if crate::config::Settings::rerun_test_unprivileged(
            "package_managers::pacman_db::db::tests::health_observation_rejects_unreadable_declaring_entry",
        ) {
            return;
        }
        let uid = nix::unistd::geteuid().as_raw();
        assert_ne!(
            uid, 0,
            "permission fixture must execute without root DAC bypass"
        );
        let temp = health_fixture();
        assert_eq!(fs::metadata(temp.path()).unwrap().uid(), uid);
        let path = temp.path().join("app/desc");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o0)).unwrap();
        let error = check_local_db_health(temp.path()).unwrap_err();
        assert!(
            error.chain().any(|cause| cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
            "production health read must preserve PermissionDenied: {error:#}"
        );
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn health_observation_rejects_changed_desc_files_and_entry_set() {
        for relative in ["app/desc", "app/files"] {
            let temp = health_fixture();
            let snapshot = LocalHealthSnapshot::capture(temp.path()).unwrap();
            fs::write(temp.path().join(relative), "changed").unwrap();
            assert!(snapshot.revalidate(temp.path()).is_err());
        }
        let temp = health_fixture();
        let snapshot = LocalHealthSnapshot::capture(temp.path()).unwrap();
        fs::write(temp.path().join("new-entry"), "").unwrap();
        assert!(snapshot.revalidate(temp.path()).is_err());
    }

    #[test]
    fn health_observation_rejects_vanished_or_replaced_root() {
        let temp = health_fixture();
        let snapshot = LocalHealthSnapshot::capture(temp.path()).unwrap();
        let moved = temp.path().with_extension("moved");
        fs::rename(temp.path(), &moved).unwrap();
        assert!(snapshot.revalidate(temp.path()).is_err());
        fs::create_dir(temp.path()).unwrap();
        assert!(snapshot.revalidate(temp.path()).is_err());
        fs::remove_dir(temp.path()).unwrap();
        fs::rename(moved, temp.path()).unwrap();
    }

    fn health_relation_missing(required: &str, provision: &str) -> Vec<UnsatisfiedDependency> {
        let temp = health_fixture();
        write_local_desc(&temp, "app", "0", &format!("\n%DEPENDS%\n{required}\n"));
        write_local_desc(
            &temp,
            "provider",
            "1",
            &format!("\n%PROVIDES%\n{provision}\n"),
        );
        fs::write(temp.path().join("provider/files"), "").unwrap();
        check_local_db_health(temp.path()).unwrap().1
    }

    #[test]
    fn health_matching_literal_and_self_versions_preserve_raw_diagnostics() {
        let temp = health_fixture();
        write_local_desc(&temp, "app", "0", "\n%DEPENDS%\napp>=9\nliteral>=9\n");
        write_local_desc(&temp, "literal", "1", "");
        fs::write(temp.path().join("literal/files"), "").unwrap();
        assert_eq!(
            check_local_db_health(temp.path()).unwrap().1,
            vec![
                UnsatisfiedDependency {
                    package: "app".into(),
                    dependency: "app>=9".into()
                },
                UnsatisfiedDependency {
                    package: "app".into(),
                    dependency: "literal>=9".into()
                },
            ]
        );
        write_local_desc(&temp, "app", "0", "\n%DEPENDS%\napp>=1\nliteral=1.0\n");
        assert!(check_local_db_health(temp.path()).unwrap().1.is_empty());
    }

    #[test]
    fn health_matching_versioned_provisions_and_alternate_providers() {
        assert!(health_relation_missing("virtual>=9", "virtual").len() == 1);
        assert!(health_relation_missing("virtual>=9", "virtual=1").len() == 1);
        assert!(health_relation_missing("virtual>=9", "virtual=9").is_empty());
        let temp = health_fixture();
        write_local_desc(&temp, "app", "0", "\n%DEPENDS%\nvirtual>=9\n");
        for (name, version) in [("old", "1"), ("new", "9")] {
            write_local_desc(
                &temp,
                name,
                "1",
                &format!("\n%PROVIDES%\nvirtual={version}\n"),
            );
            fs::write(temp.path().join(name).join("files"), "").unwrap();
        }
        assert!(check_local_db_health(temp.path()).unwrap().1.is_empty());
    }

    #[test]
    fn health_matching_soname_v1_basic_explicit_and_cross_relation() {
        assert!(health_relation_missing("libfoo.so", "libfoo.so=1-64").is_empty());
        assert_eq!(alpm::vercmp("1-64", "1"), std::cmp::Ordering::Equal);
        assert!(health_relation_missing("libfoo.so=1", "libfoo.so=1-64").is_empty());
        assert!(health_relation_missing("libfoo.so=1-64", "libfoo.so=1").is_empty());
        assert!(health_relation_missing("libfoo.so=1-64", "libfoo.so=1-64").is_empty());
        for provided in ["libfoo.so=2-64", "libfoo.so=1-32", "libfoo.so"] {
            assert_eq!(
                health_relation_missing("libfoo.so=1-64", provided).len(),
                1,
                "{provided}"
            );
        }
        assert!(
            health_relation_missing("libfoo.so=libfoo.so-64", "libfoo.so=libfoo.so-64").is_empty()
        );
        assert_eq!(
            health_relation_missing("libfoo.so=libfoo.so-64", "libfoo.so=libfoo.so-32").len(),
            1
        );
    }

    #[test]
    fn health_matching_soname_v2_preserves_prefix_and_name() {
        assert!(health_relation_missing("lib:libfoo.so.1", "lib:libfoo.so.1").is_empty());
        for provided in ["lib64:libfoo.so.1", "lib:libbar.so.1", "lib:libfoo.so.2"] {
            assert_eq!(
                health_relation_missing("lib:libfoo.so.1", provided).len(),
                1,
                "{provided}"
            );
        }
    }

    #[test]
    fn health_matching_all_operators_epochs_releases_and_equivalent_versions() {
        for (required, provision, satisfied) in [
            ("virtual<2", "virtual=1", true),
            ("virtual<1", "virtual=1", false),
            ("virtual<=1", "virtual=1", true),
            ("virtual<=1", "virtual=2", false),
            ("virtual>1", "virtual=2", true),
            ("virtual>1", "virtual=1", false),
            ("virtual>=1", "virtual=1", true),
            ("virtual>=2", "virtual=1", false),
            ("virtual=1", "virtual=01", true),
            ("virtual=1", "virtual=2", false),
            ("virtual>1:9-9", "virtual=2:1-1", true),
            ("virtual>1.0-1", "virtual=1.0-2", true),
            ("virtual=1.0-2", "virtual=1.0-1", false),
        ] {
            assert_eq!(
                health_relation_missing(required, provision).is_empty(),
                satisfied,
                "{required} / {provision}"
            );
        }
    }

    #[test]
    fn health_matching_optional_dependencies_remain_optional() {
        let temp = health_fixture();
        write_local_desc(&temp, "app", "0", "\n%OPTDEPENDS%\nabsent>=9: optional\n");
        assert!(check_local_db_health(temp.path()).unwrap().1.is_empty());
    }

    #[test]
    fn health_matching_rejects_malformed_or_unsupported_relations() {
        for extra in [
            "\n%DEPENDS%\nvirtual>=\n",
            "\n%DEPENDS%\nvirtual==1\n",
            "\n%PROVIDES%\nvirtual>=9\n",
            "\n%PROVIDES%\nvirtual=\n",
        ] {
            let temp = health_fixture();
            write_local_desc(&temp, "app", "0", extra);
            assert!(check_local_db_health(temp.path()).is_err(), "{extra}");
        }
    }

    #[test]
    fn health_matching_refuses_nul_relations_before_native_comparison() {
        for extra in [
            "\n%DEPENDS%\nprovider>=1\0\n",
            "\n%PROVIDES%\nvirtual=1\0\n",
        ] {
            let temp = health_fixture();
            write_local_desc(&temp, "app", "0", extra);
            assert!(check_local_db_health(temp.path()).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn ignore_patterns_follow_native_fnmatch_grammar() {
        for (pattern, value, expected) in [
            ("widget{,-git}", "widget", false),
            ("widget{,-git}", "widget-git", false),
            ("widget{,-git}", "widget{,-git}", true),
            ("[!a]*", "widget", true),
            ("[!a]*", "arch", false),
            ("widget[", "widget[", true),
            ("widget-*", "widget-git", true),
        ] {
            let compiled = compile_package_patterns(&[pattern.to_owned()], "IgnorePkg")
                .expect("pacman permits literal unmatched brackets");
            assert_eq!(
                compiled.is_match(value),
                expected,
                "{pattern:?} / {value:?}"
            );
        }
    }

    #[test]
    fn health_matching_cpu_comparator_controls_relation_decisions() {
        for (candidate, required) in [
            ("1-64", "1"),
            ("01", "1"),
            ("2:1-1", "1:9-9"),
            ("1.0-2", "1.0-1"),
        ] {
            let comparison = alpm::vercmp(candidate, required);
            for (operator, expected) in [
                ("=", comparison.is_eq()),
                ("<", comparison.is_lt()),
                ("<=", !comparison.is_gt()),
                (">", comparison.is_gt()),
                (">=", !comparison.is_lt()),
            ] {
                let raw = format!("virtual{operator}{required}");
                assert_eq!(
                    health_relation(&raw).unwrap().accepts(Some(candidate)),
                    expected,
                    "{raw} / {candidate}"
                );
            }
        }
    }

    fn check_local_db_consistency(path: &Path) -> Result<usize> {
        check_local_db_health(path).map(|(count, _)| count)
    }

    /// Parse the fixture db and apply the canonical orphan rule with
    /// reverse dependencies derived from `%DEPENDS%`/`%PROVIDES%`.
    fn fixture_orphans(temp: &tempfile::TempDir) -> Vec<String> {
        let packages = parse_local_db(temp.path()).unwrap();
        let required = compute_required_names(&packages).unwrap();
        let mut orphans: Vec<String> = packages
            .iter()
            .filter(|(name, pkg)| {
                crate::package_managers::types::is_orphan_package(
                    pkg.explicit,
                    !required.contains(name.as_str()),
                )
            })
            .map(|(name, _)| name.clone())
            .collect();
        orphans.sort();
        orphans
    }

    #[test]
    fn dependency_relations_preserve_version_constraints_and_sonames() {
        assert_eq!(health_relation("curl").unwrap().name, "curl");
        let versioned = health_relation("curl>=7.0").unwrap();
        assert_eq!(versioned.name, "curl");
        assert_eq!(versioned.version, Some("7.0"));
        assert_eq!(health_relation("libfoo.so=1-64").unwrap().name, "libfoo.so");
    }

    #[test]
    fn orphan_versions_match_libalpm_for_direct_and_virtual_dependencies() {
        for section in ["DEPENDS", "OPTDEPENDS"] {
            for (requirement, provision) in [
                ("provider>=2", None),
                ("virtual>=2", Some("virtual")),
                ("virtual>=2", Some("virtual=1")),
                ("virtual>=2", Some("virtual=3")),
                ("virtual=1-64", Some("virtual=1-32")),
                ("virtual", Some("virtual=1")),
            ] {
                let directory = tempfile::tempdir().unwrap();
                let local = directory.path().join("local");
                let root = directory.path().join("root");
                std::fs::create_dir_all(&local).unwrap();
                std::fs::create_dir_all(&root).unwrap();
                std::fs::write(local.join("ALPM_DB_VERSION"), "9\n").unwrap();
                for (name, reason, extra) in [
                    ("app", "0", format!("%{section}%\n{requirement}\n\n")),
                    (
                        "provider",
                        "1",
                        provision
                            .map_or_else(String::new, |value| format!("%PROVIDES%\n{value}\n\n")),
                    ),
                ] {
                    let entry = local.join(format!("{name}-1.0-1"));
                    std::fs::create_dir(&entry).unwrap();
                    std::fs::write(
                        entry.join("desc"),
                        format!(
                            "%NAME%\n{name}\n\n%VERSION%\n1.0-1\n\n%REASON%\n{reason}\n\n{extra}"
                        ),
                    )
                    .unwrap();
                }
                let packages = parse_local_db(&local).unwrap();
                let required = compute_required_names(&packages).unwrap();
                let alpm =
                    alpm::Alpm::new(root.to_str().unwrap(), directory.path().to_str().unwrap())
                        .unwrap();
                let provider = alpm.localdb().pkg("provider").unwrap();
                let native_required =
                    !provider.required_by().is_empty() || !provider.optional_for().is_empty();
                assert_eq!(
                    required.contains("provider"),
                    native_required,
                    "{section}: {requirement} / {provision:?}"
                );
            }
        }
    }

    /// #687: a local database that parses cleanly can still declare a
    /// dependency nothing installed satisfies, which is what a half-removed
    /// package looks like. Doctor previously accepted it.
    #[test]
    fn unsatisfied_dependencies_reports_only_genuinely_missing_names() {
        let temp = tempfile::TempDir::new().unwrap();
        // Direct dependency, satisfied.
        write_local_desc(&temp, "app-main", "0", "\n%DEPENDS%\nlib-used>=1.0\n");
        write_local_desc(&temp, "lib-used", "1", "");
        // Virtual dependency, satisfied only through %PROVIDES%.
        write_local_desc(&temp, "app-virtual", "0", "\n%DEPENDS%\nvirtual-svc\n");
        write_local_desc(&temp, "provider", "1", "\n%PROVIDES%\nvirtual-svc\n");
        // Self-reference and an unmet dependency on the same package.
        write_local_desc(
            &temp,
            "app-broken",
            "0",
            "\n%DEPENDS%\napp-broken\ngone-lib\n",
        );
        // optdepends are optional and must not be reported.
        write_local_desc(
            &temp,
            "app-opt",
            "0",
            "\n%OPTDEPENDS%\nnever-installed: does things\n",
        );

        let packages = parse_local_db(temp.path()).unwrap();
        let missing = validate_and_find_unsatisfied_dependencies(&packages).unwrap();

        assert_eq!(
            missing,
            vec![UnsatisfiedDependency {
                package: "app-broken".to_string(),
                dependency: "gone-lib".to_string(),
            }],
            "expected only the unmet name, with constraints and self-references resolved"
        );
    }

    /// Regression (audit ARCH-R1): a dependency whose desc lacks the dead
    /// `%REQUIREDBY%` section — as every modern pacman desc does — but which
    /// another package's `%DEPENDS%` names is NOT an orphan. The fast path
    /// previously counted every such package as an orphan.
    #[test]
    fn required_dependency_without_requireby_section_is_not_an_orphan() {
        let temp = tempfile::TempDir::new().unwrap();
        write_local_desc(&temp, "app-main", "0", "\n%DEPENDS%\nlib-used>=1.0\n");
        write_local_desc(&temp, "lib-used", "1", "");

        let packages = parse_local_db(temp.path()).unwrap();
        assert_eq!(packages["app-main"].depends, ["lib-used>=1.0".to_string()]);
        assert!(packages["lib-used"].depends.is_empty());

        assert!(!fixture_orphans(&temp).contains(&"lib-used".to_string()));
    }

    /// Under `pacman -Qdt` rules ("print only packages neither required nor
    /// optionally required by any currently installed package"), a dependency
    /// that appears in another package's `%OPTDEPENDS%` is NOT an orphan.
    #[test]
    fn optdepend_package_is_not_orphan_under_pacman_qdt_rules() {
        let temp = tempfile::TempDir::new().unwrap();
        write_local_desc(
            &temp,
            "app-main",
            "0",
            "\n%OPTDEPENDS%\nlib-opt: extra features\n",
        );
        write_local_desc(&temp, "lib-opt", "1", "");

        assert!(fixture_orphans(&temp).is_empty());
    }

    /// A dependency with neither direct dependents nor optional dependents IS an orphan.
    #[test]
    fn unrequired_dependency_is_counted_as_orphan() {
        let temp = tempfile::TempDir::new().unwrap();
        write_local_desc(&temp, "app-main", "0", "");
        write_local_desc(&temp, "lonely-dep", "1", "");

        assert_eq!(fixture_orphans(&temp), ["lonely-dep"]);
    }

    /// Explicitly installed packages are never orphans, even when unrequired.
    #[test]
    fn explicit_packages_are_never_orphans() {
        let temp = tempfile::TempDir::new().unwrap();
        write_local_desc(&temp, "explicit-tool", "0", "");
        write_local_desc(&temp, "explicit-with-deps", "0", "\n%DEPENDS%\nsome-lib\n");
        write_local_desc(&temp, "some-lib", "1", "");
        write_local_desc(&temp, "lonely-dep", "1", "");

        let orphans = fixture_orphans(&temp);
        assert_eq!(orphans, ["lonely-dep"]);
        assert!(!orphans.contains(&"explicit-tool".to_string()));
        assert!(!orphans.contains(&"explicit-with-deps".to_string()));
    }

    /// A dependency satisfied through `%PROVIDES%` keeps its provider alive,
    /// matching libalpm's reverse-dependency resolution.
    #[test]
    fn provides_satisfies_virtual_dependency_for_orphan_counting() {
        let temp = tempfile::TempDir::new().unwrap();
        write_local_desc(&temp, "app-virtual", "0", "\n%DEPENDS%\nvirtual-svc\n");
        write_local_desc(&temp, "lib-provides", "1", "\n%PROVIDES%\nvirtual-svc\n");
        write_local_desc(&temp, "lonely-dep", "1", "");

        assert_eq!(fixture_orphans(&temp), ["lonely-dep"]);
    }

    /// Isolated fixture pinning the orphan-accounting rule end to end:
    /// under `pacman -Qdt` semantics exactly the never-required dependency
    /// is an orphan, while required, virtually-required, and explicit
    /// packages are not.
    #[test]
    fn orphan_accounting_matches_is_orphan_package_on_synthetic_local_db() {
        let temp = tempfile::TempDir::new().unwrap();
        write_local_desc(&temp, "explicit-tool", "0", "");
        write_local_desc(
            &temp,
            "app-main",
            "0",
            "\n%DEPENDS%\nlib-used>=1.0\n\n%OPTDEPENDS%\nlib-opt: extra features\n",
        );
        write_local_desc(&temp, "lib-used", "1", "");
        write_local_desc(&temp, "lib-opt", "1", "");
        write_local_desc(&temp, "lib-provides", "1", "\n%PROVIDES%\nvirtual-svc\n");
        write_local_desc(&temp, "app-virtual", "0", "\n%DEPENDS%\nvirtual-svc\n");
        write_local_desc(&temp, "lonely-orphan", "1", "");

        let packages = parse_local_db(temp.path()).unwrap();
        assert_eq!(packages.len(), 7);
        let required = compute_required_names(&packages).unwrap();
        assert_eq!(
            required.len(),
            3,
            "lib-used + lib-opt + lib-provides: {required:?}"
        );
        assert_eq!(fixture_orphans(&temp), ["lonely-orphan"]);
    }

    /// The pure-Rust fast path and the libalpm-backed path must agree on the
    /// same fixture local database (counts including orphan classification).
    #[test]
    #[serial_test::serial]
    fn fast_path_and_libalpm_counts_agree_on_fixture_local_db() {
        if crate::config::Settings::rerun_test_unprivileged(
            "package_managers::pacman_db::db::tests::fast_path_and_libalpm_counts_agree_on_fixture_local_db",
        ) {
            return;
        }
        if crate::core::testing::run_isolated_test(
            "package_managers::pacman_db::db::tests::fast_path_and_libalpm_counts_agree_on_fixture_local_db",
        ) {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "count fixture must run unprivileged"
        );
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("root");
        let db_dir = root.join("var/lib/pacman");
        let local_dir = db_dir.join("local");
        std::fs::create_dir_all(&local_dir).unwrap();
        // libalpm refuses a local database without its schema version file.
        std::fs::write(local_dir.join("ALPM_DB_VERSION"), "9\n").unwrap();

        let write_alpm_desc = |name: &str, reason: &str, extra: &str| {
            let dir = local_dir.join(format!("{name}-1.0-1"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("desc"),
                format!("%NAME%\n{name}\n\n%VERSION%\n1.0-1\n\n%REASON%\n{reason}\n{extra}"),
            )
            .unwrap();
        };
        write_alpm_desc("explicit-tool", "0", "");
        write_alpm_desc(
            "app-main",
            "0",
            "\n%DEPENDS%\nlib-used>=1.0\n\n%OPTDEPENDS%\nlib-opt: extra features\n",
        );
        write_alpm_desc("lib-used", "1", "");
        write_alpm_desc("lib-opt", "1", "");
        write_alpm_desc("lib-provides", "1", "\n%PROVIDES%\nvirtual-svc\n");
        write_alpm_desc("app-virtual", "0", "\n%DEPENDS%\nvirtual-svc\n");
        write_alpm_desc("lonely-orphan", "1", "");

        let conf = temp.path().join("pacman.conf");
        std::fs::write(&conf, "[options]\n").unwrap();
        let cache_dir = temp.path().join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let config_dir = temp.path().join("omg-config");
        std::fs::create_dir_all(&config_dir).unwrap();

        crate::package_managers::alpm_direct::clear_alpm_cache();
        crate::core::paths::set_test_overrides(Some(root), Some(db_dir.clone()));
        let _restore = TestCatalogGuard;

        let expected = (7, 3, 1);
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None),
                ("OMG_TEST_DISTRO", None),
                ("OMG_PACMAN_LOCAL_DIR", None),
                ("OMG_PACMAN_SYNC_DIR", None),
                ("HOME", Some(temp.path().to_str().unwrap())),
                ("XDG_CONFIG_HOME", Some(temp.path().to_str().unwrap())),
                ("OMG_CONFIG_DIR", Some(config_dir.to_str().unwrap())),
                ("OMG_PACMAN_CONF", Some(conf.to_str().unwrap())),
                ("OMG_CACHE_DIR", Some(cache_dir.to_str().unwrap())),
            ],
            || {
                assert_eq!(
                    crate::core::paths::pacman_local_dir_result().unwrap(),
                    local_dir
                );
                assert_eq!(
                    crate::core::paths::pacman_sync_dir_result().unwrap(),
                    db_dir.join("sync")
                );
                assert_eq!(crate::core::paths::cache_dir(), cache_dir);
                assert_eq!(crate::core::paths::config_dir(), config_dir);
                let fast = get_counts_fast().expect("fast-path counts must succeed");
                let ffi = crate::package_managers::alpm_direct::get_counts()
                    .expect("libalpm counts must succeed");
                let public = crate::package_managers::get_counts()
                    .expect("public package counts must succeed");
                assert_eq!(fast, expected, "fast path diverged on fixture");
                assert_eq!(ffi, expected, "libalpm path diverged on fixture");
                assert_eq!(public, expected, "public count routing diverged on fixture");
                assert_eq!(fast, ffi, "fast path and libalpm path must agree");
                assert_eq!(get_explicit_count().unwrap(), expected.1);
            },
        );
    }

    #[derive(Debug, PartialEq)]
    struct SonameFixtureEntry {
        path: PathBuf,
        contents: Option<Vec<u8>>,
        device: u64,
        inode: u64,
        length: u64,
        modified: SystemTime,
    }

    fn soname_fixture_catalog(path: &Path) -> Vec<SonameFixtureEntry> {
        let metadata = std::fs::symlink_metadata(path).expect("fixture metadata");
        let mut entries = vec![SonameFixtureEntry {
            path: path.to_path_buf(),
            contents: metadata
                .is_file()
                .then(|| std::fs::read(path).expect("fixture contents")),
            device: metadata.dev(),
            inode: metadata.ino(),
            length: metadata.len(),
            modified: metadata.modified().expect("fixture modification time"),
        }];
        if metadata.is_dir() {
            for entry in std::fs::read_dir(path).expect("fixture directory") {
                entries.extend(soname_fixture_catalog(
                    &entry.expect("fixture directory entry").path(),
                ));
            }
        }
        entries.sort_by(|left, right| left.path.cmp(&right.path));
        entries
    }

    fn assert_distinct_soname_providers_have_one_orphan(test_name: &str, app_relation: &str) {
        if crate::config::Settings::rerun_test_unprivileged(test_name) {
            return;
        }
        if crate::core::testing::run_isolated_test(test_name) {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "SONAME fixture must run unprivileged"
        );

        let temp = tempfile::TempDir::new().expect("SONAME fixture directory");
        let root = temp.path().join("root");
        let db_dir = root.join("var/lib/pacman");
        let local_dir = db_dir.join("local");
        std::fs::create_dir_all(&local_dir).expect("private local database");
        std::fs::create_dir_all(db_dir.join("sync")).expect("private sync directory");
        std::fs::write(local_dir.join("ALPM_DB_VERSION"), "9\n")
            .expect("real libalpm local database version");
        for (name, reason, relations) in [
            ("app", "0", app_relation),
            ("used", "1", "\n%PROVIDES%\nlib:libfoo.so.1\n"),
            ("unrelated", "1", "\n%PROVIDES%\nlib:libbar.so.1\n"),
        ] {
            let directory = local_dir.join(format!("{name}-1.0-1"));
            std::fs::create_dir_all(&directory).expect("private package directory");
            std::fs::write(
                directory.join("desc"),
                format!("%NAME%\n{name}\n\n%VERSION%\n1.0-1\n\n%REASON%\n{reason}\n{relations}"),
            )
            .expect("private package description");
        }

        let conf = temp.path().join("pacman.conf");
        std::fs::write(&conf, "[options]\n").expect("private pacman configuration");
        let cache_dir = temp.path().join("omg-cache");
        std::fs::create_dir_all(&cache_dir).expect("private OMG cache");
        let config_dir = temp.path().join("omg-config");
        std::fs::create_dir_all(&config_dir).expect("private OMG config");
        let database_before = soname_fixture_catalog(&db_dir);
        let configuration_before = soname_fixture_catalog(&conf);

        let _restore = TestCatalogGuard;
        crate::package_managers::alpm_direct::clear_alpm_cache();
        crate::core::paths::set_test_overrides(Some(root), Some(db_dir.clone()));
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None),
                ("OMG_TEST_DISTRO", None),
                ("OMG_PACMAN_LOCAL_DIR", None),
                ("OMG_PACMAN_SYNC_DIR", None),
                ("HOME", Some(temp.path().to_str().unwrap())),
                ("XDG_CONFIG_HOME", Some(temp.path().to_str().unwrap())),
                ("OMG_CONFIG_DIR", Some(config_dir.to_str().unwrap())),
                (
                    "OMG_PACMAN_CONF",
                    Some(conf.to_str().expect("configuration path")),
                ),
                (
                    "OMG_CACHE_DIR",
                    Some(cache_dir.to_str().expect("cache path")),
                ),
            ],
            || {
                assert!(std::env::var_os("OMG_TEST_MODE").is_none());
                assert!(!crate::core::paths::test_mode());
                assert_eq!(
                    crate::core::paths::pacman_local_dir_result().unwrap(),
                    local_dir
                );
                assert_eq!(
                    crate::core::paths::pacman_sync_dir_result().unwrap(),
                    db_dir.join("sync")
                );
                assert_eq!(crate::core::paths::cache_dir(), cache_dir);
                assert_eq!(crate::core::paths::config_dir(), config_dir);
                let native = crate::package_managers::alpm_direct::get_counts()
                    .expect("real libalpm counts");
                assert_eq!(
                    soname_fixture_catalog(&db_dir),
                    database_before,
                    "libalpm count reads must preserve the private database"
                );
                assert_eq!(soname_fixture_catalog(&conf), configuration_before);
                assert_eq!(native, (3, 1, 1), "native literal positive control");

                let fast = get_counts_fast().expect("real fast-path counts");
                assert_eq!(
                    soname_fixture_catalog(&db_dir),
                    database_before,
                    "fast count reads must preserve the private database"
                );
                assert_eq!(soname_fixture_catalog(&conf), configuration_before);
                assert_eq!(
                    fast,
                    (3, 1, 1),
                    "distinct SONAME providers must leave unrelated as the only orphan"
                );
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn fast_path_and_libalpm_counts_preserve_distinct_soname_dependencies() {
        assert_distinct_soname_providers_have_one_orphan(
            "package_managers::pacman_db::db::tests::fast_path_and_libalpm_counts_preserve_distinct_soname_dependencies",
            "\n%DEPENDS%\nlib:libfoo.so.1\n",
        );
    }

    #[test]
    #[serial_test::serial]
    fn fast_path_and_libalpm_counts_preserve_described_soname_optdependencies() {
        assert_distinct_soname_providers_have_one_orphan(
            "package_managers::pacman_db::db::tests::fast_path_and_libalpm_counts_preserve_described_soname_optdependencies",
            "\n%OPTDEPENDS%\nlib:libfoo.so.1: optional runtime support\n",
        );
    }

    #[test]
    fn cache_accepts_disk_snapshots_but_rejects_clock_rollback() {
        let now = SystemTime::now();
        let future = now + std::time::Duration::from_hours(1);
        assert!(is_cache_reusable(Some(now), now, true, None));
        assert!(!is_cache_reusable(Some(now), now, true, Some(future)));
    }

    #[test]
    fn test_is_cache_reusable_rejects_expired_entries() {
        let now = SystemTime::now();
        let expired = now - std::time::Duration::from_secs(CACHE_TTL_SECS + 5);

        assert!(!is_cache_reusable(Some(now), now, true, Some(expired)));
    }

    #[test]
    fn test_is_cache_reusable_rejects_empty_entries() {
        let now = SystemTime::now();
        let fresh = now - std::time::Duration::from_secs(1);

        assert!(!is_cache_reusable(Some(now), now, false, Some(fresh)));
    }

    #[test]
    fn package_cache_refuses_symlinked_parent_directories() -> Result<()> {
        use std::os::unix::fs::symlink;
        let owner = tempfile::tempdir()?;
        let destination = owner.path().join("destination");
        fs::create_dir(&destination)?;
        symlink(&destination, owner.path().join("redirect"))?;
        let cache = owner.path().join("redirect/cache");
        let result = save_cache_to_disk_in(&LocalDbCache::default(), &cache, "fixture");
        assert!(
            result.is_err(),
            "cache persistence followed a symlinked parent"
        );
        assert!(!destination.join("cache/fixture.bin").exists());
        Ok(())
    }

    #[test]
    fn read_local_package_distinguishes_missing_records_from_catalog_read_errors() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let local = directory.path().join("local");
        assert!(read_local_package_at(&local, "widget")?.is_none());
        fs::create_dir(&local)?;
        let regular_entry = local.join("widget-1-1");
        fs::write(&regular_entry, b"regular directory entry")?;
        assert!(read_local_package_at(&local, "widget")?.is_none());
        let error = find_local_package(&regular_entry, "widget")
            .expect_err("a regular file cannot serve as a local package catalog");
        assert_eq!(error.to_string(), "Failed to read local package database");
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(std::io::ErrorKind::NotADirectory)
        );
        Ok(())
    }

    #[test]
    fn package_cache_rejects_parent_components_and_missing_existing_directories() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let parent = open_package_cache_directory(&directory.path().join(".."), false)
            .expect_err("the cache path must stay within its declared scope");
        assert!(
            parent
                .to_string()
                .contains("must not traverse parent directories")
        );
        let missing = directory.path().join("absent");
        assert!(open_package_cache_directory(&missing, false).is_err());
        assert!(!missing.exists());
        Ok(())
    }

    #[test]
    fn package_cache_reports_read_only_parent_without_publishing() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        const TEST: &str = "package_managers::pacman_db::db::tests::package_cache_reports_read_only_parent_without_publishing";
        if crate::config::Settings::rerun_test_unprivileged(TEST) {
            return Ok(());
        }
        let owner = tempfile::tempdir()?;
        let existing = owner.path().join("existing");
        let missing = owner.path().join("missing");
        fs::create_dir(&existing)?;
        let writable = fs::Permissions::from_mode(0o700);
        let read_only = fs::Permissions::from_mode(0o500);
        fs::set_permissions(&existing, read_only.clone())?;
        fs::set_permissions(owner.path(), read_only)?;

        let cache = LocalDbCache::default();
        let create_directory = save_cache_to_disk_in(&cache, &missing, "fixture");
        let create_archive = save_cache_to_disk_in(&cache, &existing, "fixture");

        fs::set_permissions(owner.path(), writable.clone())?;
        fs::set_permissions(&existing, writable)?;
        for result in [create_directory, create_archive] {
            let error = result.expect_err("read-only cache setup must refuse publication");
            assert_eq!(
                error.downcast_ref::<rustix::io::Errno>(),
                Some(&rustix::io::Errno::ACCESS)
            );
        }
        assert!(!missing.exists());
        assert_eq!(fs::read_dir(existing)?.count(), 0);
        Ok(())
    }

    #[test]
    fn failed_cache_publication_keeps_the_existing_entry_and_cleans_the_temporary_file()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        let existing = directory.path().join("fixture.bin");
        fs::create_dir(&existing)?;
        fs::write(existing.join("sentinel"), b"existing cache entry")?;
        assert!(save_cache_to_disk_in(&DbCache::default(), directory.path(), "fixture").is_err());
        let owner = open_package_cache_directory(directory.path(), false)?;
        remove_temporary_package_cache(&owner, "already-gone.tmp");
        remove_temporary_package_cache(&owner, "fixture.bin");
        assert_eq!(
            fs::read(existing.join("sentinel"))?,
            b"existing cache entry"
        );
        assert_eq!(fs::read_dir(directory.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn persisted_package_cache_rejects_symlink_and_oversized_file() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let target = directory.path().join("valid");
        fs::write(&target, bitcode::serialize(&DbCache::default())?)?;
        let path = directory.path().join("fixture.bin");
        std::os::unix::fs::symlink(&target, &path)?;
        assert!(load_cache_from_disk_in::<DbCache>(directory.path(), "fixture").is_err());
        assert!(load_cache_from_disk_in::<LocalDbCache>(directory.path(), "fixture").is_err());
        fs::remove_file(&path)?;
        let file = fs::File::create(&path)?;
        file.set_len(MAX_DERIVED_CACHE_BYTES + 1)?;
        let error = load_cache_from_disk_in::<DbCache>(directory.path(), "fixture")
            .err()
            .context("oversized cache must fail before decoding")?;
        assert!(error.to_string().contains("size limit"), "{error:#}");
        assert!(load_cache_from_disk_in::<LocalDbCache>(directory.path(), "fixture").is_err());
        Ok(())
    }

    #[test]
    fn package_cache_refuses_shared_writable_directories() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let owner = tempfile::tempdir()?;
        let cache = owner.path().join("shared");
        fs::create_dir(&cache)?;
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o777))?;
        fs::write(
            cache.join("fixture.bin"),
            bitcode::serialize(&LocalDbCache::default())?,
        )
        .expect("write a valid cache record under the shared writable parent");
        let loaded = load_cache_from_disk_in::<LocalDbCache>(&cache, "fixture");
        let saved = save_cache_to_disk_in(&LocalDbCache::default(), &cache, "other");
        assert!(
            loaded.is_err(),
            "derived cache trusted a shared writable directory"
        );
        assert!(
            saved.is_err(),
            "derived cache wrote into a shared writable directory"
        );
        assert!(!cache.join("other.bin").exists());
        Ok(())
    }

    #[test]
    fn package_cache_refuses_writable_and_hardlinked_files() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let owner = tempfile::tempdir()?;
        let path = owner.path().join("fixture.bin");
        fs::write(&path, bitcode::serialize(&LocalDbCache::default())?)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666))?;
        let writable_accepted =
            load_cache_from_disk_in::<LocalDbCache>(owner.path(), "fixture").is_ok();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        fs::hard_link(&path, owner.path().join("alias.bin"))?;
        let hardlink_accepted =
            load_cache_from_disk_in::<LocalDbCache>(owner.path(), "fixture").is_ok();
        assert_eq!(
            [writable_accepted, hardlink_accepted],
            [false, false],
            "unsafe cache files were accepted"
        );
        Ok(())
    }

    #[test]
    fn package_cache_refuses_fifo_without_waiting_for_its_writer() -> Result<()> {
        const TEST: &str = "package_managers::pacman_db::db::tests::package_cache_refuses_fifo_without_waiting_for_its_writer";
        if crate::core::testing::run_isolated_test_with_timeout(
            TEST,
            std::time::Duration::from_secs(5),
        ) {
            return Ok(());
        }
        let owner = tempfile::tempdir()?;
        let path = owner.path().join("fixture.bin");
        nix::unistd::mkfifo(
            &path,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .expect("create the derived cache's nonregular-file fixture");
        let error = load_cache_from_disk_in::<LocalDbCache>(owner.path(), "fixture")
            .err()
            .context("reject a FIFO with no writer")?;
        assert!(format!("{error:#}").contains("regular"), "{error:#}");
        Ok(())
    }

    #[test]
    fn package_cache_round_trips_through_atomic_persist() {
        let temp = tempfile::TempDir::new().unwrap();
        let cache = LocalDbCache {
            packages: HashMap::from([(
                "firefox".to_string(),
                LocalDbPackage {
                    name: "firefox".to_string(),
                    ..Default::default()
                },
            )]),
            last_modified: Some(LocalDbEpoch::from_local_dir(temp.path()).unwrap()),
            ..LocalDbCache::default()
        };

        fs::write(temp.path().join("local_db_rdeps.bin"), b"legacy cache").unwrap();
        save_cache_to_disk_in(&cache, temp.path(), LOCAL_CACHE_NAME).unwrap();
        let loaded: LocalDbCache = load_cache_from_disk_in(temp.path(), LOCAL_CACHE_NAME).unwrap();
        assert!(loaded.packages.contains_key("firefox"));
        assert_eq!(loaded.last_modified, cache.last_modified);
        assert_eq!(
            fs::read(temp.path().join("local_db_rdeps.bin")).unwrap(),
            b"legacy cache"
        );
    }

    #[test]
    fn package_cache_persist_refuses_to_clobber_a_directory() {
        let temp = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(temp.path().join("local_db.bin")).unwrap();

        let error = save_cache_to_disk_in(&LocalDbCache::default(), temp.path(), "local_db")
            .expect_err("must refuse to persist over a directory");
        assert!(!error.to_string().is_empty());
    }

    #[test]
    fn test_is_cache_reusable_accepts_fresh_matching_cache() {
        let now = SystemTime::now();
        let fresh = now - std::time::Duration::from_secs(2);

        assert!(is_cache_reusable(Some(now), now, true, Some(fresh)));
    }

    #[test]
    fn sync_db_rejects_non_regular_desc_entry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("core.db");
        let file = fs::File::create(&db_path).expect("create db");
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        let mut archive = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_cksum();
        archive
            .append_link(&mut header, "pkg-1.0-1/desc", "target")
            .expect("append symlink desc");
        archive.into_inner().unwrap().finish().unwrap();

        let error = parse_sync_db(&db_path, "core").expect_err("symlink desc entry must fail");
        assert!(error.to_string().contains("must be a regular file"));
    }

    #[test]
    fn validate_desc_cardinality_covers_extended_and_unknown_sections() {
        validate_desc_cardinality(
            "%XDATA%\npkgtype=pkg\n%REQUIREDBY%\na\n%OPTFOR%\nb\n%CUSTOM_TAG%\nc\n",
            &["%NAME%"],
        )
        .expect("extended and unique unknown sections are valid");

        let error = validate_desc_cardinality("%CUSTOM_TAG%\na\n%CUSTOM_TAG%\nb\n", &["%NAME%"])
            .expect_err("duplicate unknown section must fail");
        assert!(error.to_string().contains("Duplicate descriptor section"));
    }

    #[test]
    fn ensure_cache_loaded_touches_stale_access_and_preserves_concurrent_fill() {
        let dir = tempfile::tempdir().expect("tempdir");
        let epoch = LocalDbEpoch::from_local_dir(dir.path()).expect("epoch");
        let make_seeded = |accessed: u64| {
            let cache = LocalDbCache {
                packages: HashMap::from([(
                    "pkg".to_string(),
                    LocalDbPackage {
                        name: "pkg".to_string(),
                        ..Default::default()
                    },
                )]),
                last_modified: Some(epoch),
                ..LocalDbCache::default()
            };
            cache.touch_last_accessed(accessed);
            cache
        };
        let now = system_time_to_epoch_secs(SystemTime::now());
        let lock = RwLock::new(make_seeded(now.saturating_sub(10)));

        ensure_cache_loaded(&lock, "unused_disk_cache", epoch, || Ok(HashMap::new()))
            .expect("warm hit refreshes last_accessed");
        assert!(
            read_lock(&lock)
                .last_accessed_atomic()
                .load(Ordering::Relaxed)
                >= now
        );

        let racing_lock = RwLock::new(LocalDbCache::default());
        ensure_cache_loaded(&racing_lock, "missing_disk_cache_race", epoch, || {
            *write_lock(&racing_lock) = make_seeded(now);
            Ok(HashMap::new())
        })
        .expect("concurrent fill is preserved");
        assert!(read_lock(&racing_lock).packages.contains_key("pkg"));
    }

    #[test]
    #[serial_test::serial]
    fn has_local_package_checks_installed_names() {
        let dir = tempfile::tempdir().expect("tempdir");
        let local = dir.path().join("local");
        fs::create_dir_all(local.join("widget-1.0-1")).unwrap();
        fs::write(local.join("ALPM_DB_VERSION"), "9\n").unwrap();
        fs::write(
            local.join("widget-1.0-1/desc"),
            "%NAME%\nwidget\n\n%VERSION%\n1.0-1\n\n%ARCH%\nx86_64\n",
        )
        .unwrap();

        let _restore = TestCatalogGuard;
        paths::set_test_overrides(
            Some(dir.path().to_path_buf()),
            Some(dir.path().to_path_buf()),
        );
        invalidate_caches().expect("invalidate caches");
        assert!(has_local_package("widget").expect("present package"));
        assert!(!has_local_package("absent").expect("absent package"));
    }

    fn write_native_health_package(
        database: &Path,
        name: &str,
        version: &str,
        extra: &str,
        files: &str,
    ) {
        let directory = database.join("local").join(format!("{name}-{version}"));
        fs::create_dir_all(&directory).unwrap();
        fs::write(
            directory.join("desc"),
            format!("%NAME%\n{name}\n\n%VERSION%\n{version}\n\n%REASON%\n0\n\n{extra}"),
        )
        .unwrap();
        fs::write(directory.join("files"), format!("%FILES%\n{files}\n\n")).unwrap();
    }

    #[tokio::test]
    async fn native_health_accepts_shared_directories_without_writes_or_repository_access() {
        let owner = tempfile::tempdir().unwrap();
        let database = owner.path();
        let local = database.join("local");
        write_native_health_package(
            database,
            "app",
            "1.0-1",
            "%DEPENDS%\nvirtual>=2\n\n",
            "usr/\nusr/bin/app",
        );
        write_native_health_package(
            database,
            "provider",
            "1.0-1",
            "%PROVIDES%\nvirtual=2\n\n",
            "usr/\nusr/lib/provider",
        );
        fs::write(local.join("ALPM_DB_VERSION"), "9\n").unwrap();
        let before = LocalHealthSnapshot::capture(&local).unwrap();
        let report = check_native_local_db_health(&local).await.unwrap();
        assert_eq!(report.packages, 2);
        assert!(report.missing.is_empty());
        report.native.unwrap();
        before.revalidate(&local).unwrap();
        assert!(!database.join("db.lck").exists());
        assert!(!database.join("sync").exists());
    }

    #[tokio::test]
    async fn native_health_accepts_an_explicit_zero_epoch_in_the_local_database() {
        let owner = tempfile::tempdir().unwrap();
        let local = owner.path().join("local");
        write_native_health_package(owner.path(), "app", "0:1.0-1", "", "usr/bin/app");
        fs::write(local.join("ALPM_DB_VERSION"), "9\n").unwrap();
        let mut before = LocalHealthSnapshot::capture(&local).unwrap();
        let report = check_native_local_db_health(&local).await.unwrap();
        assert_eq!(report.packages, 1);
        report.native.unwrap();
        before.revalidate(&local).unwrap();
        before.packages.get_mut("app").unwrap().version =
            require_package_version("1:1.0-1").unwrap();
        let mismatch = inspect_native_local_database(&local, &before).unwrap_err();
        assert_eq!(
            mismatch.to_string(),
            "Native local database version differs for app"
        );
        assert!(!owner.path().join("db.lck").exists());
    }

    #[tokio::test]
    async fn native_health_refuses_missing_dependencies_conflicts_and_shared_files() {
        for (extra, files, expected) in [
            (
                "%DEPENDS%\nabsent>=2\n\n",
                "usr/bin/app",
                "requires absent>=2",
            ),
            (
                "%CONFLICTS%\nother\n\n",
                "usr/bin/app",
                "Installed package conflict",
            ),
            ("", "usr/bin/shared", "Duplicate installed file ownership"),
        ] {
            let owner = tempfile::tempdir().unwrap();
            let local = owner.path().join("local");
            write_native_health_package(owner.path(), "app", "1.0-1", extra, files);
            write_native_health_package(owner.path(), "other", "1.0-1", "", "usr/bin/shared");
            fs::write(local.join("ALPM_DB_VERSION"), "9\n").unwrap();
            let before = LocalHealthSnapshot::capture(&local).unwrap();
            let report = check_native_local_db_health(&local).await.unwrap();
            let error = report.native.expect_err("unhealthy native database");
            assert!(
                error.to_string().contains(expected),
                "{expected}: {error:#}"
            );
            before.revalidate(&local).unwrap();
            assert!(!owner.path().join("db.lck").exists());
        }
    }

    #[test]
    fn local_dir_matches_package_name_rejects_prefix_collisions_and_malformed_segments() {
        use std::ffi::OsStr;

        assert!(local_dir_matches_package_name(
            OsStr::new("python-3.12.7-1"),
            "python"
        ));
        assert!(local_dir_matches_package_name(
            OsStr::new("widget-1"),
            "widget"
        ));
        assert!(local_dir_matches_package_name(
            OsStr::new("widget-1-1"),
            "widget"
        ));

        for non_match in [
            "python-pip-24.2-1",
            "python-foo-bar-1.0-1",
            "python3-3.12.7-1",
            "python-",
            "python--1",
            "python-1-",
            "other-1.0-1",
        ] {
            assert!(
                !local_dir_matches_package_name(OsStr::new(non_match), "python"),
                "unexpected match for {non_match:?}"
            );
        }
        assert!(!local_dir_matches_package_name(
            OsStr::from_bytes(b"python-\xff-1"),
            "python"
        ));
    }

    #[test]
    fn find_local_package_ignores_prefix_colliding_symlinks_and_corrupt_entries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let local = dir.path().join("local");
        let python_dir = local.join("python-3.12.7-1");
        fs::create_dir_all(&python_dir)?;
        let python_desc = "%NAME%\npython\n\n%VERSION%\n3.12.7-1\n\n%REASON%\n0\n";
        fs::write(python_dir.join("desc"), python_desc)?;
        let broken_subpkg = local.join("python-broken-1.0-1");
        fs::create_dir_all(&broken_subpkg)?;
        fs::write(broken_subpkg.join("desc"), "%NAME%\n\n%VERSION%\nbad\n")?;
        std::os::unix::fs::symlink(&python_dir, local.join("python-pip-24.2-1"))?;

        let found = find_local_package(&local, "python")?.expect("python must be found");
        assert_eq!(found.name, "python");
        assert_eq!(found.version.to_string(), "3.12.7-1");
        Ok(())
    }

    #[test]
    fn is_desc_section_header_aligns_validator_and_manual_parsers() -> Result<()> {
        for header in ["%NAME%", "%SHA256SUM%", "%CUSTOM_TAG%"] {
            assert!(is_desc_section_header(header), "expected header: {header}");
        }
        for non_header in ["%", "%%", "%100%", "%lower%", "%A B%", "NAME"] {
            assert!(
                !is_desc_section_header(non_header),
                "expected value, not header: {non_header}"
            );
        }

        let sync_desc =
            "%NAME%\npct-tool\n\n%VERSION%\n1.0-1\n\n%DESC%\n%100%\n\n%DEPENDS%\n%\n%\n%%\n";
        let sync_pkg = parse_desc_manual(sync_desc, "core")?;
        assert_eq!(sync_pkg.desc, "%100%");
        assert_eq!(sync_pkg.depends, ["%", "%", "%%"]);

        let local_desc = "%NAME%\npct-tool\n\n%VERSION%\n1.0-1\n\n%DESC%\n%100%\n\n%REASON%\n0\n\n%DEPENDS%\n%\n%\n";
        let local_pkg = parse_local_desc_manual(local_desc)?;
        assert_eq!(local_pkg.desc, "%100%");
        assert_eq!(local_pkg.depends, ["%", "%"]);
        Ok(())
    }

    #[test]
    fn local_db_epoch_parallel_scan_is_deterministic_and_sensitive_to_changes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        for idx in 0..35 {
            let pkg_dir = dir.path().join(format!("pkg{idx}-1.0-1"));
            fs::create_dir(&pkg_dir)?;
            let desc = format!("%NAME%\npkg{idx}\n\n%VERSION%\n1.0-1\n");
            fs::write(pkg_dir.join("desc"), desc)?;
        }
        let first = LocalDbEpoch::from_local_dir(dir.path())?;
        let second = LocalDbEpoch::from_local_dir(dir.path())?;
        assert_eq!(first, second);

        let updated = "%NAME%\npkg17\n\n%VERSION%\n2.0-1\n\n%DESC%\nupdated\n";
        fs::write(dir.path().join("pkg17-1.0-1/desc"), updated)?;
        let after = LocalDbEpoch::from_local_dir(dir.path())?;
        assert_ne!(first, after);
        Ok(())
    }

    #[test]
    fn observe_local_package_fingerprint_errors_when_directory_is_missing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let missing = dir.path().join("gone-1.0-1");
        let error = observe_local_package_fingerprint(&missing)
            .expect_err("missing package directory must fail");
        assert!(error.to_string().contains("Package directory disappeared:"));
        Ok(())
    }

    #[test]
    fn metadata_identity_bytes_detects_content_size_changes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("desc");
        fs::write(&file, b"short")?;
        let before = metadata_identity_bytes(&fs::symlink_metadata(&file)?);
        assert_eq!(
            before,
            metadata_identity_bytes(&fs::symlink_metadata(&file)?)
        );
        fs::write(&file, b"longer content")?;
        let after = metadata_identity_bytes(&fs::symlink_metadata(&file)?);
        assert_ne!(before, after);
        Ok(())
    }
}
