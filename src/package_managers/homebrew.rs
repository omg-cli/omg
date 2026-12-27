//! macOS Homebrew package manager backend
//!
//! Reads installed inventory directly from the local Cellar/Caskroom and serves
//! search/metadata from cached Homebrew JSON API indexes (`formula.json`,
//! `cask.json`) backed by `rkyv` and `nucleo-matcher`. Mutating operations
//! (`install`, `uninstall`, `upgrade`) delegate to the `brew` executable after
//! security review.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, RwLock};
use std::time::{Instant, SystemTime};

use ahash::AHashSet;
use anyhow::{Context, Result, bail};
use nucleo_matcher::{
    Config as MatcherConfig, Matcher, Utf32Str,
    pattern::{CaseMatching, Normalization, Pattern},
};
use serde::{Deserialize, Serialize};
use tokio::fs;

use crate::core::{Package, PackageSource};
use crate::package_managers::{
    PackageManager,
    types::{UpdateInfo, parse_version_or_zero},
};

/// Homebrew installation prefix (ARM Macs)
const HOMEBREW_PREFIX_ARM: &str = "/opt/homebrew";
/// Homebrew installation prefix (Intel Macs)
const HOMEBREW_PREFIX_INTEL: &str = "/usr/local";
/// Homebrew Cellar directory name
const CELLAR_DIR: &str = "Cellar";
/// Cask installation directory name
const CASKROOM_DIR: &str = "Caskroom";
/// Install receipt filename
const INSTALL_RECEIPT: &str = "INSTALL_RECEIPT.json";
/// Homebrew formula API endpoint
const FORMULA_API: &str = "https://formulae.brew.sh/api/formula.json";
/// Homebrew cask API endpoint
const CASK_API: &str = "https://formulae.brew.sh/api/cask.json";
// Homebrew documents these as all-current-package endpoints:
// https://formulae.brew.sh/docs/api/
// These full indexes currently contain thousands of distinct entries.
// Conservative floors reject a syntactically valid but severely incomplete
// response before it can make Doctor green or overwrite a useful local cache.
const MIN_EXPECTED_FORMULAS: usize = 4_000;
const MIN_EXPECTED_CASKS: usize = 2_000;
const FORMULA_CACHE_FILE: &str = "formula.jws.json";
const CASK_CACHE_FILE: &str = "cask.jws.json";
const BINARY_CACHE_FILE: &str = "formula-v3.rkyv";
const HOMEBREW_CACHE_TTL_SECS: u64 = 604_800;
const BINARY_CACHE_TTL_SECS: u64 = 86_400;
/// Cache TTL for installed packages (30 seconds)
const INSTALLED_CACHE_TTL_SECS: u64 = 30;
const MAX_API_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_BINARY_CACHE_BYTES: usize = 64 * 1024 * 1024;
const MAX_INSTALL_RECEIPT_BYTES: usize = 2 * 1024 * 1024;
const MAX_EXECUTABLE_BYTES: u64 = 16 * 1024 * 1024;

/// Global cache for installed Homebrew package names
///
/// Provides O(1) lookup for `is_installed()` checks instead of filesystem access.
/// Invalidates when the installation roots or their mtimes change, after mutating
/// `brew` runs, or after 30 seconds.
static INSTALLED_CACHE: LazyLock<RwLock<InstalledCache>> =
    LazyLock::new(|| RwLock::new(InstalledCache::default()));

#[derive(Default)]
struct InstalledIndex {
    formulas: AHashSet<String>,
    casks: AHashSet<String>,
}

impl InstalledIndex {
    fn insert(&mut self, kind: BrewKind, name: String) {
        match kind {
            BrewKind::Formula => {
                self.formulas.insert(name);
            }
            BrewKind::Cask => {
                self.casks.insert(name);
            }
        }
    }

    fn contains(&self, kind: BrewKind, name: &str) -> bool {
        match kind {
            BrewKind::Formula => self.formulas.contains(name),
            BrewKind::Cask => self.casks.contains(name),
        }
    }

    fn contains_any(&self, name: &str) -> bool {
        self.formulas.contains(name) || self.casks.contains(name)
    }
}

#[derive(Default)]
struct InstalledCache {
    packages: Arc<InstalledIndex>,
    prefix: PathBuf,
    cellar: PathBuf,
    mtimes: (Option<SystemTime>, Option<SystemTime>),
    last_refreshed: Option<Instant>,
}

impl InstalledCache {
    fn matches(
        &self,
        prefix: &Path,
        cellar: &Path,
        mtimes: (Option<SystemTime>, Option<SystemTime>),
    ) -> bool {
        self.prefix == prefix
            && self.cellar == cellar
            && self.mtimes == mtimes
            && self
                .last_refreshed
                .is_some_and(|last| last.elapsed().as_secs() < INSTALLED_CACHE_TTL_SECS)
    }
}

#[derive(Deserialize)]
struct InstallReceipt {
    installed_on_request: Option<bool>,
}

/// Homebrew formula metadata from API
#[derive(
    Debug, Clone, Deserialize, Serialize, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize,
)]
#[rkyv(attr(derive(Debug)))]
struct FormulaInfo {
    name: String,
    #[serde(default)]
    desc: String,
    versions: FormulaVersions,
    #[serde(default)]
    revision: u32,
}

impl FormulaInfo {
    fn available_version(&self) -> Option<std::borrow::Cow<'_, str>> {
        let stable = self.versions.stable.as_deref()?;
        if self.revision > 0 {
            Some(std::borrow::Cow::Owned(format!(
                "{stable}_{}",
                self.revision
            )))
        } else {
            Some(std::borrow::Cow::Borrowed(stable))
        }
    }

    fn to_package(&self, installed: bool) -> Package {
        let version = self.available_version();
        Package {
            name: self.name.clone(),
            version: parse_version_or_zero(version.as_deref().unwrap_or("0")),
            description: self.desc.clone(),
            source: PackageSource::Official,
            installed,
        }
    }
}

#[derive(
    Debug, Clone, Deserialize, Serialize, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize,
)]
#[rkyv(attr(derive(Debug)))]
struct FormulaVersions {
    stable: Option<String>,
}

/// Homebrew cask metadata from API
#[derive(
    Debug, Clone, Deserialize, Serialize, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize,
)]
#[rkyv(attr(derive(Debug)))]
struct CaskInfo {
    token: String,
    /// The live cask API ships an explicit `"desc": null` for roughly 2,600
    /// casks, so this must tolerate null rather than defaulting on absence.
    #[serde(default)]
    desc: Option<String>,
    version: Option<String>,
}

impl CaskInfo {
    fn to_package(&self, installed: bool) -> Package {
        Package {
            name: self.token.clone(),
            version: parse_version_or_zero(self.version.as_deref().unwrap_or("0")),
            description: self.desc.clone().unwrap_or_default(),
            source: PackageSource::Official,
            installed,
        }
    }
}

/// Binary cache payload serialized directly with `rkyv` without cloning.
#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
#[rkyv(attr(derive(Debug)))]
struct FormulaCatalog {
    formulas: Vec<FormulaInfo>,
    casks: Vec<CaskInfo>,
}

/// The two full-index responses consumed by the live Homebrew backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HomebrewIndexKind {
    Formula,
    Cask,
}

/// Doctor uses the live backend's typed response shapes rather than treating
/// an HTTP 200 with an HTML login page or partial JSON as a healthy API.
pub(crate) fn validate_homebrew_index(kind: HomebrewIndexKind, body: &[u8]) -> Result<()> {
    match kind {
        HomebrewIndexKind::Formula => {
            let formulas: Vec<FormulaInfo> =
                serde_json::from_slice(body).context("Homebrew formula index is not parseable")?;
            validate_formula_catalog(&formulas)?;
        }
        HomebrewIndexKind::Cask => {
            let casks: Vec<CaskInfo> =
                serde_json::from_slice(body).context("Homebrew cask index is not parseable")?;
            validate_cask_catalog(&casks)?;
        }
    }
    Ok(())
}

fn validate_formula_catalog(formulas: &[FormulaInfo]) -> Result<()> {
    let distinct = formulas
        .iter()
        .map(|formula| formula.name.as_str())
        .collect::<AHashSet<_>>()
        .len();
    anyhow::ensure!(
        distinct >= MIN_EXPECTED_FORMULAS,
        "Homebrew formula index has only {distinct} distinct entries; expected at least {MIN_EXPECTED_FORMULAS}"
    );
    Ok(())
}

fn validate_cask_catalog(casks: &[CaskInfo]) -> Result<()> {
    let distinct = casks
        .iter()
        .map(|cask| cask.token.as_str())
        .collect::<AHashSet<_>>()
        .len();
    anyhow::ensure!(
        distinct >= MIN_EXPECTED_CASKS,
        "Homebrew cask index has only {distinct} distinct entries; expected at least {MIN_EXPECTED_CASKS}"
    );
    Ok(())
}

#[derive(Deserialize)]
struct HomebrewApiEnvelope {
    payload: String,
}

/// Which kind of Homebrew package a name refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum BrewKind {
    Formula,
    Cask,
}

impl BrewKind {
    /// The explicit CLI flag brew needs to disambiguate this kind.
    fn flag(self) -> &'static str {
        match self {
            BrewKind::Formula => "--formula",
            BrewKind::Cask => "--cask",
        }
    }
}

/// Resolve the package kind for each name from the formula/cask index.
///
/// A name present as both a formula and a cask resolves to the formula,
/// matching brew's own precedence for bare ambiguous names. Names missing
/// from the index fail explicitly instead of silently guessing a kind.
fn classify_packages(
    formula_map: &HashMap<String, usize>,
    cask_map: &HashMap<String, usize>,
    packages: &[String],
) -> Result<Vec<BrewKind>> {
    packages
        .iter()
        .map(|package| {
            if formula_map.contains_key(package) {
                Ok(BrewKind::Formula)
            } else if cask_map.contains_key(package) {
                Ok(BrewKind::Cask)
            } else {
                let safe_name = crate::cli::style::sanitize_terminal_text(package);
                bail!(
                    "Cannot determine whether '{safe_name}' is a Homebrew formula or cask: not found in the package index"
                )
            }
        })
        .collect()
}

/// Local installed Homebrew package metadata
#[derive(Debug, Clone)]
struct HomebrewInstalledPackage {
    name: String,
    kind: BrewKind,
    version: String,
    description: String,
    installed_on_request: bool,
}

/// Cached formula index
#[derive(Debug, Clone)]
struct FormulaCache {
    /// All available formulas and casks
    catalog: FormulaCatalog,
    /// Fast name lookup
    formula_map: HashMap<String, usize>,
    /// Fast cask lookup
    cask_map: HashMap<String, usize>,
    /// Modification time of the on-disk rkyv cache when loaded/saved
    disk_mtime: Option<SystemTime>,
    /// When this in-memory snapshot was loaded
    loaded_at: Instant,
}

/// Homebrew package manager implementation
pub struct HomebrewPackageManager {
    /// Homebrew installation prefix
    prefix: PathBuf,
    /// Cellar directory path
    cellar: PathBuf,
    /// Cached formula index
    cache: Arc<RwLock<Option<FormulaCache>>>,
    /// HTTP client for API requests
    client: reqwest::Client,
}

impl HomebrewPackageManager {
    /// Create a new Homebrew package manager
    #[must_use]
    pub fn new() -> Self {
        let prefix = Self::detect_prefix();
        let cellar = Self::select_cellar(&prefix);

        Self {
            prefix,
            cellar,
            cache: Arc::new(RwLock::new(None)),
            // Shared download client: the formula/cask API responses are
            // multi-megabyte JSON, so they need the extended download
            // timeouts and read-stall detection instead of an ad-hoc client
            // that silently fell back to an unconfigured one on failure.
            client: crate::core::http::download_client().clone(),
        }
    }

    /// Paths used by the live backend. Doctor probes these exact paths so a
    /// second Homebrew installation cannot make the selected backend look
    /// healthy while its own package inventory is empty.
    pub(crate) fn prefix(&self) -> &Path {
        &self.prefix
    }

    pub(crate) fn cellar(&self) -> &Path {
        &self.cellar
    }

    pub(crate) fn caskroom(&self) -> PathBuf {
        self.prefix.join(CASKROOM_DIR)
    }

    pub(crate) fn brew_executable(&self) -> PathBuf {
        self.prefix.join("bin").join("brew")
    }

    pub(super) async fn inventory_counts(&self) -> Result<(usize, usize, usize)> {
        let packages = self.read_installed_packages().await?;
        let explicit = packages.iter().filter(|p| p.installed_on_request).count();
        Ok((packages.len(), explicit, 0))
    }

    /// Match Homebrew's Cellar selection: `brew --cellar` reports
    /// `$HOMEBREW_PREFIX/Cellar` on every architecture, so the prefix Cellar
    /// is the inventory location. On Intel the Homebrew git checkout lives at
    /// `/usr/local/Homebrew`, which is a source checkout and not a bottle
    /// location; preferring `<repository>/Cellar` there made the backend read
    /// an inventory that `brew --cellar` never reports, which `omg doctor`
    /// then reports as a Cellar mismatch on a healthy Intel machine.
    /// A missing prefix Cellar remains selected before any formula is installed.
    fn select_cellar(prefix: &Path) -> PathBuf {
        prefix.join(CELLAR_DIR)
    }

    /// Detect Homebrew installation prefix
    ///
    /// Homebrew uses different installation paths based on CPU architecture:
    /// - ARM (Apple Silicon): `/opt/homebrew`
    /// - Intel (`x86_64`): `/usr/local`
    ///
    /// The executable is the installation authority, including before the
    /// first formula creates a Cellar. Prefer the current binary architecture
    /// when both Homebrew installations exist (for example under Rosetta).
    fn detect_prefix() -> PathBuf {
        let arm_path = PathBuf::from(HOMEBREW_PREFIX_ARM);
        let intel_path = PathBuf::from(HOMEBREW_PREFIX_INTEL);
        if cfg!(target_arch = "aarch64") {
            Self::select_prefix(&arm_path, &intel_path)
        } else {
            Self::select_prefix(&intel_path, &arm_path)
        }
    }

    fn select_prefix(preferred: &Path, alternate: &Path) -> PathBuf {
        for path in [preferred, alternate] {
            if path.join("bin").join("brew").is_file() {
                return path.to_path_buf();
            }
        }
        // Preserve access to a damaged installation's inventory for read
        // operations; doctor reports its missing executable as an issue.
        for path in [preferred, alternate] {
            if path.join(CELLAR_DIR).is_dir() {
                return path.to_path_buf();
            }
        }
        preferred.to_path_buf()
    }

    /// Get the cache directory for storing formula index
    fn cache_dir() -> PathBuf {
        crate::core::paths::cache_dir().join("homebrew")
    }

    /// Get the binary cache file path
    fn binary_cache_path() -> PathBuf {
        Self::cache_dir().join(BINARY_CACHE_FILE)
    }

    /// Find Homebrew's native API cache directory.
    fn homebrew_cache_dir() -> Option<PathBuf> {
        if let Some(cache) = std::env::var_os("HOMEBREW_CACHE").filter(|value| !value.is_empty()) {
            let path = PathBuf::from(cache).join("api");
            if path.is_dir() {
                return Some(path);
            }
        }

        let path = dirs::cache_dir()?.join("Homebrew/api");
        path.is_dir().then_some(path)
    }

    fn parse_homebrew_api_payload<T: serde::de::DeserializeOwned>(
        content: &str,
        path: &Path,
    ) -> Result<T> {
        let envelope: HomebrewApiEnvelope = serde_json::from_str(content)
            .with_context(|| format!("Failed to parse {} envelope", path.display()))?;
        serde_json::from_str(&envelope.payload)
            .with_context(|| format!("Failed to parse {} payload", path.display()))
    }

    async fn read_bounded_response(
        mut response: reqwest::Response,
        label: &str,
    ) -> Result<Vec<u8>> {
        if let Some(len) = response.content_length() {
            anyhow::ensure!(
                len <= MAX_API_RESPONSE_BYTES as u64,
                "Homebrew {label} API response ({len} bytes) exceeds {MAX_API_RESPONSE_BYTES} byte limit"
            );
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .with_context(|| format!("Failed to read Homebrew {label} API response body"))?
        {
            anyhow::ensure!(
                body.len().saturating_add(chunk.len()) <= MAX_API_RESPONSE_BYTES,
                "Homebrew {label} API response exceeds {MAX_API_RESPONSE_BYTES} byte limit"
            );
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn read_fresh_homebrew_api_payload<T: serde::de::DeserializeOwned + Send + 'static>(
        path: PathBuf,
    ) -> Result<Option<T>> {
        tokio::task::spawn_blocking(move || -> Result<Option<T>> {
            // Open once with O_NOFOLLOW | O_NONBLOCK and check mtime freshness
            // on the opened descriptor to prevent stat-then-open symlink TOCTOU.
            let Some((raw, _)) =
                super::read_regular_file_bounded_sync_if(&path, MAX_API_RESPONSE_BYTES, |meta| {
                    let fresh = meta
                        .modified()
                        .ok()
                        .and_then(|modified| modified.elapsed().ok())
                        .is_some_and(|elapsed| elapsed.as_secs() <= HOMEBREW_CACHE_TTL_SECS);
                    Ok(fresh)
                })?
            else {
                return Ok(None);
            };
            let content = String::from_utf8(raw)
                .with_context(|| format!("{} is not valid UTF-8", path.display()))?;
            Self::parse_homebrew_api_payload(&content, &path).map(Some)
        })
        .await
        .context("Homebrew API cache reader task failed")?
    }

    /// Build `FormulaCache` from raw formula and cask lists
    fn build_cache(formulas: Vec<FormulaInfo>, casks: Vec<CaskInfo>) -> FormulaCache {
        let formula_map = formulas
            .iter()
            .enumerate()
            .map(|(i, f)| (f.name.clone(), i))
            .collect();

        let cask_map = casks
            .iter()
            .enumerate()
            .map(|(i, c)| (c.token.clone(), i))
            .collect();

        FormulaCache {
            catalog: FormulaCatalog { formulas, casks },
            formula_map,
            cask_map,
            disk_mtime: None,
            loaded_at: Instant::now(),
        }
    }

    /// Load from Homebrew's native JWS-envelope API cache.
    ///
    /// Homebrew caches API responses locally with a 7-day TTL. Reading these
    /// files is ~20-30x faster than fetching from the network (2-3s → <100ms).
    async fn load_from_homebrew_cache(&self) -> Result<Option<FormulaCache>> {
        let Some(cache_dir) = Self::homebrew_cache_dir() else {
            tracing::debug!("Homebrew cache directory not found");
            return Ok(None);
        };

        let formula_path = cache_dir.join(FORMULA_CACHE_FILE);
        let cask_path = cache_dir.join(CASK_CACHE_FILE);

        tracing::info!("Loading from Homebrew's local cache: {:?}", cache_dir);

        let (formulas, casks) = tokio::try_join!(
            Self::read_fresh_homebrew_api_payload::<Vec<FormulaInfo>>(formula_path),
            Self::read_fresh_homebrew_api_payload::<Vec<CaskInfo>>(cask_path)
        )?;
        let (Some(formulas), Some(casks)) = (formulas, casks) else {
            tracing::debug!("Homebrew API cache is missing or stale");
            return Ok(None);
        };
        validate_formula_catalog(&formulas)?;
        validate_cask_catalog(&casks)?;

        tracing::debug!(
            "Loaded {} formulas and {} casks from Homebrew cache",
            formulas.len(),
            casks.len()
        );

        Ok(Some(Self::build_cache(formulas, casks)))
    }

    /// Load cached formula index from disk
    ///
    /// Uses rkyv for zero-copy deserialization, providing instant loading
    /// of the formula index (~5ms vs ~100ms for JSON parsing).
    ///
    /// Cache is invalidated if:
    /// - File doesn't exist
    /// - File is older than 24 hours
    /// - File cannot be deserialized as the current rkyv schema
    ///
    /// Returns `Ok(None)` if cache is unavailable or stale.
    async fn load_cache_from_disk(&self) -> Result<Option<FormulaCache>> {
        let cache_path = Self::binary_cache_path();

        // Open once without following symlinks and validate metadata on the
        // opened descriptor to eliminate metadata->read TOCTOU and cap memory.
        let read_result = tokio::task::spawn_blocking(
            move || -> Result<Option<(Vec<u8>, Option<SystemTime>)>> {
                let Some((data, meta)) = super::read_regular_file_bounded_sync_if(
                    &cache_path,
                    MAX_BINARY_CACHE_BYTES,
                    |meta| {
                        let fresh = meta
                            .modified()
                            .ok()
                            .and_then(|modified| modified.elapsed().ok())
                            .is_none_or(|elapsed| elapsed.as_secs() <= BINARY_CACHE_TTL_SECS);
                        Ok(fresh)
                    },
                )?
                else {
                    return Ok(None);
                };
                Ok(Some((data, meta.modified().ok())))
            },
        )
        .await
        .context("Homebrew binary cache reader task failed")??;

        let Some((data, disk_mtime)) = read_result else {
            return Ok(None);
        };
        let catalog: FormulaCatalog =
            rkyv::from_bytes::<FormulaCatalog, rkyv::rancor::Error>(&data)
                .map_err(|e| anyhow::anyhow!("Invalid rkyv cache: {e}"))?;
        validate_formula_catalog(&catalog.formulas)?;
        validate_cask_catalog(&catalog.casks)?;

        let mut cache = Self::build_cache(catalog.formulas, catalog.casks);
        cache.disk_mtime = disk_mtime;
        Ok(Some(cache))
    }

    async fn binary_cache_mtime() -> Option<SystemTime> {
        let cache_path = Self::binary_cache_path();
        fs::metadata(&cache_path).await.ok()?.modified().ok()
    }

    /// Save formula cache to disk
    async fn save_cache_to_disk(&self, cache: &FormulaCache) -> Result<()> {
        let cache_dir = Self::cache_dir();
        fs::create_dir_all(&cache_dir).await?;

        let cache_path = Self::binary_cache_path();

        // Serialize directly from the cached catalog without cloning.
        let data = rkyv::to_bytes::<rkyv::rancor::Error>(&cache.catalog)
            .context("Failed to serialize cache")?;

        crate::core::safe_ops::atomic_write_file(&cache_path, &data)
            .await
            .with_context(|| format!("Failed to write {}", cache_path.display()))?;

        Ok(())
    }

    /// Fetch and cache formula index from API
    async fn fetch_and_cache_formulas(&self) -> Result<FormulaCache> {
        tracing::debug!("Fetching formula index from Homebrew API");

        let (formulas_result, casks_result) = tokio::join!(
            self.client.get(FORMULA_API).send(),
            self.client.get(CASK_API).send()
        );

        let formulas_resp = formulas_result?.error_for_status()?;
        let casks_resp = casks_result?.error_for_status()?;
        let (formulas_bytes, casks_bytes) = tokio::try_join!(
            Self::read_bounded_response(formulas_resp, "formula"),
            Self::read_bounded_response(casks_resp, "cask")
        )?;

        let formulas: Vec<FormulaInfo> = serde_json::from_slice(&formulas_bytes)
            .context("Failed to parse formula API response")?;
        let casks: Vec<CaskInfo> =
            serde_json::from_slice(&casks_bytes).context("Failed to parse cask API response")?;
        validate_formula_catalog(&formulas)?;
        validate_cask_catalog(&casks)?;

        tracing::debug!(
            "Fetched {} formulas and {} casks",
            formulas.len(),
            casks.len()
        );

        let mut cache = Self::build_cache(formulas, casks);

        if let Err(e) = self.save_cache_to_disk(&cache).await {
            tracing::warn!("Failed to save formula cache: {}", e);
        } else {
            cache.disk_mtime = Self::binary_cache_mtime().await;
        }

        Ok(cache)
    }

    /// Ensure formula cache is loaded
    ///
    /// Cache loading priority:
    /// 1. In-memory cache (instant, if on-disk rkyv cache mtime matches and TTL valid)
    /// 2. OMG's rkyv cache (~5ms, zero-copy deserialization)
    /// 3. Homebrew's local JSON cache (~50-100ms, no network)
    /// 4. Homebrew API fetch (2-3s, requires network)
    async fn ensure_cache(&self) -> Result<()> {
        let current_disk_mtime = Self::binary_cache_mtime().await;
        {
            let guard = crate::core::sync::read_cache(&self.cache);
            if let Some(cached) = guard.as_ref()
                && cached.disk_mtime == current_disk_mtime
                && cached.loaded_at.elapsed().as_secs() <= BINARY_CACHE_TTL_SECS
            {
                return Ok(());
            }
        }

        match self.load_cache_from_disk().await {
            Ok(Some(cache)) => {
                tracing::debug!("Loaded cache from OMG rkyv store");
                *crate::core::sync::write_cache(&self.cache) = Some(cache);
                return Ok(());
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!("Ignoring unusable OMG Homebrew binary cache: {error:#}");
            }
        }

        match self.load_from_homebrew_cache().await {
            Ok(Some(mut cache)) => {
                tracing::debug!("Loaded cache from Homebrew's local cache");
                if let Err(e) = self.save_cache_to_disk(&cache).await {
                    tracing::warn!("Failed to persist Homebrew cache to OMG format: {}", e);
                } else {
                    cache.disk_mtime = Self::binary_cache_mtime().await;
                }
                *crate::core::sync::write_cache(&self.cache) = Some(cache);
                return Ok(());
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!("Ignoring unusable Homebrew local API cache: {error:#}");
            }
        }

        tracing::debug!("No local cache available, fetching from Homebrew API");
        let cache = self.fetch_and_cache_formulas().await?;
        *crate::core::sync::write_cache(&self.cache) = Some(cache);

        Ok(())
    }

    /// Read installed formulas from Cellar and casks from Caskroom.
    async fn read_installed_packages(&self) -> Result<Vec<HomebrewInstalledPackage>> {
        self.read_inventory(false).await
    }

    fn scan_installed_roots(
        cellar: &Path,
        caskroom: &Path,
        strict_version_errors: bool,
    ) -> Result<Vec<(BrewKind, String, Vec<(String, PathBuf)>)>> {
        let mut scanned = Vec::new();
        for (kind, root) in [(BrewKind::Formula, cellar), (BrewKind::Cask, caskroom)] {
            let entries = match std::fs::read_dir(root) {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            for entry in entries {
                let entry = entry.context("failed to read Homebrew installed entry")?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') || !entry.file_type()?.is_dir() {
                    continue;
                }
                let path = entry.path();
                let versions = match Self::read_version_directories_sync(&path) {
                    Ok(versions) => versions,
                    Err(error) if strict_version_errors => {
                        return Err(error)
                            .with_context(|| format!("Cannot inventory {}", path.display()));
                    }
                    Err(error) => {
                        tracing::warn!(
                            "Skipping unreadable Homebrew package {}: {error:#}",
                            path.display()
                        );
                        continue;
                    }
                };
                if !versions.is_empty() {
                    scanned.push((kind, name, versions));
                }
            }
        }
        Ok(scanned)
    }

    fn read_version_directories_sync(package_path: &Path) -> Result<Vec<(String, PathBuf)>> {
        let mut versions = Vec::new();
        for entry in std::fs::read_dir(package_path)? {
            let entry = entry?;
            let version = entry.file_name().to_string_lossy().into_owned();
            if !version.starts_with('.') && entry.file_type()?.is_dir() {
                versions.push((version, entry.path()));
            }
        }
        Ok(versions)
    }

    async fn read_inventory(&self, all_versions: bool) -> Result<Vec<HomebrewInstalledPackage>> {
        let cellar = self.cellar.clone();
        let caskroom = self.caskroom();
        let cache = Arc::clone(&self.cache);

        tokio::task::spawn_blocking(move || -> Result<Vec<HomebrewInstalledPackage>> {
            let scanned = Self::scan_installed_roots(&cellar, &caskroom, all_versions)?;
            let mut packages = Vec::with_capacity(scanned.len());
            for (kind, name, versions) in scanned {
                if all_versions {
                    packages.extend(versions.into_iter().map(|(version, _)| {
                        HomebrewInstalledPackage {
                            name: name.clone(),
                            kind,
                            version,
                            description: String::new(),
                            installed_on_request: false,
                        }
                    }));
                } else if let Some((version, path)) = Self::latest_installed_version(versions) {
                    packages.push(HomebrewInstalledPackage {
                        name,
                        kind,
                        version,
                        description: String::new(),
                        installed_on_request: Self::installed_on_request_sync(&path),
                    });
                }
            }

            let guard = crate::core::sync::read_cache(&cache);
            if let Some(cached) = guard.as_ref() {
                for package in &mut packages {
                    package.description = match package.kind {
                        BrewKind::Formula => cached
                            .formula_map
                            .get(&package.name)
                            .and_then(|&idx| cached.catalog.formulas.get(idx))
                            .map(|formula| formula.desc.clone()),
                        BrewKind::Cask => cached
                            .cask_map
                            .get(&package.name)
                            .and_then(|&idx| cached.catalog.casks.get(idx))
                            .and_then(|cask| cask.desc.clone()),
                    }
                    .unwrap_or_default();
                }
            }

            Ok(packages)
        })
        .await
        .context("Homebrew inventory reader task failed")?
    }

    fn next_version_component<'a>(input: &mut &'a str) -> Option<(bool, &'a str)> {
        let first = input.chars().next()?;
        let numeric = first.is_ascii_digit();
        let split = input
            .char_indices()
            .find(|(_, character)| character.is_ascii_digit() != numeric)
            .map_or(input.len(), |(index, _)| index);
        let (component, rest) = input.split_at(split);
        *input = rest;
        Some((numeric, component))
    }

    /// Compare Homebrew version strings by numeric components before
    /// falling back to their textual components.
    fn compare_homebrew_versions(mut left: &str, mut right: &str) -> Ordering {
        if left == right {
            return Ordering::Equal;
        }

        loop {
            let left_component = Self::next_version_component(&mut left);
            let right_component = Self::next_version_component(&mut right);
            match (left_component, right_component) {
                (None, None) => return Ordering::Equal,
                (None, Some(_)) => return Ordering::Less,
                (Some(_), None) => return Ordering::Greater,
                (Some((left_numeric, left_value)), Some((right_numeric, right_value))) => {
                    let ordering = if left_numeric && right_numeric {
                        let left_trimmed = left_value.trim_start_matches('0');
                        let right_trimmed = right_value.trim_start_matches('0');
                        left_trimmed
                            .len()
                            .cmp(&right_trimmed.len())
                            .then_with(|| left_trimmed.cmp(right_trimmed))
                            .then_with(|| left_value.len().cmp(&right_value.len()).reverse())
                    } else {
                        left_numeric
                            .cmp(&right_numeric)
                            .then_with(|| left_value.cmp(right_value))
                    };
                    if ordering != Ordering::Equal {
                        return ordering;
                    }
                }
            }
        }
    }

    fn latest_installed_version(versions: Vec<(String, PathBuf)>) -> Option<(String, PathBuf)> {
        versions
            .into_iter()
            .max_by(|left, right| Self::compare_homebrew_versions(&left.0, &right.0))
    }

    // A missing or unreadable receipt leaves the install reason unknown.
    // The version directory still belongs in the installed inventory.
    fn installed_on_request_sync(version_path: &Path) -> bool {
        let path = version_path.join(INSTALL_RECEIPT);
        let data = match super::read_regular_file_bounded_sync(&path, MAX_INSTALL_RECEIPT_BYTES) {
            Ok(Some(data)) => data,
            Ok(None) => return false,
            Err(error) => {
                tracing::warn!("Failed to read {}: {error:#}", path.display());
                return false;
            }
        };
        match serde_json::from_slice::<InstallReceipt>(&data) {
            Ok(receipt) => receipt.installed_on_request.unwrap_or_default(),
            Err(error) => {
                tracing::warn!("Failed to parse {}: {error}", path.display());
                false
            }
        }
    }

    /// Resolve the Homebrew package kind for a batch of names using the
    /// formula/cask index. Loads the index first when it is not in memory.
    async fn resolve_package_kinds(&self, packages: &[String]) -> Result<Vec<BrewKind>> {
        self.ensure_cache().await?;
        let cache = crate::core::sync::read_cache(&self.cache);
        let cache = cache
            .as_ref()
            .context("Homebrew package cache not loaded")?;
        classify_packages(&cache.formula_map, &cache.cask_map, packages)
    }

    fn packages_for_index(cache: &FormulaCache) -> Vec<Package> {
        let mut packages =
            Vec::with_capacity(cache.catalog.formulas.len() + cache.catalog.casks.len());
        packages.extend(
            cache
                .catalog
                .formulas
                .iter()
                .map(|formula| formula.to_package(false)),
        );
        packages.extend(
            cache
                .catalog
                .casks
                .iter()
                .map(|cask| cask.to_package(false)),
        );
        packages
    }

    /// Search packages using fuzzy matching
    ///
    /// Implements intelligent fuzzy search using nucleo-matcher:
    /// - Searches both package names and descriptions
    /// - Scores results by relevance (character proximity, sequential matches)
    /// - Returns top 50 results sorted by score
    ///
    /// Performance: O(n) where n = total packages (~7000), ~30-40ms per search
    fn fuzzy_search_with_installed(
        cache: &FormulaCache,
        query: &str,
        installed: Option<&InstalledIndex>,
    ) -> Vec<Package> {
        let mut matcher = Matcher::new(MatcherConfig::DEFAULT);
        let pattern = Pattern::parse(query, CaseMatching::Ignore, Normalization::Smart);
        let mut results = Vec::new();
        let mut buf = Vec::new();

        for (idx, formula) in cache.catalog.formulas.iter().enumerate() {
            let haystack_name = Utf32Str::new(&formula.name, &mut buf);
            let score = pattern.score(haystack_name, &mut matcher);

            let final_score = score.or_else(|| {
                buf.clear();
                let haystack_desc = Utf32Str::new(&formula.desc, &mut buf);
                pattern.score(haystack_desc, &mut matcher)
            });

            if let Some(score) = final_score {
                results.push((score, idx, true));
            }
            buf.clear();
        }

        for (idx, cask) in cache.catalog.casks.iter().enumerate() {
            let haystack_name = Utf32Str::new(&cask.token, &mut buf);
            let score = pattern.score(haystack_name, &mut matcher);

            let final_score = score.or_else(|| {
                buf.clear();
                let haystack_desc = Utf32Str::new(cask.desc.as_deref().unwrap_or(""), &mut buf);
                pattern.score(haystack_desc, &mut matcher)
            });

            if let Some(score) = final_score {
                results.push((score, idx, false));
            }
            buf.clear();
        }

        const MAX_SEARCH_RESULTS: usize = 50;
        if results.len() > MAX_SEARCH_RESULTS {
            results.select_nth_unstable_by(MAX_SEARCH_RESULTS, |left, right| right.0.cmp(&left.0));
            results.truncate(MAX_SEARCH_RESULTS);
        }
        results.sort_unstable_by(|left, right| right.0.cmp(&left.0));

        results
            .into_iter()
            .map(|(_, idx, is_formula)| {
                if is_formula {
                    let formula = &cache.catalog.formulas[idx];
                    let is_installed = installed
                        .is_some_and(|index| index.contains(BrewKind::Formula, &formula.name));
                    formula.to_package(is_installed)
                } else {
                    let cask = &cache.catalog.casks[idx];
                    let is_installed =
                        installed.is_some_and(|index| index.contains(BrewKind::Cask, &cask.token));
                    cask.to_package(is_installed)
                }
            })
            .collect()
    }

    #[cfg(test)]
    fn fuzzy_search(&self, cache: &FormulaCache, query: &str) -> Vec<Package> {
        let installed = match self.installed_index_fast() {
            Ok(index) => Some(index),
            Err(error) => {
                tracing::warn!(
                    "Failed to read installed Homebrew inventory during search: {error:#}"
                );
                None
            }
        };
        Self::fuzzy_search_with_installed(cache, query, installed.as_deref())
    }

    fn list_installed_for(cellar: &Path, caskroom: &Path) -> Result<InstalledIndex> {
        let mut entries = InstalledIndex::default();
        for (kind, name, _) in Self::scan_installed_roots(cellar, caskroom, false)? {
            entries.insert(kind, name);
        }
        Ok(entries)
    }

    fn installed_root_mtimes_for(
        cellar: &Path,
        caskroom: &Path,
    ) -> (Option<SystemTime>, Option<SystemTime>) {
        let cellar_mtime = std::fs::metadata(cellar)
            .ok()
            .and_then(|metadata| metadata.modified().ok());
        let caskroom_mtime = std::fs::metadata(caskroom)
            .ok()
            .and_then(|metadata| metadata.modified().ok());
        (cellar_mtime, caskroom_mtime)
    }

    fn installed_index_for(prefix: &Path, cellar: &Path) -> Result<Arc<InstalledIndex>> {
        let caskroom = prefix.join(CASKROOM_DIR);
        let mtimes = Self::installed_root_mtimes_for(cellar, &caskroom);
        {
            let cache = crate::core::sync::read_cache(&INSTALLED_CACHE);
            if cache.matches(prefix, cellar, mtimes) {
                return Ok(Arc::clone(&cache.packages));
            }
        }

        let packages = Arc::new(Self::list_installed_for(cellar, &caskroom)?);
        *crate::core::sync::write_cache(&INSTALLED_CACHE) = InstalledCache {
            packages: Arc::clone(&packages),
            prefix: prefix.to_path_buf(),
            cellar: cellar.to_path_buf(),
            mtimes,
            last_refreshed: Some(Instant::now()),
        };
        Ok(packages)
    }

    fn installed_index_fast(&self) -> Result<Arc<InstalledIndex>> {
        Self::installed_index_for(&self.prefix, &self.cellar)
    }

    async fn installed_index_async(&self) -> Result<Arc<InstalledIndex>> {
        let prefix = self.prefix.clone();
        let cellar = self.cellar.clone();
        tokio::task::spawn_blocking(move || Self::installed_index_for(&prefix, &cellar))
            .await
            .context("Homebrew installed index task failed")?
    }

    fn invalidate_installed_cache() {
        crate::core::sync::write_cache(&INSTALLED_CACHE).last_refreshed = None;
    }

    pub fn is_installed_fast(&self, package: &str) -> Result<bool> {
        Ok(self.installed_index_fast()?.contains_any(package))
    }

    async fn resolve_removal_kinds(&self, packages: &[String]) -> Result<Vec<BrewKind>> {
        let cellar = self.cellar.clone();
        let caskroom = self.caskroom();
        let installed =
            tokio::task::spawn_blocking(move || Self::list_installed_for(&cellar, &caskroom))
                .await
                .context("Homebrew installed removal lookup task failed")??;
        let mut kinds = Vec::with_capacity(packages.len());
        let mut unresolved = Vec::new();
        for (idx, name) in packages.iter().enumerate() {
            if installed.contains(BrewKind::Formula, name) {
                kinds.push(BrewKind::Formula);
            } else if installed.contains(BrewKind::Cask, name) {
                kinds.push(BrewKind::Cask);
            } else {
                kinds.push(BrewKind::Formula);
                unresolved.push((idx, name.clone()));
            }
        }
        if !unresolved.is_empty() {
            let names: Vec<String> = unresolved.iter().map(|(_, n)| n.clone()).collect();
            let fallback = self.resolve_package_kinds(&names).await?;
            for ((idx, _), kind) in unresolved.into_iter().zip(fallback) {
                kinds[idx] = kind;
            }
        }
        Ok(kinds)
    }

    fn brew_batched_args<'a>(
        subcommand: &'a str,
        kind: BrewKind,
        pkg_refs: &[&'a str],
    ) -> Vec<&'a str> {
        let mut args = Vec::with_capacity(3 + pkg_refs.len());
        args.push(subcommand);
        args.push(kind.flag());
        args.push("--");
        args.extend_from_slice(pkg_refs);
        args
    }

    async fn run_brew_batched(
        &self,
        subcommand: &str,
        packages: &[String],
        kinds: &[BrewKind],
    ) -> Result<()> {
        // brew accepts one kind flag per invocation, so batch by the
        // resolved kind and pass an explicit flag plus `--` on every invocation.
        for kind in [BrewKind::Formula, BrewKind::Cask] {
            let pkg_refs: Vec<&str> = packages
                .iter()
                .zip(kinds)
                .filter(|(_, resolved)| **resolved == kind)
                .map(|(name, _)| name.as_str())
                .collect();
            if pkg_refs.is_empty() {
                continue;
            }
            let args = Self::brew_batched_args(subcommand, kind, &pkg_refs);
            self.run_brew(&args).await?;
        }
        Ok(())
    }

    async fn run_brew(&self, args: &[&str]) -> Result<()> {
        if args
            .first()
            .is_some_and(|argument| matches!(*argument, "install" | "upgrade" | "reinstall"))
        {
            crate::core::security::policy::require_native_plan_support("Homebrew")?;
            let executable = self.brew_executable();
            let arguments = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
            tokio::task::spawn_blocking(move || -> Result<()> {
                use crate::core::security::{VulnerabilityScanner, package_review};
                use crate::package_managers::types::{SecurityOrigin, SecurityPackage};
                let digest = Self::executable_digest(&executable)?;
                let context = serde_json::to_string(&(
                    "omg-native-homebrew-v1", &executable, &digest, &arguments,
                ))?;
                let subjects = vec![SecurityPackage {
                    origin: SecurityOrigin::Unknown,
                    name: format!("Homebrew {} transaction", arguments[0]),
                    version: "unresolved native solver transaction".into(),
                    advisory_source: None,
                    architecture: None,
                    description: "Requested transaction; not an invented package version".into(),
                    licenses: Vec::new(),
                }];
                let gaps = vec![
                    "Homebrew does not expose a frozen dependency transaction to this integration. Proposed formula/cask versions, dependencies, dependent repairs and downloaded artifacts are not established. No complete CVE or disclosed-zero-day assessment is available. https://docs.brew.sh/Manpage#install-options-formulacask-".into(),
                ];
                let scanner = VulnerabilityScanner::new();
                let review = package_review::review(&subjects, &context, &gaps, &scanner)?;
                review.verify(&scanner)?;
                // Review compares policy values. Even a default-valued explicit
                // policy added during consent requires a prepared native plan.
                crate::core::security::policy::require_native_plan_support("Homebrew")?;
                anyhow::ensure!(
                    Self::executable_digest(&executable)? == digest,
                    "Homebrew executable changed after advisory review"
                );
                Ok(())
            })
            .await
            .context("Homebrew advisory review worker failed")??;
        }
        let targets = args
            .iter()
            .map(|argument| (*argument).to_owned())
            .collect::<Vec<_>>();
        crate::core::security::audit::record_operation("brew", &targets, "attempt")?;
        let brew_path = self.brew_executable();

        let mut cmd = tokio::process::Command::new(&brew_path);
        cmd.args(args);

        let status = cmd.status().await;
        if args.first().is_some_and(|argument| {
            matches!(*argument, "install" | "uninstall" | "upgrade" | "reinstall")
        }) {
            Self::invalidate_installed_cache();
        }
        let audit = crate::core::security::audit::record_operation(
            "brew",
            &targets,
            if status.as_ref().is_ok_and(std::process::ExitStatus::success) {
                "succeeded"
            } else {
                "failed"
            },
        );
        let status =
            status.with_context(|| format!("Failed to run Homebrew at {}", brew_path.display()))?;
        audit?;

        if status.success() {
            Ok(())
        } else {
            let safe_args = crate::cli::style::sanitize_terminal_text(&format!("{args:?}"));
            bail!("brew command failed: {safe_args}")
        }
    }

    fn executable_digest(path: &Path) -> Result<String> {
        use sha2::{Digest, Sha256};

        // Open with O_NONBLOCK on Unix before metadata inspection so a FIFO
        // cannot hang the review worker. Symlinks remain permitted because
        // Intel macOS installs `/usr/local/bin/brew` as a symlink.
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(nix::libc::O_NONBLOCK);
        }
        let mut file = options
            .open(path)
            .context("Cannot bind Homebrew executable for advisory review")?;
        anyhow::ensure!(
            file.metadata()?.is_file(),
            "Homebrew executable is not a regular file"
        );
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let read = file.read(&mut buf)?;
            if read == 0 {
                break;
            }
            total = total.saturating_add(read as u64);
            anyhow::ensure!(
                total <= MAX_EXECUTABLE_BYTES,
                "Homebrew executable exceeds review limit"
            );
            hasher.update(&buf[..read]);
        }
        Ok(hex::encode(hasher.finalize()))
    }
}

impl Default for HomebrewPackageManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PackageManager for HomebrewPackageManager {
    fn name(&self) -> &'static str {
        "brew"
    }

    fn search(
        &self,
        query: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        let query = query.to_string();
        Box::pin(async move {
            self.ensure_cache().await?;

            let cache = Arc::clone(&self.cache);
            let prefix = self.prefix.clone();
            let cellar = self.cellar.clone();
            tokio::task::spawn_blocking(move || {
                let guard = crate::core::sync::read_cache(&cache);
                let cache = guard.as_ref().context("Cache not loaded")?;
                let installed = match Self::installed_index_for(&prefix, &cellar) {
                    Ok(index) => Some(index),
                    Err(error) => {
                        tracing::warn!(
                            "Failed to read installed Homebrew inventory during search: {error:#}"
                        );
                        None
                    }
                };
                Ok(Self::fuzzy_search_with_installed(
                    cache,
                    &query,
                    installed.as_deref(),
                ))
            })
            .await
            .context("Homebrew search task failed")?
        })
    }

    fn package_index(&self) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        Box::pin(async move {
            self.ensure_cache().await?;
            let cache = crate::core::sync::read_cache(&self.cache);
            let cache = cache.as_ref().context("Cache not loaded")?;
            Ok(Self::packages_for_index(cache))
        })
    }

    fn install(
        &self,
        packages: &[String],
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        let packages = packages.to_vec();
        Box::pin(async move {
            if packages.is_empty() {
                return Ok(());
            }
            crate::core::security::validate_package_names(&packages)?;
            let kinds = self.resolve_package_kinds(&packages).await?;
            self.run_brew_batched("install", &packages, &kinds).await
        })
    }

    fn remove(&self, packages: &[String]) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        let packages = packages.to_vec();
        Box::pin(async move {
            if packages.is_empty() {
                return Ok(());
            }
            crate::core::security::validate_package_names(&packages)?;
            let kinds = self.resolve_removal_kinds(&packages).await?;
            self.run_brew_batched("uninstall", &packages, &kinds).await
        })
    }

    fn update(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move { self.run_brew(&["upgrade"]).await })
    }

    fn sync(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            // Sync from API instead of running brew update
            let cache = self.fetch_and_cache_formulas().await?;
            *crate::core::sync::write_cache(&self.cache) = Some(cache);
            Ok(())
        })
    }

    fn info(
        &self,
        package: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Package>>> + Send + '_>> {
        let package = package.to_string();
        Box::pin(async move {
            self.ensure_cache().await?;

            let (formula_entry, cask_entry) = {
                let cache = crate::core::sync::read_cache(&self.cache);
                let cache = cache.as_ref().context("Cache not loaded")?;
                (
                    cache
                        .formula_map
                        .get(&*package)
                        .map(|&idx| cache.catalog.formulas[idx].clone()),
                    cache
                        .cask_map
                        .get(&*package)
                        .map(|&idx| cache.catalog.casks[idx].clone()),
                )
            };

            let installed = if formula_entry.is_some() || cask_entry.is_some() {
                Some(self.installed_index_async().await?)
            } else {
                None
            };
            let formula_installed = formula_entry.as_ref().is_some_and(|formula| {
                installed
                    .as_ref()
                    .is_some_and(|index| index.contains(BrewKind::Formula, &formula.name))
            });
            let cask_installed = cask_entry.as_ref().is_some_and(|cask| {
                installed
                    .as_ref()
                    .is_some_and(|index| index.contains(BrewKind::Cask, &cask.token))
            });

            // Prefer an installed identity over an uninstalled same-name entry
            // of the other kind so a cask-only install is not shown as an installed formula.
            if let Some(formula) = formula_entry
                && (formula_installed || !cask_installed)
            {
                return Ok(Some(formula.to_package(formula_installed)));
            }

            if let Some(cask) = cask_entry {
                return Ok(Some(cask.to_package(cask_installed)));
            }

            Ok(None)
        })
    }

    fn list_installed(&self) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        Box::pin(async move {
            let packages = self.read_installed_packages().await?;

            Ok(packages
                .into_iter()
                .map(|p| Package {
                    name: p.name,
                    version: parse_version_or_zero(&p.version),
                    description: p.description,
                    source: PackageSource::Official,
                    installed: true,
                })
                .collect())
        })
    }

    fn security_inventory(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<super::types::SecurityPackage>>> + Send + '_>> {
        Box::pin(async move {
            // Older kegs remain installed. Keep exact revisions and cask build
            // suffixes without inferring tap provenance from a directory name.
            let mut seen = AHashSet::new();
            Ok(self
                .read_inventory(true)
                .await?
                .into_iter()
                .filter(|package| seen.insert((package.name.clone(), package.version.clone())))
                .map(|package| super::types::SecurityPackage {
                    origin: super::types::SecurityOrigin::Unknown,
                    name: package.name,
                    version: package.version,
                    advisory_source: None,
                    architecture: None,
                    description: package.description,
                    licenses: Vec::new(),
                })
                .collect())
        })
    }

    fn get_status(
        &self,
        _fast: bool,
    ) -> Pin<Box<dyn Future<Output = Result<(usize, usize, usize, usize)>> + Send + '_>> {
        Box::pin(async move {
            let (total, explicit, orphans) = self.inventory_counts().await?;
            let updates = self
                .list_updates()
                .await
                .context("Homebrew update count unavailable")?
                .len();

            Ok((total, explicit, orphans, updates))
        })
    }

    fn list_explicit(&self) -> Pin<Box<dyn Future<Output = Result<Vec<String>>> + Send + '_>> {
        Box::pin(async move {
            let packages = self.read_installed_packages().await?;

            Ok(packages
                .into_iter()
                .filter(|p| p.installed_on_request)
                .map(|p| p.name)
                .collect())
        })
    }

    fn list_updates(&self) -> Pin<Box<dyn Future<Output = Result<Vec<UpdateInfo>>> + Send + '_>> {
        Box::pin(async move {
            self.ensure_cache().await?;

            let installed = self.read_installed_packages().await?;
            let cache = crate::core::sync::read_cache(&self.cache);
            let cache = cache.as_ref().context("Cache not loaded")?;

            let mut updates = Vec::new();

            for pkg in installed {
                let available_version = match pkg.kind {
                    BrewKind::Formula => cache
                        .formula_map
                        .get(&pkg.name)
                        .and_then(|&idx| cache.catalog.formulas[idx].available_version()),
                    BrewKind::Cask => cache
                        .cask_map
                        .get(&pkg.name)
                        .and_then(|&idx| cache.catalog.casks[idx].version.as_deref())
                        .map(std::borrow::Cow::Borrowed),
                };
                if let Some(available_version) = available_version
                    && Self::compare_homebrew_versions(available_version.as_ref(), &pkg.version)
                        == Ordering::Greater
                {
                    updates.push(UpdateInfo {
                        architecture: None,
                        name: pkg.name,
                        old_version: pkg.version,
                        new_version: available_version.into_owned(),
                        repo: "homebrew".to_string(),
                    });
                }
            }

            Ok(updates)
        })
    }

    fn is_installed(
        &self,
        package: &str,
    ) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + '_>> {
        let package = package.to_string();
        Box::pin(async move { Ok(self.installed_index_async().await?.contains_any(&package)) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn upgrade_requires_advisory_admission_before_native_mutation() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir()?;
        if std::env::var_os("OMG_BREW_ADMISSION_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "package_managers::homebrew::tests::upgrade_requires_advisory_admission_before_native_mutation",
                    "--nocapture",
                ])
                .env("OMG_BREW_ADMISSION_CHILD", "1")
                .env("OMG_CONFIG_DIR", root.path().join("config"))
                .env("OMG_DATA_DIR", root.path().join("data"))
                .env("HOME", root.path())
                .env("XDG_CONFIG_HOME", root.path().join("config"))
                .env("XDG_DATA_HOME", root.path().join("data"))
                .env_remove("SUDO_USER")
                .env_remove("DOAS_USER")
                .stdin(std::process::Stdio::null())
                .output()?;
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"),
                "isolated upgrade admission failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }
        nix::unistd::setsid()?;
        std::fs::create_dir_all(root.path().join("bin"))?;
        let executable = root.path().join("bin/brew");
        let marker = root.path().join("mutation-started");
        std::fs::write(
            &executable,
            format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
        )?;
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))?;
        let manager = HomebrewPackageManager {
            prefix: root.path().to_owned(),
            cellar: root.path().join(CELLAR_DIR),
            cache: Arc::new(RwLock::new(None)),
            client: crate::core::http::download_client().clone(),
        };
        let error = manager
            .update()
            .await
            .expect_err("unreviewed native upgrade must be refused");
        assert!(
            format!("{error:#}").contains("SECURITY WARNING"),
            "{error:#}"
        );
        assert!(
            format!("{error:#}").contains("https://docs.brew.sh/Manpage"),
            "{error:#}"
        );
        for kind in [BrewKind::Formula, BrewKind::Cask] {
            let error = manager
                .run_brew_batched("install", &["fixture".into()], &[kind])
                .await
                .expect_err("unreviewed native install must be refused");
            assert!(
                format!("{error:#}").contains("SECURITY WARNING"),
                "{kind:?}: {error:#}"
            );
        }
        assert!(
            !marker.exists(),
            "native mutation ran before security consent"
        );
        Ok(())
    }

    #[test]
    fn installed_version_selection_uses_numeric_ordering() {
        let directory = tempfile::tempdir().unwrap();
        let older = directory.path().join("1.9");
        let newer = directory.path().join("1.10");

        let selected = HomebrewPackageManager::latest_installed_version(vec![
            ("1.9".to_string(), older),
            ("1.10".to_string(), newer.clone()),
        ])
        .unwrap();

        assert_eq!(selected.0, "1.10");
        assert_eq!(selected.1, newer);
    }

    #[tokio::test]
    async fn test_detect_prefix() {
        let prefix = HomebrewPackageManager::detect_prefix();
        assert!(
            prefix == std::path::Path::new(HOMEBREW_PREFIX_ARM)
                || prefix == std::path::Path::new(HOMEBREW_PREFIX_INTEL)
        );
    }

    #[test]
    fn prefix_selection_prefers_running_architecture_and_existing_brew() -> Result<()> {
        let root = tempfile::tempdir()?;
        let preferred = root.path().join("preferred");
        let alternate = root.path().join("alternate");
        std::fs::create_dir_all(preferred.join("bin"))?;
        std::fs::create_dir_all(alternate.join("bin"))?;

        // A fresh Homebrew install can have an executable before its first
        // formula creates a Cellar.
        std::fs::write(preferred.join("bin/brew"), b"brew")?;
        assert_eq!(
            HomebrewPackageManager::select_prefix(&preferred, &alternate),
            preferred
        );

        // A second architecture's Cellar cannot override the executable for
        // the architecture of the running OMG binary.
        std::fs::create_dir_all(alternate.join(CELLAR_DIR))?;
        std::fs::write(alternate.join("bin/brew"), b"brew")?;
        assert_eq!(
            HomebrewPackageManager::select_prefix(&preferred, &alternate),
            preferred
        );

        std::fs::remove_file(preferred.join("bin/brew"))?;
        assert_eq!(
            HomebrewPackageManager::select_prefix(&preferred, &alternate),
            alternate
        );
        Ok(())
    }

    #[tokio::test]
    async fn prefix_cellar_is_the_inventory_the_backend_reads() -> Result<()> {
        let root = tempfile::tempdir()?;
        let prefix = root.path().join("prefix");
        let prefix_cellar = prefix.join(CELLAR_DIR);
        assert_eq!(
            HomebrewPackageManager::select_cellar(&prefix),
            prefix_cellar,
            "the prefix Cellar is selected before any formula is installed"
        );
        std::fs::create_dir_all(prefix_cellar.join("wget/1.0"))?;

        let selected = HomebrewPackageManager::select_cellar(&prefix);
        assert_eq!(selected, prefix_cellar);
        let manager = HomebrewPackageManager {
            prefix: prefix.clone(),
            cellar: selected,
            cache: Arc::new(RwLock::new(None)),
            client: crate::core::http::download_client().clone(),
        };
        let installed = manager.read_installed_packages().await?;
        assert_eq!(installed.len(), 1);
        assert_eq!(installed[0].name, "wget");
        assert_eq!(installed[0].version, "1.0");

        // An Intel-style Homebrew git checkout at `<prefix>/Homebrew` is a
        // source tree, not a bottle location. `brew --cellar` still reports
        // `$HOMEBREW_PREFIX/Cellar`, so the backend must keep reading the
        // prefix even when a repository Cellar exists alongside it.
        let repository_cellar = prefix.join("Homebrew").join(CELLAR_DIR);
        std::fs::create_dir_all(repository_cellar.join("curl/2.0"))?;
        assert_eq!(
            HomebrewPackageManager::select_cellar(&prefix),
            prefix_cellar,
            "the prefix Cellar stays selected even when a repository Cellar exists"
        );
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn binary_cache_uses_homebrew_namespace() -> Result<()> {
        let dir = tempfile::tempdir()?;
        temp_env::with_var("OMG_CACHE_DIR", Some(dir.path()), || {
            let path = HomebrewPackageManager::binary_cache_path();
            if !crate::core::is_root() {
                assert_eq!(path, dir.path().join("homebrew").join(BINARY_CACHE_FILE));
            } else {
                assert!(path.ends_with(Path::new("homebrew").join(BINARY_CACHE_FILE)));
            }
        });
        Ok(())
    }

    #[tokio::test]
    #[ignore = "Requires network access"]
    async fn test_search() -> Result<()> {
        let results = HomebrewPackageManager::new().search("wget").await?;
        assert!(results.iter().any(|package| package.name == "wget"));
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn current_homebrew_jws_cache_is_loaded() -> Result<()> {
        let cache_root = tempfile::tempdir()?;
        let api_dir = cache_root.path().join("api");
        std::fs::create_dir_all(&api_dir)?;
        let formula_payload = serde_json::Value::Array(
            (0..MIN_EXPECTED_FORMULAS)
                .map(|index| {
                    serde_json::json!({
                        "name": if index == 0 { "wget".to_string() } else { format!("formula-{index}") },
                        "versions": {"stable": "1.0"}
                    })
                })
                .collect(),
        );
        let cask_payload = serde_json::Value::Array(
            (0..MIN_EXPECTED_CASKS)
                .map(|index| {
                    serde_json::json!({
                        "token": if index == 0 { "firefox".to_string() } else { format!("cask-{index}") },
                        "version": "1.0"
                    })
                })
                .collect(),
        );
        for (name, payload) in [
            (FORMULA_CACHE_FILE, formula_payload),
            (CASK_CACHE_FILE, cask_payload),
        ] {
            std::fs::write(
                api_dir.join(name),
                serde_json::json!({
                    "payload": payload.to_string(),
                    "signatures": [{"header": {"kid": "homebrew-1"}}]
                })
                .to_string(),
            )?;
        }

        temp_env::with_var("HOMEBREW_CACHE", Some(cache_root.path()), || {
            let manager = HomebrewPackageManager::new();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let cache = runtime
                .block_on(manager.load_from_homebrew_cache())?
                .context("expected current Homebrew API cache")?;

            assert_eq!(cache.catalog.formulas.len(), MIN_EXPECTED_FORMULAS);
            assert_eq!(cache.catalog.casks.len(), MIN_EXPECTED_CASKS);
            assert!(cache.formula_map.contains_key("wget"));
            assert!(cache.cask_map.contains_key("firefox"));

            std::fs::write(
                api_dir.join(FORMULA_CACHE_FILE),
                serde_json::json!({
                    "payload": "[{\"name\":\"wget\",\"versions\":{\"stable\":\"1.0\"}}]"
                })
                .to_string(),
            )?;
            assert!(
                runtime
                    .block_on(manager.load_from_homebrew_cache())
                    .is_err(),
                "a partial native cache must not become the OMG package index"
            );
            Ok(())
        })
    }

    #[test]
    fn repeated_catalog_entries_do_not_fake_completeness() {
        let repeated = serde_json::json!({
            "name": "wget",
            "versions": {"stable": "1.0"}
        });
        let catalog = vec![repeated; MIN_EXPECTED_FORMULAS];
        let body = serde_json::to_vec(&catalog).expect("catalog fixture");
        assert!(validate_homebrew_index(HomebrewIndexKind::Formula, &body).is_err());
    }

    #[test]
    fn package_index_includes_every_formula_and_cask() {
        let cache = HomebrewPackageManager::build_cache(
            vec![FormulaInfo {
                name: "wget".to_string(),
                desc: "Internet file retriever".to_string(),
                versions: FormulaVersions {
                    stable: Some("1.0".to_string()),
                },
                revision: 0,
            }],
            vec![CaskInfo {
                token: "firefox".to_string(),
                desc: None,
                version: Some("146.0".to_string()),
            }],
        );

        let packages = HomebrewPackageManager::packages_for_index(&cache);

        assert_eq!(packages.len(), 2);
        assert_eq!(packages[0].name, "wget");
        assert_eq!(packages[1].name, "firefox");
        assert_eq!(packages[1].description, "");
    }

    #[tokio::test]
    async fn completion_catalog_includes_names_past_search_limit() -> Result<()> {
        let formulas = (0..60)
            .map(|index| FormulaInfo {
                name: format!("formula-{index:02}"),
                desc: String::new(),
                versions: FormulaVersions {
                    stable: Some("1.0".to_string()),
                },
                revision: 0,
            })
            .collect();
        let cache = HomebrewPackageManager::build_cache(
            formulas,
            vec![CaskInfo {
                token: "deep-cask".to_string(),
                desc: None,
                version: Some("1.0".to_string()),
            }],
        );
        let manager = HomebrewPackageManager::new();
        *crate::core::sync::write_cache(&manager.cache) = Some(cache);

        assert_eq!(manager.search("").await?.len(), 50);
        let names: Vec<_> = manager
            .package_index()
            .await?
            .into_iter()
            .map(|package| package.name)
            .collect();
        assert_eq!(names.len(), 61);
        assert!(names.iter().any(|name| name == "formula-59"));
        assert!(names.iter().any(|name| name == "deep-cask"));
        let matches =
            crate::core::completion::CompletionEngine::new().fuzzy_match("formula-59", names);
        assert!(matches.iter().any(|name| name == "formula-59"));
        Ok(())
    }

    #[test]
    fn formula_search_uses_local_cellar_for_installed_state() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cellar = root.path().join(CELLAR_DIR);
        std::fs::create_dir_all(cellar.join("wget").join("1.0"))?;
        let manager = HomebrewPackageManager {
            prefix: root.path().to_path_buf(),
            cellar,
            cache: Arc::new(RwLock::new(None)),
            client: crate::core::http::download_client().clone(),
        };
        let cache = HomebrewPackageManager::build_cache(
            vec![FormulaInfo {
                name: "wget".to_string(),
                desc: "Internet file retriever".to_string(),
                versions: FormulaVersions {
                    stable: Some("1.0".to_string()),
                },
                revision: 0,
            }],
            Vec::new(),
        );

        let packages = manager.fuzzy_search(&cache, "wget");

        assert_eq!(packages.len(), 1);
        assert!(packages[0].installed);
        Ok(())
    }

    #[tokio::test]
    async fn updates_compare_each_installed_kind_with_its_own_catalog() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cellar = root.path().join(CELLAR_DIR);
        fs::create_dir_all(cellar.join("shared").join("9.0")).await?;
        fs::create_dir_all(root.path().join(CASKROOM_DIR).join("shared").join("1.0")).await?;
        let formula = serde_json::from_value(serde_json::json!({
            "name": "shared", "versions": { "stable": "9.0" }, "desc": "CLI"
        }))?;
        let cask = serde_json::from_value(serde_json::json!({
            "token": "shared", "version": "2.0", "desc": "GUI"
        }))?;
        let manager = HomebrewPackageManager {
            prefix: root.path().to_path_buf(),
            cellar,
            cache: Arc::new(RwLock::new(Some(HomebrewPackageManager::build_cache(
                vec![formula],
                vec![cask],
            )))),
            client: crate::core::http::download_client().clone(),
        };

        let installed = manager.read_installed_packages().await?;
        assert_eq!(installed.len(), 2);
        for package in installed {
            let expected = match package.kind {
                BrewKind::Formula => "CLI",
                BrewKind::Cask => "GUI",
            };
            assert_eq!(package.description, expected);
        }
        let updates = manager.list_updates().await?;
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].name, "shared");
        assert_eq!(updates[0].old_version, "1.0");
        assert_eq!(updates[0].new_version, "2.0");
        assert_eq!(manager.get_status(false).await?.3, 1);
        Ok(())
    }

    #[tokio::test]
    async fn security_inventory_keeps_older_kegs_and_opaque_versions() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cellar = root.path().join(CELLAR_DIR);
        fs::create_dir_all(cellar.join("shared/1.2_3")).await?;
        fs::create_dir_all(cellar.join("shared/1.2_4")).await?;
        fs::create_dir_all(root.path().join(CASKROOM_DIR).join("shared/1.2_3")).await?;
        fs::create_dir_all(root.path().join(CASKROOM_DIR).join("shared/2.0,123")).await?;
        let manager = HomebrewPackageManager {
            prefix: root.path().to_owned(),
            cellar,
            cache: Arc::new(RwLock::new(None)),
            client: crate::core::http::download_client().clone(),
        };
        assert_eq!(manager.list_installed().await?.len(), 2);
        let inventory = manager.security_inventory().await?;
        let mut versions = Vec::new();
        for package in inventory {
            assert_eq!(package.name, "shared");
            assert_eq!(
                package.origin,
                crate::package_managers::types::SecurityOrigin::Unknown
            );
            versions.push(package.version);
        }
        versions.sort_unstable();
        assert_eq!(versions, ["1.2_3", "1.2_4", "2.0,123"]);
        Ok(())
    }

    #[tokio::test]
    async fn unreadable_receipts_preserve_both_installed_kinds() -> Result<()> {
        let root = tempfile::tempdir()?;
        for directory in [CELLAR_DIR, CASKROOM_DIR] {
            fs::create_dir_all(
                root.path()
                    .join(directory)
                    .join("shared/1")
                    .join(INSTALL_RECEIPT),
            )
            .await?;
        }
        let manager = HomebrewPackageManager {
            prefix: root.path().to_path_buf(),
            cellar: root.path().join(CELLAR_DIR),
            cache: Arc::new(RwLock::new(None)),
            client: crate::core::http::download_client().clone(),
        };
        assert_eq!(manager.inventory_counts().await?, (2, 0, 0));
        assert_eq!(manager.list_installed().await?.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn installed_casks_are_included_and_numerically_sorted() -> Result<()> {
        let root = tempfile::tempdir()?;
        let caskroom = root.path().join(CASKROOM_DIR);
        let cask_dir = caskroom.join("example");
        fs::create_dir_all(cask_dir.join("1.9")).await?;
        fs::write(caskroom.join("interrupted-install"), b"not a directory").await?;
        let newest = cask_dir.join("1.10");
        fs::create_dir_all(&newest).await?;
        fs::write(
            newest.join(INSTALL_RECEIPT),
            r#"{"installed_on_request":true}"#,
        )
        .await?;
        let manager = HomebrewPackageManager {
            prefix: root.path().to_path_buf(),
            cellar: root.path().join(CELLAR_DIR),
            cache: Arc::new(RwLock::new(None)),
            client: crate::core::http::download_client().clone(),
        };

        let packages = manager.read_installed_packages().await?;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "example");
        assert_eq!(packages[0].version, "1.10");
        assert!(packages[0].installed_on_request);
        Ok(())
    }

    #[tokio::test]
    async fn status_distinguishes_unavailable_updates_from_zero() -> Result<()> {
        const CHILD: &str = "OMG_BREW_STATUS_TEST_CHILD";
        let root = tempfile::tempdir()?;
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "package_managers::homebrew::tests::status_distinguishes_unavailable_updates_from_zero",
                ])
                .env(CHILD, "1")
                .env("HOME", root.path())
                .env("XDG_CACHE_HOME", root.path())
                .env("HOMEBREW_CACHE", root.path())
                .output()?;
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"),
                "isolated status test failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }

        struct Offline;
        impl reqwest::dns::Resolve for Offline {
            fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
                Box::pin(async { Err(std::io::Error::other("fixture DNS unavailable").into()) })
            }
        }

        let manager = HomebrewPackageManager {
            prefix: root.path().to_path_buf(),
            cellar: root.path().join(CELLAR_DIR),
            cache: Arc::new(RwLock::new(None)),
            client: reqwest::Client::builder()
                .no_proxy()
                .dns_resolver(Arc::new(Offline))
                .build()?,
        };

        assert_eq!(manager.inventory_counts().await?, (0, 0, 0));
        let error = manager
            .get_status(false)
            .await
            .expect_err("an unavailable update query must not report a successful count");
        assert_eq!(error.to_string(), "Homebrew update count unavailable");
        assert!(format!("{error:#}").contains("fixture DNS unavailable"));

        *crate::core::sync::write_cache(&manager.cache) =
            Some(HomebrewPackageManager::build_cache(Vec::new(), Vec::new()));
        assert_eq!(manager.get_status(false).await?, (0, 0, 0, 0));
        Ok(())
    }

    #[test]
    fn installed_cache_expires_even_when_root_mtimes_match() {
        let prefix = Path::new("brew");
        let cellar = prefix.join(CELLAR_DIR);
        let mtimes = (Some(SystemTime::now()), None);
        let mut cache = InstalledCache {
            packages: Arc::new(InstalledIndex::default()),
            prefix: prefix.to_owned(),
            cellar: cellar.clone(),
            mtimes,
            last_refreshed: Some(Instant::now()),
        };

        assert!(cache.matches(prefix, &cellar, mtimes));
        assert!(!cache.matches(prefix, &cellar, (None, None)));
        assert!(!cache.matches(Path::new("other"), &cellar, mtimes));
        assert!(!cache.matches(prefix, Path::new("other"), mtimes));
        cache.last_refreshed =
            Some(Instant::now() - std::time::Duration::from_secs(INSTALLED_CACHE_TTL_SECS));
        assert!(!cache.matches(prefix, &cellar, mtimes));
    }

    #[tokio::test]
    async fn malformed_cellar_entry_does_not_hide_valid_formulas() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cellar = root.path().join(CELLAR_DIR);
        fs::create_dir_all(cellar.join("empty-formula")).await?;
        fs::create_dir_all(root.path().join(CASKROOM_DIR).join("stale/.metadata")).await?;
        fs::create_dir_all(root.path().join(CASKROOM_DIR).join("empty-formula/1")).await?;
        let valid_formula = cellar.join("valid-formula");
        fs::create_dir_all(valid_formula.join("1.0")).await?;
        fs::write(
            valid_formula.join("1.0").join(INSTALL_RECEIPT),
            br#"{"installed_on_request":true,"runtime_dependencies":[{}]}"#,
        )
        .await?;
        fs::write(cellar.join("stray"), b"not a formula").await?;
        fs::write(valid_formula.join("9.9"), b"stray file").await?;
        let manager = HomebrewPackageManager {
            prefix: root.path().to_path_buf(),
            cellar,
            cache: Arc::new(RwLock::new(None)),
            client: crate::core::http::download_client().clone(),
        };

        let packages = manager.read_installed_packages().await?;
        assert_eq!(packages.len(), 2);
        assert_eq!(packages[0].name, "valid-formula");
        assert!(packages[0].installed_on_request);
        assert!(!manager.is_installed_fast("stray")?);
        assert!(!manager.is_installed_fast("stale")?);
        assert!(
            !manager
                .installed_index_fast()?
                .contains(BrewKind::Formula, "empty-formula")
        );
        assert_eq!(
            manager
                .resolve_removal_kinds(&["empty-formula".into()])
                .await?,
            [BrewKind::Cask]
        );
        Ok(())
    }

    #[test]
    fn homebrew_versions_compare_numeric_components() {
        assert_eq!(
            HomebrewPackageManager::compare_homebrew_versions("1.10", "1.9"),
            Ordering::Greater
        );
        assert_eq!(
            HomebrewPackageManager::compare_homebrew_versions("2.0", "10.0"),
            Ordering::Less
        );
        assert_eq!(
            HomebrewPackageManager::compare_homebrew_versions("1.2_1", "1.2"),
            Ordering::Greater
        );
    }

    #[test]
    fn is_installed_fast_returns_result_for_unknown_package() -> Result<()> {
        let pm = HomebrewPackageManager::new();
        assert!(!pm.is_installed_fast("this-package-definitely-does-not-exist-12345")?);
        Ok(())
    }

    #[test]
    fn cask_with_null_desc_parses_like_the_live_api() -> Result<()> {
        // The live cask API ships an explicit `"desc": null` for ~2,600 casks;
        // `#[serde(default)]` alone does not accept null.
        let cask: CaskInfo = serde_json::from_str(
            r#"{"token":"example","full_token":"example","desc":null,"homepage":"https://example.com","version":"1.0"}"#,
        )?;
        assert_eq!(cask.token, "example");
        assert_eq!(cask.desc, None);
        Ok(())
    }

    #[test]
    fn cask_with_string_desc_parses_like_the_live_api() -> Result<()> {
        let cask: CaskInfo = serde_json::from_str(
            r#"{"token":"example","full_token":"example","desc":"Graphical app","homepage":"https://example.com","version":"1.0"}"#,
        )?;
        assert_eq!(cask.desc.as_deref(), Some("Graphical app"));
        Ok(())
    }

    #[test]
    fn cask_desc_renders_as_empty_for_null_and_verbatim_for_strings() -> Result<()> {
        let root = tempfile::tempdir()?;
        let manager = HomebrewPackageManager {
            prefix: root.path().to_path_buf(),
            cellar: root.path().join(CELLAR_DIR),
            cache: Arc::new(RwLock::new(None)),
            client: crate::core::http::download_client().clone(),
        };
        let cache = HomebrewPackageManager::build_cache(
            Vec::new(),
            vec![
                CaskInfo {
                    token: "null-desc".to_string(),
                    desc: None,
                    version: Some("1.0".to_string()),
                },
                CaskInfo {
                    token: "string-desc".to_string(),
                    desc: Some("Graphical app".to_string()),
                    version: Some("1.0".to_string()),
                },
            ],
        );

        let packages = manager.fuzzy_search(&cache, "desc");

        assert_eq!(packages.len(), 2);
        let by_name = |name: &str| {
            packages
                .iter()
                .find(|package| package.name == name)
                .unwrap_or_else(|| panic!("missing package {name}"))
        };
        assert_eq!(by_name("string-desc").description, "Graphical app");
        assert_eq!(by_name("null-desc").description, "");
        Ok(())
    }

    #[test]
    fn classify_packages_resolves_kind_per_name() -> Result<()> {
        let formula_map = HashMap::from([("wget".to_string(), 0usize)]);
        let cask_map = HashMap::from([("firefox".to_string(), 0usize)]);
        let kinds = classify_packages(
            &formula_map,
            &cask_map,
            &["wget".to_string(), "firefox".to_string()],
        )?;
        assert_eq!(kinds, vec![BrewKind::Formula, BrewKind::Cask]);
        Ok(())
    }

    #[test]
    fn classify_packages_resolves_ambiguous_names_to_formula_kind() {
        let formula_map = HashMap::from([("both".to_string(), 0usize)]);
        let cask_map = HashMap::from([("both".to_string(), 0usize)]);
        let kinds = classify_packages(&formula_map, &cask_map, &["both".to_string()]).unwrap();
        assert_eq!(kinds, vec![BrewKind::Formula]);
    }

    #[test]
    fn classify_packages_fails_explicitly_for_unknown_names() {
        let formula_map = HashMap::from([("wget".to_string(), 0usize)]);
        let cask_map = HashMap::from([("firefox".to_string(), 0usize)]);
        let error = classify_packages(&formula_map, &cask_map, &["unknown".to_string()])
            .expect_err("unknown names must not silently default to a kind");
        assert!(error.to_string().contains("unknown"));
    }

    #[test]
    fn brew_kind_flags_match_the_brew_cli() {
        assert_eq!(BrewKind::Formula.flag(), "--formula");
        assert_eq!(BrewKind::Cask.flag(), "--cask");
    }

    #[test]
    fn brew_batched_args_includes_end_of_options_delimiter() {
        assert_eq!(
            HomebrewPackageManager::brew_batched_args("install", BrewKind::Formula, &["wget"]),
            ["install", "--formula", "--", "wget"]
        );
        assert_eq!(
            HomebrewPackageManager::brew_batched_args(
                "uninstall",
                BrewKind::Cask,
                &["firefox", "vlc"]
            ),
            ["uninstall", "--cask", "--", "firefox", "vlc"]
        );
    }

    #[test]
    fn executable_digest_streams_regular_file_and_rejects_directories() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let script = dir.path().join("brew");
        std::fs::write(&script, b"#!/bin/sh\necho ok\n")?;
        let digest = HomebrewPackageManager::executable_digest(&script)?;
        assert_eq!(digest.len(), 64);
        assert!(HomebrewPackageManager::executable_digest(dir.path()).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn async_info_and_is_installed_resolve_formula_and_cask_off_executor() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cellar = root.path().join(CELLAR_DIR);
        fs::create_dir_all(cellar.join("ripgrep/14.1.0")).await?;
        fs::create_dir_all(root.path().join(CASKROOM_DIR).join("shared/2.0")).await?;

        let mut cache = HomebrewPackageManager::build_cache(
            vec![
                FormulaInfo {
                    name: "ripgrep".to_string(),
                    desc: "Line-oriented search tool".to_string(),
                    versions: FormulaVersions {
                        stable: Some("14.1.0".to_string()),
                    },
                    revision: 0,
                },
                FormulaInfo {
                    name: "shared".to_string(),
                    desc: "Formula variant".to_string(),
                    versions: FormulaVersions {
                        stable: Some("1.0".to_string()),
                    },
                    revision: 0,
                },
            ],
            vec![CaskInfo {
                token: "shared".to_string(),
                desc: Some("Cask variant".to_string()),
                version: Some("2.0".to_string()),
            }],
        );
        cache.disk_mtime = HomebrewPackageManager::binary_cache_mtime().await;
        let manager = HomebrewPackageManager {
            prefix: root.path().to_path_buf(),
            cellar,
            cache: Arc::new(RwLock::new(Some(cache))),
            client: crate::core::http::download_client().clone(),
        };

        assert!(manager.is_installed("ripgrep").await?);
        assert!(manager.is_installed("shared").await?);
        assert!(!manager.is_installed("absent").await?);

        let shared_info = manager
            .info("shared")
            .await?
            .context("shared must resolve")?;
        assert_eq!(shared_info.description, "Cask variant");
        assert!(shared_info.installed);
        assert!(manager.info("absent").await?.is_none());
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn binary_cache_round_trips_lean_catalog_via_omg_cache_dir() -> Result<()> {
        if crate::core::is_root() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let formulas = (0..MIN_EXPECTED_FORMULAS)
            .map(|i| FormulaInfo {
                name: format!("formula-{i}"),
                desc: "desc".to_string(),
                versions: FormulaVersions {
                    stable: Some("1.0".to_string()),
                },
                revision: u32::from(i == 0),
            })
            .collect();
        let casks = (0..MIN_EXPECTED_CASKS)
            .map(|i| CaskInfo {
                token: format!("cask-{i}"),
                desc: None,
                version: Some("1.0".to_string()),
            })
            .collect();
        let cache = HomebrewPackageManager::build_cache(formulas, casks);

        temp_env::with_var("OMG_CACHE_DIR", Some(dir.path()), || -> Result<()> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let manager = HomebrewPackageManager::new();
            rt.block_on(manager.save_cache_to_disk(&cache))?;
            let loaded = rt
                .block_on(manager.load_cache_from_disk())?
                .context("saved binary cache must reload")?;
            assert_eq!(loaded.catalog.formulas.len(), MIN_EXPECTED_FORMULAS);
            assert_eq!(loaded.catalog.formulas[0].revision, 1);
            assert_eq!(loaded.catalog.casks.len(), MIN_EXPECTED_CASKS);
            assert!(loaded.disk_mtime.is_some());
            Ok(())
        })
    }

    #[tokio::test]
    async fn list_updates_detects_formula_revision_security_rebuilds() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cellar = root.path().join(CELLAR_DIR);
        fs::create_dir_all(cellar.join("openssl@3").join("3.4.0")).await?;
        fs::create_dir_all(cellar.join("curl").join("8.10.0_1")).await?;
        fs::create_dir_all(cellar.join("git").join("2.47.0_2")).await?;
        fs::create_dir_all(cellar.join("jq").join("1.7.1")).await?;

        let formulas: Vec<FormulaInfo> = serde_json::from_value(serde_json::json!([
            { "name": "openssl@3", "versions": { "stable": "3.4.0" }, "revision": 1 },
            { "name": "curl", "versions": { "stable": "8.10.0" }, "revision": 2 },
            { "name": "git", "versions": { "stable": "2.47.0" }, "revision": 2 },
            { "name": "jq", "versions": { "stable": "1.7.1" } }
        ]))?;
        assert_eq!(formulas[0].available_version().as_deref(), Some("3.4.0_1"));
        assert_eq!(formulas[3].revision, 0);
        assert_eq!(formulas[3].available_version().as_deref(), Some("1.7.1"));
        assert_eq!(formulas[0].to_package(true).version.to_string(), "3.4.0_1");
        assert_eq!(formulas[3].to_package(true).version.to_string(), "1.7.1");

        let mut cache = HomebrewPackageManager::build_cache(formulas, Vec::new());
        cache.disk_mtime = HomebrewPackageManager::binary_cache_mtime().await;
        let manager = HomebrewPackageManager {
            prefix: root.path().to_path_buf(),
            cellar,
            cache: Arc::new(RwLock::new(Some(cache))),
            client: crate::core::http::download_client().clone(),
        };

        let mut updates = manager.list_updates().await?;
        updates.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(updates.len(), 2);
        assert_eq!(
            (
                updates[0].name.as_str(),
                updates[0].old_version.as_str(),
                updates[0].new_version.as_str()
            ),
            ("curl", "8.10.0_1", "8.10.0_2")
        );
        assert_eq!(
            (
                updates[1].name.as_str(),
                updates[1].old_version.as_str(),
                updates[1].new_version.as_str()
            ),
            ("openssl@3", "3.4.0", "3.4.0_1")
        );
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn load_from_homebrew_cache_rejects_symlinks_and_skips_stale_or_missing_files() -> Result<()> {
        let cache_root = tempfile::tempdir()?;
        let api_dir = cache_root.path().join("api");
        std::fs::create_dir_all(&api_dir)?;

        temp_env::with_var(
            "HOMEBREW_CACHE",
            Some(cache_root.path()),
            || -> Result<()> {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let manager = HomebrewPackageManager::new();

                // Missing cache files return Ok(None).
                assert!(rt.block_on(manager.load_from_homebrew_cache())?.is_none());

                // Stale cache files return Ok(None) via opened-fd mtime check.
                let formula_path = api_dir.join(FORMULA_CACHE_FILE);
                let cask_path = api_dir.join(CASK_CACHE_FILE);
                std::fs::write(&formula_path, br#"{"payload":"[]"}"#)?;
                std::fs::write(&cask_path, br#"{"payload":"[]"}"#)?;
                let stale = SystemTime::now()
                    - std::time::Duration::from_secs(HOMEBREW_CACHE_TTL_SECS + 60);
                std::fs::File::options()
                    .write(true)
                    .open(&formula_path)?
                    .set_modified(stale)?;
                assert!(rt.block_on(manager.load_from_homebrew_cache())?.is_none());

                // Invalid UTF-8 fails cleanly.
                std::fs::write(&formula_path, [0xff, 0xfe])?;
                let utf8_err = rt
                    .block_on(manager.load_from_homebrew_cache())
                    .expect_err("non-UTF-8 cache file must fail");
                assert!(utf8_err.to_string().contains("not valid UTF-8"));

                // Symlinks are rejected atomically at open (no stat-then-open TOCTOU).
                #[cfg(unix)]
                {
                    let real = cache_root.path().join("real-formula.json");
                    std::fs::write(&real, br#"{"payload":"[]"}"#)?;
                    std::fs::remove_file(&formula_path)?;
                    std::os::unix::fs::symlink(&real, &formula_path)?;
                    assert!(
                        rt.block_on(manager.load_from_homebrew_cache()).is_err(),
                        "symlinked Homebrew cache file must be rejected"
                    );
                }
                Ok(())
            },
        )
    }
}
