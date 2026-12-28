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

use std::future::Future;
use std::pin::Pin;

use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use crate::cli::modern_ui::OutputMode;
use crate::cli::style::sanitize_terminal_diagnostic;
use crate::core::{Package, PackageSource, is_root};
use crate::package_managers::PackageManager;
use crate::package_managers::types::{PackageStatus, UpdateInfo, rpm_version};

use rusqlite::{Connection, OpenFlags};
use zerocopy::{FromBytes, Immutable, KnownLayout, big_endian::U32};

mod catalog;
pub(super) mod rpm;

const DNF_HISTORY_DATABASE: &str = "transaction_history.sqlite";

#[cfg(all(test, unix))]
pub(crate) use tests::search_parity_data;

/// RPM tag constants for parsing header entries
#[cfg(feature = "fedora")]
mod rpm_tags {
    pub const NAME: u32 = 1000;
    pub const VERSION: u32 = 1001;
    pub const RELEASE: u32 = 1002;
    pub const EPOCH: u32 = 1003;
    pub const SUMMARY: u32 = 1004;
    pub const ARCH: u32 = 1022;
}

#[derive(Debug, Default, PartialEq, Eq)]
struct IdentityTags<'a> {
    name: Option<&'a [u8]>,
    version: Option<&'a [u8]>,
    release: Option<&'a [u8]>,
    epoch: Option<&'a [u8]>,
    summary: Option<&'a [u8]>,
    arch: Option<&'a [u8]>,
}

// RPM header data types (librpm numbering): 1=CHAR 2=INT8 3=INT16 4=INT32
// 5=INT64 6=STRING 7=BIN 8=STRING_ARRAY 9=I18NSTRING. The parser matches on
// these numerals directly; see parse_rpm_header for the invariant table.

/// DNF Package Manager implementation
pub struct DnfPackageManager {
    rpm_database: RpmDatabaseSource,
    /// Complete RPM inventory bound to database/WAL identity and SQLite commits.
    /// Install reasons belong to DNF's separate state and are queried on demand.
    installed_cache: Arc<RwLock<Option<InstalledSnapshot>>>,
}

const RPM_MACRO_FILES: &[&str] = &[
    "/etc/rpmrc",
    "/usr/lib/rpm/rpmrc",
    "/usr/lib/rpm/macros",
    "/usr/lib/rpm/redhat/macros",
];
const RPM_MACRO_DIRS: &[&str] = &["/etc/rpm", "/usr/lib/rpm/macros.d"];

type RpmMacroStamp = BTreeMap<PathBuf, FileIdentity>;

#[derive(Debug, Clone)]
struct CachedRpmSqlitePath {
    stamp: RpmMacroStamp,
    path: Option<PathBuf>,
}

#[derive(Clone)]
enum RpmDatabaseSource {
    System(Arc<Mutex<Option<CachedRpmSqlitePath>>>),
    #[cfg(test)]
    Fixture(PathBuf),
}

impl RpmDatabaseSource {
    fn system() -> Self {
        Self::System(Arc::new(Mutex::new(None)))
    }

    fn sqlite_path(&self) -> Result<Option<PathBuf>> {
        match self {
            Self::System(cache) => {
                Self::resolve_with_cache(cache, RPM_MACRO_FILES, RPM_MACRO_DIRS, || {
                    let output = DnfPackageManager::rpm_query(
                        ["--eval", "%{_db_backend}\t%{_dbpath}"],
                        std::time::Duration::from_secs(2),
                    )
                    .context("Could not read RPM database configuration")?;
                    Self::parse(&output)
                })
            }
            #[cfg(test)]
            Self::Fixture(path) => Ok(Some(path.clone())),
        }
    }

    fn snapshot_macro_stamps(
        watch_files: &[impl AsRef<Path>],
        watch_dirs: &[impl AsRef<Path>],
    ) -> Option<RpmMacroStamp> {
        let mut stamps = RpmMacroStamp::new();
        for path in watch_files {
            let path = path.as_ref();
            match std::fs::metadata(path) {
                Ok(metadata) => {
                    stamps.insert(path.to_path_buf(), FileIdentity::from_metadata(&metadata));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) => {}
                Err(_) => return None,
            }
        }
        for dir in watch_dirs {
            let dir = dir.as_ref();
            match std::fs::metadata(dir) {
                Ok(metadata) => {
                    stamps.insert(dir.to_path_buf(), FileIdentity::from_metadata(&metadata));
                    if metadata.is_dir() {
                        let entries = std::fs::read_dir(dir).ok()?;
                        for entry in entries {
                            let child = entry.ok()?.path();
                            match std::fs::metadata(&child) {
                                Ok(child_meta) => {
                                    stamps.insert(child, FileIdentity::from_metadata(&child_meta));
                                }
                                Err(error)
                                    if matches!(
                                        error.kind(),
                                        std::io::ErrorKind::NotFound
                                            | std::io::ErrorKind::NotADirectory
                                    ) => {}
                                Err(_) => return None,
                            }
                        }
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) => {}
                Err(_) => return None,
            }
        }
        Some(stamps)
    }

    fn resolve_with_cache(
        cache: &Mutex<Option<CachedRpmSqlitePath>>,
        watch_files: &[impl AsRef<Path>],
        watch_dirs: &[impl AsRef<Path>],
        probe: impl FnOnce() -> Result<Option<PathBuf>>,
    ) -> Result<Option<PathBuf>> {
        // Snapshot RPM macro configuration before probing so concurrent edits
        // invalidate the cache on the next observation without spawning rpm
        // on every cached read or daemon poll.
        let stamp = Self::snapshot_macro_stamps(watch_files, watch_dirs);
        if let Some(stamp) = &stamp {
            let guard = cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cached) = guard.as_ref()
                && cached.stamp == *stamp
                && cached.path.as_ref().is_none_or(|path| path.exists())
            {
                return Ok(cached.path.clone());
            }
        }
        let resolved = probe()?;
        if let Some(stamp) = stamp {
            let mut guard = cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(CachedRpmSqlitePath {
                stamp,
                path: resolved.clone(),
            });
        }
        Ok(resolved)
    }

    fn parse(output: &[u8]) -> Result<Option<PathBuf>> {
        let (backend, directory) = std::str::from_utf8(output)
            .context("RPM database configuration is not UTF-8")?
            .trim_end_matches('\n')
            .split_once('\t')
            .context("RPM database configuration must specify backend and path")?;
        if backend != "sqlite" {
            return Ok(None);
        }
        let path = Path::new(directory);
        anyhow::ensure!(
            path.is_absolute() && !directory.chars().any(char::is_control),
            "RPM database path must be an absolute path without control characters"
        );
        Ok(Some(path.join("rpmdb.sqlite")))
    }
}

#[derive(Debug)]
struct InstalledSnapshot {
    observation: RpmDatabaseObservation,
    packages: Arc<Vec<InstalledPackage>>,
}

type FileIdentity = crate::package_managers::types::FileStamp;

fn read_rpm_file_identity(path: &Path) -> std::io::Result<Option<FileIdentity>> {
    FileIdentity::read_regular_file(path, "RPM cache input is not a regular file")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RpmDatabaseIdentity {
    database: FileIdentity,
    wal: Option<FileIdentity>,
}

impl RpmDatabaseIdentity {
    fn read(path: &Path) -> std::io::Result<Option<Self>> {
        let Some(database) = read_rpm_file_identity(path)? else {
            return Ok(None);
        };
        let mut wal_path = path.as_os_str().to_os_string();
        wal_path.push("-wal");
        // An absent WAL is valid; an unreadable one must not validate a hit.
        let wal = read_rpm_file_identity(Path::new(&wal_path))?;
        Ok(Some(Self { database, wal }))
    }

    fn same_inventory_files(self, observed: Self) -> bool {
        if self.database != observed.database {
            return false;
        }
        match (self.wal, observed.wal) {
            (None, None) => true,
            (Some(current), Some(previous)) => {
                // Native SQLite readers reapply WAL permissions, changing
                // ctime without changing inventory. Keep inode, size and
                // mtime checks; the observer also checks SQLite generation
                // and package contents when that generation changes.
                #[cfg(unix)]
                {
                    (
                        current.device,
                        current.inode,
                        current.size,
                        current.modified,
                    ) == (
                        previous.device,
                        previous.inode,
                        previous.size,
                        previous.modified,
                    )
                }
                #[cfg(not(unix))]
                {
                    current == previous
                }
            }
            _ => false,
        }
    }
}

/// SQLite's data_version is connection-local. Keep the same read-only observer
/// alive for the snapshot instead of comparing values from fresh connections.
/// No read transaction is retained between observation calls.
#[derive(Debug)]
struct ObserverState {
    connection: Connection,
    data_version: i64,
}

#[derive(Debug, Clone)]
struct RpmDatabaseObservation {
    identity: RpmDatabaseIdentity,
    state: Arc<Mutex<ObserverState>>,
    inventory_fingerprint: [u8; 32],
}

struct RpmInstalledCatalogObservation {
    source: RpmDatabaseSource,
    path: PathBuf,
    database: RpmDatabaseObservation,
}

impl super::InstalledCatalogObservation for RpmInstalledCatalogObservation {
    fn is_current(&self) -> Result<bool> {
        Ok(self.source.sqlite_path()?.as_ref() == Some(&self.path)
            && self.database.is_current(&self.path))
    }

    fn rpm_inventory_fingerprint(&self) -> Option<[u8; 32]> {
        Some(self.database.inventory_fingerprint)
    }
}

impl RpmDatabaseObservation {
    fn open_rpm_sqlite(path: &Path, busy_timeout: std::time::Duration) -> Result<Connection> {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_EXRESCODE,
        )
        .context("Failed to open RPM SQLite database")?;
        connection.busy_timeout(busy_timeout)?;
        Ok(connection)
    }

    fn scan_packages(
        connection: &Connection,
        decode_packages: bool,
        compute_fingerprint: bool,
    ) -> Result<(Vec<InstalledPackage>, [u8; 32])> {
        use sha2::{Digest as _, Sha256};

        // One SELECT holds a coherent read snapshot while its cursor exists.
        // Length/domain framing binds row identities, every header byte, and
        // the row count without retaining the entire installed RPM database.
        let mut digest = compute_fingerprint.then(|| {
            let mut hasher = Sha256::new();
            hasher.update(b"OMG RPM Packages inventory v1\0");
            hasher
        });
        let mut packages = if decode_packages {
            Vec::with_capacity(2048)
        } else {
            Vec::new()
        };
        let mut statement = connection.prepare("SELECT hnum, blob FROM Packages ORDER BY hnum")?;
        let mut rows = statement.query([])?;
        let mut count = 0_u64;
        while let Some(row) = rows.next()? {
            let hnum: i64 = row.get(0)?;
            let blob = row.get_ref(1)?.as_blob()?;
            if let Some(hasher) = digest.as_mut() {
                hasher.update([1]);
                hasher.update(hnum.to_be_bytes());
                hasher.update(u64::try_from(blob.len())?.to_be_bytes());
                hasher.update(blob);
            }
            if decode_packages {
                let pkg = DnfPackageManager::parse_package_from_blob(blob).with_context(|| {
                    format!(
                        "Malformed RPM header in Packages table (row {}, {} packages decoded before the failure)",
                        packages.len() + 1,
                        packages.len()
                    )
                })?;
                packages.push(pkg);
            }
            count = count
                .checked_add(1)
                .context("RPM inventory row count overflow")?;
        }
        let fingerprint = match digest {
            Some(mut hasher) => {
                hasher.update([0]);
                hasher.update(count.to_be_bytes());
                hasher.finalize().into()
            }
            None => [0u8; 32],
        };
        Ok((packages, fingerprint))
    }

    fn finalize_observation(
        path: &Path,
        before_open: Option<RpmDatabaseIdentity>,
        connection: Connection,
        data_version: i64,
        inventory_fingerprint: [u8; 32],
    ) -> Result<Option<Self>> {
        let after_open =
            RpmDatabaseIdentity::read(path).context("Cannot stat RPM SQLite database")?;
        // The first read of a WAL database can create its empty WAL file,
        // even through a read-only connection. Capture that initialized WAL
        // identity while still rejecting replacement of the main database.
        Ok(before_open
            .zip(after_open)
            .filter(|(before, after)| {
                let initialized_empty_wal =
                    before.wal.is_none() && after.wal.is_some_and(|wal| wal.size == 0);
                after.database == before.database
                    && (after.same_inventory_files(*before) || initialized_empty_wal)
            })
            .map(|(_, identity)| Self {
                identity,
                state: Arc::new(Mutex::new(ObserverState {
                    connection,
                    data_version,
                })),
                inventory_fingerprint,
            }))
    }

    fn fingerprint_inventory(connection: &Connection) -> Result<[u8; 32]> {
        Self::scan_packages(connection, false, true).map(|(_, fingerprint)| fingerprint)
    }

    fn read_with_packages(path: &Path) -> Result<(Vec<InstalledPackage>, Option<Self>)> {
        let before_open =
            RpmDatabaseIdentity::read(path).context("Cannot stat RPM SQLite database")?;
        let connection = Self::open_rpm_sqlite(path, std::time::Duration::from_secs(5))?;
        let transaction = connection.unchecked_transaction()?;
        let (packages, inventory_fingerprint) = Self::scan_packages(&transaction, true, true)?;
        let data_version: i64 =
            transaction.query_row("PRAGMA data_version", [], |row| row.get(0))?;
        transaction.commit()?;

        let observation = Self::finalize_observation(
            path,
            before_open,
            connection,
            data_version,
            inventory_fingerprint,
        )?;
        if observation.is_none() {
            tracing::warn!(
                path = %path.display(),
                "RPM SQLite database identity changed during snapshot read; omitting reusable observation"
            );
        }
        Ok((packages, observation))
    }

    fn read(path: &Path) -> Result<Self> {
        let before_open = RpmDatabaseIdentity::read(path)
            .context("Cannot stat RPM SQLite database")?
            .context("RPM SQLite database does not exist")?;
        let connection = Self::open_rpm_sqlite(path, std::time::Duration::from_secs(5))?;
        let transaction = connection.unchecked_transaction()?;
        let inventory_fingerprint = Self::fingerprint_inventory(&transaction)?;
        let data_version: i64 =
            transaction.query_row("PRAGMA data_version", [], |row| row.get(0))?;
        transaction.commit()?;
        Self::finalize_observation(
            path,
            Some(before_open),
            connection,
            data_version,
            inventory_fingerprint,
        )?
        .context("RPM SQLite database identity changed during observation")
    }

    fn is_current(&self, path: &Path) -> bool {
        if !RpmDatabaseIdentity::read(path)
            .ok()
            .flatten()
            .is_some_and(|current| current.same_inventory_files(self.identity))
        {
            return false;
        }
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let generation_matches = state
            .connection
            .query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
            .map(|version| version == state.data_version);
        let (contents_match, observed_version) = match generation_matches {
            Ok(true) => (true, None),
            // Read-only, unwritable SHM with an empty WAL causes SQLite to
            // invalidate its page cache (and data_version) on every read.
            // Accept only identical, cryptographically fingerprinted package
            // rows within a coherent transaction, and advance `data_version`
            // once the post-read file identity also confirms coherence.
            Ok(false) => {
                let verified = (|| -> Result<(bool, i64)> {
                    let tx = state.connection.unchecked_transaction()?;
                    let fingerprint = Self::fingerprint_inventory(&tx)?;
                    let version: i64 = tx.query_row("PRAGMA data_version", [], |row| row.get(0))?;
                    tx.commit()?;
                    Ok((fingerprint == self.inventory_fingerprint, version))
                })();
                match verified {
                    Ok((true, version)) => (true, Some(version)),
                    _ => (false, None),
                }
            }
            Err(_) => (false, None),
        };
        let identity_still_current = contents_match
            && RpmDatabaseIdentity::read(path)
                .ok()
                .flatten()
                .is_some_and(|current| current.same_inventory_files(self.identity));
        if identity_still_current && let Some(version) = observed_version {
            state.data_version = version;
        }
        identity_still_current
    }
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
            version: rpm_version(&self.evr()),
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
struct AvailablePackage<'a> {
    name: &'a str,
    version: &'a str,
    summary: &'a str,
}

#[derive(Debug)]
struct AvailableInfo<'a> {
    package: AvailablePackage<'a>,
    repository: &'a str,
}

impl AvailablePackage<'_> {
    fn into_package(self) -> Package {
        Package {
            name: self.name.to_owned(),
            version: rpm_version(self.version),
            description: self.summary.to_owned(),
            source: PackageSource::Official,
            installed: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RepositoryQuery<'a> {
    Available(Option<&'a str>),
    Installed,
    Unneeded,
    InstalledSizes(InstalledSizeQuery<'a>),
    InstalledReasons(InstalledReasonQuery<'a>),
    InstalledDetails(&'a str),
}

const REQUIRE_ALL_REPOSITORIES: &str = "--setopt=*.skip_if_unavailable=false";
const CACHED_UPGRADE_METADATA: &str = "--setopt=cacheonly=metadata";

const UPGRADE_QUERY_ARGS: [&str; 6] = [
    "--quiet",
    "--color=never",
    "--cacheonly",
    REQUIRE_ALL_REPOSITORIES,
    "list",
    "--upgrades",
];

const CACHED_UPGRADE_PREVIEW_ARGS: [&str; 3] = ["--cacheonly", REQUIRE_ALL_REPOSITORIES, "upgrade"];

const REPOSITORY_REFRESH_ARGS: [&str; 4] =
    ["--refresh", REQUIRE_ALL_REPOSITORIES, "makecache", "-y"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstalledSizeQuery<'a> {
    All,
    Package(&'a str),
    RequirementProviders(&'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstalledReasonQuery<'a> {
    Package(&'a str),
    RequiredBy(&'a str),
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
struct NativeTransaction {
    id: u64,
    comment: String,
    status: String,
    /// `dnf5 history info --json` records the command line that started the
    /// transaction as `description` (dnf5 history(8), JSON Output).
    #[serde(default)]
    description: String,
    packages: Vec<NativeTransactionPackage>,
}

#[derive(Debug, serde::Deserialize)]
struct NativeTransactionPackage {
    nevra: String,
    action: String,
}

#[derive(Debug)]
pub(crate) struct DnfTransactionPreview {
    pub(crate) plan: String,
    pub(crate) diagnostics: String,
    pub(crate) has_changes: bool,
}

pub(crate) struct PreparedDnfRemoval {
    directory: tempfile::TempDir,
    packages: Vec<super::types::RemovalPackage>,
}

impl PreparedDnfRemoval {
    pub(crate) fn packages(&self) -> &[super::types::RemovalPackage] {
        &self.packages
    }
}

enum DnfAdmission<'a> {
    Install,
    Upgrade {
        cached: bool,
    },
    Remove {
        packages: &'a [String],
        comment: Option<&'a str>,
        yes: bool,
        output: OutputMode,
    },
}

#[derive(serde::Deserialize)]
struct StoredRemovalTransaction {
    version: String,
    #[serde(default)]
    rpms: Vec<NativeTransactionPackage>,
    #[serde(default)]
    groups: Vec<serde_json::Value>,
    #[serde(default)]
    environments: Vec<serde_json::Value>,
}

#[derive(Default)]
struct NativeVersionChanges {
    removed: BTreeSet<String>,
    added: BTreeSet<String>,
}

#[derive(Debug)]
enum NativeOutcome {
    NoTransaction,
    Committed(Vec<crate::core::history::PackageChange>),
    Failed,
    /// libdnf5 left a journal row in a non-terminal state. This is not proof
    /// of committed package changes; retain its identity for diagnosis only.
    Interrupted {
        id: u64,
        comment: String,
        status: String,
        actions: usize,
        command: String,
    },
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum DnfCleanup {
    Orphans { yes: bool },
    PackageCache,
}

#[derive(Debug)]
struct VersionedPackage {
    name: String,
    architecture: String,
    version: String,
    repository: String,
}

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize)]
pub(crate) struct ReplacedRpm {
    pub(crate) name: String,
    pub(crate) architecture: String,
    pub(crate) version: String,
}

#[derive(Debug)]
pub(crate) struct ReplacementCandidate {
    pub(crate) new_version: String,
    pub(crate) repo: String,
    pub(crate) replaces: Vec<ReplacedRpm>,
}

struct PlannedDnfAdvisories;

fn compatible_rpm_architectures(left: &str, right: &str) -> bool {
    left == right
        || ((left == "noarch" || right == "noarch")
            && !matches!(left, "src" | "nosrc")
            && !matches!(right, "src" | "nosrc"))
}

enum AdvisoryLookup<'a> {
    ArchitectureChanges,
    Proposed(&'a [super::types::SecurityPackage]),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InstalledAdvisoryMatch {
    Exact,
    ArchitectureChange,
}

struct CancelStoredQuery(Option<tokio::sync::oneshot::Sender<()>>);

impl Drop for CancelStoredQuery {
    fn drop(&mut self) {
        if let Some(cancel) = self.0.take() {
            let _ = cancel.send(());
        }
    }
}

impl crate::core::security::vulnerability::VulnerabilitySource for PlannedDnfAdvisories {
    fn assess_packages<'a>(
        &'a self,
        packages: &'a [super::types::SecurityPackage],
        _evidence_use: crate::core::security::vulnerability::AssessmentUse,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = std::result::Result<
                        Vec<crate::core::security::vulnerability::PackageAssessment>,
                        crate::core::security::vulnerability::VulnerabilityError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            use crate::core::security::scan::{AdvisoryProvenance, FindingApplicability};
            use crate::core::security::vulnerability::{
                PackageAssessment, PackageCoverage, UnknownCoverage, VulnerabilityError,
            };
            let assess = async {
                let (mut rows, mut supplemental) =
                    DnfPackageManager::native_advisories(AdvisoryLookup::Proposed(packages))
                        .await?;
                let native_ids: BTreeSet<_> = rows
                    .iter()
                    .map(|(row, _)| (row.name.as_str(), row.nevra.as_str()))
                    .collect();
                supplemental.retain(|(row, _)| {
                    !native_ids.contains(&(row.name.as_str(), row.nevra.as_str()))
                });
                rows.extend(supplemental);
                let native = super::dnf_advisory::audit_result(rows)?;
                let mut assessments = Vec::with_capacity(packages.len());
                let mut findings_by_name: std::collections::HashMap<&str, Vec<&_>> =
                    std::collections::HashMap::with_capacity(native.vulnerabilities.len());
                for (name, findings) in &native.vulnerabilities {
                    findings_by_name
                        .entry(name.as_str())
                        .or_default()
                        .extend(findings.iter());
                }
                for package in packages {
                    let mut assessment = PackageAssessment::unknown(
                        package.clone(),
                        UnknownCoverage::SourceNotCovered,
                    );
                    assessment.coverage = PackageCoverage::Unknown {
                        reason: UnknownCoverage::SourceNotCovered,
                        provenance: Some(AdvisoryProvenance::NativeDnf),
                    };
                    if let Some(findings) = findings_by_name.get(package.name.as_str()) {
                        for finding in findings {
                            let native = finding
                                .native_advisory
                                .as_ref()
                                .context("Missing native DNF advisory identity")?;
                            let (_, fixed, architecture) =
                                super::dnf_advisory::split_nevra(&native.advisory_nevra)?;
                            // A fix can switch between a binary architecture and noarch.
                            if !package.architecture.as_deref().is_some_and(|arch| {
                                compatible_rpm_architectures(arch, architecture)
                            }) {
                                continue;
                            }
                            if rpm::compare_validated_pair(&package.version, fixed)?.is_lt() {
                                let mut finding = (*finding).clone();
                                finding.applicability = FindingApplicability::Possible;
                                assessment.findings.push(finding);
                            }
                        }
                    }
                    assessments.push(assessment);
                }
                for assessment in &mut assessments {
                    assessment.findings.sort_by(|left, right| {
                        left.id.cmp(&right.id).then_with(|| {
                            left.native_advisory
                                .as_ref()
                                .map(|native| native.advisory_nevra.as_str())
                                .cmp(
                                    &right
                                        .native_advisory
                                        .as_ref()
                                        .map(|native| native.advisory_nevra.as_str()),
                                )
                        })
                    });
                    assessment.findings.dedup();
                }
                crate::core::security::vulnerability::enrich_native_findings(
                    assessments.iter_mut().flat_map(|a| &mut a.findings),
                )
                .await;
                Ok::<_, anyhow::Error>(assessments)
            }
            .await;
            assess.map_err(|error| VulnerabilityError::Unavailable {
                reason: format!("Native DNF planned-package advisories unavailable: {error:#}"),
            })
        })
    }
}

impl Default for DnfPackageManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DnfPackageManager {
    fn parse_removal_plan(bytes: &[u8]) -> Result<Vec<super::types::RemovalPackage>> {
        let transaction: StoredRemovalTransaction = serde_json::from_slice(bytes)
            .context("DNF5 did not produce a valid stored removal transaction")?;
        anyhow::ensure!(
            transaction.version == "1.0",
            "Unsupported DNF5 stored transaction version"
        );
        anyhow::ensure!(
            transaction.groups.is_empty() && transaction.environments.is_empty(),
            "DNF removal would also modify groups or environments"
        );
        let mut seen = BTreeSet::new();
        let mut plan = transaction
            .rpms
            .into_iter()
            .map(|package| {
                anyhow::ensure!(
                    package.action == "Remove",
                    "DNF removal would also perform '{}'; inspect the transaction with dnf",
                    package.action
                );
                anyhow::ensure!(
                    seen.insert(package.nevra.clone()),
                    "Duplicate DNF removal identity"
                );
                let (name, version, architecture) =
                    super::dnf_advisory::split_nevra(&package.nevra)?;
                Ok(super::types::RemovalPackage {
                    name: format!("{name}.{architecture}"),
                    version: version.to_owned(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        plan.sort_by(|left, right| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.version.cmp(&right.version))
        });
        Ok(plan)
    }

    #[cfg(unix)]
    fn trusted_removal_preview_parent(parent: &Path) -> Result<PathBuf> {
        use std::os::unix::fs::MetadataExt;

        let canonical = parent
            .canonicalize()
            .context("Could not resolve DNF removal preview parent")?;
        for ancestor in canonical.ancestors() {
            let metadata = ancestor
                .metadata()
                .context("Could not inspect DNF removal preview ancestor")?;
            anyhow::ensure!(
                metadata.is_dir() && metadata.uid() == 0,
                "DNF removal preview ancestors must be root-owned directories"
            );
            let writable = metadata.mode() & 0o022 != 0;
            let protected_sticky_parent = ancestor == canonical && metadata.mode() & 0o1000 != 0;
            anyhow::ensure!(
                !writable || protected_sticky_parent,
                "DNF removal preview ancestor is writable without a safe sticky parent"
            );
        }
        Ok(canonical)
    }

    fn removal_preview_directory() -> Result<tempfile::TempDir> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // The elevated process must not follow caller TMPDIR into a
            // replaceable directory. Immutable ancestors plus a root-owned
            // sticky parent protect the private 0700 child's pathname.
            let parent = Self::trusted_removal_preview_parent(Path::new("/var/tmp"))?;
            tempfile::Builder::new()
                .prefix("omg-dnf-removal-")
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir_in(parent)
                .context("Could not create private DNF removal preview directory")
        }
        #[cfg(not(unix))]
        anyhow::bail!("DNF removal preview requires a Unix filesystem ownership boundary")
    }

    async fn simulate_removal(packages: &[String]) -> Result<Vec<super::types::RemovalPackage>> {
        Ok(Self::prepare_removal(packages)
            .await?
            .map_or_else(Vec::new, |plan| plan.packages))
    }

    pub(crate) async fn prepare_removal(packages: &[String]) -> Result<Option<PreparedDnfRemoval>> {
        Self::validate_package_selectors(packages)?;
        let directory = Self::removal_preview_directory()?;
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command
            .env("LC_ALL", "C")
            .args([
                "--cacheonly".to_owned(),
                format!("--setopt=logdir={}", directory.path().display()),
                "remove".to_owned(),
                "--assumeyes".to_owned(),
                format!("--store={}", directory.path().display()),
            ])
            .args(packages);
        let Some((directory, bytes)) =
            Self::owned_stored_transaction(command, directory, std::time::Duration::from_mins(1))
                .await
                .context("Could not simulate removal with DNF5 --store")?
        else {
            return Ok(None);
        };
        let packages = Self::parse_removal_plan(&bytes)?;
        Ok(Some(PreparedDnfRemoval {
            directory,
            packages,
        }))
    }

    pub(crate) async fn replay_removal(
        &self,
        plan: PreparedDnfRemoval,
        history: &crate::core::history::HistoryManager,
    ) -> Result<()> {
        Self::record_native_mutation(
            crate::core::history::TransactionType::Remove,
            Some(history),
            |comment| self.replay_removal_plan(plan, comment),
        )
        .await
        .map(|_| ())
    }

    async fn replay_removal_plan(
        &self,
        plan: PreparedDnfRemoval,
        comment: Option<String>,
    ) -> Result<()> {
        // Replay normally loads available repositories. Removal uses only
        // installed packages, and DNF rejects a disable glob with no matches.
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.args(["repo", "list", "--all", "--json"]);
        let output = Self::query_output(command).await?;
        let repositories: Vec<serde::de::IgnoredAny> =
            serde_json::from_slice(&output).context("Invalid DNF repository list")?;
        let options: &'static [&'static str] = if repositories.is_empty() {
            &[]
        } else {
            &["--disable-repo=*"]
        };
        self.replay_stored_transaction(plan.directory, options, comment)
            .await
    }

    pub(crate) async fn remove_with_elevation(packages: &[String], yes: bool) -> Result<()> {
        let mode = if yes { "-y" } else { "--confirm" };
        let output = match crate::cli::modern_ui::output_mode() {
            OutputMode::Quiet => Some("--quiet"),
            OutputMode::Verbose => Some("--verbose"),
            OutputMode::Plain | OutputMode::Interactive => None,
        };
        let operation = |comment: Option<String>| async move {
            let mut args: Vec<_> = comment.into_iter().collect();
            args.extend(["remove".to_owned(), mode.to_owned()]);
            args.extend(output.map(str::to_owned));
            args.extend_from_slice(packages);
            crate::core::privilege::run_privileged_dnf(&args).await
        };
        let history = crate::core::history::HistoryManager::new()?;
        Self::record_native_mutation(
            crate::core::history::TransactionType::Remove,
            Some(&history),
            operation,
        )
        .await
        .map(|_| ())
    }
    fn cached_update_args() -> Vec<String> {
        [CACHED_UPGRADE_METADATA, "upgrade", "-y"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// Return the recorded package-change count when this caller owns history.
    pub(crate) async fn update_with_history(
        &self,
        cached: bool,
        history: Option<&crate::core::history::HistoryManager>,
    ) -> Result<Option<usize>> {
        let args = if cached {
            Self::cached_update_args()
        } else {
            vec!["upgrade".to_owned(), "-y".to_owned()]
        };
        self.recorded_mutation(crate::core::history::TransactionType::Update, args, history)
            .await
    }

    #[must_use]
    pub fn new() -> Self {
        Self {
            rpm_database: RpmDatabaseSource::system(),
            installed_cache: Arc::new(RwLock::new(None)),
        }
    }

    /// Recover from a poisoned lock. A panic while holding the cache only
    /// leaves derived inventory unspecified; later package operations still
    /// work via `PoisonError::into_inner`.
    fn cache_read(&self) -> std::sync::RwLockReadGuard<'_, Option<InstalledSnapshot>> {
        self.installed_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn cache_write(&self) -> std::sync::RwLockWriteGuard<'_, Option<InstalledSnapshot>> {
        self.installed_cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn invalidate_installed_cache(&self) {
        *self.cache_write() = None;
    }

    fn cached_installed_packages(&self, path: &Path) -> Option<Arc<Vec<InstalledPackage>>> {
        self.cache_read()
            .as_ref()
            .filter(|snapshot| snapshot.observation.is_current(path))
            .map(|snapshot| Arc::clone(&snapshot.packages))
    }

    fn publish_installed_packages(
        &self,
        path: Option<&Path>,
        packages: Arc<Vec<InstalledPackage>>,
        observed_identity: Option<RpmDatabaseObservation>,
    ) {
        // Never label an old read with a newer generation, or cache a CLI
        // fallback whose actual database was not observed. Empty inventories
        // are valid snapshots too.
        let snapshot = path
            .zip(observed_identity)
            .filter(|(path, observation)| observation.is_current(path))
            .map(|(_, observation)| InstalledSnapshot {
                observation,
                packages,
            });
        *self.cache_write() = snapshot;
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

    /// Load installed packages from RPM `SQLite` database
    ///
    /// Reads directly from the configured SQLite database and parses RPM header blobs
    /// to extract package metadata. Caches results in memory for subsequent calls.
    async fn load_installed_packages(&self) -> Result<Arc<Vec<InstalledPackage>>> {
        let manager = self.cache_handle();
        tokio::task::spawn_blocking(move || manager.load_installed_packages_blocking()).await?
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
        let (explicit, maintenance) = if fast {
            (reasons.await?, None)
        } else {
            let (explicit, orphans, updates) =
                tokio::try_join!(reasons, Self::orphan_count(), Self::update_count())?;
            (explicit, Some((orphans, updates)))
        };
        Ok((
            PackageStatus {
                total: installed.len(),
                explicit: explicit.len(),
                maintenance,
            },
            inventory_fingerprint,
        ))
    }

    fn load_installed_packages_blocking(&self) -> Result<Arc<Vec<InstalledPackage>>> {
        let path = self.rpm_database.sqlite_path()?;
        self.load_installed_packages_at(path.as_deref())
    }

    fn load_installed_packages_at(
        &self,
        path: Option<&Path>,
    ) -> Result<Arc<Vec<InstalledPackage>>> {
        if let Some(cached) = path.and_then(|path| self.cached_installed_packages(path)) {
            return Ok(cached);
        }
        let (packages, identity) = Self::read_rpm_database(path, true)?;
        let packages = Arc::new(packages);
        self.publish_installed_packages(path, Arc::clone(&packages), identity);
        Ok(packages)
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

    fn read_rpm_name_index(path: &Path, selector: &str) -> Result<Vec<InstalledPackage>> {
        let connection = RpmDatabaseObservation::open_rpm_sqlite(path, std::time::Duration::ZERO)?;
        // A literal package name can also look like a qualified selector.
        // Read every plausible name in a single snapshot before matching.
        let name_arch = selector.rsplit_once('.').map(|(name, _)| name);
        let nevra_name = super::dnf_advisory::package_identity(selector)
            .ok()
            .map(|(name, _)| name);
        let mut statement = connection.prepare(
            "SELECT Name.key, Name.hnum, Packages.blob
             FROM Name LEFT JOIN Packages USING (hnum)
             WHERE Name.key IN (?1, ?2, ?3)",
        )?;
        let mut rows = statement.query(rusqlite::params![selector, name_arch, nevra_name])?;
        let mut headers = HashSet::new();
        let mut packages = Vec::new();
        while let Some(row) = rows.next()? {
            let name = row.get_ref(0)?.as_str()?;
            let header: i64 = row.get(1)?;
            let package = Self::parse_package_from_blob(row.get_ref(2)?.as_blob()?)?;
            anyhow::ensure!(
                package.name == name && headers.insert(header),
                "Inconsistent RPM name index"
            );
            if package.matches_selector(selector) {
                packages.push(package);
            }
        }
        Ok(packages)
    }

    async fn current_explicit_package_names(packages: &[InstalledPackage]) -> Result<Vec<String>> {
        Self::explicit_package_names(packages, Self::read_user_installed_names().await)
    }

    /// Read RPM database, trying `SQLite` first then falling back to subprocess
    fn read_rpm_database(
        db_path: Option<&Path>,
        observe_snapshot: bool,
    ) -> Result<(Vec<InstalledPackage>, Option<RpmDatabaseObservation>)> {
        if let Some(db_path) = db_path.filter(|path| path.exists()) {
            let result = if observe_snapshot {
                // Capture PRAGMA data_version, inventory fingerprint, and decoded
                // RPM headers inside one single SQLite read transaction.
                RpmDatabaseObservation::read_with_packages(db_path)
            } else {
                Self::read_rpm_sqlite(db_path).map(|packages| (packages, None))
            };
            match result {
                Ok(snapshot) => return Ok(snapshot),
                Err(e) => {
                    tracing::warn!("SQLite access failed: {e:#}, falling back to rpm -qa");
                }
            }
        }

        // Fallback to subprocess for BDB/NDB systems or when SQLite fails
        Ok((Self::read_rpm_via_query()?, None))
    }

    /// Parse installed packages using `rpm -qa` subprocess
    ///
    /// Fallback for systems without `SQLite` RPM database (`BerkeleyDB`, `NDB`).
    fn read_rpm_via_query() -> Result<Vec<InstalledPackage>> {
        let output = Self::rpm_query(
            [
                "-qa",
                "--queryformat",
                "%{NAME}\t%{VERSION}\t%{RELEASE}\t%{EPOCHNUM}\t%{ARCH}\t%{SUMMARY}\n",
            ],
            std::time::Duration::from_mins(1),
        )?;

        let stdout = String::from_utf8_lossy(&output);
        let mut packages = Vec::with_capacity(2048);

        for line in stdout.lines() {
            if line.is_empty() {
                continue;
            }
            packages.push(Self::parse_rpm_qa_line(line)?);
        }

        Ok(packages)
    }

    fn native_package_command(program: &str) -> Result<std::process::Command> {
        let mut command = crate::core::privilege::system_command(program)?;
        // Libdnf loads RPM macros too. Use the same system database as RPM
        // queries, while retaining DNF's writable user cache and log paths.
        command.env("HOME", "/").env_remove("XDG_STATE_HOME");
        if !is_root() {
            let home = home::home_dir()
                .filter(|path| path.is_absolute())
                .context("DNF requires an absolute home directory for user cache and state")?;
            let xdg_path = |variable, default| {
                std::env::var_os(variable)
                    .map(PathBuf::from)
                    .filter(|path| path.is_absolute())
                    .unwrap_or_else(|| home.join(default))
            };
            command
                .env("XDG_CACHE_HOME", xdg_path("XDG_CACHE_HOME", ".cache"))
                .env("XDG_STATE_HOME", xdg_path("XDG_STATE_HOME", ".local/state"));
        }
        Ok(command)
    }

    fn rpm_query_command() -> Result<tokio::process::Command> {
        let mut command =
            tokio::process::Command::from(crate::core::privilege::system_command("rpm")?);
        // Exclude caller macros and preserve the system macro configuration.
        command.env("HOME", "/").env("LC_ALL", "C");
        Ok(command)
    }

    const RPM_SBOM_QUERY_FORMAT: &str = concat!(
        "%{NAME:shescape} %|ARCH?{%{ARCH:shescape}}:{''}| %{EPOCHNUM} ",
        "%{VERSION:shescape} %{RELEASE:shescape} ",
        "%|VENDOR?{%{VENDOR:shescape}}:{''}| %|LICENSE?{%{LICENSE:shescape}}:{''}|\\n",
    );

    fn parse_rpm_sbom_inventory(output: &[u8]) -> Result<Vec<super::types::SbomPackage>> {
        use super::types::{SbomPackage, SecurityOrigin, SecurityPackage};

        let output = std::str::from_utf8(output).context("RPM SBOM inventory is not UTF-8")?;
        let fields = shell_words::split(output).context("Invalid quoted RPM SBOM inventory")?;
        let (records, remainder) = fields.as_chunks::<7>();
        anyhow::ensure!(remainder.is_empty(), "Truncated RPM SBOM record");
        let mut inventory = Vec::with_capacity(records.len());
        for [name, architecture, epoch, version, release, vendor, license] in records {
            // Imported RPM keys are trust records rather than installed software.
            if name == "gpg-pubkey" && architecture.is_empty() {
                continue;
            }
            Self::validate_versioned_fields(&[name, architecture, epoch, version, release])?;
            anyhow::ensure!(
                epoch.bytes().all(|byte| byte.is_ascii_digit()),
                "Invalid RPM epoch"
            );
            inventory.push(SbomPackage {
                package: SecurityPackage {
                    origin: SecurityOrigin::DistributionPackage,
                    name: name.clone(),
                    version: format!("{epoch}:{version}-{release}"),
                    advisory_source: None,
                    architecture: Some(architecture.clone()),
                    description: String::new(),
                    licenses: (!license.trim().is_empty())
                        .then(|| license.clone())
                        .into_iter()
                        .collect(),
                },
                rpm_vendor: (!vendor.trim().is_empty()).then(|| vendor.clone()),
            });
        }
        Ok(inventory)
    }

    fn rpm_query<const N: usize>(
        arguments: [&str; N],
        deadline: std::time::Duration,
    ) -> Result<Vec<u8>> {
        let mut command = Self::rpm_query_command()?;
        command.args(arguments);
        crate::cli::tea::run_blocking_future(Self::controlled_query_output(
            "RPM", command, deadline, None,
        ))?
    }

    fn parse_user_installed_names(output: &[u8]) -> Result<HashSet<String>> {
        let output =
            std::str::from_utf8(output).context("dnf user-installed output was not UTF-8")?;
        Ok(output
            .lines()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(ToOwned::to_owned)
            .collect())
    }

    /// `--qf` value for `dnf repoquery --userinstalled`. Same dnf5 contract
    /// as [`Self::repository_query_format`]: the row terminator must be the
    /// two-character escape `\n`; a real newline is silently dropped and all
    /// names concatenate into one row.
    const USER_INSTALLED_QUERY_FORMAT: &str = "%{name}\\n";

    pub(crate) async fn read_user_installed_names() -> Result<HashSet<String>> {
        // --userinstalled reads the system repo only. An unmatched repo glob
        // would reject a valid local inventory on a host with no configured repos.
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.args([
            "--cacheonly",
            "--setopt=disable_excludes=*",
            "repoquery",
            "--userinstalled",
            "--qf",
            Self::USER_INSTALLED_QUERY_FORMAT,
        ]);
        Self::parse_user_installed_names(&Self::query_output(command).await?)
    }

    fn parse_rpm_qa_line(line: &str) -> Result<InstalledPackage> {
        // The free-form summary can contain tabs, so keep the final field intact.
        let fields: Vec<&str> = line.splitn(6, '\t').collect();
        if fields.len() != 6 {
            anyhow::bail!(
                "malformed rpm -qa output: expected 6 fields, got {}",
                fields.len()
            );
        }

        let epoch: u32 = fields[3].parse().context("Malformed RPM epoch")?;
        let missing = |value: &str| value.is_empty() || value == "(none)";
        anyhow::ensure!(
            ![fields[0], fields[1], fields[2]].into_iter().any(missing),
            "Incomplete package identity in rpm -qa output"
        );
        let architecture = if missing(fields[4]) {
            anyhow::ensure!(fields[0] == "gpg-pubkey", "RPM architecture is missing");
            String::new()
        } else {
            fields[4].to_owned()
        };
        Ok(InstalledPackage {
            name: fields[0].to_string(),
            version: if epoch == 0 {
                fields[1].to_owned()
            } else {
                format!("{epoch}:{}", fields[1])
            },
            release: fields[2].to_string(),
            architecture,
            summary: fields[5].to_owned(),
        })
    }

    /// Database blobs omit the magic/reserved prefix used in RPM archive headers.
    /// All entries are validated, but only the package fields are retained.
    fn parse_rpm_header(blob: &[u8]) -> Result<IdentityTags<'_>> {
        const MAX_HEADER_ENTRIES: u32 = 100_000;

        #[derive(FromBytes, KnownLayout, Immutable)]
        #[repr(C)]
        struct HeaderIntro {
            num_entries: U32,
            data_size: U32,
        }

        #[derive(FromBytes, KnownLayout, Immutable)]
        #[repr(C)]
        struct IndexEntry {
            tag: U32,
            tag_type: U32,
            offset: [u8; 4],
            count: U32,
        }

        if blob.len() < size_of::<HeaderIntro>() {
            anyhow::bail!("RPM header too short");
        }
        let (intro_bytes, rest) = blob.split_at(size_of::<HeaderIntro>());
        let intro = HeaderIntro::ref_from_bytes(intro_bytes).expect("intro length checked above");
        let num_entries = intro.num_entries.get();
        anyhow::ensure!(num_entries > 0, "RPM database header must contain entries");
        anyhow::ensure!(
            num_entries <= MAX_HEADER_ENTRIES,
            "RPM header declares {num_entries} entries (limit {MAX_HEADER_ENTRIES})"
        );
        let data_size = intro.data_size.get() as usize;

        let entries_len = (num_entries as usize)
            .checked_mul(size_of::<IndexEntry>())
            .context("RPM header index size overflows")?;
        // The data area starts immediately after the index (librpm layout);
        // deriving it from the tail would let appended bytes shift the
        // payload window and satisfy string terminators outside the
        // declared region.
        let data_start = entries_len;
        anyhow::ensure!(
            data_start
                .checked_add(data_size)
                .is_some_and(|end| end <= rest.len()),
            "RPM header truncated"
        );

        let payload = &rest[data_start..data_start + data_size];
        let mut tags = IdentityTags::default();
        for chunk in rest[..data_start].chunks_exact(size_of::<IndexEntry>()) {
            let entry =
                IndexEntry::ref_from_bytes(chunk).expect("chunk length checked by chunks_exact");
            let tag = entry.tag.get();
            let tag_type = entry.tag_type.get();
            let count = entry.count.get() as usize;

            if matches!(
                tag,
                rpm_tags::NAME | rpm_tags::VERSION | rpm_tags::RELEASE | rpm_tags::ARCH
            ) {
                anyhow::ensure!(
                    tag_type == 6 && count == 1,
                    "RPM identity tag {tag} must be a single string"
                );
            }
            if tag == rpm_tags::EPOCH {
                anyhow::ensure!(
                    tag_type == 4 && count == 1,
                    "RPM EPOCH identity tag must be a single INT32"
                );
            }
            if tag == rpm_tags::SUMMARY {
                anyhow::ensure!(
                    matches!(tag_type, 6 | 9) && count >= 1,
                    "RPM SUMMARY tag must be a string or i18n string"
                );
            }

            anyhow::ensure!(
                (1..=9).contains(&tag_type),
                "RPM tag {tag} has unsupported type {tag_type}"
            );
            anyhow::ensure!(
                tag_type != 6 || count == 1,
                "RPM string tag {tag} must have count 1, got {count}"
            );

            let rel = i32::from_be_bytes(entry.offset);
            anyhow::ensure!(rel >= 0, "RPM tag {tag} has negative data offset {rel}");
            let base = rel as usize;
            anyhow::ensure!(
                base < payload.len(),
                "RPM tag {tag} data offset outside payload"
            );

            // Region length this tag occupies inside the payload.
            let region: usize = match tag_type {
                1 | 2 | 7 => count,
                3 => count
                    .checked_mul(2)
                    .ok_or_else(|| anyhow::anyhow!("RPM tag {tag} data region overflows"))?,
                4 => count
                    .checked_mul(4)
                    .ok_or_else(|| anyhow::anyhow!("RPM tag {tag} data region overflows"))?,
                5 => count
                    .checked_mul(8)
                    .ok_or_else(|| anyhow::anyhow!("RPM tag {tag} data region overflows"))?,
                6 | 8 | 9 => {
                    let last = count.checked_sub(1).context("RPM string array is empty")?;
                    memchr::memchr_iter(0, &payload[base..])
                        .nth(last)
                        .ok_or_else(|| anyhow::anyhow!("RPM tag {tag} string missing terminator"))?
                }
                _ => unreachable!("type range validated above"),
            };

            let abs_end = base
                .checked_add(region)
                .ok_or_else(|| anyhow::anyhow!("RPM tag {tag} data region overflows"))?;
            anyhow::ensure!(
                abs_end <= payload.len(),
                "RPM tag {tag} data region exceeds payload"
            );

            let slot = match tag {
                rpm_tags::NAME => Some(&mut tags.name),
                rpm_tags::VERSION => Some(&mut tags.version),
                rpm_tags::RELEASE => Some(&mut tags.release),
                rpm_tags::EPOCH => Some(&mut tags.epoch),
                rpm_tags::SUMMARY => Some(&mut tags.summary),
                rpm_tags::ARCH => Some(&mut tags.arch),
                _ => None,
            };
            if let Some(slot) = slot {
                anyhow::ensure!(
                    slot.replace(&payload[base..abs_end]).is_none(),
                    "Duplicate RPM header tag {tag}"
                );
            }
        }

        Ok(tags)
    }

    /// Parse an RPM blob into an `InstalledPackage`
    ///
    /// Extracts name, version, release, and summary from the RPM header blob.
    /// Installation reason is loaded from DNF's system-state query.
    fn parse_package_from_blob(blob: &[u8]) -> Result<InstalledPackage> {
        let tags = Self::parse_rpm_header(blob)?;

        let get_identity_string = |data: Option<&[u8]>, label: &str| -> Result<Option<String>> {
            let Some(data) = data else {
                return Ok(None);
            };
            let raw = data.split(|&byte| byte == 0).next().unwrap_or_default();
            let value = std::str::from_utf8(raw)
                .with_context(|| format!("RPM header {label} tag is not valid UTF-8"))?;
            anyhow::ensure!(
                value != "(none)"
                    && !value
                        .chars()
                        .any(|ch| ch.is_whitespace() || ch.is_control()),
                "RPM header {label} tag contains invalid characters"
            );
            Ok(Some(value.to_owned()))
        };

        let summary = tags
            .summary
            .and_then(|data| data.split(|&byte| byte == 0).next())
            .map(|data| String::from_utf8_lossy(data).into_owned())
            .unwrap_or_default();

        let name = get_identity_string(tags.name, "NAME")?.unwrap_or_default();
        if name.is_empty() {
            anyhow::bail!("RPM header missing NAME tag");
        }

        let epoch = tags
            .epoch
            .map(|bytes| {
                let bytes: [u8; 4] = bytes.try_into().context("Malformed RPM EPOCH tag")?;
                Ok::<_, anyhow::Error>(u32::from_be_bytes(bytes))
            })
            .transpose()?
            .unwrap_or(0);
        let version = get_identity_string(tags.version, "VERSION")?.unwrap_or_default();
        let release = get_identity_string(tags.release, "RELEASE")?.unwrap_or_default();
        let architecture = get_identity_string(tags.arch, "ARCH")?.unwrap_or_default();
        anyhow::ensure!(!version.is_empty(), "RPM header missing VERSION tag");
        anyhow::ensure!(!release.is_empty(), "RPM header missing RELEASE tag");
        // Legacy RPM databases store imported keys as architecture-less records.
        anyhow::ensure!(
            !architecture.is_empty() || name == "gpg-pubkey",
            "RPM header missing ARCH tag"
        );
        Ok(InstalledPackage {
            name,
            version: if epoch == 0 {
                version
            } else {
                format!("{epoch}:{version}")
            },
            release,
            architecture,
            summary,
        })
    }

    /// Read RPM database directly from `SQLite` (Fedora 33+, RHEL 9+)
    ///
    /// Opens the configured database in read-only mode and parses
    /// RPM header blobs from the `Packages` table without a subprocess.
    fn read_rpm_sqlite(db_path: &Path) -> Result<Vec<InstalledPackage>> {
        let conn =
            RpmDatabaseObservation::open_rpm_sqlite(db_path, std::time::Duration::from_secs(5))?;
        Self::read_rpm_sqlite_connection(&conn)
    }

    fn read_rpm_sqlite_connection(conn: &Connection) -> Result<Vec<InstalledPackage>> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let (packages, _) = RpmDatabaseObservation::scan_packages(conn, true, false)?;
        tracing::debug!("Loaded {} packages from SQLite database", packages.len());
        Ok(packages)
    }

    fn available_rows(output: &[u8]) -> Result<impl Iterator<Item = Result<AvailablePackage<'_>>>> {
        let text = std::str::from_utf8(output).context("DNF repository output is not UTF-8")?;
        Ok(text.lines().filter(|line| !line.is_empty()).map(|line| {
            let mut fields = line.splitn(3, '\t');
            let name = fields.next().context("DNF repository row has no name")?;
            let version = fields.next().context("DNF repository row has no version")?;
            let summary = fields.next().context("DNF repository row has no summary")?;
            anyhow::ensure!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"+._-".contains(&byte)),
                "DNF repository row has invalid package name"
            );
            anyhow::ensure!(
                !version.is_empty() && !version.chars().any(char::is_whitespace),
                "DNF repository row has invalid version"
            );
            Ok(AvailablePackage {
                name,
                version,
                summary,
            })
        }))
    }

    fn parse_available_packages(output: &[u8]) -> Result<Vec<Package>> {
        Self::available_rows(output)?
            .map(|row| row.map(AvailablePackage::into_package))
            .collect()
    }

    async fn available_packages() -> Result<Vec<Package>> {
        let bytes = Self::repository_output(RepositoryQuery::Available(None)).await?;
        Self::parse_available_packages(&bytes)
    }

    pub(crate) fn select_installed_build<T>(
        selector: &str,
        mut candidates: Vec<T>,
        identity: impl Fn(&T) -> String,
    ) -> Result<Option<T>> {
        if candidates.len() <= 1 {
            return Ok(candidates.pop());
        }
        let mut identities: Vec<_> = candidates.iter().map(identity).collect();
        identities.sort_unstable();
        identities.dedup();
        anyhow::ensure!(
            identities.len() > 1,
            "RPM reports multiple installed records for '{}'",
            identities[0]
        );
        anyhow::bail!(
            "Package '{selector}' matches multiple installed builds. Choose an exact installed identity.\n  {}",
            identities.join("\n  ")
        )
    }

    async fn search_repository_paths() -> Result<(catalog::RepositoryPaths, catalog::Stamps)> {
        let (mut paths, before) = tokio::task::spawn_blocking(|| -> Result<_> {
            let paths = catalog::RepositoryPaths::default();
            let before = paths.configuration_stamps()?;
            Ok((paths, before))
        })
        .await??;
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.env("LC_ALL", "C").arg("--dump-main-config");
        let config =
            Self::query_output_with_deadline(command, std::time::Duration::from_secs(3)).await?;
        paths.add_effective_paths(std::str::from_utf8(&config)?)?;
        tokio::task::spawn_blocking(move || -> Result<_> {
            anyhow::ensure!(
                before == catalog::RepositoryPaths::default().configuration_stamps()?,
                "DNF configuration changed while resolving repository inputs"
            );
            let configuration = paths.configuration_stamps()?;
            Ok((paths, configuration))
        })
        .await?
    }

    async fn search_repository_metadata(
        cache_only: bool,
    ) -> Result<Vec<catalog::RepositoryMetadata>> {
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.env("LC_ALL", "C");
        if cache_only {
            command.arg("--cacheonly");
        }
        command.args(["repo", "info", "--enabled", "--json"]);
        let output = Self::query_output(command).await?;
        serde_json::from_slice(&output).context("Invalid DNF repository metadata")
    }

    async fn search_cached_repositories(
        repositories: &[&catalog::RepositoryMetadata],
    ) -> Result<Vec<Package>> {
        if repositories.is_empty() {
            return Ok(Vec::new());
        }
        let mut ids = Vec::with_capacity(repositories.len());
        for repo in repositories {
            anyhow::ensure!(
                !repo.id.is_empty()
                    && repo
                        .id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte)),
                "Invalid native DNF repository ID"
            );
            ids.push(repo.id.as_str());
        }
        // Normal DNF can skip an expired, unavailable repo whose stale
        // metadata is still readable with --cacheonly. Admit only repositories
        // that the normal query actually loaded.
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.args(["--cacheonly", &format!("--repo={}", ids.join(","))]);
        command.args(Self::repository_query_args(RepositoryQuery::Available(
            None,
        ))?);
        let output = Self::query_output(command).await?;
        Self::parse_available_packages(&output)
    }

    fn available_info_rows(output: &[u8]) -> Result<Vec<AvailableInfo<'_>>> {
        Self::available_rows(output)?
            .map(|row| {
                let row = row?;
                let (repository, summary) = row
                    .summary
                    .split_once('\t')
                    .context("DNF package info row lacks repository or summary")?;
                anyhow::ensure!(
                    !repository.is_empty() && !repository.chars().any(char::is_control),
                    "Invalid DNF package info repository"
                );
                Ok(AvailableInfo {
                    package: AvailablePackage { summary, ..row },
                    repository,
                })
            })
            .collect()
    }

    fn prefer_available_info<'a>(
        selector: &str,
        mut candidates: Vec<AvailableInfo<'a>>,
    ) -> Result<Vec<AvailableInfo<'a>>> {
        let preferred = |candidate: &AvailableInfo<'_>| {
            candidate
                .package
                .name
                .rsplit_once('.')
                .is_some_and(|(_, arch)| arch == std::env::consts::ARCH || arch == "noarch")
        };
        // DNF resolves an architecture-qualified selector before returning rows.
        // Bare names can include several architectures for the same package.
        if candidates.iter().any(preferred) {
            candidates.retain(preferred);
        }
        if let Some(first) = candidates.first() {
            anyhow::ensure!(
                candidates.iter().all(|candidate| {
                    candidate.package.name == first.package.name
                        && candidate.package.version == first.package.version
                }),
                "Package '{selector}' has multiple available builds; specify the full NEVRA"
            );
        }
        Ok(candidates)
    }

    fn available_info_from_native_selection(
        candidates: Vec<AvailableInfo<'_>>,
        output: &[u8],
    ) -> Result<Package> {
        let native = Self::parse_package_listing(output, "Available packages")?;
        let [selected] = native.as_slice() else {
            anyhow::bail!("DNF did not select one available build for the exact NEVRA");
        };
        let identity = format!("{}.{}", selected.name, selected.architecture);
        let mut matches = candidates.into_iter().filter(|candidate| {
            candidate.package.name == identity
                && candidate.package.version == selected.version
                && candidate.repository == selected.repository
        });
        let chosen = matches.next().context(
            "DNF selected a build or repository absent from the package info candidates",
        )?;
        anyhow::ensure!(
            matches.next().is_none(),
            "The selected DNF repository returned conflicting metadata for the same build"
        );
        Ok(chosen.package.into_package())
    }

    async fn available_info(selector: &str) -> Result<Option<Package>> {
        let output = Self::repository_output(RepositoryQuery::Available(Some(selector))).await?;
        let mut candidates =
            Self::prefer_available_info(selector, Self::available_info_rows(&output)?)?;
        if candidates
            .windows(2)
            .all(|pair| pair[0].package.summary == pair[1].package.summary)
        {
            return Ok(candidates
                .pop()
                .map(|candidate| candidate.package.into_package()));
        }

        let first = &candidates[0].package;
        let (name, arch) = first
            .name
            .rsplit_once('.')
            .context("DNF package info lacks architecture")?;
        let epoch = if first.version.contains(':') {
            ""
        } else {
            "0:"
        };
        let exact = format!("{name}-{epoch}{}.{arch}", first.version);
        Self::validate_query_selector(&exact)?;
        // DNF's package listing applies repository priority to the exact build.
        // Use it only when repositories disagree on the summary for the same build.
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command
            .env("LC_ALL", "C")
            .args(["--color=never", "list", "--available", &exact]);
        let selected = Self::query_output(command).await?;
        Self::available_info_from_native_selection(candidates, &selected).map(Some)
    }

    // Put the native newest build first for each installed identity. Keep
    // older descriptions searchable in both direct and daemon paths.
    fn order_installed_search_builds(
        installed: &[InstalledPackage],
    ) -> Result<Vec<&InstalledPackage>> {
        let mut first = HashMap::<(&str, &str), (usize, usize)>::with_capacity(installed.len());
        for (index, package) in installed.iter().enumerate() {
            let identity = (package.name.as_str(), package.architecture.as_str());
            match first.entry(identity) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert((index, index));
                }
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    let (_, best) = entry.get_mut();
                    if rpm::compare_validated_pair(&installed[*best].evr(), &package.evr())?.is_lt()
                    {
                        *best = index;
                    }
                }
            }
        }

        let mut ordered: Vec<_> = installed.iter().collect();
        for (first_index, best_index) in first.into_values() {
            if first_index != best_index {
                ordered.swap(first_index, best_index);
            }
        }
        Ok(ordered)
    }

    fn search_candidates<'a>(
        installed: impl IntoIterator<Item = &'a InstalledPackage>,
        available: Vec<Package>,
    ) -> Vec<Package> {
        let mut candidates: Vec<_> = installed
            .into_iter()
            .map(InstalledPackage::as_package)
            .collect();
        candidates.extend(available);
        candidates
    }

    fn search_results<'a>(
        installed: impl IntoIterator<Item = &'a InstalledPackage>,
        output: &[u8],
        query_lower: &str,
    ) -> Result<Vec<Package>> {
        let available = Self::available_rows(output)?.collect::<Result<Vec<_>>>()?;
        let installed: Vec<_> = installed
            .into_iter()
            .map(InstalledPackage::as_package)
            .collect();
        let contains = |haystack: &str| {
            if haystack.is_ascii() && query_lower.is_ascii() {
                super::types::contains_ignore_case(haystack, query_lower)
            } else {
                haystack.to_lowercase().contains(query_lower)
            }
        };
        let matches_query = |name: &str, summary: &str| contains(name) || contains(summary);
        // Any matching summary admits the identity. The installed row, or the
        // first repository row for an uninstalled identity, supplies its fields.
        let mut matching_identities: HashSet<_> = installed
            .iter()
            .filter(|pkg| matches_query(&pkg.name, &pkg.description))
            .map(|pkg| pkg.name.as_str())
            .chain(
                available
                    .iter()
                    .filter(|row| matches_query(row.name, row.summary))
                    .map(|row| row.name),
            )
            .collect();
        let mut results: Vec<_> = installed
            .iter()
            .filter(|pkg| matching_identities.remove(pkg.name.as_str()))
            .cloned()
            .collect();
        results.extend(
            available
                .into_iter()
                .filter(|row| matching_identities.remove(row.name))
                .map(AvailablePackage::into_package),
        );
        results.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        Ok(results)
    }

    pub(crate) async fn installed_package_sizes(
        query: InstalledSizeQuery<'_>,
    ) -> Result<Vec<(String, i64)>> {
        let output = Self::repository_output(RepositoryQuery::InstalledSizes(query)).await?;
        Self::parse_installed_sizes(&output)
    }

    fn parse_installed_sizes(output: &[u8]) -> Result<Vec<(String, i64)>> {
        let text = std::str::from_utf8(output).context("DNF installed sizes are not UTF-8")?;
        text.lines()
            .map(|line| {
                let (identity, bytes) = line
                    .split_once('\t')
                    .context("DNF installed size row must contain identity and bytes")?;
                anyhow::ensure!(
                    !identity.is_empty()
                        && !identity
                            .chars()
                            .any(|ch| ch.is_whitespace() || ch.is_control()),
                    "DNF installed size row has an invalid package identity"
                );
                let bytes: i64 = bytes.parse().context("Invalid DNF installed size")?;
                anyhow::ensure!(bytes >= 0, "DNF installed size must not be negative");
                Ok((identity.to_owned(), bytes))
            })
            .collect()
    }

    pub(crate) async fn installed_package_reasons(
        query: InstalledReasonQuery<'_>,
    ) -> Result<Vec<InstalledPackageReason>> {
        let output = Self::repository_output(RepositoryQuery::InstalledReasons(query)).await?;
        Self::parse_installed_reasons(&output)
    }

    fn parse_installed_reasons(output: &[u8]) -> Result<Vec<InstalledPackageReason>> {
        let text = std::str::from_utf8(output).context("DNF installed reasons are not UTF-8")?;
        text.lines()
            .map(|line| {
                let (identity, reason) = line
                    .split_once('\t')
                    .context("DNF reason row must contain identity and reason")?;
                anyhow::ensure!(
                    !identity.is_empty()
                        && !identity
                            .chars()
                            .any(|ch| ch.is_whitespace() || ch.is_control()),
                    "DNF reason row has an invalid package identity"
                );
                anyhow::ensure!(
                    !reason.is_empty()
                        && reason.trim() == reason
                        && !reason.chars().any(char::is_control),
                    "DNF reason row has an invalid installation reason"
                );
                Ok(InstalledPackageReason {
                    identity: identity.to_owned(),
                    reason: reason.to_owned(),
                })
            })
            .collect()
    }

    pub(crate) async fn installed_package_details(
        package: &str,
    ) -> Result<Vec<InstalledPackageDetails>> {
        let output = Self::repository_output(RepositoryQuery::InstalledDetails(package)).await?;
        Self::parse_installed_details(&output)
    }

    fn parse_installed_details(output: &[u8]) -> Result<Vec<InstalledPackageDetails>> {
        let text = std::str::from_utf8(output).context("DNF installed details are not UTF-8")?;
        text.lines()
            .map(|line| {
                let fields: Vec<_> = line.split('\t').take(5).collect();
                anyhow::ensure!(
                    fields.len() == 4,
                    "DNF installed details require four fields"
                );
                anyhow::ensure!(
                    fields[..3].iter().all(|field| !field.is_empty()
                        && !field
                            .chars()
                            .any(|ch| ch.is_whitespace() || ch.is_control())),
                    "Invalid DNF installed identity fields"
                );
                anyhow::ensure!(
                    !fields[3].is_empty()
                        && fields[3].trim() == fields[3]
                        && !fields[3].chars().any(char::is_control),
                    "Invalid DNF installed reason"
                );
                Ok(InstalledPackageDetails {
                    name: fields[0].to_owned(),
                    version: fields[1].to_owned(),
                    identity: fields[2].to_owned(),
                    reason: fields[3].to_owned(),
                })
            })
            .collect()
    }

    /// Query-format strings for `dnf repoquery --queryformat`.
    ///
    /// dnf5 contract (verified against dnf5 on Fedora 44): field separators
    /// must be real TAB characters (passed through verbatim), but the row
    /// terminator must be the two-character escape `\n`. A real newline
    /// inside the format is silently dropped, concatenating every row into
    /// one mega-row that fails parsing; a literal `\t` escape is passed
    /// through as text instead of a tab, which also fails parsing.
    fn repository_query_format(query: &RepositoryQuery<'_>) -> &'static str {
        match query {
            RepositoryQuery::Available(None) => "%{name}.%{arch}\t%{evr}\t%{summary}\\n",
            RepositoryQuery::Available(Some(_)) => {
                "%{name}.%{arch}\t%{evr}\t%{repoid}\t%{summary}\\n"
            }
            RepositoryQuery::InstalledSizes(_) => "%{full_nevra}\t%{installsize}\\n",
            RepositoryQuery::InstalledReasons(_) => "%{full_nevra}\t%{reason}\\n",
            RepositoryQuery::InstalledDetails(_) => "%{name}\t%{evr}\t%{full_nevra}\t%{reason}\\n",
            RepositoryQuery::Installed | RepositoryQuery::Unneeded => {
                "%{name}\t%{arch}\t%{evr}\t%{repoid}\\n"
            }
        }
    }

    async fn repository_output(query: RepositoryQuery<'_>) -> Result<Vec<u8>> {
        Self::query_output(Self::repository_command(query)?).await
    }

    fn repository_command(query: RepositoryQuery<'_>) -> Result<tokio::process::Command> {
        let args = Self::repository_query_args(query)?;
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.args(args);
        Ok(command)
    }

    fn repository_query_args(query: RepositoryQuery<'_>) -> Result<Vec<String>> {
        let query_format = Self::repository_query_format(&query);
        let selection = match query {
            RepositoryQuery::Available(_) => "--available",
            RepositoryQuery::Installed
            | RepositoryQuery::InstalledSizes(_)
            | RepositoryQuery::InstalledReasons(_)
            | RepositoryQuery::InstalledDetails(_) => "--installed",
            RepositoryQuery::Unneeded => "--unneeded",
        };
        let mut args = Vec::new();
        // Installed and orphan queries are cached reads. Their callers own any
        // explicit sync; repoquery must not refresh metadata behind a read.
        if matches!(
            query,
            RepositoryQuery::Installed | RepositoryQuery::Unneeded
        ) {
            args.push("--cacheonly".to_owned());
        }
        // Installed records describe what is on disk, including an older
        // build excluded from repository selection. DNF still selects the
        // upgrades using the configured policy.
        if matches!(
            query,
            RepositoryQuery::Installed
                | RepositoryQuery::InstalledSizes(_)
                | RepositoryQuery::InstalledReasons(_)
                | RepositoryQuery::InstalledDetails(_)
        ) {
            args.push("--setopt=disable_excludes=*".to_owned());
        }
        args.extend(["repoquery", selection, "--queryformat", query_format].map(str::to_owned));
        if matches!(
            query,
            RepositoryQuery::Available(_) | RepositoryQuery::Installed
        ) {
            args.push("--latest-limit=1".to_owned());
        }
        if matches!(query, RepositoryQuery::Available(None)) {
            args.push(format!("--arch={},noarch", std::env::consts::ARCH));
        }
        let package = match query {
            RepositoryQuery::Available(package) => package,
            RepositoryQuery::InstalledSizes(InstalledSizeQuery::Package(package))
            | RepositoryQuery::InstalledReasons(InstalledReasonQuery::Package(package))
            | RepositoryQuery::InstalledDetails(package) => Some(package),
            RepositoryQuery::InstalledSizes(InstalledSizeQuery::RequirementProviders(package)) => {
                args.push("--providers-of=requires".to_owned());
                Some(package)
            }
            RepositoryQuery::InstalledReasons(InstalledReasonQuery::RequiredBy(package)) => {
                Self::validate_query_selector(package)?;
                args.push(format!("--whatrequires={package}"));
                None
            }
            RepositoryQuery::Installed
            | RepositoryQuery::Unneeded
            | RepositoryQuery::InstalledSizes(InstalledSizeQuery::All) => None,
        };
        if let Some(name) = package {
            Self::validate_query_selector(name)?;
            args.push(name.to_owned());
        }
        Ok(args)
    }

    fn is_valid_rpm_name_field(field: &str) -> bool {
        !field.is_empty()
            && field
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+._-".contains(&byte))
    }

    /// Validate a DNF package name, architecture identity, or full NEVRA.
    /// RPM version syntax is local to this backend; generic package validators
    /// continue to reject epochs and RPM prerelease/postrelease modifiers.
    /// Rejects DNF5 `@group` specs and `/` paths symmetrically on both branches.
    pub fn validate_query_selector(selector: &str) -> Result<()> {
        if !selector.contains([':', '~', '^']) {
            crate::core::security::validate_package_name(selector)?;
            anyhow::ensure!(
                Self::is_valid_rpm_name_field(selector),
                "Invalid DNF selector name or architecture"
            );
            return Ok(());
        }
        let (name, evr, architecture) = super::dnf_advisory::split_nevra(selector)?;
        crate::core::security::validate_package_name(name)?;
        crate::core::security::validate_package_name(architecture)?;
        anyhow::ensure!(
            Self::is_valid_rpm_name_field(name) && Self::is_valid_rpm_name_field(architecture),
            "Invalid DNF selector name or architecture"
        );
        let (epoch_version, release) =
            evr.rsplit_once('-').context("DNF selector lacks release")?;
        let version = epoch_version
            .split_once(':')
            .map_or(epoch_version, |(_, version)| version);
        for field in [version, release] {
            anyhow::ensure!(
                !field.is_empty()
                    && field.len() <= 128
                    && field
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._+~^".contains(&byte)),
                "Invalid DNF selector version or release"
            );
        }
        Ok(())
    }

    /// Validate DNF install selectors without allowing unsealed local RPMs.
    #[doc(hidden)]
    pub fn validate_install_selectors(packages: &[String]) -> Result<()> {
        reject_unsealed_local_rpm_targets(packages)?;
        Self::validate_package_selectors(packages)
    }

    /// Validate operands passed to a native DNF package command.
    #[doc(hidden)]
    pub fn validate_package_selectors(packages: &[String]) -> Result<()> {
        packages
            .iter()
            .try_for_each(|package| Self::validate_query_selector(package))
    }

    async fn query_output(command: tokio::process::Command) -> Result<Vec<u8>> {
        Self::query_output_with_deadline(command, std::time::Duration::from_mins(1)).await
    }

    async fn query_output_with_deadline(
        command: tokio::process::Command,
        deadline: std::time::Duration,
    ) -> Result<Vec<u8>> {
        Self::controlled_query_output("DNF", command, deadline, None).await
    }

    async fn controlled_query_output(
        program: &str,
        command: tokio::process::Command,
        deadline: std::time::Duration,
        cancelled: Option<tokio::sync::oneshot::Receiver<()>>,
    ) -> Result<Vec<u8>> {
        let output = Self::capture_query(program, command, deadline, cancelled, false).await?;
        Self::require_query_success(program, &output)?;
        Ok(output.stdout)
    }

    fn require_query_success(program: &str, output: &std::process::Output) -> Result<()> {
        if output.status.success() {
            return Ok(());
        }
        let diagnostics = String::from_utf8_lossy(&output.stderr);
        if let Some(detail) = diagnostics
            .lines()
            .map(str::trim)
            .rfind(|line| !line.is_empty())
        {
            let detail = sanitize_terminal_diagnostic(detail);
            anyhow::bail!("{program} query failed: {}: {detail}", output.status);
        }
        anyhow::bail!("{program} query failed: {}", output.status);
    }

    const MAX_NATIVE_LINE_BYTES: usize = 64 * 1024;

    async fn capture_query_diagnostics(
        stderr: tokio::process::ChildStderr,
        forward: bool,
    ) -> std::io::Result<Vec<u8>> {
        let limit = Self::MAX_NATIVE_LINE_BYTES;
        let mut bytes = std::collections::VecDeque::new();
        let mut forward_budget = if forward { limit } else { 0 };
        Self::read_native_lines(stderr, |line| {
            if line.len() <= forward_budget {
                let raw = String::from_utf8_lossy(line);
                eprintln!("{}", sanitize_terminal_diagnostic(raw.trim_end()));
            }
            forward_budget = forward_budget.saturating_sub(line.len());
            // DNF puts the final error or preview outcome after progress.
            // Evict complete lines so a URL cannot be clipped before redaction.
            while bytes.len() + line.len() > limit {
                let oldest_line_bytes = bytes
                    .iter()
                    .position(|&byte| byte == b'\n')
                    .map_or(bytes.len(), |index| index + 1);
                bytes.drain(..oldest_line_bytes);
            }
            bytes.extend(line);
        })
        .await?;
        Ok(bytes.into())
    }

    async fn capture_query(
        program: &str,
        command: tokio::process::Command,
        deadline: std::time::Duration,
        cancelled: Option<tokio::sync::oneshot::Receiver<()>>,
        forward_diagnostics: bool,
    ) -> Result<std::process::Output> {
        Self::capture_query_with_stdin(
            program,
            command,
            None,
            deadline,
            cancelled,
            forward_diagnostics,
        )
        .await
    }

    async fn capture_query_with_stdin(
        program: &str,
        mut command: tokio::process::Command,
        stdin_payload: Option<&[u8]>,
        deadline: std::time::Duration,
        mut cancelled: Option<tokio::sync::oneshot::Receiver<()>>,
        forward_diagnostics: bool,
    ) -> Result<std::process::Output> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;
        if let Some(cancelled) = cancelled.as_mut() {
            anyhow::ensure!(
                matches!(
                    cancelled.try_recv(),
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                ),
                "{program} stored query cancelled before execution"
            );
        }
        let stdin_stdio = if stdin_payload.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        };
        let mut child = command
            .stdin(stdin_stdio)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("Could not start {program} query"))?;
        let result = {
            let operation = async {
                let child_stdin = if stdin_payload.is_some() {
                    Some(
                        child
                            .stdin
                            .take()
                            .with_context(|| format!("{program} stdin was not captured"))?,
                    )
                } else {
                    None
                };
                let stdout = child
                    .stdout
                    .take()
                    .with_context(|| format!("{program} stdout was not captured"))?;
                let stderr = child
                    .stderr
                    .take()
                    .with_context(|| format!("{program} stderr was not captured"))?;
                let write_stdin = async {
                    if let (Some(mut stdin), Some(payload)) = (child_stdin, stdin_payload) {
                        // Tolerate BrokenPipe when the child exits early (e.g.
                        // exit 75 when python3-libdnf5 is absent) before reading.
                        if let Err(error) = stdin.write_all(payload).await
                            && error.kind() != std::io::ErrorKind::BrokenPipe
                        {
                            return Err(anyhow::Error::from(error));
                        }
                        if let Err(error) = stdin.shutdown().await
                            && error.kind() != std::io::ErrorKind::BrokenPipe
                        {
                            return Err(anyhow::Error::from(error));
                        }
                    }
                    Ok(())
                };
                let output = async {
                    let mut bytes = Vec::new();
                    stdout
                        .take(MAX_OUTPUT_BYTES + 1)
                        .read_to_end(&mut bytes)
                        .await?;
                    anyhow::ensure!(
                        bytes.len() as u64 <= MAX_OUTPUT_BYTES,
                        "{program} query output exceeds 64 MiB"
                    );
                    Ok(bytes)
                };
                let diagnostics = async {
                    Ok(Self::capture_query_diagnostics(stderr, forward_diagnostics).await?)
                };
                let ((), stdout, stderr) = tokio::try_join!(write_stdin, output, diagnostics)?;
                let status = child
                    .wait()
                    .await
                    .with_context(|| format!("Could not wait for {program} query"))?;
                Ok(std::process::Output {
                    status,
                    stdout,
                    stderr,
                })
            };
            let cancellation = async {
                match cancelled {
                    Some(cancelled) => {
                        let _ = cancelled.await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                result = tokio::time::timeout(deadline, operation) => match result {
                    Ok(result) => result,
                    Err(error) => Err(anyhow::Error::new(error).context(format!("{program} query timed out after {} seconds", deadline.as_secs()))),
                },
                () = cancellation => Err(anyhow::anyhow!("{program} stored query cancelled")),
            }
        };
        if result.is_err() {
            if let Err(error) = child.start_kill() {
                tracing::debug!(%error, %program, "Query may have exited before cancellation kill");
            }
            child
                .wait()
                .await
                .with_context(|| format!("Could not reap {program} query"))?;
        }
        result
    }

    fn search_with_progress(
        &self,
        query: &str,
        progress: bool,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        let query_lower = query.to_lowercase();
        Box::pin(async move {
            let installed = self.load_installed_packages().await?;
            let command = Self::repository_command(RepositoryQuery::Available(None))?;
            let output = Self::capture_query(
                "DNF",
                command,
                std::time::Duration::from_mins(1),
                None,
                progress,
            )
            .await?;
            let installed = Self::order_installed_search_builds(&installed)?;
            Self::require_query_success("DNF", &output)?;
            Self::search_results(installed, &output.stdout, &query_lower)
        })
    }

    async fn owned_stored_transaction(
        mut command: tokio::process::Command,
        directory: tempfile::TempDir,
        deadline: std::time::Duration,
    ) -> Result<Option<(tempfile::TempDir, Vec<u8>)>> {
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        let _cancel_on_drop = CancelStoredQuery(Some(cancel));
        command.env("LC_ALL", "C");
        // Spawn a detached owner task on the current runtime so aborting the
        // caller signals cancellation and waits for child reaping before
        // dropping `directory`, without spinning up a nested Tokio runtime.
        let handle = tokio::spawn(async move {
            let output =
                Self::controlled_query_output("DNF", command, deadline, Some(cancelled)).await?;
            tokio::task::spawn_blocking(move || -> Result<_> {
                use std::io::Read;
                let path = directory.path().join("transaction.json");
                let metadata = match path.symlink_metadata() {
                    // DNF prints the empty-transaction line after any skipped packages.
                    Err(error)
                        if error.kind() == std::io::ErrorKind::NotFound
                            && output.trim_ascii_end().rsplit(|&byte| byte == b'\n').next()
                                == Some(b"Nothing to do.".as_slice()) =>
                    {
                        return Ok(None);
                    }
                    result => result.context("DNF5 did not store a transaction")?,
                };
                anyhow::ensure!(
                    metadata.is_file(),
                    "DNF stored transaction is not a regular file"
                );
                let file =
                    std::fs::File::open(path).context("Cannot read the stored DNF transaction")?;
                let mut bytes = Vec::new();
                file.take(64 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
                anyhow::ensure!(
                    bytes.len() <= 64 * 1024 * 1024,
                    "DNF stored transaction exceeds 64 MiB"
                );
                Ok(Some((directory, bytes)))
            })
            .await
            .context("DNF stored transaction reader failed")?
        });
        handle
            .await
            .context("DNF stored transaction owner failed")?
    }

    fn advisory_command(cache: &Path) -> Result<tokio::process::Command> {
        let cache = cache
            .to_str()
            .context("DNF advisory cache path is not UTF-8")?;
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        // A fresh user's cache can otherwise be populated from root's stale
        // cache even with --refresh. Use one audit-owned cache for both paths,
        // and disable plugins to match `dnf_advisory_lookup.py` semantics.
        command.args([
            "--disable-plugin=*".into(),
            format!("--setopt=cachedir={cache}"),
            format!("--setopt=system_cachedir={cache}"),
            "--setopt=cacheonly=none".into(),
        ]);
        Ok(command)
    }

    fn affected_installed_packages<'a>(
        rows: impl IntoIterator<Item = &'a super::dnf_advisory::ApplicableAdvisory>,
        installed: &[super::types::SecurityPackage],
        scope: InstalledAdvisoryMatch,
    ) -> Result<BTreeMap<String, Vec<crate::core::security::scan::InstalledIdentity>>> {
        use crate::core::security::scan::InstalledIdentity;
        use std::collections::btree_map::Entry;

        let mut by_name: HashMap<_, Vec<_>> = HashMap::new();
        for package in installed {
            if let Some(architecture) = package.architecture.as_deref() {
                by_name
                    .entry(package.name.as_str())
                    .or_default()
                    .push((architecture, package));
            }
        }

        let mut selected = BTreeMap::new();
        for row in rows {
            let Entry::Vacant(entry) = selected.entry(row.nevra.as_str()) else {
                continue;
            };
            let (name, evr, architecture) = super::dnf_advisory::split_nevra(&row.nevra)?;
            let mut affected = Vec::new();
            for &(installed_arch, package) in by_name.get(name).into_iter().flatten() {
                let matches = match scope {
                    InstalledAdvisoryMatch::Exact => installed_arch == architecture,
                    InstalledAdvisoryMatch::ArchitectureChange => {
                        installed_arch != architecture
                            && compatible_rpm_architectures(installed_arch, architecture)
                    }
                };
                if matches && rpm::compare_validated_pair(&package.version, evr)?.is_lt() {
                    affected.push(InstalledIdentity::from(package));
                }
            }
            anyhow::ensure!(
                scope == InstalledAdvisoryMatch::ArchitectureChange || !affected.is_empty(),
                "Advisory {} has no affected installed identity: {}",
                row.name,
                row.nevra
            );
            entry.insert(affected);
        }
        Ok(selected
            .into_iter()
            .map(|(nevra, affected)| (nevra.to_owned(), affected))
            .collect())
    }

    fn lock_advisory_cache(cache: &Path) -> Result<std::fs::File> {
        crate::core::paths::create_private_data_directory(cache)
            .with_context(|| format!("Could not create DNF advisory cache {}", cache.display()))?;
        #[cfg(unix)]
        let lock_file = {
            use std::os::unix::fs::MetadataExt;
            // Pin the cache directory fd with O_DIRECTORY | O_NOFOLLOW so
            // ownership checks, permission tightening (fchmod), and .lock
            // creation (openat) all target the same directory inode (CWE-59/367).
            let dir_fd = rustix::fs::openat(
                rustix::fs::CWD,
                cache,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .with_context(|| format!("Could not open DNF advisory cache {}", cache.display()))?;
            let dir_file = std::fs::File::from(dir_fd);
            let metadata = dir_file.metadata()?;
            anyhow::ensure!(
                metadata.uid() == rustix::process::geteuid().as_raw(),
                "DNF advisory cache must be owned by the current user"
            );
            if metadata.mode() & 0o077 != 0 {
                rustix::fs::fchmod(&dir_file, rustix::fs::Mode::from_raw_mode(0o700))?;
            }
            let lock_fd = rustix::fs::openat(
                &dir_file,
                ".lock",
                rustix::fs::OFlags::RDWR
                    | rustix::fs::OFlags::CREATE
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::from_raw_mode(0o600),
            )
            .with_context(|| format!("Could not open DNF advisory lock in {}", cache.display()))?;
            std::fs::File::from(lock_fd)
        };
        #[cfg(not(unix))]
        let lock_file = {
            let lock_path = cache.join(".lock");
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .open(&lock_path)
                .with_context(|| {
                    format!("Could not open DNF advisory lock {}", lock_path.display())
                })?
        };
        anyhow::ensure!(
            lock_file.metadata()?.is_file(),
            "DNF advisory cache lock must be a regular file"
        );
        lock_file
            .lock()
            .with_context(|| format!("Could not lock DNF advisory cache {}", cache.display()))?;
        Ok(lock_file)
    }

    /// Distinct exit code emitted by `dnf_advisory_lookup.py` solely when
    /// `python3-libdnf5` is not installed (`EX_TEMPFAIL`). All other failures
    /// (repo scope mismatch, row-bound overflow, malformed JSON, timeouts) fail
    /// closed per `PackageManager::security_audit`.
    const MISSING_LIBDNF5_EXIT_CODE: i32 = 75;

    async fn native_advisories(
        mode: AdvisoryLookup<'_>,
    ) -> Result<(
        super::dnf_advisory::AdvisoryRows,
        super::dnf_advisory::AdvisoryRows,
    )> {
        let cache = crate::core::paths::cache_dir().join("dnf-security");
        let lock_cache = cache.clone();
        // Hold an exclusive flock across all four advisory subprocesses
        // (refresh + cacheonly info + cacheonly repo info + libdnf5 lookup)
        // to prevent concurrent torn reads or TOCTOU cache overwrites.
        let _cache_lock =
            tokio::task::spawn_blocking(move || Self::lock_advisory_cache(&lock_cache)).await??;
        let mut outputs = Vec::with_capacity(2);
        for details in [false, true] {
            let mut command = Self::advisory_command(&cache)?;
            command.args(super::dnf_advisory::query_args(details));
            outputs.push(Self::query_output(command).await?);
        }
        let mut repositories = Self::advisory_command(&cache)?;
        repositories.args([
            "--cacheonly",
            REQUIRE_ALL_REPOSITORIES,
            "repo",
            "info",
            "--enabled",
            "--json",
        ]);
        let repository_ids =
            super::dnf_advisory::enabled_repository_ids(&Self::query_output(repositories).await?)?;
        let native = super::dnf_advisory::join_advisories(&outputs[0], &outputs[1])?;
        let supplemental = Self::cached_advisory_lookup(&cache, &repository_ids, mode).await?;
        Ok((native, supplemental))
    }

    fn parse_supplemental_lookup_output(
        output: &std::process::Output,
    ) -> Result<super::dnf_advisory::AdvisoryRows> {
        if output.status.code() == Some(Self::MISSING_LIBDNF5_EXIT_CODE) {
            let detail =
                sanitize_terminal_diagnostic(String::from_utf8_lossy(&output.stderr).trim());
            tracing::warn!("Supplemental Fedora advisory lookup unavailable: {detail}");
            return Ok(Vec::new());
        }
        Self::require_query_success("DNF", output)?;
        super::dnf_advisory::cached_lookup_result(&output.stdout)
    }

    async fn cached_advisory_lookup(
        cache: &Path,
        repository_ids: &BTreeSet<String>,
        lookup: AdvisoryLookup<'_>,
    ) -> Result<super::dnf_advisory::AdvisoryRows> {
        #[derive(serde::Serialize)]
        struct AdvisoryLookupRequest<'a> {
            expected_repositories: &'a BTreeSet<String>,
            subjects: &'a [String],
        }

        let (mode, subjects) = match lookup {
            AdvisoryLookup::ArchitectureChanges => ("architecture-changes", Vec::new()),
            AdvisoryLookup::Proposed(packages) => {
                let subjects: Vec<_> = packages
                    .iter()
                    .filter_map(|package| {
                        let architecture = package.architecture.as_deref()?;
                        let epoch = if package.version.contains(':') {
                            ""
                        } else {
                            "0:"
                        };
                        Some(format!(
                            "{}-{epoch}{}.{architecture}",
                            package.name, package.version
                        ))
                    })
                    .collect();
                if subjects.is_empty() {
                    return Ok(Vec::new());
                }
                ("proposed", subjects)
            }
        };
        anyhow::ensure!(
            subjects.len() <= 10_000
                && subjects.iter().map(|id| id.len() + 1).sum::<usize>() <= 512 * 1024,
            "Supplemental advisory subjects exceed their bound"
        );
        for subject in &subjects {
            Self::validate_query_selector(subject)?;
        }
        let repositories = serde_json::to_vec(repository_ids)?;
        anyhow::ensure!(
            repositories.len() <= 64 * 1024,
            "DNF repository scope exceeds its bound"
        );
        // Pass repository IDs and subjects over stdin JSON instead of argv to
        // avoid Linux execve(2) MAX_ARG_STRLEN / ARG_MAX E2BIG limits and
        // /proc/<pid>/cmdline exposure.
        let request = serde_json::to_vec(&AdvisoryLookupRequest {
            expected_repositories: repository_ids,
            subjects: &subjects,
        })?;
        let mut command: tokio::process::Command = match Self::native_package_command("python3") {
            Ok(command) => command.into(),
            Err(error) => {
                if error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                }) {
                    tracing::warn!(
                        "Supplemental Fedora advisory lookup unavailable (python3 not found): {error:#}"
                    );
                    return Ok(Vec::new());
                }
                return Err(error);
            }
        };
        command
            .args(["-I", "-B", "-c", include_str!("dnf_advisory_lookup.py")])
            .arg(cache)
            .arg(mode);
        let output = Self::capture_query_with_stdin(
            "DNF",
            command,
            Some(&request),
            std::time::Duration::from_secs(30),
            None,
            false,
        )
        .await?;
        Self::parse_supplemental_lookup_output(&output)
    }

    async fn native_history(since: Option<u64>) -> Result<Vec<NativeTransaction>> {
        let range = since.map_or_else(|| "last".to_owned(), |id| format!("{}..last", id.max(1)));
        // DNF can initialize its journal as root; an ordinary caller cannot.
        // Avoid an error message on a fresh default installation, but still ask
        // DNF for its effective path before deciding that there is no journal.
        let unprivileged = !is_root();
        let check_before_query = unprivileged
            && !Path::new("/usr/lib/sysimage/libdnf5")
                .join(DNF_HISTORY_DATABASE)
                .exists();
        if check_before_query
            && Self::native_history_is_missing()
                .await
                .is_ok_and(|missing| missing)
        {
            return Ok(Vec::new());
        }
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.args(["history", "info", "--json", &range]);
        let output = match Self::query_output(command).await {
            Err(_)
                if unprivileged
                    && !check_before_query
                    && Self::native_history_is_missing()
                        .await
                        .is_ok_and(|missing| missing) =>
            {
                return Ok(Vec::new());
            }
            result => result?,
        };
        let transactions: Vec<NativeTransaction> =
            serde_json::from_slice(&output).context("Invalid native DNF history")?;
        anyhow::ensure!(
            transactions.iter().all(|transaction| transaction.id > 0),
            "Invalid native transaction ID"
        );
        Ok(transactions)
    }

    async fn native_history_is_missing() -> Result<bool> {
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.arg("--dump-main-config");
        let config = Self::query_output(command).await?;
        Self::history_is_missing(std::str::from_utf8(&config)?)
    }

    fn history_is_missing(config: &str) -> Result<bool> {
        let effective = |key: &str| -> Result<&str> {
            let mut values = config.lines().filter_map(|line| {
                let (name, value) = line.split_once('=')?;
                (name.trim() == key).then(|| value.trim())
            });
            let value = values
                .next()
                .with_context(|| format!("Missing DNF {key}"))?;
            anyhow::ensure!(values.next().is_none(), "Ambiguous DNF {key}");
            Ok(value)
        };
        anyhow::ensure!(
            effective("installroot")? == "/",
            "Unexpected DNF install root"
        );
        let directory = Path::new(effective("transaction_history_dir")?);
        anyhow::ensure!(directory.is_absolute(), "Relative DNF history directory");
        match directory.join(DNF_HISTORY_DATABASE).symlink_metadata() {
            Ok(_) => Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(error).context("Cannot verify DNF history path"),
        }
    }

    fn native_outcome(transactions: &[NativeTransaction], comment: &str) -> Result<NativeOutcome> {
        let mut matching = transactions
            .iter()
            .filter(|transaction| transaction.comment == comment);
        let Some(transaction) = matching.next() else {
            return Ok(NativeOutcome::NoTransaction);
        };
        anyhow::ensure!(
            matching.next().is_none(),
            "Duplicate DNF transaction correlation"
        );
        match transaction.status.as_str() {
            "Ok" => Ok(NativeOutcome::Committed(Self::native_changes(
                &transaction.packages,
            )?)),
            "Error" => Ok(NativeOutcome::Failed),
            status => {
                // libdnf5 inserts a transaction row as STARTED and only replaces
                // that state from finish(OK|ERROR)
                // (libdnf5/transaction/transaction.hpp: TransactionState
                // { STARTED = 1, OK = 2, ERROR = 3 }, start(), finish()).
                // A row still marked STARTED was interrupted before it could
                // finish. Redo creates a separate transaction, not a terminal
                // state on this row, and can change packages/reasons again.
                // Do not infer success or initiate repair from this row.
                let command = if transaction.description.is_empty() {
                    "not recorded".to_owned()
                } else {
                    transaction.description.clone()
                };
                tracing::warn!(
                    "DNF transaction {} is still '{status}' after {} package action(s); \
                     recorded command: {command}",
                    transaction.id,
                    transaction.packages.len()
                );
                Ok(NativeOutcome::Interrupted {
                    id: transaction.id,
                    comment: transaction.comment.clone(),
                    status: status.to_owned(),
                    actions: transaction.packages.len(),
                    command,
                })
            }
        }
    }

    fn native_changes(
        packages: &[NativeTransactionPackage],
    ) -> Result<Vec<crate::core::history::PackageChange>> {
        use crate::core::history::PackageChange;
        let mut grouped: BTreeMap<(&str, &str), NativeVersionChanges> = BTreeMap::new();
        for package in packages {
            let (name, evr, architecture) = super::dnf_advisory::split_nevra(&package.nevra)?;
            let changes = grouped.entry((name, architecture)).or_default();
            match package.action.as_str() {
                "Install" | "Upgrade" | "Downgrade" => {
                    changes.added.insert(evr.to_owned());
                }
                "Remove" | "Replaced" => {
                    changes.removed.insert(evr.to_owned());
                }
                "Reinstall" => {
                    changes.removed.insert(evr.to_owned());
                    changes.added.insert(evr.to_owned());
                }
                "Reason Change" => {}
                action => anyhow::bail!("Unsupported native DNF action '{action}'"),
            }
        }
        let mut result = Vec::new();
        for ((name, architecture), changes) in grouped {
            let change = |old_version, new_version| PackageChange {
                name: name.to_owned(),
                architecture: Some(architecture.to_owned()),
                old_version,
                new_version,
                source: "dnf".to_owned(),
            };
            if changes.removed.len() == 1 && changes.added.len() == 1 {
                result.push(change(
                    changes.removed.into_iter().next(),
                    changes.added.into_iter().next(),
                ));
            } else {
                result.extend(
                    changes
                        .removed
                        .into_iter()
                        .map(|version| change(Some(version), None)),
                );
                result.extend(
                    changes
                        .added
                        .into_iter()
                        .map(|version| change(None, Some(version))),
                );
            }
        }
        Ok(result)
    }

    async fn execute_dnf(&self, args: Vec<String>) -> Result<()> {
        let action = args
            .iter()
            .find(|arg| !arg.starts_with('-'))
            .map(String::as_str);
        let needs_admission = matches!(action, Some("install" | "upgrade"));
        let removal = action == Some("remove");
        if needs_admission {
            crate::core::security::policy::require_native_plan_support("DNF")?;
        }
        let operation = if (needs_admission || removal) && !is_root() {
            crate::core::privilege::run_privileged_dnf(&args).await
        } else if needs_admission {
            self.execute_reviewed_transaction(&args).await
        } else if removal {
            self.execute_unprompted_removal(&args).await
        } else if is_root() {
            let arguments: Vec<_> = args.iter().map(String::as_str).collect();
            self.run_dnf(&arguments).await
        } else {
            let arguments: Vec<_> = args.iter().map(String::as_str).collect();
            crate::core::privilege::run_privileged_program("dnf", &arguments).await
        };
        self.invalidate_installed_cache();
        operation
    }

    async fn execute_unprompted_removal(&self, args: &[String]) -> Result<()> {
        let DnfAdmission::Remove {
            packages,
            comment,
            yes,
            ..
        } = Self::admission_request(args)?
        else {
            anyhow::bail!("DNF removal requires a removal request");
        };
        anyhow::ensure!(
            yes,
            "DNF library removal requires an explicit confirmation mode"
        );
        let Some(plan) = Self::prepare_removal(packages).await? else {
            return Ok(());
        };
        crate::core::security::SecurityPolicy::load_default()?;
        self.replay_removal_plan(plan, comment.map(str::to_owned))
            .await
    }

    /// Only fixed transaction modes and validated package selectors cross elevation.
    #[doc(hidden)]
    pub fn validate_admission_args(args: &[String]) -> Result<()> {
        Self::admission_request(args).map(|_| ())
    }

    fn admission_request(args: &[String]) -> Result<DnfAdmission<'_>> {
        anyhow::ensure!(
            args.len() <= 10_004,
            "DNF transaction has too many arguments"
        );
        let mut remaining = args;
        let mut correlation = None;
        if let Some(comment) = remaining
            .first()
            .and_then(|value| value.strip_prefix("--comment=omg-"))
        {
            let id = uuid::Uuid::parse_str(comment).context("Invalid DNF transaction comment")?;
            anyhow::ensure!(
                id.to_string() == comment,
                "Noncanonical DNF transaction comment"
            );
            correlation = remaining.first().map(String::as_str);
            remaining = &remaining[1..];
        }
        let cached = remaining
            .first()
            .is_some_and(|value| value == CACHED_UPGRADE_METADATA);
        if cached {
            remaining = &remaining[1..];
        }
        let [action, mode, packages @ ..] = remaining else {
            anyhow::bail!("Incomplete DNF admission request");
        };
        anyhow::ensure!(
            !cached || action == "upgrade",
            "Cached metadata mode is only supported for upgrades"
        );
        if action == "remove" {
            let (output, packages) = match packages {
                [flag, rest @ ..] if flag == "--quiet" => (OutputMode::Quiet, rest),
                [flag, rest @ ..] if flag == "--verbose" => (OutputMode::Verbose, rest),
                _ => (OutputMode::Plain, packages),
            };
            anyhow::ensure!(!packages.is_empty(), "Remove requires package operands");
            let yes = match mode.as_str() {
                "-y" => true,
                "--confirm" => false,
                _ => anyhow::bail!("Unsupported DNF removal mode"),
            };
            Self::validate_package_selectors(packages)?;
            return Ok(DnfAdmission::Remove {
                packages,
                comment: correlation,
                yes,
                output,
            });
        }
        anyhow::ensure!(
            matches!(action.as_str(), "install" | "upgrade") && mode == "-y",
            "Unsupported DNF admission request"
        );
        anyhow::ensure!(
            action != "upgrade" || packages.is_empty(),
            "System upgrade does not accept operands"
        );
        anyhow::ensure!(
            action != "install" || !packages.is_empty(),
            "Install requires package operands"
        );
        Self::validate_install_selectors(packages)?;
        if action == "upgrade" {
            Ok(DnfAdmission::Upgrade { cached })
        } else {
            Ok(DnfAdmission::Install)
        }
    }

    #[doc(hidden)]
    pub async fn execute_elevated_admission(args: &[String]) -> Result<()> {
        anyhow::ensure!(is_root(), "Native DNF admission requires root");
        anyhow::ensure!(
            super::resolve_backend()? == super::Backend::Fedora,
            "Native DNF admission requires the Fedora backend"
        );
        let manager = Self::new();
        match Self::admission_request(args)? {
            DnfAdmission::Install | DnfAdmission::Upgrade { .. } => {
                manager.execute_reviewed_transaction(args).await
            }
            DnfAdmission::Remove {
                packages,
                comment,
                yes,
                output,
            } => {
                crate::cli::modern_ui::configure_output(
                    u8::from(output == OutputMode::Verbose),
                    output == OutputMode::Quiet,
                );
                let Some(plan) = crate::cli::packages::review_fedora_removal(packages, yes).await?
                else {
                    return Ok(());
                };
                crate::cli::packages::common::report_removal(
                    packages,
                    manager.replay_removal_plan(plan, comment.map(str::to_owned)),
                )
                .await
            }
        }
    }

    async fn execute_reviewed_transaction(&self, args: &[String]) -> Result<()> {
        let (prepare_options, replay_options): (&[&str], &'static [&'static str]) =
            match Self::admission_request(args)? {
                DnfAdmission::Install | DnfAdmission::Upgrade { cached: false } => {
                    (&[REQUIRE_ALL_REPOSITORIES], &[REQUIRE_ALL_REPOSITORIES])
                }
                DnfAdmission::Upgrade { cached: true } => (
                    &[REQUIRE_ALL_REPOSITORIES],
                    &[REQUIRE_ALL_REPOSITORIES, CACHED_UPGRADE_METADATA],
                ),
                DnfAdmission::Remove { .. } => {
                    anyhow::bail!("DNF install/upgrade admission requires an install or upgrade");
                }
            };
        crate::core::security::policy::require_native_plan_support("DNF")?;
        anyhow::ensure!(
            is_root(),
            "DNF stored transaction must be prepared by its root owner"
        );
        let directory = Self::removal_preview_directory()?;
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command
            .args(prepare_options)
            .args(args)
            .arg(format!("--store={}", directory.path().display()));
        let Some((mut directory, bytes)) =
            Self::owned_stored_transaction(command, directory, std::time::Duration::from_mins(30))
                .await
                .context("Could not prepare a stored DNF5 installation transaction")?
        else {
            crate::cli::modern_ui::print_info("DNF reported no package changes");
            return Ok(());
        };
        let (inventory, reason_change_only) = Self::parse_proposed_transaction(&bytes)?;
        if inventory.is_empty() {
            anyhow::ensure!(
                reason_change_only,
                "DNF produced a stored install or upgrade transaction without any installation targets"
            );
        } else {
            let (directory_back, digest) = tokio::task::spawn_blocking(move || -> Result<_> {
                let digest = Self::stored_tree_digest(directory.path())?;
                Ok((directory, digest))
            })
            .await??;
            directory = directory_back;
            let context = serde_json::to_string(&("omg-native-dnf-stored-v1", args, &digest))?;
            let gaps = vec!["Fedora advisory matches are possible findings. Vendor fixed versions do not establish introduced ranges or branch applicability. CVE and disclosed zero-day coverage remains unknown. https://dnf5.readthedocs.io/en/stable/commands/advisory.8.html".into()];
            let source = PlannedDnfAdvisories;
            // `review_async` already runs post-consent `verify_async(&source)`.
            // Re-hashing the local stored tree immediately afterward binds the
            // reviewed digest to the on-disk replay inputs without a 3rd lookup.
            let _review = crate::core::security::package_review::review_async(
                &inventory, &context, &gaps, &source,
            )
            .await?;
            let (directory_back, checked) = tokio::task::spawn_blocking(move || -> Result<_> {
                let digest = Self::stored_tree_digest(directory.path())?;
                Ok((directory, digest))
            })
            .await??;
            directory = directory_back;
            anyhow::ensure!(
                checked == digest,
                "DNF stored artifacts or repository evidence changed after review"
            );
        }
        let comment = args
            .first()
            .filter(|value| value.starts_with("--comment=omg-"))
            .cloned();
        self.replay_stored_transaction(directory, replay_options, comment)
            .await
    }

    async fn replay_stored_transaction(
        &self,
        directory: tempfile::TempDir,
        options: &'static [&'static str],
        comment: Option<String>,
    ) -> Result<()> {
        anyhow::ensure!(
            is_root(),
            "DNF stored transactions require their root owner"
        );
        let mut args = options.to_vec();
        args.extend([
            "replay",
            directory.path().to_str().context("Invalid DNF plan path")?,
            "-y",
        ]);
        if let Some(comment) = comment.as_deref() {
            args.insert(0, comment);
        }
        let result = self.run_dnf(&args).await;
        self.invalidate_installed_cache();
        result
    }

    #[cfg(test)]
    fn proposed_inventory(bytes: &[u8]) -> Result<Vec<super::types::SecurityPackage>> {
        Self::parse_proposed_transaction(bytes).map(|(inventory, _)| inventory)
    }

    fn parse_proposed_transaction(
        bytes: &[u8],
    ) -> Result<(Vec<super::types::SecurityPackage>, bool)> {
        let transaction: StoredRemovalTransaction = serde_json::from_slice(bytes)
            .context("Invalid DNF5 stored installation transaction")?;
        anyhow::ensure!(
            transaction.version == "1.0",
            "Unsupported DNF stored transaction version"
        );
        anyhow::ensure!(
            transaction.groups.is_empty() && transaction.environments.is_empty(),
            "DNF group/environment changes require separate review support"
        );
        let mut inventory = Vec::new();
        let mut seen = BTreeSet::new();
        let mut has_reason_change = false;
        let mut has_other_non_install = false;
        for package in transaction.rpms {
            anyhow::ensure!(
                seen.insert((package.nevra.clone(), package.action.clone())),
                "Duplicate DNF stored transaction operation"
            );
            match package.action.as_str() {
                "Remove" | "Replaced" => {
                    has_other_non_install = true;
                    continue;
                }
                "Reason Change" => {
                    super::dnf_advisory::package_identity(&package.nevra)?;
                    has_reason_change = true;
                    continue;
                }
                "Install" | "Upgrade" | "Downgrade" | "Reinstall" => {}
                _ => anyhow::bail!("Unsupported DNF stored action: {}", package.action),
            }
            let (name, evr, architecture) = super::dnf_advisory::split_nevra(&package.nevra)?;
            inventory.push(super::types::SecurityPackage {
                origin: super::types::SecurityOrigin::DistributionPackage,
                name: name.into(),
                version: evr.into(),
                advisory_source: None,
                architecture: Some(architecture.into()),
                description: String::new(),
                licenses: Vec::new(),
            });
        }
        inventory.sort_by(|left, right| {
            (&left.name, &left.version, &left.architecture).cmp(&(
                &right.name,
                &right.version,
                &right.architecture,
            ))
        });
        let reason_change_only =
            inventory.is_empty() && has_reason_change && !has_other_non_install;
        Ok((inventory, reason_change_only))
    }

    fn stored_tree_digest(root: &Path) -> Result<String> {
        use sha2::{Digest, Sha256};
        use std::io::Read;
        let mut hash = Sha256::new();
        let mut pending = vec![root.to_owned()];
        let mut files = BTreeMap::new();
        let mut count = 0usize;
        let mut total = 0u64;
        while let Some(path) = pending.pop() {
            count += 1;
            anyhow::ensure!(count <= 100_000, "DNF stored tree has too many entries");
            let metadata = path.symlink_metadata()?;
            anyhow::ensure!(
                !metadata.file_type().is_symlink(),
                "DNF stored tree contains a symlink"
            );
            if metadata.is_dir() {
                for entry in std::fs::read_dir(&path)? {
                    anyhow::ensure!(
                        pending.len() + count < 100_000,
                        "DNF stored tree has too many entries"
                    );
                    pending.push(entry?.path());
                }
            } else {
                anyhow::ensure!(
                    metadata.is_file(),
                    "DNF stored tree contains a nonregular file"
                );
                total = total
                    .checked_add(metadata.len())
                    .context("DNF stored tree size overflow")?;
                anyhow::ensure!(
                    total <= 32 * 1024 * 1024 * 1024,
                    "DNF stored tree exceeds 32 GiB"
                );
                files.insert(path.strip_prefix(root)?.to_owned(), (path, metadata.len()));
            }
        }
        let mut buffer = vec![0u8; 64 * 1024];
        for (relative, (path, length)) in files {
            let encoded = serde_json::to_vec(&relative)?;
            hash.update((encoded.len() as u64).to_be_bytes());
            hash.update(encoded);
            hash.update(length.to_be_bytes());
            let mut options = std::fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
            }
            let mut file = options.open(&path)?;
            anyhow::ensure!(
                file.metadata()?.is_file(),
                "DNF stored tree contains a nonregular file"
            );
            let mut read = 0u64;
            loop {
                let length = file.read(&mut buffer)?;
                if length == 0 {
                    break;
                }
                read += length as u64;
                anyhow::ensure!(
                    read <= 32 * 1024 * 1024 * 1024,
                    "DNF stored file grew beyond limit"
                );
                hash.update(&buffer[..length]);
            }
            anyhow::ensure!(read == length, "DNF stored file changed while hashing");
        }
        Ok(hex::encode(hash.finalize()))
    }

    async fn recorded_mutation(
        &self,
        kind: crate::core::history::TransactionType,
        args: Vec<String>,
        history: Option<&crate::core::history::HistoryManager>,
    ) -> Result<Option<usize>> {
        Self::record_native_mutation(kind, history, |comment| {
            let mut args = args;
            if let Some(comment) = comment {
                args.insert(0, comment);
            }
            self.execute_dnf(args)
        })
        .await
    }

    async fn record_native_mutation<F>(
        kind: crate::core::history::TransactionType,
        history: Option<&crate::core::history::HistoryManager>,
        operation: impl FnOnce(Option<String>) -> F,
    ) -> Result<Option<usize>>
    where
        F: Future<Output = Result<()>>,
    {
        let Some(history) = history.filter(|_| !crate::core::privilege::parent_owns_history())
        else {
            return operation(None).await.map(|()| None);
        };
        let before = Self::native_history(None)
            .await?
            .iter()
            .map(|transaction| transaction.id)
            .max()
            .unwrap_or(0);
        let comment = format!("omg-{}", uuid::Uuid::new_v4());
        let operation = operation(Some(format!("--comment={comment}"))).await;
        let observed = match Self::native_history(Some(before)).await {
            Ok(transactions) => Self::native_outcome(&transactions, &comment),
            Err(error) => Err(error),
        };
        // Observing a non-terminal journal row must not initiate another
        // package mutation. A redo would need its own correlation and native
        // state proof, plus explicit confirmation/elevation/deadline policy.
        Self::record_native_result(kind, history, operation, observed).map(Some)
    }

    fn record_native_result(
        kind: crate::core::history::TransactionType,
        history: &crate::core::history::HistoryManager,
        operation: Result<()>,
        observed: Result<NativeOutcome>,
    ) -> Result<usize> {
        let persistence = match observed {
            Ok(NativeOutcome::NoTransaction) if operation.is_ok() => Ok(0),
            Ok(NativeOutcome::NoTransaction | NativeOutcome::Failed) => history
                .add_transaction(kind, Vec::new(), false)
                .and_then(|()| {
                    anyhow::ensure!(
                        operation.is_err(),
                        "DNF reported a failed journal transaction after command success"
                    );
                    Ok(0)
                }),
            Ok(NativeOutcome::Committed(changes)) => {
                let count = changes.len();
                history.add_transaction(kind, changes, true).map(|()| count)
            }
            Ok(NativeOutcome::Interrupted {
                id,
                comment,
                status,
                actions,
                command,
            }) => Err(anyhow::anyhow!(
                "DNF transaction {id} with comment '{comment}' has unresolved status '{status}' for {actions} \
                 package action(s); recorded command: {command}. Automatic recovery was not attempted; \
                 inspect native DNF history and package state before deciding on recovery"
            )),
            Err(error) => Err(error),
        };
        match (operation, persistence) {
            (Ok(()), Ok(count)) => Ok(count),
            (Err(error), Ok(_)) => Err(error),
            (Ok(()), Err(error)) => {
                Err(error.context("DNF operation succeeded but its history could not be recorded"))
            }
            (Err(operation), Err(history)) => anyhow::bail!(
                "DNF operation failed: {operation:#}; history recording also failed: {history:#}"
            ),
        }
    }

    fn parse_versioned_packages(output: &[u8]) -> Result<Vec<VersionedPackage>> {
        let text = std::str::from_utf8(output).context("DNF version query is not UTF-8")?;
        text.lines()
            .filter(|line| !line.is_empty())
            .map(|line| {
                let fields: Vec<_> = line.split('\t').take(5).collect();
                anyhow::ensure!(fields.len() == 4, "DNF version row must have four fields");
                Self::validate_versioned_fields(&fields)?;
                Ok(VersionedPackage {
                    name: fields[0].to_owned(),
                    architecture: fields[1].to_owned(),
                    version: fields[2].to_owned(),
                    repository: fields[3].to_owned(),
                })
            })
            .collect()
    }

    fn validate_versioned_fields(fields: &[&str]) -> Result<()> {
        anyhow::ensure!(
            fields.iter().all(|field| !field.is_empty()
                && !field
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control())),
            "DNF version row has an invalid field"
        );
        Ok(())
    }

    fn parse_package_listing(output: &[u8], heading: &str) -> Result<Vec<VersionedPackage>> {
        let text = std::str::from_utf8(output).context("DNF package listing is not UTF-8")?;
        let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
        let Some(header) = lines.next() else {
            return Ok(Vec::new());
        };
        anyhow::ensure!(header == heading, "Invalid DNF package listing heading");
        lines
            .map(|line| Self::parse_package_listing_row(line, None))
            .collect()
    }

    fn parse_package_listing_row(
        line: &str,
        default_repository: Option<&str>,
    ) -> Result<VersionedPackage> {
        let mut fields = line.split_ascii_whitespace();
        let name_arch = fields
            .next()
            .context("DNF package listing row lacks a name")?;
        let version = fields
            .next()
            .context("DNF package listing row lacks a version")?;
        let repository = fields
            .next()
            .or(default_repository)
            .context("DNF package listing row lacks a repository")?;
        anyhow::ensure!(
            fields.next().is_none(),
            "DNF package listing row has extra fields"
        );
        let (name, architecture) = name_arch
            .rsplit_once('.')
            .context("DNF package listing row lacks architecture")?;
        Self::validate_versioned_fields(&[name, architecture, version, repository])?;
        Ok(VersionedPackage {
            name: name.to_owned(),
            architecture: architecture.to_owned(),
            version: version.to_owned(),
            repository: repository.to_owned(),
        })
    }

    fn parse_replacement_listing(
        output: &[u8],
    ) -> Result<BTreeMap<(String, String), ReplacementCandidate>> {
        let text = std::str::from_utf8(output).context("DNF replacement listing is not UTF-8")?;
        let mut lines = text.lines().filter(|line| !line.trim().is_empty());
        let Some(header) = lines.next() else {
            return Ok(BTreeMap::new());
        };
        anyhow::ensure!(
            header.trim() == "Obsoleting packages",
            "Invalid DNF replacement heading"
        );
        let mut groups: Vec<(VersionedPackage, Vec<ReplacedRpm>)> = Vec::new();
        for line in lines {
            if let Some(row) = line.strip_prefix("    ") {
                // DNF's text table indents the installed identities. Old
                // packages can lack a recorded source repository.
                let old = Self::parse_package_listing_row(row, Some("<unknown>"))?;
                groups
                    .last_mut()
                    .context("DNF replacement row has no candidate")?
                    .1
                    .push(ReplacedRpm {
                        name: old.name,
                        architecture: old.architecture,
                        version: old.version,
                    });
            } else {
                anyhow::ensure!(
                    !line.starts_with(char::is_whitespace),
                    "Invalid DNF replacement indentation"
                );
                groups.push((Self::parse_package_listing_row(line, None)?, Vec::new()));
            }
        }
        let mut candidates = BTreeMap::<_, ReplacementCandidate>::new();
        for (candidate, mut replaces) in groups {
            anyhow::ensure!(
                !replaces.is_empty(),
                "DNF replacement candidate has no installed identities"
            );
            replaces.sort_unstable();
            replaces.dedup();
            let key = (candidate.name, candidate.architecture);
            // Keep the first mirror on an RPM tie, regardless of spelling.
            if candidates.get(&key).is_some_and(|prior| {
                !rpm::evr::compare_pair(&candidate.version, &prior.new_version).is_gt()
            }) {
                continue;
            }
            candidates.insert(
                key,
                ReplacementCandidate {
                    new_version: candidate.version,
                    repo: candidate.repository,
                    replaces,
                },
            );
        }
        Ok(candidates)
    }

    async fn update_listing(args: &[&str]) -> Result<Vec<u8>> {
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.env("LC_ALL", "C").args(args);
        Self::query_output(command).await
    }

    pub(crate) async fn replacement_candidates()
    -> Result<BTreeMap<(String, String), ReplacementCandidate>> {
        let mut args = UPGRADE_QUERY_ARGS;
        args[5] = "--obsoletes";
        Self::parse_replacement_listing(&Self::update_listing(&args).await?)
    }

    /// Count available upgrade and replacement candidates from the current cache.
    ///
    /// # Errors
    /// Returns an error when any enabled repository or its listing is unavailable.
    pub async fn update_count() -> Result<usize> {
        let (upgrades, replacements) = tokio::try_join!(
            Self::update_listing(&UPGRADE_QUERY_ARGS),
            Self::replacement_candidates(),
        )?;
        let upgrades = Self::parse_package_listing(&upgrades, "Available upgrades")?;
        Ok(upgrades
            .iter()
            .map(|candidate| (candidate.name.as_str(), candidate.architecture.as_str()))
            .chain(
                replacements
                    .keys()
                    .map(|(name, arch)| (name.as_str(), arch.as_str())),
            )
            .collect::<BTreeSet<_>>()
            .len())
    }

    async fn match_updates(
        installed: &[VersionedPackage],
        upgrades: &[VersionedPackage],
    ) -> Result<Vec<UpdateInfo>> {
        let mut by_name: HashMap<&str, Vec<&VersionedPackage>> = HashMap::new();
        for package in installed {
            let installed = by_name.entry(package.name.as_str()).or_default();
            anyhow::ensure!(
                !installed
                    .iter()
                    .any(|other| other.architecture == package.architecture),
                "DNF returned duplicate installed name/architecture"
            );
            installed.push(package);
        }
        let mut updates = Vec::with_capacity(upgrades.len());
        let mut seen = BTreeSet::new();
        for candidate in upgrades {
            let arch = candidate.architecture.as_str();
            // DNF has already filtered by repository priority and latest EVR.
            // Tied mirrors are alternative sources for the same update.
            if !seen.insert((candidate.name.as_str(), arch)) {
                continue;
            }
            let same_name = by_name
                .get(candidate.name.as_str())
                .map(Vec::as_slice)
                .unwrap_or_default();
            let mut compatible = same_name
                .iter()
                .filter(|package| compatible_rpm_architectures(&package.architecture, arch));
            let mut old = compatible.next().with_context(|| {
                format!(
                    "DNF upgrade {}.{arch} has no matching installed package",
                    candidate.name
                )
            })?;
            // When noarch crosses architectures, use the newest compatible
            // installed EVR, the same version DNF compares against.
            for package in compatible {
                if rpm::compare_update_versions(&package.version, &old.version)
                    .await?
                    .is_gt()
                {
                    old = package;
                }
            }
            anyhow::ensure!(
                rpm::compare_update_versions(&candidate.version, &old.version)
                    .await?
                    .is_gt(),
                "DNF upgrade {}.{arch} {} is not newer than installed {}",
                candidate.name,
                candidate.version,
                old.version
            );
            updates.push(UpdateInfo {
                architecture: Some(candidate.architecture.clone()),
                name: candidate.name.clone(),
                old_version: old.version.clone(),
                new_version: candidate.version.clone(),
                repo: candidate.repository.clone(),
            });
        }
        Ok(updates)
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

    async fn unneeded_packages() -> Result<Vec<VersionedPackage>> {
        let output = Self::repository_output(RepositoryQuery::Unneeded).await?;
        Self::parse_versioned_packages(&output)
    }

    #[doc(hidden)]
    pub async fn orphan_count() -> Result<usize> {
        Ok(Self::unneeded_packages().await?.len())
    }

    pub(crate) async fn preview_orphan_cleanup() -> Result<DnfTransactionPreview> {
        Self::preview_declined_transaction(["--cacheonly", "autoremove"]).await
    }

    pub(crate) async fn preview_cached_upgrade() -> Result<DnfTransactionPreview> {
        Self::preview_declined_transaction(CACHED_UPGRADE_PREVIEW_ARGS).await
    }

    pub(crate) async fn preview_removal(packages: &[String]) -> Result<DnfTransactionPreview> {
        Self::validate_package_selectors(packages)?;
        Self::preview_declined_transaction(
            ["--cacheonly", "remove"]
                .into_iter()
                .chain(packages.iter().map(String::as_str)),
        )
        .await
    }

    pub(crate) async fn preview_install(packages: &[String]) -> Result<DnfTransactionPreview> {
        Self::validate_install_selectors(packages)?;
        Self::preview_declined_transaction(
            std::iter::once("install").chain(packages.iter().map(String::as_str)),
        )
        .await
    }

    async fn preview_declined_transaction<'a>(
        args: impl IntoIterator<Item = &'a str>,
    ) -> Result<DnfTransactionPreview> {
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command
            .env("LC_ALL", "C")
            .args(["--color=never", "--setopt=assumeyes=false", "--assumeno"])
            .args(args);
        let output = Self::capture_query(
            "DNF",
            command,
            std::time::Duration::from_mins(1),
            None,
            false,
        )
        .await?;
        Self::transaction_preview_output(&output)
    }

    fn transaction_preview_output(output: &std::process::Output) -> Result<DnfTransactionPreview> {
        let redact = |text: &str| {
            let mut output = String::with_capacity(text.len());
            for line in text.split_inclusive('\n') {
                let (line, newline) = line
                    .strip_suffix('\n')
                    .map_or((line, ""), |line| (line, "\n"));
                output.push_str(&sanitize_terminal_diagnostic(line));
                output.push_str(newline);
            }
            output
        };
        let plan = String::from_utf8_lossy(&output.stdout);
        let diagnostics = String::from_utf8_lossy(&output.stderr);
        // DNF5 exits 1 after displaying a nonempty plan that --assumeno declined.
        if output.status.code() == Some(1)
            && !plan.trim().is_empty()
            && let Some(prefix) = diagnostics
                .trim_end()
                .strip_suffix("Operation aborted by the user.")
            && (prefix.is_empty() || prefix.ends_with('\n'))
        {
            return Ok(DnfTransactionPreview {
                plan: redact(&plan),
                diagnostics: redact(prefix.trim_end()),
                has_changes: true,
            });
        }
        if !output.status.success() && !diagnostics.trim().is_empty() {
            let diagnostics = redact(diagnostics.trim());
            anyhow::bail!("DNF query failed ({})\n{diagnostics}", output.status);
        }
        Self::require_query_success("DNF", output)?;
        Ok(DnfTransactionPreview {
            plan: redact(&plan),
            diagnostics: redact(&diagnostics),
            has_changes: false,
        })
    }

    pub(crate) async fn cleanup(
        &self,
        operation: DnfCleanup,
        history: Option<&crate::core::history::HistoryManager>,
    ) -> Result<()> {
        match operation {
            DnfCleanup::Orphans { yes } => {
                let mut arguments = vec!["autoremove".to_owned()];
                if yes {
                    arguments.push("--assumeyes".to_owned());
                } else {
                    // The CLI owns opt-in. DNF's config may skip the prompt or
                    // select yes when the user's answer is blank.
                    arguments.extend(
                        ["--setopt=assumeyes=false", "--setopt=defaultyes=false"]
                            .map(str::to_owned),
                    );
                }
                self.recorded_mutation(
                    crate::core::history::TransactionType::Remove,
                    arguments,
                    history,
                )
                .await
                .map(|_| ())
            }
            DnfCleanup::PackageCache => {
                self.execute_dnf(vec!["clean".to_owned(), "packages".to_owned()])
                    .await
            }
        }
    }

    async fn run_dnf(&self, args: &[&str]) -> Result<()> {
        if args
            .iter()
            .copied()
            .find(|arg| !arg.starts_with('-'))
            .is_some_and(|arg| matches!(arg, "install" | "upgrade"))
        {
            crate::core::security::policy::require_native_plan_support("DNF")?;
        }
        let mut cmd = Self::native_package_command("dnf")?;

        let targets = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        crate::core::security::audit::record_operation("dnf", &targets, "attempt")?;
        cmd.args(args);
        let status =
            Self::run_native_command_async(cmd.into(), args == ["clean", "packages"]).await;
        let succeeded = status.as_ref().is_ok_and(std::process::ExitStatus::success);
        if succeeded {
            self.invalidate_installed_cache();
        }
        let audit_result = crate::core::security::audit::record_operation(
            "dnf",
            &targets,
            if succeeded { "succeeded" } else { "failed" },
        );

        let command_result = match status {
            Ok(exit) if exit.success() => Ok(()),
            Ok(exit) => Err(anyhow::anyhow!("dnf command failed with status {exit}")),
            Err(err) => Err(err.into()),
        };
        match (command_result, audit_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(cmd_err), Ok(())) => Err(cmd_err),
            (Ok(()), Err(audit_err)) => {
                Err(audit_err.context("dnf command succeeded, but audit persistence failed"))
            }
            (Err(cmd_err), Err(audit_err)) => Err(anyhow::anyhow!(
                "{cmd_err:#}; audit persistence also failed: {audit_err:#}"
            )),
        }
    }

    /// Run DNF synchronously for callers outside async `DnfPackageManager`
    /// methods (such as privileged elevation). Foreground transactions retain
    /// stdout for prompts and progress; cache cleanup also inspects stdout.
    pub(crate) fn run_native_command(
        command: std::process::Command,
        cache_cleanup: bool,
    ) -> std::io::Result<std::process::ExitStatus> {
        let drive = move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(Self::run_native_command_async(
                command.into(),
                cache_cleanup,
            ))
        };
        if tokio::runtime::Handle::try_current().is_err() {
            return drive();
        }
        std::thread::Builder::new()
            .spawn(drive)?
            .join()
            .map_err(|_| std::io::Error::other("DNF command owner panicked"))?
    }

    async fn run_native_command_async(
        mut command: tokio::process::Command,
        cache_cleanup: bool,
    ) -> std::io::Result<std::process::ExitStatus> {
        if cache_cleanup {
            command
                .env("LC_ALL", "C")
                .stdout(std::process::Stdio::piped());
        }
        Self::native_command_status(command, cache_cleanup).await
    }

    async fn native_command_status(
        mut command: tokio::process::Command,
        cache_cleanup: bool,
    ) -> std::io::Result<std::process::ExitStatus> {
        #[derive(Clone, Copy)]
        enum TerminalStream {
            Stdout,
            Stderr,
        }

        let mut child = command.stderr(std::process::Stdio::piped()).spawn()?;
        let stdout = child.stdout.take();
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| std::io::Error::other("DNF child process stderr was not piped"))?;
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(TerminalStream, String)>(256);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        // Only the dedicated relay thread blocks SIGPIPE. DNF has already
        // spawned, and the thread exits without unblocking a pending signal.
        let forward = std::thread::Builder::new()
            .spawn(move || {
                use std::io::Write as _;

                #[cfg(unix)]
                {
                    use nix::sys::signal::{SigSet, Signal};
                    let mut signals = SigSet::empty();
                    signals.add(Signal::SIGPIPE);
                    if signals.thread_block().is_err() {
                        let _ = done_tx.send(());
                        return;
                    }
                }
                let mut stdout_term = std::io::stdout();
                let mut stderr_term = std::io::stderr();
                let mut stdout_open = true;
                let mut stderr_open = true;
                while let Some((stream, line)) = rx.blocking_recv() {
                    match stream {
                        TerminalStream::Stdout if stdout_open => {
                            stdout_open = stdout_term.write_all(line.as_bytes()).is_ok();
                        }
                        TerminalStream::Stderr if stderr_open => {
                            stderr_open = stderr_term.write_all(line.as_bytes()).is_ok();
                        }
                        TerminalStream::Stdout | TerminalStream::Stderr => {}
                    }
                    if !stdout_open && !stderr_open {
                        break;
                    }
                }
                if stdout_open && let Err(error) = stdout_term.flush() {
                    tracing::debug!(%error, "Could not flush DNF stdout diagnostics to terminal");
                }
                if stderr_open && let Err(error) = stderr_term.flush() {
                    tracing::debug!(%error, "Could not flush DNF stderr diagnostics to terminal");
                }
                let _ = done_tx.send(());
            })
            .is_ok();
        let mut removal_failed = false;
        let mut repository_failed = false;
        let (status, diagnostic_result) = {
            let diagnostics = async {
                let stdout = async {
                    if let Some(stdout) = stdout {
                        Self::forward_native_lines(
                            stdout,
                            TerminalStream::Stdout,
                            &tx,
                            forward,
                            |line| {
                                removal_failed |= Self::cache_cleanup_report_has_errors(line);
                            },
                        )
                        .await?;
                    }
                    Ok(())
                };
                let stderr = Self::forward_native_lines(
                    stderr,
                    TerminalStream::Stderr,
                    &tx,
                    forward,
                    |line| {
                        repository_failed |= cache_cleanup
                            && line.starts_with("Failed to cleanup repository cache in path ");
                    },
                );
                let (stdout, stderr) = tokio::join!(stdout, stderr);
                stdout.and(stderr)
            };
            tokio::pin!(diagnostics);
            tokio::select! {
                result = &mut diagnostics => (child.wait().await?, result),
                status = child.wait() => {
                    // Descendants can retain pipes after DNF itself has exited.
                    let result = tokio::time::timeout(
                        std::time::Duration::from_secs(1),
                        &mut diagnostics,
                    ).await.unwrap_or_else(|_| Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "Timed out reading DNF diagnostics",
                    )));
                    (status?, result)
                }
            }
        };
        drop(tx);
        if forward {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), done_rx).await;
        }
        if cache_cleanup && status.success() {
            if removal_failed || repository_failed {
                return Err(std::io::Error::other(
                    "DNF reported package cache cleanup errors",
                ));
            }
            diagnostic_result?;
        } else if let Err(error) = diagnostic_result {
            tracing::debug!(%error, "Could not forward DNF diagnostics");
        }
        Ok(status)
    }

    fn cache_cleanup_report_has_errors(line: &str) -> bool {
        // DNF5 can exit zero even after reporting failed cache deletions.
        line.strip_prefix("Removed ")
            .and_then(|line| line.rsplit_once("). "))
            .and_then(|(_, report)| report.strip_suffix(" errors occurred."))
            .and_then(|count| count.parse::<u64>().ok())
            .is_some_and(|count| count != 0)
    }

    async fn read_native_lines(
        input: impl tokio::io::AsyncRead + Unpin,
        mut inspect_line: impl FnMut(&[u8]),
    ) -> std::io::Result<()> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

        let mut reader = BufReader::new(input);
        let mut line = Vec::new();
        let mut discarding_line = false;
        loop {
            line.clear();
            let count = (&mut reader)
                .take(Self::MAX_NATIVE_LINE_BYTES as u64 + 1)
                .read_until(b'\n', &mut line)
                .await?;
            if count == 0 {
                break;
            }
            if discarding_line || count > Self::MAX_NATIVE_LINE_BYTES {
                discarding_line = !line.ends_with(b"\n");
                continue;
            }
            inspect_line(&line);
        }
        Ok(())
    }

    async fn forward_native_lines<S: Copy>(
        input: impl tokio::io::AsyncRead + Unpin,
        stream: S,
        tx: &tokio::sync::mpsc::Sender<(S, String)>,
        mut forward: bool,
        mut inspect_line: impl FnMut(&str),
    ) -> std::io::Result<()> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

        let mut reader = BufReader::new(input);
        let mut line = Vec::new();
        let mut discarding_line = false;
        loop {
            line.clear();
            let count = (&mut reader)
                .take(Self::MAX_NATIVE_LINE_BYTES as u64 + 1)
                .read_until(b'\n', &mut line)
                .await?;
            if count == 0 {
                break;
            }
            if discarding_line || count > Self::MAX_NATIVE_LINE_BYTES {
                discarding_line = !line.ends_with(b"\n");
                continue;
            }
            let raw = String::from_utf8_lossy(&line);
            let raw = raw.trim_end_matches(['\r', '\n']);
            inspect_line(raw);
            if forward {
                let mut safe = sanitize_terminal_diagnostic(raw);
                safe.push('\n');
                // Continue inspecting after a log reader closes its pipe.
                forward = tx.send((stream, safe)).await.is_ok();
            }
        }
        Ok(())
    }
}

impl PackageManager for DnfPackageManager {
    fn installed_catalog_observation(
        &self,
    ) -> Result<Option<Arc<dyn super::InstalledCatalogObservation>>> {
        let path = self
            .rpm_database
            .sqlite_path()?
            .context("RPM catalog observation requires a SQLite database")?;
        let database = RpmDatabaseObservation::read(&path)
            .context("Cannot observe RPM SQLite inventory for daemon catalog")?;
        Ok(Some(Arc::new(RpmInstalledCatalogObservation {
            source: self.rpm_database.clone(),
            path,
            database,
        })))
    }

    fn observed_package_index(
        &self,
    ) -> Pin<
        Box<dyn Future<Output = Result<Option<super::traits::ObservedPackageIndex>>> + Send + '_>,
    > {
        use super::InstalledCatalogObservation as _;
        Box::pin(async move {
            for _ in 0..3 {
                let (paths, config) = Self::search_repository_paths().await?;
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
                    let rpm = owner
                        .installed_catalog_observation()?
                        .context("Cannot observe the installed RPM search catalog")?;
                    let observation = catalog::PackageCatalog::new(rpm, paths, refresh_at)?;
                    Ok((observation.configuration_matches(&config)?).then_some(observation))
                })
                .await??;
                let Some(observation) = observation else {
                    continue;
                };
                let (installed, available) = tokio::try_join!(
                    self.load_installed_packages(),
                    Self::search_cached_repositories(&admitted),
                )?;
                let installed = Self::order_installed_search_builds(&installed)?;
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
        Box::pin(async {
            let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
            // Query every installed version and architecture, even excluded
            // packages. Installed inventory needs no repository metadata.
            command.args([
                "--cacheonly",
                "--setopt=disable_excludes=*",
                "repoquery",
                "--installed",
                "--queryformat",
                "%{name}\t%{arch}\t%{epoch}:%{version}-%{release}\t%{repoid}\\n",
            ]);
            let output = Self::query_output(command).await?;
            Ok(Self::parse_versioned_packages(&output)?
                .into_iter()
                .map(|package| super::types::SecurityPackage {
                    origin: crate::package_managers::types::SecurityOrigin::DistributionPackage,
                    name: package.name,
                    version: package.version,
                    advisory_source: None,
                    architecture: Some(package.architecture),
                    description: String::new(),
                    licenses: Vec::new(),
                })
                .collect())
        })
    }

    fn sbom_inventory(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<super::types::SbomPackage>>> + Send + '_>> {
        Box::pin(async {
            let mut command = Self::rpm_query_command()?;
            command.args(["-qa", "--qf", Self::RPM_SBOM_QUERY_FORMAT]);
            let output = Self::controlled_query_output(
                "RPM",
                command,
                std::time::Duration::from_mins(1),
                None,
            )
            .await?;
            Self::parse_rpm_sbom_inventory(&output)
        })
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
                )?;
                let possible = Self::affected_installed_packages(
                    supplemental.iter().map(|(row, _)| row),
                    &installed,
                    InstalledAdvisoryMatch::ArchitectureChange,
                )?;
                let mut before = installed;
                let compare_identity =
                    |a: &super::types::SecurityPackage, b: &super::types::SecurityPackage| {
                        (&a.name, &a.version, &a.architecture).cmp(&(
                            &b.name,
                            &b.version,
                            &b.architecture,
                        ))
                    };
                before.sort_by(compare_identity);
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
                crate::core::security::vulnerability::enrich_native_findings(
                    result
                        .vulnerabilities
                        .iter_mut()
                        .flat_map(|(_, findings)| findings),
                )
                .await;
                // The supplemental CVE lookup can take long enough for another
                // RPM transaction to finish. Verify the inventory after it returns.
                let mut after = self.security_inventory().await?;
                after.sort_by(compare_identity);
                anyhow::ensure!(
                    before == after,
                    "Installed packages changed during native security audit"
                );
                result.high_severity = result
                    .vulnerabilities
                    .iter()
                    .flat_map(|(_, findings)| findings)
                    .filter(|f| f.meets_minimum(crate::core::security::scan::MinimumSeverity::High))
                    .count();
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
            let (installed, available) =
                tokio::try_join!(self.load_installed_packages(), Self::available_packages(),)?;
            let installed = Self::order_installed_search_builds(&installed)?;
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
            self.run_dnf(&REPOSITORY_REFRESH_ARGS).await?;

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
                return Ok(Some(pkg.as_package()));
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

/// DNF accepts local RPM filenames as install operands. OMG does not yet seal
/// RPM inputs across sudo re-exec the way it does Arch and Debian archives, so
/// accepting one here would bypass the local-archive consent and immutable
/// handoff boundary.
fn reject_unsealed_local_rpm_targets(packages: &[String]) -> Result<()> {
    for package in packages {
        let is_rpm = package
            .rsplit_once('.')
            .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("rpm"));
        anyhow::ensure!(
            !is_rpm && !package.contains('/') && !package.contains('\\'),
            "Local RPM installation is not supported securely yet: '{package}'. Install repository packages by name; local RPM support requires a sealed archive handoff"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires Fedora DNF5 with the installed leaf fixture tree; stores a plan only"]
    async fn native_removal_simulation_preserves_installed_inventory() -> Result<()> {
        let manager = DnfPackageManager::new();
        anyhow::ensure!(
            manager.is_installed("tree").await?,
            "installed tree fixture required"
        );
        let before = manager.security_inventory().await?;
        let plan = manager.removal_plan(&["tree".into()]).await?;
        let tree = plan
            .iter()
            .find(|package| package.name == "tree.x86_64")
            .context("tree missing from the native removal plan")?;
        let exact = format!("tree-{}.x86_64", tree.version);
        assert_eq!(manager.removal_plan(&[exact]).await?, plan);
        assert_eq!(manager.security_inventory().await?, before);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn removal_preview_directory_ignores_caller_tmpdir() -> Result<()> {
        if crate::core::testing::run_isolated_test(
            "package_managers::dnf::tests::removal_preview_directory_ignores_caller_tmpdir",
        ) {
            return Ok(());
        }
        let caller = tempfile::tempdir()?;
        temp_env::with_var("TMPDIR", Some(caller.path()), || -> Result<()> {
            let directory = DnfPackageManager::removal_preview_directory()?;
            assert_eq!(directory.path().parent(), Some(Path::new("/var/tmp")));
            Ok(())
        })
    }

    #[test]
    #[cfg(unix)]
    fn removal_preview_directory_is_private_and_removed_after_use() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let directory = DnfPackageManager::removal_preview_directory()?;
        let path = directory.path().to_owned();
        let metadata = path.metadata()?;
        assert!(metadata.is_dir());
        assert_eq!(metadata.mode() & 0o777, 0o700);
        assert_eq!(metadata.uid(), rustix::process::geteuid().as_raw());
        std::fs::write(path.join("transaction.json"), b"private fixture")?;
        drop(directory);
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn removal_preview_parent_rejects_replaceable_ancestors_and_symlink_targets() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let directory = tempfile::Builder::new()
            .prefix("omg-dnf-parent-fixture-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(if is_root() { "/var" } else { "/var/tmp" })?;
        let parent = directory.path().join("parent");
        std::fs::create_dir(&parent)?;
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o777))?;
        assert!(DnfPackageManager::trusted_removal_preview_parent(&parent).is_err());
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o1777))?;
        assert_eq!(
            DnfPackageManager::trusted_removal_preview_parent(&parent).is_ok(),
            is_root()
        );
        let child = parent.join("private");
        std::fs::create_dir(&child)?;
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o700))?;
        // A sticky writable directory is safe only as the final allocation
        // parent, not as an ancestor of a path another user could replace.
        assert!(DnfPackageManager::trusted_removal_preview_parent(&child).is_err());
        let trap = directory.path().join("trap");
        symlink(&child, &trap)?;
        assert!(DnfPackageManager::trusted_removal_preview_parent(&trap).is_err());
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))?;
        assert_eq!(
            DnfPackageManager::trusted_removal_preview_parent(&child).is_ok(),
            is_root()
        );
        if is_root() {
            nix::unistd::chown(&child, Some(nix::unistd::Uid::from_raw(1000)), None)?;
            assert!(DnfPackageManager::trusted_removal_preview_parent(&child).is_err());
        }
        Ok(())
    }

    #[test]
    fn stored_removal_plan_includes_dependents_and_native_identities() {
        let plan = DnfPackageManager::parse_removal_plan(
            br#"{"version":"1.0","rpms":[
            {"nevra":"library-2:1.0-1.fc44.i686","action":"Remove"},
            {"nevra":"application-2.0-1.fc44.x86_64","action":"Remove"}] }"#,
        )
        .unwrap();
        assert_eq!(
            plan,
            vec![
                super::super::types::RemovalPackage {
                    name: "application.x86_64".into(),
                    version: "2.0-1.fc44".into()
                },
                super::super::types::RemovalPackage {
                    name: "library.i686".into(),
                    version: "2:1.0-1.fc44".into()
                }
            ]
        );
        for bad in [
            br#"{"version":"2.0","rpms":[]}"#.as_slice(),
            br#"{"version":"1.0","rpms":[{"nevra":"library-1-1.x86_64","action":"Install"}]}"#,
            br#"{"version":"1.0","rpms":[{"nevra":"broken","action":"Remove"}]}"#,
            br#"{"version":"1.0","groups":[{}]}"#,
        ] {
            assert!(DnfPackageManager::parse_removal_plan(bad).is_err());
        }
    }

    #[test]
    fn admission_handoff_accepts_only_fixed_native_modes_and_canonical_comments() {
        let args = |values: &[&str]| {
            values
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>()
        };
        for values in [
            vec!["install", "-y", "example"],
            vec!["install", "-y", "example-2:1.0~rc1-1.fc44.x86_64"],
            vec!["remove", "--confirm", "example"],
            vec!["remove", "--confirm", "--verbose", "example"],
            vec!["remove", "-y", "example"],
            vec![
                "--comment=omg-550e8400-e29b-41d4-a716-446655440000",
                "remove",
                "-y",
                "example",
            ],
            vec!["--setopt=cacheonly=metadata", "upgrade", "-y"],
            vec![
                "--comment=omg-550e8400-e29b-41d4-a716-446655440000",
                "upgrade",
                "-y",
            ],
        ] {
            assert!(DnfPackageManager::validate_admission_args(&args(&values)).is_ok());
        }
        for values in [
            vec!["replay", "-y", "/tmp/caller-plan"],
            vec!["install", "-y", "--installroot=/tmp/root"],
            vec!["--comment=attacker", "install", "-y", "example"],
            vec!["--setopt=plugins=1", "upgrade", "-y"],
            vec!["--setopt=cacheonly=metadata", "install", "-y", "example"],
            vec!["upgrade", "-y", "unexpected-package"],
            vec!["install", "-y"],
            vec!["install", "-y", "/tmp/local.rpm"],
            vec!["install", "-y", "example-2:1.0-1.fc44.rpm"],
            vec!["remove", "-y"],
            vec!["remove", "-y", "--quiet"],
            vec!["remove", "-y", "--quiet", "--verbose", "example"],
            vec!["remove", "--confirm", "/tmp/caller-plan"],
            vec!["remove", "--dry-run", "example"],
            vec!["remove", "--dry-run", "--quiet", "example"],
            vec!["remove", "--dry-run", "--installroot=/tmp/root"],
            vec!["--setopt=cacheonly=metadata", "remove", "-y", "example"],
            vec![
                "--comment=omg-550e8400-e29b-41d4-a716-446655440000",
                "remove",
                "--dry-run",
                "example",
            ],
        ] {
            assert!(
                DnfPackageManager::validate_admission_args(&args(&values)).is_err(),
                "{values:?}"
            );
        }
    }

    #[test]
    fn native_admission_evr_comparisons_preserve_rpm_order_and_batch_association() -> Result<()> {
        use std::cmp::Ordering::{Equal, Greater, Less};

        for (left, right, expected) in [
            ("2:1.0-1.fc44", "1:9.9-9.fc44", Greater),
            ("1.0~rc1-1.fc44", "1.0-1.fc44", Less),
            ("0:1.0-1.fc44", "1.0-1.fc44", Equal),
            ("1.0-2.fc44", "1.0-10.fc44", Less),
            ("1.0^git1-1.fc44", "1.0.1-1.fc44", Less),
            ("1.0-1.fc44", "1.0-1.fc44", Equal),
        ] {
            assert_eq!(rpm::compare_validated_pair(left, right)?, expected);
        }

        let version = "123456789.".repeat(52);
        let older = format!("{version}1-1.fc44");
        let newer = format!("{version}2-1.fc44");
        assert_eq!(rpm::compare_validated_pair(&older, &newer)?, Less);
        assert_eq!(rpm::compare_validated_pair(&newer, &older)?, Greater);
        assert_eq!(rpm::compare_validated_pair(&newer, &newer)?, Equal);
        assert!(rpm::compare_validated_pair("1.0\n2.0", "3.0").is_err());
        Ok(())
    }

    #[test]
    fn proposed_admission_inventory_preserves_solver_dependencies_epochs_and_multilib() -> Result<()>
    {
        let inventory = DnfPackageManager::proposed_inventory(
            br#"{"version":"1.0","rpms":[
            {"nevra":"app-2:1.0-1.fc44.x86_64","action":"Upgrade"},
            {"nevra":"app-1.0-1.fc44.x86_64","action":"Replaced"},
            {"nevra":"lib-part-0:1.0~rc1-2.fc44.i686","action":"Install"}] }"#,
        )?;
        assert_eq!(inventory.len(), 2);
        assert_eq!(
            (
                &*inventory[0].name,
                &*inventory[0].version,
                inventory[0].architecture.as_deref()
            ),
            ("app", "2:1.0-1.fc44", Some("x86_64"))
        );
        assert_eq!(
            (
                &*inventory[1].name,
                &*inventory[1].version,
                inventory[1].architecture.as_deref()
            ),
            ("lib-part", "0:1.0~rc1-2.fc44", Some("i686"))
        );
        for bytes in [
            br#"{"version":"1.0","rpms":[{"nevra":"x-1-1.noarch","action":"Install"},{"nevra":"x-1-1.noarch","action":"Install"}]}"#.as_slice(),
            br#"{"version":"1.0","rpms":[{"nevra":"x-1-1.noarch","action":"FutureAction"}]}"#,
            br#"{"version":"1.0","rpms":[{"nevra":"broken","action":"Install"}]}"#,
            br#"{"version":"2.0","rpms":[]}"#,
            br#"{"version":"1.0","groups":[{}]}"#,
        ] { assert!(DnfPackageManager::proposed_inventory(bytes).is_err()); }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rpm_configuration_selects_only_the_configured_sqlite_database() -> Result<()> {
        assert_eq!(
            RpmDatabaseSource::parse(b"sqlite\t/var/lib/rpm archive\n")?,
            Some(PathBuf::from("/var/lib/rpm archive/rpmdb.sqlite"))
        );
        assert!(RpmDatabaseSource::parse(b"ndb\t/var/lib/rpm\n")?.is_none());
        for invalid in [
            b"sqlite\trelative\n".as_slice(),
            b"sqlite\t/one\n/another\n",
            b"sqlite\n",
        ] {
            assert!(RpmDatabaseSource::parse(invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn rpm_database_source_caches_until_macro_config_or_db_path_changes() -> Result<()> {
        let root = tempfile::tempdir()?;
        let macro_file = root.path().join("macros");
        let macro_dir = root.path().join("macros.d");
        let db_path = root.path().join("rpmdb.sqlite");
        std::fs::write(&macro_file, b"%_db_backend sqlite\n")?;
        std::fs::create_dir(&macro_dir)?;
        std::fs::write(&db_path, b"db")?;

        let cache = Mutex::new(None);
        let files = [macro_file.as_path()];
        let dirs = [macro_dir.as_path()];
        let mut probes = 0usize;
        let resolve = |cache: &Mutex<Option<CachedRpmSqlitePath>>,
                       probes: &mut usize,
                       result: Option<PathBuf>| {
            RpmDatabaseSource::resolve_with_cache(cache, &files, &dirs, || {
                *probes += 1;
                Ok(result)
            })
        };

        // First call probes and populates the cache; second call hits cache.
        assert_eq!(
            resolve(&cache, &mut probes, Some(db_path.clone()))?,
            Some(db_path.clone())
        );
        assert_eq!(
            resolve(&cache, &mut probes, Some(db_path.clone()))?,
            Some(db_path.clone())
        );
        assert_eq!(probes, 1);

        // Editing a watched macro file invalidates the cache.
        std::fs::write(&macro_file, b"%_db_backend sqlite\n%_dbpath /var/lib/rpm\n")?;
        assert_eq!(
            resolve(&cache, &mut probes, Some(db_path.clone()))?,
            Some(db_path.clone())
        );
        assert_eq!(probes, 2);

        // Adding a drop-in file under a watched macro directory invalidates the cache.
        std::fs::write(macro_dir.join("override"), b"%_dbpath /custom/rpm\n")?;
        assert_eq!(
            resolve(&cache, &mut probes, Some(db_path.clone()))?,
            Some(db_path.clone())
        );
        assert_eq!(probes, 3);

        // Removing the cached SQLite DB path forces a re-probe.
        std::fs::remove_file(&db_path)?;
        assert_eq!(resolve(&cache, &mut probes, None)?, None);
        assert_eq!(probes, 4);

        // Non-SQLite (`None`) resolution also caches while macro stamps match.
        assert_eq!(resolve(&cache, &mut probes, None)?, None);
        assert_eq!(probes, 4);
        Ok(())
    }

    #[test]
    fn stored_admission_evidence_changes_with_archive_metadata_and_path() -> Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::write(root.path().join("transaction.json"), b"plan")?;
        std::fs::write(root.path().join("example.rpm"), b"archive")?;
        let before = DnfPackageManager::stored_tree_digest(root.path())?;
        std::fs::write(root.path().join("example.rpm"), b"changed")?;
        assert_ne!(before, DnfPackageManager::stored_tree_digest(root.path())?);
        std::fs::write(root.path().join("example.rpm"), b"archive")?;
        assert_eq!(before, DnfPackageManager::stored_tree_digest(root.path())?);
        std::fs::rename(
            root.path().join("example.rpm"),
            root.path().join("other.rpm"),
        )?;
        assert_ne!(before, DnfPackageManager::stored_tree_digest(root.path())?);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("transaction.json", root.path().join("replacement"))?;
            assert!(DnfPackageManager::stored_tree_digest(root.path()).is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn ordinary_inventory_preserves_epoch_and_multilib_identity() -> Result<()> {
        let make_header = |architecture: &str| {
            let mut data = b"example\0".to_vec();
            data.extend(b"1.0\0");
            data.extend(b"1.fc44\0");
            data.push(0);
            data.extend(2u32.to_be_bytes());
            data.extend(architecture.as_bytes());
            data.push(0);
            strict_header(
                &[
                    (1000, 6, 0, 1),
                    (1001, 6, 8, 1),
                    (1002, 6, 12, 1),
                    (1003, 4, 20, 1),
                    (1022, 6, 24, 1),
                ],
                &data,
            )
        };
        let amd64 = make_header("x86_64");
        let i686 = make_header("i686");
        let directory = write_packages_db(&[&amd64, &i686]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);
        let mut installed = manager.list_installed().await?;
        installed.sort_by(|left, right| left.name.cmp(&right.name));
        assert_eq!(
            installed
                .iter()
                .map(|package| package.name.as_str())
                .collect::<Vec<_>>(),
            ["example.i686", "example.x86_64"]
        );
        assert!(
            installed
                .iter()
                .all(|package| package.version.to_string() == "2:1.0-1.fc44")
        );
        assert!(manager.info("example").await.is_err());
        assert_eq!(
            manager.info("example.i686").await?.unwrap().name,
            "example.i686"
        );
        assert!(manager.is_installed("example.i686").await?);
        assert!(manager.is_installed("example-2:1.0-1.fc44.i686").await?);
        Ok(())
    }

    #[tokio::test]
    async fn installed_catalog_observation_survives_manager_cache_republication() -> Result<()> {
        let native = include_bytes!("../../tests/data/fedora-publicsuffix.rpmhdr");
        let directory = write_packages_db(&[native.as_slice()]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);
        let observed = manager
            .installed_catalog_observation()?
            .expect("SQLite observation available");
        assert!(observed.is_current()?);
        assert_eq!(
            manager.list_installed().await?[0].name,
            "publicsuffix-list-dafsa.noarch"
        );
        let database = Connection::open(&rpm_db_path)?;
        database.execute("DELETE FROM Packages", [])?;
        assert!(manager.list_installed().await?.is_empty());
        assert!(
            !observed.is_current()?,
            "refreshing manager cache must not validate a prior daemon index"
        );
        assert!(
            manager
                .installed_catalog_observation()?
                .expect("replacement observation")
                .is_current()?
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn installed_catalog_observation_survives_readonly_wal_permission_reapplication() -> Result<()>
    {
        let native = include_bytes!("../../tests/data/fedora-publicsuffix.rpmhdr");
        let directory = write_packages_db(&[native.as_slice()]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);
        let database = Connection::open(&rpm_db_path)?;
        database.pragma_update(None, "journal_mode", "WAL")?;
        let observed = manager
            .installed_catalog_observation()?
            .expect("SQLite observation");
        assert!(observed.is_current()?);
        let wal = directory.path().join("rpmdb.sqlite-wal");
        let before = read_rpm_file_identity(&wal)?.expect("observed WAL");
        // ctime comes from the kernel's coarse clock, which only advances once
        // per scheduler tick (up to 10ms at HZ=100), so wait past a full tick.
        std::thread::sleep(std::time::Duration::from_millis(25));
        std::fs::set_permissions(&wal, std::fs::metadata(&wal)?.permissions())?;
        let after = read_rpm_file_identity(&wal)?.expect("WAL retained");
        assert_eq!(
            (after.device, after.inode, after.size, after.modified),
            (before.device, before.inode, before.size, before.modified)
        );
        assert_ne!(
            after.changed, before.changed,
            "model native SQLite chmod noise"
        );
        assert!(
            observed.is_current()?,
            "reapplying WAL permissions cannot change installed catalogue contents"
        );
        database.execute("DELETE FROM Packages", [])?;
        assert!(
            !observed.is_current()?,
            "a real SQLite commit must still invalidate the observation"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn installed_catalog_observation_rejects_wal_replacement() -> Result<()> {
        let directory = write_packages_db(&[]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);
        let database = Connection::open(&rpm_db_path)?;
        database.pragma_update(None, "journal_mode", "WAL")?;
        let observed = manager
            .installed_catalog_observation()?
            .expect("SQLite observation");
        assert!(observed.is_current()?);
        let wal = directory.path().join("rpmdb.sqlite-wal");
        std::fs::rename(&wal, directory.path().join("previous-wal"))?;
        std::fs::File::create(&wal)?;
        assert!(
            !observed.is_current()?,
            "replaced WAL identity cannot certify an old installed inventory"
        );
        Ok(())
    }

    #[test]
    fn installed_catalog_observation_accepts_content_preserving_commits() -> Result<()> {
        for mode in ["DELETE", "WAL"] {
            let native = include_bytes!("../../tests/data/fedora-publicsuffix.rpmhdr");
            let directory = write_packages_db(&[native.as_slice()]);
            let path = directory.path().join("rpmdb.sqlite");
            let database = Connection::open(&path)?;
            database.pragma_update(None, "journal_mode", mode)?;
            let mut observed = RpmDatabaseObservation::read(&path).expect("SQLite observation");
            database.execute("CREATE TABLE ObservationNoise (revision INTEGER)", [])?;
            database.execute("INSERT INTO ObservationNoise VALUES (1)", [])?;
            let (current_generation, observed_version) = {
                let state = observed.state.lock().unwrap();
                let current: i64 = state
                    .connection
                    .query_row("PRAGMA data_version", [], |r| r.get(0))?;
                (current, state.data_version)
            };
            assert_ne!(
                current_generation, observed_version,
                "the content-preserving write must exercise generation invalidation in {mode}"
            );
            // Isolate the generation signal, as with the existing equal-stat
            // commit regression. The installed inventory did not change.
            observed.identity = RpmDatabaseIdentity::read(&path)?.expect("current identity");
            assert!(
                observed.is_current(&path),
                "unchanged package bytes in {mode}"
            );
            let busy: i64 =
                database.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
            assert_eq!(busy, 0, "observer must release its transaction in {mode}");
        }
        Ok(())
    }

    #[test]
    fn installed_catalog_observation_rejects_changed_rows_at_matching_metadata() -> Result<()> {
        for change in ["blob", "hnum", "schema"] {
            let native = include_bytes!("../../tests/data/fedora-publicsuffix.rpmhdr");
            let directory = write_packages_db(&[native.as_slice()]);
            let path = directory.path().join("rpmdb.sqlite");
            let database = Connection::open(&path)?;
            database.pragma_update(None, "journal_mode", "WAL")?;
            let mut observed = RpmDatabaseObservation::read(&path).expect("SQLite observation");
            match change {
                "blob" => {
                    let mut changed = native.to_vec();
                    let last = changed.len() - 2;
                    changed[last] ^= 1;
                    database.execute("UPDATE Packages SET blob = ?1", [changed])?;
                }
                "hnum" => {
                    database.execute("UPDATE Packages SET hnum = hnum + 10", [])?;
                }
                "schema" => {
                    database.execute("DROP TABLE Packages", [])?;
                }
                _ => unreachable!(),
            }
            observed.identity = RpmDatabaseIdentity::read(&path)?.expect("current identity");
            assert!(!observed.is_current(&path), "must reject changed {change}");
        }
        Ok(())
    }

    #[test]
    fn planned_rpm_advisories_allow_noarch_transitions_but_keep_multilib_separate() {
        assert!(compatible_rpm_architectures("x86_64", "noarch"));
        assert!(compatible_rpm_architectures("noarch", "x86_64"));
        assert!(compatible_rpm_architectures("i686", "i686"));
        assert!(!compatible_rpm_architectures("i686", "x86_64"));
        assert!(!compatible_rpm_architectures("noarch", "src"));
        assert!(!compatible_rpm_architectures("nosrc", "noarch"));
    }

    #[tokio::test]
    async fn native_advisory_identity_excludes_patched_versions_and_other_architectures() {
        use crate::core::security::scan::InstalledIdentity;

        let package = |version: &str, architecture: &str| super::super::types::SecurityPackage {
            origin: crate::package_managers::types::SecurityOrigin::DistributionPackage,
            name: "fixture".into(),
            version: version.into(),
            advisory_source: None,
            architecture: Some(architecture.into()),
            description: String::new(),
            licenses: Vec::new(),
        };
        let row = super::super::dnf_advisory::ApplicableAdvisory {
            name: "FEDORA-fixture".into(),
            kind: "security".into(),
            severity: "Important".into(),
            nevra: "fixture-1:1.0-2.x86_64".into(),
        };
        let installed = vec![
            package("0:99.0-1", "x86_64"),
            package("1:1.0-2", "x86_64"),
            package("1:1.0-3", "x86_64"),
            package("0:99.0-1", "i686"),
        ];
        let other_architecture = super::super::dnf_advisory::ApplicableAdvisory {
            name: "FEDORA-other-architecture".into(),
            kind: "security".into(),
            severity: "Important".into(),
            nevra: "fixture-0:99.0-2.i686".into(),
        };
        let affected = DnfPackageManager::affected_installed_packages(
            [&row, &other_architecture, &row],
            &installed,
            InstalledAdvisoryMatch::Exact,
        )
        .unwrap();
        assert_eq!(
            affected,
            BTreeMap::from([
                (
                    row.nevra.clone(),
                    vec![InstalledIdentity::from(&installed[0])]
                ),
                (
                    other_architecture.nevra.clone(),
                    vec![InstalledIdentity::from(&installed[3])],
                ),
            ])
        );
        assert!(
            DnfPackageManager::affected_installed_packages(
                [&other_architecture, &row],
                &installed[1..],
                InstalledAdvisoryMatch::Exact,
            )
            .is_err()
        );
        let cross_architecture = super::super::dnf_advisory::ApplicableAdvisory {
            name: "FEDORA-cross-architecture".into(),
            kind: "security".into(),
            severity: "Important".into(),
            nevra: "fixture-1:1.0-2.noarch".into(),
        };
        let possible = DnfPackageManager::affected_installed_packages(
            [&row, &cross_architecture],
            &installed,
            InstalledAdvisoryMatch::ArchitectureChange,
        )
        .unwrap();
        assert!(possible[&row.nevra].is_empty());
        assert_eq!(
            possible[&cross_architecture.nevra],
            [
                InstalledIdentity::from(&installed[0]),
                InstalledIdentity::from(&installed[3]),
            ]
        );
    }

    #[tokio::test]
    #[ignore = "requires live host rpm/dnf5"]
    async fn security_inventory_preserves_every_native_rpm_identity() {
        let mut reference = DnfPackageManager::rpm_query_command().unwrap();
        reference.args([
            "-qa",
            "--qf",
            "%{NAME}\t%{ARCH}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n",
        ]);
        let bytes = DnfPackageManager::query_output(reference).await.unwrap();
        // RPM stores imported keys as architecture-less synthetic gpg-pubkey
        // headers. DNF excludes these trust records from software inventory.
        let mut expected: Vec<_> = std::str::from_utf8(&bytes)
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with("gpg-pubkey\t(none)\t"))
            .map(str::to_owned)
            .collect();
        let manager = DnfPackageManager::new();
        let packages = manager.security_inventory().await.unwrap();
        let identity = |package: &super::super::types::SecurityPackage| {
            format!(
                "{}\t{}\t{}",
                package.name,
                package.architecture.as_deref().unwrap(),
                package.version
            )
        };
        let mut actual: Vec<_> = packages.iter().map(identity).collect();
        expected.sort();
        actual.sort();
        assert!(
            !expected.is_empty(),
            "native RPM fixture must contain installed packages"
        );
        assert_eq!(
            actual, expected,
            "security inventory lost or changed native identities"
        );

        let records = manager.sbom_inventory().await.unwrap();
        let mut sbom_identities: Vec<_> = records
            .iter()
            .map(|record| identity(&record.package))
            .collect();
        sbom_identities.sort();
        assert_eq!(
            sbom_identities, expected,
            "SBOM inventory lost native identities"
        );
        assert!(
            records
                .iter()
                .any(|record| !record.package.licenses.is_empty())
        );
    }

    #[test]
    fn rpm_sbom_inventory_preserves_quoted_vendor_and_licenses() {
        let inventory = DnfPackageManager::parse_rpm_sbom_inventory(
            b"'gpg-pubkey' '' 0 'public-key' '1' '' 'pubkey'\n\
              'sample' 'x86_64' 2 '1' '4' 'Example'\\''s Vendor' 'MIT OR Apache-2.0'\n\
              'sample' 'i686' 0 '1' '4' '' ''\n",
        )
        .unwrap();
        assert_eq!(inventory.len(), 2);
        assert_eq!(inventory[0].package.version, "2:1-4");
        assert_eq!(inventory[0].rpm_vendor.as_deref(), Some("Example's Vendor"));
        assert_eq!(inventory[0].package.licenses, ["MIT OR Apache-2.0"]);
        assert_eq!(inventory[1].package.architecture.as_deref(), Some("i686"));
        assert!(inventory[1].rpm_vendor.is_none());
        assert!(inventory[1].package.licenses.is_empty());
        for malformed in [
            b"'sample' 'x86_64' 2 '1' '4' 'Vendor'".as_slice(),
            b"'sample' 'x86_64' -2 '1' '4' 'Vendor' 'MIT'",
            b"'sample' 'x86_64' 2 '1' '4' 'Vendor 'MIT'",
        ] {
            assert!(DnfPackageManager::parse_rpm_sbom_inventory(malformed).is_err());
        }
    }

    #[tokio::test]
    #[ignore = "requires live host rpm/dnf5"]
    async fn native_advisory_and_update_queries_refuse_unavailable_repository() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        std::fs::create_dir(root.join("repos")).unwrap();
        let configure = || {
            let mut command = DnfPackageManager::advisory_command(&root.join("cache")).unwrap();
            command.args([
                format!("--setopt=reposdir={}", root.join("repos").display()),
                format!("--setopt=persistdir={}", root.join("persist").display()),
                format!("--setopt=logdir={}", root.join("logs").display()),
                format!(
                    "--repofrompath=omg-fault,file://{}",
                    root.join("missing").display()
                ),
                "--setopt=omg-fault.skip_if_unavailable=true".into(),
            ]);
            command
        };
        // Establish the real DNF false-clean behavior before testing our policy.
        let mut permissive = configure();
        permissive.args([
            "--refresh",
            "advisory",
            "list",
            "--available",
            "--security",
            "--json",
        ]);
        let output = DnfPackageManager::query_output(permissive).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output).unwrap(),
            serde_json::json!([])
        );
        let mut strict = configure();
        strict.args(super::super::dnf_advisory::query_args(false));
        let error = DnfPackageManager::query_output(strict).await.unwrap_err();
        assert!(error.to_string().contains("DNF query failed"), "{error:#}");

        let mut upgrades = configure();
        upgrades.env("LC_ALL", "C").args(UPGRADE_QUERY_ARGS);
        let error = DnfPackageManager::query_output(upgrades).await.unwrap_err();
        assert!(error.to_string().contains("DNF query failed"), "{error:#}");

        let mut preview = configure();
        preview
            .env("LC_ALL", "C")
            .args(["--color=never", "--assumeno"])
            .args(CACHED_UPGRADE_PREVIEW_ARGS);
        let output = DnfPackageManager::capture_query(
            "DNF",
            preview,
            std::time::Duration::from_secs(5),
            None,
            false,
        )
        .await
        .unwrap();
        let error = DnfPackageManager::transaction_preview_output(&output).unwrap_err();
        assert!(error.to_string().contains("omg-fault"), "{error:#}");

        let path = root.to_owned();
        fixture.close().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn update_queries_never_refresh_repository_metadata() {
        for query in [RepositoryQuery::Installed, RepositoryQuery::Unneeded] {
            let args = DnfPackageManager::repository_query_args(query).unwrap();
            assert!(args.iter().any(|arg| arg == "--cacheonly"), "{args:?}");
            assert_eq!(
                args.iter().any(|arg| arg == "--setopt=disable_excludes=*"),
                query == RepositoryQuery::Installed,
                "{args:?}"
            );
        }
        assert!(UPGRADE_QUERY_ARGS.contains(&"--cacheonly"));
        assert!(UPGRADE_QUERY_ARGS.contains(&"--setopt=*.skip_if_unavailable=false"));
        assert!(!UPGRADE_QUERY_ARGS.contains(&"--setopt=disable_excludes=*"));
    }

    #[test]
    fn replacement_listing_keeps_current_identities_and_deduplicates_candidates() -> Result<()> {
        let output = concat!(
            "Obsoleting packages\n",
            "new.pkg.x86_64 2-8 preferred\n",
            "    old.pkg.i686 1-1 <unknown>\n",
            "new.pkg.x86_64 2-10 preferred\n",
            "    old.pkg.x86_64 0:1-2 <unknown>\n",
            "    old.pkg.i686 1-1\n",
            "    old.pkg.i686 1-1 <unknown>\n",
            "new.pkg.x86_64 2-10 tied\n",
            "    other.pkg.noarch 1-1 <unknown>\n",
            "new.pkg.x86_64 0:2-010 equivalent\n",
            "    other.pkg.noarch 1-1 <unknown>\n",
            "new.pkg.x86_64 2-9 older\n",
            "    other.pkg.noarch 1-1 <unknown>\n",
        );
        let candidates = DnfPackageManager::parse_replacement_listing(output.as_bytes())?;
        let key = ("new.pkg".to_owned(), "x86_64".to_owned());
        let candidate = candidates.get(&key).context("preferred replacement")?;
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidate.new_version, "2-10");
        assert_eq!(candidate.repo, "preferred");
        assert_eq!(
            candidate.replaces,
            [
                ReplacedRpm {
                    name: "old.pkg".into(),
                    architecture: "i686".into(),
                    version: "1-1".into(),
                },
                ReplacedRpm {
                    name: "old.pkg".into(),
                    architecture: "x86_64".into(),
                    version: "0:1-2".into(),
                },
            ]
        );
        assert!(DnfPackageManager::parse_replacement_listing(b"\n")?.is_empty());
        for invalid in [
            "Available upgrades\nnew.x86_64 2-1 repo\n",
            "Obsoleting packages\n    old.x86_64 1-1 @System\n",
            "Obsoleting packages\nnew.x86_64 2-1 repo\n",
            "Obsoleting packages\nnew.x86_64 2-1 repo\n  old.x86_64 1-1 @System\n",
        ] {
            assert!(DnfPackageManager::parse_replacement_listing(invalid.as_bytes()).is_err());
        }
        Ok(())
    }

    #[test]
    fn local_rpm_operands_are_refused_until_they_can_be_sealed() {
        for target in [
            "package.rpm",
            "package.RPM",
            "package.RpM",
            ".rpm",
            "./package.rpm",
            "/tmp/package.rpm",
            "dir/package",
        ] {
            assert!(
                reject_unsealed_local_rpm_targets(&[target.to_owned()]).is_err(),
                "accepted local DNF operand {target:?}"
            );
        }
        assert!(reject_unsealed_local_rpm_targets(&["package-name.x86_64".to_owned()]).is_ok());
    }

    #[test]
    fn installed_sizes_preserve_builds_architectures_epochs_and_large_values() {
        let sizes = DnfPackageManager::parse_installed_sizes(
            b"kernel-core-0:1-1.x86_64\t4294967296\nkernel-core-0:2-1.x86_64\t12\nlib-1:3-1.i686\t0\nlib-1:3-1.x86_64\t8\n",
        ).expect("native size rows");
        assert_eq!(
            sizes,
            vec![
                ("kernel-core-0:1-1.x86_64".to_owned(), 4_294_967_296),
                ("kernel-core-0:2-1.x86_64".to_owned(), 12),
                ("lib-1:3-1.i686".to_owned(), 0),
                ("lib-1:3-1.x86_64".to_owned(), 8),
            ]
        );
        assert!(
            DnfPackageManager::parse_installed_sizes(b"")
                .expect("empty RPM database")
                .is_empty()
        );
    }

    #[test]
    fn installed_sizes_reject_malformed_native_output() {
        for malformed in [
            b"pkg".as_slice(),
            b"\t1",
            b"bad name\t1",
            b"pkg\t-1",
            b"pkg\tNaN",
            b"pkg\t9223372036854775808",
            b"pkg\t1\textra",
            b"pkg\t",
            b"\xff\t1",
            b"pkg\x1b\t1",
        ] {
            assert!(
                DnfPackageManager::parse_installed_sizes(malformed).is_err(),
                "accepted {malformed:?}"
            );
        }
    }

    #[test]
    fn installed_reasons_preserve_native_classifications() {
        let rows = DnfPackageManager::parse_installed_reasons(b"a-0:1-1.noarch\tGroup\nb-1:2-1.x86_64\tExternal User\nc-0:3-1.i686\tWeak Dependency\n").expect("native reason rows");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1].identity, "b-1:2-1.x86_64");
        assert_eq!(rows[1].reason, "External User");
        assert_eq!(rows[2].reason, "Weak Dependency");
        assert!(
            DnfPackageManager::parse_installed_reasons(b"")
                .expect("empty result")
                .is_empty()
        );
    }

    #[test]
    fn installed_reasons_reject_malformed_rows() {
        for row in [
            b"a".as_slice(),
            b"\tUser",
            b"a\t",
            b"a\t User",
            b"a\tUser\textra",
            b"a\tUser\x1b",
            b"a b\tUser",
            b"\xff\tUser",
        ] {
            assert!(
                DnfPackageManager::parse_installed_reasons(row).is_err(),
                "accepted {row:?}"
            );
        }
    }

    #[tokio::test]
    async fn reverse_reason_query_rejects_option_injection() {
        let error = DnfPackageManager::installed_package_reasons(InstalledReasonQuery::RequiredBy(
            "--help",
        ))
        .await
        .expect_err("invalid package operand");
        assert!(error.to_string().contains("cannot start with '-'"));
    }

    #[test]
    fn installed_details_preserve_canonical_names_and_native_versions() {
        let rows = DnfPackageManager::parse_installed_details(
            b"a\t2:1.0-3\ta-2:1.0-3.x86_64\tExternal User\n",
        )
        .expect("native detail row");
        assert_eq!(rows[0].name, "a");
        assert_eq!(rows[0].version, "2:1.0-3");
        assert_eq!(rows[0].identity, "a-2:1.0-3.x86_64");
        assert_eq!(rows[0].reason, "External User");
        for row in [
            b"a\t1\ta\t".as_slice(),
            b"a\t\ta\tUser",
            b"a\t1\ta\tUser\textra",
            b"a\t1\ta\tUser\x1b",
        ] {
            assert!(DnfPackageManager::parse_installed_details(row).is_err());
        }
    }

    #[test]
    fn installed_details_preserve_order_and_distinct_native_reasons() {
        let rows = DnfPackageManager::parse_installed_details(
            b"tree\t2:2.2.1-4.fc44\ttree-2:2.2.1-4.fc44.x86_64\tExternal User\nhelper\t0:1.0-2.fc44\thelper-0:1.0-2.fc44.noarch\tWeak Dependency\n",
        )
        .expect("two native detail rows");
        let payloads = rows
            .iter()
            .map(|row| {
                (
                    row.name.as_str(),
                    row.version.as_str(),
                    row.identity.as_str(),
                    row.reason.as_str(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            payloads,
            [
                (
                    "tree",
                    "2:2.2.1-4.fc44",
                    "tree-2:2.2.1-4.fc44.x86_64",
                    "External User",
                ),
                (
                    "helper",
                    "0:1.0-2.fc44",
                    "helper-0:1.0-2.fc44.noarch",
                    "Weak Dependency",
                ),
            ]
        );
    }

    #[tokio::test]
    async fn test_dnf_manager_creation() {
        let manager = DnfPackageManager::new();
        assert_eq!(manager.name(), "dnf");
    }

    #[tokio::test]
    async fn native_fedora_update_snapshot_has_matching_installed_versions() {
        let installed = DnfPackageManager::parse_versioned_packages(include_bytes!(
            "../../tests/data/fedora-installed.tsv"
        ))
        .expect("native installed rows");
        let candidates = DnfPackageManager::parse_versioned_packages(include_bytes!(
            "../../tests/data/fedora-upgrades.tsv"
        ))
        .expect("native upgrade rows");
        assert!(!candidates.is_empty());
        let updates = DnfPackageManager::match_updates(&installed, &candidates)
            .await
            .expect("every native upgrade matches an installed identity");
        assert_eq!(updates.len(), candidates.len());
        for (update, candidate) in updates.iter().zip(&candidates) {
            assert_eq!(update.name, candidate.name);
            assert_eq!(
                update.architecture.as_deref(),
                Some(candidate.architecture.as_str())
            );
            assert_eq!(update.new_version, candidate.version);
            assert_eq!(update.repo, candidate.repository);
        }
    }

    #[tokio::test]
    async fn update_matching_uses_architecture_and_preserves_native_versions() {
        let installed = DnfPackageManager::parse_versioned_packages(
            b"lib\ti686\t1:1-1\t@System\nlib\tx86_64\t1:2-1\t@System\n",
        )
        .expect("installed records");
        let candidates = DnfPackageManager::parse_versioned_packages(
            b"lib\tx86_64\t1:4-1\tupdates\nlib\ti686\t1:3-1\tupdates\n",
        )
        .expect("upgrade records");
        let updates = DnfPackageManager::match_updates(&installed, &candidates)
            .await
            .expect("matched upgrades");
        assert_eq!(updates.len(), 2);
        assert_eq!(updates[0].architecture.as_deref(), Some("x86_64"));
        assert_eq!(updates[1].architecture.as_deref(), Some("i686"));
        assert_eq!(updates[0].old_version, "1:2-1");
        assert_eq!(updates[1].old_version, "1:1-1");
        assert_eq!(updates[0].new_version, "1:4-1");
        assert_eq!(updates[0].repo, "updates");
    }

    #[tokio::test]
    async fn update_matching_accepts_noarch_transitions_and_counts_mirrors_once() -> Result<()> {
        let installed = DnfPackageManager::parse_versioned_packages(
            concat!(
                "lib\tx86_64\t99-1\t@System\n",
                "lib\ti686\t1:1~rc-1\t@System\n",
                "tool\tnoarch\t1-1\t@System\n",
            )
            .as_bytes(),
        )?;
        let candidates = DnfPackageManager::parse_versioned_packages(
            concat!(
                "lib\tnoarch\t1:1-1\tupdates\n",
                "lib\tnoarch\t1:1-1\tmirror\n",
                "tool\tx86_64\t2-1\tupdates\n",
            )
            .as_bytes(),
        )?;

        let updates = DnfPackageManager::match_updates(&installed, &candidates).await?;

        assert_eq!(updates.len(), 2);
        assert_eq!(updates[0].old_version, "1:1~rc-1");
        assert_eq!(updates[0].new_version, "1:1-1");
        assert_eq!(updates[0].repo, "updates");
        assert_eq!(updates[1].old_version, "1-1");
        assert_eq!(updates[1].new_version, "2-1");
        Ok(())
    }

    #[tokio::test]
    async fn update_matching_rejects_equivalent_and_older_rpm_versions() -> Result<()> {
        let installed =
            DnfPackageManager::parse_versioned_packages(b"lib\tx86_64\t1:2-1\t@System\n")?;
        for version in ["1:02-01", "1:2~rc-1", "99-1"] {
            let row = format!("lib\tx86_64\t{version}\tupdates\n");
            let candidates = DnfPackageManager::parse_versioned_packages(row.as_bytes())?;
            assert!(
                DnfPackageManager::match_updates(&installed, &candidates)
                    .await
                    .is_err()
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn update_matching_rejects_unmatched_and_unchanged_candidates() {
        let installed = DnfPackageManager::parse_versioned_packages(b"lib\tx86_64\t1-1\t@System\n")
            .expect("installed");
        let wrong_arch = DnfPackageManager::parse_versioned_packages(b"lib\ti686\t2-1\tupdates\n")
            .expect("candidate");
        assert!(
            DnfPackageManager::match_updates(&installed, &wrong_arch)
                .await
                .is_err()
        );
        assert!(
            DnfPackageManager::match_updates(&installed, &installed)
                .await
                .is_err()
        );
        assert!(
            DnfPackageManager::match_updates(&installed, &[])
                .await
                .expect("no updates")
                .is_empty()
        );
        for malformed in [
            b"lib\tx86_64\t1-1".as_slice(),
            b"lib\t\t1-1\tupdates",
            b"lib\tx86_64\t1-1\tupdates\textra",
            b"lib\tx86_64\t1-1\tup\x1bdates",
        ] {
            assert!(DnfPackageManager::parse_versioned_packages(malformed).is_err());
        }
    }

    #[test]
    fn cached_upgrade_listing_distinguishes_empty_results_from_invalid_data() -> Result<()> {
        let parse = |output| DnfPackageManager::parse_package_listing(output, "Available upgrades");
        assert!(parse(b"\n")?.is_empty());
        let candidate = parse(b"Available upgrades\nlib.compat.noarch   2:1-1   updates\n")?;
        assert_eq!(candidate[0].name, "lib.compat");
        assert_eq!(candidate[0].version, "2:1-1");
        assert_eq!(candidate[0].architecture, "noarch");
        assert_eq!(candidate[0].repository, "updates");
        for invalid in [
            b"Unexpected heading".as_slice(),
            b"Available upgrades\nlib.noarch updates",
            b"Available upgrades\nlib 2:1-1 updates",
            b"Available upgrades\nlib.noarch 2:1-1 up\x1bdates",
        ] {
            assert!(parse(invalid).is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn repository_lookup_rejects_option_operands_before_spawning() {
        let error = DnfPackageManager::available_info("--config=untrusted")
            .await
            .expect_err("option-like operand must be rejected");
        assert!(
            error
                .downcast_ref::<crate::core::security::ValidationError>()
                .is_some()
        );
        for query in [
            RepositoryQuery::InstalledSizes(InstalledSizeQuery::Package("--config=untrusted")),
            RepositoryQuery::InstalledSizes(InstalledSizeQuery::RequirementProviders(
                "--config=untrusted",
            )),
            RepositoryQuery::InstalledReasons(InstalledReasonQuery::Package("--config=untrusted")),
            RepositoryQuery::InstalledReasons(InstalledReasonQuery::RequiredBy(
                "--config=untrusted",
            )),
            RepositoryQuery::InstalledDetails("--config=untrusted"),
        ] {
            let error = DnfPackageManager::repository_output(query)
                .await
                .expect_err("invalid operand");
            assert!(
                error
                    .downcast_ref::<crate::core::security::ValidationError>()
                    .is_some(),
                "{query:?} must reject the operand before resolving DNF: {error:#}"
            );
        }
    }

    #[test]
    fn repository_query_arguments_preserve_reverse_dependency_semantics() -> Result<()> {
        assert_eq!(
            DnfPackageManager::repository_query_args(RepositoryQuery::InstalledReasons(
                InstalledReasonQuery::RequiredBy("bash"),
            ))?,
            [
                "--setopt=disable_excludes=*",
                "repoquery",
                "--installed",
                "--queryformat",
                "%{full_nevra}\t%{reason}\\n",
                "--whatrequires=bash",
            ]
        );
        assert_eq!(
            DnfPackageManager::repository_query_args(RepositoryQuery::InstalledSizes(
                InstalledSizeQuery::RequirementProviders("bash"),
            ))?,
            [
                "--setopt=disable_excludes=*",
                "repoquery",
                "--installed",
                "--queryformat",
                "%{full_nevra}\t%{installsize}\\n",
                "--providers-of=requires",
                "bash",
            ]
        );
        Ok(())
    }

    #[test]
    fn installed_details_query_arguments_preserve_reason_format_and_package() -> Result<()> {
        assert_eq!(
            DnfPackageManager::repository_query_args(RepositoryQuery::InstalledDetails("tree"))?,
            [
                "--setopt=disable_excludes=*",
                "repoquery",
                "--installed",
                "--queryformat",
                "%{name}\t%{evr}\t%{full_nevra}\t%{reason}\\n",
                "tree",
            ]
        );
        Ok(())
    }

    #[test]
    fn available_info_passes_the_exact_selector_without_an_architecture_override() -> Result<()> {
        for selector in ["widget.lib.i686", "widget.lib-0:1.2-3.fc44.i686"] {
            let args = DnfPackageManager::repository_query_args(RepositoryQuery::Available(Some(
                selector,
            )))?;
            assert_eq!(args.last().map(String::as_str), Some(selector));
            assert!(
                !args.iter().any(|arg| arg.starts_with("--arch=")),
                "{args:?}"
            );
        }
        let search = DnfPackageManager::repository_query_args(RepositoryQuery::Available(None))?;
        assert!(search.contains(&format!("--arch={},noarch", std::env::consts::ARCH)));
        Ok(())
    }

    #[test]
    fn available_info_keeps_native_preference_and_accepts_a_unique_multilib_build() -> Result<()> {
        let manager = DnfPackageManager::prefer_available_info;
        let parse = DnfPackageManager::available_info_rows;
        let host = std::env::consts::ARCH;
        let foreign = if host == "i686" { "x86_64" } else { "i686" };
        let foreign_row = format!("widget.lib.{foreign}\t1.2-3.fc44\tupdates\tMultilib package\n");
        let native_row = format!("widget.lib.{host}\t2.0-1.fc44\tupdates\tNative package\n");
        let combined = format!("{foreign_row}{native_row}");
        let selected = manager("widget.lib", parse(combined.as_bytes())?)?
            .pop()
            .context("native build")?
            .package
            .into_package();
        assert_eq!(selected.name, format!("widget.lib.{host}"));
        assert_eq!(selected.version.to_string(), "2.0-1.fc44");

        let selector = format!("widget.lib-0:1.2-3.fc44.{foreign}");
        let selected = manager(&selector, parse(foreign_row.as_bytes())?)?
            .pop()
            .context("explicit build")?
            .package
            .into_package();
        assert_eq!(selected.name, format!("widget.lib.{foreign}"));
        assert!(!selected.installed);
        let independent_row = b"widget.lib.noarch\t2.0-1.fc44\tfedora\tArchitecture-independent\n";
        let mut ambiguous = parse(native_row.as_bytes())?;
        ambiguous.extend(parse(independent_row)?);
        assert!(
            manager("widget.lib", ambiguous)
                .expect_err("multiple default builds are ambiguous")
                .to_string()
                .contains("multiple available builds")
        );
        Ok(())
    }

    #[test]
    fn available_info_uses_the_repository_native_dnf_selected_for_the_exact_build() -> Result<()> {
        let candidates = || {
            let rows = DnfPackageManager::available_info_rows(
                b"widget.lib.noarch\t2:1-1\tfedora\tFirst summary\n\
                  widget.lib.noarch\t2:1-1\tupdates\tPreferred\tsummary\n",
            )?;
            DnfPackageManager::prefer_available_info("widget.lib-2:1-1.noarch", rows)
        };
        let native = "Available packages\nwidget.lib.noarch 2:1-1 updates\n";
        let resolved = DnfPackageManager::available_info_from_native_selection(
            candidates()?,
            native.as_bytes(),
        )?;
        assert_eq!(resolved.name, "widget.lib.noarch");
        assert_eq!(resolved.version.to_string(), "2:1-1");
        assert_eq!(resolved.description, "Preferred\tsummary");
        for changed in [
            native.replace("updates", "other"),
            native.replace("2:1-1", "3:1-1"),
        ] {
            assert!(
                DnfPackageManager::available_info_from_native_selection(
                    candidates()?,
                    changed.as_bytes()
                )
                .is_err()
            );
        }
        let conflicting = DnfPackageManager::available_info_rows(
            b"widget.lib.noarch\t2:1-1\tupdates\tOriginal\n\
              widget.lib.noarch\t2:1-1\tupdates\tConflicting\n",
        )?;
        assert!(
            DnfPackageManager::available_info_from_native_selection(conflicting, native.as_bytes())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn installed_build_selection_reports_sorted_exact_identities() -> Result<()> {
        let older = "fixture-0:1-1.noarch";
        let newer = "fixture-2:2-1.noarch";
        let select = |builds| {
            DnfPackageManager::select_installed_build(
                "fixture",
                builds,
                std::string::ToString::to_string,
            )
        };
        assert_eq!(select(vec![])?, None);
        assert_eq!(select(vec![newer])?, Some(newer));
        let error = select(vec![newer, older]).unwrap_err().to_string();
        assert!(
            error.ends_with(&format!("\n  {older}\n  {newer}")),
            "{error}"
        );
        let duplicate = select(vec![older, older]).unwrap_err().to_string();
        assert_eq!(
            duplicate,
            format!("RPM reports multiple installed records for '{older}'")
        );
        Ok(())
    }

    #[test]
    fn repository_selectors_preserve_native_rpm_version_characters() -> Result<()> {
        for selector in [
            "widget-0:1.0_git-1.fc43.x86_64",
            "widget-1:2.0^a-1_git.x86_64",
            "widget-name-1:2.0~rc1-1^a.noarch",
            "widget-2.0^a-1_git.x86_64",
        ] {
            let args = DnfPackageManager::repository_query_args(RepositoryQuery::Available(Some(
                selector,
            )))?;
            assert_eq!(args.last().map(String::as_str), Some(selector));
        }
        Ok(())
    }

    #[test]
    fn repository_selectors_preserve_large_unsigned_rpm_epochs() -> Result<()> {
        for selector in [
            "widget-2147483648:2.0^a-1_git.x86_64",
            "widget-4294967295:2.0~rc1-1.fc44.noarch",
        ] {
            let args = DnfPackageManager::repository_query_args(RepositoryQuery::Available(Some(
                selector,
            )))?;
            assert_eq!(args.last().map(String::as_str), Some(selector));
        }
        Ok(())
    }

    #[tokio::test]
    async fn repository_selectors_reject_malformed_native_forms_before_spawning() {
        for selector in [
            "--config=untrusted",
            "widget-:2-1.x86_64",
            "widget-x:2-1.x86_64",
            "widget-1:2:3-1.x86_64",
            "widget-4294967296:2-1.x86_64",
            "widget-1:2-1:9.x86_64",
            "widget-1:2-1./tmp",
            "widget-1:2-1.x86_64\n--config=untrusted",
            "../widget-1:2-1.x86_64",
            "widget-1:2;id-1.x86_64",
        ] {
            DnfPackageManager::available_info(selector)
                .await
                .expect_err("malformed selector must fail before native spawning");
        }
    }

    #[test]
    fn available_repository_rows_preserve_epoch_and_uninstalled_state() {
        let packages = DnfPackageManager::parse_available_packages(
            b"tree\t2:2.2.1-4.fc44\tDirectory listing\n",
        )
        .expect("valid repository row");
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "tree");
        assert_eq!(packages[0].version.to_string(), "2:2.2.1-4.fc44");
        assert_eq!(packages[0].description, "Directory listing");
        assert!(!packages[0].installed);
    }

    #[test]
    fn available_repository_rows_preserve_official_source_and_complete_payload() {
        let packages = DnfPackageManager::parse_available_packages(
            b"tree.x86_64\t2:2.2.1-4.fc44\tDirectory listing\n",
        )
        .expect("valid official repository row");
        assert_eq!(packages.len(), 1);
        assert_eq!(
            (
                packages[0].name.as_str(),
                packages[0].version.to_string(),
                packages[0].description.as_str(),
                packages[0].source,
                packages[0].installed,
            ),
            (
                "tree.x86_64",
                "2:2.2.1-4.fc44".to_owned(),
                "Directory listing",
                PackageSource::Official,
                false,
            )
        );
    }

    fn search_catalog_fixture() -> ([InstalledPackage; 2], &'static [u8]) {
        let installed =
            [("widget.lib", "x86_64"), ("widget.local", "noarch")].map(|(name, architecture)| {
                InstalledPackage {
                    name: name.to_owned(),
                    architecture: architecture.to_owned(),
                    version: "1".to_owned(),
                    release: "1".to_owned(),
                    summary: "Installed summary".to_owned(),
                }
            });
        (
            installed,
            b"widget.lib.x86_64\t2-1\tRepository keyword\n\
              widget.lib.x86_64\t3-1\tAnother repository build\n\
              widget.lib.i686\t2-1\tRepository keyword\n",
        )
    }

    #[test]
    fn search_matches_qualified_identities_and_prefers_installed_rows() {
        assert_eq!(
            DnfPackageManager::repository_query_format(&RepositoryQuery::Available(None)),
            "%{name}.%{arch}\t%{evr}\t%{summary}\\n"
        );
        let (installed_packages, output) = search_catalog_fixture();
        let search = |query| {
            DnfPackageManager::search_results(&installed_packages, output, query)
                .expect("valid repository rows")
                .into_iter()
                .map(|pkg| {
                    (
                        pkg.name,
                        pkg.installed,
                        pkg.version.to_string(),
                        pkg.description,
                    )
                })
                .collect::<Vec<_>>()
        };
        let installed = (
            "widget.lib.x86_64".to_owned(),
            true,
            "1-1".to_owned(),
            "Installed summary".to_owned(),
        );
        let available = (
            "widget.lib.i686".to_owned(),
            false,
            "2-1".to_owned(),
            "Repository keyword".to_owned(),
        );
        assert_eq!(search("widget.lib"), [available.clone(), installed.clone()]);
        assert_eq!(
            search("widget.lib.x86_64").as_slice(),
            std::slice::from_ref(&installed)
        );
        assert_eq!(search("repository keyword"), [available.clone(), installed]);
        assert_eq!(search("widget.lib.i686"), [available]);
        assert_eq!(
            search("widget.local.noarch"),
            [(
                "widget.local.noarch".to_owned(),
                true,
                "1-1".to_owned(),
                "Installed summary".to_owned(),
            )]
        );
    }

    #[test]
    fn direct_search_preserves_the_first_repository_row_for_a_matching_identity() -> Result<()> {
        let output = "editor.noarch\t1-1\tPreferred repository\n\
                      editor.noarch\t1-2\tÉditeur de texte\n";
        let matches = DnfPackageManager::search_results(&[], output.as_bytes(), "éditeur")?;
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].name, "editor.noarch");
        assert_eq!(matches[0].version.to_string(), "1-1");
        assert_eq!(matches[0].description, "Preferred repository");
        assert!(!matches[0].installed);

        let malformed = "editor.noarch\t1-1\tÉditeur\nmissing-version";
        assert!(DnfPackageManager::search_results(&[], malformed.as_bytes(), "éditeur").is_err());
        Ok(())
    }

    #[tokio::test]
    async fn search_prefers_the_latest_installed_build_without_losing_older_descriptions()
    -> Result<()> {
        let installed: Vec<_> = [
            ("x86_64", "1", "2", "Older kernel"),
            ("i686", "2:1", "1", "Higher epoch kernel"),
            ("x86_64", "1", "10", "Latest native kernel"),
            ("x86_64", "1", "3", "Intermediate kernel"),
            ("i686", "1:100", "1", "Old multilib kernel"),
        ]
        .into_iter()
        .map(
            |(architecture, version, release, summary)| InstalledPackage {
                name: "kernel-test".into(),
                version: version.into(),
                release: release.into(),
                architecture: architecture.into(),
                summary: summary.into(),
            },
        )
        .collect();
        let ordered = DnfPackageManager::order_installed_search_builds(&installed)?;
        let results = DnfPackageManager::search_results(ordered.iter().copied(), b"", "kernel")?;
        let versions = results
            .iter()
            .map(|package| (package.name.as_str(), package.version.to_string()))
            .collect::<Vec<_>>();
        assert_eq!(
            versions,
            [
                ("kernel-test.i686", "2:1-1".into()),
                ("kernel-test.x86_64", "1-10".into())
            ]
        );
        let results =
            DnfPackageManager::search_results(ordered.iter().copied(), b"", "older kernel")?;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].version.to_string(), "1-10");
        let candidates = DnfPackageManager::search_candidates(ordered, Vec::new());
        assert_eq!(candidates.len(), installed.len());
        assert_eq!(candidates[0].version.to_string(), "1-10");
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) fn search_parity_data(query: &str) -> (Vec<Package>, Vec<Package>) {
        let (installed, output) = search_catalog_fixture();
        let available = DnfPackageManager::parse_available_packages(output).expect("fixture rows");
        let catalog = DnfPackageManager::search_candidates(&installed, available);
        let direct =
            DnfPackageManager::search_results(&installed, output, query).expect("valid search");
        (catalog, direct)
    }

    #[test]
    fn malformed_repository_rows_do_not_become_empty_searches() {
        for row in [
            b"tree".as_slice(),
            b"tree\t\tmissing version",
            b"bad/name\t1-1\tx",
            b"tree\t1-1\t\xff",
        ] {
            assert!(DnfPackageManager::parse_available_packages(row).is_err());
        }
        assert!(
            DnfPackageManager::parse_available_packages(b"")
                .expect("empty repo")
                .is_empty()
        );
    }

    #[test]
    fn repository_query_formats_match_dnf5_row_terminator_contract() {
        // dnf5 passes real TABs through but silently drops a real newline
        // inside --queryformat/--qf, concatenating every row into one.
        // The row terminator must therefore be the two-character `\n`
        // escape; a literal `\t` escape is passed through as text.
        let queries = [
            RepositoryQuery::Available(None),
            RepositoryQuery::Available(Some("tree")),
            RepositoryQuery::Installed,
            RepositoryQuery::Unneeded,
            RepositoryQuery::InstalledSizes(InstalledSizeQuery::All),
            RepositoryQuery::InstalledSizes(InstalledSizeQuery::Package("tree")),
            RepositoryQuery::InstalledReasons(InstalledReasonQuery::Package("tree")),
            RepositoryQuery::InstalledReasons(InstalledReasonQuery::RequiredBy("tree")),
            RepositoryQuery::InstalledDetails("tree"),
        ];
        for query in &queries {
            let format = DnfPackageManager::repository_query_format(query);
            assert!(
                format.contains('\t'),
                "dnf5 needs real TAB separators: {format:?}"
            );
            assert!(
                !format.contains('\n'),
                "dnf5 drops real newlines and concatenates rows: {format:?}"
            );
            assert!(
                format.ends_with("\\n"),
                "dnf5 needs the literal backslash-n row terminator: {format:?}"
            );
            assert!(
                !format.contains("\\t"),
                "dnf5 passes literal backslash-t through as text: {format:?}"
            );
        }
        assert!(
            !DnfPackageManager::USER_INSTALLED_QUERY_FORMAT.contains('\n'),
            "dnf5 drops real newlines and concatenates names"
        );
        assert!(
            DnfPackageManager::USER_INSTALLED_QUERY_FORMAT.ends_with("\\n"),
            "dnf5 needs the literal backslash-n row terminator"
        );
    }

    #[test]
    fn reads_native_fedora_sqlite_header() {
        let blob = include_bytes!("../../tests/data/fedora-publicsuffix.rpmhdr");
        let directory = write_packages_db(&[blob.as_slice()]);
        let packages = DnfPackageManager::read_rpm_sqlite(&directory.path().join("rpmdb.sqlite"))
            .expect("native Fedora database header must decode");
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "publicsuffix-list-dafsa");
        assert_eq!(packages[0].version, "20260116");
        assert_eq!(packages[0].release, "1.fc44");
        assert_eq!(
            packages[0].summary,
            "Cross-vendor public domain suffix database in DAFSA form"
        );
    }

    #[test]
    fn rpm_epoch_native_singleton_preserves_version_identity() {
        let native = include_bytes!("../../tests/data/fedora-xz-libs.rpmhdr");
        let directory = write_packages_db(&[native.as_slice()]);
        let packages = DnfPackageManager::read_rpm_sqlite(&directory.path().join("rpmdb.sqlite"))
            .expect("unmodified native RPM EPOCH singleton must decode");
        assert_eq!(packages.len(), 1);
        assert_eq!(
            (
                packages[0].name.as_str(),
                packages[0].version.as_str(),
                packages[0].release.as_str(),
                packages[0].architecture.as_str()
            ),
            ("xz-libs", "1:5.8.2", "2.fc44", "x86_64")
        );
    }

    #[test]
    fn rpm_epoch_inventory_rejects_native_identity_with_wrong_schema() {
        let native = include_bytes!("../../tests/data/fedora-xz-libs.rpmhdr");
        let entries = u32::from_be_bytes(native[..4].try_into().unwrap()) as usize;
        let entry = (8..8 + entries * 16)
            .step_by(16)
            .find(|&offset| {
                u32::from_be_bytes(native[offset..offset + 4].try_into().unwrap())
                    == rpm_tags::EPOCH
            })
            .expect("native fixture contains EPOCH");
        assert_eq!(
            u32::from_be_bytes(native[entry + 4..entry + 8].try_into().unwrap()),
            4
        );
        assert_eq!(
            u32::from_be_bytes(native[entry + 12..entry + 16].try_into().unwrap()),
            1
        );
        // Preserve the same four payload bytes, changing only type/count.
        // librpm rejects the BIN/INT16/INT8 variants in the retained native
        // probe; empty and array epochs also violate the singleton schema.
        for (kind, count) in [(7u32, 4u32), (3, 2), (2, 4), (4, 0), (4, 2)] {
            let mut changed = native.to_vec();
            changed[entry + 4..entry + 8].copy_from_slice(&kind.to_be_bytes());
            changed[entry + 12..entry + 16].copy_from_slice(&count.to_be_bytes());
            let directory = write_packages_db(&[changed.as_slice()]);
            assert!(
                DnfPackageManager::read_rpm_sqlite(&directory.path().join("rpmdb.sqlite")).is_err(),
                "inventory accepted EPOCH type {kind} count {count}"
            );
        }
    }

    #[test]
    fn rpm_inventory_rejects_identity_tags_declared_as_binary() {
        let native = include_bytes!("../../tests/data/fedora-publicsuffix.rpmhdr");
        for tag in [
            rpm_tags::NAME,
            rpm_tags::VERSION,
            rpm_tags::RELEASE,
            rpm_tags::ARCH,
        ] {
            let mut blob = native.to_vec();
            let count = u32::from_be_bytes(blob[..4].try_into().unwrap()) as usize;
            let data_start = 8 + count * 16;
            let entry = (8..data_start)
                .step_by(16)
                .find(|&offset| {
                    u32::from_be_bytes(blob[offset..offset + 4].try_into().unwrap()) == tag
                })
                .expect("native fixture contains identity tag");
            let offset =
                u32::from_be_bytes(blob[entry + 8..entry + 12].try_into().unwrap()) as usize;
            let length = blob[data_start + offset..]
                .iter()
                .position(|&byte| byte == 0)
                .unwrap();
            blob[entry + 4..entry + 8].copy_from_slice(&7_u32.to_be_bytes());
            blob[entry + 12..entry + 16].copy_from_slice(&(length as u32).to_be_bytes());
            let directory = write_packages_db(&[blob.as_slice()]);
            let result = DnfPackageManager::read_rpm_sqlite(&directory.path().join("rpmdb.sqlite"));
            assert!(
                result.is_err(),
                "binary tag {tag} must not enter installed inventory: {result:?}"
            );
        }
        let directory = write_packages_db(&[native.as_slice()]);
        let packages = DnfPackageManager::read_rpm_sqlite(&directory.path().join("rpmdb.sqlite"))
            .expect("unmodified native header remains valid");
        assert_eq!(packages[0].name, "publicsuffix-list-dafsa");
        assert_eq!(packages[0].architecture, "noarch");
    }

    #[tokio::test]
    async fn native_update_history_requires_a_system_wide_operation() {
        use crate::core::history::TransactionType;
        let manager = DnfPackageManager::new();
        assert!(
            manager
                .transact_with_history(TransactionType::Update, &[], None)
                .is_some()
        );
        let packages = vec!["tree".to_owned()];
        let operation = manager
            .transact_with_history(TransactionType::Update, &packages, None)
            .expect("native update capability");
        assert!(
            operation
                .await
                .unwrap_err()
                .to_string()
                .contains("do not accept package operands")
        );
    }

    #[test]
    fn cached_update_reuses_metadata_but_allows_package_downloads() {
        assert_eq!(
            DnfPackageManager::cached_update_args(),
            ["--setopt=cacheonly=metadata", "upgrade", "-y"]
        );
    }

    #[test]
    fn fresh_dnf_history_requires_absence_at_the_effective_location() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let config = format!(
            "[main]\ninstallroot = /\ntransaction_history_dir = {}\n",
            directory.path().display()
        );
        assert!(DnfPackageManager::history_is_missing(&config)?);
        std::fs::write(
            directory.path().join(DNF_HISTORY_DATABASE),
            b"unreadable journal format",
        )?;
        assert!(!DnfPackageManager::history_is_missing(&config)?);
        for invalid in [
            format!("{config}transaction_history_dir = /other"),
            config.replace("installroot = /", "installroot = /other"),
            "installroot = /\ntransaction_history_dir = relative".into(),
        ] {
            assert!(DnfPackageManager::history_is_missing(&invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn native_history_correlates_only_our_transaction() {
        let mut transactions: Vec<NativeTransaction> = serde_json::from_str(r#"[
            {"id":1,"comment":"ours","status":"Ok","packages":[{"nevra":"tree-0:2.2.1-4.fc44.x86_64","action":"Install"}]},
            {"id":2,"comment":"someone-else","status":"Ok","packages":[{"nevra":"unrelated","action":"Future Action"}]}
        ]"#).expect("native history fixture");
        let NativeOutcome::Committed(changes) =
            DnfPackageManager::native_outcome(&transactions, "ours").expect("matching transaction")
        else {
            panic!("expected committed transaction");
        };
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].name, "tree");
        assert_eq!(changes[0].new_version.as_deref(), Some("0:2.2.1-4.fc44"));
        assert!(matches!(
            DnfPackageManager::native_outcome(&transactions, "no-op").unwrap(),
            NativeOutcome::NoTransaction
        ));
        transactions[1].comment = "ours".to_owned();
        assert!(DnfPackageManager::native_outcome(&transactions, "ours").is_err());
    }

    #[test]
    fn native_history_pairs_versions_by_name_and_architecture() {
        let packages: Vec<NativeTransactionPackage> = serde_json::from_str(
            r#"[
            {"nevra":"a-b-2:1-1.x86_64","action":"Replaced"},
            {"nevra":"a-b-2:2-1.x86_64","action":"Upgrade"},
            {"nevra":"a-b-2:3-1.i686","action":"Install"}
        ]"#,
        )
        .unwrap();
        let changes = DnfPackageManager::native_changes(&packages).unwrap();
        assert_eq!(changes.len(), 2);
        let upgrade = changes
            .iter()
            .find(|change| change.old_version.is_some())
            .unwrap();
        assert_eq!(upgrade.name, "a-b");
        assert_eq!(upgrade.architecture.as_deref(), Some("x86_64"));
        assert_eq!(upgrade.old_version.as_deref(), Some("2:1-1"));
        assert_eq!(upgrade.new_version.as_deref(), Some("2:2-1"));
        assert_eq!(upgrade.source, "dnf");
        let install = changes
            .iter()
            .find(|change| change.old_version.is_none())
            .unwrap();
        assert_eq!(install.display_name(), "a-b.i686");
        assert_eq!(install.new_version.as_deref(), Some("2:3-1"));
        for package in [
            NativeTransactionPackage {
                nevra: "broken".to_owned(),
                action: "Install".to_owned(),
            },
            NativeTransactionPackage {
                nevra: "a-0:1-1.noarch".to_owned(),
                action: "Future Action".to_owned(),
            },
        ] {
            assert!(DnfPackageManager::native_changes(&[package]).is_err());
        }
    }

    #[test]
    fn native_unresolved_transaction_reports_recorded_identity() {
        // libdnf5 marks a transaction STARTED when it is inserted and only
        // updates it from finish(OK|ERROR); the observed Fedora failure left
        // such a row behind (run 36204199869). The error must carry the
        // recorded identity instead of only the status word.
        let transactions: Vec<NativeTransaction> = serde_json::from_str(r#"[{"id":41,"comment":"omg-fixture","status":"Started","description":"/usr/bin/dnf5 --comment=omg-fixture remove --yes tree-2.2.1-4.fc44","packages":[{"nevra":"tree-0:2.2.1-4.fc44.x86_64","action":"Remove"}]}]"#).expect("native history fixture");
        // The recorded identity is carried to the final diagnostic without
        // replaying the interrupted transaction.
        match DnfPackageManager::native_outcome(&transactions, "omg-fixture")
            .expect("an unfinished transaction is reported as Interrupted")
        {
            NativeOutcome::Interrupted {
                id,
                comment,
                status,
                actions,
                command,
            } => {
                assert_eq!(comment, "omg-fixture");
                assert_eq!(id, 41, "{status} {actions} {command}");
                assert_eq!(status, "Started");
                assert_eq!(actions, 1, "package action count must be preserved");
                assert_eq!(
                    command, "/usr/bin/dnf5 --comment=omg-fixture remove --yes tree-2.2.1-4.fc44",
                    "the recorded command must be preserved for the failure report"
                );
            }
            other => panic!("expected Interrupted, got {other:?}"),
        }
        let without_command: Vec<NativeTransaction> = serde_json::from_str(
            r#"[{"id":7,"comment":"omg-fixture","status":"Started","packages":[]}]"#,
        )
        .expect("fixture without description");
        match DnfPackageManager::native_outcome(&without_command, "omg-fixture")
            .expect("a missing description must still be Interrupted")
        {
            NativeOutcome::Interrupted { id, command, .. } => {
                assert_eq!(id, 7);
                assert_eq!(
                    command, "not recorded",
                    "a missing description must not hide the failure"
                );
            }
            other => panic!("expected Interrupted, got {other:?}"),
        }
    }

    #[test]
    fn native_interruption_preserves_prior_committed_history() -> Result<()> {
        use crate::core::history::{HistoryManager, PackageChange, Transaction, TransactionType};

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("history.json");
        let history = HistoryManager::new_in(&path)?;
        let prior = Transaction {
            id: "prior-install-001".to_owned(),
            timestamp: "2026-01-01T00:00:00Z".parse()?,
            transaction_type: TransactionType::Install,
            changes: vec![PackageChange {
                architecture: None,
                name: "tree".to_owned(),
                old_version: None,
                new_version: Some("2.2.1-4.fc44".to_owned()),
                source: "fedora".to_owned(),
            }],
            success: true,
        };
        history.save(std::slice::from_ref(&prior))?;
        let before = std::fs::read(&path)?;
        let transactions: Vec<NativeTransaction> = serde_json::from_str(
            r#"[{"id":41,"comment":"omg-started-preservation","status":"Started","description":"dnf remove tree","packages":[{"nevra":"tree-0:2.2.1-4.fc44.x86_64","action":"Remove"}]}]"#,
        )?;

        let error = DnfPackageManager::record_native_result(
            TransactionType::Remove,
            &history,
            Err(anyhow::anyhow!("original exit 1")),
            DnfPackageManager::native_outcome(&transactions, "omg-started-preservation"),
        )
        .expect_err("a Started removal must remain unresolved");
        let diagnostic = format!("{error:#}");
        for expected in [
            "original exit 1",
            "transaction 41",
            "comment 'omg-started-preservation'",
            "Started",
            "inspect native DNF history and package state before deciding on recovery",
        ] {
            assert!(
                diagnostic.contains(expected),
                "missing {expected}: {diagnostic}"
            );
        }
        assert_eq!(
            std::fs::read(&path)?,
            before,
            "an interrupted removal must preserve previously committed history bytes"
        );
        let reopened = HistoryManager::new_in(&path)?;
        assert_eq!(
            reopened.load()?,
            vec![prior],
            "prior committed history must survive reopening without a new removal record"
        );
        Ok(())
    }

    #[test]
    fn native_interruption_is_diagnostic_only_and_preserves_operation_error() {
        let directory = tempfile::tempdir().unwrap();
        let history =
            crate::core::history::HistoryManager::new_in(directory.path().join("history.json"))
                .unwrap();
        let transactions: Vec<NativeTransaction> = serde_json::from_str(
            r#"[{"id":41,"comment":"ours","status":"Started","description":"dnf remove tree","packages":[]},
                {"id":42,"comment":"","status":"Ok","description":"dnf history redo 41","packages":[]}]"#,
        ).unwrap();
        let result = DnfPackageManager::record_native_result(
            crate::core::history::TransactionType::Remove,
            &history,
            Err(anyhow::anyhow!("original exit 1").context("DNF child failed")),
            DnfPackageManager::native_outcome(&transactions, "ours"),
        )
        .unwrap_err()
        .to_string();
        for expected in [
            "original exit 1",
            "41",
            "comment 'ours'",
            "Started",
            "0 package action(s)",
            "dnf remove tree",
            "Automatic recovery was not attempted",
        ] {
            assert!(result.contains(expected), "missing {expected}: {result}");
        }
        assert!(
            !result.contains("retry manually"),
            "must not advise blind replay: {result}"
        );
        assert!(
            history.load().unwrap().is_empty(),
            "Started is not committed history"
        );
        let result = DnfPackageManager::record_native_result(
            crate::core::history::TransactionType::Remove,
            &history,
            Ok(()),
            DnfPackageManager::native_outcome(&transactions, "ours"),
        )
        .unwrap_err();
        assert!(format!("{result:#}").contains("Automatic recovery was not attempted"));
        assert!(history.load().unwrap().is_empty());
    }

    #[test]
    fn native_result_selection_keeps_journal_and_command_outcomes_separate() {
        use crate::core::history::{HistoryManager, PackageChange, TransactionType};
        let directory = tempfile::tempdir().unwrap();
        let history = HistoryManager::new_in(directory.path().join("history.json")).unwrap();
        let result = DnfPackageManager::record_native_result;
        let committed_changes = vec![PackageChange {
            architecture: None,
            name: "tree".into(),
            old_version: Some("0:2.2.1-4.fc44".into()),
            new_version: None,
            source: "dnf".into(),
        }];
        assert_eq!(
            result(
                TransactionType::Remove,
                &history,
                Ok(()),
                Ok(NativeOutcome::NoTransaction),
            )
            .unwrap(),
            0
        );
        assert!(
            history.load().unwrap().is_empty(),
            "no-op must not invent history"
        );
        let error = result(
            TransactionType::Remove,
            &history,
            Ok(()),
            Ok(NativeOutcome::Failed),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("failed journal transaction after command success"));
        assert!(!history.load().unwrap()[0].success);
        let error = result(
            TransactionType::Remove,
            &history,
            Err(anyhow::anyhow!("original error")),
            Ok(NativeOutcome::Committed(committed_changes.clone())),
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "original error",
            "a committed journal row is not recovery of a command error"
        );
        let entries = history.load().unwrap();
        assert_eq!(entries.len(), 2);
        assert!(
            entries[1].success,
            "record native commitment honestly despite command error"
        );
        let reopened = HistoryManager::new_in(directory.path().join("history.json"))
            .unwrap()
            .load()
            .unwrap();
        assert_eq!(reopened[1].changes, committed_changes);
        assert_eq!(reopened[1].transaction_type, TransactionType::Remove);
        for operation in [Ok(()), Err(anyhow::anyhow!("original error"))] {
            let error = result(
                TransactionType::Remove,
                &history,
                operation,
                Err(anyhow::anyhow!("invalid journal")),
            )
            .unwrap_err();
            assert!(format!("{error:#}").contains("invalid journal"));
        }
        assert_eq!(
            history.load().unwrap().len(),
            2,
            "invalid journal must not invent changes"
        );
        let count = result(
            TransactionType::Update,
            &history,
            Ok(()),
            Ok(NativeOutcome::Committed(committed_changes)),
        )
        .unwrap();
        assert_eq!(count, history.load().unwrap()[2].changes.len());
        assert_eq!(count, 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_history_query_is_noninteractive_and_bounded() {
        use std::io::{Seek, Write};
        let mut command = tokio::process::Command::new("/bin/sh");
        command.args(["-c", "if read line; then exit 9; fi; printf '[]'"]);
        let mut input = tempfile::tempfile().unwrap();
        input.write_all(b"caller input\n").unwrap();
        input.rewind().unwrap();
        command.stdin(std::process::Stdio::from(input));
        assert_eq!(
            DnfPackageManager::query_output(command).await.unwrap(),
            b"[]"
        );
        let mut command = tokio::process::Command::new("/bin/sh");
        // exec avoids a surviving shell descendant; no native DNF or sudo runs.
        command.args(["-c", "exec sleep 30"]);
        let started = std::time::Instant::now();
        let error = DnfPackageManager::query_output_with_deadline(
            command,
            std::time::Duration::from_millis(100),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("DNF query timed out"));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let mut command = tokio::process::Command::new("/bin/sh");
        command.args(["-c", "printf '[]'; exit 7"]);
        assert!(
            DnfPackageManager::query_output(command)
                .await
                .unwrap_err()
                .to_string()
                .contains("DNF query failed")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_command_does_not_wait_for_descendants_stderr() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let pid_file = fixture.path().join("child.pid");
        let mut command = std::process::Command::new("/bin/sh");
        command
            .args([
                "-c",
                "sleep 10 & printf '%s\\n' \"$!\" > \"$1\"; exit 7",
                "--",
            ])
            .arg(&pid_file);
        let status = tokio::time::timeout(
            std::time::Duration::from_secs(4),
            tokio::task::spawn_blocking(move || {
                DnfPackageManager::run_native_command(command, false)
            }),
        )
        .await;
        let child_pid: i32 = std::fs::read_to_string(pid_file)?.trim().parse()?;
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(child_pid),
            nix::sys::signal::Signal::SIGTERM,
        );
        assert_eq!(
            status
                .context("DNF did not return after the owned command exited")???
                .code(),
            Some(7)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn native_cache_cleanup_reports_partial_dnf_failures() -> Result<()> {
        let run = |script: &str, cache_cleanup| {
            let mut command = std::process::Command::new("/bin/sh");
            command.args(["-c", script]);
            DnfPackageManager::run_native_command(command, cache_cleanup)
        };
        let summary =
            "printf '%s\\n' 'Removed 1 files, 1 directories (total of 8 B). 2 errors occurred.'";
        let repository = "printf '%s\\n' 'Failed to cleanup repository cache in path fixture' >&2";
        for script in [summary, repository] {
            assert_eq!(
                run(script, true).unwrap_err().to_string(),
                "DNF reported package cache cleanup errors"
            );
        }
        assert!(run(summary, false)?.success());
        assert!(
            run(
                "printf '%s\\n' 'Removed 1 files, 1 directories (total of 8 B). 0 errors occurred.'",
                true,
            )?
            .success()
        );
        assert_eq!(run(&format!("{repository}; exit 7"), true)?.code(), Some(7));

        let incomplete = "(sleep 2) & exit 0";
        let error =
            run(incomplete, true).expect_err("cleanup requires complete native diagnostics");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_command_async_runs_on_existing_tokio_runtime() -> Result<()> {
        let mut command = tokio::process::Command::new("/bin/sh");
        command.args([
            "-c",
            "printf '%s\\n' 'Removed 1 files, 1 directories (total of 8 B). 0 errors occurred.'",
        ]);
        let status = DnfPackageManager::run_native_command_async(command, true).await?;
        assert!(status.success());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn captured_query_drains_diagnostics_and_preserves_failure_reason() -> Result<()> {
        let mut verbose = tokio::process::Command::new("/bin/sh");
        verbose
            .stderr(std::process::Stdio::piped())
            .args(["-c", "head -c 131072 /dev/zero >&2 && printf '[]'"]);
        let deadline = std::time::Duration::from_secs(5);
        assert_eq!(
            DnfPackageManager::query_output_with_deadline(verbose, deadline).await?,
            b"[]"
        );

        let mut failed = tokio::process::Command::new("/bin/sh");
        failed.stderr(std::process::Stdio::piped()).args([
            "-c",
            "yes 'Loading repositories' | head -n 4000 >&2; \
             printf 'Repository is unavailable\n' >&2; exit 7",
        ]);
        let error = DnfPackageManager::query_output(failed).await.unwrap_err();
        assert!(error.to_string().ends_with("Repository is unavailable"));

        let mut preview = tokio::process::Command::new("/bin/sh");
        preview.args([
            "-c",
            "printf 'Removing:\n leaf noarch 0:1-1\n'; \
             yes 'Loading repositories' | head -n 4000 >&2; \
             printf 'Operation aborted by the user.\n' >&2; exit 1",
        ]);
        let preview =
            DnfPackageManager::capture_query("DNF", preview, deadline, None, false).await?;
        assert!(preview.stderr.len() <= 64 * 1024);
        let preview = DnfPackageManager::transaction_preview_output(&preview)?;
        assert!(preview.has_changes);
        assert_eq!(preview.plan, "Removing:\n leaf noarch 0:1-1\n");

        let mut authenticated_mirror = tokio::process::Command::new("/bin/sh");
        authenticated_mirror.stderr(std::process::Stdio::piped()).args([
            "-c",
            "printf '%s\n' 'Failed to load repository example: \"https://fixture-user:fixture-pass@mirror.example/repo?secret=fixture-token#fixture-fragment\"' >&2; exit 7",
        ]);
        let error = DnfPackageManager::query_output(authenticated_mirror)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("repository example"), "{error}");
        assert!(error.contains("https://mirror.example/repo"), "{error}");
        assert!(!error.contains("fixture-"), "{error}");

        let mut over_budget = tokio::process::Command::new("/bin/sh");
        over_budget.args([
            "-c",
            "printf '%s\n%s' 'Repository example refused' 'https://fixture-user:fixture-pass' >&2; head -c 65536 /dev/zero >&2; printf '@mirror.example\n' >&2; exit 7",
        ]);
        let error = DnfPackageManager::query_output(over_budget)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.ends_with("Repository example refused"), "{error}");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn orphan_cleanup_preview_preserves_plan_and_protected_package_diagnostics() -> Result<()> {
        use std::os::unix::process::ExitStatusExt as _;

        let output = |code, stdout: &str, stderr: &str| std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        };
        let preview = DnfPackageManager::transaction_preview_output;
        let protected = "Unneeded protected package: leaf-0:1-1.noarch";
        let no_changes = preview(&output(0, "Nothing to do.\n", protected))?;
        assert!(!no_changes.has_changes);
        assert_eq!(no_changes.plan, "Nothing to do.\n");
        assert_eq!(no_changes.diagnostics, protected);

        let plan = "Removing:\n leaf noarch 0:1-1\n";
        let abort = "Operation aborted by the user.\n";
        let diagnostics = format!("{protected}\n{abort}");
        let declined = preview(&output(1, plan, &diagnostics))?;
        assert!(declined.has_changes);
        assert_eq!(declined.plan, plan);
        assert_eq!(declined.diagnostics, protected);

        for failure in [
            output(7, plan, abort),
            output(1, "", abort),
            output(1, plan, "Failed to resolve the transaction\n"),
            output(1, plan, &format!("Invalid diagnostic: {abort}")),
        ] {
            assert!(preview(&failure).is_err());
        }
        let failure = preview(&output(
            1,
            "",
            "Failed to resolve the transaction\nNo match for argument: package\n  --skip-unavailable to skip unavailable packages\n",
        ))
        .expect_err("an unresolved request must fail the preview")
        .to_string();
        assert!(failure.contains("No match for argument: package"));
        assert!(failure.contains("--skip-unavailable"));

        let mirror = "https://fixture-user:fixture-pass@mirror.example/repo?secret=fixture-token";
        let message = format!("Repository example ({mirror})");
        let failed_preview = preview(&output(7, "", &message)).unwrap_err().to_string();
        let declined = preview(&output(
            1,
            &format!("{message}\n"),
            &format!("{message}\n{abort}"),
        ))?;
        for text in [failed_preview, declined.plan, declined.diagnostics] {
            assert!(text.contains("https://mirror.example/repo"), "{text}");
            assert!(!text.contains("fixture-"), "{text}");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stored_query_cancellation_reaps_child_before_removing_private_namespace() -> Result<()>
    {
        let control = tempfile::tempdir()?;
        let directory = tempfile::Builder::new()
            .prefix("owned-store-")
            .tempdir_in(control.path())?;
        let path = directory.path().to_owned();
        let pid_file = control.path().join("query.pid");
        let mut command = tokio::process::Command::new("/bin/sh");
        command
            .args(["-c", "printf '%s' \"$$\" > \"$1\"; exec sleep 30", "--"])
            .arg(&pid_file);
        let task = tokio::spawn(DnfPackageManager::owned_stored_transaction(
            command,
            directory,
            std::time::Duration::from_mins(1),
        ));
        let started = std::time::Instant::now();
        while !pid_file.exists() {
            anyhow::ensure!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "owned query did not start"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let pid = nix::unistd::Pid::from_raw(std::fs::read_to_string(&pid_file)?.parse()?);
        assert!(
            path.is_dir(),
            "query must retain its private input namespace"
        );
        task.abort();
        assert!(task.await.is_err());
        while path.exists() {
            anyhow::ensure!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "cancelled owner failed to settle"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            nix::sys::signal::kill(pid, None),
            Err(nix::errno::Errno::ESRCH),
            "namespace disappeared before its child was reaped"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_query_timeout_reaps_child_before_returning() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let pid_file = directory.path().join("query.pid");
        let mut command = tokio::process::Command::new("/bin/sh");
        command
            .args(["-c", "printf '%s' \"$$\" > \"$1\"; exec sleep 30", "--"])
            .arg(&pid_file);
        let error = DnfPackageManager::query_output_with_deadline(
            command,
            std::time::Duration::from_millis(200),
        )
        .await
        .expect_err("query must time out");
        assert!(error.to_string().contains("DNF query timed out"));
        let pid = nix::unistd::Pid::from_raw(std::fs::read_to_string(pid_file)?.parse()?);
        assert_eq!(
            nix::sys::signal::kill(pid, None),
            Err(nix::errno::Errno::ESRCH)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stored_query_accepts_a_missing_manifest_only_for_native_noop() -> Result<()> {
        for (script, no_changes) in [
            ("printf 'Nothing to do.\\n'", true),
            (
                "printf 'Package Arch Version Repository Size\\nSkipping packages with broken dependencies:\\n package noarch 2-1 test 7 B\\n\\nNothing to do.\\n'",
                true,
            ),
            ("printf 'Preparing transaction\\n'", false),
            ("printf 'Nothing to do.\\nPreparing transaction\\n'", false),
            ("printf 'Warning: Nothing to do.\\n'", false),
            ("printf 'Nothing to do.\\n'; exit 1", false),
            (
                "mkdir \"$1/transaction.json\"; printf 'Nothing to do.\\n'",
                false,
            ),
        ] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().to_owned();
            let mut command = tokio::process::Command::new("/bin/sh");
            command.args(["-c", script, "--"]).arg(&path);
            let result = DnfPackageManager::owned_stored_transaction(
                command,
                directory,
                std::time::Duration::from_secs(5),
            )
            .await;
            if no_changes {
                assert!(result?.is_none());
            } else {
                assert!(result.is_err(), "{script}");
            }
            assert!(!path.exists(), "{script}");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stored_query_returns_owned_namespace_and_exact_manifest_after_child_exit() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let path = directory.path().to_owned();
        let mut command = tokio::process::Command::new("/bin/sh");
        command
            .args([
                "-c",
                "printf 'stored bytes' > \"$1/transaction.json\"; printf 'query output'",
                "--",
            ])
            .arg(&path);
        let (directory, bytes) = DnfPackageManager::owned_stored_transaction(
            command,
            directory,
            std::time::Duration::from_secs(5),
        )
        .await?
        .context("expected a stored transaction")?;
        assert_eq!(bytes, b"stored bytes");
        assert!(path.is_dir());
        drop(directory);
        assert!(!path.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_history_query_rejects_output_larger_than_64_mib() -> Result<()> {
        let mut command = tokio::process::Command::new("/usr/bin/head");
        command.args(["-c", "67108864", "/dev/zero"]);
        let bytes = DnfPackageManager::query_output_with_deadline(
            command,
            std::time::Duration::from_secs(30),
        )
        .await?;
        assert_eq!(bytes.len(), 67_108_864);
        assert!(
            bytes.iter().all(|byte| *byte == 0),
            "the accepted boundary payload must contain only zero bytes"
        );
        drop(bytes);

        let mut command = tokio::process::Command::new("/usr/bin/head");
        command.args(["-c", "67108865", "/dev/zero"]);
        match DnfPackageManager::query_output_with_deadline(
            command,
            std::time::Duration::from_secs(30),
        )
        .await
        {
            Ok(bytes) => panic!(
                "DNF query accepted oversized output: received {} bytes",
                bytes.len()
            ),
            Err(error) => assert_eq!(error.to_string(), "DNF query output exceeds 64 MiB"),
        }
        Ok(())
    }

    #[test]
    fn native_failure_does_not_turn_planned_versions_into_committed_changes() {
        let transactions: Vec<NativeTransaction> = serde_json::from_str(r#"[{"id":1,"comment":"ours","status":"Error","packages":[{"nevra":"a-0:1-1.noarch","action":"Install"}]}]"#).unwrap();
        assert!(matches!(
            DnfPackageManager::native_outcome(&transactions, "ours").unwrap(),
            NativeOutcome::Failed
        ));
    }

    #[test]
    fn native_interruption_keeps_uuid_without_description_and_rejects_ambiguous_rows() {
        let directory = tempfile::tempdir().unwrap();
        let history =
            crate::core::history::HistoryManager::new_in(directory.path().join("history.json"))
                .unwrap();
        let comment = "omg-550e8400-e29b-41d4-a716-446655440000";
        let transactions: Vec<NativeTransaction> = serde_json::from_str(
            r#"[{"id":73,"comment":"omg-550e8400-e29b-41d4-a716-446655440000","status":"Started","packages":[]},
                {"id":74,"comment":"omg-550e8400-e29b-41d4-a716-446655440001","status":"Ok","packages":[]}]"#,
        ).unwrap();
        let outcome = DnfPackageManager::native_outcome(&transactions, comment).unwrap();
        match &outcome {
            NativeOutcome::Interrupted {
                id,
                comment: observed,
                status,
                actions,
                command,
            } => {
                assert_eq!(*id, 73);
                assert_eq!(observed, comment);
                assert_eq!(status, "Started");
                assert_eq!(*actions, 0);
                assert_eq!(command, "not recorded");
            }
            other => panic!("expected Interrupted, got {other:?}"),
        }
        let error = DnfPackageManager::record_native_result(
            crate::core::history::TransactionType::Remove,
            &history,
            Err(anyhow::anyhow!("original exit 1")),
            Ok(outcome),
        )
        .unwrap_err();
        let diagnostic = format!("{error:#}");
        for expected in [
            comment,
            "73",
            "Started",
            "0 package action(s)",
            "not recorded",
            "original exit 1",
        ] {
            assert!(
                diagnostic.contains(expected),
                "missing {expected}: {diagnostic}"
            );
        }
        assert!(history.load().unwrap().is_empty());
        assert!(matches!(
            DnfPackageManager::native_outcome(&transactions[1..], comment).unwrap(),
            NativeOutcome::NoTransaction
        ));
        let duplicates: Vec<NativeTransaction> = serde_json::from_str(
            r#"[{"id":73,"comment":"omg-550e8400-e29b-41d4-a716-446655440000","status":"Started","packages":[]},
                {"id":75,"comment":"omg-550e8400-e29b-41d4-a716-446655440000","status":"Ok","packages":[]}]"#,
        ).unwrap();
        let error = DnfPackageManager::native_outcome(&duplicates, comment).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Duplicate DNF transaction correlation")
        );
        assert!(history.load().unwrap().is_empty());
    }

    #[test]
    fn reads_native_translated_header() {
        let blob = include_bytes!("../../tests/data/fedora-gnat-srpm.rpmhdr");
        let directory = write_packages_db(&[blob.as_slice()]);
        let packages = DnfPackageManager::read_rpm_sqlite(&directory.path().join("rpmdb.sqlite"))
            .expect("translated native header");
        assert_eq!(
            packages
                .iter()
                .map(|package| (
                    package.name.as_str(),
                    package.version.as_str(),
                    package.release.as_str(),
                    package.architecture.as_str(),
                    package.summary.as_str(),
                ))
                .collect::<Vec<_>>(),
            vec![(
                "gnat-srpm-macros",
                "7",
                "2.fc44",
                "noarch",
                "RPM macros needed when source packages that need GNAT are built",
            )]
        );
    }

    #[test]
    fn string_arrays_require_every_declared_terminator() {
        // RPMTAG_REQUIRENAME (1049) is STRING_ARRAY (8); RPMTAG_SUMMARY (1004)
        // is I18NSTRING (9) per librpm rpmtag.h.
        for (tag, kind) in [(1049, 8), (rpm_tags::SUMMARY, 9)] {
            let valid = strict_header(&[(tag, kind, 0, 2)], b"first\0second\0");
            assert!(DnfPackageManager::parse_rpm_header(&valid).is_ok());
            let missing = strict_header(&[(tag, kind, 0, 2)], b"first\0second");
            assert!(DnfPackageManager::parse_rpm_header(&missing).is_err());
            let mut outside = missing;
            outside.push(0);
            assert!(DnfPackageManager::parse_rpm_header(&outside).is_err());
        }
    }

    #[test]
    fn test_rpm_header_parsing() {
        let mut header = Vec::new();
        header.extend_from_slice(&[0, 0, 0, 1]); // 1 entry
        header.extend_from_slice(&[0, 0, 0, 5]); // 5 bytes data ("test\0")
        // Entry: tag=1000 (NAME), type=6 (STRING), offset=0.
        // librpm count-one invariant (rnd-pm-10): STRING carries exactly one
        // element; the old fixture's count=4 encoded pre-S1 lax parsing.
        header.extend_from_slice(&1000u32.to_be_bytes());
        header.extend_from_slice(&6u32.to_be_bytes());
        header.extend_from_slice(&0i32.to_be_bytes());
        header.extend_from_slice(&1u32.to_be_bytes());
        // Data: "test\0"
        header.extend_from_slice(b"test\0");

        let result = DnfPackageManager::parse_rpm_header(&header);
        assert!(result.is_ok());

        let tags = result.unwrap();
        assert_eq!(
            tags,
            IdentityTags {
                name: Some(b"test".as_slice()),
                ..IdentityTags::default()
            }
        );
    }

    fn strict_header(entries: &[(u32, u32, i32, u32)], data: &[u8]) -> Vec<u8> {
        let mut header = Vec::new();
        header.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        header.extend_from_slice(&(data.len() as u32).to_be_bytes());
        for (tag, typ, off, count) in entries {
            header.extend_from_slice(&tag.to_be_bytes());
            header.extend_from_slice(&typ.to_be_bytes());
            header.extend_from_slice(&off.to_be_bytes());
            header.extend_from_slice(&count.to_be_bytes());
        }
        header.extend_from_slice(data);
        header
    }

    #[test]
    fn s1_rejects_negative_entry_offset() {
        let blob = strict_header(&[(1000, 6, -1, 1)], b"test\0");
        assert!(DnfPackageManager::parse_rpm_header(&blob).is_err());
    }

    #[test]
    fn s1_rejects_unknown_tag_type() {
        for bad_type in [0u32, 10, 12] {
            let blob = strict_header(&[(1000, bad_type, 0, 1)], b"abcd");
            assert!(
                DnfPackageManager::parse_rpm_header(&blob).is_err(),
                "type {bad_type} must be rejected"
            );
        }
    }

    #[test]
    fn s1_enforces_string_count_one() {
        let blob = strict_header(&[(1000, 6, 0, 4)], b"test\0");
        assert!(DnfPackageManager::parse_rpm_header(&blob).is_err());
    }

    #[test]
    fn s1_rejects_string_missing_terminator() {
        let blob = strict_header(&[(1004, 6, 0, 1)], b"no-nul");
        assert!(DnfPackageManager::parse_rpm_header(&blob).is_err());
    }

    #[test]
    fn s1_rejects_data_region_outside_declared_payload() {
        // Offset points past the declared data size.
        let blob = strict_header(&[(1000, 6, 99, 1)], b"test\0");
        assert!(DnfPackageManager::parse_rpm_header(&blob).is_err());
    }

    #[test]
    fn s1_rejects_undeclared_trailing_payload_use() {
        // Data region ends at data_start+data_size; a string terminator may
        // not be satisfied by bytes beyond it.
        let mut blob = strict_header(&[(1000, 6, 0, 1)], b"xxxxx");
        blob.extend_from_slice(b"\0"); // NUL outside the declared payload
        assert!(DnfPackageManager::parse_rpm_header(&blob).is_err());
    }

    #[test]
    fn test_parse_rpm_header_rejects_empty_header() {
        let error = DnfPackageManager::parse_rpm_header(&[0u8; 32])
            .expect_err("an empty header must not parse as a package");
        assert!(
            error.to_string().contains("must contain entries"),
            "got: {error}"
        );
    }

    #[test]
    fn database_reader_rejects_archive_framing() {
        let mut archive = vec![0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0];
        archive.extend(strict_header(&[(1000, 6, 0, 1)], b"test\0"));
        assert!(DnfPackageManager::parse_rpm_header(&archive).is_err());
    }

    #[test]
    fn user_installed_output_is_parsed_as_a_name_set() {
        let names = DnfPackageManager::parse_user_installed_names(b"bash\n\nvim\n")
            .expect("valid dnf output");
        assert!(names.contains("bash"));
        assert!(names.contains("vim"));
        assert_eq!(names.len(), 2);
    }

    #[test]
    fn install_reason_failure_preserves_the_rpm_inventory() {
        let packages = [InstalledPackage {
            name: "bash".to_string(),
            version: "5.2".to_string(),
            release: "1.fc42".to_string(),
            architecture: "x86_64".to_string(),
            summary: "GNU shell".to_string(),
        }];

        let error = DnfPackageManager::explicit_package_names(
            &packages,
            Err(anyhow::anyhow!("repoquery unavailable")),
        )
        .expect_err(
            "unavailable install reasons must not become successful zero explicit packages",
        );
        assert!(format!("{error:#}").contains("repoquery unavailable"));

        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "bash");
        assert_eq!(packages[0].version, "5.2");
        assert_eq!(packages[0].release, "1.fc42");
        assert_eq!(packages[0].summary, "GNU shell");

        let explicit = DnfPackageManager::explicit_package_names(
            &packages,
            Ok(HashSet::from(["bash".into(), "not-installed".into()])),
        )
        .unwrap();
        assert_eq!(explicit, ["bash"]);
        let explicit =
            DnfPackageManager::explicit_package_names(&packages, Ok(HashSet::new())).unwrap();
        assert!(explicit.is_empty());
    }

    #[tokio::test]
    async fn installed_inventory_observes_external_removal() -> Result<()> {
        let blob = include_bytes!("../../tests/data/fedora-publicsuffix.rpmhdr");
        let directory = write_packages_db(&[blob.as_slice()]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);
        assert_eq!(manager.list_installed().await?.len(), 1);
        assert!(manager.is_installed_fast("publicsuffix-list-dafsa")?);
        assert!(!manager.is_installed_fast("definitely-not-installed")?);
        let database = Connection::open(&rpm_db_path)?;
        database.execute("DELETE FROM Packages", [])?;

        assert!(
            !manager.is_installed("publicsuffix-list-dafsa").await?,
            "a cached positive must not survive an external RPM removal"
        );
        assert!(!manager.is_installed_fast("publicsuffix-list-dafsa")?);
        assert!(manager.list_installed().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn installed_inventory_preserves_database_order_across_cache_hits() -> Result<()> {
        let first = named_rpm_header("first");
        let middle = named_rpm_header("middle");
        let last = rpm_string_header([
            (rpm_tags::NAME, "first"),
            (rpm_tags::VERSION, "1.0"),
            (rpm_tags::RELEASE, "1.fc44"),
            (rpm_tags::ARCH, "i686"),
        ]);
        let directory = write_packages_db(&[&first, &middle, &last]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);

        for _ in 0..2 {
            let names: Vec<_> = manager
                .list_installed()
                .await?
                .into_iter()
                .map(|package| package.name)
                .collect();
            assert_eq!(names, ["first.noarch", "middle.noarch", "first.i686"]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn installed_inventory_observes_commits_when_file_metadata_matches() -> Result<()> {
        for journal_mode in ["DELETE", "WAL"] {
            let blob = include_bytes!("../../tests/data/fedora-publicsuffix.rpmhdr");
            let directory = write_packages_db(&[blob.as_slice()]);
            let rpm_db_path = directory.path().join("rpmdb.sqlite");
            let manager = manager_for_database(&rpm_db_path);
            let database = Connection::open(&rpm_db_path)?;
            database.pragma_update(None, "journal_mode", journal_mode)?;
            assert_eq!(manager.list_installed().await?.len(), 1);
            assert!(
                manager.cached_installed_packages(&rpm_db_path).is_some(),
                "first inventory read must initialize a cache in {journal_mode} mode"
            );
            database.execute("DELETE FROM Packages", [])?;

            // Model a filesystem whose timestamp granularity cannot distinguish
            // the commit: force the cached stat fingerprint to equal the current
            // one without altering the cached inventory or SQLite observer.
            manager
                .cache_write()
                .as_mut()
                .expect("cached inventory")
                .observation
                .identity = RpmDatabaseIdentity::read(&rpm_db_path)?.expect("database identity");
            assert!(
                !manager.is_installed("publicsuffix-list-dafsa").await?,
                "{journal_mode}"
            );
            assert!(manager.list_installed().await?.is_empty(), "{journal_mode}");

            // The observer must not leave a read transaction blocking checkpoint.
            let busy: i64 =
                database.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
            assert_eq!(busy, 0, "{journal_mode}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn installed_inventory_observes_wal_only_removal() -> Result<()> {
        let blob = include_bytes!("../../tests/data/fedora-publicsuffix.rpmhdr");
        let directory = write_packages_db(&[blob.as_slice()]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);
        let database = Connection::open(&rpm_db_path)?;
        database.pragma_update(None, "journal_mode", "WAL")?;
        assert_eq!(manager.list_installed().await?.len(), 1);
        assert!(
            manager.is_installed("publicsuffix-list-dafsa").await?,
            "the private fixture package must be present before testing its removal"
        );
        let original_bytes = std::fs::read(&rpm_db_path)?;
        let original_mtime = std::fs::metadata(&rpm_db_path)?.modified()?;

        database.execute("DELETE FROM Packages", [])?;
        assert_eq!(std::fs::read(&rpm_db_path)?, original_bytes);
        assert_eq!(std::fs::metadata(&rpm_db_path)?.modified()?, original_mtime);
        assert!(
            !manager.is_installed("publicsuffix-list-dafsa").await?,
            "committed WAL changes must invalidate an unchanged main file"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn installed_inventory_observes_replacement_with_preserved_mtime() -> Result<()> {
        let blob = include_bytes!("../../tests/data/fedora-publicsuffix.rpmhdr");
        let directory = write_packages_db(&[blob.as_slice()]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);
        assert_eq!(manager.list_installed().await?.len(), 1);
        assert!(
            manager.is_installed("publicsuffix-list-dafsa").await?,
            "the private fixture package must be present before testing its removal"
        );
        let original_mtime = std::fs::metadata(&rpm_db_path)?.modified()?;
        let replacement = write_packages_db(&[]);
        let replacement_path = replacement.path().join("rpmdb.sqlite");
        std::fs::File::open(&replacement_path)?
            .set_times(std::fs::FileTimes::new().set_modified(original_mtime))?;
        std::fs::rename(replacement_path, &rpm_db_path)?;

        assert_eq!(std::fs::metadata(&rpm_db_path)?.modified()?, original_mtime);
        assert!(!manager.is_installed("publicsuffix-list-dafsa").await?);
        Ok(())
    }

    #[tokio::test]
    async fn installed_inventory_refreshes_an_empty_snapshot_after_installation() -> Result<()> {
        let directory = write_packages_db(&[]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);
        assert_eq!(manager.installed_count()?, 0);
        assert!(manager.cache_read().is_none());
        assert!(manager.list_installed().await?.is_empty());
        assert!(
            manager
                .cached_installed_packages(&rpm_db_path)
                .expect("empty snapshot")
                .is_empty()
        );
        let database = Connection::open(&rpm_db_path)?;
        let blob = include_bytes!("../../tests/data/fedora-publicsuffix.rpmhdr");
        database.execute("INSERT INTO Packages (blob) VALUES (?1)", [blob.as_slice()])?;

        assert!(manager.is_installed("publicsuffix-list-dafsa").await?);
        assert_eq!(manager.list_installed().await?.len(), 1);
        manager.cache_handle().invalidate_installed_cache();
        assert!(manager.cached_installed_packages(&rpm_db_path).is_none());
        Ok(())
    }

    #[test]
    fn installed_cache_rejects_changed_or_unobserved_generation() -> Result<()> {
        let blob = include_bytes!("../../tests/data/fedora-publicsuffix.rpmhdr");
        let directory = write_packages_db(&[blob.as_slice()]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);
        let mut observed = RpmDatabaseObservation::read(&rpm_db_path).ok();
        let packages = DnfPackageManager::read_rpm_sqlite(&rpm_db_path)?;
        let database = Connection::open(&rpm_db_path)?;
        database.execute("DELETE FROM Packages", [])?;

        // Even if metadata fails to reveal a commit between the inventory read
        // and publication, the original observer must reject the old inventory.
        observed.as_mut().expect("database observer").identity =
            RpmDatabaseIdentity::read(&rpm_db_path)?.expect("database identity");
        let packages = Arc::new(packages);
        manager.publish_installed_packages(Some(&rpm_db_path), Arc::clone(&packages), observed);
        assert!(manager.cached_installed_packages(&rpm_db_path).is_none());
        manager.publish_installed_packages(Some(&rpm_db_path), packages, None);
        assert!(manager.cached_installed_packages(&rpm_db_path).is_none());
        Ok(())
    }

    #[tokio::test]
    async fn installed_cache_rejects_unobservable_database_files() -> Result<()> {
        let blob = include_bytes!("../../tests/data/fedora-publicsuffix.rpmhdr");
        let directory = write_packages_db(&[blob.as_slice()]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);
        assert_eq!(manager.list_installed().await?.len(), 1);
        let cached = manager
            .cached_installed_packages(&rpm_db_path)
            .expect("private fixture cache must exist before testing invalidation");
        assert_eq!(
            cached
                .iter()
                .map(|package| (
                    package.name.as_str(),
                    package.version.as_str(),
                    package.release.as_str(),
                    package.architecture.as_str(),
                ))
                .collect::<Vec<_>>(),
            vec![("publicsuffix-list-dafsa", "20260116", "1.fc44", "noarch")]
        );
        let wal = directory.path().join("rpmdb.sqlite-wal");
        std::fs::create_dir(&wal)?;
        assert!(manager.cached_installed_packages(&rpm_db_path).is_none());
        std::fs::remove_dir(wal)?;
        std::fs::remove_file(&rpm_db_path)?;
        assert!(manager.cached_installed_packages(&rpm_db_path).is_none());
        Ok(())
    }

    #[test]
    fn installed_cache_publication_is_idempotent_and_preserves_multilib_names() {
        let directory = write_packages_db(&[]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);
        let identity = RpmDatabaseObservation::read(&rpm_db_path).ok();
        let packages: Vec<_> = ["x86_64", "i686"]
            .into_iter()
            .map(|architecture| InstalledPackage {
                name: "glibc".to_string(),
                version: "2.41".to_string(),
                release: "1.fc42".to_string(),
                architecture: architecture.to_string(),
                summary: "C library".to_string(),
            })
            .collect();

        let packages = Arc::new(packages);
        manager.publish_installed_packages(
            Some(&rpm_db_path),
            Arc::clone(&packages),
            identity.clone(),
        );
        manager.publish_installed_packages(Some(&rpm_db_path), packages, identity);

        let cached = manager
            .cached_installed_packages(&rpm_db_path)
            .expect("populated cache");
        assert_eq!(cached.len(), 2);
        let mut identities: Vec<_> = cached
            .iter()
            .map(|package| {
                (
                    package.name.as_str(),
                    package.version.as_str(),
                    package.release.as_str(),
                    package.architecture.as_str(),
                )
            })
            .collect();
        identities.sort_unstable();
        assert_eq!(
            identities,
            [
                ("glibc", "2.41", "1.fc42", "i686"),
                ("glibc", "2.41", "1.fc42", "x86_64"),
            ]
        );
    }

    #[test]
    fn explicit_package_names_collapse_parallel_installed_versions() {
        let packages = vec![
            InstalledPackage {
                name: "kernel-core".to_string(),
                version: "6.17.1".to_string(),
                release: "1.fc44".to_string(),
                architecture: "x86_64".to_string(),
                summary: "Kernel".to_string(),
            },
            InstalledPackage {
                name: "kernel-core".to_string(),
                version: "6.17.2".to_string(),
                release: "1.fc44".to_string(),
                architecture: "x86_64".to_string(),
                summary: "Kernel".to_string(),
            },
            InstalledPackage {
                name: "kernel-modules".to_string(),
                version: "6.17.2".to_string(),
                release: "1.fc44".to_string(),
                architecture: "x86_64".to_string(),
                summary: "Kernel modules".to_string(),
            },
        ];

        assert_eq!(
            DnfPackageManager::explicit_package_names(
                &packages,
                Ok(HashSet::from(["kernel-core".into()])),
            )
            .unwrap(),
            vec!["kernel-core"]
        );
    }

    #[test]
    fn installed_cache_publication_replaces_the_previous_snapshot() {
        let directory = write_packages_db(&[]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);
        let identity = RpmDatabaseObservation::read(&rpm_db_path).ok();
        manager.publish_installed_packages(
            Some(&rpm_db_path),
            Arc::new(vec![InstalledPackage {
                name: "glibc".to_string(),
                version: "2.41".to_string(),
                release: "1.fc42.x86_64".to_string(),
                architecture: "x86_64".to_string(),
                summary: "C library".to_string(),
            }]),
            identity.clone(),
        );
        manager.publish_installed_packages(
            Some(&rpm_db_path),
            Arc::new(vec![InstalledPackage {
                name: "bash".to_string(),
                version: "5.2".to_string(),
                release: "1.fc42".to_string(),
                architecture: "x86_64".to_string(),
                summary: "GNU shell".to_string(),
            }]),
            identity,
        );

        let cached = manager
            .cached_installed_packages(&rpm_db_path)
            .expect("populated cache");
        assert_eq!(cached.len(), 1);
        assert_eq!(cached[0].name, "bash");
        assert_eq!(cached[0].summary, "GNU shell");
    }

    #[test]
    fn test_parse_rpm_qa_line_reads_installed_package() {
        let pkg = DnfPackageManager::parse_rpm_qa_line(
            "bash\t5.2.15\t1.fc39\t0\tx86_64\tThe GNU Bourne Again shell\twith completion",
        )
        .expect("valid rpm -qa line");
        assert_eq!(pkg.name, "bash");
        assert_eq!(pkg.version, "5.2.15");
        assert_eq!(pkg.architecture, "x86_64");
        assert_eq!(pkg.summary, "The GNU Bourne Again shell\twith completion");
    }

    #[test]
    fn sqlite_string_values_exclude_rpm_terminators() {
        let package = DnfPackageManager::parse_package_from_blob(&named_rpm_header("bash"))
            .expect("valid RPM name header");
        assert_eq!(package.name, "bash");
    }

    #[test]
    fn test_parse_rpm_qa_line_rejects_truncated_row() {
        let error = DnfPackageManager::parse_rpm_qa_line("bash\t5.2.15")
            .expect_err("truncated rpm -qa line must not skip the package");
        assert!(
            error.to_string().contains("malformed rpm -qa output"),
            "got: {error}"
        );
    }

    #[test]
    fn rpm_query_rejects_incomplete_installed_identity() {
        let complete = ["bash", "5.2.15", "1.fc39", "0", "x86_64", "GNU shell"];
        for field in [0, 1, 2, 4] {
            for missing in ["", "(none)"] {
                let mut fields = complete;
                fields[field] = missing;
                assert!(
                    DnfPackageManager::parse_rpm_qa_line(&fields.join("\t")).is_err(),
                    "incomplete installed RPM identity accepted: {fields:?}"
                );
            }
        }
    }

    #[test]
    fn rpm_sqlite_rejects_incomplete_installed_identity() {
        let fields = [
            (rpm_tags::NAME, "bash"),
            (rpm_tags::VERSION, "5.2.15"),
            (rpm_tags::RELEASE, "1.fc39"),
            (rpm_tags::ARCH, "x86_64"),
        ];
        for (missing, _) in fields {
            let header = rpm_string_header(fields.into_iter().filter(|(tag, _)| *tag != missing));
            let directory = write_packages_db(&[&header]);
            assert!(
                DnfPackageManager::read_rpm_sqlite(&directory.path().join("rpmdb.sqlite")).is_err(),
                "installed RPM identity accepted without tag {missing}"
            );
        }
    }

    #[test]
    fn rpm_keeps_legacy_architectureless_trust_records() -> Result<()> {
        let header = rpm_string_header([
            (rpm_tags::NAME, "gpg-pubkey"),
            (rpm_tags::VERSION, "3b94a80e"),
            (rpm_tags::RELEASE, "6665a2fc"),
        ]);
        let stored_key = DnfPackageManager::parse_package_from_blob(&header)?;
        let queried_key = DnfPackageManager::parse_rpm_qa_line(
            "gpg-pubkey\t3b94a80e\t6665a2fc\t0\t(none)\tOpenPGP key",
        )?;
        for key in [stored_key, queried_key] {
            assert_eq!(key.identity(), "gpg-pubkey");
            assert_eq!(key.version, "3b94a80e");
            assert_eq!(key.release, "6665a2fc");
        }
        Ok(())
    }

    fn named_rpm_header(name: &str) -> Vec<u8> {
        rpm_string_header([
            (rpm_tags::NAME, name),
            (rpm_tags::VERSION, "1.0"),
            (rpm_tags::RELEASE, "1.fc44"),
            (rpm_tags::ARCH, "noarch"),
        ])
    }

    fn rpm_string_header<'a>(fields: impl IntoIterator<Item = (u32, &'a str)>) -> Vec<u8> {
        let mut entries = Vec::new();
        let mut data = Vec::new();
        for (tag, value) in fields {
            entries.push((tag, 6, i32::try_from(data.len()).unwrap(), 1));
            data.extend_from_slice(value.as_bytes());
            data.push(0);
        }
        strict_header(&entries, &data)
    }

    fn manager_for_database(path: &Path) -> DnfPackageManager {
        DnfPackageManager {
            rpm_database: RpmDatabaseSource::Fixture(path.to_owned()),
            ..DnfPackageManager::new()
        }
    }

    fn write_packages_db(blobs: &[&[u8]]) -> tempfile::TempDir {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db = dir.path().join("rpmdb.sqlite");
        let conn = Connection::open(&db).expect("open sqlite");
        conn.execute(
            "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)",
            [],
        )
        .expect("create Packages");
        for blob in blobs {
            conn.execute("INSERT INTO Packages (blob) VALUES (?1)", [blob.to_vec()])
                .expect("insert blob");
        }
        dir
    }

    #[tokio::test]
    async fn installed_lookup_reads_one_package_when_an_unrelated_header_is_unreadable()
    -> Result<()> {
        let header = named_rpm_header("omg-indexed-read-fixture");
        let directory = write_packages_db(&[header.as_slice(), &[0; 32]]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);
        let database = Connection::open(&rpm_db_path)?;
        database.execute_batch(
            "CREATE TABLE Name (key TEXT NOT NULL, hnum INTEGER NOT NULL, idx INTEGER NOT NULL);
             CREATE INDEX Name_key_idx ON Name(key);
             INSERT INTO Name VALUES ('omg-indexed-read-fixture', 1, 0), ('unrelated', 2, 0);",
        )?;
        drop(database);

        assert!(manager.is_installed("omg-indexed-read-fixture").await?);
        Ok(())
    }

    #[tokio::test]
    async fn indexed_installed_info_preserves_qualified_and_literal_matches() -> Result<()> {
        let native = include_bytes!("../../tests/data/fedora-publicsuffix.rpmhdr");
        let literal = named_rpm_header("publicsuffix-list-dafsa.noarch");
        let directory = write_packages_db(&[native.as_slice(), &literal]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);
        let database = Connection::open(&rpm_db_path)?;
        database.execute_batch(
            "CREATE TABLE Name (key TEXT NOT NULL, hnum INTEGER NOT NULL, idx INTEGER NOT NULL);
             CREATE INDEX Name_key_idx ON Name(key);
             INSERT INTO Name VALUES
               ('publicsuffix-list-dafsa', 1, 0), ('publicsuffix-list-dafsa.noarch', 2, 0);",
        )?;
        drop(database);

        let exact = DnfPackageManager::parse_package_from_blob(native)?.nevra();
        let package = manager
            .info(&exact)
            .await?
            .context("missing installed package")?;
        assert_eq!(package.name, "publicsuffix-list-dafsa.noarch");
        assert!(package.installed);

        let error = manager
            .info("publicsuffix-list-dafsa.noarch")
            .await
            .expect_err("the literal package name also matches this selector");
        assert!(error.to_string().contains("multiple installed builds"));
        Ok(())
    }

    #[tokio::test]
    async fn indexed_installed_lookup_falls_back_on_inconsistent_rows() -> Result<()> {
        let header = named_rpm_header("indexed-fallback-fixture");
        let directory = write_packages_db(&[&header]);
        let rpm_db_path = directory.path().join("rpmdb.sqlite");
        let manager = manager_for_database(&rpm_db_path);
        let database = Connection::open(&rpm_db_path)?;
        database.execute_batch(
            "CREATE TABLE Name (key TEXT NOT NULL, hnum INTEGER NOT NULL, idx INTEGER NOT NULL);
             CREATE INDEX Name_key_idx ON Name(key);
             INSERT INTO Name VALUES ('indexed-fallback-fixture', 2, 0);",
        )?;
        drop(database);

        assert!(manager.is_installed("indexed-fallback-fixture").await?);
        assert!(!manager.is_installed("indexed-fallback-absent").await?);
        Ok(())
    }

    #[test]
    fn test_read_rpm_sqlite_malformed_blob_is_error() {
        let dir = write_packages_db(&[&[0u8; 32]]);
        let error = DnfPackageManager::read_rpm_sqlite(&dir.path().join("rpmdb.sqlite"))
            .expect_err("malformed header must not look like an empty inventory");
        let message = format!("{error:#}");
        assert!(
            message.contains("Malformed RPM header in Packages table"),
            "got: {message}"
        );
    }

    #[test]
    fn test_read_rpm_sqlite_mixed_blobs_do_not_drop_corrupt_row() {
        let valid = named_rpm_header("bash");
        let dir = write_packages_db(&[valid.as_slice(), &[0u8; 32]]);
        let error = DnfPackageManager::read_rpm_sqlite(&dir.path().join("rpmdb.sqlite"))
            .expect_err("one corrupt row must not omit that package from the catalog");
        let message = format!("{error:#}");
        assert!(
            message.contains("Malformed RPM header in Packages table"),
            "got: {message}"
        );
    }

    #[test]
    fn malformed_row_reports_position_decoded_count_and_cause() {
        let valid = named_rpm_header("bash");
        let dir = write_packages_db(&[valid.as_slice(), &[0u8; 32]]);
        let error = DnfPackageManager::read_rpm_sqlite(&dir.path().join("rpmdb.sqlite"))
            .expect_err("corrupt row must fail loudly");
        let message = format!("{error:#}");
        for needle in [
            "row 2",
            "1 packages decoded before the failure",
            "must contain entries",
        ] {
            assert!(message.contains(needle), "missing {needle:?} in: {message}");
        }
    }

    fn rpm_package_header(
        name: &str,
        epoch: Option<u32>,
        version: &str,
        release: &str,
        arch: &str,
        summary: &str,
    ) -> Vec<u8> {
        let mut entries = Vec::new();
        let mut data = Vec::new();
        for (tag, value) in [
            (rpm_tags::NAME, name),
            (rpm_tags::VERSION, version),
            (rpm_tags::RELEASE, release),
            (rpm_tags::SUMMARY, summary),
            (rpm_tags::ARCH, arch),
        ] {
            entries.push((tag, 6, i32::try_from(data.len()).unwrap(), 1));
            data.extend_from_slice(value.as_bytes());
            data.push(0);
        }
        if let Some(epoch) = epoch {
            while data.len() % 4 != 0 {
                data.push(0);
            }
            entries.push((rpm_tags::EPOCH, 4, i32::try_from(data.len()).unwrap(), 1));
            data.extend_from_slice(&epoch.to_be_bytes());
        }
        strict_header(&entries, &data)
    }

    #[test]
    fn coherent_sqlite_snapshot_preserves_repeated_nevra_multilib_install_only_and_epochs()
    -> Result<()> {
        let fixtures = [
            // Multilib pair with non-zero epoch
            (
                "glibc",
                Some(1),
                "2.41",
                "1.fc44",
                "x86_64",
                "GNU C library",
            ),
            ("glibc", Some(1), "2.41", "1.fc44", "i686", "GNU C library"),
            // Install-only parallel kernel builds (epoch 0 / absent)
            (
                "kernel-core",
                None,
                "6.14.1",
                "300.fc44",
                "x86_64",
                "Linux kernel",
            ),
            (
                "kernel-core",
                Some(0),
                "6.14.2",
                "300.fc44",
                "x86_64",
                "Linux kernel",
            ),
            // Repeated NEVRA entries (distinct hnum rows, identical NEVRA)
            (
                "dup-tool",
                Some(2),
                "1.0.0",
                "1.fc44",
                "noarch",
                "Duplicate NEVRA",
            ),
            (
                "dup-tool",
                Some(2),
                "1.0.0",
                "1.fc44",
                "noarch",
                "Duplicate NEVRA",
            ),
        ];
        let blobs: Vec<Vec<u8>> = fixtures
            .iter()
            .map(|&(name, epoch, version, release, arch, summary)| {
                rpm_package_header(name, epoch, version, release, arch, summary)
            })
            .collect();
        let blob_refs: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
        let dir = write_packages_db(&blob_refs);
        let db_path = dir.path().join("rpmdb.sqlite");

        // Single-transaction read produces both inventory and a matching observation.
        let (sqlite_pkgs, observation) = RpmDatabaseObservation::read_with_packages(&db_path)?;
        let observation = observation.context("coherent SQLite observation must be captured")?;
        assert!(observation.is_current(&db_path));

        // Compare against rpm -qa line parsing for exact parity.
        let qa_pkgs: Vec<InstalledPackage> = fixtures
            .iter()
            .map(|&(name, epoch, version, release, arch, summary)| {
                let epoch_num = epoch.unwrap_or(0);
                DnfPackageManager::parse_rpm_qa_line(&format!(
                    "{name}\t{version}\t{release}\t{epoch_num}\t{arch}\t{summary}"
                ))
            })
            .collect::<Result<Vec<_>>>()?;

        assert_eq!(
            sqlite_pkgs.len(),
            6,
            "repeated NEVRA and install-only rows must not be collapsed"
        );
        let project = |pkgs: &[InstalledPackage]| -> Vec<(String, String, String, String)> {
            pkgs.iter()
                .map(|p| (p.identity(), p.evr(), p.nevra(), p.full_nevra()))
                .collect()
        };
        assert_eq!(project(&sqlite_pkgs), project(&qa_pkgs));

        assert_eq!(
            project(&sqlite_pkgs),
            vec![
                (
                    "glibc.x86_64".into(),
                    "1:2.41-1.fc44".into(),
                    "glibc-1:2.41-1.fc44.x86_64".into(),
                    "glibc-1:2.41-1.fc44.x86_64".into(),
                ),
                (
                    "glibc.i686".into(),
                    "1:2.41-1.fc44".into(),
                    "glibc-1:2.41-1.fc44.i686".into(),
                    "glibc-1:2.41-1.fc44.i686".into(),
                ),
                (
                    "kernel-core.x86_64".into(),
                    "6.14.1-300.fc44".into(),
                    "kernel-core-6.14.1-300.fc44.x86_64".into(),
                    "kernel-core-0:6.14.1-300.fc44.x86_64".into(),
                ),
                (
                    "kernel-core.x86_64".into(),
                    "6.14.2-300.fc44".into(),
                    "kernel-core-6.14.2-300.fc44.x86_64".into(),
                    "kernel-core-0:6.14.2-300.fc44.x86_64".into(),
                ),
                (
                    "dup-tool.noarch".into(),
                    "2:1.0.0-1.fc44".into(),
                    "dup-tool-2:1.0.0-1.fc44.noarch".into(),
                    "dup-tool-2:1.0.0-1.fc44.noarch".into(),
                ),
                (
                    "dup-tool.noarch".into(),
                    "2:1.0.0-1.fc44".into(),
                    "dup-tool-2:1.0.0-1.fc44.noarch".into(),
                    "dup-tool-2:1.0.0-1.fc44.noarch".into(),
                ),
            ]
        );

        // Mutating the SQLite database invalidates the coherent observation.
        let writer = Connection::open(&db_path)?;
        let extra = rpm_package_header("extra", None, "1.0", "1.fc44", "noarch", "Extra");
        writer.execute("INSERT INTO Packages (blob) VALUES (?1)", [extra])?;
        drop(writer);
        assert!(
            !observation.is_current(&db_path),
            "observation must invalidate immediately after a SQLite commit"
        );
        Ok(())
    }

    #[test]
    fn ordinary_rpm_inventory_preserves_epoch() {
        let package =
            DnfPackageManager::parse_rpm_qa_line("example\t1.0\t1.fc44\t2\tx86_64\tsummary")
                .unwrap();
        assert_eq!(package.version, "2:1.0");
    }

    #[test]
    fn proposed_transaction_handles_reason_change_consistently() -> Result<()> {
        let mixed = br#"{"version":"1.0","rpms":[
            {"nevra":"app-2:1.0-1.fc44.x86_64","action":"Upgrade"},
            {"nevra":"dep-0:1.2-1.fc44.noarch","action":"Reason Change"}]}"#;
        let (inventory, reason_change_only) = DnfPackageManager::parse_proposed_transaction(mixed)?;
        assert!(!reason_change_only);
        assert_eq!(inventory.len(), 1);
        assert_eq!(inventory[0].name, "app");
        assert_eq!(DnfPackageManager::proposed_inventory(mixed)?, inventory);

        let reason_only = br#"{"version":"1.0","rpms":[
            {"nevra":"dep-0:1.2-1.fc44.noarch","action":"Reason Change"}]}"#;
        let (inventory, reason_change_only) =
            DnfPackageManager::parse_proposed_transaction(reason_only)?;
        assert!(inventory.is_empty());
        assert!(reason_change_only);

        let remove_only = br#"{"version":"1.0","rpms":[
            {"nevra":"dep-0:1.2-1.fc44.noarch","action":"Remove"}]}"#;
        let (inventory, reason_change_only) =
            DnfPackageManager::parse_proposed_transaction(remove_only)?;
        assert!(inventory.is_empty());
        assert!(!reason_change_only);

        let malformed_reason = br#"{"version":"1.0","rpms":[
            {"nevra":"broken","action":"Reason Change"}]}"#;
        assert!(DnfPackageManager::parse_proposed_transaction(malformed_reason).is_err());
        Ok(())
    }

    #[test]
    fn native_changes_ignores_reason_change_and_rejects_invalid_epoch() -> Result<()> {
        let packages: Vec<NativeTransactionPackage> = serde_json::from_str(
            r#"[
                {"nevra":"dep-0:1.2-1.fc44.noarch","action":"Reason Change"},
                {"nevra":"app-1:2.0-1.fc44.x86_64","action":"Install"}
            ]"#,
        )?;
        let changes = DnfPackageManager::native_changes(&packages)?;
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].name, "app");
        assert_eq!(changes[0].new_version.as_deref(), Some("1:2.0-1.fc44"));

        let bad_epoch = NativeTransactionPackage {
            nevra: "app-bad:2.0-1.fc44.x86_64".to_owned(),
            action: "Install".to_owned(),
        };
        assert!(DnfPackageManager::native_changes(&[bad_epoch]).is_err());
        Ok(())
    }

    #[test]
    fn selector_validation_rejects_group_specs_and_paths_symmetrically() {
        for rejected in [
            "@development-tools",
            "@group",
            "pkg@1",
            "dir/pkg",
            "pkg/sub",
            "@group-1:1.0-1.fc44.noarch",
        ] {
            assert!(
                DnfPackageManager::validate_query_selector(rejected).is_err(),
                "validate_query_selector accepted {rejected:?}"
            );
            assert!(
                DnfPackageManager::validate_package_selectors(&[rejected.to_owned()]).is_err(),
                "validate_package_selectors accepted {rejected:?}"
            );
            assert!(
                DnfPackageManager::validate_install_selectors(&[rejected.to_owned()]).is_err(),
                "validate_install_selectors accepted {rejected:?}"
            );
            assert!(
                DnfPackageManager::validate_admission_args(&[
                    "remove".to_owned(),
                    "-y".to_owned(),
                    rejected.to_owned(),
                ])
                .is_err(),
                "validate_admission_args(remove) accepted {rejected:?}"
            );
            assert!(
                DnfPackageManager::validate_admission_args(&[
                    "install".to_owned(),
                    "-y".to_owned(),
                    rejected.to_owned(),
                ])
                .is_err(),
                "validate_admission_args(install) accepted {rejected:?}"
            );
        }
    }

    #[test]
    fn rpm_header_rejects_checked_mul_overflow() {
        // INT64 (type 5) with count = u32::MAX overflows on 32-bit and exceeds
        // payload on 64-bit; checked_mul must reject cleanly without saturating.
        let blob = strict_header(&[(2000, 5, 0, u32::MAX)], b"01234567");
        assert!(DnfPackageManager::parse_rpm_header(&blob).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn advisory_cache_lock_enforces_private_dir_rejects_symlinks_and_serializes_access()
    -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

        let root = tempfile::tempdir()?;
        let cache = root.path().join("dnf-security");
        let lock = DnfPackageManager::lock_advisory_cache(&cache)?;
        let meta = cache.symlink_metadata()?;
        assert!(meta.file_type().is_dir());
        assert_eq!(meta.mode() & 0o777, 0o700);

        let second = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(cache.join(".lock"))?;
        assert!(
            matches!(second.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
            "advisory cache lock must hold an exclusive flock"
        );
        drop(lock);
        second.try_lock()?;
        drop(second);

        // Overly permissive directory mode is tightened to 0o700.
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o755))?;
        let _lock = DnfPackageManager::lock_advisory_cache(&cache)?;
        assert_eq!(cache.symlink_metadata()?.mode() & 0o777, 0o700);

        // Symlink cache directory is rejected.
        let link = root.path().join("symlink-cache");
        symlink(&cache, &link)?;
        assert!(DnfPackageManager::lock_advisory_cache(&link).is_err());

        // Symlinked .lock file inside cache directory is rejected via openat(O_NOFOLLOW).
        let symlink_lock_cache = root.path().join("dnf-symlink-lock");
        std::fs::create_dir(&symlink_lock_cache)?;
        let decoy = root.path().join("decoy-lock");
        std::fs::write(&decoy, b"decoy")?;
        symlink(&decoy, symlink_lock_cache.join(".lock"))?;
        assert!(DnfPackageManager::lock_advisory_cache(&symlink_lock_cache).is_err());
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn supplemental_lookup_output_allows_missing_libdnf5_and_fails_closed_on_integrity_errors() {
        use std::os::unix::process::ExitStatusExt as _;

        let output = |code, stdout: &[u8], stderr: &[u8]| std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
        };
        let missing = output(
            DnfPackageManager::MISSING_LIBDNF5_EXIT_CODE,
            b"",
            b"Install python3-libdnf5 for supplemental Fedora advisory lookups.\n",
        );
        assert!(
            DnfPackageManager::parse_supplemental_lookup_output(&missing)
                .expect("missing python3-libdnf5 degrades gracefully")
                .is_empty()
        );
        for failing in [
            output(
                1,
                b"",
                b"RuntimeError: Enabled repositories differ from the refreshed DNF scope\n",
            ),
            output(
                1,
                b"",
                b"RuntimeError: Supplemental advisory rows exceed their bound\n",
            ),
            output(0, b"not-json", b""),
            output(0, b"{}", b""),
        ] {
            assert!(
                DnfPackageManager::parse_supplemental_lookup_output(&failing).is_err(),
                "integrity failure must fail closed"
            );
        }
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn capture_query_with_stdin_pipes_large_payload_and_handles_early_exit() -> Result<()> {
        let payload = vec![b'x'; 256 * 1024];
        let mut echo = tokio::process::Command::new("/bin/sh");
        echo.args(["-c", "cat"]);
        let echoed = DnfPackageManager::capture_query_with_stdin(
            "DNF",
            echo,
            Some(&payload),
            std::time::Duration::from_secs(5),
            None,
            false,
        )
        .await?;
        assert!(echoed.status.success());
        assert_eq!(echoed.stdout.len(), payload.len());

        let mut early_exit = tokio::process::Command::new("/bin/sh");
        early_exit.args(["-c", "printf 'missing libdnf5\\n' >&2; exit 75"]);
        let exited = DnfPackageManager::capture_query_with_stdin(
            "DNF",
            early_exit,
            Some(&payload),
            std::time::Duration::from_secs(5),
            None,
            false,
        )
        .await?;
        assert_eq!(
            exited.status.code(),
            Some(DnfPackageManager::MISSING_LIBDNF5_EXIT_CODE)
        );
        assert!(DnfPackageManager::parse_supplemental_lookup_output(&exited)?.is_empty());
        Ok(())
    }
}
