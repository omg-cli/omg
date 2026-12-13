//! RPM inventory generations shared by the installed cache and daemon catalogs.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};

use super::{DnfPackageManager, InstalledPackage, RpmDatabaseSource};
use crate::package_managers::InstalledCatalogObservation;

#[derive(Debug)]
pub(super) struct InstalledSnapshot {
    pub(super) observation: RpmDatabaseObservation,
    pub(super) packages: Arc<Vec<InstalledPackage>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileIdentity {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) size: u64,
    pub(super) modified: (i64, i64),
    pub(super) changed: (i64, i64),
}

impl FileIdentity {
    pub(super) fn read(path: &Path) -> std::io::Result<Option<Self>> {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !metadata.is_file() {
            return Err(std::io::Error::other(
                "RPM cache input is not a regular file",
            ));
        }
        Ok(Some(Self::from_metadata(&metadata)))
    }

    pub(super) fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;

        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RpmDatabaseIdentity {
    database: FileIdentity,
    wal: Option<FileIdentity>,
}

impl RpmDatabaseIdentity {
    pub(super) fn read(path: &Path) -> Option<Self> {
        let database = FileIdentity::read(path).ok()??;
        let mut wal_path = path.as_os_str().to_os_string();
        wal_path.push("-wal");
        // An absent WAL is valid; an unreadable one must not validate a hit.
        let wal = FileIdentity::read(Path::new(&wal_path)).ok()?;
        Some(Self { database, wal })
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
            _ => false,
        }
    }
}

/// SQLite's data_version is connection-local. Keep the same read-only observer
/// alive for the snapshot instead of comparing values from fresh connections.
/// No read transaction is retained between observation calls.
#[derive(Debug, Clone)]
pub(super) struct RpmDatabaseObservation {
    pub(super) identity: RpmDatabaseIdentity,
    pub(super) connection: Arc<Mutex<Connection>>,
    pub(super) data_version: i64,
    pub(super) inventory_fingerprint: [u8; 32],
}

pub(super) struct RpmInstalledCatalogObservation {
    source: RpmDatabaseSource,
    path: PathBuf,
    database: RpmDatabaseObservation,
}

impl InstalledCatalogObservation for RpmInstalledCatalogObservation {
    fn is_current(&self) -> Result<bool> {
        Ok(self.source.sqlite_path()?.as_ref() == Some(&self.path)
            && self.database.is_current(&self.path))
    }

    fn rpm_inventory_fingerprint(&self) -> Option<[u8; 32]> {
        Some(self.database.inventory_fingerprint)
    }
}

impl RpmDatabaseObservation {
    fn fingerprint_inventory(connection: &Connection) -> Result<[u8; 32]> {
        use sha2::{Digest as _, Sha256};

        // One SELECT holds a coherent read snapshot while its cursor exists.
        // Length/domain framing binds row identities, every header byte, and
        // the row count without retaining the entire installed RPM database.
        let mut digest = Sha256::new();
        digest.update(b"OMG RPM Packages inventory v1\0");
        let mut statement = connection.prepare("SELECT hnum, blob FROM Packages ORDER BY hnum")?;
        let mut rows = statement.query([])?;
        let mut count = 0_u64;
        while let Some(row) = rows.next()? {
            let hnum: i64 = row.get(0)?;
            let blob = row.get_ref(1)?.as_blob()?;
            digest.update([1]);
            digest.update(hnum.to_be_bytes());
            digest.update(u64::try_from(blob.len())?.to_be_bytes());
            digest.update(blob);
            count = count
                .checked_add(1)
                .context("RPM inventory row count overflow")?;
        }
        digest.update([0]);
        digest.update(count.to_be_bytes());
        Ok(digest.finalize().into())
    }

    pub(super) fn read(path: &Path) -> Option<Self> {
        let before_open = RpmDatabaseIdentity::read(path)?;
        let connection =
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
        let transaction = connection.unchecked_transaction().ok()?;
        let data_version = transaction
            .query_row("PRAGMA data_version", [], |row| row.get(0))
            .ok()?;
        let inventory_fingerprint = Self::fingerprint_inventory(&transaction).ok()?;
        transaction.commit().ok()?;
        // The first read of a WAL database can create its empty WAL file,
        // even through a read-only connection. Capture that initialized WAL
        // identity while still rejecting replacement of the main database.
        // The baseline read is finished before returning; concurrent commits
        // are covered by generation/content checks at publication.
        let identity = RpmDatabaseIdentity::read(path)?;
        if identity.database != before_open.database {
            return None;
        }
        let initialized_empty_wal =
            before_open.wal.is_none() && identity.wal.is_some_and(|wal| wal.size == 0);
        if !identity.same_inventory_files(before_open) && !initialized_empty_wal {
            return None;
        }
        Some(Self {
            identity,
            connection: Arc::new(Mutex::new(connection)),
            data_version,
            inventory_fingerprint,
        })
    }

    fn same_files(&self, path: &Path) -> bool {
        RpmDatabaseIdentity::read(path)
            .is_some_and(|current| current.same_inventory_files(self.identity))
    }

    fn matches_inventory(&self, connection: &Connection) -> bool {
        let generation_matches = connection
            .query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
            .map(|version| version == self.data_version);
        match generation_matches {
            Ok(true) => true,
            // Read-only, unwritable SHM with an empty WAL causes SQLite to
            // invalidate its page cache (and data_version) on every read.
            // Accept only identical, cryptographically fingerprinted package
            // rows; real inventory changes and query/schema errors fail closed.
            Ok(false) => Self::fingerprint_inventory(connection)
                .is_ok_and(|fingerprint| fingerprint == self.inventory_fingerprint),
            Err(_) => false,
        }
    }

    pub(super) fn is_current(&self, path: &Path) -> bool {
        if !self.same_files(path) {
            return false;
        }
        let Ok(connection) = self.connection.lock() else {
            return false;
        };
        self.matches_inventory(&connection) && self.same_files(path)
    }

    fn read_packages(&self) -> Result<Option<Vec<InstalledPackage>>> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("RPM observer connection lock poisoned"))?;
        // Check the generation and decode in one transaction. A temporary
        // different inventory must not be published under the original hash
        // even if another commit restores the original rows before validation.
        let transaction = connection.unchecked_transaction()?;
        if !self.matches_inventory(&transaction) {
            return Ok(None);
        }
        let packages = DnfPackageManager::read_rpm_sqlite_connection(&transaction)?;
        transaction.commit()?;
        Ok(Some(packages))
    }
}

impl DnfPackageManager {
    /// Recover from a poisoned lock. A panic while holding the cache only
    /// leaves derived inventory unspecified; later package operations still
    /// work via `PoisonError::into_inner`.
    pub(super) fn cache_read(&self) -> std::sync::RwLockReadGuard<'_, Option<InstalledSnapshot>> {
        self.installed_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn cache_write(&self) -> std::sync::RwLockWriteGuard<'_, Option<InstalledSnapshot>> {
        self.installed_cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn invalidate_installed_cache(&self) {
        *self.cache_write() = None;
    }

    pub(super) fn cached_installed_packages(
        &self,
        path: &Path,
    ) -> Option<Arc<Vec<InstalledPackage>>> {
        self.cached_inventory(path, None)
    }

    fn cached_inventory(
        &self,
        path: &Path,
        fingerprint: Option<[u8; 32]>,
    ) -> Option<Arc<Vec<InstalledPackage>>> {
        self.cache_read()
            .as_ref()
            .filter(|snapshot| {
                fingerprint.is_none_or(|hash| hash == snapshot.observation.inventory_fingerprint)
                    && snapshot.observation.is_current(path)
            })
            .map(|snapshot| Arc::clone(&snapshot.packages))
    }

    pub(super) fn publish_installed_packages(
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

    /// Load installed packages from RPM `SQLite` database
    ///
    /// Reads directly from the configured SQLite database and parses RPM header blobs
    /// to extract package metadata. Caches results in memory for subsequent calls.
    pub(super) async fn load_installed_packages(&self) -> Result<Arc<Vec<InstalledPackage>>> {
        let manager = self.cache_handle();
        tokio::task::spawn_blocking(move || manager.load_installed_packages_blocking()).await?
    }

    fn load_installed_packages_blocking(&self) -> Result<Arc<Vec<InstalledPackage>>> {
        let path = self.rpm_database.sqlite_path()?;
        self.load_installed_packages_at(path.as_deref())
    }

    pub(super) fn load_installed_packages_at(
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

    pub(super) fn observe_installed_catalog(&self) -> Result<Arc<RpmInstalledCatalogObservation>> {
        let path = self
            .rpm_database
            .sqlite_path()?
            .context("RPM catalog observation requires a SQLite database")?;
        let database = RpmDatabaseObservation::read(&path)
            .context("Cannot observe RPM SQLite inventory for daemon catalog")?;
        Ok(Arc::new(RpmInstalledCatalogObservation {
            source: self.rpm_database.clone(),
            path,
            database,
        }))
    }

    pub(super) async fn load_observed_packages(
        &self,
        observed: Arc<RpmInstalledCatalogObservation>,
    ) -> Result<Option<Arc<Vec<InstalledPackage>>>> {
        let owner = self.cache_handle();
        tokio::task::spawn_blocking(move || {
            owner.read_observed_packages(&observed, || {
                Self::read_rpm_database(None, false).map(|(packages, _)| packages)
            })
        })
        .await?
    }

    fn read_observed_packages(
        &self,
        observed: &RpmInstalledCatalogObservation,
        fallback: impl FnOnce() -> Result<Vec<InstalledPackage>>,
    ) -> Result<Option<Arc<Vec<InstalledPackage>>>> {
        let path = &observed.path;
        let database = &observed.database;
        if !database.same_files(path) {
            return Ok(None);
        }
        if let Some(cached) = self.cached_inventory(path, Some(database.inventory_fingerprint)) {
            return Ok(Some(cached));
        }
        match database.read_packages() {
            Ok(Some(packages)) => {
                let packages = Arc::new(packages);
                self.publish_installed_packages(
                    Some(path),
                    Arc::clone(&packages),
                    Some(database.clone()),
                );
                Ok(Some(packages))
            }
            Ok(None) => Ok(None),
            Err(error) => {
                // Preserve the native RPM fallback for unsupported headers.
                // Its rows cannot be attributed to this SQLite cache generation.
                tracing::warn!("SQLite access failed: {error:#}, falling back to rpm -qa");
                let packages = fallback().with_context(|| {
                    format!("Native RPM query failed after SQLite inventory error: {error:#}")
                })?;
                Ok(Some(Arc::new(packages)))
            }
        }
    }
}

#[cfg(test)]
mod tests;
