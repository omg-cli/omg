//! Metadata and configuration identities used to detect changes during reads.
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::{Path, PathBuf};

use crate::core::paths;

pub(super) fn health_identity(metadata: &fs::Metadata) -> Vec<u8> {
    let mut result = Vec::new();
    for value in [
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        u64::from(metadata.mode()),
    ] {
        result.extend_from_slice(&value.to_be_bytes());
    }
    for value in [
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    ] {
        result.extend_from_slice(&value.to_be_bytes());
    }
    result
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

    pub(super) fn from_configured_sync_dir(sync_dir: &Path) -> Result<Self> {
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
        for value in [
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            u64::from(metadata.mode()),
        ] {
            hash.update(value.to_le_bytes());
        }
        for value in [
            metadata.mtime(),
            metadata.mtime_nsec(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        ] {
            hash.update(value.to_le_bytes());
        }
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
        let mut hash = Sha256::new();
        hash.update(fingerprint);
        // ALPM stores package metadata as files directly inside each package
        // directory. Observe those files, not only the local/ directory entry.
        for package in root.directories {
            let child = DirectoryMetadata::observe(&package)?;
            let fingerprint = child
                .fingerprint
                .with_context(|| format!("Package directory disappeared: {}", package.display()))?;
            hash.update(fingerprint);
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
