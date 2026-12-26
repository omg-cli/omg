//! Persistent metadata cache for the daemon.
//!
//! Stores the system status snapshot as a single atomically-replaced JSON
//! file so it survives daemon restarts. A single-key snapshot does not
//! justify an embedded transactional database; [`crate::core::safe_ops`]
//! provides the same crash-safety (no truncated files, owner-only mode).
//! Version 2 bounds reuse by publication age. Legacy snapshots are validated
//! but not served; reads never rewrite the stored snapshot.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use super::protocol::StatusResult;

/// Current on-disk status snapshot format.
const STATUS_FORMAT_VERSION: u32 = 2;

/// Minimal header for forward-compatibility checks before overwriting or
/// deleting `status-cache.json` without deserializing `StatusResult`.
#[derive(Deserialize)]
struct FormatVersionHeader {
    format_version: u32,
}

/// Single-pass envelope for deserializing `status-cache.json` without parsing
/// the file twice (Rust Performance Book: Avoiding redundant parsing/allocations).
#[derive(Deserialize)]
struct RawStatusEnvelope {
    format_version: u32,
    published_at: Option<SystemTime>,
    status: Option<StatusResult>,
}

#[derive(Serialize)]
struct PersistedStatusWrite<'a> {
    format_version: u32,
    published_at: SystemTime,
    status: &'a StatusResult,
}

#[cfg_attr(test, derive(Serialize))]
struct PersistedStatus {
    #[cfg(test)]
    format_version: u32,
    published_at: SystemTime,
    status: StatusResult,
}

#[derive(Clone)]
pub(crate) struct PersistentCache {
    path: PathBuf,
}

impl PersistentCache {
    pub(crate) fn new(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        Ok(Self {
            path: dir.join("status-cache.json"),
        })
    }

    pub(crate) fn get_status(&self, max_age: Duration) -> Result<Option<StatusResult>> {
        self.get_status_at(max_age, SystemTime::now())
    }

    fn get_status_at(&self, max_age: Duration, now: SystemTime) -> Result<Option<StatusResult>> {
        Ok(self
            .read_snapshot()?
            .filter(|snapshot| {
                now.duration_since(snapshot.published_at)
                    .is_ok_and(|age| age < max_age)
            })
            .map(|snapshot| snapshot.status))
    }

    /// Validate known versions in a single JSON parse pass without rewriting
    /// legacy or forward-version files.
    fn read_snapshot(&self) -> Result<Option<PersistedStatus>> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).context(format!(
                    "Failed to read daemon status cache {}",
                    self.path.display()
                ));
            }
        };
        let envelope: RawStatusEnvelope = serde_json::from_slice(&bytes)
            .with_context(|| format!("Malformed daemon status cache: {}", self.path.display()))?;
        match envelope.format_version {
            1 => {
                let status = envelope
                    .status
                    .context("Malformed version-1 daemon status cache")?;
                tracing::debug!(
                    total_packages = status.total_packages,
                    "Legacy status snapshot has no publication time; refresh required"
                );
                Ok(None)
            }
            STATUS_FORMAT_VERSION => {
                let published_at = envelope
                    .published_at
                    .context("Malformed version-2 daemon status cache")?;
                let status = envelope
                    .status
                    .context("Malformed version-2 daemon status cache")?;
                Ok(Some(PersistedStatus {
                    #[cfg(test)]
                    format_version: STATUS_FORMAT_VERSION,
                    published_at,
                    status,
                }))
            }
            unknown => anyhow::bail!("Unsupported daemon status cache format version {unknown}"),
        }
    }

    /// Refuse to overwrite or delete a snapshot that explicitly declares a
    /// newer `format_version`, while allowing recovery from missing or corrupt
    /// files without deserializing the full `StatusResult` payload.
    fn ensure_not_future_format(&self) -> Result<()> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(error).context(format!(
                    "Failed to read daemon status cache {}",
                    self.path.display()
                ));
            }
        };
        if let Ok(header) = serde_json::from_slice::<FormatVersionHeader>(&bytes)
            && header.format_version > STATUS_FORMAT_VERSION
        {
            anyhow::bail!(
                "Unsupported daemon status cache format version {}",
                header.format_version
            );
        }
        Ok(())
    }

    pub(crate) fn set_status(&self, status: &StatusResult) -> Result<()> {
        // Preserve snapshots written by newer schema versions while allowing
        // corrupt or legacy files to be replaced cleanly.
        self.ensure_not_future_format()?;
        let persisted = PersistedStatusWrite {
            format_version: STATUS_FORMAT_VERSION,
            published_at: SystemTime::now(),
            status,
        };
        let content =
            serde_json::to_vec(&persisted).context("Failed to serialize daemon status cache")?;
        crate::core::safe_ops::atomic_write_file_sync(&self.path, content)
            .with_context(|| format!("Failed to write {}", self.path.display()))
    }

    /// Invalidate the persisted snapshot (best-effort).
    ///
    /// Called when the package index is replaced (e.g. after `omg sync`):
    /// without this, disk fallback could serve pre-sync counts within their
    /// remaining TTL. Forward-version snapshots are left untouched; corrupt
    /// files are removed so the cache cannot remain wedged.
    pub(crate) fn invalidate_status(&self) {
        if let Err(error) = self.ensure_not_future_format() {
            tracing::warn!("Refusing to delete unsupported status cache: {error}");
            return;
        }
        if let Err(error) = std::fs::remove_file(&self.path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::debug!(
                "Could not remove stale daemon status cache {}: {error}",
                self.path.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status() -> StatusResult {
        StatusResult {
            total_packages: 42,
            explicit_packages: 20,
            orphan_packages: 1,
            updates_available: 2,
            security_vulnerabilities: 3,
            vulnerabilities_scanned: true,
            security_unknown_packages: Some(0),
            runtime_versions: Vec::new(),
        }
    }

    #[test]
    fn legacy_status_without_a_timestamp_is_not_fresh() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let cache = PersistentCache::new(directory.path())?;
        let bytes = serde_json::to_vec(&serde_json::json!({
            "format_version": 1,
            "status": status(),
        }))?;
        std::fs::write(&cache.path, &bytes)?;
        assert!(
            cache.get_status(Duration::from_mins(2))?.is_none(),
            "legacy status has no freshness evidence"
        );
        assert_eq!(std::fs::read(&cache.path)?, bytes);
        cache.set_status(&status())?;
        let current = cache.read_snapshot()?.context("new timestamped snapshot")?;
        assert_eq!(current.format_version, 2);
        assert_eq!(current.status.total_packages, 42);
        Ok(())
    }

    #[test]
    fn persisted_status_obeys_original_publication_deadline() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let cache = PersistentCache::new(directory.path())?;
        let snapshot = PersistedStatus {
            format_version: 2,
            published_at: SystemTime::UNIX_EPOCH + Duration::from_secs(100),
            status: status(),
        };
        let bytes = serde_json::to_vec(&snapshot)?;
        std::fs::write(&cache.path, &bytes)?;
        for (now, ttl, fresh) in [
            (100, 120, true),
            (219, 120, true),
            (220, 120, false),
            (221, 120, false),
            (99, 120, false),
            (100, 0, false),
        ] {
            let result = cache.get_status_at(
                Duration::from_secs(ttl),
                SystemTime::UNIX_EPOCH + Duration::from_secs(now),
            )?;
            assert_eq!(result.is_some(), fresh, "now={now}, ttl={ttl}");
        }
        assert_eq!(std::fs::read(&cache.path)?, bytes);
        Ok(())
    }

    #[test]
    fn future_format_snapshots_are_never_overwritten_or_deleted() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let cache = PersistentCache::new(directory.path())?;
        let bytes = serde_json::to_vec(&serde_json::json!({"format_version": 3}))?;
        std::fs::write(&cache.path, &bytes)?;
        assert!(cache.get_status(Duration::from_mins(2)).is_err());
        assert!(cache.set_status(&status()).is_err());
        cache.invalidate_status();
        assert_eq!(std::fs::read(&cache.path)?, bytes);
        Ok(())
    }

    #[test]
    fn malformed_snapshots_error_on_read_but_recover_on_write_and_invalidation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let cache = PersistentCache::new(directory.path())?;
        for bytes in [
            serde_json::to_vec(&serde_json::json!({"format_version": 2, "status": status()}))?,
            b"not json".to_vec(),
        ] {
            std::fs::write(&cache.path, &bytes)?;
            assert!(cache.get_status(Duration::from_mins(2)).is_err());
            cache.set_status(&status())?;
            assert_eq!(
                cache
                    .get_status(Duration::from_mins(2))?
                    .context("recovered snapshot")?
                    .total_packages,
                42
            );

            std::fs::write(&cache.path, &bytes)?;
            cache.invalidate_status();
            assert!(!cache.path.exists(), "corrupt cache must be removable");
        }

        // Non-NotFound read errors still propagate from ensure_not_future_format.
        std::fs::create_dir(&cache.path)?;
        assert!(cache.set_status(&status()).is_err());
        cache.invalidate_status();
        assert!(cache.path.is_dir());
        Ok(())
    }

    #[test]
    fn current_status_round_trips_and_invalidation_removes_known_data() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let cache = PersistentCache::new(directory.path())?;
        let ttl = Duration::from_mins(2);
        assert!(cache.get_status(ttl)?.is_none());
        cache.set_status(&status())?;
        assert_eq!(
            cache
                .get_status(ttl)?
                .context("fresh snapshot")?
                .total_packages,
            42
        );
        cache.invalidate_status();
        assert!(cache.get_status(ttl)?.is_none());
        Ok(())
    }
}
