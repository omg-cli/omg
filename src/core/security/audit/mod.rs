//! Tamper-evident audit logging with cryptographic integrity verification.
//!
//! Provides append-only audit logs with SHA-256 chain verification to detect
//! modification of retained entries. The local chain alone cannot prove that
//! an attacker with filesystem access did not truncate, delete, or rewrite and
//! rehash the entire history. It is not authenticity or completeness evidence.

mod queue;
mod storage;
mod system;

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::core::paths;

pub use queue::{
    audit_log_nonblocking, ensure_complete_collection, flush_pending_audit_events,
    init_audit_logger,
};
pub(crate) use queue::{drain_audit_queue, init_audit_logger_in};
pub use system::record_operation;

use storage::{
    DEFAULT_AUDIT_ARCHIVES, DEFAULT_MAX_AUDIT_BYTES, bounded_audit_field, ensure_trailing_newline,
    get_last_hash, open_append_file, open_err, open_lock_file, open_read_file, read_all_entries,
    rotated_path, tracing_safe_audit_text, unlock_err, with_audit_read_lock, write_err,
};

#[cfg(test)]
use queue::{
    AUDIT_INCOMPLETE_MARKER, AUDIT_LOGGER, AUDIT_QUEUE, AUDIT_QUEUE_CAPACITY, enqueue_audit_event,
    mark_audit_incomplete, mark_audit_incomplete_at, record_global, recover_audit_logger,
    wait_for_audit_drain,
};
#[cfg(test)]
use storage::{MAX_AUDIT_ENTRY_BYTES, MAX_AUDIT_FIELD_BYTES};
#[cfg(all(test, target_os = "linux"))]
use system::prepare_system_audit_directory;

/// Failures creating, reading, or appending the integrity-bound audit log.
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("Failed to create audit directory '{path}'")]
    CreateDir {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("Failed to open audit log '{path}'")]
    Open {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("Failed to read audit log '{path}'")]
    Read {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("Failed to write audit log '{path}'")]
    Write {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("Failed to serialize audit entry")]
    Serialize {
        #[source]
        source: serde_json::Error,
    },
    #[error("Corrupt audit log '{path}' at line {line}")]
    CorruptLine {
        path: String,
        line: usize,
        #[source]
        source: serde_json::Error,
    },
    #[error("Corrupt audit log '{path}' at line {line}: missing hash")]
    MissingHash { path: String, line: usize },
    #[error("Global audit logger state is poisoned")]
    LoggerPoisoned,
    #[error("Audit entry invariant failed: {message}")]
    EntryInvariant { message: &'static str },
    #[error("Failed to unlock audit log '{path}'")]
    Unlock {
        path: String,
        #[source]
        source: io::Error,
    },
}

impl AuditError {
    /// True when the underlying IO failure is a missing path.
    pub fn is_not_found(&self) -> bool {
        match self {
            Self::CreateDir { source, .. }
            | Self::Open { source, .. }
            | Self::Read { source, .. }
            | Self::Write { source, .. } => source.kind() == io::ErrorKind::NotFound,
            Self::Serialize { .. }
            | Self::CorruptLine { .. }
            | Self::MissingHash { .. }
            | Self::LoggerPoisoned
            | Self::EntryInvariant { .. }
            | Self::Unlock { .. } => false,
        }
    }
}

/// Audit event types for security logging
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    // Package operations
    PackageInstall,
    PackageRemove,
    PackageUpgrade,
    PackageDowngrade,

    // Security operations
    SecurityAudit,
    VulnerabilityDetected,
    SignatureVerified,
    SignatureFailed,
    PolicyViolation,

    // Configuration changes
    PolicyChanged,
    ConfigChanged,

    // Authentication/Authorization
    DaemonStarted,
    DaemonStopped,

    // SBOM operations
    SbomGenerated,
    SbomExported,
}

impl std::fmt::Display for AuditEventType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PackageInstall => write!(f, "PACKAGE_INSTALL"),
            Self::PackageRemove => write!(f, "PACKAGE_REMOVE"),
            Self::PackageUpgrade => write!(f, "PACKAGE_UPGRADE"),
            Self::PackageDowngrade => write!(f, "PACKAGE_DOWNGRADE"),
            Self::SecurityAudit => write!(f, "SECURITY_AUDIT"),
            Self::VulnerabilityDetected => write!(f, "VULNERABILITY_DETECTED"),
            Self::SignatureVerified => write!(f, "SIGNATURE_VERIFIED"),
            Self::SignatureFailed => write!(f, "SIGNATURE_FAILED"),
            Self::PolicyViolation => write!(f, "POLICY_VIOLATION"),
            Self::PolicyChanged => write!(f, "POLICY_CHANGED"),
            Self::ConfigChanged => write!(f, "CONFIG_CHANGED"),
            Self::DaemonStarted => write!(f, "DAEMON_STARTED"),
            Self::DaemonStopped => write!(f, "DAEMON_STOPPED"),
            Self::SbomGenerated => write!(f, "SBOM_GENERATED"),
            Self::SbomExported => write!(f, "SBOM_EXPORTED"),
        }
    }
}

/// Severity levels for audit events
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum AuditSeverity {
    Debug = 0,
    Info = 1,
    Warning = 2,
    Error = 3,
    Critical = 4,
}

impl std::fmt::Display for AuditSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Debug => write!(f, "DEBUG"),
            Self::Info => write!(f, "INFO"),
            Self::Warning => write!(f, "WARNING"),
            Self::Error => write!(f, "ERROR"),
            Self::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// A single audit log entry with tamper detection
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AuditEntry {
    /// Unique entry ID
    pub id: String,
    /// Timestamp in ISO 8601 format
    pub timestamp: String,
    /// Event type
    pub event_type: AuditEventType,
    /// Severity level
    pub severity: AuditSeverity,
    /// User who performed the action
    pub user: String,
    /// Affected resource (package name, config file, etc.)
    pub resource: String,
    /// Human-readable description
    pub description: String,
    /// Additional metadata
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    /// Hash of previous entry (for chain integrity)
    pub prev_hash: String,
    /// Chain-hash preimage encoding used for this entry.
    ///
    /// Older logs predate this marker, so it defaults to
    /// [`HASH_VERSION_LEGACY`] and their concatenated preimage keeps verifying.
    /// New entries use [`HASH_VERSION_LENGTH_PREFIXED`], which binds field
    /// boundaries and separates the preimage from all legacy UTF-8 bytes.
    #[serde(default)]
    pub hash_version: u8,
    /// Hash of this entry (computed from all fields except this one)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

/// Preimage encoding used by logs written before length prefixes existed: the
/// field values were concatenated with no separator, so `resource="ab",
/// description=""` and `resource="a", description="b"` hashed identically.
/// Retained only so retained logs still verify; never written again.
const HASH_VERSION_LEGACY: u8 = 0;
/// Current preimage encoding.
///
/// The preimage starts with `0xff` and the version byte. Legacy preimages
/// contain only valid UTF-8, so they cannot start with this prefix. Each field
/// follows as a big-endian `u64` byte length and its UTF-8 bytes.
pub const HASH_VERSION_LENGTH_PREFIXED: u8 = 1;

/// Feed one field into the chain hash as a fixed-width length followed by its
/// bytes. This keeps the encoding injective: no separator byte is needed, so
/// field content that looks like a delimiter cannot shift a later field.
fn update_length_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    // Saturated rather than truncating: a field that long cannot exist on a
    // 64-bit target, and saturating keeps the prefix unique either way.
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}

impl AuditEntry {
    /// Compute the hash of this entry (excluding the hash field itself)
    #[must_use]
    pub fn compute_hash(&self) -> String {
        let mut hasher = Sha256::new();
        if self.hash_version == HASH_VERSION_LEGACY {
            hasher.update(self.id.as_bytes());
            hasher.update(self.timestamp.as_bytes());
            hasher.update(format!("{:?}", self.event_type).as_bytes());
            hasher.update(format!("{:?}", self.severity).as_bytes());
            hasher.update(self.user.as_bytes());
            hasher.update(self.resource.as_bytes());
            hasher.update(self.description.as_bytes());
            if let Some(meta) = &self.metadata {
                hasher.update(meta.to_string().as_bytes());
            }
            hasher.update(self.prev_hash.as_bytes());
        } else {
            // A version byte alone is valid UTF-8 and can collide with legacy
            // concatenation. The invalid UTF-8 prefix separates both domains.
            hasher.update([0xff, self.hash_version]);
            update_length_prefixed(&mut hasher, self.id.as_bytes());
            update_length_prefixed(&mut hasher, self.timestamp.as_bytes());
            update_length_prefixed(&mut hasher, format!("{:?}", self.event_type).as_bytes());
            update_length_prefixed(&mut hasher, format!("{:?}", self.severity).as_bytes());
            update_length_prefixed(&mut hasher, self.user.as_bytes());
            update_length_prefixed(&mut hasher, self.resource.as_bytes());
            update_length_prefixed(&mut hasher, self.description.as_bytes());
            // Absent metadata is an empty field, not an omitted one, so it
            // cannot collide with `Some(empty)`.
            let metadata = self
                .metadata
                .as_ref()
                .map_or_else(String::new, ToString::to_string);
            update_length_prefixed(&mut hasher, metadata.as_bytes());
            update_length_prefixed(&mut hasher, self.prev_hash.as_bytes());
        }
        hex::encode(hasher.finalize())
    }

    /// Verify the integrity of this entry
    #[must_use]
    pub fn verify(&self) -> bool {
        // Fail closed on encodings this build does not implement rather than
        // hashing them with the nearest known preimage.
        if self.hash_version > HASH_VERSION_LENGTH_PREFIXED {
            return false;
        }
        if let Some(hash) = &self.hash {
            &self.compute_hash() == hash
        } else {
            false
        }
    }
}

/// Enterprise-grade audit logger with tamper detection
pub struct AuditLogger {
    pub(super) log_path: PathBuf,
    /// Diagnostic mirror of the on-disk tail hash captured at creation and
    /// after each successful append. `log_locked` always re-reads the
    /// authoritative tail under the lock.
    last_hash: String,
    max_bytes: u64,
    max_archives: usize,
}

impl AuditLogger {
    /// Create a new audit logger writing to `<data dir>/audit/audit.jsonl`.
    pub fn new() -> Result<Self, AuditError> {
        Self::new_in(paths::data_dir().join("audit/audit.jsonl"))
    }

    /// Open an existing audit log for read-only verification without creating
    /// any directories (preventing premature creation of `/var/lib/omg/audit`
    /// before a legacy `/var/log/omg` migration completes).
    pub fn open_existing() -> Result<Option<Self>, AuditError> {
        let primary = paths::data_dir().join("audit/audit.jsonl");
        #[cfg(target_os = "linux")]
        let legacy =
            crate::core::privilege::is_root().then_some(Path::new("/var/log/omg/audit.jsonl"));
        #[cfg(not(target_os = "linux"))]
        let legacy = None;
        Self::open_existing_paths(&primary, legacy)
    }

    fn open_existing_paths(
        primary: &Path,
        legacy: Option<&Path>,
    ) -> Result<Option<Self>, AuditError> {
        if let Some(logger) = Self::open_existing_in(primary)? {
            return Ok(Some(logger));
        }
        if let Some(legacy_path) = legacy {
            return Self::open_existing_in(legacy_path);
        }
        Ok(None)
    }

    fn open_existing_in(log_path: &Path) -> Result<Option<Self>, AuditError> {
        // The containing directory stays present while the active file rotates.
        // Taking the sidecar lock first avoids confusing rotation with absence.
        match with_audit_read_lock(log_path, || match log_path.symlink_metadata() {
            Ok(_) => Self::new_in_with_limits_unlocked(
                log_path,
                DEFAULT_MAX_AUDIT_BYTES,
                DEFAULT_AUDIT_ARCHIVES,
            )
            .map(Some),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(open_err(log_path, source)),
        }) {
            Err(AuditError::Open { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                Ok(None)
            }
            result => result,
        }
    }

    pub(crate) fn ensure_complete_collection(&self) -> anyhow::Result<()> {
        queue::ensure_complete_collection(&self.log_path.with_file_name("incomplete"))
    }

    /// Create an audit logger at an explicit path.
    pub fn new_in(log_path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let log_path = log_path.as_ref().to_path_buf();
        let log_dir = log_path.parent().ok_or_else(|| AuditError::CreateDir {
            path: log_path.display().to_string(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "audit log path must have a parent directory",
            ),
        })?;
        paths::create_private_data_directory(log_dir).map_err(|source| AuditError::CreateDir {
            path: log_dir.display().to_string(),
            source,
        })?;

        Self::new_in_with_limits(&log_path, DEFAULT_MAX_AUDIT_BYTES, DEFAULT_AUDIT_ARCHIVES)
    }

    fn new_in_with_limits(
        log_path: &Path,
        max_bytes: u64,
        max_archives: usize,
    ) -> Result<Self, AuditError> {
        with_audit_read_lock(log_path, || {
            Self::new_in_with_limits_unlocked(log_path, max_bytes, max_archives)
        })
    }

    /// The caller must hold a cooperating read or append lock throughout this read.
    pub(super) fn new_in_with_limits_unlocked(
        log_path: &Path,
        max_bytes: u64,
        max_archives: usize,
    ) -> Result<Self, AuditError> {
        let last_hash = get_last_hash(log_path)?;
        Ok(Self {
            log_path: log_path.to_path_buf(),
            last_hash,
            max_bytes,
            max_archives,
        })
    }

    /// Log an audit event.
    ///
    /// Appends are serialized across processes and the previous hash is read
    /// under the lock, so concurrent writers cannot fork the integrity chain.
    pub fn log(
        &mut self,
        event: AuditEventType,
        severity: AuditSeverity,
        resource: &str,
        description: &str,
    ) -> Result<(), AuditError> {
        // Resolve the invoking username before taking the cross-process file
        // lock so NSS/LDAP/SSSD lookups never stall concurrent audit writers.
        let user = bounded_audit_field(&Self::current_audit_user());
        let lock_path = self.log_path.with_extension("lock");
        let lock = open_lock_file(&lock_path)?;
        lock.lock().map_err(|source| open_err(&lock_path, source))?;

        let result = self.log_locked(event, severity, user, resource, description);
        let unlock = lock
            .unlock()
            .map_err(|source| unlock_err(&lock_path, source));
        storage::finish_locked_operation(result, unlock, "append")
    }

    #[cfg(unix)]
    fn format_audit_user(invoking: Option<u32>, euid: u32) -> String {
        static CACHED_USER: std::sync::OnceLock<(u32, String)> = std::sync::OnceLock::new();
        match invoking {
            Some(uid) => {
                if let Some((cached_uid, cached_name)) = CACHED_USER.get()
                    && *cached_uid == uid
                {
                    return cached_name.clone();
                }
                let name = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
                    .ok()
                    .flatten()
                    .map_or_else(|| format!("uid:{uid}"), |account| account.name);
                let _ = CACHED_USER.set((uid, name.clone()));
                name
            }
            None => format!("uid:{euid}"),
        }
    }

    fn current_audit_user() -> String {
        #[cfg(unix)]
        {
            Self::format_audit_user(
                crate::core::privilege::invoking_uid().ok(),
                nix::unistd::geteuid().as_raw(),
            )
        }
        #[cfg(not(unix))]
        {
            std::env::var("USER").unwrap_or_else(|_| "unknown".to_string())
        }
    }

    fn log_locked(
        &mut self,
        event: AuditEventType,
        severity: AuditSeverity,
        user: String,
        resource: &str,
        description: &str,
    ) -> Result<(), AuditError> {
        let create_active_file = self.rotate_if_needed()?;
        // Re-read the on-disk tail hash while holding the lock so entries
        // written by another process since this logger was created chain
        // correctly instead of sharing our stale prev_hash.
        let prev_hash = get_last_hash(&self.log_path)?;
        let timestamp = jiff::Timestamp::now()
            .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();
        let id = uuid::Uuid::new_v4().to_string();

        let mut entry = AuditEntry {
            id,
            timestamp,
            event_type: event,
            severity,
            user,
            resource: bounded_audit_field(resource),
            description: bounded_audit_field(description),
            metadata: None,
            prev_hash,
            hash_version: HASH_VERSION_LENGTH_PREFIXED,
            hash: None,
        };

        let hash = entry.compute_hash();
        entry.hash = Some(hash);

        let mut file = open_append_file(&self.log_path)?;
        ensure_trailing_newline(&mut file).map_err(|source| write_err(&self.log_path, source))?;

        let json =
            serde_json::to_string(&entry).map_err(|source| AuditError::Serialize { source })?;
        writeln!(file, "{json}").map_err(|source| write_err(&self.log_path, source))?;
        file.flush()
            .map_err(|source| write_err(&self.log_path, source))?;
        file.sync_all()
            .map_err(|source| write_err(&self.log_path, source))?;
        if create_active_file && let Some(directory) = self.log_path.parent() {
            storage::sync_audit_directory(directory)?;
        }
        self.last_hash = entry.hash.take().ok_or(AuditError::EntryInvariant {
            message: "computed hash disappeared before publication",
        })?;

        // The human-readable message is the only tracing output a plaintext
        // subscriber cannot escape, so render the sanitized description
        // instead of the raw parameter: a caller-supplied newline, carriage
        // return, or ANSI escape would otherwise forge extra log records.
        let message = tracing_safe_audit_text(&entry.description);

        // Structured fields keep the tracing output queryable (event_type,
        // severity, hash-chain linkage) without touching the on-disk JSONL
        // format. Per-level macro calls are required because `event!` needs a
        // constant level path.
        match severity {
            AuditSeverity::Debug => {
                tracing::debug!(
                    target: "audit",
                    event_type = %entry.event_type,
                    severity = ?severity,
                    chain_hash = %self.last_hash,
                    "{message}"
                );
            }
            AuditSeverity::Info => {
                tracing::info!(
                    target: "audit",
                    event_type = %entry.event_type,
                    severity = ?severity,
                    chain_hash = %self.last_hash,
                    "{message}"
                );
            }
            AuditSeverity::Warning => {
                tracing::warn!(
                    target: "audit",
                    event_type = %entry.event_type,
                    severity = ?severity,
                    chain_hash = %self.last_hash,
                    "{message}"
                );
            }
            AuditSeverity::Error => {
                tracing::error!(
                    target: "audit",
                    event_type = %entry.event_type,
                    severity = ?severity,
                    chain_hash = %self.last_hash,
                    "{message}"
                );
            }
            AuditSeverity::Critical => {
                tracing::error!(
                    target: "audit",
                    event_type = %entry.event_type,
                    severity = ?severity,
                    chain_hash = %self.last_hash,
                    critical = true,
                    "{message}"
                );
            }
        }

        Ok(())
    }

    fn rotate_if_needed(&mut self) -> Result<bool, AuditError> {
        let metadata = match std::fs::symlink_metadata(&self.log_path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(source) => return Err(open_err(&self.log_path, source)),
        };
        if !metadata.file_type().is_file() {
            return Err(AuditError::Open {
                path: self.log_path.display().to_string(),
                source: io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "audit log must be a regular file and not a symlink",
                ),
            });
        }
        if metadata.len() < self.max_bytes {
            return Ok(false);
        }

        if self.max_archives == 0 {
            std::fs::remove_file(&self.log_path)
                .map_err(|source| write_err(&self.log_path, source))?;
        } else {
            let oldest = rotated_path(&self.log_path, self.max_archives);
            ignore_not_found(std::fs::remove_file(&oldest), &oldest)?;
            for index in (1..self.max_archives).rev() {
                let from = rotated_path(&self.log_path, index);
                let to = rotated_path(&self.log_path, index + 1);
                ignore_not_found(std::fs::rename(&from, &to), &from)?;
            }
            let first = rotated_path(&self.log_path, 1);
            std::fs::rename(&self.log_path, &first)
                .map_err(|source| write_err(&self.log_path, source))?;
        }
        self.last_hash = "genesis".to_string();
        Ok(true)
    }

    /// Verify the integrity of the entire audit log.
    pub fn verify_integrity(&self) -> Result<AuditIntegrityReport, AuditError> {
        with_audit_read_lock(&self.log_path, || self.verify_integrity_unlocked())
    }

    fn verify_log_file(
        file: std::fs::File,
        path_str: &str,
        total_entries: &mut usize,
        valid_entries: &mut usize,
        legacy_entries: &mut usize,
        chain_valid: &mut bool,
        first_invalid: &mut Option<String>,
    ) -> Result<(), AuditError> {
        let mut expected_prev_hash = "genesis".to_string();
        for line in storage::audit_lines(file) {
            let line = line.map_err(|source| AuditError::Read {
                path: path_str.to_owned(),
                source,
            })?;
            if line.is_empty() {
                continue;
            }
            *total_entries += 1;

            if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
                if entry.verify() {
                    *valid_entries += 1;
                    if entry.hash_version == HASH_VERSION_LEGACY {
                        *legacy_entries += 1;
                    }
                } else if first_invalid.is_none() {
                    *first_invalid = Some(entry.id.clone());
                }

                if entry.prev_hash != expected_prev_hash {
                    *chain_valid = false;
                    if first_invalid.is_none() {
                        *first_invalid = Some(entry.id.clone());
                    }
                }

                if let Some(hash) = entry.hash {
                    expected_prev_hash = hash;
                }
            } else {
                *chain_valid = false;
                if first_invalid.is_none() {
                    *first_invalid = Some(format!("line_{}", *total_entries));
                }
            }
        }
        Ok(())
    }

    fn verify_integrity_unlocked(&self) -> Result<AuditIntegrityReport, AuditError> {
        let path_str = self.log_path.display().to_string();
        let file = open_read_file(&self.log_path)?;

        let mut total_entries = 0;
        let mut valid_entries = 0;
        let mut legacy_entries = 0usize;
        let mut chain_valid = true;
        let mut first_invalid: Option<String> = None;

        Self::verify_log_file(
            file,
            &path_str,
            &mut total_entries,
            &mut valid_entries,
            &mut legacy_entries,
            &mut chain_valid,
            &mut first_invalid,
        )?;

        // Also verify any retained rotated archives (`audit.jsonl.1..=max_archives`),
        // each of which starts a fresh chain from `"genesis"` at rotation time.
        // Keep `total_entries`/`valid_entries` scoped to the active log while
        // failing `chain_valid` (and thus `is_valid()`) if any rotated archive
        // has a tampered entry or broken chain.
        for index in 1..=self.max_archives {
            let archive_path = rotated_path(&self.log_path, index);
            match open_read_file(&archive_path) {
                Ok(archive_file) => {
                    let archive_str = archive_path.display().to_string();
                    let mut archive_total = 0;
                    let mut archive_valid = 0;
                    Self::verify_log_file(
                        archive_file,
                        &archive_str,
                        &mut archive_total,
                        &mut archive_valid,
                        &mut legacy_entries,
                        &mut chain_valid,
                        &mut first_invalid,
                    )?;
                    if archive_valid != archive_total {
                        chain_valid = false;
                    }
                }
                Err(AuditError::Open { source, .. })
                    if source.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }

        if legacy_entries > 0 {
            tracing::warn!(
                "Audit log retains {legacy_entries} record(s) with legacy hash encoding; field boundaries are not protected"
            );
        }

        Ok(AuditIntegrityReport {
            total_entries,
            valid_entries,
            chain_valid,
            first_invalid_entry: first_invalid,
            log_path: self.log_path.clone(),
        })
    }

    /// Get recent audit entries. A missing log is empty; a corrupt line is an error.
    pub fn get_recent(&self, limit: usize) -> Result<Vec<AuditEntry>, AuditError> {
        let mut entries = read_all_entries(&self.log_path)?;
        entries.reverse();
        entries.truncate(limit);
        Ok(entries)
    }

    /// Filter entries by severity (and above)
    pub fn filter_by_severity(
        &self,
        min_severity: AuditSeverity,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let entries = read_all_entries(&self.log_path)?;
        Ok(entries
            .into_iter()
            .filter(|e| e.severity >= min_severity)
            .collect())
    }
}

/// Report from audit log integrity verification
#[derive(Debug, Serialize, Deserialize)]
pub struct AuditIntegrityReport {
    pub total_entries: usize,
    pub valid_entries: usize,
    pub chain_valid: bool,
    pub first_invalid_entry: Option<String>,
    pub log_path: PathBuf,
}

impl AuditIntegrityReport {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.chain_valid && self.total_entries == self.valid_entries
    }
}

fn ignore_not_found(result: io::Result<()>, path: &Path) -> Result<(), AuditError> {
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(write_err(path, source)),
    }
}

#[cfg(test)]
mod completeness_tests;
#[cfg(test)]
mod recovery_diagnostic_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod rotation_coverage_tests {
    use super::*;

    #[test]
    fn rotate_if_needed_propagates_non_not_found_metadata_and_archive_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("write blocker");

        let mut bad_parent_logger = AuditLogger {
            log_path: blocker.join("audit.jsonl"),
            last_hash: "genesis".to_string(),
            max_bytes: 1,
            max_archives: 2,
        };
        assert!(matches!(
            bad_parent_logger.rotate_if_needed(),
            Err(AuditError::Open { .. })
        ));

        let log_path = dir.path().join("audit.jsonl");
        std::fs::write(&log_path, b"0123456789").expect("write audit log");
        let oldest_dir = rotated_path(&log_path, 2);
        std::fs::create_dir(&oldest_dir).expect("create dir at oldest archive path");

        let mut bad_archive_logger = AuditLogger {
            log_path,
            last_hash: "genesis".to_string(),
            max_bytes: 1,
            max_archives: 2,
        };
        assert!(matches!(
            bad_archive_logger.rotate_if_needed(),
            Err(AuditError::Write { .. })
        ));
    }
}

#[cfg(test)]
mod archive_integrity_tests {
    use super::*;

    #[test]
    fn verify_integrity_detects_tampering_in_rotated_archives() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("audit.jsonl");
        let mut logger = AuditLogger::new_in_with_limits(&log_path, 1, 3).expect("logger");
        logger
            .log(
                AuditEventType::PackageInstall,
                AuditSeverity::Info,
                "pkg-a",
                "first entry",
            )
            .expect("log 1");
        logger
            .log(
                AuditEventType::PackageInstall,
                AuditSeverity::Info,
                "pkg-b",
                "second entry rotates first",
            )
            .expect("log 2");

        let report = logger.verify_integrity().expect("verify intact");
        assert!(report.is_valid(), "{report:?}");
        assert_eq!(report.total_entries, 1);
        assert_eq!(report.valid_entries, 1);

        // Tamper with the rotated archive (`audit.jsonl.1`).
        let rotated = rotated_path(&log_path, 1);
        let original = std::fs::read_to_string(&rotated).expect("read rotated");
        std::fs::write(&rotated, original.replace("pkg-a", "pkg-tampered")).expect("tamper");

        let tampered = logger.verify_integrity().expect("verify tampered");
        assert!(
            !tampered.is_valid(),
            "tampered rotated archive must fail integrity verification"
        );
        assert!(!tampered.chain_valid);
        assert!(tampered.first_invalid_entry.is_some());
    }

    #[test]
    #[serial_test::serial]
    fn audit_error_display_rotation_and_open_existing_edge_cases() {
        let not_found = io::Error::new(io::ErrorKind::NotFound, "missing");
        assert!(
            AuditError::CreateDir {
                path: "p".into(),
                source: io::Error::new(io::ErrorKind::NotFound, "missing"),
            }
            .is_not_found()
        );
        assert!(
            AuditError::Read {
                path: "p".into(),
                source: not_found,
            }
            .is_not_found()
        );
        assert!(
            !AuditError::Unlock {
                path: "p".into(),
                source: io::Error::other("unlock"),
            }
            .is_not_found()
        );

        for event in [
            AuditEventType::PackageInstall,
            AuditEventType::PackageRemove,
            AuditEventType::PackageUpgrade,
            AuditEventType::PackageDowngrade,
            AuditEventType::SecurityAudit,
            AuditEventType::VulnerabilityDetected,
            AuditEventType::SignatureVerified,
            AuditEventType::SignatureFailed,
            AuditEventType::PolicyViolation,
            AuditEventType::PolicyChanged,
            AuditEventType::ConfigChanged,
            AuditEventType::DaemonStarted,
            AuditEventType::DaemonStopped,
            AuditEventType::SbomGenerated,
            AuditEventType::SbomExported,
        ] {
            assert!(!event.to_string().is_empty());
        }

        let missing_hash = AuditEntry {
            id: "1".into(),
            timestamp: "2026-01-01T00:00:00Z".into(),
            event_type: AuditEventType::SecurityAudit,
            severity: AuditSeverity::Info,
            user: "u".into(),
            resource: "r".into(),
            description: "d".into(),
            metadata: None,
            prev_hash: "genesis".into(),
            hash_version: HASH_VERSION_LENGTH_PREFIXED,
            hash: None,
        };
        assert!(!missing_hash.verify());

        assert!(AuditLogger::new_in(Path::new("")).is_err());

        let dir = tempfile::tempdir().expect("tempdir");
        let file_blocker = dir.path().join("blocker");
        std::fs::write(&file_blocker, b"x").expect("write blocker");
        assert!(AuditLogger::new_in(file_blocker.join("audit.jsonl")).is_err());
        assert!(AuditLogger::open_existing_in(&file_blocker.join("audit.jsonl")).is_err());
        assert!(
            AuditLogger::open_existing_in(&dir.path().join("missing-dir/audit.jsonl"))
                .expect("missing dir")
                .is_none()
        );
        assert!(
            AuditLogger::open_existing_in(&dir.path().join("audit.jsonl"))
                .expect("missing file")
                .is_none()
        );

        assert!(
            AuditLogger::open_existing_paths(
                &dir.path().join("missing-a/audit.jsonl"),
                Some(&dir.path().join("missing-b/audit.jsonl")),
            )
            .expect("open_existing_paths with legacy")
            .is_none()
        );
        assert!(
            AuditLogger::open_existing_paths(&dir.path().join("missing-a/audit.jsonl"), None)
                .expect("open_existing_paths without legacy")
                .is_none()
        );
        let _ = AuditLogger::open_existing().expect("open_existing");

        // Rotation with max_archives = 0 removes active log instead of archiving.
        let zero_path = dir.path().join("zero/audit.jsonl");
        std::fs::create_dir_all(zero_path.parent().expect("parent")).expect("mkdir");
        let mut zero_logger =
            AuditLogger::new_in_with_limits(&zero_path, 1, 0).expect("zero logger");
        zero_logger
            .log(AuditEventType::SecurityAudit, AuditSeverity::Info, "r", "1")
            .expect("log 1");
        zero_logger
            .log(AuditEventType::SecurityAudit, AuditSeverity::Info, "r", "2")
            .expect("log 2");

        // Rotation with max_archives = 2 exercises oldest archive removal and shift.
        let rot_path = dir.path().join("rot/audit.jsonl");
        std::fs::create_dir_all(rot_path.parent().expect("parent")).expect("mkdir");
        let mut rot_logger = AuditLogger::new_in_with_limits(&rot_path, 1, 2).expect("rot logger");
        for i in 0..4 {
            rot_logger
                .log(
                    AuditEventType::SecurityAudit,
                    AuditSeverity::Info,
                    "r",
                    &format!("entry-{i}"),
                )
                .expect("log");
        }
        assert!(rot_logger.verify_integrity().expect("verify").is_valid());

        #[cfg(unix)]
        {
            assert_eq!(AuditLogger::format_audit_user(None, 42), "uid:42");
            let archive_1 = rotated_path(&rot_path, 1);
            std::fs::write(&archive_1, vec![b'x'; MAX_AUDIT_ENTRY_BYTES + 16])
                .expect("oversized archive line");
            assert!(rot_logger.verify_integrity().is_err());
            std::fs::remove_file(&archive_1).expect("rm archive 1");
            std::os::unix::fs::symlink(&rot_path, &archive_1).expect("symlink archive 1");
            assert!(rot_logger.verify_integrity().is_err());
        }
    }

    #[test]
    fn verify_integrity_skips_blank_lines_consistently_with_reader() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blank_only = dir.path().join("blank.jsonl");
        std::fs::write(&blank_only, "\n\r\n").expect("write blank log");
        let logger = AuditLogger::new_in(&blank_only).expect("logger");
        let report = logger.verify_integrity().expect("verify blank");
        assert!(report.is_valid());
        assert_eq!(report.total_entries, 0);
        assert_eq!(report.valid_entries, 0);

        let mixed = dir.path().join("mixed.jsonl");
        let mut mixed_logger = AuditLogger::new_in(&mixed).expect("mixed logger");
        mixed_logger
            .log(
                AuditEventType::SecurityAudit,
                AuditSeverity::Info,
                "r",
                "e1",
            )
            .expect("log 1");
        let content = std::fs::read_to_string(&mixed).expect("read");
        std::fs::write(&mixed, format!("\n{content}\n")).expect("add blank lines");
        let report = mixed_logger.verify_integrity().expect("verify mixed");
        assert!(report.is_valid(), "{report:?}");
        assert_eq!(report.total_entries, 1);
        assert_eq!(report.valid_entries, 1);
        assert_eq!(mixed_logger.get_recent(10).expect("recent").len(), 1);
    }
}
