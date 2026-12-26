//! Package transaction history
//!
//! Records package outcomes in a bounded live JSON file and a JSONL archive.
//! Live-file replacements are atomic. A sibling lock coordinates reads and
//! writes across processes.

use anyhow::{Context, Result};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum number of transactions to retain in the live file
const MAX_HISTORY_TRANSACTIONS: usize = 1000;
const MAX_HISTORY_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_HISTORY_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
/// Leave room for new transactions before validating the archive again.
const LIVE_HISTORY_AFTER_RETIREMENT: usize = 900;

/// Kind of package operation recorded in the history.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
pub enum TransactionType {
    Install,
    Remove,
    Update,
    Sync,
}

impl std::fmt::Display for TransactionType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Install => write!(f, "Install"),
            Self::Remove => write!(f, "Remove"),
            Self::Update => write!(f, "Update"),
            Self::Sync => write!(f, "Sync"),
        }
    }
}

/// One package affected by a transaction.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct PackageChange {
    pub name: String,
    /// Architecture of the affected build when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    pub old_version: Option<String>,
    pub new_version: Option<String>,
    pub source: String,
}

impl PackageChange {
    #[must_use]
    pub fn display_name(&self) -> std::borrow::Cow<'_, str> {
        crate::package_managers::types::qualified_package_name(
            &self.name,
            self.architecture.as_deref(),
        )
    }

    /// Whether the system package manager can restore this change.
    /// Official repository names vary (`core`, `extra`, `apt`, `pacman`), so
    /// only sources that require a separate installation path are excluded.
    #[must_use]
    pub fn is_official_source(&self) -> bool {
        !self.source.eq_ignore_ascii_case("aur") && !self.source.eq_ignore_ascii_case("local")
    }
}

/// A completed transaction: what changed, when, and whether it succeeded.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub id: String,
    pub timestamp: Timestamp,
    pub transaction_type: TransactionType,
    pub changes: Vec<PackageChange>,
    pub success: bool,
}

/// Loads and appends package transactions under a cross-process file lock.
///
/// The log file is capped at [`MAX_HISTORY_TRANSACTIONS`] entries; retired
/// entries move to a sibling `.archive.jsonl` file instead of being
/// dropped. Live-file writes use a temporary file and rename; archive
/// appends run under the same lock.
pub struct HistoryManager {
    log_path: PathBuf,
}

impl HistoryManager {
    /// Creates a manager backed by the default history file in the data
    /// directory.
    pub fn new() -> Result<Self> {
        Self::new_in(Self::default_log_path())
    }

    fn default_log_path() -> PathBuf {
        crate::core::paths::data_dir().join("history.json")
    }

    /// Reads the default history without initializing a new store.
    pub(crate) fn load_existing() -> Result<Vec<Transaction>> {
        Self::load_existing_with_live_window(None)
    }

    /// Reads the newest entries for the dashboard. The archive is needed
    /// only if the live file cannot supply a complete, unique window.
    pub(crate) fn load_recent_existing(limit: usize) -> Result<Vec<Transaction>> {
        Ok(Self::load_existing_with_live_window(Some(limit))?
            .into_iter()
            .rev()
            .take(limit)
            .collect())
    }

    fn load_existing_with_live_window(live_window: Option<usize>) -> Result<Vec<Transaction>> {
        let manager = Self {
            log_path: Self::default_log_path(),
        };
        // Writers create the lock before publishing either history file.
        for path in [
            &manager.lock_path(),
            &manager.log_path,
            &manager.archive_path(),
        ] {
            match path.symlink_metadata() {
                Ok(_) => return manager.load_with_live_window(live_window),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("Failed to inspect package history: {}", path.display())
                    });
                }
            }
        }
        Ok(Vec::new())
    }

    /// Creates a manager backed by an explicit history file path (tests,
    /// alternative stores).
    pub fn new_in(log_path: impl AsRef<Path>) -> Result<Self> {
        let log_path = log_path.as_ref().to_path_buf();
        let parent = log_path
            .parent()
            .context("Package history path must have a parent directory")?;
        crate::core::paths::create_private_data_directory(parent).with_context(|| {
            format!(
                "Failed to create package history directory: {}",
                parent.display()
            )
        })?;
        Ok(Self { log_path })
    }

    /// Collect deduplicated `(package, version)` pairs whose `old_version`
    /// appears in successful Remove/Update transactions within the last
    /// `days` days. Used to warn before cache cleaning destroys the archives
    /// those rollback plans depend on.
    pub fn rollback_referenced_versions(&self, days: i64) -> Result<Vec<(String, String)>> {
        let entries = self.load()?;
        let cutoff = Timestamp::now()
            .as_second()
            .saturating_sub(days.saturating_mul(24 * 60 * 60));

        let mut referenced = std::collections::BTreeSet::new();
        for entry in entries {
            if !entry.success {
                continue;
            }
            if !matches!(
                entry.transaction_type,
                TransactionType::Remove | TransactionType::Update
            ) {
                continue;
            }
            if entry.timestamp.as_second() < cutoff {
                continue;
            }
            for change in &entry.changes {
                if let Some(version) = &change.old_version {
                    referenced.insert((change.name.clone(), version.clone()));
                }
            }
        }

        Ok(referenced.into_iter().collect())
    }

    /// Loads archived and live transactions without modifying either file.
    /// Identical records from interrupted retirement are returned once;
    /// conflicting IDs or malformed data fail rather than choosing a version.
    pub fn load(&self) -> Result<Vec<Transaction>> {
        self.load_with_live_window(None)
    }

    fn load_with_live_window(&self, live_window: Option<usize>) -> Result<Vec<Transaction>> {
        self.with_history_lock(|| {
            let live = self.load_locked()?;
            if live_window.is_some_and(|limit| live.len() >= limit) {
                let mut ids = std::collections::HashSet::with_capacity(live.len());
                if live.iter().all(|entry| ids.insert(entry.id.as_str())) {
                    return Ok(live);
                }
            }
            let archive_path = self.archive_path();
            let mut options = fs::OpenOptions::new();
            options.read(true);
            let archive = match open_regular_file_nofollow(
                &archive_path,
                &mut options,
                None,
                "History archive",
            ) {
                Ok(file) => {
                    let len = file.metadata()?.len();
                    check_archive_limit(len, "History archive", &archive_path)?;
                    Some(file)
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("Failed to read history archive: {}", archive_path.display())
                    });
                }
            };
            let archived = archive.into_iter().flat_map(|file| {
                use std::io::Read as _;
                serde_json::Deserializer::from_reader(std::io::BufReader::new(
                    file.take(MAX_HISTORY_ARCHIVE_BYTES),
                ))
                .into_iter::<Transaction>()
            });
            let mut history: Vec<Transaction> = Vec::new();
            let mut positions = std::collections::HashMap::new();
            for record in archived.chain(live.into_iter().map(Ok)) {
                let transaction = record.with_context(|| format!("Failed to read history archive at {}; original file retained for recovery", archive_path.display()))?;
                if let Some(&position) = positions.get(&transaction.id) {
                    anyhow::ensure!(history[position] == transaction, "Conflicting history records for transaction {}; original files retained for recovery", transaction.id);
                    continue;
                }
                positions.insert(transaction.id.clone(), history.len());
                history.push(transaction);
            }
            Ok(history)
        })
    }

    fn load_locked(&self) -> Result<Vec<Transaction>> {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        let mut file =
            match open_regular_file_nofollow(&self.log_path, &mut options, None, "History file") {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(Vec::new());
                }
                #[cfg(unix)]
                Err(error) if error.raw_os_error() == Some(nix::libc::ELOOP) => {
                    anyhow::bail!(
                        "Refusing to read history that is a symlink: {}",
                        self.log_path.display()
                    );
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("Failed to read history file: {}", self.log_path.display())
                    });
                }
            };
        let content = read_bounded_history_file(&mut file, MAX_HISTORY_FILE_BYTES, &self.log_path)?;

        serde_json::from_str(&content).with_context(|| {
            format!(
                "Malformed package history at {}; original file retained for recovery",
                self.log_path.display()
            )
        })
    }

    /// Renames a malformed history file to `<name>.corrupt-<timestamp>` so it
    /// is preserved for manual recovery, then leaves the original path free
    /// for a fresh history. Never deletes the file: if the rename fails the
    /// error propagates instead of losing the user's transaction log.
    fn quarantine_corrupt_file(&self, parse_error: &serde_json::Error) -> Result<PathBuf> {
        let parent = self
            .log_path
            .parent()
            .context("Package history path must have a parent directory")?;
        let file_name = self
            .log_path
            .file_name()
            .context("Package history path must have a file name")?
            .to_string_lossy()
            .into_owned();
        let stamp = Timestamp::now().strftime("%Y%m%dT%H%M%S%.6fZ").to_string();

        let mut quarantined = parent.join(format!("{file_name}.corrupt-{stamp}"));
        let mut counter = 1u32;
        while fs::symlink_metadata(&quarantined).is_ok() {
            quarantined = parent.join(format!("{file_name}.corrupt-{stamp}-{counter}"));
            counter += 1;
        }

        fs::rename(&self.log_path, &quarantined).with_context(|| {
            format!(
                "Malformed history file {} ({parse_error}); quarantining it to {} also failed",
                self.log_path.display(),
                quarantined.display()
            )
        })?;
        Ok(quarantined)
    }

    /// Atomically replaces the whole history with `history`.
    pub fn save(&self, history: &[Transaction]) -> Result<()> {
        self.with_history_lock(|| self.save_locked(history))
    }

    fn save_locked(&self, history: &[Transaction]) -> Result<()> {
        let mut content =
            serde_json::to_vec_pretty(history).context("Failed to serialize history")?;
        content.push(b'\n');
        crate::core::safe_ops::atomic_write_file_sync(&self.log_path, content)?;
        Ok(())
    }

    /// Persist the outcome of a package mutation without hiding either the
    /// operation error or a history persistence failure.
    pub fn finish_operation(
        &self,
        transaction_type: TransactionType,
        changes: Vec<PackageChange>,
        operation_result: Result<()>,
    ) -> Result<()> {
        self.finish_operation_with_audit(
            transaction_type,
            changes,
            operation_result,
            crate::core::security::audit::record_operation,
        )
    }

    fn finish_operation_with_audit(
        &self,
        transaction_type: TransactionType,
        changes: Vec<PackageChange>,
        operation_result: Result<()>,
        record_audit: impl FnOnce(&str, &[String], &str) -> Result<()>,
    ) -> Result<()> {
        let audit_result = record_audit(
            &transaction_type.to_string(),
            &changes
                .iter()
                .map(|change| change.name.clone())
                .collect::<Vec<_>>(),
            if operation_result.is_ok() {
                "succeeded"
            } else {
                "failed"
            },
        );
        let history_result = if crate::core::privilege::parent_owns_history() {
            Ok(())
        } else {
            self.add_transaction(transaction_type, changes, operation_result.is_ok())
                .context("Failed to persist package operation history")
        };

        match (operation_result, audit_result, history_result) {
            (Ok(()), Ok(()), Ok(())) => Ok(()),
            (Err(operation_error), Ok(()), Ok(())) => Err(operation_error),
            (Ok(()), Err(audit_error), Ok(())) => Err(audit_error.context(
                "Package operation succeeded and history was saved, but audit persistence failed",
            )),
            (Ok(()), Ok(()), Err(history_error)) => Err(history_error
                .context("Package operation succeeded but its history could not be persisted")),
            (Ok(()), Err(audit_error), Err(history_error)) => Err(audit_error.context(format!(
                "Package operation succeeded, but history persistence failed ({history_error:#}) and audit persistence failed"
            ))),
            (Err(operation_error), Err(audit_error), Ok(())) => Err(audit_error.context(format!(
                "Package operation failed ({operation_error:#}); audit persistence failed"
            ))),
            (Err(operation_error), Ok(()), Err(history_error)) => Err(anyhow::anyhow!(
                "Package operation failed ({operation_error:#}); history persistence also failed ({history_error:#})"
            )),
            (Err(operation_error), Err(audit_error), Err(history_error)) => {
                Err(audit_error.context(format!(
                    "Package operation failed ({operation_error:#}); history persistence failed ({history_error:#}) and audit persistence failed"
                )))
            }
        }
    }

    /// Appends one transaction, holding the cross-process lock for the
    /// full load-modify-save cycle.
    pub fn add_transaction(
        &self,
        transaction_type: TransactionType,
        changes: Vec<PackageChange>,
        success: bool,
    ) -> Result<()> {
        self.with_history_lock(|| self.add_transaction_locked(transaction_type, changes, success))
    }

    fn add_transaction_locked(
        &self,
        transaction_type: TransactionType,
        changes: Vec<PackageChange>,
        success: bool,
    ) -> Result<()> {
        let mut history = match self.load_locked() {
            Ok(history) => history,
            Err(error) => {
                let Some(parse_error) = error.downcast_ref::<serde_json::Error>() else {
                    return Err(error);
                };
                let quarantined = self.quarantine_corrupt_file(parse_error)?;
                tracing::warn!(
                    original = %self.log_path.display(),
                    quarantined = %quarantined.display(),
                    "Malformed history preserved before starting a new transaction log: {parse_error}"
                );
                Vec::new()
            }
        };
        history.push(Transaction {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: Timestamp::now(),
            transaction_type,
            changes,
            success,
        });

        let archived_end_offset = if history.len() > MAX_HISTORY_TRANSACTIONS {
            // Retired entries move to a sibling JSONL archive instead of
            // vanishing: rollback plans and audits can still read them,
            // and a full history is never silently truncated.
            let retiring = history.len() - LIVE_HISTORY_AFTER_RETIREMENT;
            let end_offset = self.archive_drained(&history[..retiring])?;
            drop(history.drain(..retiring));
            Some(end_offset)
        } else {
            None
        };
        self.save_locked(&history)?;
        if let Some(end_offset) = archived_end_offset {
            self.write_archive_marker(end_offset)?;
        }
        Ok(())
    }

    /// Append retired transactions to the `<log>.archive.jsonl` file, one
    /// JSON object per line. Runs inside the history lock, so the archive
    /// preserves global append order and can finish an interrupted retirement.
    fn archive_drained(&self, drained: &[Transaction]) -> Result<u64> {
        if drained.is_empty() {
            return Ok(0);
        }
        let mut pending = std::collections::HashMap::with_capacity(drained.len());
        for transaction in drained {
            let previous = pending.insert(transaction.id.as_str(), (transaction, false));
            if let Some((prior, _)) = previous {
                anyhow::ensure!(
                    prior == transaction,
                    "Conflicting history records for transaction {}; original files retained for recovery",
                    transaction.id
                );
            }
        }
        let archive_path = self.archive_path();
        let mut options = fs::OpenOptions::new();
        options.create(true).read(true).append(true);
        use std::io::{Read as _, Seek as _, Write as _};
        let mut archive =
            open_regular_file_nofollow(&archive_path, &mut options, Some(0o600), "History archive")
                .with_context(|| {
                    format!("Failed to open history archive: {}", archive_path.display())
                })?;
        let metadata = archive.metadata()?;
        // Only scan the uncommitted tail beyond the last durable completion
        // marker. When the marker equals the current file length, the previous
        // retirement completed cleanly and no rescan is needed.
        let scan_offset = self
            .read_archive_marker()
            .filter(|&offset| offset <= metadata.len())
            .unwrap_or(0);
        if scan_offset < metadata.len() {
            let scan_bytes = metadata.len().saturating_sub(scan_offset);
            check_archive_limit(scan_bytes, "History archive tail", &archive_path)?;
            archive
                .seek(std::io::SeekFrom::Start(scan_offset))
                .context("Failed to seek history archive")?;
            for transaction in serde_json::Deserializer::from_reader(std::io::BufReader::new(
                (&archive).take(MAX_HISTORY_ARCHIVE_BYTES),
            ))
            .into_iter::<Transaction>()
            {
                let transaction = transaction.with_context(|| {
                    format!(
                        "Failed to validate history archive at {}; original file retained for recovery",
                        archive_path.display()
                    )
                })?;
                if let Some((retiring, already_archived)) = pending.get_mut(transaction.id.as_str())
                {
                    anyhow::ensure!(
                        *retiring == &transaction,
                        "Conflicting history records for transaction {}; original files retained for recovery",
                        transaction.id
                    );
                    *already_archived = true;
                }
            }
        }
        let mut content = Vec::new();
        for transaction in drained {
            if let Some((_, false)) = pending.remove(transaction.id.as_str()) {
                serde_json::to_writer(&mut content, transaction)
                    .context("Failed to serialize archived transaction")?;
                content.push(b'\n');
            }
        }
        if metadata.len() > 0 && !content.is_empty() {
            let mut last_byte = [0];
            archive
                .seek(std::io::SeekFrom::End(-1))
                .and_then(|_| archive.read_exact(&mut last_byte))
                .with_context(|| {
                    format!(
                        "Failed to inspect history archive boundary: {}",
                        archive_path.display()
                    )
                })?;
            if last_byte != [b'\n'] {
                content.insert(0, b'\n');
            }
        }
        if let Err(error) = archive.write_all(&content) {
            let error = anyhow::Error::new(error).context(format!(
                "Failed to append history archive: {}",
                archive_path.display()
            ));
            if let Err(recovery_error) = archive
                .set_len(metadata.len())
                .and_then(|()| archive.sync_all())
            {
                return Err(error.context(format!(
                    "Failed to restore history archive at {} after append failure: {recovery_error}",
                    archive_path.display()
                )));
            }
            return Err(error);
        }
        // A previous writer may have stopped before the archive or its new
        // directory entry reached disk. Sync again before discarding live rows.
        archive
            .sync_all()
            .context("Failed to sync retired history before replacing the live log")?;
        crate::core::safe_ops::sync_parent_directory_sync(&archive_path)?;
        Ok(metadata.len() + content.len() as u64)
    }

    fn archive_marker_path(&self) -> PathBuf {
        self.log_path.with_added_extension("archive.marker")
    }

    fn read_archive_marker(&self) -> Option<u64> {
        use std::io::Read as _;
        let mut options = fs::OpenOptions::new();
        options.read(true);
        let file = open_regular_file_nofollow(
            &self.archive_marker_path(),
            &mut options,
            None,
            "History archive marker",
        )
        .ok()?;
        // At most 20 decimal digits and a newline. Invalid markers require a full scan.
        let mut marker = String::new();
        file.take(22).read_to_string(&mut marker).ok()?;
        let digits = marker.strip_suffix('\n').unwrap_or(&marker);
        if digits.len() > 20 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok()
    }

    fn write_archive_marker(&self, offset: u64) -> Result<()> {
        crate::core::safe_ops::atomic_write_file_sync(
            self.archive_marker_path(),
            format!("{offset}\n").into_bytes(),
        )?;
        Ok(())
    }

    /// Sibling of the live history file holding every retired transaction.
    fn archive_path(&self) -> PathBuf {
        self.log_path.with_added_extension("archive.jsonl")
    }

    fn lock_path(&self) -> PathBuf {
        self.log_path.with_extension("lock")
    }

    fn with_history_lock<T>(&self, op: impl FnOnce() -> Result<T>) -> Result<T> {
        let lock_path = self.lock_path();
        let mut options = fs::OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        let lock =
            open_regular_file_nofollow(&lock_path, &mut options, Some(0o600), "History lock")
                .with_context(|| format!("Failed to open history lock: {}", lock_path.display()))?;
        lock.lock()
            .with_context(|| format!("Failed to lock package history: {}", lock_path.display()))?;

        let result = op();
        if let Err(error) = lock.unlock() {
            return match result {
                Ok(_) => Err(error).context("Failed to unlock package history"),
                Err(operation_error) => Err(operation_error.context(format!(
                    "Package history operation also failed to unlock its lock: {error}"
                ))),
            };
        }
        result
    }
}

fn open_regular_file_nofollow(
    path: &Path,
    options: &mut fs::OpenOptions,
    mode: Option<u32>,
    label: &str,
) -> std::io::Result<fs::File> {
    #[cfg(not(unix))]
    let _ = mode;
    #[cfg(not(unix))]
    if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Refusing to open symlinked {label}: {}", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        if let Some(mode) = mode {
            options.mode(mode);
        }
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{label} must be a regular file: {}", path.display()),
        ));
    }
    Ok(file)
}

fn read_bounded_history_file(file: &mut fs::File, limit: u64, path: &Path) -> Result<String> {
    use std::io::Read as _;

    let mut content = String::new();
    file.by_ref()
        .take(limit.saturating_add(1))
        .read_to_string(&mut content)
        .with_context(|| format!("Failed to read history file: {}", path.display()))?;
    anyhow::ensure!(
        content.len() as u64 <= limit,
        "History file exceeds {limit} bytes: {}",
        path.display()
    );
    Ok(content)
}

fn check_archive_limit(bytes: u64, label: &str, archive_path: &Path) -> Result<()> {
    anyhow::ensure!(
        bytes <= MAX_HISTORY_ARCHIVE_BYTES,
        "{label} exceeds {MAX_HISTORY_ARCHIVE_BYTES} bytes: {}",
        archive_path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_marker_accepts_only_bounded_decimal_offsets() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let history = HistoryManager::new_in(dir.path().join("history.json"))?;
        history.write_archive_marker(u64::MAX)?;
        assert_eq!(history.read_archive_marker(), Some(u64::MAX));
        for invalid in ["+42\n", "000000000000000000042", "42\n\n"] {
            fs::write(history.archive_marker_path(), invalid)?;
            assert_eq!(history.read_archive_marker(), None);
        }
        fs::remove_file(history.archive_marker_path())?;
        fs::create_dir(history.archive_marker_path())?;
        assert!(history.write_archive_marker(7).is_err());
        Ok(())
    }

    // macOS APFS enforces valid UTF-8 filenames and rejects raw non-UTF-8 bytes with EILSEQ.
    #[cfg(target_os = "linux")]
    #[test]
    fn archive_paths_preserve_non_utf8_names_and_ignore_symlink_markers() -> Result<()> {
        use std::ffi::OsStr;
        use std::os::unix::{ffi::OsStrExt as _, fs::symlink};

        let dir = tempfile::tempdir()?;
        let first = HistoryManager::new_in(dir.path().join(OsStr::from_bytes(b"a\xff")))?;
        let second = HistoryManager::new_in(dir.path().join(OsStr::from_bytes(b"a\xfe")))?;
        assert_ne!(first.archive_path(), second.archive_path());
        fs::write(first.archive_marker_path(), "42\n")?;
        assert_eq!(first.read_archive_marker(), Some(42));
        symlink(first.archive_marker_path(), second.archive_marker_path())?;
        assert_eq!(second.read_archive_marker(), None);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn reading_default_history_leaves_missing_state_untouched() -> Result<()> {
        const NAME: &str =
            "core::history::tests::reading_default_history_leaves_missing_state_untouched";
        if crate::config::Settings::rerun_test_unprivileged(NAME)
            || crate::core::testing::run_isolated_test(NAME)
        {
            return Ok(());
        }
        let directory = tempfile::tempdir()?;
        let store = directory.path().join("state");
        temp_env::with_var("OMG_DATA_DIR", Some(&store), || -> Result<()> {
            assert!(HistoryManager::load_existing()?.is_empty());
            assert!(!store.exists());

            fs::write(&store, b"invalid store")?;
            let error = HistoryManager::load_existing().expect_err("a file cannot store history");
            assert!(
                error
                    .to_string()
                    .contains("Failed to inspect package history")
            );
            assert_eq!(fs::read(&store)?, b"invalid store");
            fs::remove_file(&store)?;

            let manager = HistoryManager::new_in(store.join("history.json"))?;
            manager.save(&[])?;
            let before = fs::read(&manager.log_path)?;
            assert!(HistoryManager::load_existing()?.is_empty());
            assert_eq!(fs::read(&manager.log_path)?, before);
            Ok(())
        })
    }

    #[cfg(unix)]
    #[test]
    fn finish_operation_preserves_backend_error_when_audit_also_fails() -> Result<()> {
        const NAME: &str =
            "core::history::tests::finish_operation_preserves_backend_error_when_audit_also_fails";
        if crate::config::Settings::rerun_test_unprivileged(NAME) {
            return Ok(());
        }
        anyhow::ensure!(!crate::core::is_root(), "fixture must run as ordinary user");
        if crate::core::testing::run_isolated_test(NAME) {
            return Ok(());
        }
        let directory = tempfile::tempdir()?;
        let audit_path = directory.path().join("audit/audit.jsonl");
        let manager = HistoryManager::new_in(directory.path().join("history.json"))?;
        temp_env::with_var("OMG_DATA_DIR", Some(directory.path()), || -> Result<()> {
            let backend_only = manager
                .finish_operation(
                    TransactionType::Install,
                    Vec::new(),
                    Err(anyhow::anyhow!("backend-alone-positive-control")),
                )
                .expect_err("backend failure with successful audit must remain visible");
            assert_eq!(backend_only.to_string(), "backend-alone-positive-control");
            let history = manager.load()?;
            assert_eq!(history.len(), 1);
            assert!(!history[0].success);
            let original_audit = fs::read(&audit_path)?;
            fs::rename(&audit_path, audit_path.with_extension("kept"))?;
            crate::core::paths::create_private_data_directory(&audit_path)?;
            fs::write(
                audit_path.join("retained"),
                b"private audit obstruction retained",
            )?;
            let audit_error =
                crate::core::security::audit::record_operation("install", &[], "failed")
                    .expect_err("directory obstruction must cause a real audit storage failure");
            anyhow::ensure!(
                audit_error
                    .downcast_ref::<crate::core::security::audit::AuditError>()
                    .is_some(),
                "fixture must trigger the actual typed audit storage failure: {audit_error:#}"
            );
            let error = manager
                .finish_operation(
                    TransactionType::Install,
                    Vec::new(),
                    Err(anyhow::anyhow!("independent-backend-failure-sentinel")),
                )
                .expect_err("backend and real audit storage failures must be reported");
            let diagnostic = format!("{error:#}");
            anyhow::ensure!(
                diagnostic.contains("audit persistence failed"),
                "{diagnostic}"
            );
            anyhow::ensure!(
                error
                    .downcast_ref::<crate::core::security::audit::AuditError>()
                    .is_some(),
                "combined diagnostic must retain the typed audit source: {diagnostic}"
            );
            anyhow::ensure!(
                diagnostic.contains("independent-backend-failure-sentinel"),
                "audit failure hid the original backend error: {diagnostic}"
            );
            assert_eq!(fs::read(audit_path.with_extension("kept"))?, original_audit);
            assert_eq!(
                fs::read(audit_path.join("retained"))?,
                b"private audit obstruction retained"
            );
            Ok(())
        })?;
        directory.close()?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn fresh_history_store_creates_private_data_ancestors() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir()?;
        let data = root.path().join("data");
        let store = data.join("history");
        let _manager = HistoryManager::new_in(store.join("history.json"))?;
        for path in [&data, &store] {
            assert_eq!(fs::metadata(path)?.permissions().mode() & 0o777, 0o700);
        }
        Ok(())
    }

    #[test]
    fn history_read_errors_do_not_quarantine_live_data() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let manager = HistoryManager::new_in(directory.path().join("history.json"))?;
        fs::write(&manager.log_path, [0xff])?;

        for result in [
            manager.load().map(|_| ()),
            manager.add_transaction(TransactionType::Sync, Vec::new(), true),
        ] {
            let error = result.expect_err("invalid UTF-8 must remain a read error");
            assert_eq!(
                error
                    .downcast_ref::<std::io::Error>()
                    .expect("I/O error")
                    .kind(),
                std::io::ErrorKind::InvalidData,
            );
        }
        assert_eq!(fs::read(&manager.log_path)?, [0xff]);
        assert!(!fs::read_dir(directory.path())?.any(|entry| {
            entry
                .expect("history directory entry")
                .file_name()
                .to_string_lossy()
                .contains(".corrupt-")
        }));
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn history_reads_reject_dangling_live_symlinks() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let manager = HistoryManager::new_in(directory.path().join("history.json"))?;
        let target = directory.path().join("missing-history.json");
        std::os::unix::fs::symlink(&target, &manager.log_path)?;

        let error = manager
            .load()
            .expect_err("a live symlink must not look like missing history");
        assert!(error.to_string().contains("symlink"));
        assert_eq!(fs::read_link(&manager.log_path)?, target);
        assert!(!target.exists());
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn failed_archive_append_restores_its_original_bytes() -> Result<()> {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

        const CHILD: &str = "OMG_TEST_PARTIAL_ARCHIVE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new("bash")
                .args([
                    "--noprofile",
                    "--norc",
                    "-c",
                    "trap '' XFSZ; exec \"$@\"",
                    "archive-size-limit",
                ])
                .arg(std::env::current_exe()?)
                .args([
                    "--exact",
                    "core::history::tests::failed_archive_append_restores_its_original_bytes",
                    "--nocapture",
                ])
                .env_remove("BASH_ENV")
                .env(CHILD, "1")
                .output()?;
            print!("{}", String::from_utf8_lossy(&output.stdout));
            assert!(
                output.status.success(),
                "limited archive child failed:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }

        let transaction = Transaction {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: Timestamp::now(),
            transaction_type: TransactionType::Sync,
            changes: Vec::new(),
            success: true,
        };
        let encoded = serde_json::to_vec(&transaction)?;
        let mut terminated = encoded.clone();
        terminated.push(b'\n');
        let retiring: Vec<_> = (0..16)
            .map(|index| Transaction {
                id: format!("large-archive-append-{index}"),
                ..transaction.clone()
            })
            .collect();
        for original in [terminated.as_slice(), encoded.as_slice(), &[]] {
            let directory = tempfile::tempdir()?;
            let manager = HistoryManager::new_in(directory.path().join("history.json"))?;
            manager.save(std::slice::from_ref(&transaction))?;
            let live = fs::read(&manager.log_path)?;
            fs::write(manager.archive_path(), original)?;
            let saved = getrlimit(Resource::Fsize);
            setrlimit(
                Resource::Fsize,
                Rlimit {
                    current: Some(1024),
                    maximum: saved.maximum,
                },
            )
            .expect("limit writes in the disposable archive child");
            let append = manager.with_history_lock(|| manager.archive_drained(&retiring));
            setrlimit(Resource::Fsize, saved).expect("restore the limit before coverage flush");
            let error = append.expect_err("the file-size limit must interrupt the append");
            assert_eq!(
                error
                    .downcast_ref::<std::io::Error>()
                    .and_then(std::io::Error::raw_os_error),
                Some(nix::libc::EFBIG)
            );
            let after = fs::read(manager.archive_path())?;
            println!(
                "partial append original={} after={}",
                original.len(),
                after.len()
            );
            assert!(after.starts_with(original));
            assert_eq!(fs::read(&manager.log_path)?, live);
            assert!(
                error
                    .to_string()
                    .starts_with("Failed to append history archive:"),
                "{error:#}"
            );
            assert_eq!(
                after, original,
                "failed append must restore the original archive"
            );
            assert_eq!(manager.load()?, vec![transaction.clone()]);
            manager.with_history_lock(|| {
                manager.archive_drained(std::slice::from_ref(&transaction))
            })?;
            assert_eq!(manager.load()?, vec![transaction.clone()]);
        }
        Ok(())
    }

    #[test]
    fn archive_append_separates_an_unterminated_final_record() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let manager = HistoryManager::new_in(directory.path().join("history.json"))?;
        let transaction = Transaction {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: Timestamp::now(),
            transaction_type: TransactionType::Sync,
            changes: Vec::new(),
            success: true,
        };
        let original = serde_json::to_vec(&transaction)?;
        fs::write(manager.archive_path(), &original)?;

        let next = Transaction {
            id: uuid::Uuid::new_v4().to_string(),
            ..transaction.clone()
        };
        manager.archive_drained(std::slice::from_ref(&next))?;
        let archive = fs::read_to_string(manager.archive_path())?;
        assert!(archive.as_bytes().starts_with(&original));
        assert_eq!(
            archive.lines().count(),
            2,
            "append must separate JSONL records"
        );
        for (line, expected) in archive.lines().zip([transaction, next]) {
            assert_eq!(serde_json::from_str::<Transaction>(line)?, expected);
        }
        Ok(())
    }

    #[test]
    fn retirement_refuses_malformed_archive_without_changing_either_log() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let manager = HistoryManager::new_in(directory.path().join("history.json"))?;
        let history = (0..MAX_HISTORY_TRANSACTIONS)
            .map(|_| Transaction {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp: Timestamp::now(),
                transaction_type: TransactionType::Sync,
                changes: Vec::new(),
                success: true,
            })
            .collect::<Vec<_>>();
        manager.save(&history)?;
        let original_live = fs::read(&manager.log_path)?;
        let original_archive = b"{\"id\":\"incomplete";
        fs::write(manager.archive_path(), original_archive)?;

        let error = manager
            .add_transaction(TransactionType::Sync, Vec::new(), true)
            .expect_err("retirement must refuse a malformed archive");
        assert!(
            error
                .to_string()
                .contains("Failed to validate history archive")
        );
        assert_eq!(fs::read(&manager.log_path)?, original_live);
        assert_eq!(fs::read(manager.archive_path())?, original_archive);
        Ok(())
    }

    #[test]
    fn retrying_retirement_preserves_archived_records_and_refuses_conflicts() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let manager = HistoryManager::new_in(directory.path().join("history.json"))?;
        let history: Vec<_> = (0..MAX_HISTORY_TRANSACTIONS)
            .map(|index| Transaction {
                id: format!("existing-{index}"),
                timestamp: Timestamp::now(),
                transaction_type: TransactionType::Install,
                changes: Vec::new(),
                success: true,
            })
            .collect();
        let retiring = &history[..MAX_HISTORY_TRANSACTIONS + 1 - LIVE_HISTORY_AFTER_RETIREMENT];
        let mut conflict = retiring[0].clone();
        conflict.success = false;

        for (archived, should_succeed) in
            [(retiring, true), (std::slice::from_ref(&conflict), false)]
        {
            manager.save(&history)?;
            let original_live = fs::read(&manager.log_path)?;
            let original_archive = archived
                .iter()
                .map(serde_json::to_string)
                .collect::<serde_json::Result<Vec<_>>>()?
                .join("\n");
            fs::write(manager.archive_path(), &original_archive)?;

            let result = manager.add_transaction(TransactionType::Sync, Vec::new(), true);
            if should_succeed {
                result?;
                let loaded = manager.load()?;
                assert_eq!(loaded.len(), MAX_HISTORY_TRANSACTIONS + 1);
                assert_eq!(&loaded[..history.len()], history.as_slice());
                assert_eq!(
                    loaded.last().unwrap().transaction_type,
                    TransactionType::Sync
                );
            } else {
                let error = result.expect_err("a conflicting retirement must be refused");
                assert!(error.to_string().contains("Conflicting history records"));
                assert_eq!(fs::read(&manager.log_path)?, original_live);
            }
            assert_eq!(
                fs::read_to_string(manager.archive_path())?,
                original_archive
            );
        }
        Ok(())
    }

    #[test]
    fn retirement_deduplicates_identical_live_rows_and_refuses_conflicting_rows() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let manager = HistoryManager::new_in(directory.path().join("history.json"))?;
        let first = Transaction {
            id: "retired-transaction".into(),
            timestamp: Timestamp::now(),
            transaction_type: TransactionType::Install,
            changes: Vec::new(),
            success: true,
        };
        let mut conflict = first.clone();
        conflict.success = false;

        let error = manager
            .with_history_lock(|| manager.archive_drained(&[first.clone(), conflict]))
            .expect_err("conflicting live records must not open the archive");
        assert!(error.to_string().contains("Conflicting history records"));
        assert!(!manager.archive_path().exists());

        manager.with_history_lock(|| manager.archive_drained(&[first.clone(), first.clone()]))?;
        let archived: Vec<Transaction> = fs::read_to_string(manager.archive_path())?
            .lines()
            .map(serde_json::from_str)
            .collect::<serde_json::Result<_>>()?;
        assert_eq!(archived, vec![first]);
        Ok(())
    }

    /// Retired transactions land in the sibling archive instead of
    /// vanishing: over-cap histories keep every entry across both files.
    #[test]
    fn retired_transactions_are_archived_not_dropped() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let manager = HistoryManager::new_in(directory.path().join("history.json"))?;
        let package_change = |index| PackageChange {
            architecture: None,
            name: format!("pkg-{index}"),
            old_version: None,
            new_version: Some("1.0".to_string()),
            source: "official".to_string(),
        };
        let seeded = (0..MAX_HISTORY_TRANSACTIONS - 1)
            .map(|index| Transaction {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp: Timestamp::now(),
                transaction_type: TransactionType::Install,
                changes: vec![package_change(index)],
                success: true,
            })
            .collect::<Vec<_>>();
        manager.save(&seeded)?;
        let add_package = |index| {
            manager.add_transaction(TransactionType::Install, vec![package_change(index)], true)
        };
        add_package(MAX_HISTORY_TRANSACTIONS - 1)?;
        assert_eq!(manager.load()?.len(), MAX_HISTORY_TRANSACTIONS);
        assert!(!manager.archive_path().exists());

        add_package(MAX_HISTORY_TRANSACTIONS)?;
        let first_archive = fs::read(manager.archive_path())?;
        for index in (MAX_HISTORY_TRANSACTIONS + 1)..(MAX_HISTORY_TRANSACTIONS + 5) {
            add_package(index)?;
        }
        assert!(
            fs::read(manager.archive_path())? == first_archive,
            "writes below the live capacity must not append to the archive"
        );
        let live: Vec<Transaction> = serde_json::from_slice(&fs::read(&manager.log_path)?)?;
        assert_eq!(live.len(), 904);
        let combined = manager.load()?;
        assert_eq!(combined.len(), MAX_HISTORY_TRANSACTIONS + 5);
        assert_eq!(&combined[..seeded.len()], seeded.as_slice());
        for (index, transaction) in combined.iter().enumerate() {
            assert_eq!(transaction.changes, vec![package_change(index)]);
            assert_eq!(transaction.transaction_type, TransactionType::Install);
            assert!(transaction.success);
            assert!(uuid::Uuid::parse_str(&transaction.id).is_ok());
        }
        let archive = std::fs::read_to_string(directory.path().join("history.json.archive.jsonl"))?;
        let archived: Vec<Transaction> = archive
            .lines()
            .map(serde_json::from_str)
            .collect::<serde_json::Result<_>>()?;
        assert_eq!(archived.len(), 101);
        assert_eq!(archived[0].changes[0].name, "pkg-0");
        Ok(())
    }

    #[test]
    fn archive_reads_deduplicate_identical_records_and_reject_conflicts() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let manager = HistoryManager::new_in(directory.path().join("history.json"))?;
        manager.add_transaction(
            TransactionType::Update,
            vec![PackageChange {
                architecture: None,
                name: "archived-package".into(),
                old_version: Some("1".into()),
                new_version: Some("2".into()),
                source: "core".into(),
            }],
            true,
        )?;
        let mut transaction = manager.load()?.remove(0);
        let record = serde_json::to_string(&transaction)?;
        fs::write(manager.archive_path(), format!("{record}\n{record}\n"))?;
        assert_eq!(manager.load()?.len(), 1);
        fs::remove_file(&manager.log_path)?;
        assert_eq!(
            manager.load()?.len(),
            1,
            "archive must remain readable without a live file"
        );
        assert_eq!(
            manager.rollback_referenced_versions(1)?,
            vec![("archived-package".into(), "1".into())]
        );
        transaction.success = false;
        manager.save(std::slice::from_ref(&transaction))?;
        assert!(
            manager
                .load()
                .expect_err("conflicting ID")
                .to_string()
                .contains("Conflicting")
        );
        manager.save(&[])?;
        let malformed = format!("{record}\n{{truncated");
        fs::write(manager.archive_path(), &malformed)?;
        assert!(manager.load().is_err());
        assert_eq!(fs::read_to_string(manager.archive_path())?, malformed);
        fs::remove_file(manager.archive_path())?;
        #[cfg(unix)]
        {
            let target = directory.path().join("valid-archive");
            fs::write(&target, &record)?;
            std::os::unix::fs::symlink(&target, manager.archive_path())?;
            assert!(manager.load().is_err(), "archive symlink must be refused");
            assert!(
                manager
                    .archive_drained(std::slice::from_ref(&transaction))
                    .is_err(),
                "archive writes must refuse symlinks too"
            );
            assert_eq!(fs::read_to_string(&target)?, record);
            fs::remove_file(manager.archive_path())?;
        }
        fs::create_dir(manager.archive_path())?;
        assert!(manager.load().is_err(), "archive directory must be refused");
        Ok(())
    }

    #[test]
    fn history_reads_report_corruption_without_moving_the_file() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("history.json");
        let original = b"[{\"id\":\"preserve-me\", not-valid-json]";
        fs::write(&path, original)?;
        let manager = HistoryManager::new_in(&path)?;

        for _ in 0..2 {
            let error = manager
                .load()
                .expect_err("corrupt history is not empty history");
            assert!(error.downcast_ref::<serde_json::Error>().is_some());
            assert_eq!(fs::read(&path)?, original);
            assert!(!fs::read_dir(directory.path())?.any(|entry| {
                entry.is_ok_and(|entry| entry.file_name().to_string_lossy().contains(".corrupt-"))
            }));
        }
        Ok(())
    }

    #[test]
    fn official_repository_names_are_restorable() {
        for source in ["official", "core", "extra", "apt", "pacman"] {
            let change = PackageChange {
                architecture: None,
                name: "example".to_string(),
                old_version: Some("1.0".to_string()),
                new_version: Some("2.0".to_string()),
                source: source.to_string(),
            };
            assert!(change.is_official_source(), "source {source}");
        }
        for source in ["aur", "AUR", "local"] {
            let change = PackageChange {
                architecture: None,
                name: "example".to_string(),
                old_version: Some("1.0".to_string()),
                new_version: Some("2.0".to_string()),
                source: source.to_string(),
            };
            assert!(!change.is_official_source(), "source {source}");
        }
    }

    #[test]
    #[serial_test::serial(history_ownership)]
    fn finish_operation_persists_failed_mutations_and_returns_the_operation_error() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let history_path = directory.path().join("history.json");
        let audit_path = directory.path().join("audit.jsonl");
        let manager = HistoryManager::new_in(history_path.clone())?;

        let error = manager
            .finish_operation_with_audit(
                TransactionType::Install,
                vec![PackageChange {
                    architecture: None,
                    name: "example".to_string(),
                    old_version: None,
                    new_version: Some("1.0".to_string()),
                    source: "official".to_string(),
                }],
                Err(anyhow::anyhow!("backend failed")),
                |op, targets, outcome| {
                    fs::write(
                        &audit_path,
                        format!("{op}:{}:{outcome}\n", targets.join(",")),
                    )
                    .expect("write audit fixture");
                    Ok(())
                },
            )
            .expect_err("operation failure must be returned");

        assert!(error.to_string().contains("backend failed"));
        assert!(history_path.starts_with(directory.path()));
        assert!(audit_path.starts_with(directory.path()));
        assert!(audit_path.exists());
        let history = manager.load()?;
        assert_eq!(history.len(), 1);
        assert!(!history[0].success);
        Ok(())
    }

    #[test]
    #[serial_test::serial(history_ownership)]
    fn elevated_child_skips_history_owned_by_its_parent() -> Result<()> {
        struct OwnershipReset;
        impl Drop for OwnershipReset {
            fn drop(&mut self) {
                crate::core::privilege::set_parent_owns_history(false);
            }
        }

        let _reset = OwnershipReset;
        crate::core::privilege::set_parent_owns_history(true);
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("history.json");
        let manager = HistoryManager::new_in(&path)?;

        manager.finish_operation(
            TransactionType::Remove,
            vec![PackageChange {
                architecture: None,
                name: "example".to_string(),
                old_version: Some("1.0".to_string()),
                new_version: None,
                source: "official".to_string(),
            }],
            Ok(()),
        )?;

        assert!(!path.exists(), "elevated child must not duplicate history");
        Ok(())
    }

    #[test]
    #[serial_test::serial(history_ownership)]
    fn history_io_errors_are_not_treated_as_corruption() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("history.json");
        fs::create_dir(&path)?;
        fs::write(path.join("retained"), b"retained")?;
        let manager = HistoryManager::new_in(&path)?;

        let read_error = manager
            .load()
            .expect_err("a directory is not a history file");
        assert!(read_error.downcast_ref::<std::io::Error>().is_some());
        let append_error = manager
            .finish_operation(TransactionType::Install, Vec::new(), Ok(()))
            .expect_err("I/O failure must not start fresh history");
        assert!(append_error.downcast_ref::<std::io::Error>().is_some());
        assert!(path.is_dir());
        assert_eq!(fs::read(path.join("retained"))?, b"retained");
        assert!(!fs::read_dir(directory.path())?.any(|entry| {
            entry.is_ok_and(|entry| entry.file_name().to_string_lossy().contains(".corrupt-"))
        }));
        Ok(())
    }

    #[test]
    #[serial_test::serial(history_ownership)]
    fn corrupt_history_no_longer_wedges_finish_operation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("history.json");
        fs::write(&path, "[not valid JSON")?;
        let manager = HistoryManager::new_in(&path)?;

        manager
            .finish_operation(
                TransactionType::Install,
                vec![PackageChange {
                    architecture: None,
                    name: "example".to_string(),
                    old_version: None,
                    new_version: Some("1.0".to_string()),
                    source: "official".to_string(),
                }],
                Ok(()),
            )
            .expect("a corrupt history file must not fail a successful operation");

        let history = manager.load()?;
        assert_eq!(history.len(), 1);
        assert!(history[0].success);
        let quarantined: Vec<_> = fs::read_dir(directory.path())?
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("history.json.corrupt-")
            })
            .collect();
        assert_eq!(quarantined.len(), 1);
        assert_eq!(
            fs::read_to_string(quarantined[0].path())?,
            "[not valid JSON"
        );
        Ok(())
    }

    #[test]
    fn concurrent_corrupt_loads_do_not_rename_a_fresh_history() -> Result<()> {
        use std::sync::{Arc, Barrier, mpsc};

        const WORKERS: usize = 8;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("history.json");
        fs::write(&path, "not valid JSON")?;
        let barrier = Arc::new(Barrier::new(WORKERS));
        let (written, persisted): (Vec<_>, Vec<_>) = (1..WORKERS).map(|_| mpsc::channel()).unzip();
        let mut workers = Vec::new();
        let manager = HistoryManager::new_in(&path)?;
        let writer_barrier = Arc::clone(&barrier);
        workers.push(std::thread::spawn(move || -> Result<()> {
            writer_barrier.wait();
            let result = manager.add_transaction(
                TransactionType::Install,
                vec![PackageChange {
                    architecture: None,
                    name: "example".to_string(),
                    old_version: None,
                    new_version: Some("1.0".to_string()),
                    source: "official".to_string(),
                }],
                true,
            );
            for reader in written {
                reader.send(())?;
            }
            result
        }));
        for persisted in persisted {
            let manager = HistoryManager::new_in(&path)?;
            let barrier = Arc::clone(&barrier);
            workers.push(std::thread::spawn(move || -> Result<()> {
                for phase in 0..3 {
                    if phase == 1 {
                        barrier.wait();
                    } else if phase == 2 {
                        persisted.recv_timeout(std::time::Duration::from_secs(5))?;
                    }
                    let result = manager.load();
                    if phase == 0 {
                        assert!(result.is_err(), "initial corrupt history must be reported");
                    } else if phase == 2 {
                        assert!(
                            result.is_ok(),
                            "fresh history must remain readable after the write"
                        );
                    }
                    match result {
                        Ok(history) => assert_eq!(history.len(), 1),
                        Err(error) => assert!(error.downcast_ref::<serde_json::Error>().is_some()),
                    }
                }
                Ok(())
            }));
        }
        for worker in workers {
            worker.join().expect("history worker panicked")?;
        }

        let history = HistoryManager::new_in(&path)?.load()?;
        assert_eq!(
            history.len(),
            1,
            "a concurrent load must not quarantine a freshly written history"
        );
        assert_eq!(history[0].changes[0].name, "example");
        Ok(())
    }

    #[test]
    fn concurrent_transactions_are_not_lost() -> Result<()> {
        use std::sync::{Arc, Barrier};

        const WRITERS: usize = 8;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("history.json");
        let barrier = Arc::new(Barrier::new(WRITERS));
        let mut writers = Vec::new();
        for index in 0..WRITERS {
            let path = path.clone();
            let barrier = Arc::clone(&barrier);
            writers.push(std::thread::spawn(move || -> Result<()> {
                let manager = HistoryManager::new_in(path)?;
                barrier.wait();
                manager.add_transaction(
                    TransactionType::Install,
                    vec![PackageChange {
                        architecture: None,
                        name: format!("package-{index}"),
                        old_version: None,
                        new_version: Some("1.0.0".to_string()),
                        source: "test".to_string(),
                    }],
                    true,
                )
            }));
        }
        for writer in writers {
            writer.join().expect("history writer panicked")?;
        }

        let history = HistoryManager::new_in(path)?.load()?;
        assert_eq!(history.len(), WRITERS);
        Ok(())
    }

    #[test]
    fn save_replaces_history_atomically_and_loads_it() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("history.json");
        let manager = HistoryManager::new_in(&path)?;
        let transaction = Transaction {
            id: "transaction-1".to_string(),
            timestamp: Timestamp::now(),
            transaction_type: TransactionType::Install,
            changes: vec![PackageChange {
                architecture: None,
                name: "example".to_string(),
                old_version: None,
                new_version: Some("1.0.0".to_string()),
                source: "official".to_string(),
            }],
            success: true,
        };

        manager.save(std::slice::from_ref(&transaction))?;
        let loaded = manager.load()?;

        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, transaction.id);
        assert_eq!(loaded[0].changes[0].name, "example");
        assert!(loaded[0].success);
        Ok(())
    }

    #[test]
    fn finish_operation_error_combinations_and_archive_edge_cases() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let log_path = directory.path().join("history.json");
        let manager = HistoryManager::new_in(&log_path)?;

        // Empty drained slice returns Ok(0) immediately.
        assert_eq!(manager.archive_drained(&[])?, 0);

        // Directory at archive marker path is ignored as non-regular file.
        std::fs::create_dir(manager.archive_marker_path())?;
        assert!(manager.read_archive_marker().is_none());

        // (Ok, Err(audit), Ok(history))
        let err = manager
            .finish_operation_with_audit(TransactionType::Install, vec![], Ok(()), |_, _, _| {
                Err(anyhow::anyhow!("audit down"))
            })
            .expect_err("audit failure must surface");
        assert!(err.to_string().contains("audit persistence failed"));

        // Make history path a directory so history persistence fails too.
        let bad_dir = directory.path().join("bad-history");
        std::fs::create_dir(&bad_dir)?;
        let bad_manager = HistoryManager::new_in(&bad_dir)?;

        // (Ok, Err(audit), Err(history))
        let err = bad_manager
            .finish_operation_with_audit(TransactionType::Install, vec![], Ok(()), |_, _, _| {
                Err(anyhow::anyhow!("audit down"))
            })
            .expect_err("both audit and history failure");
        assert!(err.to_string().contains("history persistence failed"));

        // (Err(op), Err(audit), Err(history))
        let err = bad_manager
            .finish_operation_with_audit(
                TransactionType::Install,
                vec![],
                Err(anyhow::anyhow!("op failed")),
                |_, _, _| Err(anyhow::anyhow!("audit down")),
            )
            .expect_err("all three failures");
        assert!(err.to_string().contains("Package operation failed"));
        Ok(())
    }

    #[test]
    fn read_bounded_history_file_enforces_size_limit_and_utf8() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ok_path = dir.path().join("ok.json");
        std::fs::write(&ok_path, "[]")?;
        let mut ok_file = fs::File::open(&ok_path)?;
        assert_eq!(read_bounded_history_file(&mut ok_file, 16, &ok_path)?, "[]");

        let big_path = dir.path().join("big.json");
        std::fs::write(&big_path, "x".repeat(32))?;
        let mut big_file = fs::File::open(&big_path)?;
        let err = read_bounded_history_file(&mut big_file, 16, &big_path)
            .expect_err("oversized history file must be rejected");
        assert!(err.to_string().contains("exceeds 16 bytes"));

        let bad_utf8_path = dir.path().join("bad.json");
        std::fs::write(&bad_utf8_path, [0xff, 0xfe])?;
        let mut bad_utf8_file = fs::File::open(&bad_utf8_path)?;
        let err = read_bounded_history_file(&mut bad_utf8_file, 16, &bad_utf8_path)
            .expect_err("invalid UTF-8 history file must fail");
        assert!(err.to_string().contains("Failed to read history file"));
        Ok(())
    }

    #[test]
    fn history_lock_rejects_non_regular_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let manager = HistoryManager::new_in(dir.path().join("history.json"))?;
        fs::create_dir(manager.lock_path())?;
        let error = manager
            .load()
            .expect_err("directory at history lock path must be refused");
        let message = format!("{error:#}");
        assert!(
            message.contains("Is a directory") || message.contains("regular file"),
            "{message}"
        );
        Ok(())
    }

    #[test]
    fn check_archive_limit_enforces_cap() -> Result<()> {
        let path = Path::new("/tmp/history.archive.jsonl");
        check_archive_limit(MAX_HISTORY_ARCHIVE_BYTES, "History archive", path)?;
        let err = check_archive_limit(MAX_HISTORY_ARCHIVE_BYTES + 1, "History archive tail", path)
            .expect_err("oversized archive must fail");
        assert!(
            err.to_string().contains("History archive tail exceeds"),
            "{err:#}"
        );
        Ok(())
    }
}
