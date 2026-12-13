//! Interprocess dpkg locks and the on-disk transaction journal.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

use anyhow::{Context, Result};
use tokio::sync::{Mutex, OwnedMutexGuard};
use tokio_util::sync::CancellationToken;

use super::{Transaction, ensure_no_pending_dpkg_updates_at};

const DPKG_DIR: &str = "/var/lib/dpkg";
/// Journal of an in-flight omg dpkg transaction. If this file exists at
/// transaction start, an earlier run was killed mid-mutation (flock is
/// released on kill but unpacked files and dpkg state may be torn), so the
/// next transaction refuses to proceed until the operator completes dpkg
/// recovery and removes the file.
pub(super) const JOURNAL_NAME: &str = "omg-transaction-journal.json";

static DPKG_TRANSACTION_LOCK: LazyLock<Arc<Mutex<()>>> = LazyLock::new(|| Arc::new(Mutex::new(())));

/// Fields drop in order. POSIX record locks are process-wide, so the
/// in-process mutex must cover even opening and closing the lock files.
pub(super) struct TransactionGuards {
    journal: DpkgTransactionJournalGuard,
    _dpkg_locks: DpkgLockGuard,
    _process_lock: OwnedMutexGuard<()>,
}

impl TransactionGuards {
    pub(super) async fn acquire(action: &'static str, packages: Vec<String>) -> Result<Self> {
        Self::acquire_at(
            Arc::clone(&DPKG_TRANSACTION_LOCK),
            PathBuf::from(DPKG_DIR),
            action,
            packages,
        )
        .await
    }

    pub(super) async fn acquire_at(
        mutex: Arc<Mutex<()>>,
        directory: PathBuf,
        action: &'static str,
        packages: Vec<String>,
    ) -> Result<Self> {
        let owner = mutex.lock_owned().await;
        let cancelled = CancellationToken::new();
        let _cancel_on_drop = cancelled.clone().drop_guard();
        tokio::task::spawn_blocking(move || {
            let process_lock = owner;
            let dpkg_locks = acquire_dpkg_locks_at(
                &directory.join("lock-frontend"),
                &directory.join("lock"),
                &cancelled,
            )?;
            ensure_no_pending_dpkg_updates_at(&directory.join("updates"))?;
            anyhow::ensure!(!cancelled.is_cancelled(), "dpkg lock acquisition cancelled");
            let journal = DpkgTransactionJournalGuard::acquire_at(
                &directory.join(JOURNAL_NAME),
                action,
                &packages,
            )?;
            Ok(Self {
                journal,
                _dpkg_locks: dpkg_locks,
                _process_lock: process_lock,
            })
        })
        .await
        .context("dpkg lock and journal worker failed")?
    }

    /// Removal has no rollback. After the first possible mutation, only a
    /// successful return from the whole worker can clear the journal.
    pub(super) fn run_removal(
        mut self,
        worker: impl FnOnce(&mut dyn FnMut()) -> Result<()>,
    ) -> Result<()> {
        worker(&mut || self.journal.keep = true)?;
        self.journal.keep = false;
        Ok(())
    }

    /// On incomplete rollback the async waiter might already be gone. Keep
    /// the backup directory and the original marker even if updating it fails.
    pub(super) fn preserve_recovery(&mut self, transaction: &mut Transaction) {
        self.journal.keep = true;
        if let Some(workspace) = &mut transaction.temp_dir {
            workspace.disable_cleanup(true);
        }
        let record = || -> Result<()> {
            let mut journal: serde_json::Value =
                serde_json::from_slice(&fs::read(&self.journal.path)?)?;
            journal["remaining_paths"] = serde_json::to_value(&transaction.installed_files)?;
            journal["remaining_backups"] = serde_json::to_value(&transaction.backups)?;
            crate::core::safe_ops::atomic_write_file_sync(
                &self.journal.path,
                serde_json::to_vec(&journal)?,
            )?;
            Ok(())
        };
        if let Err(error) = record() {
            tracing::error!(
                %error, remaining_paths = ?transaction.installed_files,
                remaining_backups = ?transaction.backups,
                "Failed to extend interrupted transaction journal"
            );
        }
    }
}

pub(super) struct DpkgLockGuard {
    frontend: File,
    database: File,
}

impl Drop for DpkgLockGuard {
    fn drop(&mut self) {
        for file in [&self.database, &self.frontend] {
            let unlock = nix::libc::flock {
                l_type: nix::libc::F_UNLCK as _,
                l_whence: nix::libc::SEEK_SET as _,
                l_start: 0,
                l_len: 0,
                l_pid: 0,
            };
            if let Err(error) = nix::fcntl::fcntl(file, nix::fcntl::FcntlArg::F_SETLK(&unlock)) {
                tracing::warn!("Failed to release dpkg transaction lock: {error}");
            }
        }
    }
}

pub(super) fn acquire_dpkg_locks_at(
    frontend_path: &Path,
    database_path: &Path,
    cancelled: &CancellationToken,
) -> Result<DpkgLockGuard> {
    let acquire = |path: &Path| -> Result<File> {
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)
            .with_context(|| format!("Failed to open dpkg lock {}", path.display()))?;
        let lock = nix::libc::flock {
            l_type: nix::libc::F_WRLCK as _,
            l_whence: nix::libc::SEEK_SET as _,
            l_start: 0,
            l_len: 0,
            l_pid: 0,
        };
        // F_SETLKW cannot observe cancellation. Retry only contention, with
        // a bounded delay so a detached waiter never holds the mutex forever.
        loop {
            anyhow::ensure!(!cancelled.is_cancelled(), "dpkg lock acquisition cancelled");
            match nix::fcntl::fcntl(&file, nix::fcntl::FcntlArg::F_SETLK(&lock)) {
                Ok(_) => return Ok(file),
                Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EACCES) => {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("Failed to acquire dpkg lock {}", path.display())
                    });
                }
            }
        }
    };

    let frontend = acquire(frontend_path)?;
    let database = acquire(database_path)?;
    Ok(DpkgLockGuard { frontend, database })
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct TransactionJournal {
    started_at_unix: u64,
    pid: u32,
    action: String,
    packages: Vec<String>,
}

fn write_transaction_journal_at(path: &Path, action: &str, packages: &[String]) -> Result<()> {
    let journal = TransactionJournal {
        started_at_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs()),
        pid: std::process::id(),
        action: action.to_string(),
        packages: packages.to_vec(),
    };
    crate::core::safe_ops::atomic_write_file_sync(
        path,
        serde_json::to_vec(&journal).context("Failed to serialize dpkg transaction journal")?,
    )?;
    Ok(())
}

/// `Some(remediation_message)` when a previous transaction marker exists
/// (including a corrupt one — never proceed on unknown state).
pub(super) fn stale_transaction_journal(path: &Path) -> Result<Option<String>> {
    // Only a missing marker means a clean start. Preserve unreadable or
    // malformed evidence of an interrupted transaction for recovery.
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to inspect dpkg transaction journal {}",
                    path.display()
                )
            });
        }
        Ok(metadata) => anyhow::ensure!(
            metadata.is_file(),
            "Expected a regular dpkg transaction journal at {}",
            path.display()
        ),
    }
    let content = fs::read(path)
        .with_context(|| format!("Failed to read dpkg transaction journal {}", path.display()))?;
    let parsed: Option<TransactionJournal> = serde_json::from_slice(&content)
        .map_err(|error| {
            tracing::warn!(
                error = %error,
                "Corrupt dpkg transaction journal; treating as interrupted"
            );
        })
        .ok();
    let summary = match parsed {
        Some(journal) => format!(
            "{} of {} package(s), started pid {} at unix epoch {}",
            journal.action,
            journal.packages.len(),
            journal.pid,
            journal.started_at_unix
        ),
        None => "unreadable transaction marker".to_string(),
    };
    Ok(Some(format!(
        "An earlier omg dpkg transaction was interrupted mid-run ({summary}). \n\
         Package state may be inconsistent. Complete dpkg recovery first, e.g.:\n\
             sudo dpkg --configure -a\n\
         then remove {} to allow new omg transactions.",
        path.display()
    )))
}

/// Retain evidence after an incomplete rollback, a panic or process death.
#[derive(Debug)]
pub(super) struct DpkgTransactionJournalGuard {
    path: PathBuf,
    keep: bool,
}

impl DpkgTransactionJournalGuard {
    pub(super) fn acquire_at(path: &Path, action: &str, packages: &[String]) -> Result<Self> {
        if let Some(remediation) = stale_transaction_journal(path)? {
            anyhow::bail!("{remediation}");
        }
        write_transaction_journal_at(path, action, packages)?;
        Ok(Self {
            path: path.to_path_buf(),
            keep: false,
        })
    }
}

impl Drop for DpkgTransactionJournalGuard {
    fn drop(&mut self) {
        if self.keep || std::thread::panicking() {
            return;
        }
        if let Err(error) = fs::remove_file(&self.path) {
            tracing::warn!(
                error = %error,
                journal = %self.path.display(),
                "Failed to clear dpkg transaction journal"
            );
        }
    }
}
