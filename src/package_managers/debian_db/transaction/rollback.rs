//! Unwind installed paths in reverse order and restore the status backup.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

use super::{Transaction, TransactionState};

/// A rollback path is safe to unlink only if this transaction created it.
/// Claim the name at publication time, including when it is a dangling link.
pub(super) fn publish_new_file(temporary: tempfile::NamedTempFile, path: &Path) -> Result<()> {
    temporary
        .persist_noclobber(path)
        .map_err(|error| error.error)
        .with_context(|| {
            format!(
                "Failed to install {} without replacing existing data",
                path.display()
            )
        })?;
    Ok(())
}

impl Transaction {
    /// Rollback the transaction
    ///
    /// Removes files/directories installed by this transaction and restores
    /// the pre-transaction dpkg status database. Removal problems are
    /// collected: rollback always attempts the integrity-critical status
    /// restore before reporting a combined failure, instead of aborting on
    /// the first stuck path and leaving the package database permanently
    /// inconsistent. Only newly created paths belong in `installed_files`.
    pub fn rollback(&mut self) -> Result<()> {
        anyhow::ensure!(
            !matches!(
                self.state,
                TransactionState::InFlight | TransactionState::Completed
            ),
            "Cannot roll back a transaction in state {:?}",
            self.state
        );
        tracing::warn!(
            "Rolling back transaction ({} files installed)",
            self.installed_files.len()
        );

        // Reverse order: children were recorded after their parent
        // directories, so unwinding backwards removes files first and then
        // the (now empty) directories created for them.
        // Retire each successful claim immediately. A subsequent rollback
        // must never unlink someone else's file recreated at the same path.
        self.installed_files_by_package.clear();
        let mut first_removal_error = None;
        self.installed_files.reverse();
        self.installed_files.retain(|file| {
            let Err(error) = remove_file_if_present(file) else {
                return false;
            };
            tracing::error!("Rollback could not remove {}: {error:#}", file.display());
            first_removal_error.get_or_insert(error);
            true
        });
        self.installed_files.reverse();

        // Always attempt the status restore, including after removal errors.
        let mut first_restore_error = None;
        self.backups.retain(|original, backup| {
            let Err(error) = restore_backup(backup, original) else {
                return false;
            };
            tracing::error!(
                "Rollback could not restore {} from {}: {error:#}",
                original.display(),
                backup.display()
            );
            first_restore_error.get_or_insert(error);
            true
        });

        if self.installed_files.is_empty() && self.backups.is_empty() {
            self.state = TransactionState::RolledBack;
            tracing::info!("Transaction rolled back successfully");
            return Ok(());
        }

        anyhow::bail!(
            "Rollback incomplete: {} installed path(s) could not be removed, \
             {} backup(s) could not be restored; system may need manual repair. \
             First removal failure: {}; first restore failure: {}",
            self.installed_files.len(),
            self.backups.len(),
            first_removal_error.map_or_else(String::new, |error| error.to_string()),
            first_restore_error.map_or_else(String::new, |error| error.to_string()),
        )
    }
}

pub(super) fn remove_file_if_present(path: &Path) -> Result<()> {
    // Rollback walks `installed_files` in reverse so children are removed
    // before the directories created for them. A directory that still has
    // content pre-dates this transaction and must not be deleted; surfacing
    // that as an error keeps rollback honest instead of destroying foreign
    // files.
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir(path)
            .with_context(|| format!("Failed to remove directory {}", path.display())),
        Ok(_) => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => {
                Err(error).with_context(|| format!("Failed to remove {}", path.display()))
            }
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("Failed to inspect {} for removal", path.display()))
        }
    }
}

pub(super) fn restore_backup(backup: &Path, original: &Path) -> Result<()> {
    let contents = fs::read(backup).with_context(|| {
        format!(
            "Failed to restore backup {} -> {}",
            backup.display(),
            original.display()
        )
    })?;
    crate::core::safe_ops::atomic_write_file_sync(original, &contents).with_context(|| {
        format!(
            "Failed to restore backup {} -> {}",
            backup.display(),
            original.display()
        )
    })
}
