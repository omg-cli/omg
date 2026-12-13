//! A blocking worker owns every mutation from first unpack through finalization.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use super::archive::unpack_deb_standalone;
use super::extract::PartialExtractionError;
use super::rollback::remove_file_if_present;
use super::{Transaction, TransactionGuards, TransactionState};

/// Bound the queue of completed downloads waiting for extraction.
pub(super) const MAX_QUEUED_PACKAGES: usize = 16;

type Downloads = Vec<Result<(usize, PathBuf)>>;

impl Transaction {
    /// Dropping the download future closes both channels. The worker still
    /// owns the workspace, rollback manifest, locks and journal. Only an
    /// explicit download summary authorizes it to proceed to configuration.
    pub(super) async fn install_on_worker<F>(
        &mut self,
        mut guards: TransactionGuards,
        root: PathBuf,
        download: impl FnOnce(mpsc::Sender<(PathBuf, String)>) -> F,
    ) -> Result<()>
    where
        F: Future<Output = Downloads>,
    {
        let (tx, rx) = mpsc::channel(MAX_QUEUED_PACKAGES);
        let (finish, summary) = oneshot::channel();
        let cancelled = CancellationToken::new();
        let cancel_on_drop = cancelled.clone().drop_guard();
        let (handoff, start) = oneshot::channel::<Self>();
        let (completed, result) = oneshot::channel();

        // A blocking receive on Tokio's pool can starve the async producer's
        // own tokio::fs operations when the pool has only one thread. Keep
        // this long-lived consumer independent of that pool. The process
        // mutex bounds the number of simultaneous installation workers.
        std::thread::Builder::new()
            .name("omg-debian-install".to_owned())
            .spawn(move || {
                let Ok(mut transaction) = start.blocking_recv() else {
                    return;
                };
                transaction.state = TransactionState::Downloading;
                let result = catch_unwind(AssertUnwindSafe(|| {
                    transaction.unpack_and_configure(&root, rx, summary, &cancelled)
                }));
                let outcome = match result {
                    Ok(Ok(())) => {
                        // Commit under the same guards as configuration. The
                        // plan remains available for reporting, but no path
                        // or status snapshot belongs to rollback afterwards.
                        transaction.installed_files.clear();
                        transaction.installed_files_by_package.clear();
                        transaction.backups.clear();
                        transaction.state = TransactionState::Completed;
                        Ok(())
                    }
                    failure => {
                        let panicked = failure.is_err();
                        let error = match failure {
                            Ok(Err(error)) => error,
                            _ => anyhow::anyhow!("package installation worker panicked"),
                        };
                        let rollback = catch_unwind(AssertUnwindSafe(|| transaction.rollback()));
                        // An unpack panic can interrupt collection of a package's
                        // manifest. Even a clean rollback of known paths is then
                        // insufficient evidence to clear the recovery marker.
                        if panicked || !matches!(rollback, Ok(Ok(()))) {
                            guards.preserve_recovery(&mut transaction);
                        }
                        match rollback {
                            Ok(Ok(())) => Err(error),
                            Ok(Err(failure)) => {
                                Err(error.context(format!("rollback also failed: {failure:#}")))
                            }
                            Err(_) => Err(error.context("package installation rollback panicked")),
                        }
                    }
                };
                drop(guards);
                let _ = completed.send((transaction, outcome));
            })
            .context("Failed to start package installation worker")?;

        // Do not move the workspace until the thread has started. While the
        // caller awaits it, leave a non-reusable copy of the requested plan
        // in place in case the borrowed future is dropped.
        let plan = Self {
            state: TransactionState::InFlight,
            to_install: self.to_install.clone(),
            to_upgrade: self.to_upgrade.clone(),
            to_remove: self.to_remove.clone(),
            ..Self::new()
        };
        if let Err(transaction) = handoff.send(std::mem::replace(self, plan)) {
            *self = transaction;
            anyhow::bail!("Package installation worker exited before receiving transaction");
        }

        let results = download(tx).await;
        // No await between disarming and handing off the summary. A normal
        // send must allow the worker to drain every queued package.
        cancel_on_drop.disarm();
        // A closed receiver means the worker has already failed. Return its
        // original error below, along with the transaction and any retries.
        let _ = finish.send(results);
        let (transaction, outcome) = result
            .await
            .context("package installation worker exited without returning transaction")?;
        *self = transaction;
        outcome
    }

    fn unpack_and_configure(
        &mut self,
        root: &Path,
        mut packages: mpsc::Receiver<(PathBuf, String)>,
        summary: oneshot::Receiver<Downloads>,
        cancelled: &CancellationToken,
    ) -> Result<()> {
        let temp_dir = self.transaction_temp_dir()?;
        let mut unpack_errors = Vec::new();
        while let Some((deb_path, name)) = packages.blocking_recv() {
            anyhow::ensure!(!cancelled.is_cancelled(), "package download cancelled");
            match unpack_deb_standalone(&deb_path, &name, &temp_dir, root) {
                Ok(files) => {
                    self.installed_files
                        .extend(files.rollback_paths.iter().cloned());
                    let mut package_files = files.rollback_paths;
                    package_files.extend(files.existing_directories);
                    self.installed_files_by_package
                        .insert(name.clone(), package_files);
                }
                Err(error) => {
                    if let Some(partial) = error.downcast_ref::<PartialExtractionError>() {
                        self.installed_files
                            .extend(partial.installed_files.iter().cloned());
                    }
                    unpack_errors.push(format!("  - {name}: {error}"));
                }
            }
            if let Err(error) = remove_file_if_present(&deb_path) {
                unpack_errors.push(format!("  - {name}: {error}"));
            }
        }
        let results = summary
            .blocking_recv()
            .context("package download cancelled")?;
        let mut downloaded_paths = HashMap::new();
        let mut download_errors = Vec::new();
        for result in results {
            match result {
                Ok((idx, path)) => {
                    downloaded_paths.insert(idx, path);
                }
                Err(error) => download_errors.push(format!("  - {error}")),
            }
        }
        anyhow::ensure!(
            download_errors.is_empty(),
            "Failed to download {} packages:\n{}",
            download_errors.len(),
            download_errors.join("\n")
        );
        anyhow::ensure!(
            unpack_errors.is_empty(),
            "Failed to unpack {} packages:\n{}",
            unpack_errors.len(),
            unpack_errors.join("\n")
        );
        for (idx, action) in self
            .to_install
            .iter_mut()
            .chain(&mut self.to_upgrade)
            .enumerate()
        {
            if let Some(path) = downloaded_paths.remove(&idx) {
                action.deb_path = Some(path);
            }
        }
        self.state = TransactionState::Configuring;
        self.configure_packages(root)
    }
}
