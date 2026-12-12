//! Pure Rust Transaction Engine for Debian/Ubuntu
//!
//! Handles package installation, removal, and upgrades using pure Rust:
//! - .deb archive extraction (ar + tar.xz/tar.gz)
//! - dpkg database updates (atomic rewrite; pre-transaction backup)
//! - Pre/post-install script execution
//! - Rollback of newly installed files, directories, and dpkg status
//!
//! Only dpkg status has a rollback snapshot. Payloads and dpkg info files
//! must be newly created, so upgrades requiring replacement are refused.
//! Rollback cannot undo arbitrary maintainer script side effects.

#![cfg(any(feature = "debian", feature = "debian-pure"))]

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tempfile::TempDir;

use super::resolver::ResolutionResult;
use guards::TransactionGuards;

mod archive;
mod configure;
mod extract;
mod guards;
mod info;
mod install;
mod pipeline;
mod removal;
mod removal_plan;
mod rollback;
mod scripts;
mod status;

#[cfg(test)]
mod tests;

/// Transaction state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionState {
    /// Transaction created but not started
    Pending,
    /// A worker owns the live transaction. If its waiter was cancelled,
    /// the retained plan has no authoritative outcome and cannot be reused.
    InFlight,
    /// Downloading packages
    Downloading,
    /// Configuring packages
    Configuring,
    /// Transaction completed successfully
    Completed,
    /// Transaction failed and rolled back
    RolledBack,
}

pub(super) fn ensure_no_pending_dpkg_updates_at(updates_path: &Path) -> Result<()> {
    let entries = match fs::read_dir(updates_path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to inspect pending dpkg updates in {}",
                    updates_path.display()
                )
            });
        }
    };

    let pending = entries.into_iter().next().transpose().with_context(|| {
        format!(
            "Failed to inspect pending dpkg updates in {}",
            updates_path.display()
        )
    })?;
    if let Some(entry) = pending {
        anyhow::bail!(
            "Pending dpkg database update {}. Wait for dpkg to finish. If interrupted, review the package state before using 'sudo dpkg --configure -a'.",
            entry.path().display()
        );
    }
    Ok(())
}

/// Transaction workspace for privileged runs. Anchored beneath dpkg's own
/// root-owned state directory because `$TMPDIR` is caller-controlled: an
/// attacker-writable parent (preserved through sudo) lets its owner unlink
/// or swap the workspace between steps, and the workspace holds predictable
/// package and rollback filenames while running as root. Non-root callers
/// keep the default honored-TMPDIR behavior (no privilege to abuse).
fn create_transaction_workspace() -> Result<TempDir> {
    if !crate::core::privilege::is_root() {
        return TempDir::new().context("Failed to create transaction temp directory");
    }
    let anchored = Path::new("/var/lib/dpkg/omg-tmp");
    fs::create_dir_all(anchored).with_context(|| {
        format!(
            "Failed to create privileged transaction temp directory {}",
            anchored.display()
        )
    })?;
    fs::set_permissions(anchored, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("Failed to restrict permissions on {}", anchored.display()))?;
    tempfile::Builder::new()
        .prefix("omg-txn-")
        .tempdir_in(anchored)
        .context("Failed to create anchored transaction temp directory")
}

/// A package transaction
pub struct Transaction {
    /// Current state
    pub state: TransactionState,
    /// Packages to install
    pub to_install: Vec<PackageAction>,
    /// Packages to remove
    pub to_remove: Vec<PackageAction>,
    /// Packages to upgrade
    pub to_upgrade: Vec<PackageAction>,
    /// Temporary directory for downloads
    temp_dir: Option<TempDir>,
    /// Backup of files for rollback
    backups: HashMap<PathBuf, PathBuf>,
    /// Files installed by this transaction
    installed_files: Vec<PathBuf>,
    /// Extracted paths grouped by package for dpkg `.list` manifests.
    installed_files_by_package: HashMap<String, Vec<PathBuf>>,
}

impl Default for Transaction {
    fn default() -> Self {
        Self::new()
    }
}

/// Action to perform on a package
#[derive(Debug, Clone)]
pub struct PackageAction {
    /// Package name
    pub name: String,
    /// Version
    pub version: String,
    /// Local .deb file path (after download)
    pub deb_path: Option<PathBuf>,
    /// Download URL
    pub url: Option<String>,
    /// Size in bytes
    pub size: u64,
    /// SHA256 hash (if known from repository metadata)
    pub sha256: Option<String>,
}

impl Transaction {
    /// Create a new transaction from a resolution result.
    #[must_use]
    pub fn from_resolution(result: ResolutionResult) -> Self {
        let to_install: Vec<PackageAction> = result
            .to_install
            .into_iter()
            .map(|name| PackageAction {
                name,
                version: String::new(),
                deb_path: None,
                url: None,
                size: 0,
                sha256: None,
            })
            .collect();

        let to_upgrade: Vec<PackageAction> = result
            .to_upgrade
            .into_iter()
            .map(|(name, _old, new)| PackageAction {
                name,
                version: new,
                deb_path: None,
                url: None,
                size: 0,
                sha256: None,
            })
            .collect();

        let to_remove: Vec<PackageAction> = result
            .to_remove
            .into_iter()
            .map(|name| PackageAction {
                name,
                version: String::new(),
                deb_path: None,
                url: None,
                size: 0,
                sha256: None,
            })
            .collect();

        Self {
            state: TransactionState::Pending,
            to_install,
            to_remove,
            to_upgrade,
            temp_dir: None,
            backups: HashMap::new(),
            installed_files: Vec::new(),
            installed_files_by_package: HashMap::new(),
        }
    }

    /// Create an empty transaction.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: TransactionState::Pending,
            to_install: Vec::new(),
            to_remove: Vec::new(),
            to_upgrade: Vec::new(),
            temp_dir: None,
            backups: HashMap::new(),
            installed_files: Vec::new(),
            installed_files_by_package: HashMap::new(),
        }
    }

    /// Return the private transaction workspace after `execute` initializes it.
    ///
    /// Transaction steps must never fall back to a shared directory: they may
    /// write predictable package and rollback filenames while running as root.
    fn transaction_temp_dir(&self) -> Result<PathBuf> {
        self.temp_dir
            .as_ref()
            .map(|temp_dir| temp_dir.path().to_path_buf())
            .context("Transaction temporary directory is not initialized")
    }

    /// Add a package to remove
    pub fn add_remove(&mut self, name: String) {
        self.to_remove.push(PackageAction {
            name,
            version: String::new(),
            deb_path: None,
            url: None,
            size: 0,
            sha256: None,
        });
    }

    fn validate_action_identifiers(&self) -> Result<()> {
        anyhow::ensure!(
            matches!(
                self.state,
                TransactionState::Pending | TransactionState::RolledBack
            ),
            "Cannot start another transaction from a plan in state {:?}",
            self.state
        );
        for action in self
            .to_install
            .iter()
            .chain(&self.to_upgrade)
            .chain(&self.to_remove)
        {
            crate::core::security::validate_package_name(&action.name)
                .with_context(|| format!("Invalid Debian package name: {:?}", action.name))?;
            anyhow::ensure!(
                !action.name.contains(['/', '\\']),
                "Invalid Debian package name contains a path separator: {:?}",
                action.name
            );
            if !action.version.is_empty() {
                crate::core::security::validate_version(&action.version).with_context(|| {
                    format!(
                        "Invalid Debian package version for {}: {:?}",
                        action.name, action.version
                    )
                })?;
            }
        }
        Ok(())
    }

    /// Execute the transaction with pipelined download+unpack
    ///
    /// OPTIMIZATION: Downloads and unpacks run concurrently. As soon as a package
    /// finishes downloading, it's queued for unpacking while other packages continue
    /// downloading. This overlaps I/O-bound (download) and CPU-bound (decompress) work.
    pub async fn execute(&mut self) -> Result<()> {
        anyhow::ensure!(
            cfg!(test),
            "Pure Debian mutations are disabled until repository authority is verified; use the native APT backend"
        );
        self.validate_action_identifiers()?;
        // Acquire both lock files and journal before the first mutation.
        let package_names: Vec<String> = self
            .to_install
            .iter()
            .chain(self.to_upgrade.iter())
            .map(|action| action.name.clone())
            .collect();
        let guards = TransactionGuards::acquire("install-upgrade", package_names).await?;
        tracing::info!(
            "Starting pipelined transaction with {} packages",
            self.package_count()
        );

        // Create temp directory
        self.temp_dir = Some(create_transaction_workspace()?);

        self.download_and_unpack_pipelined(guards).await?;

        tracing::info!("Transaction completed successfully");
        Ok(())
    }

    /// Get the total download size.
    ///
    /// Exposed for transaction reporting and integration verification.
    pub fn total_download_size(&self) -> u64 {
        self.to_install.iter().map(|a| a.size).sum::<u64>()
            + self.to_upgrade.iter().map(|a| a.size).sum::<u64>()
    }

    /// Get the number of packages to process
    pub fn package_count(&self) -> usize {
        self.to_install.len() + self.to_upgrade.len() + self.to_remove.len()
    }
}

/// Render a transaction plan without applying it.
///
/// This is also the public integration and benchmark seam.
pub fn dry_run(result: &ResolutionResult) -> String {
    let mut output = String::new();

    if !result.to_install.is_empty() {
        output.push_str("The following NEW packages will be installed:\n  ");
        output.push_str(&result.to_install.join(" "));
        output.push('\n');
    }

    if !result.to_upgrade.is_empty() {
        output.push_str("The following packages will be upgraded:\n  ");
        let names: Vec<_> = result
            .to_upgrade
            .iter()
            .map(|(n, _, _)| n.as_str())
            .collect();
        output.push_str(&names.join(" "));
        output.push('\n');
    }

    if !result.to_remove.is_empty() {
        output.push_str("The following packages will be REMOVED:\n  ");
        output.push_str(&result.to_remove.join(" "));
        output.push('\n');
    }

    use std::fmt::Write;
    let _ = write!(
        output,
        "\n{} to upgrade, {} newly installed, {} to remove.\n",
        result.to_upgrade.len(),
        result.to_install.len(),
        result.to_remove.len()
    );

    let _ = writeln!(
        output,
        "Need to download {} bytes of archives.",
        result.download_size
    );

    let _ = writeln!(
        output,
        "After this operation, {} bytes of additional disk space will be used.",
        result.installed_size
    );

    output
}
