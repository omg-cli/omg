//! Pure Rust Transaction Planning and dpkg Preflight for Debian/Ubuntu
//!
//! Production builds expose transaction planning types (`Transaction`,
//! `PackageAction`, `TransactionState`), `dry_run` plan rendering, and
//! hardened pending-update preflight (`ensure_no_pending_dpkg_updates_at`).

#![cfg(any(feature = "debian", feature = "debian-pure"))]

#[cfg(any(test, not(unix)))]
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::resolver::ResolutionResult;

/// Transaction state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionState {
    /// Transaction created but not started
    Pending,
    /// Downloading packages
    Downloading,
    /// Configuring packages
    Configuring,
    /// Transaction completed successfully
    Completed,
    /// Transaction failed and rolled back
    RolledBack,
}

/// Reject any pending dpkg update journal fragments under `updates_path`.
///
/// Per `dpkg(1)`, numbered files under `/var/lib/dpkg/updates` record
/// uncommitted dpkg database transactions that `dpkg` replays before updating
/// `/var/lib/dpkg/status`. On Unix, `updates_path` is opened with
/// `O_NOFOLLOW | O_DIRECTORY | O_NONBLOCK | O_CLOEXEC` (`openat(2)`) and
/// iterated directly from that file descriptor so a symlinked (including
/// dangling) or non-directory `updates` path fails closed (`ELOOP` / `ENOTDIR`)
/// without a TOCTOU reopen by path.
pub(super) fn ensure_no_pending_dpkg_updates_at(updates_path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        use rustix::fs::{CWD, Dir, Mode, OFlags, openat};
        use rustix::io::Errno;

        let dir_fd = match openat(
            CWD,
            updates_path,
            OFlags::RDONLY
                | OFlags::DIRECTORY
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(()),
            Err(error) => {
                return Err(std::io::Error::from(error)).with_context(|| {
                    format!(
                        "Failed to inspect pending dpkg updates in {}",
                        updates_path.display()
                    )
                });
            }
        };

        let dir = Dir::read_from(&dir_fd)
            .map_err(std::io::Error::from)
            .with_context(|| {
                format!(
                    "Failed to inspect pending dpkg updates in {}",
                    updates_path.display()
                )
            })?;

        for entry in dir {
            let entry = entry.map_err(std::io::Error::from).with_context(|| {
                format!(
                    "Failed to inspect pending dpkg updates in {}",
                    updates_path.display()
                )
            })?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            let pending_path = updates_path.join(OsStr::from_bytes(name));
            anyhow::bail!(
                "Pending dpkg database update {}. Wait for dpkg to finish. If interrupted, review the package state before using 'sudo dpkg --configure -a'.",
                pending_path.display()
            );
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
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
        }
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

    /// Get the total download size.
    ///
    /// Reports at most `u64::MAX` bytes.
    pub fn total_download_size(&self) -> u64 {
        self.to_install
            .iter()
            .chain(&self.to_upgrade)
            .fold(0_u64, |total, action| total.saturating_add(action.size))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_dpkg_update_fragments_block_transactions() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(directory.path().join("0000"), b"Package: pending\n")
            .expect("pending update fragment");

        let error = ensure_no_pending_dpkg_updates_at(directory.path())
            .expect_err("pending dpkg updates must block a transaction");
        assert!(error.to_string().contains("dpkg --configure -a"));
    }

    #[test]
    fn empty_or_missing_dpkg_updates_directories_are_clean() {
        let directory = tempfile::tempdir().expect("temp dir");
        ensure_no_pending_dpkg_updates_at(directory.path()).expect("empty updates directory");
        ensure_no_pending_dpkg_updates_at(&directory.path().join("missing"))
            .expect("missing updates directory");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_dpkg_updates_directory_fails_closed() {
        let directory = tempfile::tempdir().expect("temp dir");
        let real_updates = directory.path().join("real-updates");
        fs::create_dir(&real_updates).expect("real updates dir");

        let symlink_updates = directory.path().join("updates");
        std::os::unix::fs::symlink(&real_updates, &symlink_updates).expect("symlinked updates dir");
        let error = ensure_no_pending_dpkg_updates_at(&symlink_updates)
            .expect_err("symlinked updates directory must fail closed");
        assert!(
            error
                .to_string()
                .contains("Failed to inspect pending dpkg updates"),
            "{error:#}"
        );

        let dangling_updates = directory.path().join("dangling-updates");
        std::os::unix::fs::symlink(directory.path().join("missing-target"), &dangling_updates)
            .expect("dangling symlinked updates dir");
        let dangling_error = ensure_no_pending_dpkg_updates_at(&dangling_updates)
            .expect_err("dangling symlinked updates path must fail closed");
        assert!(
            dangling_error
                .to_string()
                .contains("Failed to inspect pending dpkg updates"),
            "{dangling_error:#}"
        );

        let file_updates = directory.path().join("not-a-dir");
        fs::write(&file_updates, b"").expect("regular file updates path");
        let file_error = ensure_no_pending_dpkg_updates_at(&file_updates)
            .expect_err("non-directory updates path must fail closed");
        assert!(
            file_error
                .to_string()
                .contains("Failed to inspect pending dpkg updates"),
            "{file_error:#}"
        );
    }

    #[test]
    fn transaction_default_add_remove_and_dry_run_summary() {
        let mut tx = Transaction::default();
        assert_eq!(tx.state, TransactionState::Pending);
        assert_eq!(tx.package_count(), 0);
        tx.add_remove("obsolete".to_string());
        assert_eq!(tx.package_count(), 1);
        assert_eq!(tx.total_download_size(), 0);

        let resolution = ResolutionResult {
            to_install: vec!["jq".to_string()],
            to_upgrade: vec![("curl".to_string(), "1.0".to_string(), "2.0".to_string())],
            to_remove: vec!["obsolete".to_string()],
            download_size: 4096,
            installed_size: 8192,
        };
        let rendered = dry_run(&resolution);
        assert!(rendered.contains("jq"));
        assert!(rendered.contains("curl"));
        assert!(rendered.contains("obsolete"));
        assert!(rendered.contains("1 to upgrade, 1 newly installed, 1 to remove."));

        let planned = Transaction::from_resolution(resolution);
        assert_eq!(planned.package_count(), 3);
    }
}
