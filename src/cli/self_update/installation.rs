//! Capture the installed CLI, preflight both candidates and publish the pair.

use anyhow::{Context, Result};
use semver::Version;
use std::fs;

use super::probe::probe_update_binary;

fn stage_update_binary(
    new_binary: &std::path::Path,
    destination: &std::path::Path,
) -> Result<tempfile::NamedTempFile> {
    let parent = destination
        .parent()
        .context("Current executable has no parent directory")?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("Failed to stage update in {}", parent.display()))?;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .custom_flags((nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK).bits());
    }
    let mut source = options
        .open(new_binary)
        .with_context(|| format!("Failed to open update payload {}", new_binary.display()))?;
    anyhow::ensure!(
        source.metadata()?.is_file(),
        "Update payload is not a regular file"
    );
    std::io::copy(&mut source, staged.as_file_mut())
        .context("Failed to copy update payload into executable directory")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staged
            .as_file_mut()
            .set_permissions(fs::Permissions::from_mode(0o755))
            .context("Failed to set updated binary permissions")?;
    }
    staged
        .as_file_mut()
        .sync_all()
        .context("Failed to sync updated binary")?;
    Ok(staged)
}

pub(super) fn persist_update_binary(
    staged: tempfile::NamedTempFile,
    destination: &std::path::Path,
) -> Result<()> {
    staged
        .persist(destination)
        .map_err(|error| error.error)
        .with_context(|| format!("Failed to replace {}", destination.display()))?;
    crate::core::safe_ops::sync_parent_directory_sync(destination)?;
    Ok(())
}

#[cfg(test)]
pub(super) fn install_binary_atomically(
    new_binary: &std::path::Path,
    destination: &std::path::Path,
) -> Result<()> {
    persist_update_binary(stage_update_binary(new_binary, destination)?, destination)
}

pub(super) struct InstalledCli {
    path: std::path::PathBuf,
    metadata: fs::Metadata,
}

impl InstalledCli {
    pub(super) fn capture(path: &std::path::Path) -> Result<Self> {
        let metadata = fs::symlink_metadata(path).context("Failed to inspect installed CLI")?;
        anyhow::ensure!(metadata.is_file(), "Installed CLI must be a regular file");
        Ok(Self {
            path: path.to_owned(),
            metadata,
        })
    }

    pub(super) fn verify_unchanged(&self, current: &fs::Metadata) -> Result<()> {
        #[cfg(unix)]
        let same_file = {
            use std::os::unix::fs::MetadataExt;
            (current.dev(), current.ino()) == (self.metadata.dev(), self.metadata.ino())
        };
        #[cfg(not(unix))]
        let same_file = current.is_file();
        anyhow::ensure!(
            same_file
                && current.len() == self.metadata.len()
                && current.modified()? == self.metadata.modified()?,
            "Installed CLI changed during self-update; retry with the current binary"
        );
        Ok(())
    }
}

pub(super) fn install_update_pair(
    cli: &std::path::Path,
    daemon: &std::path::Path,
    destination: &InstalledCli,
) -> Result<()> {
    install_update_pair_with(cli, daemon, destination, persist_update_binary)
}

pub(super) async fn install_checked_update_pair(
    cli: &std::path::Path,
    daemon: &std::path::Path,
    destination: &InstalledCli,
    version: &Version,
    probe_timeout: std::time::Duration,
) -> Result<()> {
    probe_update_binary(cli, "omg", version, probe_timeout).await?;
    probe_update_binary(daemon, "omgd", version, probe_timeout).await?;
    install_update_pair(cli, daemon, destination)
}

/// Release the lock explicitly on every path, even if a concurrent child
/// inherited a duplicate descriptor between fork and exec.
pub(super) fn lock_update_pair(lock: fs::File) -> Result<crate::runtimes::common::RuntimeLease> {
    let metadata = lock.metadata()?;
    anyhow::ensure!(metadata.is_file(), "Unsafe self-update lock");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        anyhow::ensure!(metadata.nlink() == 1, "Unsafe hard-linked self-update lock");
    }
    crate::runtimes::common::RuntimeLease::try_lock(lock)
        .context("Another self-update is in progress; retry when it finishes")
}

// Two renames are not an atomic pair. Stage everything first and roll back
// reported I/O failures; never claim success with only one binary installed.
pub(super) fn install_update_pair_with(
    cli: &std::path::Path,
    daemon: &std::path::Path,
    installed: &InstalledCli,
    mut replace: impl FnMut(tempfile::NamedTempFile, &std::path::Path) -> Result<()>,
) -> Result<()> {
    let destination = &installed.path;
    let parent = destination.parent().context("Executable has no parent")?;
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags((nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK).bits());
    }
    let lock = options.open(parent.join(".omg-self-update.lock"))?;
    let _lease = lock_update_pair(lock)?;
    let current = fs::symlink_metadata(destination).context("Failed to recheck installed CLI")?;
    installed.verify_unchanged(&current)?;
    // Keep the lock file: unlinking it would let another updater lock a new inode.
    let destinations = [destination.with_file_name("omgd"), destination.clone()];
    anyhow::ensure!(
        destinations[0] != destinations[1],
        "CLI and daemon destinations overlap"
    );
    let mut backups = Vec::new();
    for (index, path) in destinations.iter().enumerate() {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                anyhow::ensure!(
                    metadata.is_file(),
                    "Refusing non-regular update destination {}",
                    path.display()
                );
                let backup = stage_update_binary(path, path)?;
                backup.as_file().set_permissions(metadata.permissions())?;
                backup.as_file().sync_all()?;
                backups.push(Some(backup));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && index == 0 => {
                backups.push(None);
            }
            Err(error) => {
                return Err(error).with_context(|| format!("Cannot back up {}", path.display()));
            }
        }
    }
    let staged = [
        stage_update_binary(daemon, &destinations[0])?,
        stage_update_binary(cli, &destinations[1])?,
    ];
    for (index, new_binary) in staged.into_iter().enumerate() {
        if let Err(error) = replace(new_binary, &destinations[index]) {
            let mut recovery_errors = Vec::new();
            for (path, backup) in destinations.iter().zip(backups) {
                let restored = match backup {
                    Some(backup) => match backup.persist(path) {
                        Ok(_) => crate::core::safe_ops::sync_parent_directory_sync(path),
                        Err(failed) => {
                            let reason = failed.error.to_string();
                            let retained = failed.file.keep().map(|(_, path)| path);
                            Err(anyhow::anyhow!("{reason}; recovery copy: {retained:?}"))
                        }
                    },
                    None => match fs::remove_file(path) {
                        Ok(()) => crate::core::safe_ops::sync_parent_directory_sync(path),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                        Err(error) => Err(error.into()),
                    },
                };
                if let Err(recovery) = restored {
                    recovery_errors.push(format!("{}: {recovery:#}", path.display()));
                }
            }
            if recovery_errors.is_empty() {
                return Err(error).context("Update failed; previous OMG binaries restored");
            }
            anyhow::bail!(
                "Update failed: {error:#}; rollback needs attention: {}",
                recovery_errors.join("; ")
            );
        }
    }
    Ok(())
}
