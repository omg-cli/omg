//! System-wide audit directory validation, cross-filesystem migration, and durable operation logging.

#[cfg(target_os = "linux")]
use nix::libc;
use sha2::{Digest, Sha256};
#[cfg(target_os = "linux")]
use std::fs::{File, OpenOptions};
#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

#[cfg(not(target_os = "linux"))]
use crate::core::paths;

use super::storage::bounded_audit_field;
#[cfg(target_os = "linux")]
use super::storage::open_lock_file;
use super::{AuditEventType, AuditLogger, AuditSeverity};

#[cfg(target_os = "linux")]
pub(super) fn check_audit_directory(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("Untrusted system audit directory: {}", path.display()),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn create_audit_directory(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => File::open(path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "audit directory has no parent")
        })?)?
        .sync_all()?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    check_audit_directory(path)
}

/// Snapshot an audit history tree as sorted `(relative path, content digest)`
/// pairs.
///
/// Used to verify a cross-filesystem migration copied every entry unchanged
/// (paths and file contents) before the source is removed. Directories digest
/// as empty content. Anything that is not a regular file or directory fails
/// the migration instead of being silently skipped.
#[cfg(target_os = "linux")]
pub(super) fn snapshot_audit_tree(root: &Path) -> io::Result<Vec<(PathBuf, [u8; 32])>> {
    let mut entries = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        for entry in std::fs::read_dir(&path)? {
            let entry_path = entry?.path();
            let metadata = std::fs::symlink_metadata(&entry_path)?;
            if metadata.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Refusing to migrate symlink at {}", entry_path.display()),
                ));
            }
            let relative = entry_path.strip_prefix(root).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Path escapes audit tree: {}", entry_path.display()),
                )
            })?;
            if metadata.is_dir() {
                stack.push(entry_path.clone());
                entries.push((relative.to_path_buf(), [0_u8; 32]));
            } else if metadata.is_file() {
                // Stream digest with O_NOFOLLOW | O_NONBLOCK so large audit archives
                // do not buffer in memory and symlinks/FIFOs cannot be swapped in.
                let mut file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&entry_path)?;
                if !file.metadata()?.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "Refusing to migrate special file at {}",
                            entry_path.display()
                        ),
                    ));
                }
                let mut hasher = Sha256::new();
                io::copy(&mut file, &mut hasher)?;
                entries.push((relative.to_path_buf(), hasher.finalize().into()));
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Refusing to migrate special file at {}",
                        entry_path.display()
                    ),
                ));
            }
        }
    }
    entries.sort();
    Ok(entries)
}

/// Copy an audit history tree byte-for-byte across filesystems.
///
/// Fallback when `rename` fails with EXDEV because the legacy (`/var/log/omg`)
/// and current (`/var/lib/omg/audit`) locations live on different mounts (for
/// example btrfs subvolumes). The caller must hold both the migration lock and
/// the legacy lock, so no writer can change the source mid-copy. Content is
/// staged under a temporary sibling and renamed into place, so a crash cannot
/// leave a half-written history at the destination; a stale staging directory
/// from a previous crash is removed on entry. Ownership and permission bits
/// are preserved from the source, and every copied file is fsynced before the
/// copy is verified and the staging directory is renamed into place.
#[cfg(target_os = "linux")]
pub(super) fn copy_audit_history(legacy: &Path, directory: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let parent = directory
        .parent()
        .ok_or_else(|| anyhow::anyhow!("audit directory has no parent"))?;
    let staging = parent.join(".audit-migrating");
    match std::fs::symlink_metadata(&staging) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            std::fs::remove_dir_all(&staging)?;
        }
        Ok(_) => anyhow::bail!(
            "Refusing cross-filesystem audit migration over non-directory at {}",
            staging.display()
        ),
        Err(error) => return Err(error.into()),
    }
    let expected = snapshot_audit_tree(legacy)?;
    std::fs::create_dir(&staging)?;
    let root_metadata = std::fs::symlink_metadata(legacy)?;
    // fchown the exact node we created; a path-based chown here could be
    // raced into following a symlink (csf_5eef98bc).
    crate::core::safe_ops::fchown_path_no_follow(
        &staging,
        Some(root_metadata.uid()),
        Some(root_metadata.gid()),
    )?;
    std::fs::set_permissions(&staging, root_metadata.permissions())?;
    let mut stack = vec![(legacy.to_path_buf(), staging.clone())];
    while let Some((source, dest)) = stack.pop() {
        for entry in std::fs::read_dir(&source)? {
            let entry = entry?;
            let metadata = std::fs::symlink_metadata(entry.path())?;
            if metadata.file_type().is_symlink() || !(metadata.is_dir() || metadata.is_file()) {
                anyhow::bail!(
                    "Refusing cross-filesystem audit migration at {}; move the history while OMG is stopped",
                    entry.path().display()
                );
            }
            let target = dest.join(entry.file_name());
            if metadata.is_dir() {
                std::fs::create_dir(&target)?;
                crate::core::safe_ops::fchown_path_no_follow(
                    &target,
                    Some(metadata.uid()),
                    Some(metadata.gid()),
                )?;
                std::fs::set_permissions(&target, metadata.permissions())?;
                stack.push((entry.path(), target));
            } else {
                std::fs::copy(entry.path(), &target)?;
                crate::core::safe_ops::fchown_path_no_follow(
                    &target,
                    Some(metadata.uid()),
                    Some(metadata.gid()),
                )?;
                std::fs::set_permissions(&target, metadata.permissions())?;
                File::open(&target)?.sync_all()?;
            }
        }
        File::open(&dest)?.sync_all()?;
    }
    if snapshot_audit_tree(&staging)? != expected {
        let _ = std::fs::remove_dir_all(&staging);
        anyhow::bail!(
            "Cross-filesystem audit copy of {} does not match the source; move the history while OMG is stopped",
            legacy.display()
        );
    }
    std::fs::rename(&staging, directory)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn prepare_system_audit_directory(
    parent: &Path,
    legacy_parent: &Path,
) -> anyhow::Result<PathBuf> {
    use anyhow::Context;

    check_audit_directory(parent)?;
    let migration_lock = open_lock_file(&parent.join("audit-migration.lock"))?;
    migration_lock.lock()?;
    let directory = parent.join("audit");
    let legacy = legacy_parent.join("omg");
    match std::fs::symlink_metadata(&legacy) {
        Ok(_) => {
            check_audit_directory(legacy_parent)?;
            check_audit_directory(&legacy)?;
            match std::fs::symlink_metadata(&directory) {
                Ok(_) => anyhow::bail!(
                    "Both system audit locations exist; reconcile {} and {} while OMG is stopped",
                    legacy.display(),
                    directory.display()
                ),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            // Serialize with old writers and move the entire history unchanged.
            let legacy_lock = open_lock_file(&legacy.join("audit.lock"))?;
            legacy_lock.lock()?;
            match std::fs::rename(&legacy, &directory) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::CrossesDevices => {
                    // The legacy and current locations can live on different
                    // mounts (for example btrfs subvolumes), where rename(2)
                    // fails with EXDEV. Copy the tree byte-for-byte instead of
                    // failing every privileged operation until an operator
                    // intervenes.
                    copy_audit_history(&legacy, &directory).with_context(|| {
                        format!(
                            "Cannot copy audit history {} to {}; move the history while OMG is stopped",
                            legacy.display(),
                            directory.display()
                        )
                    })?;
                    std::fs::remove_dir_all(&legacy)?;
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "Cannot atomically migrate {} to {}; move the history while OMG is stopped",
                            legacy.display(),
                            directory.display()
                        )
                    });
                }
            }
            File::open(parent)?.sync_all()?;
            File::open(legacy_parent)?.sync_all()?;
            check_audit_directory(&directory)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            create_audit_directory(&directory)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(directory)
}

/// Durable operation records are not subject to the daemon's best-effort queue.
pub fn record_operation(operation: &str, targets: &[String], outcome: &str) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    let system_directory = crate::core::privilege::is_root()
        .then(|| -> anyhow::Result<PathBuf> {
            for path in Path::new("/var/lib").ancestors() {
                check_audit_directory(path)?;
            }
            let parent = Path::new("/var/lib/omg");
            create_audit_directory(parent)?;
            prepare_system_audit_directory(parent, Path::new("/var/log"))
        })
        .transpose()?;
    #[cfg(target_os = "linux")]
    let mut logger = match system_directory.as_ref() {
        Some(directory) => AuditLogger::new_in(directory.join("audit.jsonl"))?,
        None => AuditLogger::new()?,
    };
    #[cfg(not(target_os = "linux"))]
    let mut logger = if crate::core::privilege::is_root() {
        use std::os::unix::fs::MetadataExt;
        let directory = Path::new("/var/log/omg");
        paths::create_private_data_directory(directory)?;
        for path in directory.ancestors() {
            let metadata = std::fs::symlink_metadata(path)?;
            anyhow::ensure!(
                metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
                "Untrusted system audit directory"
            );
        }
        AuditLogger::new_in(directory.join("audit.jsonl"))?
    } else {
        AuditLogger::new()?
    };
    let actor = crate::core::privilege::invoking_uid()?.to_string();
    let event = match operation.to_ascii_lowercase().as_str() {
        "install" | "install_blocking" => AuditEventType::PackageInstall,
        "remove" | "remove_blocking" => AuditEventType::PackageRemove,
        "update" | "upgrade" | "update_blocking" => AuditEventType::PackageUpgrade,
        "downgrade" => AuditEventType::PackageDowngrade,
        _ => AuditEventType::SecurityAudit,
    };
    let joined_targets = targets.join(", ");
    let bounded_targets = bounded_audit_field(&joined_targets);
    let description = if bounded_targets.len() < joined_targets.len() {
        let digest = hex::encode(Sha256::digest(joined_targets.as_bytes()));
        format!(
            "Package operation {operation}: {outcome}; invoking uid={actor}; targets_truncated=true; targets_count={}; targets_sha256={digest}",
            targets.len()
        )
    } else {
        format!("Package operation {operation}: {outcome}; invoking uid={actor}")
    };
    logger.log(
        event,
        AuditSeverity::Info,
        &bounded_targets,
        &bounded_audit_field(&description),
    )?;
    Ok(())
}
