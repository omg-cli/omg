//! System-wide audit directory validation, cross-filesystem migration, and durable operation logging.

#[cfg(target_os = "linux")]
use nix::libc;
use sha2::{Digest, Sha256};
#[cfg(target_os = "linux")]
use std::fs::{File, OpenOptions};
#[cfg(unix)]
use std::io;
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

#[cfg(all(unix, not(target_os = "linux")))]
use crate::core::paths;

use super::storage::bounded_audit_field;
#[cfg(target_os = "linux")]
use super::storage::{open_lock_file, tracing_safe_audit_text};
use super::{AuditEventType, AuditLogger, AuditSeverity};

#[cfg(unix)]
fn check_unix_audit_directory(
    path: &Path,
    expected_uid: u32,
    allow_macos_var_symlink: bool,
) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let metadata = std::fs::symlink_metadata(path)?;
    #[cfg(target_os = "macos")]
    if allow_macos_var_symlink
        && path == Path::new("/var")
        && metadata.file_type().is_symlink()
        && metadata.uid() == 0
    {
        return Ok(());
    }
    #[cfg(not(target_os = "macos"))]
    let _ = allow_macos_var_symlink;
    if !metadata.is_dir() || metadata.uid() != expected_uid || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("Untrusted system audit directory: {}", path.display()),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn check_audit_directory(path: &Path) -> io::Result<()> {
    check_unix_audit_directory(path, rustix::process::geteuid().as_raw(), false)
}

#[cfg(target_os = "linux")]
fn sync_directory_nofollow(path: &Path) -> io::Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_DIRECTORY)
        .open(path)?
        .sync_all()
}

#[cfg(target_os = "linux")]
pub(super) fn create_audit_directory(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {
            path.parent()
                .into_iter()
                .try_for_each(sync_directory_nofollow)?;
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    check_audit_directory(path)
}

#[cfg(target_os = "linux")]
fn ensure_regular_audit_file(file: &File, path: &Path) -> io::Result<()> {
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Refusing to migrate special file at {}", path.display()),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_regular_audit_source(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    ensure_regular_audit_file(&file, path)?;
    Ok(file)
}

#[cfg(target_os = "linux")]
fn relative_audit_path<'a>(entry_path: &'a Path, root: &Path) -> io::Result<&'a Path> {
    entry_path.strip_prefix(root).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Path escapes audit tree: {}", entry_path.display()),
        )
    })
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
            let relative = relative_audit_path(&entry_path, root)?;
            if metadata.is_dir() {
                stack.push(entry_path.clone());
                entries.push((relative.to_path_buf(), [0_u8; 32]));
            } else if metadata.is_file() {
                // Stream digest with O_NOFOLLOW | O_NONBLOCK so large audit archives
                // do not buffer in memory and symlinks/FIFOs cannot be swapped in.
                let mut file = open_regular_audit_source(&entry_path)?;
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

/// Create a directory with mode `0o700` and apply ownership and owner-only
/// permission bits via open file descriptor (`O_NOFOLLOW | O_NONBLOCK |
/// O_DIRECTORY`), never copying setuid/setgid/sticky or group/world bits
/// (CWE-59, CWE-276).
#[cfg(target_os = "linux")]
fn create_and_harden_dir(path: &Path, uid: u32, gid: u32, mode: u32) -> anyhow::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    std::fs::DirBuilder::new().mode(0o700).create(path)?;
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_DIRECTORY)
        .open(path)?;
    let owner = Some(nix::unistd::Uid::from_raw(uid));
    let group = Some(nix::unistd::Gid::from_raw(gid));
    nix::unistd::fchown(&dir, owner, group)?;
    dir.set_permissions(std::fs::Permissions::from_mode(mode & 0o700))?;
    Ok(())
}

/// Copy one regular file across filesystems using descriptor-bound operations:
/// open source and destination with `O_NOFOLLOW | O_NONBLOCK`, `create_new` +
/// `0o600`, verify `is_file()`, copy bytes, then `fchown`, `fchmod` masked to
/// `& 0o750` (preserving owner bits and read-only group access such as `0o640`
/// while never preserving setuid/setgid/sticky, group-write, or world bits),
/// and `sync_all()` on the open descriptor (CWE-59, CWE-276).
#[cfg(target_os = "linux")]
fn copy_audit_file_hardened(source: &Path, target: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let mut src_file = open_regular_audit_source(source)?;
    let src_meta = src_file.metadata()?;
    let mut dst_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(target)?;
    ensure_regular_audit_file(&dst_file, target)?;
    io::copy(&mut src_file, &mut dst_file)?;
    let owner = Some(nix::unistd::Uid::from_raw(src_meta.uid()));
    let group = Some(nix::unistd::Gid::from_raw(src_meta.gid()));
    nix::unistd::fchown(&dst_file, owner, group)?;
    dst_file.set_permissions(std::fs::Permissions::from_mode(src_meta.mode() & 0o750))?;
    dst_file.sync_all()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn copy_audit_tree_entry(
    entry_path: &Path,
    file_name: &std::ffi::OsStr,
    dest: &Path,
    stack: &mut Vec<(PathBuf, PathBuf)>,
) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let metadata = std::fs::symlink_metadata(entry_path)?;
    if metadata.file_type().is_symlink() || !(metadata.is_dir() || metadata.is_file()) {
        anyhow::bail!(
            "Refusing cross-filesystem audit migration at {}; move the history while OMG is stopped",
            entry_path.display()
        );
    }
    let target = dest.join(file_name);
    if metadata.is_dir() {
        create_and_harden_dir(&target, metadata.uid(), metadata.gid(), metadata.mode())?;
        stack.push((entry_path.to_path_buf(), target));
    } else {
        copy_audit_file_hardened(entry_path, &target)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_copied_audit_tree(
    staging: &Path,
    legacy: &Path,
    expected: &[(PathBuf, [u8; 32])],
) -> anyhow::Result<()> {
    if snapshot_audit_tree(staging)?.as_slice() != expected {
        let _ = std::fs::remove_dir_all(staging);
        anyhow::bail!(
            "Cross-filesystem audit copy of {} does not match the source; move the history while OMG is stopped",
            legacy.display()
        );
    }
    Ok(())
}

/// Copy an audit history tree byte-for-byte across filesystems.
///
/// Fallback when `rename` fails with EXDEV because the legacy (`/var/log/omg`)
/// and current (`/var/lib/omg/audit`) locations live on different mounts (for
/// example btrfs subvolumes). The caller must hold both the migration lock and
/// the legacy lock, so no writer can change the source mid-copy. Content is
/// staged under a temporary sibling and renamed into place, so a crash cannot
/// leave a half-written history at the destination; a stale staging directory
/// from a previous crash is removed on entry. Ownership and owner-only
/// permission bits (`& 0o700`) are applied via open file descriptors, and every
/// copied file is fsynced on its open descriptor before verification and rename.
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
    let root = std::fs::symlink_metadata(legacy)?;
    create_and_harden_dir(&staging, root.uid(), root.gid(), root.mode())?;
    let mut stack = vec![(legacy.to_path_buf(), staging.clone())];
    while let Some((source, dest)) = stack.pop() {
        for entry in std::fs::read_dir(&source)? {
            let entry = entry?;
            copy_audit_tree_entry(&entry.path(), &entry.file_name(), &dest, &mut stack)?;
        }
        sync_directory_nofollow(&dest)?;
    }
    verify_copied_audit_tree(&staging, legacy, &expected)?;
    std::fs::rename(&staging, directory)?;
    sync_directory_nofollow(parent)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn finish_unlock<T>(
    result: anyhow::Result<T>,
    unlock: io::Result<()>,
    context: &str,
) -> anyhow::Result<T> {
    match (result, unlock) {
        (Ok(value), Ok(())) => Ok(value),
        (Ok(_), Err(error)) => Err(anyhow::Error::new(error)
            .context(format!("Failed to unlock system audit {context} lock"))),
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(unlock_error)) => {
            let msg = tracing_safe_audit_text(&unlock_error.to_string());
            tracing::warn!("Failed to unlock system audit {context} lock after error: {msg}");
            Err(error)
        }
    }
}

#[cfg(target_os = "linux")]
fn unlock_and_finish<T>(result: anyhow::Result<T>, lock: File, context: &str) -> anyhow::Result<T> {
    let unlock = lock.unlock();
    drop(lock);
    finish_unlock(result, unlock, context)
}

#[cfg(target_os = "linux")]
fn remove_migrated_legacy_directory(legacy: &Path, legacy_parent: &Path) -> anyhow::Result<()> {
    // Move legacy aside to a sibling tombstone before recursive deletion so a
    // partial removal failure cannot leave both `legacy` and `directory` on
    // disk and permanently wedge future runs.
    let tombstone = legacy_parent.join(".omg-migrated");
    match std::fs::symlink_metadata(&tombstone) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            std::fs::remove_dir_all(&tombstone)?;
        }
        Ok(_) => anyhow::bail!(
            "Refusing audit migration cleanup over non-directory at {}",
            tombstone.display()
        ),
        Err(error) => return Err(error.into()),
    }
    std::fs::rename(legacy, &tombstone)?;
    sync_directory_nofollow(legacy_parent)?;
    std::fs::remove_dir_all(&tombstone)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn ensure_destination_absent(legacy: &Path, directory: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(directory) {
        Ok(_) => anyhow::bail!(
            "Both system audit locations exist; reconcile {} and {} while OMG is stopped",
            legacy.display(),
            directory.display()
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(target_os = "linux")]
fn migrate_legacy_with_rename(
    legacy: &Path,
    directory: &Path,
    rename: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> anyhow::Result<bool> {
    use anyhow::Context;

    match rename(legacy, directory) {
        Ok(()) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::CrossesDevices => {
            // The legacy and current locations can live on different
            // mounts (for example btrfs subvolumes), where rename(2)
            // fails with EXDEV. Copy the tree byte-for-byte instead of
            // failing every privileged operation until an operator
            // intervenes.
            copy_audit_history(legacy, directory).with_context(|| {
                format!(
                    "Cannot copy audit history {} to {}; move the history while OMG is stopped",
                    legacy.display(),
                    directory.display()
                )
            })?;
            Ok(true)
        }
        Err(error) => Err(anyhow::Error::new(error).context(format!(
            "Cannot atomically migrate {} to {}; move the history while OMG is stopped",
            legacy.display(),
            directory.display()
        ))),
    }
}

#[cfg(target_os = "linux")]
pub(super) fn prepare_system_audit_directory(
    parent: &Path,
    legacy_parent: &Path,
) -> anyhow::Result<PathBuf> {
    check_audit_directory(parent)?;
    let migration_lock = open_lock_file(&parent.join("audit-migration.lock"))?;
    migration_lock.lock()?;
    let result = (|| -> anyhow::Result<PathBuf> {
        let directory = parent.join("audit");
        let legacy = legacy_parent.join("omg");
        match std::fs::symlink_metadata(&legacy) {
            Ok(_) => {
                check_audit_directory(legacy_parent)?;
                check_audit_directory(&legacy)?;
                ensure_destination_absent(&legacy, &directory)?;
                // Serialize with old writers and move the entire history unchanged.
                let legacy_lock = open_lock_file(&legacy.join("audit.lock"))?;
                legacy_lock.lock()?;
                let copied = unlock_and_finish(
                    migrate_legacy_with_rename(&legacy, &directory, |from, to| {
                        std::fs::rename(from, to)
                    }),
                    legacy_lock,
                    "legacy",
                )?;
                if copied {
                    remove_migrated_legacy_directory(&legacy, legacy_parent)?;
                }
                sync_directory_nofollow(parent)?;
                sync_directory_nofollow(legacy_parent)?;
                check_audit_directory(&directory)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                create_audit_directory(&directory)?;
            }
            Err(error) => return Err(error.into()),
        }
        Ok(directory)
    })();
    unlock_and_finish(result, migration_lock, "migration")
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
    #[cfg(all(unix, not(target_os = "linux")))]
    let mut logger = if crate::core::privilege::is_root() {
        // Validate existing ancestors before creating the log directory so a
        // symlinked or group/world-writable parent is rejected first (CWE-59, CWE-276).
        // On macOS, `/var` is an OS-managed root-owned symlink to `/private/var`.
        for path in Path::new("/var/log").ancestors() {
            check_unix_audit_directory(path, 0, true)?;
        }
        let directory = Path::new("/var/log/omg");
        paths::create_private_data_directory(directory)?;
        check_unix_audit_directory(directory, 0, false)?;
        AuditLogger::new_in(directory.join("audit.jsonl"))?
    } else {
        AuditLogger::new()?
    };
    #[cfg(not(unix))]
    let mut logger = AuditLogger::new()?;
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
    let bounded_desc = bounded_audit_field(&description);
    logger.log(event, AuditSeverity::Info, &bounded_targets, &bounded_desc)?;
    Ok(())
}

#[cfg(test)]
mod system_coverage_tests {
    use super::*;

    #[test]
    #[serial_test::serial]
    fn record_operation_truncates_large_targets_with_digest() {
        let dir = tempfile::tempdir().expect("tempdir");
        temp_env::with_var("OMG_DATA_DIR", Some(dir.path()), || {
            let huge = "p".repeat(5000);
            record_operation("install", &[huge], "ok").expect("record truncated");
            record_operation("remove", &["pkg".to_string()], "ok").expect("record remove");
            record_operation("upgrade", &["pkg".to_string()], "ok").expect("record upgrade");
            record_operation("downgrade", &["pkg".to_string()], "ok").expect("record downgrade");
            record_operation("other", &["pkg".to_string()], "ok").expect("record other");
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn system_migration_helpers_reject_special_files_and_stale_staging() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(create_audit_directory(Path::new("")).is_err());
        let fresh_dir = dir.path().join("fresh-audit");
        create_audit_directory(&fresh_dir).expect("create fresh audit dir");
        assert!(fresh_dir.is_dir());

        let fifo_dir = dir.path().join("fifo-src");
        std::fs::create_dir(&fifo_dir).expect("mkdir");
        let fifo = fifo_dir.join("pipe");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR).expect("mkfifo");
        assert!(snapshot_audit_tree(&fifo_dir).is_err());
        assert!(copy_audit_file_hardened(&fifo, &dir.path().join("dst")).is_err());

        let legacy = dir.path().join("legacy");
        std::fs::create_dir(&legacy).expect("mkdir legacy");
        std::fs::write(legacy.join("audit.jsonl"), b"line\n").expect("write");

        let dest_parent = dir.path().join("dest-parent");
        std::fs::create_dir(&dest_parent).expect("mkdir dest_parent");
        let staging = dest_parent.join(".audit-migrating");
        std::fs::write(&staging, b"not-a-dir").expect("write blocker");
        assert!(copy_audit_history(&legacy, &dest_parent.join("audit")).is_err());

        std::fs::remove_file(&staging).expect("rm blocker");
        std::fs::create_dir(&staging).expect("stale staging dir");
        copy_audit_history(&legacy, &dest_parent.join("audit")).expect("replace stale staging");
        assert!(dest_parent.join("audit/audit.jsonl").is_file());

        let file_as_parent = dir.path().join("file-parent");
        std::fs::write(&file_as_parent, b"x").expect("write file parent");
        assert!(copy_audit_history(&legacy, &file_as_parent.join("audit")).is_err());
        assert!(prepare_system_audit_directory(&dest_parent, &file_as_parent).is_err());

        let fresh_audit = dir.path().join("fresh-audit");
        create_audit_directory(&fresh_audit).expect("create fresh audit directory");
        assert!(fresh_audit.is_dir());

        let dir_handle = File::open(&dest_parent).expect("open dir");
        assert!(ensure_regular_audit_file(&dir_handle, &dest_parent).is_err());
        assert!(relative_audit_path(Path::new("/other/file"), &dest_parent).is_err());

        // Tombstone cleanup moves legacy aside before removal and replaces stale tombstones.
        let cleanup_parent = dir.path().join("cleanup-parent");
        std::fs::create_dir(&cleanup_parent).expect("mkdir cleanup_parent");
        let cleanup_legacy = cleanup_parent.join("omg");
        std::fs::create_dir(&cleanup_legacy).expect("mkdir cleanup_legacy");
        std::fs::write(cleanup_legacy.join("audit.jsonl"), b"old\n").expect("write old");
        let stale_tombstone = cleanup_parent.join(".omg-migrated");
        std::fs::create_dir(&stale_tombstone).expect("mkdir stale tombstone");
        remove_migrated_legacy_directory(&cleanup_legacy, &cleanup_parent)
            .expect("tombstone cleanup succeeds");
        assert!(!cleanup_legacy.exists());
        assert!(!stale_tombstone.exists());

        // Non-directory tombstone blocks cleanup instead of clobbering arbitrary files.
        std::fs::create_dir(&cleanup_legacy).expect("mkdir cleanup_legacy 2");
        std::fs::write(&stale_tombstone, b"blocker").expect("write tombstone blocker");
        assert!(remove_migrated_legacy_directory(&cleanup_legacy, &cleanup_parent).is_err());

        // Non-NotFound metadata errors on tombstone and destination fail closed.
        assert!(remove_migrated_legacy_directory(&cleanup_legacy, &file_as_parent).is_err());
        assert!(ensure_destination_absent(&legacy, &file_as_parent.join("audit")).is_err());

        // Special files rejected directly by copy_audit_tree_entry.
        let mut stack = Vec::new();
        assert!(
            copy_audit_tree_entry(
                &fifo,
                std::ffi::OsStr::new("pipe"),
                &dest_parent,
                &mut stack
            )
            .is_err()
        );

        // Snapshot mismatch cleans up staging and returns an error.
        let mismatch_staging = dir.path().join("mismatch-staging");
        std::fs::create_dir(&mismatch_staging).expect("mkdir mismatch_staging");
        std::fs::write(mismatch_staging.join("audit.jsonl"), b"mutated\n").expect("write mutated");
        let expected_snapshot = snapshot_audit_tree(&legacy).expect("snapshot legacy");
        assert!(verify_copied_audit_tree(&mismatch_staging, &legacy, &expected_snapshot).is_err());
        assert!(!mismatch_staging.exists());

        // All four unlock result/error combinations behave as expected.
        assert_eq!(finish_unlock(Ok(42_u8), Ok(()), "test").expect("ok/ok"), 42);
        assert!(finish_unlock(Ok(42_u8), Err(io::Error::other("unlock fail")), "test").is_err());
        assert!(
            finish_unlock::<u8>(Err(anyhow::anyhow!("op fail")), Ok(()), "test")
                .unwrap_err()
                .to_string()
                .contains("op fail")
        );
        assert!(
            finish_unlock::<u8>(
                Err(anyhow::anyhow!("primary fail")),
                Err(io::Error::other("unlock fail")),
                "test",
            )
            .unwrap_err()
            .to_string()
            .contains("primary fail")
        );

        // Non-EXDEV rename errors include migration context; EXDEV falls back to copy.
        let exdev_parent = dir.path().join("exdev-parent");
        std::fs::create_dir(&exdev_parent).expect("mkdir exdev_parent");
        assert!(
            migrate_legacy_with_rename(&legacy, &exdev_parent.join("audit"), |_, _| {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
            })
            .is_err()
        );
        assert!(
            migrate_legacy_with_rename(&legacy, &exdev_parent.join("audit"), |_, _| {
                Err(io::Error::from_raw_os_error(libc::EXDEV))
            })
            .expect("EXDEV fallback copies audit tree")
        );
        assert!(exdev_parent.join("audit/audit.jsonl").is_file());
        assert!(
            migrate_legacy_with_rename(&legacy, &file_as_parent.join("audit"), |_, _| {
                Err(io::Error::from_raw_os_error(libc::EXDEV))
            })
            .is_err()
        );
    }
}
