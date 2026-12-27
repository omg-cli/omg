//! Safe filesystem and numeric primitives for OMG.
//!
//! Provides path syntax validation, atomic file replacement with parent
//! directory durability, symlink-safe ownership/marker operations, and
//! bounded `NonZeroU32` construction.

use anyhow::{Context, Result};
use std::io::{Read as _, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

fn parent_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Create a `NonZeroU32` with a default fallback value.
///
/// If both `value` and `default` are zero, falls back to `NonZeroU32::MIN` (1).
pub fn nonzero_u32_or_default(value: u32, default: u32) -> NonZeroU32 {
    NonZeroU32::new(value)
        .or_else(|| NonZeroU32::new(default))
        .unwrap_or(NonZeroU32::MIN)
}

/// Validate only the basic string syntax of a path.
///
/// This rejects empty, non-UTF-8, and NUL-containing paths. It deliberately
/// does not claim symlink, traversal, ownership, or containment safety;
/// callers crossing those boundaries must apply a domain-specific validator.
pub fn validate_path_syntax<P: AsRef<Path>>(path: P) -> Result<PathBuf> {
    let path = path.as_ref();

    if path.as_os_str().is_empty() {
        return Err(anyhow::anyhow!("Path cannot be empty"));
    }

    let Some(path_str) = path.to_str() else {
        return Err(anyhow::anyhow!("Path contains invalid UTF-8"));
    };
    if path_str.contains('\0') {
        return Err(anyhow::anyhow!("Path contains null byte"));
    }

    Ok(path.to_path_buf())
}

/// Read a bounded UTF-8 regular file without following symlinks.
///
/// Uses a single `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` descriptor, rejecting
/// symlinks, non-regular files (FIFOs, devices, directories), and files
/// exceeding `max_bytes`. Returns `Ok(None)` when the path does not exist.
pub fn read_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Option<String>> {
    read_bounded_regular_file_with_owner(path, max_bytes, label, None)
}

/// Read a UTF-8 regular file with bounded size and optional Unix ancestor
/// ownership/writability enforcement (`uid == euid || uid == 0` and
/// `mode & 0o022 == 0`). Untrusted ancestor files return `Ok(None)` with a warning.
pub(crate) fn read_bounded_regular_file_with_owner(
    path: &Path,
    max_bytes: u64,
    label: &str,
    ancestor_euid: Option<u32>,
) -> Result<Option<String>> {
    #[cfg(not(unix))]
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!(
                "{label} must not be a symlink (not a regular file): {}",
                path.display()
            );
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Failed to stat {label}: {}", path.display()));
        }
    }

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(error) if error.raw_os_error() == Some(nix::libc::ELOOP) => {
            anyhow::bail!(
                "{label} must not be a symlink (not a regular file): {}",
                path.display()
            );
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Failed to stat {label}: {}", path.display()));
        }
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("Failed to stat {label}: {}", path.display()))?;
    anyhow::ensure!(
        metadata.is_file(),
        "{label} {} is not a regular file; refusing to load",
        path.display()
    );
    #[cfg(unix)]
    if let Some(euid) = ancestor_euid {
        use std::os::unix::fs::MetadataExt as _;
        let uid = metadata.uid();
        let mode = metadata.mode();
        if (uid != euid && uid != 0) || (mode & 0o022 != 0) {
            let display_path = path.display();
            let mode_bits = mode & 0o7777;
            tracing::warn!(
                "Ignoring untrusted ancestor configuration file {display_path} (uid={uid}, mode={mode_bits:o})"
            );
            return Ok(None);
        }
    }
    #[cfg(not(unix))]
    let _ = ancestor_euid;

    // Read from the opened handle with a hard take() bound so a file that
    // lies about its size (or grows while being read) cannot exhaust memory.
    let capacity = usize::try_from(metadata.len().min(max_bytes)).unwrap_or(0);
    let mut buffer = Vec::with_capacity(capacity.saturating_add(1));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buffer)
        .with_context(|| format!("Failed to read {label}: {}", path.display()))?;
    anyhow::ensure!(
        buffer.len() as u64 <= max_bytes,
        "{label} {} exceeds {} bytes; refusing to load",
        path.display(),
        max_bytes
    );
    let content = String::from_utf8(buffer)
        .with_context(|| format!("{label} {} is not valid UTF-8", path.display()))?;
    Ok(Some(content))
}

/// Sync and atomically persist a staged temporary file onto `path`.
///
/// Applies optional Unix permissions masked to `0o777` (so set-id/sticky bits
/// can never propagate), syncs the staged file, atomically renames it onto
/// `path`, and syncs the parent directory for crash durability.
pub fn atomic_persist_temp(
    temporary: tempfile::NamedTempFile,
    path: &Path,
    mode: Option<u32>,
) -> Result<()> {
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt as _;
        temporary
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(mode & 0o777))
            .with_context(|| format!("Failed to set permissions for {}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    temporary
        .as_file()
        .sync_all()
        .with_context(|| format!("Failed to sync temporary file for {}", path.display()))?;
    temporary
        .persist(path)
        .map_err(|error| error.error)
        .with_context(|| format!("Failed to replace {}", path.display()))?;
    // The rename above is only durable once the parent directory entry is
    // synced; without this, a crash can resurrect the previous version of the
    // file. https://lwn.net/Articles/457667/
    sync_parent_directory_sync(path)?;
    Ok(())
}

/// Create an executable file without following or racing a pre-existing path.
///
/// Returns `false` when `overwrite` is disabled and any filesystem entry is
/// already present. Forced replacement uses a same-directory atomic rename,
/// which replaces a destination symlink rather than writing through it.
/// Contents are written and synced before publication. A parent-directory sync
/// error after publication can leave a complete file at the destination.
#[cfg(unix)]
pub fn write_executable(path: &Path, contents: &[u8], overwrite: bool) -> Result<bool> {
    let parent = parent_directory(path);
    std::fs::create_dir_all(parent)
        .with_context(|| format!("Failed to create parent directory: {}", parent.display()))?;

    if !overwrite {
        return write_noclobber(path, contents, 0o755);
    }

    let mut temporary = tempfile::NamedTempFile::new_in(parent).with_context(|| {
        format!(
            "Failed to create temporary executable in {}",
            parent.display()
        )
    })?;
    temporary.as_file_mut().write_all(contents)?;
    atomic_persist_temp(temporary, path, Some(0o755))?;
    Ok(true)
}

/// Atomically claim a private marker path without following an existing entry.
///
/// Write and file-sync failures leave the destination absent. A directory-sync
/// error after publication can leave a complete marker at the destination.
#[cfg(unix)]
pub fn create_private_marker(path: &Path, contents: &[u8]) -> Result<bool> {
    write_noclobber(path, contents, 0o600)
}

#[cfg(unix)]
fn write_noclobber(path: &Path, contents: &[u8], mode: u32) -> Result<bool> {
    use std::os::unix::fs::PermissionsExt;

    // Preserve the existing-entry result even when staging would fail. The
    // publication below still checks atomically for entries created later.
    match std::fs::symlink_metadata(path) {
        Ok(_) => return Ok(false),
        Err(error) => {
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(error).with_context(|| format!("Failed to inspect {}", path.display()));
            }
        }
    }
    let parent = parent_directory(path);
    // Create with the requested mode (subject to umask), just like create_new.
    // A failed write or file sync only leaves a temporary owned by this guard;
    // never unlink the destination, which could belong to another writer.
    let mut temporary = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(mode))
        .tempfile_in(parent)
        .with_context(|| format!("Failed to stage {}", path.display()))?;
    temporary.as_file_mut().write_all(contents)?;
    temporary.as_file_mut().sync_all()?;
    match temporary.persist_noclobber(path) {
        Ok(_) => {
            sync_parent_directory_sync(path)?;
            Ok(true)
        }
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => {
            Err(error.error).with_context(|| format!("Failed to create {}", path.display()))
        }
    }
}

/// Make a persisted file replacement durable by syncing its parent directory.
pub(crate) fn sync_parent_directory_sync(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let parent = parent_directory(path);
        std::fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .with_context(|| format!("Failed to sync parent directory: {}", parent.display()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Safe file write with atomic operations
pub async fn atomic_write_file<P: AsRef<Path>, C: AsRef<[u8]>>(path: P, contents: C) -> Result<()> {
    let path = path.as_ref().to_path_buf();
    let contents = contents.as_ref().to_vec();
    tokio::task::spawn_blocking(move || atomic_write_file_sync(path, contents))
        .await
        .context("Atomic file writer task failed")?
}

/// Safe synchronous file write with atomic operations: tmp + fsync + rename,
/// preserving the existing file mode when the file already exists.
///
/// # Errors
/// Returns an error when the path cannot be validated, staged, written,
/// synced, or atomically replaced.
pub fn atomic_write_file_sync<P: AsRef<Path>, C: AsRef<[u8]>>(path: P, contents: C) -> Result<()> {
    atomic_write_file_sync_inner(path, contents, false)
}

/// Atomic write that forces the result to owner-only (0o600).
///
/// Regardless of pre-existing mode: security exports (audit logs, credential
/// material) must never inherit a previously permissive mode through the
/// replace.
///
/// # Errors
/// Returns an error when the path cannot be validated, staged, written,
/// synced, or atomically replaced.
pub fn atomic_write_file_sync_private<P: AsRef<Path>, C: AsRef<[u8]>>(
    path: P,
    contents: C,
) -> Result<()> {
    atomic_write_file_sync_inner(path, contents, true)
}

fn atomic_write_file_sync_inner<P: AsRef<Path>, C: AsRef<[u8]>>(
    path: P,
    contents: C,
    private: bool,
) -> Result<()> {
    let path = validate_path_syntax(path)?;
    let parent = parent_directory(&path);
    std::fs::create_dir_all(parent)
        .with_context(|| format!("Failed to create parent directory: {}", parent.display()))?;

    let existing_permissions = if private {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            Some(std::fs::Permissions::from_mode(0o600))
        }
        #[cfg(not(unix))]
        None
    } else {
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_file() => {
                // Preserve only the nine permission bits. Reapplying the raw
                // `st_mode` would carry set-user-ID, set-group-ID and sticky
                // bits onto the replacement, so a caller that can pre-create
                // the destination could turn a privileged write into a
                // set-user-ID, world-writable executable (csf_5eef98bc
                // family).
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    Some(std::fs::Permissions::from_mode(
                        metadata.permissions().mode() & 0o777,
                    ))
                }
                #[cfg(not(unix))]
                {
                    Some(metadata.permissions())
                }
            }
            Ok(_) => None,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed to inspect existing file: {}", path.display())
                });
            }
        }
    };

    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("Failed to create temporary file in {}", parent.display()))?;
    // Keep staging permissions private until the contents are complete.
    temporary
        .as_file_mut()
        .write_all(contents.as_ref())
        .with_context(|| format!("Failed to write temporary file for {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = existing_permissions.map(|permissions| permissions.mode());
        atomic_persist_temp(temporary, &path, mode)?;
    }
    #[cfg(not(unix))]
    {
        if let Some(permissions) = existing_permissions {
            temporary
                .as_file_mut()
                .set_permissions(permissions)
                .with_context(|| {
                    format!("Failed to preserve permissions for {}", path.display())
                })?;
        }
        atomic_persist_temp(temporary, &path, None)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use tokio::fs;

    #[test]
    fn test_nonzero_u32_or_default() {
        let nz1 = nonzero_u32_or_default(0, 100);
        assert_eq!(nz1.get(), 100);

        let nz2 = nonzero_u32_or_default(50, 100);
        assert_eq!(nz2.get(), 50);
    }

    #[test]
    fn test_validate_path_syntax_valid() {
        let path = "/tmp";
        let result = validate_path_syntax(path);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_path_syntax_empty() {
        let path = "";
        let result = validate_path_syntax(path);
        assert!(result.is_err());
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_preserves_existing_file_mode() {
        use std::os::unix::fs::PermissionsExt;

        let directory = TempDir::new().unwrap();
        let path = directory.path().join("shared-state.json");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

        atomic_write_file_sync(&path, b"new").unwrap();

        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }

    #[cfg(unix)]
    #[test]
    fn private_write_replaces_shared_mode_and_contents() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let directory = TempDir::new()?;
        let path = directory.path().join("private-export");
        std::fs::write(&path, b"shared")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;

        atomic_write_file_sync_private(&path, b"private")?;

        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o7777,
            0o600
        );
        assert_eq!(std::fs::read(&path)?, b"private");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_never_carries_set_id_bits_onto_the_replacement() {
        use std::os::unix::fs::PermissionsExt;

        let directory = TempDir::new().unwrap();
        let path = directory.path().join("planted-executable");
        std::fs::write(&path, b"old").unwrap();
        // A caller that can pre-create the destination must not be able to
        // make the privileged replacement set-user-ID/set-group-ID/sticky.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o4777)).unwrap();

        atomic_write_file_sync(&path, b"new").unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o7000, 0, "set-id/sticky bits leaked: {mode:o}");
        assert_eq!(mode & 0o777, 0o777, "ordinary permission bits are kept");
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }

    #[tokio::test]
    async fn test_atomic_write_file() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("test.txt");
        let content = b"Hello, world!";

        let result = atomic_write_file(&file_path, content).await;
        assert!(result.is_ok());

        let read_content = fs::read_to_string(&file_path).await.unwrap();
        assert_eq!(read_content, "Hello, world!");
    }

    #[cfg(unix)]
    #[test]
    fn executable_writer_never_follows_destination_symlinks() {
        use std::os::unix::fs::symlink;

        let temp = TempDir::new().unwrap();
        let target = temp.path().join("target");
        std::fs::write(&target, b"keep").unwrap();
        let link = temp.path().join("hook");
        symlink(&target, &link).unwrap();

        assert!(!write_executable(&link, b"new", false).unwrap());
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert!(write_executable(&link, b"new", true).unwrap());
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert_eq!(std::fs::read(&link).unwrap(), b"new");
    }

    #[cfg(unix)]
    #[test]
    fn private_marker_refuses_dangling_symlinks() {
        use std::os::unix::fs::symlink;

        let temp = TempDir::new().unwrap();
        let target = temp.path().join("target");
        let marker = temp.path().join("marker");
        symlink(&target, &marker).unwrap();

        assert!(!create_private_marker(&marker, b"1").unwrap());
        assert!(!target.exists());
    }

    #[test]
    fn test_atomic_write_file_sync() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("test.txt");
        let content = b"Hello, world!";

        let result = atomic_write_file_sync(&file_path, content);
        assert!(result.is_ok());

        let read_content = std::fs::read_to_string(&file_path).unwrap();
        assert_eq!(read_content, "Hello, world!");
    }

    #[test]
    fn read_bounded_regular_file_enforces_bounds_utf8_and_open_errors() -> Result<()> {
        let dir = TempDir::new()?;
        let missing = dir.path().join("absent.txt");
        assert_eq!(read_bounded_regular_file(&missing, 16, "Config")?, None);

        let exact = dir.path().join("exact.txt");
        std::fs::write(&exact, "12345")?;
        assert_eq!(
            read_bounded_regular_file(&exact, 5, "Config")?.as_deref(),
            Some("12345")
        );

        let oversized = read_bounded_regular_file(&exact, 4, "Config")
            .expect_err("file larger than limit must be rejected");
        assert!(oversized.to_string().contains("refusing to load"));

        let invalid_utf8 = dir.path().join("binary.bin");
        std::fs::write(&invalid_utf8, [0xff, 0xfe])?;
        let utf8_err = read_bounded_regular_file(&invalid_utf8, 16, "Config")
            .expect_err("non-UTF-8 file must be rejected");
        assert!(utf8_err.to_string().contains("not valid UTF-8"));

        let not_dir_err = read_bounded_regular_file(&exact.join("child"), 16, "Config")
            .expect_err("non-NotFound open error must propagate");
        assert!(not_dir_err.to_string().contains("Failed to stat"));

        let dir_err = read_bounded_regular_file(dir.path(), 16, "Config")
            .expect_err("directory must be rejected");
        assert!(dir_err.to_string().contains("not a regular file"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_regular_file_rejects_symlinks_fifos_and_untrusted_ancestors() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = TempDir::new()?;
        let target = dir.path().join("target.txt");
        std::fs::write(&target, "trusted")?;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644))?;

        let link = dir.path().join("link.txt");
        symlink(&target, &link)?;
        let link_err =
            read_bounded_regular_file(&link, 64, "Config").expect_err("symlink must be rejected");
        assert!(link_err.to_string().contains("not a regular file"));

        let fifo = dir.path().join("pipe.fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR)?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let err = read_bounded_regular_file(&fifo, 64, "Config")
                .expect_err("FIFO must be rejected without blocking");
            tx.send(err.to_string()).unwrap();
        });
        let fifo_msg = rx.recv_timeout(std::time::Duration::from_secs(2))?;
        assert!(fifo_msg.contains("not a regular file"), "{fifo_msg}");

        let dev_err = read_bounded_regular_file(Path::new("/dev/zero"), 64, "Config")
            .expect_err("character device must be rejected");
        assert!(dev_err.to_string().contains("not a regular file"));

        let euid = nix::unistd::geteuid().as_raw();
        assert_eq!(
            read_bounded_regular_file_with_owner(&target, 64, "Config", Some(euid))?.as_deref(),
            Some("trusted")
        );
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o664))?;
        assert_eq!(
            read_bounded_regular_file_with_owner(&target, 64, "Config", Some(euid))?,
            None
        );
        Ok(())
    }

    #[test]
    fn atomic_persist_temp_masks_mode_bits_and_reports_persist_errors() -> Result<()> {
        let dir = TempDir::new()?;
        let target = dir.path().join("persisted.txt");

        let mut first = tempfile::NamedTempFile::new_in(dir.path())?;
        first.as_file_mut().write_all(b"first")?;
        atomic_persist_temp(first, &target, Some(0o6750))?;
        assert_eq!(std::fs::read(&target)?, b"first");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&target)?.permissions().mode();
            assert_eq!(mode & 0o7000, 0);
            assert_eq!(mode & 0o777, 0o750);
        }

        let mut second = tempfile::NamedTempFile::new_in(dir.path())?;
        second.as_file_mut().write_all(b"second")?;
        atomic_persist_temp(second, &target, None)?;
        assert_eq!(std::fs::read(&target)?, b"second");

        let dest_dir = dir.path().join("existing-dir");
        std::fs::create_dir(&dest_dir)?;
        let mut failing = tempfile::NamedTempFile::new_in(dir.path())?;
        failing.as_file_mut().write_all(b"fail")?;
        let err = atomic_persist_temp(failing, &dest_dir, None)
            .expect_err("persisting over a directory must fail");
        assert!(err.to_string().contains("Failed to replace"));
        Ok(())
    }
}
