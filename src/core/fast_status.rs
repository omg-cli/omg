//! Zero-IPC fast status for sub-millisecond reads
//!
//! The daemon writes a binary status file that CLI reads directly,
//! bypassing socket connection and IPC serialization overhead.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::core::paths;

/// Fast status structure - fixed size for mmap-friendly reads
///
/// Uses zerocopy for safe serialization without unsafe transmute.
///
/// # Invariants
/// [`magic`](FastStatus::magic) and [`version`](FastStatus::version) are set
/// only by [`FastStatus::new`]; readers reject any file whose header does
/// not match. Fields stay public because CLI callers read the counters of a
/// value obtained from [`FastStatus::read_from_file`], which has already
/// validated the header.
#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct FastStatus {
    /// Magic number for validation (0x4F4D4753 = "OMGS")
    pub magic: u32,
    /// Version of the format
    pub version: u8,
    /// Padding for alignment
    pub pad: [u8; 3],
    /// Total installed packages
    pub total_packages: u32,
    /// Explicitly installed packages
    pub explicit_packages: u32,
    /// Orphan packages
    pub orphan_packages: u32,
    /// Available updates
    pub updates_available: u32,
    /// Timestamp (unix seconds)
    pub timestamp: u64,
}

const MAGIC: u32 = 0x4F4D_4753; // "OMGS"
const VERSION: u8 = 1;

/// Maximum age of the status file before readers reject it as stale.
///
/// Must stay in sync with the daemon writer cadence (`STATUS_REFRESH_INTERVAL`
/// in `daemon/server.rs`): if the reader TTL is shorter than the writer
/// interval, the zero-IPC fast path is dead between refreshes; a pinned test
/// in `daemon/server.rs` enforces the relationship.
pub const FAST_STATUS_FRESHNESS_SECS: u64 = 300;

impl FastStatus {
    /// Create a new fast status
    #[must_use]
    pub fn new(total: usize, explicit: usize, orphans: usize, updates: usize) -> Self {
        Self {
            magic: MAGIC,
            version: VERSION,
            pad: [0; 3],
            total_packages: total.min(u32::MAX as usize) as u32,
            explicit_packages: explicit.min(u32::MAX as usize) as u32,
            orphan_packages: orphans.min(u32::MAX as usize) as u32,
            updates_available: updates.min(u32::MAX as usize) as u32,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        }
    }

    /// Write status to file (atomic via temp file + rename, owner-only mode)
    pub fn write_to_file(&self, path: &Path) -> std::io::Result<()> {
        crate::core::safe_ops::atomic_write_file_sync_private(path, self.as_bytes()).map_err(
            |error| {
                // Preserve the underlying io::ErrorKind so callers matching on
                // NotFound vs PermissionDenied still work, while naming the
                // target path in the message.
                let kind = error
                    .chain()
                    .find_map(|cause| {
                        cause
                            .downcast_ref::<std::io::Error>()
                            .map(std::io::Error::kind)
                    })
                    .unwrap_or(std::io::ErrorKind::Other);
                std::io::Error::new(
                    kind,
                    format!(
                        "failed to write fast status to {}: {error:#}",
                        path.display()
                    ),
                )
            },
        )
    }

    /// Read status from file (sub-millisecond)
    #[must_use]
    pub fn read_from_file(path: &Path) -> Option<Self> {
        let mut options = File::options();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options
                .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_NOCTTY);
        }
        let mut file = options.open(path).ok()?;
        let metadata = file.metadata().ok()?;
        let mut bytes = [0u8; std::mem::size_of::<Self>()];
        if !metadata.is_file() || metadata.len() != bytes.len() as u64 {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if metadata.uid() != rustix::process::getuid().as_raw() || metadata.mode() & 0o022 != 0
            {
                return None;
            }
        }
        file.read_exact(&mut bytes).ok()?;

        // Safe deserialization using zerocopy - no unsafe needed
        let status = Self::read_from_bytes(&bytes).ok()?;
        if status.magic != MAGIC || status.version != VERSION {
            return None;
        }

        // Check freshness against the shared TTL (aligned with the daemon's
        // STATUS_REFRESH_INTERVAL so the zero-IPC path stays live).
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if status.timestamp > now || now - status.timestamp > FAST_STATUS_FRESHNESS_SECS {
            return None;
        }

        Some(status)
    }

    /// Read the default status file with full validation.
    pub fn read_default() -> Option<Self> {
        #[cfg(unix)]
        if crate::core::client::DaemonClient::daemon_disabled() {
            return None;
        }
        Self::read_validated(&paths::fast_status_path())
    }

    /// Read a status file only when its parent directory passes the same
    /// runtime-directory validation the daemon applies before binding
    /// (real, current-uid-owned, owner-only). The opened file must also
    /// pass the file type, size and ownership checks.
    pub fn read_validated(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        paths::validate_socket_parent(path).ok()?;
        Self::read_from_file(path)
    }

    /// Read explicit count directly (fastest path)
    #[must_use]
    pub fn read_explicit_count() -> Option<usize> {
        Self::read_default().map(|status| status.explicit_packages as usize)
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used)] // Idiomatic in tests: panics on failure with clear error context
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn fast_status_roundtrips_through_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("status.bin");

        let status = FastStatus::new(1000, 200, 10, 5);
        status.write_to_file(&path).unwrap();

        let read = FastStatus::read_from_file(&path).unwrap();
        assert_eq!(read.total_packages, 1000);
        assert_eq!(read.explicit_packages, 200);
        assert_eq!(read.orphan_packages, 10);
        assert_eq!(read.updates_available, 5);
        assert_eq!(read.magic, MAGIC);
        assert_eq!(read.version, VERSION);
    }

    #[cfg(unix)]
    #[test]
    fn write_to_file_enforces_private_mode_and_preserves_error_kind() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempdir().unwrap();
        let path = dir.path().join("status.bin");
        std::fs::write(&path, b"stale").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        FastStatus::new(10, 5, 0, 1).write_to_file(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
            0o600
        );

        let err = FastStatus::new(10, 5, 0, 1)
            .write_to_file(Path::new(""))
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
        assert!(err.to_string().contains("failed to write fast status"));
    }

    #[test]
    fn invalid_magic_is_rejected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("invalid.bin");

        let mut status = FastStatus::new(100, 50, 0, 0);
        status.write_to_file(&path).unwrap();
        let read = FastStatus::read_from_file(&path).expect("fresh valid status must be readable");
        assert_eq!(read.total_packages, 100);
        status.magic = 0xDEAD_BEEF;
        status.write_to_file(&path).unwrap();

        assert!(FastStatus::read_from_file(&path).is_none());
    }

    #[test]
    fn future_status_is_rejected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("future.bin");

        let mut status = FastStatus::new(100, 50, 0, 0);
        status.write_to_file(&path).unwrap();
        let read = FastStatus::read_from_file(&path).expect("fresh valid status must be readable");
        assert_eq!(read.total_packages, 100);
        status.timestamp = u64::MAX;
        status.write_to_file(&path).unwrap();

        assert!(FastStatus::read_from_file(&path).is_none());
    }

    #[test]
    fn stale_status_is_rejected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("stale.bin");

        let mut status = FastStatus::new(100, 50, 0, 0);
        status.write_to_file(&path).unwrap();
        let read = FastStatus::read_from_file(&path).expect("fresh valid status must be readable");
        assert_eq!(read.total_packages, 100);
        status.timestamp = 0; // Way in the past
        status.write_to_file(&path).unwrap();

        assert!(FastStatus::read_from_file(&path).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn validated_reads_require_a_private_exact_status_file() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = directory.path().join("omg.status");
        let status = FastStatus::new(100, 50, 0, 0);
        status.write_to_file(&path).unwrap();
        assert_eq!(
            FastStatus::read_validated(&path).unwrap().total_packages,
            100
        );

        let linked = directory.path().join("linked.status");
        symlink(&path, &linked).unwrap();
        assert!(FastStatus::read_validated(&linked).is_none());
        assert!(FastStatus::read_from_file(directory.path()).is_none());

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert!(FastStatus::read_validated(&path).is_none());
        status.write_to_file(&path).unwrap();
        let mut oversized = status.as_bytes().to_vec();
        oversized.push(0);
        std::fs::write(&path, oversized).unwrap();
        assert!(FastStatus::read_validated(&path).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn default_status_respects_daemon_opt_out() {
        use std::os::unix::fs::PermissionsExt as _;

        const NAME: &str = "core::fast_status::tests::default_status_respects_daemon_opt_out";
        if crate::core::testing::run_isolated_test(NAME)
            || crate::config::Settings::rerun_test_unprivileged(NAME)
        {
            return;
        }
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let socket = directory.path().join("omg.sock");
        FastStatus::new(100, 50, 0, 0)
            .write_to_file(&socket.with_file_name("omg.status"))
            .unwrap();
        for (value, expected) in [("1", None), ("0", Some(100))] {
            temp_env::with_vars(
                [
                    ("OMG_SOCKET_PATH", Some(socket.as_os_str())),
                    ("OMG_TEST_MODE", None),
                    ("OMG_DISABLE_DAEMON", Some(std::ffi::OsStr::new(value))),
                ],
                || {
                    assert_eq!(
                        FastStatus::read_default().map(|status| status.total_packages),
                        expected
                    );
                },
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn validated_reads_reject_unsafe_status_parents() {
        use std::os::unix::fs::PermissionsExt;

        if crate::core::is_root() {
            eprintln!("skipped: elevated processes bypass caller path overrides");
            return;
        }
        let dir = tempdir().unwrap();
        let runtime = dir.path().join("runtime");
        std::fs::create_dir(&runtime).unwrap();
        // create_dir applies the umask (typically 0755); the fixture must
        // start from the owner-only mode the daemon would establish.
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        let status = FastStatus::new(100, 50, 0, 0);
        let path = runtime.join("omg.status");
        status.write_to_file(&path).unwrap();
        assert!(FastStatus::read_validated(&path).is_some());

        // Group-accessible runtime directory: the daemon would refuse to bind
        // here, so the CLI must refuse to trust the cache either.
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(FastStatus::read_validated(&path).is_none());
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(FastStatus::read_validated(&path).is_some());

        // A symlinked runtime directory is never trusted, even when its
        // permissions look private.
        let linked = dir.path().join("linked");
        std::os::unix::fs::symlink(&runtime, &linked).unwrap();
        let linked_status = linked.join("omg.status");
        assert!(FastStatus::read_validated(&linked_status).is_none());
    }
}
