//! Privilege elevation utilities
//!
//! Package database writes run as root inside this binary (sudo re-exec), never
//! by spawning pacman or an AUR helper.

mod elevation;
mod terminal_review;

#[cfg(not(test))]
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(test))]
use anyhow::Context;

#[cfg(all(test, feature = "arch"))]
use self::elevation::sudo_payload_status;
#[cfg(all(test, target_os = "linux"))]
use self::elevation::{ElevationPathEntry, root_controlled_elevation_path};
#[cfg(test)]
use self::elevation::{
    describe_program_failure, elevation_executable, payload_command,
    reject_privileged_program_in_dev_mode, run_privileged_program_in, snapshot_install_inputs,
    sudo_payload_status_in, trusted_executable_path,
};
#[cfg(all(test, target_os = "linux"))]
use self::terminal_review::review_terminal_device_path;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
use self::terminal_review::{review_io_count, verify_review_terminal};
#[cfg(test)]
use super::security::advisory_review::AdvisoryReviewKind;

#[cfg(feature = "arch")]
pub(crate) use self::elevation::native_omarchy_command;
#[cfg(feature = "fedora")]
pub(crate) use self::elevation::run_privileged_dnf;
pub use self::elevation::{
    invoking_uid, root_controlled_program_path, run_privileged_child, run_privileged_program,
    run_self_sudo, sudo_command, system_command,
};
pub(crate) use self::terminal_review::confirm_security_review;

/// Privileged command lookup never consults the invoking user's PATH.
pub const SYSTEM_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Elevation marker traveling through argv.
///
/// sudo's default `env_reset` strips `OMG_ELEVATED` from the child
/// environment. The child (see `src/bin/omg.rs` main) strips this marker
/// and sets `OMG_ELEVATED` itself before any dispatch. A non-root user
/// invoking the marker gains nothing: elevation checks still require
/// effective root.
pub const ELEVATED_MARKER: &str = "__omg_elevated";

/// Reserved argv token: mid-flow delegation whose PARENT owns the history record.
///
/// The parent appends this token because it has richer change metadata and AUR
/// handling; the elevated child strips it and skips its own
/// `record_fast_transaction` so each mutation is recorded exactly once.
/// Whole-command re-execs never carry it, so the child remains their sole
/// recorder.
pub const FLOW_PARENT_RECORDS: &str = "__omg_parent_records";

/// Global mutex to serialize privilege elevation attempts
/// Prevents deadlocks when multiple threads try to elevate simultaneously
#[cfg(not(test))]
static ELEVATION_MUTEX: Mutex<()> = Mutex::new(());

/// Global flag to track if --yes was specified for non-interactive mode
static YES_FLAG: AtomicBool = AtomicBool::new(false);

// Set only by the validated root re-exec argv protocol. Full clap dispatches
// use it when flags prevent the minimal elevated path from owning history.
static PARENT_OWNS_HISTORY: AtomicBool = AtomicBool::new(false);

#[doc(hidden)]
pub fn set_parent_owns_history(value: bool) {
    PARENT_OWNS_HISTORY.store(value, Ordering::SeqCst);
}

#[doc(hidden)]
#[must_use]
pub fn parent_owns_history() -> bool {
    PARENT_OWNS_HISTORY.load(Ordering::SeqCst)
}

/// Set the yes flag globally (call this at the start of main if --yes is present)
pub fn set_yes_flag(value: bool) {
    YES_FLAG.store(value, Ordering::SeqCst);
}

/// Check if the yes flag is set
pub fn get_yes_flag() -> bool {
    YES_FLAG.load(Ordering::SeqCst)
}

/// Trait for privilege checking and elevation (for dependency injection)
pub trait PrivilegeChecker: Send + Sync {
    /// Check if running as root
    fn is_root(&self) -> bool;

    /// Elevate privileges for the given operation and arguments
    fn elevate(&self, operation: &str, args: &[String]) -> std::io::Result<()>;
}

/// Default privilege checker using real system calls
pub struct SystemPrivilegeChecker;

impl PrivilegeChecker for SystemPrivilegeChecker {
    fn is_root(&self) -> bool {
        #[cfg(unix)]
        {
            rustix::process::geteuid().is_root()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    fn elevate(&self, operation: &str, args: &[String]) -> std::io::Result<()> {
        elevate_for_operation(operation, args)
    }
}

/// Mock privilege checker for testing
#[cfg(test)]
pub struct MockPrivilegeChecker {
    pub is_root_value: bool,
    pub should_elevate: bool,
    pub elevation_log: std::sync::Arc<std::sync::Mutex<Vec<(String, Vec<String>)>>>,
}

#[cfg(test)]
impl Default for MockPrivilegeChecker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl MockPrivilegeChecker {
    pub fn new() -> Self {
        Self {
            is_root_value: false,
            should_elevate: true,
            elevation_log: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    pub fn set_root(&mut self, is_root: bool) {
        self.is_root_value = is_root;
    }

    pub fn set_elevation_allowed(&mut self, allowed: bool) {
        self.should_elevate = allowed;
    }

    pub fn get_elevation_log(&self) -> Vec<(String, Vec<String>)> {
        self.elevation_log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[cfg(test)]
impl PrivilegeChecker for MockPrivilegeChecker {
    fn is_root(&self) -> bool {
        self.is_root_value
    }

    fn elevate(&self, operation: &str, args: &[String]) -> std::io::Result<()> {
        self.elevation_log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((operation.to_string(), args.to_vec()));

        if self.should_elevate {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Mock elevation denied",
            ))
        }
    }
}

/// Check if we're running as root
#[must_use]
pub fn is_root() -> bool {
    #[cfg(unix)]
    {
        rustix::process::geteuid().is_root()
    }

    #[cfg(not(unix))]
    {
        false
    }
}

/// Re-execute the current command with sudo if not root
/// This replaces the current process - it doesn't return on success
pub fn elevate_if_needed(args: &[String]) -> anyhow::Result<()> {
    if is_root() {
        return Ok(());
    }

    #[cfg(test)]
    {
        let _ = args;
        Ok(())
    }

    #[cfg(not(test))]
    {
        // Acquire lock before elevation to prevent concurrent sudo attempts
        let _guard = ELEVATION_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let yes_mode = YES_FLAG.load(Ordering::Relaxed);
        tracing::debug!(
            "Not running as root, attempting elevation. yes_mode={}",
            yes_mode
        );

        // Skip argv[0] as run_self_sudo adds the executable path itself
        let args_refs: Vec<&str> = args
            .iter()
            .skip(1)
            .map(std::string::String::as_str)
            .collect();

        let run_elevation = |args_refs: &[&str]| -> anyhow::Result<()> {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .context("Failed to create runtime")?
                .block_on(run_self_sudo(args_refs))
        };

        // Creating a runtime and calling block_on panics when invoked from
        // within an existing async runtime. When we are inside one, isolate
        // the elevation on a dedicated thread with its own runtime instead.
        if tokio::runtime::Handle::try_current().is_ok() {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| run_elevation(&args_refs))
                    .join()
                    .map_err(|_| anyhow::anyhow!("elevation thread panicked"))?
            })?;
        } else {
            run_elevation(&args_refs)?;
        }

        // If run_self_sudo returns, it means the command succeeded.
        // We exit here to mimic exec() behavior (process replacement)
        std::process::exit(0);
    }
}

/// Request elevation for a specific operation, checking against a whitelist
pub fn elevate_for_operation(operation: &str, args: &[String]) -> std::io::Result<()> {
    // Security: Only allow elevation for known safe operations
    const ALLOWED_ROOT_OPS: &[&str] = &["install", "remove", "upgrade", "update", "sync", "clean"];

    if !ALLOWED_ROOT_OPS.contains(&operation) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("Operation '{operation}' is not whitelisted for root privileges"),
        ));
    }

    elevate_if_needed(args).map_err(std::io::Error::other)
}

#[cfg(test)]
mod tests;

#[cfg(all(test, unix))]
mod trusted_program_tests;

#[cfg(all(test, target_os = "linux"))]
mod elevation_path_tests;
