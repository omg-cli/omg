//! Privilege elevation utilities
//!
//! Package database writes run as root inside this binary (sudo re-exec), never
//! by spawning pacman or an AUR helper.

mod elevation;
mod terminal_review;

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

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
#[cfg(test)]
use self::terminal_review::sanitize_review_details;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
use self::terminal_review::{review_io_count, verify_review_terminal};
#[cfg(test)]
use super::security::advisory_review::AdvisoryReviewKind;

#[cfg(feature = "arch")]
pub(crate) use self::elevation::native_omarchy_command;
pub(crate) use self::elevation::resolve_invoking_user;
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
        is_root()
    }

    fn elevate(&self, operation: &str, args: &[String]) -> std::io::Result<()> {
        elevate_for_operation(operation, args)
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

/// Re-execute the current command under `sudo` if not already effective root.
///
/// # Return contract
/// - Returns `Ok(())` **only** when the current process is already running as
///   effective root (`is_root() == true`).
/// - **Does not return** when elevation runs: delegates to [`run_self_sudo`],
///   which terminates the calling process via `std::process::exit` with the
///   elevated child's exit code (or `1` if terminated by signal) regardless of
///   whether the child succeeded or failed.
/// - Returns `Err(...)` when not root and elevation could not be started or
///   authorized (for example: dev/test mode, `--yes` without cached
///   credentials, missing/untrusted `sudo`, or runtime/thread setup failure).
///
/// Serialized by `ELEVATION_MUTEX` to prevent concurrent password prompts.
/// For an elevated step inside a larger workflow that must continue afterwards,
/// use [`run_privileged_child`] instead.
pub fn elevate_if_needed(args: &[String]) -> anyhow::Result<()> {
    elevate_if_needed_with_root(args, is_root())
}

fn elevate_if_needed_with_root(args: &[String], running_as_root: bool) -> anyhow::Result<()> {
    if running_as_root {
        return Ok(());
    }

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
            std::thread::Builder::new()
                .spawn_scoped(scope, || run_elevation(&args_refs))
                .context("Failed to start elevation thread")?
                .join()
                .map_err(|_| anyhow::anyhow!("elevation thread panicked"))?
        })
    } else {
        run_elevation(&args_refs)
    }
}

/// Request elevation with full `argv` (including `argv[0]`, the executable name).
///
/// Enforces least-privilege operation allowlisting (CWE-250): `operation` must
/// be in the root-allowed set and must match `args[1]`, otherwise returns
/// `Err(ErrorKind::PermissionDenied)` without touching `sudo`.
///
/// # Return contract
/// Mirrors [`elevate_if_needed`]:
/// - Returns `Ok(())` **only** when already effective root and validation passes.
/// - **Does not return** when elevation executes (the process exits with the
///   elevated child's status via [`run_self_sudo`]).
/// - Returns `Err(...)` on allowlist/argv mismatch (`PermissionDenied`) or when
///   elevation cannot be started (`ErrorKind::Other`).
pub fn elevate_for_operation(operation: &str, args: &[String]) -> std::io::Result<()> {
    validate_elevation_operation(operation, args)?;
    elevate_if_needed(args).map_err(std::io::Error::other)
}

fn validate_elevation_operation(operation: &str, args: &[String]) -> std::io::Result<()> {
    const ALLOWED_ROOT_OPS: &[&str] = &["install", "remove", "upgrade", "update", "sync", "clean"];

    if !ALLOWED_ROOT_OPS.contains(&operation) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("Operation '{operation}' is not whitelisted for root privileges"),
        ));
    }

    if args.get(1).map(String::as_str) != Some(operation) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Requested operation does not match the command to elevate",
        ));
    }

    for arg in args.iter().skip(2) {
        if arg.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Elevation arguments must not contain empty tokens",
            ));
        }
        if arg.chars().any(char::is_control) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Elevation arguments must not contain control characters",
            ));
        }
        if arg.starts_with(crate::core::security::policy::POLICY_MARKER) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Elevation arguments must not contain policy handoff markers",
            ));
        }
        if arg == ELEVATED_MARKER || arg == FLOW_PARENT_RECORDS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Elevation arguments must not contain internal elevation markers",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod elevate_wrapper_tests {
    use super::*;

    #[test]
    #[serial_test::serial]
    fn elevate_if_needed_and_elevate_for_operation_wrappers_execute_safely() {
        let args = vec!["omg".to_string(), "sync".to_string()];
        temp_env::with_var("CARGO_PRIMARY_PACKAGE", Some("1"), || {
            let _ = elevate_if_needed(&args);
            let _ = elevate_for_operation("sync", &args);
        });
    }

    #[test]
    fn validate_elevation_operation_rejects_flow_parent_records_marker() {
        let args = vec![
            "omg".to_string(),
            "install".to_string(),
            FLOW_PARENT_RECORDS.to_string(),
            "ripgrep".to_string(),
        ];
        let err = validate_elevation_operation("install", &args)
            .expect_err("FLOW_PARENT_RECORDS marker must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }
}

#[cfg(all(test, unix))]
mod trusted_program_tests;

#[cfg(all(test, target_os = "linux"))]
mod elevation_path_tests;
