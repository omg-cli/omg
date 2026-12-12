//! Daemon startup, readiness and metrics.

use crate::cli::style;
use anyhow::{Context, Result};
use std::process::{Command, Stdio};

/// Show system metrics in Prometheus format
pub async fn metrics() -> Result<()> {
    let response = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let mut client = crate::core::client::DaemonClient::connect().await.context(
            "Daemon not running. Performance metrics require the daemon (start it with: omg daemon)",
        )?;
        client
            .call(crate::daemon::protocol::Request::Metrics { id: 0 })
            .await
    })
    .await
    .context("Timed out waiting for daemon metrics")??;

    match response {
        crate::daemon::protocol::ResponseResult::Metrics(snapshot) => {
            // Output in Prometheus text format
            println!("# HELP omg_requests_total Total number of requests handled");
            println!("# TYPE omg_requests_total counter");
            println!("omg_requests_total {}", snapshot.requests_total);

            println!("# HELP omg_requests_failed_total Total number of failed requests");
            println!("# TYPE omg_requests_failed_total counter");
            println!("omg_requests_failed_total {}", snapshot.requests_failed);

            println!("# HELP omg_rate_limit_hits_total Total number of rate limit exceeded events");
            println!("# TYPE omg_rate_limit_hits_total counter");
            println!("omg_rate_limit_hits_total {}", snapshot.rate_limit_hits);

            println!(
                "# HELP omg_validation_failures_total Total number of input validation failures"
            );
            println!("# TYPE omg_validation_failures_total counter");
            println!(
                "omg_validation_failures_total {}",
                snapshot.validation_failures
            );

            println!("# HELP omg_active_connections Number of currently active client connections");
            println!("# TYPE omg_active_connections gauge");
            println!("omg_active_connections {}", snapshot.active_connections);

            println!(
                "# HELP omg_security_audit_requests_total Total number of security audits performed"
            );
            println!("# TYPE omg_security_audit_requests_total counter");
            println!(
                "omg_security_audit_requests_total {}",
                snapshot.security_audit_requests
            );

            println!(
                "# HELP omg_search_requests_total Package search requests handled by the daemon"
            );
            println!("# TYPE omg_search_requests_total counter");
            println!("omg_search_requests_total {}", snapshot.search_requests);

            println!("# HELP omg_info_requests_total Package info requests handled by the daemon");
            println!("# TYPE omg_info_requests_total counter");
            println!("omg_info_requests_total {}", snapshot.info_requests);

            println!("# HELP omg_bytes_received_total Total bytes received by daemon");
            println!("# TYPE omg_bytes_received_total counter");
            println!("omg_bytes_received_total {}", snapshot.bytes_received);

            println!("# HELP omg_bytes_sent_total Total bytes sent by daemon");
            println!("# TYPE omg_bytes_sent_total counter");
            println!("omg_bytes_sent_total {}", snapshot.bytes_sent);
        }
        _ => anyhow::bail!("Unexpected response from daemon"),
    }
    Ok(())
}

pub(super) fn detach_daemon_process(command: &mut Command) {
    use std::os::unix::process::CommandExt as _;

    command.stdin(Stdio::null()).process_group(0);
}

/// Start the daemon
pub fn daemon(foreground: bool) -> Result<()> {
    // Check if daemon is already running
    let socket_path = crate::core::client::default_socket_path();

    if let Ok(mut client) = crate::core::client::SyncDaemonClient::acquire()
        && client.ping().is_ok()
    {
        println!(
            "{} Daemon is already running at {}",
            style::success("✓"),
            socket_path.display()
        );
        return Ok(());
    }

    if foreground {
        // Honor --foreground: run omgd with inherited stdio and wait for it,
        // mirroring running `omgd` directly in the terminal.
        let mut command = Command::new(resolve_omgd_path()?);
        return run_daemon_foreground(&mut command);
    }

    {
        // SECURITY: never unlink the socket from the launcher. A live but
        // momentarily unresponsive daemon would lose its listening pathname,
        // and the replacement omgd would then fail its singleton lock —
        // leaving the original daemon unreachable. omgd itself verifies
        // staleness (type + ownership) under the singleton lock before any
        // removal.

        // Start daemon in background
        // Prefer the omgd binary next to the current executable
        // (ensures version match), falling back only to a root-controlled
        // system path.
        let omgd_path = resolve_omgd_path()?;

        let mut command = Command::new(omgd_path);
        command
            .arg("--")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        detach_daemon_process(&mut command);
        let status = command.spawn();

        let spawn = status.map(|_| ()).map_err(|e| e.to_string());
        // Poll for daemon readiness: 30 attempts × 100ms = 3 seconds max.
        // The daemon needs time to build its in-memory index and bind the socket,
        // which can take >500ms on large package databases.
        // NOTE: this is an intentional short synchronous block on the CLI's own
        // current-thread runtime; the command does nothing else while waiting and
        // the process exits right after, so no other task is starved.
        let ready = if spawn.is_ok() {
            crate::core::client::wait_for_daemon_ready(
                &socket_path,
                30,
                std::time::Duration::from_millis(100),
            )
        } else {
            false
        };

        daemon_start_result(spawn, ready, socket_path.exists())
    }
}

/// Resolve the omgd binary to launch without consulting the caller's PATH.
fn resolve_omgd_path() -> Result<std::path::PathBuf> {
    resolve_omgd_path_from(crate::core::paths::sibling_binary("omgd"), || {
        crate::core::privilege::root_controlled_program_path("omgd")
            .context("omgd is not installed beside omg or in a root-controlled system path")
    })
}

pub(super) fn resolve_omgd_path_from(
    sibling: Option<std::path::PathBuf>,
    trusted: impl FnOnce() -> Result<std::path::PathBuf>,
) -> Result<std::path::PathBuf> {
    sibling.map_or_else(trusted, Ok)
}

/// Run omgd in the foreground with inherited stdio, blocking until it exits.
pub(super) fn run_daemon_foreground(command: &mut Command) -> Result<()> {
    let status = command
        .status()
        .map_err(|e| anyhow::anyhow!("Failed to start daemon: {e}"))?;
    foreground_exit_result(status)
}

/// Map the foreground daemon's exit status to a CLI result: a nonzero exit
/// must surface as an error (nonzero CLI exit), never a silent success.
pub(super) fn foreground_exit_result(status: std::process::ExitStatus) -> Result<()> {
    if status.success() {
        Ok(())
    } else {
        anyhow::bail!("daemon exited with {status}")
    }
}

pub(super) fn daemon_start_result(
    spawn: Result<(), String>,
    ready: bool,
    socket_exists: bool,
) -> Result<()> {
    // Failure branches report through the error return only; the top-level
    // error handler prints it once (no duplicate println+bail reporting).
    match spawn {
        Ok(()) if ready => {
            println!("{} Daemon started", style::success("✓"));
            Ok(())
        }
        Ok(()) if socket_exists => {
            anyhow::bail!("Daemon started but not responding (check logs)")
        }
        Ok(()) => {
            anyhow::bail!("Daemon started but socket not created (check logs)")
        }
        Err(e) => {
            anyhow::bail!("Failed to start daemon: {e}")
        }
    }
}
