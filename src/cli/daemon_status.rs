//! Daemon status display for OMG CLI
//!
//! Shows detailed daemon information including uptime, metrics, and health.

use anyhow::Result;

#[cfg(unix)]
use crate::cli::style;
#[cfg(unix)]
use crate::core::client::DaemonClient;
#[cfg(unix)]
use crate::core::format::format_bytes;
#[cfg(unix)]
use crate::daemon::protocol::{Request, ResponseResult};

#[cfg(unix)]
fn socket_owner(path: &std::path::Path) -> std::io::Result<Option<u32>> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => Ok(Some(meta.uid())),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected a Unix domain socket",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Display detailed daemon status
pub async fn run() -> Result<()> {
    #[cfg(not(unix))]
    {
        return daemon_requires_unix();
    }

    #[cfg(unix)]
    {
        println!("{}", style::header("OMG Daemon Status"));
        println!();

        let socket_path = crate::core::paths::socket_path();

        let socket_label = style::sanitize_terminal_text(&socket_path.display().to_string());
        let socket_uid = match socket_owner(&socket_path) {
            Ok(Some(uid)) => uid,
            Err(error) => {
                eprintln!(
                    "  {} Cannot inspect daemon socket at {socket_label}: {}",
                    style::error("✗"),
                    style::sanitize_terminal_text(&error.to_string())
                );
                return Ok(());
            }
            Ok(None) => {
                println!("  {} Daemon socket not found", style::error("✗"));
                println!("    Path: {socket_label}");
                println!();
                println!(
                    "  {} Run 'omg daemon' to start the daemon",
                    style::dim("Tip:")
                );
                return Ok(());
            }
        };

        // Try to connect
        let mut client = match DaemonClient::connect_to(socket_path).await {
            Ok(c) => c,
            Err(e) => {
                println!("  {} Failed to connect to daemon", style::error("✗"));
                eprintln!(
                    "    Error: {}",
                    style::sanitize_terminal_text(&e.to_string())
                );
                eprintln!();

                let current_uid = rustix::process::getuid().as_raw();

                if socket_uid != current_uid {
                    eprintln!(
                        "  {} Socket belongs to UID {} (you are UID {})",
                        style::warning("⚠"),
                        socket_uid,
                        current_uid
                    );
                    eprintln!("    The daemon may have been started by a different user.");
                }
                return Ok(());
            }
        };

        // Ping first to verify connection
        match client.ping().await {
            Ok(_) => {
                println!("  {} Daemon is running", style::success("✓"));
            }
            Err(e) => {
                eprintln!(
                    "  {} Daemon not responding: {}",
                    style::error("✗"),
                    style::sanitize_terminal_text(&e.to_string())
                );
                return Ok(());
            }
        }

        println!("    Socket: {socket_label}");

        // Get metrics
        match client.call(Request::Metrics { id: 0 }).await {
            Ok(ResponseResult::Metrics(metrics)) => {
                println!();
                println!("  {}", style::header("Metrics"));
                println!(
                    "    Requests total:     {}",
                    style::info(&metrics.requests_total.to_string())
                );
                println!(
                    "    Requests failed:    {}",
                    if metrics.requests_failed > 0 {
                        style::warning(&metrics.requests_failed.to_string())
                    } else {
                        style::success(&metrics.requests_failed.to_string())
                    }
                );
                println!(
                    "    Active connections: {}",
                    style::info(&metrics.active_connections.to_string())
                );
                println!(
                    "    Rate limit hits:    {}",
                    if metrics.rate_limit_hits > 0 {
                        style::warning(&metrics.rate_limit_hits.to_string())
                    } else {
                        style::dim(&metrics.rate_limit_hits.to_string())
                    }
                );
                println!(
                    "    Validation failures: {}",
                    if metrics.validation_failures > 0 {
                        style::warning(&metrics.validation_failures.to_string())
                    } else {
                        style::dim(&metrics.validation_failures.to_string())
                    }
                );
                println!(
                    "    Security audits:    {}",
                    style::dim(&metrics.security_audit_requests.to_string())
                );

                // Format bytes
                let bytes_recv = format_bytes(metrics.bytes_received);
                let bytes_sent = format_bytes(metrics.bytes_sent);
                println!("    Bytes received:     {}", style::dim(&bytes_recv));
                println!("    Bytes sent:         {}", style::dim(&bytes_sent));
            }
            Ok(_) => {
                eprintln!("  {} Unexpected response from daemon", style::warning("⚠"));
            }
            Err(e) => {
                eprintln!(
                    "  {} Failed to get metrics: {}",
                    style::warning("⚠"),
                    style::sanitize_terminal_text(&e.to_string())
                );
            }
        }

        // Get system status from daemon
        println!();
        if let Ok(ResponseResult::Status(status)) = client.call(Request::Status { id: 0 }).await {
            println!("  {}", style::header("Package Cache"));
            let total_str = status.total_packages.to_string();
            let explicit_str = status.explicit_packages.to_string();
            let orphan_str = status.orphan_packages.to_string();
            let updates_str = status.updates_available.to_string();
            println!("    Total packages:     {}", style::info(&total_str));
            println!("    Explicit packages:  {}", style::info(&explicit_str));
            println!(
                "    Orphan packages:    {}",
                if status.orphan_packages > 0 {
                    style::warning(&orphan_str)
                } else {
                    style::dim(&orphan_str)
                }
            );
            println!(
                "    Updates available:  {}",
                if status.updates_available > 0 {
                    style::warning(&updates_str)
                } else {
                    style::success("0")
                }
            );
            match status.scanned_vulnerability_summary() {
                Some((findings, unknown)) => {
                    println!(
                        "    Findings:           {}",
                        if findings == 0 {
                            style::info("0")
                        } else {
                            style::error(&findings.to_string())
                        }
                    );
                    println!(
                        "    Unassessed packages: {}",
                        if unknown == 0 {
                            style::info("0")
                        } else {
                            style::warning(&unknown.to_string())
                        }
                    );
                }
                None => println!("    Advisory coverage:  {}", style::dim("unreported")),
            }

            if !status.runtime_versions.is_empty() {
                println!();
                println!("  {}", style::header("Runtime Versions"));
                for (name, version) in &status.runtime_versions {
                    println!(
                        "    {}: {}",
                        style::runtime(&style::sanitize_terminal_text(name)),
                        style::version(&style::sanitize_terminal_text(version))
                    );
                }
            }
        } else {
            // Metrics failures are reported above; do the same for the
            // package-cache request instead of silently omitting the section.
            eprintln!(
                "  {} Failed to get package cache status from daemon",
                style::warning("⚠")
            );
        }

        println!();
        Ok(())
    }
}

#[cfg(any(not(unix), test))]
fn daemon_requires_unix() -> Result<()> {
    anyhow::bail!("The OMG daemon is not supported on this OS; it requires Unix domain sockets")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn socket_probe_distinguishes_missing_invalid_and_live_paths() -> Result<()> {
        use std::os::unix::{fs::symlink, net::UnixListener};

        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("omg.sock");
        assert_eq!(socket_owner(&socket)?, None);
        let link = directory.path().join("alias");
        symlink(&socket, &link)?;
        assert!(socket_owner(&link).is_err());
        let _listener = UnixListener::bind(&socket)?;
        assert_eq!(
            socket_owner(&socket)?,
            Some(rustix::process::getuid().as_raw())
        );
        assert!(socket_owner(&link).is_err());
        let file = directory.path().join("file");
        std::fs::write(&file, b"")?;
        assert!(socket_owner(&file).is_err());
        assert!(socket_owner(&file.join("socket")).is_err());
        Ok(())
    }

    #[test]
    fn daemon_status_without_unix_sockets_is_an_error() {
        let error = daemon_requires_unix()
            .expect_err("daemon status on a non-Unix OS must not look like success");
        assert!(
            error.to_string().contains("requires Unix domain sockets"),
            "got: {error}"
        );
    }
}
