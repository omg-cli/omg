//! Daemon status display for OMG CLI
//!
//! Shows detailed daemon information including uptime, metrics, and health.

#[cfg(unix)]
use anyhow::Context as _;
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
        run_at(crate::core::paths::socket_path(), false).await
    }
}

#[cfg(unix)]
fn report_connect_failure(error: &anyhow::Error, socket_uid: u32, current_uid: u32) {
    println!("  {} Failed to connect to daemon", style::error("✗"));
    eprintln!(
        "    Error: {}",
        style::sanitize_terminal_text(&error.to_string())
    );
    eprintln!();

    if socket_uid != current_uid {
        eprintln!(
            "  {} Daemon socket is owned by another user; refusing to connect",
            style::warning("⚠")
        );
        eprintln!("    The daemon may have been started by a different user.");
    }
}

#[cfg(unix)]
async fn run_at(socket_path: std::path::PathBuf, probe_direct: bool) -> Result<()> {
    println!("{}", style::header("OMG Daemon Status"));
    println!();

    let socket_label = style::sanitize_terminal_text(&socket_path.display().to_string());
    let socket_uid = match socket_owner(&socket_path) {
        Ok(Some(uid)) => uid,
        Err(error) => {
            let safe_error = style::sanitize_terminal_text(&error.to_string());
            eprintln!(
                "  {} Cannot inspect daemon socket at {socket_label}: {safe_error}",
                style::error("✗"),
            );
            anyhow::bail!("Cannot inspect daemon socket at {socket_label}: {safe_error}");
        }
        Ok(None) => {
            println!("  {} Daemon socket not found", style::error("✗"));
            println!("    Path: {socket_label}");
            println!();
            println!(
                "  {} Run 'omg daemon' to start the daemon",
                style::dim("Tip:")
            );
            anyhow::bail!("Daemon socket not found at {socket_label}");
        }
    };

    // Try to connect
    let connect_result = if probe_direct {
        DaemonClient::probe_socket(socket_path).await
    } else {
        DaemonClient::connect_to(socket_path).await
    };
    let mut client = match connect_result {
        Ok(c) => c,
        Err(e) => {
            let current_uid = rustix::process::getuid().as_raw();
            report_connect_failure(&e, socket_uid, current_uid);
            return Err(e).context("Failed to connect to daemon");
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
            return Err(e).context("Daemon not responding");
        }
    }

    println!("    Socket: {socket_label}");

    let mut rpc_failed = false;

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
            rpc_failed = true;
            eprintln!("  {} Unexpected response from daemon", style::warning("⚠"));
        }
        Err(e) => {
            rpc_failed = true;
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
        rpc_failed = true;
        eprintln!(
            "  {} Failed to get package cache status from daemon",
            style::warning("⚠")
        );
    }

    println!();
    if rpc_failed {
        anyhow::bail!("Daemon status query reported one or more RPC failures");
    }
    Ok(())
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

    #[cfg(unix)]
    #[tokio::test]
    async fn run_at_handles_invalid_socket_connect_error_ping_error_and_bad_responses() -> Result<()>
    {
        use crate::daemon::protocol::{Response, encode_frame, split_frame};
        use futures::{SinkExt as _, StreamExt as _};
        use std::os::unix::fs::PermissionsExt as _;
        use tokio::net::UnixListener;
        use tokio_util::codec::{Framed, LengthDelimitedCodec};

        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;

        // 0. Missing socket -> socket_owner Ok(None) branch must fail
        let missing = dir.path().join("missing.sock");
        assert!(
            run_at(missing, true).await.is_err(),
            "missing socket must return an error"
        );

        // 1. Regular file at socket path -> socket_owner Err branch
        let reg = dir.path().join("not-a-sock");
        std::fs::write(&reg, b"x")?;
        assert!(
            run_at(reg, true).await.is_err(),
            "non-socket path must return an error"
        );

        // 2. Stale socket (listener dropped) -> connect Err branch + foreign UID warning
        let stale = dir.path().join("stale.sock");
        let stale_listener = std::os::unix::net::UnixListener::bind(&stale)?;
        drop(stale_listener);
        assert!(
            run_at(stale, true).await.is_err(),
            "stale socket must return an error"
        );
        report_connect_failure(&anyhow::anyhow!("refused"), 99999, 1000);

        // 3. Socket closes immediately on ping -> ping Err branch
        let drop_sock = dir.path().join("drop.sock");
        let drop_listener = UnixListener::bind(&drop_sock)?;
        let drop_task = tokio::spawn(async move {
            let (stream, _) = drop_listener.accept().await.expect("accept");
            drop(stream);
        });
        assert!(
            run_at(drop_sock, true).await.is_err(),
            "ping failure must return an error"
        );
        drop_task.await?;

        // 4. Ping ok, Metrics returns unexpected Ping variant, Status returns Error
        let weird_sock = dir.path().join("weird.sock");
        let weird_listener = UnixListener::bind(&weird_sock)?;
        let weird_task = tokio::spawn(async move {
            let (stream, _) = weird_listener.accept().await.expect("accept");
            let mut framed = Framed::new(stream, LengthDelimitedCodec::new());
            for reply in [
                Response::Success {
                    id: 1,
                    result: ResponseResult::Ping("pong".into()),
                },
                Response::Success {
                    id: 0,
                    result: ResponseResult::Ping("unexpected".into()),
                },
                Response::Error {
                    id: 0,
                    code: -1,
                    message: "status failed".into(),
                },
            ] {
                let req_bytes = framed.next().await.expect("frame").expect("bytes");
                let (_, payload) = split_frame(&req_bytes).expect("split");
                let _req: Request = bitcode::deserialize(payload).expect("decode");
                framed
                    .send(encode_frame(&reply).expect("encode").into())
                    .await
                    .expect("send");
            }
        });
        assert!(
            run_at(weird_sock, true).await.is_err(),
            "unexpected metrics response and status error must return an error"
        );
        weird_task.await?;

        // 5. Ping ok, Metrics returns Error, Status returns Error
        let err_sock = dir.path().join("err.sock");
        let err_listener = UnixListener::bind(&err_sock)?;
        let err_task = tokio::spawn(async move {
            let (stream, _) = err_listener.accept().await.expect("accept");
            let mut framed = Framed::new(stream, LengthDelimitedCodec::new());
            for reply in [
                Response::Success {
                    id: 1,
                    result: ResponseResult::Ping("pong".into()),
                },
                Response::Error {
                    id: 0,
                    code: -1,
                    message: "metrics failed".into(),
                },
                Response::Error {
                    id: 0,
                    code: -1,
                    message: "status failed".into(),
                },
            ] {
                let req_bytes = framed.next().await.expect("frame").expect("bytes");
                let (_, payload) = split_frame(&req_bytes).expect("split");
                let _req: Request = bitcode::deserialize(payload).expect("decode");
                framed
                    .send(encode_frame(&reply).expect("encode").into())
                    .await
                    .expect("send");
            }
        });
        assert!(
            run_at(err_sock, true).await.is_err(),
            "metrics and status errors must return an error"
        );
        err_task.await?;

        // 6. Ping ok, Metrics returns Error, Status succeeds -> partial failure still returns Err
        let partial_sock = dir.path().join("partial.sock");
        let partial_listener = UnixListener::bind(&partial_sock)?;
        let partial_task = tokio::spawn(async move {
            let (stream, _) = partial_listener.accept().await.expect("accept");
            let mut framed = Framed::new(stream, LengthDelimitedCodec::new());
            for reply in [
                Response::Success {
                    id: 1,
                    result: ResponseResult::Ping("pong".into()),
                },
                Response::Error {
                    id: 0,
                    code: -1,
                    message: "skip metrics".into(),
                },
                Response::Success {
                    id: 0,
                    result: ResponseResult::Status(crate::daemon::protocol::StatusResult {
                        total_packages: 10,
                        explicit_packages: 5,
                        orphan_packages: 2,
                        updates_available: 0,
                        security_vulnerabilities: 0,
                        vulnerabilities_scanned: true,
                        security_unknown_packages: Some(0),
                        runtime_versions: Vec::new(),
                    }),
                },
            ] {
                let req_bytes = framed.next().await.expect("frame").expect("bytes");
                let (_, payload) = split_frame(&req_bytes).expect("split");
                let _req: Request = bitcode::deserialize(payload).expect("decode");
                framed
                    .send(encode_frame(&reply).expect("encode").into())
                    .await
                    .expect("send");
            }
        });
        assert!(
            run_at(partial_sock, true).await.is_err(),
            "partial RPC failure must return an error"
        );
        partial_task.await?;

        // 7. Ping, Metrics, and Status all succeed -> returns Ok(())
        let ok_sock = dir.path().join("ok.sock");
        let ok_listener = UnixListener::bind(&ok_sock)?;
        let ok_task = tokio::spawn(async move {
            let (stream, _) = ok_listener.accept().await.expect("accept");
            let mut framed = Framed::new(stream, LengthDelimitedCodec::new());
            for reply in [
                Response::Success {
                    id: 1,
                    result: ResponseResult::Ping("pong".into()),
                },
                Response::Success {
                    id: 0,
                    result: ResponseResult::Metrics(
                        crate::core::metrics::GLOBAL_METRICS.snapshot(),
                    ),
                },
                Response::Success {
                    id: 0,
                    result: ResponseResult::Status(crate::daemon::protocol::StatusResult {
                        total_packages: 10,
                        explicit_packages: 5,
                        orphan_packages: 2,
                        updates_available: 0,
                        security_vulnerabilities: 0,
                        vulnerabilities_scanned: true,
                        security_unknown_packages: Some(0),
                        runtime_versions: Vec::new(),
                    }),
                },
            ] {
                let req_bytes = framed.next().await.expect("frame").expect("bytes");
                let (_, payload) = split_frame(&req_bytes).expect("split");
                let _req: Request = bitcode::deserialize(payload).expect("decode");
                framed
                    .send(encode_frame(&reply).expect("encode").into())
                    .await
                    .expect("send");
            }
        });
        run_at(ok_sock, true).await?;
        ok_task.await?;

        Ok(())
    }
}
