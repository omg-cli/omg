//! Read and render the system snapshot for the synchronous status command.

use crate::cli::style;
use crate::core::env::distro::use_debian_backend;
#[cfg(feature = "debian")]
use crate::package_managers::apt_get_system_status;
#[cfg(feature = "arch")]
use crate::package_managers::get_system_status;
#[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure"))]
use anyhow::Context;
use anyhow::Result;

#[cfg(unix)]
/// Convert runtime internal name to human-readable display label.
///
/// Maps short names like "node" to proper branding like "Node.js".
#[inline]
#[must_use]
fn runtime_display_name(name: &str) -> &str {
    match name {
        "node" => "Node.js",
        "python" => "Python",
        "rust" => "Rust",
        "go" => "Go",
        "bun" => "Bun",
        "java" => "Java",
        "ruby" => "Ruby",
        _ => name,
    }
}

type StatusSnapshot = (
    usize,
    usize,
    usize,
    usize,
    Option<(usize, usize)>,
    Option<Vec<(String, String)>>,
);

/// Read a status snapshot, failing closed when the underlying lookup fails.
/// A missing daemon or binary cache falls back to a direct query, but a failed
/// direct query is an error rather than a fake "healthy" zero report.
fn read_status_snapshot() -> Result<StatusSnapshot> {
    let backend = crate::package_managers::resolve_backend()?;
    // Use the same isolated fixture as JSON and async status. Native fast
    // readers may provide their own fixed test records and must not override
    // the explicit adapter (or read a real daemon cache in root-run tests).
    if backend == crate::package_managers::Backend::Mock {
        let counts = crate::package_managers::get_system_status()?;
        return Ok((counts.0, counts.1, counts.2, counts.3, None, None));
    }

    // ULTRA FAST: Try binary status file first (zero IPC, sub-ms). The path is
    // environment-selected, so read through the same parent-directory
    // validation the daemon applies before binding (csf_fdd4999c).
    if let Some(fast) = crate::core::fast_status::FastStatus::read_default() {
        return Ok((
            fast.total_packages as usize,
            fast.explicit_packages as usize,
            fast.orphan_packages as usize,
            fast.updates_available as usize,
            None,
            None,
        ));
    }

    if use_debian_backend() {
        #[cfg(feature = "debian")]
        {
            let s = apt_get_system_status().context("Failed to query system status from apt")?;
            return Ok((s.0, s.1, s.2, s.3, None, None));
        }
        #[cfg(not(feature = "debian"))]
        {
            anyhow::bail!("Debian backend is not compiled in");
        }
    }

    // Try the daemon on Unix, then fall back to the platform's direct query.
    #[cfg(unix)]
    if let Ok(mut client) = crate::core::client::SyncDaemonClient::acquire()
        && let Ok(crate::daemon::protocol::ResponseResult::Status(res)) =
            client.call(&crate::daemon::protocol::Request::Status { id: 0 })
    {
        return Ok((
            res.total_packages,
            res.explicit_packages,
            res.orphan_packages,
            res.updates_available,
            res.scanned_vulnerability_summary(),
            Some(res.runtime_versions),
        ));
    }

    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    if crate::core::env::distro::is_debian_like() {
        let s = crate::package_managers::debian_db::get_counts_fast()
            .context("Failed to query system status from the Debian package database")?;
        return Ok((s.0, s.1, s.2, s.3, None, None));
    }

    #[cfg(feature = "arch")]
    {
        let s = get_system_status().context("Failed to query system status via ALPM")?;
        Ok((s.0, s.1, s.2, s.3, None, None))
    }
    #[cfg(all(
        any(feature = "debian", feature = "debian-pure"),
        not(feature = "arch")
    ))]
    {
        let s = crate::package_managers::debian_db::get_counts_fast()
            .context("Failed to query system status from the Debian package database")?;
        Ok((s.0, s.1, s.2, s.3, None, None))
    }
    #[cfg(not(any(feature = "arch", feature = "debian", feature = "debian-pure")))]
    status_requires_backend()
}

#[cfg(any(
    not(any(feature = "arch", feature = "debian", feature = "debian-pure")),
    test
))]
pub(super) fn status_requires_backend() -> Result<StatusSnapshot> {
    anyhow::bail!("No supported package manager backend available")
}

pub fn status_sync() -> Result<()> {
    #[cfg(all(unix, feature = "fedora"))]
    if matches!(
        crate::package_managers::resolve_backend(),
        Ok(crate::package_managers::Backend::Fedora)
    ) {
        return crate::cli::tea::async_bridge::run_blocking_future(crate::cli::packages::status(
            false,
        ))?;
    }

    let (total, explicit, orphans, updates, security_vulnerabilities, cached_runtimes) =
        read_status_snapshot()?;

    let report = crate::cli::tea::StatusData {
        total_packages: total,
        explicit_packages: explicit,
        orphan_packages: orphans,
        updates_available: updates,
        advisory_coverage: security_vulnerabilities,
        ..crate::cli::tea::StatusData::default()
    };
    print_system_status(
        &report,
        cached_runtimes,
        #[cfg(unix)]
        false,
    );
    Ok(())
}

pub(in crate::cli) fn print_system_status(
    report: &crate::cli::tea::StatusData,
    cached_runtimes: Option<Vec<(String, String)>>,
    #[cfg(unix)] confirmed_running: bool,
) {
    print!("{}", report.render());

    // Daemon status: a stale socket node is not a running daemon.
    #[cfg(unix)]
    {
        let running = confirmed_running
            || crate::core::client::SyncDaemonClient::acquire()
                .and_then(|mut client| client.ping())
                .is_ok();
        if running {
            println!(
                "  {} {}",
                style::emphasis("Daemon"),
                style::positive("Running")
            );
        } else {
            println!("  {} {}", style::emphasis("Daemon"), style::dim("Offline"));
        }
    }

    // Runtimes - INSTANT FROM CACHE (Unix only, from daemon)
    #[cfg(unix)]
    {
        let versions = cached_runtimes.unwrap_or_else(|| {
            crate::runtimes::SUPPORTED_RUNTIMES
                .iter()
                .filter_map(|name| {
                    crate::runtimes::probe_version(name)
                        .map(|version| ((*name).to_string(), version))
                })
                .collect()
        });
        if !versions.is_empty() {
            println!("\n  {}", style::emphasis("Runtimes"));
            for (name, version) in &versions {
                println!(
                    "    {} {}",
                    style::sanitize_terminal_text(runtime_display_name(name)),
                    style::sanitize_terminal_text(version)
                );
            }
        }
    }

    #[cfg(not(unix))]
    let _ = cached_runtimes;

    if report.advisory_coverage != Some((0, 0)) {
        println!(
            "\n  Check vulnerabilities with {}",
            style::accent("omg audit")
        );
    }

    println!();
}
