//! System health diagnostics (`omg doctor`) and turbo mode setup.

mod infra;
mod network;
mod turbo;

use anyhow::{Context, Result};

use crate::cli::style;
#[cfg(unix)]
use crate::core::client::DaemonClient;
use crate::core::env::distro::{Distro, detect_distro};

pub use turbo::enable_turbo_mode;

#[cfg(any(feature = "macos", target_os = "macos"))]
use infra::check_macos_infra;
use infra::{check_arch_infra, check_debian_infra, check_fedora_infra};
use network::{check_internet, check_network};

#[cfg(all(test, feature = "arch"))]
use infra::{
    alpm_health_issue_count, any_manager_running, check_pacman_lock, check_pacman_lock_with,
    package_manager_running,
};
#[cfg(all(test, any(feature = "debian", feature = "debian-pure")))]
use infra::{check_debian_infra_at, debian_health_label};
#[cfg(test)]
use infra::{
    check_fedora_installed_db, check_fedora_package_db, dnf_check_details, fedora_package_db_output,
};
#[cfg(all(test, any(feature = "macos", target_os = "macos")))]
use infra::{check_homebrew_paths, query_homebrew_path};
#[cfg(all(test, any(feature = "macos", target_os = "macos")))]
use network::validate_homebrew_api_response;
#[cfg(test)]
use network::{
    ARCH_MIRROR_ENDPOINTS, EndpointProbe, GENERIC_MIRROR_ENDPOINTS, check_mirror,
    count_usable_dns_addresses, mirror_status_is_issue, network_targets, probe_connectivity,
    probe_connectivity_once, probe_connectivity_with_retry, probe_endpoint,
};
#[cfg(all(test, target_os = "linux"))]
use turbo::file_has_capability_xattr;

// EOL data lives in `runtimes::eol` (shared with security.rs).

/// Run all health checks
///
/// Exit contract (W3-A-03): `Ok(())` when the system is healthy (0 issues),
/// `Err` when any issue was found, so automation can detect failure — the
/// process exits 0 healthy / 1 on found issues.
pub async fn run(network: bool, eol: bool) -> Result<()> {
    println!(
        "{} Checking system health...\n",
        style::header("OMG Doctor")
    );

    let mut issues = 0;
    let mut warnings = 0;
    let distro = detected_distro();
    let arch_backend = matches!(distro, Distro::Arch);

    // 1. OS and compiled backend must agree. A copied binary with the wrong
    //    feature set must not advertise a healthy package manager.
    match crate::package_managers::resolve_backend() {
        Ok(_) => {
            if let Some(label) = supported_distro_label(distro) {
                println!("  {}", style::success(label));
            } else {
                println!(
                    "  {}",
                    style::warning("Unsupported system detected (no package-manager backend)")
                );
                issues += 1;
            }
        }
        Err(error) => {
            println!(
                "  {} Package backend unavailable: {error}",
                style::error("✗")
            );
            issues += 1;
            // Native infrastructure checks are meaningful only when this
            // binary can actually operate the detected host backend.
            return finish_doctor(issues, warnings);
        }
    }

    // 2. Internet Connectivity (basic check)
    match check_internet(distro).await {
        Ok(endpoint) => println!(
            "  {}",
            style::success(&format!("Internet connectivity ({endpoint} reachable)"))
        ),
        Err([(first, first_result), (second, second_result)]) => {
            println!(
                "  {}",
                style::error(&format!(
                    "Connectivity probes failed ({first}: {}; {second}: {})",
                    first_result.diagnostic(),
                    second_result.diagnostic()
                ))
            );
            issues += 1;
        }
    }

    // 3. Executables required by the selected backend. Privileged operations
    //    resolve root-controlled system tools independently of the caller's
    //    PATH; doctor must make its verdict using that same resolver. Runtime
    //    downloads and archive extraction use Rust libraries, not curl/tar.
    if matches!(distro, Distro::Debian | Distro::Ubuntu) {
        check_required_system_command("apt-get", &mut issues);
    }
    if matches!(
        distro,
        Distro::Arch | Distro::Debian | Distro::Ubuntu | Distro::Fedora
    ) && !crate::core::is_root()
    {
        check_required_system_command("sudo", &mut issues);
    }
    // Git supports project, hook, and team commands on every backend; Arch
    // additionally uses it for AUR checkouts. Neither is required to read or
    // mutate an official package database.
    if supported_distro_label(distro).is_some() {
        check_optional_command("git", "project and Git integration", &mut warnings);
    }
    if arch_backend {
        // Arch documents makepkg as part of pacman. base-devel supplies the
        // build tools for AUR packages; installing it does not repair a
        // missing makepkg executable.
        check_optional_command(
            "makepkg",
            "Arch AUR builds (provided by pacman)",
            &mut warnings,
        );
    }
    #[cfg(any(feature = "macos", target_os = "macos"))]
    if matches!(distro, Distro::MacOS) {
        issues += check_macos_infra().await;
    }

    // 3b. Backend-specific infrastructure (what the compiled backend itself
    //     reads — no invented checks).
    add_native_infra_issues(distro, &mut issues, check_fedora_infra()).await;

    // 4. Daemon Status. The daemon accelerates Linux reads; macOS uses its
    // direct Homebrew backend and should not warn users to start one.
    if matches!(distro, Distro::MacOS) {
        println!("  {}", style::dim("Daemon is not used on macOS"));
    } else {
        match check_daemon().await {
            DaemonStatus::Running => {
                println!("  {}", style::success("Daemon is running"));
            }
            DaemonStatus::Down => {
                println!(
                    "  {}",
                    style::warning("Daemon is not running (run 'omg daemon')")
                );
                warnings += 1;
            }
            DaemonStatus::SocketStale => {
                warnings += 1;
            }
        }
    }

    // 5. PATH Configuration
    match check_path() {
        PathStatus::Current => println!("  {}", style::success("PATH configured correctly")),
        PathStatus::Missing => {
            println!("  {}", style::error("omg executable not found on PATH"));
            issues += 1;
        }
        PathStatus::Shadowed(found) => {
            let found = style::sanitize_terminal_text(&found.display().to_string());
            println!(
                "  {}",
                style::error(&format!(
                    "PATH resolves a different omg executable first: \"{found}\""
                ))
            );
            issues += 1;
        }
        PathStatus::Unverifiable => {
            println!(
                "  {}",
                style::error("Could not verify the omg executable on PATH")
            );
            issues += 1;
        }
    }

    // 6. Shell Hook. A missing hook only costs shell integration,
    // so it warns without failing the run.
    if check_shell_hook() {
        println!("  {}", style::success("Shell hook active"));
    } else {
        println!(
            "  {}",
            style::warning("Shell hook not found in your login shell's rc file (run 'omg init')")
        );
        warnings += 1;
    }

    // 7. Network diagnostics (if requested)
    if network {
        println!();
        println!("{}", style::header("Network Diagnostics"));
        issues += check_network(distro).await;
    }

    // 8. EOL runtime checks (if requested)
    if eol {
        println!();
        println!("{}", style::header("Runtime EOL Status"));
        issues += check_eol_runtimes()?;
    }

    finish_doctor(issues, warnings)
}

/// Print the verdict and select the exit outcome (W3-A-03): healthy runs
/// return `Ok(())` (exit 0); found issues return `Err` so the process exits
/// nonzero (1) and automation can detect failure. Warnings never fail the
/// run, but the verdict names them so a warning never hides behind
/// "healthy".
fn finish_doctor(issues: usize, warnings: usize) -> Result<()> {
    println!();
    if issues == 0 {
        if warnings == 0 {
            println!("{}", style::success("System is healthy! Ready to rock."));
        } else {
            println!(
                "{} System is healthy with {} warning(s).",
                style::success("✓"),
                warnings
            );
        }
        Ok(())
    } else {
        println!(
            "{} Found {} issue(s). Please review.",
            style::warning("→"),
            issues
        );
        Err(anyhow::anyhow!("doctor found {issues} health issue(s)"))
    }
}

/// Add backend health failures to the same count that controls the CLI verdict.
async fn add_native_infra_issues(
    distro: Distro,
    issues: &mut usize,
    fedora_check: impl std::future::Future<Output = usize>,
) {
    *issues += match distro {
        Distro::Debian | Distro::Ubuntu => check_debian_infra(),
        Distro::Arch => check_arch_infra().await,
        Distro::Fedora => fedora_check.await,
        Distro::MacOS | Distro::Unknown => 0,
    };
}

/// Distro detected for this doctor run.
///
/// Test mode mirrors the mock-backend default (`arch`) when
/// `OMG_TEST_DISTRO` is unset, so doctor output is hermetic regardless of
/// the host OS.
fn detected_distro() -> Distro {
    if crate::core::paths::test_mode() {
        return std::env::var("OMG_TEST_DISTRO")
            .ok()
            .as_deref()
            .map_or(Distro::Arch, parse_test_distro);
    }
    detect_distro()
}

/// Parse an `OMG_TEST_DISTRO` value (same vocabulary as distro detection).
fn parse_test_distro(value: &str) -> Distro {
    match value.to_lowercase().as_str() {
        "arch" => Distro::Arch,
        "debian" => Distro::Debian,
        "ubuntu" => Distro::Ubuntu,
        "fedora" | "rhel" | "centos" | "rocky" | "alma" => Distro::Fedora,
        "macos" | "darwin" => Distro::MacOS,
        _ => Distro::Unknown,
    }
}

/// Success label for a supported distro (`None` = unsupported system).
fn supported_distro_label(distro: Distro) -> Option<&'static str> {
    match distro {
        Distro::Arch => Some("Arch Linux detected"),
        Distro::Debian | Distro::Ubuntu => Some("Debian/Ubuntu detected (apt backend)"),
        Distro::Fedora => Some("Fedora/RHEL detected (dnf backend)"),
        Distro::MacOS => Some("macOS detected (Homebrew backend)"),
        Distro::Unknown => None,
    }
}

/// Check for end-of-life runtimes
fn check_eol_runtimes() -> Result<usize> {
    let mut issues = 0;
    let mut probed = 0;
    let mut unknown = 0;
    let now = jiff::Timestamp::now();
    let warning_ts = crate::runtimes::eol::eol_warning_cutoff(now)
        .context("Failed to compute EOL warning window")?;

    // Get installed runtime versions
    let runtimes = [
        "node", "python", "rust", "go", "ruby", "java", "bun", "deno",
    ];

    for runtime in &runtimes {
        if let Some(version) = crate::runtimes::probe_version(runtime) {
            probed += 1;
            // Check against EOL dates. The canonical table is application
            // data, so malformed dates are a defect and must not silently
            // classify an unsupported runtime as healthy.
            let mut eol_warning = None;

            let components = crate::runtimes::eol::version_components(&version);
            let Some(entry) = crate::runtimes::eol::find_eol_entry(runtime, &components) else {
                println!(
                    "  {} {} {} - {}",
                    style::warning("?"),
                    style::runtime(runtime),
                    style::version(&version),
                    style::dim("Support data unavailable")
                );
                unknown += 1;
                continue;
            };
            let eol_date =
                jiff::civil::Date::strptime("%Y-%m-%d", entry.eol_date).with_context(|| {
                    format!(
                        "Invalid EOL date {:?} for {runtime} in the canonical runtime table",
                        entry.eol_date
                    )
                })?;
            let zoned = eol_date
                .at(0, 0, 0, 0)
                .to_zoned(jiff::tz::TimeZone::UTC)
                .context("Failed to convert runtime EOL date to UTC")?;
            let eol_timestamp = zoned.timestamp();
            if now > eol_timestamp {
                eol_warning = Some(format!("EOL since {}", entry.eol_date));
            } else if warning_ts > eol_timestamp {
                eol_warning = Some(format!("EOL on {}", entry.eol_date));
            }

            if let Some(warning) = eol_warning {
                println!(
                    "  {} {} {} - {}",
                    style::warning("⚠"),
                    style::runtime(runtime),
                    style::version(&version),
                    style::error(&warning)
                );
                issues += 1;
            } else {
                println!(
                    "  {} {} {}",
                    style::success("✓"),
                    style::runtime(runtime),
                    style::version(&version)
                );
            }
        }
    }

    if probed == 0 {
        println!("  {}", style::dim("No managed runtimes were detected."));
    } else if issues == 0 && unknown == 0 {
        println!(
            "  {}",
            style::dim("All detected runtimes are within support period.")
        );
    }

    Ok(issues)
}

fn check_optional_command(cmd: &str, purpose: &str, warnings: &mut usize) {
    let available = if crate::core::paths::test_mode() {
        true
    } else {
        which::which(cmd).is_ok()
    };
    if available {
        println!(
            "  {}",
            style::success(&format!("Optional tool available: {cmd}"))
        );
    } else {
        println!(
            "  {}",
            style::warning(&format!("Optional tool unavailable: {cmd} ({purpose})"))
        );
        *warnings += 1;
    }
}

fn check_required_system_command(cmd: &str, issues: &mut usize) {
    if crate::core::paths::test_mode() {
        println!("  {}", style::success(&format!("Found dependency: {cmd}")));
        return;
    }
    if crate::core::privilege::root_controlled_program_path(cmd).is_ok() {
        println!("  {}", style::success(&format!("Found dependency: {cmd}")));
    } else {
        println!("  {}", style::error(&format!("Missing dependency: {cmd}")));
        *issues += 1;
    }
}

/// Daemon reachability. `Down` means no socket at all; `SocketStale`
/// means a socket file exists but no daemon answers behind it. Both warn
/// without failing the run: the daemon only accelerates reads.
#[derive(Debug, PartialEq, Eq)]
enum DaemonStatus {
    Running,
    Down,
    SocketStale,
}

async fn check_daemon() -> DaemonStatus {
    if crate::core::paths::test_mode() {
        return DaemonStatus::Running;
    }

    #[cfg(not(unix))]
    {
        // Daemon not supported on Windows
        return DaemonStatus::Down;
    }

    #[cfg(unix)]
    match tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let mut client = DaemonClient::connect().await?;
        client.ping().await
    })
    .await
    {
        Ok(Ok(_)) => DaemonStatus::Running,
        Err(_) => {
            println!(
                "    {} Daemon socket accepted connection, but ping timed out (unresponsive)",
                style::warning("⚠"),
            );
            DaemonStatus::SocketStale
        }
        Ok(Err(e)) => {
            // Provide diagnostic feedback without following symlinks.
            let socket_path = crate::core::paths::socket_path();
            if let Ok(meta) = std::fs::symlink_metadata(&socket_path) {
                use std::os::unix::fs::MetadataExt;
                let socket_uid = meta.uid();
                let current_uid = rustix::process::getuid().as_raw();

                if socket_uid != current_uid {
                    println!(
                        "    {} Socket exists at {}, but belongs to UID {} (you are UID {})",
                        style::error("✗"),
                        socket_path.display(),
                        socket_uid,
                        current_uid
                    );
                    println!(
                        "      Hint: The daemon was likely started by a different user. Try restarting it."
                    );
                    return DaemonStatus::SocketStale;
                }

                println!(
                    "    {} Socket exists at {}, but connection failed: {:#}",
                    style::warning("⚠"),
                    socket_path.display(),
                    e
                );
                DaemonStatus::SocketStale
            } else {
                // Check if we can find it in common locations despite environment
                let uid = rustix::process::getuid().as_raw();
                let common_path = std::path::PathBuf::from(format!("/run/user/{uid}/omg.sock"));
                if std::fs::symlink_metadata(&common_path).is_ok() {
                    println!(
                        "    {} Daemon socket found at {} but client failed to connect!",
                        style::warning("⚠"),
                        common_path.display()
                    );
                    println!("      Hint: Check if the daemon process is actually alive.");
                    DaemonStatus::SocketStale
                } else {
                    DaemonStatus::Down
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum PathStatus {
    Current,
    Missing,
    Shadowed(std::path::PathBuf),
    Unverifiable,
}

fn check_path() -> PathStatus {
    if crate::core::paths::test_mode() {
        return PathStatus::Current;
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return PathStatus::Missing;
    };
    let (Ok(cwd), Ok(current_exe)) = (std::env::current_dir(), std::env::current_exe()) else {
        return PathStatus::Unverifiable;
    };
    path_status(&path_var, &cwd, &current_exe)
}

fn path_status(
    path_var: &std::ffi::OsStr,
    cwd: &std::path::Path,
    current_exe: &std::path::Path,
) -> PathStatus {
    // Shell lookup uses the first runnable match, including relative PATH
    // entries. Resolve each entry against the caller's cwd before probing so
    // this stays testable without changing the process-wide working directory.
    for entry in std::env::split_paths(path_var) {
        let directory = if entry.is_absolute() {
            entry
        } else {
            cwd.join(entry)
        };
        let Ok(mut matches) = which::which_in_global("omg", Some(directory.as_os_str())) else {
            continue;
        };
        let Some(found) = matches.next() else {
            continue;
        };
        // `which` decides executability from mode bits alone, so a directory
        // carrying any execute bit can be returned as a match. A directory is
        // not a runnable `omg`; keep searching the remaining PATH entries.
        if !found.is_file() {
            continue;
        }
        return match same_executable_file(&found, current_exe) {
            Some(true) => PathStatus::Current,
            Some(false) => PathStatus::Shadowed(found),
            None => PathStatus::Unverifiable,
        };
    }
    PathStatus::Missing
}

#[cfg(unix)]
fn same_executable_file(found: &std::path::Path, running: &std::path::Path) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;

    let found = found.metadata().ok()?;
    let running = running.metadata().ok()?;
    Some(found.dev() == running.dev() && found.ino() == running.ino())
}

#[cfg(not(unix))]
fn same_executable_file(found: &std::path::Path, running: &std::path::Path) -> Option<bool> {
    Some(found.canonicalize().ok()? == running.canonicalize().ok()?)
}

fn check_shell_hook() -> bool {
    if crate::core::paths::test_mode() {
        return true;
    }
    // A doctor subshell cannot inspect live shell functions, so verify the
    // hook the same way `omg init` installs it: $SHELL's rc file contains the
    // hook line. The previous stub was hard-wired to `true`, which made doctor
    // report "Shell hook active" unconditionally — false confidence in a
    // diagnostics tool.
    crate::cli::init::shell_from_env().is_some_and(crate::cli::init::shell_rc_has_hook)
}

#[cfg(all(test, any(feature = "debian", feature = "debian-pure")))]
mod debian_native_health_tests;
#[cfg(test)]
mod tests;
