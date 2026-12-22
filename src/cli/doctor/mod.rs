//! System health diagnostics (`omg doctor`) and turbo mode setup.

mod infra;
mod network;
mod turbo;

use anyhow::Result;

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
    run_with_backend(network, eol, crate::package_managers::resolve_backend()).await
}

async fn run_with_backend(
    network: bool,
    eol: bool,
    backend: Result<crate::package_managers::Backend>,
) -> Result<()> {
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
    if !report_backend_status(distro, backend, &mut issues) {
        // Native infrastructure checks are meaningful only when this
        // binary can actually operate the detected host backend.
        return finish_doctor(issues, warnings);
    }

    // 2. Internet Connectivity (basic check)
    report_internet_status(check_internet(distro).await, &mut issues);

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
        report_daemon_status(check_daemon().await, &mut warnings);
    }

    // 5. PATH Configuration
    report_path_status(check_path(), &mut issues);

    // 6. Shell Hook. A missing hook only costs shell integration,
    // so it warns without failing the run.
    report_shell_hook_status(check_shell_hook(), &mut warnings);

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
        let (eol_issues, unknown) = check_eol_runtimes(crate::runtimes::probe_version)?;
        issues += eol_issues;
        warnings += unknown;
    }

    finish_doctor(issues, warnings)
}

fn report_backend_status(
    distro: Distro,
    backend: Result<crate::package_managers::Backend>,
    issues: &mut usize,
) -> bool {
    match backend {
        Ok(_) => {
            if let Some(label) = supported_distro_label(distro) {
                println!("  {}", style::success(label));
            } else {
                println!(
                    "  {}",
                    style::warning("Unsupported system detected (no package-manager backend)")
                );
                *issues += 1;
            }
            true
        }
        Err(error) => {
            println!(
                "  {} Package backend unavailable: {}",
                style::error("✗"),
                style::sanitize_terminal_text(&error.to_string())
            );
            *issues += 1;
            false
        }
    }
}

fn report_internet_status(
    result: std::result::Result<&'static str, [(&'static str, network::EndpointProbe); 2]>,
    issues: &mut usize,
) {
    match result {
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
            *issues += 1;
        }
    }
}

fn report_daemon_status(status: DaemonStatus, warnings: &mut usize) {
    match status {
        DaemonStatus::Running => {
            println!("  {}", style::success("Daemon is running"));
        }
        DaemonStatus::Down => {
            println!(
                "  {}",
                style::warning("Daemon is not running (run 'omg daemon')")
            );
            *warnings += 1;
        }
        DaemonStatus::SocketStale => {
            *warnings += 1;
        }
    }
}

fn report_path_status(status: PathStatus, issues: &mut usize) {
    match status {
        PathStatus::Current => println!("  {}", style::success("PATH configured correctly")),
        PathStatus::Missing => {
            println!("  {}", style::error("omg executable not found on PATH"));
            *issues += 1;
        }
        PathStatus::Shadowed(found) => {
            let found = style::sanitize_terminal_text(&found.display().to_string());
            println!(
                "  {}",
                style::error(&format!(
                    "PATH resolves a different omg executable first: \"{found}\""
                ))
            );
            *issues += 1;
        }
        PathStatus::Unverifiable => {
            println!(
                "  {}",
                style::error("Could not verify the omg executable on PATH")
            );
            *issues += 1;
        }
    }
}

fn report_shell_hook_status(active: bool, warnings: &mut usize) {
    if active {
        println!("  {}", style::success("Shell hook active"));
    } else {
        println!(
            "  {}",
            style::warning("Shell hook not found in your login shell's rc file (run 'omg init')")
        );
        *warnings += 1;
    }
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

/// Return lifecycle issues and runtimes with unknown support separately.
fn check_eol_runtimes(probe: impl Fn(&str) -> Option<String>) -> Result<(usize, usize)> {
    check_eol_runtimes_at(jiff::Timestamp::now(), probe)
}

fn check_eol_runtimes_at(
    now: jiff::Timestamp,
    probe: impl Fn(&str) -> Option<String>,
) -> Result<(usize, usize)> {
    use crate::runtimes::eol::{EolStatus, evaluate_eol_runtimes};

    let findings = evaluate_eol_runtimes(now, probe)?;
    let mut issues = 0;
    let mut unknown = 0;

    for finding in &findings {
        let displayed_version = style::version(&style::sanitize_terminal_text(&finding.version));
        match finding.status {
            EolStatus::Unknown => {
                println!(
                    "  {} {} {} - {}",
                    style::warning("?"),
                    style::runtime(finding.runtime),
                    displayed_version,
                    style::dim("Support data unavailable")
                );
                unknown += 1;
            }
            EolStatus::Eol => {
                let warning = format!("EOL since {}", finding.eol_date.unwrap_or("unknown"));
                println!(
                    "  {} {} {} - {}",
                    style::warning("⚠"),
                    style::runtime(finding.runtime),
                    displayed_version,
                    style::error(&warning)
                );
                issues += 1;
            }
            EolStatus::EndingSoon => {
                let warning = format!("EOL on {}", finding.eol_date.unwrap_or("unknown"));
                println!(
                    "  {} {} {} - {}",
                    style::warning("⚠"),
                    style::runtime(finding.runtime),
                    displayed_version,
                    style::error(&warning)
                );
                issues += 1;
            }
            EolStatus::Active => {
                println!(
                    "  {} {} {}",
                    style::success("✓"),
                    style::runtime(finding.runtime),
                    displayed_version
                );
            }
        }
    }

    if findings.is_empty() {
        println!("  {}", style::dim("No managed runtimes were detected."));
    } else if issues == 0 && unknown == 0 {
        println!(
            "  {}",
            style::dim("All detected runtimes are within support period.")
        );
    }

    Ok((issues, unknown))
}

fn check_optional_command(cmd: &str, purpose: &str, warnings: &mut usize) {
    if crate::core::paths::test_mode() || which::which(cmd).is_ok() {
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
    if crate::core::paths::test_mode()
        || crate::core::privilege::root_controlled_program_path(cmd).is_ok()
    {
        println!("  {}", style::success(&format!("Found dependency: {cmd}")));
    } else {
        println!("  {}", style::error(&format!("Missing dependency: {cmd}")));
        *issues += 1;
    }
}

/// Daemon reachability. `Down` means no socket at all; `SocketStale`
/// means a socket file exists but no daemon answers behind it. Both warn
/// without failing the run: the daemon only accelerates reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    {
        let uid = rustix::process::getuid().as_raw();
        let socket_path = crate::core::paths::socket_path();
        let common_path = std::path::PathBuf::from(format!("/run/user/{uid}/omg.sock"));
        check_daemon_with(
            std::time::Duration::from_secs(2),
            async { DaemonClient::connect().await?.ping().await },
            &socket_path,
            &common_path,
            uid,
        )
        .await
    }
}

#[cfg(unix)]
async fn check_daemon_with<T>(
    timeout: std::time::Duration,
    probe: impl std::future::Future<Output = Result<T>>,
    socket_path: &std::path::Path,
    common_path: &std::path::Path,
    current_uid: u32,
) -> DaemonStatus {
    match tokio::time::timeout(timeout, probe).await {
        Ok(Ok(_)) => DaemonStatus::Running,
        Err(_) => {
            println!(
                "    {} Daemon connection or ping timed out (unresponsive)",
                style::warning("⚠"),
            );
            DaemonStatus::SocketStale
        }
        Ok(Err(e)) => {
            // Provide diagnostic feedback without following symlinks.
            let safe_socket = style::sanitize_terminal_text(&socket_path.display().to_string());
            if let Ok(meta) = std::fs::symlink_metadata(socket_path) {
                use std::os::unix::fs::MetadataExt;
                let socket_uid = meta.uid();

                if socket_uid != current_uid {
                    println!(
                        "    {} Socket exists at {safe_socket}, but belongs to a different user",
                        style::error("✗"),
                    );
                    println!(
                        "      Hint: The daemon was likely started by a different user. Try restarting it."
                    );
                    return DaemonStatus::SocketStale;
                }

                println!(
                    "    {} Socket exists at {safe_socket}, but connection failed: {}",
                    style::warning("⚠"),
                    style::sanitize_terminal_text(&format!("{e:#}"))
                );
                DaemonStatus::SocketStale
            } else if std::fs::symlink_metadata(common_path).is_ok() {
                println!(
                    "    {} Daemon socket found at {} but client failed to connect!",
                    style::warning("⚠"),
                    style::sanitize_terminal_text(&common_path.display().to_string())
                );
                println!("      Hint: Check if the daemon process is actually alive.");
                DaemonStatus::SocketStale
            } else {
                DaemonStatus::Down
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
    check_path_from(
        std::env::var_os("PATH"),
        std::env::current_dir(),
        std::env::current_exe(),
    )
}

fn check_path_from(
    path_var: Option<std::ffi::OsString>,
    cwd: std::io::Result<std::path::PathBuf>,
    current_exe: std::io::Result<std::path::PathBuf>,
) -> PathStatus {
    let Some(path_var) = path_var else {
        return PathStatus::Missing;
    };
    let (Ok(cwd), Ok(current_exe)) = (cwd, current_exe) else {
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
        let Some(found) = which::which_in_global("omg", Some(directory.as_os_str()))
            .ok()
            .and_then(|mut matches| matches.next())
        else {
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

#[cfg(test)]
mod path_status_dir_tests {
    use super::*;

    #[test]
    fn path_status_skips_directory_named_omg() {
        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        nix::unistd::mkfifo(
            &dir.path().join("omg"),
            nix::sys::stat::Mode::from_bits_truncate(0o755),
        )
        .expect("fifo named omg");
        #[cfg(not(unix))]
        std::fs::create_dir(dir.path().join("omg")).expect("dir named omg");
        assert_eq!(
            path_status(
                dir.path().as_os_str(),
                dir.path(),
                std::path::Path::new("/nonexistent/omg"),
            ),
            PathStatus::Missing
        );
    }
}

#[cfg(all(test, any(feature = "debian", feature = "debian-pure")))]
mod debian_native_health_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod coverage_tests {
    use super::*;
    use std::path::PathBuf;

    #[tokio::test]
    async fn run_with_backend_reports_backend_failure_early() {
        let error = run_with_backend(false, false, Err(anyhow::anyhow!("no backend")))
            .await
            .expect_err("unavailable backend must fail doctor");
        assert!(error.to_string().contains("1 health issue"));
    }

    #[test]
    fn report_helpers_cover_all_status_and_warning_branches() {
        let mut issues = 0;
        assert!(report_backend_status(
            Distro::Unknown,
            Ok(crate::package_managers::Backend::Mock),
            &mut issues,
        ));
        assert_eq!(issues, 1);

        report_internet_status(
            Err([
                ("archlinux.org", EndpointProbe::HttpStatus(503)),
                ("kernel.org", EndpointProbe::RequestTimeout),
            ]),
            &mut issues,
        );
        assert_eq!(issues, 2);

        let mut warnings = 0;
        report_daemon_status(DaemonStatus::Running, &mut warnings);
        report_daemon_status(DaemonStatus::Down, &mut warnings);
        report_daemon_status(DaemonStatus::SocketStale, &mut warnings);
        assert_eq!(warnings, 2);

        report_path_status(PathStatus::Missing, &mut issues);
        report_path_status(
            PathStatus::Shadowed(PathBuf::from("/usr/local/bin/omg")),
            &mut issues,
        );
        report_path_status(PathStatus::Unverifiable, &mut issues);
        assert_eq!(issues, 5);

        report_shell_hook_status(false, &mut warnings);
        assert_eq!(warnings, 3);
    }

    #[test]
    fn eol_runtimes_cover_ending_soon_and_active_support_period() {
        let now: jiff::Timestamp = "2026-04-01T00:00:00Z".parse().expect("valid timestamp");
        let (issues, unknown) = check_eol_runtimes_at(now, |runtime| match runtime {
            "node" => Some("20.10.0".to_owned()),
            _ => None,
        })
        .expect("ending-soon runtime");
        assert_eq!((issues, unknown), (1, 0));

        let (issues, unknown) = check_eol_runtimes_at(now, |runtime| match runtime {
            "node" => Some("22.12.0".to_owned()),
            _ => None,
        })
        .expect("active runtime");
        assert_eq!((issues, unknown), (0, 0));
    }

    #[test]
    #[serial_test::serial]
    fn non_test_mode_checks_cover_missing_commands_distro_path_and_hook() {
        temp_env::with_vars(
            [("OMG_TEST_MODE", None::<&str>), ("SHELL", None::<&str>)],
            || {
                let _ = detected_distro();
                let mut warnings = 0;
                check_optional_command("__omg_missing_optional_tool__", "testing", &mut warnings);
                assert_eq!(warnings, 1);

                let mut issues = 0;
                check_required_system_command("__omg_missing_required_tool__", &mut issues);
                assert_eq!(issues, 1);

                assert!(!check_shell_hook());
                let _ = check_path();
            },
        );

        assert_eq!(
            check_path_from(
                None,
                Ok(PathBuf::from("/")),
                Ok(PathBuf::from("/usr/bin/omg")),
            ),
            PathStatus::Missing
        );
        assert_eq!(
            check_path_from(
                Some(std::ffi::OsString::from("/usr/bin")),
                Err(std::io::Error::other("no cwd")),
                Ok(PathBuf::from("/usr/bin/omg")),
            ),
            PathStatus::Unverifiable
        );
    }

    #[cfg(unix)]
    #[test]
    fn path_status_skips_missing_dirs_executable_directories_and_handles_unverifiable_exe() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().expect("tempdir");
        let missing_dir = root.path().join("does-not-exist");
        let dir_with_omg_subdir = root.path().join("dir-entry");
        let omg_subdir = dir_with_omg_subdir.join("omg");
        std::fs::create_dir_all(&omg_subdir).expect("create omg subdir");
        std::fs::set_permissions(&omg_subdir, std::fs::Permissions::from_mode(0o755))
            .expect("chmod omg subdir");

        let bin_dir = root.path().join("bin");
        std::fs::create_dir_all(&bin_dir).expect("create bin dir");
        let omg_bin = bin_dir.join("omg");
        std::fs::write(&omg_bin, b"#!/bin/sh\n").expect("write omg");
        std::fs::set_permissions(&omg_bin, std::fs::Permissions::from_mode(0o755))
            .expect("chmod omg");

        let joined = std::env::join_paths([&missing_dir, &dir_with_omg_subdir, &bin_dir])
            .expect("join PATH");
        assert_eq!(
            path_status(
                &joined,
                root.path(),
                &root.path().join("missing-current-exe")
            ),
            PathStatus::Unverifiable
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial]
    async fn daemon_check_covers_running_timeout_uid_mismatch_stale_and_down() {
        let root = tempfile::tempdir().expect("tempdir");
        let sock = root.path().join("omg.sock");
        let common = root.path().join("common.sock");
        let missing = root.path().join("missing.sock");
        std::fs::write(&sock, b"").expect("create sock file");
        std::fs::write(&common, b"").expect("create common file");
        let uid = rustix::process::getuid().as_raw();

        assert_eq!(
            check_daemon_with(
                std::time::Duration::from_secs(1),
                async { Ok::<(), anyhow::Error>(()) },
                &sock,
                &missing,
                uid,
            )
            .await,
            DaemonStatus::Running
        );
        assert_eq!(
            check_daemon_with(
                std::time::Duration::from_millis(1),
                std::future::pending::<Result<()>>(),
                &sock,
                &missing,
                uid,
            )
            .await,
            DaemonStatus::SocketStale
        );
        assert_eq!(
            check_daemon_with(
                std::time::Duration::from_secs(1),
                async { Err::<(), _>(anyhow::anyhow!("connect refused")) },
                &sock,
                &missing,
                uid.wrapping_add(1),
            )
            .await,
            DaemonStatus::SocketStale
        );
        assert_eq!(
            check_daemon_with(
                std::time::Duration::from_secs(1),
                async { Err::<(), _>(anyhow::anyhow!("connect refused")) },
                &sock,
                &missing,
                uid,
            )
            .await,
            DaemonStatus::SocketStale
        );
        assert_eq!(
            check_daemon_with(
                std::time::Duration::from_secs(1),
                async { Err::<(), _>(anyhow::anyhow!("connect refused")) },
                &missing,
                &common,
                uid,
            )
            .await,
            DaemonStatus::SocketStale
        );
        assert_eq!(
            check_daemon_with(
                std::time::Duration::from_secs(1),
                async { Err::<(), _>(anyhow::anyhow!("connect refused")) },
                &missing,
                &missing,
                uid,
            )
            .await,
            DaemonStatus::Down
        );

        let _ = check_daemon().await;
    }

    #[test]
    fn path_status_skips_directory_named_omg_in_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("omg")).expect("create omg dir");
        let running = dir.path().join("running-omg");
        std::fs::write(&running, b"bin").expect("write running bin");
        assert_eq!(
            path_status(dir.path().as_os_str(), dir.path(), &running),
            PathStatus::Missing
        );
    }
}
