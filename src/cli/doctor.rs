use anyhow::Result;

use crate::cli::style;
use crate::core::env::distro::{Distro, detect_distro};

mod arch;
mod debian;
mod environment;
mod eol;
mod fedora;
#[cfg(any(feature = "macos", target_os = "macos"))]
mod homebrew;
mod network;
mod turbo;

use arch::check_arch_infra;
use debian::check_debian_infra;
use environment::{
    DaemonStatus, PathStatus, check_daemon, check_optional_command, check_path,
    check_required_system_command, check_shell_hook,
};
use eol::check_eol_runtimes;
use fedora::check_fedora_infra;
#[cfg(any(feature = "macos", target_os = "macos"))]
use homebrew::check_macos_infra;
use network::{check_internet, check_network};
pub use turbo::enable_turbo_mode;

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

#[cfg(all(test, any(feature = "debian", feature = "debian-pure")))]
mod debian_native_health_tests;
#[cfg(test)]
mod tests;
