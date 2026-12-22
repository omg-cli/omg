//! Turbo mode setup and legacy Linux file-capability cleanup.

#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::Result;

/// Inspect the actual file capability attribute, including an empty set.
#[cfg(target_os = "linux")]
pub(super) fn file_has_capability_xattr(exe: &std::path::Path) -> Result<bool> {
    interpret_capability_xattr(exe, rustix::fs::getxattr_query(exe, "security.capability"))
}

#[cfg(target_os = "linux")]
fn interpret_capability_xattr(
    exe: &std::path::Path,
    result: rustix::io::Result<usize>,
) -> Result<bool> {
    // Even a zero-length attribute is present and needs explicit cleanup.
    match result {
        Ok(_) => Ok(true),
        Err(error)
            if error == rustix::io::Errno::NODATA || error == rustix::io::Errno::OPNOTSUPP =>
        {
            Ok(false)
        }
        Err(error) => Err(error)
            .with_context(|| format!("Could not inspect file capabilities on {}", exe.display())),
    }
}

/// Enable turbo mode — SECURE REDESIGN (audit F-01, CRITICAL).
///
/// The old implementation ran `sudo setcap` on the omg binary, granting
/// CAP_DAC_OVERRIDE/CAP_FOWNER/CAP_CHOWN to EVERY local account on the
/// machine: any user could execute omg and exercise root-equivalent file
/// power. File capabilities cannot be scoped per-user, so this mode was a
/// privilege-escalation primitive on multi-user systems.
///
/// The replacement keeps the zero-friction goal without permanent privilege:
/// 1. removes any file capabilities previously granted by older versions,
/// 2. relies on sudo's credential cache + omg's sudoloop for near-zero-prompt
///    operation (the same model as yay/paru),
/// 3. explains that package operations retain their normal sudo authorization.
#[cfg(target_os = "linux")]
fn resolve_setcap_path() -> Result<std::path::PathBuf> {
    crate::core::privilege::root_controlled_program_path("setcap")
}

#[cfg(target_os = "linux")]
fn confirm_legacy_capability_cleanup() -> Result<bool> {
    Ok(dialoguer::Confirm::new()
        .with_prompt("Run `sudo setcap -r` on the omg binary?")
        .default(true)
        .interact()?)
}

#[cfg(target_os = "linux")]
pub fn enable_turbo_mode() -> Result<()> {
    let exe = std::env::current_exe()?;
    enable_turbo_mode_with(
        &exe,
        console::user_attended(),
        file_has_capability_xattr,
        confirm_legacy_capability_cleanup,
        || crate::core::privilege::system_command("sudo"),
        resolve_setcap_path,
    )
}

#[cfg(target_os = "linux")]
fn enable_turbo_mode_with(
    exe: &std::path::Path,
    attended: bool,
    mut has_capability_xattr: impl FnMut(&std::path::Path) -> Result<bool>,
    confirm_cleanup: impl FnOnce() -> Result<bool>,
    mut sudo_command: impl FnMut() -> Result<std::process::Command>,
    setcap_path: impl FnOnce() -> Result<std::path::PathBuf>,
) -> Result<()> {
    let safe_exe_path = crate::cli::style::sanitize_terminal_text(&exe.display().to_string());

    crate::cli::modern_ui::print_phase_header("⚡", "TURBO MODE", "Fast package operations");

    // An empty capability set is still an xattr and must be removed.
    let had_capabilities = has_capability_xattr(exe)?;
    if had_capabilities {
        println!(
            "  {} Removing legacy file capabilities from {safe_exe_path}...",
            crate::cli::style::accent("→"),
        );
        if attended && !confirm_cleanup()? {
            anyhow::bail!("Legacy file capabilities remain; turbo setup was not completed");
        }
    }

    // `sudo -v` is the documented validation operation. Cleanup alone does
    // not prove that credentials were warmed, and it may legitimately be
    // unnecessary when no legacy capability xattr exists.
    let mut validate = sudo_command()?;
    if !attended {
        validate.arg("-n").stdin(std::process::Stdio::null());
    }
    let status = validate
        .arg("-v")
        .status()
        .context("Could not run sudo credential validation")?;
    anyhow::ensure!(
        status.success(),
        "sudo credential validation failed; turbo setup was not completed"
    );

    if had_capabilities {
        let setcap = setcap_path()?;
        let status = sudo_command()?
            .arg("-n")
            .arg("--")
            .arg(setcap)
            .arg("-r")
            .arg(exe)
            .status()
            .context("Could not run legacy capability cleanup")?;
        anyhow::ensure!(status.success(), "Legacy capability cleanup failed");
    }
    anyhow::ensure!(
        !has_capability_xattr(exe)?,
        "Legacy file capabilities remain after cleanup"
    );
    let cached = sudo_command()?
        .args(["-N", "-n", "-v"])
        .stdin(std::process::Stdio::null())
        .status()
        .context("Could not inspect the sudo credential cache")?;
    anyhow::ensure!(
        cached.success(),
        "Sudo credentials are not cached; turbo setup was not completed"
    );
    println!(
        "  {} No file capabilities remain (or none were set)",
        crate::cli::style::positive("✓")
    );
    println!();

    println!(
        "  {} Sudo credentials validated for this session",
        crate::cli::style::accent("→")
    );
    println!(
        "    {} Sudo credential caching follows your administrator's timeout policy",
        crate::cli::style::dim("•")
    );
    println!(
        "    {} Native package-manager execution with exact arguments",
        crate::cli::style::dim("•")
    );
    println!(
        "    {} No permanent privileges granted to any binary",
        crate::cli::style::dim("•")
    );
    println!();

    println!(
        "  Authenticate when prompted. Broad passwordless package-manager rules grant unrestricted root authority."
    );

    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn enable_turbo_mode() -> Result<()> {
    println!();
    println!(
        "  {} Turbo mode is only available on Linux",
        crate::cli::style::info("ℹ")
    );
    println!();
    println!("  Prompt-light sudo credential caching is only available on Linux.");
    println!();
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod coverage_tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn noop_command() -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exit 0"]);
        command
    }

    #[test]
    fn turbo_mode_bails_when_user_declines_and_cleans_legacy_capabilities() {
        assert!(
            interpret_capability_xattr(Path::new("/usr/bin/omg"), Ok(0))
                .expect("present xattr returns true")
        );
        let stub_sudo = || Ok(noop_command());
        let stub_setcap = || Ok(PathBuf::from("/usr/bin/setcap"));
        let _ = confirm_legacy_capability_cleanup();
        let error = enable_turbo_mode_with(
            Path::new("/usr/bin/omg"),
            true,
            |_| Ok(true),
            || Ok(false),
            stub_sudo,
            stub_setcap,
        )
        .expect_err("declining legacy capability cleanup must fail");
        assert!(
            error
                .to_string()
                .contains("Legacy file capabilities remain")
        );

        let _ = resolve_setcap_path();
        let mut checks = 0_u8;
        enable_turbo_mode_with(
            Path::new("/usr/bin/omg"),
            true,
            |_| {
                checks += 1;
                Ok(checks == 1)
            },
            || Ok(true),
            stub_sudo,
            stub_setcap,
        )
        .expect("turbo setup with successful cleanup and cache check must succeed");
        assert_eq!(checks, 2);

        enable_turbo_mode_with(
            Path::new("/usr/bin/omg"),
            false,
            |_| Ok(false),
            || Ok(true),
            stub_sudo,
            stub_setcap,
        )
        .expect("unattended turbo setup without legacy capabilities must succeed");
    }
}
