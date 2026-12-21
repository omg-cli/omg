//! Turbo mode setup and legacy Linux file-capability cleanup.

#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::Result;

/// Inspect the actual file capability attribute, including an empty set.
#[cfg(target_os = "linux")]
pub(super) fn file_has_capability_xattr(exe: &std::path::Path) -> Result<bool> {
    // Even a zero-length attribute is present and needs explicit cleanup.
    match rustix::fs::getxattr_query(exe, "security.capability") {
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
pub fn enable_turbo_mode() -> Result<()> {
    let exe = std::env::current_exe()?;
    let safe_exe_path = crate::cli::style::sanitize_terminal_text(&exe.display().to_string());

    crate::cli::modern_ui::print_phase_header("⚡", "TURBO MODE", "Fast package operations");

    // An empty capability set is still an xattr and must be removed.
    let had_capabilities = file_has_capability_xattr(&exe)?;
    if had_capabilities {
        println!(
            "  {} Removing legacy file capabilities from {safe_exe_path}...",
            crate::cli::style::accent("→"),
        );
        if console::user_attended()
            && !dialoguer::Confirm::new()
                .with_prompt("Run `sudo setcap -r` on the omg binary?")
                .default(true)
                .interact()?
        {
            anyhow::bail!("Legacy file capabilities remain; turbo setup was not completed");
        }
    }

    // `sudo -v` is the documented validation operation. Cleanup alone does
    // not prove that credentials were warmed, and it may legitimately be
    // unnecessary when no legacy capability xattr exists.
    let attended = console::user_attended();
    let mut validate = crate::core::privilege::system_command("sudo")?;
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
        let setcap = crate::core::privilege::root_controlled_program_path("setcap")?;
        let status = crate::core::privilege::system_command("sudo")?
            .arg("-n")
            .arg("--")
            .arg(setcap)
            .arg("-r")
            .arg(&exe)
            .status()
            .context("Could not run legacy capability cleanup")?;
        anyhow::ensure!(status.success(), "Legacy capability cleanup failed");
    }
    anyhow::ensure!(
        !file_has_capability_xattr(&exe)?,
        "Legacy file capabilities remain after cleanup"
    );
    let cached = crate::core::privilege::system_command("sudo")?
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
