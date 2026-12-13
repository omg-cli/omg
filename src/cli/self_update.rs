//! `omg self-update` verifies and installs a matching CLI and daemon pair.

mod archive;
mod installation;
mod probe;
mod provenance;
mod release;

use anyhow::{Context, Result};
use owo_colors::OwoColorize;
use std::{env, fs};

use crate::cli::style;
#[cfg(feature = "arch")]
use crate::core::env::distro::{Distro, detect_distro};

use archive::extract_update_pair;
use installation::{InstalledCli, install_checked_update_pair};
use provenance::{refuse_unverified_provenance, verify_attestation};
pub(super) use release::fetch_latest_version;
use release::{fetch_release_archive, parse_version, release_artifact};

/// Update OMG to the latest version.
///
/// The latest version, archive, and checksum come from R2. The archive must
/// also pass GitHub's Sigstore attestation check before installation.
///
/// # Errors
///
/// Returns an error when the update check fails, the target version is not
/// newer (without `--force`), the artifact checksum sidecar is missing or
/// malformed, the download exceeds the size cap or its digest mismatches,
/// the attestation fails to verify, provenance cannot be verified (no `gh`)
/// without the explicit opt-in, or extraction / binary replacement fails.
pub async fn run(force: bool, version: Option<String>) -> Result<()> {
    // Pin the destination before any network work or candidate probes. The
    // version compiled into this process stops describing a replaced CLI.
    let current_exe = env::current_exe().context("Failed to find current executable path")?;
    let installed = InstalledCli::capture(&current_exe)?;
    // The pathname could already have been replaced between lookup and stat.
    #[cfg(target_os = "linux")]
    installed.verify_unchanged(&fs::metadata("/proc/self/exe")?)?;
    let current_version = parse_version(env!("CARGO_PKG_VERSION"))
        .context("built-in CARGO_PKG_VERSION is not valid semver")?;
    println!(
        "{} Checking for updates... (current: v{current_version})",
        style::runtime("OMG"),
    );

    #[cfg(feature = "arch")]
    if !force && detect_distro() == Distro::Arch && current_exe.starts_with("/usr/bin") {
        println!(
            "  {} Note: OMG is installed in system path ({})",
            style::maybe_color("ℹ", |t| t.blue().to_string()),
            current_exe.display()
        );
        println!(
            "     Updating via self-update may conflict with system package-managed files.\n\
             Recommended: update via your package manager: {}\n",
            style::command("omg update omg")
        );
    }

    let target_version = match version {
        Some(raw) => parse_version(&raw)
            .with_context(|| format!("`--version {raw}` is not valid semver (e.g. 1.2.3)"))?,
        None => fetch_latest_version().await?,
    };

    // Downgrade protection (audit25 aud-dep-installer): without --force,
    // only strictly newer releases may be installed. Equality and older
    // versions both stop here so a compromised/misconfigured release feed
    // cannot roll a user back to a vulnerable version.
    if !force {
        if target_version == current_version {
            println!(
                "  {} You are already on the latest version.",
                style::maybe_color("✓", |t| t.green().to_string())
            );
            return Ok(());
        }
        if target_version < current_version {
            anyhow::bail!(
                "Refusing to downgrade from {current_version} to {target_version} \
                 (use --force to override)"
            );
        }
    }

    let artifact = release_artifact(&target_version)?;

    println!(
        "  {} Downloading {}...",
        style::maybe_color("⬇", |t| t.blue().to_string()),
        artifact.object_name()
    );

    let bytes = fetch_release_archive(&artifact).await?;

    let archive_name = artifact.object_name();

    // Perform blocking extraction and binary replacement in a separate thread
    // to avoid blocking the tokio async runtime
    let attestation_tag = format!("v{target_version}");
    let probe_version = target_version.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        // Provenance gate: `gh attestation verify` requires a file on disk, so
        // stage the digest-verified bytes for both the verification and the
        // subsequent extraction.
        let attestation_file = tempfile::NamedTempFile::new()
            .context("Failed to stage archive for attestation verification")?;
        fs::write(attestation_file.path(), &bytes)
            .context("Failed to write archive for attestation verification")?;
        if !verify_attestation(attestation_file.path(), &attestation_tag)? {
            refuse_unverified_provenance()?;
        }

        let temp_dir = tempfile::tempdir().context("Failed to create temp directory for update")?;
        let (new_binary, new_daemon) = extract_update_pair(&bytes, temp_dir.path(), &archive_name)?;

        tokio::runtime::Handle::current()
            .block_on(install_checked_update_pair(
                &new_binary,
                &new_daemon,
                &installed,
                &probe_version,
                std::time::Duration::from_secs(10),
            ))
            .context("Failed to install updated OMG binaries")
    })
    .await??;

    println!(
        "  {} Update successful!",
        style::maybe_color("✓", |t| t.green().to_string())
    );
    println!(
        "  omg and omgd {} are now installed.",
        style::maybe_color(&format!("v{target_version}"), |t| t.cyan().to_string())
    );
    println!(
        "  Restart any running omgd to load the updated daemon: restart its user service, or stop the existing daemon and run 'omg daemon'."
    );

    Ok(())
}

#[cfg(test)]
mod tests;
