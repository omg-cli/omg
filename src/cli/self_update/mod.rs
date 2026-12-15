//! `omg self-update` - Update OMG to the latest version

mod attestation;
mod download;
mod install;

use std::env;
use std::fs;
use std::time::Duration;

use anyhow::{Context, Result};
use owo_colors::OwoColorize;

use crate::cli::style;
#[cfg(feature = "arch")]
use crate::core::env::distro::{Distro, detect_distro};

#[cfg(test)]
use self::attestation::{
    ALLOW_UNVERIFIED_PROVENANCE_ENV, ATTESTATION_TIMEOUT, attestation_repository,
    decide_unverified_provenance, parse_allow_unverified, trusted_attestation_helper,
    verify_attestation_with_candidates,
};
use self::attestation::{refuse_unverified_provenance, verify_attestation};
#[cfg(test)]
use self::download::{
    LatestVersion, MAX_DOWNLOAD_BYTES, MAX_LATEST_VERSION_BYTES, ReleaseArtifact,
    check_download_size, fetch_checksum, fetch_latest_version_from, parse_checksum, release_target,
};
use self::download::{fetch_release_archive, parse_version, release_artifact};
#[cfg(test)]
use self::install::{
    extract_update_binary, install_binary_atomically, install_update_pair,
    install_update_pair_with, persist_update_binary,
};
use self::install::{extract_update_pair, install_checked_update_pair};

pub(super) use self::download::fetch_latest_version;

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
    let current_version = parse_version(env!("CARGO_PKG_VERSION"))
        .context("built-in CARGO_PKG_VERSION is not valid semver")?;
    println!(
        "{} Checking for updates... (current: v{current_version})",
        style::runtime("OMG"),
    );

    #[cfg(feature = "arch")]
    if !force
        && detect_distro() == Distro::Arch
        && let Ok(exe) = env::current_exe()
        && exe.starts_with("/usr/bin")
    {
        println!(
            "  {} Note: OMG is installed in system path ({})",
            style::maybe_color("ℹ", |t| t.blue().to_string()),
            exe.display()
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
    let attestation_tag = format!("v{target_version}");

    // Provenance gate: `gh attestation verify` requires a file on disk, so
    // stage the digest-verified bytes on the blocking pool, then await the
    // async attestation verifier directly without nested `block_on`.
    let (attestation_file, bytes) = tokio::task::spawn_blocking(move || -> Result<_> {
        let attestation_file = tempfile::NamedTempFile::new()
            .context("Failed to stage archive for attestation verification")?;
        fs::write(attestation_file.path(), &bytes)
            .context("Failed to write archive for attestation verification")?;
        Ok((attestation_file, bytes))
    })
    .await
    .context("Failed to stage archive for attestation verification")??;

    if !verify_attestation(attestation_file.path(), &attestation_tag).await? {
        refuse_unverified_provenance()?;
    }
    drop(attestation_file);

    let (temp_dir, new_binary, new_daemon) = tokio::task::spawn_blocking(move || -> Result<_> {
        let temp_dir = tempfile::tempdir().context("Failed to create temp directory for update")?;
        let (new_binary, new_daemon) = extract_update_pair(&bytes, temp_dir.path(), &archive_name)?;
        Ok((temp_dir, new_binary, new_daemon))
    })
    .await
    .context("Failed to extract update archive")??;

    let current_exe = env::current_exe().context("Failed to find current executable path")?;
    install_checked_update_pair(
        &new_binary,
        &new_daemon,
        &current_exe,
        &target_version,
        Duration::from_secs(10),
    )
    .await
    .context("Failed to install updated OMG binaries")?;
    drop(temp_dir);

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
