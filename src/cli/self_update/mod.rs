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
    extract_update_binaries, install_update_pair, install_update_pair_with, persist_update_binary,
};
use self::install::{extract_update_pair, install_checked_update_pair};

pub(super) use self::download::fetch_latest_version;

fn should_install(
    current: &semver::Version,
    target: &semver::Version,
    force: bool,
) -> Result<bool> {
    if force {
        return Ok(true);
    }
    // Build metadata identifies an artifact but cannot make a release newer.
    match target.cmp_precedence(current) {
        std::cmp::Ordering::Equal => Ok(false),
        std::cmp::Ordering::Greater => Ok(true),
        std::cmp::Ordering::Less => anyhow::bail!(
            "Refusing to downgrade from {current} to {target} (use --force to override)"
        ),
    }
}

/// Update OMG to the latest version.
///
/// The latest version, archive, and checksum come from R2. The archive must
/// also pass GitHub's Sigstore attestation check before installation.
///
/// # Errors
///
/// Returns an error when the update check fails, the target version is not
/// at least as new (without `--force`), the artifact checksum sidecar is missing or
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

    if !should_install(&current_version, &target_version, force)? {
        println!(
            "  {} You are already on the latest version.",
            style::maybe_color("✓", |t| t.green().to_string())
        );
        return Ok(());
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
    // stage the digest-verified bytes in a private temp dir via the open file
    // handle (never re-opening by path), then await the async attestation verifier.
    let (attestation_dir, attestation_path, bytes) =
        tokio::task::spawn_blocking(move || -> Result<_> {
            use std::io::Write as _;
            let base = if crate::core::privilege::is_root() {
                std::path::PathBuf::from("/var/tmp")
            } else {
                std::env::temp_dir()
            };
            let dir = tempfile::Builder::new()
                .prefix("omg-self-update-attestation-")
                .tempdir_in(&base)
                .context("Failed to create private directory for attestation verification")?;
            let mut file = tempfile::Builder::new()
                .prefix("archive-")
                .tempfile_in(dir.path())
                .context("Failed to stage archive for attestation verification")?;
            file.as_file_mut()
                .write_all(&bytes)
                .context("Failed to write archive for attestation verification")?;
            file.as_file_mut()
                .sync_all()
                .context("Failed to sync archive for attestation verification")?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                file.as_file()
                    .set_permissions(fs::Permissions::from_mode(0o400))
                    .context("Failed to lock archive permissions for attestation verification")?;
            }
            let (_, path) = file
                .keep()
                .context("Failed to retain staged archive for attestation verification")?;
            Ok((dir, path, bytes))
        })
        .await
        .context("Failed to stage archive for attestation verification")??;

    if !verify_attestation(&attestation_path, &attestation_tag).await? {
        refuse_unverified_provenance()?;
    }
    drop(attestation_dir);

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
