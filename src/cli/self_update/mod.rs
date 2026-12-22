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
    verify_attestation,
};
use self::attestation::{
    GH_CANDIDATES, refuse_unverified_provenance, verify_attestation_with_candidates,
};
#[cfg(test)]
use self::download::{
    LatestVersion, MAX_DOWNLOAD_BYTES, MAX_LATEST_VERSION_BYTES, ReleaseArtifact,
    check_download_size, fetch_checksum, parse_checksum, release_target,
};
use self::download::{
    RELEASES_BASE_URL, fetch_latest_version_from, fetch_release_archive_from, parse_version,
    release_artifact,
};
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

#[cfg(feature = "arch")]
fn maybe_warn_arch_system_install(force: bool, distro: Distro, exe: &std::path::Path) {
    if !force && distro == Distro::Arch && exe.starts_with("/usr/bin") {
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
}

fn attestation_staging_base(is_root: bool) -> std::path::PathBuf {
    if is_root {
        std::path::PathBuf::from("/var/tmp")
    } else {
        std::env::temp_dir()
    }
}

struct SelfUpdateConfig<'a> {
    current_version: &'a semver::Version,
    current_exe: &'a std::path::Path,
    releases_base_url: &'a str,
    gh_candidates: &'a [&'a str],
    attestation_timeout: Duration,
    probe_timeout: Duration,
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
    let current_exe = env::current_exe().context("Failed to find current executable path")?;
    let config = SelfUpdateConfig {
        current_version: &current_version,
        current_exe: &current_exe,
        releases_base_url: RELEASES_BASE_URL,
        gh_candidates: GH_CANDIDATES,
        attestation_timeout: attestation::ATTESTATION_TIMEOUT,
        probe_timeout: Duration::from_secs(10),
    };
    run_with(force, version, &config).await
}

async fn run_with(
    force: bool,
    version: Option<String>,
    config: &SelfUpdateConfig<'_>,
) -> Result<()> {
    println!(
        "{} Checking for updates... (current: v{})",
        style::runtime("OMG"),
        config.current_version
    );

    #[cfg(feature = "arch")]
    maybe_warn_arch_system_install(force, detect_distro(), config.current_exe);

    let target_version = if let Some(raw) = version {
        parse_version(&raw)
            .with_context(|| format!("`--version {raw}` is not valid semver (e.g. 1.2.3)"))?
    } else {
        let latest_url = format!("{}/latest-version", config.releases_base_url);
        fetch_latest_version_from(crate::core::http::shared_client(), &latest_url).await?
    };

    if !should_install(config.current_version, &target_version, force)? {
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

    let bytes = fetch_release_archive_from(config.releases_base_url, &artifact).await?;
    let archive_name = artifact.object_name();
    let attestation_tag = format!("v{target_version}");

    // Provenance gate: `gh attestation verify` requires a file on disk, so
    // stage the digest-verified bytes in a private temp dir via the open file
    // handle (never re-opening by path), then await the async attestation verifier.
    let (attestation_dir, attestation_path, bytes) =
        tokio::task::spawn_blocking(move || -> Result<_> {
            use std::io::Write as _;
            let base = attestation_staging_base(crate::core::privilege::is_root());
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

    if !verify_attestation_with_candidates(
        &attestation_path,
        &attestation_tag,
        config.gh_candidates,
        config.attestation_timeout,
    )
    .await?
    {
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

    install_checked_update_pair(
        &new_binary,
        &new_daemon,
        config.current_exe,
        &target_version,
        config.probe_timeout,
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
mod coverage_tests {
    use super::*;

    #[test]
    fn arch_system_install_warning_and_staging_base() {
        #[cfg(feature = "arch")]
        maybe_warn_arch_system_install(false, Distro::Arch, std::path::Path::new("/usr/bin/omg"));
        assert_eq!(
            attestation_staging_base(true),
            std::path::PathBuf::from("/var/tmp")
        );
        assert_eq!(attestation_staging_base(false), std::env::temp_dir());
    }

    #[tokio::test]
    async fn run_exits_early_when_already_on_current_version() {
        run(false, Some(env!("CARGO_PKG_VERSION").to_string()))
            .await
            .expect("same version exits cleanly without network");
    }

    #[cfg(all(unix, target_os = "linux", target_arch = "x86_64", feature = "arch"))]
    #[test]
    #[serial_test::serial]
    fn run_with_executes_full_upgrade_and_provenance_refusal() {
        use sha2::{Digest as _, Sha256};
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        temp_env::with_var(ALLOW_UNVERIFIED_PROVENANCE_ENV, None::<&str>, || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build test runtime");
            rt.block_on(async {
                let target = semver::Version::new(99, 0, 0);
                let cli_bytes = b"#!/bin/sh\nprintf 'omg 99.0.0\\n'\n";
                let daemon_bytes = b"#!/bin/sh\nprintf 'omgd 99.0.0\\n'\n";
                let mut builder = tar::Builder::new(Vec::new());
                for (name, content) in
                    [("omg", cli_bytes as &[u8]), ("omgd", daemon_bytes as &[u8])]
                {
                    let mut header = tar::Header::new_gnu();
                    header.set_size(content.len() as u64);
                    header.set_mode(0o755);
                    header.set_cksum();
                    builder
                        .append_data(&mut header, name, content)
                        .expect("append tar entry");
                }
                let mut encoder =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
                encoder
                    .write_all(&builder.into_inner().expect("tar bytes"))
                    .expect("gzip write");
                let archive_bytes = encoder.finish().expect("gzip finish");
                let digest = hex::encode(Sha256::digest(&archive_bytes));
                let sidecar = format!("{digest}  omg-v99.0.0-x86_64-linux-arch.tar.gz\n");

                let make_resp = |body: &[u8]| {
                    let mut raw = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    raw.extend_from_slice(body);
                    raw
                };

                let responses = vec![
                    make_resp(b"99.0.0\n"),
                    make_resp(sidecar.as_bytes()),
                    make_resp(&archive_bytes),
                    make_resp(sidecar.as_bytes()),
                    make_resp(&archive_bytes),
                ];

                let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind listener");
                let base_url = format!("http://{}", listener.local_addr().expect("local addr"));
                let server = tokio::spawn(async move {
                    for response in responses {
                        let (mut stream, _) = listener.accept().await.expect("accept");
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf).await.expect("read");
                        stream.write_all(&response).await.expect("write");
                        stream.shutdown().await.expect("shutdown");
                    }
                });

                let root = tempfile::tempdir().expect("tempdir");
                let exe = root.path().join("omg");
                let daemon = root.path().join("omgd");
                fs::write(&exe, b"old-cli").expect("write old cli");
                fs::write(&daemon, b"old-daemon").expect("write old daemon");

                let fake_gh = root.path().join("gh");
                fs::write(&fake_gh, b"#!/bin/sh\nexit 0\n").expect("write fake gh");
                fs::set_permissions(&fake_gh, fs::Permissions::from_mode(0o755)).expect("chmod gh");
                let gh_path = fake_gh.to_str().expect("utf8 gh");

                let old_version = semver::Version::new(0, 0, 1);
                let config = SelfUpdateConfig {
                    current_version: &old_version,
                    current_exe: &exe,
                    releases_base_url: &base_url,
                    gh_candidates: &[gh_path],
                    attestation_timeout: Duration::from_secs(5),
                    probe_timeout: Duration::from_secs(5),
                };
                run_with(false, None, &config)
                    .await
                    .expect("full self-update succeeds");
                assert_eq!(fs::read(&exe).expect("read new cli"), cli_bytes);
                assert_eq!(fs::read(&daemon).expect("read new daemon"), daemon_bytes);

                let no_gh_config = SelfUpdateConfig {
                    gh_candidates: &[],
                    ..config
                };
                let refusal = run_with(false, Some(target.to_string()), &no_gh_config)
                    .await
                    .expect_err("missing gh without opt-in must refuse");
                assert!(refusal.to_string().contains("Refusing to install"));

                server.await.expect("server join");
            });
        });
    }
}

#[cfg(test)]
mod tests;
