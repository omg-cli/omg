//! `omg self-update` - Update OMG to the latest version

mod attestation;
mod download;
mod install;

use std::env;
#[cfg(test)]
use std::fs;
use std::time::Duration;

use anyhow::{Context, Result};
use owo_colors::OwoColorize;

use crate::cli::style;
use crate::core::env::distro::{Distro, detect_distro};

#[cfg(test)]
use self::attestation::{
    ALLOW_UNVERIFIED_PROVENANCE_ENV, ATTESTATION_TIMEOUT, attestation_repository,
    decide_unverified_provenance, parse_allow_unverified, trusted_attestation_helper,
    verify_attestation, verify_attestation_with_candidates,
};
use self::attestation::{GH_CANDIDATES, refuse_unverified_provenance, verify_attestation_in};
#[cfg(test)]
use self::download::{
    LatestVersion, MAX_DOWNLOAD_BYTES, MAX_LATEST_VERSION_BYTES, ReleaseArtifact,
    check_download_size, fetch_checksum, parse_checksum, release_target,
};
use self::download::{
    RELEASES_BASE_URL, fetch_latest_version_from, fetch_release_archive_from, parse_version,
    release_artifact_for,
};
#[cfg(test)]
use self::install::{
    extract_update_binaries, extract_update_pair, install_update_pair, install_update_pair_with,
    persist_update_binary,
};
use self::install::{extract_update_pair_from_reader, install_checked_update_pair};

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

/// Choose a trusted parent directory for update archive extraction.
///
/// Prefers the installed executable's directory (already trusted and executable
/// for preflight probing) when it exists, falling back to `staging_base` so
/// root updates never stage extracted binaries inside caller-controlled `$TMPDIR`.
fn extraction_staging_base(
    current_exe: &std::path::Path,
    staging_base: &std::path::Path,
) -> std::path::PathBuf {
    if let Some(parent) = current_exe.parent()
        && parent.is_dir()
    {
        return parent.to_path_buf();
    }
    staging_base.to_path_buf()
}

struct SelfUpdateConfig<'a> {
    current_version: &'a semver::Version,
    current_exe: &'a std::path::Path,
    distro: Distro,
    arch: &'a str,
    sys_root: &'a std::path::Path,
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
        distro: detect_distro(),
        arch: std::env::consts::ARCH,
        sys_root: std::path::Path::new("/"),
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
    maybe_warn_arch_system_install(force, config.distro, config.current_exe);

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

    let artifact =
        release_artifact_for(&target_version, config.distro, config.arch, config.sys_root)?;

    println!(
        "  {} Downloading {}...",
        style::maybe_color("⬇", |t| t.blue().to_string()),
        artifact.object_name()
    );

    // Stream directly into a private read-only staged file while computing
    // SHA-256, verify Sigstore provenance against that staged path, and then
    // extract directly from the already-open file handle without re-opening.
    let staging_base = attestation_staging_base(crate::core::privilege::is_root());
    let staged =
        fetch_release_archive_from(config.releases_base_url, &artifact, &staging_base).await?;
    let archive_name = artifact.object_name();
    let attestation_tag = format!("v{target_version}");

    if !verify_attestation_in(
        &staged.path,
        &attestation_tag,
        config.gh_candidates,
        config.attestation_timeout,
        &staging_base,
    )
    .await?
    {
        refuse_unverified_provenance()?;
    }

    let extract_base = extraction_staging_base(config.current_exe, &staging_base);
    let (temp_dir, new_binary, new_daemon) = tokio::task::spawn_blocking(move || -> Result<_> {
        let temp_dir = tempfile::Builder::new()
            .prefix(".omg-self-update-extract-")
            .tempdir_in(&extract_base)
            .context("Failed to create temp directory for update")?;
        let reader = std::io::BufReader::new(staged.file);
        let pair = extract_update_pair_from_reader(reader, temp_dir.path(), &archive_name)?;
        let (new_binary, new_daemon) = pair;
        drop(staged.dir);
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

    #[test]
    fn extraction_staging_base_prefers_existing_exe_parent_and_falls_back() {
        let root = tempfile::tempdir().expect("tempdir");
        let exe_dir = root.path().join("bin");
        fs::create_dir(&exe_dir).expect("create exe dir");
        let staging_base = root.path().join("staging");

        assert_eq!(
            extraction_staging_base(&exe_dir.join("omg"), &staging_base),
            exe_dir
        );
        assert_eq!(
            extraction_staging_base(&root.path().join("missing").join("omg"), &staging_base),
            staging_base
        );

        let regular_file = root.path().join("not-a-dir");
        fs::write(&regular_file, b"file").expect("write regular file");
        assert_eq!(
            extraction_staging_base(&regular_file.join("omg"), &staging_base),
            staging_base
        );

        let root_staging = attestation_staging_base(true);
        assert_eq!(
            extraction_staging_base(std::path::Path::new("/"), &root_staging),
            std::path::PathBuf::from("/var/tmp")
        );
        assert_eq!(
            extraction_staging_base(std::path::Path::new("omg"), &root_staging),
            std::path::PathBuf::from("/var/tmp")
        );
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn run_with_stages_extraction_and_attestation_in_trusted_bases() {
        use super::tests::{http_response, serve_responses, update_test_archive};
        use sha2::{Digest as _, Sha256};
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().expect("tempdir");
        let exe_dir = root.path().join("bin");
        fs::create_dir(&exe_dir).expect("create exe dir");
        assert_ne!(exe_dir, std::env::temp_dir());

        let exe = exe_dir.join("omg");
        let daemon = exe_dir.join("omgd");
        fs::write(&exe, b"old-cli").expect("write old cli");
        fs::write(&daemon, b"old-daemon").expect("write old daemon");

        let extract_marker = root.path().join("extracted-cli-path");
        let gh_config_marker = root.path().join("gh-config-dir");
        let fake_gh = root.path().join("gh");
        let gh_script = format!(
            "#!/bin/sh\nprintf '%s' \"$GH_CONFIG_DIR\" > '{}'\nexit 0\n",
            gh_config_marker.display()
        );
        fs::write(&fake_gh, gh_script).expect("write fake gh");
        fs::set_permissions(&fake_gh, fs::Permissions::from_mode(0o755)).expect("chmod gh");
        let gh_path = fake_gh.to_str().expect("utf8 gh");

        let cli_script = format!(
            "#!/bin/sh\nprintf '%s' \"$0\" > '{}'\nprintf 'omg 99.0.0\\n'\n",
            extract_marker.display()
        );
        let cli_bytes = cli_script.as_bytes();
        let daemon_bytes = b"#!/bin/sh\nprintf 'omgd 99.0.0\\n'\n";
        let archive_bytes = update_test_archive(&[("omg", cli_bytes), ("omgd", daemon_bytes)]);
        let digest = hex::encode(Sha256::digest(&archive_bytes));
        let sidecar = format!("{digest}  omg-v99.0.0-x86_64-linux-arch.tar.gz\n");

        temp_env::with_var(ALLOW_UNVERIFIED_PROVENANCE_ENV, None::<&str>, || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build test runtime");
            rt.block_on(async {
                let (base_url, server) = serve_responses(vec![
                    http_response("200 OK", sidecar.len(), sidecar.as_bytes()),
                    http_response("200 OK", archive_bytes.len(), &archive_bytes),
                ])
                .await;

                let old_version = semver::Version::new(0, 0, 1);
                let config = SelfUpdateConfig {
                    current_version: &old_version,
                    current_exe: &exe,
                    distro: Distro::Arch,
                    arch: "x86_64",
                    sys_root: root.path(),
                    releases_base_url: &base_url,
                    gh_candidates: &[gh_path],
                    attestation_timeout: Duration::from_secs(5),
                    probe_timeout: Duration::from_secs(5),
                };
                run_with(false, Some("99.0.0".to_string()), &config)
                    .await
                    .expect("self-update succeeds");
                server.await.expect("server join");
            });
        });

        assert_eq!(fs::read(&exe).expect("read new cli"), cli_bytes);
        assert_eq!(fs::read(&daemon).expect("read new daemon"), daemon_bytes);

        let extracted_cli = fs::read_to_string(&extract_marker).expect("read extract marker");
        let extracted_path = std::path::Path::new(&extracted_cli);
        let extract_dir = extracted_path.parent().expect("extracted binary parent");
        assert_eq!(
            extract_dir.parent(),
            Some(exe_dir.as_path()),
            "extraction tempdir must be created inside current_exe.parent(), got {extracted_cli}"
        );
        assert!(
            extract_dir
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|name| name.starts_with(".omg-self-update-extract-")),
            "extraction tempdir must use expected prefix, got {extracted_cli}"
        );
        assert!(
            !extract_dir.exists(),
            "extraction tempdir must be removed after update completes"
        );

        let expected_staging_base = attestation_staging_base(crate::core::privilege::is_root());
        let gh_config_dir = fs::read_to_string(&gh_config_marker).expect("read gh config marker");
        let gh_config_path = std::path::Path::new(&gh_config_dir);
        assert_eq!(
            gh_config_path.parent(),
            Some(expected_staging_base.as_path()),
            "isolated GH config dir must be created inside staging_base, got {gh_config_dir}"
        );
        assert!(
            gh_config_path
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|name| name.starts_with("omg-gh-attestation-")),
            "isolated GH config dir must use omg-gh-attestation- prefix, got {gh_config_dir}"
        );
        assert!(
            !gh_config_path.exists(),
            "isolated GH config dir must be removed after verification"
        );
    }

    #[tokio::test]
    async fn run_exits_early_when_already_on_current_version() {
        run(false, Some(env!("CARGO_PKG_VERSION").to_string()))
            .await
            .expect("same version exits cleanly without network");
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn run_with_executes_full_upgrade_and_provenance_refusal() {
        use super::tests::{http_response, serve_responses, update_test_archive};
        use sha2::{Digest as _, Sha256};
        use std::os::unix::fs::PermissionsExt as _;

        temp_env::with_var(ALLOW_UNVERIFIED_PROVENANCE_ENV, None::<&str>, || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build test runtime");
            rt.block_on(async {
                let target = semver::Version::new(99, 0, 0);
                let cli_bytes = b"#!/bin/sh\nprintf 'omg 99.0.0\\n'\n";
                let daemon_bytes = b"#!/bin/sh\nprintf 'omgd 99.0.0\\n'\n";
                let archive_bytes =
                    update_test_archive(&[("omg", cli_bytes), ("omgd", daemon_bytes)]);
                let digest = hex::encode(Sha256::digest(&archive_bytes));
                let sidecar = format!("{digest}  omg-v99.0.0-x86_64-linux-arch.tar.gz\n");

                let (base_url, server) = serve_responses(vec![
                    http_response("200 OK", b"99.0.0\n".len(), b"99.0.0\n"),
                    http_response("200 OK", sidecar.len(), sidecar.as_bytes()),
                    http_response("200 OK", archive_bytes.len(), &archive_bytes),
                    http_response("200 OK", sidecar.len(), sidecar.as_bytes()),
                    http_response("200 OK", archive_bytes.len(), &archive_bytes),
                ])
                .await;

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
                    distro: Distro::Arch,
                    arch: "x86_64",
                    sys_root: root.path(),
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
