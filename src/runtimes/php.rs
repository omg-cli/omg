//! Native PHP manager (shivammathur/php-builder prebuilts).
//!
//! Upstream publishes one rolling release per PHP minor (`8.5`, `8.6`, …) at
//! `https://github.com/shivammathur/php-builder/releases`. Each release keeps
//! a single build per (distro, arch) pair plus `install.sh`, `build.log`, and
//! a `php<minor>.log` recording the exact patch currently baked in (e.g.
//! `php-8.5.10` for the `8.5` channel). Rebuilds overwrite the previous
//! assets (`--clobber`), and `setup-php` itself truncates every request to
//! `major.minor`, so exact patches cannot be pinned: versions here are the
//! rolling `major.minor` channels, the install directory is the channel, and
//! reinstalling refreshes to the latest patch. The newest channel may bake an
//! in-development snapshot (`8.6` currently bakes `8.6.0-dev` per its
//! `php8.6.log`); pin an explicit stable channel such as `8.5` when that
//! matters.
//!
//! Payloads are Debian/Ubuntu system-root tarballs
//! (`php_<channel>+<distro>[_arm64].tar.xz`, where `<distro>` is `debian11`,
//! `debian12`, `debian13`, `ubuntu22.04`, `ubuntu24.04`, or `ubuntu26.04`).
//! The `.tar.xz` variant is installed in pure Rust; the adjacent `.tar.zst`
//! duplicates, `-zts` thread-safety variants, and `-dbgsym` symbol packages
//! are never selected. Verification is fail-closed: the GitHub asset
//! `digest` SHA-256 is required before any byte reaches disk, the staged tree
//! must contain a PHP binary (found by bounded search, then linked to
//! `bin/php`), and a `php -v` smoke run must succeed or the install is
//! removed.
//!
//! Only Linux on the Debian/Ubuntu family is supported: php-builder publishes
//! no macOS assets, so macOS installs bail with a pointer to Homebrew.

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use super::common::{
    GithubAsset, GithubRelease, activate_version_with_linked_binary_with_lease, begin_download,
    begin_staged_install, clear_dir_contents, complete_staged_install, download_with_progress,
    fetch_github_releases, host_arch_tag, is_valid_version_dir, make_staged_executable,
    normalize_version, parse_sha256_digest, pathdiff_relative, print_installed, print_using,
    read_os_release_map, remove_file_best_effort, replace_staged_install, uninstall_version,
    validate_download_filename,
};
use crate::{cli::style, core::http::download_client};

/// php-builder GitHub releases: one rolling tag per PHP minor.
const PHP_BUILDER_RELEASES_URL: &str =
    "https://api.github.com/repos/shivammathur/php-builder/releases";

/// Override the detected distro token (`OMG_PHP_DISTRO=ubuntu24.04`).
const DISTRO_OVERRIDE_ENV: &str = "OMG_PHP_DISTRO";

/// Distro build used when the host is not a known Debian/Ubuntu release.
/// Derivatives fall back to the latest LTS and rely on the post-install
/// smoke test to reject incompatible builds.
const FALLBACK_DISTRO: &str = "ubuntu24.04";

/// Distro build tokens php-builder publishes (observed across the channels).
const KNOWN_DISTROS: &[&str] = &[
    "debian11",
    "debian12",
    "debian13",
    "ubuntu22.04",
    "ubuntu24.04",
    "ubuntu26.04",
];

/// Channel tags fit one releases page; a second page is headroom only.
const LIST_PER_PAGE: u32 = 50;
const LIST_MAX_PAGES: u32 = 2;

/// How far below the staging root the PHP binary may live.
const MAX_BINARY_SEARCH_DEPTH: usize = 4;

/// A rolling upstream PHP channel (`8.5`) with its release metadata.
pub(crate) type PhpVersion = super::common::ReleaseVersion;

pub(crate) struct PhpManager {
    security: super::security::RuntimeSecurity,
    versions_dir: PathBuf,
    client: reqwest::Client,
}

/// php-builder publishes Debian/Ubuntu tarballs only; macOS has no assets.
fn ensure_linux() -> Result<()> {
    match std::env::consts::OS {
        "linux" => Ok(()),
        os => anyhow::bail!(
            "PHP prebuilt binaries are Linux-only (Debian/Ubuntu) on this backend ({os}); on macOS install PHP with Homebrew: brew install php"
        ),
    }
}

/// Tarball arch suffix: x86_64 builds carry none, aarch64 builds `_arm64`
/// (Debian publishes x86_64 only, so ARM Debian hosts fail later with a
/// no-asset error naming the channel).
fn host_arch_suffix() -> Result<&'static str> {
    host_arch_tag("PHP", "", "_arm64")
}

/// Map `os-release(5)` identity to a php-builder distro token.
///
/// Exact Ubuntu/Debian hosts map by `VERSION_ID`. Ubuntu derivatives (such as
/// Linux Mint 22, which is based on Ubuntu 24.04 Noble) use `UBUNTU_CODENAME`
/// instead of blindly combining the derivative's own `VERSION_ID` with
/// `ID_LIKE=ubuntu`. Anything else falls back to the latest LTS and relies on
/// the post-install smoke test to reject incompatible builds.
fn map_os_release(
    distro_id: &str,
    version_id: &str,
    id_like: &str,
    ubuntu_codename: &str,
) -> &'static str {
    match distro_id {
        "ubuntu" => match version_id {
            "22.04" => "ubuntu22.04",
            "24.04" => "ubuntu24.04",
            "26.04" => "ubuntu26.04",
            _ => FALLBACK_DISTRO,
        },
        "debian" => match version_id.split('.').next().unwrap_or("") {
            "11" => "debian11",
            "12" => "debian12",
            "13" => "debian13",
            _ => FALLBACK_DISTRO,
        },
        _ => {
            if !ubuntu_codename.is_empty() {
                return match ubuntu_codename.to_ascii_lowercase().as_str() {
                    "jammy" => "ubuntu22.04",
                    "noble" => "ubuntu24.04",
                    "resolute" => "ubuntu26.04",
                    _ => FALLBACK_DISTRO,
                };
            }
            let likes: Vec<&str> = id_like.split_whitespace().collect();
            if likes.contains(&"debian") && !likes.contains(&"ubuntu") {
                match version_id.split('.').next().unwrap_or("") {
                    "11" => "debian11",
                    "12" => "debian12",
                    "13" => "debian13",
                    _ => FALLBACK_DISTRO,
                }
            } else {
                FALLBACK_DISTRO
            }
        }
    }
}

#[cfg(test)]
use super::common::os_release_field;

/// Detect the php-builder distro token for this host per `os-release(5)`
/// (`/etc/os-release` with `/usr/lib/os-release` fallback).
fn php_distro() -> Result<String> {
    match std::env::var(DISTRO_OVERRIDE_ENV) {
        Ok(pinned) if !pinned.trim().is_empty() => {
            let pinned = pinned.trim().to_string();
            if !KNOWN_DISTROS.contains(&pinned.as_str()) {
                anyhow::bail!(
                    "{DISTRO_OVERRIDE_ENV}={pinned:?} is not a php-builder distro build; expected one of: {}",
                    KNOWN_DISTROS.join(", ")
                );
            }
            return Ok(pinned);
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("{DISTRO_OVERRIDE_ENV} must be valid UTF-8");
        }
        _ => {}
    }
    let fields = read_os_release_map().unwrap_or_default();
    Ok(map_os_release(
        fields.get("ID").map_or("", String::as_str),
        fields.get("VERSION_ID").map_or("", String::as_str),
        fields.get("ID_LIKE").map_or("", String::as_str),
        fields.get("UBUNTU_CODENAME").map_or("", String::as_str),
    )
    .to_string())
}

/// Whether a release tag is a rolling `major.minor` channel. Non-channel tags
/// (notably `libraries`, the shared C-library pack) are rejected: a version
/// directory must be a PHP minor.
fn is_channel_tag(tag: &str) -> bool {
    let Some((major, minor)) = tag.split_once('.') else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && !minor.contains('.')
        && major.bytes().all(|byte| byte.is_ascii_digit())
        && minor.bytes().all(|byte| byte.is_ascii_digit())
}

/// Collect the rolling channels from release tags, newest first.
fn parse_channel_versions(releases: Vec<GithubRelease>) -> Vec<PhpVersion> {
    let mut versions: Vec<PhpVersion> = releases
        .into_iter()
        .filter(|release| is_channel_tag(&release.tag_name))
        .map(|release| PhpVersion {
            version: release.tag_name,
            prerelease: release.prerelease,
        })
        .collect();
    sort_versions_desc(&mut versions);
    versions
}

/// Sort newest-first for `list_available` and `latest` resolution.
fn sort_versions_desc(versions: &mut [PhpVersion]) {
    super::common::sort_versions_desc_by(versions, |v| v.version.as_str());
}

/// Exact install payload for this host: the NTS `.tar.xz` archive.
fn asset_name(version: &str, distro: &str, arch_suffix: &str) -> String {
    format!("php_{version}+{distro}{arch_suffix}.tar.xz")
}

/// Select the exact install payload for this host. `-zts` and `-dbgsym`
/// variants, `.tar.zst` duplicates, and foreign distro/arch builds never
/// match, so no decoy can be installed.
fn select_asset<'a>(
    assets: &'a [GithubAsset],
    version: &str,
    distro: &str,
    arch_suffix: &str,
) -> Option<&'a GithubAsset> {
    let expected = asset_name(version, distro, arch_suffix);
    assets.iter().find(|asset| asset.name == expected)
}

/// Resolve the SHA-256 for an asset from the GitHub asset digest. Fail closed
/// when the digest is absent — an unverified binary must never reach `PATH`.
fn checksum_for_asset(asset: &GithubAsset) -> Result<String> {
    let Some(digest) = asset.digest.as_deref() else {
        anyhow::bail!(
            "No SHA-256 checksum for PHP asset {}; refusing to install an unverified binary",
            asset.name
        );
    };
    parse_sha256_digest(digest, "GitHub release asset digest")
}

/// Find the interpreter below `staging` (shallowest match wins): an
/// unversioned `php` first, then the channel binary (`php8.5`). Symlinks are
/// skipped so a link cycle or an escaping link can never be followed.
fn find_php_binary(staging: &Path, channel: &str) -> Option<PathBuf> {
    let expected = format!("php{channel}");
    let mut plain: Vec<(usize, PathBuf)> = Vec::new();
    let mut versioned: Vec<(usize, PathBuf)> = Vec::new();
    let mut stack = vec![(staging.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for (entry, file_type) in entries
            .flatten()
            .filter_map(|entry| entry.file_type().ok().map(|ft| (entry, ft)))
        {
            if file_type.is_symlink() {
                continue;
            }
            let path = entry.path();
            if file_type.is_dir() {
                if depth < MAX_BINARY_SEARCH_DEPTH {
                    stack.push((path, depth + 1));
                }
            } else if file_type.is_file() {
                if path.file_name().and_then(|name| name.to_str()) == Some("php") {
                    plain.push((depth, path));
                } else if path.file_name().and_then(|name| name.to_str()) == Some(expected.as_str())
                {
                    versioned.push((depth, path));
                }
            }
        }
    }
    for pool in [&mut plain, &mut versioned] {
        pool.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    }
    plain
        .into_iter()
        .chain(versioned)
        .next()
        .map(|(_, path)| path)
}

fn ensure_staging_link_absent(link: &Path) -> Result<()> {
    match fs::symlink_metadata(link) {
        Ok(_) => anyhow::bail!(
            "Refusing to overwrite unexpected staging path: {}",
            link.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error)
            .with_context(|| format!("Failed to inspect staging path: {}", link.display())),
    }
}

/// Link the discovered interpreter to `staging/bin/php` so activation and
/// the smoke test share one stable path.
fn link_staged_php(staging: &Path, found: &Path) -> Result<PathBuf> {
    let bin_dir = staging.join("bin");
    let link = bin_dir.join("php");
    if found == link {
        return Ok(link);
    }
    fs::create_dir_all(&bin_dir).with_context(|| {
        format!(
            "Failed to create staging bin directory: {}",
            bin_dir.display()
        )
    })?;
    ensure_staging_link_absent(&link)?;
    let target = pathdiff_relative(&bin_dir, found)?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &link).with_context(|| {
        format!(
            "Failed to link PHP binary into staging bin dir: {}",
            link.display()
        )
    })?;
    #[cfg(not(unix))]
    {
        let _ = target;
        anyhow::bail!("PHP installs are unsupported on this platform");
    }
    Ok(link)
}

impl PhpManager {
    pub fn new() -> Self {
        Self {
            security: super::security::RuntimeSecurity::default(),
            versions_dir: super::DATA_DIR.join("versions/php"),
            client: download_client().clone(),
        }
    }

    /// List available upstream channels (newest first).
    pub async fn list_available(&self) -> Result<Vec<PhpVersion>> {
        let releases = fetch_github_releases(
            &self.client,
            PHP_BUILDER_RELEASES_URL,
            LIST_PER_PAGE,
            LIST_MAX_PAGES,
            |_| false,
        )
        .await
        .context("Failed to fetch PHP releases from GitHub")?;
        Ok(parse_channel_versions(releases))
    }

    /// Fetch the rolling release for one resolved channel.
    async fn release_for_version(&self, version: &str) -> Result<GithubRelease> {
        let releases = fetch_github_releases(
            &self.client,
            PHP_BUILDER_RELEASES_URL,
            LIST_PER_PAGE,
            LIST_MAX_PAGES,
            |release| release.tag_name == version,
        )
        .await
        .context("Failed to fetch PHP releases from GitHub")?;
        releases
            .into_iter()
            .find(|release| release.tag_name == version)
            .with_context(|| {
                format!(
                    "PHP version {version} not found: php-builder publishes rolling major.minor channels (never exact patches), so request a channel such as 8.5. Check available versions with: omg list php --available"
                )
            })
    }

    /// Install PHP from a php-builder prebuilt tarball.
    pub async fn install(&self, version: &str) -> Result<()> {
        ensure_linux()?;
        let version = normalize_version(version);
        // Resolve `latest` or partial requests in a single fetch and retain the
        // matched release so we do not re-fetch the releases list.
        let (version, matched_release) = if version == "latest"
            || (!is_channel_tag(&version) && super::common::is_partial_version(&version))
        {
            let releases = fetch_github_releases(
                &self.client,
                PHP_BUILDER_RELEASES_URL,
                LIST_PER_PAGE,
                LIST_MAX_PAGES,
                |_| false,
            )
            .await
            .context("Failed to fetch PHP releases from GitHub")?;
            let mut channels: Vec<PhpVersion> = releases
                .iter()
                .filter(|release| is_channel_tag(&release.tag_name) && !release.prerelease)
                .map(|release| PhpVersion {
                    version: release.tag_name.clone(),
                    prerelease: release.prerelease,
                })
                .collect();
            sort_versions_desc(&mut channels);
            let resolved = if version == "latest" {
                channels
                    .first()
                    .map(|entry| entry.version.clone())
                    .context("No PHP versions found upstream")?
            } else {
                let names: Vec<String> = channels.into_iter().map(|entry| entry.version).collect();
                super::resolve_version_request(&names, &version)
            };
            let matched = releases
                .into_iter()
                .find(|release| release.tag_name == resolved);
            (resolved, matched)
        } else {
            (version, None)
        };
        crate::core::security::validate_runtime_version(&version)?;
        let version_dir = self.versions_dir.join(&version);

        match fs::symlink_metadata(&version_dir) {
            Ok(_) => {
                anyhow::ensure!(
                    is_valid_version_dir(&version_dir),
                    "Refusing to replace an invalid PHP channel directory: {}",
                    version_dir.display()
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "Failed to inspect PHP channel directory: {}",
                        version_dir.display()
                    )
                });
            }
        }

        println!(
            "{} Installing PHP {}...\n",
            style::runtime("OMG"),
            style::caution(&version)
        );

        let distro = php_distro()?;
        let arch_suffix = host_arch_suffix()?;
        let release = match matched_release {
            Some(release) => release,
            None => self.release_for_version(&version).await?,
        };
        let asset = select_asset(&release.assets, &version, &distro, arch_suffix).with_context(|| {
            format!(
                "No installable PHP {version} asset for distro {distro} on {} (php-builder publishes Debian/Ubuntu builds only); try OMG_PHP_DISTRO=<distro>",
                std::env::consts::ARCH
            )
        })?;
        validate_download_filename(&asset.name)?;
        let url = asset
            .browser_download_url
            .clone()
            .with_context(|| format!("PHP vendor asset has no download URL: {}", asset.name))?;
        super::common::ensure_github_asset_url(
            &url,
            "shivammathur/php-builder",
            &release.tag_name,
            &asset.name,
        )?;
        let checksum = checksum_for_asset(asset)?;

        println!("{} Downloading {}...", style::informative("→"), asset.name);
        let downloads = begin_download(&self.versions_dir)?;
        let download_path = downloads.path().join(&asset.name);
        download_with_progress(&self.client, &url, &download_path, &checksum).await?;

        println!("{} Extracting (pure Rust)...", style::informative("→"));
        self.publish_download(&download_path, &url, &version)
            .await?;
        remove_file_best_effort(&download_path, "runtime archive");
        print_installed("PHP", &version);
        self.use_version(&version)?;

        Ok(())
    }

    async fn publish_download(&self, download_path: &Path, url: &str, version: &str) -> Result<()> {
        let version_dir = self.versions_dir.join(version);
        let publisher =
            super::security::record_download("php", version, &version_dir, download_path, url)?;
        let staging = begin_staged_install(&self.versions_dir)?;
        // System-root tarballs unwrap one level (`usr/bin/php8.5` becomes
        // `bin/php8.5`); flat archives fall back to strip 0.
        let mut staging = super::common::extract_tar_xz_staged(download_path, staging, 1).await?;
        let mut found = find_php_binary(staging.path(), version);
        if found.is_none() {
            clear_dir_contents(staging.path())?;
            staging = super::common::extract_tar_xz_staged(download_path, staging, 0).await?;
            found = find_php_binary(staging.path(), version);
        }
        let found = found.with_context(|| {
            format!(
                "Installed PHP {version} archive but found no `php` binary inside; refusing to publish a broken install"
            )
        })?;
        make_staged_executable(&found)?;
        link_staged_php(staging.path(), &found)?;
        let admission =
            self.security
                .prepare_staged("php", version, staging.path(), &version_dir)?;
        admission.before_execution(staging.path())?;
        println!("{} Verifying installation...", style::informative("→"));
        if let Err(error) = smoke_php(staging.path()).await {
            return Err(error.context(format!(
                "The prebuilt PHP {version} binary does not run here (likely a foreign distro build); try OMG_PHP_DISTRO=<distro>"
            )));
        }
        admission.before_execution(staging.path())?;

        if is_valid_version_dir(&version_dir) {
            replace_staged_install(&staging, &version_dir, version)?;
        } else {
            complete_staged_install(&staging, &version_dir, version)?;
        }
        publisher.commit();
        Ok(())
    }

    /// Switch to a specific version.
    pub fn use_version(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        crate::core::security::validate_runtime_version(&version)?;
        let lease = super::common::try_lock_runtime_file(&self.versions_dir, ".mutation.lock")?;
        super::common::require_internal_runtime_binary(
            &self.versions_dir.join(&version),
            Path::new("bin/php"),
        )?;
        let admission = self.security.installed(
            "php",
            &self.versions_dir.join(&version),
            super::security::ReviewMode::FreshAttended,
        )?;
        admission.verify(&self.versions_dir.join(&version))?;
        activate_version_with_linked_binary_with_lease(
            &self.versions_dir,
            &version,
            Path::new("bin/php"),
            &lease,
        )?;
        print_using("PHP", &version, &self.versions_dir.join("current/bin"));
        Ok(())
    }

    /// Remove an installed version. Refuses the active version.
    pub fn uninstall(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        uninstall_version(&self.versions_dir, &version)
    }
}

super::common::impl_runtime_common!(PhpManager);

/// Smoke-test the installed runtime: the interpreter must start and report
/// its version. This is also the distro-compatibility probe: a build for a
/// foreign distro fails here and the install is removed.
async fn smoke_php(version_dir: &Path) -> Result<()> {
    let php = version_dir.join("bin/php");
    let mut command = std::process::Command::new(&php);
    super::common::harden_untrusted_runtime_command(&mut command, version_dir);
    command.arg("-v");
    super::tool_artifacts::run_with_timeout_async(
        command,
        "PHP smoke test (`php -v`)",
        std::time::Duration::from_secs(30),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[tokio::test]
    async fn smoke_php_refuses_excessive_output() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let fixture = tempfile::tempdir()?;
        let manager = super::PhpManager {
            security: super::super::security::RuntimeSecurity::default(),
            versions_dir: fixture.path().to_path_buf(),
            client: super::download_client().clone(),
        };
        assert_eq!(manager.current_version(), None);
        let bin = fixture.path().join("bin");
        std::fs::create_dir(&bin)?;
        let php = bin.join("php");
        std::fs::write(&php, b"#!/bin/sh\nhead -c 1100000 /dev/zero >&2\n")?;
        std::fs::set_permissions(&php, std::fs::Permissions::from_mode(0o700))?;
        let error = super::smoke_php(fixture.path())
            .await
            .expect_err("probe output must be bounded");
        assert!(error.to_string().contains("output"));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires the isolated fixed-public TLS native fixture"]
    async fn native_public_install_preserves_authenticated_download_boundary() {
        use super::super::test_archive::{PublicationFixture, tar_xz_entries};
        use sha2::{Digest as _, Sha256};

        let version = "8.5";
        let launcher = b"#!/bin/sh\nprintf 'PHP 8.5.1 (cli)\\n'\n";
        let archive = tar_xz_entries(
            "usr",
            &[
                ("bin/php8.5", launcher),
                (
                    "include/php/main/php_version.h",
                    b"#define PHP_VERSION \"8.5.1\"\n",
                ),
                ("lib/owned.data", b"complete PHP implementation"),
            ],
        )
        .unwrap();
        let filename = asset_name(version, &php_distro().unwrap(), host_arch_suffix().unwrap());
        let path = format!("/shivammathur/php-builder/releases/download/{version}/{filename}");
        let metadata = serde_json::to_vec(&serde_json::json!([{
            "tag_name":version,"prerelease":false,
            "assets":[{"name":filename,"browser_download_url":format!("https://github.com{path}"),"digest":format!("sha256:{}",hex::encode(Sha256::digest(&archive)))}]
        }])).unwrap();
        super::super::test_https::fixed_public_routes(&[
            (
                "api.github.com",
                "/repos/shivammathur/php-builder/releases?per_page=50&page=1",
                &metadata,
            ),
            ("github.com", &path, &archive),
        ]);

        let fixture = PublicationFixture::new("php", "bin/php");
        let manager = PhpManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            versions_dir: fixture.versions.clone(),
            client: download_client().clone(),
        };
        manager
            .install(version)
            .await
            .expect("complete authenticated public installation");
        let installed = fixture.versions.join(version);
        assert_eq!(
            fs::read(fixture.versions.join("current").join("bin/php")).unwrap(),
            launcher
        );
        assert_eq!(
            fs::read(installed.join("lib/owned.data")).unwrap(),
            b"complete PHP implementation"
        );
        assert_eq!(
            fs::read(fixture.versions.join("1.0.0/bin/php")).unwrap(),
            b"previous reviewed runtime"
        );
        super::super::security::admit_installed(
            "php",
            &installed,
            super::super::security::ReviewMode::CachedOnly,
        )
        .expect("retain exact authenticated publisher authority")
        .verify(&installed)
        .expect("complete published tree matches its admission");
    }

    use super::*;

    fn asset(name: &str, digest: Option<&str>) -> GithubAsset {
        GithubAsset {
            name: name.to_owned(),
            browser_download_url: Some(format!("https://example.com/{name}")),
            digest: digest.map(str::to_owned),
        }
    }

    fn fixture_release(tag: &str) -> GithubRelease {
        GithubRelease {
            tag_name: tag.to_owned(),
            prerelease: false,
            assets: vec![
                asset("install.sh", None),
                asset(&format!("php_{tag}+ubuntu24.04.tar.xz"), None),
            ],
        }
    }

    #[test]
    fn channel_tags_accept_only_numeric_minors() {
        for tag in ["5.6", "7.4", "8.0", "8.5", "8.6"] {
            assert!(is_channel_tag(tag), "{tag}");
        }
        for tag in [
            "libraries",
            "8",
            "8.5.10",
            "v8.5",
            "",
            "8.5-rc1",
            "8.5.10-dev",
            "php-8.5.10",
        ] {
            assert!(!is_channel_tag(tag), "{tag}");
        }
    }

    #[test]
    fn channel_versions_parse_newest_first_without_libraries() {
        let releases = vec![
            fixture_release("libraries"),
            fixture_release("8.5"),
            fixture_release("5.6"),
            fixture_release("8.6"),
            fixture_release("7.4"),
        ];
        let versions = parse_channel_versions(releases);
        let names: Vec<&str> = versions
            .iter()
            .map(|version| version.version.as_str())
            .collect();
        assert_eq!(names, vec!["8.6", "8.5", "7.4", "5.6"]);
        assert!(versions.iter().all(|version| !version.prerelease));
    }

    #[test]
    fn asset_selection_matches_exact_xz_payload_only() {
        let digest = format!("sha256:{}", "ab".repeat(32));
        let assets = vec![
            asset("install.sh", None),
            asset("build.log", None),
            asset("php8.5.log", None),
            asset("php_8.5+ubuntu24.04.tar.zst", Some(&digest)),
            asset("php_8.5+ubuntu24.04_arm64.tar.xz", Some(&digest)),
            asset("php_8.5-zts+ubuntu24.04.tar.xz", Some(&digest)),
            asset("php_8.5-dbgsym+ubuntu24.04.tar.xz", Some(&digest)),
            asset("php_8.5-zts-dbgsym+ubuntu24.04.tar.xz", Some(&digest)),
            asset("php_8.5+debian12.tar.xz", Some(&digest)),
            asset("php_8.5+ubuntu24.04.tar.xz", Some(&digest)),
        ];
        let selected =
            select_asset(&assets, "8.5", "ubuntu24.04", "").expect("xz payload must win");
        assert_eq!(selected.name, "php_8.5+ubuntu24.04.tar.xz");
        let arm = select_asset(&assets, "8.5", "ubuntu24.04", "_arm64")
            .expect("arm64 payload must be selectable");
        assert_eq!(arm.name, "php_8.5+ubuntu24.04_arm64.tar.xz");
        assert!(select_asset(&assets, "8.5", "ubuntu22.04", "").is_none());
        assert!(select_asset(&assets, "8.4", "ubuntu24.04", "").is_none());
    }

    #[test]
    fn asset_name_shapes_match_publisher_layout() {
        assert_eq!(
            asset_name("8.5", "ubuntu24.04", ""),
            "php_8.5+ubuntu24.04.tar.xz"
        );
        assert_eq!(
            asset_name("8.5", "ubuntu24.04", "_arm64"),
            "php_8.5+ubuntu24.04_arm64.tar.xz"
        );
        assert_eq!(asset_name("7.4", "debian11", ""), "php_7.4+debian11.tar.xz");
    }

    #[test]
    fn checksum_requires_github_digest() {
        let digest = format!("sha256:{}", "cd".repeat(32));
        let checksum = checksum_for_asset(&asset("php_8.5+ubuntu24.04.tar.xz", Some(&digest)))
            .expect("digest must verify");
        assert_eq!(
            checksum,
            "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
        );
        let missing = checksum_for_asset(&asset("php_8.5+ubuntu24.04.tar.xz", None))
            .expect_err("missing digest must fail closed");
        assert!(missing.to_string().contains("unverified"), "{missing:#}");
        assert!(
            checksum_for_asset(&asset("php_8.5+ubuntu24.04.tar.xz", Some("not-a-hash"))).is_err()
        );
    }

    #[test]
    fn os_release_mapping_matches_publisher_distros() {
        assert_eq!(map_os_release("ubuntu", "24.04", "", ""), "ubuntu24.04");
        assert_eq!(map_os_release("ubuntu", "22.04", "", ""), "ubuntu22.04");
        assert_eq!(map_os_release("ubuntu", "26.04", "", ""), "ubuntu26.04");
        assert_eq!(map_os_release("ubuntu", "25.10", "", ""), "ubuntu24.04");
        assert_eq!(map_os_release("debian", "12", "", ""), "debian12");
        assert_eq!(map_os_release("debian", "11", "", ""), "debian11");
        assert_eq!(map_os_release("debian", "13", "", ""), "debian13");
        assert_eq!(map_os_release("debian", "10", "", ""), "ubuntu24.04");
        // Linux Mint 22 is Ubuntu 24.04 (noble), not 22.04; derivatives map via UBUNTU_CODENAME.
        assert_eq!(
            map_os_release("linuxmint", "22", "ubuntu", "noble"),
            "ubuntu24.04"
        );
        assert_eq!(
            map_os_release("linuxmint", "21", "ubuntu", "jammy"),
            "ubuntu22.04"
        );
        assert_eq!(
            map_os_release("linuxmint", "23", "ubuntu", "resolute"),
            "ubuntu26.04"
        );
        assert_eq!(
            map_os_release("linuxmint", "20", "ubuntu", "focal"),
            "ubuntu24.04"
        );
        assert_eq!(
            map_os_release("linuxmint", "22", "ubuntu", ""),
            "ubuntu24.04"
        );
        assert_eq!(map_os_release("raspbian", "12", "debian", ""), "debian12");
        assert_eq!(map_os_release("raspbian", "13", "debian", ""), "debian13");
        assert_eq!(
            map_os_release("raspbian", "10", "debian", ""),
            "ubuntu24.04"
        );
        assert_eq!(map_os_release("fedora", "42", "", ""), "ubuntu24.04");
        assert_eq!(map_os_release("", "", "", ""), "ubuntu24.04");
    }

    #[test]
    fn os_release_fields_parse_quoted_values() {
        let content = "ID=ubuntu\nVERSION_ID=\"24.04\"\nID_LIKE=debian\n";
        assert_eq!(os_release_field(content, "ID"), "ubuntu");
        assert_eq!(os_release_field(content, "VERSION_ID"), "24.04");
        assert_eq!(os_release_field(content, "ID_LIKE"), "debian");
        assert_eq!(os_release_field(content, "MISSING"), "");
    }

    #[test]
    fn host_arch_suffix_names_the_tarball_variant() {
        let suffix = host_arch_suffix().expect("host arch should be supported");
        match std::env::consts::ARCH {
            "x86_64" => assert_eq!(suffix, ""),
            "aarch64" => assert_eq!(suffix, "_arm64"),
            arch => panic!("unexpected test host arch: {arch}"),
        }
    }

    #[test]
    fn versions_sort_newest_first_numerically() {
        let mut versions = vec![
            PhpVersion {
                version: "8.18446744073709551616".to_string(),
                prerelease: false,
            },
            PhpVersion {
                version: "7.4".to_string(),
                prerelease: false,
            },
            PhpVersion {
                version: "8.6".to_string(),
                prerelease: false,
            },
            PhpVersion {
                version: "8.5".to_string(),
                prerelease: false,
            },
            PhpVersion {
                version: "5.6".to_string(),
                prerelease: false,
            },
        ];
        sort_versions_desc(&mut versions);
        let names: Vec<&str> = versions
            .iter()
            .map(|version| version.version.as_str())
            .collect();
        assert_eq!(
            names,
            ["8.18446744073709551616", "8.6", "8.5", "7.4", "5.6"]
        );
    }

    /// The staged sysroot layout unwraps one level (`usr/bin/php8.5` becomes
    /// `bin/php8.5`); the channel binary must be found and linked to
    /// `bin/php`.
    #[cfg(unix)]
    #[test]
    fn staged_sysroot_binary_is_found_and_linked() {
        let staging = tempfile::TempDir::new().expect("staging dir");
        let payload = staging.path().join("bin").join("php8.5");
        fs::create_dir_all(payload.parent().expect("bin dir")).expect("bin dir");
        fs::write(&payload, b"fake").expect("fake binary");

        let found = find_php_binary(staging.path(), "8.5").expect("binary must be found");
        assert_eq!(found, payload);

        let link = link_staged_php(staging.path(), &found).expect("link must be created");
        assert_eq!(link, staging.path().join("bin").join("php"));
        assert_eq!(
            fs::read_link(&link).expect("link target"),
            PathBuf::from("php8.5")
        );
    }

    /// A flat staging tree (strip 0 fallback) still resolves, with `bin/php`
    /// reaching outside `bin/` via a relative link.
    #[cfg(unix)]
    #[test]
    fn staged_flat_tree_binary_links_relatively() {
        let staging = tempfile::TempDir::new().expect("staging dir");
        let payload = staging.path().join("usr").join("bin").join("php8.5");
        fs::create_dir_all(payload.parent().expect("usr bin dir")).expect("usr bin dir");
        fs::write(&payload, b"fake").expect("fake binary");

        let found = find_php_binary(staging.path(), "8.5").expect("binary must be found");
        let link = link_staged_php(staging.path(), &found).expect("link must be created");
        assert_eq!(
            fs::read_link(&link).expect("link target"),
            PathBuf::from("../usr/bin/php8.5")
        );
    }

    #[test]
    fn staged_tree_without_php_fails_closed() {
        let staging = tempfile::TempDir::new().expect("staging dir");
        fs::write(staging.path().join("phpize8.5"), b"fake").expect("decoy file");
        assert!(find_php_binary(staging.path(), "8.5").is_none());
    }

    #[test]
    fn pathdiff_relative_stays_internal() {
        let base = Path::new("/staging/bin");
        let target = Path::new("/staging/usr/bin/php8.5");
        assert_eq!(
            pathdiff_relative(base, target).expect("relative path"),
            PathBuf::from("../usr/bin/php8.5")
        );
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn downloaded_php_publication_refuses_changed_content_and_preserves_prior_channel() {
        use super::super::test_archive::{PublicationFixture, mutation_security, tar_xz_entries};
        let fixture = PublicationFixture::new("php", "bin/php");
        let mut manager = PhpManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            versions_dir: fixture.versions.clone(),
            client: download_client().clone(),
        };
        let url = "https://github.com/php/php-builder/releases/download/8.5/php.tar.xz";
        assert!(
            manager
                .publish_download(&fixture.archive, url, "8.5")
                .await
                .is_err()
        );
        fixture.assert_previous();
        fixture.write(b"invalid compressed archive");
        assert!(
            manager
                .publish_download(&fixture.archive, url, "8.5")
                .await
                .is_err()
        );
        fixture.assert_previous();
        for case in ["tamper", "smoke-failure", "success", "replace"] {
            let script = if case == "smoke-failure" {
                b"#!/bin/sh\nexit 17\n".as_slice()
            } else {
                b"#!/bin/sh\nprintf 'PHP 8.5.1 (cli)\\n'\n".as_slice()
            };
            let (root, launcher) = if case == "replace" {
                (".", "php8.5")
            } else {
                ("usr", "bin/php8.5")
            };
            let bytes = tar_xz_entries(
                root,
                &[
                    (launcher, script),
                    (
                        "include/php/main/php_version.h",
                        b"#define PHP_VERSION \"8.5.1\"\n",
                    ),
                ],
            )
            .expect("controlled exact PHP publisher archive");
            fixture.write(&bytes);
            manager.security = if case == "tamper" {
                mutation_security(&fixture.versions)
            } else {
                super::super::security::RuntimeSecurity::fixture()
            };
            let result = manager.publish_download(&fixture.archive, url, "8.5").await;
            if matches!(case, "success" | "replace") {
                result.expect("publish and replace the complete reviewed PHP channel");
                assert_eq!(
                    fs::read_link(fixture.versions.join("8.5/bin/php")).unwrap(),
                    Path::new(if case == "replace" {
                        "../php8.5"
                    } else {
                        "php8.5"
                    })
                );
            } else {
                let error = result.expect_err("changed or unexecutable PHP cannot publish");
                let message = format!("{error:#}");
                assert!(
                    message.contains(if case == "tamper" {
                        "Runtime content changed after advisory review"
                    } else {
                        "PHP smoke test"
                    }),
                    "{message}"
                );
                assert!(!fixture.versions.join("8.5").exists());
            }
            fixture.assert_previous();
        }
        manager
            .use_version("8.5")
            .expect("select reviewed exact PHP channel");
        fs::remove_file(fixture.versions.join("current")).expect("restore prior PHP selection");
        std::os::unix::fs::symlink("1.0.0", fixture.versions.join("current"))
            .expect("prior PHP selection");
        fixture.corrupt_identity("8.5");
        assert!(manager.use_version("8.5").is_err());
        fixture.assert_previous();
    }

    #[cfg(unix)]
    #[test]
    fn find_php_binary_matches_plain_regular_php_and_skips_symlinks() {
        let dir = tempfile::tempdir().expect("temp dir");
        let real = dir.path().join("php");
        fs::write(&real, b"#!/bin/sh\n").expect("write php");
        let sub = dir.path().join("bin");
        fs::create_dir_all(&sub).expect("create bin");
        std::os::unix::fs::symlink(&real, sub.join("php")).expect("create symlink");
        assert_eq!(find_php_binary(dir.path(), "8.5"), Some(real));
    }

    #[test]
    fn php_asset_url_pins_php_builder_repo_and_rejects_substitution() {
        assert!(
            crate::runtimes::common::ensure_github_asset_url(
                "https://github.com/shivammathur/php-builder/releases/download/8.4/php-8.4-ubuntu24.04-x86_64.tar.xz",
                "shivammathur/php-builder",
                "8.4",
                "php-8.4-ubuntu24.04-x86_64.tar.xz",
            )
            .is_ok()
        );
        assert!(
            crate::runtimes::common::ensure_github_asset_url(
                "https://github.com/shivammathur/php-builder/releases/download/8.4%2B1/php-8.4-ubuntu24.04-x86_64.tar.xz",
                "shivammathur/php-builder",
                "8.4+1",
                "php-8.4-ubuntu24.04-x86_64.tar.xz",
            )
            .is_ok()
        );
        assert!(
            crate::runtimes::common::ensure_github_asset_url(
                "https://github.com/attacker/php-builder/releases/download/8.4/php-8.4-ubuntu24.04-x86_64.tar.xz",
                "shivammathur/php-builder",
                "8.4",
                "php-8.4-ubuntu24.04-x86_64.tar.xz",
            )
            .is_err()
        );
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("not-a-dir");
        fs::write(&file, b"x").expect("write file");
        assert!(ensure_staging_link_absent(&file.join("php")).is_err());
    }

    #[cfg(unix)]
    #[serial_test::serial]
    #[test]
    fn php_distro_honors_and_validates_env_override() {
        use std::os::unix::ffi::OsStrExt as _;
        temp_env::with_var(DISTRO_OVERRIDE_ENV, Some(" ubuntu24.04 "), || {
            assert_eq!(php_distro().expect("valid override"), "ubuntu24.04");
        });
        temp_env::with_var(DISTRO_OVERRIDE_ENV, Some("bogus-distro"), || {
            assert!(php_distro().is_err());
        });
        let non_utf8 = std::ffi::OsStr::from_bytes(b"\xff");
        temp_env::with_var(DISTRO_OVERRIDE_ENV, Some(non_utf8), || {
            assert!(php_distro().is_err());
        });
    }

    #[cfg(unix)]
    #[test]
    fn link_staged_php_rejects_existing_target_path() {
        let staging = tempfile::tempdir().expect("staging dir");
        let bin_dir = staging.path().join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        fs::write(bin_dir.join("php"), b"occupied").expect("occupied link");
        let found = staging.path().join("usr/bin/php8.5");
        let error = link_staged_php(staging.path(), &found)
            .expect_err("existing staging bin/php must fail");
        assert!(format!("{error:#}").contains("Refusing to overwrite unexpected staging path"));
    }

    #[cfg(target_os = "linux")]
    #[serial_test::serial]
    #[tokio::test]
    async fn php_install_resolves_latest_partial_and_rejects_invalid_dir_and_foreign_origin() {
        let dir = tempfile::tempdir().expect("temp dir");
        let invalid_dir = dir.path().join("8.5");
        fs::create_dir_all(&invalid_dir).expect("invalid channel dir");
        let manager = PhpManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: dir.path().to_path_buf(),
            client: download_client().clone(),
        };
        let error = manager
            .install("8.5")
            .await
            .expect_err("invalid channel dir must be refused");
        assert!(format!("{error:#}").contains("invalid PHP channel directory"));

        let file_as_versions_dir = dir.path().join("not-a-directory");
        fs::write(&file_as_versions_dir, b"file").expect("regular file");
        let file_manager = PhpManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: file_as_versions_dir,
            client: download_client().clone(),
        };
        let error = file_manager
            .install("8.5")
            .await
            .expect_err("ENOTDIR on channel inspection must propagate");
        assert!(format!("{error:#}").contains("Failed to inspect PHP channel directory"));

        let distro = php_distro().expect("host php distro");
        let arch_suffix = host_arch_suffix().expect("host arch suffix");
        let asset_name = asset_name("8.5", &distro, arch_suffix);
        let payload = serde_json::to_vec(&serde_json::json!([{
            "tag_name": "8.5",
            "prerelease": false,
            "assets": [{
                "name": asset_name,
                "browser_download_url": format!("https://example.com/{asset_name}"),
                "digest": format!("sha256:{}", "ab".repeat(32)),
            }]
        }]))
        .expect("serialize php release");
        let fixture = super::super::test_https::HttpsFixture::new(
            "api.github.com",
            vec![
                (
                    "/repos/shivammathur/php-builder/releases?per_page=50&page=1".to_owned(),
                    payload.clone(),
                ),
                (
                    "/repos/shivammathur/php-builder/releases?per_page=50&page=1".to_owned(),
                    payload,
                ),
            ],
        )
        .await
        .expect("https fixture");
        let fresh_dir = tempfile::tempdir().expect("fresh versions dir");
        let net_manager = PhpManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: fresh_dir.path().to_path_buf(),
            client: fixture.client(true).expect("fixture client"),
        };
        let latest_err = net_manager
            .install("latest")
            .await
            .expect_err("foreign origin must fail for latest");
        assert!(format!("{latest_err:#}").contains("GitHub release asset URL"));
        let partial_err = net_manager
            .install("8")
            .await
            .expect_err("foreign origin must fail for partial channel");
        assert!(format!("{partial_err:#}").contains("GitHub release asset URL"));
        assert_eq!(fixture.finish().await.expect("requests settled").len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn php_use_version_fails_when_current_is_a_non_empty_directory() {
        let dir = tempfile::tempdir().expect("temp dir");
        let version_dir = dir.path().join("8.5");
        fs::create_dir_all(version_dir.join("bin")).expect("bin dir");
        fs::write(version_dir.join("bin/php"), b"#!/bin/sh\n").expect("php binary");
        super::super::security::fixture_bind_candidate("php", "8.5", &version_dir, &version_dir)
            .expect("seed authority");
        let current = dir.path().join("current");
        fs::create_dir_all(&current).expect("blocking current dir");
        fs::write(current.join("blocker"), b"x").expect("blocker file");
        let manager = PhpManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: dir.path().to_path_buf(),
            client: download_client().clone(),
        };
        assert!(manager.use_version("8.5").is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn publish_download_rejects_post_smoke_staging_mutation() {
        use super::super::test_archive::tar_xz_entries;

        let dir = tempfile::tempdir().expect("temp dir");
        let launcher = b"#!/bin/sh\necho tampered > \"$(dirname \"$0\")/tampered.txt\"\nprintf 'PHP 8.5.1 (cli)\\n'\n";
        let archive = tar_xz_entries(
            "usr",
            &[
                ("bin/php8.5", launcher.as_slice()),
                (
                    "include/php/main/php_version.h",
                    b"#define PHP_VERSION \"8.5.1\"\n".as_slice(),
                ),
            ],
        )
        .expect("tar.xz archive");
        let archive_path = dir.path().join("php-8.5.tar.xz");
        fs::write(&archive_path, &archive).expect("write archive");
        let manager = PhpManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: dir.path().to_path_buf(),
            client: download_client().clone(),
        };
        let error = manager
            .publish_download(
                &archive_path,
                "https://github.com/shivammathur/php-builder/releases/download/8.5/php-8.5.tar.xz",
                "8.5",
            )
            .await
            .expect_err("smoke test mutating staging tree must fail verification before publish");
        assert!(
            format!("{error:#}").contains("Runtime content changed after advisory review"),
            "{error:#}"
        );
        assert!(!dir.path().join("8.5").exists());
    }

    #[tokio::test]
    async fn list_available_fetches_and_parses_php_channels() {
        let payload = br#"[{"tag_name":"8.5","prerelease":false}]"#.to_vec();
        let fixture = super::super::test_https::HttpsFixture::new(
            "api.github.com",
            vec![(
                "/repos/shivammathur/php-builder/releases?per_page=50&page=1".to_owned(),
                payload,
            )],
        )
        .await
        .expect("https fixture");
        let dir = tempfile::tempdir().expect("temp dir");
        let manager = PhpManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: dir.path().to_path_buf(),
            client: fixture.client(true).expect("fixture client"),
        };
        let versions = manager
            .list_available()
            .await
            .expect("list available php channels");
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version, "8.5");
        assert_eq!(fixture.finish().await.expect("requests settled").len(), 1);
    }
}
