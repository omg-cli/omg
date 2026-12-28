//! Generic GitHub-release tool manager (mise `github:`/`ubi` backend parity).
//!
//! The bespoke managers (`node`, `python`, …) each speak a vendor-specific
//! release API. The fifty [`super::tool_registry`] tools instead share one
//! installer: pick the release asset matching the host OS/arch, verify its
//! SHA-256 (GitHub asset digest or a `.sha256` sidecar, fail closed when
//! neither exists), extract it, and normalize the layout to
//! `<versions>/<tool>/<version>/bin/<binary>` so hooks, shims, and `omg use`
//! work exactly like the bespoke managers.

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use super::common::{
    GithubAsset, GithubRelease, activate_version_with_linked_binary_with_lease, begin_download,
    begin_staged_install, complete_staged_install, download_with_progress, fetch_github_releases,
    find_staged_binary, make_staged_executable, normalize_version, parse_sha256_digest,
    pathdiff_relative, pick_latest_stable_release, print_already_installed, print_installed,
    print_using, remove_file_best_effort, require_regular_file, validate_download_filename,
};
use super::tool_registry::RegistryTool;
use crate::{cli::style, core::http::download_client};

/// Releases scanned per `list_available` (30 newest × 3 pages).
const LIST_PER_PAGE: u32 = 30;
const LIST_MAX_PAGES: u32 = 3;

/// A registry tool version derived from a GitHub release tag.
pub(crate) type RegistryVersion = super::common::ReleaseVersion;

/// Derive the directory version from a release tag.
///
/// Strips a single leading `v` and, for monorepo-style tags such as
/// `kustomize/v5.4.1`, keeps the segment after the last `/`. Rolling tags
/// that are not version numbers (Elixir's `main-latest`) are rejected: a
/// version directory must start with a digit.
fn version_from_tag(tag: &str) -> Option<String> {
    let leaf = tag.rsplit('/').next().unwrap_or(tag);
    let version = normalize_version(leaf);
    let numbered = version
        .chars()
        .next()
        .is_some_and(|first| first.is_ascii_digit());
    numbered.then_some(version)
}

fn version_for_tool(tag: &str, tool: &str) -> Option<String> {
    if let Some((namespace, _)) = tag.rsplit_once('/')
        && namespace != tool
    {
        return None;
    }
    version_from_tag(tag)
}

fn parse_registry_versions(releases: &[GithubRelease], tool: &str) -> Vec<RegistryVersion> {
    let mut versions: Vec<RegistryVersion> = releases
        .iter()
        .filter_map(|release| {
            version_for_tool(&release.tag_name, tool).map(|version| {
                let prerelease = release.prerelease || version.contains('-');
                RegistryVersion {
                    version,
                    prerelease,
                }
            })
        })
        .collect();
    super::common::sort_versions_desc_by(&mut versions, |v| v.version.as_str());
    versions
}

/// Host OS token candidates, most specific first.
fn host_os_tokens() -> &'static [&'static str] {
    match std::env::consts::OS {
        "linux" => &["linux"],
        "macos" => &["apple", "darwin", "macos", "osx"],
        _ => &[],
    }
}

/// Host arch token candidates, most specific first.
fn host_arch_tokens() -> &'static [&'static str] {
    match std::env::consts::ARCH {
        "x86_64" => &["x86_64", "amd64", "x64"],
        "aarch64" => &["aarch64", "arm64"],
        _ => &[],
    }
}

/// Asset names that are never installable payloads.
fn is_sidecar_or_packaging(name: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        ".sha256",
        ".sha256sum",
        ".sha512",
        ".md5",
        ".sig",
        ".asc",
        ".pem",
        ".sbom",
        ".json",
        ".txt",
        ".md",
        ".deb",
        ".rpm",
        ".apk",
        ".msi",
        ".exe",
        ".dmg",
        ".pkg",
    ];
    // Extensionless checksum lists otherwise look like bare executables,
    // including when the publisher attaches a digest to the list itself.
    SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
        || ["checksums", "sha256sums", "sha512sums"]
            .iter()
            .any(|token| has_token(name, token))
}

/// Match a whole dash/underscore/dot-separated segment inside an asset name.
fn has_token(name: &str, needle: &str) -> bool {
    name.split(['-', '_', '.']).any(|segment| segment == needle)
}

/// Asset names that cannot run on this host.
fn is_excluded_platform(name: &str) -> bool {
    const WINDOWS: &[&str] = &["windows", "win64", "win32", "msvc", "mingw"];
    const OTHER_ARCH: &[&str] = &[
        "arm", "arm32", "armhf", "armel", "i386", "i486", "i586", "i686", "386",
    ];
    // Source and documentation archives are never installable payloads
    // (e.g. `otp_src_27.0.tar.gz`, `scala-docs-*.tgz`).
    const NOT_A_BINARY: &[&str] = &[
        "src", "source", "sources", "doc", "docs", "javadoc", "manual", "manuals",
    ];
    const OTHER_OS: &[&str] = &[
        "freebsd",
        "openbsd",
        "netbsd",
        "dragonfly",
        "solaris",
        "illumos",
        "sunos",
        "android",
        "ios",
        "tvos",
        "watchos",
        "visionos",
        "plan9",
        "aix",
        "fuchsia",
        "redox",
        "hurd",
        "haiku",
        "cygwin",
        "msys",
        "msys2",
        "wasi",
        "wasm",
    ];
    name.contains("32-bit")
        || has_token(name, "win")
        || (has_token(name, "x86") && !name.contains("x86_64") && !name.contains("x86-64"))
        || OTHER_OS.iter().any(|token| has_token(name, token))
        || WINDOWS.iter().any(|token| name.contains(token))
        || OTHER_ARCH.iter().any(|token| has_token(name, token))
        || NOT_A_BINARY.iter().any(|token| has_token(name, token))
}

/// Archive handling supported by [`super::common`] extractors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchiveKind {
    TarGz,
    Zip,
    TarXz,
    BareBinary,
}

impl ArchiveKind {
    /// Rank for asset preference: real archives beat bare binaries because
    /// they carry the conventional top-level directory layout.
    fn rank(self) -> u8 {
        match self {
            Self::TarGz => 0,
            Self::Zip => 1,
            Self::TarXz => 2,
            Self::BareBinary => 3,
        }
    }
}

/// Classify a lowercased filename, rejecting unsupported archive formats
/// and extensionless documentation/metadata files.
fn classify_archive(name: &str) -> Option<ArchiveKind> {
    const IGNORED_EXTENSIONLESS: &[&str] = &[
        "license",
        "readme",
        "changelog",
        "notice",
        "authors",
        "copying",
        "makefile",
        "install",
        "news",
        "todo",
    ];
    let mut tail = name.rsplit('.');
    match (tail.next(), tail.next()) {
        (Some("gz"), Some("tar")) | (Some("tgz"), _) => Some(ArchiveKind::TarGz),
        (Some("zip"), _) => Some(ArchiveKind::Zip),
        (Some("xz"), Some("tar")) | (Some("txz"), _) => Some(ArchiveKind::TarXz),
        _ if !IGNORED_EXTENSIONLESS.contains(&name)
            && name.split('.').skip(1).all(|part| {
                let digits = part.bytes().take_while(u8::is_ascii_digit).count();
                digits > 0 && (digits == part.len() || part[digits..].starts_with(['-', '_']))
            })
            && (name.contains('.')
                || host_os_tokens().iter().any(|token| name.contains(token))
                || host_arch_tokens().iter().any(|token| name.contains(token))) =>
        {
            Some(ArchiveKind::BareBinary)
        }
        _ => None,
    }
}

/// Prefer host builds. For generic releases such as Elixir's per-OTP zips,
/// prefer a matching architecture, then the lexically first variant.
fn select_asset<'a>(
    assets: &'a [GithubAsset],
    must_contain: Option<&str>,
    must_not_contain: Option<&str>,
) -> Option<(&'a GithubAsset, ArchiveKind)> {
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    enum Preference<'a> {
        Host(u8, usize, bool),
        Fallback(bool, &'a str),
    }

    assets
        .iter()
        .filter(|asset| {
            must_contain.is_none_or(|needle| asset.name.contains(needle))
                && must_not_contain.is_none_or(|needle| !asset.name.contains(needle))
        })
        .filter_map(|asset| {
            let name = asset.name.to_ascii_lowercase();
            if is_sidecar_or_packaging(&name)
                || is_excluded_platform(&name)
                || names_foreign_os(&name)
                || names_foreign_arch(&name)
            {
                return None;
            }
            let kind = classify_archive(&name)?;
            let arch = host_arch_tokens()
                .iter()
                .position(|token| name.contains(token));
            let preference = match arch {
                Some(rank) if host_os_tokens().iter().any(|token| name.contains(token)) => {
                    Preference::Host(kind.rank(), rank, name.contains("musl"))
                }
                _ => Preference::Fallback(arch.is_none(), &asset.name),
            };
            Some((preference, asset, kind))
        })
        .min_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, asset, kind)| (asset, kind))
}

fn names_foreign_os(name: &str) -> bool {
    const LINUX: &[&str] = &["linux"];
    const MACOS: &[&str] = &["apple", "darwin", "macos", "osx"];
    match std::env::consts::OS {
        "linux" => MACOS.iter().any(|token| name.contains(token)),
        "macos" => LINUX.iter().any(|token| name.contains(token)),
        _ => true,
    }
}

/// Whether an asset names an architecture other than the host's.
///
/// Substring matching is deliberate here: it catches variants the segment
/// matcher cannot enumerate (`armv7l` via `armv7`). The host's own tokens
/// are excluded first, so `amd64` never rejects an x86_64 asset.
fn names_foreign_arch(name: &str) -> bool {
    const ALL_ARCH: &[&str] = &[
        "x86_64",
        "amd64",
        "x64",
        "aarch64",
        "arm64",
        "armv",
        "ppc64",
        "s390x",
        "riscv",
        "mips",
        "loong64",
        "loongarch64",
    ];
    ALL_ARCH
        .iter()
        .any(|token| !host_arch_tokens().contains(token) && name.contains(token))
}

/// Generic manager for one [`RegistryTool`].
pub(crate) struct GenericToolManager {
    security: super::security::RuntimeSecurity,
    spec: &'static RegistryTool,
    versions_dir: PathBuf,
    client: reqwest::Client,
}

/// Pin a GitHub-hosted tool release asset or checksum sidecar URL to
/// `https://github.com/{repo}/releases/download/{tag}/{asset_name}`.
///
/// Permits monorepo single-slash tags (e.g., `kustomize/v5.4.1`) and RFC 3986
/// `%2B`/`%2F` tag encodings while rejecting `..`, queries, fragments,
/// credentials, and cross-repository substitution (SEC-10, CWE-20).
fn validate_github_tool_asset_url(
    url: &str,
    repo: &str,
    tag: &str,
    asset_name: &str,
) -> Result<()> {
    let valid_segment = |segment: &str| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && !segment.contains(['/', '\\', '?', '#', '\0'])
            && !segment
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
    };
    let (owner, name) = repo
        .split_once('/')
        .context("GitHub repository must be in owner/repo form")?;
    anyhow::ensure!(
        valid_segment(owner) && valid_segment(name),
        "Invalid GitHub repository coordinate: {repo:?}"
    );
    let tag_segments: Vec<&str> = tag.split('/').collect();
    anyhow::ensure!(
        (1..=2).contains(&tag_segments.len())
            && tag_segments.iter().all(|segment| valid_segment(segment)),
        "Invalid GitHub release tag: {tag:?}"
    );
    anyhow::ensure!(
        valid_segment(asset_name),
        "Invalid GitHub release asset name: {asset_name:?}"
    );
    super::common::validate_pinned_https_url(url, "github.com", None, false, "GitHub tool asset")?;
    let encoded_tag = tag.replace('+', "%2B");
    let encoded_slash_tag = encoded_tag.replace('/', "%2F");
    let matches_expected = [tag, encoded_tag.as_str(), encoded_slash_tag.as_str()]
        .into_iter()
        .any(|candidate_tag| {
            url == format!(
                "https://github.com/{repo}/releases/download/{candidate_tag}/{asset_name}"
            )
        });
    anyhow::ensure!(
        matches_expected,
        "GitHub tool asset URL does not match expected {repo} release {tag}"
    );
    Ok(())
}

impl GenericToolManager {
    /// Build a manager for a registry spec.
    pub fn for_spec(spec: &'static RegistryTool) -> Self {
        let versions_dir = super::DATA_DIR.join("versions").join(spec.name);
        Self {
            security: super::security::RuntimeSecurity::default(),
            spec,
            versions_dir,
            client: download_client().clone(),
        }
    }

    /// Build a manager by tool name, or `None` for bespoke runtimes.
    pub fn for_name(name: &str) -> Option<Self> {
        super::tool_registry::find_tool(name).map(Self::for_spec)
    }

    fn releases_url(&self) -> String {
        format!("https://api.github.com/repos/{}/releases", self.spec.repo)
    }

    /// Registry description for listings.
    pub fn description(&self) -> &'static str {
        self.spec.description
    }

    /// Display name for install output.
    fn display(&self) -> String {
        let mut name = self.spec.name.to_owned();
        if let Some(first) = name.get_mut(..1) {
            first.make_ascii_uppercase();
        }
        name
    }

    /// List available upstream versions (newest first).
    pub async fn list_available(&self) -> Result<Vec<RegistryVersion>> {
        let releases = fetch_github_releases(
            &self.client,
            &self.releases_url(),
            LIST_PER_PAGE,
            LIST_MAX_PAGES,
            |_| false,
        )
        .await
        .with_context(|| format!("Failed to fetch {} releases from GitHub", self.spec.name))?;
        Ok(parse_registry_versions(&releases, self.spec.name))
    }

    /// Fetch the release whose derived version equals `version`.
    async fn release_for_version(&self, version: &str) -> Result<GithubRelease> {
        let releases = fetch_github_releases(
            &self.client,
            &self.releases_url(),
            LIST_PER_PAGE,
            LIST_MAX_PAGES,
            |release| {
                version_for_tool(&release.tag_name, self.spec.name).as_deref() == Some(version)
            },
        )
        .await
        .with_context(|| format!("Failed to fetch {} releases from GitHub", self.spec.name))?;
        releases
            .into_iter()
            .find(|release| {
                version_for_tool(&release.tag_name, self.spec.name).as_deref() == Some(version)
            })
            .with_context(|| {
                format!(
                    "Version {version} not found for {}. Check available versions with: omg list {0} --available",
                    self.spec.name
                )
            })
    }

    /// Resolve the SHA-256 for an asset: GitHub's asset digest first, then a
    /// checksum sidecar (`.sha256`, `.sha256sum`, `.sha256.txt` in preference
    /// order). Fail closed when neither exists — an unverified binary must
    /// never reach `PATH`.
    async fn checksum_for_asset(
        &self,
        release: &GithubRelease,
        asset: &GithubAsset,
        is_github_hosted: bool,
    ) -> Result<String> {
        if let Some(digest) = asset.digest.as_deref() {
            return parse_sha256_digest(digest, "GitHub release asset digest");
        }
        // Vendors disagree on the sidecar suffix (`.sha256`, `.sha256sum`,
        // `.sha256.txt`); accept the common spellings in preference order.
        let sidecar = ["sha256", "sha256sum", "sha256.txt"]
            .into_iter()
            .map(|suffix| format!("{}.{suffix}", asset.name))
            .find_map(|sidecar_name| release.assets.iter().find(|a| a.name == sidecar_name));
        let asset_specific = sidecar.is_some();
        let sidecar = sidecar.or_else(|| {
            release.assets.iter().find(|candidate| {
                let name = candidate.name.to_ascii_lowercase();
                name == "checksums.txt"
                    || name.ends_with("_checksums.txt")
                    || name == "sha256sums"
                    || name == "sha256sums.txt"
                    || name.ends_with("_sha256sums")
            })
        });
        let Some(sidecar) = sidecar else {
            anyhow::bail!(
                "No SHA-256 checksum for {} {} (asset {}); refusing to install an unverified binary",
                self.spec.name,
                release.tag_name,
                asset.name
            );
        };
        let sidecar_name = sidecar.name.clone();
        let url = sidecar
            .browser_download_url
            .clone()
            .with_context(|| format!("Checksum sidecar has no download URL: {sidecar_name}"))?;
        if is_github_hosted {
            validate_github_tool_asset_url(&url, self.spec.repo, &release.tag_name, &sidecar_name)?;
        }
        let bytes = super::common::download_bounded_sidecar(
            &url,
            64 * 1024,
            std::time::Duration::from_secs(30),
        )
        .await
        .with_context(|| format!("Failed to fetch checksum sidecar {sidecar_name}"))?;
        let text = String::from_utf8(bytes)
            .with_context(|| format!("Checksum sidecar is not valid UTF-8: {sidecar_name}"))?;
        checksum_document(&text, &asset.name, asset_specific)
    }

    /// Resolve the release metadata and whether the tool is hosted on GitHub.
    async fn resolve_install_release(
        &self,
        version: &str,
        matched_release: Option<GithubRelease>,
    ) -> Result<(GithubRelease, bool)> {
        let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
        if let Some(assets) = publisher_assets(self.spec.name, version, os, arch)? {
            return Ok((
                GithubRelease {
                    tag_name: format!("v{version}"),
                    prerelease: false,
                    assets,
                },
                false,
            ));
        }
        if let Some(release) = matched_release {
            return Ok((release, true));
        }
        println!(
            "{} Fetching {} {} release metadata...",
            style::informative("→"),
            self.display(),
            version
        );
        Ok((self.release_for_version(version).await?, true))
    }

    fn validate_install_asset_url(
        &self,
        url: &str,
        release: &GithubRelease,
        asset_name: &str,
        is_github_hosted: bool,
    ) -> Result<()> {
        if is_github_hosted {
            validate_github_tool_asset_url(url, self.spec.repo, &release.tag_name, asset_name)?;
        }
        Ok(())
    }

    /// Install a version: resolve, download, verify, extract, activate.
    pub async fn install(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        // Resolve `latest` or partial requests in a single paginated fetch and
        // retain the matched release to avoid a second 3-page scan.
        let (version, matched_release) = if version == "latest"
            || super::common::is_partial_version(&version)
        {
            let releases = fetch_github_releases(
                &self.client,
                &self.releases_url(),
                LIST_PER_PAGE,
                LIST_MAX_PAGES,
                |_| false,
            )
            .await
            .with_context(|| format!("Failed to fetch {} releases from GitHub", self.spec.name))?;
            let versions = parse_registry_versions(&releases, self.spec.name);
            let resolved = if version == "latest" {
                pick_latest_stable_release(versions)
                    .with_context(|| format!("No {} versions found upstream", self.spec.name))?
            } else {
                let names: Vec<String> = versions
                    .into_iter()
                    .filter(|entry| !entry.prerelease)
                    .map(|entry| entry.version)
                    .collect();
                super::common::resolve_partial_version(&names, &version)
                    .with_context(|| format!("No matching stable release found for {version}"))?
            };
            let matched = releases.into_iter().find(|release| {
                version_for_tool(&release.tag_name, self.spec.name).as_deref()
                    == Some(resolved.as_str())
            });
            (resolved, matched)
        } else {
            (version, None)
        };
        crate::core::security::validate_runtime_version(&version)?;
        let version_dir = self.versions_dir.join(&version);

        if super::common::is_valid_version_dir(&version_dir) {
            print_already_installed(&self.display(), &version);
            return self.use_version(&version);
        }

        println!(
            "{} Installing {} {}...\n",
            style::runtime("OMG"),
            self.display(),
            style::caution(&version)
        );

        // Tools hosted outside GitHub releases (`helm`, `terraform`) need zero
        // GitHub API calls once the exact version is known.
        let (release, is_github_hosted) = self
            .resolve_install_release(&version, matched_release)
            .await?;
        let (asset, kind) = select_asset(
            &release.assets,
            self.spec.asset_must_contain,
            self.spec.asset_must_not_contain,
        )
        .with_context(|| {
            format!(
                "No installable {} {} asset for {} {}",
                self.spec.name,
                version,
                std::env::consts::OS,
                std::env::consts::ARCH
            )
        })?;
        validate_download_filename(&asset.name)?;
        let url = asset.browser_download_url.clone().with_context(|| {
            format!(
                "{} vendor asset has no download URL: {}",
                self.spec.name, asset.name
            )
        })?;
        self.validate_install_asset_url(&url, &release, &asset.name, is_github_hosted)?;
        let checksum = self
            .checksum_for_asset(&release, asset, is_github_hosted)
            .await?;

        println!("{} Downloading {}...", style::informative("→"), asset.name);
        let downloads = begin_download(&self.versions_dir)?;
        let download_path = downloads.path().join(&asset.name);
        download_with_progress(&url, &download_path, &checksum).await?;
        self.publish_download(&download_path, &url, &version, kind)
            .await?;

        print_installed(&self.display(), &version);
        self.use_version(&version)?;
        Ok(())
    }

    async fn publish_download(
        &self,
        download_path: &Path,
        url: &str,
        version: &str,
        kind: ArchiveKind,
    ) -> Result<()> {
        let version_dir = self.versions_dir.join(version);
        println!("{} Extracting (pure Rust)...", style::informative("→"));
        let staging = begin_staged_install(&self.versions_dir)?;
        let staging = self.populate_staging(download_path, kind, staging).await?;
        let publisher = super::security::record_download(
            self.spec.name,
            version,
            &version_dir,
            download_path,
            url,
        )?;
        let _admission =
            self.security
                .prepare_staged(self.spec.name, version, staging.path(), &version_dir)?;
        complete_staged_install(&staging, &version_dir, version)?;
        publisher.commit();

        remove_file_best_effort(download_path, "tool archive");
        Ok(())
    }

    /// Extract the download into staging and normalize the layout to
    /// `<staging>/bin/<binary>` (symlinked when the archive carries a wider
    /// tree, e.g. editor runtimes that need sibling files).
    async fn populate_staging(
        &self,
        download_path: &Path,
        kind: ArchiveKind,
        staging: tempfile::TempDir,
    ) -> Result<tempfile::TempDir> {
        if kind == ArchiveKind::BareBinary {
            let bin_dir = staging.path().join("bin");
            fs::create_dir_all(&bin_dir)?;
            let dest = bin_dir.join(self.spec.binary);
            fs::copy(download_path, &dest).with_context(|| {
                format!("Failed to stage downloaded binary: {}", dest.display())
            })?;
            make_staged_executable(&dest)?;
            return Ok(staging);
        }
        self.extract_and_link(download_path, kind, staging).await
    }

    /// Extract once and link the discovered binary into `staging/bin`.
    async fn extract_and_link(
        &self,
        download_path: &Path,
        kind: ArchiveKind,
        staging: tempfile::TempDir,
    ) -> Result<tempfile::TempDir> {
        let staging = match kind {
            ArchiveKind::TarGz => {
                super::common::extract_tar_gz_staged(download_path, staging, 0).await?
            }
            ArchiveKind::Zip => {
                super::common::extract_zip_staged(download_path, staging, None, 0).await?
            }
            ArchiveKind::TarXz => {
                super::common::extract_tar_xz_staged(download_path, staging, 0).await?
            }
            ArchiveKind::BareBinary => staging,
        };
        let found = find_staged_binary(staging.path(), self.spec.binary)?.with_context(|| {
            format!(
                "Installed {} archive but found no `{}` binary inside",
                self.spec.name, self.spec.binary
            )
        })?;
        make_staged_executable(&found)?;
        let bin_dir = staging.path().join("bin");
        // The binary already lives exactly at `bin/<binary>`: nothing to do.
        if found.parent() == Some(bin_dir.as_path())
            && found.file_name().and_then(|name| name.to_str()) == Some(self.spec.binary)
        {
            return Ok(staging);
        }
        fs::create_dir_all(&bin_dir)?;
        let link = bin_dir.join(self.spec.binary);
        if staging_link_exists(&link)? {
            require_regular_file(&link)?;
            make_staged_executable(&link)?;
            return Ok(staging);
        }
        let target = pathdiff_relative(&bin_dir, &found)?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).with_context(|| {
            format!(
                "Failed to link {} binary into staging bin dir",
                self.spec.name
            )
        })?;
        #[cfg(not(unix))]
        {
            let _ = target;
            anyhow::bail!("Registry tool installs are unsupported on this platform");
        }
        Ok(staging)
    }

    /// Switch to an installed version.
    pub fn use_version(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        crate::core::security::validate_runtime_version(&version)?;
        let lease = super::common::try_lock_runtime_file(&self.versions_dir, ".mutation.lock")?;
        let version_dir = self.versions_dir.join(&version);
        let expected = Path::new("bin").join(self.spec.binary);
        super::common::require_internal_runtime_binary(&version_dir, &expected)?;
        let admission = self.security.installed(
            self.spec.name,
            &version_dir,
            super::security::ReviewMode::FreshAttended,
        )?;
        admission.verify(&version_dir)?;
        require_executable_binary(&version_dir.join(&expected))?;
        let vdir = &self.versions_dir;
        activate_version_with_linked_binary_with_lease(vdir, &version, &expected, &lease)?;
        print_using(
            &self.display(),
            &version,
            &self.versions_dir.join("current").join("bin"),
        );
        Ok(())
    }

    /// Remove an installed version. Refuses the active version.
    pub fn uninstall(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        super::common::uninstall_version(&self.versions_dir, &version)
    }
}

super::common::impl_runtime_common!(GenericToolManager);

#[cfg(unix)]
fn require_executable_binary(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let metadata = fs::metadata(path)
        .with_context(|| format!("Failed to inspect runtime binary: {}", path.display()))?;
    anyhow::ensure!(
        metadata.permissions().mode() & 0o111 != 0,
        "Runtime binary is not executable: {}",
        path.display()
    );
    Ok(())
}

#[cfg(not(unix))]
fn require_executable_binary(_path: &Path) -> Result<()> {
    Ok(())
}

fn staging_link_exists(link: &Path) -> Result<bool> {
    match fs::symlink_metadata(link) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).context("Failed to inspect staging binary link"),
    }
}

fn publisher_assets(
    tool: &str,
    version: &str,
    os: &str,
    arch: &str,
) -> Result<Option<Vec<GithubAsset>>> {
    if !matches!(tool, "helm" | "terraform") {
        return Ok(None);
    }
    crate::core::security::validate_runtime_version(version)?;
    let os = match os {
        "linux" => "linux",
        "macos" => "darwin",
        _ => anyhow::bail!("Unsupported publisher platform: {os}"),
    };
    let arch = match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => anyhow::bail!("Unsupported publisher architecture: {arch}"),
    };
    // These publishers host payloads outside GitHub releases.
    // https://get.helm.sh/ and https://releases.hashicorp.com/terraform/
    let (base, payload, checksum) = if tool == "helm" {
        let payload = format!("helm-v{version}-{os}-{arch}.tar.gz");
        (
            "https://get.helm.sh".to_string(),
            payload.clone(),
            format!("{payload}.sha256sum"),
        )
    } else {
        (
            format!("https://releases.hashicorp.com/terraform/{version}"),
            format!("terraform_{version}_{os}_{arch}.zip"),
            format!("terraform_{version}_SHA256SUMS"),
        )
    };
    Ok(Some(
        [payload, checksum]
            .into_iter()
            .map(|name| GithubAsset {
                browser_download_url: Some(format!("{base}/{name}")),
                name,
                digest: None,
            })
            .collect(),
    ))
}

fn checksum_document(text: &str, asset: &str, asset_specific: bool) -> Result<String> {
    if asset_specific && text.split_whitespace().count() == 1 {
        return parse_sha256_digest(text, "asset checksum sidecar");
    }
    let mut found = None;
    for line in text.lines() {
        let line = line.trim();
        let digest = if let Some(rest) = line.strip_prefix("SHA256 (") {
            rest.split_once(") = ")
                .and_then(|(name, digest)| (name == asset).then_some(digest))
        } else {
            line.split_once(char::is_whitespace)
                .and_then(|(digest, name)| {
                    (name.trim().trim_start_matches('*') == asset).then_some(digest)
                })
        };
        if let Some(digest) = digest {
            let digest = parse_sha256_digest(digest, "release checksum manifest")?;
            if let Some(previous) = &found {
                anyhow::ensure!(previous == &digest, "Conflicting checksums for {asset}");
            }
            found = Some(digest);
        }
    }
    found.with_context(|| format!("Checksum document has no exact entry for {asset}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires isolated fixed-public TLS native fixture"]
    async fn native_public_install_preserves_authenticated_download_boundary() {
        use super::super::test_archive::{PublicationFixture, tar_gz_entries};
        use sha2::{Digest as _, Sha256};

        let version = "1.2.3";
        let filename = format!("fixture-tool-linux-{}.tar.gz", std::env::consts::ARCH);
        let archive = tar_gz_entries(
            "owned-tool",
            &[
                ("bin/fixture-tool", b"#!/bin/sh\nexit 0\n"),
                ("lib/owned.data", b"complete tool implementation"),
            ],
        )
        .expect("complete owned generic tool archive");
        let archive_path =
            format!("/omg-fixtures/registry/releases/download/v{version}/{filename}");
        let metadata = serde_json::to_vec(&serde_json::json!([{
            "tag_name": format!("v{version}"), "prerelease": false,
            "assets": [{"name": filename, "browser_download_url": format!("https://github.com{archive_path}"),
                "digest": format!("sha256:{}", hex::encode(Sha256::digest(&archive)))}]
        }])).expect("controlled generic publisher metadata");
        super::super::test_https::fixed_public_routes(&[
            (
                "api.github.com",
                "/repos/omg-fixtures/registry/releases?per_page=30&page=1",
                &metadata,
            ),
            ("github.com", &archive_path, &archive),
        ]);

        let fixture = PublicationFixture::new("node", "bin/fixture-tool");
        let manager = GenericToolManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            spec: &INSTALL_FIXTURE,
            versions_dir: fixture.versions.clone(),
            client: download_client().clone(),
        };
        manager
            .install(version)
            .await
            .expect("full public generic tool installation");
        let installed = fixture.versions.join(version);
        assert!(super::super::common::is_valid_version_dir(&installed));
        assert_eq!(
            fs::read(installed.join("bin/fixture-tool")).expect("complete generic launcher"),
            b"#!/bin/sh\nexit 0\n"
        );
        assert_eq!(
            fs::read(installed.join("owned-tool/lib/owned.data"))
                .expect("complete generic support tree"),
            b"complete tool implementation"
        );
        assert_eq!(
            fs::canonicalize(fixture.versions.join("current")).unwrap(),
            fs::canonicalize(&installed).unwrap()
        );
        super::super::security::admit_installed(
            "node",
            &installed,
            super::super::security::ReviewMode::CachedOnly,
        )
        .expect("exact generic publication admission")
        .verify(&installed)
        .expect("published generic tree remains bound");
        assert_eq!(
            fs::read(fixture.versions.join("1.0.0/bin/fixture-tool")).unwrap(),
            b"previous reviewed runtime"
        );
    }

    // An explicit mapped fixture product exercises this generic owner without inventing
    // advisory coverage for the unsupported public registry products.
    static INSTALL_FIXTURE: RegistryTool = RegistryTool {
        name: "node",
        repo: "omg-fixtures/registry",
        binary: "fixture-tool",
        description: "Controlled registry publication fixture",
        asset_must_contain: None,
        asset_must_not_contain: None,
    };

    async fn registry_publication_fixture(
        versions: &Path,
        invalid_digest: bool,
        mutate_candidate: bool,
    ) -> Result<(GenericToolManager, super::super::test_https::HttpsFixture)> {
        use sha2::{Digest as _, Sha256};
        let archive = super::super::test_archive::tar_gz_entries(
            "owned-tool",
            &[
                ("bin/fixture-tool", b"#!/bin/sh\nexit 0\n"),
                ("lib/owned.data", b"complete tool implementation"),
            ],
        )
        .expect("build the controlled GitHub tool archive");
        #[cfg(target_arch = "aarch64")]
        let architecture = "aarch64";
        #[cfg(not(target_arch = "aarch64"))]
        let architecture = "x86_64";
        #[cfg(target_os = "macos")]
        let platform = "darwin";
        #[cfg(not(target_os = "macos"))]
        let platform = "linux";
        let asset_name = format!("fixture-tool-{platform}-{architecture}.tar.gz");
        let asset_path = format!("/omg-fixtures/registry/releases/download/v1.2.3/{asset_name}");
        let digest = if invalid_digest {
            "not-a-sha256".to_owned()
        } else {
            hex::encode(Sha256::digest(&archive))
        };
        let release = serde_json::to_vec(&serde_json::json!([{
            "tag_name":"v1.2.3", "prerelease":false,
            "assets":[{"name":asset_name,"browser_download_url":format!("https://api.github.com{asset_path}"),"digest":format!("sha256:{digest}")}]
        }]))?;
        let mut responses = vec![(
            "/repos/omg-fixtures/registry/releases?per_page=30&page=1".into(),
            release,
        )];
        if !invalid_digest {
            responses.push((asset_path, archive));
        }
        let fixture =
            super::super::test_https::HttpsFixture::new("api.github.com", responses).await?;
        fs::create_dir_all(versions)?;
        let security = if mutate_candidate {
            super::super::test_archive::mutation_security(versions)
        } else {
            super::super::security::RuntimeSecurity::fixture()
        };
        Ok((
            GenericToolManager {
                security,
                spec: &INSTALL_FIXTURE,
                versions_dir: versions.to_path_buf(),
                client: fixture.client(true)?,
            },
            fixture,
        ))
    }

    // The public downloader deliberately owns its transport; this fixture exercises
    // TLS metadata and the shared publication owner after authenticating fixture bytes.
    async fn authenticated_registry_archive(
        manager: &GenericToolManager,
        owner: &Path,
    ) -> Result<(PathBuf, String, ArchiveKind)> {
        use sha2::{Digest as _, Sha256};
        let release = manager.release_for_version("1.2.3").await?;
        let (asset, kind) =
            select_asset(&release.assets, None, None).expect("host-compatible fixture archive");
        let checksum = manager.checksum_for_asset(&release, asset, true).await?;
        let url = asset
            .browser_download_url
            .clone()
            .expect("fixture archive URL");
        let archive = manager
            .client
            .get(&url)
            .send()
            .await
            .expect("fixture archive response")
            .error_for_status()
            .expect("successful fixture archive")
            .bytes()
            .await
            .expect("complete fixture archive");
        assert_eq!(hex::encode(Sha256::digest(&archive)), checksum);
        let path = owner.join("authenticated-runtime.archive");
        fs::write(&path, archive).expect("owned authenticated archive");
        Ok((path, url, kind))
    }

    #[tokio::test]
    async fn tls_registry_metadata_and_authenticated_archive_publish_reviewed_complete_content() {
        use super::super::security::{
            RuntimeEvidenceSource, RuntimeQuery, RuntimeSecurity, fixture_runtime_report,
        };
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        struct Evidence(AtomicUsize);
        impl RuntimeEvidenceSource for Evidence {
            fn read(&self, query: &RuntimeQuery) -> Result<Vec<u8>> {
                assert_eq!(query.runtime, INSTALL_FIXTURE.name);
                assert_eq!(query.version, "1.2.3");
                self.0.fetch_add(1, Ordering::SeqCst);
                fixture_runtime_report(query)
            }
        }

        let owner = tempfile::tempdir().expect("owned registry publication root");
        let versions = owner.path().join("versions/node");
        let (mut manager, transport) = registry_publication_fixture(&versions, false, false)
            .await
            .expect("real fixed-origin TLS registry fixture");
        let evidence = Arc::new(Evidence(AtomicUsize::new(0)));
        manager.security = RuntimeSecurity::with_source(evidence.clone());
        let (archive, url, kind) = authenticated_registry_archive(&manager, owner.path())
            .await
            .expect("authenticated TLS fixture archive");
        manager
            .publish_download(&archive, &url, "1.2.3", kind)
            .await
            .expect("verified and admitted generic publication");
        assert_eq!(evidence.0.load(Ordering::SeqCst), 1);
        manager
            .use_version("1.2.3")
            .expect("activate reviewed publication");
        assert_eq!(
            evidence.0.load(Ordering::SeqCst),
            1,
            "activation should reuse the published review"
        );
        let installed = versions.join("1.2.3");
        assert_eq!(
            fs::read(installed.join("bin/fixture-tool")).expect("published contained launcher"),
            b"#!/bin/sh\nexit 0\n"
        );
        assert_eq!(
            fs::read(installed.join("owned-tool/lib/owned.data"))
                .expect("published supporting implementation"),
            b"complete tool implementation"
        );
        assert_eq!(
            versions
                .join("current")
                .canonicalize()
                .expect("activated reviewed version"),
            installed.canonicalize().unwrap()
        );
        super::super::security::admit_installed(
            "node",
            &installed,
            super::super::security::ReviewMode::CachedOnly,
        )
        .expect("publication retained its exact source authority")
        .verify(&installed)
        .expect("complete published content still matches");
        assert_eq!(
            transport
                .finish()
                .await
                .expect("all expected HTTPS requests settled")
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn registry_checksum_and_candidate_changes_never_publish_or_activate() {
        for (corrupt, mutate) in [(true, false), (false, true)] {
            let owner = tempfile::tempdir().expect("owned refused registry root");
            let versions = owner.path().join("versions/node");
            let (manager, transport) = registry_publication_fixture(&versions, corrupt, mutate)
                .await
                .expect("real refused registry TLS fixture");
            let candidate = authenticated_registry_archive(&manager, owner.path()).await;
            let error = if corrupt {
                candidate.expect_err("malformed publisher digest must refuse before download")
            } else {
                let (archive, url, kind) = candidate.expect("authenticated fixture archive");
                manager
                    .publish_download(&archive, &url, "1.2.3", kind)
                    .await
                    .expect_err("changed candidate must refuse publication")
            };
            let detail = format!("{error:#}");
            assert!(
                detail.contains(if corrupt {
                    "Invalid SHA-256 digest"
                } else {
                    "changed"
                }),
                "{detail}"
            );
            assert!(!versions.join("1.2.3").exists());
            assert!(!versions.join("current").exists());
            assert!(
                !fs::read_dir(&versions)
                    .expect("owned transaction directory")
                    .any(|entry| {
                        let name = entry.expect("owned transaction entry").file_name();
                        name.to_string_lossy().starts_with(".install-")
                            || name.to_string_lossy().starts_with(".download-")
                    })
            );
            assert_eq!(
                transport
                    .finish()
                    .await
                    .expect("refusal settled real TLS transport")
                    .len(),
                if corrupt { 1 } else { 2 }
            );
        }
    }

    #[tokio::test]
    async fn registry_publication_cannot_replace_another_live_candidate_owner() {
        let owner = tempfile::tempdir().expect("owned competing registry candidates");
        let versions = owner.path().join("versions/node");
        fs::create_dir_all(&versions).expect("owned versions parent");
        let destination = versions.join("1.2.3");
        let prior = super::super::security::record_manifest(
            "node",
            "1.2.3",
            &destination,
            "https://api.github.com/omg-fixtures/registry/owned-manifest",
            b"first live publisher candidate",
        )
        .expect("retain the first candidate admission lease");
        let identity = fs::read_dir(versions.join(".security"))
            .expect("owned candidate state")
            .map(|entry| entry.expect("candidate state entry").path())
            .find(|path| path.to_string_lossy().ends_with(".identity.json"))
            .expect("first candidate identity");
        let before = fs::read(&identity).expect("first candidate publisher bytes");
        let (manager, transport) = registry_publication_fixture(&versions, false, false)
            .await
            .expect("real competing registry TLS fixture");
        let (archive, url, kind) = authenticated_registry_archive(&manager, owner.path())
            .await
            .expect("authenticated competing fixture archive");
        let error = manager
            .publish_download(&archive, &url, "1.2.3", kind)
            .await
            .expect_err("a second candidate must not overwrite live authority");
        assert!(format!("{error:#}").contains("conflicts"));
        assert_eq!(fs::read(&identity).unwrap(), before);
        assert!(!destination.exists());
        assert!(!versions.join("current").exists());
        drop(prior);
        assert!(
            !identity.exists(),
            "cancelling the original owner must restore its absent prior identity"
        );
        assert_eq!(
            transport
                .finish()
                .await
                .expect("competing candidate transport settled")
                .len(),
            2
        );
    }

    #[test]
    fn registry_selection_refuses_corrupt_authority_before_changing_current() {
        let owner = tempfile::tempdir().expect("owned registry selection root");
        let spec =
            super::super::tool_registry::find_tool("ripgrep").expect("real registered product");
        let versions = owner.path().join("versions/ripgrep");
        let version = versions.join("1.2.3");
        fs::create_dir_all(version.join("bin")).expect("owned registry launcher directory");
        fs::write(version.join("bin/rg"), b"controlled launcher").expect("owned registry launcher");
        super::super::security::fixture_install_identity("ripgrep", &version)
            .expect("controlled real registry product identity");
        let identity = fs::read_dir(versions.join(".security"))
            .expect("owned registry metadata")
            .map(|entry| entry.expect("owned metadata entry").path())
            .find(|path| path.to_string_lossy().ends_with(".identity.json"))
            .expect("exact publisher identity file");
        fs::write(identity, b"invalid publisher authority")
            .expect("controlled authority corruption");
        let manager = GenericToolManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            spec,
            versions_dir: versions.clone(),
            client: download_client().clone(),
        };
        assert!(manager.use_version("1.2.3").is_err());
        assert!(!versions.join("current").exists());
        assert_eq!(
            fs::read(version.join("bin/rg")).unwrap(),
            b"controlled launcher"
        );
    }

    fn asset(name: &str) -> GithubAsset {
        GithubAsset {
            name: name.to_owned(),
            browser_download_url: Some(format!("https://example.com/{name}")),
            digest: None,
        }
    }

    #[tokio::test]
    async fn flat_archive_preserves_binary_and_library_directories() -> anyhow::Result<()> {
        use std::io::Write;
        let dir = tempfile::tempdir()?;
        let archive_path = dir.path().join("elixir.zip");
        let mut archive = zip::ZipWriter::new(fs::File::create(&archive_path)?);
        let options = zip::write::SimpleFileOptions::default().unix_permissions(0o755);
        archive.start_file("bin/elixir", options)?;
        archive.write_all(b"#!/bin/sh\nexit 0\n")?;
        archive.add_directory("lib/elixir/ebin/", options)?;
        archive.start_file("lib/elixir/ebin/module.beam", options)?;
        archive.write_all(b"library")?;
        archive.finish()?;
        let staging = tempfile::tempdir_in(dir.path())?;
        let mut manager = GenericToolManager::for_name("elixir").expect("registered");
        manager.versions_dir = dir.path().join("versions");
        assert!(manager.list_installed()?.is_empty());
        let staging = manager
            .populate_staging(&archive_path, ArchiveKind::Zip, staging)
            .await?;
        assert!(staging.path().join("bin/elixir").is_file());
        assert_eq!(
            fs::read(staging.path().join("lib/elixir/ebin/module.beam"))?,
            b"library"
        );

        let bare = dir.path().join("elixir-bare");
        fs::write(&bare, b"#!/bin/sh\nexit 0\n")?;
        let bare_staging = manager
            .populate_staging(
                &bare,
                ArchiveKind::BareBinary,
                tempfile::tempdir_in(dir.path())?,
            )
            .await?;
        assert!(bare_staging.path().join("bin/elixir").is_file());

        let xz_path = dir.path().join("elixir.tar.xz");
        {
            let mut tar_bytes = Vec::new();
            {
                let mut tar = tar::Builder::new(&mut tar_bytes);
                let payload = b"#!/bin/sh\nexit 0\n";
                let mut header = tar::Header::new_gnu();
                header.set_size(payload.len() as u64);
                header.set_mode(0o755);
                header.set_cksum();
                tar.append_data(&mut header, "bin/elixir", &payload[..])?;
                tar.finish()?;
            }
            let mut xz_file = std::fs::File::create(&xz_path)?;
            lzma_rs::xz_compress(&mut tar_bytes.as_slice(), &mut xz_file)?;
        }
        let xz_staging = manager
            .populate_staging(
                &xz_path,
                ArchiveKind::TarXz,
                tempfile::tempdir_in(dir.path())?,
            )
            .await?;
        assert!(xz_staging.path().join("bin/elixir").is_file());
        Ok(())
    }

    #[test]
    fn external_publishers_use_their_payload_and_checksum_endpoints() {
        let helm = publisher_assets("helm", "4.2.4", "linux", "x86_64")
            .unwrap()
            .unwrap();
        assert_eq!(
            helm[0].browser_download_url.as_deref(),
            Some("https://get.helm.sh/helm-v4.2.4-linux-amd64.tar.gz")
        );
        assert_eq!(helm[1].name, "helm-v4.2.4-linux-amd64.tar.gz.sha256sum");
        let terraform = publisher_assets("terraform", "1.16.1", "macos", "aarch64")
            .unwrap()
            .unwrap();
        assert_eq!(terraform[0].name, "terraform_1.16.1_darwin_arm64.zip");
        assert_eq!(
            terraform[1].browser_download_url.as_deref(),
            Some("https://releases.hashicorp.com/terraform/1.16.1/terraform_1.16.1_SHA256SUMS")
        );
    }

    #[test]
    fn checksum_manifests_match_exact_asset_names() {
        let digest = "a".repeat(64);
        let text = format!("{}  other.tar.gz\n{digest} *tool.tar.gz\n", "b".repeat(64));
        assert_eq!(
            checksum_document(&text, "tool.tar.gz", false).unwrap(),
            digest
        );
        assert!(checksum_document(&text, "tool.tar", false).is_err());
        assert!(checksum_document(&digest, "tool.tar.gz", false).is_err());
        assert_eq!(
            checksum_document(&digest, "tool.tar.gz", true).unwrap(),
            digest
        );
        assert_eq!(
            checksum_document(
                &format!("SHA256 (tool.tar.gz) = {digest}"),
                "tool.tar.gz",
                false
            )
            .unwrap(),
            digest
        );
        assert!(
            checksum_document(
                &format!("{text}{}  tool.tar.gz", "c".repeat(64)),
                "tool.tar.gz",
                false
            )
            .is_err()
        );
    }

    #[test]
    fn versioned_binaries_and_foreign_platforms_are_classified() {
        for name in ["shfmt_v3.14.1_linux_amd64", "x86_64-linux-ghcup-0.2.6.2"] {
            assert_eq!(classify_archive(name), Some(ArchiveKind::BareBinary));
        }
        for name in ["tool.tar.bz2", "tool.7z", "tool.zst"] {
            assert_eq!(classify_archive(name), None);
        }
        assert!(is_excluded_platform("tool-freebsd-amd64.tar.gz"));
        assert!(is_excluded_platform("tool-openbsd-arm64.tar.gz"));
        assert!(version_for_tool("kyaml/v0.21.1", "kustomize").is_none());
        assert_eq!(
            version_for_tool("kustomize/v5.8.1", "kustomize").as_deref(),
            Some("5.8.1")
        );
        let parsed = parse_registry_versions(
            &[
                GithubRelease {
                    tag_name: "v1.0.9".into(),
                    prerelease: false,
                    assets: Vec::new(),
                },
                GithubRelease {
                    tag_name: "v2.1.0-rc.1".into(),
                    prerelease: false,
                    assets: Vec::new(),
                },
                GithubRelease {
                    tag_name: "v2.0.0".into(),
                    prerelease: false,
                    assets: Vec::new(),
                },
            ],
            "kustomize",
        );
        assert_eq!(
            parsed
                .iter()
                .map(|entry| (entry.version.as_str(), entry.prerelease))
                .collect::<Vec<_>>(),
            vec![("2.1.0-rc.1", true), ("2.0.0", false), ("1.0.9", false)]
        );
        assert_eq!(pick_latest_stable_release(parsed).as_deref(), Some("2.0.0"));
    }

    #[test]
    fn version_from_tag_strips_prefixes() {
        assert_eq!(version_from_tag("v15.2.0").as_deref(), Some("15.2.0"));
        assert_eq!(
            version_from_tag("kustomize/v5.4.1").as_deref(),
            Some("5.4.1")
        );
        assert_eq!(version_from_tag("1.2.3").as_deref(), Some("1.2.3"));
        assert_eq!(version_from_tag(""), None);
        // Rolling tags are not versions and must never become directories.
        assert_eq!(version_from_tag("main-latest"), None);
    }

    #[test]
    fn has_token_matches_segments_not_substrings() {
        assert!(has_token("docs.zip", "docs"));
        assert!(!has_token("asciidoc-1.0-linux.tar.gz", "doc"));
        assert!(has_token("tool-386.tar.gz", "386"));
        assert!(!has_token("tool-13864-linux.tar.gz", "386"));
        assert!(has_token("otp_src_27.0.tar.gz", "src"));
    }

    #[test]
    fn select_asset_prefers_lowest_otp_variant_deterministically() {
        // Mirrors Elixir's per-OTP prebuilt zips: no OS token, so the
        // fallback pass decides; Docs and Windows installers are excluded.
        let assets = vec![
            asset("elixir-otp-27.zip"),
            asset("Docs.zip"),
            asset("elixir-otp-27.exe"),
            asset("elixir-otp-25.zip"),
            asset("elixir-otp-26.zip"),
        ];
        let (selected, kind) = select_asset(&assets, None, None).expect("otp zip must win");
        assert_eq!(selected.name, "elixir-otp-25.zip");
        assert_eq!(kind, ArchiveKind::Zip);
    }

    #[test]
    fn latest_stable_skips_prereleases() {
        let versions = vec![
            RegistryVersion {
                version: "2.0.0-rc1".to_owned(),
                prerelease: true,
            },
            RegistryVersion {
                version: "1.9.0".to_owned(),
                prerelease: false,
            },
        ];
        assert_eq!(
            pick_latest_stable_release(versions).as_deref(),
            Some("1.9.0")
        );
    }

    #[test]
    fn select_asset_prefers_host_gnu_archive() {
        // Mirrors a real ripgrep release file list (truncated).
        let assets = vec![
            asset("ripgrep-15.2.0-aarch64-apple-darwin.tar.gz"),
            asset("ripgrep-15.2.0-x86_64-apple-darwin.tar.gz"),
            asset("ripgrep-15.2.0-aarch64-unknown-linux-gnu.tar.gz"),
            asset("ripgrep-15.2.0-aarch64-apple-darwin.tar.gz.sha256"),
            asset("ripgrep-15.2.0-x86_64-pc-windows-msvc.zip"),
            asset("ripgrep-15.2.0-x86_64-unknown-linux-musl.tar.gz"),
            asset("ripgrep-15.2.0-x86_64-unknown-linux-gnu.tar.gz"),
        ];
        let (selected, kind) = select_asset(&assets, None, None).expect("must select an asset");
        if cfg!(target_os = "linux") && cfg!(target_arch = "x86_64") {
            assert_eq!(
                selected.name,
                "ripgrep-15.2.0-x86_64-unknown-linux-gnu.tar.gz"
            );
            assert_eq!(kind, ArchiveKind::TarGz);
        } else {
            // Other hosts: still a real payload, never a sidecar or Windows zip.
            assert!(!is_sidecar_or_packaging(
                &selected.name.to_ascii_lowercase()
            ));
        }
    }

    #[test]
    fn checksum_lists_never_win_bare_binary_selection() {
        for name in [
            "SHA256SUMS",
            "tool_SHA256SUMS",
            "tool-linux-amd64-checksums",
        ] {
            assert!(select_asset(&[asset(name)], None, None).is_none(), "{name}");
        }
        let assets = [asset("SHA256SUMS"), asset("tool.zip")];
        let (selected, _) = select_asset(&assets, None, None).expect("generic archive");
        assert_eq!(selected.name, "tool.zip");
    }

    #[test]
    fn select_asset_rejects_sidecars_and_windows_only() {
        let assets = vec![
            asset("tool-1.0.0-x86_64-pc-windows-msvc.zip"),
            asset("tool-1.0.0-x86_64-unknown-linux-gnu.tar.gz.sha256"),
        ];
        if cfg!(target_os = "linux") {
            assert!(select_asset(&assets, None, None).is_none());
        }
    }

    #[test]
    fn select_asset_rejects_source_and_docs_archives() {
        // Erlang-style source tarballs and docs archives are never payloads,
        // even when they carry the host platform token.
        let assets = vec![
            asset("otp_src_27.0-x86_64-unknown-linux-gnu.tar.gz"),
            asset("scala-docs-2.12.21-x86_64-unknown-linux-gnu.tgz"),
        ];
        assert!(select_asset(&assets, None, None).is_none());
    }

    #[test]
    fn select_asset_honors_must_contain_and_must_not_contain() {
        // Mirrors a Kotlin release: the platform-neutral compiler archive
        // must win over the scored native image.
        let assets = vec![
            asset("kotlin-native-image-linux-x86_64-2.4.20.tar.gz"),
            asset("kotlin-compiler-2.4.20.zip"),
        ];
        let (selected, _) = select_asset(&assets, Some("kotlin-compiler"), None)
            .expect("compiler archive must be selectable");
        assert_eq!(selected.name, "kotlin-compiler-2.4.20.zip");
        // A vetoed payload is skipped even when it is the only candidate.
        assert!(select_asset(&assets, None, Some("kotlin")).is_none());
    }

    #[test]
    fn select_asset_accepts_bare_binaries() {
        let assets = vec![asset("kind-linux-amd64"), asset("kind-linux-amd64.sha256")];
        if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            let (selected, kind) =
                select_asset(&assets, None, None).expect("bare binary must be usable");
            assert_eq!(selected.name, "kind-linux-amd64");
            assert_eq!(kind, ArchiveKind::BareBinary);
        } else {
            // A foreign-arch bare binary must never install, even with no
            // better candidate in the release.
            assert!(select_asset(&assets, None, None).is_none());
        }
    }

    #[test]
    fn fallback_rejects_foreign_payloads_with_short_platform_names() {
        for name in [
            "tool-linux-32-bit.zip",
            "tool-linux-x86.tar.gz",
            "tool-linux-arm.zip",
            "tool-linux-arm32.zip",
            "tool-linux-armv5te.zip",
            "tool-linux-i586.zip",
            "tool-linux-loongarch64.tar.gz",
            "tool-win.zip",
        ] {
            assert!(select_asset(&[asset(name)], None, None).is_none(), "{name}");
        }
    }

    #[test]
    fn select_asset_rejects_foreign_arch_without_host_candidate() {
        let assets = vec![
            asset("tool-aarch64-linux.tar.gz"),
            asset("tool-aarch64-linux.tar.gz.sha256"),
        ];
        if cfg!(target_arch = "x86_64") {
            assert!(select_asset(&assets, None, None).is_none());
        }
    }

    #[test]
    fn classify_archive_rejects_unknown_containers() {
        assert_eq!(classify_archive("tool.tar.gz"), Some(ArchiveKind::TarGz));
        assert_eq!(classify_archive("tool.tgz"), Some(ArchiveKind::TarGz));
        assert_eq!(classify_archive("tool.zip"), Some(ArchiveKind::Zip));
        assert_eq!(classify_archive("tool.tar.xz"), Some(ArchiveKind::TarXz));
        let host_bare = format!("tool-{}-{}", host_os_tokens()[0], host_arch_tokens()[0]);
        assert_eq!(classify_archive(&host_bare), Some(ArchiveKind::BareBinary));
        assert_eq!(classify_archive("tool.tar.bz2"), None);
        assert_eq!(classify_archive("tool.7z"), None);
    }

    #[test]
    fn pathdiff_relative_stays_internal() {
        let base = Path::new("/staging/bin");
        let target = Path::new("/staging/tool-1.0/bin/rg");
        assert_eq!(
            pathdiff_relative(base, target).expect("relative path"),
            PathBuf::from("../tool-1.0/bin/rg")
        );
    }

    #[test]
    fn use_version_rejects_traversal_before_security_lookup() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut manager = GenericToolManager::for_name("ripgrep").expect("ripgrep spec");
        manager.versions_dir = dir.path().join("versions");
        let err = manager
            .use_version("../node/20.0.0")
            .expect_err("path traversal version must be rejected");
        assert!(!err.to_string().is_empty());
        let missing_err = manager
            .use_version("1.2.3")
            .expect_err("missing tool binary must be rejected");
        assert!(!missing_err.to_string().is_empty());
    }

    #[tokio::test]
    async fn stage_archive_handles_bare_binary_and_existing_bin_target() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let manager = GenericToolManager::for_name("ripgrep").expect("ripgrep spec");

        let bare_staging = tempfile::tempdir_in(dir.path())?;
        let bare_download = dir.path().join("rg");
        fs::write(&bare_download, b"#!/bin/sh\n")?;
        let staged_bare = manager
            .populate_staging(&bare_download, ArchiveKind::BareBinary, bare_staging)
            .await?;
        assert!(staged_bare.path().exists());
        let missing_err = manager
            .populate_staging(
                &dir.path().join("missing-rg"),
                ArchiveKind::BareBinary,
                tempfile::tempdir_in(dir.path())?,
            )
            .await
            .expect_err("missing bare binary must fail");
        assert!(
            missing_err
                .to_string()
                .contains("Failed to stage downloaded binary")
        );

        let zip_path = dir.path().join("rg.zip");
        let zip_file = fs::File::create(&zip_path)?;
        let mut zip = zip::ZipWriter::new(zip_file);
        let opts = zip::write::SimpleFileOptions::default();
        zip.start_file("a/rg", opts)?;
        std::io::Write::write_all(&mut zip, b"#!/bin/sh\n")?;
        zip.finish()?;

        let pre_staging = tempfile::tempdir_in(dir.path())?;
        fs::create_dir_all(pre_staging.path().join("bin"))?;
        let existing_bin = pre_staging.path().join("bin/rg");
        fs::write(&existing_bin, b"#!/bin/sh\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&existing_bin, fs::Permissions::from_mode(0o644))?;
        }
        let staged_existing = manager
            .populate_staging(&zip_path, ArchiveKind::Zip, pre_staging)
            .await?;
        assert!(staged_existing.path().join("bin/rg").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(staged_existing.path().join("bin/rg"))?
                .permissions()
                .mode();
            assert_ne!(
                mode & 0o111,
                0,
                "existing staged bin target must be made executable, got {mode:o}"
            );
        }
        Ok(())
    }

    #[test]
    fn github_tool_asset_url_pins_repo_monorepo_tags_and_rejects_escapes() {
        assert!(
            validate_github_tool_asset_url(
                "https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize/v5.4.1/kustomize_v5.4.1_linux_amd64.tar.gz",
                "kubernetes-sigs/kustomize",
                "kustomize/v5.4.1",
                "kustomize_v5.4.1_linux_amd64.tar.gz",
            )
            .is_ok()
        );
        assert!(
            validate_github_tool_asset_url(
                "https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2Fv5.4.1/checksums.txt",
                "kubernetes-sigs/kustomize",
                "kustomize/v5.4.1",
                "checksums.txt",
            )
            .is_ok()
        );
        assert!(
            validate_github_tool_asset_url(
                "https://github.com/owner/tool/releases/download/v1.0.0%2Bbuild.1/tool.tar.gz",
                "owner/tool",
                "v1.0.0+build.1",
                "tool.tar.gz",
            )
            .is_ok()
        );
        for bad in [
            "https://evil.example/owner/tool/releases/download/v1.0.0/tool.tar.gz",
            "https://github.com/other/tool/releases/download/v1.0.0/tool.tar.gz",
            "https://github.com/owner/tool/releases/download/v1.0.0/tool.tar.gz?token=1",
            "https://github.com/owner/tool/releases/download/v1.0.0/tool.tar.gz#frag",
            "https://user:pass@github.com/owner/tool/releases/download/v1.0.0/tool.tar.gz",
        ] {
            assert!(
                validate_github_tool_asset_url(bad, "owner/tool", "v1.0.0", "tool.tar.gz").is_err(),
                "expected rejection for {bad}"
            );
        }
        assert!(
            validate_github_tool_asset_url(
                "https://github.com/owner/tool/releases/download/../evil/tool.tar.gz",
                "owner/tool",
                "../evil",
                "tool.tar.gz",
            )
            .is_err()
        );
    }

    #[test]
    #[serial_test::serial]
    fn checksum_for_asset_sidecar_validates_github_url_and_downloads_bounded_utf8() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let dir = tempfile::tempdir()?;
        let mut manager = GenericToolManager::for_name("ripgrep").expect("ripgrep spec");
        manager.versions_dir = dir.path().join("versions");

        // GitHub-hosted sidecar URL from another repository must be rejected.
        let bad_release = GithubRelease {
            tag_name: "14.1.0".to_owned(),
            prerelease: false,
            assets: vec![
                GithubAsset {
                    name: "rg.tar.gz".to_owned(),
                    browser_download_url: Some(
                        "https://github.com/BurntSushi/ripgrep/releases/download/14.1.0/rg.tar.gz"
                            .to_owned(),
                    ),
                    digest: None,
                },
                GithubAsset {
                    name: "rg.tar.gz.sha256".to_owned(),
                    browser_download_url: Some(
                        "https://github.com/evil/ripgrep/releases/download/14.1.0/rg.tar.gz.sha256"
                            .to_owned(),
                    ),
                    digest: None,
                },
            ],
        };
        let err = rt
            .block_on(manager.checksum_for_asset(&bad_release, &bad_release.assets[0], true))
            .expect_err("wrong-repo sidecar URL must fail");
        assert!(err.to_string().contains("does not match expected"));

        // Non-GitHub-hosted sidecar fetches over loopback in test mode (valid, invalid UTF-8, 404).
        let digest = "a".repeat(64);
        let valid_body = format!("{digest}  rg.tar.gz\n");
        let (ok_res, utf8_err, status_err) =
            temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
                rt.block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let addr = listener.local_addr()?;
                let server = tokio::spawn(async move {
                    for (status, body) in [
                        ("200 OK", valid_body.into_bytes()),
                        ("200 OK", vec![0xff, 0xfe]),
                        ("404 Not Found", b"missing".to_vec()),
                    ] {
                        let (mut stream, _) =
                            listener.accept().await.expect("accept sidecar client");
                        let mut req = Vec::new();
                        while !req.ends_with(b"\r\n\r\n") {
                            req.push(stream.read_u8().await.expect("read request byte"));
                        }
                        let head = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        stream.write_all(head.as_bytes()).await.expect("write head");
                        stream.write_all(&body).await.expect("write body");
                    }
                });

                let sidecar_url = format!("http://{addr}/rg.tar.gz.sha256");
                let loopback_release = GithubRelease {
                    tag_name: "14.1.0".to_owned(),
                    prerelease: false,
                    assets: vec![
                        GithubAsset {
                            name: "rg.tar.gz".to_owned(),
                            browser_download_url: Some(format!("http://{addr}/rg.tar.gz")),
                            digest: None,
                        },
                        GithubAsset {
                            name: "rg.tar.gz.sha256".to_owned(),
                            browser_download_url: Some(sidecar_url),
                            digest: None,
                        },
                    ],
                };
                let ok_res = manager
                    .checksum_for_asset(&loopback_release, &loopback_release.assets[0], false)
                    .await;
                let utf8_err = manager
                    .checksum_for_asset(&loopback_release, &loopback_release.assets[0], false)
                    .await;
                let status_err = manager
                    .checksum_for_asset(&loopback_release, &loopback_release.assets[0], false)
                    .await;
                server.await.expect("sidecar fixture server");
                Ok::<_, anyhow::Error>((ok_res, utf8_err, status_err))
            })
            })?;
        assert_eq!(ok_res.expect("valid sidecar checksum"), digest);
        assert!(
            utf8_err
                .expect_err("invalid UTF-8 sidecar must fail")
                .to_string()
                .contains("valid UTF-8")
        );
        assert!(
            status_err
                .expect_err("HTTP 404 sidecar must fail")
                .to_string()
                .contains("Failed to fetch checksum sidecar")
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn install_resolves_latest_partial_publisher_assets_and_bare_extract() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let versions = dir.path().join("versions/node");
        let (manager, _fixture) = registry_publication_fixture(&versions, false, false).await?;

        // Pre-install 1.2.3 so `install("latest")` and `install("1.2")` resolve
        // via GitHub releases API and activate cleanly without downloading.
        let v_dir = versions.join("1.2.3");
        fs::create_dir_all(v_dir.join("bin"))?;
        fs::write(v_dir.join("bin/fixture-tool"), b"#!/bin/sh\n")?;
        make_staged_executable(&v_dir.join("bin/fixture-tool"))?;
        super::super::security::fixture_prepare("node", "1.2.3", &v_dir, &v_dir)?;

        manager.install("latest").await.expect("install latest");
        let (manager2, _fixture2) = registry_publication_fixture(&versions, false, false).await?;
        manager2.install("1.2").await.expect("install partial 1.2");

        // Exercise `resolve_install_release` for non-GitHub publisher assets (`helm`)
        // and matched-release passthrough.
        let helm = GenericToolManager::for_name("helm").expect("helm spec");
        let (helm_rel, helm_gh) = helm
            .resolve_install_release("3.14.0", None)
            .await
            .expect("helm publisher assets");
        assert!(!helm_gh);
        assert_eq!(helm_rel.tag_name, "v3.14.0");
        let (matched_rel, matched_gh) = manager
            .resolve_install_release("1.2.3", Some(helm_rel))
            .await
            .expect("matched release passthrough");
        assert!(matched_gh);
        assert_eq!(matched_rel.tag_name, "v3.14.0");

        // Exercise `extract_and_link` with `ArchiveKind::BareBinary` directly.
        let bare_stage = tempfile::tempdir_in(dir.path())?;
        fs::create_dir_all(bare_stage.path().join("sub"))?;
        fs::write(bare_stage.path().join("sub/fixture-tool"), b"#!/bin/sh\n")?;
        let linked = manager
            .extract_and_link(
                &bare_stage.path().join("sub/fixture-tool"),
                ArchiveKind::BareBinary,
                bare_stage,
            )
            .await
            .expect("bare binary extract_and_link");
        assert!(linked.path().join("bin/fixture-tool").is_symlink());

        // Exercise `staging_link_exists` unexpected-error (`ENOTDIR`) branch.
        let file = dir.path().join("not-a-dir");
        fs::write(&file, b"x")?;
        assert!(staging_link_exists(&file.join("fixture-tool")).is_err());

        // Exercise `install` reaching `validate_github_tool_asset_url` with valid URL
        // and failing immediately on invalid digest (zero download).
        let fresh_versions = dir.path().join("fresh-versions/node");
        #[cfg(target_arch = "aarch64")]
        let arch = "aarch64";
        #[cfg(not(target_arch = "aarch64"))]
        let arch = "x86_64";
        #[cfg(target_os = "macos")]
        let os = "darwin";
        #[cfg(not(target_os = "macos"))]
        let os = "linux";
        let asset_name = format!("fixture-tool-{os}-{arch}.tar.gz");
        let release_json = serde_json::to_vec(&serde_json::json!([{
            "tag_name": "v1.2.3",
            "prerelease": false,
            "assets": [{
                "name": asset_name,
                "browser_download_url": format!("https://github.com/omg-fixtures/registry/releases/download/v1.2.3/{asset_name}"),
                "digest": "not-a-valid-sha256"
            }]
        }]))?;
        let bad_digest_fixture = super::super::test_https::HttpsFixture::new(
            "api.github.com",
            vec![(
                "/repos/omg-fixtures/registry/releases?per_page=30&page=1".into(),
                release_json,
            )],
        )
        .await?;
        let fresh_mgr = GenericToolManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            spec: &INSTALL_FIXTURE,
            versions_dir: fresh_versions,
            client: bad_digest_fixture.client(true)?,
        };
        assert_eq!(fresh_mgr.current_version(), None);
        assert!(fresh_mgr.install("1.2.3").await.is_err());

        // Valid URL + valid inline digest reaches `begin_download(&self.versions_dir)?`
        // and fails locally because `versions_dir` is a regular file (zero download).
        let valid_digest_json = serde_json::to_vec(&serde_json::json!([{
            "tag_name": "v1.2.3",
            "prerelease": false,
            "assets": [{
                "name": asset_name,
                "browser_download_url": format!("https://github.com/omg-fixtures/registry/releases/download/v1.2.3/{asset_name}"),
                "digest": format!("sha256:{}", "a".repeat(64))
            }]
        }]))?;
        let valid_digest_fixture = super::super::test_https::HttpsFixture::new(
            "api.github.com",
            vec![(
                "/repos/omg-fixtures/registry/releases?per_page=30&page=1".into(),
                valid_digest_json,
            )],
        )
        .await?;
        let blocked_mgr = GenericToolManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            spec: &INSTALL_FIXTURE,
            versions_dir: file,
            client: valid_digest_fixture.client(true)?,
        };
        assert!(blocked_mgr.install("1.2.3").await.is_err());

        let dummy_release = GithubRelease {
            tag_name: "v1.2.3".to_owned(),
            prerelease: false,
            assets: Vec::new(),
        };
        fresh_mgr
            .validate_install_asset_url(
                "https://get.helm.sh/helm-v1.2.3.tar.gz",
                &dummy_release,
                "helm-v1.2.3.tar.gz",
                false,
            )
            .expect("non-github hosted asset skips github URL pin");
        Ok(())
    }

    #[tokio::test]
    async fn list_available_fetches_and_parses_github_releases() -> Result<()> {
        let payload = br#"[{"tag_name":"v1.2.3","prerelease":false},{"tag_name":"v1.2.2","prerelease":false}]"#.to_vec();
        let route = "/repos/omg-fixtures/registry/releases?per_page=30&page=1".to_owned();
        let fixture =
            super::super::test_https::HttpsFixture::new("api.github.com", vec![(route, payload)])
                .await?;
        let dir = tempfile::tempdir()?;
        let manager = GenericToolManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            spec: &INSTALL_FIXTURE,
            versions_dir: dir.path().to_path_buf(),
            client: fixture.client(true)?,
        };
        let versions = manager.list_available().await?;
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[0].version, "1.2.3");
        assert_eq!(versions[1].version, "1.2.2");
        assert_eq!(fixture.finish().await?.len(), 1);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn use_version_refuses_non_executable_0o644_binary_and_allows_0o755() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir()?;
        let missing = dir.path().join("missing-bin");
        let missing_err =
            require_executable_binary(&missing).expect_err("missing binary must fail inspection");
        assert!(
            missing_err
                .to_string()
                .contains("Failed to inspect runtime binary"),
            "{missing_err:#}"
        );

        let versions = dir.path().join("versions/node");
        let bad_dir = versions.join("1.2.3");
        fs::create_dir_all(bad_dir.join("bin"))?;
        let bad_bin = bad_dir.join("bin/fixture-tool");
        fs::write(&bad_bin, b"#!/bin/sh\nexit 0\n")?;
        fs::set_permissions(&bad_bin, fs::Permissions::from_mode(0o644))?;
        super::super::security::fixture_prepare("node", "1.2.3", &bad_dir, &bad_dir)?;

        let manager = GenericToolManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            spec: &INSTALL_FIXTURE,
            versions_dir: versions.clone(),
            client: download_client().clone(),
        };
        let err = manager
            .use_version("1.2.3")
            .expect_err("0o644 binary must not be activated");
        assert!(err.to_string().contains("not executable"), "{err:#}");
        assert!(!versions.join("current").exists());

        let good_dir = versions.join("1.2.4");
        fs::create_dir_all(good_dir.join("bin"))?;
        let good_bin = good_dir.join("bin/fixture-tool");
        fs::write(&good_bin, b"#!/bin/sh\nexit 0\n")?;
        fs::set_permissions(&good_bin, fs::Permissions::from_mode(0o755))?;
        super::super::security::fixture_prepare("node", "1.2.4", &good_dir, &good_dir)?;

        manager
            .use_version("1.2.4")
            .expect("0o755 binary must activate cleanly");
        assert!(versions.join("current").exists());
        Ok(())
    }
}
