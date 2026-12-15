//! Release target selection, latest-version lookup, and SHA-256 verified downloads.

use std::path::Path;

use anyhow::{Context, Result};
use futures::StreamExt;
use semver::Version;
use sha2::{Digest, Sha256};

use crate::cli::progress::{Accent, Outcome, ProgressTask, TaskKind, TaskSpec};
use crate::core::env::distro::{Distro, detect_distro};

const GITHUB_RELEASES_PAGE: &str = "https://github.com/omg-cli/omg/releases";
const RELEASES_BASE_URL: &str = "https://releases.omg.latham.cloud";

// GitHub's latest release cannot replace this pointer because rollback changes
// only the R2 marker.
const LATEST_VERSION_URL: &str = "https://releases.omg.latham.cloud/latest-version";
pub(super) const MAX_LATEST_VERSION_BYTES: usize = 256;
const MAX_CHECKSUM_BYTES: usize = 1024;

/// Hard cap on the update archive download: bounds both `Vec` preallocation
/// driven by the server-reported `Content-Length` and streaming growth, so a
/// hostile release server cannot trigger runaway allocation.
pub(super) const MAX_DOWNLOAD_BYTES: usize = 256 * 1024 * 1024;

/// Cap on `Vec::with_capacity` preallocation before streaming proves the size.
const MAX_PREALLOC_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LatestVersion(Version);

impl LatestVersion {
    pub(super) fn parse(raw: &str) -> Result<Self> {
        if raw.len() > MAX_LATEST_VERSION_BYTES {
            anyhow::bail!(
                "latest-version marker exceeded the {MAX_LATEST_VERSION_BYTES} byte bound"
            );
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            anyhow::bail!("latest-version marker is empty");
        }
        if trimmed.starts_with(['v', 'V']) {
            anyhow::bail!(
                "latest-version marker must be bare semantic version text without a 'v' tag prefix"
            );
        }
        let version =
            Version::parse(trimmed).context("latest-version marker is not valid semantic version");
        Ok(Self(version?))
    }

    pub(super) fn into_version(self) -> Version {
        self.0
    }
}

#[derive(Debug)]
pub(super) struct ReleaseArtifact {
    pub(super) version: Version,
    pub(super) arch: &'static str,
    pub(super) target: &'static str,
}

impl ReleaseArtifact {
    pub(super) fn object_name(&self) -> String {
        format!("omg-v{}-{}-{}.tar.gz", self.version, self.arch, self.target)
    }

    pub(super) fn archive_url(&self) -> String {
        format!("{RELEASES_BASE_URL}/{}", self.object_name())
    }
}

pub(super) fn parse_version(raw: &str) -> Result<Version> {
    let trimmed = raw.trim();
    let trimmed = trimmed.strip_prefix('v').unwrap_or(trimmed);
    Version::parse(trimmed).with_context(|| format!("invalid semantic version: {raw:?}"))
}

pub(in crate::cli) async fn fetch_latest_version() -> Result<Version> {
    fetch_latest_version_from(crate::core::http::shared_client(), LATEST_VERSION_URL).await
}

pub(super) async fn fetch_latest_version_from(
    client: &reqwest::Client,
    url: &str,
) -> Result<Version> {
    let safe_url = crate::core::http::redact_url(url);
    let response = send_get(client, url, &safe_url).await?;
    let body = read_bounded_body(response, MAX_LATEST_VERSION_BYTES, &safe_url).await?;
    LatestVersion::parse(&body).map(LatestVersion::into_version)
}

async fn read_bounded_body(
    response: reqwest::Response,
    max: usize,
    safe_url: &str,
) -> Result<String> {
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(item) = stream.next().await {
        let chunk =
            item.with_context(|| format!("Failed to read response body from {safe_url}"))?;
        if body.len().saturating_add(chunk.len()) > max {
            anyhow::bail!("response body from {safe_url} exceeded the {max} byte bound");
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body)
        .with_context(|| format!("response body from {safe_url} was not UTF-8 text"))
}

async fn send_get(
    client: &reqwest::Client,
    url: &str,
    safe_url: &str,
) -> Result<reqwest::Response> {
    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("Failed to fetch {safe_url}"))?;
    if !response.status().is_success() {
        anyhow::bail!("Request failed: {} ({safe_url})", response.status());
    }
    Ok(response)
}

fn apt_release_target(distro: Distro, arch: &str, root: &Path) -> Option<&'static str> {
    if arch != "x86_64" || !matches!(distro, Distro::Debian | Distro::Ubuntu) {
        return None;
    }
    for major in ["7.0", "6.0"] {
        for directory in ["usr/lib/x86_64-linux-gnu", "lib/x86_64-linux-gnu"] {
            if root
                .join(directory)
                .join(format!("libapt-pkg.so.{major}"))
                .is_file()
            {
                return Some(match (major, distro) {
                    ("7.0", _) => "linux-debian-trixie",
                    (_, Distro::Debian) => "linux-debian",
                    _ => "linux-ubuntu",
                });
            }
        }
    }
    None
}

pub(super) fn release_target(
    distro: Distro,
    arch: &str,
    root: &Path,
) -> Option<(&'static str, &'static str)> {
    let arch = match arch {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        _ => return None,
    };
    match distro {
        Distro::Arch if arch == "x86_64" => Some((arch, "linux-arch")),
        Distro::Debian | Distro::Ubuntu => Some((arch, apt_release_target(distro, arch, root)?)),
        Distro::Fedora if arch == "x86_64" => Some((arch, "linux-fedora")),
        Distro::MacOS => Some(("aarch64", "darwin")),
        Distro::Arch | Distro::Fedora | Distro::Unknown => None,
    }
}

pub(super) fn release_artifact(version: &Version) -> Result<ReleaseArtifact> {
    let distro = detect_distro();
    let Some((release_arch, target)) =
        release_target(distro, std::env::consts::ARCH, Path::new("/"))
    else {
        if matches!(distro, Distro::Debian | Distro::Ubuntu) {
            anyhow::bail!(
                "No compatible native APT release: require a published architecture and libapt-pkg.so.6.0 or .7.0"
            );
        }
        anyhow::bail!(
            "self-update has no release artifact for this platform; \
             download the archive manually from {GITHUB_RELEASES_PAGE}"
        );
    };
    let host_arch = std::env::consts::ARCH;
    if host_arch != release_arch {
        anyhow::bail!(
            "self-update publishes no {target} artifact for {host_arch}; \
             download the archive manually from {GITHUB_RELEASES_PAGE}"
        );
    }
    Ok(ReleaseArtifact {
        version: version.clone(),
        arch: release_arch,
        target,
    })
}

pub(super) async fn fetch_release_archive(artifact: &ReleaseArtifact) -> Result<Vec<u8>> {
    let archive_url = artifact.archive_url();
    let checksum_url = format!("{archive_url}.sha256");
    let expected_digest = fetch_checksum(&checksum_url).await?;
    download_verified(&archive_url, artifact.object_name(), &expected_digest).await
}

pub(super) async fn fetch_checksum(url: &str) -> Result<String> {
    let safe_url = crate::core::http::redact_url(url);
    let response = send_get(crate::core::http::shared_client(), url, &safe_url).await?;
    let body = read_bounded_body(response, MAX_CHECKSUM_BYTES, &safe_url).await?;
    parse_checksum(&body)
}

pub(super) fn parse_checksum(body: &str) -> Result<String> {
    let line = body
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| anyhow::anyhow!("checksum sidecar is empty"))?;
    let digest = line
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow::anyhow!("checksum sidecar has no digest field"))?;
    if digest.len() != 64 || hex::decode(digest).is_err() {
        anyhow::bail!("checksum sidecar does not contain a valid SHA-256 digest");
    }
    Ok(digest.to_ascii_lowercase())
}

pub(super) fn check_download_size(streamed: usize, chunk: usize) -> Result<()> {
    if streamed.saturating_add(chunk) > MAX_DOWNLOAD_BYTES {
        anyhow::bail!(
            "Update download exceeded the {} MiB size cap",
            MAX_DOWNLOAD_BYTES / (1024 * 1024)
        );
    }
    Ok(())
}

async fn download_verified(
    url: &str,
    archive_name: String,
    expected_digest: &str,
) -> Result<Vec<u8>> {
    let safe_url = crate::core::http::redact_url(url);
    let response = crate::core::http::download_client()
        .get(url)
        .send()
        .await
        .with_context(|| format!("Failed to download update archive from {safe_url}"))?;
    if !response.status().is_success() {
        anyhow::bail!("Update download failed: {} ({safe_url})", response.status());
    }

    let prealloc = response
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map_or(0, |len| len.min(MAX_PREALLOC_BYTES));

    let task = ProgressTask::start(&TaskSpec {
        label: archive_name,
        kind: TaskKind::Bytes {
            total: response.content_length().filter(|len| *len > 0),
        },
        accent: Accent::Network,
    });

    let mut bytes = Vec::with_capacity(prealloc);
    let mut hasher = Sha256::new();

    let mut stream = response.bytes_stream();
    while let Some(item) = stream.next().await {
        let chunk = match item.context("Failed to read update download chunk") {
            Ok(chunk) => chunk,
            Err(error) => {
                task.finish(Outcome::Failed);
                return Err(error);
            }
        };
        if let Err(error) = check_download_size(bytes.len(), chunk.len()) {
            task.finish(Outcome::Failed);
            return Err(error);
        }
        hasher.update(&chunk);
        bytes.extend_from_slice(&chunk);
        task.inc(chunk.len() as u64);
    }

    let actual_digest = hex::encode(hasher.finalize());
    if actual_digest != expected_digest {
        task.finish(Outcome::Failed);
        anyhow::bail!(
            "Update archive failed integrity verification: \
             expected SHA-256 {expected_digest}, got {actual_digest}"
        );
    }
    task.finish(Outcome::Done);
    Ok(bytes)
}
