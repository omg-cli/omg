//! Release target selection, latest-version lookup, and SHA-256 verified downloads.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use futures::StreamExt;
use semver::Version;
use sha2::{Digest, Sha256};

use crate::cli::progress::{Accent, Outcome, ProgressTask, TaskKind, TaskSpec};
use crate::core::env::distro::Distro;

const GITHUB_RELEASES_PAGE: &str = "https://github.com/omg-cli/omg/releases";
pub(super) const RELEASES_BASE_URL: &str = "https://releases.omg.latham.cloud";

// GitHub's latest release cannot replace this pointer because rollback changes
// only the R2 marker.
const LATEST_VERSION_URL: &str = "https://releases.omg.latham.cloud/latest-version";
pub(super) const MAX_LATEST_VERSION_BYTES: usize = 256;
const MAX_CHECKSUM_BYTES: usize = 1024;

/// Hard cap on the update archive download so a hostile release server cannot
/// exhaust disk space while streaming to the staged file.
pub(super) const MAX_DOWNLOAD_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug)]
pub(super) struct StagedArchive {
    pub(super) dir: tempfile::TempDir,
    pub(super) path: PathBuf,
    pub(super) file: std::fs::File,
}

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
        let version = Version::parse(trimmed)
            .context("latest-version marker is not valid semantic version")?;
        Ok(Self(version))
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

    pub(super) fn archive_url_for(&self, base_url: &str) -> String {
        format!("{base_url}/{}", self.object_name())
    }

    #[cfg(test)]
    pub(super) fn archive_url(&self) -> String {
        self.archive_url_for(RELEASES_BASE_URL)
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

fn ensure_https_preserved(url: &str, final_scheme: &str, safe_url: &str) -> Result<()> {
    if url.starts_with("https://") && final_scheme != "https" {
        anyhow::bail!("Refusing non-HTTPS redirect while fetching {safe_url}");
    }
    Ok(())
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
    ensure_https_preserved(url, response.url().scheme(), safe_url)?;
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
        Distro::MacOS if arch == "aarch64" => Some((arch, "darwin")),
        Distro::Arch | Distro::Fedora | Distro::MacOS | Distro::Unknown => None,
    }
}

pub(super) fn release_artifact_for(
    version: &Version,
    distro: Distro,
    arch: &str,
    root: &Path,
) -> Result<ReleaseArtifact> {
    let Some((release_arch, target)) = release_target(distro, arch, root) else {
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
    Ok(ReleaseArtifact {
        version: version.clone(),
        arch: release_arch,
        target,
    })
}

pub(super) async fn fetch_release_archive_from(
    base_url: &str,
    artifact: &ReleaseArtifact,
    staging_base: &Path,
) -> Result<StagedArchive> {
    let archive_url = artifact.archive_url_for(base_url);
    let checksum_url = format!("{archive_url}.sha256");
    let expected_digest = fetch_checksum(&checksum_url).await?;
    download_verified_with_limit(
        &archive_url,
        artifact.object_name(),
        &expected_digest,
        MAX_DOWNLOAD_BYTES,
        staging_base,
    )
    .await
}

pub(super) async fn fetch_checksum(url: &str) -> Result<String> {
    let safe_url = crate::core::http::redact_url(url);
    let response = send_get(crate::core::http::shared_client(), url, &safe_url).await?;
    let body = read_bounded_body(response, MAX_CHECKSUM_BYTES, &safe_url).await?;
    parse_checksum(&body)
}

pub(super) fn parse_checksum(body: &str) -> Result<String> {
    crate::runtimes::common::parse_sha256_digest(body, "checksum sidecar")
}

#[cfg(test)]
pub(super) fn check_download_size(streamed: usize, chunk: usize) -> Result<()> {
    check_download_size_limit(streamed, chunk, MAX_DOWNLOAD_BYTES)
}

fn check_download_size_limit(streamed: usize, chunk: usize, max_bytes: usize) -> Result<()> {
    if streamed.saturating_add(chunk) > max_bytes {
        const MIB: usize = 1024 * 1024;
        if max_bytes >= MIB && max_bytes.is_multiple_of(MIB) {
            anyhow::bail!(
                "Update download exceeded the {} MiB size cap",
                max_bytes / MIB
            );
        }
        anyhow::bail!("Update download exceeded the {max_bytes} byte size cap");
    }
    Ok(())
}

async fn download_verified_with_limit(
    url: &str,
    archive_name: String,
    expected_digest: &str,
    max_bytes: usize,
    staging_base: &Path,
) -> Result<StagedArchive> {
    use std::io::Seek as _;

    let safe_url = crate::core::http::redact_url(url);
    let response = send_get(crate::core::http::download_client(), url, &safe_url)
        .await
        .context("Update download failed")?;

    let dir = tempfile::Builder::new()
        .prefix("omg-self-update-attestation-")
        .tempdir_in(staging_base)
        .context("Failed to create private directory for update staging")?;
    let staged_file = tempfile::Builder::new()
        .prefix("archive-")
        .tempfile_in(dir.path())
        .context("Failed to stage update archive")?;
    let (std_file, path) = staged_file
        .keep()
        .context("Failed to retain staged update archive")?;
    let mut async_file = tokio::fs::File::from_std(std_file);

    let task = ProgressTask::start(&TaskSpec {
        label: archive_name,
        kind: TaskKind::Bytes {
            total: response.content_length().filter(|len| *len > 0),
        },
        accent: Accent::Network,
    });

    let mut streamed = 0usize;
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
        if let Err(error) = check_download_size_limit(streamed, chunk.len(), max_bytes) {
            task.finish(Outcome::Failed);
            return Err(error);
        }
        hasher.update(&chunk);
        write_archive_chunk(&mut async_file, &chunk, &task).await?;
        streamed += chunk.len();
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
    async_file
        .sync_all()
        .await
        .context("Failed to sync staged update archive")?;
    let mut file = async_file.into_std().await;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o400))
            .context("Failed to lock archive permissions for attestation verification")?;
    }
    file.rewind()
        .context("Failed to rewind staged update archive")?;
    task.finish(Outcome::Done);
    Ok(StagedArchive { dir, path, file })
}

async fn write_archive_chunk(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    chunk: &[u8],
    task: &ProgressTask,
) -> Result<()> {
    use tokio::io::AsyncWriteExt as _;

    if let Err(error) = writer
        .write_all(chunk)
        .await
        .context("Failed to write update archive chunk to staging file")
    {
        task.finish(Outcome::Failed);
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::self_update::tests::{http_response, serve_responses};

    #[tokio::test]
    async fn write_archive_chunk_marks_task_failed_on_write_error() {
        struct FailingWriter;
        impl tokio::io::AsyncWrite for FailingWriter {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Ready(Err(std::io::Error::other("simulated write failure")))
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }

        use tokio::io::AsyncWriteExt as _;

        let task = ProgressTask::start(&TaskSpec {
            label: "test-archive".to_string(),
            kind: TaskKind::Bytes { total: Some(4) },
            accent: Accent::Network,
        });
        let mut writer = FailingWriter;
        writer.flush().await.expect("flush succeeds");
        writer.shutdown().await.expect("shutdown succeeds");
        let err = write_archive_chunk(&mut writer, b"data", &task)
            .await
            .expect_err("write error must propagate");
        assert!(
            err.to_string()
                .contains("Failed to write update archive chunk")
        );
    }

    #[test]
    fn release_artifact_selects_supported_and_rejects_unsupported_platforms() {
        let version = Version::new(1, 2, 3);
        let empty = tempfile::tempdir().expect("tempdir");

        let arch = release_artifact_for(&version, Distro::Arch, "x86_64", empty.path())
            .expect("arch artifact");
        assert_eq!(arch.object_name(), "omg-v1.2.3-x86_64-linux-arch.tar.gz");

        let apt_err = release_artifact_for(&version, Distro::Debian, "x86_64", empty.path())
            .expect_err("debian without libapt must fail");
        assert!(apt_err.to_string().contains("native APT release"));

        let other_err = release_artifact_for(&version, Distro::Unknown, "riscv64", empty.path())
            .expect_err("unknown platform must fail");
        assert!(other_err.to_string().contains("no release artifact"));
    }

    #[tokio::test]
    async fn fetch_release_archive_and_download_verified_cover_all_paths() {
        use std::io::Read as _;

        let payload = b"verified-release-archive-bytes";
        let digest = hex::encode(Sha256::digest(payload));
        let sidecar = format!("{digest}  omg-v1.2.3-x86_64-linux-arch.tar.gz\n");
        let artifact = ReleaseArtifact {
            version: Version::new(1, 2, 3),
            arch: "x86_64",
            target: "linux-arch",
        };
        let staging = tempfile::tempdir().expect("staging tempdir");

        let (base_url, server) = serve_responses(vec![
            http_response("200 OK", sidecar.len(), sidecar.as_bytes()),
            http_response("200 OK", payload.len(), payload),
        ])
        .await;
        let mut downloaded = fetch_release_archive_from(&base_url, &artifact, staging.path())
            .await
            .expect("valid archive download");
        server.await.expect("server join");
        let mut bytes = Vec::new();
        downloaded
            .file
            .read_to_end(&mut bytes)
            .expect("read staged archive");
        assert_eq!(bytes, payload);
        assert_eq!(std::fs::read(&downloaded.path).expect("path"), payload);

        let (base_url, server) = serve_responses(vec![
            http_response("404 Not Found", 0, b""),
            http_response("200 OK", payload.len(), payload),
            http_response("200 OK", payload.len(), payload),
            http_response("200 OK", 100, b"short"),
        ])
        .await;
        let url = format!("{base_url}/archive.tar.gz");

        let status_err = download_verified_with_limit(
            &url,
            "a.tar.gz".to_string(),
            &digest,
            MAX_DOWNLOAD_BYTES,
            staging.path(),
        )
        .await
        .expect_err("404 must fail");
        assert!(status_err.to_string().contains("Update download failed"));

        let cap_err =
            download_verified_with_limit(&url, "a.tar.gz".to_string(), &digest, 4, staging.path())
                .await
                .expect_err("size cap must fail");
        assert!(cap_err.to_string().contains("4 byte size cap"));

        let bad_digest = "0".repeat(64);
        let digest_err = download_verified_with_limit(
            &url,
            "a.tar.gz".to_string(),
            &bad_digest,
            MAX_DOWNLOAD_BYTES,
            staging.path(),
        )
        .await
        .expect_err("digest mismatch must fail");
        assert!(digest_err.to_string().contains("integrity verification"));

        let trunc_err = download_verified_with_limit(
            &url,
            "a.tar.gz".to_string(),
            &digest,
            MAX_DOWNLOAD_BYTES,
            staging.path(),
        )
        .await
        .expect_err("truncated body must fail");
        assert!(
            trunc_err
                .to_string()
                .contains("Failed to read update download chunk")
        );

        server.await.expect("error server join");

        ensure_https_preserved("https://example.test/a", "https", "https://example.test/a")
            .expect("https->https must pass");
        let downgrade =
            ensure_https_preserved("https://example.test/a", "http", "https://example.test/a")
                .expect_err("https->http redirect must fail");
        assert!(downgrade.to_string().contains("non-HTTPS redirect"));
    }
}
