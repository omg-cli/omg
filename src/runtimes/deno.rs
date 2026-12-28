//! Deno runtime manager.
//!
//! Installs official `denoland/deno` release ZIPs. Activation exposes the
//! complete `<version>/bin` directory without command shims.

use crate::core::http::BoundedResponseExt;
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use super::common::{
    GITHUB_USER_AGENT, GithubAsset, GithubRelease, activate_version_with_lease, begin_download,
    begin_staged_install, checksum_for_filename, complete_staged_install, download_bounded_sidecar,
    download_with_progress, fetch_github_releases, normalize_version, parse_sha256_digest,
    print_already_installed, print_installed, print_using, require_regular_file,
    sort_versions_desc_by, validate_download_filename,
};
use crate::{cli::style, core::http::download_client};

const DENO_API_URL: &str = "https://api.github.com/repos/denoland/deno/releases";

/// Bounded listing window: one page of the 30 newest releases for the recent list.
const DENO_LIST_PER_PAGE: u32 = 30;
const DENO_LIST_MAX_PAGES: u32 = 1;

/// Upper bound for the official checksum sidecar text asset.
const MAX_CHECKSUM_SIDECAR_BYTES: usize = 64 * 1024;

pub(crate) type DenoVersion = super::common::ReleaseVersion;

use super::common::{
    pick_latest_stable_release as pick_latest_stable,
    stable_release_names as available_version_names,
};

pub(crate) struct DenoManager {
    security: super::security::RuntimeSecurity,
    versions_dir: PathBuf,
    client: reqwest::Client,
}

impl DenoManager {
    pub fn new() -> Self {
        Self {
            security: super::security::RuntimeSecurity::default(),
            versions_dir: super::DATA_DIR.join("versions/deno"),
            client: download_client().clone(),
        }
    }

    #[cfg(test)]
    fn with_paths(versions_dir: PathBuf) -> Self {
        Self {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir,
            client: download_client().clone(),
        }
    }

    pub async fn list_available(&self) -> Result<Vec<DenoVersion>> {
        let releases = fetch_github_releases(
            &self.client,
            DENO_API_URL,
            DENO_LIST_PER_PAGE,
            DENO_LIST_MAX_PAGES,
            |_| false,
        )
        .await
        .context("Failed to fetch Deno releases from GitHub")?;

        Ok(parse_deno_versions(releases))
    }

    /// Resolve Deno aliases. `latest` maps to the newest stable release;
    /// everything else — including an exact prerelease tag — passes through.
    async fn resolve_alias(&self, alias: &str) -> Result<String> {
        let alias = normalize_version(alias);
        if alias == "latest" {
            let versions = self.list_available().await?;
            pick_latest_stable(versions).context("No Deno versions found upstream")
        } else {
            Ok(alias)
        }
    }

    pub async fn install(&self, version: &str) -> Result<()> {
        let version = self.resolve_alias(version).await?;
        let version = self.resolve_requested_version(&version).await?;
        crate::core::security::validate_runtime_version(&version)?;
        let version_dir = self.versions_dir.join(&version);

        if crate::runtimes::common::is_valid_version_dir(&version_dir) {
            print_already_installed("Deno", &version);
            return self.use_version(&version);
        }

        println!(
            "{} Installing Deno {}...\n",
            style::runtime("OMG"),
            style::caution(&version)
        );

        let filename = format!("deno-{}.zip", deno_target()?);

        fs::create_dir_all(&self.versions_dir)?;

        println!(
            "{} Fetching Deno v{} release metadata...",
            style::informative("→"),
            version
        );
        let release = self.release_metadata(&version).await?;
        anyhow::ensure!(
            release.tag_name == format!("v{version}"),
            "Deno release metadata does not match the requested version"
        );
        let zip_asset = select_deno_asset(&release.assets, &filename)?;
        validate_download_filename(&zip_asset.name)?;
        let url = deno_asset_url(zip_asset, &release.tag_name)?;
        let checksum = Self::checksum_for_asset(&release, &filename).await?;

        println!(
            "{} Downloading Deno v{}...",
            style::informative("→"),
            version
        );
        let download = begin_download(&self.versions_dir)?;
        let download_path = download.path().join(&filename);
        download_with_progress(url, &download_path, &checksum).await?;

        println!("{} Extracting...", style::informative("→"));
        self.publish_download(&download_path, url, &version).await?;

        print_installed("Deno", &version);
        self.use_version(&version)?;

        Ok(())
    }

    async fn publish_download(&self, download_path: &Path, url: &str, version: &str) -> Result<()> {
        let version_dir = self.versions_dir.join(version);
        let publisher =
            super::security::record_download("deno", version, &version_dir, download_path, url)?;
        let staging = begin_staged_install(&self.versions_dir)?;
        // Vendor ZIPs carry `deno` at the archive root, so strip 0 lands it
        // at `<version>/bin/deno` and any future sibling tools beside it.
        let staging =
            super::common::extract_zip_staged(download_path, staging, Some(Path::new("bin")), 0)
                .await?;
        // Publish only a complete vendor tree: the native command must be a
        // real regular file before the version directory can exist at all.
        require_regular_file(&staging.path().join("bin").join("deno"))?;
        let _admission =
            self.security
                .prepare_staged("deno", version, staging.path(), &version_dir)?;
        complete_staged_install(&staging, &version_dir, version)?;
        publisher.commit();
        Ok(())
    }

    /// Fetch the exact release metadata for one Deno tag.
    async fn release_metadata(&self, version: &str) -> Result<GithubRelease> {
        self.client
            .get(format!("{DENO_API_URL}/tags/v{version}"))
            .header("User-Agent", GITHUB_USER_AGENT)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .context("Failed to fetch Deno release metadata")?
            .error_for_status()
            .context("Deno release metadata request failed")?
            .bounded_json()
            .await
            .context("Failed to parse Deno release metadata")
    }

    /// Resolve the SHA-256 checksum for the vendor ZIP: prefer the GitHub
    /// asset digest, falling back (bounded) to the official
    /// `{filename}.sha256sum` asset for older releases without digests.
    async fn checksum_for_asset(release: &GithubRelease, filename: &str) -> Result<String> {
        let asset = select_deno_asset(&release.assets, filename)?;
        if let Some(digest) = asset.digest.as_deref() {
            return parse_sha256_digest(digest, "GitHub Deno release");
        }

        let sidecar = select_deno_asset(&release.assets, &format!("{filename}.sha256sum"))
            .context("Deno release has neither an asset digest nor a checksum sidecar")?;
        let url = deno_asset_url(sidecar, &release.tag_name)?;
        fetch_checksum_sidecar(url, filename).await
    }

    /// Resolve a partial version request (`2`, `2.9`) to the newest matching
    /// stable Deno release before any release metadata is fetched; the
    /// release-tag lookup is exact-string, so an unresolved partial would
    /// 404. Like `latest`, partial resolution never picks a prerelease.
    /// Exact requests — including exact prerelease tags — pass through
    /// unchanged, preserving the already-installed fast path and the
    /// existing not-found UX.
    async fn resolve_requested_version(&self, version: &str) -> Result<String> {
        if !crate::runtimes::common::is_partial_version(version) {
            return Ok(version.to_owned());
        }
        let releases = fetch_github_releases(&self.client, DENO_API_URL, 30, 10, |_| false).await?;
        let available = parse_deno_versions(releases);
        super::common::resolve_partial_version(&available_version_names(&available), version)
            .with_context(|| format!("No matching stable Deno release found for {version}"))
    }

    pub fn use_version(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        // Activation requires `<version>/bin/deno` to be a regular file and
        // then exposes the whole `<version>/bin` directory through the
        // current link, so sibling tools pass through without shims.
        crate::core::security::validate_runtime_version(&version)?;
        let lease = super::common::try_lock_runtime_file(&self.versions_dir, ".mutation.lock")?;
        let version_dir = self.versions_dir.join(&version);
        super::common::require_regular_file(&version_dir.join("bin/deno"))?;
        let admission = self.security.installed(
            "deno",
            &version_dir,
            super::security::ReviewMode::FreshAttended,
        )?;
        admission.verify(&version_dir)?;
        activate_version_with_lease(&self.versions_dir, &version, Path::new("bin/deno"), &lease)?;
        print_using("Deno", &version, &self.versions_dir.join("current/bin"));
        Ok(())
    }

    pub fn uninstall(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        super::common::uninstall_version(&self.versions_dir, &version)
    }
}

crate::runtimes::common::impl_runtime_common!(DenoManager);

/// Map a host OS/architecture pair to an official Deno release triple.
///
/// Deno publishes `x86_64`/`aarch64` builds for Linux (gnu) and macOS; a
/// `None` result means the host combination has no official vendor ZIP.
#[must_use]
fn deno_triple(os: &str, arch: &str) -> Option<&'static str> {
    match (os, arch) {
        ("linux", "x86_64") => Some("x86_64-unknown-linux-gnu"),
        ("linux", "aarch64") => Some("aarch64-unknown-linux-gnu"),
        ("macos", "x86_64") => Some("x86_64-apple-darwin"),
        ("macos", "aarch64") => Some("aarch64-apple-darwin"),
        _ => None,
    }
}

fn deno_target() -> Result<&'static str> {
    let os = super::common::host_os_tag("Deno", "linux", "macos")?;
    let arch = super::common::host_arch_tag("Deno", "x86_64", "aarch64")?;
    deno_triple(os, arch)
        .ok_or_else(|| anyhow::anyhow!("Unsupported Deno target for this host: {os}-{arch}"))
}

/// Fetch a bounded checksum sidecar and pin the digest for `filename`.
///
/// The sidecar is a `sha256sum`-style manifest (`<hex>  <filename>`); only
/// the line naming the vendor ZIP may contribute a digest.
async fn fetch_checksum_sidecar(url: &str, filename: &str) -> Result<String> {
    let source = crate::core::http::redact_url(url);
    let body = download_bounded_sidecar(
        url,
        MAX_CHECKSUM_SIDECAR_BYTES,
        std::time::Duration::from_secs(30),
    )
    .await?;
    let text = std::str::from_utf8(&body)
        .with_context(|| format!("Deno checksum sidecar is not UTF-8: {source}"))?;
    checksum_for_filename(text, filename, &source)
}

fn deno_asset_url<'a>(asset: &'a GithubAsset, tag: &str) -> Result<&'a str> {
    let url = asset
        .browser_download_url
        .as_deref()
        .context("Deno asset has no browser download URL")?;
    super::common::ensure_github_asset_url(url, "denoland/deno", tag, &asset.name)?;
    Ok(url)
}

/// Select one release asset by exact vendor filename.
///
/// An exact match is the only accepted form, so `denort-*.zip`,
/// `*.bsdiff` delta patches, `*.sha256sum` sidecars, and source archives
/// can never be selected for the runtime ZIP.
fn select_deno_asset<'a>(assets: &'a [GithubAsset], filename: &str) -> Result<&'a GithubAsset> {
    assets
        .iter()
        .find(|asset| asset.name == filename)
        .ok_or_else(|| anyhow::anyhow!("Deno release asset not found: {filename}"))
}

/// Parse GitHub releases into deterministic newest-first Deno versions.
///
/// Tags are `v`-prefixed (`v2.9.6`); a single leading `v` is normalized and
/// empty tags are dropped.
fn parse_deno_versions(releases: Vec<GithubRelease>) -> Vec<DenoVersion> {
    let mut versions: Vec<DenoVersion> = releases
        .into_iter()
        .filter_map(|release| {
            let version = normalize_version(&release.tag_name);
            let parsed = semver::Version::parse(&version).ok()?;
            Some(DenoVersion {
                version,
                prerelease: release.prerelease || !parsed.pre.is_empty(),
            })
        })
        .collect();
    // The GitHub API orders rows by creation date, not by version; sort so
    // "latest" and listing output are deterministic.
    sort_versions_desc_by(&mut versions, |v| v.version.as_str());
    versions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires isolated fixed-public TLS native fixture"]
    async fn native_public_install_preserves_authenticated_download_boundary() {
        use super::super::test_archive::PublicationFixture;
        use sha2::{Digest as _, Sha256};
        use std::io::Write as _;

        let version = "2.3.4";
        let filename = format!(
            "deno-{}.zip",
            deno_target().expect("supported native Deno host")
        );
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default().unix_permissions(0o755);
        zip.start_file("deno", options)
            .expect("flat native Deno archive");
        zip.write_all(b"fixture launcher")
            .expect("owned Deno launcher");
        zip.start_file("support.data", options)
            .expect("owned Deno supporting entry");
        zip.write_all(b"complete Deno implementation")
            .expect("owned Deno supporting payload");
        let archive = zip.finish().expect("complete native Deno ZIP").into_inner();
        let archive_path = format!("/denoland/deno/releases/download/v{version}/{filename}");
        let sidecar_path = format!("{archive_path}.sha256sum");
        let sidecar = format!("{}  {filename}\n", hex::encode(Sha256::digest(&archive)));
        let metadata = serde_json::to_vec(&serde_json::json!({
            "tag_name": format!("v{version}"), "prerelease": false,
            "assets": [
                {"name": filename, "browser_download_url": format!("https://github.com{archive_path}"), "digest": null},
                {"name": format!("{filename}.sha256sum"), "browser_download_url": format!("https://github.com{sidecar_path}"), "digest": null}
            ]
        })).expect("Deno metadata requiring the actual fixed-client sidecar path");
        let metadata_path = format!("/repos/denoland/deno/releases/tags/v{version}");
        super::super::test_https::fixed_public_routes(&[
            ("api.github.com", &metadata_path, &metadata),
            ("github.com", &sidecar_path, sidecar.as_bytes()),
            ("github.com", &archive_path, &archive),
        ]);

        let fixture = PublicationFixture::new("deno", "bin/deno");
        let manager = DenoManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            versions_dir: fixture.versions.clone(),
            client: download_client().clone(),
        };
        manager
            .install(version)
            .await
            .expect("public verified Deno installation");
        let installed = fixture.versions.join(version);
        assert!(super::super::common::is_valid_version_dir(&installed));
        assert_eq!(
            fs::read(installed.join("bin/deno")).expect("complete Deno launcher"),
            b"fixture launcher"
        );
        assert_eq!(
            fs::read(installed.join("bin/support.data")).expect("complete Deno support tree"),
            b"complete Deno implementation"
        );
        assert_eq!(
            fs::canonicalize(fixture.versions.join("current")).unwrap(),
            fs::canonicalize(&installed).unwrap()
        );
        super::super::security::admit_installed(
            "deno",
            &installed,
            super::super::security::ReviewMode::CachedOnly,
        )
        .expect("exact public Deno admission")
        .verify(&installed)
        .expect("published Deno tree remains bound");
        assert_eq!(
            fs::read(fixture.versions.join("1.0.0/bin/deno")).unwrap(),
            b"previous reviewed runtime"
        );
    }

    #[tokio::test]
    async fn checksum_sidecar_rejects_plain_http_before_request() {
        let error = fetch_checksum_sidecar(
            "http://192.0.2.1/checksums.sha256sum?token=sidecar_query_secret#sidecar_fragment_secret",
            "deno.zip",
        )
        .await
        .expect_err("plain HTTP sidecar must be rejected");
        assert!(format!("{error:#}").contains("HTTPS"));
        for rendered in [format!("{error:#}"), format!("{error:?}")] {
            assert!(!rendered.contains("sidecar_query_secret"));
            assert!(!rendered.contains("sidecar_fragment_secret"));
        }
    }

    #[tokio::test]
    async fn vendor_url_failure_chains_do_not_expose_tokens() -> Result<()> {
        const NAME: &str = "runtimes::deno::tests::vendor_url_failure_chains_do_not_expose_tokens";
        const MARKER: &str = "OMG_URL_REDACTION_FIXTURE_CHILD";
        if std::env::var_os(MARKER).as_deref() != Some(std::ffi::OsStr::new("1")) {
            return run_redaction_child(NAME, MARKER).await;
        }
        anyhow::ensure!(crate::core::paths::test_mode());
        let mut violations = Vec::new();
        check_redirected_redaction(&mut violations).await?;
        check_sidecar_redaction(&mut violations).await?;
        assert!(
            violations.is_empty(),
            "URL secrets exposed by: {violations:?}"
        );
        Ok(())
    }

    async fn run_redaction_child(name: &str, marker: &str) -> Result<()> {
        use tokio::io::AsyncReadExt;
        let mut child = tokio::process::Command::new(std::env::current_exe()?)
            .args(["--exact", name, "--nocapture", "--color", "never"])
            .env(marker, "1")
            .env("OMG_TEST_MODE", "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let stdout = child.stdout.take().context("child stdout")?;
        let stderr = child.stderr.take().context("child stderr")?;
        let mut stdout = stdout.take(256 * 1024 + 1);
        let mut stderr = stderr.take(256 * 1024 + 1);
        let capture = async {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let (status, _, _) = tokio::try_join!(
                child.wait(),
                stdout.read_to_end(&mut out),
                stderr.read_to_end(&mut err),
            )?;
            Ok::<_, std::io::Error>((status, out, err))
        };
        let result = tokio::time::timeout(std::time::Duration::from_secs(20), capture).await;
        let (status, out, err) = match result {
            Ok(Ok(output)) => output,
            failure => {
                if child.try_wait()?.is_none() {
                    child.kill().await?;
                }
                child.wait().await?;
                anyhow::bail!("redaction fixture child did not finish: {failure:?}");
            }
        };
        anyhow::ensure!(out.len() <= 256 * 1024 && err.len() <= 256 * 1024);
        let out = String::from_utf8(out)?;
        let err = String::from_utf8(err)?;
        anyhow::ensure!(status.success(), "redaction child failed:\n{out}\n{err}");
        anyhow::ensure!(
            out.lines()
                .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;"))
        );
        println!("URL_REDACTION_CHILD\n{out}\n{err}");
        Ok(())
    }

    async fn check_redirected_redaction(violations: &mut Vec<String>) -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/start", listener.local_addr()?);
        let server = async {
            for step in 0..2 {
                let (mut stream, _) = listener.accept().await?;
                let request = read_redaction_request(&mut stream).await?;
                if step == 0 {
                    anyhow::ensure!(request.starts_with("GET /start HTTP/1.1"));
                    stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: /hang?token=redirect_query_secret#redirect_fragment_secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
                } else {
                    anyhow::ensure!(
                        request.starts_with("GET /hang?token=redirect_query_secret HTTP/1.1")
                    );
                    let mut end = [0];
                    anyhow::ensure!(stream.read(&mut end).await? == 0);
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        let fetch = crate::core::http::fetch_public_download_with_timeout(
            &url,
            GITHUB_USER_AGENT,
            Some(std::time::Duration::from_secs(1)),
        );
        let (server, result) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(server, fetch)
        })
        .await?;
        server?;
        let error = result.expect_err("observed redirected request must time out");
        let transport = error
            .downcast_ref::<reqwest::Error>()
            .context("typed transport failure")?;
        anyhow::ensure!(transport.is_timeout() && crate::core::http::is_retryable_error(transport));
        record_redaction_failure("redirected timeout", &error, violations);

        Ok(())
    }

    async fn check_sidecar_redaction(violations: &mut Vec<String>) -> Result<()> {
        use tokio::io::AsyncWriteExt;
        let valid_digest = "ab".repeat(32);
        for (label, status, body, declared) in [
            ("status", "404 Not Found", b"missing".to_vec(), 7),
            ("digest", "200 OK", b"bad-digest  deno.zip\n".to_vec(), 21),
            ("utf8", "200 OK", vec![255], 1),
            ("body", "200 OK", b"partial".to_vec(), 100),
            (
                "oversized",
                "200 OK",
                vec![b'a'; MAX_CHECKSUM_SIDECAR_BYTES + 1],
                MAX_CHECKSUM_SIDECAR_BYTES + 1,
            ),
            (
                "missing",
                "200 OK",
                format!("{valid_digest}  other.zip\n").into_bytes(),
                76,
            ),
            (
                "valid",
                "200 OK",
                format!("{valid_digest}  deno.zip\n").into_bytes(),
                75,
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let url = format!(
                "http://{}/checksums?token=sidecar_query_secret#sidecar_fragment_secret",
                listener.local_addr()?
            );
            let server = async {
                let (mut stream, _) = listener.accept().await?;
                let request = read_redaction_request(&mut stream).await?;
                anyhow::ensure!(
                    request.starts_with("GET /checksums?token=sidecar_query_secret HTTP/1.1")
                );
                let mut response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n"
                )
                .into_bytes();
                response.extend_from_slice(&body);
                stream.write_all(&response).await?;
                Ok::<_, anyhow::Error>(())
            };
            let (server, result) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(server, fetch_checksum_sidecar(&url, "deno.zip"))
            })
            .await?;
            server?;
            if label == "valid" {
                assert_eq!(result?, valid_digest);
            } else {
                let error = result.expect_err("sidecar fault must remain a failure");
                if label == "status" {
                    assert_eq!(
                        error
                            .downcast_ref::<reqwest::Error>()
                            .context("typed HTTP status")?
                            .status(),
                        Some(reqwest::StatusCode::NOT_FOUND)
                    );
                }
                record_redaction_failure(label, &error, violations);
            }
        }
        Ok(())
    }

    async fn read_redaction_request(stream: &mut tokio::net::TcpStream) -> Result<String> {
        use tokio::io::AsyncReadExt;
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            anyhow::ensure!(
                stream.read(&mut byte).await? == 1,
                "incomplete request headers"
            );
            request.push(byte[0]);
            anyhow::ensure!(request.len() <= 8192, "request header fixture bound");
        }
        Ok(String::from_utf8(request)?)
    }

    fn record_redaction_failure(label: &str, error: &anyhow::Error, violations: &mut Vec<String>) {
        for rendered in [format!("{error:#}"), format!("{error:?}")] {
            if [
                "redirect_query_secret",
                "redirect_fragment_secret",
                "sidecar_query_secret",
                "sidecar_fragment_secret",
            ]
            .iter()
            .any(|secret| rendered.contains(secret))
            {
                violations.push(label.to_owned());
            }
        }
    }

    fn ver(version: &str, prerelease: bool) -> DenoVersion {
        DenoVersion {
            version: version.to_string(),
            prerelease,
        }
    }

    fn release(tag: &str, prerelease: bool) -> GithubRelease {
        GithubRelease {
            tag_name: tag.to_string(),
            prerelease,
            assets: Vec::new(),
        }
    }

    fn asset(name: &str) -> GithubAsset {
        GithubAsset {
            name: name.to_string(),
            browser_download_url: None,
            digest: None,
        }
    }

    #[test]
    fn deno_versions_are_parsed_and_sorted_newest_first() {
        let versions = parse_deno_versions(vec![
            release("v2.1.4", false),
            release("v2.1.0", false),
            release("v2.2.0-rc.1", true),
            release("v2.1.7", false),
        ]);

        let names: Vec<&str> = versions.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(names, vec!["2.2.0-rc.1", "2.1.7", "2.1.4", "2.1.0"]);
        assert!(versions[0].prerelease, "prerelease flags must survive");
        assert!(!versions[1].prerelease);
    }

    #[test]
    fn leading_v_is_normalized_and_empty_tags_are_dropped() {
        let versions = parse_deno_versions(vec![
            release("v2.1.4", false),
            release("", false),
            release("canary", false),
        ]);

        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version, "2.1.4");
    }

    #[test]
    fn latest_alias_never_picks_a_prerelease() {
        let versions = parse_deno_versions(vec![
            release("v2.3.0-beta.1", false),
            release("v2.2.0-rc.1", true),
            release("v2.1.4", false),
            release("v2.1.0", false),
        ]);

        assert_eq!(pick_latest_stable(versions), Some("2.1.4".to_string()));
        assert_eq!(pick_latest_stable(Vec::new()), None);
        assert_eq!(pick_latest_stable(vec![ver("2.2.0-rc.1", true)]), None);
    }

    #[test]
    fn partial_requests_resolve_to_the_newest_stable_deno() {
        let fixtures = [
            ver("2.2.0-rc.1", true),
            ver("2.1.7", false),
            ver("2.1.4", false),
            ver("2.0.0", false),
        ];
        let names = available_version_names(&fixtures);
        // Prereleases never participate in partial resolution.
        assert_eq!(
            crate::runtimes::common::resolve_partial_version(&names, "2.1").as_deref(),
            Some("2.1.7")
        );
        assert_eq!(
            crate::runtimes::common::resolve_partial_version(&names, "2").as_deref(),
            Some("2.1.7")
        );
        assert_eq!(
            crate::runtimes::common::resolve_partial_version(&names, "2.0").as_deref(),
            Some("2.0.0")
        );
        assert_eq!(
            crate::runtimes::common::resolve_partial_version(&names, "3"),
            None
        );
    }

    #[tokio::test]
    async fn resolve_requested_version_fetches_github_releases_for_partial_requests() -> Result<()>
    {
        let body = serde_json::to_vec(&serde_json::json!([
            {"tag_name": "v2.2.0-rc.1", "prerelease": true, "assets": []},
            {"tag_name": "v2.1.7", "prerelease": false, "assets": []},
            {"tag_name": "v2.1.4", "prerelease": false, "assets": []}
        ]))?;
        let path = "/repos/denoland/deno/releases?per_page=30&page=1";
        let fixture = super::super::test_https::HttpsFixture::new(
            "api.github.com",
            vec![(path.into(), body.clone()), (path.into(), body)],
        )
        .await?;
        let versions = tempfile::tempdir()?;
        let manager = DenoManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            versions_dir: versions.path().to_path_buf(),
            client: fixture.client(true)?,
        };
        assert_eq!(manager.resolve_requested_version("2.1").await?, "2.1.7");
        assert!(manager.resolve_requested_version("9.9").await.is_err());
        assert_eq!(fixture.finish().await?.len(), 2);
        Ok(())
    }

    #[test]
    fn exact_prerelease_requests_pass_through_alias_resolution() {
        // `resolve_alias` rewrites only `latest`; every other request — exact
        // stable or exact prerelease — is normalized and returned unchanged.
        assert_eq!(normalize_version("v2.2.0-rc.1"), "2.2.0-rc.1");
        assert_eq!(normalize_version("2.2.0-rc.1"), "2.2.0-rc.1");
        assert_eq!(normalize_version("v2.1.4"), "2.1.4");
    }

    #[test]
    fn official_deno_triples_map_exactly() {
        assert_eq!(
            deno_triple("linux", "x86_64"),
            Some("x86_64-unknown-linux-gnu")
        );
        assert_eq!(
            deno_triple("linux", "aarch64"),
            Some("aarch64-unknown-linux-gnu")
        );
        assert_eq!(deno_triple("macos", "x86_64"), Some("x86_64-apple-darwin"));
        assert_eq!(
            deno_triple("macos", "aarch64"),
            Some("aarch64-apple-darwin")
        );
    }

    #[test]
    fn deno_target_uses_host_os_and_arch() {
        const EXPECTED: Option<&str> = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            Some("x86_64-unknown-linux-gnu")
        } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
            Some("aarch64-unknown-linux-gnu")
        } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
            Some("x86_64-apple-darwin")
        } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            Some("aarch64-apple-darwin")
        } else {
            None
        };
        let target = deno_target().expect("host target should be supported");
        let expected = EXPECTED.expect("unsupported test host");
        assert_eq!(target, expected);
    }

    #[test]
    fn unsupported_host_combinations_have_no_vendor_triple() {
        assert_eq!(deno_triple("windows", "x86_64"), None);
        assert_eq!(deno_triple("freebsd", "x86_64"), None);
        assert_eq!(deno_triple("linux", "riscv64"), None);
        assert_eq!(deno_triple("", ""), None);
    }

    #[test]
    fn deno_assets_must_belong_to_the_reviewed_release() {
        for name in ["deno.zip", "deno.zip.sha256sum"] {
            let mut file = asset(name);
            file.browser_download_url = Some(format!(
                "https://github.com/denoland/deno/releases/download/v2.3.4/{name}"
            ));
            assert!(deno_asset_url(&file, "v2.3.4").is_ok());
            assert!(deno_asset_url(&file, "v2.3.5").is_err());
            file.browser_download_url = Some(format!("https://example.org/{name}"));
            assert!(deno_asset_url(&file, "v2.3.4").is_err());
        }
    }

    #[test]
    fn only_the_exact_vendor_zip_asset_is_selected() {
        let filename = "deno-x86_64-unknown-linux-gnu.zip";
        let sidecar = format!("{filename}.sha256sum");
        let assets = vec![
            asset("deno-x86_64-unknown-linux-gnu.from-2.9.5.bsdiff"),
            asset("deno-x86_64-unknown-linux-gnu.from-2.9.5.bsdiff.sha256sum"),
            asset("denort-x86_64-unknown-linux-gnu.zip"),
            asset("denort-x86_64-unknown-linux-gnu.zip.sha256sum"),
            asset("lib.deno.d.ts"),
            asset("deno_src.tar.gz"),
            asset(filename),
            asset(&sidecar),
        ];

        let selected = select_deno_asset(&assets, filename).unwrap();
        assert_eq!(selected.name, filename);

        let selected_sidecar = select_deno_asset(&assets, &sidecar).unwrap();
        assert_eq!(selected_sidecar.name, sidecar);
    }

    #[test]
    fn asset_selection_never_matches_decoy_prefixes() {
        let assets = vec![
            asset("denort-x86_64-unknown-linux-gnu.zip"),
            asset("deno-x86_64-unknown-linux-gnu.from-2.9.5.bsdiff"),
            asset("deno-x86_64-unknown-linux-gnu.zip.sha256sum"),
        ];
        assert!(select_deno_asset(&assets, "deno-x86_64-unknown-linux-gnu.zip").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn activation_keeps_sibling_files_in_bin_reachable() {
        use tempfile::TempDir;

        let temp = TempDir::new().unwrap();
        let versions_dir = temp.path().join("versions/deno");
        let version_dir = versions_dir.join("2.9.6");
        fs::create_dir_all(version_dir.join("bin")).unwrap();
        fs::write(version_dir.join("bin/deno"), b"#!/bin/sh\n").unwrap();
        fs::write(version_dir.join("bin/deno-lsp"), b"#!/bin/sh\n").unwrap();

        let manager = DenoManager::with_paths(versions_dir.clone());
        crate::runtimes::security::fixture_bind_candidate(
            "deno",
            "2.9.6",
            &version_dir,
            &version_dir,
        )
        .unwrap();
        manager
            .use_version("2.9.6")
            .expect("activation must succeed");

        assert_eq!(manager.current_version().as_deref(), Some("2.9.6"));
        let current_bin = versions_dir.join("current/bin");
        assert!(current_bin.join("deno").is_file(), "deno must resolve");
        assert!(
            current_bin.join("deno-lsp").is_file(),
            "sibling tools in bin must stay reachable without shims"
        );
    }

    #[cfg(unix)]
    #[test]
    fn activation_fails_closed_without_a_regular_deno_binary() {
        use tempfile::TempDir;

        let temp = TempDir::new().unwrap();
        let versions_dir = temp.path().join("versions/deno");
        let version_dir = versions_dir.join("2.9.6");
        fs::create_dir_all(version_dir.join("bin")).unwrap();

        let manager = DenoManager::with_paths(versions_dir);
        let error = manager
            .use_version("2.9.6")
            .expect_err("missing binary must fail activation");

        assert!(
            error
                .to_string()
                .contains("Missing required runtime binary"),
            "activation must name the missing binary, got: {error:#}"
        );
        assert!(manager.current_version().is_none());
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn downloaded_publication_preserves_prior_authority_and_rejects_changed_reviewed_content()
    {
        use super::super::test_archive::{PublicationFixture, mutation_security};

        let fixture = PublicationFixture::new("deno", "bin/deno");
        let mut manager = DenoManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            versions_dir: fixture.versions.clone(),
            client: download_client().clone(),
        };
        let url = "https://github.com/denoland/deno/releases/download/v2.3.4/deno.zip";
        assert!(
            manager
                .publish_download(&fixture.archive, url, "2.3.4")
                .await
                .is_err()
        );
        fixture.assert_previous();
        fixture.write(b"not an archive");
        assert!(
            manager
                .publish_download(&fixture.archive, url, "2.3.4")
                .await
                .is_err()
        );
        fixture.assert_previous();
        let bytes = {
            use std::io::Write as _;
            let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            zip.start_file(
                "deno",
                zip::write::SimpleFileOptions::default().unix_permissions(0o755),
            )
            .expect("flat Deno launcher");
            zip.write_all(b"fixture launcher")
                .expect("controlled Deno payload");
            zip.finish()
                .expect("finish controlled Deno ZIP")
                .into_inner()
        };
        fixture.write(&bytes);
        manager.security = mutation_security(&fixture.versions);
        let error = manager
            .publish_download(&fixture.archive, url, "2.3.4")
            .await
            .expect_err("changed reviewed payload must not publish");
        assert!(
            format!("{error:#}").contains("Runtime content changed after advisory review"),
            "{error:#}"
        );
        assert!(!fixture.versions.join("2.3.4").exists());
        fixture.assert_previous();
        manager.security = super::super::security::RuntimeSecurity::fixture();
        manager
            .publish_download(&fixture.archive, url, "2.3.4")
            .await
            .expect("publish complete reviewed publisher tree");
        fixture.assert_previous();
        manager
            .use_version("2.3.4")
            .expect("activate admitted publisher tree");
        assert_eq!(
            fs::read(fixture.versions.join("current/bin/deno"))
                .expect("selected reviewed launcher"),
            b"fixture launcher"
        );
        fs::remove_file(fixture.versions.join("current"))
            .expect("restore controlled prior selection");
        std::os::unix::fs::symlink("1.0.0", fixture.versions.join("current"))
            .expect("restore prior selection");
        fixture.corrupt_identity("2.3.4");
        let lease = super::super::common::try_lock_runtime_use(&fixture.versions)
            .expect("hold the selected runtime in use");
        let busy = manager
            .install("2.3.4")
            .await
            .expect_err("active use must block review");
        assert!(busy.to_string().contains("active use"), "{busy:#}");
        fixture.assert_previous();
        drop(lease);
        let error = manager
            .install("2.3.4")
            .await
            .expect_err("reject invalid installed identity");
        assert!(
            format!("{error:#}").contains("Invalid runtime publisher identity"),
            "{error:#}"
        );
        fixture.assert_previous();
    }

    #[tokio::test]
    async fn list_available_fetches_and_parses_deno_releases() {
        let payload = br#"[{"tag_name":"v2.3.4","prerelease":false}]"#.to_vec();
        let fixture = super::super::test_https::HttpsFixture::new(
            "api.github.com",
            vec![(
                "/repos/denoland/deno/releases?per_page=30&page=1".to_owned(),
                payload,
            )],
        )
        .await
        .expect("https fixture");
        let dir = tempfile::tempdir().expect("temp dir");
        let manager = DenoManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: dir.path().to_path_buf(),
            client: fixture.client(true).expect("fixture client"),
        };
        let versions = manager
            .list_available()
            .await
            .expect("list available deno versions");
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version, "2.3.4");
        assert_eq!(fixture.finish().await.expect("requests settled").len(), 1);
    }

    #[tokio::test]
    async fn resolve_alias_maps_latest_and_passes_through_concrete_versions() -> Result<()> {
        let payload = br#"[{"tag_name":"v2.4.0-rc.1","prerelease":true},{"tag_name":"v2.3.4","prerelease":false}]"#.to_vec();
        let fixture = super::super::test_https::HttpsFixture::new(
            "api.github.com",
            vec![(
                "/repos/denoland/deno/releases?per_page=30&page=1".to_owned(),
                payload,
            )],
        )
        .await?;
        let dir = tempfile::tempdir()?;
        let manager = DenoManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: dir.path().to_path_buf(),
            client: fixture.client(true)?,
        };
        assert_eq!(manager.resolve_alias("v2.3.4").await?, "2.3.4");
        assert_eq!(manager.resolve_alias("latest").await?, "2.3.4");
        assert_eq!(fixture.finish().await?.len(), 1);
        Ok(())
    }
}
