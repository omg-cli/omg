//! Installs .NET SDKs using Microsoft's release index and SHA-512 checksums.

use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::common::{
    activate_version_with_lease, begin_download, begin_staged_install, complete_staged_install,
    download_with_progress_sha512, make_staged_executable, normalize_version, parse_sha512_digest,
    print_already_installed, print_installed, print_using, remove_file_best_effort,
};
use crate::core::http::BoundedResponseExt;
use crate::{cli::style, core::http::download_client};

const DOTNET_RELEASE_INDEX_URL: &str =
    "https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json";

/// Support phases OMG installs from; `eol` channels are never listed.
const SUPPORTED_PHASES: &[&str] = &["active", "maintenance", "preview", "rc", "go-live"];

/// .NET SDK version info.
pub(crate) type DotnetVersion = super::common::ReleaseVersion;

pub(crate) struct DotnetManager {
    security: super::security::RuntimeSecurity,
    versions_dir: PathBuf,
    client: reqwest::Client,
    #[cfg(test)]
    use_custom_client: bool,
}

impl DotnetManager {
    pub fn new() -> Self {
        Self {
            security: super::security::RuntimeSecurity::default(),
            versions_dir: super::DATA_DIR.join("versions/dotnet"),
            client: download_client().clone(),
            #[cfg(test)]
            use_custom_client: false,
        }
    }

    async fn parse_metadata_response(
        response: reqwest::Response,
        source: &str,
    ) -> Result<serde_json::Value> {
        response
            .error_for_status()
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!(".NET release-metadata request failed: {source}"))?
            .bounded_json()
            .await
            .with_context(|| format!("Failed to parse .NET release metadata from {source}"))
    }

    /// Fetch a release-metadata JSON document.
    async fn fetch_metadata(&self, url: &str) -> Result<serde_json::Value> {
        let source = crate::core::http::redact_url(url);
        #[cfg(test)]
        if self.use_custom_client {
            let response = self
                .client
                .get(url)
                .header(reqwest::header::USER_AGENT, "omg-package-manager")
                .timeout(std::time::Duration::from_secs(30))
                .send()
                .await
                .map_err(reqwest::Error::without_url)
                .with_context(|| format!("Failed to fetch .NET release metadata from {source}"))?;
            return Self::parse_metadata_response(response, &source).await;
        }
        let response = crate::core::http::fetch_public_download_with_timeout(
            url,
            "omg-package-manager",
            Some(std::time::Duration::from_secs(30)),
        )
        .await
        .with_context(|| format!("Failed to fetch .NET release metadata from {source}"))?;
        Self::parse_metadata_response(response, &source).await
    }

    /// Fetch all supported channel documents matching an optional version/prefix filter.
    async fn fetch_supported_channels(
        &self,
        filter: Option<&str>,
    ) -> Result<Vec<(bool, serde_json::Value)>> {
        let index = self.fetch_metadata(DOTNET_RELEASE_INDEX_URL).await?;
        let Some(channels) = index
            .get("releases-index")
            .and_then(serde_json::Value::as_array)
        else {
            anyhow::bail!("Unexpected .NET release index shape from {DOTNET_RELEASE_INDEX_URL}");
        };
        let mut docs = Vec::new();
        for channel in channels {
            let phase = channel
                .get("support-phase")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if !SUPPORTED_PHASES.contains(&phase) {
                continue;
            }
            if let Some(request) = filter
                && !channel_matches_request(channel, request)
            {
                continue;
            }
            let Some(channel_url) = channel
                .get("releases.json")
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            let channel_url = validate_dotnet_url(channel_url, "channel metadata")?;
            let prerelease = matches!(phase, "preview" | "rc" | "go-live");
            let releases = self.fetch_metadata(&channel_url).await?;
            docs.push((prerelease, releases));
        }
        Ok(docs)
    }

    /// List available SDK versions across supported channels (newest first).
    pub async fn list_available(&self) -> Result<Vec<DotnetVersion>> {
        let channels = self.fetch_supported_channels(None).await?;
        Ok(collect_channel_versions(&channels))
    }

    pub async fn install(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        // Fetch matching channels at most once per install: alias and partial
        // requests retain the fetched channel documents for artifact lookup.
        let (version, cached_channels) =
            if version == "latest" || super::common::is_partial_version(&version) {
                let filter = (version != "latest").then_some(version.as_str());
                let channels = self.fetch_supported_channels(filter).await?;
                let stable: Vec<String> = collect_channel_versions(&channels)
                    .into_iter()
                    .filter(|sdk| !sdk.prerelease)
                    .map(|sdk| sdk.version)
                    .collect();
                let resolved = if version == "latest" {
                    stable
                        .into_iter()
                        .next()
                        .context("No .NET SDK versions found upstream")?
                } else {
                    super::resolve_version_request(&stable, &version)
                };
                (resolved, Some(channels))
            } else {
                (version, None)
            };
        crate::core::security::validate_runtime_version(&version)?;
        let version_dir = self.versions_dir.join(&version);

        if super::common::is_valid_version_dir(&version_dir) {
            print_already_installed(".NET", &version);
            return self.use_version(&version);
        }

        println!(
            "{} Installing .NET SDK {}...\n",
            style::runtime("OMG"),
            style::caution(&version)
        );

        let (url, checksum, components) = self.sdk_artifact(&version, cached_channels).await?;
        let filename = url
            .rsplit('/')
            .next()
            .filter(|name| !name.is_empty())
            .with_context(|| format!(".NET SDK URL has no filename: {url}"))?;
        super::common::validate_download_filename(filename)?;

        println!("{} Downloading {filename}...", style::informative("→"));
        let downloads = begin_download(&self.versions_dir)?;
        let download_path = downloads.path().join(filename);
        download_with_progress_sha512(&self.client, &url, &download_path, &checksum).await?;

        println!("{} Extracting (pure Rust)...", style::informative("→"));
        let publisher = super::security::record_download(
            "dotnet",
            &version,
            &version_dir,
            &download_path,
            &url,
        )?;
        super::security::record_exact_release(&version_dir, &version, &version, components)?;
        let staging = begin_staged_install(&self.versions_dir)?;
        // SDK tarballs extract flat (no top-level directory).
        let staging = super::common::extract_tar_gz_staged(&download_path, staging, 0).await?;
        let binary = staging.path().join("dotnet");
        require_staged_dotnet(&binary)?;
        make_staged_executable(&binary)?;
        let _admission =
            self.security
                .prepare_staged("dotnet", &version, staging.path(), &version_dir)?;
        complete_staged_install(&staging, &version_dir, &version)?;
        publisher.commit();

        remove_file_best_effort(&download_path, "runtime archive");

        print_installed(".NET", &version);
        self.use_version(&version)?;

        Ok(())
    }

    /// Locate the SDK tarball URL and validated SHA-512 for one version.
    async fn sdk_artifact(
        &self,
        version: &str,
        cached_channels: Option<Vec<(bool, serde_json::Value)>>,
    ) -> Result<(String, String, BTreeMap<String, String>)> {
        let rid = dotnet_rid()?;
        let channels = match cached_channels {
            Some(channels) => channels,
            None => self.fetch_supported_channels(Some(version)).await?,
        };
        for (_, releases) in &channels {
            if let Some((release, url, checksum)) = sdk_download(releases, version, rid)? {
                let mut components = BTreeMap::from([("sdk".to_owned(), version.to_owned())]);
                // The release also lists Windows Desktop, which is absent
                // from the Linux and macOS tarballs selected by dotnet_rid.
                for (key, component) in
                    [("runtime", "runtime"), ("aspnetcore", "aspnetcore-runtime")]
                {
                    if let Some(value) = release
                        .get(key)
                        .and_then(|value| value.get("version"))
                        .and_then(serde_json::Value::as_str)
                    {
                        components.insert(component.to_owned(), value.to_owned());
                    }
                }
                return Ok((url, checksum, components));
            }
        }
        anyhow::bail!(
            ".NET SDK {version} not found in supported channels. Check available versions with: omg list dotnet --available"
        )
    }

    /// Switch to a specific version
    pub fn use_version(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        crate::core::security::validate_runtime_version(&version)?;
        let lease = super::common::try_lock_runtime_file(&self.versions_dir, ".mutation.lock")?;
        super::common::require_regular_file(&self.versions_dir.join(&version).join("dotnet"))?;
        let admission = self.security.installed(
            "dotnet",
            &self.versions_dir.join(&version),
            super::security::ReviewMode::FreshAttended,
        )?;
        admission.verify(&self.versions_dir.join(&version))?;
        activate_version_with_lease(&self.versions_dir, &version, Path::new("dotnet"), &lease)?;
        print_using(".NET", &version, &self.versions_dir.join("current"));
        Ok(())
    }

    /// Remove an installed version. Refuses the active version.
    pub fn uninstall(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        super::common::uninstall_version(&self.versions_dir, &version)
    }
}

super::common::impl_runtime_common!(DotnetManager);

/// Pin .NET metadata and SDK archive URLs to the official Microsoft build host
/// (`https://builds.dotnet.microsoft.com/dotnet/...`) with no port, credentials,
/// query string, or fragment.
fn validate_dotnet_url(raw_url: &str, kind: &str) -> Result<String> {
    let url = reqwest::Url::parse(raw_url).with_context(|| format!("Invalid .NET {kind} URL"))?;
    anyhow::ensure!(
        url.scheme() == "https"
            && url.host_str() == Some("builds.dotnet.microsoft.com")
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.path().starts_with("/dotnet/"),
        ".NET {kind} URL must be under https://builds.dotnet.microsoft.com/dotnet/"
    );
    Ok(url.into())
}

/// Filter `releases-index.json` channels by `channel-version` prefix so exact
/// or partial requests skip unrelated channels without fetching their `releases.json`.
fn channel_matches_request(channel: &serde_json::Value, request: &str) -> bool {
    let Some(channel_version) = channel
        .get("channel-version")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
    else {
        return true;
    };
    if let Some((req_major, rest)) = request.split_once('.') {
        let req_minor = rest.split('.').next().unwrap_or(rest);
        channel_version == format!("{req_major}.{req_minor}")
    } else {
        channel_version
            .split('.')
            .next()
            .is_some_and(|ch_major| ch_major == request)
    }
}

fn collect_channel_versions(channels: &[(bool, serde_json::Value)]) -> Vec<DotnetVersion> {
    let mut versions: Vec<DotnetVersion> = channels
        .iter()
        .flat_map(|(prerelease, releases)| parse_channel_sdks(releases, *prerelease))
        .collect();
    super::common::sort_versions_desc_by(&mut versions, |v| v.version.as_str());
    versions.dedup_by(|a, b| a.version == b.version);
    versions
}

/// Host runtime identifier as named by the .NET release metadata.
fn dotnet_rid() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("linux-x64"),
        ("linux", "aarch64") => Ok("linux-arm64"),
        ("macos", "x86_64") => Ok("osx-x64"),
        ("macos", "aarch64") => Ok("osx-arm64"),
        (os, arch) => anyhow::bail!("Unsupported operating system for .NET: {os}/{arch}"),
    }
}

fn channel_sdks(
    channel: &serde_json::Value,
) -> impl Iterator<Item = (&serde_json::Value, &serde_json::Value)> {
    channel
        .get("releases")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(|release| {
            release
                .get("sdk")
                .into_iter()
                .chain(
                    release
                        .get("sdks")
                        .and_then(serde_json::Value::as_array)
                        .into_iter()
                        .flatten(),
                )
                .map(move |sdk| (release, sdk))
        })
}

/// Collect every SDK feature band from one channel document.
fn parse_channel_sdks(channel: &serde_json::Value, prerelease: bool) -> Vec<DotnetVersion> {
    let mut versions: Vec<_> = channel_sdks(channel)
        .filter_map(|(_, sdk)| {
            sdk.get("version")
                .and_then(serde_json::Value::as_str)
                .filter(|version| !version.is_empty())
                .map(|version| DotnetVersion {
                    version: version.to_owned(),
                    prerelease: prerelease || version.contains('-'),
                })
        })
        .collect();
    super::common::sort_versions_desc_by(&mut versions, |v| v.version.as_str());
    versions.dedup_by(|a, b| a.version == b.version);
    versions
}

fn sdk_download<'a>(
    channel: &'a serde_json::Value,
    version: &str,
    rid: &str,
) -> Result<Option<(&'a serde_json::Value, String, String)>> {
    for (release, sdk) in channel_sdks(channel) {
        if sdk.get("version").and_then(serde_json::Value::as_str) != Some(version) {
            continue;
        }
        let Some(files) = sdk.get("files").and_then(serde_json::Value::as_array) else {
            continue;
        };
        if let Some((url, checksum)) = select_sdk_file(files, rid)? {
            return Ok(Some((release, url, checksum)));
        }
    }
    Ok(None)
}

/// Pick the SDK tarball for this host: exact RID match, preferring the
/// `dotnet-sdk-` payload over adjacent files (symbols, installers).
/// Fails closed if the matching file carries an invalid URL or SHA-512 digest.
fn select_sdk_file(files: &[serde_json::Value], rid: &str) -> Result<Option<(String, String)>> {
    let Some(file) = files.iter().find(|file| {
        file.get("rid").and_then(serde_json::Value::as_str) == Some(rid)
            && file
                .get("name")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|name| name.starts_with("dotnet-sdk-") && name.ends_with(".tar.gz"))
    }) else {
        return Ok(None);
    };
    let raw_url = file
        .get("url")
        .and_then(serde_json::Value::as_str)
        .context(".NET SDK file entry is missing `url`")?;
    let url = validate_dotnet_url(raw_url, "SDK archive")?;
    let hash = file
        .get("hash")
        .and_then(serde_json::Value::as_str)
        .context(".NET SDK file entry is missing `hash`")?;
    let checksum = parse_sha512_digest(hash, ".NET release metadata")?;
    Ok(Some((url, checksum)))
}

/// The extracted tree must expose the `dotnet` host binary at its root as a
/// regular file (never a symlink).
fn require_staged_dotnet(binary: &Path) -> Result<()> {
    super::common::require_regular_file(binary)
        .context("Installed .NET SDK archive but found no `dotnet` binary inside")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires the isolated fixed-public TLS native fixture"]
    async fn native_public_install_preserves_authenticated_download_boundary() -> Result<()> {
        use super::super::security::{
            ReviewMode, RuntimeEvidenceSource, RuntimeQuery, RuntimeSecurity, admit_installed,
            fixture_runtime_report,
        };
        use super::super::test_archive::{PublicationFixture, tar_gz_entries};
        use sha2::{Digest as _, Sha512};

        const HOST: &str = "builds.dotnet.microsoft.com";
        const INDEX: &str = "/dotnet/release-metadata/releases-index.json";
        const CHANNEL: &str = "/dotnet/release-metadata/9.0/releases.json";
        const AFFECTED_SDK: &str = "9.0.315";
        const CVE: &str = "CVE-2099-9000";
        const ADVISORY: &str = "https://www.cve.org/CVERecord?id=CVE-2099-9000";
        struct Advisories;
        impl RuntimeEvidenceSource for Advisories {
            fn read(&self, query: &RuntimeQuery) -> Result<Vec<u8>> {
                let mut report: serde_json::Value =
                    serde_json::from_slice(&fixture_runtime_report(query)?)?;
                if query.version == AFFECTED_SDK {
                    report["findings"] = json!([{
                        "id": CVE, "summary": "Controlled .NET advisory",
                        "applicability": "applicable", "severity": "high", "urls": [ADVISORY]
                    }]);
                }
                Ok(serde_json::to_vec(&report)?)
            }
        }
        let entries: &[(&str, &[u8])] = &[
            ("dotnet", b"fixture .NET launcher"),
            ("sdk/payload", b"fixture SDK"),
        ];
        let archive = tar_gz_entries(".", entries)?;
        let artifact_path = |version| format!("/dotnet/Sdk/{version}/dotnet-sdk.tar.gz");
        let rid = dotnet_rid()?;
        let sdk = |version, digest| {
            json!({
                "version": version,
                "files": [{
                    "name": format!("dotnet-sdk-{rid}.tar.gz"),
                    "rid": rid,
                    "url": format!("https://{HOST}{}", artifact_path(version)),
                    "hash": digest,
                }]
            })
        };
        let index = serde_json::to_vec(&json!({
            "releases-index": [{
                "support-phase": "active",
                "releases.json": format!("https://{HOST}{CHANNEL}"),
            }]
        }))?;
        let installed_sdk = "9.0.317";
        let rejected_sdk = "9.0.316";
        let channel = serde_json::to_vec(&json!({
            "channel-version": "9.0",
            "releases": [
                {
                    "sdk": {"version": "9.0.318"},
                    "sdks": [sdk(installed_sdk, hex::encode(Sha512::digest(&archive)))],
                    "runtime": {"version": "9.0.19"},
                    "aspnetcore": {"version": "9.0.18"},
                },
                {
                    "sdk": sdk(rejected_sdk, hex::encode(Sha512::digest(b"different bytes"))),
                    "runtime": {"version": "9.0.17"},
                },
                {
                    "sdk": sdk(AFFECTED_SDK, hex::encode(Sha512::digest(&archive))),
                    "runtime": {"version": "9.0.16"},
                },
            ]
        }))?;
        super::super::test_https::fixed_public_routes(&[
            (HOST, INDEX, &index),
            (HOST, CHANNEL, &channel),
            (HOST, &artifact_path(installed_sdk), &archive),
            (HOST, INDEX, &index),
            (HOST, CHANNEL, &channel),
            (HOST, &artifact_path(rejected_sdk), &archive),
            (HOST, INDEX, &index),
            (HOST, CHANNEL, &channel),
            (HOST, &artifact_path(AFFECTED_SDK), &archive),
            (HOST, INDEX, &index),
            (HOST, CHANNEL, &channel),
            (HOST, &artifact_path(AFFECTED_SDK), &archive),
        ]);

        let fixture = PublicationFixture::new("dotnet", "dotnet");
        let manager = DotnetManager {
            security: RuntimeSecurity::with_source(std::sync::Arc::new(Advisories)),
            versions_dir: fixture.versions.clone(),
            client: download_client().clone(),
            use_custom_client: false,
        };
        manager.install(installed_sdk).await?;
        let installed = fixture.versions.join(installed_sdk);
        assert_eq!(
            fs::read(fixture.versions.join("current/dotnet"))?,
            b"fixture .NET launcher"
        );
        assert_eq!(fs::read(installed.join("sdk/payload"))?, b"fixture SDK");

        let error = manager
            .install(rejected_sdk)
            .await
            .expect_err("a checksum mismatch must refuse publication");
        assert!(
            format!("{error:#}").contains("Checksum mismatch"),
            "{error:#}"
        );
        assert!(!fixture.versions.join(rejected_sdk).exists());
        let publisher_state = || -> std::io::Result<BTreeMap<_, _>> {
            fs::read_dir(fixture.versions.join(".security"))?
                .map(|entry| {
                    let entry = entry?;
                    Ok((entry.file_name(), fs::read(entry.path())?))
                })
                .collect()
        };
        let previous_state = publisher_state()?;
        let lease_name = format!(".admission-{AFFECTED_SDK}.lock");
        let lease = super::super::common::try_lock_runtime_file(&fixture.versions, &lease_name)?;
        let error = manager
            .install(AFFECTED_SDK)
            .await
            .expect_err("a competing publication must refuse the authenticated download");
        assert!(
            format!("{error:#}").contains("Another runtime mutation or active use conflicts"),
            "{error:#}"
        );
        assert!(!fixture.versions.join(AFFECTED_SDK).exists());
        assert_eq!(publisher_state()?, previous_state);
        assert_eq!(fs::read_link(fixture.versions.join("current"))?, installed);
        drop(lease);
        let error = manager
            .install(AFFECTED_SDK)
            .await
            .expect_err("unattended install must refuse the reported CVE");
        let warning = format!("{error:#}");
        assert!(
            warning.contains(CVE) && warning.contains(ADVISORY),
            "{warning}"
        );
        assert!(
            warning.contains("requires an attended controlling terminal"),
            "{warning}"
        );
        assert!(!fixture.versions.join(AFFECTED_SDK).exists());
        assert_eq!(publisher_state()?, previous_state);
        assert_eq!(fs::read_link(fixture.versions.join("current"))?, installed);
        let admission = admit_installed("dotnet", &installed, ReviewMode::CachedOnly)?;
        admission.verify(&installed)?;
        let identity: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture.identity_path(installed_sdk))?)?;
        assert_eq!(
            identity["components"],
            json!({
                "sdk": installed_sdk, "runtime": "9.0.19", "aspnetcore-runtime": "9.0.18"
            })
        );
        Ok(())
    }

    #[tokio::test]
    async fn release_metadata_refuses_private_target_before_connecting() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind metadata connection observer");
        let url = format!("https://{}/releases.json", listener.local_addr().unwrap());
        let manager = DotnetManager::new();
        let (result, connection) = tokio::join!(manager.fetch_metadata(&url), async {
            tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept())
                .await
                .map(|connection| connection.map(|(stream, _)| drop(stream)))
        });
        let error = result.expect_err("private release metadata must be refused");
        assert!(
            connection.is_err(),
            "metadata-selected private address received a connection"
        );
        assert!(format!("{error:#}").contains("private or local address"));
    }
    use serde_json::json;

    fn fixture_channel() -> serde_json::Value {
        json!({
            "releases": [
                {"release-version": "9.0.19", "sdk": {
                    "version": "9.0.317",
                    "files": [
                        {"name": "dotnet-sdk-linux-x64.tar.gz", "rid": "linux-x64",
                         "url": "https://builds.dotnet.microsoft.com/dotnet/Sdk/9.0.317/dotnet-sdk-9.0.317-linux-x64.tar.gz",
                         "hash": "ab".repeat(64)},
                        {"name": "dotnet-sdk-osx-arm64.tar.gz", "rid": "osx-arm64",
                         "url": "https://builds.dotnet.microsoft.com/dotnet/Sdk/9.0.317/dotnet-sdk-9.0.317-osx-arm64.tar.gz",
                         "hash": "cd".repeat(64)},
                    ],
                }},
                {"release-version": "9.0.18", "sdk": {"version": "9.0.316", "files": []}},
            ],
        })
    }

    #[test]
    fn channel_sdks_parse_newest_first_without_prerelease_flag() {
        let versions = parse_channel_sdks(&fixture_channel(), false);
        let names: Vec<&str> = versions
            .iter()
            .map(|version| version.version.as_str())
            .collect();
        assert_eq!(names, vec!["9.0.317", "9.0.316"]);
        assert!(versions.iter().all(|version| !version.prerelease));
    }

    #[test]
    fn active_channel_keeps_preview_sdks_out_of_latest() {
        let channel = json!({"releases": [{"sdks": [
            {"version": "9.0.400-preview.1"}, {"version": "9.0.317"}
        ]}]});
        let versions = parse_channel_sdks(&channel, false);
        assert!(versions[0].prerelease);
        assert!(!versions[1].prerelease);
    }

    #[test]
    fn sdk_summary_does_not_hide_full_feature_band_files() {
        let mut channel = fixture_channel();
        let release = &mut channel["releases"][0];
        release["sdks"] = json!([release["sdk"].clone()]);
        release["sdk"] = json!({"version": "9.0.317"});
        let (release, url, _) = sdk_download(&channel, "9.0.317", "linux-x64")
            .unwrap()
            .unwrap();
        assert_eq!(release["release-version"], "9.0.19");
        assert_eq!(
            url,
            "https://builds.dotnet.microsoft.com/dotnet/Sdk/9.0.317/dotnet-sdk-9.0.317-linux-x64.tar.gz"
        );
    }

    #[test]
    fn channel_sdks_flag_preview_releases() {
        let versions = parse_channel_sdks(&fixture_channel(), true);
        let actual: Vec<_> = versions
            .iter()
            .map(|version| (version.version.as_str(), version.prerelease))
            .collect();
        assert_eq!(actual, vec![("9.0.317", true), ("9.0.316", true)]);
    }

    #[test]
    fn sdk_file_selection_prefers_host_rid_and_sdk_payload() {
        let files = fixture_channel()["releases"][0]["sdk"]["files"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let (url, checksum) = select_sdk_file(&files, "linux-x64")
            .expect("valid metadata")
            .expect("linux SDK must be selectable");
        assert!(
            url.ends_with("dotnet-sdk-9.0.317-linux-x64.tar.gz"),
            "{url}"
        );
        assert_eq!(checksum.len(), 128);
        assert!(select_sdk_file(&files, "linux-arm64").unwrap().is_none());
    }

    #[test]
    fn sdk_file_selection_skips_macos_installer() {
        let files = vec![
            serde_json::json!({"rid":"osx-arm64", "name":"dotnet-sdk-osx-arm64.pkg", "url":"https://builds.dotnet.microsoft.com/dotnet/Sdk/9.0/sdk.pkg", "hash":"a".repeat(128)}),
            serde_json::json!({"rid":"osx-arm64", "name":"dotnet-sdk-osx-arm64.tar.gz", "url":"https://builds.dotnet.microsoft.com/dotnet/Sdk/9.0/sdk.tar.gz", "hash":"b".repeat(128)}),
        ];
        assert_eq!(
            select_sdk_file(&files, "osx-arm64")
                .expect("valid metadata")
                .expect("tarball")
                .0,
            "https://builds.dotnet.microsoft.com/dotnet/Sdk/9.0/sdk.tar.gz"
        );
    }

    #[test]
    fn secondary_sdk_feature_bands_are_listed_and_resolvable() {
        let channel = serde_json::json!({"releases":[{
            "sdk":{"version":"9.0.317"},
            "sdks":[{"version":"9.0.317"},{"version":"9.0.120","files":[]}],
            "runtime":{"version":"9.0.19"}
        }]});
        let versions = parse_channel_sdks(&channel, false);
        assert_eq!(
            versions
                .iter()
                .map(|sdk| sdk.version.as_str())
                .collect::<Vec<_>>(),
            vec!["9.0.317", "9.0.120"]
        );
        let (release, _) = channel_sdks(&channel)
            .find(|(_, sdk)| sdk["version"] == "9.0.120")
            .expect("secondary feature band retains its enclosing release");
        assert_eq!(release["runtime"]["version"], "9.0.19");
    }

    #[test]
    fn sdk_file_selection_rejects_bad_hashes_and_unpinned_urls() {
        let bad_hash = vec![json!({
            "name": "dotnet-sdk-linux-x64.tar.gz",
            "rid": "linux-x64",
            "url": "https://builds.dotnet.microsoft.com/dotnet/Sdk/9.0/dotnet.tar.gz",
            "hash": "not-a-hash",
        })];
        assert!(select_sdk_file(&bad_hash, "linux-x64").is_err());

        for bad_url in [
            "https://example.com/dotnet/Sdk/9.0/dotnet.tar.gz",
            "http://builds.dotnet.microsoft.com/dotnet/Sdk/9.0/dotnet.tar.gz",
            "https://builds.dotnet.microsoft.com:444/dotnet/Sdk/9.0/dotnet.tar.gz",
            "https://user@builds.dotnet.microsoft.com/dotnet/Sdk/9.0/dotnet.tar.gz",
            "https://builds.dotnet.microsoft.com/dotnet/Sdk/9.0/dotnet.tar.gz?sig=1",
            "https://builds.dotnet.microsoft.com/dotnet/Sdk/9.0/dotnet.tar.gz#frag",
            "https://builds.dotnet.microsoft.com/other/dotnet.tar.gz",
        ] {
            let files = vec![json!({
                "name": "dotnet-sdk-linux-x64.tar.gz",
                "rid": "linux-x64",
                "url": bad_url,
                "hash": "a".repeat(128),
            })];
            assert!(select_sdk_file(&files, "linux-x64").is_err(), "{bad_url}");
        }
    }

    #[test]
    fn channel_prefix_filter_skips_unrelated_channels() {
        let ch9 = json!({"channel-version": "9.0"});
        let ch8 = json!({"channel-version": "8.0"});
        let unknown = json!({"support-phase": "active"});
        assert!(channel_matches_request(&ch9, "9.0.317"));
        assert!(channel_matches_request(&ch9, "9.0"));
        assert!(channel_matches_request(&ch9, "9"));
        assert!(!channel_matches_request(&ch8, "9.0.317"));
        assert!(!channel_matches_request(&ch8, "9"));
        assert!(channel_matches_request(&unknown, "9.0.317"));
    }

    #[cfg(unix)]
    #[test]
    fn invalid_installed_publisher_receipt_preserves_selected_sdk() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let versions_dir = fixture.path().join("dotnet");
        let previous = versions_dir.join("9.0.316");
        let candidate = versions_dir.join("9.0.317");
        fs::create_dir_all(&previous)?;
        fs::create_dir_all(&candidate)?;
        fs::write(previous.join("dotnet"), b"previous SDK fixture")?;
        fs::write(candidate.join("dotnet"), b"candidate SDK fixture")?;
        let current = versions_dir.join("current");
        std::os::unix::fs::symlink(&previous, &current)?;

        crate::runtimes::security::fixture_install_identity("dotnet", &candidate)?;
        let mut receipts = fs::read_dir(versions_dir.join(".security"))?;
        let receipt = receipts.next().context("candidate publisher receipt")??;
        let receipt_name = receipt.file_name();
        assert!(receipt_name.to_string_lossy().ends_with(".identity.json"));
        assert!(receipts.next().is_none());
        fs::write(receipt.path(), b"{}")?;

        let manager = DotnetManager {
            versions_dir,
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            client: download_client().clone(),
            use_custom_client: false,
        };
        let error = manager
            .use_version("9.0.317")
            .expect_err("invalid publisher receipt must refuse activation");
        assert!(format!("{error:#}").contains("Invalid runtime publisher identity"));
        assert_eq!(fs::read_link(current)?, previous);
        Ok(())
    }

    #[test]
    fn dotnet_rid_names_the_host_platform() {
        #[cfg(all(
            any(target_os = "linux", target_os = "macos"),
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            let expected = "linux-x64";
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            let expected = "linux-arm64";
            #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
            let expected = "osx-x64";
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            let expected = "osx-arm64";

            let rid = dotnet_rid().expect("host platform should be supported");
            assert_eq!(
                rid, expected,
                ".NET SDK RID must match host operating system and architecture"
            );
        }
        #[cfg(not(all(
            any(target_os = "linux", target_os = "macos"),
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            let _ = dotnet_rid().expect("host platform should be supported");
            panic!(
                "unexpected test host platform: {}/{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn require_staged_dotnet_rejects_symlinks_and_missing_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let real = dir.path().join("dotnet");
        assert!(require_staged_dotnet(&real).is_err());
        fs::write(&real, b"#!/bin/sh\n")?;
        require_staged_dotnet(&real)?;
        let link = dir.path().join("dotnet-link");
        std::os::unix::fs::symlink(&real, &link)?;
        assert!(require_staged_dotnet(&link).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn list_available_and_install_resolution_walk_supported_channels() -> Result<()> {
        let index = serde_json::to_vec(&serde_json::json!({
            "releases-index": [
                {"channel-version": "6.0", "support-phase": "eol", "releases.json": "https://builds.dotnet.microsoft.com/dotnet/release-metadata/6.0/releases.json"},
                {"channel-version": "9.0", "support-phase": "active"},
                {"channel-version": "9.0", "support-phase": "active", "releases.json": "https://builds.dotnet.microsoft.com/dotnet/release-metadata/9.0/releases.json"},
                {"channel-version": "8.0", "support-phase": "active", "releases.json": "https://builds.dotnet.microsoft.com/dotnet/release-metadata/8.0/releases.json"}
            ]
        }))?;
        let ch9 = serde_json::to_vec(&serde_json::json!({
            "releases": [{
                "sdk": {"version": "9.0.100", "files": [{"rid": "win-x64", "name": "dotnet-sdk-9.0.100-win-x64.zip"}]}
            }]
        }))?;
        let ch8 = serde_json::to_vec(&serde_json::json!({
            "releases": [{
                "sdk": {"version": "8.0.400", "files": []}
            }]
        }))?;
        let idx_path = "/dotnet/release-metadata/releases-index.json";
        let ch9_path = "/dotnet/release-metadata/9.0/releases.json";
        let ch8_path = "/dotnet/release-metadata/8.0/releases.json";
        let fixture = super::super::test_https::HttpsFixture::new(
            "builds.dotnet.microsoft.com",
            vec![
                // list_available
                (idx_path.into(), index.clone()),
                (ch9_path.into(), ch9.clone()),
                (ch8_path.into(), ch8.clone()),
                // install("latest")
                (idx_path.into(), index.clone()),
                (ch9_path.into(), ch9),
                (ch8_path.into(), ch8.clone()),
                // install("8")
                (idx_path.into(), index),
                (ch8_path.into(), ch8),
            ],
        )
        .await?;
        let versions = tempfile::tempdir()?;
        let manager = DotnetManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: versions.path().to_path_buf(),
            client: fixture.client(true)?,
            use_custom_client: true,
        };

        let listed = manager.list_available().await?;
        let names: Vec<&str> = listed.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(names, ["9.0.100", "8.0.400"]);

        let latest_err = manager
            .install("latest")
            .await
            .expect_err("missing host RID must fail after cached channel resolution");
        assert!(format!("{latest_err:#}").contains("9.0.100 not found in supported channels"));

        let partial_err = manager
            .install("8")
            .await
            .expect_err("partial channel with empty files must fail in sdk_artifact");
        assert!(format!("{partial_err:#}").contains("8.0.400 not found in supported channels"));

        assert_eq!(fixture.finish().await?.len(), 8);
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn fetch_metadata_and_exact_install_cover_transport_and_components() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let versions = tempfile::tempdir()?;
        let dead_client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(std::time::Duration::from_millis(50))
            .timeout(std::time::Duration::from_millis(100))
            .build()?;
        let with_test_client = DotnetManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: versions.path().to_path_buf(),
            client: dead_client,
            use_custom_client: true,
        };
        assert!(
            rt.block_on(with_test_client.fetch_metadata("http://127.0.0.1:1/releases.json"))
                .is_err()
        );
        let without_test_client = DotnetManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: versions.path().to_path_buf(),
            client: download_client().clone(),
            use_custom_client: false,
        };
        assert!(
            rt.block_on(without_test_client.fetch_metadata("http://127.0.0.1:1/releases.json"))
                .is_err()
        );

        // Cover `fetch_public_download_with_timeout` -> `parse_metadata_response` (L83)
        // via a local loopback HTTP server in test mode.
        let parsed = temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
            rt.block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let addr = listener.local_addr()?;
                let server = tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.expect("accept dotnet client");
                    let mut req = Vec::new();
                    while !req.ends_with(b"\r\n\r\n") {
                        req.push(stream.read_u8().await.expect("read byte"));
                    }
                    let body = br#"{"releases-index":[]}"#;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(head.as_bytes()).await.expect("write head");
                    stream.write_all(body).await.expect("write body");
                });
                let url = format!("http://{addr}/releases.json");
                let json = without_test_client.fetch_metadata(&url).await?;
                server.await.expect("dotnet metadata server");
                Ok::<_, anyhow::Error>(json)
            })
        })?;
        assert!(parsed["releases-index"].is_array());

        // Cover exact-version `install` (`(version, None)` -> `sdk_artifact` `None` ->
        // `runtime`/`aspnetcore` component extraction -> `begin_download` failing on
        // non-directory `versions_dir` with zero external download).
        let rid = dotnet_rid()?;
        let sha512 = "a".repeat(128);
        let idx_path = "/dotnet/release-metadata/releases-index.json";
        let ch9_path = "/dotnet/release-metadata/9.0/releases.json";
        let index = serde_json::to_vec(&serde_json::json!({
            "releases-index": [{
                "channel-version": "9.0",
                "support-phase": "active",
                "releases.json": format!("https://builds.dotnet.microsoft.com{ch9_path}"),
            }]
        }))?;
        let ch9 = serde_json::to_vec(&serde_json::json!({
            "releases": [{
                "sdk": {
                    "version": "9.0.100",
                    "files": [{
                        "name": "dotnet-sdk-9.0.100.tar.gz",
                        "rid": rid,
                        "url": "https://builds.dotnet.microsoft.com/dotnet/Sdk/9.0.100/dotnet-sdk-9.0.100.tar.gz",
                        "hash": sha512,
                    }],
                },
                "runtime": {"version": "9.0.19"},
                "aspnetcore": {"version": "9.0.18"},
                "windowsdesktop": {"version": "9.0.19"},
            }]
        }))?;
        rt.block_on(async {
            let fixture = super::super::test_https::HttpsFixture::new(
                "builds.dotnet.microsoft.com",
                vec![
                    (idx_path.into(), index.clone()),
                    (ch9_path.into(), ch9.clone()),
                    (idx_path.into(), index),
                    (ch9_path.into(), ch9),
                ],
            )
            .await?;
            let blocked_versions = versions.path().join("not-a-dir");
            fs::write(&blocked_versions, b"file")?;
            let mgr = DotnetManager {
                security: crate::runtimes::security::RuntimeSecurity::fixture(),
                versions_dir: blocked_versions,
                client: fixture.client(true)?,
                use_custom_client: true,
            };
            assert_eq!(mgr.current_version(), None);
            let (_, _, components) = mgr.sdk_artifact("9.0.100", None).await?;
            assert_eq!(
                components.get("runtime").map(String::as_str),
                Some("9.0.19")
            );
            assert_eq!(
                components.get("aspnetcore-runtime").map(String::as_str),
                Some("9.0.18")
            );
            assert!(!components.contains_key("windowsdesktop"));
            assert!(mgr.install("9.0.100").await.is_err());
            assert_eq!(fixture.finish().await?.len(), 4);
            Ok::<_, anyhow::Error>(())
        })?;
        Ok(())
    }
}
