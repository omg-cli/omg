//! Downloads and manages Bun versions from GitHub.

use crate::core::http::BoundedResponseExt;
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(test)]
use super::common::extract_zip;
use super::common::{
    GITHUB_USER_AGENT, GithubRelease, activate_version_with_lease, begin_download,
    begin_staged_install, complete_staged_install, download_with_progress, fetch_github_releases,
    normalize_version, parse_sha256_digest, print_already_installed, print_installed, print_using,
    resolve_partial_version, sort_versions_desc_by,
};
use crate::{cli::style, core::http::download_client};

const BUN_RELEASES_URL: &str = "https://github.com/oven-sh/bun/releases/download";
const BUN_API_URL: &str = "https://api.github.com/repos/oven-sh/bun/releases";

/// Bun version info
pub(crate) type BunVersion = super::common::ReleaseVersion;

use super::common::{
    pick_latest_stable_release as pick_latest_stable,
    stable_release_names as available_version_names,
};

pub(crate) struct BunManager {
    security: super::security::RuntimeSecurity,
    versions_dir: PathBuf,
    client: reqwest::Client,
}

impl BunManager {
    pub fn new() -> Self {
        Self {
            security: super::security::RuntimeSecurity::default(),
            versions_dir: super::DATA_DIR.join("versions/bun"),
            client: download_client().clone(),
        }
    }

    /// List available Bun versions from GitHub releases.
    /// Requests the GitHub REST API maximum (`per_page=100`) so frequent canary
    /// prereleases do not crowd out stable releases on the first page.
    pub async fn list_available(&self) -> Result<Vec<BunVersion>> {
        let releases = fetch_github_releases(&self.client, BUN_API_URL, 100, 1, |_| false)
            .await
            .context("Failed to fetch Bun releases from GitHub")?;

        Ok(parse_bun_versions(releases))
    }

    /// Resolve Bun alias (latest) to a concrete version
    pub async fn resolve_alias(&self, alias: &str) -> Result<String> {
        let alias = normalize_version(alias);
        if alias == "latest" {
            let versions = self.list_available().await?;
            pick_latest_stable(versions).context("No Bun versions found upstream")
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
            print_already_installed("Bun", &version);
            return self.use_version(&version);
        }

        println!(
            "{} Installing Bun {}...\n",
            style::runtime("OMG"),
            style::caution(&version)
        );

        let filename = format!("bun-{}.zip", bun_platform()?);
        let url = format!("{BUN_RELEASES_URL}/bun-v{version}/{filename}");
        let checksum = self.fetch_checksum(&version, &filename).await?;

        fs::create_dir_all(&self.versions_dir)?;

        println!(
            "{} Downloading Bun v{}...",
            style::informative("→"),
            version
        );
        let download = begin_download(&self.versions_dir)?;
        let download_path = download.path().join(&filename);
        download_with_progress(&self.client, &url, &download_path, &checksum).await?;

        println!("{} Extracting (pure Rust)...", style::informative("→"));
        self.publish_download(&download_path, &url, &version)
            .await?;

        print_installed("Bun", &version);
        self.use_version(&version)?;

        Ok(())
    }

    async fn publish_download(&self, download_path: &Path, url: &str, version: &str) -> Result<()> {
        let version_dir = self.versions_dir.join(version);
        let publisher =
            super::security::record_download("bun", version, &version_dir, download_path, url)?;
        let staging = begin_staged_install(&self.versions_dir)?;
        let staging = super::common::extract_zip_staged(download_path, staging, None, 1).await?;
        self.publish_install(&staging, version)?;
        publisher.commit();
        Ok(())
    }

    fn publish_install(&self, staging: &tempfile::TempDir, version: &str) -> Result<()> {
        require_bun_launcher(&staging.path().join("bun"))?;
        let _admission = self.security.prepare_staged(
            "bun",
            version,
            staging.path(),
            &self.versions_dir.join(version),
        )?;
        complete_staged_install(staging, &self.versions_dir.join(version), version)
    }

    /// Resolve a partial version request (`1`, `1.0`) to the newest matching
    /// stable Bun release before any download URL is built; the release-tag
    /// lookup is exact-string, so an unresolved partial would 404. Like
    /// `latest`, partial resolution never picks a prerelease. Exact and
    /// non-numeric requests pass through unchanged, preserving the
    /// already-installed fast path and the existing not-found UX.
    async fn resolve_requested_version(&self, version: &str) -> Result<String> {
        if !crate::runtimes::common::is_partial_version(version) {
            return Ok(version.to_owned());
        }
        let releases = fetch_github_releases(&self.client, BUN_API_URL, 100, 3, |_| false).await?;
        let available = parse_bun_versions(releases);
        resolve_partial_version(&available_version_names(&available), version)
            .with_context(|| format!("No matching stable Bun release found for {version}"))
    }

    async fn fetch_checksum(&self, version: &str, filename: &str) -> Result<String> {
        let release: GithubRelease = self
            .client
            .get(format!("{BUN_API_URL}/tags/bun-v{version}"))
            .header("User-Agent", GITHUB_USER_AGENT)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .context("Failed to fetch Bun release metadata")?
            .error_for_status()
            .context("Bun release metadata request failed")?
            .bounded_json()
            .await
            .context("Failed to parse Bun release metadata")?;

        Self::release_checksum(&release, version, filename)
    }

    fn release_checksum(release: &GithubRelease, version: &str, filename: &str) -> Result<String> {
        anyhow::ensure!(
            release.tag_name == format!("bun-v{version}"),
            "Bun release metadata does not match the requested version"
        );
        let asset = release
            .assets
            .iter()
            .find(|asset| asset.name == filename)
            .ok_or_else(|| anyhow::anyhow!("Bun release asset not found: {filename}"))?;
        let digest = asset.digest.as_deref().ok_or_else(|| {
            anyhow::anyhow!("Bun release asset has no SHA-256 digest: {filename}")
        })?;
        parse_sha256_digest(digest, "GitHub Bun release")
    }

    /// Switch to a specific version
    pub fn use_version(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        crate::core::security::validate_runtime_version(&version)?;
        let lease = super::common::try_lock_runtime_file(&self.versions_dir, ".mutation.lock")?;
        let version_dir = self.versions_dir.join(&version);
        require_bun_launcher(&version_dir.join("bun"))?;
        let admission = self.security.installed(
            "bun",
            &version_dir,
            super::security::ReviewMode::FreshAttended,
        )?;
        admission.verify(&version_dir)?;
        activate_version_with_lease(&self.versions_dir, &version, Path::new("bun"), &lease)?;
        print_using("Bun", &version, &self.versions_dir.join("current"));
        Ok(())
    }

    /// Remove an installed version. Refuses the active version.
    pub fn uninstall(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        super::common::uninstall_version(&self.versions_dir, &version)
    }
}

fn require_bun_launcher(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("Cannot inspect Bun launcher {}", path.display()))?;
    anyhow::ensure!(
        metadata.is_file() && metadata.len() > 0,
        "Bun launcher must be a nonempty regular file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        anyhow::ensure!(
            metadata.permissions().mode() & 0o111 != 0,
            "Bun launcher is not executable"
        );
    }
    Ok(())
}

crate::runtimes::common::impl_runtime_common!(BunManager);

/// Parse GitHub releases into deterministic newest-first Bun versions.
fn parse_bun_versions(releases: Vec<GithubRelease>) -> Vec<BunVersion> {
    let mut versions: Vec<BunVersion> = releases
        .into_iter()
        .filter_map(|r| {
            let version = r
                .tag_name
                .strip_prefix("bun-v")
                .or_else(|| r.tag_name.strip_prefix('v'))
                .unwrap_or(&r.tag_name);

            let parsed = semver::Version::parse(version).ok()?;
            Some(BunVersion {
                version: version.to_owned(),
                prerelease: r.prerelease || !parsed.pre.is_empty(),
            })
        })
        .collect();
    // The GitHub API orders rows by creation date, not by version; sort so
    // "latest" and listing output are deterministic.
    sort_versions_desc_by(&mut versions, |v| v.version.as_str());
    versions
}

fn bun_platform() -> Result<String> {
    let os = super::common::host_os_tag("Bun", "linux", "darwin")?;
    let arch = super::common::host_arch_tag("Bun", "x64", "aarch64")?;
    Ok(format!("{os}-{arch}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires isolated fixed-public TLS native fixture"]
    async fn native_public_install_preserves_authenticated_download_boundary() {
        use super::super::test_archive::{Launcher, PublicationFixture, zip};
        use sha2::{Digest as _, Sha256};

        let version = "1.4.0";
        let filename = format!(
            "bun-{}.zip",
            bun_platform().expect("supported native Bun host")
        );
        let archive = zip("runtime", "bun", Launcher::Regular).expect("owned Bun vendor ZIP");
        let metadata = serde_json::to_vec(&serde_json::json!({
            "tag_name": format!("bun-v{version}"), "prerelease": false,
            "assets": [{"name": filename, "digest": format!("sha256:{}", hex::encode(Sha256::digest(&archive)))}]
        })).expect("controlled Bun publisher metadata");
        let metadata_path = format!("/repos/oven-sh/bun/releases/tags/bun-v{version}");
        let archive_path = format!("/oven-sh/bun/releases/download/bun-v{version}/{filename}");
        super::super::test_https::fixed_public_routes(&[
            ("api.github.com", &metadata_path, &metadata),
            ("github.com", &archive_path, &archive),
        ]);

        let fixture = PublicationFixture::new("bun", "bun");
        let manager = BunManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            versions_dir: fixture.versions.clone(),
            client: download_client().clone(),
        };
        manager
            .install(version)
            .await
            .expect("public verified Bun installation");
        let installed = fixture.versions.join(version);
        assert!(super::super::common::is_valid_version_dir(&installed));
        assert_eq!(
            fs::read(installed.join("bun")).expect("complete Bun launcher"),
            b"fixture launcher"
        );
        assert_eq!(
            fs::canonicalize(fixture.versions.join("current")).unwrap(),
            fs::canonicalize(&installed).unwrap()
        );
        super::super::security::admit_installed(
            "bun",
            &installed,
            super::super::security::ReviewMode::CachedOnly,
        )
        .expect("exact public Bun admission")
        .verify(&installed)
        .expect("published Bun tree remains bound");
        assert_eq!(
            fs::read(fixture.versions.join("1.0.0/bun")).unwrap(),
            b"previous reviewed runtime"
        );
    }

    #[tokio::test]
    async fn incomplete_bun_archive_is_not_published_and_can_be_retried() -> Result<()> {
        check_archive_publication(super::super::test_archive::Launcher::Missing).await
    }

    #[tokio::test]
    async fn directory_bun_launcher_is_not_published_and_can_be_retried() -> Result<()> {
        check_archive_publication(super::super::test_archive::Launcher::Directory).await
    }

    async fn check_archive_publication(
        invalid: super::super::test_archive::Launcher,
    ) -> Result<()> {
        use super::super::test_archive::{Launcher, zip};
        let versions = tempfile::tempdir()?;
        let manager = BunManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: versions.path().to_path_buf(),
            client: download_client().clone(),
        };
        let downloads = tempfile::tempdir()?;
        let archive_path = downloads.path().join("runtime.zip");
        let staging = begin_staged_install(versions.path())?;
        fs::write(&archive_path, zip("runtime", "bun", invalid)?)?;
        extract_zip(&archive_path, staging.path(), 1).await?;
        let result = manager.publish_install(&staging, "1.4.0");
        assert!(
            !versions.path().join("1.4.0").exists(),
            "invalid bun archive must not be published: {result:?}"
        );
        assert!(result.is_err(), "invalid launcher must be refused");
        assert!(manager.list_installed()?.is_empty());
        assert!(!versions.path().join("current").exists());
        assert_eq!(manager.current_version(), None);
        drop(staging);

        let staging = begin_staged_install(versions.path())?;
        fs::write(&archive_path, zip("runtime", "bun", Launcher::Regular)?)?;
        extract_zip(&archive_path, staging.path(), 1).await?;
        crate::runtimes::security::fixture_bind_candidate(
            "bun",
            "1.4.0",
            staging.path(),
            &manager.versions_dir.join("1.4.0"),
        )
        .expect("seed controlled publisher authority");
        manager.publish_install(&staging, "1.4.0")?;
        crate::runtimes::security::fixture_bind_candidate(
            "bun",
            "1.4.0",
            &manager.versions_dir.join("1.4.0"),
            &manager.versions_dir.join("1.4.0"),
        )
        .expect("seed controlled publisher authority");
        manager.use_version("1.4.0")?;
        assert_eq!(manager.list_installed()?, vec!["1.4.0"]);
        assert_eq!(manager.current_version().as_deref(), Some("1.4.0"));
        assert_eq!(
            fs::read(versions.path().join("current/bun"))?,
            b"fixture launcher"
        );
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn bun_refuses_empty_and_non_executable_launchers() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir()?;
        let launcher = directory.path().join("bun");
        fs::write(&launcher, b"")?;
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755))?;
        assert!(require_bun_launcher(&launcher).is_err());
        fs::write(&launcher, b"nonempty fixture")?;
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o644))?;
        assert!(require_bun_launcher(&launcher).is_err());
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755))?;
        require_bun_launcher(&launcher)?;
        Ok(())
    }

    #[test]
    fn test_bun_manager_new() -> Result<()> {
        #[cfg(not(debug_assertions))]
        if crate::core::is_root() {
            let mgr = BunManager::new();
            assert_eq!(
                mgr.versions_dir,
                std::path::PathBuf::from("/var/lib/omg/versions/bun")
            );
            return Ok(());
        }

        super::super::common::assert_constructor_inventory(
            "bun",
            "runtimes::bun::tests::test_bun_manager_new",
            || {
                let mgr = BunManager::new();
                assert!(mgr.versions_dir.ends_with("bun"));
                Ok((mgr.list_installed()?, mgr.current_version()))
            },
        )
    }

    #[test]
    fn partial_request_resolves_to_the_newest_stable_bun_fixture() {
        let fixtures = [
            ver("1.2.0", true),
            ver("1.0.18", false),
            ver("1.0.4", false),
            ver("0.8.0", false),
        ];
        let names = available_version_names(&fixtures);
        // Prereleases never participate in partial resolution.
        assert_eq!(
            crate::runtimes::common::resolve_partial_version(&names, "1.0").as_deref(),
            Some("1.0.18")
        );
        assert_eq!(
            crate::runtimes::common::resolve_partial_version(&names, "1").as_deref(),
            Some("1.0.18")
        );
        assert_eq!(
            crate::runtimes::common::resolve_partial_version(&names, "0").as_deref(),
            Some("0.8.0")
        );
        assert_eq!(
            crate::runtimes::common::resolve_partial_version(&names, "2"),
            None
        );
    }

    #[tokio::test]
    async fn resolve_requested_version_fetches_github_releases_for_partial_requests() -> Result<()>
    {
        let body = serde_json::to_vec(&serde_json::json!([
            {"tag_name": "bun-v1.2.0", "prerelease": true, "assets": []},
            {"tag_name": "bun-v1.0.18", "prerelease": false, "assets": []},
            {"tag_name": "bun-v1.0.4", "prerelease": false, "assets": []}
        ]))?;
        let path = "/repos/oven-sh/bun/releases?per_page=100&page=1";
        let fixture = super::super::test_https::HttpsFixture::new(
            "api.github.com",
            vec![(path.into(), body.clone()), (path.into(), body)],
        )
        .await?;
        let versions = tempfile::tempdir()?;
        let manager = BunManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            versions_dir: versions.path().to_path_buf(),
            client: fixture.client(true)?,
        };
        assert_eq!(manager.resolve_requested_version("1.0").await?, "1.0.18");
        assert!(manager.resolve_requested_version("9.9").await.is_err());
        assert_eq!(fixture.finish().await?.len(), 2);
        Ok(())
    }

    #[test]
    fn bun_platform_is_host_specific() {
        const EXPECTED: Option<&str> = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            Some("linux-x64")
        } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
            Some("linux-aarch64")
        } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
            Some("darwin-x64")
        } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            Some("darwin-aarch64")
        } else {
            None
        };
        let platform = bun_platform().expect("host platform should be supported");
        let expected = EXPECTED.expect("unsupported test host");
        assert_eq!(platform, expected);
        if std::env::consts::OS == "linux" {
            assert!(platform.starts_with("linux-"));
        } else {
            assert!(!platform.starts_with("linux-"));
        }
    }

    fn ver(version: &str, prerelease: bool) -> BunVersion {
        BunVersion {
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

    #[test]
    fn bun_checksum_requires_the_requested_release() {
        let mut metadata = release("bun-v1.2.3", false);
        metadata.assets.push(super::super::common::GithubAsset {
            name: "bun.zip".to_owned(),
            browser_download_url: None,
            digest: Some(format!("sha256:{}", "a".repeat(64))),
        });
        assert!(BunManager::release_checksum(&metadata, "1.2.3", "bun.zip").is_ok());
        assert!(BunManager::release_checksum(&metadata, "1.2.4", "bun.zip").is_err());
    }

    #[test]
    fn bun_versions_are_sorted_newest_first() {
        let versions = parse_bun_versions(vec![
            release("bun-v1.1.5", false),
            release("bun-v1.0.0", false),
            release("bun-v1.2.0", true),
            release("bun-v1.1.18", false),
        ]);

        let names: Vec<&str> = versions.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(names, vec!["1.2.0", "1.1.18", "1.1.5", "1.0.0"]);
    }

    #[test]
    fn latest_alias_never_picks_a_prerelease() {
        let versions = parse_bun_versions(vec![
            release("canary-999", false),
            release("bun-v1.3.0-rc.1", false),
            release("bun-v1.2.0", true),
            release("bun-v1.1.5", false),
            release("bun-v1.0.0", false),
        ]);

        assert_eq!(available_version_names(&versions), ["1.1.5", "1.0.0"]);
        assert_eq!(pick_latest_stable(versions), Some("1.1.5".to_string()));
        assert_eq!(pick_latest_stable(Vec::new()), None);
        assert_eq!(pick_latest_stable(vec![ver("1.2.0-rc.1", true)]), None);
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn downloaded_publication_preserves_prior_authority_and_rejects_changed_reviewed_content()
    {
        use super::super::test_archive::{Launcher, zip};
        use super::super::test_archive::{PublicationFixture, mutation_security};
        let fixture = PublicationFixture::new("bun", "bun");
        let mut manager = BunManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            versions_dir: fixture.versions.clone(),
            client: download_client().clone(),
        };
        let url = "https://github.com/oven-sh/bun/releases/download/bun-v1.4.0/bun-linux-x64.zip";
        assert!(
            manager
                .publish_download(&fixture.archive, url, "1.4.0")
                .await
                .is_err()
        );
        fixture.assert_previous();
        fixture.write(b"not an archive");
        assert!(
            manager
                .publish_download(&fixture.archive, url, "1.4.0")
                .await
                .is_err()
        );
        fixture.assert_previous();
        let bytes = zip("runtime", "bun", Launcher::Regular).expect("controlled publisher archive");
        fixture.write(&bytes);
        manager.security = mutation_security(&fixture.versions);
        let error = manager
            .publish_download(&fixture.archive, url, "1.4.0")
            .await
            .expect_err("changed reviewed payload must not publish");
        assert!(
            format!("{error:#}").contains("Runtime content changed after advisory review"),
            "{error:#}"
        );
        assert!(!fixture.versions.join("1.4.0").exists());
        fixture.assert_previous();
        manager.security = super::super::security::RuntimeSecurity::fixture();
        manager
            .publish_download(&fixture.archive, url, "1.4.0")
            .await
            .expect("publish complete reviewed publisher tree");
        fixture.assert_previous();
        manager
            .use_version("1.4.0")
            .expect("activate admitted publisher tree");
        assert_eq!(
            fs::read(fixture.versions.join("current/bun")).expect("selected reviewed launcher"),
            b"fixture launcher"
        );
        fs::remove_file(fixture.versions.join("current"))
            .expect("restore controlled prior selection");
        std::os::unix::fs::symlink("1.0.0", fixture.versions.join("current"))
            .expect("restore prior selection");
        fixture.corrupt_identity("1.4.0");
        let lease = super::super::common::try_lock_runtime_use(&fixture.versions)
            .expect("hold the selected runtime in use");
        let busy = manager
            .install("1.4.0")
            .await
            .expect_err("active use must block review");
        assert!(busy.to_string().contains("active use"), "{busy:#}");
        fixture.assert_previous();
        drop(lease);
        let error = manager
            .install("1.4.0")
            .await
            .expect_err("reject invalid installed identity");
        assert!(
            format!("{error:#}").contains("Invalid runtime publisher identity"),
            "{error:#}"
        );
        fixture.assert_previous();
    }
}
