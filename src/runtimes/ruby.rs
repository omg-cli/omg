//! Installs prebuilt Ruby distributions from ruby-builder.

use crate::core::http::BoundedResponseExt;
use anyhow::{Context, Result};
#[cfg(test)]
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(test)]
use super::common::extract_tar_gz;
use super::common::{
    GITHUB_USER_AGENT, activate_version_with_lease, begin_download, begin_staged_install,
    complete_staged_install, download_with_progress, ensure_github_asset_url,
    fetch_github_releases, host_arch_tag, host_os_tag, normalize_version, parse_sha256_digest,
    print_already_installed, print_installed, print_using, sort_versions_desc_by,
    validate_download_filename, version_cmp,
};
use crate::{cli::style, core::http::download_client};

const RUBY_VERSIONS_URL: &str = "https://api.github.com/repos/ruby/ruby-builder/releases";

/// Ruby version info
pub(crate) type RubyVersion = super::common::ReleaseVersion;

pub(crate) struct RubyManager {
    security: super::security::RuntimeSecurity,
    versions_dir: PathBuf,
    client: reqwest::Client,
}

impl RubyManager {
    pub fn new() -> Self {
        Self {
            security: super::security::RuntimeSecurity::default(),
            versions_dir: super::DATA_DIR.join("versions/ruby"),
            client: download_client().clone(),
        }
    }

    /// List available Ruby versions from ruby-builder releases
    pub async fn list_available(&self) -> Result<Vec<RubyVersion>> {
        let releases = fetch_github_releases(&self.client, RUBY_VERSIONS_URL, 100, 1, |_| false)
            .await
            .context("Failed to fetch Ruby releases from GitHub")?;

        // Tags are `ruby-X.Y.Z`, plus engine tags such as `jruby-*` and `toolcache`.
        let versions: std::collections::HashSet<_> = releases
            .iter()
            .filter_map(|release| parse_ruby_release_version(&release.tag_name))
            .collect();
        if versions.is_empty() {
            anyhow::bail!("No MRI Ruby releases found. Try again later or specify a version.");
        }

        let mut result: Vec<_> = versions
            .into_iter()
            .map(|version| RubyVersion {
                version,
                prerelease: false,
            })
            .collect();

        sort_versions_desc_by(&mut result, |v| v.version.as_str());
        Ok(result)
    }

    pub async fn install(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        // Resolve partial requests (`3`, `3.2`) from the releases list and retain
        // the matched release so we avoid a redundant `/tags/ruby-{version}` fetch.
        let (version, matched_release) = if crate::runtimes::common::is_partial_version(&version) {
            let releases =
                fetch_github_releases(&self.client, RUBY_VERSIONS_URL, 100, 1, |_| false)
                    .await
                    .context("Failed to fetch Ruby releases from GitHub")?;
            let mut names: Vec<String> = releases
                .iter()
                .filter_map(|release| parse_ruby_release_version(&release.tag_name))
                .collect::<std::collections::HashSet<_>>()
                .into_iter()
                .collect();
            names.sort_by(|a, b| version_cmp(b, a));
            let resolved = crate::runtimes::resolve_version_request(&names, &version);
            let expected_tag = format!("ruby-{resolved}");
            let matched = releases
                .into_iter()
                .find(|release| release.tag_name == expected_tag);
            (resolved, matched)
        } else {
            (version, None)
        };
        crate::core::security::validate_runtime_version(&version)?;
        let version_dir = self.versions_dir.join(&version);

        if crate::runtimes::common::is_valid_version_dir(&version_dir) {
            print_already_installed("Ruby", &version);
            return self.use_version(&version);
        }

        println!(
            "{} Installing Ruby {}...\n",
            style::runtime("OMG"),
            style::caution(&version)
        );

        let arch = host_arch_tag("Ruby", "x64", "arm64")?;
        let expected_tag = format!("ruby-{version}");
        let release = match matched_release {
            Some(release) => release,
            None => self
                .client
                .get(format!("{RUBY_VERSIONS_URL}/tags/{expected_tag}"))
                .header("User-Agent", GITHUB_USER_AGENT)
                .timeout(std::time::Duration::from_secs(30))
                .send()
                .await
                .context("Failed to fetch Ruby release metadata")?
                .error_for_status()
                .with_context(|| format!("Ruby {version} release metadata was not found"))?
                .bounded_json()
                .await
                .context("Failed to parse Ruby release metadata")?,
        };
        anyhow::ensure!(
            release.tag_name == expected_tag,
            "Ruby release tag {:?} does not match requested {expected_tag}",
            release.tag_name
        );
        let expected_name = format!("ruby-{version}-{}-{arch}.tar.gz", ruby_platform()?);
        let asset = release
            .assets
            .iter()
            .find(|asset| asset.name == expected_name)
            .ok_or_else(|| anyhow::anyhow!("Ruby release asset not found: {expected_name}"))?;
        let checksum = asset
            .digest
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("Ruby release asset has no SHA-256 digest"))
            .and_then(|digest| parse_sha256_digest(digest, "GitHub Ruby release"))?;

        println!(
            "{} Downloading pre-built Ruby {version}...",
            style::informative("→")
        );
        let archive_name = validate_download_filename(&asset.name)?;
        let download = begin_download(&self.versions_dir)?;
        let download_path = download.path().join(archive_name);

        let download_url = asset
            .browser_download_url
            .as_deref()
            .context("Ruby release asset has no browser download URL")?;
        ensure_github_asset_url(
            download_url,
            "ruby/ruby-builder",
            &expected_tag,
            archive_name,
        )?;
        let download_err =
            format!("Failed to download pre-built Ruby {version}. Try: omg list ruby --available");
        download_with_progress(download_url, &download_path, &checksum)
            .await
            .context(download_err)?;

        println!("{} Extracting (pure Rust)...", style::informative("→"));
        self.publish_download(&download_path, download_url, &version)
            .await?;

        print_installed("Ruby", &version);
        self.use_version(&version)?;

        Ok(())
    }

    async fn publish_download(&self, download_path: &Path, url: &str, version: &str) -> Result<()> {
        let version_dir = self.versions_dir.join(version);
        let publisher =
            super::security::record_download("ruby", version, &version_dir, download_path, url)?;
        let staging = begin_staged_install(&self.versions_dir)?;
        let staging = super::common::extract_tar_gz_staged(download_path, staging, 1).await?;
        self.publish_install(&staging, version)?;
        publisher.commit();
        Ok(())
    }

    fn publish_install(&self, staging: &tempfile::TempDir, version: &str) -> Result<()> {
        super::common::require_regular_file(&staging.path().join("bin/ruby"))?;
        let _admission = self.security.prepare_staged(
            "ruby",
            version,
            staging.path(),
            &self.versions_dir.join(version),
        )?;
        complete_staged_install(staging, &self.versions_dir.join(version), version)
    }

    /// Switch to a specific version
    pub fn use_version(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        crate::core::security::validate_runtime_version(&version)?;
        let lease = super::common::try_lock_runtime_file(&self.versions_dir, ".mutation.lock")?;
        let version_dir = self.versions_dir.join(&version);
        super::common::require_regular_file(&version_dir.join("bin/ruby"))?;
        let admission = self.security.installed(
            "ruby",
            &version_dir,
            super::security::ReviewMode::FreshAttended,
        )?;
        admission.verify(&version_dir)?;
        activate_version_with_lease(&self.versions_dir, &version, Path::new("bin/ruby"), &lease)?;
        print_using("Ruby", &version, &self.versions_dir.join("current/bin"));
        Ok(())
    }

    /// Remove an installed version. Refuses the active version.
    pub fn uninstall(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        super::common::uninstall_version(&self.versions_dir, &version)
    }
}

crate::runtimes::common::impl_runtime_common!(RubyManager);

fn parse_ruby_release_version(tag_name: &str) -> Option<String> {
    tag_name
        .strip_prefix("ruby-")
        .filter(|version| {
            let mut parts = version.split('.');
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some(major), Some(minor), Some(patch), None) => [major, minor, patch]
                    .iter()
                    .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit())),
                _ => false,
            }
        })
        .map(str::to_owned)
}

fn ruby_platform() -> Result<&'static str> {
    host_os_tag("pre-built Ruby", "ubuntu-22.04", "darwin")
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires the isolated fixed-public TLS native fixture"]
    async fn native_public_install_preserves_authenticated_download_boundary() {
        use super::super::test_archive::{PublicationFixture, tar_gz_entries};
        use sha2::{Digest as _, Sha256};

        let version = "3.4.2";
        let archive = tar_gz_entries(
            "ruby",
            &[
                ("bin/ruby", b"fixture launcher"),
                ("lib/owned.data", b"complete Ruby implementation"),
            ],
        )
        .unwrap();
        let arch = [("x86_64", "x64"), ("aarch64", "arm64")]
            .into_iter()
            .find(|(host, _)| *host == std::env::consts::ARCH)
            .expect("supported native fixture architecture")
            .1;
        let filename = format!("ruby-{version}-{}-{arch}.tar.gz", ruby_platform().unwrap());
        let path = format!("/ruby/ruby-builder/releases/download/ruby-{version}/{filename}");
        let metadata = serde_json::to_vec(&serde_json::json!({
            "tag_name":format!("ruby-{version}"), "prerelease":false,
            "assets":[{"name":filename,"browser_download_url":format!("https://github.com{path}"),"digest":format!("sha256:{}",hex::encode(Sha256::digest(&archive)))}]
        })).unwrap();
        super::super::test_https::fixed_public_routes(&[
            (
                "api.github.com",
                "/repos/ruby/ruby-builder/releases/tags/ruby-3.4.2",
                &metadata,
            ),
            ("github.com", &path, &archive),
        ]);

        let fixture = PublicationFixture::new("ruby", "bin/ruby");
        let manager = RubyManager {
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
            fs::read(fixture.versions.join("current").join("bin/ruby")).unwrap(),
            b"fixture launcher"
        );
        assert_eq!(
            fs::read(installed.join("lib/owned.data")).unwrap(),
            b"complete Ruby implementation"
        );
        assert_eq!(
            fs::read(fixture.versions.join("1.0.0/bin/ruby")).unwrap(),
            b"previous reviewed runtime"
        );
        super::super::security::admit_installed(
            "ruby",
            &installed,
            super::super::security::ReviewMode::CachedOnly,
        )
        .expect("retain exact authenticated publisher authority")
        .verify(&installed)
        .expect("complete published tree matches its admission");
    }

    use super::*;

    #[tokio::test]
    async fn incomplete_ruby_archive_is_not_published_and_can_be_retried() -> Result<()> {
        check_archive_publication(super::super::test_archive::Launcher::Missing).await
    }

    #[tokio::test]
    async fn directory_ruby_launcher_is_not_published_and_can_be_retried() -> Result<()> {
        check_archive_publication(super::super::test_archive::Launcher::Directory).await
    }

    async fn check_archive_publication(
        invalid: super::super::test_archive::Launcher,
    ) -> Result<()> {
        use super::super::test_archive::{Launcher, tar_gz};
        let versions = tempfile::tempdir()?;
        let manager = RubyManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: versions.path().to_path_buf(),
            client: download_client().clone(),
        };
        let downloads = tempfile::tempdir()?;
        let archive_path = downloads.path().join("runtime.tar.gz");
        let staging = begin_staged_install(versions.path())?;
        fs::write(&archive_path, tar_gz("runtime", "bin/ruby", invalid)?)?;
        extract_tar_gz(&archive_path, staging.path(), 1).await?;
        let result = manager.publish_install(&staging, "3.4.10");
        assert!(
            !versions.path().join("3.4.10").exists(),
            "invalid ruby archive must not be published: {result:?}"
        );
        assert!(result.is_err(), "invalid launcher must be refused");
        assert!(manager.list_installed()?.is_empty());
        assert!(!versions.path().join("current").exists());
        assert_eq!(manager.current_version(), None);
        drop(staging);

        let staging = begin_staged_install(versions.path())?;
        fs::write(
            &archive_path,
            tar_gz("runtime", "bin/ruby", Launcher::Regular)?,
        )?;
        extract_tar_gz(&archive_path, staging.path(), 1).await?;
        crate::runtimes::security::fixture_bind_candidate(
            "ruby",
            "3.4.10",
            staging.path(),
            &manager.versions_dir.join("3.4.10"),
        )
        .expect("seed controlled publisher authority");
        manager.publish_install(&staging, "3.4.10")?;
        crate::runtimes::security::fixture_bind_candidate(
            "ruby",
            "3.4.10",
            &manager.versions_dir.join("3.4.10"),
            &manager.versions_dir.join("3.4.10"),
        )
        .expect("seed controlled publisher authority");
        manager.use_version("3.4.10")?;
        assert_eq!(manager.list_installed()?, vec!["3.4.10"]);
        assert_eq!(manager.current_version().as_deref(), Some("3.4.10"));
        assert_eq!(
            fs::read(versions.path().join("current/bin/ruby"))?,
            b"fixture launcher"
        );
        Ok(())
    }

    #[test]
    fn test_ruby_manager_new() -> Result<()> {
        #[cfg(not(debug_assertions))]
        if crate::core::is_root() {
            let mgr = RubyManager::new();
            assert_eq!(
                mgr.versions_dir,
                std::path::PathBuf::from("/var/lib/omg/versions/ruby")
            );
            return Ok(());
        }

        super::super::common::assert_constructor_inventory(
            "ruby",
            "runtimes::ruby::tests::test_ruby_manager_new",
            || {
                let mgr = RubyManager::new();
                assert!(mgr.versions_dir.ends_with("ruby"));
                Ok((mgr.list_installed()?, mgr.current_version()))
            },
        )
    }

    #[test]
    fn ruby_release_tags_parse_mri_versions_only() {
        assert_eq!(
            parse_ruby_release_version("ruby-3.4.10").as_deref(),
            Some("3.4.10")
        );
        assert_eq!(parse_ruby_release_version("3.4.10"), None);
        assert_eq!(parse_ruby_release_version("toolcache"), None);
        assert_eq!(parse_ruby_release_version("jruby-10.0.6.0"), None);
        assert_eq!(parse_ruby_release_version("ruby-3.4"), None);
    }

    #[test]
    fn partial_request_resolves_to_the_newest_matching_ruby_fixture() {
        let names = ["3.4.10", "3.2.2", "3.2.0"]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>();
        assert_eq!(
            crate::runtimes::common::resolve_partial_version(&names, "3.2").as_deref(),
            Some("3.2.2")
        );
        assert_eq!(
            crate::runtimes::common::resolve_partial_version(&names, "3").as_deref(),
            Some("3.4.10")
        );
        assert_eq!(
            crate::runtimes::common::resolve_partial_version(&names, "2.7"),
            None
        );
    }

    #[test]
    fn ruby_asset_url_must_match_pinned_github_origin() {
        let tag = "ruby-3.4.2";
        let asset = "ruby-3.4.2-ubuntu-22.04-x64.tar.gz";
        let valid = format!("https://github.com/ruby/ruby-builder/releases/download/{tag}/{asset}");
        assert!(ensure_github_asset_url(&valid, "ruby/ruby-builder", tag, asset).is_ok());
        for bad in [
            format!("https://example.com/ruby/ruby-builder/releases/download/{tag}/{asset}"),
            format!("https://github.com/other/ruby-builder/releases/download/{tag}/{asset}"),
            format!("https://github.com/ruby/ruby-builder/releases/download/ruby-3.4.1/{asset}"),
            format!("{valid}?download=1"),
            format!("{valid}#frag"),
        ] {
            assert!(
                ensure_github_asset_url(&bad, "ruby/ruby-builder", tag, asset).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn ruby_platform_is_host_specific() {
        const EXPECTED: Option<&str> = if cfg!(target_os = "linux") {
            Some("ubuntu-22.04")
        } else if cfg!(target_os = "macos") {
            Some("darwin")
        } else {
            None
        };
        let platform = ruby_platform().expect("host platform should be supported");
        let expected = EXPECTED.expect("unsupported test host");
        assert_eq!(platform, expected);
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn downloaded_publication_preserves_prior_authority_and_rejects_changed_reviewed_content()
    {
        use super::super::test_archive::{Launcher, tar_gz};
        use super::super::test_archive::{PublicationFixture, mutation_security};
        let fixture = PublicationFixture::new("ruby", "bin/ruby");
        let mut manager = RubyManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            versions_dir: fixture.versions.clone(),
            client: download_client().clone(),
        };
        let url = "https://github.com/ruby/ruby-builder/releases/download/ruby-3.4.2/ruby.tar.gz";
        assert!(
            manager
                .publish_download(&fixture.archive, url, "3.4.2")
                .await
                .is_err()
        );
        fixture.assert_previous();
        fixture.write(b"not an archive");
        assert!(
            manager
                .publish_download(&fixture.archive, url, "3.4.2")
                .await
                .is_err()
        );
        fixture.assert_previous();
        let bytes =
            tar_gz("runtime", "bin/ruby", Launcher::Regular).expect("controlled publisher archive");
        fixture.write(&bytes);
        manager.security = mutation_security(&fixture.versions);
        let error = manager
            .publish_download(&fixture.archive, url, "3.4.2")
            .await
            .expect_err("changed reviewed payload must not publish");
        assert!(
            format!("{error:#}").contains("Runtime content changed after advisory review"),
            "{error:#}"
        );
        assert!(!fixture.versions.join("3.4.2").exists());
        fixture.assert_previous();
        manager.security = super::super::security::RuntimeSecurity::fixture();
        manager
            .publish_download(&fixture.archive, url, "3.4.2")
            .await
            .expect("publish complete reviewed publisher tree");
        fixture.assert_previous();
        manager
            .use_version("3.4.2")
            .expect("activate admitted publisher tree");
        assert_eq!(
            fs::read(fixture.versions.join("current/bin/ruby"))
                .expect("selected reviewed launcher"),
            b"fixture launcher"
        );
        fs::remove_file(fixture.versions.join("current"))
            .expect("restore controlled prior selection");
        std::os::unix::fs::symlink("1.0.0", fixture.versions.join("current"))
            .expect("restore prior selection");
        fixture.corrupt_identity("3.4.2");
        assert!(manager.use_version("3.4.2").is_err());
        fixture.assert_previous();
    }

    #[tokio::test]
    async fn ruby_list_available_and_partial_install_reuse_release_and_pin_origin() {
        let arch = host_arch_tag("Ruby", "x64", "arm64").expect("host arch");
        let platform = ruby_platform().expect("host platform");
        let asset_name = format!("ruby-3.4.2-{platform}-{arch}.tar.gz");
        let digest = format!("sha256:{}", "cd".repeat(32));
        let payload = serde_json::to_vec(&serde_json::json!([{
            "tag_name": "ruby-3.4.2",
            "prerelease": false,
            "assets": [{
                "name": asset_name,
                "browser_download_url": "https://example.com/ruby-3.4.2.tar.gz",
                "digest": digest,
            }]
        }]))
        .expect("serialize ruby release");
        let fixture = super::super::test_https::HttpsFixture::new(
            "api.github.com",
            vec![
                (
                    "/repos/ruby/ruby-builder/releases?per_page=100&page=1".to_owned(),
                    payload.clone(),
                ),
                (
                    "/repos/ruby/ruby-builder/releases?per_page=100&page=1".to_owned(),
                    payload,
                ),
            ],
        )
        .await
        .expect("https fixture");
        let dir = tempfile::tempdir().expect("temp dir");
        let manager = RubyManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: dir.path().to_path_buf(),
            client: fixture.client(true).expect("fixture client"),
        };
        let available = manager
            .list_available()
            .await
            .expect("list_available must parse fixture releases");
        assert_eq!(available.len(), 1);
        assert_eq!(available[0].version, "3.4.2");

        let error = manager
            .install("3.4")
            .await
            .expect_err("foreign asset origin must be rejected before download");
        assert!(format!("{error:#}").contains("GitHub release asset URL"));
        assert_eq!(fixture.finish().await.expect("requests settled").len(), 2);
    }
}
