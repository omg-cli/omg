//! Native Zig runtime manager - PURE RUST
//!
//! Downloads and manages Zig versions from the official release index.
//!
//! Features:
//! - Official tarballs from ziglang.org (`download/index.json`)
//! - Inline SHA-256 verification and Zig publisher Minisign verification
//! - Normalized `bin/zig` layout shared with the registry tools

use anyhow::{Context, Result};
use minisign_verify::{PublicKey, Signature};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::common::{
    GITHUB_USER_AGENT, activate_version, begin_staged_install, complete_staged_install,
    download_with_progress, normalize_version, parse_sha256_digest, print_already_installed,
    print_installed, print_using, remove_file_best_effort,
};
use crate::cli::style;
use crate::core::http::{
    BoundedResponseExt, bounded_metadata_body_with_limit, download_client,
    fetch_public_download_with_timeout,
};

const ZIG_INDEX_URL: &str = "https://ziglang.org/download/index.json";
// Published at https://ziglang.org/download/.
const ZIG_MINISIGN_KEY: &str = "RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U";
const ZIG_SIGNATURE_LIMIT: usize = 4 * 1024;
const ZIG_SIGNATURE_TIMEOUT: Duration = Duration::from_secs(30);

/// Zig release version info (tarball URL and checksum come from the index).
#[derive(Debug, Clone)]
pub(crate) struct ZigVersion {
    pub(crate) version: String,
}

pub(crate) struct ZigManager {
    security: super::security::RuntimeSecurity,
    versions_dir: PathBuf,
    client: &'static reqwest::Client,
    publisher_key: &'static str,
}

impl ZigManager {
    pub fn new() -> Self {
        Self {
            security: super::security::RuntimeSecurity::default(),
            versions_dir: super::DATA_DIR.join("versions/zig"),
            client: download_client(),
            publisher_key: ZIG_MINISIGN_KEY,
        }
    }

    /// Fetch the raw release index.
    async fn fetch_index(&self) -> Result<serde_json::Value> {
        self.client
            .get(ZIG_INDEX_URL)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .context("Failed to fetch Zig release index. Check your internet connection.")?
            .error_for_status()
            .context("Zig release-index request failed")?
            .bounded_json()
            .await
            .context("Failed to parse Zig release index from ziglang.org")
    }

    /// List available Zig versions (newest first, `master` excluded).
    pub async fn list_available(&self) -> Result<Vec<ZigVersion>> {
        Ok(parse_zig_versions(&self.fetch_index().await?))
    }

    /// Resolve `latest` and partial requests against the index. Exact
    /// versions pass through so the installed fast path is preserved.
    pub async fn resolve_alias(&self, alias: &str) -> Result<String> {
        let alias = normalize_version(alias);
        if alias == "latest" {
            let versions = self.list_available().await?;
            versions
                .first()
                .map(|version| version.version.clone())
                .context("No Zig versions found upstream")
        } else {
            Ok(alias)
        }
    }

    /// Resolve a partial version request (`0`, `0.15`) to the newest matching
    /// index release before any tarball URL is built.
    async fn resolve_requested_version(&self, version: &str) -> Result<String> {
        if !super::common::is_partial_version(version) {
            return Ok(version.to_owned());
        }
        let available = self.list_available().await?;
        let names: Vec<String> = available
            .iter()
            .map(|version| version.version.clone())
            .collect();
        Ok(super::resolve_version_request(&names, version))
    }

    /// Install Zig - PURE RUST, NO SUBPROCESS
    pub async fn install(&self, version: &str) -> Result<()> {
        let version = self.resolve_alias(version).await?;
        let version = self.resolve_requested_version(&version).await?;
        crate::core::security::validate_runtime_version(&version)?;
        let version_dir = self.versions_dir.join(&version);

        if super::common::is_valid_version_dir(&version_dir) {
            print_already_installed("Zig", &version);
            return self.use_version(&version);
        }

        println!(
            "{} Installing Zig {}...\n",
            style::runtime("OMG"),
            style::caution(&version)
        );

        let index = self.fetch_index().await?;
        let ZigArtifact {
            url,
            filename,
            checksum,
        } = index_artifact(&index, &version, zig_target()?)?;
        let signature = fetch_publisher_signature(&url).await.with_context(|| {
            format!("Could not fetch the required Zig Minisign signature for {filename}")
        })?;

        fs::create_dir_all(&self.versions_dir)?;

        println!("{} Downloading {filename}...", style::informative("→"));
        let downloads = tempfile::Builder::new()
            .prefix(".download-")
            .tempdir_in(&self.versions_dir)?;
        let download_path = downloads.path().join(&filename);
        download_with_progress(self.client, url.as_str(), &download_path, &checksum).await?;

        let archive_path = download_path.clone();
        let publisher_key = self.publisher_key;
        tokio::task::spawn_blocking(move || {
            let archive =
                fs::File::open(archive_path).context("Could not open downloaded Zig archive")?;
            verify_publisher_signature(archive, &signature, publisher_key, &filename).with_context(
                || format!("Zig publisher signature verification failed for {filename}"),
            )
        })
        .await??;

        println!("{} Extracting (pure Rust)...", style::informative("→"));
        self.publish_download(&download_path, url.as_str(), &version)
            .await?;

        remove_file_best_effort(&download_path, "runtime archive");

        print_installed("Zig", &version);
        self.use_version(&version)?;

        Ok(())
    }

    async fn publish_download(&self, download_path: &Path, url: &str, version: &str) -> Result<()> {
        let version_dir = self.versions_dir.join(version);
        let publisher =
            super::security::record_download("zig", version, &version_dir, download_path, url)?;
        let staging = begin_staged_install(&self.versions_dir)?;
        let staging = stage_zig_tree(download_path, staging).await?;
        let _admission =
            self.security
                .prepare_staged("zig", version, staging.path(), &version_dir)?;
        complete_staged_install(&staging, &version_dir, version)?;
        publisher.commit();
        Ok(())
    }

    /// Switch to a specific version
    pub fn use_version(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        crate::core::security::validate_runtime_version(&version)?;
        super::common::require_regular_file(&self.versions_dir.join(&version).join("bin/zig"))?;
        let admission = self.security.installed(
            "zig",
            &self.versions_dir.join(&version),
            super::security::ReviewMode::FreshAttended,
        )?;
        admission.verify(&self.versions_dir.join(&version))?;
        activate_version(&self.versions_dir, &version, Path::new("bin/zig"))?;
        print_using("Zig", &version, &self.versions_dir.join("current/bin"));
        Ok(())
    }

    /// Remove an installed version. Refuses the active version.
    pub fn uninstall(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        super::common::uninstall_version(&self.versions_dir, &version)
    }
}

// Generate common runtime manager methods (list_installed, current_version)
super::common::impl_runtime_common!(ZigManager);

/// Host target triple as named by the Zig release index.
fn zig_target() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("x86_64-linux"),
        ("linux", "aarch64") => Ok("aarch64-linux"),
        ("macos", "x86_64") => Ok("x86_64-macos"),
        ("macos", "aarch64") => Ok("aarch64-macos"),
        (os, arch) => anyhow::bail!("Unsupported operating system for Zig: {os}/{arch}"),
    }
}

/// Parse the release index into newest-first versions, skipping `master`.
fn parse_zig_versions(index: &serde_json::Value) -> Vec<ZigVersion> {
    let Some(table) = index.as_object() else {
        return Vec::new();
    };
    let mut versions: Vec<ZigVersion> = table
        .iter()
        .filter(|(key, _)| *key != "master")
        .filter_map(|(key, entry)| {
            let version = entry
                .get("version")
                .and_then(serde_json::Value::as_str)
                .filter(|version| !version.is_empty())
                .unwrap_or(key);
            (!version.is_empty()).then(|| ZigVersion {
                version: version.to_owned(),
            })
        })
        .collect();
    versions.sort_by(|a, b| super::common::version_cmp(&b.version, &a.version));
    versions
}

struct ZigArtifact {
    url: reqwest::Url,
    filename: String,
    checksum: String,
}

/// Resolve the tarball URL and validated SHA-256 for one index version.
fn index_artifact(index: &serde_json::Value, version: &str, target: &str) -> Result<ZigArtifact> {
    let entry = index.get(version).with_context(|| {
        format!("Zig version {version} not found in the release index. Check available versions with: omg list zig --available")
    })?;
    let artifact = entry
        .get(target)
        .with_context(|| format!("Zig {version} has no {target} tarball in the release index"))?;
    let raw_url = artifact
        .get("tarball")
        .and_then(serde_json::Value::as_str)
        .with_context(|| format!("Zig {version} {target} entry has no tarball URL"))?;
    let url = reqwest::Url::parse(raw_url).context("Invalid Zig tarball URL")?;
    anyhow::ensure!(
        url.scheme() == "https"
            && url.host_str() == Some("ziglang.org")
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "Zig tarball URL must be on https://ziglang.org"
    );
    let filename = url.path().rsplit('/').next().unwrap_or_default();
    let (arch, os) = target.split_once('-').context("Invalid Zig target")?;
    let release = if version == "master" {
        entry
            .get("version")
            .and_then(serde_json::Value::as_str)
            .filter(|release| release.contains("-dev."))
            .context("Zig master entry has no development version")?
    } else {
        version
    };
    crate::core::security::validate_runtime_version(release)?;
    // Releases through 0.14.0 used the OS-first filename.
    anyhow::ensure!(
        filename == format!("zig-{arch}-{os}-{release}.tar.xz")
            || filename == format!("zig-{os}-{arch}-{release}.tar.xz"),
        "Zig tarball filename does not match version {release} and target {target}"
    );
    let filename = filename.to_owned();
    let digest = artifact
        .get("shasum")
        .and_then(serde_json::Value::as_str)
        .with_context(|| format!("Zig {version} {target} entry has no shasum"))?;
    Ok(ZigArtifact {
        url,
        filename,
        checksum: parse_sha256_digest(digest, "Zig release index")?,
    })
}

async fn fetch_publisher_signature(archive_url: &reqwest::Url) -> Result<Signature> {
    let mut url = archive_url.clone();
    url.set_path(&format!("{}.minisig", archive_url.path()));
    let bytes = tokio::time::timeout(ZIG_SIGNATURE_TIMEOUT, async {
        let response = fetch_public_download_with_timeout(
            url.as_str(),
            GITHUB_USER_AGENT,
            Some(ZIG_SIGNATURE_TIMEOUT),
        )
        .await?
        .error_for_status()?;
        bounded_metadata_body_with_limit(response, ZIG_SIGNATURE_LIMIT).await
    })
    .await
    .context("Zig Minisign signature request exceeded 30 seconds")??;
    Ok(Signature::decode(std::str::from_utf8(&bytes)?)?)
}

fn verify_publisher_signature(
    mut archive: impl Read,
    signature: &Signature,
    publisher_key: &str,
    filename: &str,
) -> Result<()> {
    let public_key = PublicKey::from_base64(publisher_key)?;
    let mut verifier = public_key.verify_stream(signature)?;
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let size = archive.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        verifier.update(&buffer[..size]);
    }
    verifier.finalize()?;

    // Zig signs the archive name in a tab-separated trusted comment.
    let mut signed_filenames = signature
        .trusted_comment()
        .split('\t')
        .filter_map(|field| field.strip_prefix("file:"));
    anyhow::ensure!(
        signed_filenames.next() == Some(filename) && signed_filenames.next().is_none(),
        "Zig signature does not name the requested archive {filename}"
    );
    Ok(())
}

/// Extract a Zig tarball into staging and normalize the layout to
/// `bin/zig`, keeping the sibling `lib/` tree the compiler resolves its
/// standard library from.
async fn stage_zig_tree(
    download_path: &Path,
    mut staging: tempfile::TempDir,
) -> Result<tempfile::TempDir> {
    for strip in [1_usize, 0] {
        if strip == 0 {
            super::common::clear_dir_contents(staging.path())?;
        }
        staging = super::common::extract_tar_xz_staged(download_path, staging, strip).await?;
        if fs::symlink_metadata(staging.path().join("zig"))
            .is_ok_and(|meta| meta.file_type().is_file())
        {
            break;
        }
        if strip == 0 {
            anyhow::bail!("Installed Zig archive but found no `zig` binary inside");
        }
    }
    let binary = staging.path().join("zig");
    make_staged_executable(&binary)?;
    let bin_dir = staging.path().join("bin");
    fs::create_dir_all(&bin_dir)?;
    fs::rename(&binary, bin_dir.join("zig")).context("Failed to stage Zig binary into bin dir")?;
    Ok(staging)
}

/// Ensure a staged binary is executable (archives may drop modes).
#[cfg(unix)]
fn make_staged_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut permissions = fs::metadata(path)
        .with_context(|| format!("Failed to inspect staged binary: {}", path.display()))?
        .permissions();
    permissions.set_mode(permissions.mode() | 0o755);
    fs::set_permissions(path, permissions).with_context(|| {
        format!(
            "Failed to mark staged binary executable: {}",
            path.display()
        )
    })?;
    Ok(())
}

/// Non-Unix staging cannot produce executable binaries; fail at install time.
#[cfg(not(unix))]
fn make_staged_executable(_path: &Path) -> Result<()> {
    anyhow::bail!("Zig installs are unsupported on this platform")
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde_json::json;

    const FIXTURE_VERSION: &str = "0.15.1";
    const FIXTURE_FILENAME: &str = "zig-x86_64-linux-0.15.1.tar.xz";
    const FIXTURE_KEY: &str = "RWRPTUcgdGVzdAOhB7/zzhC+HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4";
    // The two Minisign comments bind the same synthetic tarball to their respective fixture targets.
    const FIXTURE_ARCHIVE: &str = concat!(
        "/Td6WFoAAATm1rRGAgAhARYAAAB0L+Wj4Cf/AJ5dAD0aSRWh7TSNYdFeElIW1LEdCRb74NyRGd9z8lV92RbQBvZ1dummaJVlOfQ2U2DR9ZIyk2Ydk",
        "XE7OeHUebxCUzt4KLMfX9vzuh/fx9KVc+wADLkR/m+XBy4sxQxnKthBZQzrK0/EGR9iHxaaSoLYoaRW9Q3hTvVWLth/sfAcn9xuvsiU07GMGJibV",
        "yhM4RAW1OrGSc8tWcG2l9KSDVEAAAAAwPzgv2UHAtsAAboBgFAAAPVVgcSxxGf7AgAAAAAEWVo=",
    );

    fn fixture_signature(target: &str) -> Option<String> {
        let signed_comment = match target {
            "x86_64-linux" => {
                "rDN50ylXkKZ/ez+CpLa6wPVG3pwznpyu+QgdJVS4shkUmzLdKhetN26SSyg7m3Cq7VEfDNbpVCkaCtBevV+8Bg=="
            }
            "aarch64-linux" => {
                "TqTxCZhWqoM1D5k3pBn5B3JDuH9pkpTqNcr9vJFgCTROQenLK11zNm4eYLOeNd9brvZkXEsworPF3Qh335pkDw=="
            }
            _ => return None,
        };
        Some(format!(
            "untrusted comment: OMG synthetic fixture\n\
            RURPTUcgdGVzdEzZ07EFTo69+keUSEF3UcMKolJ2Ne7N7LbU8rf3JZjiOzw7RaQ4hqfOtSGY8kV41naO1jkwif/q/GNbPUe/wwA=\n\
            trusted comment: timestamp:1760000000\tfile:zig-{target}-{FIXTURE_VERSION}.tar.xz\thashed\n\
            {signed_comment}\n"
        ))
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires the isolated fixed-public TLS native fixture"]
    async fn native_public_install_preserves_authenticated_download_boundary() {
        use super::super::test_archive::PublicationFixture;
        use sha2::{Digest as _, Sha256};

        let version = FIXTURE_VERSION;
        let archive = STANDARD.decode(FIXTURE_ARCHIVE).unwrap();
        let target = zig_target().unwrap();
        let path = format!("/download/{version}/zig-{target}-{version}.tar.xz");
        let signature = fixture_signature(target).unwrap();
        let signature_path = format!("{path}.minisig");
        let missing_version = "0.16.0";
        let missing_path =
            format!("/download/{missing_version}/zig-{target}-{missing_version}.tar.xz");
        let missing_signature_path = format!("{missing_path}.minisig");
        let wrong_version = "0.16.1";
        let wrong_path = format!("/download/{wrong_version}/zig-{target}-{wrong_version}.tar.xz");
        let wrong_signature_path = format!("{wrong_path}.minisig");
        let checksum = hex::encode(Sha256::digest(&archive));
        let metadata = serde_json::to_vec(&json!({
            version: {target: {"tarball": format!("https://ziglang.org{path}"), "shasum": checksum}},
            missing_version: {target: {"tarball": format!("https://ziglang.org{missing_path}"), "shasum": checksum}},
            wrong_version: {target: {"tarball": format!("https://ziglang.org{wrong_path}"), "shasum": checksum}},
        })).unwrap();
        super::super::test_https::fixed_public_routes(&[
            ("ziglang.org", "/download/index.json", &metadata),
            ("ziglang.org", &missing_signature_path, b""),
            ("ziglang.org", "/download/index.json", &metadata),
            ("ziglang.org", &wrong_signature_path, signature.as_bytes()),
            ("ziglang.org", &wrong_path, &archive),
            ("ziglang.org", "/download/index.json", &metadata),
            ("ziglang.org", &signature_path, signature.as_bytes()),
            ("ziglang.org", &path, &archive),
        ]);

        let fixture = PublicationFixture::new("zig", "bin/zig");
        let manager = ZigManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            versions_dir: fixture.versions.clone(),
            client: download_client(),
            publisher_key: FIXTURE_KEY,
        };
        let error = manager
            .install(missing_version)
            .await
            .expect_err("download must require a Minisign signature");
        assert!(
            format!("{error:#}").contains("Could not fetch the required Zig Minisign signature")
        );
        assert!(!fixture.versions.join(missing_version).exists());
        fixture.assert_previous();

        let error = manager
            .install(wrong_version)
            .await
            .expect_err("signature must name the exact archive");
        let message = format!("{error:#}");
        assert!(message.contains("Zig publisher signature verification failed"));
        assert!(message.contains("does not name the requested archive"));
        assert!(!fixture.versions.join(wrong_version).exists());
        fixture.assert_previous();

        manager
            .install(version)
            .await
            .expect("complete authenticated public installation");
        let installed = fixture.versions.join(version);
        assert_eq!(
            fs::read(fixture.versions.join("current").join("bin/zig")).unwrap(),
            b"fixture launcher"
        );
        assert_eq!(
            fs::read(installed.join("lib/owned.data")).unwrap(),
            b"complete Zig implementation"
        );
        assert_eq!(
            fs::read(fixture.versions.join("1.0.0/bin/zig")).unwrap(),
            b"previous reviewed runtime"
        );
        super::super::security::admit_installed(
            "zig",
            &installed,
            super::super::security::ReviewMode::CachedOnly,
        )
        .expect("retain exact authenticated publisher authority")
        .verify(&installed)
        .expect("complete published tree matches its admission");
        manager
            .install("1.0.0")
            .await
            .expect("reuse the previously reviewed Zig installation without a new signature");
        assert_eq!(
            fixture.versions.join("current").canonicalize().unwrap(),
            fixture.versions.join("1.0.0").canonicalize().unwrap()
        );
    }

    fn fixture_index() -> serde_json::Value {
        json!({
            "master": {"version": "0.18.0-dev.1+abc", "x86_64-linux": {"tarball": "https://ziglang.org/builds/zig-x86_64-linux-0.18.0-dev.1+abc.tar.xz", "shasum": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
            "0.16.0": {"version": "0.16.0", "x86_64-linux": {"tarball": "https://ziglang.org/download/0.16.0/zig-x86_64-linux-0.16.0.tar.xz", "shasum": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}},
            "0.15.2": {"version": "0.15.2", "x86_64-linux": {"tarball": "https://ziglang.org/download/0.15.2/zig-x86_64-linux-0.15.2.tar.xz", "shasum": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}},
        })
    }

    #[test]
    fn index_parsing_skips_master_and_sorts_newest_first() {
        let versions = parse_zig_versions(&fixture_index());
        let names: Vec<&str> = versions
            .iter()
            .map(|version| version.version.as_str())
            .collect();
        assert_eq!(names, vec!["0.16.0", "0.15.2"]);
    }

    #[test]
    fn index_artifact_resolves_url_and_validates_shasum() {
        let artifact =
            index_artifact(&fixture_index(), "0.16.0", "x86_64-linux").expect("fixture artifact");
        assert_eq!(artifact.filename, "zig-x86_64-linux-0.16.0.tar.xz");
        assert_eq!(
            artifact.checksum,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
    }

    #[test]
    fn index_artifact_accepts_os_first_release_and_exact_development_names() {
        let mut index = fixture_index();
        index["0.14.0"] = json!({"x86_64-linux": {
            "tarball": "https://ziglang.org/download/0.14.0/zig-linux-x86_64-0.14.0.tar.xz",
            "shasum": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        }});
        for version in ["0.14.0", "master"] {
            assert!(index_artifact(&index, version, "x86_64-linux").is_ok());
        }
    }

    #[test]
    fn index_artifact_rejects_archive_from_other_release_target_or_origin() {
        let mut index = fixture_index();
        for url in [
            "https://ziglang.org/download/0.16.0/zig-x86_64-linux-0.15.2.tar.xz",
            "https://ziglang.org/download/0.16.0/zig-aarch64-linux-0.16.0.tar.xz",
            "https://example.com/download/0.16.0/zig-x86_64-linux-0.16.0.tar.xz",
        ] {
            index["0.16.0"]["x86_64-linux"]["tarball"] = json!(url);
            assert!(
                index_artifact(&index, "0.16.0", "x86_64-linux").is_err(),
                "{url}"
            );
        }
    }

    #[test]
    fn index_artifact_fails_closed_on_unknown_version_or_target() {
        let index = fixture_index();
        assert!(index_artifact(&index, "9.9.9", "x86_64-linux").is_err());
        assert!(index_artifact(&index, "0.16.0", "mips-linux").is_err());
    }

    #[test]
    fn publisher_signature_accepts_the_exact_archive() {
        let archive = STANDARD.decode(FIXTURE_ARCHIVE).unwrap();
        for target in ["x86_64-linux", "aarch64-linux"] {
            let name = format!("zig-{target}-{FIXTURE_VERSION}.tar.xz");
            let signature = Signature::decode(&fixture_signature(target).unwrap()).unwrap();
            verify_publisher_signature(archive.as_slice(), &signature, FIXTURE_KEY, &name)
                .expect("valid publisher signature and signed archive name");
        }
        assert!(fixture_signature("x86_64-windows").is_none());
    }

    #[test]
    fn publisher_signature_rejects_the_wrong_key_and_changed_archive() {
        let mut archive = STANDARD.decode(FIXTURE_ARCHIVE).unwrap();
        let signature = Signature::decode(&fixture_signature("x86_64-linux").unwrap()).unwrap();
        assert!(
            verify_publisher_signature(
                archive.as_slice(),
                &signature,
                ZIG_MINISIGN_KEY,
                FIXTURE_FILENAME
            )
            .is_err()
        );
        archive[0] ^= 1;
        assert!(
            verify_publisher_signature(
                archive.as_slice(),
                &signature,
                FIXTURE_KEY,
                FIXTURE_FILENAME
            )
            .is_err()
        );
    }

    #[test]
    fn publisher_signature_rejects_replayed_and_changed_authenticated_filenames() {
        let archive = STANDARD.decode(FIXTURE_ARCHIVE).unwrap();
        let text = fixture_signature("x86_64-linux").unwrap();
        let other_filename = "zig-x86_64-linux-0.16.0.tar.xz";
        let signature = Signature::decode(&text).unwrap();
        let error =
            verify_publisher_signature(archive.as_slice(), &signature, FIXTURE_KEY, other_filename)
                .expect_err("a valid signature for another filename must fail");
        assert!(
            error
                .to_string()
                .contains("does not name the requested archive")
        );
        let edited = Signature::decode(&text.replace(FIXTURE_FILENAME, other_filename)).unwrap();
        assert!(
            verify_publisher_signature(archive.as_slice(), &edited, FIXTURE_KEY, other_filename)
                .is_err()
        );
    }

    #[test]
    fn zig_target_uses_host_os_and_arch() {
        let target = zig_target().expect("host platform should be supported");
        assert!(target.contains(std::env::consts::ARCH), "{target}");
        assert!(
            target.contains(std::env::consts::OS),
            "{target} should name the host OS"
        );
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn downloaded_publication_preserves_prior_authority_and_rejects_changed_reviewed_content()
    {
        use super::super::test_archive::tar_xz_entries;
        use super::super::test_archive::{PublicationFixture, mutation_security};
        let fixture = PublicationFixture::new("zig", "bin/zig");
        let mut manager = ZigManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            versions_dir: fixture.versions.clone(),
            client: download_client(),
            publisher_key: FIXTURE_KEY,
        };
        let url = "https://ziglang.org/download/0.15.0/zig.tar.xz";
        assert!(
            manager
                .publish_download(&fixture.archive, url, "0.15.0")
                .await
                .is_err()
        );
        fixture.assert_previous();
        fixture.write(b"not an archive");
        assert!(
            manager
                .publish_download(&fixture.archive, url, "0.15.0")
                .await
                .is_err()
        );
        fixture.assert_previous();
        let bytes = tar_xz_entries("runtime", &[("zig", b"fixture launcher")])
            .expect("controlled publisher archive");
        fixture.write(&bytes);
        manager.security = mutation_security(&fixture.versions);
        let error = manager
            .publish_download(&fixture.archive, url, "0.15.0")
            .await
            .expect_err("changed reviewed payload must not publish");
        assert!(
            format!("{error:#}").contains("Runtime content changed after advisory review"),
            "{error:#}"
        );
        assert!(!fixture.versions.join("0.15.0").exists());
        fixture.assert_previous();
        manager.security = super::super::security::RuntimeSecurity::fixture();
        manager
            .publish_download(&fixture.archive, url, "0.15.0")
            .await
            .expect("publish complete reviewed publisher tree");
        fixture.assert_previous();
        manager
            .use_version("0.15.0")
            .expect("activate admitted publisher tree");
        assert_eq!(
            fs::read(fixture.versions.join("current/bin/zig")).expect("selected reviewed launcher"),
            b"fixture launcher"
        );
        fs::remove_file(fixture.versions.join("current"))
            .expect("restore controlled prior selection");
        std::os::unix::fs::symlink("1.0.0", fixture.versions.join("current"))
            .expect("restore prior selection");
        fixture.corrupt_identity("0.15.0");
        assert!(manager.use_version("0.15.0").is_err());
        fixture.assert_previous();

        // Flat archive (no top-level directory) exercises strip=0 fallback & clear_dir_contents.
        let mut flat_tar = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut flat_tar);
            let payload = b"flat zig binary";
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, "zig", &payload[..])
                .expect("append flat zig");
            builder.finish().expect("finish flat tar");
        }
        let mut flat_xz = Vec::new();
        lzma_rs::xz_compress(&mut flat_tar.as_slice(), &mut flat_xz).expect("compress flat xz");
        let flat_path = fixture.versions.join("flat.tar.xz");
        fs::write(&flat_path, &flat_xz).expect("write flat archive");
        let flat_staging = tempfile::tempdir_in(&fixture.versions).expect("flat staging");
        let staged = stage_zig_tree(&flat_path, flat_staging)
            .await
            .expect("flat archive must stage via strip=0 fallback");
        assert!(staged.path().join("bin/zig").is_file());
    }
}
