//! Native Swift toolchain manager.
//!
//! Installs official Swift.org Linux tarballs published at
//! `https://download.swift.org` (same source the
//! [swiftly installer](https://www.swift.org/install/linux/swiftly/) and the
//! Docker [official-images](https://github.com/docker-library/official-images)
//! `swift` image consume). The layout for one release is:
//!
//! ```text
//! https://download.swift.org
//!   /swift-<version>-release            # lowercase `-release`, dotless distro dir
//!   /ubuntu2404[-aarch64]               # `ubuntu2404`, aarch64 appends `-aarch64`
//!   /swift-<version>-RELEASE            # UPPERCASE `-RELEASE` tag directory
//!   /swift-<version>-RELEASE-ubuntu24.04[-aarch64].tar.gz  # dotted distro, `.sig` sidecar
//! ```
//!
//! Version discovery uses the `swiftlang/swift` GitHub Releases endpoint
//! (newest first, no snapshot spam — the raw tags endpoint buries stable
//! `swift-<X.Y[.Z]>-RELEASE` tags under thousands of
//! `*-DEVELOPMENT-SNAPSHOT-*` tags). Entries flagged `prerelease` plus any
//! tag that is not exactly `swift-<numeric>-RELEASE` (`PREVIEW`,
//! `GM-CANDIDATE`, snapshots, branch junk) are excluded.
//!
//! Verification is fail-closed GPG: every tarball ships a detached
//! `<tarball>.sig` sidecar verified with Sequoia-OpenPGP against a cached
//! copy of the official release-signing keys at
//! `https://www.swift.org/keys/all-keys.asc` (the same keyring `gpg --import`
//! step the swiftly docs prescribe). No valid signature -> no install; the
//! keyring is refreshed on every install and the previous cache is only a
//! fallback when the refresh itself fails.
//!
//! Layout: tarballs extract to `<top>/usr/bin/swift`, so the `usr/` tree is
//! kept intact (strip 1 removes only the `<top>` directory). The parent must
//! add `<versions>/swift/<version>/usr/bin` to `PATH`
//! (`current/usr/bin` once activated). Scope is Ubuntu-only: Swift.org
//! publishes `ubuntu2204`/`ubuntu2404` builds, so any other host bails with
//! a clear message instead of downloading an incompatible toolchain.

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use super::common::{
    GithubRelease, MAX_SIDECAR_BYTES, activate_version_with_linked_binary_with_lease,
    begin_download, begin_staged_install, complete_staged_install, download_bounded_sidecar,
    download_to_temp_for_signature, fetch_github_releases, host_arch_tag, is_valid_version_dir,
    make_staged_executable, normalize_version, print_already_installed, print_installed,
    print_using, read_os_release_map, remove_file_best_effort, uninstall_version,
    validate_download_filename,
};

// Published at https://www.swift.org/keys/active/. Keep this list explicit so
// replacing the remotely fetched aggregate keyring cannot silently add trust.
#[cfg(feature = "pgp")]
const SWIFT_SIGNING_FINGERPRINTS: &[&str] = &[
    "E813C892820A6FA13755B268F167DF1ACF9CE069", // Automatic signing key #4
    "A62AE125BBBFBB96A6E042EC925CC1CCED3D1561", // Swift 5.x releases
    "52BB7E3DE28A71BE22EC05FFEF80A866B47A981F", // Swift 6.x releases
];
#[cfg(feature = "pgp")]
use crate::core::security::pgp::PgpVerifier;
use crate::{cli::style, core::http::download_client};

/// GitHub Releases endpoint for version discovery (newest first).
const SWIFT_RELEASES_URL: &str = "https://api.github.com/repos/swiftlang/swift/releases";
const SWIFT_LIST_PER_PAGE: u32 = 100;
const SWIFT_LIST_MAX_PAGES: u32 = 5;

/// Official Swift release-signing keyring (same URL the swiftly install docs
/// pipe into `gpg --import`).
const SWIFT_KEYS_URL: &str = "https://www.swift.org/keys/all-keys.asc";

/// Root of the official Swift download archive.
const SWIFT_DOWNLOAD_BASE: &str = "https://download.swift.org";

/// Binary path inside the extracted `usr/` tree, also used as the activation
/// probe and the smoke-test target.
const SWIFT_BINARY: &str = "usr/bin/swift";

// The signed Swift 6.0.3 Ubuntu archive expands to 2,652,651,520 bytes including
// TAR headers and padding. This finite SDK-specific budget is available only
// after the existing pinned vendor-signature verification succeeds.
const MAX_SWIFT_DECOMPRESSED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// A stable upstream Swift release. `prerelease` is always false today (the
/// parser drops prerelease entries); the field mirrors sibling managers so a
/// future prerelease channel needs no API change.
pub(crate) type SwiftVersion = super::common::ReleaseVersion;

pub(crate) struct SwiftManager {
    security: super::security::RuntimeSecurity,
    versions_dir: PathBuf,
    keyring_path: PathBuf,
    client: reqwest::Client,
}

/// Map `/etc/os-release` identity to a Swift.org Ubuntu build. Swift.org only
/// publishes `ubuntu2204`/`ubuntu2404` toolchains, so anything else —
/// other Ubuntu series, Debian, Fedora, Arch — has no compatible build and
/// maps to `None` instead of a closest guess.
fn map_os_release(distro_id: &str, version_id: &str) -> Option<&'static str> {
    match (distro_id, version_id) {
        ("ubuntu", "22.04") => Some("22.04"),
        ("ubuntu", "24.04") => Some("24.04"),
        _ => None,
    }
}

#[cfg(test)]
use super::common::os_release_field;

/// Detect the Swift.org Ubuntu build for this host, bailing on anything
/// without a published toolchain.
fn ubuntu_release() -> Result<String> {
    if std::env::consts::OS != "linux" {
        anyhow::bail!(
            "Unsupported operating system for Swift: {} (Swift toolchains are Ubuntu 22.04/24.04 Linux builds)",
            std::env::consts::OS
        );
    }
    let fields = read_os_release_map().unwrap_or_default();
    let distro = fields.get("ID").map_or("", String::as_str);
    let release = fields.get("VERSION_ID").map_or("", String::as_str);
    map_os_release(distro, release).map(str::to_string).with_context(|| {
        format!(
            "Unsupported Linux distribution for Swift: {distro} {release} (Swift.org publishes Ubuntu 22.04 and 24.04 toolchains only)"
        )
    })
}

/// Arch suffix shared by the directory slug (`ubuntu2404-aarch64`) and the
/// file slug (`ubuntu24.04-aarch64`); x86_64 builds carry no suffix.
fn host_arch_suffix() -> Result<&'static str> {
    host_arch_tag("Swift", "", "-aarch64")
}

/// Tarball download URL for one version on this host. Note the slug quirks:
/// the release dir is lowercase (`swift-6.3.3-release`), the tag dir is
/// uppercase (`swift-6.3.3-RELEASE`), the distro dir is dotless
/// (`ubuntu2404`) while the file slug is dotted (`ubuntu24.04`).
fn tarball_url(version: &str, ubuntu: &str, arch_suffix: &str) -> String {
    let compact = ubuntu.replace('.', "");
    format!(
        "{SWIFT_DOWNLOAD_BASE}/swift-{version}-release/ubuntu{compact}{arch_suffix}\
         /swift-{version}-RELEASE/swift-{version}-RELEASE-ubuntu{ubuntu}{arch_suffix}.tar.gz"
    )
}

/// Whether a GitHub release tag is a stable Swift release. Only
/// `swift-<two or three numeric components>-RELEASE` qualifies; snapshots,
/// previews, GM candidates, and branch junk are rejected.
fn parse_release_tag(tag: &str) -> Option<String> {
    let bare = tag.strip_prefix("swift-")?.strip_suffix("-RELEASE")?;
    is_stable_version(bare).then(|| bare.to_string())
}

fn is_stable_version(version: &str) -> bool {
    let parts: Vec<&str> = version.split('.').collect();
    (2..=3).contains(&parts.len())
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Filter GitHub releases down to stable versions, newest first.
fn parse_swift_versions(releases: &[GithubRelease]) -> Vec<SwiftVersion> {
    let mut versions: Vec<SwiftVersion> = releases
        .iter()
        .filter(|release| !release.prerelease)
        .filter_map(|release| {
            parse_release_tag(&release.tag_name).map(|version| SwiftVersion {
                version,
                prerelease: release.prerelease,
            })
        })
        .collect();
    super::common::sort_versions_desc_by(&mut versions, |v| v.version.as_str());
    versions
}

/// Download into the install's private staging directory with the common
/// bounded retry and validated range path. Integrity remains the caller's
/// detached GPG verification before extraction.
async fn download_file(client: &reqwest::Client, url: &str, dest: &Path) -> Result<()> {
    download_to_temp_for_signature(client, url, dest)
        .await?
        .persist(dest)
        .map_err(|error| error.error)
        .with_context(|| {
            format!(
                "Failed to finalize Swift staged download: {}",
                dest.display()
            )
        })?;
    Ok(())
}

/// Create an extraction stage only after the detached signature succeeds.
async fn verify_and_extract_tarball(
    keyring: &Path,
    tarball: &Path,
    signature: &Path,
    versions_dir: &Path,
) -> Result<tempfile::TempDir> {
    println!("{} Verifying GPG signature...", style::informative("→"));
    if let Err(error) = verify_tarball_signature(keyring, tarball, signature) {
        remove_file_best_effort(tarball, "runtime archive");
        remove_file_best_effort(signature, "detached signature");
        return Err(error);
    }
    remove_file_best_effort(signature, "detached signature");
    println!("{} Extracting (pure Rust)...", style::informative("→"));
    let staging = begin_staged_install(versions_dir)?;
    // Strip only the vendor's top directory, preserving its usr/ tree.
    let staging = super::common::extract_tar_gz_staged_with_budget(
        tarball,
        staging,
        1,
        MAX_SWIFT_DECOMPRESSED_BYTES,
    )
    .await?;
    Ok(staging)
}

/// Verify a tarball against its detached `.sig` sidecar using the cached
/// Swift.org release-signing keyring. Every failure mode refuses the install.
#[cfg(feature = "pgp")]
fn verify_tarball_signature(keyring: &Path, tarball: &Path, signature: &Path) -> Result<()> {
    crate::core::security::pgp::require_detached_signature_files("Swift", tarball, signature)?;
    let verifier =
        PgpVerifier::from_keyring_with_allowed_fingerprints(keyring, SWIFT_SIGNING_FINGERPRINTS)
            .with_context(|| {
                format!(
                    "Failed to load Swift signing keyring: {}",
                    keyring.display()
                )
            })?;
    verifier
        .verify_detached(tarball, signature)
        .with_context(|| {
            format!(
                "Swift GPG signature verification failed for {}; refusing to install an unverified toolchain",
                tarball.display()
            )
        })?;
    Ok(())
}

/// Without the `pgp` feature there is no verifier, so Swift installs — which
/// are GPG-only by design — must refuse rather than install unverified.
#[cfg(not(feature = "pgp"))]
fn verify_tarball_signature(keyring: &Path, tarball: &Path, signature: &Path) -> Result<()> {
    let _ = (keyring, tarball, signature);
    anyhow::bail!(
        "Swift installs require GPG signature verification, which needs the `pgp` cargo feature"
    )
}

impl SwiftManager {
    pub fn new() -> Self {
        Self {
            security: super::security::RuntimeSecurity::default(),
            versions_dir: super::DATA_DIR.join("versions/swift"),
            keyring_path: super::DATA_DIR.join("swift/all-keys.asc"),
            client: download_client().clone(),
        }
    }

    #[cfg(test)]
    fn with_paths(versions_dir: PathBuf, keyring_path: PathBuf) -> Self {
        Self {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir,
            keyring_path,
            client: download_client().clone(),
        }
    }

    /// List available stable upstream releases (newest first).
    pub async fn list_available(&self) -> Result<Vec<SwiftVersion>> {
        let releases = fetch_github_releases(
            &self.client,
            SWIFT_RELEASES_URL,
            SWIFT_LIST_PER_PAGE,
            SWIFT_LIST_MAX_PAGES,
            |_| false,
        )
        .await
        .context("Failed to fetch Swift releases from GitHub")?;
        Ok(parse_swift_versions(&releases))
    }

    /// Refuse versions Swift.org never published before downloading ~1 GiB,
    /// stopping pagination on the first page that contains `version`.
    async fn ensure_known_version(&self, version: &str) -> Result<()> {
        let releases = fetch_github_releases(
            &self.client,
            SWIFT_RELEASES_URL,
            SWIFT_LIST_PER_PAGE,
            SWIFT_LIST_MAX_PAGES,
            |release| {
                !release.prerelease
                    && parse_release_tag(&release.tag_name).as_deref() == Some(version)
            },
        )
        .await
        .context("Failed to fetch Swift releases from GitHub")?;
        if releases.iter().any(|release| {
            !release.prerelease && parse_release_tag(&release.tag_name).as_deref() == Some(version)
        }) {
            Ok(())
        } else {
            anyhow::bail!(
                "Version {version} not found for Swift. Check available versions with: omg list swift --available"
            )
        }
    }

    /// Fetch the release-signing keyring, refreshing the cache on every
    /// install. A failed refresh falls back to the existing cache with a
    /// warning; with neither cached keys nor a fresh download the install
    /// fails closed.
    async fn ensure_keyring_from(&self, keys_url: &str) -> Result<PathBuf> {
        if let Some(parent) = self.keyring_path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "Failed to create Swift keyring directory: {}",
                    parent.display()
                )
            })?;
        }
        let parent = self
            .keyring_path
            .parent()
            .context("Swift keyring has no parent")?;
        let candidate_dir = tempfile::Builder::new()
            .prefix(".keys-")
            .tempdir_in(parent)?;
        let candidate = candidate_dir.path().join("keyring.asc");
        let refreshed = async {
            let response = crate::core::http::fetch_public_download_fresh(
                keys_url,
                super::common::GITHUB_USER_AGENT,
                Some(std::time::Duration::from_secs(30)),
            )
            .await?
            .error_for_status()?;
            let keys = crate::core::http::bounded_metadata_body(response).await?;
            fs::write(&candidate, keys)?;
            publish_keyring(&candidate, &self.keyring_path)
        }
        .await;
        match refreshed {
            Ok(()) => {}
            Err(error)
                if fs::symlink_metadata(&self.keyring_path)
                    .is_ok_and(|meta| meta.file_type().is_file()) =>
            {
                validate_keyring(&self.keyring_path)?;
                tracing::warn!(
                    "Failed to refresh Swift signing keys ({error:#}); using the cached keyring"
                );
            }
            Err(error) => {
                return Err(error).context(
                    "Failed to download Swift release-signing keys from https://www.swift.org/keys/all-keys.asc",
                );
            }
        }
        Ok(self.keyring_path.clone())
    }

    async fn confirm_install_version(&self, version: &str, version_confirmed: bool) -> Result<()> {
        if !version_confirmed {
            self.ensure_known_version(version).await?;
        }
        Ok(())
    }

    /// Install the Swift toolchain from an official Swift.org tarball after
    /// fail-closed GPG verification.
    pub async fn install(&self, version: &str) -> Result<()> {
        let ubuntu = ubuntu_release()?;
        let arch_suffix = host_arch_suffix()?;
        let version = normalize_version(version);
        // Resolve `latest` or partial requests in a single paginated fetch and
        // record whether the version was already confirmed upstream.
        let (version, version_confirmed) =
            if version == "latest" || super::common::is_partial_version(&version) {
                let available = self.list_available().await?;
                let names: Vec<String> = available
                    .into_iter()
                    .map(|release| release.version)
                    .collect();
                let resolved = if version == "latest" {
                    names
                        .first()
                        .cloned()
                        .context("No Swift versions found upstream")?
                } else {
                    super::resolve_version_request(&names, &version)
                };
                let confirmed = names.iter().any(|candidate| candidate == &resolved);
                (resolved, confirmed)
            } else {
                (version, false)
            };
        crate::core::security::validate_runtime_version(&version)?;
        let _install_lease = super::common::try_lock_runtime_install(&self.versions_dir, &version)?;
        let version_dir = self.versions_dir.join(&version);

        if is_valid_version_dir(&version_dir)
            && super::common::require_internal_runtime_binary(&version_dir, Path::new(SWIFT_BINARY))
                .is_ok()
        {
            print_already_installed("Swift", &version);
            return self.use_version(&version);
        }
        self.confirm_install_version(&version, version_confirmed)
            .await?;

        super::common::require_unoccupied_install_destination(&version_dir)?;

        println!(
            "{} Installing Swift {}...\n",
            style::runtime("OMG"),
            style::caution(&version)
        );

        let url = tarball_url(&version, &ubuntu, arch_suffix);
        let sig_url = format!("{url}.sig");
        let filename = url
            .rsplit('/')
            .next()
            .filter(|name| !name.is_empty())
            .with_context(|| format!("Swift tarball URL has no filename: {url}"))?;
        validate_download_filename(filename)?;
        let sig_filename = format!("{filename}.sig");
        validate_download_filename(&sig_filename)?;

        println!(
            "{} Fetching Swift release-signing keys...",
            style::informative("→")
        );
        let keyring = self.ensure_keyring_from(SWIFT_KEYS_URL).await?;

        // Fetch the detached `.sig` sidecar (bounded to 16 KiB) BEFORE
        // downloading the ~1 GiB tarball so missing/invalid signatures fail fast.
        let signature_bytes = download_bounded_sidecar(
            &sig_url,
            MAX_SIDECAR_BYTES,
            std::time::Duration::from_secs(30),
        )
        .await
        .context("Failed to fetch detached Swift GPG signature")?;

        println!("{} Downloading {filename}...", style::informative("→"));
        let downloads = begin_download(&self.versions_dir)?;
        let download_path = downloads.path().join(filename);
        let sig_path = downloads.path().join(&sig_filename);
        fs::write(&sig_path, &signature_bytes)
            .context("Failed to stage Swift detached signature")?;
        download_file(&self.client, &url, &download_path).await?;

        let staging =
            verify_and_extract_tarball(&keyring, &download_path, &sig_path, &self.versions_dir)
                .await?;
        self.publish_install_async(&staging, &version, &download_path, &url)
            .await?;
        remove_file_best_effort(&download_path, "runtime archive");

        print_installed("Swift", &version);
        self.use_version(&version)?;

        Ok(())
    }

    async fn publish_install_async(
        &self,
        staging: &tempfile::TempDir,
        version: &str,
        download_path: &Path,
        url: &str,
    ) -> Result<()> {
        let version_dir = self.versions_dir.join(version);
        if super::common::require_internal_runtime_binary(staging.path(), Path::new(SWIFT_BINARY))
            .is_err()
        {
            remove_file_best_effort(download_path, "runtime archive");
            anyhow::bail!(
                "Installed Swift archive but found no `{SWIFT_BINARY}` inside; \
                 refusing to publish an incomplete toolchain"
            );
        }
        make_staged_executable(&staging.path().join(SWIFT_BINARY))?;
        let publisher =
            super::security::record_download("swift", version, &version_dir, download_path, url)?;
        let admission =
            self.security
                .prepare_staged("swift", version, staging.path(), &version_dir)?;
        admission.before_execution(staging.path())?;
        println!("{} Verifying installation...", style::informative("→"));
        smoke_swift_async(staging.path(), version).await?;
        admission.before_execution(staging.path())?;
        complete_staged_install(staging, &version_dir, version)?;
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
            Path::new("usr/bin/swift"),
        )?;
        let admission = self.security.installed(
            "swift",
            &self.versions_dir.join(&version),
            super::security::ReviewMode::FreshAttended,
        )?;
        admission.verify(&self.versions_dir.join(&version))?;
        activate_version_with_linked_binary_with_lease(
            &self.versions_dir,
            &version,
            Path::new(SWIFT_BINARY),
            &lease,
        )?;
        print_using(
            "Swift",
            &version,
            &self.versions_dir.join("current/usr/bin"),
        );
        Ok(())
    }

    /// Remove an installed version. Refuses the active version.
    pub fn uninstall(&self, version: &str) -> Result<()> {
        let version = normalize_version(version);
        let _install = super::common::try_lock_runtime_install(&self.versions_dir, &version)?;
        uninstall_version(&self.versions_dir, &version)
    }
}

super::common::impl_runtime_common!(SwiftManager);

fn publish_keyring(candidate: &Path, destination: &Path) -> Result<()> {
    validate_keyring(candidate)?;
    fs::rename(candidate, destination).context("Failed to publish validated Swift keyring")
}

#[cfg(feature = "pgp")]
fn validate_keyring(path: &Path) -> Result<()> {
    PgpVerifier::from_keyring_with_allowed_fingerprints(path, SWIFT_SIGNING_FINGERPRINTS)?;
    Ok(())
}

#[cfg(not(feature = "pgp"))]
fn validate_keyring(_path: &Path) -> Result<()> {
    anyhow::bail!("Swift signature verification requires the pgp feature")
}

/// Build the hardened `swift --version` smoke-test command.
fn swift_smoke_command(version_dir: &Path) -> std::process::Command {
    let swift = version_dir.join(SWIFT_BINARY);
    let mut command = std::process::Command::new(&swift);
    super::common::harden_untrusted_runtime_command(&mut command, version_dir);
    command.arg("--version");
    command
}

fn verify_swift_smoke_output(output: &[u8], expected: &str) -> Result<()> {
    let text = std::str::from_utf8(output).context("Swift version output is not UTF-8")?;
    let actual = text
        .lines()
        .find_map(|line| {
            line.split_once("Swift version ")
                .and_then(|(_, rest)| rest.split_whitespace().next())
        })
        .context("Swift did not report its version")?;
    anyhow::ensure!(
        is_stable_version(actual) && super::common::version_cmp(actual, expected).is_eq(),
        "Swift artifact version {actual} does not match requested {expected}"
    );
    Ok(())
}

/// Async smoke-test of the toolchain off the Tokio executor thread.
async fn smoke_swift_async(version_dir: &Path, expected: &str) -> Result<()> {
    let command = swift_smoke_command(version_dir);
    let output = super::tool_artifacts::run_with_timeout_async(
        command,
        "Swift smoke test",
        std::time::Duration::from_secs(30),
    )
    .await?;
    verify_swift_smoke_output(&output, expected)
}

#[cfg(test)]
mod tests {
    fn fixture_signing_keys(wire: Vec<u8>, compressed: bool) -> Result<Vec<u8>> {
        use std::io::Read as _;

        if !compressed {
            return Ok(wire);
        }
        const KEY_LIMIT: usize = 1024 * 1024;
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(wire.as_slice())
            .take(KEY_LIMIT as u64 + 1)
            .read_to_end(&mut decoded)?;
        anyhow::ensure!(
            decoded.len() <= KEY_LIMIT,
            "Swift key fixture exceeds its decoded size limit"
        );
        Ok(decoded)
    }

    #[test]
    fn swift_fixture_decodes_gzip_keys_with_a_strict_output_limit() -> Result<()> {
        use std::io::Write as _;

        let compress = |bytes: &[u8]| -> std::io::Result<Vec<u8>> {
            let mut writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            writer.write_all(bytes)?;
            writer.finish()
        };
        let keys = b"controlled Swift public key input";
        assert_eq!(fixture_signing_keys(keys.to_vec(), false)?, keys);
        assert_eq!(fixture_signing_keys(compress(keys)?, true)?, keys);
        assert!(fixture_signing_keys(keys.to_vec(), true).is_err());
        assert!(fixture_signing_keys(compress(&vec![b'x'; 1024 * 1024 + 1])?, true).is_err());
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "pgp"))]
    #[tokio::test]
    #[ignore = "requires budgeted genuine Swift vendor inputs and isolated native namespaces"]
    async fn genuine_public_install_refuses_changed_signed_content() {
        use super::super::test_archive::{PublicationFixture, mutation_security};
        let version = "6.0.3";
        assert_eq!(ubuntu_release().unwrap(), "24.04");
        let metadata = serde_json::to_vec(&serde_json::json!([{
            "tag_name":"swift-6.0.3-RELEASE", "prerelease":false, "assets":[]
        }]))
        .unwrap();
        super::super::test_https::fixed_public_routes(&[(
            "api.github.com",
            "/repos/swiftlang/swift/releases?per_page=100&page=1",
            &metadata,
        )]);
        let directory = Path::new("/swift-authenticated-inputs");
        let inputs: serde_json::Value = serde_json::from_slice(
            &fs::read(directory.join("manifest.json"))
                .expect("owned genuine vendor input manifest"),
        )
        .expect("decode genuine Swift input identities");
        let plan_path = Path::new("/tmp/omg-runtime-public-fixture/routes.json");
        let mut plan: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(plan_path).unwrap()).unwrap();
        let archive_url = tarball_url(version, "24.04", host_arch_suffix().unwrap());
        for (filename, url) in [
            ("all-keys.asc", SWIFT_KEYS_URL.to_owned()),
            ("swift.tar.gz.sig", format!("{archive_url}.sig")),
            ("swift.tar.gz", archive_url.clone()),
        ] {
            let url = reqwest::Url::parse(&url).unwrap();
            let identity = &inputs["files"][filename];
            plan.push(serde_json::json!({
                "host":url.host_str().unwrap(), "path":url.path(), "status":200,
                "file":directory.join(filename),
                "bytes":identity["bytes"].as_u64().expect("genuine bounded vendor byte count"),
                "sha256":identity["sha256"].as_str().expect("genuine vendor input digest"),
            }));
        }
        fs::write(plan_path, serde_json::to_vec(&plan).unwrap()).unwrap();
        let fixture =
            PublicationFixture::new_in("swift", "usr/bin/swift", Path::new("/swift-runtime-work"));
        let owner: serde_json::Value = serde_json::from_slice(
            &fs::read(directory.join("owner.json")).expect("genuine input representation receipt"),
        )
        .unwrap();
        let keys = fixture_signing_keys(
            fs::read(directory.join("all-keys.asc")).unwrap(),
            owner["sources"]["all-keys.asc"]["content_encoding"] == "gzip",
        )
        .expect("decode the bounded genuine Swift keys");
        let manager = SwiftManager {
            security: mutation_security(&fixture.versions),
            versions_dir: fixture.versions.clone(),
            keyring_path: fixture.owner.path().join("keys/all-keys.asc"),
            client: download_client().clone(),
        };
        let error = manager
            .install(version)
            .await
            .expect_err("changed genuine signed content must refuse before SDK execution");
        assert!(
            format!("{error:#}").contains("Runtime content changed after advisory review"),
            "{error:#}"
        );
        assert!(!fixture.versions.join(version).exists());
        assert_eq!(
            fs::read(fixture.owner.path().join("keys/all-keys.asc")).unwrap(),
            keys,
            "published signing metadata must match the decoded genuine HTTP representation"
        );
        fixture.assert_previous();
    }

    use super::*;

    async fn wait_for_prefix(directory: &Path, prefix: &[u8]) -> Result<()> {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let mut entries = tokio::fs::read_dir(directory).await?;
                while let Some(entry) = entries.next_entry().await? {
                    if entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".download-")
                        && tokio::fs::read(entry.path()).await? == prefix
                    {
                        return Ok::<_, anyhow::Error>(());
                    }
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    async fn swift_prefix_observer_refuses_decoys_and_times_out() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let unrelated = directory.path().join("archive.tar.gz");
        let partial = directory.path().join(".download-decoy");
        fs::write(&unrelated, b"matching prefix")?;
        fs::write(&partial, b"incorrect prefix")?;

        let error = wait_for_prefix(directory.path(), b"matching prefix")
            .await
            .expect_err("unrelated names and incorrect partial bytes must not match");
        assert!(
            error
                .downcast_ref::<tokio::time::error::Elapsed>()
                .is_some()
        );
        assert_eq!(fs::read(&unrelated)?, b"matching prefix");
        assert_eq!(fs::read(&partial)?, b"incorrect prefix");
        Ok(())
    }

    #[test]
    fn swift_download_retries_and_refuses_invalid_transfers() -> Result<()> {
        const CHILD: &str = "OMG_SWIFT_DOWNLOAD_FIXTURE";
        if std::env::var(CHILD).as_deref() == Ok("1") {
            anyhow::ensure!(crate::core::paths::test_mode());
            tokio::runtime::Runtime::new()?.block_on(swift_download_fixture())?;
            println!(
                "[omg-runtime-download-child] test=runtimes::swift::tests::swift_download_retries_and_refuses_invalid_transfers"
            );
            return Ok(());
        }
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "runtimes::swift::tests::swift_download_retries_and_refuses_invalid_transfers",
                "--nocapture",
            ])
            .env("OMG_TEST_MODE", "1")
            .env(CHILD, "1")
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        anyhow::ensure!(
            output.status.success()
                && stdout.matches("1 passed; 0 failed; 0 ignored;").count() == 1
                && stdout.lines().filter(|line| *line ==
                    "[omg-runtime-download-child] test=runtimes::swift::tests::swift_download_retries_and_refuses_invalid_transfers"
                ).count() == 1,
            "Swift production download probe failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    async fn swift_download_fixture() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for scenario in ["resume", "range", "exhausted", "404"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let url = format!("http://{}/archive", listener.local_addr()?);
            let body = b"Swift signed archive transfer fixture";
            let attempts = match scenario {
                "404" => 1,
                "exhausted" => 3,
                _ => 2,
            };
            let directory = tempfile::tempdir()?;
            let dest = directory.path().join("archive.tar.gz");
            fs::write(&dest, b"existing staged artifact")?;
            let server = async {
                for step in 0..attempts {
                    let (mut stream, _) = listener.accept().await?;
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        anyhow::ensure!(request.len() < 4096, "fixture request too large");
                        request.push(stream.read_u8().await?);
                    }
                    let request = String::from_utf8(request)?.to_ascii_lowercase();
                    anyhow::ensure!(request.contains("accept-encoding: identity\r\n"));
                    if scenario == "404" {
                        stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
                    } else if step == 0 || scenario == "exhausted" {
                        // No validator in the exhausted case forces a complete restart.
                        let validator = if scenario == "exhausted" {
                            ""
                        } else {
                            "ETag: \"stable\"\r\n"
                        };
                        anyhow::ensure!(!request.contains("range: bytes="));
                        stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{validator}Connection: close\r\n\r\n", body.len()).as_bytes()).await?;
                        stream.write_all(&body[..8]).await?;
                        if scenario != "exhausted" {
                            // Do not interrupt until the production writer has
                            // actually retained this exact prefix. A TCP write
                            // alone says nothing about the receiver's progress.
                            wait_for_prefix(directory.path(), &body[..8]).await?;
                        }
                    } else {
                        anyhow::ensure!(request.contains("range: bytes=8-\r\n"));
                        anyhow::ensure!(request.contains("if-range: \"stable\"\r\n"));
                        let start = if scenario == "range" { 9 } else { 8 };
                        stream.write_all(format!("HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{}/{}\r\nETag: \"stable\"\r\nConnection: close\r\n\r\n", body.len() - start, body.len() - 1, body.len()).as_bytes()).await?;
                        stream.write_all(&body[start..]).await?;
                    }
                    stream.shutdown().await?;
                }
                // A fatal status/range response and exhausted body budget must not reconnect.
                anyhow::ensure!(
                    tokio::time::timeout(std::time::Duration::from_millis(300), listener.accept())
                        .await
                        .is_err()
                );
                Ok::<_, anyhow::Error>(())
            };
            let client = reqwest::Client::new();
            let download = download_file(&client, &url, &dest);
            let (served, result) =
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    tokio::join!(server, download)
                })
                .await?;
            served?;
            if scenario == "resume" {
                result?;
                assert_eq!(fs::read(&dest)?, body);
            } else {
                let error = result.expect_err("invalid transfer must refuse");
                let text = format!("{error:#}");
                match scenario {
                    "range" => assert!(text.contains("range does not match"), "{text}"),
                    "404" => assert!(text.contains("Version not found (404)"), "{text}"),
                    _ => assert!(text.contains("Error downloading chunk"), "{text}"),
                }
                assert_eq!(fs::read(&dest)?, b"existing staged artifact");
            }
            assert_eq!(
                fs::read_dir(directory.path())?.count(),
                1,
                "temporary transfer must be cleaned"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn swift_signature_failure_prevents_extraction() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let tarball = directory.path().join("swift.tar.gz");
        let signature = directory.path().join("swift.tar.gz.sig");
        let keyring = directory.path().join("keys.asc");
        let versions = directory.path().join("versions");
        fs::create_dir(&versions)?;
        fs::write(versions.join("existing"), b"installed version remains")?;
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut archive = tar::Builder::new(encoder);
        let data = b"must not extract";
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        archive.append_data(&mut header, "swift/usr/bin/swift", &data[..])?;
        let bytes = archive.into_inner()?.finish()?;
        fs::write(&tarball, &bytes)?;
        #[cfg(feature = "pgp")]
        {
            use sequoia_openpgp::{
                Packet,
                cert::prelude::CertBuilder,
                packet::signature::SignatureBuilder,
                policy::StandardPolicy,
                serialize::Serialize as _,
                types::{HashAlgorithm, SignatureType},
            };
            let (cert, _) = CertBuilder::general_purpose(Some("untrusted@example.invalid"))
                .set_creation_time(
                    std::time::SystemTime::now() - std::time::Duration::from_hours(24),
                )
                .generate()?;
            let mut keys = Vec::new();
            cert.serialize(&mut keys)?;
            fs::write(&keyring, keys)?;
            let policy = StandardPolicy::new();
            let mut signer = cert
                .keys()
                .secret()
                .with_policy(&policy, None)
                .for_signing()
                .next()
                .context("fixture signing key")?
                .key()
                .clone()
                .into_keypair()?;
            let signed = SignatureBuilder::new(SignatureType::Binary)
                .set_hash_algo(HashAlgorithm::SHA256)
                .sign_message(&mut signer, &bytes)?;
            let mut serialized = Vec::new();
            Packet::from(signed).serialize(&mut serialized)?;
            fs::write(&signature, serialized)?;
            // The fixture is cryptographically valid for its own key, but that
            // key is outside Swift's explicit vendor fingerprint allowlist.
            PgpVerifier::from_keyring(&keyring)?.verify_detached(&tarball, &signature)?;
        }
        #[cfg(not(feature = "pgp"))]
        {
            fs::write(&keyring, b"keyring unavailable without pgp")?;
            fs::write(&signature, b"invalid detached signature")?;
        }
        let error = verify_and_extract_tarball(&keyring, &tarball, &signature, &versions)
            .await
            .expect_err("unverified toolchain must refuse before extracting");
        let text = format!("{error:#}");
        #[cfg(feature = "pgp")]
        assert!(
            text.contains("Failed to load Swift signing keyring"),
            "{text}"
        );
        #[cfg(not(feature = "pgp"))]
        assert!(
            text.contains("require GPG signature verification"),
            "{text}"
        );
        assert!(!tarball.exists());
        assert!(!signature.exists());
        assert_eq!(fs::read_dir(&versions)?.count(), 1);
        assert_eq!(
            fs::read(versions.join("existing"))?,
            b"installed version remains"
        );
        #[cfg(feature = "pgp")]
        {
            fs::write(&tarball, bytes)?;
            let error = verify_and_extract_tarball(&keyring, &tarball, &signature, &versions)
                .await
                .expect_err("missing detached signature must refuse");
            assert!(format!("{error:#}").contains("PGP signature missing"));
            assert!(!tarball.exists());
            assert_eq!(fs::read_dir(&versions)?.count(), 1);
        }
        Ok(())
    }

    fn release(tag: &str, prerelease: bool) -> GithubRelease {
        GithubRelease {
            tag_name: tag.to_string(),
            prerelease,
            assets: Vec::new(),
        }
    }

    #[test]
    fn malformed_key_refresh_preserves_cached_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let cached = dir.path().join("cached.asc");
        let candidate = dir.path().join("candidate.asc");
        fs::write(&cached, b"prior cache bytes").unwrap();
        fs::write(&candidate, b"<html>upstream error</html>").unwrap();
        assert!(publish_keyring(&candidate, &cached).is_err());
        assert_eq!(fs::read(&cached).unwrap(), b"prior cache bytes");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn smoke_test_rejects_a_different_release() {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join(SWIFT_BINARY);
        fs::create_dir_all(binary.parent().unwrap()).unwrap();
        fs::write(
            &binary,
            "#!/bin/sh\nprintf 'Swift version 6.1.2 (release)\\n'\n",
        )
        .unwrap();
        make_staged_executable(&binary).unwrap();
        smoke_swift_async(dir.path(), "6.1.2").await.unwrap();
        assert!(smoke_swift_async(dir.path(), "6.2.0").await.is_err());
        fs::write(
            &binary,
            "#!/bin/sh\nprintf 'Swift version 6.1-dev (release)\\n'\n",
        )
        .unwrap();
        assert!(smoke_swift_async(dir.path(), "6.1").await.is_err());
        fs::write(
            &binary,
            "#!/bin/sh\nprintf 'Swift version 6.1.2 (release)\\n'\nprintf 'fixture failed\\n' >&2\nexit 7\n",
        )
        .expect("write a Swift fixture that reports a version before failing");
        let error = smoke_swift_async(dir.path(), "6.1.2")
            .await
            .expect_err("a failed smoke command cannot establish the installed version");
        assert_eq!(error.to_string(), "Swift smoke test failed: fixture failed");
    }

    #[test]
    fn release_tags_parse_stable_versions_only() {
        assert_eq!(
            parse_release_tag("swift-6.3.3-RELEASE").as_deref(),
            Some("6.3.3")
        );
        assert_eq!(
            parse_release_tag("swift-6.0-RELEASE").as_deref(),
            Some("6.0")
        );
        assert_eq!(
            parse_release_tag("swift-5.10.1-RELEASE").as_deref(),
            Some("5.10.1")
        );
        // Snapshots, previews, candidates, and branch junk stay out.
        assert_eq!(
            parse_release_tag("swift-6.0-DEVELOPMENT-SNAPSHOT-2024-03-21-a"),
            None
        );
        assert_eq!(
            parse_release_tag("swift-DEVELOPMENT-SNAPSHOT-2026-09-05-a"),
            None
        );
        assert_eq!(parse_release_tag("swift-3.0-PREVIEW-1"), None);
        assert_eq!(parse_release_tag("swift-3.0.1-PREVIEW-3"), None);
        assert_eq!(parse_release_tag("swift-3.0-GM-CANDIDATE"), None);
        assert_eq!(parse_release_tag("swift-4.2-CONVERGENCE"), None);
        assert_eq!(parse_release_tag("swift-6.3.3-RC1"), None);
        assert_eq!(parse_release_tag("swift-6.3.3"), None);
        assert_eq!(parse_release_tag("swift-6-RELEASE"), None);
        assert_eq!(parse_release_tag("swift-6.3.3.1-RELEASE"), None);
        assert_eq!(parse_release_tag("swift-6.x-RELEASE"), None);
        assert_eq!(parse_release_tag("swift--RELEASE"), None);
        assert_eq!(parse_release_tag("type-name-lookup-fail"), None);
        assert_eq!(parse_release_tag(""), None);
    }

    #[test]
    fn releases_filter_prereleases_and_sort_newest_first() {
        let releases = vec![
            release("swift-6.0.3-RELEASE", false),
            release("swift-6.3.3-RELEASE", false),
            release("swift-3.0-PREVIEW-1", true),
            release("swift-6.0-DEVELOPMENT-SNAPSHOT-2024-03-21-a", false),
            release("swift-5.10.1-RELEASE", false),
            release("swift-6.0-RELEASE", false),
        ];
        let versions = parse_swift_versions(&releases);
        let names: Vec<&str> = versions
            .iter()
            .map(|version| version.version.as_str())
            .collect();
        assert_eq!(names, vec!["6.3.3", "6.0.3", "6.0", "5.10.1"]);
        assert!(versions.iter().all(|version| !version.prerelease));
    }

    #[test]
    fn tarball_urls_match_swift_org_layout_quirks() {
        // Lowercase `-release` dir, dotless distro dir, uppercase `-RELEASE`
        // tag dir, dotted distro file slug.
        assert_eq!(
            tarball_url("6.0.3", "24.04", ""),
            "https://download.swift.org/swift-6.0.3-release/ubuntu2404\
             /swift-6.0.3-RELEASE/swift-6.0.3-RELEASE-ubuntu24.04.tar.gz"
        );
        assert_eq!(
            tarball_url("6.2.4", "22.04", ""),
            "https://download.swift.org/swift-6.2.4-release/ubuntu2204\
             /swift-6.2.4-RELEASE/swift-6.2.4-RELEASE-ubuntu22.04.tar.gz"
        );
        // aarch64 appends `-aarch64` to both the distro dir and the file slug.
        assert_eq!(
            tarball_url("6.3.3", "24.04", "-aarch64"),
            "https://download.swift.org/swift-6.3.3-release/ubuntu2404-aarch64\
             /swift-6.3.3-RELEASE/swift-6.3.3-RELEASE-ubuntu24.04-aarch64.tar.gz"
        );
        assert_eq!(
            tarball_url("6.2.4", "22.04", "-aarch64"),
            "https://download.swift.org/swift-6.2.4-release/ubuntu2204-aarch64\
             /swift-6.2.4-RELEASE/swift-6.2.4-RELEASE-ubuntu22.04-aarch64.tar.gz"
        );
    }

    #[test]
    fn os_release_mapping_accepts_only_published_builds() {
        assert_eq!(map_os_release("ubuntu", "22.04"), Some("22.04"));
        assert_eq!(map_os_release("ubuntu", "24.04"), Some("24.04"));
        assert_eq!(map_os_release("ubuntu", "20.04"), None);
        assert_eq!(map_os_release("ubuntu", "25.10"), None);
        assert_eq!(map_os_release("debian", "12"), None);
        assert_eq!(map_os_release("fedora", "42"), None);
        assert_eq!(map_os_release("arch", ""), None);
        assert_eq!(map_os_release("", ""), None);
    }

    #[test]
    fn os_release_fields_parse_quoted_values() {
        let content = "ID=ubuntu\nVERSION_ID=\"24.04\"\n";
        assert_eq!(os_release_field(content, "ID"), "ubuntu");
        assert_eq!(os_release_field(content, "VERSION_ID"), "24.04");
        assert_eq!(os_release_field(content, "MISSING"), "");
    }

    #[test]
    fn fresh_manager_reports_no_installed_versions() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let manager = SwiftManager::with_paths(
            temp.path().join("versions"),
            temp.path().join("swift/all-keys.asc"),
        );
        assert!(manager.list_installed().expect("list").is_empty());
        assert_eq!(manager.current_version(), None);
    }

    #[test]
    fn host_arch_suffix_names_the_platform() {
        let suffix = host_arch_suffix().expect("host arch should be supported");
        match std::env::consts::ARCH {
            "x86_64" => assert_eq!(suffix, ""),
            "aarch64" => assert_eq!(suffix, "-aarch64"),
            arch => panic!("unexpected test host arch: {arch}"),
        }
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn verified_swift_publication_refuses_changed_content_before_execution_and_keeps_prior_version()
     {
        use super::super::test_archive::{PublicationFixture, mutation_security};
        // Signature authentication remains at install's sole call site; this
        // exercises its following private publication phase with owned inputs.
        let fixture = PublicationFixture::new("swift", SWIFT_BINARY);
        let mut manager = SwiftManager::with_paths(
            fixture.versions.clone(),
            fixture.owner.path().join("keys.asc"),
        );
        let error = manager
            .use_version("6.2.0")
            .expect_err("refuse selection without the internal Swift launcher");
        assert!(
            format!("{error:#}").contains("Failed to inspect runtime binary"),
            "{error:#}"
        );
        fixture.assert_previous();
        let url = "https://download.swift.org/swift-6.2.0-release/ubuntu2404/swift-6.2.0-RELEASE/swift-6.2.0-RELEASE-ubuntu24.04.tar.gz";
        for case in [
            "missing-archive",
            "missing-binary",
            "tamper",
            "wrong-version",
            "success",
        ] {
            if case != "missing-archive" {
                fixture.write(b"controlled already-authenticated archive");
            }
            let staging = begin_staged_install(&fixture.versions).expect("owned Swift staging");
            if case != "missing-binary" {
                let binary = staging.path().join(SWIFT_BINARY);
                fs::create_dir_all(binary.parent().expect("Swift binary parent"))
                    .expect("Swift vendor layout");
                let script = if case == "wrong-version" {
                    b"#!/bin/sh\nprintf 'Swift version 6.1.0\\n'\n".as_slice()
                } else {
                    b"#!/bin/sh\nprintf 'Swift version 6.2.0\\n'\n".as_slice()
                };
                fs::write(binary, script).expect("controlled Swift interpreter");
            }
            manager.security = if case == "tamper" {
                mutation_security(&fixture.versions)
            } else {
                super::super::security::RuntimeSecurity::fixture()
            };
            let result = manager
                .publish_install_async(&staging, "6.2.0", &fixture.archive, url)
                .await;
            drop(staging);
            if case == "success" {
                result.expect("publish exact reviewed Swift version");
            } else {
                let error = result.expect_err("unreviewed or incorrect Swift cannot publish");
                if case == "tamper" {
                    assert!(
                        format!("{error:#}")
                            .contains("Runtime content changed after advisory review")
                    );
                }
                if case == "wrong-version" {
                    assert!(format!("{error:#}").contains("does not match requested"));
                }
                assert!(!fixture.versions.join("6.2.0").exists());
            }
            fixture.assert_previous();
        }
        manager
            .use_version("6.2.0")
            .expect("select reviewed Swift version");
        fs::remove_file(fixture.versions.join("current")).expect("restore prior Swift selection");
        std::os::unix::fs::symlink("1.0.0", fixture.versions.join("current"))
            .expect("prior Swift selection");
        fixture.corrupt_identity("6.2.0");
        assert!(manager.use_version("6.2.0").is_err());
        fixture.assert_previous();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn swift_install_resolves_latest_and_partial_via_single_release_fetch() {
        let payload = serde_json::to_vec(&serde_json::json!([{
            "tag_name": "swift-6.3.3-RELEASE",
            "prerelease": false,
            "assets": []
        }]))
        .expect("serialize swift release");
        let expected_routes = if ubuntu_release().is_ok() && host_arch_suffix().is_ok() {
            vec![
                (
                    "/repos/swiftlang/swift/releases?per_page=100&page=1".to_owned(),
                    payload.clone(),
                ),
                (
                    "/repos/swiftlang/swift/releases?per_page=100&page=1".to_owned(),
                    payload,
                ),
            ]
        } else {
            Vec::new()
        };
        let expected_len = expected_routes.len();
        let fixture =
            super::super::test_https::HttpsFixture::new("api.github.com", expected_routes)
                .await
                .expect("https fixture");
        let dir = tempfile::tempdir().expect("temp dir");
        // Occupy the resolved version path so Ubuntu hosts fail locally before any network fetch.
        fs::create_dir_all(dir.path().join("6.3.3")).expect("occupied dir");
        let manager = SwiftManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: dir.path().to_path_buf(),
            keyring_path: dir.path().join("keys.asc"),
            client: fixture.client(true).expect("fixture client"),
        };
        assert!(manager.install("latest").await.is_err());
        assert!(manager.install("6").await.is_err());
        assert_eq!(
            fixture.finish().await.expect("requests settled").len(),
            expected_len
        );
    }

    #[cfg(unix)]
    #[test]
    fn swift_use_version_fails_when_current_is_a_non_empty_directory() {
        let dir = tempfile::tempdir().expect("temp dir");
        let version_dir = dir.path().join("6.2.0");
        fs::create_dir_all(version_dir.join("usr/bin")).expect("usr/bin dir");
        fs::write(version_dir.join(SWIFT_BINARY), b"#!/bin/sh\n").expect("swift binary");
        super::super::security::fixture_bind_candidate(
            "swift",
            "6.2.0",
            &version_dir,
            &version_dir,
        )
        .expect("seed authority");
        let current = dir.path().join("current");
        fs::create_dir_all(&current).expect("blocking current dir");
        fs::write(current.join("blocker"), b"x").expect("blocker file");
        let manager = SwiftManager::with_paths(dir.path().to_path_buf(), dir.path().join("k.asc"));
        assert!(manager.use_version("6.2.0").is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn swift_install_activates_already_installed_and_ensure_keyring_checks_cached_fallback() {
        let dir = tempfile::tempdir().expect("temp dir");
        let version_dir = dir.path().join("6.2.0");
        fs::create_dir_all(version_dir.join("usr/bin")).expect("usr/bin dir");
        fs::write(version_dir.join(SWIFT_BINARY), b"#!/bin/sh\n").expect("swift binary");
        crate::runtimes::common::make_staged_executable(&version_dir.join(SWIFT_BINARY))
            .expect("chmod swift");
        super::super::security::fixture_prepare("swift", "6.2.0", &version_dir, &version_dir)
            .expect("prepare swift fixture");
        let keyring_path = dir.path().join("cached-keys.asc");
        fs::write(&keyring_path, b"not-a-valid-keyring").expect("write cached keyring");
        let supported_host = ubuntu_release().is_ok() && host_arch_suffix().is_ok();
        let mut routes = vec![(
            "/repos/swiftlang/swift/releases?per_page=100&page=1".to_owned(),
            br#"[{"tag_name":"swift-6.2.0-RELEASE","prerelease":false}]"#.to_vec(),
        )];
        if supported_host {
            routes.push((
                "/repos/swiftlang/swift/releases?per_page=100&page=1".to_owned(),
                br#"[{"tag_name":"swift-6.2.0-RELEASE","prerelease":false}]"#.to_vec(),
            ));
        }
        let expected_requests = routes.len();
        let fixture = super::super::test_https::HttpsFixture::new("api.github.com", routes)
            .await
            .expect("swift api fixture");
        let manager = SwiftManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: dir.path().to_path_buf(),
            keyring_path,
            client: fixture.client(true).expect("fixture client"),
        };
        if supported_host {
            // Already-installed fast path activates cleanly with zero network.
            manager
                .install("6.2.0")
                .await
                .expect("already-installed swift should activate");
        } else {
            // Unsupported hosts fail immediately before any network calls.
            assert!(manager.install("6.2.0").await.is_err());
        }
        // Failed refresh with an existing keyring file enters the cached-keyring fallback.
        assert!(
            manager
                .ensure_keyring_from("http://127.0.0.1:1/all-keys.asc")
                .await
                .is_err()
        );
        manager
            .confirm_install_version("6.2.0", true)
            .await
            .expect("confirmed version skips remote check");
        manager
            .confirm_install_version("6.2.0", false)
            .await
            .expect("unconfirmed version verifies against upstream releases");
        // Uninstalled exact version hits `install` -> `confirm_install_version(..., false)` on
        // supported hosts and fails with zero network on unsupported hosts.
        assert!(manager.install("6.9.9").await.is_err());
        assert_eq!(
            fixture.finish().await.expect("requests settled").len(),
            expected_requests
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn publish_install_async_rejects_post_smoke_staging_mutation() {
        let dir = tempfile::tempdir().expect("temp dir");
        let staging = begin_staged_install(dir.path()).expect("staged dir");
        let bin_dir = staging.path().join("usr/bin");
        fs::create_dir_all(&bin_dir).expect("usr/bin dir");
        let launcher = b"#!/bin/sh\necho tampered > \"$(dirname \"$0\")/tampered.txt\"\nprintf 'Swift version 6.2.0\\n'\n";
        fs::write(staging.path().join(SWIFT_BINARY), launcher).expect("write swift");
        let download_path = dir.path().join("swift-6.2.0.tar.gz");
        fs::write(&download_path, b"archive-bytes").expect("write archive");
        let manager = SwiftManager::with_paths(dir.path().to_path_buf(), dir.path().join("k.asc"));
        let error = manager
            .publish_install_async(
                &staging,
                "6.2.0",
                &download_path,
                "https://download.swift.org/swift-6.2.0-release/swift-6.2.0.tar.gz",
            )
            .await
            .expect_err("smoke test mutating staging tree must fail verification before publish");
        assert!(
            format!("{error:#}").contains("Runtime content changed after advisory review"),
            "{error:#}"
        );
        assert!(!dir.path().join("6.2.0").exists());
    }
}
