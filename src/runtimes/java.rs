//! Installs Eclipse Temurin JDKs from Adoptium and configures JAVA_HOME.

use crate::core::http::BoundedResponseExt;
use std::collections::HashSet;
#[cfg(any(feature = "pgp", test))]
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

#[cfg(all(test, unix))]
use super::common::extract_tar_gz;
#[cfg(feature = "pgp")]
use super::common::{
    GITHUB_USER_AGENT, begin_download, download_with_progress, parse_sha256_digest,
    print_installed, validate_download_filename,
};
use super::common::{activate_version_with_lease, normalize_version, print_already_installed};
#[cfg(any(feature = "pgp", test))]
use super::common::{begin_staged_install, complete_staged_install};
#[cfg(feature = "pgp")]
use crate::core::http::{bounded_metadata_body_with_limit, fetch_public_download};
#[cfg(feature = "pgp")]
use crate::core::security::pgp::PgpVerifier;
use crate::{cli::style, core::http::download_client};

const ADOPTIUM_API: &str = "https://api.adoptium.net/v3";
#[cfg(feature = "pgp")]
const ADOPTIUM_RELEASE_FINGERPRINT: &str = "3B04D753C9050D9A5D343F39843C48A565F8F04B";
#[cfg(feature = "pgp")]
const ADOPTIUM_SIGNATURE_LIMIT: usize = 16 * 1024;

#[cfg(feature = "pgp")]
#[derive(Debug, Deserialize)]
struct AdoptiumAsset {
    binary: AdoptiumBinary,
    version: AdoptiumReleaseVersion,
    release_name: String,
}

#[cfg(feature = "pgp")]
#[derive(Debug, Deserialize)]
struct AdoptiumReleaseVersion {
    semver: String,
}

#[cfg(feature = "pgp")]
#[derive(Debug, Deserialize)]
struct AdoptiumBinary {
    package: AdoptiumPackage,
}

#[cfg(feature = "pgp")]
#[derive(Debug, Deserialize)]
struct AdoptiumPackage {
    link: String,
    name: String,
    checksum: String,
    signature_link: Option<String>,
}

#[cfg(feature = "pgp")]
fn temurin_release_verifier() -> Result<PgpVerifier> {
    PgpVerifier::from_public_key_bytes(
        include_bytes!("keys/temurin-release-key.asc"),
        &[ADOPTIUM_RELEASE_FINGERPRINT],
    )
    .context("Cannot load the pinned Adoptium release certificate")
}

#[cfg(feature = "pgp")]
impl AdoptiumAsset {
    fn signature_url(&self, feature: &str) -> Result<&str> {
        let package = &self.binary.package;
        let signature = package
            .signature_link
            .as_deref()
            .filter(|link| !link.is_empty())
            .with_context(|| {
                format!(
                    "Adoptium does not publish a detached signature for the selected Java {feature} archive"
                )
            })?;
        crate::core::security::validate_runtime_version(&self.release_name)?;
        crate::core::security::validate_runtime_version(&package.name)?;
        let release_tag = self.release_name.replace('+', "%2B");
        let archive = format!(
            "https://github.com/adoptium/temurin{feature}-binaries/releases/download/{release_tag}/{}",
            package.name
        );
        anyhow::ensure!(
            package.link == archive && signature == format!("{archive}.sig"),
            "Adoptium archive and signature must identify the same exact release asset"
        );
        Ok(signature)
    }
}

#[cfg(feature = "pgp")]
async fn fetch_temurin_signature(url: &str) -> Result<Vec<u8>> {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let response = fetch_public_download(url, GITHUB_USER_AGENT)
            .await?
            .error_for_status()?;
        bounded_metadata_body_with_limit(response, ADOPTIUM_SIGNATURE_LIMIT).await
    })
    .await
    .context("Adoptium signature request exceeded its deadline")?
}

/// Java version info
#[derive(Debug, Clone)]
pub(crate) struct JavaVersion {
    pub version: String,
    pub lts: bool,
}

pub(crate) struct JavaManager {
    security: super::security::RuntimeSecurity,
    versions_dir: PathBuf,
    client: reqwest::Client,
}

impl JavaManager {
    pub fn new() -> Self {
        Self {
            security: super::security::RuntimeSecurity::default(),
            versions_dir: super::DATA_DIR.join("versions/java"),
            client: download_client().clone(),
        }
    }

    /// List available Java versions from Adoptium
    pub async fn list_available(&self) -> Result<Vec<JavaVersion>> {
        #[derive(Deserialize)]
        struct AvailableReleases {
            available_lts_releases: Vec<u32>,
            available_releases: Vec<u32>,
        }

        let releases: AvailableReleases = self
            .client
            .get(format!("{ADOPTIUM_API}/info/available_releases"))
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .context("Failed to fetch Java versions from Adoptium")?
            .error_for_status()
            .context("Adoptium version-list request failed")?
            .bounded_json()
            .await
            .context("Failed to parse Java version data")?;

        let lts_set: HashSet<u32> = releases.available_lts_releases.into_iter().collect();

        let mut features = releases.available_releases;
        features.sort_unstable_by_key(|&feature| std::cmp::Reverse(feature));
        Ok(features
            .into_iter()
            .map(|v| JavaVersion {
                version: v.to_string(),
                lts: lts_set.contains(&v),
            })
            .collect())
    }

    /// Only Adoptium feature-number requests are accepted; anything else
    /// fails before any network request.
    #[cfg_attr(
        not(feature = "pgp"),
        expect(
            clippy::unused_async,
            reason = "Runtime dispatch awaits Java installs in every feature build"
        )
    )]
    pub async fn install(&self, version: &str) -> Result<()> {
        let version = java_feature_number(version)?;
        crate::core::security::validate_runtime_version(&version)?;
        let version_dir = self.versions_dir.join(&version);

        if crate::runtimes::common::is_valid_version_dir(&version_dir) {
            print_already_installed("Java", &version);
            return self.use_version(&version);
        }

        #[cfg(feature = "pgp")]
        {
            self.install_authenticated(&version, &temurin_release_verifier()?)
                .await
        }
        #[cfg(not(feature = "pgp"))]
        anyhow::bail!("Authenticated Java installation requires an OMG build with PGP support")
    }

    #[cfg(feature = "pgp")]
    async fn install_authenticated(&self, version: &str, verifier: &PgpVerifier) -> Result<()> {
        println!(
            "{} Installing Java {} (Adoptium)...\n",
            style::runtime("OMG"),
            style::caution(version)
        );

        let (os, arch) = java_platform()?;

        println!("{} Querying Adoptium API...", style::informative("→"));

        let binaries: Vec<AdoptiumAsset> = self
            .client
            .get(format!(
                "{ADOPTIUM_API}/assets/latest/{version}/hotspot?\
                 architecture={arch}&image_type=jdk&os={os}&vendor=eclipse"
            ))
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .context("Failed to fetch JDK data from Adoptium")?
            .error_for_status()
            .with_context(|| format!("Adoptium has no JDK {version} for {arch}-{os}"))?
            .bounded_json()
            .await
            .context("Failed to parse JDK data")?;

        let asset = binaries.first().ok_or_else(|| {
            anyhow::anyhow!("No JDK {version} found for {arch}. Try: omg list java --available")
        })?;

        let package = &asset.binary.package;
        crate::core::security::validate_runtime_version(&asset.version.semver)?;
        anyhow::ensure!(
            asset.version.semver.split('.').next() == Some(version),
            "Adoptium exact release does not match requested Java feature"
        );
        let signature_url = asset.signature_url(version)?;
        let archive_name = validate_download_filename(&package.name)?;
        let checksum = parse_sha256_digest(&package.checksum, "Adoptium")?;
        let signature = fetch_temurin_signature(signature_url)
            .await
            .context("Failed to fetch the detached Adoptium release signature")?;

        let version_dir = self.versions_dir.join(version);
        fs::create_dir_all(&self.versions_dir)?;
        println!(
            "{} Downloading {}...",
            style::informative("→"),
            archive_name
        );
        let download = begin_download(&self.versions_dir)?;
        let download_path = download.path().join(archive_name);
        download_with_progress(&self.client, &package.link, &download_path, &checksum).await?;
        let signature_file = tempfile::NamedTempFile::new_in(download.path())?;
        fs::write(signature_file.path(), signature)?;
        verifier.verify_detached(&download_path, signature_file.path()).context(
            "Java archive is not authenticated by the pinned Adoptium release key; update OMG if Adoptium rotated its signing key",
        )?;

        println!("{} Extracting (pure Rust)...", style::informative("→"));
        let publisher = super::security::record_download(
            "java",
            version,
            &version_dir,
            &download_path,
            &package.link,
        )
        .context("Failed to record authenticated Java archive identity")?;
        super::security::record_exact_release(
            &version_dir,
            &asset.version.semver,
            &asset.release_name,
            std::collections::BTreeMap::new(),
        )
        .context("Failed to record exact Adoptium release metadata")?;
        let staging = begin_staged_install(&self.versions_dir)?;
        let staging = super::common::extract_tar_gz_staged(&download_path, staging, 1).await?;
        self.publish_install(&staging, version)?;
        publisher.commit();

        print_installed("Java", version);
        self.use_version(version)
    }

    #[cfg(any(feature = "pgp", test))]
    fn publish_install(&self, staging: &tempfile::TempDir, version: &str) -> Result<()> {
        normalize_java_home(staging.path())?;
        super::common::require_regular_file(&staging.path().join("bin/java"))?;
        super::security::validate_java_release(staging.path(), &self.versions_dir.join(version))?;
        let _admission = self
            .security
            .prepare_staged(
                "java",
                version,
                staging.path(),
                &self.versions_dir.join(version),
            )
            .context("Failed to review staged Java runtime")?;
        complete_staged_install(staging, &self.versions_dir.join(version), version)
    }

    /// Switch to a specific version
    pub fn use_version(&self, version: &str) -> Result<()> {
        let version = java_feature_number(version)?;
        let version_dir = self.versions_dir.join(&version);
        crate::core::security::validate_runtime_version(&version)?;
        let lease = super::common::try_lock_runtime_file(&self.versions_dir, ".mutation.lock")?;
        super::common::require_regular_file(&version_dir.join("bin/java"))?;
        let admission = self
            .security
            .installed(
                "java",
                &version_dir,
                super::security::ReviewMode::FreshAttended,
            )
            .context("Failed to review installed Java runtime")?;
        admission.verify(&version_dir)?;
        activate_version_with_lease(&self.versions_dir, &version, Path::new("bin/java"), &lease)?;

        println!("{} Now using Java {version}", style::positive("✓"));
        println!("  {} {}", style::dim("JAVA_HOME:"), version_dir.display());
        println!(
            "  {} {}",
            style::dim("PATH:"),
            self.versions_dir.join("current/bin").display()
        );

        Ok(())
    }

    /// Remove an installed version. Refuses the active version.
    pub fn uninstall(&self, version: &str) -> Result<()> {
        let version = java_feature_number(version)?;
        super::common::uninstall_version(&self.versions_dir, &version)
    }
}

#[cfg(any(feature = "pgp", test))]
fn normalize_java_home(staging: &Path) -> Result<()> {
    let home = staging.join("Contents/Home");
    match fs::symlink_metadata(&home) {
        Ok(metadata) => anyhow::ensure!(metadata.is_dir(), "Java bundle home must be a directory"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("Failed to inspect Java bundle home"),
    }

    let canonical_home = home.canonicalize()?;
    anyhow::ensure!(
        canonical_home.starts_with(staging.canonicalize()?),
        "Java bundle home escapes the staging directory"
    );
    // Flattening moves the symlink base. Links must remain inside Home,
    // even when the original archive's larger bundle would contain them.
    let mut directories = vec![home.clone()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                directories.push(entry.path());
            } else if file_type.is_symlink() {
                super::common::validate_relative_symlink_target(
                    entry.path().strip_prefix(&home)?,
                    &fs::read_link(entry.path())?,
                )?;
                anyhow::ensure!(
                    entry.path().canonicalize()?.starts_with(&canonical_home),
                    "Java bundle link escapes the runtime home: {}",
                    entry.path().display()
                );
            }
        }
    }

    for entry in fs::read_dir(&home)? {
        let entry = entry?;
        let destination = staging.join(entry.file_name());
        match fs::symlink_metadata(&destination) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => anyhow::bail!("Java bundle home conflicts with {}", destination.display()),
            Err(error) => return Err(error).context("Failed to inspect normalized Java home"),
        }
        fs::rename(entry.path(), &destination).with_context(|| {
            format!(
                "Failed to normalize Java bundle entry at {}",
                destination.display()
            )
        })?;
    }
    fs::remove_dir(home).context("Failed to remove the empty Java bundle home")?;
    Ok(())
}

/// Resolve a Java request to the Adoptium feature number it names.
///
/// Adoptium publishes JDKs by feature: `21` and `21.0` are the same release,
/// while a full update (`21.0.5`), a non-zero minor (`21.1`), a prerelease,
/// or a malformed request names nothing this manager can install.
///
/// Pure and crate-visible so the hook PATH closure can normalize Java pins
/// with the same rule instead of duplicating it.
pub(crate) fn java_feature_number(requested: &str) -> Result<String> {
    let version = normalize_version(requested);
    let is_feature = |component: &str| {
        component
            .as_bytes()
            .first()
            .is_some_and(|byte| matches!(byte, b'1'..=b'9'))
            && component.bytes().all(|byte| byte.is_ascii_digit())
            && component.parse::<u32>().is_ok()
    };
    let components: Vec<&str> = version.split('.').collect();
    match components.as_slice() {
        [feature] if is_feature(feature) => Ok(version),
        [feature, "0"] if is_feature(feature) => Ok((*feature).to_owned()),
        _ => Err(anyhow::anyhow!(
            "Invalid Java version {requested:?}: Java installs by feature number (for example 21), not updates such as 21.0.5. Run: omg list java --available"
        )),
    }
}

crate::runtimes::common::impl_runtime_common!(JavaManager);

#[cfg(any(feature = "pgp", test))]
fn java_platform() -> Result<(&'static str, &'static str)> {
    Ok((
        super::common::host_os_tag("Java", "linux", "mac")?,
        super::common::host_arch_tag("Java", "x64", "aarch64")?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::runtimes::security::fixture_bind_candidate as bind_candidate;

    #[cfg(feature = "pgp")]
    #[test]
    fn temurin_certificate_matches_published_fingerprint() -> Result<()> {
        temurin_release_verifier()?;
        Ok(())
    }

    #[cfg(feature = "pgp")]
    #[test]
    fn temurin_signature_must_name_the_selected_archive() -> Result<()> {
        let archive = "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jdk_x64_linux_hotspot_21.0.13.1_2.tar.gz";
        let mut asset = AdoptiumAsset {
            binary: AdoptiumBinary {
                package: AdoptiumPackage {
                    link: archive.into(),
                    name: "OpenJDK21U-jdk_x64_linux_hotspot_21.0.13.1_2.tar.gz".into(),
                    checksum: String::new(),
                    signature_link: Some(format!("{archive}.sig")),
                },
            },
            release_name: "jdk-21.0.13.1+2".into(),
            version: AdoptiumReleaseVersion {
                semver: "21.0.13+100000002.0.LTS".into(),
            },
        };
        assert_eq!(asset.signature_url("21")?, format!("{archive}.sig"));
        assert!(asset.signature_url("17").is_err());
        for signature in [
            format!("{archive}.sha256.txt.sig"),
            format!("{archive}.sig?download=1"),
            format!("{archive}.sig").replace("/adoptium/", "/mirror/"),
            format!("{archive}.sig").replace("linux_hotspot", "mac_hotspot"),
        ] {
            asset.binary.package.signature_link = Some(signature);
            assert!(asset.signature_url("21").is_err());
        }
        Ok(())
    }

    #[cfg(not(feature = "pgp"))]
    #[tokio::test]
    async fn java_install_without_pgp_refuses_before_contacting_adoptium() -> Result<()> {
        let fixture =
            super::super::test_https::HttpsFixture::new("api.adoptium.net", vec![]).await?;
        let directory = tempfile::tempdir()?;
        let manager = JavaManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: directory.path().to_path_buf(),
            client: fixture.client(true)?,
        };
        let error = manager.install("21").await.unwrap_err();
        assert!(format!("{error:#}").contains("requires an OMG build with PGP support"));
        assert!(fixture.finish().await?.is_empty());
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn list_available_fetches_and_sorts_adoptium_releases_descending() -> Result<()> {
        let fixture = super::super::test_https::HttpsFixture::new(
            "api.adoptium.net",
            vec![(
                "/v3/info/available_releases".into(),
                br#"{"available_lts_releases":[17,21],"available_releases":[17,24,21]}"#.to_vec(),
            )],
        )
        .await?;
        let directory = tempfile::tempdir()?;
        let manager = JavaManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: directory.path().to_path_buf(),
            client: fixture.client(true)?,
        };
        let versions = manager.list_available().await?;
        let summary: Vec<(&str, bool)> = versions
            .iter()
            .map(|v| (v.version.as_str(), v.lts))
            .collect();
        assert_eq!(summary, [("24", false), ("21", true), ("17", true)]);
        assert_eq!(fixture.finish().await?.len(), 1);
        Ok(())
    }

    #[cfg(all(target_os = "linux", feature = "pgp"))]
    fn fixture_java_signer() -> Result<(PgpVerifier, sequoia_openpgp::crypto::KeyPair)> {
        use sequoia_openpgp::{
            cert::CertBuilder, policy::StandardPolicy, serialize::Serialize as _,
        };

        let (certificate, _) =
            CertBuilder::general_purpose(Some("omg-java-test@example.invalid")).generate()?;
        let signer = certificate
            .keys()
            .secret()
            .with_policy(&StandardPolicy::new(), None)
            .for_signing()
            .next()
            .context("Fixture certificate has no signing key")?
            .key()
            .clone()
            .into_keypair()?;
        let fingerprint = certificate.fingerprint().to_hex();
        let mut public_key = Vec::new();
        certificate
            .strip_secret_key_material()
            .serialize(&mut public_key)?;
        Ok((
            PgpVerifier::from_public_key_bytes(&public_key, &[&fingerprint])?,
            signer,
        ))
    }

    #[cfg(all(target_os = "linux", feature = "pgp"))]
    fn sign_java_archive(
        signer: &mut sequoia_openpgp::crypto::KeyPair,
        archive: &[u8],
    ) -> Result<Vec<u8>> {
        use sequoia_openpgp::{
            Packet,
            packet::signature::SignatureBuilder,
            serialize::Serialize as _,
            types::{HashAlgorithm, SignatureType},
        };

        let signature = SignatureBuilder::new(SignatureType::Binary)
            .set_hash_algo(HashAlgorithm::SHA256)
            .sign_message(signer, archive)?;
        let mut bytes = Vec::new();
        Packet::from(signature).serialize(&mut bytes)?;
        Ok(bytes)
    }

    #[cfg(all(target_os = "linux", feature = "pgp"))]
    #[tokio::test]
    #[ignore = "requires the isolated fixed-public TLS native fixture"]
    async fn native_public_install_preserves_authenticated_download_boundary() {
        use super::super::test_archive::{PublicationFixture, tar_gz_entries};
        use sha2::{Digest as _, Sha256};

        let archive = tar_gz_entries(
            "jdk-21",
            &[
                ("bin/java", b"fixture Java launcher"),
                ("bin/javac", b"fixture Java compiler"),
                ("release", b"JAVA_VERSION=\"21.0.9\"\n"),
                ("lib/owned.data", b"complete Java implementation"),
            ],
        )
        .unwrap();
        let wrong_release = tar_gz_entries(
            "jdk-24",
            &[
                ("bin/java", b"fixture Java launcher"),
                ("release", b"JAVA_VERSION=\"25.0.1\"\n"),
            ],
        )
        .unwrap();
        let (os, arch) = java_platform().unwrap();
        let api = |feature| {
            format!(
                "/v3/assets/latest/{feature}/hotspot?architecture={arch}&image_type=jdk&os={os}&vendor=eclipse"
            )
        };
        let asset_path = |feature, tag: &str| {
            format!(
                "/adoptium/temurin{feature}-binaries/releases/download/{}/jdk-{feature}.tar.gz",
                tag.replace('+', "%2B")
            )
        };
        let package = |feature, version: &str, tag: &str, body: &[u8], signature| {
            let path = asset_path(feature, tag);
            let mut package = serde_json::json!({
                "link":format!("https://github.com{path}"),
                "name":format!("jdk-{feature}.tar.gz"),
                "checksum":hex::encode(Sha256::digest(body))
            });
            if signature {
                package["signature_link"] =
                    serde_json::json!(format!("https://github.com{path}.sig"));
            }
            serde_json::to_vec(&serde_json::json!([{
                "binary":{"package":package},
                "version":{"semver":version}, "release_name":tag
            }]))
            .unwrap()
        };
        let (verifier, mut signer) = fixture_java_signer().unwrap();
        let (_, mut foreign_signer) = fixture_java_signer().unwrap();
        let signed_archive = sign_java_archive(&mut signer, &archive).unwrap();
        let signed_wrong_release = sign_java_archive(&mut signer, &wrong_release).unwrap();
        let foreign_signature = sign_java_archive(&mut foreign_signer, &archive).unwrap();
        let oversized_signature = vec![0; ADOPTIUM_SIGNATURE_LIMIT + 1];
        let mut changed_archive = archive.clone();
        changed_archive.push(0);
        let cases = [
            (
                21,
                "21.0.9+10",
                "jdk-21.0.9+10",
                archive.as_slice(),
                archive.as_slice(),
                Some(signed_archive.as_slice()),
            ),
            (
                22,
                "22.0.1+1",
                "jdk-22.0.1+1",
                archive.as_slice(),
                b"different checksum".as_slice(),
                Some(signed_archive.as_slice()),
            ),
            (
                23,
                "24.0.1+1",
                "jdk-24.0.1+1",
                archive.as_slice(),
                archive.as_slice(),
                None,
            ),
            (
                24,
                "24.0.1+1",
                "jdk-24.0.1+1",
                wrong_release.as_slice(),
                wrong_release.as_slice(),
                Some(signed_wrong_release.as_slice()),
            ),
            (
                25,
                "25.0.1+1",
                "jdk-25.0.1+1",
                changed_archive.as_slice(),
                changed_archive.as_slice(),
                Some(signed_archive.as_slice()),
            ),
            (
                26,
                "26.0.1+1",
                "jdk-26.0.1+1",
                archive.as_slice(),
                archive.as_slice(),
                Some(foreign_signature.as_slice()),
            ),
            (
                27,
                "27.0.1+1",
                "jdk-27.0.1+1",
                archive.as_slice(),
                archive.as_slice(),
                Some(oversized_signature.as_slice()),
            ),
            (
                16,
                "16.0.2+7",
                "jdk-16.0.2+7",
                archive.as_slice(),
                archive.as_slice(),
                None,
            ),
        ];
        let mut routes = Vec::new();
        for (feature, version, tag, body, expected_body, signature) in cases {
            let metadata = package(feature, version, tag, expected_body, signature.is_some());
            routes.push(("api.adoptium.net", api(feature), metadata));
            if let Some(signature) = signature {
                let path = asset_path(feature, tag);
                routes.push(("github.com", format!("{path}.sig"), signature.to_vec()));
                if feature != 27 {
                    routes.push(("github.com", path, body.to_vec()));
                }
            }
        }
        let routes = routes
            .iter()
            .map(|(host, path, body)| (*host, path.as_str(), body.as_slice()))
            .collect::<Vec<_>>();
        super::super::test_https::fixed_public_routes(&routes);

        let fixture = PublicationFixture::new("java", "bin/java");
        let manager = JavaManager {
            security: super::super::security::RuntimeSecurity::fixture(),
            versions_dir: fixture.versions.clone(),
            client: download_client().clone(),
        };
        manager
            .install_authenticated("21", &verifier)
            .await
            .expect("complete public Java installation");
        let installed = fixture.versions.join("21");
        assert_eq!(
            fs::read(fixture.versions.join("current/bin/java")).unwrap(),
            b"fixture Java launcher"
        );
        assert_eq!(
            fs::read(installed.join("bin/javac")).unwrap(),
            b"fixture Java compiler"
        );
        assert_eq!(
            fs::read(installed.join("release")).unwrap(),
            b"JAVA_VERSION=\"21.0.9\"\n"
        );
        assert_eq!(
            fs::read(installed.join("lib/owned.data")).unwrap(),
            b"complete Java implementation"
        );
        let publisher_identities = || {
            fs::read_dir(fixture.versions.join(".security"))
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .filter(|name| name.to_string_lossy().ends_with(".identity.json"))
                .collect::<std::collections::BTreeSet<_>>()
        };
        let installed_identities = publisher_identities();
        for (feature, message) in [
            ("22", "Checksum mismatch"),
            (
                "23",
                "Adoptium exact release does not match requested Java feature",
            ),
            (
                "24",
                "Java archive release disagrees with exact publisher metadata",
            ),
            ("25", "Java archive is not authenticated"),
            ("26", "Java archive is not authenticated"),
            ("27", "Metadata exceeds 16384-byte limit"),
            ("16", "Adoptium does not publish a detached signature"),
        ] {
            let result = if feature == "16" {
                manager.install(feature).await
            } else {
                manager.install_authenticated(feature, &verifier).await
            };
            let error = result.expect_err("invalid publisher input cannot install Java");
            assert!(
                format!("{error:#}").contains(message),
                "{feature}: {error:#}"
            );
            assert!(!fixture.versions.join(feature).exists());
            assert_eq!(publisher_identities(), installed_identities);
            assert_eq!(
                fs::read_link(fixture.versions.join("current")).unwrap(),
                installed
            );
        }
        let admission = super::super::security::admit_installed(
            "java",
            &installed,
            super::super::security::ReviewMode::CachedOnly,
        )
        .expect("retain exact Java publisher authority");
        admission
            .verify(&installed)
            .expect("complete Java tree remains admitted");
        let identity: serde_json::Value =
            serde_json::from_str(&admission.identity_context().unwrap()).unwrap();
        assert_eq!(identity[0]["version"], "21.0.9+10");
        assert_eq!(identity[0]["vendor"], "temurin");
        manager
            .install("21")
            .await
            .expect("reuse admitted Java without hitting the publisher");
        fs::remove_file(fixture.versions.join("current")).unwrap();
        std::os::unix::fs::symlink("1.0.0", fixture.versions.join("current")).unwrap();
        fixture.assert_previous();
    }

    #[cfg(unix)]
    async fn stage_java_archive(
        versions_dir: &Path,
        runtime_home: &str,
    ) -> Result<tempfile::TempDir> {
        let archive_dir = tempfile::tempdir()?;
        let archive_path = archive_dir.path().join("jdk.tar.gz");
        let encoder = flate2::write::GzEncoder::new(
            fs::File::create(&archive_path)?,
            flate2::Compression::default(),
        );
        let mut archive = tar::Builder::new(encoder);
        for (relative, content) in [("bin/java", b"java".as_slice()), ("bin/javac", b"javac")] {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            archive.append_data(
                &mut header,
                format!("jdk-21/{runtime_home}{relative}"),
                content,
            )?;
        }
        archive.into_inner()?.finish()?;
        let staging = begin_staged_install(versions_dir)?;
        extract_tar_gz(&archive_path, staging.path(), 1).await?;
        Ok(staging)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn publication_normalizes_mac_bundle_home_before_activation() -> Result<()> {
        let versions = tempfile::tempdir()?;
        let manager = JavaManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: versions.path().to_path_buf(),
            client: download_client().clone(),
        };
        let staging = stage_java_archive(versions.path(), "Contents/Home/").await?;

        let destination = manager.versions_dir.join("21");
        bind_candidate("java", "21", staging.path(), &destination)?;

        manager.publish_install(&staging, "21")?;
        manager.use_version("21")?;

        assert_eq!(fs::read(versions.path().join("21/bin/java"))?, b"java");
        assert_eq!(
            fs::read(versions.path().join("current/bin/javac"))?,
            b"javac"
        );
        assert_eq!(
            fs::read_link(versions.path().join("current"))?,
            versions.path().join("21")
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn publication_keeps_linux_home_at_the_runtime_root() -> Result<()> {
        let versions = tempfile::tempdir()?;
        let manager = JavaManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: versions.path().to_path_buf(),
            client: download_client().clone(),
        };
        let staging = stage_java_archive(versions.path(), "").await?;

        let destination = manager.versions_dir.join("21");
        bind_candidate("java", "21", staging.path(), &destination)?;

        manager.publish_install(&staging, "21")?;
        manager.use_version("21")?;

        assert_eq!(fs::read(versions.path().join("current/bin/java"))?, b"java");
        Ok(())
    }

    #[test]
    fn publication_refuses_a_home_without_java_before_creating_a_version() -> Result<()> {
        let versions = tempfile::tempdir()?;
        let manager = JavaManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: versions.path().to_path_buf(),
            client: download_client().clone(),
        };
        let staging = begin_staged_install(versions.path())?;

        assert!(manager.publish_install(&staging, "21").is_err());
        assert!(!versions.path().join("21").exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn publication_refuses_bundle_links_that_would_escape_the_normalized_home() -> Result<()> {
        let versions = tempfile::tempdir()?;
        let manager = JavaManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: versions.path().to_path_buf(),
            client: download_client().clone(),
        };
        let staging = begin_staged_install(versions.path())?;
        fs::create_dir_all(staging.path().join("Contents/Home/bin"))?;
        fs::create_dir_all(staging.path().join("Contents/Resources"))?;
        fs::write(staging.path().join("Contents/Home/bin/java"), b"java")?;
        fs::write(staging.path().join("Contents/Resources/config"), b"config")?;
        std::os::unix::fs::symlink(
            "../../Resources/config",
            staging.path().join("Contents/Home/bin/config"),
        )?;

        assert!(manager.publish_install(&staging, "21").is_err());
        assert!(!versions.path().join("21").exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn publication_preserves_internal_bundle_links_after_normalizing_the_home() -> Result<()> {
        let versions = tempfile::tempdir()?;
        let manager = JavaManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: versions.path().to_path_buf(),
            client: download_client().clone(),
        };
        let staging = begin_staged_install(versions.path())?;
        fs::create_dir_all(staging.path().join("Contents/Home/bin"))?;
        fs::create_dir_all(staging.path().join("Contents/Home/lib/server"))?;
        fs::write(staging.path().join("Contents/Home/bin/java"), b"java")?;
        fs::write(staging.path().join("Contents/Home/lib/server/jvm"), b"jvm")?;
        std::os::unix::fs::symlink("server", staging.path().join("Contents/Home/lib/current"))?;

        let destination = manager.versions_dir.join("21");
        bind_candidate("java", "21", staging.path(), &destination)?;

        manager.publish_install(&staging, "21")?;

        assert_eq!(
            fs::read(versions.path().join("21/lib/current/jvm"))?,
            b"jvm"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn publication_refuses_home_links_that_leave_and_reenter_before_flattening() -> Result<()> {
        let versions = tempfile::tempdir()?;
        let manager = JavaManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: versions.path().to_path_buf(),
            client: download_client().clone(),
        };
        let staging = begin_staged_install(versions.path())?;
        fs::create_dir_all(staging.path().join("Contents/Home/bin"))?;
        fs::create_dir_all(staging.path().join("Contents/Home/lib"))?;
        fs::write(staging.path().join("Contents/Home/bin/java"), b"java")?;
        fs::write(staging.path().join("Contents/Home/lib/jvm"), b"jvm")?;
        std::os::unix::fs::symlink(
            "../../Home/lib/jvm",
            staging.path().join("Contents/Home/bin/config"),
        )?;

        assert!(manager.publish_install(&staging, "21").is_err());
        assert!(!versions.path().join("21").exists());
        Ok(())
    }

    #[test]
    fn test_java_manager_new() -> Result<()> {
        #[cfg(not(debug_assertions))]
        if crate::core::is_root() {
            let mgr = JavaManager::new();
            assert_eq!(
                mgr.versions_dir,
                std::path::PathBuf::from("/var/lib/omg/versions/java")
            );
            return Ok(());
        }

        super::super::common::assert_constructor_inventory(
            "java",
            "runtimes::java::tests::test_java_manager_new",
            || {
                let mgr = JavaManager::new();
                assert!(mgr.versions_dir.ends_with("java"));
                Ok((mgr.list_installed()?, mgr.current_version()))
            },
        )
    }

    #[cfg(unix)]
    #[test]
    fn java_manager_normalizes_v_prefixed_versions() {
        let temp = tempfile::tempdir().expect("temp dir");
        let version_dir = temp.path().join("17");
        fs::create_dir_all(version_dir.join("bin")).expect("bin dir");
        fs::write(version_dir.join("bin/java"), b"java").expect("java binary");
        let manager = JavaManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: temp.path().to_path_buf(),
            client: download_client().clone(),
        };

        bind_candidate("java", "17", &version_dir, &version_dir).unwrap();
        manager.use_version("v17").expect("v prefix must normalize");

        assert_eq!(
            fs::read_link(temp.path().join("current")).expect("current link"),
            version_dir
        );
    }

    #[test]
    fn java_uninstall_uses_the_same_feature_number_as_install() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let version_dir = directory.path().join("21");
        fs::create_dir(&version_dir)?;
        crate::runtimes::common::mark_test_runtime_complete(&version_dir)?;
        let manager = JavaManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: directory.path().to_path_buf(),
            client: download_client().clone(),
        };

        assert!(manager.uninstall("21.0.1").is_err());
        assert!(version_dir.exists());
        manager.uninstall("v21.0")?;
        assert!(!version_dir.exists());
        Ok(())
    }

    #[test]
    fn java_requests_resolve_to_their_adoptium_feature_number() {
        assert_eq!(java_feature_number("21").unwrap(), "21");
        assert_eq!(java_feature_number("v21").unwrap(), "21");
        assert_eq!(java_feature_number("V21").unwrap(), "21");
        assert_eq!(java_feature_number("21.0").unwrap(), "21");
        assert_eq!(java_feature_number("v21.0").unwrap(), "21");
        assert_eq!(java_feature_number("17").unwrap(), "17");
    }

    #[test]
    fn non_feature_java_requests_fail_and_point_to_the_available_list() {
        for request in [
            "21.0.5", "21.0.0", "21.1", "21-ea", "21.0-ea", "", "latest", "21.x", "21.", ".21",
            "2.1.2.1",
        ] {
            let error = java_feature_number(request)
                .err()
                .unwrap_or_else(|| panic!("request {request:?} must fail"));
            let message = error.to_string();
            assert!(
                message.contains("omg list java --available"),
                "error for {request:?} must point to the available list: {message}"
            );
        }
    }

    #[tokio::test]
    async fn install_rejects_non_feature_requests_before_network_access() -> Result<()> {
        let manager = JavaManager::new();
        let error = manager.install("21.0.5").await.unwrap_err();
        assert!(error.to_string().contains("omg list java --available"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn activation_refuses_invalid_publisher_identity_without_changing_current() {
        let fixture = super::super::test_archive::PublicationFixture::new("java", "bin/java");
        let candidate = fixture.versions.join("21");
        fs::create_dir_all(candidate.join("bin")).expect("create candidate Java bin directory");
        fs::write(candidate.join("bin/java"), b"candidate Java launcher")
            .expect("write candidate Java launcher");
        crate::runtimes::security::fixture_prepare("java", "21", &candidate, &candidate)
            .expect("admit the controlled candidate before corrupting its identity");
        fixture.corrupt_identity("21");
        let identity = fs::read(fixture.identity_path("21")).expect("read corrupted identity");
        let manager = JavaManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: fixture.versions.clone(),
            client: download_client().clone(),
        };

        let error = manager
            .use_version("21")
            .expect_err("invalid installed publisher evidence must prevent Java activation");

        assert_eq!(error.to_string(), "Failed to review installed Java runtime");
        assert!(format!("{error:#}").contains("Invalid runtime publisher identity"));
        assert!(error.downcast_ref::<serde_json::Error>().is_some());
        assert_eq!(
            fs::read(fixture.identity_path("21")).expect("failed review preserves evidence"),
            identity
        );
        assert_eq!(
            fs::read(candidate.join("bin/java")).expect("candidate bytes remain unchanged"),
            b"candidate Java launcher"
        );
        fixture.assert_previous();
    }

    #[cfg(unix)]
    #[test]
    fn activation_keeps_sibling_executables_in_the_runtime_bin_directory() {
        let temp = tempfile::tempdir().expect("temp dir");
        let version_dir = temp.path().join("21");
        fs::create_dir_all(version_dir.join("bin")).expect("bin dir");
        fs::write(version_dir.join("bin/java"), b"java").expect("java binary");
        fs::write(version_dir.join("bin/javac"), b"javac").expect("javac binary");
        let manager = JavaManager {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir: temp.path().to_path_buf(),
            client: download_client().clone(),
        };

        bind_candidate("java", "21", &version_dir, &version_dir).unwrap();
        manager
            .use_version("21")
            .expect("feature request must activate");

        assert_eq!(
            fs::read_link(temp.path().join("current")).expect("current link"),
            version_dir
        );
        assert_eq!(
            fs::read(temp.path().join("current/bin/javac")).expect("sibling stays reachable"),
            b"javac".to_vec()
        );
    }

    #[test]
    fn java_platform_is_host_specific() {
        #[cfg(all(
            any(target_os = "linux", target_os = "macos"),
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            let expected = ("linux", "x64");
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            let expected = ("linux", "aarch64");
            #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
            let expected = ("mac", "x64");
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            let expected = ("mac", "aarch64");

            let platform = java_platform().expect("host platform should be supported");
            assert_eq!(
                platform, expected,
                "Java platform must match host operating system and architecture"
            );
        }
        #[cfg(not(all(
            any(target_os = "linux", target_os = "macos"),
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            let _ = java_platform().expect("host platform should be supported");
            panic!(
                "unexpected test host platform: {}/{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            );
        }
    }
}
