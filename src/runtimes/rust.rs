//! Installs Rust toolchains, components and cross-compilation targets from static.rust-lang.org.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use super::common::{
    MAX_DECOMPRESSED_BYTES, RuntimeLease, activate_version_with_lease, begin_staged_install,
    complete_staged_install_with_lease, copy_regular_tree, download_with_progress,
    extract_component_tar_gz, extract_component_tar_xz, is_valid_version_dir, parse_sha256_digest,
    print_already_installed, print_installed, print_using, replace_staged_install_with_lease,
    validate_download_filename,
};
use crate::cli::style;
use crate::core::archive::stripped_archive_path;
use crate::core::http::download_client;

const RUST_DIST_URL: &str = "https://static.rust-lang.org/dist";
const RUST_MANIFEST_PREFIX: &str = "channel-rust";
const RUST_METADATA_FILE: &str = ".omg-toolchain.toml";
const MAX_TOOLCHAIN_FILE_BYTES: u64 = 64 * 1024;

/// Primary key fingerprint of the official Rust Release Signing Key
/// (<https://static.rust-lang.org/rust-key.gpg.ascii>).
#[cfg(feature = "pgp")]
const RUST_RELEASE_FINGERPRINT: &str = "108F66205EAEB0AAA8DD5E1C85AB96E6FA1BE5FE";
#[cfg(feature = "pgp")]
const RUST_MANIFEST_SIGNATURE_LIMIT: usize = 64 * 1024;

#[cfg(feature = "pgp")]
fn rust_release_verifier() -> Result<crate::core::security::pgp::PgpVerifier> {
    crate::core::security::pgp::PgpVerifier::from_public_key_bytes(
        include_bytes!("keys/rust-release-key.asc"),
        &[RUST_RELEASE_FINGERPRINT],
    )
    .context("Cannot load the pinned Rust release certificate")
}

#[cfg(feature = "pgp")]
fn verify_manifest_signature(
    manifest_bytes: &[u8],
    signature_bytes: &[u8],
    verifier: &crate::core::security::pgp::PgpVerifier,
) -> Result<()> {
    let dir = tempfile::Builder::new()
        .prefix(".omg-rust-sig-")
        .tempdir()
        .context("Failed to create temporary directory for Rust manifest signature verification")?;
    let manifest_path = dir.path().join("manifest.toml");
    let sig_path = dir.path().join("manifest.toml.asc");
    fs::write(&manifest_path, manifest_bytes)
        .context("Failed to stage Rust manifest for signature verification")?;
    fs::write(&sig_path, signature_bytes)
        .context("Failed to stage Rust manifest signature for signature verification")?;
    verifier.verify_detached(&manifest_path, &sig_path).context(
        "Rust channel manifest is not authenticated by the pinned Rust release key; update OMG if Rust rotated its signing key",
    )?;
    Ok(())
}

/// Rust version info
#[derive(Debug, Clone)]
pub(crate) struct RustVersion {
    pub(crate) version: String,
    pub(crate) channel: String,
}

fn looks_like_date_parts(year: &str, month: &str, day: &str) -> bool {
    year.len() == 4
        && month.len() == 2
        && day.len() == 2
        && year.bytes().all(|b| b.is_ascii_digit())
        && month.bytes().all(|b| b.is_ascii_digit())
        && day.bytes().all(|b| b.is_ascii_digit())
}

fn is_date_parts(year: &str, month: &str, day: &str) -> bool {
    looks_like_date_parts(year, month, day)
        && year
            .parse::<i16>()
            .ok()
            .zip(month.parse::<i8>().ok())
            .zip(day.parse::<i8>().ok())
            .is_some_and(|((y, m), d)| jiff::civil::Date::new(y, m, d).is_ok())
}

fn is_rust_prerelease_segment(segment: &str) -> bool {
    matches!(segment, "alpha" | "beta" | "rc")
        || segment
            .strip_prefix("alpha.")
            .or_else(|| segment.strip_prefix("beta."))
            .or_else(|| segment.strip_prefix("rc."))
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric()))
}

#[derive(Debug, Clone)]
pub(crate) struct RustToolchainSpec {
    pub(crate) channel: String,
    pub(crate) date: Option<String>,
    pub(crate) host: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct RustToolchainRequest {
    pub(crate) channel: String,
    pub(crate) profile: Option<String>,
    pub(crate) components: Vec<String>,
    pub(crate) targets: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct RustToolchainStatus {
    pub(crate) name: String,
    pub(crate) needs_install: bool,
    pub(crate) missing_components: Vec<String>,
    pub(crate) missing_targets: Vec<String>,
}

#[derive(Clone, Copy)]
enum ToolchainPublication {
    Create,
    Replace,
}

#[derive(Debug, Deserialize)]
struct RustToolchainFile {
    toolchain: RustToolchainSection,
}

#[derive(Debug, Deserialize)]
struct RustToolchainSection {
    channel: Option<String>,
    path: Option<PathBuf>,
    components: Option<Vec<String>>,
    targets: Option<Vec<String>>,
    profile: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct RustToolchainMetadata {
    #[serde(default)]
    release: Option<String>,
    components: BTreeSet<String>,
    targets: BTreeSet<String>,
}

pub(crate) struct RustManager {
    security: super::security::RuntimeSecurity,
    versions_dir: PathBuf,
    client: reqwest::Client,
    verify_manifest_signatures: bool,
}

impl RustManager {
    pub fn new() -> Self {
        Self {
            security: super::security::RuntimeSecurity::default(),
            versions_dir: super::DATA_DIR.join("versions/rust"),
            client: download_client().clone(),
            verify_manifest_signatures: true,
        }
    }

    #[cfg(test)]
    fn test_fixture(versions_dir: PathBuf, client: reqwest::Client) -> Self {
        Self {
            security: crate::runtimes::security::RuntimeSecurity::fixture(),
            versions_dir,
            client,
            verify_manifest_signatures: false,
        }
    }

    /// List the stable version and the rolling beta and nightly channels.
    pub async fn list_available(&self) -> Result<Vec<RustVersion>> {
        let mut versions = Vec::new();

        let manifest = self
            .fetch_manifest("stable", None)
            .await
            .context("Failed to fetch the stable Rust channel manifest")?;
        let version = manifest_version(&manifest).ok_or_else(|| {
            anyhow::anyhow!("Stable Rust channel manifest is missing a rustc version")
        })?;
        versions.push(RustVersion {
            version,
            channel: "stable".to_string(),
        });

        // Add rolling channel aliases. The concrete stable version above
        // already represents the stable channel, so do not emit it twice.
        versions.push(RustVersion {
            version: "beta".to_string(),
            channel: "beta".to_string(),
        });
        versions.push(RustVersion {
            version: "nightly".to_string(),
            channel: "nightly".to_string(),
        });

        Ok(versions)
    }

    pub async fn install(&self, version: &str) -> Result<()> {
        let toolchain = RustToolchainSpec::parse(version)?;
        let mutation_lock = self.lock_mutations()?;
        let version_dir = self.toolchain_dir(&toolchain);

        Self::reject_invalid_toolchain_path(&version_dir)?;
        if is_valid_version_dir(&version_dir) {
            match self
                .refresh_rolling_toolchain(&toolchain, &mutation_lock)
                .await
            {
                Ok(true) => {}
                Ok(false) => print_already_installed("Rust", &toolchain.name()),
                Err(error) => {
                    tracing::warn!("Could not refresh Rust {}: {error}", toolchain.name());
                    print_already_installed("Rust", &toolchain.name());
                }
            }
            return self.activate_toolchain(&toolchain, &mutation_lock);
        }

        let prefix = style::runtime("OMG");
        let toolchain_name = style::caution(&toolchain.name());
        tracing::info!("{prefix} Installing Rust {toolchain_name}...\n");

        self.install_with_profile(&toolchain, "default", &[], &[], &mutation_lock)
            .await?;
        self.activate_toolchain(&toolchain, &mutation_lock)?;

        Ok(())
    }

    /// Restore a saved Rust toolchain without silently refreshing an already-installed
    /// rolling channel (`stable`, `beta`, `nightly`) to a different compiler release.
    pub async fn restore(&self, version: &str) -> Result<()> {
        let toolchain = RustToolchainSpec::parse(version)?;
        if is_rolling_channel(&toolchain) {
            eprintln!(
                "{} Restoring rolling Rust channel '{}' cannot guarantee an exact historical compiler release.",
                style::warning("Warning:"),
                toolchain.name()
            );
        }
        let mutation_lock = self.lock_mutations()?;
        let version_dir = self.toolchain_dir(&toolchain);
        Self::reject_invalid_toolchain_path(&version_dir)?;
        if is_valid_version_dir(&version_dir) {
            print_already_installed("Rust", &toolchain.name());
        } else {
            self.install_with_profile(&toolchain, "default", &[], &[], &mutation_lock)
                .await?;
        }
        self.activate_toolchain(&toolchain, &mutation_lock)
    }

    /// Remove an installed toolchain. Refuses the active toolchain.
    pub fn uninstall(&self, version: &str) -> Result<()> {
        let toolchain = RustToolchainSpec::parse(version)?;
        let name = toolchain.name();
        let mutation_lock = self.lock_mutations()?;
        let _install_lock = super::common::try_lock_runtime_install(&self.versions_dir, &name)?;
        super::common::uninstall_version_with_lease(&self.versions_dir, &name, &mutation_lock)
    }

    pub fn toolchain_status(&self, request: &RustToolchainRequest) -> Result<RustToolchainStatus> {
        let toolchain = RustToolchainSpec::parse(&request.channel)?;
        let version_dir = self.toolchain_dir(&toolchain);
        Self::reject_invalid_toolchain_path(&version_dir)?;
        let needs_install = !is_valid_version_dir(&version_dir);
        let metadata = Self::read_metadata(&version_dir)?;
        let mut required_components =
            profile_components(request.profile.as_deref().unwrap_or("default"))?;
        required_components.extend_from_slice(&request.components);
        required_components.sort_unstable();
        required_components.dedup();
        let missing_components = required_components
            .into_iter()
            .filter(|component| needs_install || !metadata.components.contains(component))
            .collect();
        let mut missing_targets: Vec<_> = request
            .targets
            .iter()
            .filter(|target| is_additional_target(target, &toolchain.host))
            .filter(|target| needs_install || !metadata.targets.contains(*target))
            .cloned()
            .collect();
        missing_targets.sort_unstable();
        missing_targets.dedup();

        Ok(RustToolchainStatus {
            name: toolchain.name(),
            needs_install,
            missing_components,
            missing_targets,
        })
    }

    pub async fn ensure_toolchain(&self, request: &RustToolchainRequest) -> Result<()> {
        let toolchain = RustToolchainSpec::parse(&request.channel)?;
        let mutation_lock = self.lock_mutations()?;
        if is_valid_version_dir(&self.toolchain_dir(&toolchain)) {
            self.refresh_rolling_toolchain(&toolchain, &mutation_lock)
                .await?;
        }

        let status = self.toolchain_status(request)?;
        if !status.needs_install
            && status.missing_components.is_empty()
            && status.missing_targets.is_empty()
        {
            return Ok(());
        }

        if status.needs_install {
            self.install_with_profile(
                &toolchain,
                request.profile.as_deref().unwrap_or("default"),
                &request.components,
                &status.missing_targets,
                &mutation_lock,
            )
            .await
        } else {
            self.apply_incremental_updates(
                &toolchain,
                &status.missing_components,
                &status.missing_targets,
                &mutation_lock,
            )
            .await
        }
    }

    /// The root-wide lease protects toolchain snapshots and the shared current pointer.
    /// Acquisition never waits, so holding it across downloads cannot block the executor.
    /// Keep the lock file in place; unlinking it would permit locks on different inodes.
    fn lock_mutations(&self) -> Result<RuntimeLease> {
        super::common::try_lock_runtime_file(&self.versions_dir, ".mutation.lock").context(
            "Another Rust toolchain operation is running (Another runtime mutation or active use conflicts with this operation; retry when it finishes)",
        )
    }

    fn toolchain_dir(&self, toolchain: &RustToolchainSpec) -> PathBuf {
        self.versions_dir.join(toolchain.name())
    }

    async fn refresh_rolling_toolchain(
        &self,
        toolchain: &RustToolchainSpec,
        mutation_lease: &RuntimeLease,
    ) -> Result<bool> {
        if !is_rolling_channel(toolchain) {
            return Ok(false);
        }

        let version_dir = self.toolchain_dir(toolchain);
        let metadata = Self::read_metadata(&version_dir)?;
        let manifest = self
            .fetch_manifest(&toolchain.channel, toolchain.date.as_deref())
            .await?;
        if !channel_release_changed(toolchain, metadata.release.as_deref(), &manifest)? {
            return Ok(false);
        }

        let components = if metadata.components.is_empty() {
            profile_components("default")?
        } else {
            metadata.components.into_iter().collect()
        };
        let targets = metadata.targets.into_iter().collect::<Vec<_>>();
        self.install_from_manifest(
            toolchain,
            &components,
            &targets,
            &manifest,
            ToolchainPublication::Replace,
            mutation_lease,
        )
        .await?;
        Ok(true)
    }

    fn reject_invalid_toolchain_path(path: &Path) -> Result<()> {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() => Ok(()),
            Ok(_) => anyhow::bail!(
                "Refusing to use non-directory Rust toolchain path: {}",
                path.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| {
                format!("Failed to inspect Rust toolchain path: {}", path.display())
            }),
        }
    }

    fn extract_component(archive_path: &Path, dest_dir: &Path) -> Result<()> {
        let is_xz = archive_path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("xz"));

        if is_xz {
            extract_component_tar_xz(
                archive_path,
                dest_dir,
                MAX_DECOMPRESSED_BYTES,
                &Self::component_entry_selector,
            )
        } else {
            extract_component_tar_gz(
                archive_path,
                dest_dir,
                MAX_DECOMPRESSED_BYTES,
                &Self::component_entry_selector,
            )
        }
    }

    /// Map one untrusted component-archive path to its toolchain-relative
    /// destination path.
    ///
    /// Only `lib`, `bin`, and `share` payloads are retained; manifest and
    /// installer files at the component root are skipped. The
    /// `component-version-target/component` prefix is stripped so payloads
    /// land directly below the toolchain directory, and unsafe path
    /// components are rejected by the shared archive-path validator.
    fn component_entry_selector(path: &Path) -> Result<Option<PathBuf>> {
        Ok(stripped_archive_path(path, 2)?.filter(|path| {
            path.starts_with("lib") || path.starts_with("bin") || path.starts_with("share")
        }))
    }

    fn activate_toolchain(
        &self,
        toolchain: &RustToolchainSpec,
        mutation_lease: &RuntimeLease,
    ) -> Result<()> {
        let toolchain_name = toolchain.name();
        let version_dir = self.toolchain_dir(toolchain);
        let _admission = self
            .security
            .installed(
                "rust",
                &version_dir,
                super::security::ReviewMode::FreshAttended,
            )
            .context("Failed to review installed Rust toolchain")?;
        activate_version_with_lease(
            &self.versions_dir,
            &toolchain_name,
            Path::new("bin/rustc"),
            mutation_lease,
        )?;
        let bin_dir = self.versions_dir.join("current/bin");
        print_using("Rust", &toolchain_name, &bin_dir);
        Ok(())
    }
}

#[cfg(test)]
impl RustManager {
    pub fn current_version(&self) -> Option<String> {
        super::common::get_current_version(&self.versions_dir)
    }
}

impl RustManager {
    pub(crate) fn completion_channel(path: &Path, content: &str) -> Result<Option<String>> {
        if path
            .file_name()
            .is_some_and(|name| name == "rust-toolchain")
            && content.lines().count() == 1
        {
            let value = content.trim();
            anyhow::ensure!(!value.is_empty(), "Empty Rust toolchain file");
            return Ok((!Path::new(value).is_absolute()).then(|| value.to_owned()));
        }

        let section = toml::from_str::<RustToolchainFile>(content)?.toolchain;
        anyhow::ensure!(
            section.channel.is_some()
                || section.path.is_some()
                || section.components.is_some()
                || section.targets.is_some()
                || section.profile.is_some(),
            "Empty Rust toolchain section"
        );
        Ok(section.channel)
    }

    pub(crate) fn parse_toolchain_content(
        path: &Path,
        content: &str,
    ) -> Result<RustToolchainRequest> {
        let is_toml = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name == "rust-toolchain.toml")
            || content.lines().count() != 1
            || content.contains("[toolchain]");

        if is_toml {
            let parsed: RustToolchainFile = toml::from_str(content)?;
            return Ok(RustToolchainRequest {
                channel: parsed
                    .toolchain
                    .channel
                    .context("Missing Rust toolchain channel")?,
                profile: parsed.toolchain.profile,
                components: parsed.toolchain.components.unwrap_or_default(),
                targets: parsed.toolchain.targets.unwrap_or_default(),
            });
        }

        Ok(RustToolchainRequest {
            channel: content.trim().to_string(),
            ..Default::default()
        })
    }

    pub fn parse_toolchain_file(path: &Path) -> Result<RustToolchainRequest> {
        let content = crate::core::safe_ops::read_bounded_regular_file(
            path,
            MAX_TOOLCHAIN_FILE_BYTES,
            "Rust toolchain file",
        )?
        .with_context(|| format!("Rust toolchain file not found: {}", path.display()))?;
        Self::parse_toolchain_content(path, &content)
    }

    async fn install_with_profile(
        &self,
        toolchain: &RustToolchainSpec,
        profile: &str,
        components: &[String],
        targets: &[String],
        mutation_lease: &RuntimeLease,
    ) -> Result<()> {
        let mut required_components = profile_components(profile)?;
        required_components.extend_from_slice(components);
        required_components.sort_unstable();
        required_components.dedup();
        let manifest = self
            .fetch_manifest(&toolchain.channel, toolchain.date.as_deref())
            .await?;
        self.install_from_manifest(
            toolchain,
            &required_components,
            targets,
            &manifest,
            ToolchainPublication::Create,
            mutation_lease,
        )
        .await
    }

    async fn install_from_manifest(
        &self,
        toolchain: &RustToolchainSpec,
        required_components: &[String],
        targets: &[String],
        manifest: &toml::Value,
        publication: ToolchainPublication,
        mutation_lease: &RuntimeLease,
    ) -> Result<()> {
        let version_dir = self.toolchain_dir(toolchain);
        let mut staging = begin_staged_install(&self.versions_dir)?;

        for component in required_components {
            staging = self
                .install_component(staging, component, &toolchain.host, manifest)
                .await?;
        }

        for target in targets {
            if is_additional_target(target, &toolchain.host) {
                staging = self
                    .install_component(staging, "rust-std", target, manifest)
                    .await?;
            }
        }
        let dest_dir = staging.path();

        for component in ["rustc", "cargo"] {
            if required_components
                .iter()
                .any(|required| required == component)
            {
                super::common::require_regular_file(&dest_dir.join("bin").join(component))?;
            }
        }

        let mut metadata = RustToolchainMetadata {
            release: Some(manifest_release(manifest)?),
            ..Default::default()
        };
        metadata
            .components
            .extend(required_components.iter().cloned());
        metadata.targets.extend(targets.iter().cloned());
        Self::write_metadata(dest_dir, &metadata)?;
        let publisher = super::security::record_manifest(
            "rust",
            &toolchain.name(),
            &version_dir,
            "https://static.rust-lang.org/dist/",
            &serde_json::to_vec(manifest)?,
        )
        .context("Failed to record Rust manifest publisher identity")?;
        super::security::record_exact_release(
            &version_dir,
            &manifest_version(manifest).context("Rust manifest has no exact release")?,
            &manifest_release(manifest)?,
            BTreeMap::new(),
        )
        .context("Failed to record exact Rust release metadata")?;
        let _admission = self
            .security
            .prepare_staged_async(
                "rust",
                toolchain.name(),
                dest_dir.to_path_buf(),
                version_dir.clone(),
            )
            .await
            .context("Failed to review staged Rust toolchain")?;
        match publication {
            ToolchainPublication::Create => {
                complete_staged_install_with_lease(
                    &staging,
                    &version_dir,
                    &toolchain.name(),
                    mutation_lease,
                )?;
            }
            ToolchainPublication::Replace => {
                replace_staged_install_with_lease(
                    &staging,
                    &version_dir,
                    &toolchain.name(),
                    mutation_lease,
                )?;
            }
        }

        publisher.commit();
        print_installed("Rust", &toolchain.name());

        Ok(())
    }

    async fn apply_incremental_updates(
        &self,
        toolchain: &RustToolchainSpec,
        components: &[String],
        targets: &[String],
        mutation_lease: &RuntimeLease,
    ) -> Result<()> {
        let version_dir = self.toolchain_dir(toolchain);
        if !is_valid_version_dir(&version_dir) {
            anyhow::bail!(
                "Rust toolchain is not installed as a valid directory: {}",
                version_dir.display()
            );
        }

        let manifest = self
            .fetch_manifest(&toolchain.channel, toolchain.date.as_deref())
            .await?;
        self.apply_incremental_from_manifest(
            toolchain,
            components,
            targets,
            &manifest,
            mutation_lease,
        )
        .await
    }

    async fn apply_incremental_from_manifest(
        &self,
        toolchain: &RustToolchainSpec,
        components: &[String],
        targets: &[String],
        manifest: &toml::Value,
        mutation_lease: &RuntimeLease,
    ) -> Result<()> {
        let version_dir = self.toolchain_dir(toolchain);
        let staging = begin_staged_install(&self.versions_dir)?;
        let src_dir = version_dir.clone();
        let mut staging = tokio::task::spawn_blocking(move || {
            copy_regular_tree(&src_dir, staging.path(), true)?;
            Ok::<_, anyhow::Error>(staging)
        })
        .await
        .context("Rust toolchain copy task failed")??;
        let base = super::security::require_incremental_base(staging.path(), &version_dir)
            .context("Rust component update requires an unchanged reviewed base")?;
        let mut metadata = Self::read_metadata(staging.path())?;
        let installed_release = metadata
            .release
            .as_deref()
            .filter(|release| !release.trim().is_empty())
            .context("Rust toolchain has no recorded release identity; a complete reinstall is required before adding components or targets")?;
        anyhow::ensure!(
            installed_release == manifest_release(manifest)?,
            "Rust manifest release identity does not match the installed toolchain; retry setup before adding components or targets"
        );
        for component in components {
            staging = self
                .install_component(staging, component, &toolchain.host, manifest)
                .await?;
        }
        for target in targets {
            if is_additional_target(target, &toolchain.host) {
                staging = self
                    .install_component(staging, "rust-std", target, manifest)
                    .await?;
            }
        }

        metadata.components.extend(components.iter().cloned());
        metadata.targets.extend(targets.iter().cloned());
        Self::write_metadata(staging.path(), &metadata)?;
        let publisher = super::security::record_manifest(
            "rust",
            &toolchain.name(),
            &version_dir,
            "https://static.rust-lang.org/dist/",
            &serde_json::to_vec(manifest)?,
        )
        .context("Failed to record Rust manifest publisher identity")?;
        super::security::record_exact_release(
            &version_dir,
            &manifest_version(manifest).context("Rust manifest has no exact release")?,
            &manifest_release(manifest)?,
            BTreeMap::new(),
        )
        .context("Failed to record exact Rust release metadata")?;
        let _admission = self
            .security
            .prepare_incremental_async(base, toolchain.name(), staging.path().to_path_buf())
            .await
            .context("Failed to review staged Rust component update")?;
        replace_staged_install_with_lease(
            &staging,
            &version_dir,
            &toolchain.name(),
            mutation_lease,
        )
        .context("Failed to publish reviewed Rust component update")?;
        publisher.commit();
        Ok(())
    }

    async fn install_component(
        &self,
        staging: tempfile::TempDir,
        component: &str,
        target: &str,
        manifest: &toml::Value,
    ) -> Result<tempfile::TempDir> {
        tracing::info!("{} Downloading {}...", style::informative("→"), component);
        let url = manifest_component_url(manifest, component, target)?;
        let filename = url
            .rsplit('/')
            .next()
            .ok_or_else(|| anyhow::anyhow!("Invalid download URL for {component}"))?;
        let filename = validate_download_filename(filename)?;
        let checksum = manifest_component_checksum(manifest, component, target, url)?;
        let download_dir = tempfile::Builder::new()
            .prefix(".rust-component-")
            .tempdir_in(&self.versions_dir)
            .context("Failed to create temporary Rust component directory")?;
        let download_path = download_dir.path().join(filename);

        download_with_progress(url, &download_path, &checksum).await?;
        tracing::info!("{} Extracting {}...", style::informative("→"), component);
        tokio::task::spawn_blocking(move || {
            let _download_dir = download_dir;
            Self::extract_component(&download_path, staging.path())?;
            Ok(staging)
        })
        .await
        .context("Rust component extraction task failed")?
    }

    fn read_metadata(toolchain_dir: &Path) -> Result<RustToolchainMetadata> {
        let path = toolchain_dir.join(RUST_METADATA_FILE);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(RustToolchainMetadata::default());
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "Failed to inspect Rust toolchain metadata: {}",
                        path.display()
                    )
                });
            }
            Ok(metadata) if !metadata.is_file() => {
                anyhow::bail!(
                    "Rust toolchain metadata is not a regular file: {}",
                    path.display()
                );
            }
            Ok(_) => {}
        }
        let content = fs::read_to_string(&path).with_context(|| {
            format!("Failed to read Rust toolchain metadata: {}", path.display())
        })?;
        toml::from_str(&content).with_context(|| {
            format!(
                "Failed to parse Rust toolchain metadata: {}",
                path.display()
            )
        })
    }

    fn write_metadata(toolchain_dir: &Path, metadata: &RustToolchainMetadata) -> Result<()> {
        let path = toolchain_dir.join(RUST_METADATA_FILE);
        let content = toml::to_string_pretty(metadata)?;
        let mut file = tempfile::NamedTempFile::new_in(toolchain_dir).with_context(|| {
            format!(
                "Failed to create Rust toolchain metadata in {}",
                toolchain_dir.display()
            )
        })?;
        file.write_all(content.as_bytes())?;
        file.as_file_mut().sync_all()?;
        file.persist(&path)
            .map_err(|error| error.error)
            .with_context(|| {
                format!(
                    "Failed to persist Rust toolchain metadata at {}",
                    path.display()
                )
            })?;
        Ok(())
    }

    async fn fetch_manifest(&self, channel: &str, date: Option<&str>) -> Result<toml::Value> {
        self.fetch_manifest_from(RUST_DIST_URL, channel, date).await
    }

    async fn fetch_manifest_from(
        &self,
        dist_url: &str,
        channel: &str,
        date: Option<&str>,
    ) -> Result<toml::Value> {
        #[cfg(feature = "pgp")]
        if self.verify_manifest_signatures {
            let verifier = rust_release_verifier()?;
            return self
                .fetch_manifest_verified(dist_url, channel, date, &verifier)
                .await;
        }
        #[cfg(not(feature = "pgp"))]
        if self.verify_manifest_signatures {
            anyhow::bail!(
                "Authenticated Rust installation requires an OMG build with PGP support (installation root: {})",
                self.versions_dir.display()
            );
        }

        let url = manifest_url(dist_url, channel, date);
        let manifest = crate::core::http::fetch_metadata_text(&self.client, &url)
            .await
            .with_context(|| format!("Failed to fetch Rust manifest from {url}"))?;
        toml::from_str(&manifest).map_err(Into::into)
    }

    #[cfg(feature = "pgp")]
    async fn fetch_manifest_verified(
        &self,
        dist_url: &str,
        channel: &str,
        date: Option<&str>,
        verifier: &crate::core::security::pgp::PgpVerifier,
    ) -> Result<toml::Value> {
        let url = manifest_url(dist_url, channel, date);
        let manifest = crate::core::http::fetch_metadata_text(&self.client, &url)
            .await
            .with_context(|| format!("Failed to fetch Rust manifest from {url}"))?;
        let sig_url = format!("{url}.asc");
        let signature = crate::core::http::fetch_metadata_text_limited(
            &self.client,
            &sig_url,
            RUST_MANIFEST_SIGNATURE_LIMIT,
        )
        .await
        .with_context(|| {
            format!("Failed to fetch detached Rust manifest signature from {sig_url}")
        })?;
        verify_manifest_signature(manifest.as_bytes(), signature.as_bytes(), verifier)?;

        toml::from_str(&manifest).map_err(Into::into)
    }
}

fn manifest_url(dist_url: &str, channel: &str, date: Option<&str>) -> String {
    let filename = format!("{RUST_MANIFEST_PREFIX}-{channel}.toml");
    match date {
        Some(d) => format!("{dist_url}/{d}/{filename}"),
        None => format!("{dist_url}/{filename}"),
    }
}

impl RustToolchainSpec {
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        crate::core::security::validate_runtime_version(input)?;
        let mut segments: Vec<&str> = input.split('-').collect();
        let mut channel = segments.first().copied().unwrap_or(input).to_string();

        // Handle prerelease version channels (e.g., "1.82.0-beta.5", "1.82.0-rc.1", "1.82.0-alpha.1")
        if channel.bytes().next().is_some_and(|b| b.is_ascii_digit())
            && let Some(&pre_part) = segments.get(1)
            && is_rust_prerelease_segment(pre_part)
        {
            channel = format!("{channel}-{pre_part}");
            segments.drain(0..2);
        } else {
            segments.remove(0);
        }

        // Parse ISO 8601 calendar date if present (YYYY-MM-DD)
        let date = match (segments.first(), segments.get(1), segments.get(2)) {
            (Some(&y), Some(&m), Some(&d)) if looks_like_date_parts(y, m, d) => {
                anyhow::ensure!(
                    is_date_parts(y, m, d),
                    "Invalid Rust toolchain date: {y}-{m}-{d}"
                );
                segments.drain(0..3);
                Some(format!("{y}-{m}-{d}"))
            }
            _ => None,
        };

        anyhow::ensure!(
            segments.iter().all(|segment| !segment.is_empty()),
            "Invalid Rust toolchain specification: {input}"
        );

        let host = if segments.is_empty() {
            default_host_triple()?
        } else {
            segments.join("-")
        };

        Ok(Self {
            channel,
            date,
            host,
        })
    }

    pub fn name(&self) -> String {
        match &self.date {
            Some(date) => format!("{}-{}-{}", self.channel, date, self.host),
            None => format!("{}-{}", self.channel, self.host),
        }
    }
}

fn default_host_triple() -> Result<String> {
    match (std::env::consts::ARCH, std::env::consts::OS) {
        ("x86_64", "linux") => Ok("x86_64-unknown-linux-gnu".to_string()),
        ("aarch64", "linux") => Ok("aarch64-unknown-linux-gnu".to_string()),
        ("x86_64", "macos") => Ok("x86_64-apple-darwin".to_string()),
        ("aarch64", "macos") => Ok("aarch64-apple-darwin".to_string()),
        ("x86_64", "windows") => Ok("x86_64-pc-windows-msvc".to_string()),
        ("aarch64", "windows") => Ok("aarch64-pc-windows-msvc".to_string()),
        (arch, os) => anyhow::bail!("Unsupported host platform: {arch}-{os}"),
    }
}

fn is_additional_target(target: &str, host: &str) -> bool {
    target != host
}

fn profile_components(profile: &str) -> Result<Vec<String>> {
    let components = match profile {
        "minimal" => vec!["rustc", "cargo", "rust-std"],
        "default" => vec![
            "rustc",
            "cargo",
            "rust-std",
            "rustfmt",
            "clippy",
            "rust-docs",
        ],
        other => anyhow::bail!("Unknown Rust profile: {other}"),
    };
    Ok(components.into_iter().map(String::from).collect())
}

fn manifest_version(manifest: &toml::Value) -> Option<String> {
    manifest
        .get("pkg")
        .and_then(|pkg| pkg.get("rustc"))
        .and_then(|rustc| rustc.get("version"))
        .and_then(|value| value.as_str())
        .map(|value| value.split_whitespace().next().unwrap_or(value).to_string())
}

fn manifest_release(manifest: &toml::Value) -> Result<String> {
    // Keep the full rustc version string, including the parenthetical
    // commit/date. Nightly (and often beta) keep the same semver token
    // across many manifests; stripping it would make rolling refreshes a no-op.
    manifest
        .get("pkg")
        .and_then(|pkg| pkg.get("rustc"))
        .and_then(|rustc| rustc.get("version"))
        .and_then(|value| value.as_str())
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("Rust channel manifest is missing a rustc version"))
}

fn is_rolling_channel(toolchain: &RustToolchainSpec) -> bool {
    toolchain.date.is_none() && matches!(toolchain.channel.as_str(), "stable" | "beta" | "nightly")
}

fn channel_release_changed(
    toolchain: &RustToolchainSpec,
    installed_release: Option<&str>,
    manifest: &toml::Value,
) -> Result<bool> {
    if !is_rolling_channel(toolchain) {
        return Ok(false);
    }
    Ok(installed_release != Some(manifest_release(manifest)?.as_str()))
}

fn manifest_package_name(component: &str) -> &str {
    match component {
        "rustfmt" => "rustfmt-preview",
        "clippy" => "clippy-preview",
        other => other,
    }
}

fn manifest_component_target<'a>(
    manifest: &'a toml::Value,
    component: &str,
    target: &str,
) -> Result<&'a toml::Value> {
    manifest
        .get("pkg")
        .and_then(|pkg| pkg.get(manifest_package_name(component)))
        .and_then(|pkg| pkg.get("target"))
        // Source components are target-independent; an explicit host entry
        // still takes precedence over the distribution's wildcard entry.
        .and_then(|targets| targets.get(target).or_else(|| targets.get("*")))
        .ok_or_else(|| anyhow::anyhow!("Target '{target}' not found for component '{component}'"))
}

/// Pin Rust distribution component downloads strictly to `https://static.rust-lang.org/dist/`.
fn validate_rust_dist_url(raw_url: &str) -> Result<()> {
    let url = super::common::validate_pinned_https_url(
        raw_url,
        "static.rust-lang.org",
        Some("/dist/"),
        true,
        "Rust component download",
    )?;
    if url.scheme() == "https" {
        anyhow::ensure!(
            url.path_segments()
                .is_some_and(|mut segments| segments.all(|part| !part.is_empty() && part != "..")),
            "Rust component download URL does not match the pinned static.rust-lang.org/dist/ origin"
        );
    }
    Ok(())
}

fn manifest_component_url<'a>(
    manifest: &'a toml::Value,
    component: &str,
    target: &str,
) -> Result<&'a str> {
    let target_info = manifest_component_target(manifest, component, target)?;
    let url = target_info
        .get("xz_url")
        .and_then(toml::Value::as_str)
        .or_else(|| target_info.get("url").and_then(toml::Value::as_str))
        .ok_or_else(|| anyhow::anyhow!("No download URL for {component} on {target}"))?;

    validate_rust_dist_url(url)?;
    Ok(url)
}

fn manifest_component_checksum(
    manifest: &toml::Value,
    component: &str,
    target: &str,
    url: &str,
) -> Result<String> {
    let target_info = manifest_component_target(manifest, component, target)?;
    let hash_key = if target_info
        .get("xz_url")
        .and_then(toml::Value::as_str)
        .is_some_and(|xz_url| xz_url == url)
    {
        "xz_hash"
    } else if target_info
        .get("url")
        .and_then(toml::Value::as_str)
        .is_some_and(|plain_url| plain_url == url)
    {
        "hash"
    } else if Path::new(url)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("xz"))
    {
        "xz_hash"
    } else {
        "hash"
    };
    let digest = target_info
        .get(hash_key)
        .and_then(toml::Value::as_str)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Missing SHA-256 checksum ({hash_key}) for Rust component {component} target {target}"
            )
        })?;
    parse_sha256_digest(digest, "Rust distribution manifest")
}

#[cfg(test)]
#[expect(clippy::unwrap_used)] // Idiomatic in tests: panics on failure with clear error context
mod tests {
    use super::*;

    #[tokio::test]
    async fn available_channels_require_a_concrete_stable_release_without_installing() -> Result<()>
    {
        let path = "/dist/channel-rust-stable.toml";
        let fixture = super::super::test_https::HttpsFixture::new(
            "static.rust-lang.org",
            vec![
                (
                    path.into(),
                    b"[pkg.rustc]\nversion = '1.93.1 (owned fixture)'\n".to_vec(),
                ),
                (path.into(), b"manifest-version = '2'\n".to_vec()),
            ],
        )
        .await?;
        let directory = TempDir::new()?;
        let manager =
            RustManager::test_fixture(directory.path().to_path_buf(), fixture.client(true)?);

        let channels = manager.list_available().await?;
        let actual = channels
            .iter()
            .map(|entry| (entry.version.as_str(), entry.channel.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            actual,
            [
                ("1.93.1", "stable"),
                ("beta", "beta"),
                ("nightly", "nightly")
            ]
        );
        let error = manager
            .list_available()
            .await
            .expect_err("missing stable rustc identity must fail");
        assert_eq!(
            error.to_string(),
            "Stable Rust channel manifest is missing a rustc version"
        );
        assert_eq!(
            fixture.finish().await?,
            vec![format!("GET {path} HTTP/1.1"); 2]
        );
        assert_eq!(
            fs::read_dir(directory.path())?.count(),
            0,
            "listing must not create installation state"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pinned_install_refuses_invalid_publisher_identity_without_changing_current() {
        let fixture = super::super::test_archive::PublicationFixture::new("rust", "bin/rustc");
        let manager =
            RustManager::test_fixture(fixture.versions.clone(), download_client().clone());
        let toolchain = RustToolchainSpec::parse("1.93.1").expect("exact pinned Rust coordinate");
        let candidate = manager.toolchain_dir(&toolchain);
        fs::create_dir_all(candidate.join("bin")).expect("create owned installed Rust fixture");
        fs::write(
            candidate.join("bin/rustc"),
            b"owned inert candidate compiler",
        )
        .expect("candidate Rust compiler");
        RustManager::write_metadata(
            &candidate,
            &RustToolchainMetadata {
                release: Some("1.93.1".to_owned()),
                components: BTreeSet::from(["rustc".to_owned()]),
                targets: BTreeSet::new(),
            },
        )
        .expect("installed Rust component identity");
        crate::runtimes::security::fixture_prepare(
            "rust",
            &toolchain.name(),
            &candidate,
            &candidate,
        )
        .expect("admit the controlled installed Rust tree before corrupting identity");
        fixture.corrupt_identity(&toolchain.name());
        let identity =
            fs::read(fixture.identity_path(&toolchain.name())).expect("corrupted identity");
        let binary = fs::read(candidate.join("bin/rustc")).expect("original candidate bytes");

        let error = manager
            .install("1.93.1")
            .await
            .expect_err("unreviewable pinned Rust must not activate");

        assert_eq!(
            error.to_string(),
            "Failed to review installed Rust toolchain"
        );
        assert!(format!("{error:#}").contains("Invalid runtime publisher identity"));
        assert!(error.downcast_ref::<serde_json::Error>().is_some());
        assert_eq!(
            fs::read(candidate.join("bin/rustc")).expect("candidate unchanged"),
            binary
        );
        assert_eq!(
            fs::read(fixture.identity_path(&toolchain.name()))
                .expect("publisher evidence unchanged"),
            identity
        );
        fixture.assert_previous();
    }

    #[tokio::test]
    async fn metadata_retry_recovers_rust_manifest_without_publishing_toolchain() -> Result<()> {
        let path = "/dist/channel-rust-1.85.0.toml";
        let fixture = super::super::test_https::HttpsFixture::new_with_statuses(
            "static.rust-lang.org",
            vec![
                (path.into(), 503, b"temporarily unavailable".to_vec()),
                (path.into(), 200, b"manifest-version = '2'\n".to_vec()),
            ],
        )
        .await?;
        let directory = tempfile::tempdir()?;
        let manager =
            RustManager::test_fixture(directory.path().to_path_buf(), fixture.client(true)?);
        let manifest = manager.fetch_manifest("1.85.0", None).await?;
        assert_eq!(manifest["manifest-version"].as_str(), Some("2"));
        assert_eq!(
            fixture.finish().await?,
            vec![format!("GET {path} HTTP/1.1"); 2]
        );
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn metadata_retry_does_not_retry_invalid_rust_manifest() -> Result<()> {
        let path = "/dist/channel-rust-1.85.0.toml";
        let fixture = super::super::test_https::HttpsFixture::new(
            "static.rust-lang.org",
            vec![(path.into(), b"[invalid".to_vec())],
        )
        .await?;
        let directory = tempfile::tempdir()?;
        let manager =
            RustManager::test_fixture(directory.path().to_path_buf(), fixture.client(true)?);
        assert!(manager.fetch_manifest("1.85.0", None).await.is_err());
        assert_eq!(fixture.finish().await?.len(), 1);
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }
    use std::io::Cursor;
    use tar::{Builder, EntryType, Header};
    use tempfile::TempDir;

    fn component_archive(path: &str, entry_type: EntryType, contents: &[u8]) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        {
            let mut builder = Builder::new(&mut bytes);
            let mut header = Header::new_gnu();
            header.set_entry_type(entry_type);
            header.set_mode(0o755);
            header.set_size(contents.len() as u64);
            header.set_cksum();
            builder.append_data(&mut header, path, contents)?;
            builder.finish()?;
        }
        Ok(bytes)
    }

    fn component_symlink_archive(path: &str, target: &str) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        {
            let mut builder = Builder::new(&mut bytes);
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Symlink);
            header.set_mode(0o755);
            header.set_size(0);
            header.set_link_name(target)?;
            header.set_cksum();
            builder.append_data(&mut header, path, std::io::empty())?;
            builder.finish()?;
        }
        Ok(bytes)
    }

    fn gzip_tar(tar: &[u8]) -> Result<Vec<u8>> {
        use flate2::{Compression, write::GzEncoder};
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(tar)?;
        Ok(encoder.finish()?)
    }

    fn xz_tar(tar: Vec<u8>) -> Result<Vec<u8>> {
        let mut compressed = Vec::new();
        lzma_rs::xz_compress(&mut Cursor::new(tar), &mut compressed)?;
        Ok(compressed)
    }

    #[test]
    fn https_manifest_install_verifies_payloads_publication_and_activation() -> Result<()> {
        const CHILD: &str = "OMG_RUST_INSTALL_FIXTURE_CHILD";
        if std::env::var_os(CHILD).is_some() {
            assert!(crate::core::paths::test_mode());
            return tokio::runtime::Runtime::new()?.block_on(async {
                install_fixture(false, None).await?;
                install_fixture(true, None).await?;
                install_fixture(false, Some("cargo")).await?;
                install_fixture(false, Some("rustc")).await
            });
        }
        // Isolate the existing debug-only loopback policy to this child process.
        // No process-global environment mutation or production policy changes.
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "runtimes::rust::tests::https_manifest_install_verifies_payloads_publication_and_activation", "--nocapture"])
            .env(CHILD, "1")
            .env("OMG_TEST_MODE", "1")
            .output()?;
        anyhow::ensure!(
            output.status.success(),
            "isolated install fixture failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout)?;
        assert!(
            stdout.contains("running 1 test"),
            "the isolated child must execute the exact test body: {stdout}"
        );
        assert!(
            stdout.contains("1 passed; 0 failed; 0 ignored"),
            "the isolated child must report its positive body: {stdout}"
        );
        Ok(())
    }

    async fn install_fixture(corrupt: bool, missing_launcher: Option<&str>) -> Result<()> {
        use sha2::{Digest as _, Sha256};
        use std::fmt::Write as _;
        let toolchain = RustToolchainSpec::parse("1.93.1")?;
        let mut manifest = String::from("[pkg.rustc]\nversion = \"1.93.1\"\n");
        let mut routes = Vec::new();
        for (component, file, payload, xz) in [
            ("cargo", "bin/cargo", b"downloaded cargo".as_slice(), false),
            (
                "rust-std",
                "lib/libstd.rlib",
                b"downloaded standard library".as_slice(),
                true,
            ),
            (
                "rustc",
                "bin/rustc",
                b"downloaded compiler".as_slice(),
                false,
            ),
        ] {
            let file = if missing_launcher == Some(component) {
                "share/doc/stub"
            } else {
                file
            };
            let tar = component_archive(
                &format!("{component}-1.93.1-target/{component}/{file}"),
                EntryType::Regular,
                payload,
            )?;
            let mut archive = if xz { xz_tar(tar)? } else { gzip_tar(&tar)? };
            let extension = if xz { "xz" } else { "gz" };
            let path = format!("/dist/{component}.tar.{extension}");
            let hash = format!("{:x}", Sha256::digest(&archive));
            if corrupt && component == "cargo" {
                archive.push(0);
            }
            routes.push((path, archive));
            write!(
                manifest,
                "[pkg.{component}.target.{}]\nurl = \"ARCHIVE_BASE/dist/{component}.tar.{extension}\"\nhash = \"{hash}\"\n",
                toolchain.host
            )?;
        }
        if corrupt {
            routes.truncate(1);
        }
        let archives = super::super::test_https::HttpFixture::new(routes).await?;
        let manifest = manifest.replace("ARCHIVE_BASE", &format!("http://{}", archives.address));
        let fixture = super::super::test_https::HttpsFixture::new(
            "static.rust-lang.org",
            vec![(
                "/dist/channel-rust-1.93.1.toml".into(),
                manifest.into_bytes(),
            )],
        )
        .await?;
        let versions = TempDir::new()?;
        let manager =
            RustManager::test_fixture(versions.path().to_path_buf(), fixture.client(true)?);
        let request = RustToolchainRequest {
            channel: "1.93.1".into(),
            profile: Some("minimal".into()),
            ..Default::default()
        };
        let result = manager.ensure_toolchain(&request).await;
        let directory = manager.toolchain_dir(&toolchain);
        if corrupt {
            let error = result.expect_err("corrupt component must not publish a toolchain");
            assert!(format!("{error:#}").contains("Checksum mismatch"));
            assert!(!directory.exists());
            assert!(!versions.path().join("current").exists());
            let names: Vec<_> = fs::read_dir(versions.path())?
                .map(|entry| entry.map(|item| item.file_name()))
                .collect::<std::io::Result<_>>()?;
            assert_eq!(names, [".mutation.lock"]);
            assert_eq!(
                fixture.finish().await?,
                ["GET /dist/channel-rust-1.93.1.toml HTTP/1.1"]
            );
            assert_eq!(
                archives.finish().await?,
                ["GET /dist/cargo.tar.gz HTTP/1.1"]
            );
            return Ok(());
        }
        if let Some(component) = missing_launcher {
            let error =
                result.expect_err("missing requested launcher must not publish a toolchain");
            assert!(format!("{error:#}").contains("Missing required runtime binary"));
            assert!(format!("{error:#}").contains(&format!("bin/{component}")));
            assert!(!directory.exists());
            assert!(!versions.path().join("current").exists());
            let names: Vec<_> = fs::read_dir(versions.path())?
                .map(|entry| entry.map(|item| item.file_name()))
                .collect::<std::io::Result<_>>()?;
            assert_eq!(names, [".mutation.lock"]);
            assert_eq!(
                fixture.finish().await?,
                ["GET /dist/channel-rust-1.93.1.toml HTTP/1.1"]
            );
            assert_eq!(
                archives.finish().await?,
                [
                    "GET /dist/cargo.tar.gz HTTP/1.1",
                    "GET /dist/rust-std.tar.xz HTTP/1.1",
                    "GET /dist/rustc.tar.gz HTTP/1.1"
                ]
            );
            return Ok(());
        }
        result?;
        assert_eq!(
            fs::read(directory.join("bin/rustc"))?,
            b"downloaded compiler"
        );
        assert_eq!(fs::read(directory.join("bin/cargo"))?, b"downloaded cargo");
        assert_eq!(
            fs::read(directory.join("lib/libstd.rlib"))?,
            b"downloaded standard library"
        );
        let metadata = RustManager::read_metadata(&directory)?;
        assert_eq!(metadata.release.as_deref(), Some("1.93.1"));
        assert_eq!(
            metadata.components,
            BTreeSet::from(["cargo".into(), "rust-std".into(), "rustc".into()])
        );
        assert!(metadata.targets.is_empty());
        manager.install("1.93.1").await?;
        assert_eq!(fs::read_link(versions.path().join("current"))?, directory);
        assert_eq!(
            fixture.finish().await?,
            ["GET /dist/channel-rust-1.93.1.toml HTTP/1.1"]
        );
        assert_eq!(
            archives.finish().await?,
            [
                "GET /dist/cargo.tar.gz HTTP/1.1",
                "GET /dist/rust-std.tar.xz HTTP/1.1",
                "GET /dist/rustc.tar.gz HTTP/1.1"
            ]
        );
        let names: BTreeSet<_> = fs::read_dir(versions.path())?
            .map(|entry| entry.map(|item| item.file_name()))
            .collect::<std::io::Result<_>>()?;
        assert_eq!(
            names,
            BTreeSet::from([
                ".mutation.lock".into(),
                format!(".admission-{}.lock", toolchain.name()).into(),
                ".security".into(),
                "current".into(),
                toolchain.name().into()
            ])
        );
        manager
            .security
            .installed(
                "rust",
                &directory,
                crate::runtimes::security::ReviewMode::CachedOnly,
            )
            .context("Published Rust fixture must retain cached advisory authority")?
            .verify(&directory)?;
        assert_eq!(
            fs::read_dir(versions.path().join(".security"))?.count(),
            2,
            "published identity and admission must be durable without leaked temporary evidence"
        );
        Ok(())
    }

    #[test]
    fn rust_src_initial_install_downloads_source_and_records_component() -> Result<()> {
        rust_src_contract_child(
            "runtimes::rust::tests::rust_src_initial_install_downloads_source_and_records_component",
            false,
        )
    }

    #[test]
    fn rust_src_incremental_install_preserves_toolchain_and_records_component() -> Result<()> {
        rust_src_contract_child(
            "runtimes::rust::tests::rust_src_incremental_install_preserves_toolchain_and_records_component",
            true,
        )
    }

    fn rust_src_contract_child(name: &str, incremental: bool) -> Result<()> {
        const CHILD: &str = "OMG_RUST_SRC_CONTRACT_CHILD";
        if std::env::var(CHILD).as_deref() == Ok(name) {
            anyhow::ensure!(crate::core::paths::test_mode());
            tokio::runtime::Runtime::new()?.block_on(async {
                for selection in [
                    SourceSelection::Wildcard,
                    SourceSelection::HostPreferred,
                    SourceSelection::Unavailable,
                    SourceSelection::Missing,
                ] {
                    rust_src_install_fixture(incremental, selection).await?;
                }
                Ok::<_, anyhow::Error>(())
            })?;
            println!("RUST_SRC_CONTRACT_COMPLETED {name}");
            return Ok(());
        }
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, name)
            .env("OMG_TEST_MODE", "1")
            .output()?;
        let stdout = String::from_utf8(output.stdout)?;
        anyhow::ensure!(
            output.status.success(),
            "isolated rust-src fixture failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        anyhow::ensure!(
            stdout.contains(&format!("RUST_SRC_CONTRACT_COMPLETED {name}"))
                && stdout.contains("1 passed; 0 failed; 0 ignored"),
            "isolated rust-src child did not execute its contract: {stdout}"
        );
        println!("{stdout}");
        Ok(())
    }

    #[derive(Clone, Copy, Debug)]
    enum SourceSelection {
        Wildcard,
        HostPreferred,
        Unavailable,
        Missing,
    }

    async fn rust_src_install_fixture(incremental: bool, selection: SourceSelection) -> Result<()> {
        use sha2::{Digest as _, Sha256};
        use std::fmt::Write as _;

        let accepted = matches!(
            selection,
            SourceSelection::Wildcard | SourceSelection::HostPreferred
        );
        let toolchain = RustToolchainSpec::parse("1.93.1")?;
        let source_path = "lib/rustlib/src/rust/library/core/src/lib.rs";
        let mut manifest = String::from("[pkg.rustc]\nversion = \"1.93.1\"\n");
        let mut routes = Vec::new();
        for (component, path, payload) in [
            ("cargo", "bin/cargo", b"installed cargo".as_slice()),
            ("rust-src", source_path, b"wildcard source".as_slice()),
            ("rust-std", "lib/libstd.rlib", b"installed std".as_slice()),
            ("rustc", "bin/rustc", b"installed rustc".as_slice()),
        ] {
            if component == "rust-src" && !accepted {
                let target = if matches!(selection, SourceSelection::Unavailable) {
                    "*"
                } else {
                    "unrelated-target"
                };
                writeln!(
                    manifest,
                    "[pkg.rust-src.target.\"{target}\"]\navailable = false"
                )?;
                continue;
            }
            let target = if component == "rust-src" {
                "*"
            } else {
                &toolchain.host
            };
            let archive = gzip_tar(&component_archive(
                &format!("{component}-1.93.1/{component}/{path}"),
                EntryType::Regular,
                payload,
            )?)?;
            let hash = format!("{:x}", Sha256::digest(&archive));
            writeln!(
                manifest,
                "[pkg.{component}.target.\"{target}\"]\navailable = true\nurl = \"ARCHIVE_BASE/{component}.tar.gz\"\nhash = \"{hash}\""
            )?;
            if component == "rust-src" {
                if matches!(selection, SourceSelection::HostPreferred) {
                    let archive = gzip_tar(&component_archive(
                        &format!("rust-src-1.93.1/rust-src/{source_path}"),
                        EntryType::Regular,
                        b"host-specific source",
                    )?)?;
                    writeln!(
                        manifest,
                        "[pkg.rust-src.target.\"{}\"]\navailable = true\nurl = \"ARCHIVE_BASE/host-source.tar.gz\"\nhash = \"{:x}\"",
                        toolchain.host,
                        Sha256::digest(&archive)
                    )?;
                    routes.push(("/host-source.tar.gz".into(), archive));
                } else {
                    routes.push((format!("/{component}.tar.gz"), archive));
                }
            } else if !incremental && (accepted || component == "cargo") {
                routes.push((format!("/{component}.tar.gz"), archive));
            }
        }
        let expected_requests: Vec<_> = routes
            .iter()
            .map(|(path, _)| format!("GET {path} HTTP/1.1"))
            .collect();
        let archives = super::super::test_https::HttpFixture::new(routes).await?;
        let manifest = manifest.replace("ARCHIVE_BASE", &format!("http://{}", archives.address));
        let fixture = super::super::test_https::HttpsFixture::new(
            "static.rust-lang.org",
            vec![(
                "/dist/channel-rust-1.93.1.toml".into(),
                manifest.into_bytes(),
            )],
        )
        .await?;
        let versions = TempDir::new()?;
        let manager =
            RustManager::test_fixture(versions.path().to_path_buf(), fixture.client(true)?);
        let previous = if incremental {
            toolchain.clone()
        } else {
            RustToolchainSpec::parse("1.92.0")?
        };
        let previous_dir = manager.toolchain_dir(&previous);
        fs::create_dir_all(previous_dir.join("bin"))?;
        fs::create_dir_all(previous_dir.join("lib"))?;
        fs::write(previous_dir.join("bin/rustc"), b"installed rustc")?;
        fs::write(previous_dir.join("bin/cargo"), b"installed cargo")?;
        fs::write(previous_dir.join("lib/libstd.rlib"), b"installed std")?;
        RustManager::write_metadata(
            &previous_dir,
            &RustToolchainMetadata {
                release: Some(if incremental { "1.93.1" } else { "1.92.0" }.into()),
                components: BTreeSet::from(["cargo".into(), "rust-std".into(), "rustc".into()]),
                targets: BTreeSet::new(),
            },
        )?;
        let lease = manager.lock_mutations()?;
        crate::runtimes::security::fixture_bind_candidate(
            "rust",
            &previous.name(),
            &previous_dir,
            &previous_dir,
        )
        .context("Bind the previous Rust source-installation fixture")?;
        manager.activate_toolchain(&previous, &lease)?;
        drop(lease);
        let metadata_before = fs::read(previous_dir.join(RUST_METADATA_FILE))?;
        let request = RustToolchainRequest {
            channel: "1.93.1".into(),
            profile: Some("minimal".into()),
            components: vec!["rust-src".into()],
            ..Default::default()
        };
        let result = manager.ensure_toolchain(&request).await;
        let directory = manager.toolchain_dir(&toolchain);
        if accepted {
            result.with_context(|| {
                format!("{selection:?}, incremental={incremental}: requested source must install")
            })?;
            let expected: &[u8] = if matches!(selection, SourceSelection::HostPreferred) {
                b"host-specific source"
            } else {
                b"wildcard source"
            };
            assert_eq!(fs::read(directory.join(source_path))?, expected);
            let metadata = RustManager::read_metadata(&directory)?;
            assert_eq!(metadata.release.as_deref(), Some("1.93.1"));
            assert_eq!(
                metadata.components,
                BTreeSet::from([
                    "cargo".into(),
                    "rust-src".into(),
                    "rust-std".into(),
                    "rustc".into()
                ])
            );
            assert!(
                manager
                    .toolchain_status(&request)?
                    .missing_components
                    .is_empty()
            );
            manager.install("1.93.1").await?;
            assert_eq!(fs::read_link(versions.path().join("current"))?, directory);
        } else {
            let error = result.expect_err("unavailable/missing source must refuse installation");
            assert!(
                error
                    .to_string()
                    .contains(if matches!(selection, SourceSelection::Unavailable) {
                        "No download URL"
                    } else {
                        "not found for component"
                    }),
                "{error:#}"
            );
            assert!(!directory.join(source_path).exists());
            assert!(incremental || !directory.exists());
            assert_eq!(
                fs::read(previous_dir.join(RUST_METADATA_FILE))?,
                metadata_before
            );
            assert_eq!(
                fs::read_link(versions.path().join("current"))?,
                previous_dir
            );
        }
        assert_eq!(
            fs::read(previous_dir.join("bin/rustc"))?,
            b"installed rustc"
        );
        assert_eq!(
            fs::read(previous_dir.join("bin/cargo"))?,
            b"installed cargo"
        );
        assert_eq!(
            fs::read(previous_dir.join("lib/libstd.rlib"))?,
            b"installed std"
        );
        assert_eq!(
            fixture.finish().await?,
            ["GET /dist/channel-rust-1.93.1.toml HTTP/1.1"]
        );
        assert_eq!(archives.finish().await?, expected_requests);
        for entry in fs::read_dir(versions.path())? {
            let name = entry?.file_name();
            assert!(
                !name.to_string_lossy().starts_with(".install-")
                    && !name.to_string_lossy().starts_with(".rust-component-"),
                "unpublished scratch survived: {name:?}"
            );
        }
        println!("rust-src {selection:?} incremental={incremental} accepted={accepted}");
        Ok(())
    }

    #[test]
    fn test_rust_manager_new() -> Result<()> {
        #[cfg(not(debug_assertions))]
        if crate::core::is_root() {
            let mgr = RustManager::new();
            assert_eq!(
                mgr.versions_dir,
                std::path::PathBuf::from("/var/lib/omg/versions/rust")
            );
            return Ok(());
        }

        super::super::common::assert_constructor_inventory(
            "rust",
            "runtimes::rust::tests::test_rust_manager_new",
            || {
                let mgr = RustManager::new();
                assert!(mgr.versions_dir.ends_with("rust"));
                Ok((
                    crate::runtimes::common::list_installed_versions(&mgr.versions_dir)?,
                    mgr.current_version(),
                ))
            },
        )
    }

    #[test]
    fn test_toolchain_spec_parse_stable() {
        let spec = RustToolchainSpec::parse("stable").unwrap();
        assert_eq!(spec.channel, "stable");
        assert!(spec.date.is_none());
    }

    #[test]
    fn test_toolchain_spec_parse_nightly() {
        let spec = RustToolchainSpec::parse("nightly").unwrap();
        assert_eq!(spec.channel, "nightly");
        assert!(spec.date.is_none());
    }

    #[test]
    fn test_toolchain_spec_parse_dated() {
        let spec = RustToolchainSpec::parse("nightly-2024-01-15").unwrap();
        assert_eq!(spec.channel, "nightly");
        assert_eq!(spec.date, Some("2024-01-15".to_string()));
    }

    #[test]
    fn toolchain_specs_reject_unsafe_path_components() {
        for input in ["", ".", "..", "current", "../nightly", "/nightly"] {
            assert!(RustToolchainSpec::parse(input).is_err(), "{input:?}");
        }
    }

    #[test]
    fn test_toolchain_spec_name() {
        let spec = RustToolchainSpec::parse("stable").unwrap();
        let name = spec.name();
        assert!(name.starts_with("stable-"));
        // Platform-agnostic check: should contain any valid OS component
        assert!(name.contains("linux") || name.contains("darwin") || name.contains("windows"));
    }

    #[test]
    fn component_selector_keeps_only_lib_bin_and_share_payloads() -> Result<()> {
        let select = RustManager::component_entry_selector;
        assert_eq!(
            select(Path::new("rustc-1.0.0-target/rustc/bin/rustc"))?,
            Some(PathBuf::from("bin/rustc"))
        );
        assert_eq!(
            select(Path::new(
                "rustc-1.0.0-target/rustc/lib/rustlib/x86_64-unknown-linux-gnu/lib.rlib",
            ))?,
            Some(PathBuf::from(
                "lib/rustlib/x86_64-unknown-linux-gnu/lib.rlib"
            ))
        );
        assert_eq!(
            select(Path::new("rustc-1.0.0-target/rustc/share/man/man1/rustc.1"))?,
            Some(PathBuf::from("share/man/man1/rustc.1"))
        );
        assert_eq!(
            select(Path::new("rustc-1.0.0-target/rustc/components"))?,
            None
        );
        assert_eq!(select(Path::new("rustc-1.0.0-target/rustc/version"))?, None);
        assert_eq!(select(Path::new("rustc-1.0.0-target/rustc/rustc"))?, None);
        // Payload-looking unsafe paths are still rejected, not skipped.
        assert!(select(Path::new("rustc-1.0.0-target/rustc/../../../evil/bin/tool",)).is_err());
        Ok(())
    }

    #[test]
    fn gzip_component_extraction_enforces_decompressed_budget() -> Result<()> {
        let tar = component_archive(
            "rustc-1.0.0-target/rustc/bin/rustc",
            EntryType::Regular,
            &[b'x'; 256],
        )?;
        let directory = TempDir::new()?;
        let archive_path = directory.path().join("rustc.tar.gz");
        fs::write(&archive_path, gzip_tar(&tar)?)?;

        let destination = TempDir::new()?;
        let error = extract_component_tar_gz(
            &archive_path,
            destination.path(),
            128,
            &RustManager::component_entry_selector,
        )
        .expect_err("oversized decompressed archive must fail");

        assert!(error.to_string().contains("decompressed data exceeds"));
        Ok(())
    }

    #[test]
    fn component_extraction_writes_regular_files_inside_the_destination() -> Result<()> {
        let tar = component_archive(
            "rustc-1.0.0-target/rustc/bin/rustc",
            EntryType::Regular,
            b"runtime",
        )?;
        let directory = TempDir::new()?;
        let archive_path = directory.path().join("rustc.tar.gz");
        fs::write(&archive_path, gzip_tar(&tar)?)?;
        let destination = TempDir::new()?;

        extract_component_tar_gz(
            &archive_path,
            destination.path(),
            MAX_DECOMPRESSED_BYTES,
            &RustManager::component_entry_selector,
        )?;

        assert_eq!(fs::read(destination.path().join("bin/rustc"))?, b"runtime");
        Ok(())
    }

    #[test]
    fn component_extraction_rejects_escaping_links() -> Result<()> {
        let tar = component_symlink_archive("rustc-1.0.0-target/rustc/bin/rustc", "../../outside")?;
        let directory = TempDir::new()?;
        let archive_path = directory.path().join("rustc.tar.gz");
        fs::write(&archive_path, gzip_tar(&tar)?)?;
        let destination = TempDir::new()?;

        let error = extract_component_tar_gz(
            &archive_path,
            destination.path(),
            MAX_DECOMPRESSED_BYTES,
            &RustManager::component_entry_selector,
        )
        .expect_err("escaping link entries must be rejected");

        assert!(
            error
                .to_string()
                .contains("escapes the extraction directory")
        );
        assert!(!destination.path().join("bin/rustc").exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn component_extraction_accepts_internal_symlinks() -> Result<()> {
        // Component archives are validated by the shared walker: internal,
        // non-escaping links are allowed exactly like whole-runtime extraction.
        let mut bytes = Vec::new();
        {
            let mut builder = Builder::new(&mut bytes);
            let mut file_header = Header::new_gnu();
            file_header.set_entry_type(EntryType::Regular);
            file_header.set_mode(0o755);
            file_header.set_size(4);
            file_header.set_cksum();
            builder.append_data(
                &mut file_header,
                "rustc-1.0.0-target/rustc/lib/tool",
                &b"tool"[..],
            )?;
            let mut link_header = Header::new_gnu();
            link_header.set_entry_type(EntryType::Symlink);
            link_header.set_mode(0o755);
            link_header.set_size(0);
            link_header.set_link_name("../lib/tool")?;
            link_header.set_cksum();
            builder.append_data(
                &mut link_header,
                "rustc-1.0.0-target/rustc/bin/rustc",
                std::io::empty(),
            )?;
            builder.finish()?;
        }
        let directory = TempDir::new()?;
        let archive_path = directory.path().join("rustc.tar.gz");
        fs::write(&archive_path, gzip_tar(&bytes)?)?;
        let destination = TempDir::new()?;

        extract_component_tar_gz(
            &archive_path,
            destination.path(),
            MAX_DECOMPRESSED_BYTES,
            &RustManager::component_entry_selector,
        )?;

        assert_eq!(fs::read(destination.path().join("lib/tool"))?, b"tool");
        assert!(
            fs::symlink_metadata(destination.path().join("bin/rustc"))?
                .file_type()
                .is_symlink()
        );
        Ok(())
    }

    #[test]
    fn xz_component_extraction_succeeds_with_a_small_budget() -> Result<()> {
        let tar = component_archive(
            "rustc-1.0.0-target/rustc/bin/rustc",
            EntryType::Regular,
            b"runtime",
        )?;
        let directory = TempDir::new()?;
        let archive_path = directory.path().join("rustc.tar.xz");
        fs::write(&archive_path, xz_tar(tar.clone())?)?;
        let destination = TempDir::new()?;

        // The budget covers exactly the decompressed tar payload: extraction
        // must succeed without any slack beyond the real payload size.
        let budget = u64::try_from(tar.len()).context("test archive is too large")?;
        extract_component_tar_xz(
            &archive_path,
            destination.path(),
            budget,
            &RustManager::component_entry_selector,
        )?;

        assert_eq!(fs::read(destination.path().join("bin/rustc"))?, b"runtime");
        Ok(())
    }

    #[test]
    fn xz_component_extraction_over_budget_fails_without_publishing_output() -> Result<()> {
        let tar = component_archive(
            "rustc-1.0.0-target/rustc/bin/rustc",
            EntryType::Regular,
            b"runtime",
        )?;
        let directory = TempDir::new()?;
        let archive_path = directory.path().join("rustc.tar.xz");
        fs::write(&archive_path, xz_tar(tar.clone())?)?;
        let destination = TempDir::new()?;

        let budget = u64::try_from(tar.len()).context("test archive is too large")? - 1;
        let error = extract_component_tar_xz(
            &archive_path,
            destination.path(),
            budget,
            &RustManager::component_entry_selector,
        )
        .expect_err("over-budget decompression must fail");

        assert!(format!("{error:#}").contains("exceeds the"));
        let published: Vec<_> =
            fs::read_dir(destination.path())?.collect::<std::io::Result<Vec<_>>>()?;
        assert!(
            published.is_empty(),
            "over-budget extraction must not publish output"
        );
        Ok(())
    }

    #[tokio::test]
    async fn ensure_toolchain_locks_before_reading_and_releases_after_error() -> Result<()> {
        let versions = TempDir::new()?;
        let manager =
            RustManager::test_fixture(versions.path().to_path_buf(), download_client().clone());
        let request = RustToolchainRequest {
            channel: "1.93.1".to_string(),
            ..Default::default()
        };
        let version_dir = manager.toolchain_dir(&RustToolchainSpec::parse(&request.channel)?);
        fs::create_dir(&version_dir)?;
        fs::write(version_dir.join(RUST_METADATA_FILE), "[invalid metadata")?;
        let lock = manager.lock_mutations()?;

        let busy = manager
            .ensure_toolchain(&request)
            .await
            .expect_err("writer is busy");
        assert!(
            busy.to_string()
                .contains("Another runtime mutation or active use conflicts")
        );
        drop(lock);

        let malformed = manager
            .ensure_toolchain(&request)
            .await
            .expect_err("metadata is invalid");
        assert!(malformed.downcast_ref::<toml::de::Error>().is_some());
        let _released = manager.lock_mutations()?;
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn mutation_lock_rejects_symlinks_without_changing_the_target() -> Result<()> {
        let versions = TempDir::new()?;
        let manager =
            RustManager::test_fixture(versions.path().to_path_buf(), download_client().clone());
        let target = versions.path().join("preserved");
        fs::write(&target, b"unchanged")?;
        std::os::unix::fs::symlink(&target, versions.path().join(".mutation.lock"))?;

        assert!(manager.lock_mutations().is_err());
        assert_eq!(fs::read(target)?, b"unchanged");
        Ok(())
    }

    #[test]
    fn incremental_updates_require_matching_release_identity() -> Result<()> {
        const NAME: &str =
            "runtimes::rust::tests::incremental_updates_require_matching_release_identity";
        if crate::core::testing::run_isolated_test_with_timeout(
            NAME,
            std::time::Duration::from_secs(35),
        ) {
            return Ok(());
        }
        temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(incremental_updates_fixture())
        })
    }

    async fn incremental_updates_fixture() -> Result<()> {
        use sha2::{Digest as _, Sha256};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let archive = gzip_tar(&component_archive(
            "clippy/clippy/bin/cargo-clippy",
            EntryType::Regular,
            b"candidate component",
        )?)?;
        let checksum = format!("{:x}", Sha256::digest(&archive));
        for (installed, candidate, tampered, compatible) in [
            (
                Some("1.95.0-nightly (aaaa 2026-01-01)"),
                "1.95.0-nightly (bbbb 2026-01-02)",
                false,
                false,
            ),
            (Some("1.93.1"), "1.94.0", false, false),
            (None, "1.93.1", false, false),
            (Some(""), "", false, false),
            (Some("1.93.1"), "1.93.1", false, true),
            (Some("1.93.1"), "1.93.1", true, false),
        ] {
            let versions = TempDir::new()?;
            let manager =
                RustManager::test_fixture(versions.path().to_path_buf(), download_client().clone());
            let toolchain = RustToolchainSpec::parse("nightly")?;
            let version_dir = manager.toolchain_dir(&toolchain);
            fs::create_dir_all(version_dir.join("bin"))?;
            fs::write(version_dir.join("bin/rustc"), b"installed compiler")?;
            RustManager::write_metadata(
                &version_dir,
                &RustToolchainMetadata {
                    release: installed.map(str::to_string),
                    components: BTreeSet::from(["rustc".to_string()]),
                    targets: BTreeSet::new(),
                },
            )?;
            super::super::security::fixture_prepare(
                "rust",
                &toolchain.name(),
                &version_dir,
                &version_dir,
            )
            .expect("bind advisory evidence to the installed fixture compiler");
            let compiler = if tampered {
                fs::write(version_dir.join("bin/rustc"), b"changed compiler")?;
                b"changed compiler".as_slice()
            } else {
                b"installed compiler".as_slice()
            };
            let original_metadata = fs::read(version_dir.join(RUST_METADATA_FILE))?;
            let mutation_lock = manager.lock_mutations()?;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let manifest: toml::Value = toml::from_str(&format!(
                "[pkg.rustc]\nversion = {candidate:?}\n[pkg.clippy-preview.target.{}]\nurl = \"http://{address}/clippy.tar.gz\"\nhash = \"{checksum}\"\n",
                toolchain.host,
            ))?;
            let serve = async {
                let (mut socket, _) = listener.accept().await?;
                let mut request = [0; 2048];
                assert!(
                    socket.read(&mut request).await? > 0,
                    "component request is present"
                );
                socket
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            archive.len()
                        )
                        .as_bytes(),
                    )
                    .await?;
                socket.write_all(&archive).await?;
                Ok::<(), std::io::Error>(())
            };
            let components = ["clippy".to_string()];
            let update = manager.apply_incremental_from_manifest(
                &toolchain,
                &components,
                &[],
                &manifest,
                &mutation_lock,
            );
            tokio::pin!(update);
            let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::select! {
                    result = &mut update => result,
                    served = serve => { served?; update.await }
                }
            })
            .await?;
            println!(
                "installed={installed:?} candidate={candidate:?} accepted={} new_component={}",
                result.is_ok(),
                version_dir.join("bin/cargo-clippy").exists()
            );
            assert_eq!(result.is_ok(), compatible, "{result:?}");
            assert_eq!(fs::read(version_dir.join("bin/rustc"))?, compiler);
            if compatible {
                assert_eq!(
                    fs::read(version_dir.join("bin/cargo-clippy"))?,
                    b"candidate component"
                );
                let metadata = RustManager::read_metadata(&version_dir)?;
                assert_eq!(metadata.release.as_deref(), installed);
                assert_eq!(
                    metadata.components,
                    BTreeSet::from(["rustc".to_string(), "clippy".to_string()])
                );
            } else {
                assert!(
                    result
                        .expect_err("incompatible identity")
                        .to_string()
                        .contains(if tampered {
                            "reviewed base"
                        } else {
                            "release identity"
                        })
                );
                assert!(!version_dir.join("bin/cargo-clippy").exists());
                assert_eq!(
                    fs::read(version_dir.join(RUST_METADATA_FILE))?,
                    original_metadata
                );
            }
        }
        Ok(())
    }

    #[test]
    fn incremental_fixture_child_respects_its_deadline() {
        const NAME: &str = "runtimes::rust::tests::incremental_fixture_child_respects_its_deadline";
        if std::env::var("OMG_ISOLATED_FIXTURE_TEST").as_deref() == Ok(NAME) {
            let ready = std::env::var_os("OMG_RUST_DEADLINE_READY").expect("ready marker path");
            let delay_ms = std::env::var("OMG_RUST_DEADLINE_DELAY_MS")
                .expect("child delay in milliseconds")
                .parse::<u64>()
                .expect("numeric child delay");
            std::fs::write(ready, b"child ready").expect("write ready marker");
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        } else {
            let directory = tempfile::tempdir().expect("deadline fixture directory");
            for (delay_ms, timeout_secs, expect_timeout, label) in [
                ("0", 20, false, "completed"),
                ("60000", 10, true, "stalled"),
            ] {
                let ready = directory.path().join(label);
                temp_env::with_vars(
                    [
                        ("NEXTEST", None),
                        ("OMG_RUST_DEADLINE_READY", Some(ready.as_os_str())),
                        (
                            "OMG_RUST_DEADLINE_DELAY_MS",
                            Some(std::ffi::OsStr::new(delay_ms)),
                        ),
                    ],
                    || {
                        let result = std::panic::catch_unwind(|| {
                            crate::core::testing::run_isolated_test_with_timeout(
                                NAME,
                                std::time::Duration::from_secs(timeout_secs),
                            )
                        });
                        if expect_timeout {
                            let failure =
                                result.expect_err("the stalled child must exceed its deadline");
                            let message = failure
                                .downcast_ref::<String>()
                                .map(String::as_str)
                                .or_else(|| failure.downcast_ref::<&str>().copied())
                                .expect("deadline failure must carry a message");
                            assert!(message.contains("exceeded its time or capture bound"));
                        } else {
                            assert!(
                                result.expect("the ready child must complete before its deadline")
                            );
                        }
                        assert_eq!(
                            std::fs::read(&ready).expect("child became ready"),
                            b"child ready"
                        );
                    },
                );
            }
        }
    }

    #[test]
    fn write_metadata_replaces_existing_file_atomically() -> Result<()> {
        let destination = TempDir::new()?;
        let first = RustToolchainMetadata {
            release: Some("1.78.0".to_string()),
            components: BTreeSet::from(["rustc".to_string()]),
            targets: BTreeSet::new(),
        };
        let second = RustToolchainMetadata {
            release: Some("1.79.0".to_string()),
            components: BTreeSet::from(["rustc".to_string(), "cargo".to_string()]),
            targets: BTreeSet::from(["x86_64-unknown-linux-gnu".to_string()]),
        };

        RustManager::write_metadata(destination.path(), &first)?;
        RustManager::write_metadata(destination.path(), &second)?;

        let loaded = RustManager::read_metadata(destination.path())?;
        assert_eq!(loaded.release, second.release);
        assert_eq!(loaded.components, second.components);
        assert_eq!(loaded.targets, second.targets);
        Ok(())
    }

    #[test]
    fn legacy_metadata_without_a_release_remains_readable() -> Result<()> {
        let destination = TempDir::new()?;
        fs::write(
            destination.path().join(RUST_METADATA_FILE),
            "components = [\"rustc\"]\ntargets = []\n",
        )?;

        let loaded = RustManager::read_metadata(destination.path())?;
        assert_eq!(loaded.release, None);
        assert!(loaded.components.contains("rustc"));
        Ok(())
    }

    #[test]
    fn first_install_staging_does_not_publish_until_complete() -> Result<()> {
        let versions = TempDir::new()?;
        let version_dir = versions.path().join("stable-x86_64-unknown-linux-gnu");
        let staging = begin_staged_install(versions.path())?;
        fs::write(staging.path().join("bin-placeholder"), b"partial")?;
        RustManager::write_metadata(
            staging.path(),
            &RustToolchainMetadata {
                release: Some("1.78.0".to_string()),
                components: BTreeSet::from(["rustc".to_string()]),
                targets: BTreeSet::new(),
            },
        )?;

        assert!(!version_dir.exists());
        assert!(crate::runtimes::common::list_installed_versions(versions.path())?.is_empty());

        crate::runtimes::security::fixture_prepare(
            "rust",
            "stable-x86_64-unknown-linux-gnu",
            staging.path(),
            &version_dir,
        )
        .context("Admit initial Rust staging fixture before publication")?;
        crate::runtimes::common::complete_staged_install(
            &staging,
            &version_dir,
            "stable-x86_64-unknown-linux-gnu",
        )?;
        assert!(version_dir.join(RUST_METADATA_FILE).is_file());
        assert_eq!(
            crate::runtimes::common::list_installed_versions(versions.path())?,
            vec!["stable-x86_64-unknown-linux-gnu".to_string()]
        );
        Ok(())
    }

    #[test]
    fn incremental_replace_keeps_existing_files_and_new_metadata() -> Result<()> {
        let versions = TempDir::new()?;
        let version_dir = versions.path().join("stable-x86_64-unknown-linux-gnu");
        fs::create_dir_all(version_dir.join("bin"))?;
        fs::write(version_dir.join("bin/rustc"), b"old")?;
        crate::runtimes::common::mark_test_runtime_complete(&version_dir)?;
        RustManager::write_metadata(
            &version_dir,
            &RustToolchainMetadata {
                release: Some("1.78.0".to_string()),
                components: BTreeSet::from(["rustc".to_string()]),
                targets: BTreeSet::new(),
            },
        )?;

        let staging = begin_staged_install(versions.path())?;
        copy_regular_tree(&version_dir, staging.path(), true)?;
        fs::write(staging.path().join("bin/clippy"), b"new")?;
        let mut metadata = RustManager::read_metadata(staging.path())?;
        metadata.components.insert("clippy".to_string());
        RustManager::write_metadata(staging.path(), &metadata)?;
        crate::runtimes::security::fixture_prepare(
            "rust",
            "stable-x86_64-unknown-linux-gnu",
            staging.path(),
            &version_dir,
        )
        .context("Admit incremental Rust staging fixture before replacement")?;
        crate::runtimes::common::replace_staged_install(
            &staging,
            &version_dir,
            "stable-x86_64-unknown-linux-gnu",
        )?;

        assert_eq!(fs::read(version_dir.join("bin/rustc"))?, b"old");
        assert_eq!(fs::read(version_dir.join("bin/clippy"))?, b"new");
        let loaded = RustManager::read_metadata(&version_dir)?;
        assert!(loaded.components.contains("rustc"));
        assert!(loaded.components.contains("clippy"));
        Ok(())
    }

    #[test]
    fn reject_invalid_toolchain_path_blocks_files_and_allows_missing() -> Result<()> {
        let temp = TempDir::new()?;
        let missing = temp.path().join("missing");
        RustManager::reject_invalid_toolchain_path(&missing)?;

        let file_path = temp.path().join("file");
        fs::write(&file_path, b"not a dir")?;
        let error = RustManager::reject_invalid_toolchain_path(&file_path)
            .expect_err("regular files must be rejected");
        assert!(error.to_string().contains("non-directory"));
        Ok(())
    }

    #[tokio::test]
    async fn manifest_component_downloads_cannot_target_private_networks() -> Result<()> {
        let temp = TempDir::new()?;
        let dest = temp.path().join("evil.tar.xz");
        let error =
            download_with_progress("http://192.168.1.5/evil.tar.xz", &dest, &"a".repeat(64))
                .await
                .expect_err("plain-HTTP private-network downloads must be refused");
        assert!(error.to_string().contains("HTTPS"), "{error}");
        assert!(!dest.exists(), "nothing may be written for refused URLs");
        Ok(())
    }

    #[test]
    fn status_requests_each_non_host_target_once() -> Result<()> {
        let versions = TempDir::new()?;
        let manager =
            RustManager::test_fixture(versions.path().to_path_buf(), download_client().clone());
        let status = manager.toolchain_status(&RustToolchainRequest {
            channel: "stable-x86_64-unknown-linux-gnu".into(),
            targets: vec![
                "wasm32-unknown-unknown".into(),
                "x86_64-unknown-linux-gnu".into(),
                "wasm32-unknown-unknown".into(),
            ],
            ..Default::default()
        })?;
        assert_eq!(status.missing_targets, ["wasm32-unknown-unknown"]);
        Ok(())
    }

    #[test]
    fn test_profile_components() {
        let minimal = profile_components("minimal").unwrap();
        assert!(minimal.contains(&"rustc".to_string()));
        assert!(minimal.contains(&"cargo".to_string()));
        assert!(!minimal.contains(&"clippy".to_string()));

        let default = profile_components("default").unwrap();
        assert!(default.contains(&"clippy".to_string()));
        assert!(default.contains(&"rustfmt".to_string()));
        assert!(profile_components("complete").is_err());
    }

    #[test]
    fn test_default_host_triple() {
        let triple = default_host_triple().unwrap();
        // Platform-agnostic check: should contain any valid OS component
        assert!(
            triple.contains("linux") || triple.contains("darwin") || triple.contains("windows")
        );
        #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        assert_eq!(
            RustToolchainSpec::parse("stable").unwrap().name(),
            "stable-x86_64-unknown-linux-gnu"
        );
    }

    #[test]
    fn manifest_helpers_map_rustfmt_and_clippy_to_preview_packages() -> Result<()> {
        let manifest: toml::Value = toml::from_str(
            r#"
[pkg.rustfmt-preview.target.x86_64-unknown-linux-gnu]
xz_url = "https://static.rust-lang.org/dist/2024-05-02/rustfmt.tar.xz"
xz_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[pkg.clippy-preview.target.x86_64-unknown-linux-gnu]
xz_url = "https://static.rust-lang.org/dist/2024-05-02/clippy.tar.xz"
xz_hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
"#,
        )?;

        assert_eq!(
            manifest_component_url(&manifest, "rustfmt", "x86_64-unknown-linux-gnu")?,
            "https://static.rust-lang.org/dist/2024-05-02/rustfmt.tar.xz"
        );
        assert_eq!(
            manifest_component_url(&manifest, "clippy", "x86_64-unknown-linux-gnu")?,
            "https://static.rust-lang.org/dist/2024-05-02/clippy.tar.xz"
        );
        Ok(())
    }

    #[test]
    fn manifest_component_url_rejects_unpinned_origins() {
        for bad in [
            "https://example.invalid/dist/rustc.tar.xz",
            "http://static.rust-lang.org/dist/rustc.tar.xz",
            "https://static.rust-lang.org/other/rustc.tar.xz",
            "https://static.rust-lang.org:8443/dist/rustc.tar.xz",
            "https://static.rust-lang.org/dist/rustc.tar.xz?token=secret",
            "https://static.rust-lang.org/dist/../secret/rustc.tar.xz",
        ] {
            assert!(validate_rust_dist_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn toolchain_spec_validates_calendar_dates_and_prereleases() {
        let beta = RustToolchainSpec::parse("1.82.0-beta.5").unwrap();
        assert_eq!(beta.channel, "1.82.0-beta.5");
        assert!(beta.date.is_none());

        let rc = RustToolchainSpec::parse("1.82.0-rc.1-x86_64-unknown-linux-gnu").unwrap();
        assert_eq!(rc.channel, "1.82.0-rc.1");
        assert_eq!(rc.host, "x86_64-unknown-linux-gnu");

        let leap = RustToolchainSpec::parse("nightly-2024-02-29").unwrap();
        assert_eq!(leap.date.as_deref(), Some("2024-02-29"));

        assert!(RustToolchainSpec::parse("nightly-2024-02-30").is_err());
        assert!(RustToolchainSpec::parse("nightly-2024-99-99").is_err());
        assert!(RustToolchainSpec::parse("stable-").is_err());
    }

    #[cfg(feature = "pgp")]
    fn fixture_rust_signer() -> Result<(
        crate::core::security::pgp::PgpVerifier,
        sequoia_openpgp::crypto::KeyPair,
    )> {
        use sequoia_openpgp::{
            cert::CertBuilder, policy::StandardPolicy, serialize::Serialize as _,
        };

        let (certificate, _) =
            CertBuilder::general_purpose(Some("omg-rust-test@example.invalid")).generate()?;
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
            crate::core::security::pgp::PgpVerifier::from_public_key_bytes(
                &public_key,
                &[&fingerprint],
            )
            .expect("fixture verifier"),
            signer,
        ))
    }

    #[cfg(feature = "pgp")]
    fn sign_rust_manifest(
        signer: &mut sequoia_openpgp::crypto::KeyPair,
        manifest: &[u8],
    ) -> Result<Vec<u8>> {
        use sequoia_openpgp::{
            Packet,
            armor::{Kind, Writer as ArmorWriter},
            packet::signature::SignatureBuilder,
            serialize::Serialize as _,
            types::{HashAlgorithm, SignatureType},
        };

        let signature = SignatureBuilder::new(SignatureType::Binary)
            .set_hash_algo(HashAlgorithm::SHA256)
            .sign_message(signer, manifest)?;
        let mut bytes = Vec::new();
        let mut writer = ArmorWriter::new(&mut bytes, Kind::Signature)?;
        Packet::from(signature).serialize(&mut writer)?;
        writer.finalize()?;
        Ok(bytes)
    }

    #[test]
    #[cfg(feature = "pgp")]
    fn bundled_rust_release_key_matches_pinned_fingerprint() -> Result<()> {
        use sequoia_openpgp::parse::Parse as _;

        let pinned = include_bytes!("keys/rust-release-key.asc");
        let certs = sequoia_openpgp::cert::CertParser::from_bytes(pinned)
            .context("Pinned Rust release certificate must parse")?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert_eq!(certs.len(), 1);
        assert!(!certs[0].is_tsk());
        assert_eq!(certs[0].fingerprint().to_hex(), RUST_RELEASE_FINGERPRINT);
        let _verifier = rust_release_verifier()?;
        Ok(())
    }

    #[test]
    #[cfg(feature = "pgp")]
    fn verified_manifest_signature_passes_and_rejects_tampered_or_foreign_signatures() -> Result<()>
    {
        let (verifier, mut signer) = fixture_rust_signer()?;
        let (_, mut foreign_signer) = fixture_rust_signer()?;

        let manifest = b"manifest-version = '2'\n[pkg.rustc]\nversion = '1.93.1'\n";
        let valid_sig = sign_rust_manifest(&mut signer, manifest)?;
        let foreign_sig = sign_rust_manifest(&mut foreign_signer, manifest)?;

        verify_manifest_signature(manifest, &valid_sig, &verifier)?;

        let tampered = b"manifest-version = '2'\n[pkg.rustc]\nversion = '1.93.2'\n";
        let err = verify_manifest_signature(tampered, &valid_sig, &verifier)
            .expect_err("tampered manifest must be rejected");
        assert!(format!("{err:#}").contains("Rust channel manifest is not authenticated"));

        let err = verify_manifest_signature(manifest, &foreign_sig, &verifier)
            .expect_err("foreign signature must be rejected");
        assert!(format!("{err:#}").contains("Rust channel manifest is not authenticated"));

        let err = verify_manifest_signature(manifest, b"not a pgp signature", &verifier)
            .expect_err("malformed signature must be rejected");
        assert!(format!("{err:#}").contains("Rust channel manifest is not authenticated"));
        Ok(())
    }

    #[tokio::test]
    #[cfg(feature = "pgp")]
    async fn fetch_manifest_with_verifier_rejects_tampered_and_missing_signature_before_parsing()
    -> Result<()> {
        let (verifier, mut signer) = fixture_rust_signer()?;
        let (_, mut foreign_signer) = fixture_rust_signer()?;

        let manifest = b"manifest-version = '2'\n[pkg.rustc]\nversion = '1.93.1'\n";
        let valid_sig = sign_rust_manifest(&mut signer, manifest)?;
        let foreign_sig = sign_rust_manifest(&mut foreign_signer, manifest)?;
        let path = "/dist/channel-rust-1.93.1.toml";
        let sig_path = "/dist/channel-rust-1.93.1.toml.asc";

        let fixture = super::super::test_https::HttpsFixture::new_with_statuses(
            "static.rust-lang.org",
            vec![
                // Valid signed manifest
                (path.into(), 200, manifest.to_vec()),
                (sig_path.into(), 200, valid_sig.clone()),
                // Tampered (and invalid TOML!) manifest with valid signature for original bytes:
                // must fail on signature verification BEFORE TOML parsing
                (path.into(), 200, b"[invalid-tampered-toml".to_vec()),
                (sig_path.into(), 200, valid_sig),
                // Foreign key signature
                (path.into(), 200, manifest.to_vec()),
                (sig_path.into(), 200, foreign_sig),
                // Missing signature sidecar (404)
                (path.into(), 200, manifest.to_vec()),
                (sig_path.into(), 404, b"Not Found".to_vec()),
            ],
        )
        .await?;
        let directory = TempDir::new()?;
        let manager =
            RustManager::test_fixture(directory.path().to_path_buf(), fixture.client(true)?);

        let parsed = manager
            .fetch_manifest_verified(RUST_DIST_URL, "1.93.1", None, &verifier)
            .await?;
        assert_eq!(parsed["manifest-version"].as_str(), Some("2"));

        let err = manager
            .fetch_manifest_verified(RUST_DIST_URL, "1.93.1", None, &verifier)
            .await
            .expect_err("tampered manifest must fail signature check before TOML parse");
        assert!(format!("{err:#}").contains("Rust channel manifest is not authenticated"));

        let err = manager
            .fetch_manifest_verified(RUST_DIST_URL, "1.93.1", None, &verifier)
            .await
            .expect_err("foreign signature must be rejected");
        assert!(format!("{err:#}").contains("Rust channel manifest is not authenticated"));

        let err = manager
            .fetch_manifest_verified(RUST_DIST_URL, "1.93.1", None, &verifier)
            .await
            .expect_err("missing signature sidecar must fail closed");
        assert!(format!("{err:#}").contains("Failed to fetch detached Rust manifest signature"));

        assert_eq!(fixture.finish().await?.len(), 8);
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }

    /// The manifest is fetched once per install and shared by every
    /// component/target download; this pins the extraction helpers that
    /// consume that single shared manifest.
    #[test]
    fn manifest_helpers_resolve_a_single_shared_manifest() -> Result<()> {
        let hash = "a".repeat(64);
        let manifest_text = format!(
            r#"
[pkg.rustc]
version = "1.78.0 (2024-05-02)"

[pkg.rustc.target.x86_64-unknown-linux-gnu]
xz_url = "https://static.rust-lang.org/dist/2024-05-02/rust-1.78.0-x86_64-unknown-linux-gnu.tar.xz"
xz_hash = "{hash}"
"#
        );
        let manifest: toml::Value = toml::from_str(&manifest_text)?;

        assert_eq!(manifest_version(&manifest).as_deref(), Some("1.78.0"));

        let url = manifest_component_url(&manifest, "rustc", "x86_64-unknown-linux-gnu")?;
        assert!(url.ends_with("rust-1.78.0-x86_64-unknown-linux-gnu.tar.xz"));

        // XZ URLs select the xz_hash field, parsed through the strict digest validator.
        let checksum =
            manifest_component_checksum(&manifest, "rustc", "x86_64-unknown-linux-gnu", url)?;
        assert_eq!(checksum, hash);
        Ok(())
    }

    #[test]
    fn rolling_channel_detects_a_new_manifest_release() -> Result<()> {
        let manifest: toml::Value = toml::from_str(
            r#"
[pkg.rustc]
version = "1.79.0 (2024-06-13)"
"#,
        )?;

        let stable = RustToolchainSpec::parse("stable")?;
        assert!(channel_release_changed(&stable, Some("1.78.0"), &manifest)?);
        assert!(!channel_release_changed(
            &stable,
            Some("1.79.0 (2024-06-13)"),
            &manifest
        )?);
        Ok(())
    }

    #[test]
    fn rolling_nightly_detects_a_new_commit_with_the_same_semver() -> Result<()> {
        let manifest: toml::Value = toml::from_str(
            r#"
[pkg.rustc]
version = "1.80.0-nightly (aaaaaaaaa 2024-06-13)"
"#,
        )?;

        let nightly = RustToolchainSpec::parse("nightly")?;
        assert!(channel_release_changed(
            &nightly,
            Some("1.80.0-nightly (bbbbbbbbb 2024-06-12)"),
            &manifest
        )?);
        assert!(!channel_release_changed(
            &nightly,
            Some("1.80.0-nightly (aaaaaaaaa 2024-06-13)"),
            &manifest
        )?);
        Ok(())
    }

    #[test]
    fn pinned_toolchains_ignore_newer_channel_manifests() -> Result<()> {
        let manifest: toml::Value = toml::from_str(
            r#"
[pkg.rustc]
version = "1.79.0 (2024-06-13)"
"#,
        )?;

        let exact = RustToolchainSpec::parse("1.78.0")?;
        let dated = RustToolchainSpec::parse("nightly-2024-05-02")?;
        assert!(!channel_release_changed(&exact, Some("1.78.0"), &manifest)?);
        assert!(!channel_release_changed(&dated, Some("1.78.0"), &manifest)?);
        Ok(())
    }

    #[test]
    fn date_parts_and_toolchain_channel_and_component_checksum_fallbacks() {
        assert!(!is_date_parts("2025", "1", "01"));
        assert!(is_date_parts("2025", "01", "15"));
        assert!(!is_date_parts("2025", "02", "30"));

        assert_eq!(
            RustManager::completion_channel(
                Path::new("rust-toolchain.toml"),
                "[toolchain]\ntargets = [\"wasm32-unknown-unknown\"]\n",
            )
            .expect("targets-only toolchain file"),
            None
        );
        assert_eq!(
            RustManager::completion_channel(
                Path::new("rust-toolchain.toml"),
                "[toolchain]\nprofile = \"minimal\"\n",
            )
            .expect("profile-only toolchain file"),
            None
        );

        let xz_hash = "a".repeat(64);
        let gz_hash = "b".repeat(64);
        let manifest: toml::Value = toml::from_str(&format!(
            r#"
[pkg.rustc.target.x86_64-unknown-linux-gnu]
available = true
url = "https://static.rust-lang.org/dist/rustc.tar.gz"
hash = "{gz_hash}"
xz_url = "https://static.rust-lang.org/dist/rustc.tar.xz"
xz_hash = "{xz_hash}"
"#
        ))
        .expect("parse manifest");
        assert_eq!(
            manifest_component_checksum(
                &manifest,
                "rustc",
                "x86_64-unknown-linux-gnu",
                "https://static.rust-lang.org/dist/other.tar.xz",
            )
            .expect("xz fallback"),
            xz_hash
        );
        assert_eq!(
            manifest_component_checksum(
                &manifest,
                "rustc",
                "x86_64-unknown-linux-gnu",
                "https://static.rust-lang.org/dist/other.tar.gz",
            )
            .expect("gz fallback"),
            gz_hash
        );
    }

    #[tokio::test]
    async fn restore_rolling_channel_and_additional_target_and_dated_verifier_paths() {
        let fixture = super::super::test_https::HttpsFixture::new_with_statuses(
            "static.rust-lang.org",
            vec![
                (
                    "/dist/channel-rust-stable.toml".to_owned(),
                    404,
                    b"not found".to_vec(),
                ),
                #[cfg(feature = "pgp")]
                (
                    "/dist/2025-01-15/channel-rust-nightly.toml".to_owned(),
                    404,
                    b"not found".to_vec(),
                ),
            ],
        )
        .await
        .expect("https fixture");
        let dir = tempfile::tempdir().expect("temp dir");
        let manager = RustManager::test_fixture(
            dir.path().to_path_buf(),
            fixture.client(true).expect("fixture client"),
        );
        assert!(manager.restore("stable").await.is_err());

        #[cfg(feature = "pgp")]
        {
            let (verifier, _) = fixture_rust_signer().expect("fixture signer");
            assert!(
                manager
                    .fetch_manifest_verified(
                        RUST_DIST_URL,
                        "nightly",
                        Some("2025-01-15"),
                        &verifier
                    )
                    .await
                    .is_err()
            );
        }

        let toolchain = RustToolchainSpec::parse("1.80.0").expect("toolchain spec");
        let lease = manager.lock_mutations().expect("mutation lease");
        let empty_manifest: toml::Value = toml::from_str(
            r#"
[pkg.rustc]
version = "1.80.0 (2024-07-25)"
"#,
        )
        .expect("manifest");
        let extra_target = vec!["wasm32-unknown-unknown".to_owned()];
        assert!(
            manager
                .install_from_manifest(
                    &toolchain,
                    &[],
                    &extra_target,
                    &empty_manifest,
                    ToolchainPublication::Create,
                    &lease,
                )
                .await
                .is_err()
        );

        let version_dir = manager.toolchain_dir(&toolchain);
        fs::create_dir_all(version_dir.join("bin")).expect("bin dir");
        fs::write(version_dir.join("bin/rustc"), b"#!/bin/sh\n").expect("rustc");
        RustManager::write_metadata(
            &version_dir,
            &RustToolchainMetadata {
                release: Some("1.80.0 (2024-07-25)".to_owned()),
                components: BTreeSet::new(),
                targets: BTreeSet::new(),
            },
        )
        .expect("write metadata");
        super::super::security::fixture_prepare(
            "rust",
            &toolchain.name(),
            &version_dir,
            &version_dir,
        )
        .expect("prepare base");
        assert!(
            manager
                .apply_incremental_from_manifest(
                    &toolchain,
                    &[],
                    &extra_target,
                    &empty_manifest,
                    &lease,
                )
                .await
                .is_err()
        );
        assert!(!fixture.finish().await.expect("requests settled").is_empty());
    }

    #[cfg(feature = "pgp")]
    #[test]
    #[serial_test::serial]
    fn fetch_manifest_from_verifies_detached_signature_sidecar() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let dir = TempDir::new()?;
        let client = reqwest::Client::builder().no_proxy().build()?;
        let mut manager = RustManager::test_fixture(dir.path().to_path_buf(), client);
        manager.verify_manifest_signatures = true;

        let (missing_sig, invalid_sig) = temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
            rt.block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let addr = listener.local_addr()?;
                let server = tokio::spawn(async move {
                    let manifest = b"manifest-version = '2'\n";
                    for (status, body) in [
                        // Attempt 1: manifest OK, .asc 404
                        ("200 OK", manifest.as_slice()),
                        ("404 Not Found", b"missing".as_slice()),
                        // Attempt 2: manifest OK, .asc malformed PGP signature
                        ("200 OK", manifest.as_slice()),
                        ("200 OK", b"not-a-pgp-sig".as_slice()),
                    ] {
                        let (mut stream, _) = listener.accept().await.expect("accept rust client");
                        let mut req = Vec::new();
                        while !req.ends_with(b"\r\n\r\n") {
                            req.push(stream.read_u8().await.expect("read byte"));
                        }
                        let head = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        stream.write_all(head.as_bytes()).await.expect("write head");
                        stream.write_all(body).await.expect("write body");
                    }
                });
                let base = format!("http://{addr}/dist");
                let missing_sig = manager.fetch_manifest_from(&base, "1.93.1", None).await;
                let invalid_sig = manager
                    .fetch_manifest_from(&base, "1.93.1", Some("2025-01-15"))
                    .await;
                server.await.expect("manifest server");
                Ok::<_, anyhow::Error>((missing_sig, invalid_sig))
            })
        })?;
        assert!(
            missing_sig
                .expect_err("missing .asc sidecar must fail")
                .to_string()
                .contains("Failed to fetch detached Rust manifest signature")
        );
        assert!(
            format!(
                "{:#}",
                invalid_sig.expect_err("malformed .asc signature must fail")
            )
            .contains("Rust channel manifest is not authenticated")
        );
        Ok(())
    }

    #[cfg(not(feature = "pgp"))]
    #[tokio::test]
    async fn rust_manifest_without_pgp_refuses_before_contacting_the_publisher() -> Result<()> {
        let fixture =
            super::super::test_https::HttpsFixture::new("static.rust-lang.org", vec![]).await?;
        let dir = TempDir::new()?;
        let mut manager =
            RustManager::test_fixture(dir.path().to_path_buf(), fixture.client(true)?);
        manager.verify_manifest_signatures = true;
        let err = manager
            .fetch_manifest("1.93.1", None)
            .await
            .expect_err("PGP-free builds must fail closed before fetching unsigned Rust manifests");
        assert!(format!("{err:#}").contains("requires an OMG build with PGP support"));
        assert!(fixture.finish().await?.is_empty());
        assert_eq!(fs::read_dir(dir.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn parse_toolchain_file_uses_bounded_regular_file_reader() -> Result<()> {
        let dir = TempDir::new()?;
        let valid = dir.path().join("rust-toolchain.toml");
        fs::write(
            &valid,
            "[toolchain]\nchannel = \"1.93.1\"\ncomponents = [\"rustfmt\"]\n",
        )
        .expect("write rust-toolchain.toml");
        let parsed = RustManager::parse_toolchain_file(&valid)?;
        assert_eq!(parsed.channel, "1.93.1");
        assert_eq!(parsed.components, vec!["rustfmt"]);

        let missing = dir.path().join("missing-toolchain.toml");
        let missing_err = RustManager::parse_toolchain_file(&missing)
            .expect_err("missing toolchain file must fail");
        assert!(
            missing_err
                .to_string()
                .contains("Rust toolchain file not found")
        );

        let oversized = dir.path().join("oversized-toolchain");
        fs::write(
            &oversized,
            "a".repeat(MAX_TOOLCHAIN_FILE_BYTES as usize + 1),
        )
        .expect("write oversized toolchain file");
        let size_err = RustManager::parse_toolchain_file(&oversized)
            .expect_err("oversized toolchain file must be rejected");
        assert!(size_err.to_string().contains("refusing to load"));

        #[cfg(unix)]
        {
            let link = dir.path().join("linked-toolchain.toml");
            std::os::unix::fs::symlink(&valid, &link)?;
            let link_err = RustManager::parse_toolchain_file(&link)
                .expect_err("symlinked toolchain file must be rejected");
            assert!(link_err.to_string().contains("not a regular file"));
        }
        Ok(())
    }
}
