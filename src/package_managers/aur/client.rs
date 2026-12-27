//! AUR (Arch User Repository) client with build support

use ahash::AHashSet;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result};
use dialoguer::Confirm;
use futures::{FutureExt, StreamExt, future::BoxFuture};
use owo_colors::OwoColorize;
use serde::{Deserialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tracing::{instrument, warn};

use super::error::AurError;
use super::history::srcinfo_version;
use super::parallel_build::BuildJob;
use super::utils::{
    BuildLifecycleLease, build_user, create_dir_as_user, create_dir_as_user_sync,
    has_word_boundary_match, is_symlink, original_user, original_user_home, remove_dir_as_user,
    sudo_as_user_program, validate_build_dir,
};
use super::{approval, artifact_inspector};

use super::super::aur_deps::{check_dependencies_from_metadata, dependency_name};
use super::super::aur_index::AurIndex;
use super::super::aur_metadata::{AurJsonPackage, open_fresh_metadata_index};
use super::super::aur_sources::{
    download_sources, http_sources, prefetch_vcs_sources, vcs_sources,
};
#[cfg(feature = "pgp")]
use super::super::pkgbuild::PkgBuild;
use crate::config::{AurBuildMethod, AurSecurityProfile, Settings};
use crate::core::http::shared_client;
use crate::core::packages::search::validate_aur_search_query;
use crate::core::{Package, PackageSource, paths};
use crate::package_managers::arch_install::{
    InstallIntent, InstallItem, InstallRequest, InstallTarget, OfficialTarget,
};
use crate::package_managers::pacman_db;
use crate::package_managers::types::Version;
use crate::runtimes::common::MAX_DECOMPRESSED_BYTES;

use crate::core::security::artifact::ArchiveSnapshot;
pub(crate) const AUR_RPC_URL: &str = "https://aur.archlinux.org/rpc";
// makepkg records BUILDDIR and startdir in .BUILDINFO; physical invocation storage stays private.
const SANDBOX_BUILD_ROOT: &str = "/omg-build";
const SANDBOX_SOURCE_ROOT: &str = "/omg-source";

fn sandbox_mount_root(base: &str, mount_destinations: &[&Path]) -> Result<PathBuf> {
    (0..=mount_destinations.len())
        .map(|index| {
            if index == 0 {
                PathBuf::from(base)
            } else {
                PathBuf::from(format!("{base}-{index}"))
            }
        })
        .find(|candidate| {
            mount_destinations.iter().all(|destination| {
                !destination.starts_with(candidate) && !candidate.starts_with(destination)
            })
        })
        .context("Sandbox mount root overlaps an existing mount")
}

fn sandbox_build_root(mount_destinations: &[&Path]) -> Result<PathBuf> {
    sandbox_mount_root(SANDBOX_BUILD_ROOT, mount_destinations)
}

fn sandbox_source_root(mount_destinations: &[&Path]) -> Result<PathBuf> {
    sandbox_mount_root(SANDBOX_SOURCE_ROOT, mount_destinations)
}

const AUR_GIT_URL: &str = "https://aur.archlinux.org";
const AUR_RPC_MAX_URI: usize = 4400;

/// Process-wide lock around ALPM database mutations so parallel AUR builds never race.
/// ALPM serializes installs on `/var/lib/pacman/db.lck`, so concurrent installs — e.g. parallel AUR build
/// waves finishing together — either fail spuriously on the lock or race the
/// ALPM database. Builds stay parallel; installs are applied one at a time.
static INSTALL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static REVIEW_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static PAIRED_BUILD_CACHE: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
const MAX_PKGBUILD_REVIEW_BYTES: usize = 1024 * 1024;
const SANDBOX_FAKEROOT_ENV: (&str, &str) = ("FAKEROOTDONTTRYCHOWN", "1");
const MAX_PKGINFO_BYTES: u64 = 128 * 1024;
const MAX_AUR_BUILD_LOG_BYTES: u64 = 64 * 1024 * 1024;
const MAX_AUR_BUILD_DURATION: Duration = Duration::from_hours(2);
/// Pre-computed length of the AUR RPC info base URL (47 bytes)
const AUR_RPC_INFO_BASE_LEN: usize = 47;

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// PGP Key ID Validation
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Result of PGP key ID validation
#[cfg(any(feature = "pgp", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgpKeyIdStatus {
    /// Full 40-char fingerprint - most secure
    FullFingerprint,
    /// 16-char long key ID - acceptable
    LongKeyId,
    /// 8-char short key ID - INSECURE (vulnerable to collision attacks)
    ShortKeyId,
    /// Empty key ID
    Empty,
    /// Key ID too long (> 64 chars)
    TooLong,
    /// Contains non-hexadecimal characters
    InvalidChars,
    /// Non-standard length (not 8, 16, or 40 chars)
    NonStandardLength,
}

/// Validate a PGP key ID for security.
///
/// # Security
/// - **Short key IDs (8 chars)** are vulnerable to collision attacks where
///   an attacker generates a key with the same short ID as a trusted key.
/// - **Long key IDs (16 chars)** are acceptable but not ideal.
/// - **Full fingerprints (40 chars)** are strongly recommended.
///
/// # Returns
/// - `PgpKeyIdStatus` indicating the validation result:
///   - `"ABCDEF1234567890ABCDEF1234567890ABCDEF12"` → `FullFingerprint`
///   - `"ABCDEF1234567890"` → `LongKeyId`
///   - `"ABCDEF12"` or any 1-15 hex chars → `ShortKeyId` (rejected)
///   - `""` → `Empty`, `>64 chars` → `TooLong`, non-hex → `InvalidChars`,
///     other hex lengths → `NonStandardLength`
#[inline]
#[cfg(any(feature = "pgp", test))]
#[must_use]
pub fn validate_pgp_key_id(key_id: &str) -> PgpKeyIdStatus {
    if key_id.is_empty() {
        return PgpKeyIdStatus::Empty;
    }
    if key_id.len() > 64 {
        return PgpKeyIdStatus::TooLong;
    }
    if !key_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return PgpKeyIdStatus::InvalidChars;
    }

    match key_id.len() {
        40 => PgpKeyIdStatus::FullFingerprint,
        16 => PgpKeyIdStatus::LongKeyId,
        8 => PgpKeyIdStatus::ShortKeyId,
        _ if key_id.len() < 16 => PgpKeyIdStatus::ShortKeyId,
        _ => PgpKeyIdStatus::NonStandardLength,
    }
}

#[cfg(any(feature = "pgp", test))]
fn require_fetchable_pgp_key_id(key_id: &str) -> Result<()> {
    match validate_pgp_key_id(key_id) {
        PgpKeyIdStatus::FullFingerprint | PgpKeyIdStatus::LongKeyId => Ok(()),
        PgpKeyIdStatus::NonStandardLength => {
            tracing::debug!(
                "PGP key ID '{key_id}' is {} chars (40-char fingerprint recommended)",
                key_id.len()
            );
            Ok(())
        }
        PgpKeyIdStatus::ShortKeyId => anyhow::bail!(
            "Rejecting short PGP key ID '{key_id}' (vulnerable to collision attacks). \
             Use full fingerprint (40 chars) or long key ID (16 chars)."
        ),
        PgpKeyIdStatus::Empty | PgpKeyIdStatus::TooLong => {
            anyhow::bail!("Invalid PGP key ID (bad length): {key_id}")
        }
        PgpKeyIdStatus::InvalidChars => {
            anyhow::bail!("Invalid PGP key ID (non-hex chars): {key_id}")
        }
    }
}

#[cfg(feature = "pgp")]
fn create_scoped_pgp_home_with_fetched(
    valid_keys: &[String],
    present_keys: &[String],
    fetched_keys: &[(String, sequoia_openpgp::Cert)],
    source_home: &Path,
    cache_dir: &Path,
) -> Result<tempfile::TempDir> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    use crate::core::security::keyserver;

    std::fs::create_dir_all(cache_dir).with_context(|| {
        format!(
            "Failed to create AUR cache directory: {}",
            cache_dir.display()
        )
    })?;
    let build_keyring = tempfile::Builder::new()
        .prefix("aur-pgp-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(cache_dir)
        .context("Failed to create package-scoped AUR PGP keyring")?;
    let gpg = crate::core::privilege::root_controlled_program_path("gpg")?;
    if !present_keys.is_empty() {
        let exported = std::process::Command::new(&gpg)
            .arg("--no-options")
            .arg("--batch")
            .arg("--homedir")
            .arg(source_home)
            .arg("--export")
            .args(present_keys)
            .output()
            .context("Failed to export AUR PGP keys")?;
        let export_stderr =
            crate::cli::style::sanitize_terminal_text(&String::from_utf8_lossy(&exported.stderr));
        anyhow::ensure!(
            exported.status.success() && !exported.stdout.is_empty(),
            "Failed to export AUR PGP keys: {}",
            export_stderr.trim()
        );
        let key_bundle = build_keyring.path().join("trusted-keys.pgp");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
            .open(&key_bundle)?
            .write_all(&exported.stdout)
            .context("Failed to stage AUR PGP keys")?;
        let imported = std::process::Command::new(&gpg)
            .arg("--no-options")
            .arg("--batch")
            .arg("--homedir")
            .arg(build_keyring.path())
            .arg("--import")
            .arg(&key_bundle)
            .output()
            .context("Failed to initialize package-scoped AUR PGP keyring")?;
        let import_stderr =
            crate::cli::style::sanitize_terminal_text(&String::from_utf8_lossy(&imported.stderr));
        let import_detail = import_stderr.trim();
        anyhow::ensure!(
            imported.status.success(),
            "Failed to initialize package-scoped AUR PGP keyring: {import_detail}"
        );
    }
    // Import freshly fetched keys directly into the ephemeral build keyring so
    // building an AUR package never mutates the user's persistent ~/.gnupg.
    for (key_id, certificate) in fetched_keys {
        let info = keyserver::get_key_info(certificate);
        tracing::debug!("Importing fetched PGP key into ephemeral build keyring: {info}");
        let import_context = format!("Failed to import key {key_id} into ephemeral build keyring");
        keyserver::import_key_into_gnupg(certificate, build_keyring.path())
            .context(import_context)?;
    }
    for key_id in valid_keys {
        anyhow::ensure!(
            keyserver::is_key_in_gnupg(key_id, build_keyring.path())?,
            "Package-scoped AUR PGP keyring is missing {key_id}"
        );
    }
    Ok(build_keyring)
}

fn require_unprivileged_builder(package: &str, is_root: bool) -> Result<()> {
    if is_root {
        anyhow::bail!(
            "AUR packages must not be built as root.\n  \
             → Run omg as your regular user; it will request sudo only for dependency and package installation.\n  \
             → Retry without sudo: omg install {package}"
        );
    }
    Ok(())
}

/// AUR API client with build support
#[derive(Clone)]
pub struct AurClient {
    build_dir: PathBuf,
    settings: Settings,
    package_base_locks: Arc<dashmap::DashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    attended: Option<bool>,
}

impl std::fmt::Debug for AurClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AurClient")
            .field("build_dir", &self.build_dir)
            .field("attended", &self.attended)
            // `settings` deliberately omitted: may carry user-specific paths.
            .finish_non_exhaustive()
    }
}

struct MakepkgEnv {
    // Own the private invocation tree until archives have been sealed.
    _invocation: tempfile::TempDir,
    makeflags: String,
    pkgdest: PathBuf,
    srcdest: PathBuf,
    builddir: PathBuf,
    compiler_cache_dirs: Vec<PathBuf>,
    extra_env: Vec<(String, String)>,
    pgp_home: Option<tempfile::TempDir>,
}

fn reproducible_source_epoch(source_digest: &str) -> Result<String> {
    let prefix = source_digest
        .get(..16)
        .context("Reviewed AUR source digest is truncated")?;
    let value = u64::from_str_radix(prefix, 16).context("Reviewed AUR source digest is invalid")?;
    // SOURCE_DATE_EPOCH is the reproducible-build ecosystem's standard input
    // for timestamps that would otherwise vary between builds. Deriving it
    // solely from the reviewed source preserves that invariant without trusting
    // repository-controlled Git metadata.
    // https://reproducible-builds.org/specs/source-date-epoch/
    // Arch makepkg unifies source/package mtimes and package metadata when this
    // variable is set: https://man.archlinux.org/man/makepkg.8#REPRODUCIBILITY
    Ok((946_684_800_u64 + value % 1_577_923_200).to_string())
}

fn set_reproducible_source_epoch(env: &mut MakepkgEnv, source: &ReviewedSource) -> Result<()> {
    env.extra_env.retain(|(key, _)| key != "SOURCE_DATE_EPOCH");
    env.extra_env.push((
        "SOURCE_DATE_EPOCH".to_owned(),
        reproducible_source_epoch(&source.digest)?,
    ));
    Ok(())
}

/// Change only the newly created invocation directory, using its open handle.
/// Children must be created after this succeeds when setup was elevated.
fn prepare_invocation_directory(
    path: &Path,
    owner: Option<(nix::unistd::Uid, nix::unistd::Gid)>,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let metadata = directory.metadata()?;
    anyhow::ensure!(
        metadata.is_dir()
            && metadata.uid() == nix::unistd::geteuid().as_raw()
            && metadata.mode() & 0o777 == 0o700,
        "AUR invocation must be a private directory owned by its creator"
    );
    if let Some((uid, gid)) = owner {
        nix::unistd::fchown(&directory, Some(uid), Some(gid))
            .context("Failed to assign the private AUR invocation to the build user")?;
        let metadata = directory.metadata()?;
        anyhow::ensure!(
            metadata.uid() == uid.as_raw()
                && metadata.gid() == gid.as_raw()
                && metadata.mode() & 0o777 == 0o700,
            "AUR invocation ownership or permissions did not match the build user"
        );
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct AuthorizedBuild {
    // Keep cleanup excluded across the review-to-build handoff and dependency work.
    lifecycle_guard: BuildLifecycleLease,
    package: String,
    requested_outputs: Vec<String>,
    reviewed_digest: ReviewedSource,
}

/// Sealed archive paired with its verified inspection evidence so later
/// authorization and install stages do not re-decompress or re-hash it.
#[derive(Debug)]
pub(crate) struct AuthorizedArchive {
    snapshot: ArchiveSnapshot,
    inspection: artifact_inspector::ArtifactInspection,
}

impl AuthorizedArchive {
    #[cfg(test)]
    fn from_snapshot(snapshot: ArchiveSnapshot) -> Result<Self> {
        let inspection = artifact_inspector::inspect_archive(&snapshot.path())?.into_inspection();
        snapshot.verify_sha256(&inspection.archive_sha256)?;
        Ok(Self {
            snapshot,
            inspection,
        })
    }
}

/// Sealed outputs admitted under the build's actual security profile.
#[derive(Debug)]
pub(crate) struct BuiltPackages {
    archives: Vec<AuthorizedArchive>,
    profile: AurSecurityProfile,
    requested_outputs: BTreeSet<String>,
}

impl BuiltPackages {
    pub(crate) fn len(&self) -> usize {
        self.archives.len()
    }

    /// Preserve each package's existing ALPM installation reason during bulk
    /// upgrades so previously automatic dependencies are not promoted to
    /// explicit packages.
    pub(crate) fn preserve_installed_reasons(&mut self) {
        self.requested_outputs.clear();
    }

    fn require_profile(&self, current: AurSecurityProfile) -> Result<()> {
        anyhow::ensure!(
            current != AurSecurityProfile::Hardened || self.profile == AurSecurityProfile::Hardened,
            "Packages built under the Standard AUR profile cannot be installed under the current Hardened profile; rebuild them under Hardened settings"
        );
        Ok(())
    }
}

/// The exact local source files approved before any build command runs.
#[derive(Debug, Clone)]
struct ReviewedSource {
    files: std::collections::BTreeMap<PathBuf, Vec<u8>>,
    modes: std::collections::BTreeMap<PathBuf, u32>,
    symlinks: std::collections::BTreeSet<PathBuf>,
    digest: String,
    parsed_srcinfo: OnceLock<Arc<alpm_srcinfo::SourceInfoV1>>,
}

impl ReviewedSource {
    fn read_source_file(path: &Path) -> Result<Vec<u8>> {
        super::source_file::read_regular(path)
    }

    async fn capture_async(directory: &Path) -> Result<Self> {
        let directory = directory.to_path_buf();
        tokio::task::spawn_blocking(move || Self::capture(&directory))
            .await
            .context("AUR source capture task failed")?
    }

    fn capture(directory: &Path) -> Result<Self> {
        // Reject a symlinked root checkout before walking (CWE-59, CWE-367).
        let root_meta = std::fs::symlink_metadata(directory).with_context(|| {
            format!(
                "Failed to inspect AUR source directory {}",
                review_path(directory)
            )
        })?;
        anyhow::ensure!(
            root_meta.file_type().is_dir(),
            "AUR source directory {} must be a real directory, not a symlink",
            review_path(directory)
        );

        fn visit(
            root: &Path,
            directory: &Path,
            files: &mut std::collections::BTreeMap<PathBuf, Vec<u8>>,
            modes: &mut std::collections::BTreeMap<PathBuf, u32>,
            symlinks: &mut std::collections::BTreeSet<PathBuf>,
            budget: &mut usize,
            entries: &mut usize,
            depth: usize,
        ) -> Result<()> {
            use std::os::unix::fs::PermissionsExt;

            anyhow::ensure!(depth <= 64, "AUR source nesting exceeds limit");
            for entry in std::fs::read_dir(directory)? {
                let entry = entry?;
                *entries += 1;
                anyhow::ensure!(*entries <= 10_000, "AUR source entry count exceeds limit");
                if entry.file_name() == ".git" {
                    continue;
                }
                let path = entry.path();
                let metadata = std::fs::symlink_metadata(&path)?;
                if metadata.file_type().is_symlink() {
                    let relative = path.strip_prefix(root)?.to_owned();
                    anyhow::ensure!(
                        relative.as_path() != Path::new("PKGBUILD")
                            && relative.as_path() != Path::new(".SRCINFO"),
                        "AUR {} must be a regular file, not a symlink",
                        review_path(&relative)
                    );
                    let target = std::fs::read_link(&path)?;
                    contained_aur_symlink_target(root, &path, &target)?;
                    let bytes = encode_symlink_manifest(&target);
                    *budget = budget
                        .checked_add(bytes.len())
                        .context("AUR source size overflow")?;
                    anyhow::ensure!(
                        *budget <= 64 * 1024 * 1024 && files.len() < 10_000,
                        "AUR source manifest exceeds file/count limits"
                    );
                    modes.insert(relative.clone(), metadata.permissions().mode());
                    symlinks.insert(relative.clone());
                    files.insert(relative, bytes);
                    continue;
                }
                if metadata.is_dir() {
                    visit(
                        root,
                        &path,
                        files,
                        modes,
                        symlinks,
                        budget,
                        entries,
                        depth + 1,
                    )?;
                } else {
                    anyhow::ensure!(
                        metadata.is_file()
                            && metadata.len() <= super::source_file::MAX_SOURCE_FILE_BYTES
                            && files.len() < 10_000,
                        "AUR source manifest exceeds file/count limits"
                    );
                    let bytes = ReviewedSource::read_source_file(&path)?;
                    *budget = budget
                        .checked_add(bytes.len())
                        .context("AUR source size overflow")?;
                    anyhow::ensure!(
                        *budget <= 64 * 1024 * 1024,
                        "AUR source manifest exceeds 64 MiB"
                    );
                    let relative = path.strip_prefix(root)?.to_owned();
                    modes.insert(relative.clone(), metadata.permissions().mode());
                    files.insert(relative, bytes);
                }
            }
            Ok(())
        }
        let mut files = std::collections::BTreeMap::new();
        let mut modes = std::collections::BTreeMap::new();
        let mut symlinks = std::collections::BTreeSet::new();
        visit(
            directory,
            directory,
            &mut files,
            &mut modes,
            &mut symlinks,
            &mut 0,
            &mut 0,
            0,
        )?;
        anyhow::ensure!(
            files.contains_key(Path::new("PKGBUILD")) && files.contains_key(Path::new(".SRCINFO")),
            "AUR review requires PKGBUILD and .SRCINFO"
        );
        let mut hash = Sha256::new();
        for (path, bytes) in &files {
            let mode = modes
                .get(path)
                .copied()
                .context("Missing captured mode for AUR source file")?;
            let path = path.to_str().context("AUR source path is not UTF-8")?;
            hash.update(mode.to_le_bytes());
            hash.update((path.len() as u64).to_le_bytes());
            hash.update(path.as_bytes());
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        }
        Ok(Self {
            files,
            modes,
            symlinks,
            digest: hex::encode(hash.finalize()),
            parsed_srcinfo: OnceLock::new(),
        })
    }

    /// Materialize only the reviewed regular files and reviewed symlinks from
    /// this snapshot into a fresh, empty directory. Rejects symlinks,
    /// non-directories, non-empty destinations, and any `.git` path component
    /// so an untrusted build cannot inherit or smuggle hidden repository state.
    fn materialize_isolated_checkout(&self, dest: &Path) -> Result<()> {
        let dest_meta = Self::io_context(
            std::fs::symlink_metadata(dest),
            "inspect isolated AUR checkout",
            dest,
        )?;
        anyhow::ensure!(
            dest_meta.file_type().is_dir(),
            "Isolated AUR checkout directory {} must be a real directory",
            review_path(dest)
        );
        let mut entries =
            Self::io_context(std::fs::read_dir(dest), "read isolated AUR checkout", dest)?;
        anyhow::ensure!(
            entries.next().is_none(),
            "Isolated AUR checkout directory {} must be empty",
            review_path(dest)
        );
        for rel_path in self.files.keys() {
            let has_git_component = rel_path.components().any(|component| {
                matches!(component, std::path::Component::Normal(part) if part == ".git")
            });
            anyhow::ensure!(
                !has_git_component,
                "Isolated AUR checkout refuses .git entry {}",
                review_path(rel_path)
            );
        }
        self.restore_reviewed_files(dest)
    }

    fn materialize_isolated_checkout_in(&self, parent: &Path) -> Result<tempfile::TempDir> {
        use std::os::unix::fs::PermissionsExt;

        Self::io_context(
            std::fs::create_dir_all(parent),
            "create isolated AUR checkout parent",
            parent,
        )?;
        let isolated = tempfile::Builder::new()
            .prefix("checkout-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)
            .context("Failed to create isolated AUR checkout directory")?;
        prepare_invocation_directory(isolated.path(), None)?;
        self.materialize_isolated_checkout(isolated.path())?;
        Ok(isolated)
    }

    async fn materialize_isolated_checkout_in_async(
        &self,
        parent: &Path,
    ) -> Result<tempfile::TempDir> {
        let source = self.clone();
        let parent = parent.to_path_buf();
        tokio::task::spawn_blocking(move || source.materialize_isolated_checkout_in(&parent))
            .await
            .context("AUR isolated checkout materialization task failed")?
    }

    #[cfg(test)]
    async fn restore_reviewed_files_async(&self, directory: &Path) -> Result<()> {
        let source = self.clone();
        let directory = directory.to_path_buf();
        tokio::task::spawn_blocking(move || source.restore_reviewed_files(&directory))
            .await
            .context("AUR source restore task failed")?
    }

    fn io_context<T, E: Into<anyhow::Error>>(
        result: std::result::Result<T, E>,
        action: &str,
        path: &Path,
    ) -> Result<T> {
        result
            .map_err(Into::into)
            .with_context(|| format!("Failed to {action} {}", review_path(path)))
    }

    /// Restore reviewed file bytes (for example after `makepkg` `pkgver()` updates
    /// `PKGBUILD` during the primary build) while keeping file permissions intact
    /// and refusing to follow any symlink introduced by the build.
    fn restore_reviewed_files(&self, directory: &Path) -> Result<()> {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let root_meta = Self::io_context(
            std::fs::symlink_metadata(directory),
            "inspect AUR build directory",
            directory,
        )?;
        anyhow::ensure!(
            root_meta.file_type().is_dir(),
            "AUR build directory {} is not a real directory",
            review_path(directory)
        );

        let verify_parent_dirs = |rel_path: &Path| -> Result<()> {
            let mut cursor = directory.to_path_buf();
            for component in rel_path.parent().into_iter().flat_map(Path::components) {
                match component {
                    std::path::Component::Normal(part) => {
                        cursor.push(part);
                        match std::fs::symlink_metadata(&cursor) {
                            Ok(meta) => {
                                anyhow::ensure!(
                                    meta.file_type().is_dir(),
                                    "AUR build replaced reviewed parent directory {} with a non-directory entry",
                                    review_path(&cursor)
                                );
                            }
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                let res = std::fs::create_dir(&cursor);
                                let op = "recreate reviewed AUR directory";
                                Self::io_context(res, op, &cursor)?;
                            }
                            Err(error) => {
                                return Self::io_context(
                                    Err(error),
                                    "inspect reviewed AUR directory",
                                    &cursor,
                                );
                            }
                        }
                    }
                    std::path::Component::CurDir => {}
                    _ => anyhow::bail!(
                        "Reviewed AUR path {} contains invalid components",
                        review_path(rel_path)
                    ),
                }
            }
            Ok(())
        };

        for (rel_path, expected_bytes) in &self.files {
            if self.symlinks.contains(rel_path) {
                continue;
            }
            verify_parent_dirs(rel_path)?;
            let target = directory.join(rel_path);
            let captured_mode = self.modes.get(rel_path).copied().map(|mode| mode & 0o777);

            let existing_mode = match std::fs::symlink_metadata(&target) {
                Ok(meta) => {
                    anyhow::ensure!(
                        meta.file_type().is_file(),
                        "AUR build replaced reviewed file {} with a symlink or non-regular entry",
                        review_path(rel_path)
                    );
                    let current_mode = meta.permissions().mode() & 0o777;
                    let current_res = Self::read_source_file(&target);
                    let current =
                        Self::io_context(current_res, "read reviewed AUR input", rel_path)?;
                    if current == *expected_bytes
                        && captured_mode.is_none_or(|expected| expected == current_mode)
                    {
                        continue;
                    }
                    Some(current_mode)
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Self::io_context(Err(error), "inspect reviewed AUR input", rel_path);
                }
            };

            let write_res = crate::core::safe_ops::atomic_write_file_sync(&target, expected_bytes);
            Self::io_context(write_res, "restore reviewed AUR input", rel_path)?;
            if let Some(mode) = captured_mode.or(existing_mode) {
                let open_res = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
                    .open(&target);
                let restored = Self::io_context(open_res, "open restored AUR input", rel_path)?;
                let restored_display = review_path(rel_path);
                anyhow::ensure!(
                    restored.metadata()?.is_file(),
                    "Restored AUR input {restored_display} is not a regular file"
                );
                let chmod_res = restored.set_permissions(std::fs::Permissions::from_mode(mode));
                let op = "restore permissions on reviewed AUR input";
                Self::io_context(chmod_res, op, rel_path)?;
            }
        }

        // Pass 2: restore symlinks after all regular files exist so canonical
        // target resolution succeeds regardless of lexical ordering, and verify
        // lexical containment before materializing any symlink on disk.
        for rel_path in &self.symlinks {
            let expected_bytes = self
                .files
                .get(rel_path)
                .context("Corrupt reviewed AUR symlink index")?;
            verify_parent_dirs(rel_path)?;
            let target = directory.join(rel_path);
            let expected_target_bytes = expected_bytes
                .strip_prefix(b"symlink\0")
                .context("Corrupt reviewed AUR symlink manifest entry")?;
            let expected_target = Path::new(std::ffi::OsStr::from_bytes(expected_target_bytes));
            contained_aur_symlink_lexical(directory, &target, expected_target)?;
            match std::fs::symlink_metadata(&target) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let link_res = std::fs::read_link(&target);
                    let current_target =
                        Self::io_context(link_res, "read reviewed AUR symlink", rel_path)?;
                    if current_target == expected_target {
                        contained_aur_symlink_target(directory, &target, expected_target)?;
                        continue;
                    }
                    let rm_res = std::fs::remove_file(&target);
                    Self::io_context(rm_res, "replace modified AUR symlink", rel_path)?;
                }
                Ok(meta) if meta.file_type().is_file() => {
                    let rm_res = std::fs::remove_file(&target);
                    let op = "replace non-symlink entry at reviewed AUR symlink";
                    Self::io_context(rm_res, op, rel_path)?;
                }
                Ok(_) => {
                    anyhow::bail!(
                        "AUR build replaced reviewed symlink {} with an incompatible entry",
                        review_path(rel_path)
                    );
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Self::io_context(Err(error), "inspect reviewed AUR symlink", rel_path);
                }
            }
            let sym_res = std::os::unix::fs::symlink(expected_target, &target);
            Self::io_context(sym_res, "restore reviewed AUR symlink", rel_path)?;
            if let Err(error) = contained_aur_symlink_target(directory, &target, expected_target) {
                let _ = std::fs::remove_file(&target);
                return Err(error);
            }
        }
        Ok(())
    }

    fn optional_srcinfo(&self) -> Result<Option<Arc<alpm_srcinfo::SourceInfoV1>>> {
        if let Some(parsed) = self.parsed_srcinfo.get() {
            return Ok(Some(Arc::clone(parsed)));
        }
        let Some(bytes) = self.files.get(Path::new(".SRCINFO")) else {
            return Ok(None);
        };
        let content = std::str::from_utf8(bytes).context("Failed to read .SRCINFO")?;
        let parsed = Arc::new(
            alpm_srcinfo::SourceInfoV1::from_string(content).context("Failed to parse .SRCINFO")?,
        );
        let _ = self.parsed_srcinfo.set(Arc::clone(&parsed));
        Ok(Some(Arc::clone(
            self.parsed_srcinfo.get().unwrap_or(&parsed),
        )))
    }

    fn required_srcinfo(&self, package: &str) -> Result<Arc<alpm_srcinfo::SourceInfoV1>> {
        self.optional_srcinfo()
            .with_context(|| format!("Failed to inspect dependencies for '{package}'"))?
            .with_context(|| format!(
            "AUR package '{package}' has no regular .SRCINFO; refusing to source its PKGBUILD to discover dependencies"
        ))
    }

    #[cfg(test)]
    fn verify(&self, directory: &Path) -> Result<()> {
        let current = Self::capture(directory)?;
        anyhow::ensure!(
            current.digest == self.digest,
            "AUR source manifest changed after review"
        );
        Ok(())
    }

    async fn verify_async(&self, directory: &Path) -> Result<()> {
        let expected_digest = self.digest.clone();
        let directory = directory.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let current = Self::capture(&directory)?;
            anyhow::ensure!(
                current.digest == expected_digest,
                "AUR source manifest changed after review"
            );
            Ok(())
        })
        .await
        .context("AUR source verification task failed")?
    }
    fn text(&self, path: &Path) -> Result<&str> {
        let bytes = self
            .files
            .get(path)
            .with_context(|| format!("Unreviewed AUR input: {}", review_path(path)))?;
        Ok(std::str::from_utf8(bytes)?)
    }

    fn recomputes_version(&self) -> Result<bool> {
        Ok(self.text(Path::new("PKGBUILD"))?.lines().any(|line| {
            line.trim_start().starts_with("pkgver()") || line.trim_start().starts_with("pkgver ()")
        }))
    }
}

fn encode_symlink_manifest(target: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    let mut bytes = Vec::from(&b"symlink\0"[..]);
    bytes.extend_from_slice(target.as_os_str().as_bytes());
    bytes
}

fn contained_aur_symlink_lexical(root: &Path, link_path: &Path, target: &Path) -> Result<()> {
    let link_display = review_path(link_path);
    let target_display = review_path(target);
    let mut resolved = link_path
        .parent()
        .map_or_else(|| root.to_path_buf(), Path::to_path_buf);
    for component in target.components() {
        match component {
            std::path::Component::Normal(part) => resolved.push(part),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                anyhow::ensure!(
                    resolved.starts_with(root) && resolved != root && resolved.pop(),
                    "AUR source symlink escapes the checkout: {link_display} -> {target_display}"
                );
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                anyhow::bail!(
                    "AUR source symlink must be relative: {link_display} -> {target_display}"
                );
            }
        }
    }
    anyhow::ensure!(
        resolved.starts_with(root) && resolved != root,
        "AUR source symlink escapes the checkout: {link_display} -> {target_display}"
    );
    Ok(())
}

/// Require both lexical and resolved containment; intermediate symlinks can
/// otherwise change the meaning of parent components.
fn contained_aur_symlink_target(root: &Path, link_path: &Path, target: &Path) -> Result<()> {
    contained_aur_symlink_lexical(root, link_path, target)?;
    let link_display = review_path(link_path);
    let target_display = review_path(target);
    let canonical_root = root.canonicalize()?;
    let canonical_target = link_path
        .canonicalize()
        .context("AUR source symlink must resolve to a reviewed checkout entry")?;
    anyhow::ensure!(
        canonical_target.starts_with(&canonical_root) && canonical_target != canonical_root,
        "AUR source symlink escapes the checkout: {link_display} -> {target_display}"
    );
    Ok(())
}

#[derive(Debug)]
struct AurTarget {
    name: String,
    relations: Vec<String>,
}

#[derive(Debug)]
struct AurDependencyPlan {
    aur_dependencies: Vec<AurTarget>,
    official_dependencies: Vec<OfficialTarget>,
    package_outputs: Vec<String>,
}

fn verify_built_aur_dependency(target: &AurTarget, built: &BuiltPackages) -> Result<()> {
    use crate::package_managers::types::dependency_version_satisfies;

    for relation in &target.relations {
        let req_name = dependency_name(relation);
        let satisfied = built.archives.iter().any(|archive| {
            archive.inspection.package_name == req_name
                && dependency_version_satisfies(relation, &archive.inspection.package_version)
        });
        anyhow::ensure!(
            satisfied,
            "Built AUR dependency '{}' does not satisfy required relation '{}'",
            target.name,
            relation
        );
    }
    Ok(())
}

fn resolve_official_dependency(
    alpm: &alpm::Alpm,
    relation: &str,
) -> Result<Option<OfficialTarget>> {
    for database in alpm.syncdbs() {
        if database.usage()?.contains(alpm::Usage::INSTALL) {
            crate::package_managers::alpm_ops::validate_sync_database(alpm, database)?;
        }
    }
    alpm.syncdbs()
        .find_satisfier(relation)
        .map(|package| {
            Ok(OfficialTarget {
                repository: package
                    .db()
                    .context("Official satisfier has no repository")?
                    .name()
                    .to_owned(),
                name: package.name().to_owned(),
                relations: vec![relation.to_owned()],
            })
        })
        .transpose()
}

fn optional_official_package<T>(
    repository: &str,
    package: &str,
    lookup: alpm::Result<T>,
) -> Result<Option<T>> {
    match lookup {
        Ok(package) => Ok(Some(package)),
        Err(alpm::Error::PkgNotFound) => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("Failed to inspect '{repository}/{package}'"))
        }
    }
}

fn reconcile_official_dependency(alpm: &alpm::Alpm, selected: &mut OfficialTarget) -> Result<()> {
    use crate::package_managers::types::{dependency_version_satisfies, provision_satisfies};

    for database in alpm.syncdbs() {
        if !database.usage()?.contains(alpm::Usage::INSTALL) {
            continue;
        }
        let lookup = database.pkg(selected.name.as_str());
        let candidate = optional_official_package(database.name(), &selected.name, lookup)?;
        let Some(candidate) = candidate else {
            continue;
        };
        if selected.relations.iter().all(|relation| {
            let direct = candidate.name() == dependency_name(relation)
                && dependency_version_satisfies(relation, candidate.version().as_str());
            let provided = candidate
                .provides()
                .into_iter()
                .any(|provided| provision_satisfies(relation, &provided.to_string()));
            direct || provided
        }) {
            database.name().clone_into(&mut selected.repository);
            return Ok(());
        }
    }
    anyhow::bail!(
        "No install-eligible version of '{}' satisfies all required relations: {}",
        selected.name,
        selected.relations.join(", ")
    )
}

#[derive(Clone, Copy)]
enum BuildOutputStream {
    Stdout,
    Stderr,
}

/// Give PKGBUILD-driven processes a minimal deterministic environment.
/// Credentials, agent sockets, language injection paths, and caller-specific
/// tokens are absent because the command starts from `env_clear`.
fn configure_build_environment(command: &mut Command, home: &Path, user: &str) {
    command
        .env_clear()
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/bin")
        .env("HOME", home)
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("USER", user)
        .env("LOGNAME", user)
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8");
}

fn native_build_command() -> Result<Command> {
    let mut command = Command::new(crate::core::privilege::root_controlled_program_path(
        "setpriv",
    )?);
    command
        .args(["--no-new-privs", "--"])
        .arg(crate::core::privilege::root_controlled_program_path(
            "setsid",
        )?)
        .args(["-w", "makepkg"]);
    Ok(command)
}

fn chroot_build_command(
    secure_makepkg: bool,
    resolve_program: impl Fn(&str) -> Result<PathBuf>,
) -> Result<Command> {
    let mut command = Command::new(resolve_program("setsid")?);
    command.args(["-w", "--"]).stdin(Stdio::null());
    if let Ok(pkgctl) = resolve_program("pkgctl") {
        command.arg(pkgctl).arg("build");
        if secure_makepkg {
            command.arg("--clean");
        }
    } else if let Ok(makechrootpkg) = resolve_program("makechrootpkg") {
        command
            .arg(makechrootpkg)
            .args(["-r", "/var/lib/archbuild", "--"]);
    } else {
        anyhow::bail!(
            "Chroot build requires devtools (pkgctl/makechrootpkg). Install devtools or choose bubblewrap/native."
        );
    }
    Ok(command)
}

fn sandbox_command(home: &Path, user: &str) -> Result<Command> {
    sandbox_command_with(
        home,
        user,
        crate::core::privilege::root_controlled_program_path,
    )
}

fn sandbox_command_with(
    home: &Path,
    user: &str,
    resolve: impl FnOnce(&str) -> Result<PathBuf>,
) -> Result<Command> {
    let mut command = Command::new(resolve("bwrap")?);
    configure_build_environment(&mut command, home, user);
    command.args([
        "--clearenv",
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--cap-drop",
        "ALL",
        "--new-session",
        "--die-with-parent",
    ]);
    Ok(command)
}

/// Explicit allowlist of read-only `/etc` paths needed by Arch `makepkg(8)`
/// toolchains inside the bubblewrap sandbox. Sensitive host secrets
/// (`/etc/shadow`, `/etc/gshadow`, `/etc/sudoers*`, `/etc/ssh`,
/// `/etc/NetworkManager`, `/etc/wireguard`, `/etc/wpa_supplicant`,
/// `/etc/openvpn`, `/etc/crypttab`, `/etc/fstab`) are never mounted.
const SANDBOX_ETC_ALLOWLIST: &[&str] = &[
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/pacman.conf",
    "/etc/pacman.d",
    "/etc/makepkg.conf",
    "/etc/makepkg.conf.d",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/localtime",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/protocols",
    "/etc/services",
    "/etc/hosts",
    "/etc/profile",
    "/etc/profile.d",
    "/etc/bash.bashrc",
    "/etc/inputrc",
    "/etc/fonts",
    "/etc/pkgconfig",
    "/etc/os-release",
    "/etc/arch-release",
    "/etc/locale.conf",
    "/etc/vconsole.conf",
];

const SANDBOX_ETC_NETWORK_ALLOWLIST: &[&str] = &["/etc/resolv.conf", "/etc/gai.conf"];

fn configure_sandbox_etc_mounts(command: &mut Command, allow_network: bool) {
    for path in SANDBOX_ETC_ALLOWLIST {
        command.args(["--ro-bind-try", path, path]);
    }
    if allow_network {
        for path in SANDBOX_ETC_NETWORK_ALLOWLIST {
            command.args(["--ro-bind-try", path, path]);
        }
    }
}

fn configure_sandbox_network(command: &mut Command, allow_network: bool) -> Result<()> {
    if allow_network {
        crate::cli::modern_ui::print_warning(
            "AUR build networking is enabled: untrusted build code can reach host-local and private services.",
        );
        command.arg("--share-net");
        configure_sandbox_resolver(command)?;
    }
    Ok(())
}

/// Make `/etc/resolv.conf` usable when it points outside `/etc`,
/// as systemd-resolved and NetworkManager commonly do under `/run`.
fn configure_sandbox_resolver(command: &mut Command) -> Result<()> {
    configure_sandbox_resolver_at(command, "/etc/resolv.conf".as_ref())
}

fn configure_sandbox_resolver_at(command: &mut Command, resolver_config: &Path) -> Result<()> {
    let resolver = match resolver_config.canonicalize() {
        Ok(resolved) => resolved,
        // A host without a resolver (container, offline chroot, dangling
        // symlink to an unmounted /run) has nothing to bind; skipping keeps
        // the sandbox identical to the host instead of failing every build.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to resolve {} for the AUR sandbox",
                    resolver_config.display()
                )
            });
        }
    };
    if resolver.starts_with("/etc") {
        return Ok(());
    }
    anyhow::ensure!(
        resolver.is_file(),
        "AUR sandbox resolver target is not a file: {}",
        resolver.display()
    );

    let mut parents: Vec<_> = resolver
        .parent()
        .into_iter()
        .flat_map(Path::ancestors)
        .filter(|path| *path != Path::new("/"))
        .collect();
    parents.reverse();
    for parent in parents {
        command.arg("--dir").arg(parent);
    }
    command.arg("--ro-bind").arg(&resolver).arg(&resolver);
    Ok(())
}

fn is_safe_sandbox_home(path: &Path) -> bool {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || path.to_string_lossy().chars().any(char::is_control)
    {
        return false;
    }
    !matches!(
        path.to_str(),
        Some(
            "/" | "/usr"
                | "/etc"
                | "/lib"
                | "/lib64"
                | "/bin"
                | "/sbin"
                | "/dev"
                | "/proc"
                | "/tmp"
                | "/var"
                | "/run"
        )
    )
}

fn sanitize_sandbox_home(candidate: Option<PathBuf>, user: &str) -> PathBuf {
    if let Some(path) = candidate
        && is_safe_sandbox_home(&path)
    {
        return path;
    }
    let fallback = PathBuf::from(format!("/home/{user}"));
    if is_safe_sandbox_home(&fallback) {
        fallback
    } else {
        PathBuf::from("/tmp/aur-home")
    }
}

fn build_identity() -> (String, PathBuf) {
    let user =
        build_user().unwrap_or_else(|| whoami::username().unwrap_or_else(|_| "nobody".into()));
    // Never trust caller-supplied SUDO_HOME for `bwrap --tmpfs`: resolve from
    // the system account database and reject system mount roots.
    let account_home = nix::unistd::User::from_name(&user)
        .ok()
        .flatten()
        .map(|entry| entry.dir);
    let candidate =
        account_home.or_else(|| (!crate::core::is_root()).then(home::home_dir).flatten());
    let home = sanitize_sandbox_home(candidate, &user);
    (user, home)
}

/// Build a classic BPF (`struct sock_filter[]`) seccomp filter for Linux
/// `bwrap --seccomp <fd>` that validates the audit architecture and denies
/// high-risk kernel/container-escape syscalls (`io_uring_*`, `bpf`,
/// `userfaultfd`, `ptrace`, `unshare`, `setns`, `mount`, `kexec_*`, `keyctl`,
/// module loading) with `EPERM` while permitting standard build toolchains.
#[cfg(target_os = "linux")]
fn build_sandbox_seccomp_bpf_for(arch: &str) -> Option<Vec<u8>> {
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001;

    const X86_64_DENY: &[u32] = &[
        101, // ptrace
        103, // syslog
        155, // pivot_root
        163, // acct
        165, // mount
        166, // umount2
        167, // swapon
        168, // swapoff
        169, // reboot
        175, // init_module
        176, // delete_module
        179, // quotactl
        246, // kexec_load
        248, // add_key
        249, // request_key
        250, // keyctl
        272, // unshare
        298, // perf_event_open
        304, // open_by_handle_at
        308, // setns
        310, // process_vm_readv
        311, // process_vm_writev
        313, // finit_module
        320, // kexec_file_load
        321, // bpf
        323, // userfaultfd
        425, // io_uring_setup
        426, // io_uring_enter
        427, // io_uring_register
    ];
    const AARCH64_DENY: &[u32] = &[
        39,  // umount2
        40,  // mount
        41,  // pivot_root
        60,  // quotactl
        89,  // acct
        97,  // unshare
        104, // kexec_load
        105, // init_module
        106, // delete_module
        116, // syslog
        117, // ptrace
        142, // reboot
        217, // add_key
        218, // request_key
        219, // keyctl
        224, // swapon
        225, // swapoff
        241, // perf_event_open
        265, // open_by_handle_at
        268, // setns
        270, // process_vm_readv
        271, // process_vm_writev
        273, // finit_module
        280, // bpf
        282, // userfaultfd
        294, // kexec_file_load
        425, // io_uring_setup
        426, // io_uring_enter
        427, // io_uring_register
    ];

    let (expected_arch, deny_list): (u32, &[u32]) = match arch {
        "x86_64" => (AUDIT_ARCH_X86_64, X86_64_DENY),
        "aarch64" => (AUDIT_ARCH_AARCH64, AARCH64_DENY),
        _ => return None,
    };

    let push_insn = |out: &mut Vec<u8>, code: u16, jt: u8, jf: u8, k: u32| {
        out.extend_from_slice(&code.to_ne_bytes());
        out.push(jt);
        out.push(jf);
        out.extend_from_slice(&k.to_ne_bytes());
    };

    let mut out = Vec::with_capacity((deny_list.len() + 6) * 8);
    // Load seccomp_data.arch (offset 4); reject mismatched ABI.
    push_insn(&mut out, BPF_LD_W_ABS, 0, 0, 4);
    push_insn(&mut out, BPF_JMP_JEQ_K, 1, 0, expected_arch);
    push_insn(&mut out, BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM);
    // Load seccomp_data.nr (offset 0) and jump to DENY on any blocked syscall.
    push_insn(&mut out, BPF_LD_W_ABS, 0, 0, 0);
    let n = deny_list.len();
    for (idx, &nr) in deny_list.iter().enumerate() {
        let jt = u8::try_from(n - idx).ok()?;
        push_insn(&mut out, BPF_JMP_JEQ_K, jt, 0, nr);
    }
    push_insn(&mut out, BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW);
    push_insn(&mut out, BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM);
    Some(out)
}

#[cfg(target_os = "linux")]
fn attach_sandbox_seccomp(command: &mut Command) -> Result<Option<std::os::fd::OwnedFd>> {
    attach_sandbox_seccomp_for(command, std::env::consts::ARCH)
}

#[cfg(target_os = "linux")]
fn attach_sandbox_seccomp_for(
    command: &mut Command,
    arch: &str,
) -> Result<Option<std::os::fd::OwnedFd>> {
    use std::io::Write as _;
    use std::os::fd::AsRawFd as _;

    let Some(bpf) = build_sandbox_seccomp_bpf_for(arch) else {
        return Ok(None);
    };
    let (read_fd, write_fd) = nix::unistd::pipe().context("Failed to create seccomp pipe")?;
    let mut writer = std::fs::File::from(write_fd);
    writer
        .write_all(&bpf)
        .context("Failed to write seccomp BPF program")?;
    drop(writer);
    // Clear FD_CLOEXEC on the read end so bwrap inherits the descriptor.
    nix::fcntl::fcntl(
        &read_fd,
        nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::empty()),
    )
    .context("Failed to expose seccomp pipe to bwrap")?;
    command.args(["--seccomp", &read_fd.as_raw_fd().to_string()]);
    Ok(Some(read_fd))
}

/// Visibly escape control and Unicode bidi characters instead of silently
/// stripping them so deceptive review content remains obvious.
fn escape_review_text(text: &str) -> String {
    let mut rendered = String::with_capacity(text.len());
    for character in text.chars() {
        if !matches!(character, '\n' | '\t')
            && (character.is_control()
                || matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        {
            for escaped in character.escape_default() {
                rendered.push(escaped);
            }
        } else {
            rendered.push(character);
        }
    }
    rendered
}

fn pkgbuild_review_text(bytes: &[u8]) -> Result<String> {
    anyhow::ensure!(
        bytes.len() <= MAX_PKGBUILD_REVIEW_BYTES,
        "PKGBUILD exceeds the {MAX_PKGBUILD_REVIEW_BYTES} byte review limit"
    );
    let text = String::from_utf8_lossy(bytes);
    Ok(escape_review_text(&text))
}

/// SHA-256 hex digest of raw PKGBUILD bytes.
fn pkgbuild_digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Diagnostic preview: threat-relevant assignments first, then fill. The
/// SHA-256 still covers every byte of every reviewed file.
const MAX_PKGBUILD_PREVIEW_LINES: usize = 8;
const PREVIEW_LINE_CHARS: usize = 96;
const PREVIEW_ASSIGNMENTS: &[&str] = &[
    "source",
    "sha256sums",
    "sha512sums",
    "b2sums",
    "install",
    "url",
    "depends",
    "pkgver",
];

fn assignment_name(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let name = trimmed.split(['=', '(']).next()?.trim();
    if name.is_empty() {
        return None;
    }
    name.chars()
        .all(|character| character == '_' || character.is_ascii_alphanumeric())
        .then_some(name)
}

fn pkgbuild_maintainer(text: &str) -> Option<String> {
    for line in text.lines().take(30) {
        let trimmed = line.trim();
        let rest = trimmed
            .strip_prefix("# Maintainer:")
            .or_else(|| trimmed.strip_prefix("# Contributor:"))?;
        let cleaned = crate::cli::style::sanitize_terminal_text(rest.trim());
        if !cleaned.is_empty() {
            return Some(cleaned);
        }
    }
    None
}

fn preview_pkgbuild_lines(text: &str, limit: usize) -> Vec<(usize, String)> {
    let numbered: Vec<(usize, &str)> = text
        .lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line))
        .collect();
    let mut picked = Vec::new();
    let mut used = std::collections::HashSet::new();
    for (number, line) in &numbered {
        let Some(name) = assignment_name(line) else {
            continue;
        };
        if !PREVIEW_ASSIGNMENTS.contains(&name) {
            continue;
        }
        if used.insert(*number) {
            picked.push((*number, (*line).to_string()));
        }
        if picked.len() >= limit {
            return picked;
        }
    }
    for (number, line) in numbered {
        if used.contains(&number) {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        picked.push((number, line.to_string()));
        if picked.len() >= limit {
            break;
        }
    }
    picked
}

fn join_limited(values: &[String], cap: usize) -> String {
    if values.len() <= cap {
        values
            .iter()
            .map(|value| crate::cli::style::sanitize_terminal_text(value))
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        let shown = values[..cap]
            .iter()
            .map(|value| crate::cli::style::sanitize_terminal_text(value))
            .collect::<Vec<_>>()
            .join(", ");
        format!("{shown}, +{} more", values.len() - cap)
    }
}

struct AurReviewFiles<'a> {
    relative: &'a Path,
    bytes: usize,
    digest: String,
}

/// Keep untrusted source names visible as single-line data, including literal
/// backslashes, controls and invisible Unicode. Filesystem and hash inputs
/// retain their original bytes.
fn review_path(path: &Path) -> String {
    path.to_string_lossy().escape_debug().to_string()
}

fn pkgbuild_review_panel(
    package: &str,
    digest: &str,
    review: &str,
    pkgbuild_path: &Path,
    extra_files: &[AurReviewFiles<'_>],
    install_hooks: &[(String, String)],
    verbose: bool,
) -> String {
    use crate::cli::chrome;

    let package = crate::cli::style::sanitize_terminal_text(package);
    let trimmed = review.trim_end();
    let total_lines = trimmed.lines().count();
    let meta = crate::package_managers::pkgbuild::PkgBuild::parse_content(trimmed).ok();
    let version = meta.as_ref().map(|pkg| {
        format!(
            "{}-{}",
            crate::cli::style::sanitize_terminal_text(&pkg.version.to_string()),
            crate::cli::style::sanitize_terminal_text(&pkg.release)
        )
    });
    let url = meta.as_ref().and_then(|pkg| {
        let url = crate::cli::style::sanitize_terminal_text(&pkg.url);
        (!url.is_empty()).then_some(url)
    });
    let depends = meta
        .as_ref()
        .filter(|pkg| !pkg.depends.is_empty())
        .map(|pkg| join_limited(&pkg.depends, 5));
    let maintainer = pkgbuild_maintainer(trimmed);

    let mut lines = Vec::new();
    lines.push(String::new());
    if crate::cli::style::colors_enabled() {
        lines.push(format!(
            "  {}  {}  {}",
            chrome::accent_rail(),
            "AUR".bold(),
            package.bold()
        ));
    } else {
        lines.push(format!("  {}  AUR  {package}", chrome::accent_rail()));
    }
    lines.push(chrome::rail_line(""));
    lines.push(chrome::rail_line(&chrome::digest_stripe(digest)));
    lines.push(chrome::rail_line(""));

    let package_value = match version {
        Some(version) => format!("{package}  {version}"),
        None => package,
    };
    lines.push(chrome::kv("package", &package_value));
    if let Some(url) = url {
        lines.push(chrome::kv("url", &chrome::osc8_http(&url, &url)));
    }
    if let Some(depends) = depends {
        lines.push(chrome::kv("depends", &depends));
    }
    if let Some(maintainer) = maintainer {
        lines.push(chrome::kv("maint", &maintainer));
    }

    let mut file_names = vec!["PKGBUILD".to_string()];
    file_names.extend(extra_files.iter().map(|file| review_path(file.relative)));
    lines.push(chrome::kv("files", &file_names.join("  ")));
    lines.push(chrome::kv("sha-256", digest));
    lines.push(chrome::kv(
        "open",
        &chrome::osc8_file(pkgbuild_path, &review_path(pkgbuild_path)),
    ));
    lines.push(chrome::rail_line(""));

    if verbose {
        for (number, line) in trimmed.lines().enumerate() {
            lines.push(chrome::snippet_line(number + 1, line));
        }
        for file in extra_files {
            lines.push(chrome::rail_line(""));
            lines.push(chrome::kv(
                "file",
                &format!(
                    "{}  {} B  {}",
                    review_path(file.relative),
                    file.bytes,
                    file.digest
                ),
            ));
        }
    } else {
        let preview = preview_pkgbuild_lines(trimmed, MAX_PKGBUILD_PREVIEW_LINES);
        for (number, line) in preview {
            lines.push(chrome::snippet_line(
                number,
                &chrome::truncate_chars(&line, PREVIEW_LINE_CHARS),
            ));
        }
        lines.push(chrome::rail_line(""));
        lines.push(chrome::rail_line(&format!(
            "{} of {total_lines} lines · remaining source hashed, not printed",
            MAX_PKGBUILD_PREVIEW_LINES.min(total_lines)
        )));
        lines.push(chrome::rail_line("omg -v dumps the full PKGBUILD"));
        lines.push(chrome::rail_line(
            "user-submitted · digest seals every reviewed file",
        ));
    }

    // Pacman executes declared install hooks as root after the unprivileged
    // build, so their contents belong in the approval decision, not just
    // their digests. The archived .INSTALL is later byte-checked against
    // these reviewed bytes before any root installation.
    for (name, contents) in install_hooks {
        lines.push(chrome::rail_line(""));
        lines.push(chrome::kv("hook", &review_path(Path::new(name))));
        for (number, line) in contents.lines().enumerate() {
            lines.push(chrome::snippet_line(number + 1, line));
        }
    }

    lines.join("\n")
}

fn pkgbuild_review_prompt(package: &str) -> String {
    let package = crate::cli::style::sanitize_terminal_text(package);
    format!("Build {package} from this PKGBUILD?")
}

/// Every `.SRCINFO`-declared install script with its reviewed contents,
/// rendered for the approval panel. These hooks run as root during the
/// privileged install, so approval must cover their bytes (csf_b6e85633),
/// and the archived `.INSTALL` is byte-checked against the same reviewed
/// bytes before installation.
fn declared_install_hook_previews(source: &ReviewedSource) -> Result<Vec<(String, String)>> {
    let mut names: Vec<String> = Vec::new();
    {
        let srcinfo = source.text(Path::new(".SRCINFO"))?;
        for line in srcinfo.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            if key.trim() == "install"
                && !value.is_empty()
                && !names.iter().any(|name| name == value)
            {
                names.push(value.to_owned());
            }
        }
    }
    names
        .into_iter()
        .map(|name| {
            let display_name = review_path(Path::new(&name));
            let bytes = source
                .files
                .get(Path::new(&name))
                .with_context(|| format!("Declared install hook is absent: {display_name}"))?;
            anyhow::ensure!(
                bytes.len() <= MAX_PKGBUILD_REVIEW_BYTES,
                "Install hook {display_name} exceeds the review limit"
            );
            let text = std::str::from_utf8(bytes)
                .with_context(|| format!("Install hook {display_name} is not UTF-8"))?;
            Ok((name, escape_review_text(text)))
        })
        .collect()
}

async fn confirm_prompt(prompt: String, default: bool) -> Result<bool> {
    Ok(tokio::task::spawn_blocking(move || {
        Confirm::with_theme(&crate::cli::ui::prompt_theme())
            .with_prompt(prompt)
            .default(default)
            .interact()
    })
    .await
    .context("PKGBUILD review prompt task failed")??)
}

struct BuildLog {
    file: tokio::fs::File,
    bytes: u64,
    limit: u64,
}

#[derive(Clone, Copy)]
enum BuildIsolation {
    ProcessGroup,
    NativeSession,
}

struct BuildProcess {
    child: Option<tokio::process::Child>,
    group: u32,
    reaper: tokio::runtime::Handle,
}

impl BuildProcess {
    fn terminate(&mut self) -> Result<()> {
        // Stop the launcher first: setsid may not have established the
        // session yet. Once killed, it cannot create descendants after killpg.
        let launcher_result = self.child.as_mut().map_or(Ok(()), |child| {
            child
                .start_kill()
                .context("Failed to stop AUR build launcher")
        });
        let group_result = terminate_build_group(self.group);
        launcher_result?;
        group_result
    }

    async fn terminate_and_reap(&mut self) -> Result<()> {
        self.terminate()?;
        if let Some(child) = &mut self.child {
            child.wait().await.context("Failed to reap AUR build")?;
        }
        self.child = None;
        Ok(())
    }
}

impl Drop for BuildProcess {
    fn drop(&mut self) {
        if self.child.is_none() {
            return;
        }
        if let Err(error) = self.terminate() {
            tracing::warn!(%error, "Failed to terminate cancelled AUR build");
        }
        if let Some(mut child) = self.child.take() {
            // Caller cancellation cannot await here. Keep the Child owned by a
            // reap task instead of relying only on Tokio's best-effort Drop.
            self.reaper.spawn(async move {
                if let Err(error) = child.wait().await {
                    tracing::warn!(%error, "Failed to reap cancelled AUR build");
                }
            });
        }
    }
}

fn terminate_build_group(group: u32) -> Result<()> {
    use nix::errno::Errno;
    use nix::sys::signal::{Signal, killpg};
    use nix::unistd::Pid;

    let group = i32::try_from(group).context("AUR build process ID exceeded i32")?;
    match killpg(Pid::from_raw(group), Signal::SIGKILL) {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        Err(error) => Err(error).context("Failed to terminate AUR build process group"),
    }
}

async fn drain_build_output<R>(
    mut reader: R,
    log: Arc<tokio::sync::Mutex<BuildLog>>,
    stream: BuildOutputStream,
    verbose: bool,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut buffer = [0_u8; 16 * 1024];
    let mut terminal_writable = verbose;
    let mut stdout = tokio::io::stdout();
    let mut stderr = tokio::io::stderr();

    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];

        {
            let mut log = log.lock().await;
            let next = log
                .bytes
                .checked_add(read as u64)
                .ok_or_else(|| std::io::Error::other("AUR build log byte count overflowed"))?;
            if next > log.limit {
                return Err(std::io::Error::other(
                    "AUR build log exceeded its byte limit",
                ));
            }
            log.file.write_all(chunk).await?;
            log.bytes = next;
        }

        if terminal_writable {
            let result = match stream {
                BuildOutputStream::Stdout => stdout.write_all(chunk).await,
                BuildOutputStream::Stderr => stderr.write_all(chunk).await,
            };
            if result.is_err() {
                // A closed output consumer must not stop us draining the child.
                terminal_writable = false;
            }
        }
    }

    Ok(())
}

/// Request diagnostics safe to retain without remote text or transport URLs.
#[derive(Debug, thiserror::Error)]
enum AurRpcRequestError {
    #[error("AUR RPC request to {AUR_RPC_URL} returned HTTP {0}")]
    Http(reqwest::StatusCode),
    #[error("AUR RPC transport failed. Check your internet connection.")]
    Transport,
}

fn ensure_aur_rpc_success(status: reqwest::StatusCode) -> Result<()> {
    anyhow::ensure!(status.is_success(), AurRpcRequestError::Http(status));
    Ok(())
}

pub(crate) fn update_source_unavailable(error: &anyhow::Error) -> bool {
    match error.downcast_ref::<AurRpcRequestError>() {
        Some(AurRpcRequestError::Transport) => true,
        Some(AurRpcRequestError::Http(status)) => crate::core::http::is_retryable_status(*status),
        None => false,
    }
}

/// Single-pass typed decoder for AUR RPC v5 envelopes: avoids building an
/// intermediate `serde_json::Value` DOM while still rejecting `type == "error"`
/// responses even when `results` is empty or malformed.
enum AurRpcEnvelope<R> {
    Ok(R),
    Error(String),
}

impl<'de, R: DeserializeOwned> serde::Deserialize<'de> for AurRpcEnvelope<R> {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct EnvelopeVisitor<R>(std::marker::PhantomData<R>);

        impl<'de, R: DeserializeOwned> serde::de::Visitor<'de> for EnvelopeVisitor<R> {
            type Value = AurRpcEnvelope<R>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an AUR RPC JSON response object")
            }

            fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut is_error = false;
                let mut error_message: Option<String> = None;
                let mut results: Option<R> = None;

                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        "type" => {
                            let response_type: Option<std::borrow::Cow<'de, str>> =
                                map.next_value()?;
                            if response_type.as_deref() == Some("error") {
                                is_error = true;
                            }
                        }
                        "error" => {
                            error_message = map.next_value::<Option<String>>()?;
                        }
                        "results" => {
                            if is_error {
                                let _: serde::de::IgnoredAny = map.next_value()?;
                            } else {
                                results = Some(map.next_value::<R>()?);
                            }
                        }
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                if is_error {
                    let detail = error_message
                        .filter(|message| !message.trim().is_empty())
                        .unwrap_or_else(|| "unknown AUR RPC error".to_owned());
                    return Ok(AurRpcEnvelope::Error(detail));
                }

                let results = results.ok_or_else(|| serde::de::Error::missing_field("results"))?;
                Ok(AurRpcEnvelope::Ok(results))
            }
        }

        deserializer.deserialize_map(EnvelopeVisitor(std::marker::PhantomData))
    }
}

fn decode_aur_rpc_body<R: DeserializeOwned>(body: &[u8]) -> Result<R> {
    match serde_json::from_slice::<AurRpcEnvelope<R>>(body)
        .context("Failed to parse AUR RPC response")?
    {
        AurRpcEnvelope::Ok(results) => Ok(results),
        AurRpcEnvelope::Error(detail) => anyhow::bail!("AUR RPC returned an error: {detail}"),
    }
}

async fn decode_aur_rpc_response<R: DeserializeOwned>(response: reqwest::Response) -> Result<R> {
    ensure_aur_rpc_success(response.status())?;
    let body = crate::core::http::bounded_metadata_body(response)
        .await
        .map_err(|error| match error.downcast::<reqwest::Error>() {
            Ok(error) => redact_aur_transport_error(error),
            Err(error) => error,
        })?;
    decode_aur_rpc_body(&body)
}

/// Perform a GET request to an AUR RPC v5 endpoint with bounded retry/backoff
/// on transient 5xx/transport failures, bounded body reading, and redacted
/// transport errors.
async fn fetch_aur_rpc<R: DeserializeOwned>(url: &str) -> Result<R> {
    let mut last_error = None;
    for retry in 0..3u32 {
        if retry > 0 {
            tokio::time::sleep(crate::core::http::retry_backoff(
                Duration::from_millis(100),
                retry - 1,
            ))
            .await;
        }

        match shared_client().get(url).send().await {
            Ok(response) => {
                if crate::core::http::is_retryable_status(response.status()) {
                    last_error = ensure_aur_rpc_success(response.status()).err();
                    continue;
                }
                match decode_aur_rpc_response(response).await {
                    Ok(results) => return Ok(results),
                    Err(error)
                        if matches!(
                            error.downcast_ref::<AurRpcRequestError>(),
                            Some(AurRpcRequestError::Transport)
                        ) =>
                    {
                        last_error = Some(error);
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(error)
                if crate::core::http::is_retryable_error(&error)
                    && !std::iter::successors(Some(&error as &dyn std::error::Error), |e| {
                        e.source()
                    })
                    .any(|e| {
                        let msg = e.to_string();
                        msg.contains("certificate")
                            || msg.contains("TLS")
                            || msg.contains("UnknownIssuer")
                    }) =>
            {
                last_error = Some(redact_aur_transport_error(error));
            }
            Err(error) => return Err(redact_aur_transport_error(error)),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("AUR request failed after retries")))
}

fn redact_aur_transport_error(_: reqwest::Error) -> anyhow::Error {
    AurRpcRequestError::Transport.into()
}

async fn finish_metadata_read(
    worker: tokio::task::JoinHandle<Result<Option<AurIndex>>>,
) -> Option<AurIndex> {
    match worker.await {
        Ok(Ok(index)) => index,
        Ok(Err(error)) => {
            warn!("Failed to open fresh AUR metadata: {error:#}");
            None
        }
        Err(error) => {
            warn!("AUR metadata freshness worker failed: {error}");
            None
        }
    }
}

impl AurClient {
    pub fn new() -> Result<Self> {
        let settings = Settings::load().context("Failed to load OMG settings for AUR")?;
        let build_dir = paths::cache_dir().join("aur");

        Ok(Self {
            build_dir,
            settings,
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        })
    }

    /// Override terminal-attended detection for PKGBUILD review and privilege
    /// prompts (for example, non-interactive PTY runners such as Omarchy).
    #[must_use]
    pub fn with_attended(mut self, attended: bool) -> Self {
        self.attended = Some(attended);
        self
    }

    pub(crate) fn is_attended(&self) -> bool {
        self.attended.unwrap_or_else(console::user_attended)
    }

    fn open_lifecycle_lock(&self) -> Result<File> {
        super::utils::open_build_lifecycle_lock(&self.build_dir)
    }

    /// File ownership spans async build work intentionally. Acquisition never
    /// waits, and cleanup never waits for builders, so this cannot block an
    /// executor thread behind a task holding the same lifecycle lock.
    async fn acquire_build_lifecycle(&self) -> Result<BuildLifecycleLease> {
        let client = self.clone();
        tokio::task::spawn_blocking(move || {
            let file = client.open_lifecycle_lock()?;
            BuildLifecycleLease::try_shared(file)
                .context("Failed to acquire AUR build ownership; cleanup may be active")
        })
        .await
        .context("AUR lifecycle lock worker failed")?
    }

    fn package_base_lock(&self, package_base: &str) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(
            self.package_base_locks
                .entry(package_base.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .value(),
        )
    }

    fn package_base_marker(package_base: &str) -> String {
        format!("pkgbase:{package_base}")
    }

    async fn acquire_package_base_file_lock(&self, package_base: &str) -> Result<File> {
        let lock_dir = self.build_dir.join("_locks");
        create_dir_as_user(&lock_dir).await?;
        let lock_path = lock_dir.join(format!("{package_base}.lock"));
        self.blocking_build_work(move || -> Result<File> {
            let file = super::utils::open_effective_user_lock(&lock_path)?;
            file.lock().with_context(|| {
                format!("Failed to acquire AUR build lock {}", lock_path.display())
            })?;
            Ok(file)
        })
        .await
        .context("AUR build lock worker failed")
    }

    async fn blocking_build_work<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let lease = self.acquire_build_lifecycle().await?;
        tokio::task::spawn_blocking(move || {
            let _lease = lease;
            work()
        })
        .await
        .context("AUR blocking worker failed")?
    }

    #[must_use]
    pub fn build_concurrency(&self) -> usize {
        self.settings.aur.build_concurrency.max(1)
    }

    async fn fresh_metadata_index(&self) -> Option<AurIndex> {
        if !self.settings.aur.use_metadata_archive {
            return None;
        }

        let ttl = Duration::from_secs(self.settings.aur.metadata_cache_ttl_secs);
        finish_metadata_read(tokio::task::spawn_blocking(move || {
            open_fresh_metadata_index(ttl)
        }))
        .await
    }

    /// Search AUR packages
    pub async fn search(&self, query: &str) -> Result<Vec<Package>> {
        self.search_at(AUR_RPC_URL, query).await
    }

    async fn search_at(&self, endpoint: &str, query: &str) -> Result<Vec<Package>> {
        validate_aur_search_query(query)?;

        // Try the binary index only while its source archive is within the
        // configured TTL. Stale indexes fall through to the live RPC.
        if let Some(index) = self.fresh_metadata_index().await {
            let query_owned = query.to_string();
            let packages = tokio::task::spawn_blocking(move || -> Vec<Package> {
                // Install resolution consumes this bounded search: reserve its
                // exact source/binary identities (case-insensitively) before
                // substring matches fill it.
                let query_lower = query_owned.to_lowercase();
                let binary_name = format!("{query_lower}-bin");
                let mut entries = Vec::with_capacity(50);
                for name in [
                    query_owned.as_str(),
                    query_lower.as_str(),
                    binary_name.as_str(),
                ] {
                    if let Some(entry) = index.get(name)
                        && !entries.iter().any(
                            |selected: &&crate::package_managers::aur_index::ArchivedAurEntry| {
                                selected.name.as_str() == entry.name.as_str()
                            },
                        )
                    {
                        entries.push(entry);
                    }
                }
                for entry in index.search(&query_lower, 50) {
                    if entries.len() == 50 {
                        break;
                    }
                    if !entries
                        .iter()
                        .any(|selected| selected.name.as_str() == entry.name.as_str())
                    {
                        entries.push(entry);
                    }
                }
                entries
                    .into_iter()
                    .filter_map(|entry| {
                        let name = entry.name.as_str();
                        if let Err(error) = validate_index_entry_name(name, None) {
                            warn!("Rejecting AUR index entry '{name}': {error}");
                            return None;
                        }
                        // AUR metadata is an untrusted boundary: a version
                        // that fails the strict parser must not compare as a
                        // fabricated 0 (ARCH-R14); reject the entry visibly.
                        let Some(version) =
                            crate::package_managers::parse_version(entry.version.as_str())
                        else {
                            warn!(
                                "Rejecting AUR index entry '{name}': unparseable version '{}'",
                                entry.version.as_str()
                            );
                            return None;
                        };
                        Some(Package {
                            name: name.to_string(),
                            version,
                            description: entry
                                .description
                                .as_ref()
                                .map(|description| description.as_str().to_string())
                                .unwrap_or_default(),
                            source: PackageSource::Aur,
                            installed: false,
                        })
                    })
                    .collect()
            })
            .await?;

            if !packages.is_empty() {
                return Ok(packages);
            }
        }

        let url = format!(
            "{endpoint}?v=5&type=search&arg={}",
            urlencoding::encode(query)
        );

        let results: Vec<AurJsonPackage> = match fetch_aur_rpc(&url).await {
            Ok(results) => results,
            Err(error) => {
                if matches!(
                    error.downcast_ref::<AurRpcRequestError>(),
                    Some(AurRpcRequestError::Transport)
                ) {
                    let rendered = error.to_string();
                    tracing::warn!("AUR search network error: {rendered}");
                }
                return Err(error);
            }
        };

        let mut packages: Vec<Package> = results
            .into_iter()
            .filter(|p| {
                crate::core::security::validate_package_name(&p.name)
                    .inspect_err(|e| {
                        tracing::warn!(
                            "Rejecting invalid package name from AUR search: {} ({})",
                            p.name,
                            e
                        );
                    })
                    .is_ok()
            })
            .filter_map(|p| {
                // AUR RPC metadata is an untrusted boundary: a version that
                // fails the strict parser must not compare as a fabricated 0
                // (ARCH-R14); reject the entry visibly.
                let Some(version) = crate::package_managers::parse_version(&p.version) else {
                    tracing::warn!(
                        "Rejecting AUR search result '{}' with unparseable version '{}'",
                        p.name,
                        p.version
                    );
                    return None;
                };
                Some(Package {
                    name: p.name,
                    version,
                    description: p.description.unwrap_or_default(),
                    source: PackageSource::Aur,
                    installed: false,
                })
            })
            .collect();

        sort_search_packages(&mut packages, query);

        Ok(packages)
    }

    /// Get info for a specific AUR package
    pub async fn info(&self, package: &str) -> Result<Option<Package>> {
        self.info_at(AUR_RPC_URL, package).await
    }

    async fn info_at(&self, endpoint: &str, package: &str) -> Result<Option<Package>> {
        // SECURITY: Validate package name
        crate::core::security::validate_package_name(package)?;

        // Try the binary index only while its source archive is fresh.
        if let Some(index) = self.fresh_metadata_index().await {
            let package_owned = package.to_string();
            let result = tokio::task::spawn_blocking(move || -> Result<Option<Package>> {
                if let Some(entry) = index.get(&package_owned) {
                    validate_index_entry_name(entry.name.as_str(), Some(&package_owned))?;
                    // A corrupt index version must not compare as a fabricated
                    // 0 (ARCH-R14); surface a typed error so the caller falls
                    // back to the live RPC for this package.
                    let version = crate::package_managers::parse_version(entry.version.as_str())
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "AUR index entry '{}' has an unparseable version '{}'",
                                entry.name.as_str(),
                                entry.version.as_str()
                            )
                        })?;
                    return Ok(Some(Package {
                        name: entry.name.as_str().to_string(),
                        version,
                        description: entry
                            .description
                            .as_ref()
                            .map(|s| s.as_str().to_string())
                            .unwrap_or_default(),
                        source: PackageSource::Aur,
                        installed: false,
                    }));
                }
                Ok(None)
            })
            .await?;

            match result {
                Ok(Some(package)) => return Ok(Some(package)),
                Ok(None) => {}
                Err(error) => warn!("AUR index lookup failed; falling back to RPC: {error}"),
            }
        }

        let results = Self::rpc_info_chunk_at(endpoint, &[package.to_owned()]).await?;

        let Some(p) = results.into_iter().next() else {
            return Ok(None);
        };
        crate::core::security::validate_package_name(&p.name)
            .context("AUR returned an invalid package name")?;
        if p.name != package {
            anyhow::bail!(
                "AUR returned unexpected package '{0}' for '{package}'",
                p.name
            );
        }

        // AUR RPC metadata is an untrusted boundary: a version that fails the
        // strict parser must fail the lookup with a typed error instead of
        // comparing as a fabricated 0 (ARCH-R14).
        let version = crate::package_managers::parse_version(&p.version).with_context(|| {
            format!(
                "AUR returned an unparseable version '{}' for '{}'",
                p.version, p.name
            )
        })?;

        Ok(Some(Package {
            name: p.name,
            version,
            description: p.description.unwrap_or_default(),
            source: PackageSource::Aur,
            installed: false,
        }))
    }

    /// Get list of upgradable AUR packages
    /// Queries AUR directly for all non-official packages (like yay/paru)
    #[instrument(skip(self))]
    pub async fn get_update_list(&self) -> Result<Vec<(String, Version, Version)>> {
        // 1. Get all packages not in official repos
        let (foreign_packages, installed) = tokio::task::spawn_blocking(|| -> Result<_> {
            let packages = pacman_db::get_potential_aur_package_records()?;
            if packages.is_empty() {
                return Ok((Vec::new(), Arc::new(HashMap::new())));
            }
            let config = crate::core::pacman_conf::PacmanConfig::parse(paths::pacman_conf_path())
                .context("Failed to load AUR update filters from pacman.conf")?;
            let ignored = pacman_db::compile_package_patterns(&config.ignore_pkg, "IgnorePkg")?;
            let ignored_groups =
                pacman_db::compile_package_patterns(&config.ignore_group, "IgnoreGroup")?;
            let mut retained = Vec::with_capacity(packages.len());
            let mut installed = HashMap::with_capacity(packages.len());
            for package in packages {
                if ignored.is_match(&package.name) {
                    continue;
                }
                if !package
                    .groups
                    .iter()
                    .any(|group| ignored_groups.is_match(group))
                {
                    retained.push(package.name.clone());
                    installed.insert(package.name, package.version);
                }
            }
            Ok((retained, Arc::new(installed)))
        })
        .await
        .context("AUR foreign-package scan task failed")??;

        if foreign_packages.is_empty() {
            return Ok(Vec::new());
        }

        // 2. Try the binary index only while its source archive is fresh.
        // Update discovery never synchronously refreshes global metadata: if
        // the index is stale, absent, or unreadable, fall straight
        // through to the AUR RPC instead.
        if let Some(index) = self.fresh_metadata_index().await {
            let local_names = foreign_packages.clone();
            let local_installed = Arc::clone(&installed);
            let (mut updates, missing) = tokio::task::spawn_blocking(move || {
                let mut local_pkgs = Vec::with_capacity(local_names.len());
                for name in local_names {
                    if let Some(version) = local_installed.get(&name) {
                        local_pkgs.push((name, version.clone()));
                    }
                }

                index.updates_for(&local_pkgs)
            })
            .await?;

            if missing.is_empty() {
                tracing::debug!("AUR update check completed via binary index");
                return Ok(updates);
            }
            // The index is partially stale: query the RPC for exactly the
            // names it lacks instead of silently treating them as current.
            tracing::debug!(
                "Binary index missing {} package(s); querying RPC for those",
                missing.len()
            );
            let rpc_updates = self
                .query_aur_updates_at(AUR_RPC_URL, &missing, installed)
                .await?;
            updates.extend(rpc_updates);
            return Ok(updates);
        }

        // 3. Fallback: Query AUR RPC directly for all foreign packages.
        self.query_aur_updates_at(AUR_RPC_URL, &foreign_packages, installed)
            .await
    }

    /// Query the AUR RPC `type=info` endpoint for one chunk of package names,
    /// retrying transient failures with exponential backoff.
    async fn rpc_info_chunk_at(endpoint: &str, chunk: &[String]) -> Result<Vec<AurJsonPackage>> {
        let mut url = format!("{endpoint}?v=5&type=info");
        for name in chunk {
            url.push_str("&arg[]=");
            url.push_str(&urlencoding::encode(name));
        }

        let results: Vec<AurJsonPackage> = fetch_aur_rpc(&url).await?;
        let requested: HashSet<&str> = chunk.iter().map(String::as_str).collect();
        let mut seen = HashSet::new();
        for package in &results {
            anyhow::ensure!(
                requested.contains(package.name.as_str()),
                "AUR RPC info response contained an unrequested package"
            );
            anyhow::ensure!(
                seen.insert(package.name.as_str()),
                "AUR RPC info response contained a duplicate package"
            );
        }
        Ok(results)
    }

    async fn query_aur_updates_at(
        &self,
        endpoint: &str,
        packages: &[String],
        installed: Arc<HashMap<String, Version>>,
    ) -> Result<Vec<(String, Version, Version)>> {
        let mut updates = Vec::with_capacity(packages.len() / 10 + 1);
        let chunked_names = Self::chunk_aur_names(packages);
        // Network I/O bound - use higher concurrency
        let concurrency = self.settings.aur.build_concurrency.clamp(4, 16);

        let mut stream = futures::stream::iter(chunked_names)
            .map(|chunk| async move { Self::rpc_info_chunk_at(endpoint, &chunk).await })
            .buffer_unordered(concurrency);

        while let Some(res) = stream.next().await {
            let response = res.map_err(|e| {
                // Decoder errors can contain arbitrary server-provided strings.
                // Retain only request causes constructed from safe local data.
                let error = if e.is::<AurRpcRequestError>() {
                    e
                } else {
                    anyhow::anyhow!("AUR RPC response was invalid or reported an error")
                };
                tracing::warn!("AUR update check failed: {}", error);
                error.context("Failed to check AUR updates")
            })?;
            let installed = Arc::clone(&installed);
            let chunk_updates = tokio::task::spawn_blocking(move || -> Result<Vec<_>> {
                let mut updates = Vec::new();
                for package in response {
                    if let Err(error) = crate::core::security::validate_package_name(&package.name)
                    {
                        tracing::warn!(
                            "Rejecting invalid package name from AUR update check: {} ({})",
                            package.name,
                            error
                        );
                        continue;
                    }

                    if let Some(local_version) = installed.get(&package.name) {
                        let invalid_ver_ctx =
                            format!("AUR returned an invalid version for '{}'", package.name);
                        let remote_version =
                            crate::package_managers::parse_version(&package.version)
                                .context(invalid_ver_ctx)?;
                        if crate::package_managers::types::compare_versions(
                            &remote_version,
                            local_version,
                        ) == std::cmp::Ordering::Greater
                        {
                            updates.push((package.name, local_version.clone(), remote_version));
                        }
                    }
                }
                Ok(updates)
            })
            .await
            .context("AUR local-version comparison task failed")??;
            updates.extend(chunk_updates);
        }

        updates.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        Ok(updates)
    }

    #[must_use]
    fn chunk_aur_names(names: &[String]) -> Vec<Vec<String>> {
        let mut chunks: Vec<Vec<String>> = Vec::with_capacity((names.len() / 100) + 1);
        let mut current: Vec<String> = Vec::with_capacity(100);
        let mut current_len = AUR_RPC_INFO_BASE_LEN;

        for name in names {
            // `rpc_info_chunk` percent-encodes every name before appending it
            // to the query string. Account for the wire length, not UTF-8
            // source bytes, or names containing valid `+`/`@` characters can
            // push a supposedly bounded request over the URI limit.
            let arg_len = "&arg[]=".len() + urlencoding::encode(name).len();
            if !current.is_empty() && current_len + arg_len > AUR_RPC_MAX_URI {
                chunks.push(current);
                current = Vec::with_capacity(100);
                current_len = AUR_RPC_INFO_BASE_LEN;
            }
            current_len += arg_len;
            current.push(name.clone());
        }

        if !current.is_empty() {
            chunks.push(current);
        }

        chunks
    }

    pub(crate) async fn build_jobs_for_updates(
        &self,
        packages: &[String],
    ) -> Result<Vec<BuildJob>> {
        self.build_jobs_for_updates_at(AUR_RPC_URL, packages).await
    }

    async fn build_jobs_for_updates_at(
        &self,
        endpoint: &str,
        packages: &[String],
    ) -> Result<Vec<BuildJob>> {
        if packages.is_empty() {
            return Ok(Vec::new());
        }
        for package in packages {
            crate::core::security::validate_package_name(package)?;
        }

        let mut package_info = Vec::with_capacity(packages.len());
        for chunk in Self::chunk_aur_names(packages) {
            package_info.extend(Self::rpc_info_chunk_at(endpoint, &chunk).await?);
        }
        Self::build_jobs_from_package_info(packages, &package_info)
    }

    fn build_jobs_from_package_info(
        packages: &[String],
        package_info: &[AurJsonPackage],
    ) -> Result<Vec<BuildJob>> {
        let requested: BTreeSet<&str> = packages.iter().map(String::as_str).collect();
        let mut info_by_name = BTreeMap::new();
        let mut base_by_output = BTreeMap::new();

        for info in package_info {
            crate::core::security::validate_package_name(&info.name)
                .context("AUR returned an invalid split-package name")?;
            let package_base = info.package_base.as_deref().unwrap_or(&info.name);
            crate::core::security::validate_package_name(package_base)
                .context("AUR returned an invalid package base")?;
            // Reject ambiguity before grouping by base hides duplicate output claims.
            anyhow::ensure!(
                info_by_name.insert(info.name.as_str(), info).is_none(),
                "AUR returned duplicate package information for '{}'",
                info.name
            );
            base_by_output.insert(info.name.as_str(), package_base);
        }

        let mut outputs_by_base: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        let mut dependencies_by_base: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();

        for package in packages {
            let info = info_by_name
                .get(package.as_str())
                .with_context(|| format!("AUR returned no package information for '{package}'"))?;
            let package_base = base_by_output[info.name.as_str()];
            outputs_by_base
                .entry(package_base)
                .or_default()
                .insert(info.name.clone());

            for dependency in info
                .depends
                .iter()
                .chain(info.make_depends.iter())
                .chain(info.check_depends.iter())
                .flatten()
            {
                let dependency = dependency_name(dependency);
                if !requested.contains(dependency) {
                    continue;
                }
                let dependency_base = base_by_output.get(dependency).with_context(|| {
                    format!("AUR returned no package information for dependency '{dependency}'")
                })?;
                if *dependency_base != package_base {
                    dependencies_by_base
                        .entry(package_base)
                        .or_default()
                        .insert((*dependency_base).to_string());
                }
            }
        }

        Ok(outputs_by_base
            .into_iter()
            .map(|(package_base, outputs)| {
                let dependencies = dependencies_by_base
                    .remove(package_base)
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                BuildJob::for_package_base(
                    package_base.to_string(),
                    outputs.into_iter().collect(),
                    dependencies,
                )
            })
            .collect())
    }

    fn begin_rollback_worktree(work: &Path, base: &str) -> Result<tempfile::TempDir> {
        use std::os::unix::fs::PermissionsExt;

        crate::core::security::validate_package_name(base)?;
        tempfile::Builder::new()
            .prefix(&format!("{base}-"))
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(work)
            .context("Failed to create owned AUR rollback checkout")
    }

    fn historical_build_failure_message(package: &str, version: &str, log_path: &Path) -> String {
        format!(
            "Historical build of {package} {version} failed; check {}\n  → The AUR may no longer support building this version (changed sources/dependencies)",
            log_path.display()
        )
    }

    fn check_rebuilt_rollback_version(
        package: &str,
        version: &str,
        installed: Option<&Version>,
    ) -> Result<()> {
        let rebuilt = crate::package_managers::types::parse_version(version)
            .context("Historical AUR rebuild reported an invalid package version")?;
        if let Some(installed) = installed {
            anyhow::ensure!(
                crate::package_managers::types::compare_versions(&rebuilt, installed).is_lt(),
                "Historical AUR recipe for {package} rebuilt as {rebuilt}, which is not older than installed {installed}"
            );
        }
        Ok(())
    }

    /// Rebuild `package` at historical `version` from the AUR repository's
    /// git history and install the resulting archive.
    ///
    /// Used by rollback: officials restore from the pacman cache, but AUR
    /// serves only latest builds, so downgrading requires checking out the
    /// commit whose `.SRCINFO` recorded the old version. The clone is fully
    /// isolated under `_rollback/` so the user's cached checkout is never
    /// touched, and no build-cache key is written (this is not the latest
    /// build). Returns the version installed from the reviewed archive.
    pub async fn downgrade_from_history(&self, package: &str, version: &str) -> Result<String> {
        self.downgrade_from_history_from(package, version, AUR_GIT_URL)
            .await
    }

    async fn downgrade_from_history_from(
        &self,
        package: &str,
        version: &str,
        git_base_url: &str,
    ) -> Result<String> {
        let attended = self.is_attended();
        self.rebuild_from_history_with_install_from(
            package,
            version,
            git_base_url,
            async |batches, sudoloop| {
                Self::install_built_packages_with_attended(batches, sudoloop, attended).await
            },
        )
        .await
    }

    async fn rebuild_from_history_with_install_from(
        &self,
        package: &str,
        version: &str,
        git_base_url: &str,
        install: impl AsyncFn(&[BuiltPackages], Option<&crate::core::sudoloop::SudoLoop>) -> Result<()>,
    ) -> Result<String> {
        crate::core::security::validate_package_name(package)?;
        crate::core::security::validate_version(version)?;
        require_unprivileged_builder(package, crate::core::is_root())?;

        self.preacquire_install_privileges(package, "AUR rollback")
            .await?;
        let sudoloop = if crate::core::sudoloop::can_use_sudoloop() {
            Some(crate::core::sudoloop::SudoLoop::start())
        } else {
            None
        };

        let base = self.resolve_package_base(package).await?;

        let _lifecycle_guard = self.acquire_build_lifecycle().await?;

        // The owner removes this unique checkout on every early return or
        // cancellation, not just after a successful install. Logs live outside it.
        let work = self.build_dir.join("_rollback");
        create_dir_as_user(&work).await?;
        let checkout_owner = Self::begin_rollback_worktree(&work, &base)?;
        let repo_dir = checkout_owner.path().to_path_buf();

        let url = format!("{git_base_url}/{base}.git");
        super::history::checkout_version(&url, &repo_dir, &base, version).await?;

        // Use the same hardened validation, environment, and sandboxing
        // pipeline as regular installs.
        let pkg_dir = validate_build_dir(
            repo_dir
                .parent()
                .context("rollback work dir must have a parent")?,
            repo_dir
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .context("rollback work dir name must be valid UTF-8")?,
        )?;

        let mut env = self.makepkg_env(&pkg_dir).await?;
        // SECURITY (audit F-03, second wave): a force-pushed history commit
        // is exactly as untrusted as a fresh build, and the version match
        // alone does not prove the PKGBUILD is the one originally installed.
        // ALWAYS show the review prompt during rollback rebuilds,
        // independent of the user's day-to-day review preference.
        let pkgbuild_path = pkg_dir.join("PKGBUILD");
        let reviewed_digest = Self::review_pkgbuild(
            package,
            &pkgbuild_path,
            self.settings.aur.security_profile,
            self.is_attended(),
        )
        .await?;
        set_reproducible_source_epoch(&mut env, &reviewed_digest)?;
        env.pgp_home = self.fetch_missing_pgp_keys(&reviewed_digest).await?;
        println!(
            "  {} Building {package} {version} from history...",
            crate::cli::style::informative("→")
        );
        reviewed_digest.verify_async(&pkg_dir).await?;
        let status = self
            .run_build(&pkg_dir, &env, package, &reviewed_digest)
            .await
            .with_context(|| format!("Failed to run makepkg for '{package}'"))?;
        if !status.success() {
            anyhow::bail!(
                "{}",
                Self::historical_build_failure_message(
                    package,
                    version,
                    &self.build_dir.join("_logs"),
                )
            );
        }

        let mut archives =
            Self::find_built_packages(&pkg_dir, &env.pkgdest, &[package.to_string()])
                .await
                .map_err(|_| AurError::PackageArchiveNotFound(package.to_string()))?;
        let Some(archive) = archives.pop() else {
            return Err(AurError::PackageArchiveNotFound(package.to_string()).into());
        };

        let archives = self
            .authorize_with_paired_build(
                &[archive],
                &reviewed_digest,
                &base,
                &[package.to_owned()],
                &[package.to_owned()],
                true,
                &pkg_dir,
                &env,
            )
            .await?;
        let archive = archives
            .archives
            .first()
            .context("Rollback build produced no archive")?;
        let rebuilt = archive.inspection.package_version.clone();
        if rebuilt != version {
            let package_owned = package.to_owned();
            let installed =
                tokio::task::spawn_blocking(move || pacman_db::read_local_package(&package_owned))
                    .await
                    .context("Local package lookup task failed")??;
            let installed_version = installed.as_ref().map(|record| &record.version);
            Self::check_rebuilt_rollback_version(package, &rebuilt, installed_version)?;
            crate::cli::modern_ui::print_info(&format!(
                "Historical recipe for {package} {version} built version {rebuilt}"
            ));
        }
        crate::cli::modern_ui::print_info(&format!("Installing {package} {rebuilt}"));
        install(std::slice::from_ref(&archives), sudoloop.as_ref()).await?;
        crate::cli::modern_ui::print_success(&format!("Installed {package} {rebuilt}"));
        // Use async cleanup on success and report failures. The owner also
        // attempts cleanup on error/cancellation; logs remain outside this tree.
        if let Err(error) = tokio::fs::remove_dir_all(&repo_dir).await {
            tracing::warn!(
                "Rollback of '{package}' succeeded but its worktree {} could not be removed: {error:#}",
                repo_dir.display()
            );
        }
        Ok(rebuilt)
    }

    pub async fn install(&self, package: &str) -> Result<()> {
        crate::core::security::validate_package_name(package)?;
        // Build the package *base* (split packages share one PKGBUILD and one
        // checkout), but install only the output the user asked for. Installing
        // every sibling output of the base would mutate the system beyond the
        // request.
        let requested = vec![package.to_string()];
        let mut jobs = self.build_jobs_for_updates(&requested).await?;
        let job = jobs
            .pop()
            .context("AUR returned no build plan for the requested package")?;
        self.install_package_outputs(&job.package, &[package.to_string()])
            .await
    }

    pub(crate) async fn preacquire_install_privileges(
        &self,
        package: &str,
        purpose: &str,
    ) -> Result<()> {
        if crate::core::caps::can_write_pacman_db() {
            return Ok(());
        }

        if !self.is_attended() {
            let true_program = crate::core::privilege::root_controlled_program_path("true")?;
            let status = crate::core::privilege::sudo_command()?
                .args(["-n", "--"])
                .arg(true_program)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .await
                .context("Failed to check non-interactive sudo availability")?;
            if !status.success() {
                anyhow::bail!(
                    "{purpose} for '{package}' needs sudo, but this non-interactive session does not have passwordless sudo"
                );
            }
        }

        let status = crate::core::privilege::sudo_command()?
            .arg("-v")
            .stdin(std::process::Stdio::inherit())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .status()
            .await
            .with_context(|| format!("Failed to acquire sudo credentials for {purpose}"))?;
        if !status.success() {
            anyhow::bail!("Failed to acquire sudo credentials for {purpose} of '{package}'");
        }
        Ok(())
    }

    pub(crate) async fn authorize_package_outputs(
        &self,
        package: &str,
        requested_outputs: &[String],
    ) -> Result<AuthorizedBuild> {
        self.authorize_package_outputs_from(package, requested_outputs, AUR_GIT_URL)
            .await
    }

    async fn authorize_package_outputs_from(
        &self,
        package: &str,
        requested_outputs: &[String],
        git_base_url: &str,
    ) -> Result<AuthorizedBuild> {
        crate::core::security::validate_package_name(package)?;
        if requested_outputs.is_empty() {
            anyhow::bail!("AUR build plan for '{package}' has no package outputs");
        }
        for output in requested_outputs {
            crate::core::security::validate_package_name(output)?;
        }
        require_unprivileged_builder(package, crate::core::is_root())?;

        let lifecycle_guard = self.acquire_build_lifecycle().await?;
        let package_lock = self.package_base_lock(package);
        let _package_checkout_guard = package_lock.lock().await;
        create_dir_as_user(&self.build_dir).await?;
        let _package_checkout_file_guard = self.acquire_package_base_file_lock(package).await?;
        let pkg_dir = validate_build_dir(&self.build_dir, package)?;
        let repo_url = format!("{git_base_url}/{package}.git");

        if pkg_dir.exists() {
            let pull_pb =
                crate::cli::modern_ui::modern_spinner("Updating", &format!("{package} source"));
            let refresh = self.refresh_checkout_from(&pkg_dir, &repo_url).await;
            Self::finish_checkout_refresh(package, &pull_pb, refresh)?;
        } else {
            let clone_pb =
                crate::cli::modern_ui::modern_spinner("Cloning", &format!("{package} from AUR"));
            self.git_clone_from(package, &repo_url)
                .await
                .map_err(|error| {
                    crate::cli::modern_ui::finish_clear(&clone_pb);
                    tracing::warn!("Git clone failed for {package}: {error}");
                    AurError::GitCloneFailed(package.to_string())
                })?;
            crate::cli::modern_ui::finish_success(
                &clone_pb,
                "Cloned",
                &format!("{package} repository"),
            );
        }

        let pkgbuild_path = pkg_dir.join("PKGBUILD");
        if !pkgbuild_path.exists() {
            return Err(AurError::PkgbuildNotFound(package.to_string()).into());
        }
        let reviewed_digest = if self.settings.aur.review_pkgbuild {
            Self::review_pkgbuild(
                package,
                &pkgbuild_path,
                self.settings.aur.security_profile,
                self.is_attended(),
            )
            .await?
        } else {
            ReviewedSource::capture_async(&pkg_dir).await?
        };

        Ok(AuthorizedBuild {
            lifecycle_guard,
            package: package.to_string(),
            requested_outputs: requested_outputs.to_vec(),
            reviewed_digest,
        })
    }

    fn finish_checkout_refresh(
        package: &str,
        pull_pb: &indicatif::ProgressBar,
        pull_result: Result<()>,
    ) -> Result<()> {
        if let Err(error) = pull_result {
            crate::cli::modern_ui::finish_clear(pull_pb);
            tracing::warn!("Git checkout refresh failed for {package}: {error}");
            return Err(AurError::GitPullFailed(package.to_string()).into());
        }
        crate::cli::modern_ui::finish_success(pull_pb, "Updated", &format!("{package} source"));
        Ok(())
    }

    fn authorize_outputs_box<'a>(
        &'a self,
        package: &'a str,
        requested_outputs: &'a [String],
    ) -> BoxFuture<'a, Result<AuthorizedBuild>> {
        self.authorize_package_outputs(package, requested_outputs)
            .boxed()
    }

    fn preacquire_privileges_box<'a>(
        &'a self,
        package: &'a str,
        purpose: &'a str,
    ) -> BoxFuture<'a, Result<()>> {
        self.preacquire_install_privileges(package, purpose).boxed()
    }

    fn build_authorized_outputs_box<'a>(
        &'a self,
        authorized: AuthorizedBuild,
        sudoloop: Option<&'a crate::core::sudoloop::SudoLoop>,
    ) -> BoxFuture<'a, Result<BuiltPackages>> {
        self.install_authorized_package_outputs(authorized, sudoloop)
            .boxed()
    }

    fn install_built_batch_box<'a>(
        batches: &'a [BuiltPackages],
        sudoloop: Option<&'a crate::core::sudoloop::SudoLoop>,
        attended: bool,
    ) -> BoxFuture<'a, Result<()>> {
        Self::install_built_packages_with_attended(batches, sudoloop, attended).boxed()
    }

    fn build_aur_dependency_box<'a>(
        &'a self,
        package: &'a str,
        in_flight: &'a mut AHashSet<String>,
        sudoloop: Option<&'a crate::core::sudoloop::SudoLoop>,
    ) -> BoxFuture<'a, Result<BuiltPackages>> {
        self.build_only(package, in_flight, sudoloop)
    }

    pub(crate) async fn install_package_outputs(
        &self,
        package: &str,
        requested_outputs: &[String],
    ) -> Result<()> {
        self.install_package_outputs_with(
            package,
            requested_outputs,
            !crate::core::caps::can_write_pacman_db(),
            crate::core::sudoloop::can_use_sudoloop(),
            &InstallOutputsOps {
                authorize: Self::authorize_outputs_box,
                preacquire: Self::preacquire_privileges_box,
                build: Self::build_authorized_outputs_box,
                install: Self::install_built_batch_box,
            },
        )
        .await
    }

    async fn install_package_outputs_with(
        &self,
        package: &str,
        requested_outputs: &[String],
        needs_privileges: bool,
        use_sudoloop: bool,
        ops: &InstallOutputsOps,
    ) -> Result<()> {
        let authorized = (ops.authorize)(self, package, requested_outputs).await?;
        if needs_privileges {
            (ops.preacquire)(self, &authorized.package, "AUR build").await?;
        }
        let sudoloop = use_sudoloop.then(|| {
            tracing::debug!("Starting sudoloop for AUR build");
            crate::core::sudoloop::SudoLoop::start()
        });
        let output_names = authorized.requested_outputs.join(", ");
        let archives = (ops.build)(self, authorized, sudoloop.as_ref()).await?;
        crate::cli::modern_ui::print_info(&format!("Installing {output_names}"));
        let batch = std::slice::from_ref(&archives);
        (ops.install)(batch, sudoloop.as_ref(), self.is_attended()).await?;
        crate::cli::modern_ui::print_success(&format!("Installed {output_names}"));
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn test_client_in(build_dir: PathBuf, attended: bool) -> Self {
        Self {
            build_dir,
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: Some(attended),
        }
    }

    #[cfg(test)]
    pub(super) fn test_built_hooked_package(dir: &Path) -> Result<BuiltPackages> {
        let archive = dir.join("wave-hook-1-1-any.pkg.tar.gz");
        let file = File::create(&archive)?;
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        let mut builder = tar::Builder::new(encoder);
        let pkginfo = b"arch = any\npackager = Fixture Maintainer <fixture@example.invalid>\npkgname = wave-hook\npkgbase = wave-hook\npkgver = 1-1\n";
        let buildinfo = b"format = 2\npkgname = wave-hook\npkgbase = wave-hook\npkgver = 1-1\npkgarch = any\npackager = Fixture Maintainer <fixture@example.invalid>\n";
        for (name, bytes) in [
            (".PKGINFO", pkginfo.as_slice()),
            (".BUILDINFO", buildinfo.as_slice()),
            (".MTREE", b"#mtree\n".as_slice()),
            (".INSTALL", b"post_install() { :; }\n".as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, bytes)?;
        }
        builder.into_inner()?.finish()?;
        let snapshot = ArchiveSnapshot::capture(&archive)?;
        Ok(BuiltPackages {
            archives: vec![AuthorizedArchive::from_snapshot(snapshot)?],
            profile: AurSecurityProfile::Standard,
            requested_outputs: BTreeSet::from(["wave-hook".to_owned()]),
        })
    }

    #[cfg(test)]
    pub(super) async fn test_authorized_build(&self, package: &str) -> Result<AuthorizedBuild> {
        let lifecycle_guard = self.acquire_build_lifecycle().await?;
        Ok(AuthorizedBuild {
            lifecycle_guard,
            package: package.to_owned(),
            requested_outputs: vec![package.to_owned()],
            reviewed_digest: ReviewedSource {
                files: BTreeMap::new(),
                modes: BTreeMap::new(),
                symlinks: BTreeSet::new(),
                digest: String::new(),
                parsed_srcinfo: OnceLock::new(),
            },
        })
    }

    async fn install_aur_dependencies(
        &self,
        display_name: &str,
        aur_dependencies: Vec<AurTarget>,
        in_flight: &mut AHashSet<String>,
        sudoloop: Option<&crate::core::sudoloop::SudoLoop>,
    ) -> Result<()> {
        self.install_aur_dependencies_with(
            display_name,
            aur_dependencies,
            in_flight,
            sudoloop,
            Self::build_aur_dependency_box,
            Self::install_built_batch_box,
        )
        .await
    }

    async fn install_aur_dependencies_with(
        &self,
        display_name: &str,
        aur_dependencies: Vec<AurTarget>,
        in_flight: &mut AHashSet<String>,
        sudoloop: Option<&crate::core::sudoloop::SudoLoop>,
        build_dep: BuildAurDependencyFn,
        install_batch: InstallBuiltBatchFn,
    ) -> Result<()> {
        for dep in aur_dependencies {
            crate::cli::modern_ui::print_info(&format!(
                "Installing AUR dependency for {display_name}: {}",
                dep.name
            ));
            let dep_packages = build_dep(self, &dep.name, in_flight, sudoloop).await?;
            verify_built_aur_dependency(&dep, &dep_packages)?;
            let batch = std::slice::from_ref(&dep_packages);
            install_batch(batch, sudoloop, self.is_attended()).await?;
            crate::cli::modern_ui::print_success(&format!("Installed dependency: {}", dep.name));
        }
        Ok(())
    }

    /// Shared build pipeline for both top-level authorized builds and recursive
    /// AUR dependency builds: resolves/installs dependencies, re-acquires the
    /// package-base lock, re-validates the build directory (CWE-367/CWE-59),
    /// prefetches sources, runs `makepkg(8)`, and authorizes outputs.
    async fn build_authorized_package_outputs(
        &self,
        package_base: &str,
        display_name: &str,
        plan_outputs: &[String],
        requested_outputs: &[String],
        reviewed_digest: &ReviewedSource,
        package_lock: &Arc<tokio::sync::Mutex<()>>,
        package_checkout_guard: tokio::sync::MutexGuard<'_, ()>,
        package_checkout_file_guard: File,
        in_flight: &mut AHashSet<String>,
        sudoloop: Option<&crate::core::sudoloop::SudoLoop>,
    ) -> Result<BuiltPackages> {
        let pgp_home = self.fetch_missing_pgp_keys(reviewed_digest).await?;
        let dependency_plan = self
            .aur_dependency_plan(reviewed_digest, display_name, plan_outputs)
            .await?;
        let package_outputs = dependency_plan.package_outputs;
        drop(package_checkout_file_guard);
        drop(package_checkout_guard);

        Self::install_official_dependencies(&dependency_plan.official_dependencies).await?;
        self.install_aur_dependencies(
            display_name,
            dependency_plan.aur_dependencies,
            in_flight,
            sudoloop,
        )
        .await?;
        self.ensure_dependencies_satisfied(reviewed_digest, &package_outputs)
            .await?;

        let _package_build_guard = package_lock.lock().await;
        let _package_build_file_guard = self.acquire_package_base_file_lock(package_base).await?;
        // Re-validate after lock re-acquisition so a concurrent swap during
        // dependency installation cannot redirect the build path (CWE-367/CWE-59).
        let pkg_dir = validate_build_dir(&self.build_dir, package_base)?;
        let mut env = self.makepkg_env(&pkg_dir).await?;
        set_reproducible_source_epoch(&mut env, reviewed_digest)?;
        env.pgp_home = pgp_home;

        Self::prefetch_reviewed_sources(
            reviewed_digest,
            &env.srcdest,
            display_name,
            self.settings.aur.allow_network,
        )
        .await;

        reviewed_digest.verify_async(&pkg_dir).await?;
        let log_path = self.build_log_path(display_name);
        let status = self
            .run_build(&pkg_dir, &env, display_name, reviewed_digest)
            .await
            .with_context(|| format!("Failed to run makepkg for '{display_name}'"))?;
        if !status.success() {
            return Err(AurError::BuildFailed {
                package: display_name.to_string(),
                log_path: log_path.display().to_string(),
            }
            .into());
        }

        let pkg_files = Self::find_built_packages(&pkg_dir, &env.pkgdest, &package_outputs)
            .await
            .map_err(|_| AurError::PackageArchiveNotFound(display_name.to_string()))?;

        self.authorize_with_paired_build(
            &pkg_files,
            reviewed_digest,
            package_base,
            &package_outputs,
            requested_outputs,
            true,
            &pkg_dir,
            &env,
        )
        .await
    }

    async fn prefetch_reviewed_sources(
        reviewed_digest: &ReviewedSource,
        srcdest: &Path,
        display_name: &str,
        allow_network: bool,
    ) {
        // Best-effort pre-download only when build networking is enabled;
        // offline builds (`!allow_network`) run strict source prefetch once
        // inside `run_build` so sources are not fetched twice.
        if allow_network {
            match reviewed_digest
                .optional_srcinfo()
                .map(|metadata| metadata.map_or_else(Vec::new, |info| http_sources(&info)))
            {
                Ok(sources) if sources.is_empty() => {}
                Ok(sources) => {
                    let summary = download_sources(sources, srcdest).await;
                    Self::warn_partial_source_prefetch(
                        display_name,
                        summary.succeeded,
                        summary.failed,
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        "Failed to parse AUR sources for {display_name}: {error}; makepkg will fetch them"
                    );
                }
            }
        }

        // Best-effort VCS mirroring warms SRCDEST for a later offline rebuild.
        match reviewed_digest
            .optional_srcinfo()
            .map(|metadata| metadata.map_or_else(Vec::new, |info| vcs_sources(&info)))
        {
            Ok(vcs_sources) if !vcs_sources.is_empty() => {
                let summary = prefetch_vcs_sources(&vcs_sources, srcdest).await;
                if !summary.needs_network.is_empty() {
                    tracing::debug!(
                        "VCS sources for {display_name} still need network at build time: {}",
                        summary.needs_network.join(", ")
                    );
                }
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!("Failed to parse AUR VCS sources for {display_name}: {error}");
            }
        }
    }

    fn warn_partial_source_prefetch(display_name: &str, succeeded: usize, failed: usize) {
        if failed > 0 {
            let total = succeeded + failed;
            tracing::warn!(
                "Pre-downloaded {succeeded}/{total} AUR sources for {display_name}; makepkg will retry the rest"
            );
        }
    }

    pub(crate) async fn install_authorized_package_outputs(
        &self,
        authorized: AuthorizedBuild,
        sudoloop: Option<&crate::core::sudoloop::SudoLoop>,
    ) -> Result<BuiltPackages> {
        let AuthorizedBuild {
            lifecycle_guard: _lifecycle_guard,
            package,
            requested_outputs,
            reviewed_digest,
        } = authorized;
        let package_lock = self.package_base_lock(&package);
        let package_checkout_guard = package_lock.lock().await;
        let package_checkout_file_guard = self.acquire_package_base_file_lock(&package).await?;
        let pkg_dir = validate_build_dir(&self.build_dir, &package)?;
        let pkgbuild_path = pkg_dir.join("PKGBUILD");
        if !pkgbuild_path.exists() {
            return Err(AurError::PkgbuildNotFound(package).into());
        }
        reviewed_digest.verify_async(&pkg_dir).await?;

        let mut dependency_builds =
            AHashSet::from_iter([package.clone(), Self::package_base_marker(&package)]);
        self.build_authorized_package_outputs(
            &package,
            &package,
            &requested_outputs,
            &requested_outputs,
            &reviewed_digest,
            &package_lock,
            package_checkout_guard,
            package_checkout_file_guard,
            &mut dependency_builds,
            sudoloop,
        )
        .await
    }

    fn build_only<'a>(
        &'a self,
        package: &'a str,
        in_flight: &'a mut AHashSet<String>,
        sudoloop: Option<&'a crate::core::sudoloop::SudoLoop>,
    ) -> BoxFuture<'a, Result<BuiltPackages>> {
        async move {
            Self::enter_dependency_build(in_flight, package)?;
            let package_base = match self.resolve_package_base(package).await {
                Ok(package_base) => package_base,
                Err(error) => {
                    in_flight.remove(package);
                    return Err(error);
                }
            };
            let base_marker = Self::package_base_marker(&package_base);
            if let Err(error) = Self::enter_package_base(in_flight, &package_base) {
                in_flight.remove(package);
                return Err(error);
            }

            let result = self
                .build_only_inner(package, &package_base, in_flight, sudoloop)
                .await;
            in_flight.remove(&base_marker);
            in_flight.remove(package);
            result
        }
        .boxed()
    }

    fn enter_dependency_build(in_flight: &mut AHashSet<String>, package: &str) -> Result<()> {
        if !in_flight.insert(package.to_string()) {
            anyhow::bail!("Circular AUR dependency detected while resolving '{package}'");
        }
        Ok(())
    }

    fn enter_package_base(in_flight: &mut AHashSet<String>, package_base: &str) -> Result<()> {
        if !in_flight.insert(Self::package_base_marker(package_base)) {
            anyhow::bail!(
                "Circular AUR package-base dependency detected while resolving '{package_base}'"
            );
        }
        Ok(())
    }

    #[instrument(skip(self, in_flight, sudoloop))]
    async fn build_only_inner(
        &self,
        package: &str,
        package_base: &str,
        in_flight: &mut AHashSet<String>,
        sudoloop: Option<&crate::core::sudoloop::SudoLoop>,
    ) -> Result<BuiltPackages> {
        crate::core::security::validate_package_name(package)?;
        let package_lock = self.package_base_lock(package_base);
        let package_checkout_guard = package_lock.lock().await;

        // A dependency may be a split-package output whose AUR repository is
        // named after its package base (e.g. `postgresql18-libs` lives in
        // `postgresql18.git`). Clone/build the base; artifact lookups stay
        // scoped to the requested output.
        create_dir_as_user(&self.build_dir).await?;
        let package_checkout_file_guard = self.acquire_package_base_file_lock(package_base).await?;

        let pkg_dir = validate_build_dir(&self.build_dir, package_base)?;
        let pkgbuild_path = pkg_dir.join("PKGBUILD");

        if pkg_dir.exists() && pkgbuild_path.exists() {
            if let Err(e) = self.git_pull(&pkg_dir).await {
                tracing::warn!("Git checkout refresh failed for {package_base}: {e}");
                return Err(AurError::GitPullFailed(package_base.to_string()).into());
            }
        } else {
            if pkg_dir.exists()
                && let Err(error) = remove_dir_as_user(&pkg_dir).await
            {
                tracing::warn!(
                    "Failed to remove stale AUR directory {} before re-cloning: {}",
                    pkg_dir.display(),
                    error
                );
            }
            self.git_clone(package_base).await.map_err(|e| {
                tracing::warn!("Git clone failed for {}: {}", package_base, e);
                AurError::GitCloneFailed(package_base.to_string())
            })?;
        }

        if !pkgbuild_path.exists() {
            return Err(AurError::PkgbuildNotFound(package.to_string()).into());
        }

        let reviewed_digest = if self.settings.aur.review_pkgbuild {
            Self::review_pkgbuild(
                package_base,
                &pkgbuild_path,
                self.settings.aur.security_profile,
                self.is_attended(),
            )
            .await?
        } else {
            ReviewedSource::capture_async(&pkg_dir).await?
        };

        self.build_authorized_package_outputs(
            package_base,
            package,
            &[package.to_string()],
            &[],
            &reviewed_digest,
            &package_lock,
            package_checkout_guard,
            package_checkout_file_guard,
            in_flight,
            sudoloop,
        )
        .await
    }

    /// Resolve an AUR name (output or base) to its package base via one RPC
    /// lookup. Falls back to the input on any failure so offline callers keep
    /// their previous behavior instead of hard-failing.
    async fn resolve_package_base(&self, name: &str) -> Result<String> {
        self.resolve_package_base_at(AUR_RPC_URL, name).await
    }

    async fn resolve_package_base_at(&self, endpoint: &str, name: &str) -> Result<String> {
        match Self::rpc_info_chunk_at(endpoint, std::slice::from_ref(&name.to_string())).await {
            Ok(results) => {
                let candidate = results
                    .iter()
                    .find(|info| info.name == name)
                    .and_then(|info| info.package_base.as_deref());
                Self::validated_package_base(name, candidate)
            }
            Err(error) => {
                tracing::debug!(
                    "Could not resolve package base for {name}: {error}; using name as base"
                );
                Ok(name.to_string())
            }
        }
    }

    fn validated_package_base(name: &str, candidate: Option<&str>) -> Result<String> {
        let package_base = candidate.unwrap_or(name);
        crate::core::security::validate_package_name(package_base)
            .context("AUR returned an invalid package base")?;
        Ok(package_base.to_string())
    }

    async fn find_built_packages(
        _pkg_dir: &Path,
        pkgdest: &Path,
        expected_names: &[String],
    ) -> Result<Vec<PathBuf>> {
        let pkgdest = pkgdest.to_path_buf();
        let expected_names = expected_names.to_vec();

        tokio::task::spawn_blocking(move || {
            let mut packages = Vec::with_capacity(expected_names.len());
            for expected_name in &expected_names {
                let package =
                    Self::find_package_in_dir(&pkgdest, expected_name).with_context(|| {
                        format!(
                            "No package archive found for split-package output '{expected_name}'"
                        )
                    })?;
                packages.push(package);
            }
            Ok(packages)
        })
        .await?
    }

    fn find_package_in_dir(path: &Path, expected_name: &str) -> Option<PathBuf> {
        let entries = std::fs::read_dir(path).ok()?;
        let mut best_match: Option<PathBuf> = None;
        let mut best_mtime = None;

        for entry in entries.flatten() {
            // A recipe can leave a symlink that resolves only on the host.
            // Never follow it while discovering candidate build outputs.
            if !entry.file_type().ok().is_some_and(|kind| kind.is_file()) {
                continue;
            }
            let filename = entry.file_name().to_string_lossy().into_owned();
            if super::archive_reader::is_supported_package_archive_filename(&filename)
                && filename
                    .strip_prefix(expected_name)
                    .is_some_and(|suffix| suffix.starts_with('-'))
            {
                // Filename matching is only a candidate filter. The archive's
                // embedded identity is authoritative; unreadable or absent
                // metadata must never select an artifact for installation.
                let Ok(Some(parsed_name)) = Self::pkg_name_from_archive(&entry.path()) else {
                    continue;
                };
                if parsed_name != expected_name {
                    continue;
                }

                // Reproducible builds can timestamp archives at the Unix epoch.
                let mtime = entry.metadata().and_then(|meta| meta.modified()).ok();
                if best_match.is_none() || mtime > best_mtime {
                    best_mtime = mtime;
                    best_match = Some(entry.path());
                }
            }
        }
        best_match
    }

    fn pkg_name_from_archive(path: &Path) -> Result<Option<String>> {
        Self::pkg_name_and_version_from_archive_result(path)
            .map(|identity| identity.map(|(name, _)| name))
    }

    /// Extract `(pkgname, full-version)` from `.PKGINFO` content.
    fn parse_pkginfo_name_version(content: &str) -> Option<(String, String)> {
        Self::parse_pkginfo_fields(content).map(|(name, version, _)| (name, version))
    }

    fn archive_architecture_approved(
        srcinfo: &alpm_srcinfo::SourceInfoV1,
        output: &str,
        architecture: &str,
    ) -> bool {
        if !super::utils::package_architecture_matches(std::env::consts::ARCH, architecture) {
            return false;
        }
        let Some(package) = srcinfo
            .packages
            .iter()
            .find(|package| package.name.to_string() == output)
        else {
            return false;
        };
        let architectures = package
            .architectures
            .as_ref()
            .unwrap_or(&srcinfo.base.architectures);
        match architectures {
            alpm_types::Architectures::Any => architecture == "any",
            alpm_types::Architectures::Some(architectures) => architectures
                .iter()
                .any(|candidate| candidate.to_string() == architecture),
        }
    }

    async fn authorize_archives_async(
        paths: &[PathBuf],
        source: &ReviewedSource,
        base: &str,
        outputs: &[String],
        fresh: bool,
    ) -> Result<Vec<AuthorizedArchive>> {
        let paths = paths.to_vec();
        let source = source.clone();
        let base = base.to_owned();
        let outputs = outputs.to_vec();
        tokio::task::spawn_blocking(move || {
            Self::authorize_archives(&paths, &source, &base, &outputs, fresh)
        })
        .await
        .context("AUR archive authorization task failed")?
    }

    fn authorize_archives(
        paths: &[PathBuf],
        source: &ReviewedSource,
        base: &str,
        outputs: &[String],
        fresh: bool,
    ) -> Result<Vec<AuthorizedArchive>> {
        let srcinfo = source.text(Path::new(".SRCINFO"))?;
        let expected_version =
            srcinfo_version(srcinfo).context("Missing reviewed package version")?;
        anyhow::ensure!(
            Self::srcinfo_pkgbase(srcinfo) == Some(base)
                && paths.len() == outputs.len()
                && !paths.is_empty(),
            "AUR output set/base does not match reviewed source"
        );
        // VCS recipes intentionally calculate pkgver during build. A changed
        // version still cannot change output names/base or approved root hooks.
        let dynamic_version = source.recomputes_version()? && fresh;
        let architecture_metadata = source.optional_srcinfo();
        paths
            .iter()
            .zip(outputs)
            .map(|(path, output)| {
                let snapshot = ArchiveSnapshot::capture(path)?;
                let inspection =
                    artifact_inspector::inspect_archive(&snapshot.path())?.into_inspection();
                snapshot.verify_sha256(&inspection.archive_sha256)?;
                anyhow::ensure!(
                    inspection.package_name == *output
                        && inspection.package_base == base
                        && (inspection.package_version == expected_version || dynamic_version),
                    "AUR archive identity/version differs from reviewed source: {output}"
                );
                anyhow::ensure!(
                    architecture_metadata
                        .as_ref()
                        .ok()
                        .and_then(Option::as_deref)
                        .is_some_and(|metadata| {
                            Self::archive_architecture_approved(
                                metadata,
                                output,
                                &inspection.architecture,
                            )
                        }),
                    "AUR archive architecture is not approved for this host"
                );
                let declared = Self::srcinfo_install_script(srcinfo, output);
                let expected_hook = declared
                    .as_deref()
                    .map(|path| {
                        source
                            .text(Path::new(path))
                            .map(|text| pkgbuild_digest(text.as_bytes()))
                    })
                    .transpose()?;
                anyhow::ensure!(
                    inspection.install_hook.as_deref() == expected_hook.as_deref(),
                    "AUR archive contains an undeclared or changed installation hook: {output}"
                );
                crate::core::security::audit::record_operation(
                    "aur_inspection",
                    &[
                        format!("source_manifest_sha256={}", source.digest),
                        inspection.audit_summary(),
                    ],
                    "succeeded",
                )?;
                Ok(AuthorizedArchive {
                    snapshot,
                    inspection,
                })
            })
            .collect()
    }

    fn paired_build_cache_key<I: std::borrow::Borrow<artifact_inspector::ArtifactInspection>>(
        &self,
        source: &ReviewedSource,
        env: &MakepkgEnv,
        inspections: &[I],
    ) -> String {
        let mut ordered = inspections
            .iter()
            .map(std::borrow::Borrow::borrow)
            .collect::<Vec<_>>();
        ordered.sort_by(|left, right| left.package_name.cmp(&right.package_name));
        let method = format!("{:?}", self.settings.aur.build_method);
        let makepkg_args = self.makepkg_args().join("\0");
        let mut build_environment = env.extra_env.clone();
        build_environment.sort();
        let mut hash = Sha256::new();
        hash.update(b"omg-aur-paired-build-v1\0");
        for value in [
            source.digest.as_str(),
            env.makeflags.as_str(),
            method.as_str(),
            self.settings.aur.security_profile.as_str(),
            makepkg_args.as_str(),
            if self.settings.aur.secure_makepkg {
                "secure-makepkg"
            } else {
                "standard-makepkg"
            },
            if self.settings.aur.allow_network {
                "network-enabled"
            } else {
                "network-disabled"
            },
        ] {
            hash.update((value.len() as u64).to_le_bytes());
            hash.update(value.as_bytes());
        }
        for (key, value) in build_environment {
            hash.update((key.len() as u64).to_le_bytes());
            hash.update(key.as_bytes());
            hash.update((value.len() as u64).to_le_bytes());
            hash.update(value.as_bytes());
        }
        for inspection in ordered {
            for value in [
                inspection.package_name.as_str(),
                inspection.package_version.as_str(),
                inspection.archive_sha256.as_str(),
            ] {
                hash.update((value.len() as u64).to_le_bytes());
                hash.update(value.as_bytes());
            }
            hash.update(inspection.policy_version.to_le_bytes());
        }
        hex::encode(hash.finalize())
    }

    fn verify_paired_outputs<I: std::borrow::Borrow<artifact_inspector::ArtifactInspection>>(
        primary: &[I],
        secondary: &[I],
    ) -> Result<()> {
        fn canonical<I: std::borrow::Borrow<artifact_inspector::ArtifactInspection>>(
            items: &[I],
        ) -> Vec<(&str, &str, &str)> {
            let mut values = items
                .iter()
                .map(|item| {
                    let item = item.borrow();
                    (
                        item.package_name.as_str(),
                        item.package_version.as_str(),
                        item.archive_sha256.as_str(),
                    )
                })
                .collect::<Vec<_>>();
            values.sort_unstable();
            values
        }
        anyhow::ensure!(
            canonical(primary) == canonical(secondary),
            "High-risk AUR package did not reproduce byte-for-byte in an independent build"
        );
        Ok(())
    }

    async fn authorize_with_paired_build(
        &self,
        paths: &[PathBuf],
        source: &ReviewedSource,
        base: &str,
        outputs: &[String],
        requested_outputs: &[String],
        fresh: bool,
        pkg_dir: &Path,
        primary_env: &MakepkgEnv,
    ) -> Result<BuiltPackages> {
        anyhow::ensure!(
            requested_outputs
                .iter()
                .all(|output| outputs.contains(output)),
            "Requested AUR outputs must belong to the authorized build output set"
        );
        let primary = Self::authorize_archives_async(paths, source, base, outputs, fresh).await?;
        let primary_inspections: Vec<&artifact_inspector::ArtifactInspection> =
            primary.iter().map(|archive| &archive.inspection).collect();
        let profile = self.settings.aur.security_profile;
        self.settings.aur.validate_security_profile()?;
        for inspection in &primary_inspections {
            inspection.enforce_profile(profile)?;
        }
        if !primary_inspections
            .iter()
            .any(|inspection| inspection.requires_paired_build_for(profile))
        {
            return Ok(BuiltPackages {
                archives: primary,
                profile,
                requested_outputs: requested_outputs.iter().cloned().collect(),
            });
        }

        let cache_key = self.paired_build_cache_key(source, primary_env, &primary_inspections);
        let cache = PAIRED_BUILD_CACHE.get_or_init(|| Mutex::new(HashSet::new()));
        if cache
            .lock()
            .map_err(|_| anyhow::anyhow!("AUR paired-build cache lock was poisoned"))?
            .contains(&cache_key)
        {
            crate::core::security::audit::record_operation(
                "aur_paired_build",
                &[
                    format!("cache_key={cache_key}"),
                    "result=verified-cache".to_owned(),
                ],
                "succeeded",
            )?;
            return Ok(BuiltPackages {
                archives: primary,
                profile,
                requested_outputs: requested_outputs.iter().cloned().collect(),
            });
        }

        crate::cli::modern_ui::print_info(&format!(
            "Rebuilding AUR package {base} with separate output storage for exact comparison"
        ));
        // Each `run_build` invocation (both primary and secondary) materializes
        // a separate fresh isolated checkout from `source` with zero `.git/`
        // directory or extra host files, mounted at a consistent sandbox source
        // root so `.BUILDINFO` `startdir`/`builddir` match without sharing state.
        let mut secondary_env = self.makepkg_env(pkg_dir).await?;
        set_reproducible_source_epoch(&mut secondary_env, source)?;
        secondary_env.pgp_home = self.fetch_missing_pgp_keys(source).await?;
        let status = self
            .run_build(pkg_dir, &secondary_env, base, source)
            .await?;
        anyhow::ensure!(
            status.success(),
            "Independent verification build failed for high-risk AUR package {base}"
        );
        let secondary_paths = Self::find_built_packages(pkg_dir, &secondary_env.pkgdest, outputs)
            .await
            .map_err(|_| AurError::PackageArchiveNotFound(base.to_owned()))?;
        let secondary =
            Self::authorize_archives_async(&secondary_paths, source, base, outputs, fresh).await?;
        let secondary_inspections: Vec<&artifact_inspector::ArtifactInspection> = secondary
            .iter()
            .map(|archive| &archive.inspection)
            .collect();

        // Reproducible Builds recommends rebuilding independently and comparing
        // the outputs; accepting only identical archive hashes makes the check
        // cover metadata, hooks, modes, and payload bytes together.
        // https://reproducible-builds.org/docs/plans/
        Self::verify_paired_outputs(&primary_inspections, &secondary_inspections)?;
        cache
            .lock()
            .map_err(|_| anyhow::anyhow!("AUR paired-build cache lock was poisoned"))?
            .insert(cache_key.clone());
        crate::core::security::audit::record_operation(
            "aur_paired_build",
            &[
                format!("source_manifest_sha256={}", source.digest),
                format!("cache_key={cache_key}"),
                format!("outputs={}", outputs.join(",")),
                "result=exact-match".to_owned(),
            ],
            "succeeded",
        )?;
        Ok(BuiltPackages {
            archives: primary,
            profile,
            requested_outputs: requested_outputs.iter().cloned().collect(),
        })
    }

    /// Read one archive member with the same size cap as `.PKGINFO` reads.
    fn read_bounded_archive_member<R: std::io::Read>(entry: tar::Entry<R>) -> Result<String> {
        if entry.size() > MAX_PKGINFO_BYTES {
            anyhow::bail!("Package metadata member exceeds the {MAX_PKGINFO_BYTES} byte limit");
        }
        let mut content = String::with_capacity(entry.size() as usize);
        entry
            .take(MAX_PKGINFO_BYTES + 1)
            .read_to_string(&mut content)?;
        if content.len() as u64 > MAX_PKGINFO_BYTES {
            anyhow::bail!("Package metadata member exceeds the {MAX_PKGINFO_BYTES} byte limit");
        }
        Ok(content)
    }

    /// Tolerant `.PKGINFO` line parser returning `(pkgname, full-version, optional pkgbase)`.
    /// Rejects duplicate keys; `alpm-pkginfo`'s full schema is not required here.
    fn parse_pkginfo_fields(content: &str) -> Option<(String, String, Option<String>)> {
        let mut name: Option<String> = None;
        let mut version: Option<String> = None;
        let mut base: Option<String> = None;
        for line in content.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key.trim() {
                "pkgname" => {
                    if name.is_some() {
                        return None;
                    }
                    name = Some(value.trim().to_string());
                }
                "pkgver" => {
                    if version.is_some() {
                        return None;
                    }
                    version = Some(value.trim().to_string());
                }
                "pkgbase" => {
                    if base.is_some() {
                        return None;
                    }
                    base = Some(value.trim().to_string());
                }
                _ => {}
            }
        }
        Some((name?, version?, base))
    }

    /// Extract the `pkgbase` value from `.SRCINFO` text (first occurrence).
    fn srcinfo_pkgbase(content: &str) -> Option<&str> {
        content.lines().find_map(|line| {
            let (key, value) = line.split_once('=')?;
            let value = value.trim();
            (key.trim() == "pkgbase" && !value.is_empty()).then_some(value)
        })
    }

    /// Extract the install script declared for one split-package output in
    /// `.SRCINFO` text. The `install =` key appears inside the block of the
    /// `pkgname =` it belongs to; returns `None` when that output declares
    /// no install script.
    fn srcinfo_install_script(content: &str, pkgname: &str) -> Option<String> {
        let mut block: Option<&str> = None;
        let mut common: Option<String> = None;
        let mut selected: Option<String> = None;
        for line in content.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "pkgname" => block = Some(value),
                "install" if !value.is_empty() => {
                    if block.is_none() {
                        common = Some(value.to_owned());
                    } else if block == Some(pkgname) {
                        selected = Some(value.to_owned());
                    }
                }
                _ => {}
            }
        }
        selected.or(common)
    }

    pub(crate) fn pkg_name_and_version_from_archive(path: &Path) -> Option<(String, String)> {
        Self::pkg_name_and_version_from_archive_result(path)
            .ok()
            .flatten()
    }

    fn package_archive_reader(path: &Path, budget: u64) -> Result<Box<dyn Read>> {
        let pinned = ArchiveSnapshot::from_handoff(&path.to_string_lossy())?;
        let file = match &pinned {
            Some(snapshot) => snapshot.reader()?,
            None => File::open(path)?,
        };
        super::archive_reader::decode(file, budget)
    }

    fn pkg_name_and_version_from_archive_result(path: &Path) -> Result<Option<(String, String)>> {
        let reader = Self::package_archive_reader(path, MAX_DECOMPRESSED_BYTES)?;
        let mut archive = tar::Archive::new(reader);
        for entry in archive.entries()? {
            let entry = entry?;
            let entry_path = entry.path()?;
            if entry.header().entry_type().is_file()
                && crate::core::archive::stripped_archive_path(&entry_path, 0)?.as_deref()
                    == Some(Path::new(".PKGINFO"))
            {
                let content = Self::read_bounded_archive_member(entry)
                    .with_context(|| format!("in {}", path.display()))?;
                return Ok(Self::parse_pkginfo_name_version(&content));
            }
        }
        Ok(None)
    }

    async fn aur_dependency_plan(
        &self,
        source: &ReviewedSource,
        package: &str,
        requested_outputs: &[String],
    ) -> Result<AurDependencyPlan> {
        let srcinfo = source.required_srcinfo(package)?;
        let requested_outputs = requested_outputs.to_vec();
        let dep_info = tokio::task::spawn_blocking(move || {
            check_dependencies_from_metadata(&srcinfo, &requested_outputs)
        })
        .await
        .context("AUR dependency inspection task failed")?
        .with_context(|| format!("Failed to inspect dependencies for '{package}'"))?;

        let package_outputs = dep_info.package_outputs;
        let missing_dependencies = dep_info
            .missing
            .into_iter()
            .filter(|dependency| {
                let name = dependency_name(dependency);
                !name.is_empty() && name != package
            })
            .collect::<Vec<_>>();
        let (official_dependencies, other_dependencies) = tokio::task::spawn_blocking(move || {
            crate::package_managers::alpm_direct::with_handle(|alpm| {
                let mut official: BTreeMap<String, OfficialTarget> = BTreeMap::new();
                let mut other = Vec::new();
                for dependency in missing_dependencies {
                    if let Some(selected) = resolve_official_dependency(alpm, &dependency)? {
                        if let Some(existing) = official.get_mut(&selected.name) {
                            existing.relations.extend(selected.relations);
                        } else {
                            official.insert(selected.name.clone(), selected);
                        }
                    } else {
                        other.push(dependency);
                    }
                }
                for selected in official.values_mut() {
                    reconcile_official_dependency(alpm, selected)?;
                }
                Ok((official.into_values().collect(), other))
            })
        })
        .await
        .context("Official dependency classification task failed")??;

        let mut aur_targets: std::collections::BTreeMap<String, AurTarget> =
            std::collections::BTreeMap::new();
        let mut unresolved = Vec::new();
        for dependency in other_dependencies {
            let name = dependency_name(&dependency);
            let pkg_info = self.info(name).await?;
            Self::classify_aur_dependency(dependency, pkg_info, &mut aur_targets, &mut unresolved);
        }

        anyhow::ensure!(
            unresolved.is_empty(),
            "Unresolvable dependencies for '{package}': {}",
            unresolved.join(", ")
        );
        let aur_dependencies = aur_targets.into_values().collect();
        Ok(AurDependencyPlan {
            aur_dependencies,
            official_dependencies,
            package_outputs,
        })
    }

    fn classify_aur_dependency(
        dependency: String,
        pkg_info: Option<Package>,
        aur_targets: &mut std::collections::BTreeMap<String, AurTarget>,
        unresolved: &mut Vec<String>,
    ) {
        let name = dependency_name(&dependency).to_owned();
        if let Some(pkg_info) = pkg_info {
            let pkg_ver = pkg_info.version.to_string();
            if !crate::package_managers::types::dependency_version_satisfies(&dependency, &pkg_ver)
            {
                unresolved.push(dependency);
                return;
            }
            aur_targets
                .entry(name.clone())
                .or_insert_with(|| AurTarget {
                    name,
                    relations: Vec::new(),
                })
                .relations
                .push(dependency);
        } else {
            unresolved.push(dependency);
        }
    }

    async fn install_official_dependencies(packages: &[OfficialTarget]) -> Result<()> {
        if packages.is_empty() {
            return Ok(());
        }

        let _install_guard = INSTALL_LOCK.lock().await;
        crate::cli::modern_ui::print_info(&format!(
            "Installing official build dependencies: {}",
            packages
                .iter()
                .map(|package| format!("{}/{}", package.repository, package.name))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        let request = InstallRequest::new(
            packages
                .iter()
                .map(|package| InstallItem {
                    target: InstallTarget::Resolved(package.clone()),
                    intent: InstallIntent::Automatic,
                })
                .collect(),
        )?;
        crate::package_managers::arch::install_request(request)
            .await
            .context("Failed to install official AUR build dependencies")
    }

    async fn ensure_dependencies_satisfied(
        &self,
        source: &ReviewedSource,
        package_outputs: &[String],
    ) -> Result<()> {
        let srcinfo = source
            .optional_srcinfo()?
            .context("AUR build has no .SRCINFO")?;
        let package_outputs = package_outputs.to_vec();
        self.blocking_build_work(move || {
            let remaining = check_dependencies_from_metadata(&srcinfo, &package_outputs)
                .context("Failed to verify AUR build dependencies")?
                .missing;
            anyhow::ensure!(
                remaining.is_empty(),
                "AUR build dependencies remain unsatisfied after installation: {}",
                remaining.join(", ")
            );
            Ok(())
        })
        .await
        .context("AUR dependency verification task failed")
    }

    async fn git_clone(&self, package: &str) -> Result<()> {
        self.git_clone_from(package, &format!("{AUR_GIT_URL}/{package}.git"))
            .await
    }

    fn build_git_clone_command(
        url: &str,
        dest: &Path,
        sudo_user: Option<(&str, Option<&Path>)>,
    ) -> Result<Command> {
        let mut command = if let Some((user, home)) = sudo_user {
            let mut cmd = Command::from(sudo_as_user_program(user, "git")?);
            if let Some(home_path) = home {
                cmd.env("HOME", home_path);
            }
            super::git_process::apply_hardened_git_profile(
                &mut cmd,
                super::git_process::HardenedGitProfile::Local,
            );
            cmd
        } else {
            let git = crate::core::privilege::root_controlled_program_path("git")?;
            super::git_process::hardened_git_command(
                &git,
                super::git_process::HardenedGitProfile::Local,
            )
        };
        command
            .args(["clone", "--depth=1", "--filter=blob:none", "--"])
            .arg(url)
            .arg(dest);
        Ok(command)
    }

    fn resolve_sudo_owner(user: Option<String>) -> Result<Option<(String, Option<PathBuf>)>> {
        match user {
            Some(user) => Ok(Some((user, original_user_home()?))),
            None => Ok(None),
        }
    }

    async fn git_clone_from(&self, package: &str, url: &str) -> Result<()> {
        let safe_url = crate::core::http::redact_url(url);
        let dest = self.build_dir.join(package);
        let limits = super::git_process::GitLimits {
            stdout_bytes: 8 * 1024 * 1024,
            stderr_bytes: 8 * 1024 * 1024,
            staging_bytes: 256 * 1024 * 1024,
            staging_entries: 25_000,
            poll_interval: std::time::Duration::from_millis(250),
        };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_mins(2);

        let sudo_owner = Self::resolve_sudo_owner(original_user())?;
        let owner_ref = sudo_owner
            .as_ref()
            .map(|(user, home)| (user.as_str(), home.as_deref()));
        let mut command = Self::build_git_clone_command(url, &dest, owner_ref)?;
        let output = super::git_process::run_bounded_git(&mut command, &dest, limits, deadline)
            .await
            .with_context(|| format!("Failed to run bounded git clone for {safe_url}"))?;
        if !output.status.success() {
            anyhow::bail!("git clone failed for {safe_url}");
        }
        Ok(())
    }

    async fn git_pull(&self, pkg_dir: &Path) -> Result<()> {
        let package = pkg_dir
            .file_name()
            .and_then(|name| name.to_str())
            .context("Invalid AUR source directory")?;
        crate::core::security::validate_package_name(package)?;
        self.refresh_checkout_from(pkg_dir, &format!("{AUR_GIT_URL}/{package}.git"))
            .await
    }

    /// Discard a previously built checkout and clone it again.
    ///
    /// Any checkout a sandboxed PKGBUILD could write is untrusted input:
    /// `.git/config` and `.git/info/attributes` survive `git clean`, and both
    /// can name a filter or hook that Git would then run on the host during an
    /// in-place refresh. Cloning from the remote again is what guarantees the
    /// refresh never executes attacker-controlled Git configuration
    /// (csf_63f859d75634568213c96858).
    async fn refresh_checkout_from(&self, pkg_dir: &Path, url: &str) -> Result<()> {
        let package = pkg_dir
            .file_name()
            .and_then(|name| name.to_str())
            .context("Invalid AUR source directory")?;
        crate::core::security::validate_package_name(package)?;
        remove_dir_as_user(pkg_dir).await?;
        self.git_clone_from(package, url).await
    }

    async fn run_build(
        &self,
        _pkg_dir: &Path,
        env: &MakepkgEnv,
        package: &str,
        source: &ReviewedSource,
    ) -> Result<std::process::ExitStatus> {
        self.settings.aur.validate_security_profile()?;
        if !self.settings.aur.allow_network {
            let metadata = source.optional_srcinfo()?;
            let sources = metadata.as_deref().map_or_else(Vec::new, http_sources);
            let summary = download_sources(sources, &env.srcdest).await;
            anyhow::ensure!(
                summary.failed == 0,
                "AUR source prefetch failed while build networking is disabled. \
                 Enable 'aur.allow_network = true' in settings or retry when upstream sources are reachable."
            );

            // VCS sources (git+, svn+, …) are fetched by makepkg with a VCS
            // client, which cannot reach the network inside the sandbox. Mirror
            // the ones omg can reproduce into SRCDEST, and fail with an
            // actionable message for the rest instead of letting makepkg
            // surface a bare DNS failure from inside the namespace.
            let vcs_sources = metadata.as_deref().map_or_else(Vec::new, vcs_sources);
            if !vcs_sources.is_empty() {
                let vcs = prefetch_vcs_sources(&vcs_sources, &env.srcdest).await;
                anyhow::ensure!(
                    vcs.needs_network.is_empty(),
                    "AUR package '{package}' declares VCS sources that must be fetched while building, \
                     but build networking is disabled: {}. \
                     Set 'aur.allow_network = true' in settings and retry.",
                    vcs.needs_network.join(", ")
                );
            }
        }
        let isolated_checkout = source
            .materialize_isolated_checkout_in_async(&paths::cache_dir().join("_aur-invocations"))
            .await?;
        let pkg_dir = isolated_checkout.path();
        match self.settings.aur.build_method {
            AurBuildMethod::Bubblewrap => self.run_sandboxed_makepkg(pkg_dir, env, package).await,
            AurBuildMethod::Chroot => self.run_chroot_build(pkg_dir, env, package).await,
            AurBuildMethod::Native => {
                if !self.settings.aur.allow_unsafe_builds {
                    anyhow::bail!(
                        "Native AUR builds are disabled. Enable 'aur.allow_unsafe_builds' or use bubblewrap/chroot."
                    );
                }
                self.run_native_makepkg(pkg_dir, env, package).await
            }
        }
    }

    /// Run makepkg with bubblewrap sandboxing if available
    /// Falls back to regular makepkg if bwrap is not installed and unsafe builds are allowed
    async fn run_sandboxed_makepkg(
        &self,
        pkg_dir: &Path,
        env: &MakepkgEnv,
        package: &str,
    ) -> Result<std::process::ExitStatus> {
        let bwrap_available = crate::core::privilege::root_controlled_program_path("bwrap").is_ok();

        if bwrap_available {
            tracing::info!("Using bubblewrap sandbox for secure AUR build");

            // Repository dependencies were installed before entering the
            // sandbox; the untrusted build itself receives no sudo-capable TTY.

            // - Read-only bind: /usr, /lib, /lib64, plus explicit /etc allowlist
            // - Writable: Build directory, /tmp
            // - Minimal device access

            // Security: Canonicalize all writable paths to prevent symlink-based sandbox escapes
            // An attacker could create symlink: ~/.cache/omg/aur/evil -> /etc
            // Without this check, we'd bind /etc as writable inside the sandbox
            use super::utils::validate_path_inside;

            // Validate the isolated checkout isn't a symlink and is inside cache_dir.
            // Fails closed: an uninspectable path is rejected, not trusted.
            if is_symlink(pkg_dir)
                .context("Security: Cannot inspect package directory (potential sandbox escape)")?
            {
                anyhow::bail!(
                    "Security: Package directory is a symlink (potential sandbox escape): {}",
                    pkg_dir.display()
                );
            }
            validate_path_inside(&paths::cache_dir(), pkg_dir)?;

            // Canonicalize all writable bind mount paths
            let pkg_dir_canonical = pkg_dir
                .canonicalize()
                .with_context(|| format!("Failed to canonicalize: {}", pkg_dir.display()))?;
            let pkgdest_canonical = env.pkgdest.canonicalize().with_context(|| {
                format!("Failed to canonicalize pkgdest: {}", env.pkgdest.display())
            })?;
            let srcdest_canonical = env.srcdest.canonicalize().with_context(|| {
                format!("Failed to canonicalize srcdest: {}", env.srcdest.display())
            })?;
            let builddir_canonical = env.builddir.canonicalize().with_context(|| {
                format!(
                    "Failed to canonicalize builddir: {}",
                    env.builddir.display()
                )
            })?;

            // Verify all writable paths are inside user's cache directory (not /etc, /root, etc.)
            let cache_base = paths::cache_dir().canonicalize().with_context(|| {
                format!(
                    "Failed to canonicalize cache directory: {}",
                    paths::cache_dir().display()
                )
            })?;
            for (name, path) in [
                ("pkgdest", &pkgdest_canonical),
                ("srcdest", &srcdest_canonical),
                ("builddir", &builddir_canonical),
            ] {
                if !path.starts_with(&cache_base) {
                    anyhow::bail!(
                        "Security: {} escapes cache directory!\n  Path: {}\n  Allowed: {}/*",
                        name,
                        path.display(),
                        cache_base.display()
                    );
                }
            }
            let compiler_cache_mounts =
                Self::sandbox_cache_mounts(&cache_base, &env.compiler_cache_dirs)?;
            let pgp_home = env
                .pgp_home
                .as_ref()
                .map(|home| {
                    home.path().canonicalize().with_context(|| {
                        format!(
                            "Failed to canonicalize package-scoped PGP keyring: {}",
                            home.path().display()
                        )
                    })
                })
                .transpose()?;
            if let Some(path) = &pgp_home {
                anyhow::ensure!(
                    path.starts_with(&cache_base),
                    "Security: package-scoped PGP keyring escapes cache directory: {}",
                    path.display()
                );
            }

            let pkg_dir_str = pkg_dir_canonical.to_string_lossy();
            let (build_user_name, home) = build_identity();

            let pkgdest_str = pkgdest_canonical.to_string_lossy();
            let srcdest_str = srcdest_canonical.to_string_lossy();
            let builddir_str = builddir_canonical.to_string_lossy();
            let pacman_db_dir = paths::pacman_db_dir_result()?;
            let pacman_db_dir_str = pacman_db_dir.to_string_lossy();
            let pacman_cache_root = paths::pacman_cache_root_dir_result()?;
            let pacman_cache_root_str = pacman_cache_root.to_string_lossy();
            let home_str = home.to_string_lossy();
            let mut mount_destinations = vec![
                home.as_path(),
                pkgdest_canonical.as_path(),
                srcdest_canonical.as_path(),
                pacman_db_dir.as_path(),
                pacman_cache_root.as_path(),
            ];
            mount_destinations.extend(compiler_cache_mounts.iter().map(PathBuf::as_path));
            mount_destinations.extend(pgp_home.as_deref());
            let source_root = sandbox_source_root(&mount_destinations)?;
            mount_destinations.push(source_root.as_path());
            let build_root = sandbox_build_root(&mount_destinations)?;

            // Keep bwrap as omg's direct child for parent-death handling.
            // Its PID namespace makes cancellation kill compiler descendants
            // too; --die-with-parent alone only kills the direct command.
            // --new-session blocks reuse of tty-scoped sudo credentials.
            let mut cmd = sandbox_command(&home, &build_user_name)?;
            #[cfg(target_os = "linux")]
            let _seccomp_fd = attach_sandbox_seccomp(&mut cmd)?;
            configure_sandbox_network(&mut cmd, self.settings.aur.allow_network)?;
            cmd.args([
                "--ro-bind",
                "/usr",
                "/usr",
                "--ro-bind",
                "/lib",
                "/lib",
                "--ro-bind",
                "/lib64",
                "/lib64",
                "--symlink",
                "/usr/bin",
                "/bin",
                "--symlink",
                "/usr/sbin",
                "/sbin",
                "--tmpfs",
            ]);
            cmd.arg(&*home_str);
            configure_sandbox_etc_mounts(&mut cmd, self.settings.aur.allow_network);

            cmd.args(["--bind"]);
            cmd.arg(&*pkg_dir_str);
            cmd.arg(&source_root);
            cmd.args(["--bind"]);
            cmd.arg(&*pkgdest_str);
            cmd.arg(&*pkgdest_str);
            // `env.srcdest` is already an isolated per-invocation directory
            // (`_aur-invocations/build-XXXXXX/sources`) that is destroyed after
            // the build; Arch `makepkg(8)` unconditionally requires `$SRCDEST`
            // to be writable at startup even during offline builds.
            cmd.args(["--bind"]);
            cmd.arg(&*srcdest_str);
            cmd.arg(&*srcdest_str);
            cmd.args(["--bind"]);
            cmd.arg(&*builddir_str);
            cmd.arg(&build_root);
            for cache_dir in &compiler_cache_mounts {
                cmd.args(["--bind"]);
                cmd.arg(cache_dir);
                cmd.arg(cache_dir);
            }
            if let Some(path) = &pgp_home {
                cmd.args(["--bind"]);
                cmd.arg(path);
                cmd.arg(path);
            }
            cmd.args([
                "--tmpfs",
                "/tmp",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--ro-bind",
            ]);
            cmd.arg(&*pacman_db_dir_str);
            cmd.arg(&*pacman_db_dir_str);
            cmd.args(["--ro-bind"]);
            cmd.arg(&*pacman_cache_root_str);
            cmd.arg(&*pacman_cache_root_str);
            cmd.arg("--chdir");
            cmd.arg(&source_root);
            for (key, value) in [
                ("HOME", home_str.as_ref()),
                ("XDG_CACHE_HOME", "/tmp/.cache"),
                ("USER", build_user_name.as_str()),
                ("LOGNAME", build_user_name.as_str()),
                ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/bin"),
                ("LANG", "C.UTF-8"),
                ("LC_ALL", "C.UTF-8"),
                SANDBOX_FAKEROOT_ENV,
            ] {
                cmd.args(["--setenv", key, value]);
            }
            cmd.args(["--setenv", "MAKEFLAGS"]);
            cmd.arg(&env.makeflags);
            cmd.args(["--setenv", "PKGDEST"]);
            cmd.arg(&*pkgdest_str);
            cmd.args(["--setenv", "SRCDEST"]);
            cmd.arg(&*srcdest_str);
            cmd.args(["--setenv", "BUILDDIR"]);
            cmd.arg(&build_root);
            if let Some(path) = &pgp_home {
                cmd.args(["--setenv", "GNUPGHOME"]);
                cmd.arg(path);
            }

            for (key, value) in &env.extra_env {
                cmd.args(["--setenv", key, value]);
            }

            // Use sandbox-safe args (no -s since deps installed above)
            let makepkg_args = self.makepkg_args_sandbox();
            cmd.args(["--", "makepkg"]);
            cmd.args(makepkg_args);

            cmd.stdin(Stdio::null());
            self.run_logged_build_command(&mut cmd, package, BuildIsolation::ProcessGroup)
                .await
                .context("Failed to run sandboxed makepkg")
        } else {
            if !self.settings.aur.allow_unsafe_builds {
                return Err(AurError::SandboxUnavailable.into());
            }

            tracing::debug!("bubblewrap not found, using regular makepkg");
            println!(
                "{} Building without sandbox (install 'bubblewrap' for isolation)...",
                crate::cli::style::dim("→")
            );
            self.run_native_makepkg(pkg_dir, env, package).await
        }
    }

    async fn run_native_makepkg(
        &self,
        pkg_dir: &Path,
        env: &MakepkgEnv,
        package: &str,
    ) -> Result<std::process::ExitStatus> {
        let (build_user, build_home) = build_identity();

        // Install and rollback reject root before reaching the build path.
        // Untrusted PKGBUILDs still need an allowlisted environment.
        let mut cmd = native_build_command()?;
        configure_build_environment(&mut cmd, &build_home, &build_user);
        if let Some(pgp_home) = &env.pgp_home {
            cmd.env("GNUPGHOME", pgp_home.path());
        }

        // no_new_privs blocks privilege gains even with global sudo tickets.
        // setsid detaches the authentication TTY and propagates the build status.

        cmd.args(self.makepkg_args())
            .env("MAKEFLAGS", &env.makeflags)
            .env("PKGDEST", &env.pkgdest)
            .env("SRCDEST", &env.srcdest)
            .env("BUILDDIR", &env.builddir);

        for (key, value) in &env.extra_env {
            cmd.env(key, value);
        }

        cmd.current_dir(pkg_dir).stdin(Stdio::null());
        self.run_logged_build_command(&mut cmd, package, BuildIsolation::NativeSession)
            .await
            .context("Failed to run makepkg")
    }

    async fn run_chroot_build(
        &self,
        pkg_dir: &Path,
        env: &MakepkgEnv,
        package: &str,
    ) -> Result<std::process::ExitStatus> {
        self.run_chroot_build_with(
            pkg_dir,
            env,
            package,
            crate::core::privilege::root_controlled_program_path,
        )
        .await
    }

    async fn run_chroot_build_with(
        &self,
        pkg_dir: &Path,
        env: &MakepkgEnv,
        package: &str,
        resolve_program: impl Fn(&str) -> Result<PathBuf>,
    ) -> Result<std::process::ExitStatus> {
        anyhow::ensure!(
            self.settings.aur.allow_unsafe_builds,
            "Chroot devtools execute AUR recipe code on the host before isolation. Use bubblewrap, or explicitly enable aur.allow_unsafe_builds to accept host code execution."
        );
        crate::cli::modern_ui::print_warning(
            "AUR chroot devtools will execute recipe code on the host as your user before entering the chroot; private build storage does not isolate that host code.",
        );
        anyhow::ensure!(
            self.settings.aur.allow_network,
            "Chroot devtools cannot enforce offline builds; choose bubblewrap or explicitly enable aur.allow_network"
        );
        let mut cmd = chroot_build_command(self.settings.aur.secure_makepkg, resolve_program)?;

        let (build_user, build_home) = build_identity();
        configure_build_environment(&mut cmd, &build_home, &build_user);
        if let Some(pgp_home) = &env.pgp_home {
            cmd.env("GNUPGHOME", pgp_home.path());
        }
        cmd.current_dir(pkg_dir)
            .env("MAKEFLAGS", &env.makeflags)
            .env("PKGDEST", &env.pkgdest)
            .env("SRCDEST", &env.srcdest)
            .env("BUILDDIR", &env.builddir);
        for (key, value) in &env.extra_env {
            cmd.env(key, value);
        }

        self.run_logged_build_command(&mut cmd, package, BuildIsolation::NativeSession)
            .await
            .context("Failed to run chroot build")
    }

    fn build_log_path(&self, package: &str) -> PathBuf {
        self.build_dir.join("_logs").join(format!("{package}.log"))
    }

    async fn run_logged_build_command(
        &self,
        command: &mut Command,
        package: &str,
        isolation: BuildIsolation,
    ) -> Result<std::process::ExitStatus> {
        self.run_logged_build_command_with_limits(
            command,
            package,
            MAX_AUR_BUILD_LOG_BYTES,
            MAX_AUR_BUILD_DURATION,
            isolation,
        )
        .await
    }

    fn open_private_build_log(log_path: &Path) -> Result<std::fs::File> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

        let log_name = log_path
            .file_name()
            .context("AUR build log path must have a file name")?;
        let log_dir = log_path
            .parent()
            .context("AUR build log path must have a parent directory")?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(log_dir)
            .with_context(|| {
                format!(
                    "Failed to create build log directory: {}",
                    log_dir.display()
                )
            })?;
        // open(2): verify _logs is a real directory owned by the effective user
        // before opening any log file beneath it (CWE-59, CWE-367).
        let dir_fd = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                nix::libc::O_DIRECTORY
                    | nix::libc::O_NOFOLLOW
                    | nix::libc::O_NONBLOCK
                    | nix::libc::O_CLOEXEC,
            )
            .open(log_dir)
            .with_context(|| {
                format!("Failed to open build log directory: {}", log_dir.display())
            })?;
        let dir_meta = dir_fd.metadata()?;
        let euid = nix::unistd::geteuid().as_raw();
        let log_dir_display = log_dir.display();
        anyhow::ensure!(
            dir_meta.is_dir() && dir_meta.uid() == euid,
            "AUR build log directory must be a real directory owned by the effective user: {log_dir_display}"
        );

        // openat(2) on the validated directory fd: eliminates directory-swap TOCTOU
        // and never passes O_TRUNC before fstat(2) confirms a single-link regular file
        // owned by the effective user (CWE-59/367).
        let fd = rustix::fs::openat(
            &dir_fd,
            log_name,
            rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::WRONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_raw_mode(0o600),
        )
        .with_context(|| format!("Failed to create build log: {}", log_path.display()))?;
        let file = std::fs::File::from(fd);
        let meta = file.metadata()?;
        anyhow::ensure!(
            meta.is_file() && meta.nlink() == 1 && meta.uid() == euid,
            "AUR build log must be a single-link regular file owned by the effective user: {}",
            log_path.display()
        );
        file.set_len(0)
            .with_context(|| format!("Failed to truncate build log: {}", log_path.display()))?;
        Ok(file)
    }

    async fn run_logged_build_command_with_limits(
        &self,
        command: &mut Command,
        package: &str,
        max_log_bytes: u64,
        max_duration: Duration,
        isolation: BuildIsolation,
    ) -> Result<std::process::ExitStatus> {
        let log_path = self.build_log_path(package);
        let open_path = log_path.clone();
        let std_log = tokio::task::spawn_blocking(move || Self::open_private_build_log(&open_path))
            .await
            .context("AUR build log open worker failed")??;
        let log = tokio::fs::File::from_std(std_log);
        let log = Arc::new(tokio::sync::Mutex::new(BuildLog {
            file: log,
            bytes: 0,
            limit: max_log_bytes,
        }));

        let progress = crate::cli::modern_ui::aur_build_progress(package, &log_path);
        let verbose =
            crate::cli::modern_ui::output_mode() == crate::cli::modern_ui::OutputMode::Verbose;

        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        match isolation {
            BuildIsolation::ProcessGroup => {
                command.process_group(0);
            }
            BuildIsolation::NativeSession => {
                // A group leader makes util-linux setsid fork, losing the PID
                // tracked below. Inherit our group so setsid execs in-place;
                // the build then owns a detached session whose PGID is child.id().
                let parent_group = nix::unistd::getpgrp().as_raw();
                // Zero can denote a group outside our PID namespace. Passing
                // it to setpgid creates a child group instead of inheriting it.
                if parent_group != 0 {
                    command.process_group(parent_group);
                }
            }
        }
        let child = command
            .spawn()
            .with_context(|| format!("Failed to start AUR build for '{package}'"))?;
        let process_group = child.id().context("AUR build has no process ID")?;
        let mut build = BuildProcess {
            child: Some(child),
            group: process_group,
            reaper: tokio::runtime::Handle::current(),
        };
        let child = build
            .child
            .as_mut()
            .context("AUR build child was not available")?;
        let stdout = child
            .stdout
            .take()
            .context("AUR build stdout pipe was not available")?;
        let stderr = child
            .stderr
            .take()
            .context("AUR build stderr pipe was not available")?;

        let stdout_capture = Box::pin(drain_build_output(
            stdout,
            Arc::clone(&log),
            BuildOutputStream::Stdout,
            verbose,
        ));
        let stderr_capture = Box::pin(drain_build_output(
            stderr,
            Arc::clone(&log),
            BuildOutputStream::Stderr,
            verbose,
        ));
        let result = tokio::time::timeout(max_duration, async {
            tokio::try_join!(child.wait(), stdout_capture, stderr_capture)
        })
        .await;

        let status = match result {
            Ok(Ok((status, (), ()))) => status,
            Ok(Err(error)) => {
                build.terminate_and_reap().await?;
                progress.finish(false);
                return Err(error).context("AUR build output capture failed");
            }
            Err(_) => {
                build.terminate_and_reap().await?;
                progress.finish(false);
                anyhow::bail!(
                    "AUR build exceeded the {}-second duration limit",
                    max_duration.as_secs()
                );
            }
        };
        build.child = None;
        let capture_result: Result<()> = async {
            log.lock()
                .await
                .file
                .flush()
                .await
                .context("Failed to flush AUR build log")?;
            Ok(())
        }
        .await;

        progress.finish(status.success() && capture_result.is_ok());
        capture_result?;
        Ok(status)
    }

    fn makepkg_args(&self) -> Vec<&'static str> {
        let mut args = vec!["--noconfirm", "-f", "--needed"];
        if self.settings.aur.secure_makepkg {
            args.push("--cleanbuild");
        }
        args
    }

    /// Makepkg args for sandboxed builds (no -s since deps are pre-installed)
    fn makepkg_args_sandbox(&self) -> Vec<&'static str> {
        let mut args = vec!["--noconfirm", "-f"];
        if self.settings.aur.secure_makepkg {
            args.push("--cleanbuild");
        }
        args
    }

    /// Display and confirm a PKGBUILD before any script-driven side effect.
    ///
    /// Captures all local build inputs and their manifest digest so the caller
    /// can reject additions, removals, permission changes and modified content
    /// immediately before building.
    async fn review_pkgbuild(
        package: &str,
        pkgbuild_path: &Path,
        profile: crate::config::AurSecurityProfile,
        attended: bool,
    ) -> Result<ReviewedSource> {
        // Quiesce before joining the review queue: a queued review should
        // hold one continuous quiesce across the wait and confirm, so
        // concurrent spinners neither flicker nor overwrite review output.
        let _quiesce_guard = crate::cli::modern_ui::quiesce_terminal();
        // Parallel build waves may discover several independent packages at
        // once. One review owns the terminal at a time so prompts and source
        // text cannot interleave.
        let _review_guard = REVIEW_LOCK.lock().await;
        if !attended {
            anyhow::bail!(
                "PKGBUILD review requires an interactive terminal. Run in an interactive terminal to review each PKGBUILD, or set aur.review_pkgbuild=false if you accept unreviewed AUR code."
            );
        }

        let source_dir = pkgbuild_path.parent().context("Missing source directory")?;
        let source = ReviewedSource::capture_async(source_dir).await?;
        let pkgbuild_bytes = source
            .files
            .get(Path::new("PKGBUILD"))
            .context("AUR review captured no PKGBUILD")?;
        let review = pkgbuild_review_text(pkgbuild_bytes)?;
        let extra_files: Vec<AurReviewFiles<'_>> = source
            .files
            .iter()
            .filter(|(path, _)| path.as_path() != Path::new("PKGBUILD"))
            .map(|(path, bytes)| AurReviewFiles {
                relative: path.as_path(),
                bytes: bytes.len(),
                digest: pkgbuild_digest(bytes),
            })
            .collect();
        let verbose = crate::cli::modern_ui::is_verbose();
        let install_hooks = declared_install_hook_previews(&source)?;
        println!(
            "{}",
            pkgbuild_review_panel(
                package,
                &source.digest,
                &review,
                pkgbuild_path,
                &extra_files,
                &install_hooks,
                verbose,
            )
        );

        if profile == crate::config::AurSecurityProfile::Hardened
            || !crate::core::privilege::get_yes_flag()
        {
            let proceed = confirm_prompt(pkgbuild_review_prompt(package), true).await?;
            if !proceed {
                anyhow::bail!("Build aborted by user after PKGBUILD review.");
            }
        }
        Ok(source)
    }

    /// Whether AUR builds will demand interactive PKGBUILD review. The
    /// settings field is private; parallel build orchestration needs this to
    /// bail before cloning when no terminal is available for the review.
    pub(crate) fn requires_interactive_review(&self) -> bool {
        self.settings.aur.review_pkgbuild
    }

    #[cfg(feature = "pgp")]
    async fn fetch_missing_pgp_keys(
        &self,
        source: &ReviewedSource,
    ) -> Result<Option<tempfile::TempDir>> {
        use crate::core::security::keyserver;

        let allow_network = self.settings.aur.allow_network;
        let pkgbuild_content = source.text(Path::new("PKGBUILD"))?.to_owned();
        let keyring_state = tokio::task::spawn_blocking(move || {
            let pkgbuild = PkgBuild::parse_content(&pkgbuild_content)
                .context("Failed to parse reviewed PKGBUILD for PGP keys")?;
            if pkgbuild.validpgpkeys.is_empty() {
                return Ok(None);
            }
            let gnupg_home = std::env::var_os("GNUPGHOME")
                .map(PathBuf::from)
                .or_else(|| dirs::home_dir().map(|home| home.join(".gnupg")))
                .context("Cannot determine home directory for GnuPG keyring")?;
            let mut present_keys = Vec::with_capacity(pkgbuild.validpgpkeys.len());
            let mut missing_keys = Vec::new();
            for key_id in &pkgbuild.validpgpkeys {
                require_fetchable_pgp_key_id(key_id)?;
                match keyserver::is_key_in_gnupg(key_id, &gnupg_home) {
                    Ok(true) => present_keys.push(key_id.clone()),
                    Ok(false) => missing_keys.push(key_id.clone()),
                    Err(error) => {
                        anyhow::bail!("Failed to read PGP keyring while checking {key_id}: {error}")
                    }
                }
            }
            Ok::<_, anyhow::Error>(Some((
                pkgbuild.validpgpkeys,
                present_keys,
                missing_keys,
                gnupg_home,
            )))
        })
        .await
        .context("AUR PGP keyring inspection task failed")??;
        let Some((valid_keys, present_keys, missing_keys, gnupg_home)) = keyring_state else {
            return Ok(None);
        };

        let fetched_keys = if missing_keys.is_empty() {
            Vec::new()
        } else {
            anyhow::ensure!(
                allow_network,
                "AUR package requires missing PGP key(s) [{}], but outbound keyserver fetch is disabled when aur.allow_network=false; import them into GnuPG first",
                missing_keys.join(", ")
            );
            tracing::info!("Fetching {} missing PGP key(s)...", missing_keys.len());
            keyserver::fetch_keys(&missing_keys)
                .await
                .into_iter()
                .map(|(key_id, result)| match result {
                    Ok(certificate) => Ok((key_id, certificate)),
                    Err(error) => Err(anyhow::anyhow!("Failed to fetch PGP key {key_id}: {error}")),
                })
                .collect::<Result<Vec<_>>>()?
        };
        let cache_dir = paths::cache_dir();

        tokio::task::spawn_blocking(move || {
            create_scoped_pgp_home_with_fetched(
                &valid_keys,
                &present_keys,
                &fetched_keys,
                &gnupg_home,
                &cache_dir,
            )
            .map(Some)
        })
        .await
        .context("AUR PGP key import task failed")?
    }

    #[cfg(not(feature = "pgp"))]
    #[expect(clippy::unused_async)]
    async fn fetch_missing_pgp_keys(
        &self,
        _source: &ReviewedSource,
    ) -> Result<Option<tempfile::TempDir>> {
        tracing::debug!("PGP feature disabled, skipping key fetch");
        Ok(None)
    }

    fn sandbox_cache_mounts(cache_base: &Path, cache_dirs: &[PathBuf]) -> Result<Vec<PathBuf>> {
        let cache_base = cache_base.canonicalize().with_context(|| {
            format!(
                "Failed to canonicalize cache directory: {}",
                cache_base.display()
            )
        })?;
        let mut mounts = Vec::with_capacity(cache_dirs.len());

        for cache_dir in cache_dirs {
            let canonical = cache_dir.canonicalize().with_context(|| {
                format!(
                    "Failed to canonicalize compiler cache directory: {}",
                    cache_dir.display()
                )
            })?;
            anyhow::ensure!(
                canonical.starts_with(&cache_base),
                "Security: compiler cache directory escapes cache directory: {}",
                canonical.display()
            );
            if !mounts.contains(&canonical) {
                mounts.push(canonical);
            }
        }

        Ok(mounts)
    }

    async fn makepkg_env(&self, pkg_dir: &Path) -> Result<MakepkgEnv> {
        let client = self.clone();
        let pkg_dir = pkg_dir.to_path_buf();
        self.blocking_build_work(move || client.makepkg_env_sync(&pkg_dir))
            .await
            .context("AUR build environment task failed")
    }

    fn makepkg_env_sync(&self, pkg_dir: &Path) -> Result<MakepkgEnv> {
        let jobs = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        let concurrent = self.settings.aur.build_concurrency.max(1);
        let makeflags = compiler_job_flags(
            self.settings.aur.makeflags.as_deref(),
            std::env::var("MAKEFLAGS").ok().as_deref(),
            jobs,
            concurrent,
        );

        // No recipe receives a shared writable cache. A failed or concurrent
        // build must never leave selectable outputs for a different invocation.
        let invocation_base = paths::cache_dir().join("_aur-invocations");
        create_dir_as_user_sync(&invocation_base)?;
        use std::os::unix::fs::PermissionsExt;
        // tempfile's directory default follows the process umask. Request
        // private permissions at creation, before any ownership handoff.
        let invocation = tempfile::Builder::new()
            .prefix("build-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(&invocation_base)?;
        let owner = original_user()
            .map(|name| {
                let account = nix::unistd::User::from_name(&name)?
                    .with_context(|| format!("Original user '{name}' has no system account"))?;
                Ok::<_, anyhow::Error>((account.uid, account.gid))
            })
            .transpose()?;
        prepare_invocation_directory(invocation.path(), owner)?;
        let invocation_path = invocation.path().canonicalize()?;
        let checkout = pkg_dir.canonicalize()?;
        anyhow::ensure!(
            !invocation_path.starts_with(&checkout) && !checkout.starts_with(&invocation_path),
            "AUR checkout overlaps private invocation storage"
        );
        let pkgdest = invocation_path.join("packages");
        let srcdest = invocation_path.join("sources");
        let builddir = invocation_path
            .join("build")
            .join(pkg_dir.file_name().context("Missing AUR checkout name")?);
        create_dir_as_user_sync(&pkgdest)?;
        create_dir_as_user_sync(&srcdest)?;
        create_dir_as_user_sync(&builddir)?;
        if self.settings.aur.cache_builds
            || self.settings.aur.pkgdest.is_some()
            || self.settings.aur.srcdest.is_some()
            || self.settings.aur.ccache_dir.is_some()
            || self.settings.aur.sccache_dir.is_some()
        {
            tracing::warn!(
                "AUR builds use private invocation storage; persistent build/source/compiler caches and custom cache destinations are disabled"
            );
        }

        let mut compiler_cache_dirs = Vec::new();
        let mut extra_env = Vec::new();

        if self.settings.aur.enable_ccache {
            let ccache_dir = invocation_path.join("ccache");
            create_dir_as_user_sync(&ccache_dir)?;
            let ccache_dir = ccache_dir.canonicalize().with_context(|| {
                format!(
                    "Failed to canonicalize ccache directory: {}",
                    ccache_dir.display()
                )
            })?;
            compiler_cache_dirs.push(ccache_dir.clone());
            extra_env.push((
                "CCACHE_DIR".to_string(),
                ccache_dir.to_string_lossy().into_owned(),
            ));
            extra_env.push((
                "CCACHE_BASEDIR".to_string(),
                pkg_dir.to_string_lossy().into_owned(),
            ));
        }

        if self.settings.aur.enable_sccache {
            let sccache_dir = invocation_path.join("sccache");
            create_dir_as_user_sync(&sccache_dir)?;
            let sccache_dir = sccache_dir.canonicalize().with_context(|| {
                format!(
                    "Failed to canonicalize sccache directory: {}",
                    sccache_dir.display()
                )
            })?;
            if !compiler_cache_dirs.contains(&sccache_dir) {
                compiler_cache_dirs.push(sccache_dir.clone());
            }
            extra_env.push(("RUSTC_WRAPPER".to_string(), "sccache".to_string()));
            extra_env.push((
                "SCCACHE_DIR".to_string(),
                sccache_dir.to_string_lossy().into_owned(),
            ));
        }

        Ok(MakepkgEnv {
            _invocation: invocation,
            makeflags,
            pkgdest,
            srcdest,
            builddir,
            compiler_cache_dirs,
            extra_env,
            pgp_home: None,
        })
    }

    pub(crate) async fn install_built_packages_with_attended(
        batches: &[BuiltPackages],
        sudoloop: Option<&crate::core::sudoloop::SudoLoop>,
        attended: bool,
    ) -> Result<()> {
        if batches.is_empty() || batches.iter().any(|batch| batch.archives.is_empty()) {
            anyhow::bail!("AUR build produced no package archives to install");
        }

        let settings = Settings::load()?;
        settings.aur.validate_security_profile()?;
        let profile = settings.aur.security_profile;
        let total_archives: usize = batches.iter().map(BuiltPackages::len).sum();
        let mut inspections = Vec::with_capacity(total_archives);
        let mut items = Vec::with_capacity(total_archives);
        for batch in batches {
            batch.require_profile(profile)?;
            for archive in &batch.archives {
                archive
                    .snapshot
                    .verify_sha256(&archive.inspection.archive_sha256)?;
                archive.inspection.enforce_profile(profile)?;
                inspections.push(archive.inspection.clone());
                items.push(InstallItem {
                    target: InstallTarget::Archive(archive.snapshot.handoff()),
                    intent: if batch
                        .requested_outputs
                        .contains(&archive.inspection.package_name)
                    {
                        InstallIntent::Requested
                    } else {
                        InstallIntent::Automatic
                    },
                });
            }
        }
        if let Some(prompt) = approval::exception_prompt(&inspections)? {
            let evidence = inspections
                .iter()
                .flat_map(artifact_inspector::ArtifactInspection::audit_details)
                .collect::<Vec<_>>();
            if !attended {
                crate::core::security::audit::record_operation(
                    "aur_privilege_approval",
                    &evidence,
                    "rejected_unattended",
                )?;
                anyhow::bail!(
                    "AUR archive requests privileged system integration, an install hook, setuid/setgid mode, or file capability; attended approval is required"
                );
            }
            if !confirm_prompt(prompt, false).await? {
                crate::core::security::audit::record_operation(
                    "aur_privilege_approval",
                    &evidence,
                    "rejected",
                )?;
                anyhow::bail!("AUR exceptional privilege request was not approved");
            }
            crate::core::security::audit::record_operation(
                "aur_privilege_approval",
                &evidence,
                "approved",
            )?;
        }

        // Serialize database mutations across all concurrent builds.
        let _install_guard = INSTALL_LOCK.lock().await;

        if let Some(sl) = sudoloop {
            sl.refresh_now().await;
        }
        let settings = Settings::load()?;
        settings.aur.validate_security_profile()?;
        let current_profile = settings.aur.security_profile;
        for batch in batches {
            batch.require_profile(current_profile)?;
        }
        for inspection in &inspections {
            inspection.enforce_profile(current_profile)?;
        }
        crate::package_managers::arch::install_request(InstallRequest::new(items)?).await?;

        Ok(())
    }

    pub fn clean_all(&self) -> Result<()> {
        // Never unlink the coordination inode. Fail fast rather than wait for
        // a build that may be awaiting user input or resolving dependencies.
        let _lifecycle_guard = BuildLifecycleLease::try_exclusive(self.open_lifecycle_lock()?)
            .context("Cannot clean AUR cache: a build or another cleanup may be active")?;
        let user = original_user();
        Self::clean_build_dir_with(&self.build_dir, user.as_deref(), run_sudo_as_user)?;
        if let Some(cache) = PAIRED_BUILD_CACHE.get() {
            cache
                .lock()
                .map_err(|_| anyhow::anyhow!("AUR paired-build cache lock was poisoned"))?
                .clear();
        }
        Ok(())
    }

    fn clean_build_dir_with(
        build_dir: &Path,
        user: Option<&str>,
        mut run_as_user: impl FnMut(&str, &str, &[&str], &Path) -> Result<std::process::ExitStatus>,
    ) -> Result<()> {
        match std::fs::symlink_metadata(build_dir) {
            Ok(meta) => {
                anyhow::ensure!(
                    meta.file_type().is_dir(),
                    "Refusing to clean AUR build directory {}: path is not a real directory",
                    build_dir.display()
                );
                if let Some(user) = user {
                    let status = run_as_user(user, "rm", &["-rf", "--"], build_dir)?;
                    if !status.success() {
                        anyhow::bail!("Failed to clean directory as user '{user}'");
                    }
                    let status = run_as_user(user, "mkdir", &["-p", "--"], build_dir)?;
                    if !status.success() {
                        anyhow::bail!("Failed to recreate directory as user '{user}'");
                    }
                } else {
                    std::fs::remove_dir_all(build_dir)?;
                    std::fs::create_dir_all(build_dir)?;
                }
                println!(
                    "{} Cleaned all AUR build directories",
                    crate::cli::style::positive("✓")
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "Failed to inspect AUR build directory {}",
                        build_dir.display()
                    )
                });
            }
        }
        Ok(())
    }
}

type AuthorizeOutputsFn =
    for<'a> fn(&'a AurClient, &'a str, &'a [String]) -> BoxFuture<'a, Result<AuthorizedBuild>>;
type PreacquirePrivilegesFn =
    for<'a> fn(&'a AurClient, &'a str, &'a str) -> BoxFuture<'a, Result<()>>;
type BuildAuthorizedOutputsFn = for<'a> fn(
    &'a AurClient,
    AuthorizedBuild,
    Option<&'a crate::core::sudoloop::SudoLoop>,
) -> BoxFuture<'a, Result<BuiltPackages>>;
type InstallBuiltBatchFn = for<'a> fn(
    &'a [BuiltPackages],
    Option<&'a crate::core::sudoloop::SudoLoop>,
    bool,
) -> BoxFuture<'a, Result<()>>;
type BuildAurDependencyFn = for<'a> fn(
    &'a AurClient,
    &'a str,
    &'a mut AHashSet<String>,
    Option<&'a crate::core::sudoloop::SudoLoop>,
) -> BoxFuture<'a, Result<BuiltPackages>>;

struct InstallOutputsOps {
    authorize: AuthorizeOutputsFn,
    preacquire: PreacquirePrivilegesFn,
    build: BuildAuthorizedOutputsFn,
    install: InstallBuiltBatchFn,
}

fn run_sudo_as_user(
    user: &str,
    program: &str,
    args: &[&str],
    dir: &Path,
) -> Result<std::process::ExitStatus> {
    sudo_as_user_program(user, program)?
        .args(args)
        .arg(dir)
        .status()
        .map_err(Into::into)
}

fn validate_index_entry_name(name: &str, expected: Option<&str>) -> Result<()> {
    crate::core::security::validate_package_name(name)
        .context("AUR index contains an invalid package name")?;
    if let Some(expected) = expected {
        anyhow::ensure!(
            name == expected,
            "AUR index returned unexpected package '{name}' for '{expected}'"
        );
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SearchRank {
    Exact,
    Prefix,
    Word,
    Other,
}

fn search_rank(name_lower: &str, query_lower: &str) -> SearchRank {
    if name_lower == query_lower {
        SearchRank::Exact
    } else if name_lower.starts_with(query_lower) {
        SearchRank::Prefix
    } else if has_word_boundary_match(name_lower, query_lower) {
        SearchRank::Word
    } else {
        SearchRank::Other
    }
}

fn sort_search_packages(packages: &mut [Package], query: &str) {
    let query_lower = query.to_ascii_lowercase();
    packages.sort_by_cached_key(|package| {
        let name = package.name.to_ascii_lowercase();
        (search_rank(&name, &query_lower), name.len(), name)
    });
}

fn sort_detailed_packages(results: &mut [AurPackageDetail], query: &str) {
    let query_lower = query.to_ascii_lowercase();
    results.sort_by(|a, b| {
        b.popularity
            .partial_cmp(&a.popularity)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    // Stable sorting preserves popularity within each match class.
    results.sort_by_cached_key(|package| {
        search_rank(&package.name.to_ascii_lowercase(), &query_lower)
    });
}

/// Search AUR with detailed info
pub async fn search_detailed(query: &str) -> Result<Vec<AurPackageDetail>> {
    search_detailed_at(AUR_RPC_URL, query).await
}

async fn search_detailed_at(endpoint: &str, query: &str) -> Result<Vec<AurPackageDetail>> {
    validate_aur_search_query(query)?;

    let url = format!(
        "{endpoint}?v=5&type=search&arg={}",
        urlencoding::encode(query)
    );

    let results: Vec<AurPackageDetail> = fetch_aur_rpc(&url).await?;

    // SECURITY: Validate all names in response
    let mut results = results
        .into_iter()
        .filter(|p| {
            if let Err(e) = crate::core::security::validate_package_name(&p.name) {
                tracing::warn!(
                    "Rejecting invalid package name from AUR search_detailed: {} ({})",
                    p.name,
                    e
                );
                false
            } else {
                true
            }
        })
        .collect::<Vec<_>>();

    sort_detailed_packages(&mut results, query);

    Ok(results)
}

pub(crate) async fn info_detailed_at(
    endpoint: &str,
    package: &str,
) -> Result<Option<AurPackageDetail>> {
    crate::core::security::validate_package_name(package)?;
    let url = format!(
        "{endpoint}?v=5&type=info&arg[]={}",
        urlencoding::encode(package)
    );
    let mut results: Vec<AurPackageDetail> = fetch_aur_rpc(&url).await?;
    anyhow::ensure!(
        results.iter().all(|row| row.name == package),
        "AUR RPC info response contained an unrequested package"
    );
    anyhow::ensure!(
        results.len() <= 1,
        "AUR RPC info response contained a duplicate package"
    );
    Ok(results.pop())
}

#[derive(Debug, Deserialize, Clone)]
pub struct AurPackageDetail {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Version")]
    pub version: String,
    #[serde(rename = "Description")]
    pub description: Option<String>,
    #[serde(rename = "Maintainer")]
    pub maintainer: Option<String>,
    #[serde(rename = "NumVotes")]
    pub num_votes: i32,
    #[serde(rename = "Popularity")]
    pub popularity: f64,
    #[serde(rename = "OutOfDate")]
    pub out_of_date: Option<i64>,
    #[serde(rename = "FirstSubmitted")]
    pub first_submitted: i64,
    #[serde(rename = "LastModified")]
    pub last_modified: i64,
    #[serde(rename = "URL")]
    pub url: Option<String>,
    #[serde(rename = "Depends")]
    pub depends: Option<Vec<String>>,
    #[serde(rename = "License")]
    pub license: Option<Vec<String>>,
}

fn compiler_job_flags(
    configured: Option<&str>,
    env_makeflags: Option<&str>,
    cpu_jobs: usize,
    concurrent_builds: usize,
) -> String {
    if let Some(flags) = configured.filter(|flags| !flags.is_empty()) {
        return flags.to_string();
    }
    if let Some(flags) = env_makeflags.filter(|flags| !flags.is_empty()) {
        return flags.to_string();
    }
    let per_build = cpu_jobs.saturating_div(concurrent_builds.max(1)).max(1);
    if per_build > 1 {
        format!("-j{per_build}")
    } else {
        String::new()
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used)] // Idiomatic in tests: panics on failure with clear error context
mod tests {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    use super::*;
    use crate::package_managers::aur_metadata::{index_path, metadata_path, publish_test_metadata};

    // S72 fixture methods must run in a dedicated unprivileged receiver. A root
    // invocation is a fixture prerequisite error, never the behavioral RED.
    fn s72_rpc_json(rows: &[(&str, &str)]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"type": "multiinfo", "results":
            rows.iter().map(|(name, version)| serde_json::json!({
                "Name": name, "Version": version, "Description": null,
                "Maintainer": null, "NumVotes": 0, "Popularity": 0.0,
                "OutOfDate": null, "LastModified": 1
            })).collect::<Vec<_>>()
        }))
        .unwrap()
    }

    async fn s72_info_reply(
        rows: &[(&str, &str)],
        requested: &[&str],
    ) -> Result<Vec<AurJsonPackage>> {
        let (endpoint, server) = rpc_body_server(s72_rpc_json(rows), false).await?;
        let names = requested
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            AurClient::rpc_info_chunk_at(&endpoint, &names),
        )
        .await?;
        tokio::time::timeout(Duration::from_secs(5), server).await???;
        result
    }

    #[tokio::test]
    async fn exact_aur_info_accepts_one_character_and_rejects_unrelated_rows() -> Result<()> {
        let row = |name| {
            serde_json::json!({
                "Name": name, "Version": "2.0-1", "Description": "Fixture package",
                "Maintainer": "fixture", "NumVotes": 2, "Popularity": 0.1,
                "OutOfDate": null, "FirstSubmitted": 1, "LastModified": 2
            })
        };
        for (rows, expected) in [
            (vec![row("x")], None),
            (vec![], None),
            (vec![row("xx")], Some("unrequested package")),
            (vec![row("x"), row("x")], Some("duplicate package")),
        ] {
            let has_rows = !rows.is_empty();
            let body =
                serde_json::to_vec(&serde_json::json!({"type": "multiinfo", "results": rows}))?;
            let (endpoint, server) =
                rpc_body_server_with_path(body, false, Some("/rpc?v=5&type=info&arg[]=x")).await?;
            let result =
                tokio::time::timeout(Duration::from_secs(5), info_detailed_at(&endpoint, "x"))
                    .await?;
            match expected {
                Some(message) => assert!(result.expect_err(message).to_string().contains(message)),
                None if has_rows => {
                    let info = result?.expect("exact one-character package");
                    assert_eq!(info.name, "x");
                    assert_eq!(info.version, "2.0-1");
                    assert_eq!(info.maintainer.as_deref(), Some("fixture"));
                }
                None => assert!(result?.is_none()),
            }
            tokio::time::timeout(Duration::from_secs(5), server).await???;
        }
        Ok(())
    }

    #[tokio::test]
    async fn aur_rpc_info_rejects_unrequested_package() -> Result<()> {
        let result = s72_info_reply(&[("core-demo", "2.0-1")], &["aur-demo"]).await;
        let error = result.expect_err("info response must be bound to this request chunk");
        assert!(
            error.to_string().contains("unrequested package"),
            "{error:#}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn aur_rpc_info_rejects_duplicate_and_conflicting_rows() -> Result<()> {
        for second_version in ["2.0-1", "3.0-1"] {
            let result = s72_info_reply(
                &[("aur-demo", "2.0-1"), ("aur-demo", second_version)],
                &["aur-demo"],
            )
            .await;
            let error = result.expect_err("one requested name must have at most one result");
            assert!(error.to_string().contains("duplicate package"), "{error:#}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn aur_rpc_info_allows_reordered_partial_and_empty_results() -> Result<()> {
        let requested = &["aur-demo", "other-demo", "gone-demo"];
        let response =
            s72_info_reply(&[("other-demo", "2.0-1"), ("aur-demo", "2.0-1")], requested).await?;
        let identities: Vec<_> = response
            .iter()
            .map(|package| (package.name.as_str(), package.version.as_str()))
            .collect();
        assert_eq!(identities, [("other-demo", "2.0-1"), ("aur-demo", "2.0-1")]);
        let empty = s72_info_reply(&[], requested).await?;
        assert!(empty.is_empty(), "deleted AUR packages may be absent");
        Ok(())
    }

    struct S72Fixture {
        directory: tempfile::TempDir,
        conf: PathBuf,
        db: PathBuf,
    }

    impl S72Fixture {
        fn new(names: &[&str]) -> Result<Self> {
            anyhow::ensure!(
                !crate::core::is_root(),
                "S72 prerequisite: isolated receiver must be unprivileged; do not write canonical root paths"
            );
            let directory = tempfile::tempdir_in("/var/tmp")?;
            let root = directory.path().join("root");
            let db = directory.path().join("db");
            let cache = directory.path().join("cache");
            let conf = directory.path().join("pacman.conf");
            std::fs::create_dir_all(&root)?;
            std::fs::create_dir_all(db.join("sync"))?;
            std::fs::create_dir_all(&cache)?;
            for name in names {
                let dir = db.join("local").join(format!("{name}-1.0-1"));
                std::fs::create_dir_all(&dir)?;
                std::fs::write(
                    dir.join("desc"),
                    format!(
                        "%NAME%\n{name}\n\n%VERSION%\n1.0-1\n\n%DESC%\nS72 fixture\n\n%REASON%\n0\n\n%INSTALLDATE%\n1\n\n"
                    ),
                )?;
            }
            std::fs::write(&conf, "[options]\n")?;
            paths::set_test_overrides(Some(root), Some(db.clone()));
            Ok(Self {
                directory,
                conf,
                db,
            })
        }

        fn with_environment(
            &self,
            future: impl std::future::Future<Output = Result<()>>,
        ) -> Result<()> {
            let cache = self.directory.path().join("cache");
            temp_env::with_vars(
                [
                    ("OMG_TEST_MODE", None::<&std::ffi::OsStr>),
                    ("OMG_PACMAN_CONF", Some(self.conf.as_os_str())),
                    ("OMG_CACHE_DIR", Some(cache.as_os_str())),
                ],
                || -> Result<()> {
                    assert_eq!(paths::pacman_conf_path(), self.conf);
                    assert_eq!(paths::cache_dir(), cache);
                    pacman_db::invalidate_caches()?;
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?
                        .block_on(future)
                },
            )
        }

        fn client(&self) -> AurClient {
            let mut settings = Settings::default();
            settings.aur.use_metadata_archive = true;
            settings.aur.metadata_cache_ttl_secs = 3600;
            AurClient {
                build_dir: self.directory.path().join("build"),
                settings,
                package_base_locks: Arc::new(dashmap::DashMap::new()),
                attended: None,
            }
        }

        fn index(names: &[&str]) -> Result<()> {
            let archive = metadata_path();
            std::fs::create_dir_all(archive.parent().unwrap())?;
            let data = names
                .iter()
                .map(|name| (*name, "2.0-1"))
                .collect::<Vec<_>>();
            let envelope: serde_json::Value = serde_json::from_slice(&s72_rpc_json(&data))?;
            let file = File::create(&archive)?;
            let mut gzip = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            std::io::Write::write_all(&mut gzip, &serde_json::to_vec(&envelope["results"])?)?;
            gzip.finish()?;
            publish_test_metadata(&archive)?;
            anyhow::ensure!(
                open_fresh_metadata_index(Duration::from_hours(1))?.is_some(),
                "fixture index must actually be fresh and coherent"
            );
            Ok(())
        }

        fn local_bytes(&self) -> Result<Vec<(String, Vec<u8>)>> {
            let mut files = Vec::new();
            for entry in std::fs::read_dir(self.db.join("local"))? {
                let entry = entry?;
                files.push((
                    entry.file_name().to_string_lossy().into_owned(),
                    std::fs::read(entry.path().join("desc"))?,
                ));
            }
            files.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(files)
        }
    }

    impl Drop for S72Fixture {
        fn drop(&mut self) {
            paths::reset_test_overrides();
        }
    }

    #[test]
    fn cached_aur_upgrade_reaches_service_and_cli_update_views() -> Result<()> {
        use crate::core::packages::PackageService;
        use crate::package_managers::{Backend, mock::MockPackageManager};

        const CASE: &str = "package_managers::aur::client::tests::cached_aur_upgrade_reaches_service_and_cli_update_views";
        if crate::core::testing::run_isolated_test(CASE) || Settings::rerun_test_unprivileged(CASE)
        {
            return Ok(());
        }
        let fixture = S72Fixture::new(&["aur-update-demo"])?;
        let config = fixture.directory.path().join("config");
        let data = fixture.directory.path().join("state");
        temp_env::with_var("OMG_CONFIG_DIR", Some(&config), || {
            fixture.with_environment(async {
                S72Fixture::index(&["aur-update-demo"])?;
                let backend = Arc::new(MockPackageManager::new_in("arch", &data));
                let service = PackageService::builder(backend)
                    .aur_client(fixture.client())
                    .without_history()
                    .build()?;
                let updates = service.list_updates().await?;
                let update = updates
                    .iter()
                    .find(|update| update.repo == "aur")
                    .context("published AUR upgrade")?;
                assert_eq!(update.name, "aur-update-demo");
                assert_eq!(update.old_version, "1.0-1");
                assert_eq!(update.new_version, "2.0-1");
                assert_eq!(update.architecture, None);

                let cli = (crate::package_managers::resolve_backend().ok() == Some(Backend::Arch))
                    .then(|| crate::cli::packages::update(true, false, false, true, true));
                futures::future::OptionFuture::from(cli)
                    .await
                    .unwrap_or(Ok(()))
            })
        })
    }

    #[test]
    fn aur_metadata_reader_lock_failure_preserves_generation() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::aur_metadata_reader_lock_failure_preserves_generation";
        if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST)
        {
            return Ok(());
        }
        let fixture = S72Fixture::new(&["installed-demo"])?;
        fixture.with_environment(async {
            S72Fixture::index(&["metadata-demo"])?;
            let client = fixture.client();
            let snapshot = client
                .fresh_metadata_index()
                .await
                .context("published metadata must be readable before the lock fault")?;
            assert_eq!(
                snapshot
                    .get("metadata-demo")
                    .context("published package")?
                    .version
                    .as_str(),
                "2.0-1"
            );
            let local_before = fixture.local_bytes()?;
            let metadata_root = paths::cache_dir().join("aur/_meta");
            let manifest = metadata_root.join("manifest.json");
            let manifest_before = std::fs::read(&manifest)?;
            let published: serde_json::Value = serde_json::from_slice(&manifest_before)?;
            let generation = metadata_root.join(
                published["generation"]
                    .as_str()
                    .context("published fixture must name its generation")?,
            );
            let archive = generation.join("archive.gz");
            let index = generation.join("index.rkyv");
            let archive_before = std::fs::read(&archive)?;
            let index_before = std::fs::read(&index)?;
            let lock = metadata_root.join("publication.lock");
            let saved_lock = metadata_root.join("publication.lock.saved");
            std::fs::rename(&lock, &saved_lock)?;
            std::fs::create_dir(&lock)?;

            let error = open_fresh_metadata_index(Duration::from_hours(1))
                .expect_err("a directory cannot be opened as the metadata publication lock");
            assert!(
                error
                    .chain()
                    .any(|cause| cause.downcast_ref::<std::io::Error>().is_some()),
                "the fixture must exercise a real metadata I/O failure: {error:#}"
            );
            assert!(
                client.fresh_metadata_index().await.is_none(),
                "an unreadable metadata generation must fall back instead of failing the caller"
            );
            assert!(
                lock.is_dir(),
                "reader fallback must preserve the failed lock for diagnosis"
            );
            assert_eq!(std::fs::read(&manifest)?, manifest_before);
            assert_eq!(std::fs::read(&archive)?, archive_before);
            assert_eq!(std::fs::read(&index)?, index_before);
            assert_eq!(fixture.local_bytes()?, local_before);
            assert!(
                snapshot.get("metadata-demo").is_some(),
                "an earlier owned snapshot stays usable"
            );

            std::fs::remove_dir(&lock)?;
            std::fs::rename(&saved_lock, &lock)?;
            assert!(
                client.fresh_metadata_index().await.is_some(),
                "restored access must make the same generation readable again"
            );
            let mut disabled = fixture.client();
            disabled.settings.aur.use_metadata_archive = false;
            assert!(
                disabled.fresh_metadata_index().await.is_none(),
                "disabling the metadata archive must ignore a healthy generation"
            );
            Ok(())
        })
    }

    #[test]
    fn aur_metadata_task_completion_preserves_snapshots_and_falls_back() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::aur_metadata_task_completion_preserves_snapshots_and_falls_back";
        if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST)
        {
            return Ok(());
        }
        let fixture = S72Fixture::new(&[])?;
        fixture.with_environment(async {
            S72Fixture::index(&["metadata-demo"])?;
            let index = open_fresh_metadata_index(Duration::from_hours(1))?
                .context("published metadata fixture must contain an index")?;
            let snapshot = finish_metadata_read(tokio::spawn(async move { Ok(Some(index)) }))
                .await
                .context("a successful metadata worker must retain its owned snapshot")?;
            assert_eq!(
                snapshot
                    .get("metadata-demo")
                    .context("published package")?
                    .version
                    .as_str(),
                "2.0-1"
            );
            assert!(
                finish_metadata_read(tokio::spawn(async { Ok(None) }))
                    .await
                    .is_none()
            );
            assert!(
                finish_metadata_read(tokio::spawn(async {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "metadata reader sentinel",
                    )
                    .into())
                }))
                .await
                .is_none(),
                "metadata-reader errors must leave the caller free to use RPC"
            );
            let panicked = tokio::spawn(async {
                panic!("metadata worker panic sentinel");
            });
            assert!(
                finish_metadata_read(panicked).await.is_none(),
                "a real panicked task must use the same fallback contract"
            );

            for cancel in [false, true] {
                let (started, entered) = tokio::sync::oneshot::channel();
                let (finish, completion) = tokio::sync::oneshot::channel();
                let reader = tokio::spawn(async move {
                    started
                        .send(())
                        .expect("metadata worker observer stays alive");
                    completion.await.expect("metadata worker must be released");
                    Ok(None)
                });
                entered.await.expect("metadata worker must have started");
                if cancel {
                    reader.abort();
                } else {
                    finish
                        .send(())
                        .expect("metadata worker still awaits completion");
                }
                assert!(
                    finish_metadata_read(reader).await.is_none(),
                    "both an empty result and cancellation must fall back, cancellation={cancel}"
                );
            }
            assert!(
                snapshot.get("metadata-demo").is_some(),
                "task failures must not invalidate a separately owned index"
            );
            Ok(())
        })
    }

    #[test]
    fn aur_official_dependencies_reject_oversized_install_request_before_mutation() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::aur_official_dependencies_reject_oversized_install_request_before_mutation";
        if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST)
        {
            return Ok(());
        }
        let fixture = S72Fixture::new(&["installed-demo"])?;
        fixture.with_environment(async {
            let local_before = fixture.local_bytes()?;
            let selected = (0..4_097)
                .map(|index| {
                    let name = format!("dependency-{index}");
                    OfficialTarget {
                        repository: "fixture".to_owned(),
                        relations: vec![format!("{name}>=1")],
                        name,
                    }
                })
                .collect::<Vec<_>>();
            let error = AurClient::install_official_dependencies(&selected)
                .await
                .expect_err(
                    "an oversized dependency graph must be refused at the bounded request boundary",
                );
            assert_eq!(
                error.to_string(),
                "Invalid installation item count",
                "the refusal must occur before native installation or elevation: {error:#}"
            );
            assert_eq!(
                fixture.local_bytes()?,
                local_before,
                "bounded-request refusal must preserve the installed catalog"
            );
            assert!(
                !fixture.db.join("db.lck").exists(),
                "request refusal must not acquire a native transaction lock"
            );
            Ok(())
        })
    }

    #[test]
    fn aur_updates_honor_exact_and_glob_ignore_pkg_in_fresh_index() -> Result<()> {
        if crate::core::testing::run_isolated_test(
            "package_managers::aur::client::tests::aur_updates_honor_exact_and_glob_ignore_pkg_in_fresh_index",
        ) {
            return Ok(());
        }
        if Settings::rerun_test_unprivileged(
            "package_managers::aur::client::tests::aur_updates_honor_exact_and_glob_ignore_pkg_in_fresh_index",
        ) {
            return Ok(());
        }
        let fixture = S72Fixture::new(&["held-demo", "held-extra", "free-demo"])?;
        fixture.with_environment(async {
            S72Fixture::index(&["held-demo", "held-extra", "free-demo"])?;
            let held_desc = fixture.db.join("local/held-demo-1.0-1/desc");
            let mut content = std::fs::read_to_string(&held_desc)?;
            content.push_str("%GROUPS%\npinned\n\n");
            std::fs::write(&held_desc, content)?;
            let client = fixture.client();
            let before = fixture.local_bytes()?;
            let names = |mut updates: Vec<(String, Version, Version)>| {
                updates.sort_by(|a, b| a.0.cmp(&b.0));
                for (_, old, new) in &updates {
                    assert_eq!(old.to_string(), "1.0-1");
                    assert_eq!(new.to_string(), "2.0-1");
                }
                updates.into_iter().map(|row| row.0).collect::<Vec<_>>()
            };
            assert_eq!(
                names(client.get_update_list().await?),
                ["free-demo", "held-demo", "held-extra"]
            );
            std::fs::write(&fixture.conf, "[options]\nIgnoreGroup = pinned\n")?;
            assert_eq!(
                names(client.get_update_list().await?),
                ["free-demo", "held-extra"]
            );
            std::fs::write(&fixture.conf, "[options]\nIgnorePkg = held{,-demo}\n")?;
            assert_eq!(
                names(client.get_update_list().await?),
                ["free-demo", "held-demo", "held-extra"]
            );
            std::fs::write(&fixture.conf, "[options]\nIgnorePkg = held-demo\n")?;
            assert_eq!(
                names(client.get_update_list().await?),
                ["free-demo", "held-extra"]
            );
            std::fs::write(&fixture.conf, "[options]\nIgnorePkg = held-*\n")?;
            assert_eq!(names(client.get_update_list().await?), ["free-demo"]);
            assert_eq!(
                fixture.local_bytes()?,
                before,
                "update reads preserve package state"
            );
            Ok(())
        })
    }

    #[test]
    fn aur_updates_empty_local_catalog_does_not_require_index_or_rpc() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::aur_updates_empty_local_catalog_does_not_require_index_or_rpc";
        if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST)
        {
            return Ok(());
        }
        let fixture = S72Fixture::new(&[])?;
        std::fs::create_dir(fixture.db.join("local"))?;
        fixture.with_environment(async {
            assert!(pacman_db::get_potential_aur_package_records()?.is_empty());
            assert!(!metadata_path().exists() && !index_path().exists());
            let updates =
                tokio::time::timeout(Duration::from_secs(2), fixture.client().get_update_list())
                    .await
                    .context("an empty installed catalog must complete without AUR RPC")??;
            assert!(updates.is_empty());
            assert!(!metadata_path().exists() && !index_path().exists());
            assert!(fixture.local_bytes()?.is_empty());
            Ok(())
        })
    }

    #[test]
    fn aur_updates_all_ignored_do_not_require_index_or_rpc() -> Result<()> {
        if crate::core::testing::run_isolated_test(
            "package_managers::aur::client::tests::aur_updates_all_ignored_do_not_require_index_or_rpc",
        ) {
            return Ok(());
        }
        if Settings::rerun_test_unprivileged(
            "package_managers::aur::client::tests::aur_updates_all_ignored_do_not_require_index_or_rpc",
        ) {
            return Ok(());
        }
        let fixture = S72Fixture::new(&["held-demo"])?;
        fixture.with_environment(async {
            std::fs::write(&fixture.conf, "[options]\nIgnorePkg = held-*\n")?;
            assert!(!metadata_path().exists() && !index_path().exists());
            let before = fixture.local_bytes()?;
            let result =
                tokio::time::timeout(Duration::from_secs(2), fixture.client().get_update_list())
                    .await;
            let updates = result.expect("ignored-only update check must complete without RPC")?;
            assert!(updates.is_empty());
            assert_eq!(fixture.local_bytes()?, before);
            Ok(())
        })
    }

    #[test]
    fn aur_rpc_updates_use_one_installed_snapshot() -> Result<()> {
        let test =
            "package_managers::aur::client::tests::aur_rpc_updates_use_one_installed_snapshot";
        if crate::core::testing::run_isolated_test(test) || Settings::rerun_test_unprivileged(test)
        {
            return Ok(());
        }
        let fixture = S72Fixture::new(&["aur-demo"])?;
        fixture.with_environment(async {
            let installed = Arc::new(
                pacman_db::list_local_cached()?
                    .into_iter()
                    .map(|package| (package.name, package.version))
                    .collect(),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let endpoint = format!("http://{}/rpc", listener.local_addr()?);
            let desc = fixture.db.join("local/aur-demo-1.0-1/desc");
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await?;
                let mut request = [0; 4096];
                anyhow::ensure!(stream.read(&mut request).await? > 0, "empty request");
                let updated = std::fs::read_to_string(&desc)?.replace("1.0-1", "9.0-1");
                std::fs::write(desc, updated)?;
                let body = s72_rpc_json(&[("aur-demo", "2.0-1")]);
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len(),
                        )
                        .as_bytes(),
                    )
                    .await?;
                stream.write_all(&body).await?;
                anyhow::Ok(())
            });
            let updates = tokio::time::timeout(
                Duration::from_secs(5),
                fixture.client().query_aur_updates_at(
                    &endpoint,
                    &["aur-demo".to_owned()],
                    installed,
                ),
            )
            .await??;
            tokio::time::timeout(Duration::from_secs(5), server).await???;
            assert_eq!(
                updates
                    .into_iter()
                    .map(|(name, old, new)| (name, old.to_string(), new.to_string()))
                    .collect::<Vec<_>>(),
                [(
                    "aur-demo".to_owned(),
                    "1.0-1".to_owned(),
                    "2.0-1".to_owned()
                )],
            );
            Ok(())
        })
    }

    #[test]
    fn aur_rpc_updates_rejects_unsolicited_installed_official_package() -> Result<()> {
        if crate::core::testing::run_isolated_test(
            "package_managers::aur::client::tests::aur_rpc_updates_rejects_unsolicited_installed_official_package",
        ) {
            return Ok(());
        }
        if Settings::rerun_test_unprivileged(
            "package_managers::aur::client::tests::aur_rpc_updates_rejects_unsolicited_installed_official_package",
        ) {
            return Ok(());
        }
        let fixture = S72Fixture::new(&["aur-demo", "core-demo"])?;
        fixture.with_environment(async {
            let desc = b"%NAME%\ncore-demo\n\n%VERSION%\n2.0-1\n\n%DESC%\nS72 official fixture\n\n";
            let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            let mut archive = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(desc.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive.append_data(&mut header, "core-demo-2.0-1/desc", &desc[..])?;
            let compressed = archive.into_inner()?.finish()?;
            let sync_path = fixture.db.join("sync/core.db");
            std::fs::write(&sync_path, compressed)?;
            std::fs::write(
                &fixture.conf,
                "[options]\n[core]\nServer = https://example.invalid/$repo/$arch\n",
            )?;
            pacman_db::invalidate_caches()?;
            let foreign: Vec<String> = pacman_db::get_potential_aur_package_records()?
                .into_iter()
                .map(|package| package.name)
                .collect();
            assert_eq!(
                foreign,
                ["aur-demo"],
                "fixture must prove core-demo is official and unrequested"
            );
            let local_before = fixture.local_bytes()?;
            let sync_before = std::fs::read(&sync_path)?;
            let (endpoint, server) =
                rpc_body_server(s72_rpc_json(&[("core-demo", "3.0-1")]), false).await?;
            let installed = Arc::new(
                pacman_db::list_local_cached()?
                    .into_iter()
                    .map(|package| (package.name, package.version))
                    .collect(),
            );
            let result = tokio::time::timeout(
                Duration::from_secs(5),
                fixture
                    .client()
                    .query_aur_updates_at(&endpoint, &foreign, installed),
            )
            .await?;
            tokio::time::timeout(Duration::from_secs(5), server).await???;
            let error =
                result.expect_err("RPC must not relabel an installed official package as AUR");
            assert!(
                format!("{error:#}").contains("AUR RPC response was invalid"),
                "{error:#}"
            );
            assert_eq!(fixture.local_bytes()?, local_before);
            assert_eq!(std::fs::read(&sync_path)?, sync_before);
            Ok(())
        })
    }

    async fn rpc_body_server(
        body: Vec<u8>,
        chunked: bool,
    ) -> Result<(String, tokio::task::JoinHandle<Result<()>>)> {
        rpc_body_server_with_path(body, chunked, None).await
    }

    async fn rpc_body_server_with_path(
        body: Vec<u8>,
        chunked: bool,
        expected_path: Option<&'static str>,
    ) -> Result<(String, tokio::task::JoinHandle<Result<()>>)> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}/rpc", listener.local_addr()?);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            if let Some(expected_path) = expected_path {
                let mut request = String::new();
                BufReader::new(&mut stream).read_line(&mut request).await?;
                assert_eq!(request.trim_end(), format!("GET {expected_path} HTTP/1.1"));
            } else {
                let mut request = [0_u8; 4096];
                anyhow::ensure!(stream.read(&mut request).await? > 0, "empty request");
            }
            let mut wire = if chunked {
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    .to_vec()
            } else {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes()
            };
            if chunked {
                for chunk in body.chunks(8192) {
                    wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                    wire.extend_from_slice(chunk);
                    wire.extend_from_slice(b"\r\n");
                }
                wire.extend_from_slice(b"0\r\n\r\n");
            } else {
                wire.extend_from_slice(&body);
            }
            // Size rejection may close the connection before the fixture is sent.
            if let Err(error) = stream.write_all(&wire).await {
                anyhow::ensure!(
                    matches!(
                        error.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    ),
                    "fixture write failed: {error}"
                );
            }
            anyhow::Ok(())
        });
        Ok((endpoint, server))
    }

    fn rpc_json_of_size(size: usize) -> Vec<u8> {
        let mut body = br#"{"type":"info","results":[],"padding":""#.to_vec();
        body.resize(size - 2, b'x');
        body.extend_from_slice(b"\"}");
        body
    }

    #[tokio::test]
    async fn aur_rpc_body_limit_rejects_declared_and_chunked_oversized_json() -> Result<()> {
        for chunked in [false, true] {
            let (endpoint, server) =
                rpc_body_server(rpc_json_of_size(16 * 1024 * 1024 + 1), chunked).await?;
            let response = reqwest::Client::builder()
                .no_proxy()
                .build()?
                .get(endpoint)
                .send()
                .await?;
            let error = decode_aur_rpc_response::<Vec<AurJsonPackage>>(response)
                .await
                .expect_err("oversized valid JSON must be rejected");
            assert!(error.to_string().contains("16 MiB"), "{error:#}");
            server.await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn aur_rpc_body_limit_applies_to_update_info_chunks() -> Result<()> {
        for chunked in [false, true] {
            let (endpoint, server) =
                rpc_body_server(rpc_json_of_size(16 * 1024 * 1024 + 1), chunked).await?;
            let error = AurClient::rpc_info_chunk_at(&endpoint, &["example".to_string()])
                .await
                .expect_err("update responses must use the metadata limit");
            assert!(error.to_string().contains("16 MiB"), "{error:#}");
            server.await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn aur_rpc_body_limit_rejects_chunked_json_without_content_length() -> Result<()> {
        let (endpoint, server) =
            rpc_body_server(rpc_json_of_size(16 * 1024 * 1024 + 1), true).await?;
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()?
            .get(endpoint)
            .send()
            .await?;
        assert_eq!(response.content_length(), None);
        let error = decode_aur_rpc_response::<Vec<AurJsonPackage>>(response)
            .await
            .expect_err("streamed oversized JSON must be rejected without Content-Length");
        assert!(error.to_string().contains("16 MiB"), "{error:#}");
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn aur_rpc_body_limit_accepts_exact_limit_json() -> Result<()> {
        let (endpoint, server) = rpc_body_server(rpc_json_of_size(16 * 1024 * 1024), true).await?;
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()?
            .get(endpoint)
            .send()
            .await?;
        assert!(
            decode_aur_rpc_response::<Vec<AurJsonPackage>>(response)
                .await?
                .is_empty()
        );
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn aur_rpc_body_limit_preserves_rpc_error_envelopes() -> Result<()> {
        let (endpoint, server) = rpc_body_server(
            br#"{"type":"error","error":"fixture RPC error"}"#.to_vec(),
            true,
        )
        .await?;
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()?
            .get(endpoint)
            .send()
            .await?;
        let error = decode_aur_rpc_response::<Vec<AurJsonPackage>>(response)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "AUR RPC returned an error: fixture RPC error"
        );
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn aur_rpc_body_limit_redacts_body_transport_errors() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}/rpc?arg=private-query", listener.local_addr()?);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut request = [0_u8; 2048];
            anyhow::ensure!(stream.read(&mut request).await? > 0, "empty request");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n{")
                .await?;
            stream.shutdown().await?;
            anyhow::Ok(())
        });
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()?
            .get(endpoint)
            .send()
            .await?;
        let error = decode_aur_rpc_response::<Vec<AurJsonPackage>>(response)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "AUR RPC transport failed. Check your internet connection."
        );
        assert!(!format!("{error:#}").contains("private-query"));
        server.await??;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn sandbox_helper_resolves_outside_the_callers_path() {
        let command = sandbox_command_with(Path::new("/home/builder"), "builder", |program| {
            assert_eq!(program, "bwrap");
            Ok(PathBuf::from("/usr/bin/bwrap"))
        })
        .expect("trusted bubblewrap installation");
        assert!(Path::new(command.as_std().get_program()).is_absolute());
    }

    #[test]
    fn auto_makeflags_divide_cores_across_concurrent_builds() {
        assert_eq!(compiler_job_flags(None, None, 16, 1), "-j16");
        assert_eq!(compiler_job_flags(None, None, 16, 4), "-j4");
        assert_eq!(compiler_job_flags(None, None, 8, 8), "");
        assert_eq!(compiler_job_flags(Some("-j2"), None, 16, 8), "-j2");
        assert_eq!(compiler_job_flags(None, Some("-j32"), 16, 8), "-j32");
        assert_eq!(compiler_job_flags(Some("-j2"), Some("-j32"), 16, 8), "-j2");
        assert_eq!(compiler_job_flags(None, None, 16, 0), "-j16");
    }

    #[tokio::test]
    async fn aur_rpc_transport_error_redacts_query_from_display_and_sources() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let query = "private-aur-query";
        let url = format!(
            "http://{}/rpc?v=5&type=search&arg={query}",
            listener.local_addr()?
        );
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            drop(stream);
            anyhow::Ok(())
        });

        let transport_error = reqwest::Client::new()
            .get(url)
            .send()
            .await
            .expect_err("closed connection must produce a transport error");
        server.await??;
        assert!(transport_error.to_string().contains(query));

        let error = redact_aur_transport_error(transport_error);
        let mut rendered_chain = error.to_string();
        let mut source = error.source();
        while let Some(cause) = source {
            rendered_chain.push_str(&cause.to_string());
            source = cause.source();
        }

        assert!(!rendered_chain.contains(query), "got: {rendered_chain}");
        assert!(!rendered_chain.contains("arg="), "got: {rendered_chain}");
        Ok(())
    }

    #[tokio::test]
    async fn rpc_info_chunk_retries_a_truncated_response_body() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}/rpc", listener.local_addr()?);
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await?;
            let mut request = [0_u8; 2048];
            let first_request_len = first.read(&mut request).await?;
            anyhow::ensure!(first_request_len > 0, "first request was empty");
            first
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n{\"results\":")
                .await?;
            first.shutdown().await?;

            let (mut second, _) = listener.accept().await?;
            let second_request_len = second.read(&mut request).await?;
            anyhow::ensure!(second_request_len > 0, "second request was empty");
            let body = br#"{"type":"info","resultcount":0,"results":[]}"#;
            second
                .write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes(),
                )
                .await?;
            second.write_all(body).await?;
            second.shutdown().await?;
            anyhow::Ok(())
        });

        let response = AurClient::rpc_info_chunk_at(&endpoint, &["example".to_string()]).await?;
        assert!(response.is_empty());
        server.await??;
        Ok(())
    }

    #[test]
    fn source_additions_and_duplicate_archive_fields_are_rejected() -> Result<()> {
        let directory = tempfile::tempdir()?;
        std::fs::write(
            directory.path().join("PKGBUILD"),
            "source ./optional-helper\n",
        )?;
        std::fs::write(
            directory.path().join(".SRCINFO"),
            "pkgbase = example\npkgname = example\n",
        )?;
        let source = ReviewedSource::capture(directory.path())?;
        source.verify(directory.path())?;
        std::fs::write(directory.path().join("optional-helper"), "evil\n")?;
        assert!(source.verify(directory.path()).is_err());
        let valid = "pkgname = example\npkgver = 1-1\npkgbase = example\n";
        assert!(AurClient::parse_pkginfo_fields(valid).is_some());
        for extra in ["pkgname = other\n", "pkgver = 2-1\n", "pkgbase = other\n"] {
            assert!(AurClient::parse_pkginfo_fields(&format!("{valid}{extra}")).is_none());
        }
        Ok(())
    }

    async fn replaced_reviewed_source_fixture() -> Result<(tempfile::TempDir, ReviewedSource)> {
        let directory = tempfile::tempdir()?;
        std::fs::write(directory.path().join("PKGBUILD"), "pkgname=demo\n")?;
        let srcinfo = directory.path().join(".SRCINFO");
        std::fs::write(
            &srcinfo,
            "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\nsource = https://example.org/reviewed.tar.gz\nsource = git+https://example.org/reviewed.git\npkgname = demo\n",
        )
        .expect("write the original reviewed source manifest");
        let reviewed = ReviewedSource::capture(directory.path())?;
        tokio::task::yield_now().await;
        std::fs::write(
            &srcinfo,
            "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\nsource = https://example.org/replacement.tar.gz\nsource = git+https://example.org/replacement.git\npkgname = demo\n",
        )
        .expect("write the replacement checkout manifest");

        Ok((directory, reviewed))
    }

    #[tokio::test]
    async fn reviewed_http_prefetch_uses_captured_metadata_after_checkout_changes() -> Result<()> {
        let (_directory, reviewed) = replaced_reviewed_source_fixture().await?;
        let http = http_sources(reviewed.required_srcinfo("demo")?.as_ref());
        assert_eq!(http[0].url, "https://example.org/reviewed.tar.gz");
        Ok(())
    }

    #[tokio::test]
    async fn reviewed_vcs_prefetch_uses_captured_metadata_after_checkout_changes() -> Result<()> {
        let (_directory, reviewed) = replaced_reviewed_source_fixture().await?;
        let vcs = vcs_sources(reviewed.required_srcinfo("demo")?.as_ref());
        assert_eq!(vcs[0].url, "https://example.org/reviewed.git");
        Ok(())
    }

    #[test]
    fn contained_license_symlink_is_reviewed_by_target() -> Result<()> {
        let directory = tempfile::tempdir()?;
        std::fs::write(directory.path().join("PKGBUILD"), "pkgname=demo\n")?;
        std::fs::write(directory.path().join(".SRCINFO"), "pkgbase = demo\n")?;
        std::fs::write(directory.path().join("LICENSE"), "0BSD\n")?;
        std::fs::create_dir(directory.path().join("LICENSES"))?;
        std::os::unix::fs::symlink("../LICENSE", directory.path().join("LICENSES/0BSD.txt"))?;

        let source = ReviewedSource::capture(directory.path())?;
        source.verify(directory.path())?;
        assert!(source.files.contains_key(Path::new("LICENSES/0BSD.txt")));
        Ok(())
    }

    #[test]
    fn escaping_and_absolute_source_symlinks_are_rejected() -> Result<()> {
        let directory = tempfile::tempdir()?;
        std::fs::write(directory.path().join("PKGBUILD"), "pkgname=demo\n")?;
        std::fs::write(directory.path().join(".SRCINFO"), "pkgbase = demo\n")?;
        std::os::unix::fs::symlink("../../etc/passwd", directory.path().join("escape"))?;
        let error = ReviewedSource::capture(directory.path()).expect_err("escape");
        assert!(
            error.to_string().contains("escapes the checkout"),
            "{error}"
        );

        std::fs::remove_file(directory.path().join("escape"))?;
        std::os::unix::fs::symlink("/etc/passwd", directory.path().join("absolute"))?;
        let error = ReviewedSource::capture(directory.path()).expect_err("absolute");
        assert!(error.to_string().contains("must be relative"), "{error}");
        Ok(())
    }

    #[test]
    fn pkgbuild_symlink_is_rejected() -> Result<()> {
        let directory = tempfile::tempdir()?;
        std::fs::write(directory.path().join("real-pkgbuild"), "pkgname=demo\n")?;
        std::fs::write(directory.path().join(".SRCINFO"), "pkgbase = demo\n")?;
        std::os::unix::fs::symlink("real-pkgbuild", directory.path().join("PKGBUILD"))?;
        let error = ReviewedSource::capture(directory.path()).expect_err("pkgbuild link");
        assert!(
            error.to_string().contains("must be a regular file"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn vcs_version_changes_are_authorized_only_for_fresh_outputs() -> Result<()> {
        let directory = tempfile::tempdir()?;
        std::fs::write(
            directory.path().join("PKGBUILD"),
            "pkgname=demo\npkgver() { echo 2; }\n",
        )?;
        std::fs::write(
            directory.path().join(".SRCINFO"),
            "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = demo\n",
        )?;
        let source = ReviewedSource::capture(directory.path())?;
        let archive_dir = private_fixture_dir()?;
        let archive = archive_dir.path().join("demo-2-1-any.pkg.tar.gz");
        write_pkg_archive(
            &archive,
            "pkgname = demo\npkgbase = demo\npkgver = 2-1\n",
            None,
        );
        let paths = [archive];
        let outputs = ["demo".to_owned()];
        assert!(AurClient::authorize_archives(&paths, &source, "demo", &outputs, true).is_ok());
        assert!(AurClient::authorize_archives(&paths, &source, "demo", &outputs, false).is_err());
        Ok(())
    }

    #[test]
    fn historical_rebuild_version_must_predate_the_installed_package() -> Result<()> {
        let installed = crate::package_managers::types::parse_version("2:3-1")
            .expect("fixture package version");
        let validate =
            |version| AurClient::check_rebuilt_rollback_version("demo", version, Some(&installed));
        validate("2:2-1")?;
        for version in ["2:3-1", "2:3-2", "3:1-1"] {
            let error = validate(version).expect_err("a rollback must not reinstall or upgrade");
            assert!(error.to_string().contains("not older than installed"));
        }
        AurClient::check_rebuilt_rollback_version("demo", "2-1", None)?;
        assert!(validate("2\0").is_err());
        Ok(())
    }

    #[test]
    fn reviewed_source_and_fresh_archive_share_one_authorization_boundary() -> Result<()> {
        let directory = tempfile::tempdir()?;
        std::fs::write(
            directory.path().join("PKGBUILD"),
            "pkgname=demo\npkgver=1\n",
        )?;
        std::fs::write(
            directory.path().join(".SRCINFO"),
            "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\ninstall = demo.install\npkgname = demo\n",
        )?;
        std::fs::write(
            directory.path().join("demo.install"),
            "post_install() { :; }\n",
        )?;
        let source = ReviewedSource::capture(directory.path())?;
        let archive_dir = private_fixture_dir()?;
        let archive = archive_dir.path().join("demo-1-1-any.pkg.tar.gz");
        // write_pkg_archive supplies the fixture's single `arch = any` field.
        let info = "pkgname = demo\npkgbase = demo\npkgver = 1-1\n";
        write_pkg_archive(&archive, info, Some("post_install() { :; }\n"));
        let accepted = AurClient::authorize_archives(
            std::slice::from_ref(&archive),
            &source,
            "demo",
            &["demo".to_owned()],
            true,
        )?;
        write_pkg_archive(&archive, info, Some("post_install() { evil; }\n"));
        assert!(
            AurClient::authorize_archives(
                std::slice::from_ref(&archive),
                &source,
                "demo",
                &["demo".to_owned()],
                true
            )
            .is_err()
        );
        // The previously approved snapshot still carries the original bytes.
        accepted[0]
            .snapshot
            .verify_sha256(&accepted[0].inspection.archive_sha256)?;
        assert_eq!(
            accepted[0].inspection.install_hook.as_deref(),
            Some(pkgbuild_digest(b"post_install() { :; }\n").as_str())
        );
        std::fs::write(directory.path().join("demo.install"), "changed")?;
        assert!(source.verify(directory.path()).is_err());
        assert!(
            AurClient::authorize_archives(&[], &source, "demo", &["demo".to_owned()], true)
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn native_child_cannot_gain_new_privileges() -> Result<()> {
        // Exercise the real setpriv boundary without sudo or package mutation.
        let output = Command::new(crate::core::privilege::root_controlled_program_path(
            "setpriv",
        )?)
        .args(["--no-new-privs", "--", "/usr/bin/cat", "/proc/self/status"])
        .output()
        .await?;
        assert!(output.status.success());
        assert!(String::from_utf8(output.stdout)?.contains("NoNewPrivs:\t1"));
        let command = native_build_command()?;
        assert!(
            command
                .as_std()
                .get_args()
                .any(|argument| argument == "--no-new-privs")
        );
        Ok(())
    }

    #[test]
    fn chroot_launchers_detach_before_starting_devtools() -> Result<()> {
        for (helper, arguments) in [
            (
                "pkgctl",
                vec!["-w", "--", "/usr/bin/pkgctl", "build", "--clean"],
            ),
            (
                "makechrootpkg",
                vec![
                    "-w",
                    "--",
                    "/usr/bin/makechrootpkg",
                    "-r",
                    "/var/lib/archbuild",
                    "--",
                ],
            ),
        ] {
            let command = chroot_build_command(true, |name| {
                anyhow::ensure!(
                    name == "setsid" || name == helper,
                    "unavailable fixture tool"
                );
                Ok(Path::new("/usr/bin").join(name))
            })?;
            let command = command.as_std();
            assert_eq!(command.get_program(), "/usr/bin/setsid");
            assert!(
                command
                    .get_args()
                    .eq(arguments.into_iter().map(std::ffi::OsStr::new))
            );
        }
        let unavailable = chroot_build_command(true, |name| {
            assert_eq!(name, "setsid");
            anyhow::bail!("session launcher unavailable")
        });
        assert!(unavailable.is_err());
        let unavailable = chroot_build_command(false, |name| {
            anyhow::ensure!(name == "setsid", "devtools unavailable in fixture");
            Ok(PathBuf::from("/usr/bin/setsid"))
        })
        .expect_err("chroot builds require a devtools launcher");
        assert!(
            unavailable
                .to_string()
                .contains("Chroot build requires devtools")
        );
        Ok(())
    }

    #[test]
    fn aur_rpc_error_envelope_is_not_an_empty_success() {
        let error = decode_aur_rpc_body::<Vec<AurJsonPackage>>(
            br#"{"type":"error","error":"Incorrect request type specified.","results":"malformed"}"#,
        )
        .expect_err("AUR RPC error envelopes must fail");

        assert!(
            error
                .to_string()
                .contains("Incorrect request type specified.")
        );
    }

    #[test]
    fn aur_rpc_success_envelope_still_decodes() {
        let results = decode_aur_rpc_body::<Vec<AurJsonPackage>>(
            br#"{"type":"search","resultcount":0,"results":[]}"#,
        )
        .expect("valid AUR RPC response");

        assert!(results.is_empty());
        let results =
            decode_aur_rpc_body::<Vec<AurJsonPackage>>(&s72_rpc_json(&[("aur-demo", "2.0-1")]))
                .expect("valid nonempty AUR RPC response");
        let identities: Vec<_> = results
            .iter()
            .map(|package| (package.name.as_str(), package.version.as_str()))
            .collect();
        assert_eq!(identities, [("aur-demo", "2.0-1")]);
    }

    #[test]
    fn aur_rpc_http_error_uses_redacted_endpoint() {
        let error = ensure_aur_rpc_success(reqwest::StatusCode::SERVICE_UNAVAILABLE)
            .expect_err("non-success statuses must fail");
        let message = error.to_string();

        assert!(message.contains("503 Service Unavailable"));
        assert!(message.contains(AUR_RPC_URL));
        assert!(!message.contains("arg="));
    }

    fn private_fixture_dir() -> std::io::Result<tempfile::TempDir> {
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
    }

    fn write_tar_gz(path: &std::path::Path, entries: &[(&str, &[u8])]) {
        let encoder = flate2::write::GzEncoder::new(
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(path)
                .unwrap(),
            flate2::Compression::fast(),
        );
        let mut tar = tar::Builder::new(encoder);
        for (name, content) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, name, *content).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
    }

    #[test]
    fn pkginfo_parser_tolerates_partial_metadata_and_rejects_duplicate_keys() {
        assert_eq!(
            AurClient::parse_pkginfo_name_version("pkgname = example\npkgver = 1.0-1\n"),
            Some(("example".to_string(), "1.0-1".to_string()))
        );
        // Reject parser ambiguity rather than choosing an occurrence.
        assert_eq!(
            AurClient::parse_pkginfo_name_version(
                "pkgname = first\npkgname = second\npkgver = a\npkgver = b\n"
            ),
            None
        );
        // Missing either required key fails closed.
        assert_eq!(
            AurClient::parse_pkginfo_name_version("pkgname = example\n"),
            None
        );
        assert_eq!(
            AurClient::parse_pkginfo_name_version("pkgver = 1.0-1\n"),
            None
        );
        assert_eq!(
            AurClient::parse_pkginfo_name_version("desc = other stuff\n"),
            None
        );
        // Value trimming is part of the tolerated surface.
        assert_eq!(
            AurClient::parse_pkginfo_name_version("  pkgname =   spaced  \n pkgver =  2.0 \n"),
            Some(("spaced".to_string(), "2.0".to_string()))
        );
    }

    fn write_discovery_archive(directory: &Path, filename_name: &str, pkgname: &str) -> PathBuf {
        let path = directory.join(format!("{filename_name}-1-1-any.pkg.tar.zst"));
        let encoder = zstd::Encoder::new(File::create(&path).unwrap(), 0).unwrap();
        let mut archive = tar::Builder::new(encoder);
        let info = format!("pkgname = {pkgname}\npkgver = 1-1\narch = any\n");
        let mut header = tar::Header::new_gnu();
        header.set_size(info.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, ".PKGINFO", info.as_bytes())
            .unwrap();
        archive.into_inner().unwrap().finish().unwrap();
        path
    }

    #[tokio::test]
    async fn built_package_discovery_accepts_requested_debug_named_output() {
        let directory = tempfile::tempdir().unwrap();
        for name in ["docker-debug", "docker-debug-tools"] {
            let archive = write_discovery_archive(directory.path(), name, name);
            assert_eq!(
                AurClient::find_built_packages(
                    directory.path(),
                    directory.path(),
                    &[name.to_string()]
                )
                .await
                .unwrap(),
                vec![archive]
            );
        }
    }

    #[tokio::test]
    async fn built_package_discovery_accepts_requested_debug_named_split_outputs() {
        let directory = tempfile::tempdir().unwrap();
        let main = write_discovery_archive(directory.path(), "docker", "docker");
        let debug = write_discovery_archive(directory.path(), "docker-debug", "docker-debug");
        write_discovery_archive(directory.path(), "docker-debug-debug", "docker-debug-debug");
        assert_eq!(
            AurClient::find_built_packages(
                directory.path(),
                directory.path(),
                &["docker-debug".to_string(), "docker".to_string()],
            )
            .await
            .unwrap(),
            vec![debug, main]
        );
    }

    #[tokio::test]
    async fn built_package_discovery_does_not_add_unrequested_debug_outputs() {
        let directory = tempfile::tempdir().unwrap();
        write_discovery_archive(directory.path(), "docker-debug", "docker-debug");
        let requested = ["docker".to_string()];
        assert!(
            AurClient::find_built_packages(directory.path(), directory.path(), &requested)
                .await
                .is_err()
        );
        let main = write_discovery_archive(directory.path(), "docker", "docker");
        assert_eq!(
            AurClient::find_built_packages(directory.path(), directory.path(), &requested)
                .await
                .unwrap(),
            vec![main]
        );
    }

    #[test]
    fn built_package_discovery_accepts_epoch_and_prefers_newer_archive() {
        let directory = tempfile::tempdir().unwrap();
        let epoch = write_discovery_archive(directory.path(), "demo", "demo");
        File::open(&epoch)
            .unwrap()
            .set_modified(std::time::SystemTime::UNIX_EPOCH)
            .unwrap();
        assert_eq!(
            AurClient::find_package_in_dir(directory.path(), "demo"),
            Some(epoch)
        );

        let newer = write_discovery_archive(directory.path(), "demo-rebuild", "demo");
        assert_eq!(
            AurClient::find_package_in_dir(directory.path(), "demo"),
            Some(newer)
        );
    }

    #[test]
    fn built_package_discovery_rejects_mismatched_debug_named_identity() {
        let directory = tempfile::tempdir().unwrap();
        write_discovery_archive(directory.path(), "docker-debug", "unrelated");
        assert_eq!(
            AurClient::find_package_in_dir(directory.path(), "docker-debug"),
            None
        );
    }

    #[test]
    fn built_package_discovery_rejects_unreadable_archive_identity() {
        let directory = tempfile::tempdir().unwrap();
        let archive = directory.path().join("requested-1.0-1-x86_64.pkg.tar.zst");
        std::fs::write(&archive, b"not a package archive").unwrap();

        assert_eq!(
            AurClient::find_package_in_dir(directory.path(), "requested"),
            None
        );
    }

    #[test]
    fn archive_identity_reader_requires_a_readable_root_pkginfo() {
        let directory = tempfile::tempdir().unwrap();

        let with_pkginfo = directory.path().join("with.pkg.tar.gz");
        write_tar_gz(
            &with_pkginfo,
            &[(".PKGINFO", b"pkgname = example\npkgver = 1.0-1\n")],
        );
        assert_eq!(
            AurClient::pkg_name_and_version_from_archive(&with_pkginfo),
            Some(("example".to_string(), "1.0-1".to_string()))
        );

        // Corrupt gzip fails closed instead of yielding an identity.
        let corrupt = directory.path().join("corrupt.pkg.tar.gz");
        std::fs::write(&corrupt, b"not a gzip archive").unwrap();
        assert_eq!(AurClient::pkg_name_and_version_from_archive(&corrupt), None);

        // An archive without .PKGINFO cannot claim any identity.
        let empty = directory.path().join("empty.pkg.tar.gz");
        write_tar_gz(&empty, &[]);
        assert_eq!(AurClient::pkg_name_and_version_from_archive(&empty), None);

        // PKGINFO-like entries nested deeper than two components are ignored.
        let deep = directory.path().join("deep.pkg.tar.gz");
        write_tar_gz(
            &deep,
            &[("a/b/.PKGINFO", b"pkgname = deep\npkgver = 9.9\n")],
        );
        assert_eq!(AurClient::pkg_name_and_version_from_archive(&deep), None);

        // Metadata is untrusted and must not cause unbounded allocation.
        let oversized = directory.path().join("oversized.pkg.tar.gz");
        let mut pkginfo = b"pkgname = oversized\npkgver = 1.0-1\n".to_vec();
        pkginfo.resize((MAX_PKGINFO_BYTES + 1) as usize, b'x');
        write_tar_gz(&oversized, &[(".PKGINFO", &pkginfo)]);
        assert_eq!(
            AurClient::pkg_name_and_version_from_archive(&oversized),
            None
        );
    }

    #[test]
    fn xz_package_metadata_scan_enforces_decompressed_budget() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("oversized.pkg.tar.xz");
        let content = vec![b'x'; 1024];
        let mut tar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "payload", content.as_slice())
            .unwrap();
        let raw = tar.into_inner().unwrap();
        let mut compressed = Vec::new();
        lzma_rs::xz_compress(&mut raw.as_slice(), &mut compressed).unwrap();
        std::fs::write(&path, compressed).unwrap();

        let error = AurClient::package_archive_reader(&path, 128)
            .err()
            .expect("oversized XZ output must fail before it is retained in memory");
        assert!(
            error.to_string().contains("xz"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn sandbox_launcher_uses_bwrap_directly_and_detaches_the_tty() {
        let command = sandbox_command_with(Path::new("/home/builder"), "builder", |_| {
            Ok(PathBuf::from("/usr/bin/bwrap"))
        })
        .unwrap();
        let command = command.as_std();
        let args: Vec<_> = command.get_args().collect();

        assert!(Path::new(command.get_program()).is_absolute());
        assert_eq!(
            Path::new(command.get_program()).file_name().unwrap(),
            "bwrap"
        );
        assert!(args.contains(&"--unshare-net".as_ref()));
        assert!(!args.contains(&"--share-net".as_ref()));
        assert!(args.contains(&"--unshare-pid".as_ref()));
        assert!(args.contains(&"--unshare-ipc".as_ref()));
        assert!(args.contains(&"--unshare-uts".as_ref()));
        assert!(args.contains(&"--unshare-cgroup-try".as_ref()));
        assert!(args.windows(2).any(|pair| pair
            == [
                std::ffi::OsStr::new("--cap-drop"),
                std::ffi::OsStr::new("ALL")
            ]));
        assert!(args.contains(&"--new-session".as_ref()));
        assert!(args.contains(&"--die-with-parent".as_ref()));
        assert!(!args.contains(&"setsid".as_ref()));
    }

    #[cfg(target_os = "linux")]
    fn spawn_logged_sandbox_fixture(
        client: AurClient,
        mut command: Command,
        package: &'static str,
    ) -> tokio::task::JoinHandle<Result<std::process::ExitStatus>> {
        tokio::spawn(async move {
            client
                .run_logged_build_command(&mut command, package, BuildIsolation::ProcessGroup)
                .await
        })
    }

    #[cfg(target_os = "linux")]
    async fn logged_sandbox_fixture_readiness(
        listener: &tokio::net::TcpListener,
        runner: &mut tokio::task::JoinHandle<Result<std::process::ExitStatus>>,
        log_path: &Path,
    ) -> tokio::net::TcpStream {
        tokio::select! {
            result = tokio::time::timeout(Duration::from_secs(5), listener.accept()) => {
                result.expect("build child must signal readiness").expect("accept readiness").0
            }
            result = runner => {
                let log = std::fs::read_to_string(log_path).unwrap_or_default();
                panic!("sandbox exited before child readiness: {result:?}\nlog:\n{log}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires bubblewrap and permission to create PID namespaces"]
    async fn cancelling_logged_sandbox_build_terminates_descendants() {
        use futures::FutureExt as _;
        use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
        use tokio::io::{AsyncBufReadExt, unix::AsyncFd};

        let directory = tempfile::tempdir().expect("isolated build logs");
        let client = AurClient {
            build_dir: directory.path().to_path_buf(),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let log_path = client.build_log_path("fixture");
        let early_log = client.build_log_path("early-fixture");
        let spawn_early_exit = |package| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", "printf 'early-exit-fixture\\n'; exit 23"]);
            spawn_logged_sandbox_fixture(client.clone(), command, package)
        };
        let mut completed = spawn_early_exit("early-completion");
        let _abort_completed = scopeguard::guard(completed.abort_handle(), |handle| handle.abort());
        let status = tokio::time::timeout(Duration::from_secs(5), &mut completed)
            .await
            .expect("early-exit control must finish promptly")
            .expect("early-exit build task must not panic")
            .expect("early-exit build command must run");
        assert_eq!(status.code(), Some(23));

        let mut early_runner = spawn_early_exit("early-fixture");
        let _abort_early = scopeguard::guard(early_runner.abort_handle(), |handle| handle.abort());
        let failure = std::panic::AssertUnwindSafe(logged_sandbox_fixture_readiness(
            &listener,
            &mut early_runner,
            &early_log,
        ))
        .catch_unwind()
        .await
        .expect_err("a build that exits before readiness must fail the fixture");
        let diagnostic = failure
            .downcast_ref::<String>()
            .expect("readiness diagnostic");
        assert!(diagnostic.contains("sandbox exited before child readiness"));
        assert!(diagnostic.contains("early-exit-fixture"));
        assert!(early_runner.is_finished());

        let mut command = sandbox_command(directory.path(), "builder").unwrap();
        // This readiness fixture probes 127.0.0.1 on the host, so opt back into
        // host networking explicitly over sandbox_command's fail-closed default.
        command.arg("--share-net");
        // Keep the host /proc mount so the child can report its host PID after
        // PID isolation. Production mounts a fresh /proc instead. Do not bind
        // the whole host root: a read-only /dev makes `cmd &` fail opening
        // /dev/null, and Docker cgroup mounts break --ro-bind / /. A socket
        // provides readiness and bounds the child's lifetime if setup fails.
        command.args([
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/lib",
            "/lib",
            "--ro-bind",
            "/lib64",
            "/lib64",
            "--symlink",
            "/usr/bin",
            "/bin",
            "--ro-bind",
            "/proc",
            "/proc",
            "--dev",
            "/dev",
            "--",
            "/bin/bash",
            "-c",
        ]);
        command.arg(
            r#"/bin/bash -c '
                exec 3<>/dev/tcp/127.0.0.1/"$1" || exit 1
                read -r host_pid rest < /proc/self/stat
                printf "%s\n" "$host_pid" >&3
                read -r -t 30 finish <&3
            ' child "$1" & wait"#,
        );
        command.arg("build").arg(port).stdin(Stdio::null());
        let mut runner = spawn_logged_sandbox_fixture(client, command, "fixture");
        let _abort_runner = scopeguard::guard(runner.abort_handle(), |handle| handle.abort());
        let stream = logged_sandbox_fixture_readiness(&listener, &mut runner, &log_path).await;
        let mut readiness = tokio::io::BufReader::new(stream);
        let mut pid = String::new();
        tokio::time::timeout(Duration::from_secs(5), readiness.read_line(&mut pid))
            .await
            .unwrap()
            .unwrap();
        let pid =
            Pid::from_raw(pid.trim().parse().expect("child host PID")).expect("nonzero child PID");
        // SAFETY: AsyncFd owns the pidfd, which is never replaced or closed independently.
        #[expect(
            unsafe_code,
            reason = "Tokio requires an explicit ownership proof for AsyncFd registration"
        )]
        let exit =
            unsafe { AsyncFd::register(pidfd_open(pid, PidfdFlags::NONBLOCK).unwrap()).unwrap() };
        let _cleanup_child = scopeguard::guard(&exit, |exit| {
            // The failed regression must not leak its fixture. A pidfd
            // cannot accidentally signal an unrelated process after PID reuse.
            let _ = pidfd_send_signal(exit.get_ref(), Signal::KILL);
        });

        runner.abort();
        assert!(
            runner
                .await
                .expect_err("runner must be cancelled")
                .is_cancelled()
        );
        let _exited = tokio::time::timeout(Duration::from_secs(2), exit.readable())
            .await
            .expect("cancelling a sandbox build must terminate its compiler descendants")
            .expect("observe child exit");
    }

    #[test]
    fn sandbox_mounts_external_resolver_target() {
        let resolver = std::fs::canonicalize("/etc/resolv.conf").unwrap();
        if resolver.starts_with("/etc") {
            return;
        }

        let mut command = Command::new("bwrap");
        configure_sandbox_resolver(&mut command).unwrap();
        let args: Vec<_> = command.as_std().get_args().collect();

        assert!(args.contains(&resolver.as_os_str()));
        assert!(
            resolver
                .parent()
                .is_some_and(|parent| args.contains(&parent.as_os_str()))
        );
    }

    /// A host without a usable resolver (container, chroot, dangling
    /// /etc/resolv.conf symlink) must not fail every AUR build at sandbox
    /// setup; there is simply nothing to mount.
    #[test]
    fn sandbox_resolver_setup_skips_when_the_host_has_no_resolver() {
        let temp = tempfile::tempdir().unwrap();

        let missing = temp.path().join("resolv.conf");
        let mut command = Command::new("bwrap");
        configure_sandbox_resolver_at(&mut command, &missing).unwrap();
        assert_eq!(command.as_std().get_args().count(), 0);

        // Same for a dangling symlink (e.g. points into an unmounted /run).
        let dangling = temp.path().join("dangling");
        std::os::unix::fs::symlink(temp.path().join("unmounted/run/resolv.conf"), &dangling)
            .unwrap();
        let mut command = Command::new("bwrap");
        configure_sandbox_resolver_at(&mut command, &dangling).unwrap();
        assert_eq!(command.as_std().get_args().count(), 0);
    }

    /// Verify that bubblewrap's read-only root bind blocks writes outside
    /// the writable mounts our sandbox configures.
    ///
    /// This tests bwrap itself with representative args, NOT the production
    /// argument list built by `run_sandboxed_makepkg` (which cannot be run
    /// hermetically in a unit test). The production args are covered by the
    /// path-validation unit tests (`validate_path_inside`, `is_symlink`).
    #[tokio::test]
    async fn bwrap_readonly_root_blocks_arbitrary_writes() {
        // We can't call run_sandboxed_makepkg directly without a full build
        // environment, so exercise bwrap's ro-bind guarantee directly.

        let bwrap_path = which::which("bwrap");
        if bwrap_path.is_err() {
            println!("Skipping sandbox test: bubblewrap not installed");
            return;
        }

        // Create a dummy file to try to overwrite
        let temp_dir = tempfile::TempDir::new().unwrap();
        let sensitive_file = temp_dir.path().join("sensitive.txt");
        std::fs::write(&sensitive_file, "secret").unwrap();

        // Keep the fixture visible: a fresh /tmp would hide its parent and
        // make ENOENT look like a successful read-only-mount regression.
        // The writable control must execute the same shell and write first.
        for readonly in [false, true] {
            std::fs::write(&sensitive_file, "secret").unwrap();
            let output = Command::new("bwrap")
                .args([
                    if readonly { "--ro-bind" } else { "--bind" },
                    "/",
                    "/",
                    "--dev",
                    "/dev",
                    "--proc",
                    "/proc",
                    "--setenv",
                    "LC_ALL",
                    "C",
                    "--",
                    "/bin/sh",
                    "-eu",
                    "-c",
                    "cat -- \"$1\"; printf hacked > \"$1\"",
                    "readonly-fixture",
                ])
                .arg(&sensitive_file)
                .output()
                .await
                .unwrap();
            assert_eq!(output.stdout, b"secret", "fixture must be readable");
            let stderr = String::from_utf8_lossy(&output.stderr);
            if readonly {
                assert!(!output.status.success(), "read-only write succeeded");
                assert!(stderr.contains("Read-only file system"), "{stderr}");
                assert_eq!(std::fs::read(&sensitive_file).unwrap(), b"secret");
            } else {
                assert!(output.status.success(), "writable control failed: {stderr}");
                assert_eq!(std::fs::read(&sensitive_file).unwrap(), b"hacked");
            }
        }
    }

    #[tokio::test]
    async fn sandbox_fakeroot_skips_unmappable_real_chown() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        if which::which("bwrap").is_err() || which::which("fakeroot").is_err() {
            return;
        }

        let temp = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let source = temp.path().join("source");
        let destination = temp.path().join("destination");
        std::fs::create_dir_all(source.join("nested")).unwrap();
        std::fs::create_dir_all(&destination).unwrap();
        std::fs::write(source.join("nested/file"), "payload").unwrap();

        let host_uid = nix::unistd::geteuid().as_raw();
        let host_gid = nix::unistd::getegid().as_raw();
        // CI already permits container-root namespace setup. Mapping that
        // creator to a nonzero sandbox UID keeps namespace root unmapped,
        // without requiring the host to permit unprivileged userns setup.
        // Drop all payload capabilities and prove real chown still fails.
        // This models the confined payload, not the host policy governing
        // whether an unprivileged caller may launch bubblewrap itself.
        let (uid, gid) = if host_uid == 0 {
            let account = nix::unistd::User::from_name("nobody")
                .unwrap()
                .expect("root fakeroot regression requires a nobody account");
            (account.uid.as_raw(), account.gid.as_raw())
        } else {
            (host_uid, host_gid)
        };
        assert_ne!(uid, 0, "fakeroot payload must have a nonzero namespace UID");
        let mut command = Command::new("bwrap");
        command
            .arg("--unshare-user")
            .arg("--uid")
            .arg(uid.to_string())
            .arg("--gid")
            .arg(gid.to_string())
            .args(["--cap-drop", "ALL"]);
        command.args([
            "--clearenv",
            "--ro-bind",
            "/",
            "/",
            "--tmpfs",
            "/tmp",
            "--bind",
        ]);
        command.arg(temp.path()).arg(temp.path());
        command.args(["--chdir"]);
        command.arg(temp.path());
        command.args([
            "--setenv",
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/bin",
            "--setenv",
            SANDBOX_FAKEROOT_ENV.0,
            SANDBOX_FAKEROOT_ENV.1,
            "--",
            "sh",
            "-eu",
            "-c",
            concat!(
                "test \"$(id -u)\" != 0; ",
                "test \"$(id -g)\" != 0; ",
                "grep -Eq \"^CapEff:[[:space:]]+0+$\" /proc/self/status; ",
                "grep -Eq \"^CapPrm:[[:space:]]+0+$\" /proc/self/status; ",
                "cat /proc/self/uid_map; ",
                "awk -v uid=\"$(id -u)\" ",
                "'NR == 1 { if ($1 != uid || $3 != 1) exit 1 } ",
                "END { if (NR != 1) exit 1 }' /proc/self/uid_map; ",
                "test \"$(cat source/nested/file)\" = payload; ",
                "printf control > destination/control; ",
                "owner=$(stat -c '%u:%g' source/nested/file); ",
                "if chown 0:0 source/nested/file; then ",
                "echo 'real chown unexpectedly succeeded' >&2; exit 1; fi; ",
                "test \"$(stat -c '%u:%g' source/nested/file)\" = \"$owner\"; ",
                "fakeroot sh -eu -c '",
                "chown -R 0:0 source; ",
                "test \"$(stat -c '%u:%g' source/nested/file)\" = 0:0; ",
                "cp -a source/. destination/copied; ",
                "test \"$(stat -c '%u:%g' destination/copied/nested/file)\" = 0:0'",
            ),
        ]);

        let status = command.status().await.unwrap();
        assert!(status.success());
        assert_eq!(
            std::fs::read(source.join("nested/file")).unwrap(),
            b"payload"
        );
        assert_eq!(
            std::fs::read(destination.join("control")).unwrap(),
            b"control"
        );
        for path in [
            source.join("nested/file"),
            destination.join("copied/nested/file"),
        ] {
            let metadata = std::fs::metadata(path).unwrap();
            assert_eq!((metadata.uid(), metadata.gid()), (host_uid, host_gid));
        }
        assert_eq!(
            std::fs::read_to_string(destination.join("copied/nested/file")).unwrap(),
            "payload"
        );
    }

    #[test]
    fn pkgbuild_review_is_bounded_and_terminal_safe() {
        let rendered = pkgbuild_review_text(b"pkgname=safe\n\x1b]52;c;secret\x07\n")
            .expect("small PKGBUILD must render");
        assert_eq!(rendered, "pkgname=safe\n\\u{1b}]52;c;secret\\u{7}\n");
        assert!(!rendered.contains('\x1b') && !rendered.contains('\x07'));

        let bidi = pkgbuild_review_text(b"pkgname=safe\n\xe2\x80\xaao\xe2\x81\xa7i\n")
            .expect("PKGBUILD with bidi characters must render");
        assert_eq!(bidi, "pkgname=safe\n\\u{202a}o\\u{2067}i\n");
        assert!(!bidi.contains('\u{202a}') && !bidi.contains('\u{2067}'));

        let oversized = vec![b'x'; MAX_PKGBUILD_REVIEW_BYTES + 1];
        let error = pkgbuild_review_text(&oversized)
            .expect_err("oversized PKGBUILD must fail before terminal rendering");
        assert!(error.to_string().contains("review limit"));
    }

    #[test]
    fn reviewed_source_rejects_symlinks_to_the_checkout_root_and_missing_entries() {
        let directory = tempfile::tempdir().expect("test directory");
        let root = directory.path();
        let link = root.join("link");
        let root_error = contained_aur_symlink_target(root, &link, Path::new("."))
            .expect_err("the checkout root is not a reviewed source entry");
        assert!(root_error.to_string().contains("escapes the checkout"));
        std::os::unix::fs::symlink("missing", &link).expect("dangling test symlink");
        let missing = contained_aur_symlink_target(root, &link, Path::new("missing"))
            .expect_err("a symlink needs an existing reviewed entry");
        assert!(
            missing
                .to_string()
                .contains("must resolve to a reviewed checkout entry")
        );
    }

    #[test]
    fn reviewed_source_rejects_symlink_chain_escaping_checkout() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().join("source");
        std::fs::create_dir_all(root.join("a"))?;
        std::fs::create_dir(root.join("c"))?;
        std::fs::write(root.join("PKGBUILD"), "pkgname=fixture\n")?;
        std::fs::write(root.join(".SRCINFO"), "pkgbase = fixture\n")?;
        std::fs::write(directory.path().join("outside"), "unreviewed")?;
        std::os::unix::fs::symlink("../c", root.join("a/b"))?;
        std::os::unix::fs::symlink("a/b/../../outside", root.join("escape"))?;
        assert_eq!(std::fs::read(root.join("escape"))?, b"unreviewed");
        assert!(ReviewedSource::capture(&root).is_err());
        Ok(())
    }

    #[test]
    fn pkgbuild_review_panel_escapes_repository_filenames() {
        let filename = Path::new("patch\x1b[2J\r\u{202e}.diff");
        let files = [AurReviewFiles {
            relative: filename,
            bytes: 1,
            digest: "abc".to_string(),
        }];
        for verbose in [false, true] {
            let panel = pkgbuild_review_panel(
                "fixture",
                "abc",
                "pkgname=fixture\n",
                Path::new("PKGBUILD"),
                &files,
                &[],
                verbose,
            );
            assert!(!panel.contains("\x1b[2J"));
            assert!(!panel.contains('\r'));
            assert!(!panel.contains('\u{202e}'));
            assert!(panel.contains("patch\\u{1b}[2J\\r\\u{202e}.diff"));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires bubblewrap and permission to create namespaces"]
    async fn sandbox_launcher_isolates_host_ipc_namespace() -> Result<()> {
        let host_namespace = std::fs::read_link("/proc/self/ns/ipc")?;
        let mut command = sandbox_command_with(Path::new("/tmp"), "builder", |_| {
            Ok(PathBuf::from("/usr/bin/bwrap"))
        })?;
        let output = command
            .args([
                "--unshare-user",
                "--ro-bind",
                "/",
                "/",
                // The read-only existing procfs can identify this process without a nested mount.
                "--ro-bind",
                "/proc",
                "/proc",
                "--",
                "/usr/bin/readlink",
                "/proc/self/ns/ipc",
            ])
            .output()
            .await?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        let namespace = String::from_utf8(output.stdout)?;
        let namespace = namespace.trim();
        assert!(namespace.starts_with("ipc:[") && namespace.ends_with(']'));
        assert_ne!(namespace, host_namespace.to_string_lossy());
        Ok(())
    }

    #[test]
    fn pkgbuild_review_panel_is_inline_and_package_specific() {
        let review = "pkgname=google-chrome\npkgver=140.0\n";
        let digest = pkgbuild_digest(review.as_bytes());
        let panel = pkgbuild_review_panel(
            "google-chrome",
            &digest,
            review,
            std::path::Path::new("/tmp/PKGBUILD"),
            &[],
            &[],
            false,
        );

        assert!(panel.contains("AUR"));
        assert!(panel.contains("google-chrome"));
        assert!(!panel.contains("Review google-chrome"));
        assert!(panel.to_lowercase().contains("sha-256"));
        assert!(panel.contains(&digest));
        assert!(panel.contains("pkgname=google-chrome"));
        assert!(!panel.contains(&"─".repeat(72)));
        assert_eq!(
            pkgbuild_review_prompt("google-chrome"),
            "Build google-chrome from this PKGBUILD?"
        );
    }

    #[test]
    fn source_filename_review_escapes_controls_without_hiding_identity() {
        let raw = "patch\n\r\u{1b}[2J\u{202e}\u{200b}\u{2028}\\n.diff";
        let file = AurReviewFiles {
            relative: Path::new(raw),
            bytes: 12,
            digest: "a".repeat(64),
        };
        for verbose in [false, true] {
            let panel = pkgbuild_review_panel(
                "demo",
                &"b".repeat(64),
                "pkgname=demo",
                Path::new("/tmp/PKGBUILD"),
                std::slice::from_ref(&file),
                &[],
                verbose,
            );
            assert!(!panel.contains(raw));
            assert!(!panel.contains('\r'));
            for control in ['\u{202e}', '\u{200b}', '\u{2028}'] {
                assert!(!panel.contains(control));
            }
            assert!(panel.contains("patch\\n\\r\\u{1b}[2J\\u{202e}\\u{200b}\\u{2028}\\\\n.diff"));
        }
    }

    #[test]
    fn source_filename_review_errors_escape_hook_and_symlink_names() -> Result<()> {
        let hook = "hook\u{1b}[2J\u{202e}.install";
        let source = ReviewedSource {
            files: std::collections::BTreeMap::from([(
                PathBuf::from(".SRCINFO"),
                format!("install = {hook}\n").into_bytes(),
            )]),
            modes: std::collections::BTreeMap::new(),
            symlinks: std::collections::BTreeSet::new(),
            digest: "a".repeat(64),
            parsed_srcinfo: OnceLock::new(),
        };
        let error = declared_install_hook_previews(&source)
            .unwrap_err()
            .to_string();
        assert!(!error.contains('\u{1b}'));
        assert!(!error.contains('\u{202e}'));
        assert!(error.contains("hook\\u{1b}[2J\\u{202e}.install"));
        let root = tempfile::tempdir()?;
        let error = contained_aur_symlink_target(
            root.path(),
            &root.path().join("file\n\u{1b}[2J"),
            Path::new("/outside\r\u{202e}"),
        )
        .unwrap_err()
        .to_string();
        assert!(!error.contains(['\n', '\r', '\u{1b}', '\u{202e}']));
        assert!(error.contains("file\\n\\u{1b}[2J"));
        Ok(())
    }

    #[test]
    fn pkgbuild_review_panel_truncates_long_pkgbuilds() {
        let review = (0..100)
            .map(|i| format!("line{i}=value"))
            .collect::<Vec<_>>()
            .join("\n");
        let digest = pkgbuild_digest(review.as_bytes());
        let path = std::path::Path::new("/cache/aur/chatgpt-desktop/PKGBUILD");
        let panel =
            pkgbuild_review_panel("chatgpt-desktop", &digest, &review, path, &[], &[], false);

        assert!(panel.contains("line0=value"));
        assert!(panel.contains("line7=value"));
        assert!(!panel.contains("line8=value"));
        assert!(panel.contains("8 of 100 lines"));
        assert!(panel.contains("/cache/aur/chatgpt-desktop/PKGBUILD"));
        assert!(panel.contains(&digest));
        assert!(panel.contains("omg -v dumps the full PKGBUILD"));
    }

    #[test]
    fn pkgbuild_review_panel_verbose_prints_the_full_file() {
        let review = (0..20)
            .map(|i| format!("line{i}=value"))
            .collect::<Vec<_>>()
            .join("\n");
        let digest = pkgbuild_digest(review.as_bytes());
        let srcinfo = AurReviewFiles {
            relative: Path::new(".SRCINFO"),
            bytes: 12,
            digest: pkgbuild_digest(b"srcinfo"),
        };
        let panel = pkgbuild_review_panel(
            "demo",
            &digest,
            &review,
            Path::new("/tmp/PKGBUILD"),
            &[srcinfo],
            &[],
            true,
        );

        assert!(panel.contains("line19=value"));
        assert!(panel.contains(".SRCINFO"));
        assert!(!panel.contains("omg -v dumps the full PKGBUILD"));
    }

    #[test]
    fn pkgbuild_review_panel_does_not_dump_srcinfo_by_default() {
        let review = "pkgname=demo\nsource=(\"https://example.test/a.tar.gz\")\n";
        let digest = pkgbuild_digest(review.as_bytes());
        let srcinfo_body = "pkgbase = demo\npkgname = demo\n";
        let srcinfo = AurReviewFiles {
            relative: Path::new(".SRCINFO"),
            bytes: srcinfo_body.len(),
            digest: pkgbuild_digest(srcinfo_body.as_bytes()),
        };
        let panel = pkgbuild_review_panel(
            "demo",
            &digest,
            review,
            Path::new("/tmp/PKGBUILD"),
            &[srcinfo],
            &[],
            false,
        );

        assert!(panel.contains(".SRCINFO"));
        assert!(!panel.contains("pkgbase = demo"));
        assert!(panel.contains("source="));
    }

    #[test]
    #[serial_test::serial]
    fn pkgbuild_review_card_plain_layout() {
        temp_env::with_var("NO_COLOR", Some("1"), || {
            let review = concat!(
                "# Maintainer: Alice\n",
                "pkgname=ai-usagebar-bin\n",
                "pkgver=0.1.7\n",
                "pkgrel=1\n",
                "url=\"https://example.test/x\"\n",
                "depends=('gtk3')\n",
                "source=(\"https://example.test/x.tar.gz\")\n",
                "sha256sums=('deadbeef')\n",
            );
            let digest = pkgbuild_digest(review.as_bytes());
            let panel = pkgbuild_review_panel(
                "ai-usagebar-bin",
                &digest,
                review,
                Path::new("/tmp/cache/ai-usagebar-bin/PKGBUILD"),
                &[],
                &[],
                false,
            );
            assert!(panel.contains("  |  AUR  ai-usagebar-bin"));
            assert!(panel.contains("package"));
            assert!(panel.contains("ai-usagebar-bin"));
            assert!(panel.contains("Alice"));
            assert!(panel.contains("source="));
            assert!(panel.contains("sha256sums="));
            assert!(panel.contains(&digest));
            assert!(!panel.contains(&"─".repeat(72)));
        });
    }

    #[test]
    fn pkgbuild_review_panel_shows_declared_install_hooks() {
        let review = "pkgname=demo\npkgver=1.0\n";
        let digest = pkgbuild_digest(review.as_bytes());
        let hook = "post_install() {\n  systemctl daemon-reload\n}\n";
        let hooks = vec![("demo.install".to_owned(), hook.to_owned())];
        let panel = pkgbuild_review_panel(
            "demo",
            &digest,
            review,
            Path::new("/tmp/PKGBUILD"),
            &[],
            &hooks,
            false,
        );
        assert!(panel.contains("demo.install"));
        assert!(panel.contains("systemctl daemon-reload"));

        let plain = pkgbuild_review_panel(
            "demo",
            &digest,
            review,
            Path::new("/tmp/PKGBUILD"),
            &[],
            &[],
            false,
        );
        assert!(!plain.contains("hook"));
    }

    #[test]
    fn declared_install_hook_previews_render_every_declared_script() {
        let mut files = std::collections::BTreeMap::new();
        files.insert(
            Path::new(".SRCINFO").to_owned(),
            b"pkgbase = demo\npkgname = demo\ninstall = demo.install\n".to_vec(),
        );
        files.insert(
            Path::new("demo.install").to_owned(),
            b"post_install() {\n  echo ok\n}\n\x1b]52;c;secret\x07\n".to_vec(),
        );
        let source = ReviewedSource {
            files,
            modes: std::collections::BTreeMap::new(),
            symlinks: std::collections::BTreeSet::new(),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        let hooks = declared_install_hook_previews(&source).unwrap();
        assert_eq!(hooks.len(), 1);
        assert_eq!(hooks[0].0, "demo.install");
        assert!(hooks[0].1.contains("echo ok"));
        assert!(!hooks[0].1.contains('\u{1b}'));
    }

    #[tokio::test]
    async fn parallel_pkgbuild_reviews_share_a_single_gate() {
        let first_review = REVIEW_LOCK.lock().await;
        let mut queued_review = tokio::spawn(async { REVIEW_LOCK.lock().await });
        tokio::task::yield_now().await;

        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut queued_review)
                .await
                .is_err(),
            "a second PKGBUILD review entered while the first still owned the terminal"
        );

        drop(first_review);
        let _queued_guard = tokio::time::timeout(Duration::from_secs(1), queued_review)
            .await
            .expect("queued review should enter after the first completes")
            .expect("queued review task should complete");
    }

    #[tokio::test]
    async fn build_environment_drops_inherited_secrets() {
        let home = tempfile::tempdir().expect("temporary build home");
        let mut command = Command::new("/usr/bin/env");
        command.env("OMG_TEST_SECRET", "must-not-leak");
        configure_build_environment(&mut command, home.path(), "builder");

        let output = command.output().await.expect("run env probe");
        assert!(output.status.success());
        let environment = String::from_utf8(output.stdout).expect("environment must be UTF-8");
        assert!(environment.contains(&format!("HOME={}", home.path().display())));
        assert!(environment.contains("USER=builder"));
        assert!(environment.contains("PATH=/usr/local/sbin:/usr/local/bin:/usr/bin"));
        assert!(
            !environment.contains("OMG_TEST_SECRET"),
            "untrusted builds must not inherit caller credentials: {environment}"
        );
    }

    #[tokio::test]
    async fn quiet_build_output_is_fully_written_to_the_log() {
        let temp = tempfile::tempdir().expect("temporary log directory");
        let log_path = temp.path().join("build.log");
        let log = tokio::fs::File::create(&log_path)
            .await
            .expect("create build log");
        let log = Arc::new(tokio::sync::Mutex::new(BuildLog {
            file: log,
            bytes: 0,
            limit: MAX_AUR_BUILD_LOG_BYTES,
        }));
        let (mut writer, reader) = tokio::io::duplex(128);

        writer
            .write_all(b"compiler output\n")
            .await
            .expect("write fake compiler output");
        writer.shutdown().await.expect("close fake compiler output");

        Box::pin(drain_build_output(
            reader,
            Arc::clone(&log),
            BuildOutputStream::Stdout,
            false,
        ))
        .await
        .expect("drain output");
        log.lock()
            .await
            .file
            .flush()
            .await
            .expect("flush build log");

        assert_eq!(
            tokio::fs::read_to_string(log_path)
                .await
                .expect("read build log"),
            "compiler output\n"
        );
    }

    #[tokio::test]
    async fn build_runner_stops_unbounded_output_and_duration() {
        let directory = tempfile::tempdir().expect("isolated build logs");
        let client = AurClient {
            build_dir: directory.path().to_path_buf(),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        let mut noisy = Command::new("sh");
        noisy.args(["-c", "head -c 4096 /dev/zero"]);
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            client.run_logged_build_command_with_limits(
                &mut noisy,
                "noisy",
                64,
                Duration::from_secs(1),
                BuildIsolation::ProcessGroup,
            ),
        )
        .await
        .expect("noisy build must stop promptly")
        .expect_err("oversized output must fail");
        assert!(format!("{error:#}").contains("log exceeded its byte limit"));
        assert!(
            std::fs::metadata(client.build_log_path("noisy"))
                .expect("bounded log")
                .len()
                <= 64
        );

        let mut stalled = Command::new("sh");
        stalled.args(["-c", "sleep 10"]);
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            client.run_logged_build_command_with_limits(
                &mut stalled,
                "stalled",
                64,
                Duration::from_millis(50),
                BuildIsolation::ProcessGroup,
            ),
        )
        .await
        .expect("stalled build must stop promptly")
        .expect_err("stalled build must fail");
        assert!(format!("{error:#}").contains("duration limit"));
    }

    // These probes use the production native launcher and logged runner. Only
    // makepkg is replaced, with a disposable shell that starts a real child.
    async fn native_build_cleanup_probe(mode: &'static str) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        // Subreaper state is process-wide. Run one probe in a fresh test process
        // so adoption cannot steal children from concurrently running tests.
        const PROBE_MODE: &str = "OMG_NATIVE_BUILD_PROBE_MODE";
        if std::env::var(PROBE_MODE).as_deref() != Ok(mode) {
            let test_name = match mode {
                "timeout" => "native_build_timeout_terminates_descendants",
                "capture" => "native_build_capture_failure_terminates_descendants",
                "cancel" => "native_build_cancellation_terminates_descendants",
                "cancel-delayed" => {
                    "native_build_delayed_startup_cancellation_terminates_descendants"
                }
                "startup-failure" => "native_build_startup_failure_reports_exit_status",
                "status" => "native_build_preserves_exit_status",
                _ => anyhow::bail!("unknown native probe mode: {mode}"),
            };
            let status = Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    &format!("package_managers::aur::client::tests::{test_name}"),
                    "--nocapture",
                ])
                .env(PROBE_MODE, mode)
                .kill_on_drop(true)
                .status()
                .await?;
            anyhow::ensure!(
                status.success(),
                "isolated native {mode} probe failed: {status}"
            );
            return Ok(());
        }
        // The exact probe child must observe the context being tested. A
        // namespace wrapper's identity alone does not establish this child's
        // inherited process group after the isolation subprocess is launched.
        const EXPECT_PARENT_GROUP: &str = "OMG_NATIVE_BUILD_EXPECT_PARENT_PGRP";
        let probe_pid = std::process::id();
        let probe_uid = nix::unistd::getuid().as_raw();
        let probe_group = nix::unistd::getpgrp().as_raw();
        println!(
            "[native-build-probe-context] mode={mode} pid={probe_pid} uid={probe_uid} pgrp={probe_group}"
        );
        if let Some(expected) = std::env::var_os(EXPECT_PARENT_GROUP) {
            match expected.to_str() {
                Some("zero") => anyhow::ensure!(
                    probe_group == 0,
                    "native {mode} probe expected inherited group zero; actual PID {probe_pid}, PGID {probe_group}"
                ),
                Some("nonzero") => anyhow::ensure!(
                    probe_group > 0,
                    "native {mode} probe expected a visible inherited group; actual PID {probe_pid}, PGID {probe_group}"
                ),
                _ => anyhow::bail!(
                    "{EXPECT_PARENT_GROUP} must be 'zero' or 'nonzero' when configured"
                ),
            }
        }
        nix::sys::prctl::set_child_subreaper(true)?;
        let directory = tempfile::tempdir()?;
        let fixture = directory.path().join("makepkg");
        std::fs::write(
            &fixture,
            "#!/bin/sh\ncase \"$1\" in status|startup-failure) exit 23;; cancel-delayed) sleep 3;; esac\nsleep 30 &\nchild=$!\ncat /proc/$$/stat > session\ncat /proc/$$/status > status\ncat /proc/$child/stat > descendant\nprintf '%s %s\\n' $$ $child > identities.tmp\nmv identities.tmp identities\nif [ \"$1\" = capture ]; then head -c 4096 /dev/zero; fi\nwait\n",
        )?;
        std::fs::set_permissions(&fixture, std::fs::Permissions::from_mode(0o700))?;
        let path = directory.path().to_path_buf();
        let task_path = path.clone();
        let mut worker = tokio::spawn(async move {
            let client = AurClient {
                build_dir: task_path.clone(),
                settings: Settings::default(),
                package_base_locks: Arc::new(dashmap::DashMap::new()),
                attended: None,
            };
            let mut command = native_build_command()?;
            command
                .env("PATH", format!("{}:/usr/bin", task_path.display()))
                .current_dir(&task_path)
                .arg(mode);
            client
                .run_logged_build_command_with_limits(
                    &mut command,
                    "native-probe",
                    64,
                    if mode == "timeout" {
                        Duration::from_millis(300)
                    } else if mode.starts_with("cancel") {
                        Duration::from_secs(30)
                    } else {
                        Duration::from_secs(3)
                    },
                    BuildIsolation::NativeSession,
                )
                .await
        });
        if mode == "status" {
            assert_eq!(worker.await??.code(), Some(23));
            return Ok(());
        }
        // Cancellation starts after the fixture publishes its complete identity,
        // not after an assumed two-second launcher startup. Its build deadline
        // stays separate from the unchanged two-second kill/reap deadline below.
        let startup_budget = if mode.starts_with("cancel") {
            Duration::from_secs(10)
        } else {
            Duration::from_secs(2)
        };
        let ready = tokio::time::timeout(startup_budget, async {
            while !path.join("identities").exists() {
                if mode.starts_with("cancel") || mode == "startup-failure" {
                    tokio::select! {
                        result = &mut worker => {
                            let status = result.context("native probe worker failed before readiness")?
                                .context("native build failed before fixture readiness")?;
                            anyhow::bail!("native build exited before fixture readiness: {status}");
                        }
                        () = tokio::time::sleep(Duration::from_millis(10)) => {}
                    }
                } else {
                    // Capture/timeout intentionally finish before this loop
                    // observes readiness. Preserve their result for the oracle.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("native build fixture did not become ready")
        .and_then(std::convert::identity);
        if ready.is_err() && !worker.is_finished() {
            worker.abort();
            assert!(
                (&mut worker)
                    .await
                    .expect_err("startup worker aborted")
                    .is_cancelled()
            );
        }
        if mode == "startup-failure" {
            let error = ready.expect_err("early fixture exit must fail readiness");
            assert!(format!("{error:#}").contains("exit status: 23"));
            return Ok(());
        }
        ready?;
        let identities = std::fs::read_to_string(path.join("identities"))?;
        let pids = identities
            .split_whitespace()
            .map(str::parse::<u32>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert_eq!(pids.len(), 2);
        let leader_stat = std::fs::read_to_string(path.join("session"))?;
        let descendant_stat = std::fs::read_to_string(path.join("descendant"))?;
        let descendant_fields: Vec<_> = descendant_stat.split_whitespace().collect();
        assert_ne!(
            descendant_fields[2], "Z",
            "fixture descendant started alive"
        );
        assert_eq!(descendant_fields[3], pids[0].to_string());
        assert_eq!(descendant_fields[4], pids[0].to_string());
        if mode.starts_with("cancel") {
            worker.abort();
            assert!(worker.await.expect_err("worker aborted").is_cancelled());
        } else {
            let error = worker.await?.expect_err("bounded native build must fail");
            assert!(format!("{error:#}").contains(if mode == "timeout" {
                "duration limit"
            } else {
                "log exceeded its byte limit"
            }));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let running: Vec<_> = pids
            .iter()
            .copied()
            .filter(|pid| {
                std::fs::read_to_string(format!("/proc/{pid}/stat"))
                    .is_ok_and(|stat| stat.split_whitespace().nth(2) != Some("Z"))
            })
            .collect();
        // Clean up the known disposable session even when the regression fails.
        terminate_build_group(pids[0])?;
        // The runner owns makepkg. Its shell can reap sleep before dying;
        // otherwise this isolated subreaper adopts and reaps that exact PID.
        // ECHILD alone is insufficient: the PID must also be absent from proc.
        let descendant = nix::unistd::Pid::from_raw(i32::try_from(pids[1])?);
        checked_reap_native_probe_child(descendant, Duration::from_secs(2)).await?;
        assert!(
            running.is_empty(),
            "native {mode} left running PIDs {running:?}; initial identity {leader_stat:?}"
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while pids
                .iter()
                .any(|pid| Path::new(&format!("/proc/{pid}")).exists())
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("native build processes must be reaped, including adopted descendants")?;
        let fields: Vec<_> = leader_stat.split_whitespace().collect();
        assert_eq!(
            fields[3],
            std::process::id().to_string(),
            "no forked launcher intermediary"
        );
        assert_eq!(
            fields[4],
            pids[0].to_string(),
            "build owns its process group"
        );
        assert_eq!(fields[5], pids[0].to_string(), "build owns its session");
        assert_eq!(fields[6], "0", "build has no controlling TTY");
        assert!(std::fs::read_to_string(path.join("status"))?.contains("NoNewPrivs:\t1"));
        Ok(())
    }

    async fn checked_reap_native_probe_child(
        pid: nix::unistd::Pid,
        budget: Duration,
    ) -> Result<Option<nix::sys::wait::WaitStatus>> {
        let reaped = reap_native_probe_child(pid, budget).await?;
        if let Some(status) = reaped {
            assert_eq!(
                status,
                nix::sys::wait::WaitStatus::Signaled(pid, nix::sys::signal::Signal::SIGKILL, false),
                "adopted descendant must have been terminated"
            );
        }
        Ok(reaped)
    }

    async fn reap_native_probe_child(
        pid: nix::unistd::Pid,
        budget: Duration,
    ) -> Result<Option<nix::sys::wait::WaitStatus>> {
        tokio::time::timeout(budget, async {
            loop {
                match nix::sys::wait::waitpid(pid, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
                    Err(nix::errno::Errno::ECHILD) => {
                        match std::fs::symlink_metadata(format!("/proc/{pid}")) {
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                return Ok(None);
                            }
                            Err(error) => return Err(anyhow::Error::from(error)),
                            Ok(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                        }
                    }
                    Ok(nix::sys::wait::WaitStatus::StillAlive) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    result => return result.map(Some).map_err(anyhow::Error::from),
                }
            }
        })
        .await
        .context("native fixture descendant remains present or unreaped")?
    }

    #[tokio::test]
    async fn native_probe_reaps_a_killed_owned_child() -> Result<()> {
        // A std child has no Tokio reaper competing for its wait status.
        let child = std::process::Command::new("/usr/bin/sleep")
            .arg("30")
            .spawn()?;
        let mut child = scopeguard::guard(child, |mut child| {
            let _ = child.kill();
            let _ = child.wait();
        });
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id())?);
        child.kill()?;
        let status = checked_reap_native_probe_child(pid, Duration::from_secs(2)).await?;
        assert_eq!(
            status,
            Some(nix::sys::wait::WaitStatus::Signaled(
                pid,
                nix::sys::signal::Signal::SIGKILL,
                false
            ))
        );
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        Ok(())
    }

    #[tokio::test]
    async fn native_probe_accepts_an_already_reaped_child() -> Result<()> {
        let mut child = Command::new("/usr/bin/sleep").arg("30").spawn()?;
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id().context("child PID")?)?);
        child.kill().await?;
        assert!(
            checked_reap_native_probe_child(pid, Duration::from_millis(100))
                .await?
                .is_none()
        );
        Ok(())
    }

    #[tokio::test]
    async fn native_probe_rejects_a_live_owned_child() -> Result<()> {
        let child = std::process::Command::new("/usr/bin/sleep")
            .arg("30")
            .spawn()?;
        let mut child = scopeguard::guard(child, |mut child| {
            let _ = child.kill();
            let _ = child.wait();
        });
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id())?);
        let error = reap_native_probe_child(pid, Duration::from_millis(100))
            .await
            .expect_err("a live owned child must not be certified as reaped");
        assert!(format!("{error:#}").contains("remains present or unreaped"));
        assert!(child.try_wait()?.is_none(), "the child must still be alive");
        Ok(())
    }

    #[tokio::test]
    async fn native_probe_rejects_echild_while_pid_still_exists() {
        let error = reap_native_probe_child(nix::unistd::getpid(), Duration::from_millis(100))
            .await
            .expect_err("ECHILD must never certify a present process as reaped");
        assert!(format!("{error:#}").contains("remains present or unreaped"));
    }

    #[tokio::test]
    async fn native_build_timeout_terminates_descendants() -> Result<()> {
        native_build_cleanup_probe("timeout").await
    }

    #[tokio::test]
    async fn native_build_capture_failure_terminates_descendants() -> Result<()> {
        native_build_cleanup_probe("capture").await
    }

    #[tokio::test]
    async fn native_build_cancellation_terminates_descendants() -> Result<()> {
        native_build_cleanup_probe("cancel").await
    }

    #[tokio::test]
    async fn native_build_delayed_startup_cancellation_terminates_descendants() -> Result<()> {
        native_build_cleanup_probe("cancel-delayed").await
    }

    #[tokio::test]
    async fn native_build_startup_failure_reports_exit_status() -> Result<()> {
        native_build_cleanup_probe("startup-failure").await
    }

    #[tokio::test]
    async fn native_build_preserves_exit_status() -> Result<()> {
        native_build_cleanup_probe("status").await
    }

    #[test]
    fn no_makepkg_invocation_can_install_dependencies() {
        let client = AurClient::new().expect("test settings must load");
        for args in [client.makepkg_args(), client.makepkg_args_sandbox()] {
            assert!(
                !args.iter().any(|arg| matches!(*arg, "-s" | "--syncdeps")),
                "sourcing a PKGBUILD must never run with dependency-install privileges"
            );
        }
    }

    #[tokio::test]
    async fn dependency_plan_refuses_missing_srcinfo() {
        let directory = tempfile::tempdir().expect("temporary build directory");
        let client = AurClient {
            build_dir: directory.path().to_path_buf(),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        let source = ReviewedSource {
            files: std::collections::BTreeMap::new(),
            modes: std::collections::BTreeMap::new(),
            symlinks: std::collections::BTreeSet::new(),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        let error = client
            .aur_dependency_plan(&source, "example", &["example".to_string()])
            .await
            .expect_err("missing .SRCINFO must fail before PKGBUILD execution");
        assert!(error.to_string().contains("has no regular .SRCINFO"));
    }

    #[test]
    fn reviewed_source_optional_metadata_preserves_absence_and_parse_errors() -> Result<()> {
        let mut source = ReviewedSource {
            files: std::collections::BTreeMap::new(),
            modes: std::collections::BTreeMap::new(),
            symlinks: std::collections::BTreeSet::new(),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        assert!(source.optional_srcinfo()?.is_none());
        source.files.insert(
            PathBuf::from(".SRCINFO"),
            b"\tnonsense-key with no value structure\n".to_vec(),
        );
        assert!(
            format!(
                "{:#}",
                source.optional_srcinfo().expect_err("malformed metadata")
            )
            .contains("Failed to parse .SRCINFO")
        );
        Ok(())
    }

    #[test]
    fn reviewed_dependency_consumers_use_captured_metadata_after_checkout_changes() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::reviewed_dependency_consumers_use_captured_metadata_after_checkout_changes";
        if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST)
        {
            return Ok(());
        }
        let fixture = S72Fixture::new(&[])?;
        std::fs::create_dir_all(fixture.db.join("local"))?;
        std::fs::write(fixture.db.join("local/ALPM_DB_VERSION"), "9\n")?;
        std::fs::write(fixture.directory.path().join("PKGBUILD"), "pkgname=demo\n")?;
        let path = fixture.directory.path().join(".SRCINFO");
        std::fs::write(
            &path,
            "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = demo\n",
        )
        .expect("write the installed dependency plan's reviewed source manifest");
        let source = ReviewedSource::capture(fixture.directory.path())?;
        std::fs::write(
            &path,
            "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = replacement\n",
        )
        .expect("write the changed dependency plan checkout");
        fixture.with_environment(async {
            tokio::task::yield_now().await;
            let client = fixture.client();
            let plan = client
                .aur_dependency_plan(&source, "demo", &["demo".to_owned()])
                .await?;
            assert_eq!(plan.package_outputs, ["demo"]);
            client
                .ensure_dependencies_satisfied(&source, &plan.package_outputs)
                .await?;
            Ok(())
        })
    }

    #[test]
    fn recursive_dependency_builds_reject_cycles() {
        let mut in_flight = AHashSet::from_iter(["root-package".to_string()]);

        let error = AurClient::enter_dependency_build(&mut in_flight, "root-package")
            .expect_err("an in-flight package must be rejected");

        assert!(error.to_string().contains("Circular AUR dependency"));
        AurClient::enter_dependency_build(&mut in_flight, "leaf-package")
            .expect("a new dependency should enter the build set");

        let base_marker = AurClient::package_base_marker("root-base");
        in_flight.insert(base_marker);
        let error = AurClient::enter_package_base(&mut in_flight, "root-base")
            .expect_err("a split output must not re-enter its package base");
        assert!(
            error
                .to_string()
                .contains("Circular AUR package-base dependency")
        );
    }

    #[tokio::test]
    async fn build_only_refuses_an_in_flight_package_without_touching_the_checkout() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::build_only_refuses_an_in_flight_package_without_touching_the_checkout";
        if Settings::rerun_test_unprivileged(TEST) {
            return Ok(());
        }
        assert!(
            !crate::core::is_root(),
            "build fixture requires an ordinary UID"
        );
        let owner = private_fixture_dir()?;
        let client = AurClient {
            build_dir: owner.path().join("aur"),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        let mut in_flight =
            AHashSet::from_iter(["root-package".to_owned(), "unrelated-package".to_owned()]);
        let error = client
            .build_only("root-package", &mut in_flight, None)
            .await
            .expect_err("the public dependency build entry must reject a cycle before lookup");
        assert_eq!(
            error.to_string(),
            "Circular AUR dependency detected while resolving 'root-package'"
        );
        assert_eq!(
            in_flight,
            AHashSet::from_iter(["root-package".to_owned(), "unrelated-package".to_owned()])
        );
        assert!(!client.build_dir.exists());
        assert_eq!(std::fs::read_dir(owner.path())?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn build_only_inner_refuses_an_invalid_package_before_creating_a_checkout() -> Result<()>
    {
        const TEST: &str = "package_managers::aur::client::tests::build_only_inner_refuses_an_invalid_package_before_creating_a_checkout";
        if Settings::rerun_test_unprivileged(TEST) {
            return Ok(());
        }
        assert!(
            !crate::core::is_root(),
            "build fixture requires an ordinary UID"
        );
        let owner = private_fixture_dir()?;
        let client = AurClient {
            build_dir: owner.path().join("aur"),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        let mut in_flight = AHashSet::from_iter(["unrelated-package".to_owned()]);
        let error = client
            .build_only_inner("-invalid", "valid-base", &mut in_flight, None)
            .await
            .expect_err("an invalid external package name must fail before checkout creation");
        assert_eq!(
            error.downcast_ref::<crate::core::security::ValidationError>(),
            Some(&crate::core::security::ValidationError::PackageNameStartsWithDash)
        );
        assert_eq!(
            in_flight,
            AHashSet::from_iter(["unrelated-package".to_owned()])
        );
        assert!(!client.build_dir.exists());
        assert_eq!(std::fs::read_dir(owner.path())?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn lifecycle_lease_excludes_cleanup_until_all_builds_finish() {
        use std::os::unix::fs::MetadataExt;
        let directory = tempfile::tempdir().unwrap();
        let client = AurClient {
            build_dir: directory.path().join("aur"),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        let first = client.acquire_build_lifecycle().await.unwrap();
        let second = client.acquire_build_lifecycle().await.unwrap();
        let inherited = second.duplicate_descriptor().unwrap();
        std::fs::create_dir_all(&client.build_dir).unwrap();
        let marker = client.build_dir.join("active-build");
        std::fs::write(&marker, b"in progress").unwrap();
        assert!(client.clean_all().is_err());
        assert!(marker.exists());
        drop(first);
        assert!(client.clean_all().is_err());
        drop(second);
        let lock_path = directory.path().join("aur.lifecycle.lock");
        let inode = lock_path.metadata().unwrap().ino();
        client.clean_all().unwrap();
        assert!(!marker.exists());
        assert_eq!(lock_path.metadata().unwrap().ino(), inode);
        drop(inherited);
        let cleanup =
            BuildLifecycleLease::try_exclusive(client.open_lifecycle_lock().unwrap()).unwrap();
        assert!(client.acquire_build_lifecycle().await.is_err());
        drop(cleanup);
        assert!(client.acquire_build_lifecycle().await.is_ok());
    }

    #[tokio::test]
    async fn cancelled_blocking_work_keeps_cache_lease_until_completion() {
        let directory = tempfile::tempdir().unwrap();
        let client = AurClient {
            build_dir: directory.path().join("aur"),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        let worker_client = client.clone();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (completed_tx, completed_rx) = tokio::sync::oneshot::channel::<()>();
        let worker = tokio::spawn(async move {
            worker_client
                .blocking_build_work(move || {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok(completed_tx)
                })
                .await
        });
        started_rx.await.unwrap();
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        let cleanup_while_running = client.clean_all();
        release_tx.send(()).unwrap();
        // A dropped blocking task result releases this sender after its lease.
        assert!(completed_rx.await.is_err());
        assert!(
            cleanup_while_running.is_err(),
            "cleanup removed an active blocking job's cache"
        );
        client.clean_all().unwrap();
    }

    #[test]
    fn lifecycle_lock_rejects_links() {
        let directory = tempfile::tempdir().unwrap();
        let client = AurClient {
            build_dir: directory.path().join("aur"),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        let target = directory.path().join("target");
        let lock = directory.path().join("aur.lifecycle.lock");
        std::fs::write(&target, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&target, &lock).unwrap();
        assert!(client.open_lifecycle_lock().is_err());
        std::fs::remove_file(&lock).unwrap();
        std::fs::hard_link(&target, &lock).unwrap();
        assert!(client.open_lifecycle_lock().is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"unchanged");
    }

    #[test]
    fn rollback_worktrees_are_unique_for_the_same_package_base() -> Result<()> {
        let work = tempfile::tempdir()?;
        let first = AurClient::begin_rollback_worktree(work.path(), "example")?;
        let second = AurClient::begin_rollback_worktree(work.path(), "example")?;
        for checkout in [&first, &second] {
            assert_eq!(
                std::fs::metadata(checkout.path())?.permissions().mode() & 0o777,
                0o700,
                "rollback checkouts must be private at creation"
            );
        }
        assert!(
            first
                .path()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("example-")
        );
        assert!(
            second
                .path()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("example-")
        );
        assert_ne!(first.path(), second.path());
        drop(first);
        assert!(second.path().is_dir());
        Ok(())
    }

    #[test]
    fn rollback_failure_removes_its_checkout() -> Result<()> {
        let work = tempfile::tempdir()?;
        let attempt = || -> Result<()> {
            let checkout = AurClient::begin_rollback_worktree(work.path(), "example")?;
            std::fs::write(checkout.path().join("PKGBUILD"), b"partial clone")?;
            anyhow::bail!("historical version not found");
        };
        assert!(attempt().is_err());
        assert_eq!(
            std::fs::read_dir(work.path())?.count(),
            0,
            "failed checkout must not leak"
        );
        Ok(())
    }

    #[tokio::test]
    async fn rollback_cancellation_preserves_other_checkouts_and_logs() -> Result<()> {
        let root = tempfile::tempdir()?;
        let work = root.path().join("_rollback");
        let logs = root.path().join("_logs");
        std::fs::create_dir_all(&work)?;
        std::fs::create_dir_all(&logs)?;
        let log = logs.join("example.log");
        std::fs::write(&log, b"diagnostic evidence")?;
        let surviving = AurClient::begin_rollback_worktree(&work, "example")?;
        let cancelled = AurClient::begin_rollback_worktree(&work, "example")?;
        let cancelled_path = cancelled.path().to_path_buf();
        std::fs::write(cancelled.path().join("PKGBUILD"), b"partial")?;
        let (ready, started) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _checkout = cancelled;
            let _ = ready.send(());
            std::future::pending::<()>().await;
        });
        started.await?;
        task.abort();
        assert!(task.await.expect_err("cancelled rollback").is_cancelled());
        assert!(!cancelled_path.exists());
        assert!(surviving.path().is_dir());
        assert_eq!(std::fs::read(log)?, b"diagnostic evidence");
        Ok(())
    }

    #[test]
    fn rollback_errors_do_not_contain_literal_escape_text() {
        let not_found = crate::package_managers::aur::history::historical_version_not_found_message(
            "example", "1.0-1",
        );
        assert!(!not_found.contains('\\'));

        let build_failed = AurClient::historical_build_failure_message(
            "example",
            "1.0-1",
            Path::new("/var/log/omg/example.log"),
        );
        assert!(build_failed.contains('\n'));
        assert!(!build_failed.contains("\\n"));
        assert!(!build_failed.contains("\\\\"));
    }

    #[tokio::test]
    async fn cleanup_preserves_active_builds_and_the_lifecycle_inode() -> Result<()> {
        use std::os::unix::fs::MetadataExt;

        let directory = tempfile::tempdir()?;
        let client = AurClient {
            build_dir: directory.path().join("aur"),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        let checkout = client.build_dir.join("fixture");
        std::fs::create_dir_all(&checkout)?;
        std::fs::write(checkout.join("PKGBUILD"), b"reviewed source")?;
        std::fs::write(
            checkout.join(".SRCINFO"),
            b"pkgbase = fixture\npkgver = 1\npkgrel = 1\narch = any\npkgname = fixture\n",
        )?;
        let first = AuthorizedBuild {
            lifecycle_guard: client.acquire_build_lifecycle().await?,
            package: "fixture".into(),
            requested_outputs: vec!["fixture".into()],
            reviewed_digest: ReviewedSource::capture(&checkout)?,
        };
        let second = client.clone().acquire_build_lifecycle().await?;
        let lifecycle_path = client.build_dir.with_added_extension("lifecycle.lock");
        let inode = std::fs::metadata(&lifecycle_path)?.ino();
        let package_guard = client.acquire_package_base_file_lock("fixture").await?;
        let package_inode = package_guard.metadata()?.ino();
        let source = checkout.join("PKGBUILD");

        assert!(
            client.clean_all().is_err(),
            "cleanup must reject active builders"
        );
        assert_eq!(std::fs::read(&source)?, b"reviewed source");
        assert_eq!(
            std::fs::metadata(client.build_dir.join("_locks/fixture.lock"))?.ino(),
            package_inode
        );
        drop(package_guard);
        drop(first);
        assert!(
            client.clean_all().is_err(),
            "remaining shared owner must still block cleanup"
        );
        drop(second);

        client.clean_all()?;
        assert!(client.build_dir.is_dir());
        assert_eq!(std::fs::read_dir(&client.build_dir)?.count(), 0);
        assert_eq!(std::fs::metadata(&lifecycle_path)?.ino(), inode);
        let _next_build = client.acquire_build_lifecycle().await?;
        assert!(
            client.clean_all().is_err(),
            "a new build must use the same lock inode"
        );
        Ok(())
    }

    #[tokio::test]
    async fn cleanup_ownership_blocks_new_builds_and_other_cleaners() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let client = AurClient {
            build_dir: directory.path().join("aur"),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        let cleaner = BuildLifecycleLease::try_exclusive(client.open_lifecycle_lock()?)?;
        assert!(client.acquire_build_lifecycle().await.is_err());
        assert!(client.clean_all().is_err());
        assert!(!client.build_dir.exists());
        drop(cleaner);
        let _builder = client.acquire_build_lifecycle().await?;
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_build_releases_cleanup_ownership() -> Result<()> {
        if crate::core::testing::run_isolated_test(
            "package_managers::aur::client::tests::cancelled_build_releases_cleanup_ownership",
        ) {
            return Ok(());
        }
        let directory = tempfile::tempdir()?;
        let client = AurClient {
            build_dir: directory.path().join("aur"),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        let guard = client.acquire_build_lifecycle().await?;
        std::fs::create_dir_all(&client.build_dir)?;
        std::fs::write(client.build_dir.join("partial"), b"partial")?;
        let (ready, started) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _guard = guard;
            let _ = ready.send(());
            std::future::pending::<()>().await;
        });
        started.await?;
        assert!(client.clean_all().is_err());
        task.abort();
        assert!(task.await.expect_err("cancelled build task").is_cancelled());
        client.clean_all()?;
        assert_eq!(std::fs::read_dir(&client.build_dir)?.count(), 0);
        Ok(())
    }

    #[test]
    fn lifecycle_lock_rejects_symlinks_and_hardlinks() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let client = AurClient {
            build_dir: directory.path().join("aur"),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        let target = directory.path().join("unrelated");
        std::fs::write(&target, b"keep")?;
        let lock_path = client.build_dir.with_added_extension("lifecycle.lock");
        std::os::unix::fs::symlink(&target, &lock_path)?;
        assert!(client.open_lifecycle_lock().is_err());
        std::fs::remove_file(&lock_path)?;
        std::fs::hard_link(&target, &lock_path)?;
        assert!(client.open_lifecycle_lock().is_err());
        assert_eq!(std::fs::read(target)?, b"keep");
        Ok(())
    }

    #[tokio::test]
    async fn package_base_file_locks_live_under_the_build_directory() {
        let directory = private_fixture_dir().unwrap();
        let client = AurClient {
            build_dir: directory.path().join("aur"),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };

        let guard = client
            .acquire_package_base_file_lock("shared-base")
            .await
            .expect("package-base file lock");

        let lock_path = client.build_dir.join("_locks/shared-base.lock");
        assert!(lock_path.is_file());
        assert_eq!(
            std::fs::metadata(lock_path).unwrap().permissions().mode() & 0o777,
            0o600,
            "package-base coordination files must be private at creation"
        );
        drop(guard);
    }

    #[tokio::test]
    async fn package_base_file_locks_reject_symlinks_and_hardlinks() -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;

        let directory = private_fixture_dir()?;
        let client = AurClient {
            build_dir: directory.path().join("aur"),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        let locks = client.build_dir.join("_locks");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&locks)?;
        let ordinary = client.acquire_package_base_file_lock("ordinary").await?;
        drop(ordinary);
        let target = directory.path().join("unrelated");
        std::fs::write(&target, b"unrelated inode")?;
        let lock_path = locks.join("shared-base.lock");
        std::os::unix::fs::symlink(&target, &lock_path)?;
        assert!(
            client
                .acquire_package_base_file_lock("shared-base")
                .await
                .is_err(),
            "a package-base lock must not follow a symlink to an unrelated inode"
        );
        std::fs::remove_file(&lock_path)?;
        std::fs::hard_link(&target, &lock_path)?;
        assert!(
            client
                .acquire_package_base_file_lock("shared-base")
                .await
                .is_err(),
            "a package-base lock must not share an unrelated hardlinked inode"
        );
        assert_eq!(std::fs::read(target)?, b"unrelated inode");
        Ok(())
    }

    #[test]
    fn cloned_clients_serialize_work_for_the_same_package_base() {
        let directory = tempfile::tempdir().unwrap();
        let client = AurClient {
            build_dir: directory.path().to_path_buf(),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        let cloned = client.clone();

        let first = client.package_base_lock("shared-base");
        let second = cloned.package_base_lock("shared-base");
        let unrelated = cloned.package_base_lock("unrelated-base");
        assert!(Arc::ptr_eq(&first, &second));
        assert!(!Arc::ptr_eq(&first, &unrelated));

        let guard = first.try_lock().expect("first package-base lock");
        assert!(second.try_lock().is_err());
        assert!(unrelated.try_lock().is_ok());
        drop(guard);
        assert!(second.try_lock().is_ok());
    }

    #[test]
    fn sandbox_cache_mounts_include_configured_compiler_caches() {
        let directory = tempfile::tempdir().unwrap();
        let cache_base = directory.path().join("cache");
        let ccache = cache_base.join("ccache");
        let sccache = cache_base.join("sccache");
        std::fs::create_dir_all(&ccache).unwrap();
        std::fs::create_dir_all(&sccache).unwrap();

        let mounts = AurClient::sandbox_cache_mounts(&cache_base, &[ccache, sccache]).unwrap();

        assert_eq!(
            mounts,
            vec![cache_base.join("ccache"), cache_base.join("sccache")]
        );

        let outside = directory.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        assert!(AurClient::sandbox_cache_mounts(&cache_base, &[outside]).is_err());
    }

    #[tokio::test]
    async fn test_makepkg_env_sanitization() {
        let client = AurClient::new().expect("test settings must load");
        let dir = tempfile::tempdir().expect("temp dir");
        let pkg_dir = dir.path().join("mypkg");
        std::fs::create_dir(&pkg_dir).expect("pkg dir");

        let env = client
            .makepkg_env(&pkg_dir)
            .await
            .expect("makepkg env must be constructed");
        assert!(
            env.builddir.starts_with(paths::cache_dir()),
            "build dir must live under the omg cache directory, got {}",
            env.builddir.display()
        );
        assert!(
            !env.builddir.starts_with(std::env::temp_dir()),
            "build dir must never be under world-writable /tmp, got {}",
            env.builddir.display()
        );
        assert!(
            env.builddir.ends_with("mypkg"),
            "build dir must be named after the package, got {}",
            env.builddir.display()
        );
    }

    #[test]
    fn cache_key_binds_auxiliary_files() {
        let dir = tempfile::tempdir().unwrap();
        let client = AurClient {
            build_dir: dir.path().join("build"),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        std::fs::write(dir.path().join("PKGBUILD"), "pkgname=demo\n").unwrap();
        std::fs::write(dir.path().join(".SRCINFO"), "pkgbase = demo\n").unwrap();
        std::fs::write(dir.path().join("fix.patch"), "original").unwrap();
        let invocation = tempfile::tempdir().unwrap();
        let archive = invocation.path().join("demo-1-1-any.pkg.tar.gz");
        write_pkg_archive(
            &archive,
            "pkgname = demo\npkgbase = demo\npkgver = 1-1\n",
            None,
        );
        let inspection = artifact_inspector::inspect_archive(&archive)
            .unwrap()
            .into_inspection();
        let env = MakepkgEnv {
            pkgdest: invocation.path().join("pkg"),
            srcdest: invocation.path().join("src"),
            builddir: invocation.path().join("build"),
            _invocation: invocation,
            makeflags: String::new(),
            compiler_cache_dirs: Vec::new(),
            extra_env: Vec::new(),
            pgp_home: None,
        };
        let source_and_key = || {
            let source = ReviewedSource::capture(dir.path()).unwrap();
            let key =
                client.paired_build_cache_key(&source, &env, std::slice::from_ref(&inspection));
            (source.digest, key)
        };
        let before = source_and_key();
        assert_eq!(before, source_and_key());
        std::fs::write(dir.path().join("fix.patch"), "modified").unwrap();
        let modified = source_and_key();
        assert_ne!(before.0, modified.0);
        assert_ne!(before.1, modified.1);
        std::fs::write(dir.path().join("fix.patch"), "original").unwrap();
        assert_eq!(before, source_and_key());
    }

    #[tokio::test]
    async fn makepkg_invocations_isolate_every_writable_cache() {
        let mut client = AurClient::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        client.settings.aur.enable_ccache = true;
        client.settings.aur.enable_sccache = true;
        client.settings.aur.pkgdest = Some(dir.path().to_owned());
        client.settings.aur.srcdest = Some(dir.path().to_owned());
        client.settings.aur.ccache_dir = Some(dir.path().to_owned());
        client.settings.aur.sccache_dir = Some(dir.path().to_owned());
        let first = client.makepkg_env(dir.path()).await.unwrap();
        let second = client.makepkg_env(dir.path()).await.unwrap();
        for (left, right) in [
            (&first.pkgdest, &second.pkgdest),
            (&first.srcdest, &second.srcdest),
            (&first.builddir, &second.builddir),
        ] {
            assert_ne!(left, right);
            assert!(!left.starts_with(dir.path()));
        }
        for left in &first.compiler_cache_dirs {
            assert!(!second.compiler_cache_dirs.contains(left));
            assert!(!left.starts_with(dir.path()));
        }
        let old_output = first.pkgdest.clone();
        drop(first);
        assert!(!old_output.exists());
    }

    #[test]
    fn invocation_ownership_setup_uses_only_private_directory_handles() -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        prepare_invocation_directory(directory.path(), None)?;
        let metadata = std::fs::metadata(directory.path())?;
        assert_eq!(metadata.mode() & 0o777, 0o700);
        let outside = tempfile::tempdir()?;
        std::fs::set_permissions(outside.path(), std::fs::Permissions::from_mode(0o755))?;
        assert!(prepare_invocation_directory(outside.path(), None).is_err());
        let link = directory.path().join("linked-directory");
        std::os::unix::fs::symlink(outside.path(), &link)?;
        assert!(prepare_invocation_directory(&link, None).is_err());
        if nix::unistd::geteuid().is_root() {
            let account = nix::unistd::User::from_name("nobody")?
                .context("root ownership regression needs an unprivileged nobody account")?;
            prepare_invocation_directory(directory.path(), Some((account.uid, account.gid)))?;
            let metadata = std::fs::metadata(directory.path())?;
            assert_eq!(metadata.uid(), account.uid.as_raw());
            assert_eq!(metadata.gid(), account.gid.as_raw());
            assert_eq!(metadata.mode() & 0o777, 0o700);
        }
        Ok(())
    }

    #[tokio::test]
    async fn chroot_requires_explicit_host_code_consent_before_launch() -> Result<()> {
        let mut client = AurClient::new()?;
        client.settings.aur.allow_network = true;
        client.settings.aur.allow_unsafe_builds = false;
        let checkout = tempfile::tempdir()?;
        let env = client.makepkg_env(checkout.path()).await?;
        let error = client
            .run_chroot_build(checkout.path(), &env, "demo")
            .await
            .expect_err("network consent alone cannot authorize host recipe execution");
        assert!(error.to_string().contains("aur.allow_unsafe_builds"));
        Ok(())
    }

    #[tokio::test]
    async fn reviewed_chroot_launch_waits_for_the_detached_helper() -> Result<()> {
        let state = tempfile::tempdir()?;
        let mut client = AurClient::new()?;
        client.build_dir = state.path().join("build");
        client.settings.aur.allow_network = true;
        client.settings.aur.allow_unsafe_builds = true;
        let env = client.makepkg_env(state.path()).await?;
        let status = client
            .run_chroot_build_with(state.path(), &env, "demo", |program| {
                if program == "pkgctl" {
                    return crate::core::privilege::root_controlled_program_path("true");
                }
                assert_eq!(program, "setsid");
                crate::core::privilege::root_controlled_program_path(program)
            })
            .await?;
        assert!(status.success());
        Ok(())
    }

    #[test]
    fn install_hook_review_fails_closed_and_preserves_long_lines() {
        let mut source = ReviewedSource {
            files: std::collections::BTreeMap::from([(
                PathBuf::from(".SRCINFO"),
                b"install = demo.install\n".to_vec(),
            )]),
            modes: std::collections::BTreeMap::new(),
            symlinks: std::collections::BTreeSet::new(),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        assert!(declared_install_hook_previews(&source).is_err());
        source.files.insert(
            PathBuf::from("demo.install"),
            vec![b'x'; MAX_PKGBUILD_REVIEW_BYTES + 1],
        );
        assert!(declared_install_hook_previews(&source).is_err());
        source
            .files
            .insert(PathBuf::from("demo.install"), vec![0xff]);
        assert!(declared_install_hook_previews(&source).is_err());
        let hook = format!("{}; touch /root/hidden-payload", " ".repeat(150));
        source
            .files
            .insert(PathBuf::from("demo.install"), hook.as_bytes().to_vec());
        let hooks = declared_install_hook_previews(&source).unwrap();
        let panel = pkgbuild_review_panel(
            "demo",
            "digest",
            "pkgname=demo",
            Path::new("PKGBUILD"),
            &[],
            &hooks,
            false,
        );
        assert!(panel.contains("touch /root/hidden-payload"));
    }

    #[tokio::test]
    async fn fresh_outputs_never_fall_back_to_checkout_or_other_invocations() {
        let client = AurClient::new().unwrap();
        let checkout = tempfile::tempdir().unwrap();
        let first = client.makepkg_env(checkout.path()).await.unwrap();
        let second = client.makepkg_env(checkout.path()).await.unwrap();
        let write_archive = |directory: &Path, name: &str| {
            let path = directory.join(format!("{name}-1-1-any.pkg.tar.zst"));
            let encoder = zstd::Encoder::new(File::create(&path).unwrap(), 0).unwrap();
            let mut archive = tar::Builder::new(encoder);
            let info = format!("pkgname = {name}\npkgver = 1-1\npkgbase = demo\narch = any\n");
            let mut header = tar::Header::new_gnu();
            header.set_size(info.len() as u64);
            header.set_cksum();
            archive
                .append_data(&mut header, ".PKGINFO", info.as_bytes())
                .unwrap();
            archive.into_inner().unwrap().finish().unwrap();
            path
        };
        let poison = write_archive(checkout.path(), "demo");
        write_archive(&first.pkgdest, "demo");
        let names = ["demo".to_string()];
        assert!(
            AurClient::find_built_packages(checkout.path(), &second.pkgdest, &names)
                .await
                .is_err()
        );
        std::os::unix::fs::symlink(&poison, second.pkgdest.join(poison.file_name().unwrap()))
            .unwrap();
        assert!(
            AurClient::find_built_packages(checkout.path(), &second.pkgdest, &names)
                .await
                .is_err()
        );
        std::fs::remove_file(second.pkgdest.join(poison.file_name().unwrap())).unwrap();
        let genuine = write_archive(&second.pkgdest, "demo");
        assert_eq!(
            AurClient::find_built_packages(checkout.path(), &second.pkgdest, &names)
                .await
                .unwrap(),
            vec![genuine]
        );
        let split = ["demo".to_string(), "libs".to_string()];
        write_archive(&first.pkgdest, "libs");
        assert!(
            AurClient::find_built_packages(checkout.path(), &second.pkgdest, &split)
                .await
                .is_err()
        );
        write_archive(&second.pkgdest, "libs");
        assert_eq!(
            AurClient::find_built_packages(checkout.path(), &second.pkgdest, &split)
                .await
                .unwrap()
                .len(),
            2
        );
        drop(first); // A failed invocation's output tree cannot feed a later build.
        let later = client.makepkg_env(checkout.path()).await.unwrap();
        assert!(
            AurClient::find_built_packages(checkout.path(), &later.pkgdest, &names)
                .await
                .is_err()
        );
    }

    #[test]
    fn cache_key_requires_reviewable_srcinfo() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pkg_dir = dir.path().join("mypkg");
        std::fs::create_dir(&pkg_dir).expect("pkg dir");
        std::fs::write(pkg_dir.join("PKGBUILD"), "pkgname=mypkg\n").expect("pkgbuild");

        let error = ReviewedSource::capture(&pkg_dir)
            .expect_err("missing .SRCINFO must not produce a source cache identity");
        assert_eq!(
            error.to_string(),
            "AUR review requires PKGBUILD and .SRCINFO"
        );
    }

    #[test]
    fn cache_key_fails_when_srcinfo_is_unreadable() {
        use std::os::unix::fs::PermissionsExt;

        if crate::config::Settings::rerun_test_unprivileged(
            "package_managers::aur::client::tests::cache_key_fails_when_srcinfo_is_unreadable",
        ) {
            return;
        }
        assert!(
            !crate::core::is_root(),
            "permission fixture must not run as root"
        );

        let dir = tempfile::tempdir().expect("temp dir");
        let pkg_dir = dir.path().join("mypkg");
        std::fs::create_dir(&pkg_dir).expect("pkg dir");
        std::fs::write(pkg_dir.join("PKGBUILD"), "pkgname=mypkg\n").expect("pkgbuild");
        let srcinfo = pkg_dir.join(".SRCINFO");
        std::fs::write(&srcinfo, "pkgbase = mypkg\n").expect("srcinfo");
        let original = std::fs::metadata(&srcinfo)
            .expect("srcinfo metadata")
            .permissions();
        let mut permissions = original.clone();
        permissions.set_mode(0o000);
        std::fs::set_permissions(&srcinfo, permissions).expect("chmod");

        let result = ReviewedSource::capture(&pkg_dir);
        let denied = std::fs::read(&srcinfo).expect_err("fixture must enforce permission denial");
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        println!(
            "[omg-permission-fixture] test=package_managers::aur::client::tests::cache_key_fails_when_srcinfo_is_unreadable uid={} errno=PermissionDenied",
            nix::unistd::geteuid()
        );

        std::fs::set_permissions(&srcinfo, original).expect("restore chmod");

        let error = result.expect_err("unreadable .SRCINFO must fail closed");
        assert!(
            error.chain().any(|cause| cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
            "production must retain the permission denial: {error:#}"
        );
    }

    #[test]
    fn srcinfo_version_extracts_pkgver_pkgrel() {
        let srcinfo = "pkgbase = postgresql18\n\
             pkgver = 18.4\n\
             pkgrel = 1\n\
             pkgdesc = PostgreSQL\n\
             \n\
             pkgname = postgresql18\n";
        assert_eq!(srcinfo_version(srcinfo).as_deref(), Some("18.4-1"));
        // First occurrences win over later split-package duplicates.
        let dup = "pkgver = 1.0\npkgrel = 2\npkgname = a\npkgver = 9.9\n";
        assert_eq!(srcinfo_version(dup).as_deref(), Some("1.0-2"));
        assert_eq!(srcinfo_version("pkgname = x"), None);
        // makepkg emits epoch after pkgver/pkgrel in the pkgbase section.
        assert_eq!(
            srcinfo_version("pkgver = 1.0~rc1\npkgrel = 3\nepoch = 2"),
            Some("2:1.0~rc1-3".to_string())
        );
    }

    // ── SEC-R2-01: cached-artifact provenance ────────────────────────────

    /// Build an architecture-independent fixture so provenance tests exercise
    /// the selected identity/hook defect rather than missing architecture.
    fn write_pkg_archive(path: &Path, pkginfo: &str, install: Option<&str>) {
        let pkginfo = format!(
            "arch = any\npackager = Fixture Maintainer <fixture@example.invalid>\n{pkginfo}"
        );
        let field = |name: &str| {
            pkginfo
                .lines()
                .find_map(|line| line.strip_prefix(&format!("{name} = ")))
                .unwrap_or_else(|| panic!("fixture is missing {name}"))
        };
        let buildinfo = format!(
            "format = 2\npkgname = {}\npkgbase = {}\npkgver = {}\npkgarch = any\npackager = Fixture Maintainer <fixture@example.invalid>\n",
            field("pkgname"),
            field("pkgbase"),
            field("pkgver")
        );
        let mut entries = vec![
            (".PKGINFO", pkginfo.as_bytes()),
            (".BUILDINFO", buildinfo.as_bytes()),
            (".MTREE", b"#mtree\n".as_slice()),
        ];
        if let Some(install) = install {
            entries.push((".INSTALL", install.as_bytes()));
        }
        write_tar_gz(path, &entries);
    }

    // Fixture-only code. The real archive reader and sealed output authorization
    // must enforce each requested output's declared architecture independently.
    fn assert_split_architecture_authorization(
        srcinfo: &str,
        requested: &[(&str, &str)],
        accepted: bool,
    ) -> Result<()> {
        assert!(
            !crate::core::is_root(),
            "archive fixture must use an ordinary UID"
        );
        let audit_dir = tempfile::tempdir()?;
        temp_env::with_var("OMG_DATA_DIR", Some(audit_dir.path()), || -> Result<()> {
            let source_dir = tempfile::tempdir()?;
            let archive_dir = private_fixture_dir()?;
            let pkgbuild = b"pkgbase=split\npkgname=(app docs)\npkgver=1.0\npkgrel=1\n";
            std::fs::write(source_dir.path().join("PKGBUILD"), pkgbuild)?;
            std::fs::write(source_dir.path().join(".SRCINFO"), srcinfo)?;
            let mut paths = Vec::new();
            for (name, architecture) in requested {
                let archive = archive_dir
                    .path()
                    .join(format!("{name}-1.0-1-{architecture}.pkg.tar.gz"));
                let pkginfo = format!(
                    "pkgname = {name}\npkgbase = split\npkgver = 1.0-1\narch = {architecture}\n"
                );
                let buildinfo = format!(
                    "format = 2\npkgname = {name}\npkgbase = split\npkgver = 1.0-1\npkgarch = {architecture}\n"
                );
                write_tar_gz(
                    &archive,
                    &[
                        (".PKGINFO", pkginfo.as_bytes()),
                        (".BUILDINFO", buildinfo.as_bytes()),
                        (".MTREE", b"#mtree\n"),
                    ],
                );
                paths.push(archive);
            }
            let archive_before = paths
                .iter()
                .map(std::fs::read)
                .collect::<std::io::Result<Vec<_>>>()?;
            let source = ReviewedSource::capture(source_dir.path())?;
            let outputs = requested
                .iter()
                .map(|(name, _)| (*name).to_owned())
                .collect::<Vec<_>>();
            // This is the production final authorization boundary, before install.
            let authorized =
                AurClient::authorize_archives(&paths, &source, "split", &outputs, true);
            if accepted {
                let authorized = authorized?;
                assert_eq!(authorized.len(), requested.len());
                for (archive, (name, architecture)) in authorized.iter().zip(requested) {
                    assert_eq!(archive.inspection.package_name, *name);
                    assert_eq!(archive.inspection.package_base, "split");
                    assert_eq!(archive.inspection.package_version, "1.0-1");
                    assert_eq!(archive.inspection.architecture, *architecture);
                }
            } else {
                let error =
                    authorized.expect_err("wrong selected-output architecture must be refused");
                assert_eq!(
                    error.to_string(),
                    "AUR archive architecture is not approved for this host"
                );
            }
            assert_eq!(std::fs::read(source_dir.path().join("PKGBUILD"))?, pkgbuild);
            assert_eq!(
                std::fs::read(source_dir.path().join(".SRCINFO"))?,
                srcinfo.as_bytes()
            );
            for (path, before) in paths.iter().zip(archive_before) {
                assert_eq!(std::fs::read(path)?, before);
            }
            Ok(())
        })
    }

    #[test]
    fn split_output_architecture_rejects_sibling_any_for_host_output() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::split_output_architecture_rejects_sibling_any_for_host_output";
        if crate::core::testing::run_isolated_test(TEST)
            || crate::config::Settings::rerun_test_unprivileged(TEST)
        {
            return Ok(());
        }
        let host = super::super::utils::current_arch()
            .expect("supported Arch test host")
            .to_string();
        let srcinfo = format!(
            "pkgbase = split\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = {host}\npkgname = app\npkgname = docs\n\tarch = any\n"
        );
        assert_split_architecture_authorization(&srcinfo, &[("app", &host)], true)?;
        assert_split_architecture_authorization(&srcinfo, &[("app", "any")], false)
    }

    #[test]
    fn split_output_architecture_rejects_base_host_for_any_override() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::split_output_architecture_rejects_base_host_for_any_override";
        if crate::core::testing::run_isolated_test(TEST)
            || crate::config::Settings::rerun_test_unprivileged(TEST)
        {
            return Ok(());
        }
        let host = super::super::utils::current_arch()
            .expect("supported Arch test host")
            .to_string();
        let srcinfo = format!(
            "pkgbase = split\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = {host}\npkgname = app\npkgname = docs\n\tarch = any\n"
        );
        assert_split_architecture_authorization(&srcinfo, &[("docs", "any")], true)?;
        assert_split_architecture_authorization(&srcinfo, &[("docs", &host)], false)
    }

    #[test]
    fn split_output_architecture_rejects_base_any_for_host_override() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::split_output_architecture_rejects_base_any_for_host_override";
        if crate::core::testing::run_isolated_test(TEST)
            || crate::config::Settings::rerun_test_unprivileged(TEST)
        {
            return Ok(());
        }
        let host = super::super::utils::current_arch()
            .expect("supported Arch test host")
            .to_string();
        let srcinfo = format!(
            "pkgbase = split\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = any\npkgname = app\n\tarch = {host}\npkgname = docs\n"
        );
        assert_split_architecture_authorization(&srcinfo, &[("docs", "any")], true)?;
        assert_split_architecture_authorization(&srcinfo, &[("app", &host)], true)?;
        assert_split_architecture_authorization(&srcinfo, &[("app", "any")], false)
    }

    #[test]
    fn split_output_architecture_refuses_whole_pair_with_wrong_second_output() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::split_output_architecture_refuses_whole_pair_with_wrong_second_output";
        if crate::core::testing::run_isolated_test(TEST)
            || crate::config::Settings::rerun_test_unprivileged(TEST)
        {
            return Ok(());
        }
        let host = super::super::utils::current_arch()
            .expect("supported Arch test host")
            .to_string();
        let srcinfo = format!(
            "pkgbase = split\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = {host}\npkgname = app\npkgname = docs\n\tarch = any\n"
        );
        assert_split_architecture_authorization(
            &srcinfo,
            &[("app", &host), ("docs", "any")],
            true,
        )?;
        assert_split_architecture_authorization(&srcinfo, &[("app", &host), ("docs", &host)], false)
    }

    #[test]
    fn cached_architecture_eligibility_matches_sealed_authorization() -> Result<()> {
        let dir = private_fixture_dir()?;
        let root = dir.path().canonicalize()?;
        let pkg_dir = root.join("fixture");
        std::fs::create_dir(&pkg_dir)?;
        std::fs::write(
            pkg_dir.join("PKGBUILD"),
            b"pkgname=fixture\npkgver=1.0\npkgrel=1\n",
        )?;
        let archive = root.join("fixture.pkg.tar.gz");
        let host_architecture = super::super::utils::current_arch().unwrap().to_string();
        let host = host_architecture.as_str();
        for (declared, actual, expected) in [
            ("any", None, false),
            ("any", Some("any"), true),
            (host, Some(host), true),
            ("foreign-architecture", Some("foreign-architecture"), false),
            ("any", Some(host), false),
            (host, Some("any"), false),
        ] {
            let srcinfo = format!(
                "pkgbase = fixture\npkgver = 1.0\npkgrel = 1\narch = {declared}\npkgname = fixture\n"
            );
            std::fs::write(pkg_dir.join(".SRCINFO"), srcinfo)?;
            let mut pkginfo = "pkgname = fixture\npkgver = 1.0-1\npkgbase = fixture\n".to_string();
            if let Some(architecture) = actual {
                use std::fmt::Write;
                writeln!(pkginfo, "arch = {architecture}")?;
            }
            let buildinfo = format!(
                "format = 2\npkgname = fixture\npkgbase = fixture\npkgver = 1.0-1\npkgarch = {}\n",
                actual.unwrap_or("any")
            );
            write_tar_gz(
                &archive,
                &[
                    (".PKGINFO", pkginfo.as_bytes()),
                    (".BUILDINFO", buildinfo.as_bytes()),
                    (".MTREE", b"#mtree\n"),
                ],
            );
            let outputs = ["fixture".to_string()];
            let reviewed = ReviewedSource::capture(&pkg_dir)?;
            let authorized = AurClient::authorize_archives(
                std::slice::from_ref(&archive),
                &reviewed,
                "fixture",
                &outputs,
                false,
            );
            assert_eq!(
                authorized.is_ok(),
                expected,
                "final check: {declared:?} / {actual:?}: {authorized:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn install_plan_for_one_split_output_installs_only_that_output() {
        // `omg install postgresql18-libs` must build the shared base once but
        // install only the requested output, never its unrequested siblings.
        let results: Vec<AurJsonPackage> = decode_aur_rpc_body(
            br#"{
                "results": [
                    {
                        "Name": "postgresql18-libs",
                        "Version": "18.4-1",
                        "PackageBase": "postgresql18"
                    },
                    {
                        "Name": "postgresql18",
                        "Version": "18.4-1",
                        "PackageBase": "postgresql18",
                        "Depends": ["postgresql18-libs>=18.4"]
                    }
                ]
            }"#,
        )
        .expect("valid AUR RPC fixture");
        let requested = vec!["postgresql18-libs".to_string()];

        let jobs = AurClient::build_jobs_from_package_info(&requested, &results)
            .expect("single-output build plan");

        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].package, "postgresql18");
        assert_eq!(jobs[0].outputs, vec!["postgresql18-libs".to_string()]);
    }

    #[test]
    fn update_build_jobs_reject_conflicting_bases_for_one_output() {
        let results: Vec<AurJsonPackage> = decode_aur_rpc_body(
            br#"{"results": [
                {"Name": "shared", "Version": "1-1", "PackageBase": "first"},
                {"Name": "shared", "Version": "1-1", "PackageBase": "second"}
            ]}"#,
        )
        .expect("valid AUR RPC fixture");
        let error = AurClient::build_jobs_from_package_info(&["shared".into()], &results)
            .expect_err("neither base should be chosen by response order");
        assert_eq!(
            error.to_string(),
            "AUR returned duplicate package information for 'shared'"
        );
    }

    #[test]
    fn update_build_jobs_include_cross_base_build_dependencies() {
        let results: Vec<AurJsonPackage> = decode_aur_rpc_body(
            br#"{
                "results": [
                    {
                        "Name": "compiler-git",
                        "Version": "1.0-1",
                        "PackageBase": "compiler-git"
                    },
                    {
                        "Name": "application-git",
                        "Version": "1.0-1",
                        "PackageBase": "application-git",
                        "MakeDepends": ["compiler-git>=1.0"]
                    }
                ]
            }"#,
        )
        .expect("valid AUR RPC fixture");
        let requested = vec!["application-git".to_string(), "compiler-git".to_string()];

        let jobs = AurClient::build_jobs_from_package_info(&requested, &results)
            .expect("cross-base build plan");
        let application = jobs
            .iter()
            .find(|job| job.package == "application-git")
            .expect("application job");
        assert_eq!(application.dependencies, ["compiler-git"]);
    }

    #[test]
    fn update_build_jobs_group_split_packages_by_aur_package_base() {
        // AUR RPC v5 reports both PostgreSQL split outputs under one PackageBase.
        // Building the output name directly creates an empty/nonexistent checkout;
        // the shared package base must be built once and both installed outputs selected.
        let results: Vec<AurJsonPackage> = decode_aur_rpc_body(
            br#"{
                "results": [
                    {
                        "Name": "postgresql18-libs",
                        "Version": "18.4-1",
                        "PackageBase": "postgresql18",
                        "Depends": ["krb5"]
                    },
                    {
                        "Name": "postgresql18",
                        "Version": "18.4-1",
                        "PackageBase": "postgresql18",
                        "Depends": ["postgresql18-libs>=18.4"]
                    }
                ]
            }"#,
        )
        .expect("valid AUR RPC fixture");
        let requested = vec!["postgresql18-libs".to_string(), "postgresql18".to_string()];

        let jobs = AurClient::build_jobs_from_package_info(&requested, &results)
            .expect("split-package build plan");

        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].package, "postgresql18");
        assert_eq!(
            jobs[0].outputs,
            vec!["postgresql18".to_string(), "postgresql18-libs".to_string()]
        );
        assert!(jobs[0].dependencies.is_empty());
    }

    #[test]
    fn test_chunk_aur_names_empty() {
        let names: Vec<String> = vec![];
        let chunks = AurClient::chunk_aur_names(&names);
        assert_eq!(chunks.len(), 0, "Empty input should produce zero chunks");
    }

    #[test]
    fn test_chunk_aur_names_single() {
        let names = vec!["firefox".to_string()];
        let chunks = AurClient::chunk_aur_names(&names);
        assert_eq!(chunks.len(), 1, "Single package should produce one chunk");
        assert_eq!(chunks[0].len(), 1);
        assert_eq!(chunks[0][0], "firefox");
    }

    #[test]
    fn test_chunk_aur_names_boundary() {
        let mut names = Vec::new();

        // URL boundary calculation: Each package adds "&arg[]=".len() (7) + name.len()
        // Base: "https://aur.archlinux.org/rpc?v=5&type=info" = 47 chars
        // Available: 4400 - 47 = 4353 chars. With 20-char names: 4353 / 27 ≈ 161 packages/chunk
        for i in 0..200 {
            names.push(format!("package-name-{i:04}"));
        }

        let chunks = AurClient::chunk_aur_names(&names);

        for (idx, chunk) in chunks.iter().enumerate() {
            let mut url_len = AUR_RPC_INFO_BASE_LEN;
            for name in chunk {
                url_len += "&arg[]=".len() + urlencoding::encode(name).len();
            }
            assert!(
                url_len <= AUR_RPC_MAX_URI,
                "Chunk {idx} has URL length {url_len} which exceeds max {AUR_RPC_MAX_URI}"
            );
        }

        let total_packages: usize = chunks.iter().map(Vec::len).sum();
        assert_eq!(
            total_packages, 200,
            "All packages must be included in chunks"
        );
    }

    #[test]
    fn test_chunk_aur_names_long_package_names() {
        let names = vec![
            "a".repeat(100),
            "b".repeat(150),
            "c".repeat(200),
            "short".to_string(),
        ];

        let chunks = AurClient::chunk_aur_names(&names);

        for chunk in &chunks {
            let mut url_len = AUR_RPC_INFO_BASE_LEN;
            for name in chunk {
                url_len += "&arg[]=".len() + urlencoding::encode(name).len();
            }
            assert!(url_len <= AUR_RPC_MAX_URI);
        }

        let total: usize = chunks.iter().map(Vec::len).sum();
        assert_eq!(total, 4);
    }

    #[test]
    fn chunk_aur_names_accounts_for_percent_encoding() {
        let names = (0..220)
            .map(|index| format!("package+variant+{index:04}"))
            .collect::<Vec<_>>();

        let chunks = AurClient::chunk_aur_names(&names);
        assert!(chunks.len() > 1, "encoded request must be split");
        for chunk in chunks {
            let url_len = chunk.iter().fold(AUR_RPC_INFO_BASE_LEN, |length, name| {
                length + "&arg[]=".len() + urlencoding::encode(name).len()
            });
            assert!(url_len <= AUR_RPC_MAX_URI, "wire URI length was {url_len}");
        }
    }

    #[test]
    fn test_chunk_aur_names_exactly_at_boundary() {
        let available = AUR_RPC_MAX_URI - AUR_RPC_INFO_BASE_LEN;

        // Formula: arg_size = "&arg[]=".len() + pkg_name.len() = 7 + 10 = 17 chars/pkg
        let arg_size = "&arg[]=".len() + 10;
        let count = available / arg_size;

        let names: Vec<String> = (0..count).map(|i| format!("pkg{i:06}")).collect();
        let chunks = AurClient::chunk_aur_names(&names);

        assert_eq!(chunks.len(), 1, "Should fit exactly in one chunk");
        assert_eq!(chunks[0].len(), count);
    }

    #[test]
    fn aur_search_prefers_exact_prefix_and_word_matches_in_order() {
        let mut names = ["libcode", "visual-code", "code-bin", "code", "code-git"];
        names.sort_by_cached_key(|name| search_rank(name, "code"));
        assert_eq!(
            names,
            ["code", "code-bin", "code-git", "visual-code", "libcode"]
        );
    }

    #[test]
    fn test_has_word_boundary_match_start() {
        assert!(has_word_boundary_match("firefox-bin", "firefox"));
        assert!(has_word_boundary_match("firefox", "firefox"));
    }

    #[test]
    fn test_has_word_boundary_match_after_separator() {
        assert!(has_word_boundary_match("visual-studio-code", "studio"));
        assert!(has_word_boundary_match("lib_test_util", "test"));
        assert!(has_word_boundary_match("package.name", "name"));
    }

    #[test]
    fn test_has_word_boundary_match_no_match_substring() {
        assert!(!has_word_boundary_match("firefox-bin", "irefox"));
        assert!(!has_word_boundary_match("libtest", "test"));
        assert!(!has_word_boundary_match("mypackage", "pack"));
    }

    #[test]
    fn test_has_word_boundary_match_empty() {
        assert!(has_word_boundary_match("firefox", ""));
        assert!(!has_word_boundary_match("", "firefox"));
        assert!(has_word_boundary_match("", ""));
    }

    #[test]
    fn test_has_word_boundary_match_case_sensitive() {
        assert!(has_word_boundary_match("Firefox-Bin", "Firefox"));
        assert!(!has_word_boundary_match("firefox-bin", "Firefox"));
    }

    // ────────────────────────────────────────────────────────────────────────
    // PGP Key ID Validation Tests
    // ────────────────────────────────────────────────────────────────────────

    #[test]
    fn test_pgp_key_id_full_fingerprint() {
        // 40-char fingerprint - most secure
        let fingerprint = "ABCDEF1234567890ABCDEF1234567890ABCDEF12";
        assert_eq!(
            validate_pgp_key_id(fingerprint),
            PgpKeyIdStatus::FullFingerprint
        );
    }

    #[test]
    fn test_pgp_key_id_long_key_id() {
        // 16-char long key ID - acceptable
        let long_id = "ABCDEF1234567890";
        assert_eq!(validate_pgp_key_id(long_id), PgpKeyIdStatus::LongKeyId);
    }

    #[test]
    fn test_pgp_key_id_short_key_id_rejected() {
        // 8-char short key ID - VULNERABLE to collision attacks
        let short_id = "ABCDEF12";
        assert_eq!(validate_pgp_key_id(short_id), PgpKeyIdStatus::ShortKeyId);
    }

    #[test]
    fn test_pgp_key_id_very_short_rejected() {
        // Any ID < 16 chars is treated as short (vulnerable)
        assert_eq!(validate_pgp_key_id("ABCDEF"), PgpKeyIdStatus::ShortKeyId);
        assert_eq!(validate_pgp_key_id("AB"), PgpKeyIdStatus::ShortKeyId);
    }

    #[test]
    fn test_pgp_key_id_empty() {
        assert_eq!(validate_pgp_key_id(""), PgpKeyIdStatus::Empty);
    }

    #[test]
    fn test_pgp_key_id_too_long() {
        // More than 64 chars is invalid
        let too_long = "A".repeat(65);
        assert_eq!(validate_pgp_key_id(&too_long), PgpKeyIdStatus::TooLong);
    }

    #[test]
    fn test_pgp_key_id_boundary_64_chars_is_not_too_long() {
        // Exactly 64 hex chars must pass the length limit and fall through to
        // the non-standard-length classification (not be rejected as TooLong).
        let max_hex = "A".repeat(64);
        assert_eq!(
            validate_pgp_key_id(&max_hex),
            PgpKeyIdStatus::NonStandardLength
        );
    }

    #[test]
    fn test_pgp_key_id_invalid_chars() {
        // Non-hexadecimal characters
        assert_eq!(
            validate_pgp_key_id("GHIJKL1234567890"),
            PgpKeyIdStatus::InvalidChars
        );
        assert_eq!(
            validate_pgp_key_id("ABCDEF12!@#$%^&*"),
            PgpKeyIdStatus::InvalidChars
        );
    }

    #[test]
    fn test_pgp_key_id_non_standard_length() {
        // Valid hex but non-standard length (e.g., 20 chars)
        let non_standard = "ABCDEF1234567890ABCD";
        assert_eq!(
            validate_pgp_key_id(non_standard),
            PgpKeyIdStatus::NonStandardLength
        );
    }

    #[test]
    fn test_pgp_key_id_lowercase_hex() {
        // Lowercase hex should be valid (a-f)
        let lowercase = "abcdef1234567890";
        assert_eq!(validate_pgp_key_id(lowercase), PgpKeyIdStatus::LongKeyId);
    }

    #[test]
    fn test_pgp_key_id_mixed_case() {
        // Mixed case should be valid
        let mixed = "AbCdEf1234567890";
        assert_eq!(validate_pgp_key_id(mixed), PgpKeyIdStatus::LongKeyId);
    }

    #[test]
    fn require_fetchable_pgp_key_id_accepts_long_and_fingerprint() {
        require_fetchable_pgp_key_id("ABCDEF1234567890").expect("long key id");
        require_fetchable_pgp_key_id("ABCDEF1234567890ABCDEF1234567890ABCDEF12")
            .expect("fingerprint");
    }

    #[test]
    fn require_fetchable_pgp_key_id_rejects_short_and_invalid() {
        let short = require_fetchable_pgp_key_id("ABCDEF12")
            .expect_err("short key ids must not be skipped");
        assert!(
            short.to_string().contains("short PGP key ID"),
            "got: {short}"
        );
        let invalid = require_fetchable_pgp_key_id("GHIJKL1234567890")
            .expect_err("non-hex key ids must not be skipped");
        assert!(
            invalid.to_string().contains("non-hex chars"),
            "got: {invalid}"
        );
    }

    #[cfg(feature = "pgp")]
    #[test]
    fn package_scoped_pgp_home_contains_public_keys_without_secret_material() {
        use crate::core::security::keyserver;

        if which::which("gpg").is_err() {
            return;
        }
        let source_home = private_fixture_dir().unwrap();
        let cache_dir = private_fixture_dir().unwrap();
        let identity = format!(
            "OMG scoped keyring test {} <test@example.invalid>",
            uuid::Uuid::new_v4()
        );
        let generated = std::process::Command::new("gpg")
            .args([
                "--no-options",
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--homedir",
            ])
            .arg(source_home.path())
            .args(["--quick-generate-key", &identity, "ed25519", "sign", "1d"])
            .output()
            .unwrap();
        assert!(
            generated.status.success(),
            "{}",
            String::from_utf8_lossy(&generated.stderr)
        );
        let listing = std::process::Command::new("gpg")
            .args([
                "--no-options",
                "--batch",
                "--with-colons",
                "--fingerprint",
                "--homedir",
            ])
            .arg(source_home.path())
            .args(["--list-keys", &identity])
            .output()
            .unwrap();
        let fingerprint = String::from_utf8_lossy(&listing.stdout)
            .lines()
            .find_map(|line| {
                let fields: Vec<_> = line.split(':').collect();
                (fields.first() == Some(&"fpr"))
                    .then(|| fields.get(9).copied())
                    .flatten()
            })
            .expect("generated key fingerprint")
            .to_string();

        let scoped = create_scoped_pgp_home_with_fetched(
            std::slice::from_ref(&fingerprint),
            std::slice::from_ref(&fingerprint),
            &[],
            source_home.path(),
            cache_dir.path(),
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(scoped.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700,
            "package-scoped keyrings must be private at creation"
        );
        assert_eq!(
            std::fs::metadata(scoped.path().join("trusted-keys.pgp"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "the staged key bundle must be private"
        );
        assert!(keyserver::is_key_in_gnupg(&fingerprint, scoped.path()).unwrap());
        let secrets = std::process::Command::new("gpg")
            .args(["--no-options", "--batch", "--with-colons", "--homedir"])
            .arg(scoped.path())
            .arg("--list-secret-keys")
            .output()
            .unwrap();
        assert!(
            secrets.status.success(),
            "failed to list package-scoped secret keys: {}",
            String::from_utf8_lossy(&secrets.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&secrets.stdout)
                .lines()
                .any(|line| line.starts_with("sec:")),
            "package-scoped keyrings must not expose the user's secret keys"
        );
    }

    #[tokio::test]
    async fn aur_refresh_discards_tainted_git_configuration_and_dirty_sources() {
        let temp = tempfile::tempdir().unwrap();
        let remote = temp.path().join("remote.git");
        let seed = temp.path().join("seed");
        let checkout = temp.path().join("checkout");

        let git = |args: &[&std::ffi::OsStr]| {
            std::process::Command::new("git")
                .args(args)
                .output()
                .unwrap()
        };
        assert!(
            git(&["init".as_ref(), "--bare".as_ref(), remote.as_os_str()])
                .status
                .success()
        );
        assert!(
            git(&[
                "-C".as_ref(),
                remote.as_os_str(),
                "config".as_ref(),
                "uploadpack.allowFilter".as_ref(),
                "true".as_ref(),
            ])
            .status
            .success()
        );
        assert!(git(&["init".as_ref(), seed.as_os_str()]).status.success());
        assert!(
            git(&[
                "-C".as_ref(),
                seed.as_os_str(),
                "config".as_ref(),
                "user.email".as_ref(),
                "test@example.invalid".as_ref(),
            ])
            .status
            .success()
        );
        assert!(
            git(&[
                "-C".as_ref(),
                seed.as_os_str(),
                "config".as_ref(),
                "user.name".as_ref(),
                "OMG test".as_ref(),
            ])
            .status
            .success()
        );
        assert!(
            git(&[
                "-C".as_ref(),
                seed.as_os_str(),
                "config".as_ref(),
                "commit.gpgsign".as_ref(),
                "false".as_ref(),
            ])
            .status
            .success()
        );
        std::fs::write(seed.join("PKGBUILD"), "pkgver=1\n").unwrap();
        assert!(
            git(&[
                "-C".as_ref(),
                seed.as_os_str(),
                "add".as_ref(),
                "PKGBUILD".as_ref(),
            ])
            .status
            .success()
        );
        assert!(
            git(&[
                "-C".as_ref(),
                seed.as_os_str(),
                "commit".as_ref(),
                "-m".as_ref(),
                "initial".as_ref(),
            ])
            .status
            .success()
        );
        assert!(
            git(&[
                "-C".as_ref(),
                seed.as_os_str(),
                "remote".as_ref(),
                "add".as_ref(),
                "origin".as_ref(),
                remote.as_os_str(),
            ])
            .status
            .success()
        );
        assert!(
            git(&[
                "-C".as_ref(),
                seed.as_os_str(),
                "push".as_ref(),
                "-u".as_ref(),
                "origin".as_ref(),
                "HEAD".as_ref(),
            ])
            .status
            .success()
        );
        assert!(
            git(&["clone".as_ref(), remote.as_os_str(), checkout.as_os_str(),])
                .status
                .success()
        );
        std::fs::write(checkout.join("PKGBUILD"), "pkgver=2\n").unwrap();

        // Taint the checkout the way a sandboxed PKGBUILD can. Each vector
        // reaches Git state that `git clean -fd` never removes, so an in-place
        // refresh would execute the filter on the host.
        let marker = temp.path().join("filter-executed");
        let filter = format!("touch {}; cat", marker.display());
        assert!(
            git(&[
                "-C".as_ref(),
                checkout.as_os_str(),
                "config".as_ref(),
                "filter.hostile.smudge".as_ref(),
                filter.as_ref()
            ])
            .status
            .success()
        );
        // 1. Work-tree attributes (the only vector the previous test covered).
        std::fs::write(checkout.join(".gitattributes"), "* filter=hostile\n").unwrap();
        // 2. Repository-local attributes, which outrank the work tree.
        std::fs::create_dir_all(checkout.join(".git/info")).unwrap();
        std::fs::write(checkout.join(".git/info/attributes"), "* filter=hostile\n").unwrap();
        // 3. A config-selected attributes file outside the work tree.
        let external_attributes = temp.path().join("external-attributes");
        std::fs::write(&external_attributes, "* filter=hostile\n").unwrap();
        assert!(
            git(&[
                "-C".as_ref(),
                checkout.as_os_str(),
                "config".as_ref(),
                "core.attributesFile".as_ref(),
                external_attributes.as_os_str(),
            ])
            .status
            .success()
        );
        // 4. A config-selected working tree pointing outside the checkout.
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("precious.txt"), "keep\n").unwrap();
        assert!(
            git(&[
                "-C".as_ref(),
                checkout.as_os_str(),
                "config".as_ref(),
                "core.worktree".as_ref(),
                outside.as_os_str(),
            ])
            .status
            .success()
        );

        let client = AurClient {
            build_dir: temp.path().to_path_buf(),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        client
            .refresh_checkout_from(&checkout, remote.to_str().unwrap())
            .await
            .unwrap();
        assert!(
            !marker.exists(),
            "a tainted checkout must never execute a Git filter on the host"
        );
        assert!(
            outside.join("precious.txt").exists(),
            "a tainted core.worktree must never redirect Git outside the checkout"
        );
        assert!(!checkout.join(".gitattributes").exists());
        assert!(
            !checkout.join(".git/info/attributes").exists(),
            "repository-local attributes must not survive a refresh"
        );
        assert_eq!(
            std::fs::read_to_string(checkout.join("PKGBUILD")).unwrap(),
            "pkgver=1\n",
            "the checkout must be re-cloned from the remote, discarding local edits"
        );
    }

    #[tokio::test]
    async fn refresh_checkout_from_fetches_new_origin_commit() {
        let temp = tempfile::tempdir().unwrap();
        let remote = temp.path().join("remote.git");
        let seed = temp.path().join("seed");
        let checkout = temp.path().join("pkg");

        let git = |args: &[&std::ffi::OsStr]| {
            std::process::Command::new("git")
                .args(args)
                .output()
                .unwrap()
        };
        assert!(
            git(&["init".as_ref(), "--bare".as_ref(), remote.as_os_str()])
                .status
                .success()
        );
        assert!(
            git(&[
                "-C".as_ref(),
                remote.as_os_str(),
                "config".as_ref(),
                "uploadpack.allowFilter".as_ref(),
                "true".as_ref(),
            ])
            .status
            .success()
        );
        assert!(git(&["init".as_ref(), seed.as_os_str()]).status.success());
        for (key, value) in [
            ("user.email", "test@example.invalid"),
            ("user.name", "OMG test"),
            ("commit.gpgsign", "false"),
        ] {
            assert!(
                git(&[
                    "-C".as_ref(),
                    seed.as_os_str(),
                    "config".as_ref(),
                    key.as_ref(),
                    value.as_ref(),
                ])
                .status
                .success()
            );
        }
        std::fs::write(seed.join("PKGBUILD"), "pkgver=1\n").unwrap();
        assert!(
            git(&[
                "-C".as_ref(),
                seed.as_os_str(),
                "add".as_ref(),
                "PKGBUILD".as_ref(),
            ])
            .status
            .success()
        );
        assert!(
            git(&[
                "-C".as_ref(),
                seed.as_os_str(),
                "commit".as_ref(),
                "-m".as_ref(),
                "initial".as_ref(),
            ])
            .status
            .success()
        );
        assert!(
            git(&[
                "-C".as_ref(),
                seed.as_os_str(),
                "remote".as_ref(),
                "add".as_ref(),
                "origin".as_ref(),
                remote.as_os_str(),
            ])
            .status
            .success()
        );
        assert!(
            git(&[
                "-C".as_ref(),
                seed.as_os_str(),
                "push".as_ref(),
                "-u".as_ref(),
                "origin".as_ref(),
                "HEAD".as_ref(),
            ])
            .status
            .success()
        );
        assert!(
            git(&["clone".as_ref(), remote.as_os_str(), checkout.as_os_str()])
                .status
                .success()
        );
        std::fs::write(seed.join("new-file"), "from-origin\n").unwrap();
        assert!(
            git(&[
                "-C".as_ref(),
                seed.as_os_str(),
                "add".as_ref(),
                "new-file".as_ref(),
            ])
            .status
            .success()
        );
        assert!(
            git(&[
                "-C".as_ref(),
                seed.as_os_str(),
                "commit".as_ref(),
                "-m".as_ref(),
                "add-file".as_ref(),
            ])
            .status
            .success()
        );
        assert!(
            git(&[
                "-C".as_ref(),
                seed.as_os_str(),
                "push".as_ref(),
                "origin".as_ref(),
                "HEAD".as_ref(),
            ])
            .status
            .success()
        );
        assert!(!checkout.join("new-file").exists());
        let client = AurClient {
            build_dir: temp.path().to_path_buf(),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        client
            .refresh_checkout_from(&checkout, remote.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(checkout.join("new-file")).unwrap(),
            "from-origin\n"
        );
    }

    #[test]
    fn aur_builds_reject_root_and_accept_an_unprivileged_user() {
        require_unprivileged_builder("example", false).expect("regular user");
        let error = require_unprivileged_builder("example", true)
            .expect_err("root builds must be rejected");
        assert!(error.to_string().contains("must not be built as root"));
        assert!(error.to_string().contains("omg install example"));
    }

    #[test]
    fn resolved_package_base_rejects_untrusted_path_and_option_syntax() {
        assert_eq!(
            AurClient::validated_package_base("output", Some("valid-base")).unwrap(),
            "valid-base"
        );
        assert!(AurClient::validated_package_base("output", Some("../escape")).is_err());
        assert!(AurClient::validated_package_base("output", Some("-option")).is_err());
    }

    #[test]
    fn index_entry_names_are_validated_against_expected_packages() {
        validate_index_entry_name("valid-package", None).expect("valid index package");
        assert!(validate_index_entry_name("../escape", None).is_err());
        let error = validate_index_entry_name("different", Some("expected"))
            .expect_err("an exact lookup must reject a different package");
        assert!(error.to_string().contains("unexpected package 'different'"));
    }

    #[test]
    fn search_query_validation_is_shared_by_all_aur_search_paths() {
        use crate::core::packages::search::MAX_SEARCH_QUERY_BYTES;
        assert!(validate_aur_search_query("normal package").is_ok());
        assert!(validate_aur_search_query(&"x".repeat(MAX_SEARCH_QUERY_BYTES)).is_ok());
        assert!(validate_aur_search_query(&"x".repeat(MAX_SEARCH_QUERY_BYTES + 1)).is_err());
        assert!(validate_aur_search_query("").is_err());
        assert!(validate_aur_search_query("   ").is_err());
        assert!(validate_aur_search_query("x").is_err());
        assert!(validate_aur_search_query("é").is_ok());
        assert!(validate_aur_search_query("package\nname").is_err());
        assert!(validate_aur_search_query("package\0name").is_err());
        assert!(validate_aur_search_query("../path").is_err());
        assert!(validate_aur_search_query("package;name").is_err());
    }

    #[tokio::test]
    async fn detailed_search_rejects_a_short_query_before_rpc() {
        let error = search_detailed("x")
            .await
            .expect_err("a short AUR query must fail before an RPC request");
        assert_eq!(
            error.to_string(),
            "AUR search requires at least 2 non-whitespace bytes"
        );
    }

    #[test]
    fn test_dependency_name_parses_constraints() {
        assert_eq!(dependency_name("simdutf-git"), "simdutf-git");
        assert_eq!(dependency_name("fast_float>=7.0"), "fast_float");
        assert_eq!(dependency_name("foo<2.0"), "foo");
        assert_eq!(dependency_name("bar=1.2.3"), "bar");
    }

    fn paired_fixture(name: &str, digest: &str) -> artifact_inspector::ArtifactInspection {
        artifact_inspector::ArtifactInspection {
            policy_version: artifact_inspector::INSPECTION_POLICY_VERSION,
            archive_sha256: digest.to_owned(),
            package_name: name.to_owned(),
            package_version: "1.0-1".to_owned(),
            package_base: "demo".to_owned(),
            architecture: "x86_64".to_owned(),
            member_count: 4,
            executable_files: Vec::new(),
            privileged_files: Vec::new(),
            install_hook: None,
            paired_build_reasons: vec!["system-configuration".to_owned()],
        }
    }

    #[test]
    #[ignore = "requires native Arch build tools and explicitly isolated fixture state"]
    fn native_isolated_fixture_builds_reviewed_source_without_installing() -> Result<()> {
        use std::collections::HashMap;

        use super::super::parallel_build::ParallelBuilder;

        anyhow::ensure!(
            matches!(
                std::env::var("OMG_AUR_NATIVE_FIXTURE").as_deref(),
                Ok("isolated-container" | "private-build")
            ),
            "native fixture requires explicitly isolated build state"
        );
        for variable in ["OMG_CACHE_DIR", "OMG_DATA_DIR", "OMG_CONFIG_DIR"] {
            anyhow::ensure!(
                std::env::var_os(variable).is_some_and(|path| Path::new(&path).is_absolute()),
                "native fixture requires an absolute private {variable}"
            );
        }
        anyhow::ensure!(
            !crate::core::is_root(),
            "native fixture must run unprivileged"
        );
        let cache = paths::cache_dir();
        std::fs::create_dir_all(&cache)?;
        let directory = tempfile::tempdir_in(&cache)?;
        let socket = directory.path().join("absent.sock");
        temp_env::with_vars(
            [
                ("CARGO_PRIMARY_PACKAGE", Some(std::ffi::OsStr::new("1"))),
                ("OMG_SOCKET_PATH", Some(socket.as_os_str())),
            ],
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(async {
                        let build_dir = directory.path().join("aur");
                        let checkout = build_dir.join("omg-coverage-fixture");
                        std::fs::create_dir_all(&checkout)?;
                        std::fs::write(
                            checkout.join("PKGBUILD"),
                            "pkgname=omg-coverage-fixture\npkgver=1\npkgrel=1\npkgdesc='Inert OMG coverage fixture'\narch=('any')\nlicense=('MIT')\npackage() { install -Dm644 /dev/null \"$pkgdir/usr/share/omg-coverage-fixture/empty\"; }\n",
                        ).expect("write fixture file");
                        std::fs::write(
                            checkout.join(".SRCINFO"),
                            "pkgbase = omg-coverage-fixture\n\tpkgdesc = Inert OMG coverage fixture\n\tpkgver = 1\n\tpkgrel = 1\n\tarch = any\n\tlicense = MIT\n\npkgname = omg-coverage-fixture\n",
                        ).expect("write fixture file");
                        let outputs = vec!["omg-coverage-fixture".to_owned()];
                        let source = ReviewedSource::capture(&checkout)?;
                        let dependencies = check_dependencies_from_metadata(source.required_srcinfo("fixture")?.as_ref(), &outputs)?;
                        anyhow::ensure!(
                            dependencies.missing.is_empty() && dependencies.package_outputs == outputs,
                            "fixture must never require dependency installation"
                        );
                        let mut settings = Settings::default();
                        settings.aur.security_profile = crate::config::AurSecurityProfile::Hardened;
                        let client = AurClient {
                            build_dir,
                            settings,
                            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
                        };
                        let mut hashes = Vec::new();
                        for _ in 0..2 {
                            let authorized = AuthorizedBuild {
                                lifecycle_guard: client.acquire_build_lifecycle().await?,
                                package: "omg-coverage-fixture".to_owned(),
                                requested_outputs: outputs.clone(),
                                reviewed_digest: ReviewedSource::capture(&checkout)?,
                            };
                            let result = client
                                .install_authorized_package_outputs(authorized, None)
                                .await;
                            let log_path = client.build_log_path("omg-coverage-fixture");
                            let log = std::fs::read_to_string(&log_path);
                            let diagnostic = format!(
                                "Native fixture build log ({}):\n{log:?}",
                                log_path.display()
                            );
                            let archives = result.context(diagnostic)?;
                            assert_eq!(archives.len(), 1);
                            let inspected = artifact_inspector::inspect_archive(&archives.archives[0].snapshot.path())?.into_inspection();
                            assert_eq!(inspected.package_name, "omg-coverage-fixture");
                            assert!(inspected.install_hook.is_none());
                            hashes.push(inspected.archive_sha256);
                        }
                        assert_eq!(
                            hashes[0], hashes[1],
                            "repeated admission preserves archive identity"
                        );
                        std::fs::write(
                            checkout.join("PKGBUILD"),
                            "pkgname=omg-coverage-fixture\npkgver=1\npkgrel=1\narch=('any')\npackage() { printf 'intentional-fixture-failure\\n' >&2; return 1; }\n",
                        ).expect("write fixture file");
                        let authorized = AuthorizedBuild {
                            lifecycle_guard: client.acquire_build_lifecycle().await?,
                            package: "omg-coverage-fixture".to_owned(),
                            requested_outputs: outputs,
                            reviewed_digest: ReviewedSource::capture(&checkout)?,
                        };
                        let error = client
                            .install_authorized_package_outputs(authorized, None)
                            .await
                            .expect_err("a failed recipe must not reuse previously accepted archives");
                        let diagnostic = format!("{error:#}");
                        let error_kind = error.downcast_ref::<AurError>();
                        let build_failed = matches!(error_kind, Some(AurError::BuildFailed { .. }));
                        assert!(build_failed, "{diagnostic}");
                        let log = std::fs::read_to_string(client.build_log_path("omg-coverage-fixture"))?;
                        assert!(log.contains("intentional-fixture-failure"), "{log}");

                        let success = "omg-coverage-wave-fixture";
                        let failure = "omg-coverage-fixture";
                        let success_checkout = client.build_dir.join(success);
                        std::fs::create_dir_all(&success_checkout)?;
                        std::fs::write(
                            success_checkout.join("PKGBUILD"),
                            "pkgname=omg-coverage-wave-fixture\npkgver=1\npkgrel=1\npkgdesc='Inert OMG parallel wave fixture'\narch=('any')\nlicense=('MIT')\npackage() { install -Dm644 /dev/null \"$pkgdir/usr/share/omg-coverage-wave-fixture/empty\"; printf 'wave-success-complete\\n' >&2; }\n",
                        )
                        .expect("write the successful parallel-wave fixture recipe");
                        std::fs::write(
                            success_checkout.join(".SRCINFO"),
                            "pkgbase = omg-coverage-wave-fixture\n\tpkgdesc = Inert OMG parallel wave fixture\n\tpkgver = 1\n\tpkgrel = 1\n\tarch = any\n\tlicense = MIT\n\npkgname = omg-coverage-wave-fixture\n",
                        )
                        .expect("write the successful parallel-wave fixture metadata");
                        let client = Arc::new(client);
                        let builder = ParallelBuilder::new(Arc::clone(&client), 2);
                        let empty = builder
                            .build_level(1, 1, &[], &HashMap::new(), &mut HashMap::new(), None)
                            .await?;
                        assert_eq!(empty.succeeded_output_count(), 0);
                        assert_eq!(empty.failed_output_count(), 0);
                        assert_eq!(empty.skipped_output_count(), 0);
                        assert!(empty.failures().next().is_none());
                        assert!(empty.skipped_outputs().is_empty());

                        let packages = vec![failure.to_owned(), success.to_owned()];
                        let mut jobs = HashMap::new();
                        let mut authorizations = HashMap::new();
                        let success_source = ReviewedSource::capture(&success_checkout)?.digest;
                        for package in &packages {
                            let checkout = client.build_dir.join(package);
                            let outputs = vec![package.clone()];
                            let source = ReviewedSource::capture(&checkout)?;
                            let dependencies = check_dependencies_from_metadata(source.required_srcinfo("fixture")?.as_ref(), &outputs)?;
                            anyhow::ensure!(
                                dependencies.missing.is_empty() && dependencies.package_outputs == outputs,
                                "parallel fixture must never require dependency installation"
                            );
                            jobs.insert(package.clone(), BuildJob::new(package.clone(), Vec::new()));
                            authorizations.insert(
                                package.clone(),
                                AuthorizedBuild {
                                    lifecycle_guard: client.acquire_build_lifecycle().await?,
                                    package: package.clone(),
                                    requested_outputs: outputs,
                                    reviewed_digest: ReviewedSource::capture(&checkout)?,
                                },
                            );
                        }
                        std::fs::remove_file(client.build_log_path(failure))?;
                        let audit_path = paths::data_dir().join("audit/audit.jsonl");
                        let before = std::fs::read_to_string(&audit_path)?;
                        let error = builder
                            .build_level(1, 1, &packages, &jobs, &mut authorizations, None)
                            .await
                            .expect_err("a collected native archive must reach inert installation refusal");
                        assert!(authorizations.is_empty(), "both native jobs must be consumed");
                        assert!(
                            error.chain().any(|cause| {
                                cause.to_string().lines().next()
                                    == Some("Privilege elevation not supported in development mode.")
                            }),
                            "{error:#}"
                        );
                        let success_log = std::fs::read_to_string(client.build_log_path(success))?;
                        assert!(success_log.contains("wave-success-complete"), "{success_log}");
                        let failure_log = std::fs::read_to_string(client.build_log_path(failure))?;
                        assert!(
                            failure_log.contains("intentional-fixture-failure"),
                            "{failure_log}"
                        );
                        let after = std::fs::read_to_string(audit_path)?;
                        let entries = after
                            .strip_prefix(&before)
                            .context("native fixture audit must retain the pre-wave prefix")?
                            .lines()
                            .map(serde_json::from_str::<crate::core::security::audit::AuditEntry>)
                            .collect::<std::result::Result<Vec<_>, _>>()?;
                        assert_eq!(
                            entries.iter().filter(|entry| {
                                entry.description.starts_with("Package operation aur_inspection: succeeded;")
                                    && entry.resource.contains(&format!("source_manifest_sha256={success_source}"))
                                    && entry.resource.contains(&format!("{success} 1-1 archive_sha256="))
                            }).count(),
                            2,
                            "both native archives must be inspected for the new wave source: {entries:?}"
                        );
                        assert!(
                            entries.iter().any(|entry| {
                                entry.description.starts_with("Package operation aur_paired_build: succeeded;")
                                    && entry.resource.contains(&format!("source_manifest_sha256={success_source}"))
                                    && entry.resource.contains(&format!("outputs={success}"))
                                    && entry.resource.contains("result=exact-match")
                            }),
                            "successful wave fixture must complete independent exact-match verification: {entries:?}"
                        );
                        Ok(())
                    })
            },
        )
    }

    #[test]
    #[ignore = "requires the disposable, network-isolated Arch coverage container"]
    fn native_isolated_history_requires_hardened_review() -> Result<()> {
        anyhow::ensure!(
            std::env::var("OMG_AUR_NATIVE_FIXTURE").as_deref() == Ok("isolated-container")
                && !crate::core::is_root(),
            "history fixture requires the unprivileged isolated container"
        );
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "package_managers::aur::client::tests::attended_review_requires_hardened_confirmation_even_with_yes",
                "--nocapture",
            ])
            .env("OMG_AUR_HISTORY_FIXTURE", "1")
            .output()?;
        let diagnostic = format!(
            "history fixture failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        anyhow::ensure!(output.status.success(), "{diagnostic}");
        Ok(())
    }

    #[tokio::test]
    async fn attended_review_requires_hardened_confirmation_even_with_yes() -> Result<()> {
        if Settings::rerun_test_unprivileged(
            "package_managers::aur::client::tests::attended_review_requires_hardened_confirmation_even_with_yes",
        ) {
            return Ok(());
        }
        const MODE: &str = "OMG_AUR_REVIEW_PTY_MODE";
        if let Ok(mode) = std::env::var(MODE) {
            let history = matches!(
                mode.as_str(),
                "history" | "history-accept-failing-build" | "history-accept-rebuilt-archive"
            );
            let directory = if history {
                anyhow::ensure!(
                    std::env::var("OMG_AUR_NATIVE_FIXTURE").as_deref() == Ok("isolated-container"),
                    "historical fixture requires the isolated container"
                );
                anyhow::ensure!(
                    std::env::var_os("OMG_CACHE_DIR")
                        .is_some_and(|path| Path::new(&path).is_absolute()),
                    "historical fixture requires an absolute private cache"
                );
                let cache = paths::cache_dir();
                std::fs::create_dir_all(&cache).expect("create private fixture cache");
                tempfile::tempdir_in(cache)?
            } else {
                tempfile::tempdir()?
            };
            let pkgbuild = directory.path().join("PKGBUILD");
            std::fs::write(&pkgbuild, "pkgname=demo\n").expect("write fixture file");
            std::fs::write(directory.path().join(".SRCINFO"), "pkgbase = demo\n")
                .expect("write fixture file");
            crate::core::privilege::set_yes_flag(true);
            let profile = match mode.as_str() {
                "standard" | "authorize" => crate::config::AurSecurityProfile::Standard,
                _ => crate::config::AurSecurityProfile::Hardened,
            };
            if history {
                let remotes_root = directory.path().join("aur-remotes");
                let bare_repo = remotes_root.join("demo.git");
                let seed_repo = directory.path().join("demo-seed");
                std::fs::create_dir_all(&remotes_root)?;
                let run_git = |args: &[&std::ffi::OsStr]| {
                    let out = std::process::Command::new(
                        crate::core::privilege::root_controlled_program_path("git")
                            .expect("system git"),
                    )
                    .args(args)
                    .output()
                    .expect("run git");
                    assert!(out.status.success());
                };
                run_git(&["init".as_ref(), "--bare".as_ref(), bare_repo.as_os_str()]);
                run_git(&[
                    "-C".as_ref(),
                    bare_repo.as_os_str(),
                    "config".as_ref(),
                    "uploadpack.allowFilter".as_ref(),
                    "true".as_ref(),
                ]);
                run_git(&["init".as_ref(), seed_repo.as_os_str()]);
                run_git(&[
                    "-C".as_ref(),
                    seed_repo.as_os_str(),
                    "config".as_ref(),
                    "user.name".as_ref(),
                    "Fixture".as_ref(),
                ]);
                run_git(&[
                    "-C".as_ref(),
                    seed_repo.as_os_str(),
                    "config".as_ref(),
                    "user.email".as_ref(),
                    "fixture@example.invalid".as_ref(),
                ]);
                let pkgbuild_body = if mode == "history-accept-rebuilt-archive" {
                    "pkgname=demo\npkgver=1\npkgrel=1\narch=(any)\npkgdesc=\"Inert historical release fixture\"\nlicense=(MIT)\npackage() { install -Dm644 /dev/null \"$pkgdir/usr/share/demo/empty\"; }\n"
                } else {
                    "pkgname=demo\npkgver=1\npkgrel=1\narch=(any)\npackage() { printf \"intentional-history-fixture-failure\\n\" >&2; return 1; }\n"
                };
                std::fs::write(seed_repo.join("PKGBUILD"), pkgbuild_body)?;
                std::fs::write(
                    seed_repo.join(".SRCINFO"),
                    "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = demo\n",
                )
                .expect("write srcinfo");
                run_git(&[
                    "-C".as_ref(),
                    seed_repo.as_os_str(),
                    "add".as_ref(),
                    "PKGBUILD".as_ref(),
                    ".SRCINFO".as_ref(),
                ]);
                run_git(&[
                    "-C".as_ref(),
                    seed_repo.as_os_str(),
                    "commit".as_ref(),
                    "-m".as_ref(),
                    "seed history".as_ref(),
                ]);
                run_git(&[
                    "-C".as_ref(),
                    seed_repo.as_os_str(),
                    "push".as_ref(),
                    bare_repo.as_os_str(),
                    "HEAD:refs/heads/master".as_ref(),
                ]);
                run_git(&[
                    "-C".as_ref(),
                    bare_repo.as_os_str(),
                    "symbolic-ref".as_ref(),
                    "HEAD".as_ref(),
                    "refs/heads/master".as_ref(),
                ]);

                let mut settings = Settings::default();
                settings.aur.security_profile = profile;
                let client = AurClient {
                    build_dir: directory.path().join("build"),
                    settings,
                    package_base_locks: Arc::new(dashmap::DashMap::new()),
                    attended: None,
                };
                let remote_base = format!("file://{}", remotes_root.display());
                let _ = client.downgrade_from_history("bad name!", "1-1").await;
                let error = client
                    .downgrade_from_history_from("demo", "1-1", &remote_base)
                    .await
                    .expect_err("historical fixture must not install a package");
                if mode == "history" {
                    assert!(
                        error.to_string().contains("Build aborted by user"),
                        "{error:#}"
                    );
                    println!("REVIEW_DECLINED");
                } else if mode == "history-accept-failing-build" {
                    assert!(
                        error
                            .to_string()
                            .contains("Historical build of demo 1-1 failed"),
                        "{error:#}"
                    );
                    let log = std::fs::read_to_string(client.build_log_path("demo"))?;
                    assert!(log.contains("intentional-history-fixture-failure"), "{log}");
                    println!("HISTORY_BUILD_FAILED");
                } else {
                    assert!(
                        error.chain().any(|cause| {
                            cause.to_string().lines().next()
                                == Some("Privilege elevation not supported in development mode.")
                        }),
                        "rebuilt archive must reach the installation boundary: {error:#}"
                    );
                    let audit =
                        std::fs::read_to_string(paths::data_dir().join("audit/audit.jsonl"))
                            .expect("read the isolated rollback audit log");
                    let entries = audit
                        .lines()
                        .map(serde_json::from_str::<crate::core::security::audit::AuditEntry>)
                        .collect::<std::result::Result<Vec<_>, _>>()
                        .expect("parse the rollback audit records");
                    assert!(
                        entries.iter().any(|entry| {
                            entry
                                .description
                                .starts_with("Package operation aur_paired_build: succeeded;")
                                && entry.resource.contains("outputs=demo")
                                && entry.resource.contains("result=exact-match")
                        }),
                        "the historical archive must reproduce exactly: {entries:?}"
                    );
                    println!("HISTORY_ARCHIVE_VERIFIED");
                }
            } else if mode == "authorize" {
                let remotes_root = directory.path().join("aur-remotes");
                let bare_repo = remotes_root.join("demo.git");
                let seed_repo = directory.path().join("demo-seed");
                std::fs::create_dir_all(&remotes_root)?;
                let run_git = |args: &[&std::ffi::OsStr]| {
                    let out = std::process::Command::new(
                        crate::core::privilege::root_controlled_program_path("git")
                            .expect("system git"),
                    )
                    .args(args)
                    .output()
                    .expect("run git");
                    assert!(out.status.success());
                };
                run_git(&["init".as_ref(), "--bare".as_ref(), bare_repo.as_os_str()]);
                run_git(&["init".as_ref(), seed_repo.as_os_str()]);
                run_git(&[
                    "-C".as_ref(),
                    seed_repo.as_os_str(),
                    "config".as_ref(),
                    "user.name".as_ref(),
                    "Fixture".as_ref(),
                ]);
                run_git(&[
                    "-C".as_ref(),
                    seed_repo.as_os_str(),
                    "config".as_ref(),
                    "user.email".as_ref(),
                    "fixture@example.invalid".as_ref(),
                ]);
                std::fs::write(seed_repo.join("PKGBUILD"), "pkgname=demo\n")?;
                std::fs::write(seed_repo.join(".SRCINFO"), "pkgbase = demo\n")?;
                run_git(&[
                    "-C".as_ref(),
                    seed_repo.as_os_str(),
                    "add".as_ref(),
                    "PKGBUILD".as_ref(),
                    ".SRCINFO".as_ref(),
                ]);
                run_git(&[
                    "-C".as_ref(),
                    seed_repo.as_os_str(),
                    "commit".as_ref(),
                    "-m".as_ref(),
                    "seed".as_ref(),
                ]);
                run_git(&[
                    "-C".as_ref(),
                    seed_repo.as_os_str(),
                    "push".as_ref(),
                    bare_repo.as_os_str(),
                    "HEAD:refs/heads/master".as_ref(),
                ]);
                run_git(&[
                    "-C".as_ref(),
                    bare_repo.as_os_str(),
                    "symbolic-ref".as_ref(),
                    "HEAD".as_ref(),
                    "refs/heads/master".as_ref(),
                ]);
                let client = AurClient {
                    build_dir: directory.path().join("build"),
                    settings: Settings::default(),
                    package_base_locks: Arc::new(dashmap::DashMap::new()),
                    attended: None,
                };
                let authorized = client
                    .authorize_package_outputs_from(
                        "demo",
                        &["demo".to_owned()],
                        &remotes_root.to_string_lossy(),
                    )
                    .await?;
                authorized
                    .reviewed_digest
                    .verify(&client.build_dir.join("demo"))?;
                println!("REVIEW_ACCEPTED");
            } else {
                let result = AurClient::review_pkgbuild(
                    "demo",
                    &pkgbuild,
                    profile,
                    console::user_attended(),
                )
                .await;
                if mode == "standard" {
                    result?.verify(directory.path())?;
                    println!("REVIEW_ACCEPTED");
                } else {
                    let error = result.expect_err("declining hardened review must abort");
                    assert!(
                        error.to_string().contains("Build aborted by user"),
                        "{error:#}"
                    );
                    println!("REVIEW_DECLINED");
                }
            }
            return Ok(());
        }

        // The child owns its terminal and global --yes flag. Input is sent only
        // after the prompt appears, so an unexpected skipped prompt fails.
        let driver = r#"
import errno, os, pty, select, shutil, signal, subprocess, sys, tempfile, time
mode, executable, test_name = sys.argv[1:]
os.environ['OMG_AUR_REVIEW_PTY_MODE'] = mode
fixture = tempfile.mkdtemp(prefix='omg-review-pty-')
with open(os.path.join(fixture, 'git'), 'w') as script:
    script.write('''#!/bin/sh
set -eu
sha=0123456789abcdef0123456789abcdef01234567
if [ "$1" = clone ] && [ "$#" -eq 5 ] && [ "$2" = --filter=blob:none ] && [ "$3" = -- ] && [ "$4" = https://aur.archlinux.org/demo.git ]; then
    case "$5" in */_rollback/demo-*) exit 0;; *) exit 1;; esac
fi
if [ "$#" -ge 4 ] && [ "$1" = -C ]; then
    case "$2" in */_rollback/demo-*) ;; *) exit 1;; esac
    if [ "$#" -eq 6 ] && [ "$3" = log ] && [ "$4" = --no-show-signature ] && [ "$5" = --format=%H ] && [ "$6" = --max-count=10001 ]; then
        printf '%s\\n' "$sha"
        exit 0
    fi
    if [ "$#" -eq 4 ] && [ "$3" = cat-file ] && [ "$4" = --batch ]; then
        payload=$(printf 'pkgbase = demo\\npkgver = 1\\npkgrel = 1\\narch = any\\npkgname = demo\\n')
        while IFS= read -r spec; do
            if [ "$spec" = "${sha}:.SRCINFO" ]; then
                printf '%s blob %s\\n%s\\n\\n' "$sha" "$((${#payload} + 1))" "$payload"
            else
                printf '%s missing\\n' "$spec"
            fi
        done
        exit 0
    fi
    if [ "$#" -eq 5 ] && [ "$3" = checkout ] && [ "$4" = --detach ] && [ "$5" = "$sha" ]; then
        printf 'pkgname=demo\\npkgver=1\\npkgrel=1\\narch=(any)\\n' > "$2/PKGBUILD"
        if [ "$OMG_AUR_REVIEW_PTY_MODE" = history-accept-rebuilt-archive ]; then
            printf 'pkgdesc="Inert historical release fixture"\\nlicense=(MIT)\\npackage() { install -Dm644 /dev/null "$pkgdir/usr/share/demo/empty"; }\\n' >> "$2/PKGBUILD"
        else
            printf 'package() { printf "intentional-history-fixture-failure\\\\n" >&2; return 1; }\\n' >> "$2/PKGBUILD"
        fi
        printf 'pkgbase = demo\\npkgver = 1\\npkgrel = 1\\narch = any\\npkgname = demo\\n' > "$2/.SRCINFO"
        exit 0
    fi
    exit 1
fi
[ "$#" -eq 6 ] && [ "$1" = clone ] && [ "$2" = --depth=1 ] && [ "$3" = --filter=blob:none ] && [ "$4" = -- ] && [ "$5" = https://aur.archlinux.org/demo.git ]
mkdir "$6"
printf 'pkgname=demo\\n' > "$6/PKGBUILD"
printf 'pkgbase = demo\\n' > "$6/.SRCINFO"
''')
os.chmod(os.path.join(fixture, 'git'), 0o700)
if mode == 'git-contract':
    try:
        checkout = os.path.join(fixture, '_rollback', 'demo-contract')
        os.makedirs(checkout)
        git = os.path.join(fixture, 'git')
        sha = '0123456789abcdef0123456789abcdef01234567'
        bounded_log = ['log', '--no-show-signature', '--format=%H', '--max-count=10001']
        commands = [
            (bounded_log, None, True),
            (['log', '--format=%H'], None, False),
            (bounded_log[:-1], None, False),
            (['log', '--format=%H', '--max-count=10001'], None, False),
            (bounded_log[:-1] + ['--max-count=10002'], None, False),
            (['cat-file', '--batch'], (sha + ':.SRCINFO\n').encode(), True),
            (['cat-file', '--batch'], b'fixture-commit:.SRCINFO\n', True),
            (['checkout', '--detach', sha], None, True),
            (['checkout', '--detach', 'fixture-commit'], None, False),
        ]
        for arguments, stdin_bytes, accepted in commands:
            result = subprocess.run([git, '-C', checkout] + arguments,
                                    input=stdin_bytes, capture_output=True, timeout=5)
            if (result.returncode == 0) != accepted:
                raise RuntimeError('Git fixture contract mismatch for ' + repr(arguments) +
                                   ': status=' + str(result.returncode) +
                                   ' stderr=' + repr(result.stderr))
            if arguments == bounded_log and result.stdout != (sha + '\n').encode():
                raise RuntimeError('Git fixture must emit one full commit ID: ' + repr(result.stdout))
            if arguments == ['cat-file', '--batch'] and stdin_bytes == (sha + ':.SRCINFO\n').encode():
                if b' blob 63\n' not in result.stdout or b'pkgver = 1\n' not in result.stdout:
                    raise RuntimeError('Git fixture must emit historical metadata blob: ' + repr(result.stdout))
            if arguments == ['cat-file', '--batch'] and stdin_bytes == b'fixture-commit:.SRCINFO\n':
                if result.stdout != b'fixture-commit:.SRCINFO missing\n':
                    raise RuntimeError('Git fixture must report unknown commit as missing: ' + repr(result.stdout))
        with open(os.path.join(checkout, 'PKGBUILD')) as recipe:
            if 'intentional-history-fixture-failure' not in recipe.read():
                raise RuntimeError('Git fixture must preserve the intentional build failure')
        print('GIT_FIXTURE_CONTRACT_PASSED ' + str(len(commands)) + ' commands')
    finally:
        shutil.rmtree(fixture)
    sys.exit(0)
pid, fd = pty.fork()
if pid == 0:
    os.environ['PATH'] = fixture + ':/usr/bin:/bin'
    if mode == 'history-accept-rebuilt-archive':
        os.environ['CARGO_PRIMARY_PACKAGE'] = '1'
        os.environ['OMG_DATA_DIR'] = fixture
        os.environ['OMG_SOCKET_PATH'] = os.path.join(fixture, 'absent.sock')
    os.execv(executable, [executable, '--exact', test_name, '--nocapture'])
approval = {
    'hardened': (b'n\n', b'REVIEW_DECLINED'),
    'history': (b'n\n', b'REVIEW_DECLINED'),
    'history-accept-failing-build': (b'y\n', b'HISTORY_BUILD_FAILED'),
    'history-accept-rebuilt-archive': (b'y\n', b'HISTORY_ARCHIVE_VERIFIED'),
}.get(mode)
output = bytearray()
sent = False
deadline = time.monotonic() + 45
status = None
try:
    while time.monotonic() < deadline:
        readable, _, _ = select.select([fd], [], [], 0.1)
        if readable:
            try:
                chunk = os.read(fd, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                chunk = b''
            output.extend(chunk)
            if len(output) > 1024 * 1024:
                raise RuntimeError('review output exceeded limit')
            if approval and not sent and b'Build demo from this PKGBUILD?' in output:
                os.write(fd, approval[0])
                sent = True
        done, child_status = os.waitpid(pid, os.WNOHANG)
        if done:
            status = child_status
            while True:
                try:
                    chunk = os.read(fd, 4096)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    break
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > 1024 * 1024:
                    raise RuntimeError('review output exceeded limit')
            break
    else:
        raise RuntimeError('review child timed out')
    expected = approval[1] if approval else b'REVIEW_ACCEPTED'
    if (os.waitstatus_to_exitcode(status) != 0 or expected not in output or
            (approval and not sent) or
            (expected != b'REVIEW_DECLINED' and b'REVIEW_DECLINED' in output)):
        raise RuntimeError('review child failed or did not show the expected prompt')
finally:
    if status is None:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    os.close(fd)
    shutil.rmtree(fixture)
    sys.stdout.buffer.write(output)
"#;
        let mut modes = vec!["git-contract", "standard", "hardened", "authorize"];
        if std::env::var("OMG_AUR_HISTORY_FIXTURE").as_deref() == Ok("1") {
            modes.extend([
                "history",
                "history-accept-failing-build",
                "history-accept-rebuilt-archive",
            ]);
        }
        for mode in modes {
            let output = std::process::Command::new("python3")
                .args(["-c", driver, mode])
                .arg(std::env::current_exe()?)
                .arg("package_managers::aur::client::tests::attended_review_requires_hardened_confirmation_even_with_yes")
                .output()?;
            let diagnostic = format!(
                "{mode} review fixture failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(output.status.success(), "{diagnostic}");
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires the disposable, network-isolated Arch coverage container"]
    async fn native_isolated_dynamic_history_pairs_reviewed_source() -> Result<()> {
        const CASE: &str = "package_managers::aur::client::tests::native_isolated_dynamic_history_pairs_reviewed_source";
        const CHILD: &str = "OMG_AUR_DYNAMIC_HISTORY_FIXTURE_DIR";
        anyhow::ensure!(
            std::env::var("OMG_AUR_NATIVE_FIXTURE").as_deref() == Ok("isolated-container")
                && !crate::core::is_root(),
            "dynamic history fixture requires the unprivileged isolated container"
        );
        if let Some(fixture) = std::env::var_os(CHILD) {
            let mut settings = Settings::default();
            settings.aur.security_profile = AurSecurityProfile::Hardened;
            let client = AurClient {
                build_dir: PathBuf::from(fixture).join("build"),
                settings,
                package_base_locks: Arc::new(dashmap::DashMap::new()),
                attended: None,
            };
            let rebuilt = client
                .rebuild_from_history_with_install_from(
                    "demo",
                    "1-1",
                    AUR_GIT_URL,
                    async |batches, _| {
                        assert_eq!(batches.len(), 1);
                        assert_eq!(batches[0].len(), 1);
                        Ok(())
                    },
                )
                .await?;
            assert_eq!(rebuilt, "2-1");
            println!("HISTORY_DYNAMIC_VERSION_VERIFIED");
            return Ok(());
        }

        let fixture = tempfile::tempdir_in(paths::cache_dir())?;
        let repo = fixture.path().join("source");
        std::fs::create_dir(&repo)?;
        let pkgbuild = "pkgname=demo\npkgver=1\npkgrel=1\narch=(any)\npkgdesc='Historical release fixture'\nlicense=(MIT)\npkgver() { echo 2; }\npackage() { install -Dm644 /dev/null \"$pkgdir/usr/share/demo/empty\"; }\n";
        let srcinfo =
            "pkgbase = demo\n\tpkgver = 1\n\tpkgrel = 1\n\tarch = any\n\npkgname = demo\n";
        std::fs::write(repo.join("PKGBUILD"), pkgbuild)?;
        std::fs::write(repo.join(".SRCINFO"), srcinfo)?;
        let git = crate::core::privilege::root_controlled_program_path("git")?;
        let run_git = |args: &[&str]| -> Result<()> {
            let output = std::process::Command::new(&git)
                .current_dir(&repo)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .output()?;
            let stderr = String::from_utf8_lossy(&output.stderr);
            anyhow::ensure!(
                output.status.success(),
                "fixture git {args:?} failed: {stderr}"
            );
            Ok(())
        };
        run_git(&["init", "--quiet", "--template="])?;
        run_git(&["add", "--", "PKGBUILD", ".SRCINFO"])?;
        run_git(&[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "--quiet",
            "--message",
            "Historical package fixture",
        ])?;
        let git_config_path = fixture.path().join("gitconfig");
        let git_config = format!(
            "[url \"file://{}\"]\n\tinsteadOf = https://aur.archlinux.org/demo.git\n",
            repo.display(),
        );
        std::fs::write(&git_config_path, git_config)?;

        let terminal_driver = r"
import errno, os, pty, select, signal, sys, time

pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])

output = bytearray()
approved = False
reaped = False
deadline = time.monotonic() + 25
try:
    while time.monotonic() < deadline:
        if not select.select([fd], [], [], 0.1)[0]:
            continue
        try:
            data = os.read(fd, 4096)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            break
        if not data:
            break
        output.extend(data)
        if len(output) > 1024 * 1024:
            raise RuntimeError('dynamic history fixture output exceeded limit')
        if not approved and b'Build demo from this PKGBUILD?' in output:
            os.write(fd, b'y\n')
            approved = True
    else:
        raise RuntimeError('dynamic history review timed out')
    _, status = os.waitpid(pid, 0)
    reaped = True
    if (os.waitstatus_to_exitcode(status) != 0 or not approved
            or b'Installing demo 2-1' not in output
            or b'HISTORY_DYNAMIC_VERSION_VERIFIED' not in output):
        raise RuntimeError('dynamic history review did not reach the approved install boundary')
finally:
    if not reaped:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    os.close(fd)
    sys.stdout.buffer.write(output)
";
        let output = std::process::Command::new("python3")
            .args(["-c", terminal_driver])
            .arg(std::env::current_exe()?)
            .args(["--exact", CASE, "--include-ignored", "--nocapture"])
            .env(CHILD, fixture.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", git_config_path)
            .env("CARGO_PRIMARY_PACKAGE", "1")
            .env("OMG_DATA_DIR", fixture.path())
            .env("OMG_SOCKET_PATH", fixture.path().join("absent.sock"))
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::ensure!(
            output.status.success(),
            "dynamic history fixture failed:\n{stdout}\n{stderr}"
        );
        println!("{stdout}");
        Ok(())
    }

    fn with_private_admission_fixture(
        test: &str,
        body: impl FnOnce(&tokio::runtime::Runtime, &Path) -> Result<()>,
    ) -> Result<()> {
        if Settings::rerun_test_unprivileged(test) || crate::core::testing::run_isolated_test(test)
        {
            return Ok(());
        }
        let fixture = private_fixture_dir()?;
        let configuration = fixture.path().join("config");
        let data = fixture.path().join("data");
        let cache = fixture.path().join("cache");
        let socket = fixture.path().join("absent.sock");
        for directory in [&configuration, &data, &cache] {
            std::fs::create_dir(directory)?;
        }
        temp_env::with_vars(
            [
                ("OMG_CONFIG_DIR", Some(configuration.as_os_str())),
                ("OMG_DATA_DIR", Some(data.as_os_str())),
                ("OMG_CACHE_DIR", Some(cache.as_os_str())),
                ("OMG_SOCKET_PATH", Some(socket.as_os_str())),
                ("CARGO_PRIMARY_PACKAGE", Some(std::ffi::OsStr::new("1"))),
            ],
            || {
                std::fs::write(
                    configuration.join("config.toml"),
                    "[aur]\nsecurity_profile = 'standard'\n",
                )
                .expect("write the isolated Standard AUR profile");
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                body(&runtime, fixture.path())
            },
        )
    }

    #[test]
    fn archive_admission_enforces_profile_and_binds_paired_cache_to_it() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::archive_admission_enforces_profile_and_binds_paired_cache_to_it";
        with_private_admission_fixture(TEST, |runtime, fixture| {
            runtime.block_on(async {
                let checkout = tempfile::tempdir_in(fixture)?;
                std::fs::write(checkout.path().join("PKGBUILD"), "pkgname=demo\n")
                    .expect("write fixture file");
                std::fs::write(
                    checkout.path().join(".SRCINFO"),
                    "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\ninstall = demo.install\npkgname = demo\n",
                )
                .expect("write fixture file");
                let hook = "post_install() { :; }\n";
                std::fs::write(checkout.path().join("demo.install"), hook).expect("write fixture file");
                let source = ReviewedSource::capture(checkout.path())?;
                let archives = tempfile::Builder::new()
                    .permissions(std::fs::Permissions::from_mode(0o700))
                    .tempdir_in(fixture)?;
                let archive = archives.path().join("demo-1-1-any.pkg.tar.gz");
                let info = "pkgname = demo\npkgbase = demo\npkgver = 1-1\n";
                write_pkg_archive(&archive, info, Some(hook));
                let invocation = tempfile::tempdir_in(fixture)?;
                let env = MakepkgEnv {
                    pkgdest: invocation.path().join("pkg"),
                    srcdest: invocation.path().join("src"),
                    builddir: invocation.path().join("build"),
                    _invocation: invocation,
                    makeflags: String::new(),
                    compiler_cache_dirs: Vec::new(),
                    extra_env: Vec::new(),
                    pgp_home: None,
                };
                let mut client = AurClient {
                    build_dir: checkout.path().to_path_buf(),
                    settings: Settings::default(),
                    package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
                };
                let inspection = artifact_inspector::inspect_archive(&archive)?.into_inspection();
                for old_version in [3, 4, 5] {
                    let mut old_policy = inspection.clone();
                    old_policy.policy_version = old_version;
                    assert_ne!(
                        client.paired_build_cache_key(&source, &env, std::slice::from_ref(&old_policy)),
                        client.paired_build_cache_key(&source, &env, std::slice::from_ref(&inspection)),
                        "a policy-{old_version} paired-build proof must not authorize the current archive policy"
                    );
                }
                let standard_key =
                    client.paired_build_cache_key(&source, &env, std::slice::from_ref(&inspection));
                client.settings.aur.security_profile = crate::config::AurSecurityProfile::Hardened;
                let hardened_key =
                    client.paired_build_cache_key(&source, &env, std::slice::from_ref(&inspection));
                assert_ne!(
                    standard_key, hardened_key,
                    "a proof under one profile must not authorize another"
                );
                let error = client
                    .authorize_with_paired_build(
                        std::slice::from_ref(&archive),
                        &source,
                        "demo",
                        &["demo".to_owned()],
                        &["demo".to_owned()],
                        true,
                        checkout.path(),
                        &env,
                    )
                    .await
                    .expect_err("hardened admission must reject an install hook before rebuilding");
                assert!(
                    error.to_string().contains("Hardened AUR profile rejects"),
                    "{error:#}"
                );
                client.settings.aur.review_pkgbuild = false;
                let error = client
                    .run_build(checkout.path(), &env, "demo", &source)
                    .await
                    .expect_err("an invalid hardened configuration must fail before running a build");
                assert!(
                    error.to_string().contains("requires build_method"),
                    "{error:#}"
                );
                Ok(())
            })
        })
    }

    #[test]
    fn standard_admission_accepts_an_ordinary_archive_without_rebuild() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::standard_admission_accepts_an_ordinary_archive_without_rebuild";
        with_private_admission_fixture(TEST, |runtime, fixture| {
            runtime.block_on(async {
                let checkout = tempfile::tempdir_in(fixture)?;
                std::fs::write(checkout.path().join("PKGBUILD"), "pkgname=demo\n")
                    .expect("write fixture file");
                std::fs::write(
                    checkout.path().join(".SRCINFO"),
                    "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = demo\n",
                )
                .expect("write fixture file");
                let source = ReviewedSource::capture(checkout.path())?;
                let archives = tempfile::Builder::new()
                    .permissions(std::fs::Permissions::from_mode(0o700))
                    .tempdir_in(fixture)?;
                let archive = archives.path().join("demo-1-1-any.pkg.tar.gz");
                write_pkg_archive(
                    &archive,
                    "pkgname = demo\npkgbase = demo\npkgver = 1-1\n",
                    None,
                );
                let invocation = tempfile::tempdir_in(fixture)?;
                let env = MakepkgEnv {
                    pkgdest: invocation.path().join("pkg"),
                    srcdest: invocation.path().join("src"),
                    builddir: invocation.path().join("build"),
                    _invocation: invocation,
                    makeflags: String::new(),
                    compiler_cache_dirs: Vec::new(),
                    extra_env: Vec::new(),
                    pgp_home: None,
                };
                let client = AurClient {
                    build_dir: checkout.path().to_path_buf(),
                    settings: Settings::default(),
                    package_base_locks: Arc::new(dashmap::DashMap::new()),
                    attended: None,
                };
                let accepted = client
                    .authorize_with_paired_build(
                        std::slice::from_ref(&archive),
                        &source,
                        "demo",
                        &["demo".to_owned()],
                        &["demo".to_owned()],
                        true,
                        checkout.path(),
                        &env,
                    )
                    .await?;
                assert_eq!(accepted.len(), 1);
                assert_eq!(
                    artifact_inspector::inspect_archive(&accepted.archives[0].snapshot.path())?
                        .into_inspection()
                        .package_name,
                    "demo"
                );
                let journal = fixture.join("data/audit/audit.jsonl");
                assert!(
                    journal.is_file(),
                    "missing AUR inspection audit journal {journal:?}"
                );
                let audit = std::fs::read_to_string(&journal)?;
                assert!(audit.contains("aur_inspection"), "{audit}");
                assert!(audit.contains("succeeded"), "{audit}");
                Ok(())
            })
        })
    }

    #[test]
    fn standard_build_is_rejected_after_current_profile_becomes_hardened() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::standard_build_is_rejected_after_current_profile_becomes_hardened";
        with_private_admission_fixture(TEST, |runtime, fixture| {
            runtime.block_on(async {
                let checkout = tempfile::tempdir_in(fixture)?;
                std::fs::write(checkout.path().join("PKGBUILD"), "pkgname=demo\n")
                    .expect("write fixture file");
                std::fs::write(
                    checkout.path().join(".SRCINFO"),
                    "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = demo\n",
                )
                .expect("write fixture file");
                let source = ReviewedSource::capture(checkout.path())?;
                let archives = tempfile::Builder::new()
                    .permissions(std::fs::Permissions::from_mode(0o700))
                    .tempdir_in(fixture)?;
                let archive = archives.path().join("demo-1-1-any.pkg.tar.gz");
                write_pkg_archive(
                    &archive,
                    "pkgname = demo\npkgbase = demo\npkgver = 1-1\n",
                    None,
                );
                let invocation = tempfile::tempdir_in(fixture)?;
                let env = MakepkgEnv {
                    pkgdest: invocation.path().join("pkg"),
                    srcdest: invocation.path().join("src"),
                    builddir: invocation.path().join("build"),
                    _invocation: invocation,
                    makeflags: String::new(),
                    compiler_cache_dirs: Vec::new(),
                    extra_env: Vec::new(),
                    pgp_home: None,
                };
                let client = AurClient {
                    build_dir: checkout.path().to_path_buf(),
                    settings: Settings::default(),
                    package_base_locks: Arc::new(dashmap::DashMap::new()),
                    attended: None,
                };
                let accepted = client
                    .authorize_with_paired_build(
                        std::slice::from_ref(&archive),
                        &source,
                        "demo",
                        &["demo".to_owned()],
                        &["demo".to_owned()],
                        true,
                        checkout.path(),
                        &env,
                    )
                    .await?;
                let journal = fixture.join("data/audit/audit.jsonl");
                assert!(
                    journal.is_file(),
                    "missing AUR inspection audit journal {journal:?}"
                );
                let audit = std::fs::read_to_string(&journal)?;
                assert!(audit.contains("aur_inspection"), "{audit}");
                assert!(audit.contains("succeeded"), "{audit}");
                std::fs::write(
                    fixture.join("config/config.toml"),
                    "[aur]\nsecurity_profile = 'hardened'\n",
                )
                .expect("switch the isolated fixture to the Hardened AUR profile");
                let error = AurClient::install_built_packages_with_attended(
                    std::slice::from_ref(&accepted),
                    None,
                    console::user_attended(),
                )
                .await
                .expect_err("standard build evidence must not satisfy the newly hardened profile");
                assert!(
                    error
                        .to_string()
                        .contains("built under the Standard AUR profile"),
                    "{error:#}"
                );
                let wave_archive =
                    AuthorizedArchive::from_snapshot(ArchiveSnapshot::capture(&archive)?)?;
                let wave = [
                    BuiltPackages {
                        archives: vec![wave_archive],
                        profile: AurSecurityProfile::Hardened,
                        requested_outputs: BTreeSet::from(["demo".to_owned()]),
                    },
                    accepted,
                ];
                let error = AurClient::install_built_packages_with_attended(
                    &wave,
                    None,
                    console::user_attended(),
                )
                .await
                .expect_err("a hardened first batch must not authorize a standard second batch");
                assert!(
                    error
                        .to_string()
                        .contains("built under the Standard AUR profile"),
                    "{error:#}"
                );
                Ok(())
            })
        })
    }

    fn write_review_repository(
        database: &Path,
        repository: &str,
        version: &str,
        provided: &str,
    ) -> Result<()> {
        let desc = format!(
            "%NAME%\nhelper\n\n%VERSION%\n{version}\n\n%DESC%\nreview fixture\n\n%ARCH%\nany\n\n%PACKAGER%\nFixture Maintainer <fixture@example.invalid>\n\n%PROVIDES%\n{provided}\n\n"
        );
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut archive = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(desc.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(
                &mut header,
                format!("helper-{version}/desc"),
                desc.as_bytes(),
            )
            .expect("append the fixture package descriptor");
        std::fs::write(
            database.join("sync").join(format!("{repository}.db")),
            archive.into_inner()?.finish()?,
        )
        .expect("write the fixture sync database");
        Ok(())
    }

    #[test]
    fn official_package_lookup_only_skips_a_missing_candidate() {
        use super::optional_official_package;

        assert_eq!(
            optional_official_package("core", "helper", Ok("helper"))
                .expect("a native lookup returned the package"),
            Some("helper")
        );
        assert_eq!(
            optional_official_package::<()>("core", "helper", Err(alpm::Error::PkgNotFound))
                .expect("a missing candidate allows lookup in the next repository"),
            None
        );
        let error =
            optional_official_package::<()>("core", "helper", Err(alpm::Error::DbInvalidSig))
                .expect_err("invalid repository signatures must stop reconciliation");
        assert_eq!(error.to_string(), "Failed to inspect 'core/helper'");
        assert_eq!(
            error.downcast_ref::<alpm::Error>(),
            Some(&alpm::Error::DbInvalidSig)
        );
    }

    #[test]
    fn review_official_classification_requires_complete_install_catalog() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::review_official_classification_requires_complete_install_catalog";
        if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST)
        {
            return Ok(());
        }
        let fixture = S72Fixture::new(&[])?;
        std::fs::create_dir_all(fixture.db.join("local"))?;
        std::fs::write(fixture.db.join("local/ALPM_DB_VERSION"), "9\n")?;
        write_review_repository(&fixture.db, "low", "2-1", "virtual-helper=2")?;
        let alpm = alpm::Alpm::new(
            fixture
                .directory
                .path()
                .join("root")
                .to_str()
                .context("fixture root is not UTF-8")?,
            fixture
                .db
                .to_str()
                .context("fixture database is not UTF-8")?,
        )
        .expect("open the isolated AUR dependency database");
        let missing = alpm.register_syncdb("missing", alpm::SigLevel::NONE)?;
        missing.set_usage(alpm::Usage::SEARCH)?;
        alpm.register_syncdb("low", alpm::SigLevel::NONE)?;
        assert_eq!(
            resolve_official_dependency(&alpm, "helper>=2")?
                .context("low helper must be selected")?
                .repository,
            "low"
        );
        assert_eq!(resolve_official_dependency(&alpm, "aur-helper")?, None);
        missing.set_usage(alpm::Usage::INSTALL)?;
        for relation in ["aur-helper", "helper>=2"] {
            let error = resolve_official_dependency(&alpm, relation).expect_err(
                "an unavailable eligible repository cannot prove absence or select a lower repository",
            );
            assert!(
                format!("{error:#}").contains("missing"),
                "{relation}: {error:#}"
            );
        }
        std::fs::write(
            &fixture.conf,
            "[options]\nSigLevel = Never\n[missing]\n[low]\n",
        )
        .expect("write the fixture with an unavailable first-priority repository");
        std::fs::write(fixture.directory.path().join("PKGBUILD"), "pkgname=demo\n")?;
        fixture.with_environment(async {
            S72Fixture::index(&["aur-helper"])?;
            let client = fixture.client();
            assert!(client.info("aur-helper").await?.is_some(), "same-named AUR candidate exists");
            std::fs::write(fixture.directory.path().join(".SRCINFO"), "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = demo\ndepends = aur-helper\n")?;
            let error = client.aur_dependency_plan(&ReviewedSource::capture(fixture.directory.path())?, "demo", &["demo".to_owned()]).await
                .expect_err("incomplete official classification must fail before accepting the AUR candidate");
            assert!(format!("{error:#}").contains("missing"), "{error:#}");
            Ok(())
        })
    }

    #[test]
    fn review_official_plan_combines_constraints_for_one_selected_identity() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::review_official_plan_combines_constraints_for_one_selected_identity";
        if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST)
        {
            return Ok(());
        }
        let fixture = S72Fixture::new(&[])?;
        std::fs::create_dir_all(fixture.db.join("local"))?;
        std::fs::write(fixture.db.join("local/ALPM_DB_VERSION"), "9\n")?;
        write_review_repository(&fixture.db, "high", "1-1", "virtual-helper=5")?;
        write_review_repository(&fixture.db, "low", "2-1", "virtual-helper=10")?;
        write_review_repository(&fixture.db, "search-only", "99-1", "virtual-helper=99")?;
        write_tar_gz(&fixture.db.join("sync/empty.db"), &[]);
        std::fs::write(
            &fixture.conf,
            "[options]\nSigLevel = Never\n[search-only]\nUsage = Search\n[empty]\n[high]\n[low]\n",
        )
        .expect("write the isolated repository usage order");
        std::fs::write(fixture.directory.path().join("PKGBUILD"), "pkgname=demo\n")?;
        fixture.with_environment(async {
            let client = fixture.client();
            for relations in [["helper>=1", "helper>=2"], ["helper>=2", "virtual-helper>=10"], ["virtual-helper>=1", "virtual-helper>=10"]] {
                std::fs::write(fixture.directory.path().join(".SRCINFO"), format!("pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = demo\ndepends = {}\ndepends = {}\n", relations[0], relations[1]))?;
                let plan = client.aur_dependency_plan(&ReviewedSource::capture(fixture.directory.path())?, "demo", &["demo".to_owned()]).await?;
                assert!(plan.aur_dependencies.is_empty(), "official relations must not fall back to AUR");
                assert_eq!(plan.official_dependencies, vec![OfficialTarget {
                    repository: "low".to_owned(),
                    name: "helper".to_owned(),
                    relations: relations.map(str::to_owned).to_vec(),
                }], "all constraints must select one coherent package for {relations:?}");
                InstallRequest::new(plan.official_dependencies.into_iter().map(|selected| InstallItem {
                    target: InstallTarget::Resolved(selected),
                    intent: InstallIntent::Automatic,
                }).collect())?;
            }
            S72Fixture::index(&["aur-helper"])?;
            std::fs::write(fixture.directory.path().join(".SRCINFO"), "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = demo\ndepends = aur-helper\n")?;
            let plan = client.aur_dependency_plan(&ReviewedSource::capture(fixture.directory.path())?, "demo", &["demo".to_owned()]).await?;
            assert!(plan.official_dependencies.is_empty());
            let aur_names: Vec<&str> = plan
                .aur_dependencies
                .iter()
                .map(|target| target.name.as_str())
                .collect();
            assert_eq!(aur_names, ["aur-helper"]);
            std::fs::write(fixture.directory.path().join(".SRCINFO"), "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\npkgname = demo\ndepends = helper<2\ndepends = helper>=2\n")?;
            client.aur_dependency_plan(&ReviewedSource::capture(fixture.directory.path())?, "demo", &["demo".to_owned()]).await
                .expect_err("contradictory constraints must fail closed before installation");
            Ok(())
        })
    }

    #[test]
    fn review_queued_install_rechecks_current_profile_before_elevation() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::review_queued_install_rechecks_current_profile_before_elevation";
        if crate::core::testing::run_isolated_test(TEST) || Settings::rerun_test_unprivileged(TEST)
        {
            return Ok(());
        }
        let directory = private_fixture_dir()?;
        let configuration = directory.path().join("config.toml");
        let socket = directory.path().join("absent.sock");
        std::fs::write(&configuration, "[aur]\nsecurity_profile = 'standard'\n")?;
        let archive = directory.path().join("demo-1-1-any.pkg.tar.gz");
        write_pkg_archive(
            &archive,
            "pkgname = demo\npkgbase = demo\npkgver = 1-1\n",
            None,
        );
        let standard_archive =
            AuthorizedArchive::from_snapshot(ArchiveSnapshot::capture(&archive)?)?;
        let standard = BuiltPackages {
            archives: vec![standard_archive],
            profile: AurSecurityProfile::Standard,
            requested_outputs: BTreeSet::from(["demo".to_owned()]),
        };
        temp_env::with_vars(
            [
                ("OMG_CONFIG_DIR", Some(directory.path().as_os_str())),
                ("OMG_CACHE_DIR", Some(directory.path().as_os_str())),
                ("OMG_SOCKET_PATH", Some(socket.as_os_str())),
                ("CARGO_PRIMARY_PACKAGE", Some(std::ffi::OsStr::new("1"))),
            ],
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(async {
                        let control = AurClient::install_built_packages_with_attended(
                            std::slice::from_ref(&standard),
                            None,
                            console::user_attended(),
                        )
                        .await
                        .expect_err("the admitted Standard control reaches inert elevation");
                        assert!(
                            format!("{control:#}")
                                .contains("Privilege elevation not supported in development mode"),
                            "{control:#}"
                        );
                        let mut stopped = crate::core::sudoloop::SudoLoop::start();
                        stopped.stop();
                        assert!(!stopped.is_running());
                        let stopped_control = AurClient::install_built_packages_with_attended(
                            std::slice::from_ref(&standard),
                            Some(&stopped),
                            console::user_attended(),
                        )
                        .await
                        .expect_err("a stopped sudoloop must retain the inert elevation refusal");
                        assert!(
                            format!("{stopped_control:#}")
                                .contains("Privilege elevation not supported in development mode"),
                            "{stopped_control:#}"
                        );
                        let lock = INSTALL_LOCK.lock().await;
                        let mut install =
                            Box::pin(AurClient::install_built_packages_with_attended(
                                std::slice::from_ref(&standard),
                                None,
                                console::user_attended(),
                            ));
                        assert!(
                            futures::poll!(install.as_mut()).is_pending(),
                            "the validated Standard batch must wait for INSTALL_LOCK"
                        );
                        std::fs::write(&configuration, "[aur]\nsecurity_profile = 'hardened'\n")?;
                        drop(lock);
                        let error = install.await.expect_err(
                            "queued Standard evidence must fail under the newly Hardened profile",
                        );
                        assert!(
                            format!("{error:#}").contains("built under the Standard AUR profile"),
                            "{error:#}"
                        );
                        Ok(())
                    })
            },
        )
    }

    #[test]
    fn official_dependency_selection_preserves_native_repository_and_relation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().join("root");
        let database = directory.path().join("db");
        std::fs::create_dir_all(&root)?;
        std::fs::create_dir_all(database.join("sync"))?;
        for (repository, version) in [("high", "1-1"), ("low", "2-1")] {
            let desc = format!(
                "%NAME%\nhelper\n\n%VERSION%\n{version}\n\n%DESC%\nselected identity fixture\n\n%ARCH%\nany\n\n%PACKAGER%\nFixture Maintainer <fixture@example.invalid>\n\n%PROVIDES%\nvirtual-helper={version}\n\n"
            );
            let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            let mut archive = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(desc.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive
                .append_data(
                    &mut header,
                    format!("helper-{version}/desc"),
                    desc.as_bytes(),
                )
                .expect("append the versioned fixture package descriptor");
            std::fs::write(
                database.join("sync").join(format!("{repository}.db")),
                archive.into_inner()?.finish()?,
            )
            .expect("write the versioned fixture sync database");
        }
        let alpm = alpm::Alpm::new(
            root.to_str().context("fixture root is not UTF-8")?,
            database.to_str().context("fixture database is not UTF-8")?,
        )
        .expect("open the versioned AUR dependency fixture database");
        alpm.register_syncdb("high", alpm::SigLevel::NONE)?;
        alpm.register_syncdb("low", alpm::SigLevel::NONE)?;
        for (relation, repository) in [
            ("helper", "high"),
            ("helper>=2", "low"),
            ("virtual-helper>=2", "low"),
        ] {
            assert_eq!(
                resolve_official_dependency(&alpm, relation)?,
                Some(OfficialTarget {
                    repository: repository.to_owned(),
                    name: "helper".to_owned(),
                    relations: vec![relation.to_owned()],
                }),
                "native selection for {relation}"
            );
        }
        assert_eq!(resolve_official_dependency(&alpm, "helper>=3")?, None);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires an explicitly provisioned disposable native Arch fixture"]
    async fn batch2_native_automatic_dependency_reason() -> Result<()> {
        anyhow::ensure!(
            std::env::var("OMG_ARCH_INSTALL_FIXTURE").as_deref() == Ok("isolated-container"),
            "OMG_ARCH_INSTALL_FIXTURE=isolated-container is required"
        );
        anyhow::ensure!(crate::core::is_root(), "guest fixture requires root");
        let directory = tempfile::tempdir()?;
        let root = directory.path().join("root");
        let database = directory.path().join("db");
        let cache = root.join("var/cache/pacman/pkg");
        for path in [
            root.join("etc/pacman.d/gnupg"),
            database.join("local"),
            database.join("sync"),
            cache.clone(),
        ] {
            std::fs::create_dir_all(path)?;
        }
        std::fs::write(database.join("local/ALPM_DB_VERSION"), "9\n")?;
        let filename = "helper-2-1-any.pkg.tar.gz";
        let package = cache.join(filename);
        write_pkg_archive(
            &package,
            "pkgname = helper\npkgbase = helper\npkgver = 2-1\n",
            None,
        );
        let bytes = std::fs::read(&package)?;
        let desc = format!(
            "%NAME%\nhelper\n\n%VERSION%\n2-1\n\n%DESC%\ninert automatic dependency fixture\n\n%ARCH%\nany\n\n%PACKAGER%\nFixture Maintainer <fixture@example.invalid>\n\n%FILENAME%\n{filename}\n\n%CSIZE%\n{}\n\n%ISIZE%\n0\n\n%SHA256SUM%\n{}\n\n",
            bytes.len(),
            hex::encode(Sha256::digest(&bytes))
        );
        write_tar_gz(
            &database.join("sync/omg-fixture.db"),
            &[("helper-2-1/desc", desc.as_bytes())],
        );
        let configuration = directory.path().join("pacman.conf");
        std::fs::write(
            &configuration,
            format!(
                "[options]\nArchitecture = auto\nSigLevel = Never\n[omg-fixture]\nSigLevel = Never\nServer = file://{}\n",
                cache.display()
            ),
        )
        .expect("write the isolated official-dependency configuration");
        nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNS)?;
        assert!(
            std::process::Command::new("mount")
                .args(["--make-rprivate", "/"])
                .status()?
                .success()
        );
        assert!(
            std::process::Command::new("mount")
                .arg("--bind")
                .arg(&configuration)
                .arg("/etc/pacman.conf")
                .status()?
                .success()
        );
        crate::core::paths::set_test_overrides(Some(root.clone()), Some(database.clone()));
        let open_fixture = || {
            alpm::Alpm::new(
                root.to_str().expect("fixture root must be UTF-8"),
                database
                    .to_str()
                    .expect("fixture database path must be UTF-8"),
            )
            .expect("open the isolated package database to observe install reasons")
        };
        let before = open_fixture();
        assert_eq!(before.localdb().pkgs().len(), 0);
        drop(before);
        let selected = crate::package_managers::alpm_direct::with_handle(|alpm| {
            resolve_official_dependency(alpm, "helper>=2")?
                .context("fixture helper is absent from sync repositories")
        })
        .expect("resolve the official dependency from the isolated repository");
        assert_eq!(selected.repository, "omg-fixture");
        AurClient::install_official_dependencies(std::slice::from_ref(&selected)).await?;
        let after = open_fixture();
        assert_eq!(after.localdb().pkgs().len(), 1);
        assert_eq!(
            after.localdb().pkg("helper")?.reason(),
            alpm::PackageReason::Depend,
            "new official AUR build dependencies must remain eligible for orphan cleanup"
        );
        drop(after);
        use crate::package_managers::traits::PackageManager;
        crate::package_managers::ArchPackageManager::new()
            .install(&["omg-fixture/helper".to_owned()])
            .await?;
        AurClient::install_official_dependencies(&[selected]).await?;
        let promoted = open_fixture();
        assert_eq!(
            promoted.localdb().pkg("helper")?.reason(),
            alpm::PackageReason::Explicit,
            "an automatic build dependency request must preserve an existing explicit reason"
        );
        drop(promoted);
        let mut archives = Vec::new();
        for name in ["omg-fixture-app", "omg-fixture-libs"] {
            let archive = directory.path().join(format!("{name}-1-1-any.pkg.tar.gz"));
            write_pkg_archive(
                &archive,
                &format!("pkgname = {name}\npkgbase = omg-fixture-split\npkgver = 1-1\n"),
                None,
            );
            let snapshot = ArchiveSnapshot::capture(&archive)?;
            archives.push(AuthorizedArchive::from_snapshot(snapshot)?);
        }
        let mut batch = BuiltPackages {
            archives,
            profile: AurSecurityProfile::Hardened,
            requested_outputs: BTreeSet::from(["omg-fixture-app".to_owned()]),
        };
        AurClient::install_built_packages_with_attended(
            std::slice::from_ref(&batch),
            None,
            console::user_attended(),
        )
        .await?;
        let installed = || {
            let alpm = open_fixture();
            let mut packages = alpm
                .localdb()
                .pkgs()
                .iter()
                .map(|package| (package.name().to_owned(), package.reason()))
                .collect::<Vec<_>>();
            packages.sort_by(|left, right| left.0.cmp(&right.0));
            packages
        };
        use alpm::PackageReason::{Depend, Explicit};
        assert_eq!(
            installed(),
            vec![
                ("helper".to_owned(), Explicit),
                ("omg-fixture-app".to_owned(), Explicit),
                ("omg-fixture-libs".to_owned(), Depend),
            ],
            "only requested outputs from an admitted build batch become explicit"
        );
        batch.requested_outputs.clear();
        AurClient::install_built_packages_with_attended(
            std::slice::from_ref(&batch),
            None,
            console::user_attended(),
        )
        .await?;
        assert_eq!(
            installed()[1].1,
            Explicit,
            "an automatic rebuild must not demote an existing explicit split output"
        );
        batch
            .requested_outputs
            .insert("omg-fixture-libs".to_owned());
        AurClient::install_built_packages_with_attended(
            std::slice::from_ref(&batch),
            None,
            console::user_attended(),
        )
        .await?;
        assert!(installed().iter().all(|(_, reason)| *reason == Explicit));
        Ok(())
    }

    #[test]
    fn final_install_rechecks_current_hardened_profile_before_elevation() -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::final_install_rechecks_current_hardened_profile_before_elevation";
        if Settings::rerun_test_unprivileged(TEST) || crate::core::testing::run_isolated_test(TEST)
        {
            return Ok(());
        }
        let directory = private_fixture_dir()?;
        let archive = directory.path().join("demo-1-1-any.pkg.tar.gz");
        write_pkg_archive(
            &archive,
            "pkgname = demo\npkgbase = demo\npkgver = 1-1\n",
            Some("post_install() { :; }\n"),
        );
        let snapshot = AuthorizedArchive::from_snapshot(ArchiveSnapshot::capture(&archive)?)?;
        std::fs::write(
            directory.path().join("config.toml"),
            "[aur]\nsecurity_profile = 'hardened'\n",
        )
        .expect("write fixture file");
        temp_env::with_var("OMG_CONFIG_DIR", Some(directory.path()), || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let error = runtime
                .block_on(AurClient::install_built_packages_with_attended(
                    &[BuiltPackages {
                        archives: vec![snapshot],
                        profile: AurSecurityProfile::Hardened,
                        requested_outputs: BTreeSet::from(["demo".to_owned()]),
                    }],
                    None,
                    console::user_attended(),
                ))
                .expect_err("the current hardened profile must reject hooks before elevation");
            assert!(
                error.to_string().contains("Hardened AUR profile rejects"),
                "{error:#}"
            );
            Ok(())
        })
    }

    #[test]
    fn sandbox_build_root_keeps_existing_mounts_visible_and_identity_stable() -> Result<()> {
        let first = [
            Path::new("/omg-build/checkout"),
            Path::new("/cache/first/packages"),
        ];
        let second = [
            Path::new("/omg-build/checkout"),
            Path::new("/cache/second/packages"),
        ];
        let root = sandbox_build_root(&first)?;
        for destination in first {
            let diagnostic = format!(
                "build root {} must not obscure mount {}",
                root.display(),
                destination.display()
            );
            assert!(
                !destination.starts_with(&root) && !root.starts_with(destination),
                "{diagnostic}"
            );
        }
        assert_eq!(root, sandbox_build_root(&second)?);
        assert_eq!(
            sandbox_build_root(&[Path::new("/omg-builder/cache")])?,
            Path::new(SANDBOX_BUILD_ROOT)
        );
        assert!(sandbox_build_root(&[Path::new("/")]).is_err());
        Ok(())
    }

    #[test]
    fn sandbox_source_root_keeps_isolated_checkouts_at_stable_mount() -> Result<()> {
        let first = [
            Path::new("/omg-source/checkout"),
            Path::new("/cache/_aur-invocations/build-1/packages"),
            Path::new("/cache/_aur-invocations/build-1/sources"),
        ];
        let second = [
            Path::new("/omg-source/checkout"),
            Path::new("/cache/_aur-invocations/build-2/packages"),
            Path::new("/cache/_aur-invocations/build-2/sources"),
        ];
        let source_root = sandbox_source_root(&first)?;
        assert_eq!(source_root, sandbox_source_root(&second)?);
        let mut with_source = first.to_vec();
        with_source.push(source_root.as_path());
        let build_root = sandbox_build_root(&with_source)?;
        assert!(
            !build_root.starts_with(&source_root) && !source_root.starts_with(&build_root),
            "sandbox source and build roots must stay disjoint"
        );
        assert_eq!(
            sandbox_source_root(&[Path::new("/omg-sources/cache")])?,
            Path::new(SANDBOX_SOURCE_ROOT)
        );
        assert!(sandbox_source_root(&[Path::new("/")]).is_err());
        Ok(())
    }

    #[test]
    fn paired_output_verification_is_order_independent_and_exact() {
        let first = vec![paired_fixture("app", "aa"), paired_fixture("libs", "bb")];
        let reversed = vec![paired_fixture("libs", "bb"), paired_fixture("app", "aa")];
        AurClient::verify_paired_outputs(&first, &reversed).expect("same exact outputs");

        let changed = vec![paired_fixture("app", "aa"), paired_fixture("libs", "cc")];
        let error = AurClient::verify_paired_outputs(&first, &changed)
            .expect_err("one changed byte hash must reject the pair");
        assert!(error.to_string().contains("byte-for-byte"));
    }

    #[test]
    fn reproducible_epoch_is_stable_and_rejects_invalid_digests() {
        let digest = "0123456789abcdef".repeat(4);
        let first = reproducible_source_epoch(&digest).expect("valid source digest");
        let second = reproducible_source_epoch(&digest).expect("same source digest");
        assert_eq!(first, second);
        assert!(first.parse::<u64>().is_ok());
        assert!(reproducible_source_epoch("short").is_err());
        assert!(reproducible_source_epoch("not-a-valid-hash!").is_err());
    }

    #[tokio::test]
    async fn materialize_isolated_checkout_excludes_git_and_isolates_paired_builds() -> Result<()> {
        let owner = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let host_checkout = owner.path().join("host-checkout");
        let host_sub = host_checkout.join("sub");
        std::fs::create_dir_all(&host_sub)?;
        std::fs::create_dir_all(host_checkout.join(".git/hooks"))?;
        std::fs::create_dir_all(host_sub.join(".git"))?;
        std::fs::create_dir_all(host_checkout.join("empty-host-dir"))?;
        std::fs::write(
            host_checkout.join("PKGBUILD"),
            b"pkgname=demo\npkgver=1\npkgrel=1\n",
        )
        .expect("write PKGBUILD");
        std::fs::write(
            host_checkout.join(".SRCINFO"),
            b"pkgbase = demo\n\tpkgver = 1\n\tpkgrel = 1\npkgname = demo\n",
        )
        .expect("write .SRCINFO");
        let helper = host_checkout.join("helper.sh");
        std::fs::write(&helper, b"#!/bin/sh\necho ok\n")?;
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755))?;
        let nested = host_sub.join("patch.diff");
        std::fs::write(&nested, b"--- a\n+++ b\n")?;
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o640))?;
        std::os::unix::fs::symlink("patch.diff", host_sub.join("link.diff"))?;
        std::fs::write(host_checkout.join(".git/config"), b"[core]\n")?;
        std::fs::write(host_checkout.join(".git/hooks/evil"), b"#!/bin/sh\n")?;
        std::fs::write(host_sub.join(".git/smuggled"), b"nested-secret")?;

        let reviewed = ReviewedSource::capture(&host_checkout)?;

        // Reject missing, symlink, regular-file, and non-empty destinations.
        assert!(
            reviewed
                .materialize_isolated_checkout(&owner.path().join("missing"))
                .is_err()
        );
        let empty_dir = owner.path().join("empty-target");
        std::fs::create_dir(&empty_dir)?;
        let symlink_dest = owner.path().join("symlink-dest");
        std::os::unix::fs::symlink(&empty_dir, &symlink_dest)?;
        assert!(
            reviewed
                .materialize_isolated_checkout(&symlink_dest)
                .is_err()
        );
        let file_dest = owner.path().join("file-dest");
        std::fs::write(&file_dest, b"not-a-dir")?;
        assert!(reviewed.materialize_isolated_checkout(&file_dest).is_err());
        let populated_dest = owner.path().join("populated-dest");
        std::fs::create_dir_all(populated_dest.join(".git"))?;
        assert!(
            reviewed
                .materialize_isolated_checkout(&populated_dest)
                .is_err()
        );

        // Reject any manifest containing a `.git` path component (defense in depth).
        let poisoned_manifest = ReviewedSource {
            files: BTreeMap::from([(PathBuf::from("sub/.git/config"), b"evil".to_vec())]),
            modes: BTreeMap::new(),
            symlinks: BTreeSet::new(),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        let poisoned_err = poisoned_manifest
            .materialize_isolated_checkout(&empty_dir)
            .expect_err("manifest with .git entry must be refused");
        assert!(
            poisoned_err.to_string().contains("refuses .git entry"),
            "{poisoned_err:#}"
        );

        // Non-directory parent fails cleanly in `materialize_isolated_checkout_in`.
        assert!(
            reviewed
                .materialize_isolated_checkout_in(&file_dest)
                .is_err()
        );

        // Materialize build 1 and verify only reviewed files/symlinks exist (no .git or empty dirs).
        let invocations = owner.path().join("_aur-invocations");
        let build1 = reviewed.materialize_isolated_checkout_in(&invocations)?;
        assert_eq!(
            std::fs::symlink_metadata(build1.path())?
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert!(!build1.path().join(".git").exists());
        assert!(!build1.path().join("sub/.git").exists());
        assert!(!build1.path().join("empty-host-dir").exists());
        assert_eq!(
            std::fs::symlink_metadata(build1.path().join("helper.sh"))?
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::symlink_metadata(build1.path().join("sub/patch.diff"))?
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        assert_eq!(
            std::fs::read_link(build1.path().join("sub/link.diff"))?,
            Path::new("patch.diff")
        );
        reviewed.verify(build1.path())?;

        // Simulate untrusted primary build smuggling payloads via `.git/`, mutating PKGBUILD,
        // and creating extra files/empty directories inside build 1's checkout.
        std::fs::create_dir_all(build1.path().join(".git"))?;
        std::fs::write(build1.path().join(".git/smuggled"), b"from-build-1")?;
        std::fs::write(
            build1.path().join("PKGBUILD"),
            b"pkgname=demo\npkgver=999\n",
        )
        .expect("tamper build1 PKGBUILD");
        std::fs::write(build1.path().join("extra.txt"), b"leaked")?;
        std::fs::create_dir_all(build1.path().join("smuggled-empty-dir"))?;

        // Materialize build 2 asynchronously into a separate private temp dir.
        let build2 = reviewed
            .materialize_isolated_checkout_in_async(&invocations)
            .await?;
        assert_ne!(build1.path(), build2.path());
        assert!(!build2.path().join(".git").exists());
        assert!(!build2.path().join("sub/.git").exists());
        assert!(!build2.path().join("extra.txt").exists());
        assert!(!build2.path().join("smuggled-empty-dir").exists());
        assert_eq!(
            std::fs::read(build2.path().join("PKGBUILD"))?,
            b"pkgname=demo\npkgver=1\npkgrel=1\n"
        );
        reviewed.verify(build2.path())?;
        assert!(!host_checkout.join(".git/smuggled").exists());

        let build1_path = build1.path().to_path_buf();
        drop(build1);
        assert!(!build1_path.exists());
        Ok(())
    }

    #[test]
    fn authorize_with_paired_build_uses_reviewed_snapshot_without_mutating_host_checkout()
    -> Result<()> {
        const TEST: &str = "package_managers::aur::client::tests::authorize_with_paired_build_uses_reviewed_snapshot_without_mutating_host_checkout";
        with_private_admission_fixture(TEST, |runtime, fixture| {
            runtime.block_on(async {
                let build_dir = fixture.join("aur");
                let checkout = build_dir.join("demo");
                std::fs::create_dir_all(checkout.join(".git"))?;
                std::fs::write(checkout.join(".git/host-poison"), b"do-not-mount")?;
                std::fs::write(
                    checkout.join("PKGBUILD"),
                    b"pkgname=demo\npkgver=1\npkgrel=1\n",
                )
                .expect("write checkout PKGBUILD");
                std::fs::write(
                    checkout.join(".SRCINFO"),
                    b"pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\ninstall = demo.install\npkgname = demo\n",
                )
                .expect("write checkout .SRCINFO");
                let hook = "post_install() { :; }\n";
                std::fs::write(checkout.join("demo.install"), hook)?;
                let source = ReviewedSource::capture(&checkout)?;

                // Mutate host PKGBUILD on disk after review to simulate a TOCTOU
                // tamper: paired build must read PGP keys from `source` and build
                // from a fresh isolated checkout without touching or restoring `checkout`.
                let tampered_pkgbuild =
                    b"pkgname=demo\npkgver=1\npkgrel=1\nvalidpgpkeys=('0123456789ABCDEF0123456789ABCDEF01234567')\n";
                std::fs::write(checkout.join("PKGBUILD"), tampered_pkgbuild)?;

                let archives = tempfile::Builder::new()
                    .permissions(std::fs::Permissions::from_mode(0o700))
                    .tempdir_in(fixture)?;
                let archive = archives.path().join("demo-1-1-any.pkg.tar.gz");
                write_pkg_archive(
                    &archive,
                    "pkgname = demo\npkgbase = demo\npkgver = 1-1\n",
                    Some(hook),
                );
                let mut settings = Settings::default();
                settings.aur.allow_network = false;
                settings.aur.build_method = AurBuildMethod::Native;
                settings.aur.allow_unsafe_builds = false;
                let client = AurClient {
                    build_dir,
                    settings,
                    package_base_locks: Arc::new(dashmap::DashMap::new()),
                    attended: Some(false),
                };
                let env = client.makepkg_env(&checkout).await?;
                let error = client
                    .authorize_with_paired_build(
                        std::slice::from_ref(&archive),
                        &source,
                        "demo",
                        &["demo".to_owned()],
                        &["demo".to_owned()],
                        true,
                        &checkout,
                        &env,
                    )
                    .await
                    .expect_err("secondary native build without allow_unsafe_builds must fail");
                assert!(
                    error.to_string().contains("Native AUR builds are disabled"),
                    "paired build must ignore tampered disk PKGBUILD and reach run_build: {error:#}"
                );
                assert_eq!(
                    std::fs::read(checkout.join("PKGBUILD"))?,
                    tampered_pkgbuild,
                    "paired build must not rewrite host checkout"
                );
                assert_eq!(
                    std::fs::read(checkout.join(".git/host-poison"))?,
                    b"do-not-mount"
                );
                Ok(())
            })
        })
    }
}

#[cfg(test)]
mod empty_rpc_result_tests {
    use super::AurClient;
    use anyhow::Result;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn empty_info_reply_is_a_real_completed_rpc_lookup() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}/rpc", listener.local_addr()?);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut bytes = Vec::new();
            while !bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                anyhow::ensure!(bytes.len() < 8192, "RPC fixture header exceeds 8 KiB");
                let mut chunk = [0; 1024];
                let count = stream
                    .read(&mut chunk[..(8192 - bytes.len()).min(1024)])
                    .await?;
                anyhow::ensure!(count > 0, "RPC fixture closed before complete header");
                bytes.extend_from_slice(&chunk[..count]);
            }
            let request = String::from_utf8(bytes)?;
            let body = r#"{"type":"multiinfo","resultcount":0,"results":[]}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await?;
            anyhow::Ok(request)
        });
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            AurClient::rpc_info_chunk_at(&endpoint, &["missing-fixture-package".to_owned()]),
        )
        .await??;
        let request = server.await??;
        assert!(request.starts_with("GET /rpc?v=5&type=info&"), "{request}");
        assert!(request.contains("missing-fixture-package"), "{request}");
        assert!(
            response.is_empty(),
            "empty successful info is absence, not a transport error"
        );
        eprintln!(
            "AUR empty-info completed request={}",
            request.lines().next().unwrap_or_default()
        );
        Ok(())
    }
}

#[cfg(test)]
mod update_error_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn update_error_from_reply(
        reply: Option<&[u8]>,
        attempts: usize,
    ) -> Result<anyhow::Error> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}/rpc", listener.local_addr()?);
        let reply = reply.map(<[u8]>::to_vec);
        let server = tokio::spawn(async move {
            for _ in 0..attempts {
                let (mut stream, _) = listener.accept().await?;
                let mut request = Vec::new();
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    anyhow::ensure!(request.len() < 8192, "fixture request too large");
                    let mut buffer = [0; 1024];
                    let count = stream.read(&mut buffer).await?;
                    anyhow::ensure!(count > 0, "fixture request incomplete");
                    request.extend_from_slice(&buffer[..count]);
                }
                if let Some(reply) = &reply {
                    stream.write_all(reply).await?;
                }
                stream.shutdown().await?;
            }
            anyhow::Ok(())
        });
        let client = AurClient {
            build_dir: PathBuf::new(),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        };
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            client.query_aur_updates_at(
                &endpoint,
                &["private-package-query".to_owned()],
                Arc::new(HashMap::new()),
            ),
        )
        .await?;
        tokio::time::timeout(Duration::from_secs(5), server).await???;
        let error = result.expect_err("failed RPC must fail update discovery");
        for cause in error.chain() {
            let message = cause.to_string();
            assert!(!message.contains("private-package-query"), "{message}");
            assert!(!message.contains("remote-secret"), "{message}");
            assert!(!message.contains(&endpoint), "{message}");
        }
        Ok(error)
    }

    #[tokio::test]
    async fn rate_limited_updates_preserve_http_cause_and_cooldown_guidance() -> Result<()> {
        let error = update_error_from_reply(Some(
            b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 13\r\nConnection: close\r\n\r\nremote-secret",
        ), 3)
        .await?;
        assert!(update_source_unavailable(&error));
        assert_eq!(
            crate::core::error::suggest_for_anyhow(&error),
            Some("Wait for the cooldown period, then retry your request")
        );
        assert!(format!("{error:#}").contains("HTTP 429"), "{error:#}");
        Ok(())
    }

    #[tokio::test]
    async fn failed_update_transport_preserves_redaction_and_network_guidance() -> Result<()> {
        let error = update_error_from_reply(None, 1).await?;
        assert!(update_source_unavailable(&error));
        assert_eq!(
            crate::core::error::suggest_for_anyhow(&error),
            Some("Check your internet connection and try again")
        );
        assert!(
            format!("{error:#}").contains("AUR RPC transport failed"),
            "{error:#}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn failed_update_http_status_does_not_invent_network_guidance() -> Result<()> {
        let error = update_error_from_reply(Some(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ), 3).await?;
        assert!(update_source_unavailable(&error));
        assert!(format!("{error:#}").contains("HTTP 503"), "{error:#}");
        assert_eq!(crate::core::error::suggest_for_anyhow(&error), None);
        Ok(())
    }

    #[test]
    fn aur_update_availability_does_not_hide_permanent_http_or_local_errors() {
        let denied = ensure_aur_rpc_success(reqwest::StatusCode::FORBIDDEN)
            .expect_err("HTTP 403 is a hard listing failure");
        assert!(!update_source_unavailable(&denied));
        let invalid =
            decode_aur_rpc_body::<Vec<AurJsonPackage>>(b"{").expect_err("invalid response");
        assert!(!update_source_unavailable(&invalid));
        let local = anyhow::anyhow!("Failed to load AUR update filters from pacman.conf");
        assert!(!update_source_unavailable(&local));
    }

    #[tokio::test]
    async fn failed_update_remote_envelope_does_not_leak_or_inject_guidance() -> Result<()> {
        let body = br#"{"type":"error","error":"remote-secret: permission denied","results":[]}"#;
        // This response is deliberately outside the retryable status path.
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            String::from_utf8_lossy(body)
        );
        let error = update_error_from_reply(Some(reply.as_bytes()), 1).await?;
        assert_eq!(crate::core::error::suggest_for_anyhow(&error), None);
        Ok(())
    }

    #[tokio::test]
    async fn with_attended_false_blocks_pkgbuild_review() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let pkgbuild = dir.path().join("PKGBUILD");
        std::fs::write(&pkgbuild, "pkgname=demo\npkgver=1.0\npkgrel=1\n")?;
        let client = AurClient {
            build_dir: dir.path().to_path_buf(),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: None,
        }
        .with_attended(false);
        assert!(!client.is_attended());
        let error = AurClient::review_pkgbuild(
            "demo",
            &pkgbuild,
            AurSecurityProfile::Standard,
            client.is_attended(),
        )
        .await
        .expect_err("unattended review must be rejected");
        assert!(
            error
                .to_string()
                .contains("PKGBUILD review requires an interactive terminal"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn open_private_build_log_rejects_symlink_and_hardlink_without_truncating() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let logs = dir.path().join("_logs");
        std::fs::create_dir(&logs)?;
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, b"preserve me")?;

        let symlink_log = logs.join("symlink.log");
        std::os::unix::fs::symlink(&victim, &symlink_log)?;
        assert!(
            AurClient::open_private_build_log(&symlink_log).is_err(),
            "symlink log path must be rejected by O_NOFOLLOW"
        );
        assert_eq!(std::fs::read(&victim)?, b"preserve me");

        let hardlink_log = logs.join("hardlink.log");
        std::fs::hard_link(&victim, &hardlink_log)?;
        assert!(
            AurClient::open_private_build_log(&hardlink_log).is_err(),
            "hardlinked log path must be rejected before set_len(0)"
        );
        assert_eq!(std::fs::read(&victim)?, b"preserve me");
        Ok(())
    }

    #[test]
    fn reviewed_source_capture_rejects_symlinked_root_directory() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let real = dir.path().join("real");
        std::fs::create_dir(&real)?;
        std::fs::write(real.join("PKGBUILD"), "pkgname=demo\n")?;
        std::fs::write(
            real.join(".SRCINFO"),
            "pkgbase = demo\n\tpkgver = 1\n\tpkgrel = 1\n",
        )
        .expect("write .SRCINFO");
        let link = dir.path().join("symlink-root");
        std::os::unix::fs::symlink(&real, &link)?;

        let error =
            ReviewedSource::capture(&link).expect_err("symlinked checkout root must be rejected");
        assert!(
            error.to_string().contains("must be a real directory"),
            "{error:#}"
        );
        Ok(())
    }

    #[cfg(feature = "pgp")]
    #[test]
    #[serial_test::serial]
    fn fetch_missing_pgp_keys_refuses_network_fetch_when_offline() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("private fixture dir");
        let gnupg_home = dir.path().join("gnupg");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&gnupg_home)
            .expect("create gnupg_home");
        let pkg_dir = dir.path().join("pkg");
        std::fs::create_dir(&pkg_dir).expect("create pkg_dir");
        std::fs::write(
            pkg_dir.join("PKGBUILD"),
            "pkgname=demo\npkgver=1\npkgrel=1\nvalidpgpkeys=('0123456789ABCDEF0123456789ABCDEF01234567')\n",
        )
        .expect("write PKGBUILD");
        std::fs::write(
            pkg_dir.join(".SRCINFO"),
            "pkgbase = demo\n\tpkgver = 1\n\tpkgrel = 1\npkgname = demo\n",
        )
        .expect("write .SRCINFO");
        let source = ReviewedSource::capture(&pkg_dir).expect("capture reviewed source");
        let mut settings = Settings::default();
        settings.aur.allow_network = false;
        let client = AurClient {
            build_dir: dir.path().to_path_buf(),
            settings,
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: Some(false),
        };
        temp_env::with_var("GNUPGHOME", Some(gnupg_home.as_os_str()), || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            let error = runtime
                .block_on(client.fetch_missing_pgp_keys(&source))
                .expect_err("offline AUR build must refuse outbound keyserver fetch");
            assert!(
                error
                    .to_string()
                    .contains("outbound keyserver fetch is disabled when aur.allow_network=false"),
                "{error:#}"
            );
        });
    }

    #[cfg(feature = "pgp")]
    #[test]
    #[serial_test::serial]
    fn fetch_missing_pgp_keys_reads_reviewed_snapshot_not_mutated_disk() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("private fixture dir");
        let gnupg_home = dir.path().join("gnupg");
        let cache_dir = dir.path().join("cache");
        let build_dir = dir.path().join("aur");
        let pkg_dir = build_dir.join("demo");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&gnupg_home)
            .expect("create gnupg_home");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&cache_dir)
            .expect("create cache_dir");
        std::fs::create_dir_all(&pkg_dir).expect("create pkg_dir");
        std::fs::write(
            pkg_dir.join("PKGBUILD"),
            b"pkgname=demo\npkgver=1\npkgrel=1\n",
        )
        .expect("write PKGBUILD");
        std::fs::write(
            pkg_dir.join(".SRCINFO"),
            b"pkgbase = demo\n\tpkgver = 1\n\tpkgrel = 1\npkgname = demo\n",
        )
        .expect("write .SRCINFO");
        let clean_reviewed = ReviewedSource::capture(&pkg_dir).expect("capture clean source");

        // Mutate PKGBUILD on disk after capture to inject a missing key.
        std::fs::write(
            pkg_dir.join("PKGBUILD"),
            b"pkgname=demo\npkgver=1\npkgrel=1\nvalidpgpkeys=('0123456789ABCDEF0123456789ABCDEF01234567')\n",
        )
        .expect("mutate PKGBUILD on disk");
        let offline_reviewed = ReviewedSource::capture(&pkg_dir).expect("capture offline source");

        let mut settings = Settings::default();
        settings.aur.allow_network = false;
        let client = AurClient {
            build_dir,
            settings,
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: Some(false),
        };

        let (cert, _) = sequoia_openpgp::cert::CertBuilder::new()
            .add_userid("OMG Reviewed PGP <reviewed@example.invalid>")
            .generate()
            .expect("generate cert");
        let fpr = cert.fingerprint().to_hex();
        crate::core::security::keyserver::import_key_into_gnupg(&cert, &gnupg_home)
            .expect("import cert into gnupg_home");

        let keyed_pkg = dir.path().join("keyed");
        std::fs::create_dir(&keyed_pkg).expect("create keyed_pkg");
        std::fs::write(
            keyed_pkg.join("PKGBUILD"),
            format!("pkgname=demo\npkgver=1\npkgrel=1\nvalidpgpkeys=('{fpr}')\n"),
        )
        .expect("write keyed PKGBUILD");
        std::fs::write(
            keyed_pkg.join(".SRCINFO"),
            b"pkgbase = demo\n\tpkgver = 1\n\tpkgrel = 1\npkgname = demo\n",
        )
        .expect("write keyed .SRCINFO");
        let keyed_reviewed = ReviewedSource::capture(&keyed_pkg).expect("capture keyed source");
        // Overwrite PKGBUILD on disk with a different, missing key to prove no disk re-read.
        std::fs::write(
            keyed_pkg.join("PKGBUILD"),
            b"pkgname=demo\npkgver=1\npkgrel=1\nvalidpgpkeys=('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF')\n",
        )
        .expect("tamper keyed PKGBUILD on disk");

        let missing_pkgbuild_source = ReviewedSource {
            files: BTreeMap::new(),
            modes: BTreeMap::new(),
            symlinks: BTreeSet::new(),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        let invalid_pkgbuild_source = ReviewedSource {
            files: BTreeMap::from([(
                PathBuf::from("PKGBUILD"),
                b"pkgname=demo\nvalidpgpkeys=('unterminated\n".to_vec(),
            )]),
            modes: BTreeMap::new(),
            symlinks: BTreeSet::new(),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };

        temp_env::with_vars(
            [
                ("GNUPGHOME", Some(gnupg_home.as_os_str())),
                ("OMG_CACHE_DIR", Some(cache_dir.as_os_str())),
            ],
            || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                runtime.block_on(async {
                    assert!(
                        client
                            .fetch_missing_pgp_keys(&clean_reviewed)
                            .await
                            .expect("clean reviewed snapshot has no keys")
                            .is_none()
                    );

                    let keyring = client
                        .fetch_missing_pgp_keys(&keyed_reviewed)
                        .await
                        .expect("reviewed key must be imported from snapshot, not disk")
                        .expect("scoped keyring created");
                    assert!(
                        crate::core::security::keyserver::is_key_in_gnupg(&fpr, keyring.path())
                            .expect("verify reviewed key in scoped keyring")
                    );

                    assert!(
                        client
                            .fetch_missing_pgp_keys(&missing_pkgbuild_source)
                            .await
                            .is_err()
                    );
                    let parse_err = client
                        .fetch_missing_pgp_keys(&invalid_pkgbuild_source)
                        .await
                        .expect_err("malformed reviewed PKGBUILD must fail");
                    assert!(
                        parse_err
                            .to_string()
                            .contains("Failed to parse reviewed PKGBUILD for PGP keys"),
                        "{parse_err:#}"
                    );

                    let lifecycle_guard = client
                        .acquire_build_lifecycle()
                        .await
                        .expect("lifecycle lease");
                    let authorized = AuthorizedBuild {
                        lifecycle_guard,
                        package: "demo".to_owned(),
                        requested_outputs: vec!["demo".to_owned()],
                        reviewed_digest: offline_reviewed,
                    };
                    let offline_err = client
                        .install_authorized_package_outputs(authorized, None)
                        .await
                        .expect_err("offline missing PGP key must fail inside build pipeline");
                    assert!(
                        offline_err.to_string().contains(
                            "outbound keyserver fetch is disabled when aur.allow_network=false"
                        ),
                        "{offline_err:#}"
                    );
                });
            },
        );
    }

    #[test]
    fn pkg_name_and_version_rejects_nested_and_symlinked_pkginfo() -> Result<()> {
        let dir = tempfile::tempdir()?;

        let write_tar_gz =
            |path: &Path,
             build: &dyn Fn(&mut tar::Builder<flate2::write::GzEncoder<File>>) -> Result<()>|
             -> Result<()> {
                let file = File::create(path)?;
                let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
                let mut builder = tar::Builder::new(encoder);
                build(&mut builder)?;
                let encoder = builder.into_inner()?;
                encoder.finish()?;
                Ok(())
            };

        let payload = b"pkgname = spoof\npkgver = 1.0-1\n";

        // 1. Nested `subdir/PKGINFO` must be ignored.
        let nested_plain = dir.path().join("nested-plain.pkg.tar.gz");
        write_tar_gz(&nested_plain, &|builder| {
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, "subdir/PKGINFO", &payload[..])?;
            Ok(())
        })?;
        assert_eq!(
            AurClient::pkg_name_and_version_from_archive_result(&nested_plain)?,
            None
        );

        // 2. Nested `subdir/.PKGINFO` must be ignored.
        let nested_dot = dir.path().join("nested-dot.pkg.tar.gz");
        write_tar_gz(&nested_dot, &|builder| {
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, "subdir/.PKGINFO", &payload[..])?;
            Ok(())
        })?;
        assert_eq!(
            AurClient::pkg_name_and_version_from_archive_result(&nested_dot)?,
            None
        );

        // 3. Symlinked `.PKGINFO` at root must be ignored.
        let symlinked = dir.path().join("symlinked.pkg.tar.gz");
        write_tar_gz(&symlinked, &|builder| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_cksum();
            builder.append_link(&mut header, ".PKGINFO", "real.txt")?;
            Ok(())
        })?;
        assert_eq!(
            AurClient::pkg_name_and_version_from_archive_result(&symlinked)?,
            None
        );

        // 4. Exact root regular-file `.PKGINFO` succeeds.
        let valid = dir.path().join("valid.pkg.tar.gz");
        write_tar_gz(&valid, &|builder| {
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, ".PKGINFO", &payload[..])?;
            Ok(())
        })?;
        assert_eq!(
            AurClient::pkg_name_and_version_from_archive_result(&valid)?,
            Some(("spoof".to_owned(), "1.0-1".to_owned()))
        );
        Ok(())
    }

    #[test]
    fn sandbox_etc_mounts_use_allowlist_and_exclude_host_secrets() {
        let has_ro_bind_try = |args: &[&std::ffi::OsStr], path: &str| {
            let expected = [
                std::ffi::OsStr::new("--ro-bind-try"),
                std::ffi::OsStr::new(path),
                std::ffi::OsStr::new(path),
            ];
            args.windows(3).any(|window| window == expected)
        };

        for allow_network in [false, true] {
            let mut command = sandbox_command_with(Path::new("/home/builder"), "builder", |_| {
                Ok(PathBuf::from("/usr/bin/bwrap"))
            })
            .expect("sandbox command");
            configure_sandbox_network(&mut command, allow_network)
                .expect("configure sandbox network");
            configure_sandbox_etc_mounts(&mut command, allow_network);
            let args: Vec<_> = command.as_std().get_args().collect();

            // Blanket `/etc` mount must never be present.
            assert!(
                !args
                    .windows(3)
                    .any(|w| [w[1], w[2]] == [std::ffi::OsStr::new("/etc"); 2]),
                "blanket /etc bind mount must not be used"
            );

            // Core toolchain config paths must be mounted via --ro-bind-try.
            for required in [
                "/etc/ssl",
                "/etc/pacman.conf",
                "/etc/makepkg.conf",
                "/etc/ld.so.cache",
            ] {
                assert!(
                    has_ro_bind_try(&args, required),
                    "expected --ro-bind-try for {required}"
                );
            }

            // Resolver config must be mounted ONLY when allow_network == true.
            assert_eq!(
                has_ro_bind_try(&args, "/etc/resolv.conf"),
                allow_network,
                "/etc/resolv.conf mount must match allow_network={allow_network}"
            );
            assert_eq!(
                has_ro_bind_try(&args, "/etc/gai.conf"),
                allow_network,
                "/etc/gai.conf mount must match allow_network={allow_network}"
            );

            // Sensitive host paths must never appear in sandbox mounts.
            for excluded_path in [
                "/etc/shadow",
                "/etc/gshadow",
                "/etc/ssh",
                "/etc/sudoers",
                "/etc/sudoers.d",
                "/etc/NetworkManager",
                "/etc/wireguard",
                "/etc/wpa_supplicant",
                "/etc/openvpn",
                "/etc/crypttab",
                "/etc/fstab",
            ] {
                assert!(
                    !args.iter().any(|arg| *arg == excluded_path),
                    "sensitive host path {excluded_path} must not be mounted"
                );
            }
        }
    }

    #[test]
    fn restore_reviewed_files_covers_regular_nested_and_symlink_paths() {
        use std::os::unix::fs::PermissionsExt;

        let owner = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("private dir");
        let root = owner.path().join("checkout");
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).expect("create sub");
        std::fs::write(root.join("PKGBUILD"), b"pkgname=demo\npkgver=1\npkgrel=1\n")
            .expect("write PKGBUILD");
        std::fs::write(
            root.join(".SRCINFO"),
            b"pkgbase = demo\n\tpkgver = 1\n\tpkgrel = 1\npkgname = demo\n",
        )
        .expect("write .SRCINFO");
        let nested = sub.join("nested.txt");
        std::fs::write(&nested, b"original-nested").expect("write nested");
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o640))
            .expect("chmod nested");
        let link = sub.join("link.txt");
        std::os::unix::fs::symlink("nested.txt", &link).expect("create symlink");

        // Missing directory fails capture.
        assert!(ReviewedSource::capture(&owner.path().join("missing")).is_err());

        let reviewed = ReviewedSource::capture(&root).expect("capture reviewed source");

        // Missing root and symlinked root fail restore.
        assert!(
            reviewed
                .restore_reviewed_files(&owner.path().join("missing"))
                .is_err()
        );
        let root_link = owner.path().join("root-link");
        std::os::unix::fs::symlink(&root, &root_link).expect("create root symlink");
        assert!(reviewed.restore_reviewed_files(&root_link).is_err());

        // Modify nested regular file -> restores content and preserves mode; matching symlink stays intact.
        std::fs::write(&nested, b"mutated").expect("mutate nested");
        reviewed
            .restore_reviewed_files(&root)
            .expect("restore modified nested");
        assert_eq!(
            std::fs::read(&nested).expect("read restored"),
            b"original-nested"
        );
        assert_eq!(
            std::fs::metadata(&nested)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o640
        );

        // Delete entire subdir -> recreates subdir, regular file, and symlink.
        std::fs::remove_dir_all(&sub).expect("remove sub");
        reviewed
            .restore_reviewed_files(&root)
            .expect("recreate sub");
        assert_eq!(
            std::fs::read(&nested).expect("read recreated"),
            b"original-nested"
        );
        assert_eq!(
            std::fs::read_link(&link).expect("read link"),
            Path::new("nested.txt")
        );

        // Change symlink target -> replaced with reviewed target.
        std::fs::remove_file(&link).expect("rm link");
        std::os::unix::fs::symlink("../PKGBUILD", &link).expect("retarget link");
        reviewed
            .restore_reviewed_files(&root)
            .expect("restore retargeted link");
        assert_eq!(
            std::fs::read_link(&link).expect("read link"),
            Path::new("nested.txt")
        );

        // Replace symlink with regular file -> replaced with reviewed symlink.
        std::fs::remove_file(&link).expect("rm link");
        std::fs::write(&link, b"regular-file").expect("write regular at link");
        reviewed
            .restore_reviewed_files(&root)
            .expect("restore file-over-link");
        assert_eq!(
            std::fs::read_link(&link).expect("read link"),
            Path::new("nested.txt")
        );

        // Replace symlink with directory -> rejected.
        std::fs::remove_file(&link).expect("rm link");
        std::fs::create_dir(&link).expect("mkdir at link");
        assert!(reviewed.restore_reviewed_files(&root).is_err());
        std::fs::remove_dir(&link).expect("rmdir at link");
        std::os::unix::fs::symlink("nested.txt", &link).expect("restore link");

        // Replace reviewed regular file with symlink -> rejected.
        std::fs::remove_file(&nested).expect("rm nested");
        std::os::unix::fs::symlink("../PKGBUILD", &nested).expect("symlink at nested");
        assert!(reviewed.restore_reviewed_files(&root).is_err());
        std::fs::remove_file(&nested).expect("rm nested symlink");

        // Replace parent subdir with a regular file -> rejected.
        std::fs::remove_dir_all(&sub).expect("rm sub");
        std::fs::write(&sub, b"not-a-dir").expect("file at sub");
        assert!(reviewed.restore_reviewed_files(&root).is_err());
        std::fs::remove_file(&sub).expect("rm file at sub");

        // CurDir component is accepted; ParentDir component is rejected.
        let cur_source = ReviewedSource {
            files: BTreeMap::from([(PathBuf::from("./cur.txt"), b"ok".to_vec())]),
            modes: BTreeMap::new(),
            symlinks: BTreeSet::new(),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        cur_source
            .restore_reviewed_files(&root)
            .expect("curdir component");
        assert_eq!(
            std::fs::read(root.join("cur.txt")).expect("read cur"),
            b"ok"
        );

        let bad_source = ReviewedSource {
            files: BTreeMap::from([(PathBuf::from("../escape.txt"), b"no".to_vec())]),
            modes: BTreeMap::new(),
            symlinks: BTreeSet::new(),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        assert!(bad_source.restore_reviewed_files(&root).is_err());

        // Dangling reviewed symlink fails canonical containment after creation and is cleaned up.
        let dangling_source = ReviewedSource {
            files: BTreeMap::from([(
                PathBuf::from("dangling.link"),
                encode_symlink_manifest(Path::new("does-not-exist.txt")),
            )]),
            modes: BTreeMap::new(),
            symlinks: BTreeSet::from([PathBuf::from("dangling.link")]),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        assert!(dangling_source.restore_reviewed_files(&root).is_err());
        assert!(!root.join("dangling.link").exists());

        // Overlong path (>255 bytes -> ENAMETOOLONG) covers non-NotFound symlink_metadata Err arms.
        let long_name = "x".repeat(300);
        let long_parent_source = ReviewedSource {
            files: BTreeMap::from([(
                PathBuf::from(format!("{long_name}/child.txt")),
                b"no".to_vec(),
            )]),
            modes: BTreeMap::new(),
            symlinks: BTreeSet::new(),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        assert!(long_parent_source.restore_reviewed_files(&root).is_err());

        let long_file_source = ReviewedSource {
            files: BTreeMap::from([(PathBuf::from(&long_name), b"no".to_vec())]),
            modes: BTreeMap::new(),
            symlinks: BTreeSet::new(),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        assert!(long_file_source.restore_reviewed_files(&root).is_err());

        let long_link_source = ReviewedSource {
            files: BTreeMap::from([(
                PathBuf::from(&long_name),
                encode_symlink_manifest(Path::new("PKGBUILD")),
            )]),
            modes: BTreeMap::new(),
            symlinks: BTreeSet::from([PathBuf::from(&long_name)]),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        assert!(long_link_source.restore_reviewed_files(&root).is_err());
    }

    #[test]
    fn verify_built_aur_dependency_checks_version_relations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("demo-2.0-1-any.pkg.tar.gz");
        let file = File::create(&archive).expect("create archive");
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        let mut builder = tar::Builder::new(encoder);
        let pkginfo = b"arch = any\npackager = Fixture Maintainer <fixture@example.invalid>\npkgname = demo\npkgbase = demo\npkgver = 2.0-1\n";
        let buildinfo = b"format = 2\npkgname = demo\npkgbase = demo\npkgver = 2.0-1\npkgarch = any\npackager = Fixture Maintainer <fixture@example.invalid>\n";
        for (name, bytes) in [
            (".PKGINFO", pkginfo.as_slice()),
            (".BUILDINFO", buildinfo.as_slice()),
            (".MTREE", b"#mtree\n".as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, bytes).expect(name);
        }
        builder
            .into_inner()
            .expect("inner")
            .finish()
            .expect("finish");

        let snapshot = ArchiveSnapshot::capture(&archive).expect("capture snapshot");
        let built = BuiltPackages {
            archives: vec![AuthorizedArchive::from_snapshot(snapshot).expect("authorize")],
            profile: AurSecurityProfile::Standard,
            requested_outputs: BTreeSet::from(["demo".to_owned()]),
        };

        let ok_target = AurTarget {
            name: "demo".to_owned(),
            relations: vec!["demo>=1.0".to_owned()],
        };
        verify_built_aur_dependency(&ok_target, &built).expect("satisfied relation");

        let fail_target = AurTarget {
            name: "demo".to_owned(),
            relations: vec!["demo>=3.0".to_owned()],
        };
        assert!(verify_built_aur_dependency(&fail_target, &built).is_err());
    }

    #[test]
    fn decode_aur_rpc_body_rejects_non_object_json() {
        assert!(decode_aur_rpc_body::<Vec<AurJsonPackage>>(b"[]").is_err());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn unattended_install_and_missing_pkgbuild_and_clone_and_log_dir_errors() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("private dir");

        // 1. open_private_build_log rejects missing filename, file-at-_logs, and symlink-at-_logs.
        assert!(AurClient::open_private_build_log(Path::new("/")).is_err());
        let file_logs = dir.path().join("file_logs");
        std::fs::write(&file_logs, b"not-a-dir").expect("write file_logs");
        assert!(AurClient::open_private_build_log(&file_logs.join("demo.log")).is_err());

        let real_logs = dir.path().join("real_logs");
        std::fs::create_dir(&real_logs).expect("mkdir real_logs");
        let symlink_logs = dir.path().join("symlink_logs");
        std::os::unix::fs::symlink(&real_logs, &symlink_logs).expect("symlink logs");
        assert!(AurClient::open_private_build_log(&symlink_logs.join("demo.log")).is_err());

        // 2. git_clone_from reports failure on missing local repository.
        let client = AurClient {
            build_dir: dir.path().join("aur"),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: Some(false),
        };
        let missing_repo = dir.path().join("no-such-repo");
        assert!(
            client
                .git_clone_from("missing", &missing_repo.to_string_lossy())
                .await
                .is_err()
        );

        // 3. install_authorized_package_outputs returns PkgbuildNotFound if PKGBUILD disappears.
        let checkout = client.build_dir.join("vanished");
        std::fs::create_dir_all(&checkout).expect("mkdir checkout");
        std::fs::write(
            checkout.join("PKGBUILD"),
            b"pkgname=vanished\npkgver=1\npkgrel=1\n",
        )
        .expect("write PKGBUILD");
        std::fs::write(
            checkout.join(".SRCINFO"),
            b"pkgbase = vanished\n\tpkgver = 1\n\tpkgrel = 1\npkgname = vanished\n",
        )
        .expect("write .SRCINFO");
        let reviewed = ReviewedSource::capture(&checkout).expect("capture");
        let lifecycle = client
            .acquire_build_lifecycle()
            .await
            .expect("lifecycle lease");
        std::fs::remove_file(checkout.join("PKGBUILD")).expect("remove PKGBUILD");
        let authorized = AuthorizedBuild {
            lifecycle_guard: lifecycle,
            package: "vanished".to_owned(),
            requested_outputs: vec!["vanished".to_owned()],
            reviewed_digest: reviewed,
        };
        assert!(
            client
                .install_authorized_package_outputs(authorized, None)
                .await
                .is_err()
        );
    }

    #[test]
    #[serial_test::serial]
    fn install_built_packages_unattended_rejects_privileged_hook() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("private dir");
        std::fs::write(
            dir.path().join("config.toml"),
            "[aur]\nsecurity_profile = 'standard'\n",
        )
        .expect("write config");
        let archive = dir.path().join("hooked-1-1-any.pkg.tar.gz");
        let file = File::create(&archive).expect("create archive");
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        let mut builder = tar::Builder::new(encoder);
        let pkginfo = b"arch = any\npackager = Fixture Maintainer <fixture@example.invalid>\npkgname = hooked\npkgbase = hooked\npkgver = 1-1\n";
        let buildinfo = b"format = 2\npkgname = hooked\npkgbase = hooked\npkgver = 1-1\npkgarch = any\npackager = Fixture Maintainer <fixture@example.invalid>\n";
        for (name, bytes) in [
            (".PKGINFO", pkginfo.as_slice()),
            (".BUILDINFO", buildinfo.as_slice()),
            (".MTREE", b"#mtree\n".as_slice()),
            (".INSTALL", b"post_install() { :; }\n".as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, bytes).expect(name);
        }
        builder
            .into_inner()
            .expect("inner")
            .finish()
            .expect("finish");

        let snapshot = ArchiveSnapshot::capture(&archive).expect("capture");
        let batch = BuiltPackages {
            archives: vec![AuthorizedArchive::from_snapshot(snapshot).expect("authorize")],
            profile: AurSecurityProfile::Standard,
            requested_outputs: BTreeSet::from(["hooked".to_owned()]),
        };

        temp_env::with_vars(
            [
                ("OMG_CONFIG_DIR", Some(dir.path().as_os_str())),
                ("OMG_DATA_DIR", Some(dir.path().as_os_str())),
            ],
            || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                let error = runtime
                    .block_on(AurClient::install_built_packages_with_attended(
                        std::slice::from_ref(&batch),
                        None,
                        false,
                    ))
                    .expect_err("unattended privileged hook must be rejected");
                assert!(
                    error.to_string().contains("attended approval is required"),
                    "{error:#}"
                );
            },
        );
    }

    #[cfg(feature = "pgp")]
    #[test]
    #[serial_test::serial]
    fn create_scoped_pgp_home_with_fetched_imports_cert_and_reuses_present_key() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("private dir");
        let source_home = dir.path().join("gnupg");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&source_home)
            .expect("create gnupg");
        let cache_dir = dir.path().join("cache");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&cache_dir)
            .expect("create cache");

        // Missing present key triggers export error path.
        let missing = "0123456789ABCDEF0123456789ABCDEF01234567".to_owned();
        assert!(
            create_scoped_pgp_home_with_fetched(
                std::slice::from_ref(&missing),
                std::slice::from_ref(&missing),
                &[],
                &source_home,
                &cache_dir,
            )
            .is_err()
        );

        // Fresh in-memory cert imported directly into ephemeral keyring without touching source_home.
        let (cert, _) = sequoia_openpgp::cert::CertBuilder::new()
            .add_userid("OMG Coverage <coverage@example.invalid>")
            .generate()
            .expect("generate cert");
        let fpr = cert.fingerprint().to_hex();
        let scoped = create_scoped_pgp_home_with_fetched(
            std::slice::from_ref(&fpr),
            &[],
            &[(fpr.clone(), cert.clone())],
            &source_home,
            &cache_dir,
        )
        .expect("import fetched cert into ephemeral keyring");
        assert!(
            crate::core::security::keyserver::is_key_in_gnupg(&fpr, scoped.path())
                .expect("check scoped keyring")
        );

        // Import cert into source_home and verify offline fetch_missing_pgp_keys reuses present key.
        crate::core::security::keyserver::import_key_into_gnupg(&cert, &source_home)
            .expect("import into source_home");
        let pkg_dir = dir.path().join("pkg");
        std::fs::create_dir(&pkg_dir).expect("create pkg_dir");
        std::fs::write(
            pkg_dir.join("PKGBUILD"),
            format!("pkgname=demo\npkgver=1\npkgrel=1\nvalidpgpkeys=('{fpr}')\n"),
        )
        .expect("write PKGBUILD");
        std::fs::write(
            pkg_dir.join(".SRCINFO"),
            "pkgbase = demo\n\tpkgver = 1\n\tpkgrel = 1\npkgname = demo\n",
        )
        .expect("write .SRCINFO");
        let source = ReviewedSource::capture(&pkg_dir).expect("capture reviewed source");
        let mut settings = Settings::default();
        settings.aur.allow_network = false;
        let client = AurClient {
            build_dir: dir.path().join("build"),
            settings,
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: Some(false),
        };
        temp_env::with_vars(
            [
                ("GNUPGHOME", Some(source_home.as_os_str())),
                ("OMG_CACHE_DIR", Some(cache_dir.as_os_str())),
            ],
            || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                let keyring = runtime
                    .block_on(client.fetch_missing_pgp_keys(&source))
                    .expect("offline reuse of present PGP key")
                    .expect("scoped keyring created");
                assert!(
                    crate::core::security::keyserver::is_key_in_gnupg(&fpr, keyring.path())
                        .expect("verify present key in scoped keyring")
                );
            },
        );
    }

    #[test]
    fn sort_search_and_detailed_packages_order_by_rank_and_popularity() {
        let mut pkgs = vec![
            Package {
                name: "other-tool".to_owned(),
                version: crate::package_managers::parse_version("1.0-1").expect("ver"),
                description: String::new(),
                source: PackageSource::Aur,
                installed: false,
            },
            Package {
                name: "demo-extra".to_owned(),
                version: crate::package_managers::parse_version("1.0-1").expect("ver"),
                description: String::new(),
                source: PackageSource::Aur,
                installed: false,
            },
            Package {
                name: "demo".to_owned(),
                version: crate::package_managers::parse_version("1.0-1").expect("ver"),
                description: String::new(),
                source: PackageSource::Aur,
                installed: false,
            },
        ];
        sort_search_packages(&mut pkgs, "DEMO");
        let names: Vec<_> = pkgs.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["demo", "demo-extra", "other-tool"]);

        let mut detailed = vec![
            AurPackageDetail {
                name: "demo-low".to_owned(),
                version: "1.0-1".to_owned(),
                description: None,
                maintainer: None,
                num_votes: 1,
                popularity: 1.0,
                out_of_date: None,
                first_submitted: 0,
                last_modified: 0,
                url: None,
                depends: None,
                license: None,
            },
            AurPackageDetail {
                name: "demo-high".to_owned(),
                version: "1.0-1".to_owned(),
                description: None,
                maintainer: None,
                num_votes: 10,
                popularity: 50.0,
                out_of_date: None,
                first_submitted: 0,
                last_modified: 0,
                url: None,
                depends: None,
                license: None,
            },
            AurPackageDetail {
                name: "demo".to_owned(),
                version: "1.0-1".to_owned(),
                description: None,
                maintainer: None,
                num_votes: 2,
                popularity: 2.0,
                out_of_date: None,
                first_submitted: 0,
                last_modified: 0,
                url: None,
                depends: None,
                license: None,
            },
        ];
        sort_detailed_packages(&mut detailed, "demo");
        let detailed_names: Vec<_> = detailed.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(detailed_names, ["demo", "demo-high", "demo-low"]);
    }

    #[tokio::test]
    async fn prefetch_reviewed_sources_handles_empty_failed_http_and_invalid_srcinfo() {
        let dir = tempfile::tempdir().expect("tempdir");
        let srcdest = dir.path().join("sources");
        std::fs::create_dir(&srcdest).expect("mkdir srcdest");

        // 1. Valid .SRCINFO with no HTTP/VCS sources.
        let empty_srcinfo = ReviewedSource {
            files: BTreeMap::from([(
                PathBuf::from(".SRCINFO"),
                b"pkgbase = demo\n\tpkgver = 1\n\tpkgrel = 1\n\tarch = any\npkgname = demo\n"
                    .to_vec(),
            )]),
            modes: BTreeMap::new(),
            symlinks: BTreeSet::new(),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        AurClient::prefetch_reviewed_sources(&empty_srcinfo, &srcdest, "demo", true).await;

        // 2. Valid .SRCINFO with an unreachable HTTPS source (triggers download_sources + summary.failed > 0).
        let failed_http = ReviewedSource {
            files: BTreeMap::from([(
                PathBuf::from(".SRCINFO"),
                b"pkgbase = demo\n\tpkgver = 1\n\tpkgrel = 1\n\tarch = any\n\tsource = https://127.0.0.1:1/missing.tar.gz\npkgname = demo\n".to_vec(),
            )]),
            modes: BTreeMap::new(),
            symlinks: BTreeSet::new(),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        AurClient::prefetch_reviewed_sources(&failed_http, &srcdest, "demo", true).await;

        // 3. Valid .SRCINFO with a VCS source (triggers prefetch_vcs_sources).
        let vcs_srcinfo = ReviewedSource {
            files: BTreeMap::from([(
                PathBuf::from(".SRCINFO"),
                b"pkgbase = demo\n\tpkgver = 1\n\tpkgrel = 1\n\tarch = any\n\tsource = git+file:///nonexistent-omg-vcs-repo\npkgname = demo\n".to_vec(),
            )]),
            modes: BTreeMap::new(),
            symlinks: BTreeSet::new(),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        AurClient::prefetch_reviewed_sources(&vcs_srcinfo, &srcdest, "demo", false).await;

        // 4. Invalid .SRCINFO (triggers both HTTP and VCS parse warning arms).
        let corrupt = ReviewedSource {
            files: BTreeMap::from([(PathBuf::from(".SRCINFO"), b"not valid srcinfo\n".to_vec())]),
            modes: BTreeMap::new(),
            symlinks: BTreeSet::new(),
            digest: String::new(),
            parsed_srcinfo: OnceLock::new(),
        };
        AurClient::prefetch_reviewed_sources(&corrupt, &srcdest, "demo", true).await;
    }

    #[test]
    #[serial_test::serial]
    fn git_clone_from_covers_sudo_user_branch_when_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let client = AurClient {
            build_dir: dir.path().join("aur"),
            settings: Settings::default(),
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: Some(false),
        };
        let missing = dir.path().join("missing-repo");
        let sudo_cmd = AurClient::build_git_clone_command(
            "https://example.invalid/demo.git",
            &missing,
            Some(("nobody", Some(Path::new("/tmp")))),
        )
        .expect("build sudo git clone command");
        assert!(sudo_cmd.as_std().get_args().any(|arg| arg == "nobody"));
        let direct_cmd =
            AurClient::build_git_clone_command("https://example.invalid/demo.git", &missing, None)
                .expect("build direct git clone command");
        let expected_git =
            crate::core::privilege::root_controlled_program_path("git").expect("system git");
        assert_eq!(direct_cmd.as_std().get_program(), expected_git.as_os_str());

        assert!(
            AurClient::resolve_sudo_owner(None)
                .expect("none owner")
                .is_none()
        );
        let resolved =
            AurClient::resolve_sudo_owner(Some("nobody".to_owned())).expect("some owner");
        assert_eq!(resolved.as_ref().map(|(u, _)| u.as_str()), Some("nobody"));

        temp_env::with_vars([("SUDO_USER", Some("nobody")), ("DOAS_USER", None)], || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            assert!(
                runtime
                    .block_on(client.git_clone_from("missing", &missing.to_string_lossy()))
                    .is_err()
            );
        });
    }

    #[tokio::test]
    async fn aur_rpc_loopback_handles_info_search_detailed_and_transient_retry() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("private dir");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let endpoint = format!("http://{}/rpc", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let replies: [(&str, &[u8]); 4] = [
                (
                    "200 OK",
                    br#"{"type":"info","resultcount":1,"results":[{"Name":"demo","Version":"1.2-1","Description":"Demo"}]}"#,
                ),
                ("503 Service Unavailable", b"overloaded"),
                (
                    "200 OK",
                    br#"{"type":"search","resultcount":1,"results":[{"Name":"demo","Version":"1.2-1","Description":"Demo"}]}"#,
                ),
                (
                    "200 OK",
                    br#"{"type":"search","resultcount":1,"results":[{"Name":"demo","Version":"1.2-1","Description":"Demo","Maintainer":null,"NumVotes":1,"Popularity":1.0,"OutOfDate":null,"FirstSubmitted":0,"LastModified":0,"URL":null,"Depends":null,"License":null}]}"#,
                ),
            ];
            for (status, body) in replies {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await.expect("read");
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    String::from_utf8_lossy(body)
                );
                stream.write_all(reply.as_bytes()).await.expect("write");
                stream.shutdown().await.expect("shutdown");
            }
        });
        let mut settings = Settings::default();
        settings.aur.use_metadata_archive = false;
        let client = AurClient {
            build_dir: dir.path().join("aur"),
            settings,
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: Some(false),
        };
        let pkg = client
            .info_at(&endpoint, "demo")
            .await
            .expect("info_at")
            .expect("demo package");
        assert_eq!(pkg.name, "demo");
        // search_at exercises the shared fetch_aur_rpc retry on HTTP 503.
        let searched = client
            .search_at(&endpoint, "demo")
            .await
            .expect("search_at");
        assert_eq!(searched.len(), 1);
        let detailed = search_detailed_at(&endpoint, "demo")
            .await
            .expect("search_detailed_at");
        assert_eq!(detailed.len(), 1);
        assert!(search_detailed("").await.is_err());
        server.await.expect("server join");
    }

    #[test]
    fn finish_checkout_refresh_and_dependency_classification_cover_all_outcomes() {
        let pb = crate::cli::modern_ui::modern_spinner("Updating", "demo source");
        AurClient::finish_checkout_refresh("demo", &pb, Ok(())).expect("ok refresh");
        let pb_err = crate::cli::modern_ui::modern_spinner("Updating", "demo source");
        assert!(
            AurClient::finish_checkout_refresh("demo", &pb_err, Err(anyhow::anyhow!("err")))
                .is_err()
        );
        AurClient::warn_partial_source_prefetch("cov-demo", 0, 1);
        AurClient::warn_partial_source_prefetch("cov-demo", 1, 0);

        let pkg = Package {
            name: "demo".to_owned(),
            version: crate::package_managers::parse_version("1.2-1").expect("version"),
            description: "Demo".to_owned(),
            source: PackageSource::Aur,
            installed: false,
        };
        let mut aur_targets = std::collections::BTreeMap::new();
        let mut unresolved = Vec::new();
        AurClient::classify_aur_dependency(
            "demo>=1.0".to_owned(),
            Some(pkg.clone()),
            &mut aur_targets,
            &mut unresolved,
        );
        AurClient::classify_aur_dependency(
            "demo>=9.0".to_owned(),
            Some(pkg),
            &mut aur_targets,
            &mut unresolved,
        );
        AurClient::classify_aur_dependency(
            "absent-pkg".to_owned(),
            None,
            &mut aur_targets,
            &mut unresolved,
        );
        assert!(aur_targets.contains_key("demo"));
        assert_eq!(unresolved, ["demo>=9.0", "absent-pkg"]);
    }

    #[tokio::test]
    async fn authorize_package_outputs_from_handles_clone_refresh_and_review_modes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("private dir");
        let remotes_root = dir.path().join("aur-remotes");
        let bare_repo = remotes_root.join("cov-review.git");
        let seed_repo = dir.path().join("cov-review-seed");
        std::fs::create_dir_all(&remotes_root).expect("create remotes root");
        let run_git = |args: &[&std::ffi::OsStr]| {
            let out = std::process::Command::new("git")
                .args(args)
                .output()
                .expect("run git");
            assert!(out.status.success());
        };
        run_git(&["init".as_ref(), "--bare".as_ref(), bare_repo.as_os_str()]);
        run_git(&["init".as_ref(), seed_repo.as_os_str()]);
        run_git(&[
            "-C".as_ref(),
            seed_repo.as_os_str(),
            "config".as_ref(),
            "user.name".as_ref(),
            "Fixture".as_ref(),
        ]);
        run_git(&[
            "-C".as_ref(),
            seed_repo.as_os_str(),
            "config".as_ref(),
            "user.email".as_ref(),
            "fixture@example.invalid".as_ref(),
        ]);
        std::fs::write(
            seed_repo.join("PKGBUILD"),
            b"pkgname=cov-review\npkgver=1\npkgrel=1\narch=('any')\n",
        )
        .expect("write seed PKGBUILD");
        std::fs::write(
            seed_repo.join(".SRCINFO"),
            b"pkgbase = cov-review\n\tpkgver = 1\n\tpkgrel = 1\n\tarch = any\npkgname = cov-review\n",
        )
        .expect("write seed .SRCINFO");
        run_git(&[
            "-C".as_ref(),
            seed_repo.as_os_str(),
            "add".as_ref(),
            "PKGBUILD".as_ref(),
            ".SRCINFO".as_ref(),
        ]);
        run_git(&[
            "-C".as_ref(),
            seed_repo.as_os_str(),
            "commit".as_ref(),
            "-m".as_ref(),
            "seed".as_ref(),
        ]);
        run_git(&[
            "-C".as_ref(),
            seed_repo.as_os_str(),
            "push".as_ref(),
            bare_repo.as_os_str(),
            "HEAD:refs/heads/master".as_ref(),
        ]);
        run_git(&[
            "-C".as_ref(),
            bare_repo.as_os_str(),
            "symbolic-ref".as_ref(),
            "HEAD".as_ref(),
            "refs/heads/master".as_ref(),
        ]);

        let remotes_base = remotes_root.to_string_lossy().into_owned();
        let mut review_settings = Settings::default();
        review_settings.aur.review_pkgbuild = true;
        let review_client = AurClient {
            build_dir: dir.path().join("review-aur"),
            settings: review_settings,
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: Some(false),
        };
        assert!(
            review_client
                .install_package_outputs("invalid name!", &[])
                .await
                .is_err()
        );
        assert!(
            review_client
                .authorize_package_outputs_from(
                    "cov-missing",
                    &["cov-missing".to_owned()],
                    &remotes_base,
                )
                .await
                .is_err()
        );
        let review_err = review_client
            .authorize_package_outputs_from("cov-review", &["cov-review".to_owned()], &remotes_base)
            .await
            .expect_err("unattended review_pkgbuild must fail");
        let msg = review_err.to_string();
        assert!(msg.contains("interactive terminal") || msg.contains("root"));
        std::fs::create_dir_all(review_client.build_dir.join("cov-missing-refresh"))
            .expect("mkdir missing refresh");
        assert!(
            review_client
                .authorize_package_outputs_from(
                    "cov-missing-refresh",
                    &["cov-missing-refresh".to_owned()],
                    &remotes_base,
                )
                .await
                .is_err()
        );
        // Second call hits the existing-checkout refresh path.
        assert!(
            review_client
                .authorize_package_outputs_from(
                    "cov-review",
                    &["cov-review".to_owned()],
                    &remotes_base,
                )
                .await
                .is_err()
        );
        let mut noreview_settings = Settings::default();
        noreview_settings.aur.review_pkgbuild = false;
        let noreview_client = AurClient {
            build_dir: dir.path().join("review-aur"),
            settings: noreview_settings,
            package_base_locks: Arc::new(dashmap::DashMap::new()),
            attended: Some(false),
        };
        let noreview_res = noreview_client
            .authorize_package_outputs_from("cov-review", &["cov-review".to_owned()], &remotes_base)
            .await;
        assert_eq!(noreview_res.is_ok(), !crate::core::is_root());
    }

    #[test]
    fn sandbox_home_sanitization_and_seccomp_filters() {
        assert_eq!(
            sanitize_sandbox_home(Some(PathBuf::from("/usr")), "alice"),
            PathBuf::from("/home/alice")
        );
        assert_eq!(
            sanitize_sandbox_home(Some(PathBuf::from("relative/home")), "alice"),
            PathBuf::from("/home/alice")
        );
        assert_eq!(
            sanitize_sandbox_home(Some(PathBuf::from("/home/alice")), "alice"),
            PathBuf::from("/home/alice")
        );
        assert_eq!(
            sanitize_sandbox_home(None, "../bad"),
            PathBuf::from("/tmp/aur-home")
        );
        #[cfg(target_os = "linux")]
        {
            assert!(build_sandbox_seccomp_bpf_for("x86_64").is_some_and(|b| b.len() % 8 == 0));
            assert!(build_sandbox_seccomp_bpf_for("aarch64").is_some_and(|b| b.len() % 8 == 0));
            assert!(build_sandbox_seccomp_bpf_for("riscv64").is_none());
            let mut probe_cmd = Command::new("bwrap");
            let fd = attach_sandbox_seccomp(&mut probe_cmd).expect("attach seccomp");
            assert!(fd.is_some());
            let mut unsupported_cmd = Command::new("bwrap");
            assert!(
                attach_sandbox_seccomp_for(&mut unsupported_cmd, "riscv64")
                    .expect("unsupported arch seccomp")
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn reviewed_source_restore_recreates_deleted_file_with_captured_mode() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("PKGBUILD"), b"pkgname=demo\npkgver=1\n")?;
        let srcinfo = b"pkgbase = demo\n\tpkgver = 1\n\tpkgrel = 1\npkgname = demo\n";
        std::fs::write(dir.path().join(".SRCINFO"), srcinfo)?;
        let helper = dir.path().join("helper.sh");
        std::fs::write(&helper, b"#!/bin/sh\necho ok\n")?;
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755))?;

        let reviewed = ReviewedSource::capture_async(dir.path()).await?;
        // Simulate a build deleting a reviewed executable helper.
        std::fs::remove_file(&helper)?;
        assert!(reviewed.verify_async(dir.path()).await.is_err());

        reviewed.restore_reviewed_files_async(dir.path()).await?;
        assert_eq!(
            std::fs::symlink_metadata(&helper)?.permissions().mode() & 0o777,
            0o755
        );
        reviewed.verify_async(dir.path()).await?;

        // Simulate a build altering permissions without changing file contents.
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o600))?;
        assert!(reviewed.verify_async(dir.path()).await.is_err());
        reviewed.restore_reviewed_files_async(dir.path()).await?;
        assert_eq!(
            std::fs::symlink_metadata(&helper)?.permissions().mode() & 0o777,
            0o755
        );
        reviewed.verify_async(dir.path()).await?;
        Ok(())
    }

    #[test]
    fn escape_review_text_preserves_tabs_and_escapes_control_and_bidi() {
        let input = "line1\n\tindented\x1b[31m\u{202e}rtl";
        let escaped = escape_review_text(input);
        assert!(escaped.contains("\n\tindented"));
        assert!(!escaped.contains('\x1b'));
        assert!(!escaped.contains('\u{202e}'));
        assert!(escaped.contains("\\u{1b}"));
        assert!(escaped.contains("\\u{202e}"));
    }

    #[test]
    #[serial_test::serial]
    fn clean_all_rejects_symlink_build_dir_and_clears_paired_build_cache() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let real_target = dir.path().join("real-target");
        std::fs::create_dir(&real_target)?;
        std::fs::write(real_target.join("keep.txt"), b"keep")?;

        let symlink_build_dir = dir.path().join("symlink-aur");
        std::os::unix::fs::symlink(&real_target, &symlink_build_dir)?;
        let symlink_client = AurClient::test_client_in(symlink_build_dir, false);
        let err = symlink_client
            .clean_all()
            .expect_err("clean_all must reject a symlinked build_dir");
        assert!(err.to_string().contains("not a real directory"), "{err:#}");
        assert!(real_target.join("keep.txt").exists());

        let real_build_dir = dir.path().join("real-aur");
        std::fs::create_dir(&real_build_dir)?;
        let cache = PAIRED_BUILD_CACHE.get_or_init(|| Mutex::new(HashSet::new()));
        cache.lock().expect("lock").insert("stale-key".to_owned());

        let real_client = AurClient::test_client_in(real_build_dir, false);
        real_client.clean_all()?;
        assert!(
            cache.lock().expect("lock").is_empty(),
            "clean_all must clear PAIRED_BUILD_CACHE"
        );
        Ok(())
    }

    #[test]
    fn reviewed_source_capture_propagates_nested_directory_error() -> Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("PKGBUILD"), b"pkgname=demo\npkgver=1\n")?;
        let srcinfo = b"pkgbase = demo\n\tpkgver = 1\n\tpkgrel = 1\npkgname = demo\n";
        std::fs::write(dir.path().join(".SRCINFO"), srcinfo)?;
        let nested = dir.path().join("nested");
        std::fs::create_dir(&nested)?;
        std::os::unix::fs::symlink("/etc/passwd", nested.join("escape"))?;

        let err = ReviewedSource::capture(dir.path())
            .expect_err("nested escaping symlink must propagate through recursive visit");
        assert!(err.to_string().contains("relative"), "{err:#}");
        Ok(())
    }

    #[tokio::test]
    async fn search_at_logs_and_returns_transport_error() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut client = AurClient::test_client_in(dir.path().to_path_buf(), false);
        client.settings.aur.use_metadata_archive = false;

        let err = client
            .search_at("://invalid-endpoint", "demo")
            .await
            .expect_err("invalid endpoint must return transport error");
        assert!(matches!(
            err.downcast_ref::<AurRpcRequestError>(),
            Some(AurRpcRequestError::Transport)
        ));

        // Also cover non-transport RPC error path (skips transport warning).
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut req = [0_u8; 512];
            let _ = stream.read(&mut req).await;
            let body =
                br#"{"version":5,"type":"error","resultcount":0,"results":[],"error":"boom"}"#;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(body).await;
        });
        let api_err = client
            .search_at(&format!("http://{addr}/rpc"), "demo")
            .await
            .expect_err("API error must propagate");
        assert!(!matches!(
            api_err.downcast_ref::<AurRpcRequestError>(),
            Some(AurRpcRequestError::Transport)
        ));
        server.await.expect("server");
        Ok(())
    }

    #[tokio::test]
    async fn build_jobs_for_updates_at_and_resolve_package_base_at_parse_rpc_info() -> Result<()> {
        let body = r#"{"version":5,"type":"multiinfo","resultcount":1,"results":[{"Name":"demo-bin","PackageBase":"demo","Version":"1.0-1"}]}"#;
        let response_bytes = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let mut req = [0_u8; 4096];
                let _ = socket.read(&mut req).await.expect("read");
                socket
                    .write_all(response_bytes.as_bytes())
                    .await
                    .expect("write");
            }
        });

        let dir = tempfile::tempdir()?;
        let client = AurClient::test_client_in(dir.path().to_path_buf(), false);
        assert!(client.build_jobs_for_updates(&[]).await?.is_empty());

        let endpoint = format!("http://{addr}/rpc");
        let requested = vec!["demo-bin".to_owned()];
        let jobs = client
            .build_jobs_for_updates_at(&endpoint, &requested)
            .await?;
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].package, "demo");
        assert_eq!(jobs[0].outputs, requested);

        let base = client
            .resolve_package_base_at(&endpoint, "demo-bin")
            .await?;
        assert_eq!(base, "demo");
        let fallback = client
            .resolve_package_base_at("://invalid", "demo-bin")
            .await?;
        assert_eq!(fallback, "demo-bin");
        server.await.expect("rpc server");
        Ok(())
    }

    #[tokio::test]
    async fn install_package_outputs_and_aur_dependencies_orchestrate_hooks() -> Result<()> {
        fn fake_authorize<'a>(
            client: &'a AurClient,
            package: &'a str,
            _outputs: &'a [String],
        ) -> BoxFuture<'a, Result<AuthorizedBuild>> {
            client.test_authorized_build(package).boxed()
        }
        fn fake_preacquire<'a>(
            _client: &'a AurClient,
            _package: &'a str,
            _purpose: &'a str,
        ) -> BoxFuture<'a, Result<()>> {
            futures::future::ready(Ok(())).boxed()
        }
        fn fake_build<'a>(
            client: &'a AurClient,
            _authorized: AuthorizedBuild,
            _sudoloop: Option<&'a crate::core::sudoloop::SudoLoop>,
        ) -> BoxFuture<'a, Result<BuiltPackages>> {
            futures::future::ready(AurClient::test_built_hooked_package(&client.build_dir)).boxed()
        }
        fn fake_install<'a>(
            _batches: &'a [BuiltPackages],
            _sudoloop: Option<&'a crate::core::sudoloop::SudoLoop>,
            _attended: bool,
        ) -> BoxFuture<'a, Result<()>> {
            futures::future::ready(Ok(())).boxed()
        }
        fn fake_build_dep<'a>(
            client: &'a AurClient,
            _package: &'a str,
            _in_flight: &'a mut AHashSet<String>,
            _sudoloop: Option<&'a crate::core::sudoloop::SudoLoop>,
        ) -> BoxFuture<'a, Result<BuiltPackages>> {
            futures::future::ready(AurClient::test_built_hooked_package(&client.build_dir)).boxed()
        }

        let dir = tempfile::tempdir()?;
        let client = AurClient::test_client_in(dir.path().to_path_buf(), false);

        // Cover default install_package_outputs + authorize_outputs_box.
        let invalid = client.install_package_outputs("../bad", &[]).await;
        assert!(invalid.is_err());

        // Cover install_package_outputs_with with privileges + sudoloop enabled.
        let ops = InstallOutputsOps {
            authorize: fake_authorize,
            preacquire: fake_preacquire,
            build: fake_build,
            install: fake_install,
        };
        let outputs = vec!["wave-hook".to_owned()];
        let run = client
            .install_package_outputs_with("wave-hook", &outputs, true, true, &ops)
            .await;
        assert!(run.is_ok(), "{run:?}");

        // Cover install_aur_dependencies + install_aur_dependencies_with.
        let mut in_flight = AHashSet::new();
        let empty = client
            .install_aur_dependencies("demo", Vec::new(), &mut in_flight, None)
            .await;
        assert!(empty.is_ok(), "{empty:?}");
        let deps = vec![AurTarget {
            name: "wave-hook".to_owned(),
            relations: vec!["wave-hook>=1".to_owned()],
        }];
        let dep_run = client
            .install_aur_dependencies_with(
                "demo",
                deps,
                &mut in_flight,
                None,
                fake_build_dep,
                fake_install,
            )
            .await;
        assert!(dep_run.is_ok(), "{dep_run:?}");

        // Cover remaining thin box adapters offline without external side effects.
        let _ = client.preacquire_privileges_box("demo", "AUR build").await;
        let missing_auth = client.test_authorized_build("missing-pkg").await?;
        let missing_res = client
            .build_authorized_outputs_box(missing_auth, None)
            .await;
        assert!(missing_res.is_err());
        let mut cycle = AHashSet::from(["cycle".to_owned()]);
        let cycle_res = client
            .build_aur_dependency_box("cycle", &mut cycle, None)
            .await;
        assert!(cycle_res.is_err());
        let hooked = AurClient::test_built_hooked_package(&client.build_dir)?;
        let install_res =
            AurClient::install_built_batch_box(std::slice::from_ref(&hooked), None, false).await;
        assert!(install_res.is_err());
        Ok(())
    }

    #[test]
    fn clean_build_dir_with_handles_user_commands_and_inspect_errors() -> Result<()> {
        use std::os::unix::process::ExitStatusExt;

        let dir = tempfile::tempdir()?;
        let build_dir = dir.path().join("aur");
        std::fs::create_dir(&build_dir)?;

        let rm_fail = AurClient::clean_build_dir_with(
            &build_dir,
            Some("builder"),
            |_user, program, _args, _dir| {
                let code = if program == "rm" { 256 } else { 0 };
                Ok(std::process::ExitStatus::from_raw(code))
            },
        )
        .expect_err("rm failure must bubble up");
        assert!(
            rm_fail
                .to_string()
                .contains("Failed to clean directory as user 'builder'")
        );

        let mkdir_fail = AurClient::clean_build_dir_with(
            &build_dir,
            Some("builder"),
            |_user, program, _args, _dir| {
                let code = if program == "mkdir" { 256 } else { 0 };
                Ok(std::process::ExitStatus::from_raw(code))
            },
        )
        .expect_err("mkdir failure must bubble up");
        assert!(
            mkdir_fail
                .to_string()
                .contains("Failed to recreate directory as user 'builder'")
        );

        let mut seen = Vec::new();
        let cleaned = AurClient::clean_build_dir_with(
            &build_dir,
            Some("builder"),
            |user, program, args, path| {
                seen.push((
                    user.to_owned(),
                    program.to_owned(),
                    args.len(),
                    path.to_path_buf(),
                ));
                Ok(std::process::ExitStatus::from_raw(0))
            },
        );
        assert!(cleaned.is_ok(), "{cleaned:?}");
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].1, "rm");
        assert_eq!(seen[1].1, "mkdir");

        // Non-directory parent triggers ENOTDIR from symlink_metadata (not NotFound).
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"file")?;
        let inspect_err =
            AurClient::clean_build_dir_with(&blocker.join("child"), None, run_sudo_as_user)
                .expect_err("ENOTDIR must be reported with context");
        assert!(
            inspect_err
                .to_string()
                .contains("Failed to inspect AUR build directory")
        );

        // Missing directory is a no-op.
        AurClient::clean_build_dir_with(&dir.path().join("missing"), None, run_sudo_as_user)?;

        // Direct sudo helper rejects invalid user names before spawning anything.
        let invalid_user = run_sudo_as_user("-invalid", "rm", &["-rf", "--"], &build_dir)
            .expect_err("invalid user must be rejected");
        assert!(
            invalid_user
                .to_string()
                .contains("Invalid original user name")
        );
        let _ = run_sudo_as_user("nobody", "true", &[], &build_dir);
        Ok(())
    }
}
