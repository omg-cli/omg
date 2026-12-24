//! Security policy enforcement and package security grading
//!
//! Defines security policies for package approval/rejection based on
//! vulnerabilities, licenses, and trust levels with A-F grading.

mod license;

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use crate::cli::style::sanitize_terminal_text;
use crate::core::paths;
use crate::package_managers::types::SecurityOrigin;

#[cfg(test)]
pub(crate) use license::classify_license_expression;
pub use license::combined_license_expression;
pub(crate) use license::{
    LicenseClassification, assess_license_expression, license_matches_allowlist,
    spdx_license_tokens,
};

const MAX_POLICY_BYTES: u64 = 1024 * 1024;

fn read_bounded_policy_bytes(reader: impl Read) -> io::Result<String> {
    let mut bytes = Vec::new();
    reader.take(MAX_POLICY_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_POLICY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Security policy exceeds 1 MiB limit",
        ));
    }
    String::from_utf8(bytes).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

#[cfg(unix)]
fn is_trusted_policy_owner_and_mode(uid: u32, mode: u32, expected_uid: u32) -> bool {
    let owner_ok = uid == 0 || uid == expected_uid;
    let mode_ok = mode & 0o022 == 0;
    owner_ok && mode_ok
}

#[cfg(unix)]
fn verify_policy_ancestors_for_root(path: &Path, expected_uid: u32) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let perm_denied = |msg: String| io::Error::new(io::ErrorKind::PermissionDenied, msg);
    // Walk every ancestor directory from the parent up to `/` using symlink_metadata
    // BEFORE opening the policy file so a symlink or group/world-writable parent
    // directory cannot redirect root's policy read (CWE-59 / CWE-732). Sticky
    // root-owned temporary roots (e.g. /tmp) remain permitted for isolated fixtures.
    let mut current = path.parent();
    while let Some(dir) = current {
        if dir.as_os_str().is_empty() {
            break;
        }
        let meta = fs::symlink_metadata(dir)?;
        #[cfg(target_os = "macos")]
        let is_macos_os_symlink = meta.file_type().is_symlink()
            && meta.uid() == 0
            && matches!(dir.to_str(), Some("/etc" | "/var" | "/tmp"));
        #[cfg(not(target_os = "macos"))]
        let is_macos_os_symlink = false;
        if !is_macos_os_symlink && (meta.file_type().is_symlink() || !meta.file_type().is_dir()) {
            return Err(perm_denied(format!(
                "Security policy parent directory must not be a symlink: {}",
                dir.display()
            )));
        }
        let dir_uid = meta.uid();
        let dir_mode = meta.mode();
        let is_sticky_root_dir = dir_uid == 0 && (dir_mode & 0o1000 != 0);
        if !is_macos_os_symlink
            && !is_sticky_root_dir
            && !is_trusted_policy_owner_and_mode(dir_uid, dir_mode, expected_uid)
        {
            return Err(perm_denied(format!(
                "Security policy parent directory has untrusted ownership or permissions: {}",
                dir.display()
            )));
        }
        current = dir.parent();
    }
    Ok(())
}

#[cfg(unix)]
fn verify_policy_metadata_for_root(
    path: &Path,
    file_metadata: &fs::Metadata,
    expected_uid: u32,
) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let perm_denied = |msg: String| io::Error::new(io::ErrorKind::PermissionDenied, msg);
    if !is_trusted_policy_owner_and_mode(file_metadata.uid(), file_metadata.mode(), expected_uid) {
        return Err(perm_denied(format!(
            "Security policy has untrusted ownership or permissions: {}",
            path.display()
        )));
    }
    verify_policy_ancestors_for_root(path, expected_uid)
}

fn read_policy_file_with(
    path: &Path,
    is_root: bool,
    invoking_uid_fn: impl FnOnce() -> anyhow::Result<u32>,
) -> io::Result<String> {
    #[cfg(not(unix))]
    let _ = (is_root, invoking_uid_fn);
    #[cfg(unix)]
    let expected_uid = if is_root {
        let uid = invoking_uid_fn()
            .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))?;
        verify_policy_ancestors_for_root(path, uid)?;
        Some(uid)
    } else {
        None
    };
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Security policy must be a regular file",
        ));
    }
    #[cfg(unix)]
    if let Some(uid) = expected_uid {
        verify_policy_metadata_for_root(path, &metadata, uid)?;
    }
    if metadata.len() > MAX_POLICY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Security policy exceeds 1 MiB limit",
        ));
    }
    read_bounded_policy_bytes(file)
}

fn read_policy_file(path: &Path) -> io::Result<String> {
    #[cfg(unix)]
    let uid_fn = crate::core::privilege::invoking_uid;
    #[cfg(not(unix))]
    let uid_fn = || Ok(0);
    read_policy_file_with(path, crate::core::is_root(), uid_fn)
}

/// Failures from loading a security policy or checking a package against it.
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error(
        "Legacy [security] settings in {path} cannot be enforced from config.toml. Manually migrate them to the sibling policy.toml as top-level keys, validate its supported values (minimum_grade uses Risk, Community, Verified or Locked), then remove [security] from config.toml. Neither file was changed; an existing policy.toml does not resolve conflicting legacy settings."
    )]
    LegacySecurityConfig { path: String },
    #[error("Failed to read security policy: {path}")]
    Read {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("Failed to parse security policy: {path}")]
    Parse {
        path: String,
        #[source]
        source: toml::de::Error,
    },
    #[error("Security Grade '{grade}' for '{name}' is below required minimum '{minimum}'")]
    GradeTooLow {
        name: String,
        grade: SecurityGrade,
        minimum: SecurityGrade,
    },
    #[error("Package '{name}' is banned by security policy")]
    Banned { name: String },
    #[error("Package '{name}' is from AUR, which is disabled by security policy")]
    AurDisabled { name: String },
    #[error("Package '{name}' is unsigned; security policy requires PGP or checksum verification")]
    PgpRequired { name: String },
    #[error("Package '{name}' has license '{license}' which is not in allowed list")]
    LicenseNotAllowed { name: String, license: String },
    #[error("Package '{name}' has unknown license, but allowed list is enforced")]
    LicenseUnknown { name: String },
    #[error("Invalid Arch advisory repository scope: {reason}")]
    AdvisoryScope { reason: String },
    #[error(
        "Package '{name}' has possible vulnerability matches with unknown applicability; minimum grade '{minimum}' requires review"
    )]
    PotentialFinding {
        name: String,
        minimum: SecurityGrade,
    },
    #[error("Package '{name}' has unknown advisory coverage: {reason}")]
    UnknownCoverage { name: String, reason: String },
    #[error("FreshSnapshot requires the private native prepared admission owner")]
    PreparedAdmissionRequired,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecurityGrade {
    Risk = 0,      // Known vulnerabilities
    Community = 1, // AUR/Unsigned
    Verified = 2,  // PGP or Checksum
    Locked = 3,    // SLSA + PGP
}

impl std::fmt::Display for SecurityGrade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Locked => write!(f, "LOCKED (SLSA + PGP)"),
            Self::Verified => write!(f, "VERIFIED (PGP/Checksum)"),
            Self::Community => write!(f, "COMMUNITY (AUR/Unsigned)"),
            Self::Risk => write!(f, "RISK (Vulnerabilities)"),
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AdvisoryRequirement {
    Optional,
    #[default]
    Review,
    FreshSnapshot,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SecurityPolicy {
    #[serde(default = "default_minimum_grade")]
    pub minimum_grade: SecurityGrade,
    #[serde(default = "default_true")]
    pub allow_aur: bool,
    #[serde(default)]
    pub require_pgp: bool,
    #[serde(default)]
    pub allowed_licenses: Vec<String>,
    #[serde(default)]
    pub banned_packages: Vec<String>,
    #[serde(default)]
    pub advisory_requirement: AdvisoryRequirement,
    #[serde(default, deserialize_with = "deserialize_advisory_repositories")]
    pub arch_advisory_repositories: BTreeSet<String>,
}

fn deserialize_advisory_repositories<'de, D>(deserializer: D) -> Result<BTreeSet<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let repositories = BTreeSet::deserialize(deserializer)?;
    validate_advisory_repositories(&repositories).map_err(serde::de::Error::custom)?;
    Ok(repositories)
}

fn validate_advisory_repositories(repositories: &BTreeSet<String>) -> Result<(), PolicyError> {
    if repositories.len() > 64
        || repositories.iter().any(|name| {
            name.is_empty()
                || name.len() > 128
                || !name.as_bytes()[0].is_ascii_alphanumeric()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
        })
    {
        return Err(PolicyError::AdvisoryScope {
            reason: "use at most 64 repository names of at most 128 ASCII letters, digits, '.', '_', '+' or '-'".into(),
        });
    }
    Ok(())
}

const fn default_minimum_grade() -> SecurityGrade {
    SecurityGrade::Community
}

const fn default_true() -> bool {
    true
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self {
            minimum_grade: SecurityGrade::Community,
            allow_aur: true,
            require_pgp: false,
            allowed_licenses: Vec::new(),
            banned_packages: Vec::new(),
            advisory_requirement: AdvisoryRequirement::Optional,
            arch_advisory_repositories: BTreeSet::new(),
        }
    }
}

static INHERITED_POLICY: std::sync::OnceLock<SecurityPolicy> = std::sync::OnceLock::new();
pub const POLICY_MARKER: &str = "__omg_policy=";

/// The privileged child receives the parent's policy as bounded argv data,
/// since sudo resets XDG configuration environment variables.
///
/// The payload is authenticated by [`validate_inherited_policy`]: argv is
/// caller-controlled, so the child only accepts handoffs that match the
/// policy it re-derives from a root-trusted location.
fn decode_inherited_policy(argument: &str) -> anyhow::Result<SecurityPolicy> {
    let encoded = argument
        .strip_prefix(POLICY_MARKER)
        .ok_or_else(|| anyhow::anyhow!("Missing policy marker"))?;
    anyhow::ensure!(encoded.len() <= 65536, "Inherited policy exceeds limit");
    let policy = serde_json::from_slice(&hex::decode(encoded)?)?;
    validate_inherited_policy(&policy)?;
    Ok(policy)
}

fn inherit_policy_into(
    slot: &std::sync::OnceLock<SecurityPolicy>,
    argument: &str,
) -> anyhow::Result<()> {
    let policy = decode_inherited_policy(argument)?;
    slot.set(policy)
        .map_err(|_| anyhow::anyhow!("Duplicate inherited policy"))
}

fn inherit_policy_with(
    is_root: bool,
    slot: &std::sync::OnceLock<SecurityPolicy>,
    argument: &str,
) -> anyhow::Result<()> {
    anyhow::ensure!(is_root, "Only an elevated child can inherit policy");
    inherit_policy_into(slot, argument)
}

pub fn inherit_policy(argument: &str) -> anyhow::Result<()> {
    inherit_policy_with(
        crate::core::privilege::is_root(),
        &INHERITED_POLICY,
        argument,
    )
}

/// Authenticate the elevation handoff. The argv payload is forgeable: anyone
/// permitted to run `sudo omg` can append their own `__omg_policy=` argument
/// and replace the enforced package policy (weaken `require_pgp`, empty the
/// license allowlist, re-enable AUR) without ever editing a policy file. The
/// child therefore re-derives the policy from a root-trusted location — the
/// invoking user's config directory, resolved through sudo's own `SUDO_USER`
/// identity, which the caller cannot influence — and only accepts a handoff
/// that matches it exactly. A parent policy loaded from a custom
/// `OMG_CONFIG_DIR` cannot be authenticated across sudo and fails closed.
fn validate_inherited_policy(policy: &SecurityPolicy) -> anyhow::Result<()> {
    let config_dir = crate::core::paths::trusted_config_dir()?;
    let trusted = SecurityPolicy::load_optional(config_dir.join("policy.toml"))?;
    anyhow::ensure!(
        policy == &trusted,
        "Inherited elevation policy does not match the invoking user's trusted policy file; \
         refusing the forgeable policy handoff (custom OMG_CONFIG_DIR cannot cross sudo elevation)"
    );
    Ok(())
}

fn explicit_policy_exists_in(
    slot: &std::sync::OnceLock<SecurityPolicy>,
    config_dir: anyhow::Result<PathBuf>,
) -> bool {
    if slot.get().is_some() {
        return true;
    }
    let Ok(config_dir) = config_dir else {
        // Fail closed: force callers into SecurityPolicy::load_default() which surfaces the error.
        return true;
    };
    // Use symlink_metadata so dangling symlinks or inaccessible entries fail
    // closed through SecurityPolicy::load_default() rather than looking absent.
    !matches!(
        fs::symlink_metadata(config_dir.join("policy.toml")),
        Err(error) if error.kind() == io::ErrorKind::NotFound
    )
}

fn explicit_policy_exists_with(slot: &std::sync::OnceLock<SecurityPolicy>) -> bool {
    explicit_policy_exists_in(slot, paths::trusted_config_dir())
}

pub fn explicit_policy_exists() -> bool {
    explicit_policy_exists_with(&INHERITED_POLICY)
}

pub fn policy_handoff() -> anyhow::Result<Option<String>> {
    if !explicit_policy_exists() {
        let config_dir = paths::trusted_config_dir()?;
        reject_legacy_security_file(&config_dir.join("config.toml"))?;
        return Ok(None);
    }
    let bytes = serde_json::to_vec(&SecurityPolicy::load_default()?)?;
    anyhow::ensure!(
        bytes.len() <= 32768,
        "Security policy exceeds elevation handoff limit"
    );
    Ok(Some(format!("{POLICY_MARKER}{}", hex::encode(bytes))))
}

impl SecurityPolicy {
    /// Load policy from file. A missing file is not handled here; callers that
    /// want defaults for an absent policy should use [`Self::load_optional`].
    ///
    /// # Errors
    /// Returns [`PolicyError::Read`] for unreadable files and
    /// [`PolicyError::Parse`] for malformed TOML or unsupported policy fields.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        let path = path.as_ref();
        let safe_path = sanitize_terminal_text(&path.display().to_string());
        let content = read_policy_file(path).map_err(|source| PolicyError::Read {
            path: safe_path.clone(),
            source,
        })?;
        toml::from_str(&content).map_err(|source| PolicyError::Parse {
            path: safe_path,
            source,
        })
    }

    /// Load a policy file, using the built-in default only when the file is absent.
    /// Populated legacy security controls in its sibling config.toml fail closed
    /// even when the policy exists, because their migration/conflicts are unresolved.
    pub fn load_optional(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        reject_legacy_security_file(&path.as_ref().with_file_name("config.toml"))?;
        match Self::load(&path) {
            Ok(policy) => Ok(policy),
            Err(PolicyError::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                // Missing optional configuration is normal. Keep the fallback
                // visible once to verbose diagnostics without polluting routine
                // commands or machine-readable output.
                static MISSING_POLICY_LOGGED: std::sync::atomic::AtomicBool =
                    std::sync::atomic::AtomicBool::new(false);
                if !MISSING_POLICY_LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    tracing::debug!(
                        path = %path.as_ref().display(),
                        "No policy file; using permissive built-in default (AUR allowed)"
                    );
                }
                Ok(Self::default())
            }
            Err(error) => Err(error),
        }
    }

    /// Load from default location (~/.config/omg/policy.toml).
    /// A missing file uses the built-in default; a corrupt or unreadable file fails closed.
    pub fn load_default() -> Result<Self, PolicyError> {
        Self::load_default_with(&INHERITED_POLICY)
    }

    fn load_default_in(
        slot: &std::sync::OnceLock<Self>,
        config_dir: anyhow::Result<PathBuf>,
    ) -> Result<Self, PolicyError> {
        if let Some(policy) = slot.get() {
            return Ok(policy.clone());
        }
        let config_dir = config_dir.map_err(|err| PolicyError::Read {
            path: paths::ROOT_CONFIG_DIR.to_owned(),
            source: io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()),
        })?;
        Self::load_optional(config_dir.join("policy.toml"))
    }

    fn load_default_with(slot: &std::sync::OnceLock<Self>) -> Result<Self, PolicyError> {
        Self::load_default_in(slot, paths::trusted_config_dir())
    }

    pub(crate) fn load_current() -> anyhow::Result<Self> {
        let config_dir = paths::trusted_config_dir()?;
        let current = Self::load_optional(config_dir.join("policy.toml"))?;
        if let Some(inherited) = INHERITED_POLICY.get() {
            anyhow::ensure!(
                inherited == &current,
                "Security policy changed after elevation; retry the operation"
            );
        }
        Ok(current)
    }

    pub(crate) fn validate_advisory_scope(&self) -> Result<(), PolicyError> {
        validate_advisory_repositories(&self.arch_advisory_repositories)
    }

    pub fn check_assessments(
        &self,
        assessments: &[super::vulnerability::PackageAssessment],
    ) -> Result<(), PolicyError> {
        self.validate_advisory_scope()?;
        if self.advisory_requirement == AdvisoryRequirement::FreshSnapshot {
            return Err(PolicyError::PreparedAdmissionRequired);
        }
        self.check_sources_and_findings(assessments)
    }

    #[must_use]
    pub(crate) fn arch_repository_origin(&self, repository: &str) -> SecurityOrigin {
        match repository {
            "" => SecurityOrigin::Unknown,
            repository if self.arch_advisory_repositories.contains(repository) => {
                SecurityOrigin::ArchRepository {
                    repository: repository.to_owned(),
                }
            }
            repository => SecurityOrigin::OtherRepository {
                repository: repository.to_owned(),
            },
        }
    }

    #[must_use]
    pub fn source_grade(origin: &crate::package_managers::types::SecurityOrigin) -> SecurityGrade {
        use crate::package_managers::types::SecurityOrigin;
        match origin {
            SecurityOrigin::ArchRepository { .. } | SecurityOrigin::DistributionPackage => {
                SecurityGrade::Verified
            }
            SecurityOrigin::OtherRepository { .. }
            | SecurityOrigin::AurArchive
            | SecurityOrigin::LocalArchive
            | SecurityOrigin::NpmRegistry
            | SecurityOrigin::CargoRegistry
            | SecurityOrigin::PyPiRegistry
            | SecurityOrigin::GoModule
            | SecurityOrigin::RuntimeVendor { .. }
            | SecurityOrigin::Unknown => SecurityGrade::Community,
        }
    }

    pub(crate) fn check_sources_and_findings(
        &self,
        assessments: &[super::vulnerability::PackageAssessment],
    ) -> Result<(), PolicyError> {
        use crate::core::security::scan::FindingApplicability;
        use crate::package_managers::types::SecurityOrigin;
        for assessment in assessments {
            let package = &assessment.package;
            let license = combined_license_expression(package.licenses.iter().map(String::as_str));
            self.check_source(&package.name, &package.origin, license.as_deref())?;
            if assessment
                .findings
                .iter()
                .any(|finding| finding.applicability == FindingApplicability::Applicable)
            {
                self.check_package(
                    &package.name,
                    matches!(package.origin, SecurityOrigin::AurArchive),
                    license.as_deref(),
                    SecurityGrade::Risk,
                )?;
            } else if !assessment.findings.is_empty() && self.minimum_grade > SecurityGrade::Risk {
                return Err(PolicyError::PotentialFinding {
                    name: sanitize_terminal_text(&package.name),
                    minimum: self.minimum_grade,
                });
            }
        }
        Ok(())
    }

    /// Check a package using the trust grade supplied by its source.
    ///
    /// Official repository metadata is treated as `Verified`; AUR and local
    /// inputs remain `Community` until a dedicated verification result exists.
    pub fn check_source(
        &self,
        name: &str,
        origin: &SecurityOrigin,
        license: Option<&str>,
    ) -> Result<(), PolicyError> {
        self.check_package(
            name,
            matches!(origin, SecurityOrigin::AurArchive),
            license,
            Self::source_grade(origin),
        )
    }

    /// Check if a package is allowed by policy
    pub fn check_package(
        &self,
        name: &str,
        is_aur: bool,
        license: Option<&str>,
        grade: SecurityGrade,
    ) -> Result<(), PolicyError> {
        if grade < self.minimum_grade {
            return Err(PolicyError::GradeTooLow {
                name: sanitize_terminal_text(name),
                grade,
                minimum: self.minimum_grade,
            });
        }

        if self
            .banned_packages
            .iter()
            .any(|banned| banned.eq_ignore_ascii_case(name))
        {
            return Err(PolicyError::Banned {
                name: sanitize_terminal_text(name),
            });
        }

        if is_aur && !self.allow_aur {
            return Err(PolicyError::AurDisabled {
                name: sanitize_terminal_text(name),
            });
        }

        if self.require_pgp && grade < SecurityGrade::Verified {
            return Err(PolicyError::PgpRequired {
                name: sanitize_terminal_text(name),
            });
        }

        if !self.allowed_licenses.is_empty() {
            match license {
                Some(lic) if license_matches_allowlist(lic, &self.allowed_licenses) => {}
                Some(lic) => {
                    return Err(PolicyError::LicenseNotAllowed {
                        name: sanitize_terminal_text(name),
                        license: sanitize_terminal_text(lic),
                    });
                }
                None => {
                    return Err(PolicyError::LicenseUnknown {
                        name: sanitize_terminal_text(name),
                    });
                }
            }
        }

        Ok(())
    }
}

fn reject_legacy_security_file(path: &Path) -> Result<(), PolicyError> {
    let safe_path = sanitize_terminal_text(&path.display().to_string());
    match read_policy_file(path) {
        Ok(content) => {
            let table = toml::from_str(&content).map_err(|source| PolicyError::Parse {
                path: safe_path,
                source,
            })?;
            validate_legacy_security_config(&table, path)
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(PolicyError::Read {
            path: safe_path,
            source,
        }),
    }
}

pub(crate) fn validate_legacy_security_config(
    table: &toml::Table,
    path: &Path,
) -> Result<(), PolicyError> {
    if let Some(security) = table.get("security")
        && !security.as_table().is_some_and(toml::Table::is_empty)
    {
        return Err(PolicyError::LegacySecurityConfig {
            path: sanitize_terminal_text(&path.display().to_string()),
        });
    }
    Ok(())
}

pub fn require_native_plan_support(backend: &str) -> anyhow::Result<()> {
    let policy = SecurityPolicy::load_default()?;
    anyhow::ensure!(
        !explicit_policy_exists() && policy == SecurityPolicy::default(),
        "{backend} cannot enforce an explicit OMG policy on its final dependency transaction; use a backend with prepared-plan policy enforcement"
    );
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod mod_coverage_tests {
    use super::*;

    #[test]
    fn security_grade_locked_display_and_bounded_reader_limit() {
        assert_eq!(SecurityGrade::Locked.to_string(), "LOCKED (SLSA + PGP)");
        let oversized = vec![b'a'; (MAX_POLICY_BYTES as usize) + 1];
        let err = read_bounded_policy_bytes(io::Cursor::new(oversized))
            .expect_err("oversized stream must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    #[serial_test::serial]
    fn decode_inherited_policy_validates_marker_size_and_file() {
        assert!(decode_inherited_policy("wrong-prefix").is_err());
        let oversized = format!("{POLICY_MARKER}{}", "a".repeat(65537));
        assert!(decode_inherited_policy(&oversized).is_err());
        assert!(inherit_policy("wrong-prefix").is_err());

        let trusted = SecurityPolicy::load_optional(paths::config_dir().join("policy.toml"))
            .expect("trusted policy");
        let encoded = format!(
            "{POLICY_MARKER}{}",
            hex::encode(serde_json::to_vec(&trusted).expect("json"))
        );
        let decoded = decode_inherited_policy(&encoded).expect("matching trusted policy");
        assert_eq!(decoded, trusted);

        let slot = std::sync::OnceLock::new();
        assert!(inherit_policy_with(false, &slot, &encoded).is_err());
        inherit_policy_with(true, &slot, &encoded).expect("first inherit succeeds");
        assert!(inherit_policy_with(true, &slot, &encoded).is_err());
        assert!(explicit_policy_exists_with(&slot));
        assert_eq!(
            SecurityPolicy::load_default_with(&slot).expect("load inherited"),
            trusted
        );

        let empty_slot = std::sync::OnceLock::new();
        assert!(explicit_policy_exists_in(
            &empty_slot,
            Err(anyhow::anyhow!("untrusted sudo user"))
        ));
        assert!(matches!(
            SecurityPolicy::load_default_in(
                &empty_slot,
                Err(anyhow::anyhow!("untrusted sudo user"))
            ),
            Err(PolicyError::Read { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn verify_policy_metadata_for_root_rejects_symlinks_wrong_owner_and_writable_modes() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let dir = tempfile::tempdir().expect("tempdir");
        let sub = dir.path().join("cfg");
        fs::create_dir(&sub).expect("mkdir cfg");
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).expect("chmod cfg");
        let policy_path = sub.join("policy.toml");
        fs::write(&policy_path, "minimum_grade = 'Community'\n").expect("write policy");
        fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).expect("chmod policy");
        let meta = fs::metadata(&policy_path).expect("meta");
        let owner_uid = meta.uid();

        // Matching owner with private permissions succeeds.
        verify_policy_metadata_for_root(&policy_path, &meta, owner_uid).expect("trusted policy");

        // Mismatched expected owner (unless file is root-owned) fails.
        let wrong_uid = owner_uid.wrapping_add(1);
        assert_eq!(
            verify_policy_metadata_for_root(&policy_path, &meta, wrong_uid).is_ok(),
            owner_uid == 0
        );

        // World-writable and group-writable policy files both fail.
        for bad_mode in [0o666, 0o660] {
            fs::set_permissions(&policy_path, fs::Permissions::from_mode(bad_mode))
                .expect("chmod bad mode");
            let bad_meta = fs::metadata(&policy_path).expect("bad meta");
            assert!(verify_policy_metadata_for_root(&policy_path, &bad_meta, owner_uid).is_err());
        }
        fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).expect("restore 600");

        // Case-insensitive banned_packages enforcement.
        let policy = SecurityPolicy {
            banned_packages: vec!["evilpkg".to_string()],
            ..SecurityPolicy::default()
        };
        assert!(matches!(
            policy.check_package("EvilPkg", false, None, SecurityGrade::Verified),
            Err(PolicyError::Banned { .. })
        ));

        // World-writable parent directory fails.
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o777)).expect("chmod dir 777");
        let ok_meta = fs::metadata(&policy_path).expect("ok meta");
        assert!(verify_policy_metadata_for_root(&policy_path, &ok_meta, owner_uid).is_err());
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).expect("restore dir 700");

        // Symlink ancestor directory fails.
        let link_dir = dir.path().join("link-cfg");
        std::os::unix::fs::symlink(&sub, &link_dir).expect("symlink dir");
        assert!(
            verify_policy_metadata_for_root(&link_dir.join("policy.toml"), &ok_meta, owner_uid)
                .is_err()
        );

        // Root-owned mode checks, relative-path parent termination, and root read wrapper.
        assert!(is_trusted_policy_owner_and_mode(0, 0o644, 1000));
        assert!(!is_trusted_policy_owner_and_mode(0, 0o664, 1000));
        verify_policy_metadata_for_root(Path::new("policy.toml"), &ok_meta, owner_uid)
            .expect("relative path stops at empty parent");
        assert!(read_policy_file_with(&policy_path, true, || Ok(owner_uid)).is_ok());
        assert!(
            read_policy_file_with(&policy_path, true, || Err(anyhow::anyhow!("bad uid"))).is_err()
        );
    }
}
