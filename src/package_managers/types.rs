//! Shared package manager types

use crate::core::{Package, PackageSource};
use std::borrow::Cow;

#[derive(Debug, PartialEq, Eq)]
pub struct PackageStatus {
    pub total: usize,
    pub explicit: usize,
    /// The orphan and update counts, in that order, when both were checked.
    pub maintenance: Option<(usize, usize)>,
}

impl PackageStatus {
    /// Preserve the zero placeholders for callers of the original count API.
    #[must_use]
    pub fn into_counts(self) -> (usize, usize, usize, usize) {
        let (orphans, updates) = self.maintenance.unwrap_or_default();
        (self.total, self.explicit, orphans, updates)
    }
}

impl From<(usize, usize, usize, usize)> for PackageStatus {
    fn from((total, explicit, orphans, updates): (usize, usize, usize, usize)) -> Self {
        Self {
            total,
            explicit,
            maintenance: Some((orphans, updates)),
        }
    }
}

/// One installed package selected by a native removal solver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovalPackage {
    pub name: String,
    pub version: String,
}

/// Advisory coordinate origin, independent of signing or publisher provenance.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SecurityOrigin {
    /// Prepared repository coordinates explicitly declared in the effective policy.
    /// This is not evidence of publisher identity or historical installed origin.
    ArchRepository {
        repository: String,
    },
    OtherRepository {
        repository: String,
    },
    AurArchive,
    LocalArchive,
    DistributionPackage,
    /// Exact coordinates from a validated public npm registry lock.
    NpmRegistry,
    CargoRegistry,
    PyPiRegistry,
    GoModule,
    /// Vendor runtime coordinates are independent of registry package names.
    RuntimeVendor {
        runtime: String,
        vendor: String,
    },
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegistryEcosystem {
    Npm,
    Cargo,
    PyPi,
    Go,
}

impl RegistryEcosystem {
    pub(crate) const fn osv_name(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Cargo => "crates.io",
            Self::PyPi => "PyPI",
            Self::Go => "Go",
        }
    }
}

impl SecurityOrigin {
    pub(crate) const fn registry_ecosystem(&self) -> Option<RegistryEcosystem> {
        match self {
            Self::NpmRegistry => Some(RegistryEcosystem::Npm),
            Self::CargoRegistry => Some(RegistryEcosystem::Cargo),
            Self::PyPiRegistry => Some(RegistryEcosystem::PyPi),
            Self::GoModule => Some(RegistryEcosystem::Go),
            _ => None,
        }
    }
}

/// Installed identity for security exports. Native versions are opaque strings;
/// absent metadata remains absent rather than being inferred from the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityPackage {
    pub origin: SecurityOrigin,
    pub name: String,
    pub version: String,
    /// Debian/Ubuntu source identity used by OSV, when distinct from the
    /// installed binary identity retained above for exports and attribution.
    pub advisory_source: Option<(String, String)>,
    pub architecture: Option<String>,
    pub description: String,
    pub licenses: Vec<String>,
}

impl SecurityPackage {
    #[must_use]
    pub fn advisory_identity(&self) -> (&str, &str) {
        self.advisory_source
            .as_ref()
            .map_or((&self.name, &self.version), |(name, version)| {
                (name.as_str(), version.as_str())
            })
    }
}

/// Installed software metadata used by the system SBOM.
#[derive(Debug, PartialEq, Eq)]
pub struct SbomPackage {
    pub package: SecurityPackage,
    /// Vendor declared in the installed RPM header.
    pub rpm_vendor: Option<String>,
}

impl From<SecurityPackage> for SbomPackage {
    fn from(package: SecurityPackage) -> Self {
        Self {
            package,
            rpm_vendor: None,
        }
    }
}

/// Canonical orphan rule for pacman-based systems (`pacman -Qdt` semantics).
///
/// A package is an orphan when it was **not** installed explicitly and no
/// other installed package requires it (neither directly nor optionally).
/// All orphan listings and counts (libalpm-backed and pure-Rust cache-backed)
/// MUST derive from this single predicate so the CLI, daemon, and status counts
/// cannot diverge.
#[must_use]
pub fn is_orphan_package(explicit: bool, unrequired: bool) -> bool {
    !explicit && unrequired
}

/// Case-insensitive ASCII substring test without allocation.
/// Only consumed by arch-gated search paths; kept for all feature combos.
#[cfg_attr(not(feature = "arch"), allow(dead_code))]
#[inline]
pub(crate) fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

#[cfg(feature = "arch")]
use alpm_types::Version as AlpmVersion;
#[cfg(feature = "arch")]
use std::str::FromStr;

#[cfg(all(feature = "arch", not(feature = "fedora")))]
pub type Version = AlpmVersion;

/// RPM releases can contain text that is invalid in an ALPM pkgrel.
#[cfg(all(feature = "arch", feature = "fedora"))]
#[derive(Debug, Clone, Eq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum Version {
    Arch(AlpmVersion),
    Rpm(String),
}

#[cfg(all(feature = "arch", feature = "fedora"))]
impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Arch(a), Self::Arch(b)) => cmp_alpm_total(a, b).is_eq(),
            (Self::Rpm(a), Self::Rpm(b)) => super::dnf::rpm::evr::compare_pair(a, b).is_eq(),
            _ => false,
        }
    }
}

#[cfg(all(feature = "arch", feature = "fedora"))]
impl From<alpm_types::FullVersion> for Version {
    fn from(value: alpm_types::FullVersion) -> Self {
        Self::Arch(value.into())
    }
}

#[cfg(all(feature = "arch", feature = "fedora"))]
impl FromStr for Version {
    type Err = <AlpmVersion as FromStr>::Err;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        AlpmVersion::from_str(raw).map(Self::Arch)
    }
}

#[cfg(all(feature = "arch", feature = "fedora"))]
impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Arch(version) => std::fmt::Display::fmt(version, f),
            Self::Rpm(version) => f.write_str(version),
        }
    }
}

#[cfg(all(feature = "arch", feature = "fedora"))]
impl std::hash::Hash for Version {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        match self {
            Self::Arch(version) => {
                0_u8.hash(state);
                version.epoch.map(|epoch| epoch.0).hash(state);
                let pkgver: &str = version.pkgver.as_ref();
                pkgver.hash(state);
                version
                    .pkgrel
                    .as_ref()
                    .map(|pkgrel| (pkgrel.major, pkgrel.minor))
                    .hash(state);
            }
            Self::Rpm(version) => {
                1_u8.hash(state);
                super::dnf::rpm::evr::hash_value(version, state);
            }
        }
    }
}

#[cfg(all(feature = "arch", feature = "fedora"))]
fn cmp_alpm_total(a: &AlpmVersion, b: &AlpmVersion) -> std::cmp::Ordering {
    a.epoch
        .cmp(&b.epoch)
        .then_with(|| {
            let lhs: &str = a.pkgver.as_ref();
            let rhs: &str = b.pkgver.as_ref();
            if lhs == rhs {
                std::cmp::Ordering::Equal
            } else {
                alpm::vercmp(lhs, rhs).then_with(|| lhs.cmp(rhs))
            }
        })
        .then_with(|| a.pkgrel.cmp(&b.pkgrel))
}

#[cfg(all(feature = "arch", feature = "fedora"))]
impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(all(feature = "arch", feature = "fedora"))]
impl Ord for Version {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (Self::Arch(a), Self::Arch(b)) => cmp_alpm_total(a, b),
            (Self::Rpm(a), Self::Rpm(b)) => super::dnf::rpm::evr::compare_pair(a, b),
            (Self::Arch(_), Self::Rpm(_)) => std::cmp::Ordering::Less,
            (Self::Rpm(_), Self::Arch(_)) => std::cmp::Ordering::Greater,
        }
    }
}

#[cfg(feature = "fedora")]
pub(crate) fn rpm_version(raw: &str) -> Version {
    Version::Rpm(raw.to_owned())
}

/// Ordered version for non-Arch backends (homebrew, debian-pure).
///
/// Regression guard: this was a bare `String`, so `1.9 > 1.10` compared
/// lexicographically and security updates were silently reported as up to
/// date on every non-Arch build.
#[cfg(not(feature = "arch"))]
#[derive(Debug, Clone, Eq, serde::Serialize, serde::Deserialize)]
pub struct DebVersion(String);

#[cfg(not(feature = "arch"))]
impl DebVersion {
    #[must_use]
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(not(feature = "arch"))]
impl std::fmt::Display for DebVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(not(feature = "arch"))]
impl PartialEq for DebVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

#[cfg(not(feature = "arch"))]
impl std::hash::Hash for DebVersion {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        debian_version::hash_deb_version(&self.0, state);
    }
}

#[cfg(not(feature = "arch"))]
impl PartialOrd for DebVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(not(feature = "arch"))]
impl Ord for DebVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        compare_deb_versions(&self.0, &other.0)
    }
}

#[cfg(any(
    not(feature = "arch"),
    feature = "debian",
    feature = "debian-pure",
    test
))]
mod debian_version {
    /// Compare two Debian package versions using Policy §5.6.12 ordering.
    ///
    /// This is the single comparator for both candidate-update ordering and
    /// dependency constraint resolution. Numeric runs are compared as strings,
    /// so repository-controlled versions cannot overflow an integer parser.
    pub(crate) fn compare_deb_versions(a: &str, b: &str) -> std::cmp::Ordering {
        if a == b {
            return std::cmp::Ordering::Equal;
        }
        let (epoch_a, rest_a) = split_deb_epoch(a);
        let (epoch_b, rest_b) = split_deb_epoch(b);
        match compare_deb_numeric_strings(epoch_a, epoch_b) {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }

        let (upstream_a, revision_a) = split_deb_revision(rest_a);
        let (upstream_b, revision_b) = split_deb_revision(rest_b);
        match compare_deb_part(upstream_a, upstream_b) {
            std::cmp::Ordering::Equal => compare_deb_part(revision_a, revision_b),
            other => other,
        }
    }

    #[cfg(not(feature = "arch"))]
    pub(super) fn hash_deb_version<H: std::hash::Hasher>(version: &str, state: &mut H) {
        use std::hash::Hash;

        let (epoch, rest) = split_deb_epoch(version);
        epoch.trim_start_matches('0').hash(state);
        let parts: [&str; 2] = split_deb_revision(rest).into();
        for mut part in parts {
            while !part.is_empty() {
                let (non_digits, rest) = split_at_deb_digit(part);
                let (digits, rest) = split_at_deb_non_digit(rest);
                if !non_digits.is_empty() {
                    non_digits.hash(state);
                }
                let digits = digits.trim_start_matches('0');
                if !digits.is_empty() {
                    digits.hash(state);
                }
                part = rest;
            }
            // A missing numeric run and an all-zero run compare equally.
            // Delimit the parts even when all their numeric runs vanish.
            "".hash(state);
        }
    }

    fn split_deb_epoch(version: &str) -> (&str, &str) {
        match version.split_once(':') {
            Some((epoch, rest))
                if !epoch.is_empty() && epoch.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                (epoch, rest)
            }
            Some((_, rest)) => ("0", rest),
            None => ("0", version),
        }
    }

    fn split_deb_revision(version: &str) -> (&str, &str) {
        version.rsplit_once('-').unwrap_or((version, ""))
    }

    fn compare_deb_part(mut a: &str, mut b: &str) -> std::cmp::Ordering {
        loop {
            let (a_non_digit, a_after) = split_at_deb_digit(a);
            let (b_non_digit, b_after) = split_at_deb_digit(b);
            match compare_deb_non_digits(a_non_digit, b_non_digit) {
                std::cmp::Ordering::Equal => {}
                other => return other,
            }

            let (a_number, a_next) = split_at_deb_non_digit(a_after);
            let (b_number, b_next) = split_at_deb_non_digit(b_after);
            if a_number.is_empty() && b_number.is_empty() {
                return std::cmp::Ordering::Equal;
            }
            match compare_deb_numeric_strings(a_number, b_number) {
                std::cmp::Ordering::Equal => {}
                other => return other,
            }
            a = a_next;
            b = b_next;
        }
    }

    fn split_at_deb_digit(value: &str) -> (&str, &str) {
        value
            .as_bytes()
            .iter()
            .position(u8::is_ascii_digit)
            .map_or((value, ""), |index| value.split_at(index))
    }

    fn split_at_deb_non_digit(value: &str) -> (&str, &str) {
        value
            .as_bytes()
            .iter()
            .position(|byte| !byte.is_ascii_digit())
            .map_or((value, ""), |index| value.split_at(index))
    }

    fn compare_deb_numeric_strings(a: &str, b: &str) -> std::cmp::Ordering {
        let a = a.trim_start_matches('0');
        let b = b.trim_start_matches('0');
        a.len().cmp(&b.len()).then_with(|| a.cmp(b))
    }

    fn compare_deb_non_digits(a: &str, b: &str) -> std::cmp::Ordering {
        if a == b {
            return std::cmp::Ordering::Equal;
        }
        let mut a = a.as_bytes().iter().copied();
        let mut b = b.as_bytes().iter().copied();
        loop {
            match (a.next(), b.next()) {
                (None, None) => return std::cmp::Ordering::Equal,
                (Some(byte), None) => {
                    return if byte == b'~' {
                        std::cmp::Ordering::Less
                    } else {
                        std::cmp::Ordering::Greater
                    };
                }
                (None, Some(byte)) => {
                    return if byte == b'~' {
                        std::cmp::Ordering::Greater
                    } else {
                        std::cmp::Ordering::Less
                    };
                }
                (Some(a), Some(b)) => match deb_byte_order(a).cmp(&deb_byte_order(b)) {
                    std::cmp::Ordering::Equal => {}
                    other => return other,
                },
            }
        }
    }

    fn deb_byte_order(byte: u8) -> i16 {
        match byte {
            b'~' => -1,
            byte if byte.is_ascii_alphabetic() => i16::from(byte),
            byte => i16::from(byte) + 256,
        }
    }
}

#[cfg(any(
    not(feature = "arch"),
    feature = "debian",
    feature = "debian-pure",
    test
))]
pub(crate) use debian_version::compare_deb_versions;

#[cfg(all(not(feature = "arch"), not(feature = "fedora")))]
pub type Version = DebVersion;

/// Backend-aware ordered version on Fedora builds without Arch ALPM.
/// RPM versions compare using RPM EVR semantics (`^`, missing release, epoch),
/// while generic/Debian versions retain dpkg ordering.
#[cfg(all(not(feature = "arch"), feature = "fedora"))]
#[derive(Debug, Clone, Eq)]
pub enum Version {
    Deb(DebVersion),
    Rpm(String),
}

#[cfg(all(not(feature = "arch"), feature = "fedora"))]
impl Version {
    #[must_use]
    pub fn new(s: impl Into<String>) -> Self {
        Self::Deb(DebVersion::new(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Deb(version) => version.as_str(),
            Self::Rpm(version) => version.as_str(),
        }
    }
}

#[cfg(all(not(feature = "arch"), feature = "fedora"))]
impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(all(not(feature = "arch"), feature = "fedora"))]
impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Deb(a), Self::Deb(b)) => a == b,
            (Self::Rpm(a), Self::Rpm(b)) => super::dnf::rpm::evr::compare_pair(a, b).is_eq(),
            _ => false,
        }
    }
}

#[cfg(all(not(feature = "arch"), feature = "fedora"))]
impl std::hash::Hash for Version {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        match self {
            Self::Deb(version) => {
                0_u8.hash(state);
                version.hash(state);
            }
            Self::Rpm(version) => {
                1_u8.hash(state);
                super::dnf::rpm::evr::hash_value(version, state);
            }
        }
    }
}

#[cfg(all(not(feature = "arch"), feature = "fedora"))]
impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(all(not(feature = "arch"), feature = "fedora"))]
impl Ord for Version {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (Self::Deb(a), Self::Deb(b)) => a.cmp(b),
            (Self::Rpm(a), Self::Rpm(b)) => super::dnf::rpm::evr::compare_pair(a, b),
            (Self::Deb(_), Self::Rpm(_)) => std::cmp::Ordering::Less,
            (Self::Rpm(_), Self::Deb(_)) => std::cmp::Ordering::Greater,
        }
    }
}

// Preserve the bare JSON string wire format expected by CLI JSON output
// (`omg info --json`) and `Package` consumers on non-Arch Fedora builds;
// bare strings deserialize via `Version::new` (`Version::Deb`) retaining exact text.
#[cfg(all(not(feature = "arch"), feature = "fedora"))]
impl serde::Serialize for Version {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

#[cfg(all(not(feature = "arch"), feature = "fedora"))]
impl<'de> serde::Deserialize<'de> for Version {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

#[cfg(all(not(feature = "arch"), feature = "fedora"))]
impl VersionDisplay for Version {
    fn version_string(&self) -> String {
        self.as_str().to_owned()
    }
}

/// Uniform string rendering for the backend-dependent [`Version`] type.
pub(crate) trait VersionDisplay {
    fn version_string(&self) -> String;
}

#[cfg(feature = "arch")]
impl VersionDisplay for Version {
    fn version_string(&self) -> String {
        self.to_string()
    }
}

#[cfg(not(feature = "arch"))]
impl VersionDisplay for DebVersion {
    fn version_string(&self) -> String {
        self.as_str().to_owned()
    }
}

#[cfg(not(feature = "arch"))]
impl VersionDisplay for String {
    fn version_string(&self) -> String {
        self.clone()
    }
}

/// Strictly parse a version string, returning `None` when the string is not
/// a valid version for the active backend (for example non-ASCII text, a
/// numeric overflow, or a malformed pkgrel).
///
/// Comparison and update-check paths must call this and decide the failure
/// policy at the call site — skip the entry with a warning or propagate a
/// typed error. Never compare against a fabricated fallback value (ARCH-R14:
/// a silent `0` suppresses available updates or invents phantom ones).
#[cfg(feature = "arch")]
#[must_use]
#[inline]
pub fn parse_version(s: &str) -> Option<Version> {
    if s.as_bytes().contains(&0) {
        return None;
    }
    Version::from_str(s).ok()
}

/// Strictly parse a version string - infallible on non-Arch backends.
///
/// Non-Arch backends use ordered string comparison (dpkg-style), so every
/// string is a valid [`DebVersion`] retaining its raw text; parsing cannot
/// fail there.
#[cfg(not(feature = "arch"))]
#[must_use]
#[inline]
pub fn parse_version(s: &str) -> Option<Version> {
    Some(Version::new(s))
}

/// Explicit display/test-only fallback: parse a version string, falling back
/// to the zero version when parsing fails.
///
/// The `_or_zero` suffix is the contract: a call site using this helper
/// visibly accepts a fabricated `0` for unparseable input. Production
/// comparison and update-check paths must use [`parse_version`] instead and
/// skip the entry with a warning or propagate a typed error on failure
/// (ARCH-R14). Callers that must never fabricate a version are compile-time
/// steered to the strict parser through review of this call list.
#[must_use]
#[inline]
pub fn parse_version_or_zero(s: &str) -> Version {
    parse_version(s).unwrap_or_else(zero_version)
}

#[cfg(feature = "arch")]
pub(crate) fn provision_satisfies(dependency: &str, provision: &str) -> bool {
    use alpm_types::{PackageRelation, SonameV2, VersionComparison};
    if dependency.as_bytes().contains(&0) || provision.as_bytes().contains(&0) {
        return false;
    }
    let (Ok(dependency), Ok(provision)) = (
        dependency.parse::<PackageRelation>(),
        provision.parse::<PackageRelation>(),
    ) else {
        // A v2 soname is a literal virtual dependency name, including its ABI suffix.
        return dependency == provision && dependency.parse::<SonameV2>().is_ok();
    };
    if dependency.name != provision.name {
        return false;
    }
    let provided_version = match provision.version_requirement {
        None => None,
        Some(requirement) if requirement.comparison == VersionComparison::Equal => {
            Some(requirement.version)
        }
        Some(_) => return false,
    };
    let Some(requirement) = dependency.version_requirement else {
        return true;
    };
    provided_version
        .as_ref()
        .is_some_and(|candidate| matches_version_requirement(&requirement, candidate))
}

#[cfg(feature = "arch")]
pub(crate) fn dependency_version_satisfies(dependency: &str, candidate: &str) -> bool {
    use alpm_types::{PackageRelation, SonameV2};
    if dependency.as_bytes().contains(&0) || candidate.as_bytes().contains(&0) {
        return false;
    }
    let Ok(candidate) = AlpmVersion::from_str(candidate) else {
        return false;
    };
    let Ok(dependency) = dependency.parse::<PackageRelation>() else {
        return dependency.parse::<SonameV2>().is_ok();
    };
    dependency
        .version_requirement
        .as_ref()
        .is_none_or(|requirement| matches_version_requirement(requirement, &candidate))
}

#[cfg(feature = "arch")]
fn matches_version_requirement(
    requirement: &alpm_types::VersionRequirement,
    candidate: &AlpmVersion,
) -> bool {
    use alpm_types::VersionComparison;
    let ordering = compare_alpm_versions(candidate, &requirement.version);
    match requirement.comparison {
        VersionComparison::Equal => ordering.is_eq(),
        VersionComparison::Less => ordering.is_lt(),
        VersionComparison::LessOrEqual => !ordering.is_gt(),
        VersionComparison::Greater => ordering.is_gt(),
        VersionComparison::GreaterOrEqual => !ordering.is_lt(),
    }
}

/// Returns a default zero version.
/// This is infallible and avoids `expect()/unwrap()` in hot paths.
#[cfg(feature = "arch")]
#[must_use]
#[inline]
pub fn zero_version() -> Version {
    // "0" parsing is trivial - avoids static overhead
    #[expect(clippy::expect_used)]
    Version::from_str("0").expect("0 is always valid")
}

/// Returns a default zero version - on non-Arch returns "0".
#[cfg(not(feature = "arch"))]
#[must_use]
#[inline]
pub fn zero_version() -> Version {
    Version::new("0")
}

/// Compare two Arch package versions without the upstream panic path.
///
/// `alpm_types::Version`'s `Ord` impl unwraps `parse::<usize>()` on numeric
/// segments and panics (`PosOverflow`) on any segment above `usize::MAX`
/// (alpm-types `version/comparison.rs`). That detonates inside comparators
/// such as the rayon filter in `pacman_db::check_updates_cached`,
/// `AurIndex::updates_for`, and `AurClient::{get_update_list,query_aur_updates}`.
/// All version ordering on update-check paths must go through this helper.
///
/// Native comparison also preserves pacman's optional-component semantics:
/// an omitted epoch is zero, and pkgrel is compared only when both versions
/// include it. The pinned Rust comparator orders optional fields directly.
/// Matching component presence and non-overflowing numeric runs use Rust.
#[cfg(feature = "arch")]
#[must_use]
pub fn compare_versions(a: &Version, b: &Version) -> std::cmp::Ordering {
    #[cfg(feature = "fedora")]
    {
        match (a, b) {
            (Version::Arch(a), Version::Arch(b)) => compare_alpm_versions(a, b),
            (Version::Rpm(a), Version::Rpm(b)) => super::dnf::rpm::evr::compare_pair(a, b),
            (Version::Arch(_), Version::Rpm(_)) => std::cmp::Ordering::Less,
            (Version::Rpm(_), Version::Arch(_)) => std::cmp::Ordering::Greater,
        }
    }
    #[cfg(not(feature = "fedora"))]
    {
        compare_alpm_versions(a, b)
    }
}

#[cfg(feature = "arch")]
fn compare_alpm_versions(a: &AlpmVersion, b: &AlpmVersion) -> std::cmp::Ordering {
    if a.epoch.is_some() != b.epoch.is_some()
        || a.pkgrel.is_some() != b.pkgrel.is_some()
        || pkgver_has_overflowing_numeric_segment(a.pkgver.as_ref())
        || pkgver_has_overflowing_numeric_segment(b.pkgver.as_ref())
    {
        // `Display` renders the canonical `epoch:pkgver-pkgrel` form.
        alpm::vercmp(a.to_string(), b.to_string())
    } else {
        a.cmp(b)
    }
}

/// Detect numeric segments that would panic in `alpm_types`' comparator
/// (`parse::<usize>().unwrap()` overflow). A segment is any maximal run of
/// ASCII digits (`pkgver` is ASCII-only per the alpm-pkgver spec). Epoch and
/// pkgrel parse into `usize` at construction time, so only `pkgver` can
/// carry overflowing segments.
#[cfg(feature = "arch")]
fn pkgver_has_overflowing_numeric_segment(pkgver: &str) -> bool {
    pkgver
        .split(|c: char| !c.is_ascii_digit())
        .any(|segment| !segment.is_empty() && segment.parse::<usize>().is_err())
}

#[derive(Debug, Clone)]
pub struct LocalPackage {
    pub name: String,
    pub version: Version,
    pub description: String,
    pub install_size: i64,
    pub reason: &'static str,
    /// SPDX-style license identifiers from the package database.
    /// Backends without license metadata leave this empty.
    pub licenses: Vec<String>,
}

impl From<LocalPackage> for Package {
    fn from(pkg: LocalPackage) -> Self {
        Self {
            name: pkg.name,
            version: pkg.version,
            description: pkg.description,
            source: PackageSource::Official,
            installed: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SyncPackage {
    pub name: String,
    pub version: Version,
    pub description: String,
    pub repo: String,
    pub download_size: i64,
    pub installed: bool,
}

impl From<SyncPackage> for Package {
    fn from(pkg: SyncPackage) -> Self {
        Self {
            name: pkg.name,
            version: pkg.version,
            description: pkg.description,
            source: PackageSource::Official,
            installed: pkg.installed,
        }
    }
}

/// Snapshot of a regular file's identity and modification metadata used to
/// detect concurrent replacement or mutation across cache and database reads.
#[cfg(any(
    feature = "arch",
    feature = "fedora",
    feature = "debian",
    feature = "debian-pure",
    test
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStamp {
    #[cfg(unix)]
    pub(crate) device: u64,
    #[cfg(unix)]
    pub(crate) inode: u64,
    pub(crate) size: u64,
    #[cfg(unix)]
    pub(crate) modified: (i64, i64),
    #[cfg(not(unix))]
    pub(crate) modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    pub(crate) changed: (i64, i64),
}

#[cfg(any(
    feature = "arch",
    feature = "fedora",
    feature = "debian",
    feature = "debian-pure",
    test
))]
impl FileStamp {
    pub(crate) fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Self {
                device: metadata.dev(),
                inode: metadata.ino(),
                size: metadata.len(),
                modified: (metadata.mtime(), metadata.mtime_nsec()),
                changed: (metadata.ctime(), metadata.ctime_nsec()),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                size: metadata.len(),
                modified: metadata.modified().ok(),
            }
        }
    }

    #[cfg(any(feature = "fedora", test))]
    pub(crate) fn read_regular_file(
        path: &std::path::Path,
        non_regular_error: &str,
    ) -> std::io::Result<Option<Self>> {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !metadata.is_file() {
            return Err(std::io::Error::other(non_regular_error));
        }
        Ok(Some(Self::from_metadata(&metadata)))
    }
}

#[derive(Debug, Clone)]
pub struct PackageInfo {
    pub name: String,
    pub version: Version,
    pub description: String,
    pub url: Option<String>,
    pub size: u64,
    pub install_size: Option<i64>,
    pub download_size: Option<u64>,
    pub repo: String,
    pub depends: Vec<String>,
    pub licenses: Vec<String>,
    pub installed: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UpdateInfo {
    pub name: String,
    /// Architecture of the available build when the backend supplies it.
    #[serde(default)]
    pub architecture: Option<String>,
    pub old_version: String,
    pub new_version: String,
    pub repo: String,
}

pub(crate) fn qualified_package_name<'a>(
    name: &'a str,
    architecture: Option<&str>,
) -> Cow<'a, str> {
    match architecture {
        Some(architecture) => Cow::Owned(format!("{name}.{architecture}")),
        None => Cow::Borrowed(name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering;

    #[test]
    fn version_display_is_backend_independent() {
        let version = parse_version("1:2.3.4-5").expect("valid version must parse");
        assert_eq!(version.version_string(), "1:2.3.4-5");
    }

    #[cfg(all(feature = "arch", feature = "fedora"))]
    #[test]
    fn rpm_release_round_trips_without_relaxing_arch_parsing() {
        let evr = "2:1.0-1.fc44";
        assert!(parse_version(evr).is_none());
        let epoch_arch = parse_version("1:2.3-4").expect("epoch arch version");
        let leading_zero = parse_version("1.01-1").expect("leading-zero arch version");
        let plain = parse_version("1.1-1").expect("plain arch version");
        let overflow =
            parse_version("1.999999999999999999999999999-1").expect("overflowing arch version");
        let encoded_leading = serde_json::to_string(&leading_zero).expect("serialize 1.01-1");
        let decoded_leading: Version =
            serde_json::from_str(&encoded_leading).expect("deserialize 1.01-1");
        assert_ne!(decoded_leading, plain);
        for version in [rpm_version(evr), epoch_arch, leading_zero, overflow] {
            let encoded = serde_json::to_string(&version).expect("serialize version");
            let decoded: Version = serde_json::from_str(&encoded).expect("deserialize version");
            assert_eq!(decoded, version);
            assert_eq!(decoded.version_string(), version.version_string());
        }
        assert_eq!(rpm_version(evr).version_string(), evr);
        let full = Version::from(
            "1:2.3-4"
                .parse::<alpm_types::FullVersion>()
                .expect("valid full version"),
        );
        assert_eq!(full, parse_version("1:2.3-4").expect("epoch arch version"));
    }

    #[cfg(feature = "arch")]
    #[test]
    fn version_parser_rejects_nul_before_native_comparison() {
        for raw in ["1\0-1", "0:2\0-1", "1.18446744073709551616\0-1"] {
            assert!(
                parse_version(raw).is_none(),
                "invalid C-string version {raw:?}"
            );
        }
        assert!(parse_version("0:2-1").is_some());
    }

    #[cfg(feature = "arch")]
    #[test]
    fn version_comparison_preserves_optional_epoch_and_release_semantics() {
        for (left, right, expected) in [
            ("0:1.0-1", "1.0-1", Ordering::Equal),
            ("0:2.0-1", "3.0-1", Ordering::Less),
            ("0:3.0-1", "2.0-1", Ordering::Greater),
            ("0:1.0-1", "1.0-2", Ordering::Less),
            ("1.0-1", "2.0-1", Ordering::Less),
            ("1:1.0-1", "9.0-1", Ordering::Greater),
            ("1:1.0-1", "0:9.0-1", Ordering::Greater),
            ("1.0", "1.0-1", Ordering::Equal),
            ("1.0", "2.0-1", Ordering::Less),
            ("2.0", "1.0-1", Ordering::Greater),
            ("1.10-1", "1.999999999999999999999999999-1", Ordering::Less),
            (
                "1.999999999999999999999999998-1",
                "1.999999999999999999999999999-1",
                Ordering::Less,
            ),
        ] {
            let left_version = parse_version(left).expect("valid comparison version must parse");
            let right_version = parse_version(right).expect("valid comparison version must parse");
            assert_eq!(
                compare_versions(&left_version, &right_version),
                expected,
                "{left} vs {right}"
            );
            assert_eq!(
                compare_versions(&right_version, &left_version),
                expected.reverse(),
                "{right} vs {left}"
            );
        }
    }

    #[cfg(feature = "arch")]
    #[test]
    fn versionless_virtual_requirements_accept_only_same_name_provisions() {
        for provision in ["virtual-api", "virtual-api=2"] {
            assert!(provision_satisfies("virtual-api", provision), "{provision}");
            assert!(
                !provision_satisfies("other-api", provision),
                "a different virtual name must reject {provision}"
            );
            assert!(
                !provision_satisfies("virtual-api>=3", provision),
                "a versioned requirement must reject {provision}"
            );
        }
        assert!(provision_satisfies("virtual-api>=2", "virtual-api=2"));
        assert!(!provision_satisfies("virtual-api>=2", "virtual-api>=2"));
    }

    #[cfg(feature = "arch")]
    #[test]
    fn dependency_versions_preserve_unconstrained_and_ordered_relations() {
        for candidate in ["0", "1:2.0-1", "999-9"] {
            assert!(
                dependency_version_satisfies("widget", candidate),
                "{candidate}"
            );
        }
        for (relation, accepted, rejected) in [
            ("widget=2", "2", "3"),
            ("widget>=2", "2", "1"),
            ("widget<=2", "2", "3"),
            ("widget>2", "3", "2"),
            ("widget<2", "1", "2"),
        ] {
            assert!(
                dependency_version_satisfies(relation, accepted),
                "{relation} with {accepted}"
            );
            assert!(
                !dependency_version_satisfies(relation, rejected),
                "{relation} with {rejected}"
            );
        }
    }

    #[cfg(feature = "arch")]
    #[test]
    fn dependency_and_provision_relations_reject_invalid_pacman_syntax() {
        for invalid in ["widget>=", "widget=1=2", "widget >=2", "widget/path"] {
            assert!(!dependency_version_satisfies(invalid, "2"), "{invalid}");
        }
        assert!(!provision_satisfies("virtual-api", "virtual-api>=2"));
        assert!(!provision_satisfies("virtual-api", "virtual-api=1=2"));
    }

    #[cfg(feature = "arch")]
    #[test]
    fn dependency_and_provision_relations_preserve_pacman_optional_components() {
        for (relation, version) in [
            ("widget=0:1", "1"),
            ("widget=1-1", "1"),
            ("widget=1", "1-2"),
            ("widget<1.999999999999999999999999999", "1.2"),
        ] {
            assert!(
                dependency_version_satisfies(relation, version),
                "{relation} {version}"
            );
        }
        assert!(provision_satisfies("virtual-api=1-1", "virtual-api=1"));
        assert!(provision_satisfies("virtual-api=0:1", "virtual-api=1"));
    }

    #[cfg(feature = "arch")]
    #[test]
    fn dependency_and_provision_relations_preserve_shared_library_names() {
        assert!(provision_satisfies("libexample.so", "libexample.so=1-64"));
        assert!(provision_satisfies(
            "libexample.so>=1",
            "libexample.so=1-64"
        ));
        assert!(provision_satisfies(
            "lib:libexample.so.1",
            "lib:libexample.so.1"
        ));
        assert!(!provision_satisfies(
            "lib:libexample.so.1",
            "lib:libexample.so.2"
        ));
        assert!(!provision_satisfies(
            "lib:libexample.so.1",
            "lib:libexample.so.01"
        ));
        assert!(!provision_satisfies(
            "lib:libexample.so.1",
            "lib32:libexample.so.1"
        ));
        assert!(!provision_satisfies(
            "lib:libexample.so.1",
            "libexample.so=1-64"
        ));
        assert!(!provision_satisfies(
            "lib:libexample.so.1",
            "lib:libexample.so.1\0"
        ));
        assert!(dependency_version_satisfies("lib:libexample.so.1", "2-1"));
    }

    #[cfg(feature = "arch")]
    #[test]
    fn native_relation_helpers_refuse_nul_dependencies() {
        assert!(!dependency_version_satisfies("widget>=1\0", "2"));
        assert!(!provision_satisfies("virtual>=1\0", "virtual=2"));
    }

    #[cfg(feature = "arch")]
    #[test]
    fn native_relation_helpers_refuse_nul_candidates() {
        assert!(!dependency_version_satisfies("widget>=1", "2\0"));
        assert!(!dependency_version_satisfies("widget", "2\0"));
    }

    #[cfg(feature = "arch")]
    #[test]
    fn native_relation_helpers_refuse_nul_provisions() {
        assert!(!provision_satisfies("virtual>=1", "virtual=2\0"));
        assert!(!provision_satisfies("virtual", "virtual\0"));
    }

    /// ARCH-R14 regression: a version string that fails the strict parser
    /// must be surfaced to the caller as `None` (arch) so the call site can
    /// skip or error, and must never silently compare as a fabricated `0`.
    /// Versions that always parsed cleanly keep their exact rendering.
    #[cfg(feature = "arch")]
    #[test]
    fn unparseable_version_is_rejected_and_valid_versions_keep_their_value() {
        for bad in [
            "not a version",
            "版本-1",
            "1.0-1-1",
            "999999999999999999999999999999:1.0-1",
            "1.0-999999999999999999999999999999",
        ] {
            assert!(
                parse_version(bad).is_none(),
                "{bad:?} must fail the strict parser"
            );
        }
        for good in ["0", "0.11", "1:2.3.4-5", "6.0.1-1"] {
            let parsed = parse_version(good).unwrap_or_else(|| panic!("{good:?} must parse"));
            assert_eq!(parsed.version_string(), good);
        }
    }

    #[test]
    fn canonical_debian_comparator_orders_policy_edge_cases() {
        let cases = [
            ("1.0~rc1", "1.0", Ordering::Less),
            ("1.0a", "1.0+", Ordering::Less),
            ("1.0+", "1.0.", Ordering::Less),
            ("1.0000000000000000000001", "1.1", Ordering::Equal),
            ("1.99999999999999999999999999", "1.10", Ordering::Greater),
            ("2:0", "1:999999999999999999999", Ordering::Greater),
        ];
        for (left, right, expected) in cases {
            assert_eq!(compare_deb_versions(left, right), expected);
            assert_eq!(compare_deb_versions(right, left), expected.reverse());
        }
    }

    #[cfg(not(feature = "arch"))]
    #[test]
    fn deb_version_comparison_follows_dpkg_ordering() {
        // Regression: bare-String comparison called 1.9 > 1.10 and hid
        // security updates on non-Arch builds.
        let v = |s: &str| Version::new(s);
        assert!(v("1.10") > v("1.9"));
        assert!(v("5.10-1") > v("5.9-1"));
        assert!(v("10.0") > v("2.0"));
        assert!(v("20251231") > v("20250101"));
        assert!(v("2.0") < v("1:1.0"), "epoch dominates upstream part");
        assert!(v("1.0") > v("1.0~rc1"), "tilde sorts before everything");
        assert!(v("1.0-2") > v("1.0-1"));
        assert_eq!(v("1.0"), v("1.0"));
        assert!(v("1.0a") < v("1.0b"));
        assert!(v("1.0") < v("1.01"));
    }

    #[cfg(not(feature = "arch"))]
    #[test]
    fn deb_version_equality_and_hash_agree_with_ordering() {
        use std::hash::{DefaultHasher, Hash, Hasher};

        for (left, right) in [
            ("1.01", "1.1"),
            ("0:1.0", "1.0"),
            ("01:1.0", "1:1.0"),
            ("1.0", "1.0-0"),
            ("1.0-00", "1.0-0"),
            ("1.0a0", "1.0a"),
            ("1.0000000000000000000001", "1.1"),
        ] {
            let a = Version::new(left);
            let b = Version::new(right);
            assert_eq!(a.cmp(&b), Ordering::Equal);
            assert_eq!(a, b, "equal ordering for {left} and {right}");
            let mut a_hash = DefaultHasher::new();
            let mut b_hash = DefaultHasher::new();
            a.hash(&mut a_hash);
            b.hash(&mut b_hash);
            assert_eq!(
                a_hash.finish(),
                b_hash.finish(),
                "hashes for {left} and {right}"
            );
            assert_eq!(a.as_str(), left);
            assert_eq!(serde_json::to_string(&a).unwrap(), format!("\"{left}\""));
        }
    }

    #[test]
    fn orphan_rule_matches_pacman_qdt_definition() {
        // Explicitly installed packages are never orphans.
        assert!(!is_orphan_package(true, true));
        assert!(!is_orphan_package(true, false));
        // Required by another package: not an orphan.
        assert!(!is_orphan_package(false, false));
        // Nothing requires it: an orphan, even if some package lists it in
        // `%OPTDEPENDS%` (optdepends do not keep a package alive).
        assert!(is_orphan_package(false, true));
    }

    #[test]
    fn contains_ignore_case_matches_ascii_and_rejects_non_ascii_queries() {
        assert!(contains_ignore_case("Firefox Web Browser", "fireFox"));
        assert!(contains_ignore_case("abc", ""));
        assert!(!contains_ignore_case("ab", "abc"));
    }

    #[test]
    fn debian_epoch_comparison_never_overflows_u64() {
        assert_eq!(
            compare_deb_versions("18446744073709551616:1.0", "1:1.0"),
            Ordering::Greater
        );
        assert_eq!(compare_deb_versions("+1:1.0", "1:1.0"), Ordering::Less);
    }

    #[cfg(feature = "fedora")]
    #[test]
    fn rpm_version_uses_rpm_caret_ordering_and_agrees_with_eq() {
        let caret = rpm_version("1.0^git1-1.fc44");
        let point = rpm_version("1.0.1-1.fc44");
        assert!(caret < point, "RPM caret snapshot must sort before 1.0.1");

        let zero_epoch = rpm_version("0:1.0-1");
        let plain = rpm_version("1.0-1");
        assert_eq!(zero_epoch.partial_cmp(&plain), Some(Ordering::Equal));
        assert_eq!(zero_epoch, plain);
    }

    #[cfg(all(feature = "arch", feature = "fedora"))]
    #[test]
    fn arch_fedora_version_ord_eq_hash_and_compare_versions_contracts() {
        use std::collections::{BTreeSet, HashSet};
        use std::hash::{DefaultHasher, Hash, Hasher};

        let hash_of = |v: &Version| {
            let mut hasher = DefaultHasher::new();
            v.hash(&mut hasher);
            hasher.finish()
        };

        let arch_zero = parse_version("0:1.0-1").expect("valid arch version");
        let arch_plain = parse_version("1.0-1").expect("valid arch version");
        let arch_no_rel = parse_version("1.0").expect("valid arch version");
        let arch_rel_minor_zero = parse_version("1.0-1.0").expect("valid arch version");
        let arch_rel_minor_two = parse_version("1.0-1.2").expect("valid arch version");
        let arch_rel_minor_zero_two = parse_version("1.0-1.02").expect("valid arch version");
        let arch_rel_padded = parse_version("1.0-01").expect("valid arch version");
        let arch_epoch_one = parse_version("1:1.0-1").expect("valid arch version");
        let arch_epoch_padded = parse_version("01:1.0-01").expect("valid arch version");
        let arch_1_01 = parse_version("1.01-1").expect("valid arch version");
        let arch_1_1 = parse_version("1.1-1").expect("valid arch version");
        let arch_plus = parse_version("1+0-1").expect("valid arch version");
        let arch_9 = parse_version("1.9-1").expect("valid arch version");
        let arch_10 = parse_version("1.10-1").expect("valid arch version");
        let arch_overflow_lo =
            parse_version("1.999999999999999999999999998-1").expect("valid arch version");
        let arch_overflow_pad =
            parse_version("1.099999999999999999999999999-1").expect("valid arch version");
        let arch_overflow_hi =
            parse_version("1.999999999999999999999999999-1").expect("valid arch version");
        let rpm_caret = rpm_version("1.0^git1-1.fc44");
        let rpm_point = rpm_version("1.0.1-1.fc44");
        let rpm_zero = rpm_version("0:1.0-1");
        let rpm_plain = rpm_version("1.0-1");
        let rpm_1_2 = rpm_version("1.2-1");

        // compare_versions uses native semantics on matching variants and
        // discriminant order across variants (never lexicographical cycles).
        assert_eq!(compare_versions(&arch_zero, &arch_plain), Ordering::Equal);
        assert_eq!(compare_versions(&arch_1_01, &arch_1_1), Ordering::Equal);
        assert_eq!(
            compare_versions(&arch_overflow_lo, &arch_overflow_hi),
            Ordering::Less
        );
        assert_eq!(
            compare_versions(&arch_overflow_pad, &arch_overflow_hi),
            Ordering::Equal
        );
        assert_eq!(compare_versions(&arch_9, &arch_10), Ordering::Less);
        assert_eq!(compare_versions(&rpm_caret, &rpm_point), Ordering::Less);
        assert_eq!(compare_versions(&rpm_zero, &rpm_plain), Ordering::Equal);
        assert_eq!(compare_versions(&arch_10, &rpm_1_2), Ordering::Less);
        assert_eq!(compare_versions(&rpm_1_2, &arch_9), Ordering::Greater);

        // Regression guards: PartialEq agrees with cmp_alpm_total (never equating
        // raw-distinct pkgvers or panicking on PosOverflow), and Hash matches Eq.
        assert_ne!(arch_1_01, arch_1_1);
        assert!(arch_1_01 < arch_1_1);
        assert_ne!(arch_plus, arch_plain);
        assert!(arch_plus < arch_plain);
        assert_ne!(arch_overflow_lo, arch_overflow_hi);
        assert!(arch_overflow_lo < arch_overflow_hi);
        assert_ne!(arch_overflow_pad, arch_overflow_hi);
        assert!(arch_overflow_pad < arch_overflow_hi);
        assert_eq!(arch_plain, arch_rel_padded);
        assert_eq!(hash_of(&arch_plain), hash_of(&arch_rel_padded));
        assert_eq!(arch_epoch_one, arch_epoch_padded);
        assert_eq!(hash_of(&arch_epoch_one), hash_of(&arch_epoch_padded));
        assert_eq!(arch_rel_minor_two, arch_rel_minor_zero_two);
        assert_eq!(
            hash_of(&arch_rel_minor_two),
            hash_of(&arch_rel_minor_zero_two)
        );
        assert!(arch_no_rel < arch_plain);
        assert!(arch_plain < arch_rel_minor_zero);
        assert!(arch_rel_minor_zero < arch_rel_minor_two);

        // Eq, Ord, PartialOrd, and Hash agree on every pair and are transitive.
        let samples = [
            arch_no_rel,
            arch_zero,
            arch_plain,
            arch_rel_padded,
            arch_rel_minor_zero,
            arch_rel_minor_two,
            arch_rel_minor_zero_two,
            arch_epoch_one,
            arch_epoch_padded,
            arch_plus,
            arch_1_01,
            arch_1_1,
            arch_9,
            arch_10,
            arch_overflow_lo,
            arch_overflow_pad,
            arch_overflow_hi,
            rpm_caret,
            rpm_point,
            rpm_zero,
            rpm_plain,
            rpm_1_2,
        ];
        for a in &samples {
            for b in &samples {
                let ord = a.cmp(b);
                assert_eq!(a.partial_cmp(b), Some(ord));
                assert_eq!(a == b, ord.is_eq(), "{a} vs {b}");
                assert_eq!(b.cmp(a), ord.reverse(), "{b} vs {a}");
                if a == b {
                    assert_eq!(hash_of(a), hash_of(b), "equal versions must hash equally");
                }
                for c in &samples {
                    if a <= b && b <= c {
                        assert!(a <= c, "transitivity failed: {a} <= {b} <= {c}");
                    }
                }
            }
        }

        let hash_set: HashSet<&Version> = samples.iter().collect();
        let btree_set: BTreeSet<&Version> = samples.iter().collect();
        assert_eq!(hash_set.len(), btree_set.len());
        for sample in &samples {
            assert!(hash_set.contains(sample));
            assert!(btree_set.contains(sample));
        }
    }

    #[cfg(all(not(feature = "arch"), feature = "fedora"))]
    #[test]
    fn deb_fedora_version_ord_eq_hash_contracts() {
        use std::collections::{BTreeSet, HashSet};
        use std::hash::{DefaultHasher, Hash, Hasher};

        let hash_of = |v: &Version| {
            let mut hasher = DefaultHasher::new();
            v.hash(&mut hasher);
            hasher.finish()
        };

        let samples = [
            Version::new("0:1.0-0"),
            Version::new("1.0"),
            Version::new("1.10"),
            rpm_version("0:1.0-1"),
            rpm_version("1.0-01"),
            rpm_version("1.0^git1-1.fc44"),
            rpm_version("1.0.1-1.fc44"),
        ];
        for a in &samples {
            for b in &samples {
                let ord = a.cmp(b);
                assert_eq!(a.partial_cmp(b), Some(ord));
                assert_eq!(a == b, ord.is_eq(), "{a} vs {b}");
                assert_eq!(b.cmp(a), ord.reverse(), "{b} vs {a}");
                if a == b {
                    assert_eq!(hash_of(a), hash_of(b), "equal versions must hash equally");
                }
            }
        }

        let hash_set: HashSet<&Version> = samples.iter().collect();
        let btree_set: BTreeSet<&Version> = samples.iter().collect();
        assert_eq!(hash_set.len(), btree_set.len());
        for sample in &samples {
            assert!(hash_set.contains(sample));
            assert!(btree_set.contains(sample));
        }
    }

    #[cfg(all(not(feature = "arch"), feature = "fedora"))]
    #[test]
    fn deb_fedora_version_serde_preserves_wire_string_format() {
        let deb = Version::new("1:2.3-4");
        let encoded_deb = serde_json::to_string(&deb).expect("serialize deb version");
        assert_eq!(encoded_deb, "\"1:2.3-4\"");
        let decoded_deb: Version = serde_json::from_str(&encoded_deb).expect("deserialize deb");
        assert_eq!(decoded_deb, deb);
        assert_eq!(deb.to_string(), "1:2.3-4");
        assert_eq!(deb.version_string(), "1:2.3-4");

        let evr = "2:1.0^git1-1.fc44";
        let rpm = rpm_version(evr);
        let encoded_rpm = serde_json::to_string(&rpm).expect("serialize rpm version");
        assert_eq!(encoded_rpm, format!("\"{evr}\""));
        assert_eq!(rpm.to_string(), evr);
        assert_eq!(rpm.version_string(), evr);
        let decoded_rpm: Version = serde_json::from_str(&encoded_rpm).expect("deserialize rpm");
        assert_eq!(decoded_rpm.as_str(), evr);
        assert_eq!(decoded_rpm, Version::new(evr));
    }

    #[test]
    fn compare_deb_versions_handles_equal_strings_and_tilde_ordering() {
        assert_eq!(compare_deb_versions("1.0-1", "1.0-1"), Ordering::Equal);
        assert_eq!(compare_deb_versions("1.0~rc1", "1.0a"), Ordering::Less);
        assert_eq!(compare_deb_versions("1.0a", "1.0~rc1"), Ordering::Greater);
    }

    #[test]
    fn sync_and_local_packages_convert_into_official_packages() {
        let sync_pkg = SyncPackage {
            name: "ripgrep".to_string(),
            version: parse_version_or_zero("14.1.0"),
            description: "fast search".to_string(),
            repo: "extra".to_string(),
            download_size: 1024,
            installed: false,
        };
        let from_sync = crate::core::Package::from(sync_pkg);
        assert_eq!(from_sync.name, "ripgrep");
        assert_eq!(from_sync.description, "fast search");
        assert_eq!(from_sync.source, crate::core::PackageSource::Official);
        assert!(!from_sync.installed);

        let local_pkg = LocalPackage {
            name: "fd".to_string(),
            version: parse_version_or_zero("10.0.0"),
            description: "fast find".to_string(),
            install_size: 2048,
            reason: "explicit",
            licenses: vec!["MIT".to_string()],
        };
        let from_local = crate::core::Package::from(local_pkg);
        assert_eq!(from_local.name, "fd");
        assert_eq!(from_local.description, "fast find");
        assert_eq!(from_local.source, crate::core::PackageSource::Official);
        assert!(from_local.installed);
    }

    #[test]
    fn file_stamp_tracks_regular_files_missing_paths_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.db");
        assert_eq!(
            FileStamp::read_regular_file(&missing, "not a file").unwrap(),
            None
        );

        let err = FileStamp::read_regular_file(dir.path(), "expected regular file")
            .expect_err("directory must be rejected");
        assert!(err.to_string().contains("expected regular file"));

        let file = dir.path().join("status");
        std::fs::write(&file, b"v1").unwrap();
        let before = FileStamp::read_regular_file(&file, "not a file")
            .unwrap()
            .expect("existing regular file");
        let same = FileStamp::read_regular_file(&file, "not a file")
            .unwrap()
            .expect("unchanged regular file");
        assert_eq!(before, same);

        std::fs::write(&file, b"version-2").unwrap();
        let after = FileStamp::read_regular_file(&file, "not a file")
            .unwrap()
            .expect("updated regular file");
        assert_ne!(before, after);

        let not_dir_err = FileStamp::read_regular_file(&file.join("child"), "not a file")
            .expect_err("non-NotFound metadata error must propagate");
        assert_ne!(not_dir_err.kind(), std::io::ErrorKind::NotFound);
    }
}
