//! Package records and shared descriptor validation.
use alpm_types::Version;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::package_managers::types::zero_version;

/// A package entry from the sync database
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncDbPackage {
    pub name: String,
    #[serde(deserialize_with = "deserialize_package_version")]
    pub version: Version,
    pub desc: String,
    pub filename: String,
    pub csize: u64, // Compressed size (download size)
    pub isize: u64, // Installed size
    pub url: String,
    pub arch: String,
    pub repo: String,
    pub licenses: Vec<String>,
    pub depends: Vec<String>,
    pub makedepends: Vec<String>,
    pub optdepends: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    pub provides: Vec<String>,
    pub conflicts: Vec<String>,
    pub replaces: Vec<String>,
}

impl Default for SyncDbPackage {
    fn default() -> Self {
        Self {
            name: String::new(),
            version: zero_version(),
            desc: String::new(),
            filename: String::new(),
            csize: 0,
            isize: 0,
            url: String::new(),
            arch: String::new(),
            repo: String::new(),
            licenses: Vec::new(),
            depends: Vec::new(),
            makedepends: Vec::new(),
            optdepends: Vec::new(),
            groups: Vec::new(),
            provides: Vec::new(),
            conflicts: Vec::new(),
            replaces: Vec::new(),
        }
    }
}

/// A package from the local database
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalDbPackage {
    pub name: String,
    #[serde(deserialize_with = "deserialize_package_version")]
    pub version: Version,
    pub desc: String,
    pub install_date: String,
    pub url: Option<String>,
    pub size: u64,
    pub licenses: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    pub explicit: bool, // Explicitly installed vs dependency
    /// Runtime dependencies this package declares (`%DEPENDS%`).
    ///
    /// Reverse dependencies are derived from these sets at query time (see
    /// [`super::dependencies::compute_required_names`]): modern pacman never writes
    /// `%REQUIREDBY%`/`%OPTFOR%` sections into local desc files, so trusting
    /// such fields made every non-explicit package look like an orphan.
    pub depends: Vec<String>,
    /// Optional dependencies this package declares (`%OPTDEPENDS%`).
    #[serde(default)]
    pub optdepends: Vec<String>,
    /// Virtual packages/capabilities this package satisfies (`%PROVIDES%`).
    pub provides: Vec<String>,
}

impl Default for LocalDbPackage {
    fn default() -> Self {
        Self {
            name: String::new(),
            version: zero_version(),
            desc: String::new(),
            install_date: String::new(),
            url: None,
            size: 0,
            licenses: Vec::new(),
            groups: Vec::new(),
            explicit: false,
            depends: Vec::new(),
            optdepends: Vec::new(),
            provides: Vec::new(),
        }
    }
}

pub(super) fn validate_desc_cardinality(content: &str, scalar_sections: &[&str]) -> Result<()> {
    // Sparse vendor records still follow the upstream section cardinality rules.
    let mut sections = HashSet::new();
    let mut scalar = None;
    let mut value_seen = false;
    for line in content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        if line.starts_with('%') && line.ends_with('%') {
            anyhow::ensure!(
                sections.insert(line),
                "Duplicate descriptor section {}",
                crate::cli::style::sanitize_terminal_text(line)
            );
            scalar = scalar_sections.contains(&line).then_some(line);
            value_seen = false;
        } else if let Some(section) = scalar {
            anyhow::ensure!(
                !value_seen,
                "Multiple values in descriptor section {section}"
            );
            value_seen = true;
        }
    }
    Ok(())
}

pub(super) fn require_package_version(raw: &str) -> Result<Version> {
    crate::package_managers::parse_version(raw)
        .with_context(|| format!("Invalid package version {raw:?}"))
}

fn deserialize_package_version<'de, D>(deserializer: D) -> std::result::Result<Version, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let version = Version::deserialize(deserializer)?;
    require_package_version(&version.to_string()).map_err(serde::de::Error::custom)
}
