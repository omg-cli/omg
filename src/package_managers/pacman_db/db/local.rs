//! Installed package discovery and descriptor parsing.
use anyhow::{Context, Result};
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};
use std::path::Path;
use std::str::FromStr;

use super::records::{require_package_version, validate_desc_cardinality};
use super::{LocalDbEpoch, LocalDbPackage, MAX_DESC_BYTES};
use crate::core::paths;

/// Parse the local package database (/var/lib/pacman/local/)
/// Returns a `HashMap` of package name -> `LocalDbPackage`
pub fn parse_local_db(path: &Path) -> Result<HashMap<String, LocalDbPackage>> {
    if !path.try_exists().with_context(|| {
        format!(
            "Failed to inspect pacman local directory {}",
            path.display()
        )
    })? {
        return Ok(HashMap::new());
    }

    let mut desc_paths = Vec::with_capacity(2000);
    for entry in std::fs::read_dir(path)
        .with_context(|| format!("Failed to read pacman local directory {}", path.display()))?
    {
        let entry =
            entry.with_context(|| format!("Failed to read local entry in {}", path.display()))?;
        let pkg_path = entry.path();
        let meta = entry
            .metadata()
            .with_context(|| format!("Failed to inspect local entry {}", pkg_path.display()))?;
        if !meta.is_dir() {
            continue;
        }
        desc_paths.push(pkg_path.join("desc"));
    }

    let parsed: Vec<LocalDbPackage> = desc_paths
        .into_par_iter()
        .map(|desc_path| {
            parse_local_desc(&desc_path)
                .with_context(|| format!("Incomplete local package entry {}", desc_path.display()))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut packages = HashMap::with_capacity(parsed.len());
    for pkg in parsed {
        match packages.entry(pkg.name.clone()) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(pkg);
            }
            std::collections::hash_map::Entry::Occupied(entry) => {
                anyhow::bail!("Duplicate local package name {}", entry.key());
            }
        }
    }

    Ok(packages)
}

pub(super) fn parse_local_desc(path: &Path) -> Result<LocalDbPackage> {
    let mut options = fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    let file = options
        .open(path)
        .with_context(|| format!("Failed to open local package desc {}", path.display()))?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file(),
        "Local package desc must be a regular file"
    );
    anyhow::ensure!(
        metadata.len() <= MAX_DESC_BYTES,
        "Local package desc exceeds the {MAX_DESC_BYTES}-byte limit"
    );
    let mut content = String::new();
    file.take(MAX_DESC_BYTES + 1)
        .read_to_string(&mut content)
        .with_context(|| format!("Failed to read local package desc {}", path.display()))?;
    anyhow::ensure!(
        content.len() as u64 <= MAX_DESC_BYTES,
        "Local package desc exceeds the {MAX_DESC_BYTES}-byte limit"
    );

    parse_local_desc_content(&content)
}

pub(super) fn parse_local_desc_content(content: &str) -> Result<LocalDbPackage> {
    use alpm_db::desc::DbDescFile;

    // Modern pacman never writes `%REQUIREDBY%`/`%OPTFOR%` sections into local
    // desc files, so reverse dependencies cannot be read from disk. They are
    // derived from `%DEPENDS%`/`%PROVIDES%` at query time (see
    // `compute_required_names`) under the canonical orphan rule
    // (`types::is_orphan_package`, `pacman -Qdt` semantics).
    let desc = match DbDescFile::from_str(content) {
        Ok(DbDescFile::V1(desc)) => desc,
        Ok(DbDescFile::V2(desc)) => desc.into(),
        Err(_) => match alpm_db::desc::DbDescFileV1::from_str(content) {
            Ok(desc) => desc,
            Err(_) => return parse_local_desc_manual(content),
        },
    };
    Ok(LocalDbPackage {
        name: desc.name.to_string(),
        version: require_package_version(&desc.version.to_string())?,
        desc: desc.description.to_string(),
        install_date: desc.installdate.to_string(),
        url: desc.url.as_ref().map(ToString::to_string),
        size: desc.size,
        licenses: desc.license.iter().map(ToString::to_string).collect(),
        groups: desc.groups.iter().map(ToString::to_string).collect(),
        explicit: matches!(desc.reason, alpm_types::PackageInstallReason::Explicit),
        depends: desc.depends.iter().map(ToString::to_string).collect(),
        optdepends: desc.optdepends.iter().map(ToString::to_string).collect(),
        provides: desc.provides.iter().map(ToString::to_string).collect(),
    })
}

/// Manual local desc parser as fallback
fn parse_local_desc_manual(content: &str) -> Result<LocalDbPackage> {
    validate_desc_cardinality(
        content,
        &[
            "%NAME%",
            "%VERSION%",
            "%DESC%",
            "%INSTALLDATE%",
            "%URL%",
            "%SIZE%",
            "%REASON%",
        ],
    )?;
    let mut name = String::new();
    let mut version = String::new();
    let mut desc = String::new();
    let mut install_date = String::new();
    let mut url = None;
    let mut size = 0;
    let mut reason = String::new();
    let mut licenses = Vec::new();
    let mut groups = Vec::new();
    let mut depends = Vec::new();
    let mut optdepends = Vec::new();
    let mut provides = Vec::new();
    let mut current_field: Option<&str> = None;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            current_field = None;
            continue;
        }

        if line.starts_with('%') && line.ends_with('%') {
            current_field = Some(line);
            continue;
        }

        match current_field {
            Some("%NAME%") => name = line.to_string(),
            Some("%VERSION%") => version = line.to_string(),
            Some("%DESC%") => desc = line.to_string(),
            Some("%INSTALLDATE%") => install_date = line.to_string(),
            Some("%URL%") => url = Some(line.to_string()),
            Some("%SIZE%") => {
                size = line.parse().context("Invalid %SIZE% value in local desc")?;
            }
            Some("%REASON%") => reason = line.to_string(),
            Some("%LICENSE%") => licenses.push(line.to_string()),
            Some("%GROUPS%") => groups.push(line.to_string()),
            Some("%DEPENDS%") => depends.push(line.to_string()),
            Some("%OPTDEPENDS%") => optdepends.push(line.to_string()),
            Some("%PROVIDES%") => provides.push(line.to_string()),
            _ => {}
        }
    }

    if name.is_empty() {
        anyhow::bail!("Failed to parse local desc file: no NAME found");
    }

    // pacman writes 0 for explicitly installed and 1 for dependencies.
    // Anything else is malformed; fail loudly instead of guessing.
    let explicit = match reason.as_str() {
        "" | "0" => true,
        "1" => false,
        other => anyhow::bail!("Invalid %REASON% value in local desc: {other}"),
    };

    Ok(LocalDbPackage {
        name,
        version: require_package_version(&version)?,
        desc,
        install_date,
        url,
        size,
        licenses,
        groups,
        explicit,
        depends,
        optdepends,
        provides,
    })
}

/// Read installed package-info from its source, without trusting derived caches.
pub(crate) fn read_local_package(name: &str) -> Result<Option<LocalDbPackage>> {
    read_local_package_at(&paths::pacman_local_dir_result()?, name)
}

/// Read an installed record within an explicit local database scope.
pub(crate) fn read_local_package_at(
    local_dir: &Path,
    name: &str,
) -> Result<Option<LocalDbPackage>> {
    let epoch = LocalDbEpoch::from_local_dir(local_dir)?;
    let package = find_local_package(local_dir, name)?;
    anyhow::ensure!(
        epoch == LocalDbEpoch::from_local_dir(local_dir)?,
        "Local package database changed while querying; retry the operation"
    );
    Ok(package)
}

pub(super) fn find_local_package(local_dir: &Path, name: &str) -> Result<Option<LocalDbPackage>> {
    let entries = match fs::read_dir(local_dir) {
        Ok(entries) => Some(entries),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("Failed to read local package database"),
    };
    let prefix = format!("{name}-");
    let mut package = None;
    for entry in entries.into_iter().flatten() {
        let entry = entry.context("Failed to enumerate local package database")?;
        if !entry.file_name().as_bytes().starts_with(prefix.as_bytes()) {
            continue;
        }
        let metadata = entry
            .file_type()
            .context("Failed to inspect local package entry")?;
        anyhow::ensure!(
            !metadata.is_symlink(),
            "Local package entry must not be a symlink"
        );
        if !metadata.is_dir() {
            continue;
        }
        let desc = entry.path().join("desc");
        let parsed = parse_local_desc(&desc)
            .with_context(|| format!("Incomplete local package entry {}", desc.display()))?;
        if parsed.name == name {
            anyhow::ensure!(package.is_none(), "Duplicate local package name {name}");
            package = Some(parsed);
        }
    }
    Ok(package)
}
