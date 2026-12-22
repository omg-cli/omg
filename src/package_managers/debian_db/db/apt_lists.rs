//! APT Packages records, repository identities and direct list lookups.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

use super::native::{
    control_field, read_packages_file_content, read_packages_file_snapshot, required_control_field,
    status_paragraphs, validate_deb822_fields,
};
use super::{DebianPackage, MAX_INDEX_SNAPSHOT_BYTES, is_installed_fast};
use crate::core::{Package, PackageSource};
use crate::package_managers::types::parse_version_or_zero;

#[cfg(test)]
pub(super) fn parse_packages_file_sync(path: &Path) -> Result<Vec<DebianPackage>> {
    let component = extract_component_from_path(path);
    let suite = extract_suite_from_path(path);
    let source_key = extract_source_key_from_path(path);
    let content = read_packages_file_content(path)?;

    let mut packages = Vec::new();
    for paragraph in status_paragraphs(&content) {
        if let Some(package) = parse_packages_paragraph(paragraph, &component, &suite, &source_key)?
        {
            packages.push(package);
        }
    }
    Ok(packages)
}

pub(super) fn parse_packages_paragraph(
    paragraph: &str,
    component: &str,
    suite: &str,
    source_key: &str,
) -> Result<Option<DebianPackage>> {
    if paragraph.trim().is_empty() {
        Ok(None)
    } else {
        parse_paragraph_str(paragraph, component, suite, source_key).map(Some)
    }
}

pub(super) fn is_packages_index_name(name: &str) -> bool {
    name.ends_with("_Packages")
        || name.rsplit_once('.').is_some_and(|(stem, encoding)| {
            stem.ends_with("_Packages")
                && ["lz4", "gz", "xz"]
                    .iter()
                    .any(|supported| encoding.eq_ignore_ascii_case(supported))
        })
}

pub(crate) fn validate_native_packages(lists: &Path) -> Result<()> {
    validate_native_packages_with_limit(lists, MAX_INDEX_SNAPSHOT_BYTES)
}

pub(super) fn validate_native_packages_with_limit(lists: &Path, limit: u64) -> Result<()> {
    let mut remaining = limit;
    let mut encoded_remaining = limit;
    let mut found = false;
    for entry in fs::read_dir(lists)
        .with_context(|| format!("Failed to read APT lists {}", lists.display()))?
    {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !is_packages_index_name(name) {
            continue;
        }
        found = true;
        let (contents, encoded_bytes) =
            read_packages_file_snapshot(&path, encoded_remaining, remaining)?;
        encoded_remaining = encoded_remaining
            .checked_sub(encoded_bytes)
            .context("Encoded APT indexes exceed byte budget")?;
        remaining = remaining
            .checked_sub(contents.len() as u64)
            .context("APT indexes exceed byte budget")?;
        for paragraph in status_paragraphs(&contents) {
            parse_packages_paragraph(paragraph, "", "", "")?;
        }
    }
    anyhow::ensure!(found, "APT package indexes missing");
    Ok(())
}

pub(super) fn extract_component_from_path(path: &Path) -> String {
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    if let Some(binary_pos) = filename.find("_binary-") {
        let prefix = &filename[..binary_pos];
        if let Some(component) = prefix.rsplit('_').next()
            && !component.is_empty()
        {
            return component.to_string();
        }
    }

    if let Some(stripped) = filename.strip_suffix("_Packages")
        && let Some((component, _)) = stripped.split_once('_')
        && !component.is_empty()
    {
        return component.to_string();
    }

    String::from("main")
}

/// Extract the distribution suite from a lists filename like
/// `deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages`.
/// Returns an empty string for flat layouts without a `_dists_` marker.
pub(super) fn extract_suite_from_path(path: &Path) -> String {
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    filename
        .split("_dists_")
        .nth(1)
        .and_then(|rest| rest.split('_').next())
        .filter(|suite| !suite.is_empty())
        .unwrap_or_default()
        .to_string()
}

/// Apt prefixes lists files with an encoded repository host and base path.
/// Preserve that prefix so later URL resolution cannot select another mirror
/// merely because it publishes the same suite and component.
pub(super) fn extract_source_key_from_path(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(|filename| filename.split_once("_dists_").map(|(source, _)| source))
        .unwrap_or_default()
        .to_string()
}

pub(super) fn find_info_from_apt_lists_fast(name: &str) -> Result<Option<Package>> {
    let lists_dir = Path::new("/var/lib/apt/lists");
    if !lists_dir.exists() {
        return Ok(None);
    }

    let entries = match fs::read_dir(lists_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            tracing::warn!(%error, dir = %lists_dir.display(), "Failed to read APT lists directory");
            return Err(error).context("Failed to read /var/lib/apt/lists");
        }
    };

    let (target_name, target_arch) = name
        .split_once(':')
        .map_or((name, None), |(pkg, arch)| (pkg, Some(arch)));
    let host_arch = super::debian_arch();
    let mut best: Option<DebianPackage> = None;

    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                tracing::warn!(%error, "Skipping unreadable entry in /var/lib/apt/lists");
                continue;
            }
        };
        let path = entry.path();
        let Some(filename) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };

        if !is_packages_index_name(filename) {
            continue;
        }

        let content = match read_packages_file_content(&path) {
            Ok(content) => content,
            Err(error) => {
                tracing::warn!(%error, path = %path.display(), "Skipping unreadable APT Packages index");
                continue;
            }
        };
        let component = extract_component_from_path(&path);
        let suite = extract_suite_from_path(&path);
        let source_key = extract_source_key_from_path(&path);

        for paragraph in status_paragraphs(&content) {
            if control_field(paragraph, "Package") != Some(target_name) {
                continue;
            }
            match parse_paragraph_str(paragraph, &component, &suite, &source_key) {
                Ok(candidate) => {
                    if let Some(arch) = target_arch
                        && candidate.architecture != arch
                        && !(candidate.architecture == "all" && arch == host_arch)
                    {
                        continue;
                    }
                    if best.as_ref().is_none_or(|existing| {
                        super::is_better_name_candidate(&candidate, existing)
                    }) {
                        best = Some(candidate);
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, path = %path.display(), "Skipping malformed APT package stanza");
                }
            }
        }
    }

    match best {
        Some(pkg) => {
            let selector = super::DpkgPackageEntry::selector(pkg.name, &pkg.architecture);
            let installed = is_installed_fast(&selector)?;
            Ok(Some(Package {
                name: selector,
                version: parse_version_or_zero(&pkg.version),
                description: pkg.description,
                source: PackageSource::Official,
                installed,
            }))
        }
        None => Ok(None),
    }
}

fn append_dependencies(value: &str, dependencies: &mut Vec<String>) {
    dependencies.reserve(value.matches(',').count() + 1);
    for dependency in value.split(',') {
        let dependency = dependency.trim();
        if !dependency.is_empty() {
            dependencies.push(dependency.to_string());
        }
    }
}

#[inline]
pub(super) fn parse_paragraph_str(
    paragraph: &str,
    component: &str,
    suite: &str,
    source_key: &str,
) -> Result<DebianPackage> {
    validate_deb822_fields(paragraph)?;
    let name = required_control_field(paragraph, "Package")?.to_owned();
    let version = required_control_field(paragraph, "Version")?.to_owned();
    let mut description = String::new();
    let mut section = String::new();
    let mut priority = String::new();
    let mut installed_size = 0u64;
    let mut maintainer = String::new();
    let architecture = required_control_field(paragraph, "Architecture")?.to_owned();
    let mut depends = Vec::new();
    let mut dependency_field = String::new();
    let mut filename = String::new();
    let mut size = 0u64;
    let mut sha256 = String::new();
    let mut homepage = String::new();
    let mut current_field = String::new();

    for line in paragraph.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            let value = line.trim_start();
            match current_field.as_str() {
                "description" if !description.is_empty() => {
                    description.push('\n');
                    if value != "." {
                        description.push_str(value);
                    }
                }
                "depends" | "pre-depends" => {
                    dependency_field.push(' ');
                    dependency_field.push_str(value.trim());
                }
                _ => {}
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }

        if !dependency_field.is_empty() {
            append_dependencies(&dependency_field, &mut depends);
            dependency_field.clear();
        }

        let colon_pos = memchr::memchr(b':', line.as_bytes())
            .with_context(|| format!("Invalid deb822 field without a colon: {line}"))?;
        current_field.clear();
        current_field.push_str(&line[..colon_pos]);
        current_field.make_ascii_lowercase();
        let value = line[colon_pos + 1..].trim();

        match current_field.as_str() {
            "description" => description = value.to_string(),
            "section" => section = value.to_string(),
            "priority" => priority = value.to_string(),
            "installed-size" => {
                // Debian `Packages` records `Installed-Size` in KiB; normalize to bytes at ingestion.
                let kib: u64 = value
                    .parse()
                    .with_context(|| format!("Invalid Installed-Size value: {value}"))?;
                installed_size = kib
                    .checked_mul(1024)
                    .with_context(|| format!("Installed-Size overflow: {value}"))?;
            }
            "maintainer" => maintainer = value.to_string(),
            "depends" | "pre-depends" => dependency_field.push_str(value),
            "filename" => filename = value.to_string(),
            "size" => {
                size = value
                    .parse()
                    .with_context(|| format!("Invalid Size value: {value}"))?;
            }
            "sha256" => sha256 = value.to_string(),
            "homepage" => homepage = value.to_string(),
            _ => {}
        }
    }

    if !dependency_field.is_empty() {
        append_dependencies(&dependency_field, &mut depends);
    }

    Ok(DebianPackage {
        name,
        version,
        description,
        section,
        priority,
        installed_size,
        maintainer,
        architecture,
        depends,
        filename,
        size,
        sha256,
        homepage,
        component: component.to_string(),
        suite: suite.to_string(),
        source_key: source_key.to_string(),
    })
}
