//! APT Packages records, repository identities and direct list lookups.

use std::fs;
use std::path::Path;

use ahash::AHashSet;
use anyhow::{Context, Result};

#[cfg(test)]
use super::native::read_packages_file_content;
use super::native::{
    is_scalar_identity_field, is_valid_deb822_field_name, read_packages_file_snapshot,
    status_paragraphs,
};
use super::{DebianPackage, MAX_INDEX_SNAPSHOT_BYTES};

#[cfg(test)]
pub(super) fn parse_packages_file_sync(path: &Path) -> Result<Vec<DebianPackage>> {
    let component = extract_component_from_path(path);
    let suite = extract_suite_from_path(path);
    let source_key = extract_source_key_from_path(path);
    let content = read_packages_file_content(path)?;

    let mut packages = Vec::new();
    let mut seen_fields = AHashSet::new();
    for paragraph in status_paragraphs(&content) {
        if let Some(package) = parse_packages_paragraph_with_scratch(
            paragraph,
            &component,
            &suite,
            &source_key,
            &mut seen_fields,
        )? {
            packages.push(package);
        }
    }
    Ok(packages)
}

#[cfg(test)]
pub(super) fn parse_packages_paragraph(
    paragraph: &str,
    component: &str,
    suite: &str,
    source_key: &str,
) -> Result<Option<DebianPackage>> {
    let mut seen_fields = AHashSet::new();
    parse_packages_paragraph_with_scratch(paragraph, component, suite, source_key, &mut seen_fields)
}

pub(super) fn parse_packages_paragraph_with_scratch(
    paragraph: &str,
    component: &str,
    suite: &str,
    source_key: &str,
    seen_fields: &mut AHashSet<String>,
) -> Result<Option<DebianPackage>> {
    if paragraph.trim().is_empty() {
        Ok(None)
    } else {
        parse_paragraph_str_with_scratch(paragraph, component, suite, source_key, seen_fields)
            .map(Some)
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
    let mut seen_fields = AHashSet::new();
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
            parse_packages_paragraph_with_scratch(paragraph, "", "", "", &mut seen_fields)?;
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

fn append_dependencies(value: &str, dependencies: &mut Vec<String>) {
    dependencies.reserve(value.matches(',').count() + 1);
    for dependency in value.split(',') {
        let dependency = dependency.trim();
        if !dependency.is_empty() {
            dependencies.push(dependency.to_string());
        }
    }
}

#[cfg(test)]
#[inline]
pub(super) fn parse_paragraph_str(
    paragraph: &str,
    component: &str,
    suite: &str,
    source_key: &str,
) -> Result<DebianPackage> {
    let mut seen_fields = AHashSet::new();
    parse_paragraph_str_with_scratch(paragraph, component, suite, source_key, &mut seen_fields)
}

#[inline]
pub(super) fn parse_paragraph_str_with_scratch(
    paragraph: &str,
    component: &str,
    suite: &str,
    source_key: &str,
    seen_fields: &mut AHashSet<String>,
) -> Result<DebianPackage> {
    seen_fields.clear();
    let mut has_field = false;
    let mut scalar_identity = false;
    let mut name: Option<&str> = None;
    let mut version: Option<&str> = None;
    let mut architecture: Option<&str> = None;
    let mut description = String::new();
    let mut section = String::new();
    let mut priority = String::new();
    let mut installed_size = 0u64;
    let mut maintainer = String::new();
    let mut depends = Vec::new();
    let mut dependency_field = String::new();
    let mut filename = String::new();
    let mut size = 0u64;
    let mut sha256 = String::new();
    let mut homepage = String::new();
    let mut current_field = String::new();

    for line in paragraph.lines() {
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            anyhow::ensure!(has_field, "Orphan deb822 continuation");
            anyhow::ensure!(!scalar_identity, "Continued deb822 identity field");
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

        if !dependency_field.is_empty() {
            append_dependencies(&dependency_field, &mut depends);
            dependency_field.clear();
        }

        let colon_pos = memchr::memchr(b':', line.as_bytes())
            .with_context(|| format!("Invalid deb822 field without a colon: {line}"))?;
        let raw_key = &line[..colon_pos];
        anyhow::ensure!(
            is_valid_deb822_field_name(raw_key),
            "Invalid deb822 field name: {raw_key}"
        );
        current_field.clear();
        current_field.push_str(raw_key);
        current_field.make_ascii_lowercase();
        anyhow::ensure!(
            seen_fields.insert(current_field.clone()),
            "Duplicate deb822 field: {raw_key}"
        );
        has_field = true;
        scalar_identity = is_scalar_identity_field(raw_key);
        let value = line[colon_pos + 1..].trim();

        match current_field.as_str() {
            "package" => name = Some(value),
            "version" => version = Some(value),
            "architecture" => architecture = Some(value),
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

    let name = name
        .filter(|value| !value.is_empty())
        .context("Invalid package entry: missing 'Package' field")?
        .to_owned();
    let version = version
        .filter(|value| !value.is_empty())
        .context("Invalid package entry: missing 'Version' field")?
        .to_owned();
    let architecture = architecture
        .filter(|value| !value.is_empty())
        .context("Invalid package entry: missing 'Architecture' field")?
        .to_owned();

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
