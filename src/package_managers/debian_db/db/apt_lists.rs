//! APT Packages records, repository identities and direct list lookups.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use memchr::memmem;
#[cfg(test)]
use rayon::prelude::*;

use super::native::{
    read_packages_file_content, read_packages_file_snapshot, required_control_field,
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

    // Collect paragraph byte ranges first
    let double_newline_iter = memmem::find_iter(content.as_bytes(), b"\n\n");
    let mut paragraph_ranges = Vec::new();
    let mut start = 0;

    for end in double_newline_iter {
        if end > start {
            paragraph_ranges.push((start, end));
        }
        start = end + 2;
    }

    // Handle last paragraph
    if start < content.len() {
        paragraph_ranges.push((start, content.len()));
    }

    // Parse paragraphs in parallel for large files (>100 packages)
    let packages = if paragraph_ranges.len() > 100 {
        paragraph_ranges
            .par_iter()
            .map(|(start, end)| {
                parse_packages_paragraph(&content[*start..*end], &component, &suite, &source_key)
            })
            .collect::<Result<Vec<_>>>()?
    } else {
        paragraph_ranges
            .iter()
            .map(|(start, end)| {
                parse_packages_paragraph(&content[*start..*end], &component, &suite, &source_key)
            })
            .collect::<Result<Vec<_>>>()?
    };

    Ok(packages.into_iter().flatten().collect())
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

fn is_packages_index_name(name: &str) -> bool {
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

#[cfg(test)]
fn parse_minimal_package_info(paragraph: &str, expected_name: &str) -> Option<(String, String)> {
    let mut name_matches = false;
    let mut version = String::new();
    let mut description = String::new();
    let mut collecting_description = false;

    for line in paragraph.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            if collecting_description {
                if !description.is_empty() {
                    description.push('\n');
                }
                description.push_str(line.trim_start());
            }
            continue;
        }

        let Some(colon_pos) = memchr::memchr(b':', line.as_bytes()) else {
            continue;
        };

        collecting_description = false;
        let key = &line[..colon_pos];
        let value = line[colon_pos + 1..].trim_start();

        match key.as_bytes() {
            b"Package" => {
                if value != expected_name {
                    return None;
                }
                name_matches = true;
            }
            b"Version" => version = value.to_string(),
            b"Description" => {
                description = value.to_string();
                collecting_description = true;
            }
            _ => {}
        }
    }

    if name_matches && !version.is_empty() {
        Some((version, description))
    } else {
        None
    }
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

    let start_pattern = format!("Package: {name}\n");
    let mid_pattern = format!("\nPackage: {name}\n");

    let Ok(entries) = fs::read_dir(lists_dir) else {
        return Ok(None);
    };

    let mut best: Option<DebianPackage> = None;

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(filename) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };

        if !filename.contains("_Packages")
            || path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("diff"))
        {
            continue;
        }

        let Ok(content) = read_packages_file_content(&path) else {
            continue;
        };
        let bytes = content.as_bytes();
        let component = extract_component_from_path(&path);
        let suite = extract_suite_from_path(&path);
        let source_key = extract_source_key_from_path(&path);

        let mut search_offset = 0usize;
        while search_offset < bytes.len() {
            let match_pos = if search_offset == 0 && bytes.starts_with(start_pattern.as_bytes()) {
                Some(0usize)
            } else {
                memmem::find(&bytes[search_offset..], mid_pattern.as_bytes())
                    .map(|rel| search_offset + rel + 1)
            };

            let Some(match_pos) = match_pos else {
                break;
            };

            let mut paragraph_start = match_pos;
            while paragraph_start >= 2 {
                if bytes[paragraph_start - 2] == b'\n' && bytes[paragraph_start - 1] == b'\n' {
                    break;
                }
                paragraph_start -= 1;
            }
            if paragraph_start < 2 {
                paragraph_start = 0;
            }

            let paragraph_end = memmem::find(&bytes[match_pos..], b"\n\n")
                .map_or(bytes.len(), |rel| match_pos + rel);

            let paragraph = &content[paragraph_start..paragraph_end];
            if let Ok(candidate) = parse_paragraph_str(paragraph, &component, &suite, &source_key)
                && candidate.name == name
            {
                let replace = best
                    .as_ref()
                    .is_none_or(|existing| super::is_better_name_candidate(&candidate, existing));
                if replace {
                    best = Some(candidate);
                }
            }

            search_offset = paragraph_end.saturating_add(1);
        }
    }

    match best {
        Some(pkg) => Ok(Some(Package {
            name: pkg.name,
            version: parse_version_or_zero(&pkg.version),
            description: pkg.description,
            source: PackageSource::Official,
            installed: is_installed_fast(name)?,
        })),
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
    let mut name = required_control_field(paragraph, "Package")?.to_owned();
    let mut version = required_control_field(paragraph, "Version")?.to_owned();
    let mut description = String::with_capacity(128); // Pre-allocate for description
    let mut section = String::new();
    let mut priority = String::new();
    let mut installed_size = 0u64;
    let mut maintainer = String::new();
    let mut architecture = required_control_field(paragraph, "Architecture")?.to_owned();
    let mut depends = Vec::new();
    let mut filename = String::new();
    let mut size = 0u64;
    let mut sha256 = String::new();
    let mut homepage = String::new();
    let mut current_field = None;

    for line in paragraph.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            let value = line.trim_start();
            match current_field {
                Some("Description") if !description.is_empty() => {
                    description.push('\n');
                    if value != "." {
                        description.push_str(value);
                    }
                }
                Some("Depends" | "Pre-Depends") => append_dependencies(value, &mut depends),
                _ => {}
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }

        let colon_pos = memchr::memchr(b':', line.as_bytes())
            .with_context(|| format!("Invalid deb822 field without a colon: {line}"))?;
        let key = &line[..colon_pos];
        let value = line[colon_pos + 1..].trim_start();
        current_field = Some(key);

        match key.as_bytes() {
            b"Package" => name = value.to_string(),
            b"Version" => version = value.to_string(),
            b"Description" => description = value.to_string(),
            b"Section" => section = value.to_string(),
            b"Priority" => priority = value.to_string(),
            b"Installed-Size" => {
                // Debian `Packages` records `Installed-Size` in KiB; normalize to bytes at ingestion.
                let kib: u64 = value
                    .parse()
                    .with_context(|| format!("Invalid Installed-Size value: {value}"))?;
                installed_size = kib
                    .checked_mul(1024)
                    .with_context(|| format!("Installed-Size overflow: {value}"))?;
            }
            b"Maintainer" => maintainer = value.to_string(),
            b"Architecture" => architecture = value.to_string(),
            b"Depends" | b"Pre-Depends" => append_dependencies(value, &mut depends),
            b"Filename" => filename = value.to_string(),
            b"Size" => {
                size = value
                    .parse()
                    .with_context(|| format!("Invalid Size value: {value}"))?;
            }
            b"SHA256" => sha256 = value.to_string(),
            b"Homepage" => homepage = value.to_string(),
            _ => {}
        }
    }

    if name.is_empty() {
        anyhow::bail!("Invalid package entry: missing 'Package' field in Packages file");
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
