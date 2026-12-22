//! Installed dpkg records, security inventory and dependency queries.

#[cfg(any(test, not(feature = "debian")))]
use std::collections::HashMap;
use std::path::Path;

use ahash::{AHashMap, AHashSet};
use anyhow::{Context, Result};

use super::native::{
    control_field, is_scalar_identity_field, is_valid_deb822_field_name, read_native_text,
    status_paragraphs,
};
#[cfg(test)]
use super::native::{required_control_field, validate_deb822_fields};
use super::{debian_arch, with_stable_dpkg_status};

pub(super) fn read_dpkg_status(path: &Path) -> Result<String> {
    with_stable_dpkg_status(path, || read_native_text(path))
}

pub(crate) fn validate_native_status(path: &Path) -> Result<()> {
    read_security_inventory(path).map(|_| ())
}

fn read_security_inventory(
    path: &Path,
) -> Result<Vec<crate::package_managers::types::SecurityPackage>> {
    let contents = read_dpkg_status(path)?;
    anyhow::ensure!(!contents.trim().is_empty(), "dpkg status database is empty");
    parse_security_inventory(&contents)
}

/// Parse a dpkg status paragraph into `DpkgPackageEntry` fields
#[cfg(test)]
#[inline]
pub(super) fn parse_status_paragraph(paragraph: &str) -> Option<(String, String, String, String)> {
    validate_deb822_fields(paragraph).ok()?;
    let name = required_control_field(paragraph, "Package")
        .ok()?
        .to_owned();
    let version = control_field(paragraph, "Version").unwrap_or("").to_owned();
    let mut description = String::new();
    let arch = control_field(paragraph, "Architecture")
        .unwrap_or("")
        .to_owned();
    let mut reading_description = false;

    for line in paragraph.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            if reading_description && !description.is_empty() {
                let value = line.trim_start();
                description.push('\n');
                if value != "." {
                    description.push_str(value);
                }
            }
            continue;
        }
        let (key, value) = line.split_once(':')?;
        reading_description = key.eq_ignore_ascii_case("Description");
        if reading_description {
            description.push_str(value.trim_start());
        }
    }

    Some((name, version, description, arch))
}

/// Security exports read every installed stanza without a name-only cache or
/// silently dropping incomplete identities.
pub fn security_inventory() -> Result<Vec<crate::package_managers::types::SecurityPackage>> {
    read_security_inventory(Path::new("/var/lib/dpkg/status"))
}

pub(super) fn parse_security_inventory(
    contents: &str,
) -> Result<Vec<crate::package_managers::types::SecurityPackage>> {
    let mut packages = Vec::new();
    let mut identities: AHashSet<(&str, &str)> = AHashSet::new();
    let mut seen_fields: AHashSet<String> = AHashSet::new();

    for paragraph in status_paragraphs(contents) {
        if paragraph.trim().is_empty() {
            continue;
        }
        seen_fields.clear();
        let mut has_field = false;
        let mut scalar_identity = false;
        let mut reading_description = false;

        let mut package: Option<&str> = None;
        let mut version: Option<&str> = None;
        let mut architecture: Option<&str> = None;
        let mut status: Option<&str> = None;
        let mut source: Option<&str> = None;
        let mut multi_arch: Option<&str> = None;
        let mut description = String::new();

        for line in paragraph.lines() {
            if line.is_empty() {
                continue;
            }
            if line.starts_with([' ', '\t']) {
                anyhow::ensure!(has_field, "Orphan deb822 continuation");
                anyhow::ensure!(!scalar_identity, "Continued deb822 identity field");
                if reading_description && !description.is_empty() {
                    let value = line.trim_start();
                    description.push('\n');
                    if value != "." {
                        description.push_str(value);
                    }
                }
                continue;
            }
            let (key, raw_value) = line
                .split_once(':')
                .context("Invalid deb822 field without a colon")?;
            anyhow::ensure!(
                is_valid_deb822_field_name(key),
                "Invalid deb822 field name: {key}"
            );
            anyhow::ensure!(
                seen_fields.insert(key.to_ascii_lowercase()),
                "Duplicate deb822 field: {key}"
            );
            has_field = true;
            scalar_identity = is_scalar_identity_field(key);
            reading_description = false;

            if key.eq_ignore_ascii_case("Package") {
                package = Some(raw_value.trim());
            } else if key.eq_ignore_ascii_case("Version") {
                version = Some(raw_value.trim());
            } else if key.eq_ignore_ascii_case("Architecture") {
                architecture = Some(raw_value.trim());
            } else if key.eq_ignore_ascii_case("Status") {
                status = Some(raw_value.trim());
            } else if key.eq_ignore_ascii_case("Source") {
                source = Some(raw_value.trim());
            } else if key.eq_ignore_ascii_case("Multi-Arch") {
                multi_arch = Some(raw_value.trim());
            } else if key.eq_ignore_ascii_case("Description") {
                reading_description = true;
                description.push_str(raw_value.trim_start());
            }
        }

        let name = package
            .filter(|value| !value.is_empty())
            .context("Invalid package entry: missing 'Package' field")?;
        for (field, value) in [("Version", version), ("Architecture", architecture)] {
            if let Some(value) = value {
                anyhow::ensure!(
                    !value.is_empty() && !value.bytes().any(|byte| byte.is_ascii_whitespace()),
                    "Invalid dpkg {field} value"
                );
            }
        }
        if multi_arch == Some("same") {
            anyhow::ensure!(
                architecture.is_some_and(|value| !value.is_empty() && value != "all"),
                "Multi-Arch: same requires a concrete architecture"
            );
        }
        let status = status
            .filter(|value| !value.is_empty())
            .context("Invalid package entry: missing 'Status' field")?;
        let mut status_fields = status.split_whitespace();
        let selection = status_fields.next();
        let flag = status_fields.next();
        let state = status_fields.next();
        anyhow::ensure!(
            selection.is_some_and(|s| matches!(
                s,
                "install" | "hold" | "deinstall" | "purge" | "unknown"
            )) && flag == Some("ok")
                && state.is_some()
                && status_fields.next().is_none(),
            "Invalid or broken dpkg package status: {status}"
        );
        let state = state.unwrap_or_default();
        if state == "not-installed" {
            continue;
        }
        let version = version
            .filter(|value| !value.is_empty())
            .context("Invalid package entry: missing 'Version' field")?;
        if state == "config-files" {
            continue;
        }
        anyhow::ensure!(
            state == "installed",
            "Incomplete dpkg package state: {status}"
        );
        let architecture = architecture
            .filter(|value| !value.is_empty())
            .context("Invalid package entry: missing 'Architecture' field")?;
        anyhow::ensure!(
            identities.insert((name, architecture)),
            "Duplicate installed dpkg identity: {name}:{architecture}"
        );
        let advisory_source = if let Some(source) = source {
            let (source_name, source_version) =
                if let Some((source_name, suffix)) = source.split_once(" (") {
                    let source_version = suffix
                        .strip_suffix(')')
                        .context("Invalid dpkg Source version")?;
                    (source_name, source_version)
                } else {
                    (source, version)
                };
            anyhow::ensure!(
                source_name.len() >= 2
                    && source_name.as_bytes()[0].is_ascii_alphanumeric()
                    && source_name.bytes().all(|byte| byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'+' | b'-' | b'.'))
                    && !source_version.is_empty()
                    && !source_version
                        .bytes()
                        .any(|byte| byte.is_ascii_whitespace() || matches!(byte, b'(' | b')')),
                "Invalid dpkg Source identity for '{name}'"
            );
            (source_name != name || source_version != version)
                .then(|| (source_name.to_owned(), source_version.to_owned()))
        } else {
            None
        };
        packages.push(crate::package_managers::types::SecurityPackage {
            origin: crate::package_managers::types::SecurityOrigin::DistributionPackage,
            name: name.to_owned(),
            version: version.to_owned(),
            advisory_source,
            description,
            architecture: Some(architecture.to_owned()),
            licenses: Vec::new(),
        });
    }
    Ok(packages)
}

pub(super) fn status_paragraph_is_installed(paragraph: &str) -> bool {
    let Some(status) = control_field(paragraph, "Status") else {
        return false;
    };
    let mut fields = status.split_whitespace();
    fields.next().is_some()
        && fields.next() == Some("ok")
        && fields.next() == Some("installed")
        && fields.next().is_none()
}

pub(crate) fn installed_version_for_arch<'a>(
    installed_map: &AHashMap<(&str, &str), &'a str>,
    package_name: &str,
    available_arch: &str,
    host_arch: &str,
) -> Option<&'a str> {
    installed_map
        .get(&(package_name, available_arch))
        .copied()
        .or_else(|| {
            if available_arch == "all" {
                installed_map.get(&(package_name, host_arch)).copied()
            } else if available_arch == host_arch {
                installed_map.get(&(package_name, "all")).copied()
            } else {
                None
            }
        })
}

fn reverse_dep_matches_target(
    current_dep_selectors: &[String],
    current_arch: &str,
    target_base: &str,
    target_arch: Option<&str>,
) -> bool {
    let host_arch = debian_arch();
    let effective_target_arch = target_arch.unwrap_or(host_arch);
    current_dep_selectors.iter().any(|dep| {
        if let Some((dep_name, dep_qual)) = dep.split_once(':') {
            if dep_name != target_base {
                return false;
            }
            if dep_qual == effective_target_arch {
                return true;
            }
            return matches!(dep_qual, "any" | "native") && effective_target_arch == host_arch;
        }
        dep == target_base
            && (current_arch == effective_target_arch
                || (effective_target_arch == host_arch
                    && (current_arch.is_empty() || current_arch == "all")))
    })
}

fn selector_matches_package(current_pkg: &str, current_arch: &str, selector: &str) -> bool {
    if let Some((target_name, target_arch)) = selector.split_once(':') {
        current_pkg == target_name
            && (current_arch == target_arch
                || (current_arch == "all" && target_arch == debian_arch()))
    } else {
        current_pkg == selector
            && (current_arch.is_empty() || current_arch == debian_arch() || current_arch == "all")
    }
}

fn status_paragraph_matches_selector(paragraph: &str, selector: &str) -> bool {
    let Some(current_pkg) = control_field(paragraph, "Package").filter(|s| !s.is_empty()) else {
        return false;
    };
    let arch = control_field(paragraph, "Architecture").unwrap_or("");
    selector_matches_package(current_pkg, arch, selector)
}

pub(super) fn dependencies_from_status(
    content: &str,
    package_name: &str,
) -> (Vec<String>, Vec<String>) {
    let mut dependencies = Vec::new();
    let mut reverse_deps = Vec::new();
    let (target_base, target_arch) = package_name
        .split_once(':')
        .map_or((package_name, None), |(name, arch)| (name, Some(arch)));

    for paragraph in status_paragraphs(content) {
        if !status_paragraph_is_installed(paragraph) {
            continue;
        }

        let Some(current_pkg) = control_field(paragraph, "Package").filter(|s| !s.is_empty())
        else {
            continue;
        };
        let current_arch = control_field(paragraph, "Architecture").unwrap_or("");
        if selector_matches_package(current_pkg, current_arch, package_name) {
            dependencies = status_dependency_names(paragraph, &["Depends", "Pre-Depends"]);
        } else {
            let current_dep_selectors =
                status_dependency_selectors(paragraph, &["Depends", "Pre-Depends"]);
            if reverse_dep_matches_target(
                &current_dep_selectors,
                current_arch,
                target_base,
                target_arch,
            ) {
                reverse_deps.push(super::DpkgPackageEntry::selector(
                    current_pkg.to_owned(),
                    current_arch,
                ));
            }
        }
    }

    (dependencies, reverse_deps)
}

/// Unfold selected dependency fields before parsing names so line breaks within
/// alternatives or version constraints cannot create spurious package names.
pub(super) fn status_dependency_names(paragraph: &str, fields: &[&str]) -> Vec<String> {
    parse_dependency_fields(paragraph, fields, &[':', '('])
}

/// Keep architecture qualifiers for queries that distinguish installed variants.
pub(super) fn status_dependency_selectors(paragraph: &str, fields: &[&str]) -> Vec<String> {
    parse_dependency_fields(paragraph, fields, &['('])
}

fn parse_dependency_fields(paragraph: &str, fields: &[&str], delimiters: &[char]) -> Vec<String> {
    let mut dependencies = Vec::new();
    let mut value = String::new();
    let mut selected = false;
    for line in paragraph.lines() {
        if line.starts_with([' ', '\t']) {
            if selected {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if selected {
            append_dependency_selectors(&value, &mut dependencies, delimiters);
            value.clear();
        }
        selected = false;
        if let Some((name, contents)) = line.split_once(':')
            && fields.iter().any(|field| name.eq_ignore_ascii_case(field))
        {
            selected = true;
            value.push_str(contents.trim());
        }
    }
    if selected {
        append_dependency_selectors(&value, &mut dependencies, delimiters);
    }
    dependencies
}

/// Extract dependency package names from a `Depends:`/`Pre-Depends:` value,
/// stripping version constraints. Retaining every
/// alternative makes pure orphan reachability conservative without a solver.
fn append_dependency_selectors(value: &str, out: &mut Vec<String>, delimiters: &[char]) {
    for dep in value.split(',') {
        for alternative in dep.split('|') {
            if let Some(dep_name) = alternative.split_whitespace().next() {
                let dep_name = dep_name.split(delimiters).next().unwrap_or(dep_name);
                if !dep_name.is_empty() {
                    out.push(dep_name.to_string());
                }
            }
        }
    }
}

fn lookup_dependencies_from_status(
    content: &str,
    package_name: &str,
) -> Option<(Vec<String>, Vec<String>)> {
    let mut found_target = false;
    let mut dependencies = Vec::new();
    let mut seen_deps = AHashSet::new();
    let mut reverse_deps = Vec::new();
    let mut seen_reverse = AHashSet::new();
    let (target_base, target_arch) = package_name
        .split_once(':')
        .map_or((package_name, None), |(name, arch)| (name, Some(arch)));

    for paragraph in status_paragraphs(content) {
        if !status_paragraph_is_installed(paragraph) {
            continue;
        }

        let Some(current_pkg) = control_field(paragraph, "Package").filter(|s| !s.is_empty())
        else {
            continue;
        };
        let current_arch = control_field(paragraph, "Architecture").unwrap_or("");

        if selector_matches_package(current_pkg, current_arch, package_name) {
            found_target = true;
            for dep in status_dependency_names(paragraph, &["Depends", "Pre-Depends"]) {
                if seen_deps.insert(dep.clone()) {
                    dependencies.push(dep);
                }
            }
        } else {
            let current_dep_selectors =
                status_dependency_selectors(paragraph, &["Depends", "Pre-Depends"]);
            if reverse_dep_matches_target(
                &current_dep_selectors,
                current_arch,
                target_base,
                target_arch,
            ) {
                let current_selector =
                    super::DpkgPackageEntry::selector(current_pkg.to_owned(), current_arch);
                if seen_reverse.insert(current_selector.clone()) {
                    reverse_deps.push(current_selector);
                }
            }
        }
    }

    found_target.then_some((dependencies, reverse_deps))
}

/// Look up dependencies and reverse dependencies for an installed package from
/// `/var/lib/dpkg/status`.
///
/// Distinguishes database read errors (`Err`), uninstalled packages (`Ok(None)`),
/// and installed packages with or without edges (`Ok(Some((deps, reverse_deps)))`).
///
/// # Errors
pub fn lookup_package_dependencies(
    package_name: &str,
) -> Result<Option<(Vec<String>, Vec<String>)>> {
    if crate::core::paths::test_mode() {
        return Ok(Some((vec!["libc6".to_string()], vec![])));
    }

    let status_path = Path::new("/var/lib/dpkg/status");
    if !status_path.exists() {
        anyhow::bail!("dpkg status file not found: {}", status_path.display());
    }

    let content = read_dpkg_status(status_path)?;
    Ok(lookup_dependencies_from_status(&content, package_name))
}

/// Get package dependencies from `/var/lib/dpkg/status`.
///
/// Returns `(dependencies, reverse_dependencies)` for the specified package.
///
/// # Errors
pub fn get_package_dependencies(package_name: &str) -> Result<(Vec<String>, Vec<String>)> {
    if crate::core::paths::test_mode() {
        return Ok((vec!["libc6".to_string()], vec![]));
    }

    let status_path = Path::new("/var/lib/dpkg/status");
    if !status_path.exists() {
        anyhow::bail!("dpkg status file not found: {}", status_path.display());
    }

    let content = read_dpkg_status(status_path)?;
    Ok(dependencies_from_status(&content, package_name))
}

/// Get package version from /var/lib/dpkg/status
/// Returns None if the package is not installed
pub fn get_package_version(package_name: &str) -> Result<Option<String>> {
    if crate::core::paths::test_mode() {
        return Ok(Some("1.0.0".to_string()));
    }

    let status_path = Path::new("/var/lib/dpkg/status");
    if !status_path.exists() {
        anyhow::bail!("dpkg status file not found: {}", status_path.display());
    }

    let content = read_dpkg_status(status_path)?;
    Ok(installed_version_from_status(&content, package_name))
}

pub(super) fn installed_version_from_status(content: &str, package_name: &str) -> Option<String> {
    status_paragraphs(content)
        .filter(|paragraph| status_paragraph_is_installed(paragraph))
        .find_map(|paragraph| {
            if !status_paragraph_matches_selector(paragraph, package_name) {
                return None;
            }
            control_field(paragraph, "Version").map(str::to_owned)
        })
}

/// Load APT Auto-Installed names from `extended_states`.
///
/// A missing file is an empty set (no auto-install tracking), matching APT.
/// An unreadable existing file is an error so auto-installed packages are not hidden.
pub(super) fn read_auto_installed_names(path: &Path) -> Result<AHashSet<String>> {
    match read_native_text(path) {
        Ok(content) => Ok(auto_installed_names_from_extended_states(&content)),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(AHashSet::new())
        }
        Err(error) => Err(error)
            .with_context(|| format!("Failed to read APT extended_states {}", path.display())),
    }
}

pub(super) fn auto_installed_names_from_extended_states(content: &str) -> AHashSet<String> {
    let mut auto_installed = AHashSet::new();
    for paragraph in status_paragraphs(content) {
        let mut name = None;
        let mut arch = None;
        let mut auto = false;
        for line in paragraph.lines() {
            if line.starts_with([' ', '\t']) {
                continue;
            }
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            if key.eq_ignore_ascii_case("Package") {
                name = Some(value.trim());
            } else if key.eq_ignore_ascii_case("Auto-Installed") {
                auto = value.trim() == "1";
            } else if key.eq_ignore_ascii_case("Architecture") {
                arch = Some(value.trim());
            }
        }
        if auto && let Some(name) = name.filter(|name| !name.is_empty()) {
            auto_installed.insert(
                arch.filter(|arch| !arch.is_empty())
                    .map_or_else(|| name.to_owned(), |arch| format!("{name}:{arch}")),
            );
        }
    }
    auto_installed
}

/// Check if package is auto-installed (dependency) from `/var/lib/apt/extended_states`
/// Returns `true` if auto-installed, `false` if explicitly installed
pub fn is_package_auto_installed(package_name: &str) -> Result<bool> {
    if crate::core::paths::test_mode() {
        return Ok(false);
    }

    let auto_installed = read_auto_installed_names(Path::new("/var/lib/apt/extended_states"))?;
    let qualified = if package_name.contains(':') {
        package_name.to_owned()
    } else {
        format!("{package_name}:{}", debian_arch())
    };
    Ok(auto_installed.contains(&qualified) || auto_installed.contains(package_name))
}

/// List orphaned packages on Debian/Ubuntu systems
///
/// An orphan is a package that:
/// - Was automatically installed (as a dependency)
/// - Is no longer required by any manually-installed package
///
/// This function uses a simpler but effective approach:
/// 1. Get all installed packages
/// 2. Get auto-installed set from `/var/lib/apt/extended_states`
/// 3. Recursively get all dependencies of manually-installed packages
/// 4. Orphans = auto-installed packages NOT in the dependency set
pub fn list_orphans_fast() -> Result<Vec<String>> {
    if crate::core::paths::test_mode() {
        return Ok(vec!["libunused1".to_string()]);
    }

    #[cfg(feature = "debian")]
    {
        crate::package_managers::apt::list_orphans()
    }
    #[cfg(not(feature = "debian"))]
    {
        list_orphans_from_status()
    }
}

#[cfg(not(feature = "debian"))]
fn list_orphans_from_status() -> Result<Vec<String>> {
    // Get all installed packages with their auto-install status
    let installed = super::list_installed_fast()?;

    // Split into auto-installed and manually-installed while preserving
    // foreign architecture selectors (name:arch).
    let auto_installed: AHashSet<String> = installed
        .iter()
        .filter(|p| !p.is_explicit)
        .map(|p| super::DpkgPackageEntry::selector(p.name.clone(), &p.architecture))
        .collect();

    let manual_packages: Vec<String> = installed
        .iter()
        .filter(|p| p.is_explicit)
        .map(|p| super::DpkgPackageEntry::selector(p.name.clone(), &p.architecture))
        .collect();

    // Build the set of all packages required (directly or transitively) by manual packages
    let mut required_set = AHashSet::new();
    let mut to_visit = manual_packages;

    // Parse dpkg/status once to build a dependency map
    let dep_map = build_dependency_map()?;

    while let Some(pkg_name) = to_visit.pop() {
        if !required_set.insert(pkg_name.clone()) {
            continue; // Already visited
        }

        // Add all dependencies of this package to visit queue
        if let Some(deps) = dep_map.get(&pkg_name) {
            for dep in deps {
                if !required_set.contains(dep) {
                    to_visit.push(dep.clone());
                }
            }
        }
    }

    // Orphans are auto-installed packages that are NOT required by any manual package
    let mut orphans: Vec<String> = auto_installed
        .into_iter()
        .filter(|pkg| !required_set.contains(pkg))
        .collect();
    orphans.sort();

    Ok(orphans)
}

/// Build a dependency map from all installed packages
/// Returns `HashMap<package_selector, Vec<dependency_selectors>>`
#[cfg(any(test, not(feature = "debian")))]
pub(super) fn build_dependency_map() -> Result<HashMap<String, Vec<String>>> {
    let status_path = Path::new("/var/lib/dpkg/status");
    if !status_path.exists() {
        anyhow::bail!("dpkg status file not found: {}", status_path.display());
    }

    let content = read_dpkg_status(status_path)?;
    Ok(dependency_map_from_status(&content))
}

#[cfg(any(test, not(feature = "debian")))]
pub(super) fn dependency_map_from_status(content: &str) -> HashMap<String, Vec<String>> {
    let mut dep_map = HashMap::new();
    let mut providers: HashMap<String, Vec<String>> = HashMap::new();
    let host_arch = debian_arch();
    for paragraph in status_paragraphs(content).filter(|p| status_paragraph_is_installed(p)) {
        let Some(name) = control_field(paragraph, "Package").filter(|s| !s.is_empty()) else {
            continue;
        };
        let arch = control_field(paragraph, "Architecture").unwrap_or("");
        let selector = super::DpkgPackageEntry::selector(name.to_owned(), arch);
        for provided in status_dependency_names(paragraph, &["Provides"]) {
            let provided_selector = super::DpkgPackageEntry::selector(provided.clone(), arch);
            providers
                .entry(provided_selector)
                .or_default()
                .push(selector.clone());
            if arch != host_arch && arch != "all" && !arch.is_empty() {
                providers
                    .entry(provided)
                    .or_default()
                    .push(selector.clone());
            }
        }
        let raw_deps =
            status_dependency_selectors(paragraph, &["Depends", "Pre-Depends", "Recommends"]);
        if !raw_deps.is_empty() {
            let mut deps = Vec::with_capacity(raw_deps.len());
            for dep in raw_deps {
                if let Some((dep_name, dep_arch)) = dep.split_once(':') {
                    if dep_arch == "any" || dep_arch == "native" || dep_arch == host_arch {
                        deps.push(dep_name.to_owned());
                    } else {
                        deps.push(dep);
                    }
                } else if !arch.is_empty() && arch != host_arch && arch != "all" {
                    // A foreign-architecture package can be satisfied by its same-arch
                    // library or an Architecture: all package (registered under bare name).
                    deps.push(format!("{dep}:{arch}"));
                    deps.push(dep);
                } else {
                    deps.push(dep);
                }
            }
            dep_map.insert(selector, deps);
        }
    }
    for deps in dep_map.values_mut() {
        // Providers can appear after their consumers in the status file.
        for index in 0..deps.len() {
            if let Some(concrete) = providers.get(&deps[index]) {
                deps.extend_from_slice(concrete);
            }
        }
    }
    dep_map
}
