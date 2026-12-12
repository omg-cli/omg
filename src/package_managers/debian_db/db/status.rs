//! Installed dpkg records, security inventory and dependency queries.

#[cfg(any(test, not(feature = "debian")))]
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use ahash::AHashSet;
use anyhow::{Context, Result};

use super::native::{
    control_field, read_native_text, required_control_field, status_paragraphs,
    validate_deb822_fields,
};
use super::{
    DPKG_STATUS_CACHE, DpkgFileIdentity, DpkgStatusCache, debian_arch,
    installed_cache_matches_sources, installed_names, is_access_expired, unix_now_secs,
    with_stable_dpkg_status,
};

pub(super) fn read_dpkg_status(path: &Path) -> Result<String> {
    with_stable_dpkg_status(path, || read_native_text(path))
}

pub(crate) fn validate_native_status(path: &Path) -> Result<()> {
    let contents = read_dpkg_status(path)?;
    anyhow::ensure!(!contents.trim().is_empty(), "dpkg status database is empty");
    parse_security_inventory(&contents)?;
    Ok(())
}

/// One installed-package entry parsed from `/var/lib/dpkg/status`.
///
/// Distinct from [`crate::package_managers::types::LocalPackage`], which is
/// the normalized cross-backend view (parsed `Version`, install size).
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct DpkgPackageEntry {
    pub name: String,
    pub version: String,
    pub description: String,
    pub architecture: String,
    pub is_explicit: bool,
}

/// Parse a dpkg status paragraph into `DpkgPackageEntry` fields
#[inline]
pub(super) fn parse_status_paragraph(paragraph: &str) -> Option<(String, String, String, String)> {
    validate_deb822_fields(paragraph).ok()?;
    let mut name = required_control_field(paragraph, "Package")
        .ok()?
        .to_owned();
    let mut version = control_field(paragraph, "Version").unwrap_or("").to_owned();
    let mut description = String::new();
    let mut arch = control_field(paragraph, "Architecture")
        .unwrap_or("")
        .to_owned();
    let mut current_field = None;

    for line in paragraph.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            if current_field == Some("Description") && !description.is_empty() {
                let value = line.trim_start();
                description.push('\n');
                if value != "." {
                    description.push_str(value);
                }
            }
            continue;
        }
        let Some(colon_pos) = memchr::memchr(b':', line.as_bytes()) else {
            current_field = None;
            continue;
        };
        let key = &line[..colon_pos];
        let value = line[colon_pos + 1..].trim_start();
        current_field = Some(key);

        match key.as_bytes() {
            b"Package" => name = value.to_string(),
            b"Version" => version = value.to_string(),
            b"Description" => description = value.to_string(),
            b"Architecture" => arch = value.to_string(),
            _ => {}
        }
    }

    if name.is_empty() {
        None
    } else {
        Some((name, version, description, arch))
    }
}

/// Security exports read every installed stanza without a name-only cache or
/// silently dropping incomplete identities.
pub fn security_inventory() -> Result<Vec<crate::package_managers::types::SecurityPackage>> {
    parse_security_inventory(&read_dpkg_status(Path::new("/var/lib/dpkg/status"))?)
}

pub(super) fn parse_security_inventory(
    contents: &str,
) -> Result<Vec<crate::package_managers::types::SecurityPackage>> {
    let mut packages = Vec::new();
    let mut identities = std::collections::BTreeSet::new();
    for paragraph in status_paragraphs(contents) {
        if paragraph.trim().is_empty() {
            continue;
        }
        validate_deb822_fields(paragraph)?;
        required_control_field(paragraph, "Package")?;
        for field in ["Version", "Architecture"] {
            if let Some(value) = control_field(paragraph, field) {
                anyhow::ensure!(
                    !value.is_empty() && !value.bytes().any(|byte| byte.is_ascii_whitespace()),
                    "Invalid dpkg {field} value"
                );
            }
        }
        if control_field(paragraph, "Multi-Arch") == Some("same") {
            anyhow::ensure!(
                control_field(paragraph, "Architecture")
                    .is_some_and(|value| !value.is_empty() && value != "all"),
                "Multi-Arch: same requires a concrete architecture"
            );
        }
        let status = required_control_field(paragraph, "Status")?;
        let fields: Vec<_> = status.split_whitespace().collect();
        anyhow::ensure!(
            fields.len() == 3
                && matches!(
                    fields[0],
                    "install" | "hold" | "deinstall" | "purge" | "unknown"
                )
                && fields[1] == "ok",
            "Invalid or broken dpkg package status: {status}"
        );
        if fields[2] == "not-installed" {
            continue;
        }
        required_control_field(paragraph, "Version")?;
        if fields[2] == "config-files" {
            continue;
        }
        anyhow::ensure!(
            fields[2] == "installed",
            "Incomplete dpkg package state: {status}"
        );
        required_control_field(paragraph, "Architecture")?;
        for field in ["Package", "Version", "Architecture"] {
            let count = paragraph
                .lines()
                .filter_map(|line| line.split_once(':'))
                .filter(|(key, _)| key.eq_ignore_ascii_case(field))
                .count();
            anyhow::ensure!(
                count == 1,
                "Installed dpkg entry must contain exactly one {field} field"
            );
        }
        let (name, version, description, architecture) = parse_status_paragraph(paragraph)
            .context("Installed dpkg entry lacks a package name")?;
        anyhow::ensure!(
            !version.is_empty() && !architecture.is_empty(),
            "Installed dpkg entry '{name}' lacks version or architecture"
        );
        anyhow::ensure!(
            identities.insert((name.clone(), architecture.clone())),
            "Duplicate installed dpkg identity: {name}:{architecture}"
        );
        let mut source_fields = paragraph.lines().filter_map(|line| {
            line.split_once(':')
                .filter(|(key, _)| key.eq_ignore_ascii_case("Source"))
                .map(|(_, value)| value.trim())
        });
        let advisory_source = if let Some(source) = source_fields.next() {
            anyhow::ensure!(
                source_fields.next().is_none(),
                "Installed dpkg entry '{name}' has duplicate Source fields"
            );
            let (source_name, source_version) =
                if let Some((source_name, suffix)) = source.split_once(" (") {
                    let source_version = suffix
                        .strip_suffix(')')
                        .context("Invalid dpkg Source version")?;
                    (source_name, source_version)
                } else {
                    (source, version.as_str())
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
                        .any(|byte| byte.is_ascii_whitespace() || byte == b')'),
                "Invalid dpkg Source identity for '{name}'"
            );
            (source_name != name || source_version != version)
                .then(|| (source_name.to_owned(), source_version.to_owned()))
        } else {
            None
        };
        packages.push(crate::package_managers::types::SecurityPackage {
            origin: crate::package_managers::types::SecurityOrigin::DistributionPackage,
            name,
            version,
            advisory_source,
            description,
            architecture: Some(architecture),
            licenses: Vec::new(),
        });
    }
    Ok(packages)
}

pub fn list_installed_fast() -> Result<Vec<DpkgPackageEntry>> {
    if crate::core::paths::test_mode() {
        return Ok(vec![DpkgPackageEntry {
            name: "apt".to_string(),
            version: "2.6.1".to_string(),
            description: "Debian package manager".to_string(),
            architecture: "amd64".to_string(),
            is_explicit: true,
        }]);
    }

    list_installed_from_paths(
        Path::new("/var/lib/dpkg/status"),
        Path::new("/var/lib/apt/extended_states"),
    )
}

pub(super) fn list_installed_from_paths(
    status_path: &Path,
    extended_states_path: &Path,
) -> Result<Vec<DpkgPackageEntry>> {
    if !status_path.exists() {
        anyhow::bail!("dpkg status file not found: {}", status_path.display());
    }

    let status_identity = DpkgFileIdentity::read_status(status_path)?;
    let extended_states_identity = DpkgFileIdentity::read(extended_states_path)?;
    let status_mtime = status_identity.modified;
    let extended_states_mtime = extended_states_identity.map(|file| file.modified);

    // Hits take only the read lock and never extend the snapshot's lifetime.
    {
        let cache = crate::core::sync::read_cache(&DPKG_STATUS_CACHE);
        if installed_cache_matches_sources(&cache, status_identity, extended_states_identity) {
            return Ok(cache.packages.clone());
        }
    }

    // Cache miss - parse from disk
    let status_content = read_native_text(status_path)?;

    // Fast parse of extended_states using memchr for line iteration
    let auto_installed = read_auto_installed_names(extended_states_path)?;

    // Pre-allocate for estimated package count
    let mut packages = Vec::with_capacity(status_content.len() / 300);
    let mut installed_set = AHashSet::new();

    for package in parse_security_inventory(&status_content)? {
        let architecture = package
            .architecture
            .context("Validated dpkg entry lacks architecture")?;
        let is_explicit = !(auto_installed.contains(&format!("{}:{architecture}", package.name))
            || auto_installed.contains(&package.name)
            || (architecture == "all"
                && auto_installed.contains(&format!("{}:{}", package.name, debian_arch()))));
        installed_set.insert(package.name.clone());
        packages.push(DpkgPackageEntry {
            name: package.name,
            version: package.version,
            description: package.description,
            architecture,
            is_explicit,
        });
    }

    // Update cache
    anyhow::ensure!(
        DpkgFileIdentity::read_status(status_path)? == status_identity
            && DpkgFileIdentity::read(extended_states_path)? == extended_states_identity,
        "dpkg status or APT extended_states changed while reading the installed inventory"
    );
    {
        let mut cache = crate::core::sync::write_cache(&DPKG_STATUS_CACHE);
        // Clear stale entries when the TTL safety net has lapsed so the
        // unbounded-growth protection still applies on refresh paths.
        if is_access_expired(cache.last_accessed.load(Ordering::Relaxed)) {
            *cache = DpkgStatusCache::default();
        }
        cache.packages.clone_from(&packages);
        cache.installed_set = Arc::new(installed_set);
        cache.status_mtime = status_mtime;
        cache.extended_states_mtime = extended_states_mtime;
        cache.status_identity = Some(status_identity);
        cache.extended_states_identity = extended_states_identity;
        cache.loaded_at = Some(std::time::Instant::now());
        cache
            .last_accessed
            .store(unix_now_secs(), Ordering::Relaxed);
    }

    Ok(packages)
}

/// Get info about an installed package from dpkg/status
#[inline]
pub fn get_installed_info_fast(name: &str) -> Result<Option<DpkgPackageEntry>> {
    if crate::core::paths::test_mode() {
        return Ok(Some(DpkgPackageEntry {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            description: "Mock package".to_string(),
            architecture: "amd64".to_string(),
            is_explicit: true,
        }));
    }

    // Ensure cache is populated
    list_installed_fast()?;

    let cache = crate::core::sync::read_cache(&DPKG_STATUS_CACHE);
    Ok(cache.packages.iter().find(|p| p.name == name).cloned())
}

#[inline]
pub fn is_installed_fast(name: &str) -> Result<bool> {
    if crate::core::paths::test_mode() {
        return Ok(matches!(name, "apt" | "git"));
    }

    // `installed_names` validates dpkg/status and extended_states mtimes plus
    // the cache TTL before answering. A hot lookup must not outlive a package
    // transaction performed by another process.
    installed_names()
        .map(|installed| installed.contains(name))
        .with_context(|| format!("failed to determine whether '{name}' is installed"))
}

pub fn list_explicit_fast() -> Result<Vec<String>> {
    if crate::core::paths::test_mode() {
        return Ok(vec!["apt".to_string(), "git".to_string()]);
    }
    let installed = list_installed_fast()?;
    Ok(installed
        .into_iter()
        .filter(|p| p.is_explicit)
        .map(|p| p.name)
        .collect())
}

/// Fast installed/explicit counts from the dpkg-status cache.
///
/// The orphan and update counts are **always `0`**: computing them requires
/// the full index and a reverse-dependency walk. Callers that must not
/// present zeros as real values should route through
/// [`crate::package_managers::debian_db::resolve_status_counts`] with an
/// accurate fallback (see `apt.rs::get_system_status`).
pub fn get_counts_fast() -> Result<(usize, usize, usize, usize)> {
    let installed = list_installed_fast()?;

    let total = installed.len();

    let explicit = installed.iter().filter(|p| p.is_explicit).count();

    Ok((total, explicit, 0, 0))
}

pub(super) fn status_paragraph_is_installed(paragraph: &str) -> bool {
    let Some(status) = paragraph
        .lines()
        .find_map(|line| line.strip_prefix("Status:"))
    else {
        return false;
    };
    let mut fields = status.split_whitespace();
    fields.next().is_some()
        && fields.next() == Some("ok")
        && fields.next() == Some("installed")
        && fields.next().is_none()
}

pub(crate) fn installed_version_for_arch<'a>(
    installed_map: &'a std::collections::HashMap<String, &'a str>,
    package_name: &str,
    available_arch: &str,
    host_arch: &str,
) -> Option<&'a str> {
    if available_arch != host_arch && available_arch != "all" {
        return None;
    }

    let exact_key = format!("{package_name}:{available_arch}");
    installed_map.get(&exact_key).copied().or_else(|| {
        (available_arch == "all")
            .then(|| installed_map.get(&format!("{package_name}:{host_arch}")))
            .flatten()
            .copied()
    })
}

pub(super) fn dependencies_from_status(
    content: &str,
    package_name: &str,
) -> (Vec<String>, Vec<String>) {
    let mut dependencies = Vec::new();
    let mut reverse_deps = Vec::new();

    for paragraph in status_paragraphs(content) {
        if !status_paragraph_is_installed(paragraph) {
            continue;
        }

        let mut current_pkg = String::new();
        let current_deps = status_dependency_names(paragraph, &["Depends", "Pre-Depends"]);

        for line in paragraph.lines() {
            if let Some(pkg) = line.strip_prefix("Package: ") {
                current_pkg = pkg.trim().to_string();
            }
        }

        if current_pkg == package_name {
            dependencies = current_deps;
        } else if !current_pkg.is_empty() && current_deps.iter().any(|dep| dep == package_name) {
            reverse_deps.push(current_pkg);
        }
    }

    (dependencies, reverse_deps)
}

/// Unfold selected dependency fields before parsing names so line breaks within
/// alternatives or version constraints cannot create spurious package names.
pub(super) fn status_dependency_names(paragraph: &str, fields: &[&str]) -> Vec<String> {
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
            append_dependency_names(&value, &mut dependencies);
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
        append_dependency_names(&value, &mut dependencies);
    }
    dependencies
}

/// Extract dependency package names from a `Depends:`/`Pre-Depends:` value,
/// stripping version constraints and multi-arch qualifiers. Retaining every
/// alternative makes pure orphan reachability conservative without a solver.
fn append_dependency_names(value: &str, out: &mut Vec<String>) {
    for dep in value.split(',') {
        for alternative in dep.split('|') {
            if let Some(dep_name) = alternative.split_whitespace().next() {
                let dep_name = dep_name.split(':').next().unwrap_or(dep_name);
                if !dep_name.is_empty() {
                    out.push(dep_name.to_string());
                }
            }
        }
    }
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
            let name = paragraph
                .lines()
                .find_map(|line| line.strip_prefix("Package: "))?
                .trim();
            (name == package_name).then(|| {
                paragraph
                    .lines()
                    .find_map(|line| line.strip_prefix("Version: "))
                    .map(str::trim)
                    .map(str::to_string)
            })?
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
        let field = |name: &str| {
            paragraph.lines().find_map(|line| {
                line.split_once(':')
                    .filter(|(key, _)| *key == name)
                    .map(|(_, value)| value.trim())
            })
        };
        if let Some(name) = field("Package").filter(|name| !name.is_empty())
            && field("Auto-Installed") == Some("1")
        {
            auto_installed.insert(
                field("Architecture")
                    .filter(|arch| !arch.is_empty())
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
    let installed = list_installed_fast()?;

    // Split into auto-installed and manually-installed
    let auto_installed: AHashSet<String> = installed
        .iter()
        .filter(|p| !p.is_explicit)
        .map(|p| p.name.clone())
        .collect();

    let manual_packages: Vec<String> = installed
        .iter()
        .filter(|p| p.is_explicit)
        .map(|p| p.name.clone())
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
    let orphans: Vec<String> = auto_installed
        .into_iter()
        .filter(|pkg| !required_set.contains(pkg))
        .collect();

    Ok(orphans)
}

/// Build a dependency map from all installed packages
/// Returns `HashMap<package_name, Vec<dependency_names>>`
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
    for paragraph in
        status_paragraphs(content).filter(|paragraph| status_paragraph_is_installed(paragraph))
    {
        let Some(name) = paragraph
            .lines()
            .find_map(|line| line.strip_prefix("Package: "))
            .map(str::trim)
        else {
            continue;
        };
        for line in paragraph
            .lines()
            .filter_map(|line| line.strip_prefix("Provides: "))
        {
            let mut names = Vec::new();
            append_dependency_names(line, &mut names);
            for provided in names {
                providers.entry(provided).or_default().push(name.to_owned());
            }
        }
    }

    for paragraph in status_paragraphs(content) {
        let mut current_pkg = String::new();
        let mut current_deps =
            status_dependency_names(paragraph, &["Depends", "Pre-Depends", "Recommends"]);
        for line in paragraph.lines() {
            if let Some(pkg) = line.strip_prefix("Package: ") {
                current_pkg = pkg.trim().to_string();
            }
        }

        if status_paragraph_is_installed(paragraph)
            && !current_pkg.is_empty()
            && !current_deps.is_empty()
        {
            let concrete: Vec<_> = current_deps
                .iter()
                .filter_map(|name| providers.get(name))
                .flatten()
                .cloned()
                .collect();
            current_deps.extend(concrete);
            dep_map.insert(current_pkg, current_deps);
        }
    }

    dep_map
}
