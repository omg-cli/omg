//! Pure Rust Dependency Resolver for Debian/Ubuntu
//!
//! Resolves package dependencies with:
//! - Debian version comparison (epoch:upstream-revision)
//! - Alternative dependency handling (`pkg1 | pkg2`)
//! - Topological ordering for the installation sequence
//!
//! Known limitations (fail explicitly rather than pretending):
//!
//! - `Provides:` virtual packages are NOT resolved;
//! - `Conflicts:`/`Breaks:` are NOT checked.
//!
//! Both require parsing fields the repository index does not currently
//! carry; see the `debian-pure` install flow for the resulting contract.

#![cfg(any(feature = "debian", feature = "debian-pure"))]

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result};

use super::db::get_detailed_arch_candidates;
use super::{DebianPackage, DpkgPackageEntry, debian_arch, list_installed_fast};

/// A dependency specification parsed from the Depends: field
#[derive(Debug, Clone, PartialEq, Eq)]
struct Dependency {
    /// Package name
    name: String,
    /// Version constraint (optional)
    version_constraint: Option<VersionConstraint>,
    /// Alternative dependencies (for "pkg1 | pkg2" syntax)
    alternatives: Vec<Dependency>,
}

/// Version constraint types
#[derive(Debug, Clone, PartialEq, Eq)]
struct VersionConstraint {
    /// Comparison operator
    op: VersionOp,
    /// Version string
    version: String,
}

/// Version comparison operators
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VersionOp {
    /// Exactly equal (=)
    Eq,
    /// Greater than or equal (>=)
    Ge,
    /// Greater than (>>)
    Gt,
    /// Less than or equal (<=)
    Le,
    /// Less than (<<)
    Lt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DependencyTarget {
    Installed,
    Available(String),
}

/// Result of dependency resolution
#[derive(Debug)]
pub struct ResolutionResult {
    /// Packages to install in order (dependencies first)
    pub to_install: Vec<String>,
    /// Packages that need upgrading
    pub to_upgrade: Vec<(String, String, String)>, // (name, old_version, new_version)
    /// Packages that would be removed due to conflicts
    pub to_remove: Vec<String>,
    /// Total download size in bytes
    pub download_size: u64,
    /// Total installed size in bytes
    pub installed_size: u64,
}

/// Dependency resolver
pub struct DependencyResolver {
    /// Available packages keyed by canonical selector (`name` for host/`all`, `name:arch` for foreign)
    available: HashMap<String, DebianPackage>,
    /// Currently installed packages keyed by canonical selector -> version
    installed: HashMap<String, String>,
    /// Bare names in `installed` whose installed architecture is `"all"`
    installed_all: HashSet<String>,
    /// Packages selected for installation
    selected: HashSet<String>,
    /// Resolved dependency graph
    dep_graph: HashMap<String, HashSet<String>>,
}

impl DependencyResolver {
    /// Create a new resolver with current system state
    pub fn new() -> Result<Self> {
        let packages = get_detailed_arch_candidates()?;
        let installed_list = list_installed_fast()?;
        Ok(Self::from_state(packages, installed_list))
    }

    /// Create a resolver from explicit available and installed package snapshots
    #[must_use]
    pub fn from_state(
        packages: Vec<DebianPackage>,
        installed_list: Vec<super::db::DpkgPackageEntry>,
    ) -> Self {
        let mut available: HashMap<String, DebianPackage> = HashMap::with_capacity(packages.len());
        let host_arch = debian_arch();
        for pkg in packages {
            let selector = DpkgPackageEntry::selector(pkg.name.clone(), &pkg.architecture);
            let replace = match available.get(&selector) {
                None => true,
                Some(existing) => {
                    (pkg.architecture == host_arch && existing.architecture != host_arch)
                        || (pkg.architecture == existing.architecture
                            && compare_versions(&pkg.version, &existing.version).is_gt())
                }
            };
            if replace {
                available.insert(selector, pkg);
            }
        }
        let (installed, installed_all) = installed_versions_for_resolver(installed_list);
        Self {
            available,
            installed,
            installed_all,
            selected: HashSet::new(),
            dep_graph: HashMap::new(),
        }
    }

    /// Add a package to resolve (`name`, `name:host_arch`, `name:native`, or `name:foreign_arch`)
    pub fn add_package(&mut self, name: &str) -> Result<()> {
        let selector = normalize_selector(name);
        if !self.available.contains_key(&selector) {
            // Try to find similar package names for helpful suggestions
            let similar: Vec<_> = self
                .available
                .keys()
                .filter(|k| {
                    // Simple similarity check: starts with same prefix or contains substring
                    k.starts_with(similarity_prefix(&selector))
                        || k.contains(&selector)
                        || selector.contains(k.as_str())
                })
                .take(5)
                .map(String::as_str)
                .collect();

            let error_message = if similar.is_empty() {
                format!(
                    "Package '{name}' not found in repositories.\n\
                    💡 Make sure you have:\n\
                    - Run 'omg sync' to refresh package database\n\
                    - Enabled the correct repositories\n\
                    - Spelled the package name correctly\n\
                    Try: omg search {name} to find available packages"
                )
            } else {
                format!(
                    "Package '{name}' not found in repositories.\n\
                    💡 Did you mean one of these?\n  - {}\n\
                    Try: omg search {name} to find more options",
                    similar.join("\n  - ")
                )
            };
            anyhow::bail!(error_message);
        }
        self.selected.insert(selector);
        Ok(())
    }

    /// Resolve all selected packages and their dependencies
    /// Uses parallel resolution for multiple independent packages
    pub fn resolve(&mut self) -> Result<ResolutionResult> {
        use rayon::prelude::*;
        use rustc_hash::{FxHashMap, FxHashSet};

        let mut to_install = Vec::new();
        let mut to_upgrade = Vec::new();
        let mut download_size = 0u64;
        let mut installed_size = 0u64;
        let mut parsed_deps: FxHashMap<String, Vec<Dependency>> = FxHashMap::default();

        // Process each selected package
        let selected: Vec<_> = self.selected.iter().cloned().collect();

        // For multiple independent packages, resolve initial dependencies in parallel
        if selected.len() > 1 {
            tracing::debug!("Resolving {} packages in parallel", selected.len());

            // First pass: resolve each selected package independently in parallel
            let parallel_results: Vec<_> = selected
                .par_iter()
                .map(|pkg_name| {
                    let mut local_visited = FxHashSet::default();
                    let mut local_to_install = Vec::new();
                    let mut local_parsed_deps = FxHashMap::default();

                    self.resolve_package(
                        pkg_name,
                        &mut local_visited,
                        &mut local_to_install,
                        &mut local_parsed_deps,
                    )?;
                    Ok::<_, anyhow::Error>((local_to_install, local_parsed_deps))
                })
                .collect();

            // Merge results (deduplicate packages).
            let mut seen = FxHashSet::default();
            for result in parallel_results {
                let (local_to_install, local_parsed_deps) = result?;
                for pkg in local_to_install {
                    if seen.insert(pkg.clone()) {
                        to_install.push(pkg);
                    }
                }
                for (name, deps) in local_parsed_deps {
                    parsed_deps.entry(name).or_insert(deps);
                }
            }
        } else {
            // Single package: use sequential resolution (no overhead).
            let mut local_visited = FxHashSet::default();
            for pkg_name in selected {
                self.resolve_package(
                    &pkg_name,
                    &mut local_visited,
                    &mut to_install,
                    &mut parsed_deps,
                )?;
            }
        }

        // The shared read-only resolver cannot mutate `dep_graph`; record
        // edges once after either collection strategy completes.
        self.record_dependency_edges(&to_install, &parsed_deps);

        // Topologically sort the install order
        let sorted = self.topological_sort(&to_install);
        self.validate_projected_dependencies(&sorted, &parsed_deps)?;

        let mut final_install = Vec::with_capacity(sorted.len());
        for name in sorted {
            let pkg = self
                .available
                .get(&name)
                .context("Missing resolved package")?;
            if let Some(installed_ver) = self.installed.get(&name) {
                if !compare_versions(installed_ver, &pkg.version).is_lt() {
                    continue;
                }
                to_upgrade.push((name, installed_ver.clone(), pkg.version.clone()));
            } else {
                final_install.push(name);
            }
            download_size = download_size
                .checked_add(pkg.size)
                .context("Total download size overflow")?;
            installed_size = installed_size
                .checked_add(pkg.installed_size)
                .context("Total installed size overflow")?;
        }

        Ok(ResolutionResult {
            to_install: final_install,
            to_upgrade,
            to_remove: Vec::new(),
            download_size,
            installed_size,
        })
    }

    /// Resolve a package closure with an explicit post-order stack so a
    /// repository-controlled dependency chain cannot overflow the call stack.
    fn resolve_package(
        &self,
        name: &str,
        visited: &mut rustc_hash::FxHashSet<String>,
        to_install: &mut Vec<String>,
        parsed_deps: &mut rustc_hash::FxHashMap<String, Vec<Dependency>>,
    ) -> Result<()> {
        let mut stack = vec![(name.to_string(), false)];
        while let Some((package_name, expanded)) = stack.pop() {
            if expanded {
                to_install.push(package_name);
                continue;
            }
            if !visited.insert(package_name.clone()) {
                continue;
            }

            let package = self
                .available
                .get(&package_name)
                .with_context(|| format!("Package '{package_name}' not found in repository"))?;
            if self.is_downgrade(package) {
                continue;
            }
            tracing::debug!(
                package = package_name,
                version = package.version,
                "Resolving package"
            );
            stack.push((package_name.clone(), true));

            if !parsed_deps.contains_key(&package_name) {
                let deps = package
                    .depends
                    .iter()
                    .map(|raw| {
                        parse_dependency(raw).with_context(|| {
                            format!("Invalid dependency '{raw}' for package '{package_name}'")
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                parsed_deps.insert(package_name.clone(), deps);
            }

            let deps = &parsed_deps[&package_name];
            for (raw, dependency) in package.depends.iter().zip(deps.iter()).rev() {
                match self.resolve_dependency_target(dependency, &package.architecture) {
                    Ok(Some(name)) => stack.push((name, false)),
                    Ok(None) => {}
                    Err(error) => {
                        tracing::error!(
                            dependency = raw,
                            package = package_name,
                            %error,
                            "Failed to resolve dependency"
                        );
                        return Err(error).with_context(|| {
                            format!(
                                "Cannot satisfy dependency '{raw}' for package '{package_name}'"
                            )
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Populate dependency edges for a fully resolved package closure.
    fn record_dependency_edges(
        &mut self,
        packages: &[String],
        parsed_deps: &rustc_hash::FxHashMap<String, Vec<Dependency>>,
    ) {
        for name in packages {
            if self.dep_graph.contains_key(name) {
                continue;
            }
            if let Some(pkg) = self.available.get(name) {
                let mut dependencies = HashSet::new();
                if let Some(parsed) = parsed_deps.get(name) {
                    for dependency in parsed {
                        if let Some(DependencyTarget::Available(dep_name)) =
                            self.dependency_target(dependency, &pkg.architecture)
                        {
                            dependencies.insert(dep_name);
                        }
                    }
                }
                self.dep_graph.insert(name.clone(), dependencies);
            }
        }
    }

    /// Resolve one dependency to the available package that should be added
    /// to the work stack. `None` means the installed state already satisfies it.
    fn resolve_dependency_target(
        &self,
        dep: &Dependency,
        parent_arch: &str,
    ) -> Result<Option<String>> {
        match self.dependency_target(dep, parent_arch) {
            Some(DependencyTarget::Installed) => return Ok(None),
            Some(DependencyTarget::Available(name)) => return Ok(Some(name)),
            None => {}
        }

        // Build helpful error message
        use std::fmt::Write;
        let mut error_msg = format!("Cannot satisfy dependency: {}", dep.name);
        if !dep.alternatives.is_empty() {
            let alt_names: Vec<_> = dep.alternatives.iter().map(|a| a.name.as_str()).collect();
            let _ = write!(
                &mut error_msg,
                "\n  Tried alternatives: {}",
                alt_names.join(", ")
            );
        }
        if let Some(constraint) = &dep.version_constraint {
            let _ = write!(
                &mut error_msg,
                " (version: {:?} {})",
                constraint.op, constraint.version
            );
        }
        error_msg.push_str(
            "\n💡 This dependency is not available in any enabled repository.\n\
            Try:\n\
            - omg sync (refresh package database)\n\
            - Check that required repositories are enabled\n\
            - Install the dependency manually first",
        );

        anyhow::bail!(error_msg)
    }

    fn is_downgrade(&self, package: &DebianPackage) -> bool {
        let selector = DpkgPackageEntry::selector(package.name.clone(), &package.architecture);
        self.installed
            .get(&selector)
            .is_some_and(|version| compare_versions(version, &package.version).is_gt())
    }

    /// Candidate selectors that may satisfy `candidate` when required by a
    /// package of `parent_arch`: explicit selectors stay exact; unqualified
    /// dependencies of a foreign-architecture package match same-arch or `all`.
    fn candidate_selectors(candidate_name: &str, parent_arch: &str) -> (String, Option<String>) {
        if !candidate_name.contains(':')
            && !parent_arch.is_empty()
            && parent_arch != debian_arch()
            && parent_arch != "all"
        {
            (
                format!("{candidate_name}:{parent_arch}"),
                Some(candidate_name.to_owned()),
            )
        } else {
            (candidate_name.to_owned(), None)
        }
    }

    /// Select the first satisfiable dependency using Debian alternative order.
    fn dependency_target(&self, dep: &Dependency, parent_arch: &str) -> Option<DependencyTarget> {
        std::iter::once(dep)
            .chain(dep.alternatives.iter())
            .find_map(|candidate| {
                let (primary, all_fallback) =
                    Self::candidate_selectors(&candidate.name, parent_arch);
                let constraint_ok = |version: &str| {
                    candidate
                        .version_constraint
                        .as_ref()
                        .is_none_or(|constraint| Self::version_satisfies(version, constraint))
                };
                if self
                    .installed
                    .get(&primary)
                    .is_some_and(|v| constraint_ok(v))
                {
                    return Some(DependencyTarget::Installed);
                }
                if let Some(bare) = &all_fallback
                    && self.installed_all.contains(bare)
                    && self.installed.get(bare).is_some_and(|v| constraint_ok(v))
                {
                    return Some(DependencyTarget::Installed);
                }

                if let Some(package) = self.available.get(&primary)
                    && !self.is_downgrade(package)
                    && constraint_ok(&package.version)
                {
                    return Some(DependencyTarget::Available(primary));
                }
                if let Some(bare) = all_fallback
                    && let Some(package) = self.available.get(&bare)
                    && package.architecture == "all"
                    && !self.is_downgrade(package)
                    && constraint_ok(&package.version)
                {
                    return Some(DependencyTarget::Available(bare));
                }
                None
            })
    }

    /// Re-check every package in the plan against the versions that the plan
    /// will leave installed. This prevents one requested upgrade from
    /// invalidating a dependency that was satisfied by the pre-transaction
    /// installed state during the initial walk.
    fn validate_projected_dependencies(
        &self,
        packages: &[String],
        parsed_deps: &rustc_hash::FxHashMap<String, Vec<Dependency>>,
    ) -> Result<()> {
        let mut projected = self.installed.clone();
        let mut projected_all = self.installed_all.clone();
        for name in packages {
            if let Some(package) = self.available.get(name) {
                projected.insert(name.clone(), package.version.clone());
                if package.architecture == "all" {
                    projected_all.insert(name.clone());
                } else {
                    projected_all.remove(name);
                }
            }
        }

        for name in packages {
            let Some(package) = self.available.get(name) else {
                continue;
            };
            let Some(parsed) = parsed_deps.get(name) else {
                continue;
            };
            for (raw, dependency) in package.depends.iter().zip(parsed.iter()) {
                let satisfied = std::iter::once(dependency)
                    .chain(dependency.alternatives.iter())
                    .any(|candidate| {
                        let (primary, all_fallback) =
                            Self::candidate_selectors(&candidate.name, &package.architecture);
                        let matches = |version: &str| {
                            candidate
                                .version_constraint
                                .as_ref()
                                .is_none_or(|constraint| {
                                    Self::version_satisfies(version, constraint)
                                })
                        };
                        projected.get(&primary).is_some_and(|v| matches(v))
                            || all_fallback.is_some_and(|bare| {
                                projected_all.contains(&bare)
                                    && projected.get(&bare).is_some_and(|v| matches(v))
                            })
                    });
                anyhow::ensure!(
                    satisfied,
                    "Planned version changes leave dependency '{raw}' for package '{name}' unsatisfied"
                );
            }
        }
        Ok(())
    }

    /// Check if a version satisfies a constraint
    fn version_satisfies(version: &str, constraint: &VersionConstraint) -> bool {
        let cmp = compare_versions(version, &constraint.version);
        match constraint.op {
            VersionOp::Eq => cmp == std::cmp::Ordering::Equal,
            VersionOp::Ge => cmp != std::cmp::Ordering::Less,
            VersionOp::Gt => cmp == std::cmp::Ordering::Greater,
            VersionOp::Le => cmp != std::cmp::Ordering::Greater,
            VersionOp::Lt => cmp == std::cmp::Ordering::Less,
        }
    }

    /// Order dependencies before dependents without rejecting legal Debian
    /// dependency cycles. The transaction unpacks every archive before this
    /// order is used for configuration, so a back edge within a cycle can be
    /// broken deterministically, as dpkg does.
    fn topological_sort(&self, packages: &[String]) -> Vec<String> {
        use ahash::{AHashMap, AHashSet};

        const VISITING: u8 = 1;
        const ORDERED: u8 = 2;

        let in_packages: AHashSet<&str> = packages.iter().map(String::as_str).collect();
        let mut states: AHashMap<&str, u8> = AHashMap::with_capacity(packages.len());
        let mut roots: Vec<&str> = in_packages.iter().copied().collect();
        roots.sort_unstable();
        let mut result = Vec::with_capacity(packages.len());

        for root in roots {
            if states.get(root) == Some(&ORDERED) {
                continue;
            }
            let mut stack = vec![(root, false)];
            while let Some((package, expanded)) = stack.pop() {
                if expanded {
                    if states.get(package) == Some(&VISITING) {
                        states.insert(package, ORDERED);
                        result.push(package.to_string());
                    }
                    continue;
                }

                match states.get(package) {
                    Some(&ORDERED) => continue,
                    Some(&VISITING) => {
                        tracing::warn!(
                            package,
                            "Breaking legal Debian dependency cycle during package ordering"
                        );
                        continue;
                    }
                    _ => {}
                }

                states.insert(package, VISITING);
                stack.push((package, true));

                let mut dependencies: Vec<&str> = self
                    .dep_graph
                    .get(package)
                    .into_iter()
                    .flatten()
                    .map(String::as_str)
                    .filter(|dependency| in_packages.contains(dependency))
                    .collect();
                dependencies.sort_unstable();
                dependencies.dedup();
                for dependency in dependencies.into_iter().rev() {
                    stack.push((dependency, false));
                }
            }
        }

        tracing::debug!(
            "Dependency ordering complete: {} packages ordered",
            result.len()
        );
        result
    }
}

/// First up-to-3 characters of `name`, safe on multi-byte UTF-8 input.
#[must_use]
fn similarity_prefix(name: &str) -> &str {
    let end = name
        .char_indices()
        .nth(3)
        .map_or(name.len(), |(idx, _)| idx);
    &name[..end]
}

/// Parse a dependency string like "libc6 (>= 2.38)"
fn parse_dependency(s: &str) -> Result<Dependency> {
    let mut parts = s.trim().split('|').map(str::trim);
    let mut dependency = parse_single_dep(parts.next().unwrap_or_default())?;
    dependency.alternatives = parts.map(parse_single_dep).collect::<Result<Vec<_>>>()?;
    Ok(dependency)
}

fn normalize_selector(raw: &str) -> String {
    if let Some((name, arch)) = raw.split_once(':')
        && (arch == debian_arch() || arch == "native")
    {
        return name.to_owned();
    }
    raw.to_owned()
}

/// Preserve host, architecture-independent, and foreign-architecture installed
/// versions under canonical selectors (`name` for host/`all`, `name:arch` for
/// foreign). Native entries win over `"all"`, and foreign entries never shadow
/// either.
fn installed_versions_for_resolver(
    installed: impl IntoIterator<Item = DpkgPackageEntry>,
) -> (HashMap<String, String>, HashSet<String>) {
    let mut versions = HashMap::new();
    let mut installed_all = HashSet::new();
    let host_arch = debian_arch();
    for package in installed {
        if package.architecture == host_arch {
            installed_all.remove(&package.name);
            versions.insert(package.name, package.version);
        } else if package.architecture == "all" {
            if let std::collections::hash_map::Entry::Vacant(entry) = versions.entry(package.name) {
                installed_all.insert(entry.key().clone());
                entry.insert(package.version);
            }
        } else if !package.architecture.is_empty() {
            versions.insert(
                format!("{}:{}", package.name, package.architecture),
                package.version,
            );
        } else {
            tracing::warn!(
                package = %package.name,
                "Skipping installed Debian record with missing Architecture"
            );
        }
    }
    (versions, installed_all)
}

/// Parse and validate a dependency package name, preserving concrete foreign
/// architecture qualifiers (`name:arch`). `:any` still fails closed because it
/// requires `Multi-Arch: allowed` metadata not carried in the pure index.
fn parse_dependency_name(raw_name: &str) -> Result<String> {
    let raw_name = raw_name.trim();
    let (name, qualifier) = raw_name
        .split_once(':')
        .map_or((raw_name, None), |(name, qualifier)| {
            (name, Some(qualifier))
        });
    anyhow::ensure!(
        name.as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            && name.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'+' | b'-' | b'.')
            }),
        "invalid dependency package name '{name}'"
    );
    if let Some(qualifier) = qualifier {
        anyhow::ensure!(
            qualifier != "any",
            "dependency architecture qualifier ':any' is not supported by the pure Debian resolver"
        );
        if qualifier == "native" || qualifier == debian_arch() {
            return Ok(name.to_string());
        }
        anyhow::ensure!(
            !qualifier.is_empty()
                && qualifier.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                }),
            "dependency architecture qualifier ':{qualifier}' is not supported by the pure Debian resolver"
        );
        return Ok(format!("{name}:{qualifier}"));
    }
    Ok(name.to_string())
}

#[inline]
fn parse_single_dep(s: &str) -> Result<Dependency> {
    if let Some(paren_start) = memchr::memchr(b'(', s.as_bytes()) {
        let raw_name = s[..paren_start].trim();
        let name = parse_dependency_name(raw_name)?;
        let constraint_start = paren_start + 1;
        let remainder = &s[constraint_start..];
        let relative_end = memchr::memchr(b')', remainder.as_bytes())
            .context("dependency version constraint is missing a closing parenthesis")?;
        anyhow::ensure!(
            remainder[relative_end + 1..].trim().is_empty(),
            "unexpected text after dependency version constraint"
        );
        let constraint_str = &remainder[..relative_end];
        let constraint = parse_version_constraint(constraint_str)?;
        return Ok(Dependency {
            name,
            version_constraint: Some(constraint),
            alternatives: Vec::new(),
        });
    }

    anyhow::ensure!(
        !s.contains(')'),
        "dependency contains a closing parenthesis without an opening parenthesis"
    );
    let name = parse_dependency_name(s)?;
    Ok(Dependency {
        name,
        version_constraint: None,
        alternatives: Vec::new(),
    })
}

/// Parse a version constraint like `">= 2.38"`.
#[inline]
fn parse_version_constraint(s: &str) -> Result<VersionConstraint> {
    let s = s.trim();
    let (op, version) = if let Some(version) = s.strip_prefix(">=") {
        (VersionOp::Ge, version)
    } else if let Some(version) = s.strip_prefix(">>") {
        (VersionOp::Gt, version)
    } else if let Some(version) = s.strip_prefix("<=") {
        (VersionOp::Le, version)
    } else if let Some(version) = s.strip_prefix("<<") {
        (VersionOp::Lt, version)
    } else if let Some(version) = s.strip_prefix('=') {
        (VersionOp::Eq, version)
    } else if let Some(version) = s.strip_prefix('>') {
        // Legacy dpkg syntax: `>` is an alias for `>=`.
        (VersionOp::Ge, version)
    } else if let Some(version) = s.strip_prefix('<') {
        // Legacy dpkg syntax: `<` is an alias for `<=`.
        (VersionOp::Le, version)
    } else {
        anyhow::bail!("unsupported dependency version constraint '{s}'");
    };
    let version = version.trim();
    crate::core::security::validation::validate_version(version)
        .context("invalid dependency version")?;
    Ok(VersionConstraint {
        op,
        version: version.to_string(),
    })
}

/// Compare two Debian version strings
///
/// Format: `[epoch:]upstream_version[-debian_revision]`
///
/// Lenient by design for comparator use: a malformed epoch (non-numeric or
/// overflowing `u32`) compares as epoch `0` rather than failing, matching
/// dpkg's tolerance of foreign version strings.
#[must_use]
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    crate::package_managers::types::compare_deb_versions(a, b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compare_versions_simple() {
        assert_eq!(compare_versions("1.0", "1.0"), std::cmp::Ordering::Equal);
        assert_eq!(compare_versions("1.0", "2.0"), std::cmp::Ordering::Less);
        assert_eq!(compare_versions("2.0", "1.0"), std::cmp::Ordering::Greater);
    }

    #[test]
    fn test_compare_versions_with_epoch() {
        assert_eq!(
            compare_versions("1:1.0", "2.0"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(compare_versions("2.0", "1:1.0"), std::cmp::Ordering::Less);
        assert_eq!(
            compare_versions("1:1.0", "1:1.0"),
            std::cmp::Ordering::Equal
        );
    }

    #[test]
    fn test_compare_versions_with_revision() {
        assert_eq!(compare_versions("1.0-1", "1.0-2"), std::cmp::Ordering::Less);
        assert_eq!(
            compare_versions("1.0-2", "1.0-1"),
            std::cmp::Ordering::Greater
        );
    }

    #[test]
    fn test_compare_versions_tilde() {
        // Tilde versions are considered earlier
        assert_eq!(
            compare_versions("1.0~beta", "1.0"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_versions("1.0", "1.0~beta"),
            std::cmp::Ordering::Greater
        );
    }

    #[test]
    fn test_compare_versions_complex() {
        assert_eq!(
            compare_versions("2:1.0.5-1ubuntu1", "2:1.0.5-1ubuntu2"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_versions("1.2.3-4", "1.2.3-4"),
            std::cmp::Ordering::Equal
        );
    }

    #[test]
    fn malformed_parentheses_do_not_panic() {
        let parsed = std::panic::catch_unwind(|| parse_dependency("a)b (>= 1"));
        assert!(parsed.is_ok(), "malformed repository data must not panic");
        assert!(parsed.unwrap().is_err(), "malformed data must fail closed");
    }

    #[test]
    fn malformed_constraints_fail_closed() {
        assert!(parse_dependency("libc6 (!= 2.38)").is_err());
        assert!(parse_dependency("libc6 (>= )").is_err());
        assert!(parse_dependency(" | libc6").is_err());
        assert!(parse_dependency("libc6 (= 1) unexpected").is_err());
        assert!(parse_dependency("libc6 (>= >= 1)").is_err());
        assert!(parse_dependency("libc6 extra-name").is_err());
    }

    #[test]
    fn legacy_constraint_operators_remain_supported() {
        let less = parse_dependency("libc6 (< 3.0)").unwrap();
        assert_eq!(less.version_constraint.unwrap().op, VersionOp::Le);
        let greater = parse_dependency("libc6 (> 2.0)").unwrap();
        assert_eq!(greater.version_constraint.unwrap().op, VersionOp::Ge);
    }

    #[test]
    fn test_parse_dependency_simple() {
        let dep = parse_dependency("libc6").unwrap();
        assert_eq!(dep.name, "libc6");
        assert!(dep.version_constraint.is_none());
    }

    #[test]
    fn test_parse_dependency_with_version() {
        let dep = parse_dependency("libc6 (>= 2.38)").unwrap();
        assert_eq!(dep.name, "libc6");
        assert!(dep.version_constraint.is_some());
        let vc = dep.version_constraint.unwrap();
        assert_eq!(vc.op, VersionOp::Ge);
        assert_eq!(vc.version, "2.38");
    }

    #[test]
    fn test_parse_dependency_alternatives() {
        let dep = parse_dependency("libssl1.1 | libssl3").unwrap();
        assert_eq!(dep.name, "libssl1.1");
        assert_eq!(dep.alternatives.len(), 1);
        assert_eq!(dep.alternatives[0].name, "libssl3");
    }

    #[test]
    fn unsupported_dependency_architectures_fail_closed() {
        assert!(parse_dependency("libc6:any").is_err());
        assert!(parse_dependency("libc6:").is_err());
        assert!(parse_dependency("libc6:AMD64").is_err());
        let foreign_arch = if super::super::debian_arch() == "i386" {
            "amd64"
        } else {
            "i386"
        };
        let dep = parse_dependency(&format!("libc6:{foreign_arch}")).unwrap();
        assert_eq!(dep.name, format!("libc6:{foreign_arch}"));
    }

    #[test]
    fn test_parse_dependency_with_arch_qualifier() {
        // Test :native (same as build architecture)
        let dep = parse_dependency("build-essential:native").unwrap();
        assert_eq!(dep.name, "build-essential");

        // Test with a host-architecture version constraint.
        let dep =
            parse_dependency(&format!("libc6:{} (>= 2.38)", super::super::debian_arch())).unwrap();
        assert_eq!(dep.name, "libc6");
        assert!(dep.version_constraint.is_some());
    }

    #[test]
    fn foreign_installed_versions_cannot_shadow_native_versions() {
        let host_arch = super::super::debian_arch();
        let foreign_arch = if host_arch == "i386" { "amd64" } else { "i386" };
        let entry = |architecture: &str, version: &str| DpkgPackageEntry {
            name: "libc6".to_string(),
            version: version.to_string(),
            description: String::new(),
            architecture: architecture.to_string(),
            is_explicit: false,
        };

        let (versions, _) = installed_versions_for_resolver([
            entry(host_arch, "2.36"),
            entry(foreign_arch, "2.31"),
        ]);
        assert_eq!(versions.get("libc6").map(String::as_str), Some("2.36"));
        assert_eq!(
            versions
                .get(&format!("libc6:{foreign_arch}"))
                .map(String::as_str),
            Some("2.31")
        );

        let (foreign_only, _) = installed_versions_for_resolver([entry(foreign_arch, "2.31")]);
        assert!(!foreign_only.contains_key("libc6"));
        assert_eq!(
            foreign_only
                .get(&format!("libc6:{foreign_arch}"))
                .map(String::as_str),
            Some("2.31")
        );
    }

    #[test]
    fn resolver_preserves_multiarch_selectors_for_foreign_dependencies_and_upgrades() -> Result<()>
    {
        let host_arch = super::super::debian_arch();
        let foreign_arch = if host_arch == "i386" { "amd64" } else { "i386" };
        let mut lib_native = test_package("libfoo", "2.0-1", &[]);
        lib_native.architecture = host_arch.into();
        let mut lib_foreign = test_package("libfoo", "2.0-1", &[]);
        lib_foreign.architecture = foreign_arch.into();
        let mut common_all = test_package("common-data", "1.0-1", &[]);
        common_all.architecture = "all".into();
        let mut app_foreign = test_package(
            "app",
            "1.0-1",
            &["libfoo (>= 2.0-1)", "common-data (>= 1.0-1)"],
        );
        app_foreign.architecture = foreign_arch.into();

        // Installed native libfoo 2.0-1 must NOT satisfy app:foreign's libfoo dependency;
        // installed foreign libfoo 1.0-1 should upgrade to 2.0-1 as libfoo:foreign.
        let installed = vec![
            DpkgPackageEntry {
                name: "libfoo".into(),
                version: "2.0-1".into(),
                description: String::new(),
                architecture: host_arch.into(),
                is_explicit: true,
            },
            DpkgPackageEntry {
                name: "libfoo".into(),
                version: "1.0-1".into(),
                description: String::new(),
                architecture: foreign_arch.into(),
                is_explicit: false,
            },
        ];

        let mut resolver = DependencyResolver::from_state(
            vec![lib_native, lib_foreign, common_all, app_foreign],
            installed,
        );
        resolver.add_package(&format!("app:{foreign_arch}"))?;
        let plan = resolver.resolve()?;
        assert_eq!(
            plan.to_install,
            vec!["common-data".to_owned(), format!("app:{foreign_arch}")]
        );
        assert_eq!(
            plan.to_upgrade,
            vec![(
                format!("libfoo:{foreign_arch}"),
                "1.0-1".to_owned(),
                "2.0-1".to_owned()
            )]
        );
        Ok(())
    }

    #[test]
    fn test_version_constraint_parsing() {
        let vc = parse_version_constraint(">= 2.38").unwrap();
        assert_eq!(vc.op, VersionOp::Ge);
        assert_eq!(vc.version, "2.38");

        let vc = parse_version_constraint("<< 3.0").unwrap();
        assert_eq!(vc.op, VersionOp::Lt);
        assert_eq!(vc.version, "3.0");
    }
    #[test]
    fn suggestions_handle_multibyte_names_without_panicking() {
        // Regression: byte-slicing at name.len().min(3) panicked on
        // multi-byte UTF-8 input whose 3rd byte split a character.
        let mut resolver = DependencyResolver {
            available: HashMap::new(),
            installed: HashMap::new(),
            installed_all: HashSet::new(),
            selected: HashSet::new(),
            dep_graph: HashMap::new(),
        };
        let error = resolver
            .add_package("éé")
            .expect_err("unknown package must error, not panic");
        assert!(error.to_string().contains("not found"), "{error}");
        assert_eq!(similarity_prefix("éé"), "éé");
        assert_eq!(similarity_prefix("ééabc"), "ééa");
    }

    #[test]
    fn sequential_resolution_orders_dependencies_before_dependents() {
        let mut resolver = DependencyResolver {
            available: HashMap::from([
                ("base".to_string(), test_package("base", "1.0", &[])),
                ("pkg-a".to_string(), test_package("pkg-a", "1.0", &["base"])),
            ]),
            installed: HashMap::new(),
            installed_all: HashSet::new(),
            selected: HashSet::new(),
            dep_graph: HashMap::new(),
        };
        resolver.add_package("pkg-a").expect("known package");

        let resolution = resolver.resolve().expect("resolvable");

        assert_eq!(resolution.to_install, ["base", "pkg-a"]);
    }

    #[test]
    fn resolved_alternative_is_ordered_before_its_dependent() {
        for _ in 0..64 {
            let mut resolver = DependencyResolver {
                available: HashMap::from([
                    (
                        "mail-transport-agent".to_string(),
                        test_package("mail-transport-agent", "1.0", &[]),
                    ),
                    (
                        "pkg-a".to_string(),
                        test_package(
                            "pkg-a",
                            "1.0",
                            &["default-mta (>= 1) | mail-transport-agent"],
                        ),
                    ),
                ]),
                installed: HashMap::new(),
                installed_all: HashSet::new(),
                selected: HashSet::new(),
                dep_graph: HashMap::new(),
            };
            resolver.add_package("pkg-a").expect("known package");

            let resolution = resolver.resolve().expect("alternative is resolvable");
            let dependency = resolution
                .to_install
                .iter()
                .position(|name| name == "mail-transport-agent")
                .expect("resolved alternative in install set");
            let dependent = resolution
                .to_install
                .iter()
                .position(|name| name == "pkg-a")
                .expect("dependent in install set");
            assert!(
                dependency < dependent,
                "resolved alternative must be installed first: {:?}",
                resolution.to_install
            );
        }
    }

    #[test]
    fn deep_dependency_chains_use_bounded_call_stack() {
        const DEPTH: usize = 20_000;
        let available = (0..DEPTH)
            .map(|index| {
                let name = format!("chain-{index:05}");
                let dependency = (index + 1 < DEPTH).then(|| format!("chain-{:05}", index + 1));
                let depends: Vec<&str> = dependency.iter().map(String::as_str).collect();
                (name.clone(), test_package(&name, "1.0", &depends))
            })
            .collect();
        let mut resolver = DependencyResolver {
            available,
            installed: HashMap::new(),
            installed_all: HashSet::new(),
            selected: HashSet::new(),
            dep_graph: HashMap::new(),
        };
        resolver.add_package("chain-00000").expect("known package");

        let resolution = resolver.resolve().expect("deep chain resolves iteratively");
        assert_eq!(resolution.to_install.len(), DEPTH);
        assert_eq!(
            resolution.to_install.first().map(String::as_str),
            Some("chain-19999")
        );
        assert_eq!(
            resolution.to_install.last().map(String::as_str),
            Some("chain-00000")
        );
    }

    #[test]
    fn legal_dependency_cycles_are_ordered_without_aborting() {
        let mut resolver = DependencyResolver {
            available: HashMap::from([
                (
                    "cycle-a".to_string(),
                    test_package("cycle-a", "1.0", &["cycle-b"]),
                ),
                (
                    "cycle-b".to_string(),
                    test_package("cycle-b", "1.0", &["cycle-a"]),
                ),
                (
                    "consumer".to_string(),
                    test_package("consumer", "1.0", &["cycle-a"]),
                ),
            ]),
            installed: HashMap::new(),
            installed_all: HashSet::new(),
            selected: HashSet::new(),
            dep_graph: HashMap::new(),
        };
        resolver.add_package("consumer").expect("known package");

        let resolution = resolver.resolve().expect("dpkg supports dependency cycles");
        assert_eq!(
            resolution.to_install.last().map(String::as_str),
            Some("consumer")
        );
        assert!(resolution.to_install.iter().any(|name| name == "cycle-a"));
        assert!(resolution.to_install.iter().any(|name| name == "cycle-b"));
    }

    #[test]
    fn unchosen_alternative_does_not_create_a_false_dependency_cycle() {
        let mut resolver = DependencyResolver {
            available: HashMap::from([
                (
                    "pkg-a".to_string(),
                    test_package("pkg-a", "1.0", &["pkg-b | pkg-c"]),
                ),
                ("pkg-b".to_string(), test_package("pkg-b", "1.0", &[])),
                (
                    "pkg-c".to_string(),
                    test_package("pkg-c", "1.0", &["pkg-a"]),
                ),
            ]),
            installed: HashMap::new(),
            installed_all: HashSet::new(),
            selected: HashSet::new(),
            dep_graph: HashMap::new(),
        };
        resolver.add_package("pkg-a").expect("known package");
        resolver.add_package("pkg-c").expect("known package");

        let resolution = resolver
            .resolve()
            .expect("the unchosen pkg-c alternative must not form a cycle");
        let position = |name: &str| {
            resolution
                .to_install
                .iter()
                .position(|candidate| candidate == name)
                .expect("package in install set")
        };
        assert!(position("pkg-b") < position("pkg-a"));
        assert!(position("pkg-a") < position("pkg-c"));
    }

    #[test]
    fn unavailable_downgrade_cannot_satisfy_a_dependency() -> Result<()> {
        let mut resolver = DependencyResolver::from_state(
            vec![
                test_package("app", "1", &["shared (= 1) | fallback"]),
                test_package("shared", "1", &["obsolete"]),
                test_package("fallback", "1", &[]),
            ],
            vec![],
        );
        resolver.installed.insert("shared".into(), "2".into());
        resolver.add_package("shared")?;
        resolver.add_package("app")?;
        assert_eq!(resolver.resolve()?.to_install, ["fallback", "app"]);
        Ok(())
    }

    #[test]
    fn resolution_rejects_overflowing_download_totals() -> Result<()> {
        let mut app = test_package("app", "1", &["shared"]);
        app.size = u64::MAX;
        let mut shared = test_package("shared", "1", &[]);
        shared.size = 1;
        let mut resolver = DependencyResolver::from_state(vec![app, shared], vec![]);
        resolver.add_package("app")?;
        let error = resolver.resolve().expect_err("size overflow");
        assert!(error.to_string().contains("Total download size overflow"));
        Ok(())
    }

    #[test]
    fn planned_upgrade_cannot_break_another_planned_dependency() {
        let mut resolver = DependencyResolver {
            available: HashMap::from([
                ("shared".to_string(), test_package("shared", "3.0", &[])),
                (
                    "needs-new".to_string(),
                    test_package("needs-new", "1.0", &["shared (>= 2.0)"]),
                ),
                (
                    "needs-old".to_string(),
                    test_package("needs-old", "1.0", &["shared (< 2.0)"]),
                ),
            ]),
            installed: HashMap::from([("shared".to_string(), "1.0".to_string())]),
            installed_all: HashSet::new(),
            selected: HashSet::new(),
            dep_graph: HashMap::new(),
        };
        resolver.add_package("needs-new").expect("known package");
        resolver.add_package("needs-old").expect("known package");

        let error = resolver
            .resolve()
            .expect_err("the projected upgrade would violate needs-old");
        assert!(
            error.to_string().contains("needs-old") && error.to_string().contains("shared (< 2.0)"),
            "{error:#}"
        );
    }

    #[test]
    fn parallel_resolution_orders_dependencies_before_dependents() {
        // Regression: the parallel (>1 package) pass never populated
        // `dep_graph`, so `topological_sort` emitted arbitrary order.
        let mut resolver = DependencyResolver {
            available: HashMap::from([
                ("base".to_string(), test_package("base", "1.0", &[])),
                ("pkg-a".to_string(), test_package("pkg-a", "1.0", &["base"])),
                ("pkg-b".to_string(), test_package("pkg-b", "1.0", &["base"])),
            ]),
            installed: HashMap::new(),
            installed_all: HashSet::new(),
            selected: HashSet::new(),
            dep_graph: HashMap::new(),
        };
        resolver.add_package("pkg-a").expect("known package");
        resolver.add_package("pkg-b").expect("known package");

        let resolution = resolver.resolve().expect("resolvable");

        let base_pos = resolution
            .to_install
            .iter()
            .position(|name| name == "base")
            .expect("base in install set");
        let a_pos = resolution
            .to_install
            .iter()
            .position(|name| name == "pkg-a")
            .expect("pkg-a in install set");
        let b_pos = resolution
            .to_install
            .iter()
            .position(|name| name == "pkg-b")
            .expect("pkg-b in install set");
        assert!(
            base_pos < a_pos && base_pos < b_pos,
            "dependency-first order violated: {:?}",
            resolution.to_install
        );
    }

    fn test_package(name: &str, version: &str, depends: &[&str]) -> DebianPackage {
        DebianPackage {
            name: name.to_string(),
            version: version.to_string(),
            description: String::new(),
            section: String::new(),
            priority: String::new(),
            installed_size: 0,
            maintainer: String::new(),
            architecture: "amd64".to_string(),
            depends: depends.iter().map(|d| (*d).to_string()).collect(),
            filename: String::new(),
            size: 0,
            sha256: String::new(),
            homepage: String::new(),
            component: "main".to_string(),
            suite: String::new(),
            source_key: String::new(),
        }
    }

    #[test]
    fn numeric_version_segments_beyond_u64_still_compare() {
        // "1" < huge (previously parsed as 0 and mis-ordered)
        assert_eq!(
            compare_versions("1.0-1", "1.99999999999999999999999999-1"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_versions("1.99999999999999999999999999-1", "1.0-1"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_versions("1.0001-1", "1.1-1"),
            std::cmp::Ordering::Equal
        );
    }

    #[test]
    fn unsatisfied_dependency_error_lists_alternatives_and_version_constraint() {
        let mut app = test_package("app", "1.0", &["missing-primary (>= 2.0) | missing-alt"]);
        app.architecture = "all".to_string();
        let mut resolver = DependencyResolver::from_state(vec![app], vec![]);
        resolver.add_package("app").expect("known package");
        let error = resolver
            .resolve()
            .expect_err("unsatisfied dependency must fail");
        let message = format!("{error:#}");
        assert!(
            message.contains("Cannot satisfy dependency: missing-primary"),
            "{message}"
        );
        assert!(
            message.contains("Tried alternatives: missing-alt"),
            "{message}"
        );
        assert!(message.contains("Ge 2.0"), "{message}");
    }
}
