//! Resolve installed package dependencies, providers and reverse dependencies.
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::path::Path;
use std::str::FromStr;

use super::{LocalDbPackage, parse_local_db};

/// A declared dependency that nothing installed satisfies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsatisfiedDependency {
    /// The installed package that declares the dependency.
    pub package: String,
    /// The complete declared dependency, including its version constraint.
    pub dependency: String,
}

/// Report unsatisfied dependencies from installed package descriptors.
///
/// For compatibility an empty list can also mean the database is missing,
/// unreadable or invalid, including when several entries declare the same name.
/// Use [`try_unsatisfied_local_dependencies`] to distinguish those failures from
/// a successful check with no missing dependencies.
pub fn unsatisfied_local_dependencies(path: &Path) -> Vec<UnsatisfiedDependency> {
    match parse_local_db(path) {
        Ok(packages) => unsatisfied_dependencies(&packages),
        Err(error) => {
            tracing::debug!(error = %error, "cannot resolve dependencies from an unreadable database");
            Vec::new()
        }
    }
}

/// Report unsatisfied dependencies from a validated local pacman database.
///
/// # Errors
///
/// Returns an error if the database is missing, empty or changes during the
/// check. Each package must have readable `desc` and `files` records, a unique
/// name and valid dependency and provision declarations.
pub fn try_unsatisfied_local_dependencies(path: &Path) -> Result<Vec<UnsatisfiedDependency>> {
    super::health::check_local_db_health(path).map(|(_, missing)| missing)
}

/// Required relations use the installed or explicitly provided version.
/// Optional dependencies are excluded. Diagnostics retain the original relation.
pub(super) fn unsatisfied_dependencies(
    packages: &HashMap<String, LocalDbPackage>,
) -> Vec<UnsatisfiedDependency> {
    let mut provided: HashMap<&str, Vec<HealthRelation<'_>>> = HashMap::new();
    for package in packages.values() {
        for raw in &package.provides {
            if let Ok(relation) = health_relation(raw)
                && matches!(relation.operator, "" | "=")
            {
                provided.entry(relation.name).or_default().push(relation);
            }
        }
    }
    let mut missing = Vec::new();
    for package in packages.values() {
        for raw in &package.depends {
            let satisfied = health_relation(raw).is_ok_and(|required| {
                packages
                    .get(required.name)
                    .is_some_and(|installed| required.accepts(Some(&installed.version.to_string())))
                    || provided.get(required.name).is_some_and(|providers| {
                        providers
                            .iter()
                            .any(|provider| required.accepts(provider.version))
                    })
            });
            if !satisfied {
                missing.push(UnsatisfiedDependency {
                    package: package.name.clone(),
                    dependency: raw.clone(),
                });
            }
        }
    }
    missing.sort_by(|a, b| {
        a.package
            .cmp(&b.package)
            .then_with(|| a.dependency.cmp(&b.dependency))
    });
    missing
}

pub(super) struct HealthRelation<'a> {
    pub(super) name: &'a str,
    operator: &'a str,
    pub(super) version: Option<&'a str>,
}

pub(super) fn health_relation(raw: &str) -> Result<HealthRelation<'_>> {
    anyhow::ensure!(
        !raw.as_bytes().contains(&0),
        "NUL in dependency or provision"
    );
    alpm_types::RelationOrSoname::from_str(raw)
        .with_context(|| format!("Invalid required dependency or provision {raw}"))?;
    if let Some(index) = raw.find(['<', '>', '=']) {
        let tail = &raw[index..];
        let width = if tail.starts_with("<=") || tail.starts_with(">=") {
            2
        } else {
            1
        };
        Ok(HealthRelation {
            name: &raw[..index],
            operator: &tail[..width],
            version: Some(&tail[width..]),
        })
    } else {
        Ok(HealthRelation {
            name: raw,
            operator: "",
            version: None,
        })
    }
}

impl HealthRelation<'_> {
    pub(super) fn accepts(&self, candidate: Option<&str>) -> bool {
        let Some(required) = self.version else {
            return true;
        };
        let Some(candidate) = candidate else {
            return false;
        };
        let comparison = alpm::vercmp(candidate, required);
        match self.operator {
            "=" => comparison.is_eq(),
            ">" => comparison.is_gt(),
            ">=" => !comparison.is_lt(),
            "<" => comparison.is_lt(),
            "<=" => !comparison.is_gt(),
            _ => false,
        }
    }
}

pub(super) fn validate_health_relations(packages: &HashMap<String, LocalDbPackage>) -> Result<()> {
    for package in packages.values() {
        alpm_types::Name::from_str(&package.name).context("Invalid local package name")?;
        for dependency in &package.depends {
            health_relation(dependency)
                .with_context(|| format!("Invalid dependency declared by {}", package.name))?;
        }
        for provision in &package.provides {
            let relation = health_relation(provision)
                .with_context(|| format!("Invalid provision declared by {}", package.name))?;
            anyhow::ensure!(
                matches!(relation.operator, "" | "="),
                "Unsupported provision {provision} declared by {}",
                package.name
            );
        }
    }
    Ok(())
}

/// Names of installed packages that at least one other installed package
/// requires or optionally requires, derived from the cached `%DEPENDS%`/`%OPTDEPENDS%`/`%PROVIDES%` sets.
///
/// Mirrors libalpm's reverse-dependency resolution (including virtual
/// dependencies satisfied by provisions) so the pure-Rust fast path matches
/// `pacman -Qdt` ("only packages neither required nor optionally required")
/// instead of trusting `%REQUIREDBY%` sections, which modern pacman no longer writes.
pub(super) fn compute_required_names(
    packages: &HashMap<String, LocalDbPackage>,
) -> Result<std::collections::HashSet<String>> {
    // Virtual dependencies ("app depends on virtual-svc") are satisfied by
    // the installed packages whose `%PROVIDES%` name that capability.
    let mut providers: HashMap<&str, Vec<(&str, HealthRelation<'_>)>> = HashMap::new();
    for (name, pkg) in packages {
        for provide in &pkg.provides {
            let relation = health_relation(provide)?;
            anyhow::ensure!(
                matches!(relation.operator, "" | "="),
                "Unsupported provision {provide} declared by {name}"
            );
            providers
                .entry(relation.name)
                .or_default()
                .push((name, relation));
        }
    }

    let mut required: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(packages.len());
    for pkg in packages.values() {
        for raw in pkg.depends.iter().chain(&pkg.optdepends) {
            let raw = raw
                .split_once(": ")
                .map_or(raw.as_str(), |(relation, _)| relation);
            let relation = health_relation(raw)
                .with_context(|| format!("Invalid dependency declared by {}", pkg.name))?;
            if let Some(installed) = packages.get(relation.name)
                && installed.name != pkg.name
                && relation.accepts(Some(&installed.version.to_string()))
            {
                required.insert(installed.name.clone());
            }
            if let Some(candidates) = providers.get(relation.name) {
                required.extend(
                    candidates
                        .iter()
                        .filter(|(owner, provided)| {
                            *owner != pkg.name && relation.accepts(provided.version)
                        })
                        .map(|(owner, _)| (*owner).to_owned()),
                );
            }
        }
    }

    Ok(required)
}
