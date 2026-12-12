//! Native advisory queries and matching for installed and proposed RPMs.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;

use anyhow::{Context, Result};

use super::{DnfPackageManager, REQUIRE_ALL_REPOSITORIES};
use crate::package_managers::{dnf_advisory, types::SecurityPackage};

pub(super) struct PlannedDnfAdvisories;

pub(super) enum AdvisoryLookup<'a> {
    ArchitectureChanges,
    Proposed(&'a [SecurityPackage]),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum InstalledAdvisoryMatch {
    Exact,
    ArchitectureChange,
}

impl crate::core::security::vulnerability::VulnerabilitySource for PlannedDnfAdvisories {
    fn assess_packages<'a>(
        &'a self,
        packages: &'a [SecurityPackage],
        _evidence_use: crate::core::security::vulnerability::AssessmentUse,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = std::result::Result<
                        Vec<crate::core::security::vulnerability::PackageAssessment>,
                        crate::core::security::vulnerability::VulnerabilityError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            use crate::core::security::scan::{AdvisoryProvenance, FindingApplicability};
            use crate::core::security::vulnerability::{
                PackageAssessment, PackageCoverage, UnknownCoverage, VulnerabilityError,
            };
            let assess = async {
                let (mut rows, mut supplemental) =
                    DnfPackageManager::native_advisories(AdvisoryLookup::Proposed(packages))
                        .await?;
                let native_ids: BTreeSet<_> = rows
                    .iter()
                    .map(|(row, _)| (row.name.as_str(), row.nevra.as_str()))
                    .collect();
                supplemental.retain(|(row, _)| {
                    !native_ids.contains(&(row.name.as_str(), row.nevra.as_str()))
                });
                rows.extend(supplemental);
                let native = dnf_advisory::audit_result(rows)?;
                let mut assessments = Vec::with_capacity(packages.len());
                let mut comparisons = Vec::new();
                let mut candidates = Vec::new();
                for package in packages {
                    let mut assessment = PackageAssessment::unknown(
                        package.clone(),
                        UnknownCoverage::SourceNotCovered,
                    );
                    assessment.coverage = PackageCoverage::Unknown {
                        reason: UnknownCoverage::SourceNotCovered,
                        provenance: Some(AdvisoryProvenance::NativeDnf),
                    };
                    for (_, findings) in native
                        .vulnerabilities
                        .iter()
                        .filter(|(name, _)| name == &package.name)
                    {
                        for finding in findings {
                            let native = finding
                                .native_advisory
                                .as_ref()
                                .context("Missing native DNF advisory identity")?;
                            let (name, architecture) =
                                dnf_advisory::package_identity(&native.advisory_nevra)?;
                            if package.architecture.as_deref() != Some(architecture) {
                                continue;
                            }
                            let fixed = &native.advisory_nevra[name.len() + 1
                                ..native.advisory_nevra.len() - architecture.len() - 1];
                            anyhow::ensure!(
                                comparisons.len() < 10_000,
                                "Native advisory comparison exceeds its bound"
                            );
                            comparisons.push((package.version.clone(), fixed.to_owned()));
                            candidates.push((assessments.len(), finding.clone()));
                        }
                    }
                    assessments.push(assessment);
                }
                let compared = DnfPackageManager::compare_native_evrs(comparisons).await?;
                for ((index, mut finding), comparison) in candidates.into_iter().zip(compared) {
                    if comparison < 0 {
                        finding.applicability = FindingApplicability::Possible;
                        assessments[index].findings.push(finding);
                    }
                }
                for assessment in &mut assessments {
                    assessment.findings.sort_by(|left, right| {
                        left.id.cmp(&right.id).then_with(|| {
                            left.native_advisory
                                .as_ref()
                                .map(|native| native.advisory_nevra.as_str())
                                .cmp(
                                    &right
                                        .native_advisory
                                        .as_ref()
                                        .map(|native| native.advisory_nevra.as_str()),
                                )
                        })
                    });
                    assessment.findings.dedup();
                }
                Ok::<_, anyhow::Error>(assessments)
            }
            .await;
            assess.map_err(|error| VulnerabilityError::Unavailable {
                reason: format!("Native DNF planned-package advisories unavailable: {error:#}"),
            })
        })
    }
}

impl DnfPackageManager {
    pub(super) fn advisory_command(cache: &Path) -> Result<tokio::process::Command> {
        let cache = cache
            .to_str()
            .context("DNF advisory cache path is not UTF-8")?;
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        // A fresh user's cache can otherwise be populated from root's stale
        // cache even with --refresh. Use one audit-owned cache for both paths.
        command.args([
            format!("--setopt=cachedir={cache}"),
            format!("--setopt=system_cachedir={cache}"),
            "--setopt=cacheonly=none".into(),
        ]);
        Ok(command)
    }

    pub(super) async fn affected_installed_packages<'a>(
        rows: impl IntoIterator<Item = &'a dnf_advisory::ApplicableAdvisory>,
        installed: &[SecurityPackage],
        scope: InstalledAdvisoryMatch,
    ) -> Result<BTreeMap<String, Vec<crate::core::security::scan::InstalledIdentity>>> {
        use crate::core::security::scan::InstalledIdentity;
        use std::collections::btree_map::Entry;

        let mut by_name: HashMap<_, Vec<_>> = HashMap::new();
        for package in installed {
            if let Some(architecture) = package.architecture.as_deref() {
                by_name
                    .entry(package.name.as_str())
                    .or_default()
                    .push((architecture, package));
            }
        }

        let mut selected = BTreeMap::new();
        let mut comparisons = Vec::new();
        let mut candidates = Vec::new();
        for row in rows {
            let Entry::Vacant(entry) = selected.entry(row.nevra.as_str()) else {
                continue;
            };
            let (name, architecture) = dnf_advisory::package_identity(&row.nevra)?;
            let evr = &row.nevra[name.len() + 1..row.nevra.len() - architecture.len() - 1];
            for &(installed_arch, package) in by_name.get(name).into_iter().flatten() {
                let matches = match scope {
                    InstalledAdvisoryMatch::Exact => installed_arch == architecture,
                    InstalledAdvisoryMatch::ArchitectureChange => {
                        installed_arch != architecture
                            && (installed_arch == "noarch" || architecture == "noarch")
                    }
                };
                if !matches {
                    continue;
                }
                anyhow::ensure!(
                    scope == InstalledAdvisoryMatch::Exact || comparisons.len() < 10_000,
                    "Supplemental RPM comparisons exceed their bound"
                );
                comparisons.push((package.version.clone(), evr.to_owned()));
                candidates.push((row.nevra.as_str(), package));
            }
            entry.insert((row.name.as_str(), Vec::new()));
        }
        let compared = Self::compare_native_evrs(comparisons).await?;
        for ((nevra, package), order) in candidates.into_iter().zip(compared) {
            if order < 0 {
                selected
                    .get_mut(nevra)
                    .context("Missing native advisory selection")?
                    .1
                    .push(InstalledIdentity::from(package));
            }
        }
        selected
            .into_iter()
            .map(|(nevra, (advisory, affected))| {
                anyhow::ensure!(
                    scope == InstalledAdvisoryMatch::ArchitectureChange || !affected.is_empty(),
                    "Advisory {advisory} has no affected installed identity: {nevra}"
                );
                Ok((nevra.to_owned(), affected))
            })
            .collect()
    }

    pub(super) async fn native_advisories(
        mode: AdvisoryLookup<'_>,
    ) -> Result<(dnf_advisory::AdvisoryRows, dnf_advisory::AdvisoryRows)> {
        let cache = crate::core::paths::cache_dir().join("dnf-security");
        let mut outputs = Vec::with_capacity(2);
        for details in [false, true] {
            let mut command = Self::advisory_command(&cache)?;
            command.args(dnf_advisory::query_args(details));
            outputs.push(Self::query_output(command).await?);
        }
        let mut repositories = Self::advisory_command(&cache)?;
        repositories.args([
            "--cacheonly",
            REQUIRE_ALL_REPOSITORIES,
            "repo",
            "info",
            "--enabled",
            "--json",
        ]);
        let repository_ids =
            dnf_advisory::enabled_repository_ids(&Self::query_output(repositories).await?)?;
        let native = dnf_advisory::join_advisories(&outputs[0], &outputs[1])?;
        let supplemental = Self::cached_advisory_lookup(&cache, &repository_ids, mode)
            .await
            .unwrap_or_else(|error| {
                tracing::warn!("Supplemental Fedora advisory lookup unavailable: {error:#}");
                Vec::new()
            });
        Ok((native, supplemental))
    }

    async fn cached_advisory_lookup(
        cache: &Path,
        repository_ids: &BTreeSet<String>,
        lookup: AdvisoryLookup<'_>,
    ) -> Result<dnf_advisory::AdvisoryRows> {
        let (mode, subjects) = match lookup {
            AdvisoryLookup::ArchitectureChanges => ("architecture-changes", Vec::new()),
            AdvisoryLookup::Proposed(packages) => {
                let subjects: Vec<_> = packages
                    .iter()
                    .filter_map(|package| {
                        let architecture = package.architecture.as_deref()?;
                        let epoch = if package.version.contains(':') {
                            ""
                        } else {
                            "0:"
                        };
                        Some(format!(
                            "{}-{epoch}{}.{architecture}",
                            package.name, package.version
                        ))
                    })
                    .collect();
                if subjects.is_empty() {
                    return Ok(Vec::new());
                }
                ("proposed", subjects)
            }
        };
        anyhow::ensure!(
            subjects.len() <= 10_000
                && subjects.iter().map(|id| id.len() + 1).sum::<usize>() <= 512 * 1024,
            "Supplemental advisory subjects exceed their bound"
        );
        for subject in &subjects {
            Self::validate_query_selector(subject)?;
        }
        let repositories = serde_json::to_string(repository_ids)?;
        anyhow::ensure!(
            repositories.len() <= 64 * 1024,
            "DNF repository scope exceeds its bound"
        );
        let mut command: tokio::process::Command = Self::native_package_command("python3")?.into();
        command
            .args(["-I", "-B", "-c", include_str!("../dnf_advisory_lookup.py")])
            .arg(cache)
            .args([mode, &repositories])
            .args(subjects);
        let output =
            Self::query_output_with_deadline(command, std::time::Duration::from_secs(30)).await?;
        dnf_advisory::cached_lookup_result(&output)
    }
}
