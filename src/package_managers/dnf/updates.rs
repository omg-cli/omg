//! Native package listings, upgrade and replacement matching, and orphan queries.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Context, Result};

use super::{DnfPackageManager, REQUIRE_ALL_REPOSITORIES, ReplacementCandidate, RepositoryQuery};
use crate::package_managers::types::UpdateInfo;

pub(super) const UPGRADE_QUERY_ARGS: [&str; 6] = [
    "--quiet",
    "--color=never",
    "--cacheonly",
    REQUIRE_ALL_REPOSITORIES,
    "list",
    "--upgrades",
];

#[derive(Debug)]
pub(super) struct VersionedPackage {
    pub(super) name: String,
    pub(super) architecture: String,
    pub(super) version: String,
    pub(super) repository: String,
}

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize)]
pub(crate) struct ReplacedRpm {
    pub(crate) name: String,
    pub(crate) architecture: String,
    pub(crate) version: String,
}

impl DnfPackageManager {
    pub(super) fn parse_versioned_packages(output: &[u8]) -> Result<Vec<VersionedPackage>> {
        let text = std::str::from_utf8(output).context("DNF version query is not UTF-8")?;
        text.lines()
            .filter(|line| !line.is_empty())
            .map(|line| {
                let fields: Vec<_> = line.split('\t').take(5).collect();
                anyhow::ensure!(fields.len() == 4, "DNF version row must have four fields");
                Self::validate_versioned_fields(&fields)?;
                Ok(VersionedPackage {
                    name: fields[0].to_owned(),
                    architecture: fields[1].to_owned(),
                    version: fields[2].to_owned(),
                    repository: fields[3].to_owned(),
                })
            })
            .collect()
    }

    pub(super) fn validate_versioned_fields(fields: &[&str]) -> Result<()> {
        anyhow::ensure!(
            fields.iter().all(|field| !field.is_empty()
                && !field
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control())),
            "DNF version row has an invalid field"
        );
        Ok(())
    }

    pub(super) fn parse_package_listing(
        output: &[u8],
        heading: &str,
    ) -> Result<Vec<VersionedPackage>> {
        let text = std::str::from_utf8(output).context("DNF package listing is not UTF-8")?;
        let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
        let Some(header) = lines.next() else {
            return Ok(Vec::new());
        };
        anyhow::ensure!(header == heading, "Invalid DNF package listing heading");
        lines
            .map(|line| Self::parse_package_listing_row(line, None))
            .collect()
    }

    fn parse_package_listing_row(
        line: &str,
        default_repository: Option<&str>,
    ) -> Result<VersionedPackage> {
        let mut fields = line.split_ascii_whitespace();
        let name_arch = fields
            .next()
            .context("DNF package listing row lacks a name")?;
        let version = fields
            .next()
            .context("DNF package listing row lacks a version")?;
        let repository = fields
            .next()
            .or(default_repository)
            .context("DNF package listing row lacks a repository")?;
        anyhow::ensure!(
            fields.next().is_none(),
            "DNF package listing row has extra fields"
        );
        let (name, architecture) = name_arch
            .rsplit_once('.')
            .context("DNF package listing row lacks architecture")?;
        Self::validate_versioned_fields(&[name, architecture, version, repository])?;
        Ok(VersionedPackage {
            name: name.to_owned(),
            architecture: architecture.to_owned(),
            version: version.to_owned(),
            repository: repository.to_owned(),
        })
    }

    pub(super) fn parse_replacement_listing(
        output: &[u8],
    ) -> Result<BTreeMap<(String, String), ReplacementCandidate>> {
        let text = std::str::from_utf8(output).context("DNF replacement listing is not UTF-8")?;
        let mut lines = text.lines().filter(|line| !line.trim().is_empty());
        let Some(header) = lines.next() else {
            return Ok(BTreeMap::new());
        };
        anyhow::ensure!(
            header.trim() == "Obsoleting packages",
            "Invalid DNF replacement heading"
        );
        let mut groups: Vec<(VersionedPackage, Vec<ReplacedRpm>)> = Vec::new();
        for line in lines {
            if let Some(row) = line.strip_prefix("    ") {
                // DNF's text table indents the installed identities. Old
                // packages can lack a recorded source repository.
                let old = Self::parse_package_listing_row(row, Some("<unknown>"))?;
                groups
                    .last_mut()
                    .context("DNF replacement row has no candidate")?
                    .1
                    .push(ReplacedRpm {
                        name: old.name,
                        architecture: old.architecture,
                        version: old.version,
                    });
            } else {
                anyhow::ensure!(
                    !line.starts_with(char::is_whitespace),
                    "Invalid DNF replacement indentation"
                );
                groups.push((Self::parse_package_listing_row(line, None)?, Vec::new()));
            }
        }
        let mut candidates = BTreeMap::<_, ReplacementCandidate>::new();
        for (candidate, mut replaces) in groups {
            anyhow::ensure!(
                !replaces.is_empty(),
                "DNF replacement candidate has no installed identities"
            );
            replaces.sort_unstable();
            replaces.dedup();
            let key = (candidate.name, candidate.architecture);
            // Native list output is sorted by NEVRA. Keep the newest
            // candidate for each architecture and the first tied mirror.
            if candidates
                .get(&key)
                .is_some_and(|prior| prior.new_version == candidate.version)
            {
                continue;
            }
            candidates.insert(
                key,
                ReplacementCandidate {
                    new_version: candidate.version,
                    repo: candidate.repository,
                    replaces,
                },
            );
        }
        Ok(candidates)
    }

    pub(super) async fn update_listing(args: &[&str]) -> Result<Vec<u8>> {
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.env("LC_ALL", "C").args(args);
        Self::query_output(command).await
    }

    pub(crate) async fn replacement_candidates()
    -> Result<BTreeMap<(String, String), ReplacementCandidate>> {
        let mut args = UPGRADE_QUERY_ARGS;
        args[5] = "--obsoletes";
        Self::parse_replacement_listing(&Self::update_listing(&args).await?)
    }

    /// Count available upgrade and replacement candidates from the current cache.
    ///
    /// # Errors
    /// Returns an error when any enabled repository or its listing is unavailable.
    pub async fn update_count() -> Result<usize> {
        let (upgrades, replacements) = tokio::try_join!(
            Self::update_listing(&UPGRADE_QUERY_ARGS),
            Self::replacement_candidates(),
        )?;
        let upgrades = Self::parse_package_listing(&upgrades, "Available upgrades")?;
        Ok(upgrades
            .iter()
            .map(|candidate| (candidate.name.as_str(), candidate.architecture.as_str()))
            .chain(
                replacements
                    .keys()
                    .map(|(name, arch)| (name.as_str(), arch.as_str())),
            )
            .collect::<BTreeSet<_>>()
            .len())
    }

    pub(super) async fn match_updates(
        installed: &[VersionedPackage],
        upgrades: &[VersionedPackage],
    ) -> Result<Vec<UpdateInfo>> {
        let mut by_name: HashMap<&str, Vec<&VersionedPackage>> = HashMap::new();
        for package in installed {
            let installed = by_name.entry(package.name.as_str()).or_default();
            anyhow::ensure!(
                !installed
                    .iter()
                    .any(|other| other.architecture == package.architecture),
                "DNF returned duplicate installed name/architecture"
            );
            installed.push(package);
        }
        let mut updates = Vec::with_capacity(upgrades.len());
        let mut seen = BTreeSet::new();
        for candidate in upgrades {
            let arch = candidate.architecture.as_str();
            // DNF has already filtered by repository priority and latest EVR.
            // Tied mirrors are alternative sources for the same update.
            if !seen.insert((candidate.name.as_str(), arch)) {
                continue;
            }
            let same_name = by_name
                .get(candidate.name.as_str())
                .map(Vec::as_slice)
                .unwrap_or_default();
            let mut compatible = same_name.iter().filter(|package| {
                let installed_arch = package.architecture.as_str();
                installed_arch == arch
                    || ((installed_arch == "noarch" || arch == "noarch")
                        && !matches!(installed_arch, "src" | "nosrc")
                        && !matches!(arch, "src" | "nosrc"))
            });
            let mut old = compatible.next().with_context(|| {
                format!(
                    "DNF upgrade {}.{arch} has no matching installed package",
                    candidate.name
                )
            })?;
            // When noarch crosses architectures, use the newest compatible
            // installed EVR, the same version DNF compares against.
            for package in compatible {
                if package.version != old.version
                    && Self::compare_native_evrs(vec![(
                        old.version.clone(),
                        package.version.clone(),
                    )])
                    .await?[0]
                        < 0
                {
                    old = package;
                }
            }
            anyhow::ensure!(
                old.version != candidate.version,
                "DNF upgrade has an unchanged version"
            );
            updates.push(UpdateInfo {
                architecture: Some(candidate.architecture.clone()),
                name: candidate.name.clone(),
                old_version: old.version.clone(),
                new_version: candidate.version.clone(),
                repo: candidate.repository.clone(),
            });
        }
        Ok(updates)
    }

    async fn unneeded_packages() -> Result<Vec<VersionedPackage>> {
        let output = Self::repository_output(RepositoryQuery::Unneeded).await?;
        Self::parse_versioned_packages(&output)
    }

    #[doc(hidden)]
    pub async fn orphan_count() -> Result<usize> {
        Ok(Self::unneeded_packages().await?.len())
    }

    pub(crate) async fn orphan_packages() -> Result<Vec<String>> {
        Ok(Self::unneeded_packages()
            .await?
            .into_iter()
            .map(|package| format!("{}.{}", package.name, package.architecture))
            .collect())
    }
}
