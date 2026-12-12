//! Repository metadata, package selection, and search across available and installed builds.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;

use anyhow::{Context, Result};

use super::{DnfPackageManager, InstalledPackage, RepositoryQuery, catalog};
use crate::core::{Package, PackageSource};
use crate::package_managers::types::parse_version_or_zero;

#[derive(Debug)]
pub(super) struct AvailablePackage<'a> {
    name: &'a str,
    version: &'a str,
    summary: &'a str,
}

#[derive(Debug)]
pub(super) struct AvailableInfo<'a> {
    pub(super) package: AvailablePackage<'a>,
    repository: &'a str,
}

impl AvailablePackage<'_> {
    pub(super) fn into_package(self) -> Package {
        Package {
            name: self.name.to_owned(),
            version: parse_version_or_zero(self.version),
            description: self.summary.to_owned(),
            source: PackageSource::Official,
            installed: false,
        }
    }
}

impl DnfPackageManager {
    fn available_rows(output: &[u8]) -> Result<impl Iterator<Item = Result<AvailablePackage<'_>>>> {
        let text = std::str::from_utf8(output).context("DNF repository output is not UTF-8")?;
        Ok(text.lines().filter(|line| !line.is_empty()).map(|line| {
            let mut fields = line.splitn(3, '\t');
            let name = fields.next().context("DNF repository row has no name")?;
            let version = fields.next().context("DNF repository row has no version")?;
            let summary = fields.next().context("DNF repository row has no summary")?;
            anyhow::ensure!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"+._-".contains(&byte)),
                "DNF repository row has invalid package name"
            );
            anyhow::ensure!(
                !version.is_empty() && !version.chars().any(char::is_whitespace),
                "DNF repository row has invalid version"
            );
            Ok(AvailablePackage {
                name,
                version,
                summary,
            })
        }))
    }

    pub(super) fn parse_available_packages(output: &[u8]) -> Result<Vec<Package>> {
        Self::available_rows(output)?
            .map(|row| row.map(AvailablePackage::into_package))
            .collect()
    }

    pub(super) async fn available_packages() -> Result<Vec<Package>> {
        let bytes = Self::repository_output(RepositoryQuery::Available(None)).await?;
        Self::parse_available_packages(&bytes)
    }

    pub(crate) fn select_installed_build<T>(
        selector: &str,
        mut candidates: Vec<T>,
        identity: impl Fn(&T) -> String,
    ) -> Result<Option<T>> {
        if candidates.len() <= 1 {
            return Ok(candidates.pop());
        }
        let mut identities: Vec<_> = candidates.iter().map(identity).collect();
        identities.sort_unstable();
        identities.dedup();
        anyhow::ensure!(
            identities.len() > 1,
            "RPM reports multiple installed records for '{}'",
            identities[0]
        );
        anyhow::bail!(
            "Package '{selector}' matches multiple installed builds. Choose an exact installed identity.\n  {}",
            identities.join("\n  ")
        )
    }

    pub(super) fn search_repository_paths() -> Result<(catalog::RepositoryPaths, catalog::Stamps)> {
        let mut paths = catalog::RepositoryPaths::default();
        let before = paths.configuration_stamps()?;
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.env("LC_ALL", "C").arg("--dump-main-config");
        let config = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(Self::query_output_with_deadline(
                command,
                std::time::Duration::from_secs(3),
            ))?;
        paths.add_effective_paths(std::str::from_utf8(&config)?)?;
        anyhow::ensure!(
            before == catalog::RepositoryPaths::default().configuration_stamps()?,
            "DNF configuration changed while resolving repository inputs"
        );
        let configuration = paths.configuration_stamps()?;
        Ok((paths, configuration))
    }

    pub(super) async fn search_repository_metadata(
        cache_only: bool,
    ) -> Result<Vec<catalog::RepositoryMetadata>> {
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.env("LC_ALL", "C");
        if cache_only {
            command.arg("--cacheonly");
        }
        command.args(["repo", "info", "--enabled", "--json"]);
        let output = Self::query_output(command).await?;
        serde_json::from_slice(&output).context("Invalid DNF repository metadata")
    }

    pub(super) async fn search_cached_repositories(
        repositories: &[&catalog::RepositoryMetadata],
    ) -> Result<Vec<Package>> {
        if repositories.is_empty() {
            return Ok(Vec::new());
        }
        let mut ids = Vec::with_capacity(repositories.len());
        for repo in repositories {
            anyhow::ensure!(
                !repo.id.is_empty()
                    && repo
                        .id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte)),
                "Invalid native DNF repository ID"
            );
            ids.push(repo.id.as_str());
        }
        // Normal DNF can skip an expired, unavailable repo whose stale
        // metadata is still readable with --cacheonly. Admit only repositories
        // that the normal query actually loaded.
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.args(["--cacheonly", &format!("--repo={}", ids.join(","))]);
        command.args(Self::repository_query_args(RepositoryQuery::Available(
            None,
        ))?);
        let output = Self::query_output(command).await?;
        Self::parse_available_packages(&output)
    }

    pub(super) fn available_info_rows(output: &[u8]) -> Result<Vec<AvailableInfo<'_>>> {
        Self::available_rows(output)?
            .map(|row| {
                let row = row?;
                let (repository, summary) = row
                    .summary
                    .split_once('\t')
                    .context("DNF package info row lacks repository or summary")?;
                anyhow::ensure!(
                    !repository.is_empty() && !repository.chars().any(char::is_control),
                    "Invalid DNF package info repository"
                );
                Ok(AvailableInfo {
                    package: AvailablePackage { summary, ..row },
                    repository,
                })
            })
            .collect()
    }

    pub(super) fn prefer_available_info<'a>(
        selector: &str,
        mut candidates: Vec<AvailableInfo<'a>>,
    ) -> Result<Vec<AvailableInfo<'a>>> {
        let preferred = |candidate: &AvailableInfo<'_>| {
            candidate
                .package
                .name
                .rsplit_once('.')
                .is_some_and(|(_, arch)| arch == std::env::consts::ARCH || arch == "noarch")
        };
        // DNF resolves an architecture-qualified selector before returning rows.
        // Bare names can include several architectures for the same package.
        if candidates.iter().any(preferred) {
            candidates.retain(preferred);
        }
        if let Some(first) = candidates.first() {
            anyhow::ensure!(
                candidates.iter().all(|candidate| {
                    candidate.package.name == first.package.name
                        && candidate.package.version == first.package.version
                }),
                "Package '{selector}' has multiple available builds; specify the full NEVRA"
            );
        }
        Ok(candidates)
    }

    pub(super) fn available_info_from_native_selection(
        candidates: Vec<AvailableInfo<'_>>,
        output: &[u8],
    ) -> Result<Package> {
        let native = Self::parse_package_listing(output, "Available packages")?;
        let [selected] = native.as_slice() else {
            anyhow::bail!("DNF did not select one available build for the exact NEVRA");
        };
        let identity = format!("{}.{}", selected.name, selected.architecture);
        let mut matches = candidates.into_iter().filter(|candidate| {
            candidate.package.name == identity
                && candidate.package.version == selected.version
                && candidate.repository == selected.repository
        });
        let chosen = matches.next().context(
            "DNF selected a build or repository absent from the package info candidates",
        )?;
        anyhow::ensure!(
            matches.next().is_none(),
            "The selected DNF repository returned conflicting metadata for the same build"
        );
        Ok(chosen.package.into_package())
    }

    pub(super) async fn available_info(selector: &str) -> Result<Option<Package>> {
        let output = Self::repository_output(RepositoryQuery::Available(Some(selector))).await?;
        let mut candidates =
            Self::prefer_available_info(selector, Self::available_info_rows(&output)?)?;
        if candidates
            .windows(2)
            .all(|pair| pair[0].package.summary == pair[1].package.summary)
        {
            return Ok(candidates
                .pop()
                .map(|candidate| candidate.package.into_package()));
        }

        let first = &candidates[0].package;
        let (name, arch) = first
            .name
            .rsplit_once('.')
            .context("DNF package info lacks architecture")?;
        let epoch = if first.version.contains(':') {
            ""
        } else {
            "0:"
        };
        let exact = format!("{name}-{epoch}{}.{arch}", first.version);
        Self::validate_query_selector(&exact)?;
        // DNF's package listing applies repository priority to the exact build.
        // Use it only when repositories disagree on the summary for the same build.
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command
            .env("LC_ALL", "C")
            .args(["--color=never", "list", "--available", &exact]);
        let selected = Self::query_output(command).await?;
        Self::available_info_from_native_selection(candidates, &selected).map(Some)
    }

    // Put the native newest build first for each installed identity. Keep
    // older descriptions searchable in both direct and daemon paths.
    pub(super) async fn order_installed_search_builds(
        installed: &[InstalledPackage],
    ) -> Result<Vec<&InstalledPackage>> {
        let mut first = HashMap::with_capacity(installed.len());
        let mut contenders = BTreeMap::<usize, Vec<usize>>::new();
        for (index, package) in installed.iter().enumerate() {
            let identity = (package.name.as_str(), package.architecture.as_str());
            let first = *first.entry(identity).or_insert(index);
            if first != index {
                contenders
                    .entry(first)
                    .or_insert_with(|| vec![first])
                    .push(index);
            }
        }

        // RPM compares only parallel builds. Batch a round across all
        // identities, carrying an unpaired build into the next round.
        while contenders.values().any(|builds| builds.len() > 1) {
            let pairs: Vec<_> = contenders
                .values()
                .flat_map(|builds| builds.chunks_exact(2))
                .map(|pair| (installed[pair[0]].evr(), installed[pair[1]].evr()))
                .collect();
            let mut order = Self::compare_native_evrs(pairs).await?.into_iter();
            for builds in contenders.values_mut() {
                let pairs = builds.chunks_exact(2);
                let mut winners = pairs
                    .clone()
                    .map(|pair| {
                        if order.next().expect("validated RPM comparison count") < 0 {
                            pair[1]
                        } else {
                            pair[0]
                        }
                    })
                    .collect::<Vec<_>>();
                winners.extend_from_slice(pairs.remainder());
                *builds = winners;
            }
        }

        let mut ordered: Vec<_> = installed.iter().collect();
        for (first, builds) in contenders {
            ordered.swap(first, builds[0]);
        }
        Ok(ordered)
    }

    pub(super) fn search_candidates<'a>(
        installed: impl IntoIterator<Item = &'a InstalledPackage>,
        available: Vec<Package>,
    ) -> Vec<Package> {
        let mut candidates: Vec<_> = installed
            .into_iter()
            .map(InstalledPackage::as_package)
            .collect();
        candidates.extend(available);
        candidates
    }

    pub(super) fn search_results<'a>(
        installed: impl IntoIterator<Item = &'a InstalledPackage>,
        output: &[u8],
        query_lower: &str,
    ) -> Result<Vec<Package>> {
        let available = Self::available_rows(output)?.collect::<Result<Vec<_>>>()?;
        let installed: Vec<_> = installed
            .into_iter()
            .map(InstalledPackage::as_package)
            .collect();
        let matches_query = |name: &str, summary: &str| {
            name.to_lowercase().contains(query_lower)
                || summary.to_lowercase().contains(query_lower)
        };
        // Any matching summary admits the identity. The installed row, or the
        // first repository row for an uninstalled identity, supplies its fields.
        let mut matching_identities: HashSet<_> = installed
            .iter()
            .filter(|pkg| matches_query(&pkg.name, &pkg.description))
            .map(|pkg| pkg.name.as_str())
            .chain(
                available
                    .iter()
                    .filter(|row| matches_query(row.name, row.summary))
                    .map(|row| row.name),
            )
            .collect();
        let mut results: Vec<_> = installed
            .iter()
            .filter(|pkg| matching_identities.remove(pkg.name.as_str()))
            .cloned()
            .collect();
        results.extend(
            available
                .into_iter()
                .filter(|row| matching_identities.remove(row.name))
                .map(AvailablePackage::into_package),
        );
        results.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        Ok(results)
    }

    pub(super) fn search_with_progress(
        &self,
        query: &str,
        progress: bool,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Package>>> + Send + '_>> {
        let query_lower = query.to_lowercase();
        Box::pin(async move {
            let installed = self.load_installed_packages().await?;
            let command = Self::repository_command(RepositoryQuery::Available(None))?;
            let (installed, output) = tokio::try_join!(
                Self::order_installed_search_builds(&installed),
                Self::capture_query(
                    "DNF",
                    command,
                    std::time::Duration::from_mins(1),
                    None,
                    progress
                )
            )?;
            Self::require_query_success("DNF", &output)?;
            Self::search_results(installed, &output.stdout, &query_lower)
        })
    }
}
