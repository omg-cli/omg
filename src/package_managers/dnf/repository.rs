//! DNF selectors, repoquery arguments, and installed package details.

use std::collections::HashSet;

use anyhow::{Context, Result};

use super::{DnfPackageManager, InstalledPackageDetails, InstalledPackageReason};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RepositoryQuery<'a> {
    Available(Option<&'a str>),
    Installed,
    Unneeded,
    InstalledSizes(InstalledSizeQuery<'a>),
    InstalledReasons(InstalledReasonQuery<'a>),
    InstalledDetails(&'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstalledSizeQuery<'a> {
    All,
    Package(&'a str),
    RequirementProviders(&'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstalledReasonQuery<'a> {
    Package(&'a str),
    RequiredBy(&'a str),
}

impl DnfPackageManager {
    pub(super) fn parse_user_installed_names(output: &[u8]) -> Result<HashSet<String>> {
        let output =
            std::str::from_utf8(output).context("dnf user-installed output was not UTF-8")?;
        Ok(output
            .lines()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(ToOwned::to_owned)
            .collect())
    }

    /// `--qf` value for `dnf repoquery --userinstalled`. Same dnf5 contract
    /// as [`Self::repository_query_format`]: the row terminator must be the
    /// two-character escape `\n`; a real newline is silently dropped and all
    /// names concatenate into one row.
    pub(super) const USER_INSTALLED_QUERY_FORMAT: &str = "%{name}\\n";

    pub(crate) async fn read_user_installed_names() -> Result<HashSet<String>> {
        // --userinstalled reads the system repo only. An unmatched repo glob
        // would reject a valid local inventory on a host with no configured repos.
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.args([
            "--cacheonly",
            "--setopt=disable_excludes=*",
            "repoquery",
            "--userinstalled",
            "--qf",
            Self::USER_INSTALLED_QUERY_FORMAT,
        ]);
        Self::parse_user_installed_names(&Self::query_output(command).await?)
    }

    pub(crate) async fn installed_package_sizes(
        query: InstalledSizeQuery<'_>,
    ) -> Result<Vec<(String, i64)>> {
        let query_dnf = async || {
            let output = Self::repository_output(RepositoryQuery::InstalledSizes(query)).await?;
            Self::parse_installed_sizes(&output)
        };
        match query {
            InstalledSizeQuery::All => {
                super::inventory::sizes(super::RpmDatabaseSource::System, query_dnf).await
            }
            // DNF owns selector expansion and requirement provider resolution.
            InstalledSizeQuery::Package(_) | InstalledSizeQuery::RequirementProviders(_) => {
                query_dnf().await
            }
        }
    }

    pub(super) fn parse_installed_sizes(output: &[u8]) -> Result<Vec<(String, i64)>> {
        let text = std::str::from_utf8(output).context("DNF installed sizes are not UTF-8")?;
        text.lines()
            .map(|line| {
                let (identity, bytes) = line
                    .split_once('\t')
                    .context("DNF installed size row must contain identity and bytes")?;
                anyhow::ensure!(
                    !identity.is_empty()
                        && !identity
                            .chars()
                            .any(|ch| ch.is_whitespace() || ch.is_control()),
                    "DNF installed size row has an invalid package identity"
                );
                let bytes: i64 = bytes.parse().context("Invalid DNF installed size")?;
                anyhow::ensure!(bytes >= 0, "DNF installed size must not be negative");
                Ok((identity.to_owned(), bytes))
            })
            .collect()
    }

    pub(crate) async fn installed_package_reasons(
        query: InstalledReasonQuery<'_>,
    ) -> Result<Vec<InstalledPackageReason>> {
        let output = Self::repository_output(RepositoryQuery::InstalledReasons(query)).await?;
        Self::parse_installed_reasons(&output)
    }

    pub(super) fn parse_installed_reasons(output: &[u8]) -> Result<Vec<InstalledPackageReason>> {
        let text = std::str::from_utf8(output).context("DNF installed reasons are not UTF-8")?;
        text.lines()
            .map(|line| {
                let (identity, reason) = line
                    .split_once('\t')
                    .context("DNF reason row must contain identity and reason")?;
                anyhow::ensure!(
                    !identity.is_empty()
                        && !identity
                            .chars()
                            .any(|ch| ch.is_whitespace() || ch.is_control()),
                    "DNF reason row has an invalid package identity"
                );
                anyhow::ensure!(
                    !reason.is_empty()
                        && reason.trim() == reason
                        && !reason.chars().any(char::is_control),
                    "DNF reason row has an invalid installation reason"
                );
                Ok(InstalledPackageReason {
                    identity: identity.to_owned(),
                    reason: reason.to_owned(),
                })
            })
            .collect()
    }

    pub(crate) async fn installed_package_details(
        package: &str,
    ) -> Result<Vec<InstalledPackageDetails>> {
        let output = Self::repository_output(RepositoryQuery::InstalledDetails(package)).await?;
        Self::parse_installed_details(&output)
    }

    pub(super) fn parse_installed_details(output: &[u8]) -> Result<Vec<InstalledPackageDetails>> {
        let text = std::str::from_utf8(output).context("DNF installed details are not UTF-8")?;
        text.lines()
            .map(|line| {
                let fields: Vec<_> = line.split('\t').take(5).collect();
                anyhow::ensure!(
                    fields.len() == 4,
                    "DNF installed details require four fields"
                );
                anyhow::ensure!(
                    fields[..3].iter().all(|field| !field.is_empty()
                        && !field
                            .chars()
                            .any(|ch| ch.is_whitespace() || ch.is_control())),
                    "Invalid DNF installed identity fields"
                );
                anyhow::ensure!(
                    !fields[3].is_empty()
                        && fields[3].trim() == fields[3]
                        && !fields[3].chars().any(char::is_control),
                    "Invalid DNF installed reason"
                );
                Ok(InstalledPackageDetails {
                    name: fields[0].to_owned(),
                    version: fields[1].to_owned(),
                    identity: fields[2].to_owned(),
                    reason: fields[3].to_owned(),
                })
            })
            .collect()
    }

    /// Query-format strings for `dnf repoquery --queryformat`.
    ///
    /// dnf5 contract (verified against dnf5 on Fedora 44): field separators
    /// must be real TAB characters (passed through verbatim), but the row
    /// terminator must be the two-character escape `\n`. A real newline
    /// inside the format is silently dropped, concatenating every row into
    /// one mega-row that fails parsing; a literal `\t` escape is passed
    /// through as text instead of a tab, which also fails parsing.
    pub(super) fn repository_query_format(query: &RepositoryQuery<'_>) -> &'static str {
        match query {
            RepositoryQuery::Available(None) => "%{name}.%{arch}\t%{evr}\t%{summary}\\n",
            RepositoryQuery::Available(Some(_)) => {
                "%{name}.%{arch}\t%{evr}\t%{repoid}\t%{summary}\\n"
            }
            RepositoryQuery::InstalledSizes(_) => "%{full_nevra}\t%{installsize}\\n",
            RepositoryQuery::InstalledReasons(_) => "%{full_nevra}\t%{reason}\\n",
            RepositoryQuery::InstalledDetails(_) => "%{name}\t%{evr}\t%{full_nevra}\t%{reason}\\n",
            RepositoryQuery::Installed | RepositoryQuery::Unneeded => {
                "%{name}\t%{arch}\t%{evr}\t%{repoid}\\n"
            }
        }
    }

    pub(super) async fn repository_output(query: RepositoryQuery<'_>) -> Result<Vec<u8>> {
        Self::query_output(Self::repository_command(query)?).await
    }

    pub(super) fn repository_command(
        query: RepositoryQuery<'_>,
    ) -> Result<tokio::process::Command> {
        let args = Self::repository_query_args(query)?;
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.args(args);
        Ok(command)
    }

    pub(super) fn repository_query_args(query: RepositoryQuery<'_>) -> Result<Vec<String>> {
        let query_format = Self::repository_query_format(&query);
        let selection = match query {
            RepositoryQuery::Available(_) => "--available",
            RepositoryQuery::Installed
            | RepositoryQuery::InstalledSizes(_)
            | RepositoryQuery::InstalledReasons(_)
            | RepositoryQuery::InstalledDetails(_) => "--installed",
            RepositoryQuery::Unneeded => "--unneeded",
        };
        let mut args = Vec::new();
        // Installed and orphan queries are cached reads. Their callers own any
        // explicit sync; repoquery must not refresh metadata behind a read.
        if matches!(
            query,
            RepositoryQuery::Installed | RepositoryQuery::Unneeded
        ) {
            args.push("--cacheonly".to_owned());
        }
        // Installed records describe what is on disk, including an older
        // build excluded from repository selection. DNF still selects the
        // upgrades using the configured policy.
        if matches!(
            query,
            RepositoryQuery::Installed
                | RepositoryQuery::InstalledSizes(_)
                | RepositoryQuery::InstalledReasons(_)
                | RepositoryQuery::InstalledDetails(_)
        ) {
            args.push("--setopt=disable_excludes=*".to_owned());
        }
        args.extend(["repoquery", selection, "--queryformat", query_format].map(str::to_owned));
        if matches!(
            query,
            RepositoryQuery::Available(_) | RepositoryQuery::Installed
        ) {
            args.push("--latest-limit=1".to_owned());
        }
        if matches!(query, RepositoryQuery::Available(None)) {
            args.push(format!("--arch={},noarch", std::env::consts::ARCH));
        }
        let package = match query {
            RepositoryQuery::Available(package) => package,
            RepositoryQuery::InstalledSizes(InstalledSizeQuery::Package(package))
            | RepositoryQuery::InstalledReasons(InstalledReasonQuery::Package(package))
            | RepositoryQuery::InstalledDetails(package) => Some(package),
            RepositoryQuery::InstalledSizes(InstalledSizeQuery::RequirementProviders(package)) => {
                args.push("--providers-of=requires".to_owned());
                Some(package)
            }
            RepositoryQuery::InstalledReasons(InstalledReasonQuery::RequiredBy(package)) => {
                Self::validate_query_selector(package)?;
                args.push(format!("--whatrequires={package}"));
                None
            }
            RepositoryQuery::Installed
            | RepositoryQuery::Unneeded
            | RepositoryQuery::InstalledSizes(InstalledSizeQuery::All) => None,
        };
        if let Some(name) = package {
            Self::validate_query_selector(name)?;
            args.push(name.to_owned());
        }
        Ok(args)
    }

    /// Validate a DNF package name, architecture identity, or full NEVRA.
    /// RPM version syntax is local to this backend; generic package validators
    /// continue to reject epochs and RPM prerelease/postrelease modifiers.
    pub fn validate_query_selector(selector: &str) -> Result<()> {
        if !selector.contains([':', '~', '^']) {
            return crate::core::security::validate_package_name(selector).map_err(Into::into);
        }
        let (nvr, architecture) = selector
            .rsplit_once('.')
            .context("DNF selector lacks architecture")?;
        let (nv, release) = nvr.rsplit_once('-').context("DNF selector lacks release")?;
        let (name, version) = nv.rsplit_once('-').context("DNF selector lacks version")?;
        crate::core::security::validate_package_name(name)?;
        crate::core::security::validate_package_name(architecture)?;
        anyhow::ensure!(
            [name, architecture].iter().all(|field| field
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+._-".contains(&byte))),
            "Invalid DNF selector name or architecture"
        );
        let version = if let Some((epoch, version)) = version.split_once(':') {
            anyhow::ensure!(
                !epoch.is_empty() && epoch.bytes().all(|byte| byte.is_ascii_digit()),
                "Invalid DNF selector epoch"
            );
            epoch
                .parse::<u32>()
                .context("DNF selector epoch exceeds RPM range")?;
            version
        } else {
            version
        };
        for field in [version, release] {
            anyhow::ensure!(
                !field.is_empty()
                    && field.len() <= 128
                    && field
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._+~^".contains(&byte)),
                "Invalid DNF selector version or release"
            );
        }
        Ok(())
    }

    /// Validate DNF install selectors without allowing unsealed local RPMs.
    #[doc(hidden)]
    pub fn validate_install_selectors(packages: &[String]) -> Result<()> {
        reject_unsealed_local_rpm_targets(packages)?;
        Self::validate_package_selectors(packages)
    }

    /// Validate operands passed to a native DNF package command.
    #[doc(hidden)]
    pub fn validate_package_selectors(packages: &[String]) -> Result<()> {
        packages
            .iter()
            .try_for_each(|package| Self::validate_query_selector(package))
    }
}

/// DNF accepts local RPM filenames as install operands. OMG does not yet seal
/// RPM inputs across sudo re-exec the way it does Arch and Debian archives, so
/// accepting one here would bypass the local-archive consent and immutable
/// handoff boundary.
pub(super) fn reject_unsealed_local_rpm_targets(packages: &[String]) -> Result<()> {
    for package in packages {
        let is_rpm = package
            .rsplit_once('.')
            .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("rpm"));
        anyhow::ensure!(
            !is_rpm && !package.contains('/') && !package.contains('\\'),
            "Local RPM installation is not supported securely yet: '{package}'. Install repository packages by name; local RPM support requires a sealed archive handoff"
        );
    }
    Ok(())
}
