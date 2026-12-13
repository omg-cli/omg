//! Fresh RPM inventory reads for audits, software bills of materials and disk usage.

mod reports;

use anyhow::{Context, Result};

use super::{DnfPackageManager, InstalledPackage, RpmDatabaseSource};
use crate::package_managers::types::{SbomPackage, SecurityOrigin, SecurityPackage};

pub(super) async fn read(source: RpmDatabaseSource) -> Result<Vec<SecurityPackage>> {
    read_with_fallback(source, query_dnf).await
}

async fn read_with_fallback(
    source: RpmDatabaseSource,
    fallback: impl AsyncFnOnce() -> Result<Vec<SecurityPackage>>,
) -> Result<Vec<SecurityPackage>> {
    // The audit brackets its advisory query with two independent snapshots.
    // Resolve the configured database each time and bypass the display cache.
    read_snapshot(
        source,
        |path| installed_identities(DnfPackageManager::read_rpm_sqlite(path)?),
        fallback,
    )
    .await
}

pub(super) async fn sbom(source: RpmDatabaseSource) -> Result<Vec<SbomPackage>> {
    read_snapshot(source, reports::sbom, query_rpm_sbom).await
}

pub(super) async fn sizes(
    source: RpmDatabaseSource,
    fallback: impl AsyncFnOnce() -> Result<Vec<(String, i64)>>,
) -> Result<Vec<(String, i64)>> {
    read_snapshot(source, reports::sizes, fallback).await
}

async fn read_snapshot<T: Send + 'static>(
    source: RpmDatabaseSource,
    read: fn(&std::path::Path) -> Result<Vec<T>>,
    fallback: impl AsyncFnOnce() -> Result<Vec<T>>,
) -> Result<Vec<T>> {
    let snapshot = tokio::task::spawn_blocking(move || {
        let path = source.sqlite_path()?.context("RPM backend is not SQLite")?;
        read(&path)
    })
    .await?;
    match snapshot {
        Ok(packages) => Ok(packages),
        Err(error) => {
            tracing::debug!("RPM SQLite inventory unavailable, running system query: {error:#}");
            fallback().await.with_context(|| {
                format!("System inventory query failed after RPM SQLite error: {error:#}")
            })
        }
    }
}

async fn query_rpm_sbom() -> Result<Vec<SbomPackage>> {
    let mut command = DnfPackageManager::rpm_query_command()?;
    command.args(["-qa", "--qf", DnfPackageManager::RPM_SBOM_QUERY_FORMAT]);
    let output = DnfPackageManager::controlled_query_output(
        "RPM",
        command,
        std::time::Duration::from_mins(1),
        None,
    )
    .await?;
    DnfPackageManager::parse_rpm_sbom_inventory(&output)
}

impl DnfPackageManager {
    pub(super) const RPM_SBOM_QUERY_FORMAT: &str = concat!(
        "%{NAME:shescape} %|ARCH?{%{ARCH:shescape}}:{''}| %{EPOCHNUM} ",
        "%{VERSION:shescape} %{RELEASE:shescape} ",
        "%|VENDOR?{%{VENDOR:shescape}}:{''}| %|LICENSE?{%{LICENSE:shescape}}:{''}|\\n",
    );

    pub(super) fn parse_rpm_sbom_inventory(output: &[u8]) -> Result<Vec<SbomPackage>> {
        let output = std::str::from_utf8(output).context("RPM SBOM inventory is not UTF-8")?;
        let fields = shell_words::split(output).context("Invalid quoted RPM SBOM inventory")?;
        let (records, remainder) = fields.as_chunks::<7>();
        anyhow::ensure!(remainder.is_empty(), "Truncated RPM SBOM record");
        let mut inventory = Vec::with_capacity(records.len());
        for [name, architecture, epoch, version, release, vendor, license] in records {
            // Imported RPM keys are trust records rather than installed software.
            if name == "gpg-pubkey" && architecture.is_empty() {
                continue;
            }
            Self::validate_rpm_identity(name, version, release, architecture)?;
            let epoch = Self::rpm_epoch(epoch)?;
            inventory.push(SbomPackage {
                package: SecurityPackage {
                    origin: SecurityOrigin::DistributionPackage,
                    name: name.clone(),
                    version: format!("{epoch}:{version}-{release}"),
                    advisory_source: None,
                    architecture: Some(architecture.clone()),
                    description: String::new(),
                    licenses: (!license.trim().is_empty())
                        .then(|| license.clone())
                        .into_iter()
                        .collect(),
                },
                rpm_vendor: (!vendor.trim().is_empty()).then(|| vendor.clone()),
            });
        }
        Ok(inventory)
    }
}

fn installed_identities(installed: Vec<InstalledPackage>) -> Result<Vec<SecurityPackage>> {
    let mut packages = Vec::with_capacity(installed.len());
    for package in installed {
        if let Some(package) = installed_identity(package)? {
            packages.push(package);
        }
    }
    Ok(packages)
}

fn installed_identity(package: InstalledPackage) -> Result<Option<SecurityPackage>> {
    if package.name == "gpg-pubkey" && package.architecture.is_empty() {
        return Ok(None);
    }
    DnfPackageManager::validate_versioned_fields(&[
        &package.name,
        &package.architecture,
        &package.version,
        &package.release,
    ])?;
    let prefix = if package.version.contains(':') {
        ""
    } else {
        "0:"
    };
    let version = format!("{prefix}{}-{}", package.version, package.release);
    Ok(Some(identity(package.name, package.architecture, version)))
}

async fn query_dnf() -> Result<Vec<SecurityPackage>> {
    let mut command: tokio::process::Command =
        DnfPackageManager::native_package_command("dnf")?.into();
    // Keep every installed build, including packages excluded by repository policy.
    command.args([
        "--cacheonly",
        "--setopt=disable_excludes=*",
        "repoquery",
        "--installed",
        "--queryformat",
        "%{name}\t%{arch}\t%{epoch}:%{version}-%{release}\t%{repoid}\\n",
    ]);
    let output = DnfPackageManager::query_output(command).await?;
    parse_dnf_inventory(&output)
}

fn parse_dnf_inventory(output: &[u8]) -> Result<Vec<SecurityPackage>> {
    // Only this query requires an explicit epoch. Other DNF listings use
    // %{evr}, which can omit zero epochs.
    DnfPackageManager::parse_versioned_packages(output)?
        .into_iter()
        .map(|package| {
            let (epoch, rest) = package
                .version
                .split_once(':')
                .context("Missing DNF epoch")?;
            let (version, release) = rest.rsplit_once('-').context("Missing DNF release")?;
            DnfPackageManager::rpm_epoch(epoch)?;
            DnfPackageManager::validate_rpm_identity(
                &package.name,
                version,
                release,
                &package.architecture,
            )?;
            Ok(identity(
                package.name,
                package.architecture,
                package.version,
            ))
        })
        .collect()
}

const fn identity(name: String, architecture: String, version: String) -> SecurityPackage {
    SecurityPackage {
        origin: SecurityOrigin::DistributionPackage,
        name,
        version,
        advisory_source: None,
        architecture: Some(architecture),
        description: String::new(),
        licenses: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
