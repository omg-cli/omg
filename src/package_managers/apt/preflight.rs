//! Pin the requested versions and use the same libapt planner for preview and commit.

use anyhow::{Context, Result, anyhow};
use rust_apt::Cache;

use crate::package_managers::types::{SecurityOrigin, SecurityPackage};

pub(crate) struct AptInstallReview {
    pub(crate) targets: Vec<String>,
    pub(crate) inventory: Vec<SecurityPackage>,
    pub(crate) gaps: Vec<String>,
}

/// Read-only preparation. Never carry a cache or a solver decision across
/// elevation. The committing worker resolves and reviews the exact pins again
/// under its native lock.
pub(crate) fn prepare_install_review(requests: &[String]) -> Result<AptInstallReview> {
    let (_guard, cache) = super::open_cache_inner(&[], false)?;
    prepare_in_cache(&cache, requests)
}

pub(super) fn prepare_in_cache(cache: &Cache, requests: &[String]) -> Result<AptInstallReview> {
    crate::core::security::validate_debian_package_specs(requests)?;
    let (targets, requested) = pin_requests(cache, requests)?;
    plan_apt_install(cache, &targets)?;
    let (inventory, gaps) = super::evidence::review_inventory(cache)?;
    // As with an empty apt-get simulation, review the original subjects
    // when there are no package changes to review.
    Ok(AptInstallReview {
        targets,
        inventory: if inventory.is_empty() {
            requested
        } else {
            inventory
        },
        gaps,
    })
}

/// Keep archive paths in argument order for apt-get. Only repository
/// packages have a candidate in the system cache.
pub(crate) fn pin_mixed_requests(
    requests: &[String],
) -> Result<(Vec<String>, Vec<SecurityPackage>)> {
    crate::core::security::validate_debian_package_names_or_files(requests)?;
    if requests
        .iter()
        .all(|pkg| crate::core::security::is_local_debian_package_file(pkg))
    {
        return Ok((requests.to_vec(), Vec::new()));
    }
    let (_guard, cache) = super::open_cache_inner(&[], false)?;
    pin_requests(&cache, requests)
}

fn pin_requests(cache: &Cache, requests: &[String]) -> Result<(Vec<String>, Vec<SecurityPackage>)> {
    let mut targets = Vec::with_capacity(requests.len());
    let mut requested = Vec::with_capacity(requests.len());
    for request in requests {
        if crate::core::security::is_local_debian_package_file(request) {
            targets.push(request.clone());
            continue;
        }
        let (selector, pin) = request
            .split_once('=')
            .map_or((request.as_str(), None), |(name, version)| {
                (name, Some(version))
            });
        let version = cache
            .get(selector)
            .and_then(|package| match pin {
                Some(pin) => package.get_version(pin),
                None => package.candidate(),
            })
            .with_context(|| format!("No installable APT candidate for: {request}"))?;
        // Keep the exact Debian version text, including epoch and revision.
        let (target, subject) = apt_target(selector, pin.unwrap_or_else(|| version.version()));
        targets.push(target);
        requested.push(subject);
    }

    Ok((targets, requested))
}

pub(crate) fn apt_package_identity(selector: &str) -> (&str, Option<&str>) {
    selector
        .split_once(':')
        .map_or((selector, None), |(name, arch)| (name, Some(arch)))
}

pub(crate) fn apt_subject(
    name: &str,
    version: &str,
    architecture: Option<&str>,
) -> SecurityPackage {
    SecurityPackage {
        name: name.to_owned(),
        version: version.to_owned(),
        description: String::new(),
        origin: SecurityOrigin::DistributionPackage,
        architecture: architecture.map(str::to_owned),
        advisory_source: None,
        licenses: Vec::new(),
    }
}

pub(crate) fn apt_target(selector: &str, version: &str) -> (String, SecurityPackage) {
    // Bind the version to the lookup selector. APT's pretty metadata name
    // may omit an explicit native architecture qualifier.
    let (name, architecture) = apt_package_identity(selector);
    (
        format!("{selector}={version}"),
        apt_subject(name, version, architecture),
    )
}

pub(super) fn plan_apt_install(cache: &Cache, requests: &[String]) -> Result<()> {
    crate::core::security::validate_debian_package_specs(requests)?;
    // Select every explicit version before automatic dependencies are marked.
    for request in requests {
        let (name, pin) = request
            .split_once('=')
            .map_or((request.as_str(), None), |(name, version)| {
                (name, Some(version))
            });
        let package = cache
            .get(name)
            .with_context(|| format!("Package not found: {name}"))?;
        if let Some(pin) = pin {
            package
                .get_version(pin)
                .with_context(|| format!("APT version {pin} is not available for {name}"))?
                .set_candidate();
        }
        anyhow::ensure!(package.candidate().is_some(), "No APT candidate for {name}");
    }
    for request in requests {
        let name = request
            .split_once('=')
            .map_or(request.as_str(), |(name, _)| name);
        let package = cache
            .get(name)
            .with_context(|| format!("Package not found: {name}"))?;
        anyhow::ensure!(
            package.mark_install(true, true),
            "APT could not mark {name} for installation"
        );
        package.protect();
    }
    cache
        .resolve(true)
        .map_err(|error| anyhow!("APT resolve error: {error:?}"))?;
    for request in requests {
        if let Some((name, pin)) = request.split_once('=') {
            let selected = cache
                .get(name)
                .and_then(|package| package.install_version())
                .context("APT pinned request lacks resolved installation version")?;
            anyhow::ensure!(
                selected.version() == pin,
                "APT changed the explicitly requested version for {name}"
            );
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn mixed_requests_preserve_interleaved_paths_and_pins() -> Result<()> {
        let requests = [
            "./first.deb".to_owned(),
            "apt".into(),
            "./second.ddeb".into(),
            "dpkg".into(),
        ];
        let (targets, inventory) = pin_mixed_requests(&requests)?;
        assert_eq!(targets.len(), 4);
        assert_eq!(inventory.len(), 2);
        assert_eq!(targets[0], requests[0]);
        assert_eq!(targets[2], requests[2]);
        assert_eq!(inventory[0].name, "apt");
        assert_eq!(inventory[1].name, "dpkg");
        assert_eq!(targets[1], format!("apt={}", inventory[0].version));
        assert_eq!(targets[3], format!("dpkg={}", inventory[1].version));
        let (repeated, pinned) = pin_mixed_requests(&targets)?;
        assert_eq!(repeated, targets);
        assert_eq!(pinned, inventory);
        assert!(pin_mixed_requests(&["./first.deb".into(), "apt=0:999999-1".into()]).is_err());
        let local = ["./one.deb".to_owned()];
        let (paths, subjects) = pin_mixed_requests(&local)?;
        assert_eq!(paths, local);
        assert!(subjects.is_empty());
        Ok(())
    }

    #[test]
    fn unchanged_install_keeps_exact_requested_identity() -> Result<()> {
        let (_guard, cache) = super::super::open_cache_inner(&[], false)?;
        let installed = cache
            .get("apt")
            .and_then(|pkg| pkg.installed())
            .context("apt must be installed")?;
        let version = installed.version();
        let arch = installed.arch();
        let request = format!("apt:{arch}={version}");
        let review = prepare_in_cache(&cache, std::slice::from_ref(&request))?;
        assert!(cache.get_changes(true).next().is_none());
        assert_eq!(review.targets, [request]);
        assert_eq!(review.inventory, [apt_subject("apt", version, Some(arch))]);
        assert!(review.gaps.is_empty());
        Ok(())
    }
}
