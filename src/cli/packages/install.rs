//! Install functionality for packages

use anyhow::Result;

use super::dispatch_backend;

mod picker;

/// Maximum number of user-selected AUR replacement hops before aborting.
/// Each accepted suggestion re-enters the install flow for one package; the
/// bound turns a pathological suggestion chain into a clean error instead of
/// an unbounded interactive loop.
pub(crate) const MAX_REPLACEMENT_HOPS: u32 = 3;

pub(crate) async fn enforce_install_policy(
    policy: &crate::core::security::SecurityPolicy,
    scanner: &dyn crate::core::security::vulnerability::VulnerabilitySource,
    name: &str,
    version: &crate::package_managers::types::Version,
    origin: crate::package_managers::types::SecurityOrigin,
    license: Option<&str>,
) -> Result<()> {
    use crate::core::security::policy::AdvisoryRequirement;
    use crate::core::security::vulnerability::{
        AssessmentUse, PackageAssessment, UnknownCoverage, validate_assessment_inventory,
    };
    use crate::package_managers::VersionDisplay;
    policy.check_source(name, &origin, license)?;
    let packages = [crate::package_managers::types::SecurityPackage {
        origin,
        name: name.to_owned(),
        version: version.version_string(),
        advisory_source: None,
        architecture: None,
        description: String::new(),
        licenses: license.into_iter().map(str::to_owned).collect(),
    }];
    let prepared_arch_admission = cfg!(feature = "arch")
        && crate::package_managers::resolve_backend()? == crate::package_managers::Backend::Arch;
    if policy.advisory_requirement == AdvisoryRequirement::FreshSnapshot && !prepared_arch_admission
    {
        return Err(crate::core::security::PolicyError::PreparedAdmissionRequired.into());
    }
    let explicit_policy = *policy != crate::core::security::SecurityPolicy::default();
    let defer_to_prepared_arch = prepared_arch_admission
        && policy.advisory_requirement == AdvisoryRequirement::FreshSnapshot;
    let assessments = if defer_to_prepared_arch {
        vec![PackageAssessment::unknown(
            packages[0].clone(),
            UnknownCoverage::NotRequested,
        )]
    } else if policy.advisory_requirement == AdvisoryRequirement::Optional {
        if explicit_policy && policy.minimum_grade > crate::core::security::SecurityGrade::Risk {
            match scanner
                .assess_packages(&packages, AssessmentUse::Admission)
                .await
            {
                Ok(assessments) => assessments,
                Err(error) => {
                    tracing::warn!(
                        package = %name,
                        %error,
                        "Optional advisory check unavailable under explicit policy; continuing without findings"
                    );
                    vec![PackageAssessment::unknown(
                        packages[0].clone(),
                        UnknownCoverage::EvidenceUnavailable,
                    )]
                }
            }
        } else {
            vec![PackageAssessment::unknown(
                packages[0].clone(),
                UnknownCoverage::NotRequested,
            )]
        }
    } else {
        scanner
            .assess_packages(&packages, AssessmentUse::Admission)
            .await?
    };
    validate_assessment_inventory(&packages, &assessments)?;
    if prepared_arch_admission {
        // Source policy was checked above. Only the resolved native transaction
        // can accept findings; explicit review still validates this inventory.
        policy.validate_advisory_scope()?;
    } else {
        policy.check_assessments(&assessments)?;
    }
    Ok(())
}

#[cfg(feature = "arch")]
mod arch;
#[cfg(feature = "debian")]
mod debian;
mod generic;

/// Install packages from repositories or AUR
///
/// # Arguments
/// * `packages` - Package names to install
/// * `yes` - Skip confirmation prompts
/// * `dry_run` - Show what would be installed without actually installing
/// * `allow_local_file` - Explicit consent for privileged local archive installation
pub async fn install(
    packages: &[String],
    yes: bool,
    dry_run: bool,
    allow_local_file: bool,
) -> Result<()> {
    let packages = if packages.is_empty() {
        use std::io::IsTerminal as _;

        anyhow::ensure!(
            std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
            "No packages specified; run `omg install` in a terminal to search, or provide package names"
        );
        crate::cli::modern_ui::print_info("Loading package names...");
        let candidates = crate::cli::commands::available_package_names().await?;
        let selected = tokio::task::spawn_blocking(move || picker::choose(candidates)).await??;
        let Some(package) = selected else {
            crate::cli::modern_ui::print_warning("Installation cancelled");
            return Ok(());
        };
        vec![package]
    } else {
        deduplicate_packages(packages)
    };
    install_with_replacement_budget(
        &packages,
        yes,
        dry_run,
        allow_local_file,
        MAX_REPLACEMENT_HOPS,
        MutationConfirmation::Required,
    )
    .await
}

pub(crate) fn deduplicate_packages(packages: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::with_capacity(packages.len());
    packages
        .iter()
        .filter(|package| seen.insert(package.as_str()))
        .cloned()
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MutationConfirmation {
    Required,
    #[cfg(feature = "arch")]
    AlreadyConfirmed,
}

/// Entry point with an explicit interactive-replacement budget.
///
/// Each user-accepted suggestion re-enters the install flow for one package;
/// the budget turns a pathological suggestion chain into a clean error.
async fn install_with_replacement_budget(
    packages: &[String],
    yes: bool,
    dry_run: bool,
    allow_local_file: bool,
    replacement_hops: u32,
    confirmation: MutationConfirmation,
) -> Result<()> {
    if packages.is_empty() {
        anyhow::bail!("No packages specified");
    }

    validate_install_request(packages, allow_local_file)?;
    crate::package_managers::resolve_backend()?;

    if dry_run {
        return install_dry_run(packages).await;
    }

    #[cfg(unix)]
    let pinned = crate::core::security::artifact::SnapshotInputs::capture(packages)?;
    #[cfg(unix)]
    let packages = pinned.targets.as_slice();

    if confirmation == MutationConfirmation::Required
        && !super::common::confirm_package_mutation("installation", packages.len(), yes).await?
    {
        crate::cli::modern_ui::print_warning("Installation cancelled");
        return Ok(());
    }

    #[cfg(feature = "arch")]
    if super::mock_arch_backend()? {
        return arch::install(packages, yes, replacement_hops).await;
    }

    dispatch_backend! {
        debian: { let _ = (yes, replacement_hops); debian::install(packages).await },
        arch: { arch::install(packages, yes, replacement_hops).await },
        generic: { let _ = (yes, replacement_hops); generic::install(packages).await },
    }
}

pub(crate) fn validate_install_request(packages: &[String], allow_local_file: bool) -> Result<()> {
    crate::core::security::ensure_local_archive_consent(packages, allow_local_file)?;
    match crate::core::env::distro::detect_distro() {
        crate::core::env::distro::Distro::Debian | crate::core::env::distro::Distro::Ubuntu => {
            crate::core::security::validate_debian_package_names_or_files(packages)?;
        }
        crate::core::env::distro::Distro::Arch => {
            crate::core::security::validate_package_names_or_files(packages)?;
        }
        #[cfg(feature = "fedora")]
        crate::core::env::distro::Distro::Fedora => {
            crate::package_managers::DnfPackageManager::validate_install_selectors(packages)?;
        }
        _ => {
            crate::core::security::validate_package_names(packages)?;
        }
    }
    Ok(())
}

async fn install_dry_run(packages: &[String]) -> Result<()> {
    #[cfg(feature = "fedora")]
    if crate::package_managers::resolve_backend()? == crate::package_managers::Backend::Fedora {
        let preview = crate::package_managers::DnfPackageManager::preview_install(packages).await?;
        crate::cli::modern_ui::print_phase_header("📋", "Install Preview", "dry run");
        super::common::print_dnf_preview(&preview);
        crate::cli::ui::print_dry_run_footer();
        return Ok(());
    }

    #[cfg(feature = "arch")]
    if super::mock_arch_backend()? {
        return arch::install_dry_run(packages).await;
    }

    dispatch_backend! {
        debian: { debian::install_dry_run(packages).await },
        arch: { arch::install_dry_run(packages).await },
        generic: { generic::install_dry_run(packages).await },
    }
}

#[cfg(test)]
mod tests {
    use super::{deduplicate_packages, validate_install_request};

    #[test]
    fn install_targets_are_validated_before_backend_dispatch() {
        let error = validate_install_request(&["invalid\nname".to_string()], false)
            .expect_err("invalid target must fail at the command boundary");
        assert!(error.to_string().contains("Invalid"));
    }

    #[test]
    fn duplicate_install_targets_are_processed_once_in_request_order() {
        let packages = vec!["alpha".to_string(), "beta".to_string(), "alpha".to_string()];
        assert_eq!(deduplicate_packages(&packages), ["alpha", "beta"]);
    }

    #[test]
    #[serial_test::serial]
    fn explicit_policy_with_optional_advisories_still_enforces_scanner_findings() {
        use std::future::Future;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::core::security::policy::AdvisoryRequirement;
        use crate::core::security::scan::{
            AdvisoryProvenance, FindingApplicability, InstalledIdentity, Vulnerability,
        };
        use crate::core::security::vulnerability::{
            AssessmentUse, PackageAssessment, PackageCoverage, VulnerabilityError,
            VulnerabilitySource,
        };
        use crate::core::security::{PolicyError, SecurityGrade, SecurityPolicy};
        use crate::package_managers::types::{SecurityOrigin, SecurityPackage};

        #[derive(Clone, Copy)]
        enum StubOutcome {
            Vulnerable,
            Unavailable,
        }

        struct StubScanner {
            calls: AtomicUsize,
            outcome: StubOutcome,
        }

        impl VulnerabilitySource for StubScanner {
            fn assess_packages<'a>(
                &'a self,
                packages: &'a [SecurityPackage],
                _use_case: AssessmentUse,
            ) -> Pin<
                Box<
                    dyn Future<
                            Output = std::result::Result<
                                Vec<PackageAssessment>,
                                VulnerabilityError,
                            >,
                        > + Send
                        + 'a,
                >,
            > {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let outcome = self.outcome;
                Box::pin(async move {
                    match outcome {
                        StubOutcome::Unavailable => Err(VulnerabilityError::Unavailable {
                            reason: "offline fixture".into(),
                        }),
                        StubOutcome::Vulnerable => Ok(packages
                            .iter()
                            .cloned()
                            .map(|package| PackageAssessment {
                                findings: vec![Vulnerability {
                                    id: "CVE-2026-0001".into(),
                                    summary: "Test vulnerability".into(),
                                    score: None,
                                    advisory_severity: None,
                                    native_advisory: None,
                                    applicability: FindingApplicability::Applicable,
                                    affected_installed: vec![InstalledIdentity::from(&package)],
                                }],
                                package,
                                coverage: PackageCoverage::Assessed {
                                    provenance: AdvisoryProvenance::Osv {
                                        ecosystem: "fixture".into(),
                                    },
                                },
                            })
                            .collect()),
                    }
                })
            }
        }

        temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build install policy test runtime");
            let version = crate::package_managers::parse_version_or_zero("1.0-1");
            let origin = SecurityOrigin::DistributionPackage;

            // Default policy skips the scanner so offline test-mode installs stay network-free.
            let default_scanner = StubScanner {
                calls: AtomicUsize::new(0),
                outcome: StubOutcome::Vulnerable,
            };
            let default_policy = SecurityPolicy::default();
            runtime
                .block_on(super::enforce_install_policy(
                    &default_policy,
                    &default_scanner,
                    "demo",
                    &version,
                    origin.clone(),
                    Some("MIT"),
                ))
                .expect("default permissive policy should not fail on skipped optional scan");
            assert_eq!(default_scanner.calls.load(Ordering::SeqCst), 0);

            // Explicit policy with minimum_grade > Risk must invoke the scanner even under Optional.
            let explicit_scanner = StubScanner {
                calls: AtomicUsize::new(0),
                outcome: StubOutcome::Vulnerable,
            };
            let explicit_policy = SecurityPolicy {
                minimum_grade: SecurityGrade::Verified,
                advisory_requirement: AdvisoryRequirement::Optional,
                ..SecurityPolicy::default()
            };
            let err = runtime
                .block_on(super::enforce_install_policy(
                    &explicit_policy,
                    &explicit_scanner,
                    "demo",
                    &version,
                    origin.clone(),
                    Some("MIT"),
                ))
                .expect_err("explicit policy must reject vulnerable package reported by scanner");
            assert_eq!(explicit_scanner.calls.load(Ordering::SeqCst), 1);
            let policy_err = err
                .downcast_ref::<PolicyError>()
                .expect("explicit policy must return PolicyError");
            assert!(
                policy_err.to_string().contains("below required minimum"),
                "unexpected error: {policy_err}"
            );

            // Under Optional, a scanner outage degrades cleanly to EvidenceUnavailable.
            let offline_scanner = StubScanner {
                calls: AtomicUsize::new(0),
                outcome: StubOutcome::Unavailable,
            };
            runtime
                .block_on(super::enforce_install_policy(
                    &explicit_policy,
                    &offline_scanner,
                    "demo",
                    &version,
                    origin,
                    Some("MIT"),
                ))
                .expect("optional advisory outage degrades cleanly");
            assert_eq!(offline_scanner.calls.load(Ordering::SeqCst), 1);
        });
    }
}
