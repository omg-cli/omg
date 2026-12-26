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

pub(super) async fn review_install_inventory(
    context_tag: &str,
    policy: &crate::core::security::SecurityPolicy,
    vulnerability_scanner: &crate::core::security::vulnerability::VulnerabilityScanner,
    targets: &[String],
    inventory: &[crate::package_managers::types::SecurityPackage],
    gaps: &[String],
) -> Result<()> {
    if policy.advisory_requirement
        == crate::core::security::policy::AdvisoryRequirement::FreshSnapshot
    {
        return Err(crate::core::security::PolicyError::PreparedAdmissionRequired.into());
    }
    let context = serde_json::to_string(&(context_tag, targets))?;
    let _review = crate::core::security::package_review::review_async(
        inventory,
        &context,
        gaps,
        vulnerability_scanner,
    )
    .await?;
    Ok(())
}

pub(super) fn install_preview_table() -> comfy_table::Table {
    use comfy_table::{Table, modifiers::UTF8_ROUND_CORNERS, presets::UTF8_FULL};

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .apply_modifier(UTF8_ROUND_CORNERS)
        .set_header(vec!["Package", "Version", "Size", "Status"]);
    table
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

    if let Some(invalid) = packages.iter().find(|pkg| {
        pkg.is_empty()
            || pkg
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    }) {
        anyhow::bail!(
            "Invalid package name '{}'",
            crate::cli::style::sanitize_terminal_text(invalid)
        );
    }
    let backend = crate::package_managers::resolve_backend()
        .unwrap_or(crate::package_managers::Backend::Mock);
    validate_install_request_for_backend(packages, allow_local_file, backend)?;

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

fn validate_install_request_for_backend(
    packages: &[String],
    allow_local_file: bool,
    backend: crate::package_managers::Backend,
) -> Result<()> {
    use crate::package_managers::Backend;

    crate::core::security::ensure_local_archive_consent(packages, allow_local_file)?;
    match backend {
        Backend::Debian => {
            crate::core::security::validate_debian_package_names_or_files(packages)?;
        }
        Backend::Arch => {
            crate::core::security::validate_package_names_or_files(packages)?;
        }
        #[cfg(feature = "fedora")]
        Backend::Fedora => {
            crate::package_managers::DnfPackageManager::validate_install_selectors(packages)?;
        }
        Backend::Mock => match crate::core::env::distro::detect_distro() {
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
        },
        _ => {
            crate::core::security::validate_package_names(packages)?;
        }
    }
    Ok(())
}

pub(crate) fn validate_install_request(packages: &[String], allow_local_file: bool) -> Result<()> {
    crate::core::security::ensure_local_archive_consent(packages, allow_local_file)?;
    if let Some(invalid) = packages.iter().find(|pkg| {
        pkg.is_empty()
            || pkg
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    }) {
        anyhow::bail!(
            "Invalid package name '{}'",
            crate::cli::style::sanitize_terminal_text(invalid)
        );
    }
    let backend = crate::package_managers::resolve_backend()
        .unwrap_or(crate::package_managers::Backend::Mock);
    validate_install_request_for_backend(packages, allow_local_file, backend)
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
pub(super) mod test_double {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::core::security::scan::{
        AdvisoryProvenance, FindingApplicability, InstalledIdentity, Vulnerability,
    };
    use crate::core::security::vulnerability::{
        AssessmentUse, PackageAssessment, PackageCoverage, VulnerabilityError, VulnerabilitySource,
    };
    use crate::package_managers::types::SecurityPackage;

    #[derive(Clone, Copy)]
    pub(crate) enum StubOutcome {
        #[cfg(feature = "arch")]
        Clean,
        Vulnerable,
        Unavailable,
    }

    pub(crate) struct StubScanner {
        pub(crate) calls: AtomicUsize,
        pub(crate) outcome: StubOutcome,
    }

    impl StubScanner {
        pub(crate) fn new(outcome: StubOutcome) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                outcome,
            }
        }
    }

    impl VulnerabilitySource for StubScanner {
        fn assess_packages<'a>(
            &'a self,
            packages: &'a [SecurityPackage],
            _use_case: AssessmentUse,
        ) -> Pin<
            Box<
                dyn Future<Output = std::result::Result<Vec<PackageAssessment>, VulnerabilityError>>
                    + Send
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
                    #[cfg(feature = "arch")]
                    StubOutcome::Clean => Ok(packages
                        .iter()
                        .cloned()
                        .map(|package| PackageAssessment {
                            findings: Vec::new(),
                            package,
                            coverage: PackageCoverage::Assessed {
                                provenance: AdvisoryProvenance::Osv {
                                    ecosystem: "fixture".into(),
                                },
                            },
                        })
                        .collect()),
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
}

#[cfg(test)]
mod tests {
    use super::{
        deduplicate_packages, install_preview_table, test_double::StubOutcome,
        test_double::StubScanner, validate_install_request, validate_install_request_for_backend,
    };

    #[test]
    fn install_targets_are_validated_before_backend_dispatch() {
        let error = validate_install_request(&["invalid\nname".to_string()], false)
            .expect_err("invalid target must fail at the command boundary");
        assert!(error.to_string().contains("Invalid"));
    }

    #[tokio::test]
    async fn install_with_replacement_budget_rejects_empty_and_invalid_names() {
        let empty = super::install_with_replacement_budget(
            &[],
            true,
            true,
            false,
            0,
            super::MutationConfirmation::Required,
        )
        .await
        .expect_err("empty package list must fail");
        assert!(empty.to_string().contains("No packages specified"));

        let invalid = super::install_with_replacement_budget(
            &["bad\nname".to_string()],
            true,
            true,
            false,
            0,
            super::MutationConfirmation::Required,
        )
        .await
        .expect_err("control/whitespace package name must fail");
        assert!(invalid.to_string().contains("Invalid package name"));
    }

    #[test]
    fn install_request_validation_matches_resolved_backend() {
        use crate::package_managers::Backend;

        let local_arch = ["/tmp/pkg.pkg.tar.zst".to_string()];
        let local_deb = ["/tmp/pkg.deb".to_string()];
        assert!(validate_install_request_for_backend(&local_arch, true, Backend::Arch).is_ok());
        assert!(validate_install_request_for_backend(&local_deb, true, Backend::Debian).is_ok());
        assert!(
            validate_install_request_for_backend(&["git".to_string()], false, Backend::Mock)
                .is_ok()
        );
        let rendered = install_preview_table().to_string();
        assert!(rendered.contains("Package") && rendered.contains("Status"));
    }

    #[test]
    fn duplicate_install_targets_are_processed_once_in_request_order() {
        let packages = vec!["alpha".to_string(), "beta".to_string(), "alpha".to_string()];
        assert_eq!(deduplicate_packages(&packages), ["alpha", "beta"]);
    }

    #[test]
    #[serial_test::serial]
    fn explicit_policy_with_optional_advisories_still_enforces_scanner_findings() {
        use std::sync::atomic::Ordering;

        use crate::core::security::policy::AdvisoryRequirement;
        use crate::core::security::{PolicyError, SecurityGrade, SecurityPolicy};
        use crate::package_managers::types::SecurityOrigin;

        temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build install policy test runtime");
            let version = crate::package_managers::parse_version_or_zero("1.0-1");
            let origin = SecurityOrigin::DistributionPackage;

            // Default policy skips the scanner so offline test-mode installs stay network-free.
            let default_scanner = StubScanner::new(StubOutcome::Vulnerable);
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
            let explicit_scanner = StubScanner::new(StubOutcome::Vulnerable);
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
            let offline_scanner = StubScanner::new(StubOutcome::Unavailable);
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
