//! The only AUR handoff from sealed build outputs to a native transaction.
//! Official dependencies and archive installs share one mutation lock.

use std::collections::BTreeSet;

use anyhow::{Context, Result};

use super::{AurClient, confirm_prompt};
use crate::config::{AurSecurityProfile, Settings};
use crate::core::security::artifact::ArchiveSnapshot;
use crate::core::sudoloop::SudoLoop;
use crate::package_managers::arch_install::{
    InstallIntent, InstallItem, InstallRequest, InstallTarget, OfficialTarget,
};
use crate::package_managers::aur::{approval, artifact_inspector};

pub(super) static INSTALL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Sealed outputs admitted under the build's actual security profile.
#[derive(Debug)]
pub(crate) struct BuiltPackages {
    pub(super) archives: Vec<ArchiveSnapshot>,
    pub(super) profile: AurSecurityProfile,
    pub(super) requested_outputs: BTreeSet<String>,
}

impl BuiltPackages {
    pub(crate) fn len(&self) -> usize {
        self.archives.len()
    }

    fn require_profile(&self, current: AurSecurityProfile) -> Result<()> {
        anyhow::ensure!(
            current != AurSecurityProfile::Hardened || self.profile == AurSecurityProfile::Hardened,
            "Packages built under the Standard AUR profile cannot be installed under the current Hardened profile; rebuild them under Hardened settings"
        );
        Ok(())
    }
}

fn current_profile() -> Result<AurSecurityProfile> {
    let settings = Settings::load()?;
    settings.aur.validate_security_profile()?;
    Ok(settings.aur.security_profile)
}

/// Keep the originating snapshots alive throughout approval and submission.
struct InspectedInstall<'a> {
    batches: &'a [BuiltPackages],
    inspections: Vec<artifact_inspector::ArtifactInspection>,
    items: Vec<InstallItem>,
}

impl<'a> InspectedInstall<'a> {
    fn prepare(batches: &'a [BuiltPackages], profile: AurSecurityProfile) -> Result<Self> {
        let mut inspections = Vec::new();
        let mut items = Vec::new();
        for batch in batches {
            batch.require_profile(profile)?;
            for snapshot in &batch.archives {
                let inspection =
                    artifact_inspector::inspect_archive(&snapshot.path())?.into_inspection();
                snapshot.verify_sha256(&inspection.archive_sha256)?;
                inspection.enforce_profile(profile)?;
                items.push(InstallItem {
                    target: InstallTarget::Archive(snapshot.handoff()),
                    intent: if batch.requested_outputs.contains(&inspection.package_name) {
                        InstallIntent::Requested
                    } else {
                        InstallIntent::Automatic
                    },
                });
                inspections.push(inspection);
            }
        }
        Ok(Self {
            batches,
            inspections,
            items,
        })
    }

    async fn approve_exceptions(&self) -> Result<()> {
        if let Some(prompt) = approval::exception_prompt(&self.inspections)? {
            let evidence = self
                .inspections
                .iter()
                .flat_map(artifact_inspector::ArtifactInspection::audit_details)
                .collect::<Vec<_>>();
            if !console::user_attended() {
                crate::core::security::audit::record_operation(
                    "aur_privilege_approval",
                    &evidence,
                    "rejected_unattended",
                )?;
                anyhow::bail!(
                    "AUR archive requests privileged system integration, an install hook, setuid/setgid mode, or file capability; attended approval is required"
                );
            }
            if !confirm_prompt(prompt, false).await? {
                crate::core::security::audit::record_operation(
                    "aur_privilege_approval",
                    &evidence,
                    "rejected",
                )?;
                anyhow::bail!("AUR exceptional privilege request was not approved");
            }
            crate::core::security::audit::record_operation(
                "aur_privilege_approval",
                &evidence,
                "approved",
            )?;
        }
        Ok(())
    }

    // Revalidate after waiting for other installations, since the user may
    // have selected a stricter profile while this request was queued.
    fn into_request(self, profile: AurSecurityProfile) -> Result<InstallRequest> {
        for batch in self.batches {
            batch.require_profile(profile)?;
        }
        for inspection in &self.inspections {
            inspection.enforce_profile(profile)?;
        }
        InstallRequest::new(self.items)
    }
}

impl AurClient {
    pub(super) async fn install_official_dependencies(packages: &[OfficialTarget]) -> Result<()> {
        if packages.is_empty() {
            return Ok(());
        }

        let _install_guard = INSTALL_LOCK.lock().await;
        crate::cli::modern_ui::print_info(&format!(
            "Installing official build dependencies: {}",
            packages
                .iter()
                .map(|package| format!("{}/{}", package.repository, package.name))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        let request = InstallRequest::new(
            packages
                .iter()
                .map(|package| InstallItem {
                    target: InstallTarget::Resolved(package.clone()),
                    intent: InstallIntent::Automatic,
                })
                .collect(),
        )?;
        crate::package_managers::arch::install_request(request)
            .await
            .context("Failed to install official AUR build dependencies")
    }

    pub(crate) async fn install_built_packages(
        batches: &[BuiltPackages],
        sudoloop: Option<&SudoLoop>,
    ) -> Result<()> {
        if batches.is_empty() || batches.iter().any(|batch| batch.archives.is_empty()) {
            anyhow::bail!("AUR build produced no package archives to install");
        }
        let inspected = InspectedInstall::prepare(batches, current_profile()?)?;
        inspected.approve_exceptions().await?;
        let _install_guard = INSTALL_LOCK.lock().await;
        if let Some(sl) = sudoloop {
            sl.refresh_now().await;
        }
        let request = inspected.into_request(current_profile()?)?;
        crate::package_managers::arch::install_request(request).await
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use super::super::tests::write_pkg_archive;
    use super::*;

    #[tokio::test]
    async fn empty_builds_never_reach_native_installation() {
        let empty = BuiltPackages {
            archives: Vec::new(),
            profile: AurSecurityProfile::Standard,
            requested_outputs: BTreeSet::new(),
        };
        for batches in [&[][..], std::slice::from_ref(&empty)] {
            let error = AurClient::install_built_packages(batches, None)
                .await
                .expect_err("missing output");
            assert!(error.to_string().contains("no package archives"));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn split_outputs_preserve_install_intent_and_recheck_the_queued_profile() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let mut archives = Vec::new();
        for name in ["demo", "demo-lib"] {
            let path = dir.path().join(format!("{name}-1-1-any.pkg.tar.gz"));
            write_pkg_archive(
                &path,
                &format!("pkgname = {name}\npkgbase = demo\npkgver = 1-1\n"),
                None,
            );
            archives.push(ArchiveSnapshot::capture(&path)?);
        }
        let batches = [BuiltPackages {
            archives,
            profile: AurSecurityProfile::Standard,
            requested_outputs: BTreeSet::from(["demo".to_owned()]),
        }];
        let inspected = InspectedInstall::prepare(&batches, AurSecurityProfile::Standard)?;
        let request = inspected.into_request(AurSecurityProfile::Standard)?;
        assert_eq!(request.items()[0].intent, InstallIntent::Requested);
        assert_eq!(request.items()[1].intent, InstallIntent::Automatic);

        let queued = InspectedInstall::prepare(&batches, AurSecurityProfile::Standard)?;
        let error = queued
            .into_request(AurSecurityProfile::Hardened)
            .expect_err("a queued standard batch needs a new hardened build");
        assert!(error.to_string().contains("Standard AUR profile"));
        Ok(())
    }
}
