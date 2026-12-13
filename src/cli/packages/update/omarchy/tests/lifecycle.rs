use std::process::ExitStatus;

use anyhow::Result;

use super::super::{
    ArchFlavor, MIN_UPDATE_FREE_BYTES, Outcome, Stage, StageExecutor, UpdateIntent, UpdatePlan,
    check_free_space_bytes, confirm_outcome, coordinator_attended_from, ensure_mutation_context,
    finish_cleanup, native_confirm_update, native_preflight_free_space, plan, require_native_scope,
    stage_command, stage_exit_outcome, statvfs_unit_size, workflow,
};
use crate::package_managers::arch::NativeOmarchyOperation;

#[derive(Default)]
struct ObservedStages {
    stages: Vec<Stage>,
    failure: Option<Stage>,
    decline: Option<Stage>,
    missing_snapshot: bool,
}

impl StageExecutor for ObservedStages {
    async fn execute(&mut self, stage: Stage) -> Result<Outcome> {
        self.stages.push(stage);
        if self.failure == Some(stage) {
            anyhow::bail!("inert stage failure {stage:?}");
        }
        Ok(if self.decline == Some(stage) {
            Outcome::Declined
        } else if self.missing_snapshot && stage == Stage::Snapshot {
            Outcome::Unavailable
        } else {
            Outcome::Success
        })
    }
}

#[tokio::test]
async fn lifecycle_preserves_omarchy_order_with_native_aur() {
    let mut observed = ObservedStages::default();
    workflow(&mut observed, false)
        .await
        .expect("complete inert lifecycle");
    assert_eq!(
        observed.stages,
        [
            Stage::Preflight,
            Stage::MigrationPreflight,
            Stage::Confirm,
            Stage::Authorize,
            Stage::NativePackage(NativeOmarchyOperation::PruneCache),
            Stage::Snapshot,
            Stage::InhibitSleep,
            Stage::DevelopmentCheckout,
            Stage::NativePackage(NativeOmarchyOperation::RefreshKeyrings),
            Stage::NativePackage(NativeOmarchyOperation::UpgradeRepositories),
            Stage::MigrationPreflight,
            Stage::MigrationsPending,
            Stage::RestartShell,
            Stage::Migrations,
            Stage::NativePackage(NativeOmarchyOperation::RemoveOrphans),
            Stage::AnalyzeLog,
            Stage::ClearIndicator,
            Stage::RestartServices,
            Stage::PostUpdateHooks,
            Stage::Mise,
            Stage::NativeAur,
            Stage::VerifyBoot,
            Stage::ReleaseAuthorization,
            Stage::ReleaseInhibitor,
            Stage::RebootPrompt,
        ]
    );
    for stage in observed.stages {
        if let Some((program, _)) = stage_command(stage) {
            assert!(
                ![
                    "yay",
                    "aura",
                    "paru",
                    "omarchy-update-aur-pkgs",
                    "omarchy-update"
                ]
                .contains(&program)
            );
        }
    }
    for stage in [
        Stage::Preflight,
        Stage::Confirm,
        Stage::NativePackage(NativeOmarchyOperation::PruneCache),
        Stage::NativePackage(NativeOmarchyOperation::RefreshKeyrings),
        Stage::NativePackage(NativeOmarchyOperation::UpgradeRepositories),
        Stage::NativePackage(NativeOmarchyOperation::RemoveOrphans),
        Stage::RebootPrompt,
    ] {
        assert!(
            stage_command(stage).is_none(),
            "{stage:?} must execute natively, never via an external helper"
        );
    }
    assert!(stage_command(Stage::NativeAur).is_none());
}

#[test]
fn native_preflight_checks_ten_gib_threshold_and_force_override() {
    let low = check_free_space_bytes(MIN_UPDATE_FREE_BYTES - 1, false)
        .expect_err("below 10 GiB must fail preflight");
    assert!(low.to_string().contains("10 GiB"), "{low:#}");
    assert!(
        low.to_string().contains("OMARCHY_UPDATE_FORCE=1"),
        "{low:#}"
    );
    check_free_space_bytes(MIN_UPDATE_FREE_BYTES, false)
        .expect("exact 10 GiB threshold must succeed");
    check_free_space_bytes(MIN_UPDATE_FREE_BYTES + 1024, false)
        .expect("above 10 GiB threshold must succeed");
    check_free_space_bytes(0, true).expect("OMARCHY_UPDATE_FORCE=1 bypasses free space check");
}

#[tokio::test]
async fn failures_never_report_completion_or_leave_lifecycle_cleanup_out() {
    for failure in [
        Stage::Authorize,
        Stage::InhibitSleep,
        Stage::DevelopmentCheckout,
        Stage::NativePackage(NativeOmarchyOperation::RefreshKeyrings),
        Stage::NativePackage(NativeOmarchyOperation::UpgradeRepositories),
        Stage::MigrationsPending,
        Stage::Migrations,
        Stage::NativePackage(NativeOmarchyOperation::RemoveOrphans),
        Stage::AnalyzeLog,
        Stage::ClearIndicator,
        Stage::RestartServices,
        Stage::PostUpdateHooks,
        Stage::NativeAur,
        Stage::VerifyBoot,
        Stage::ReleaseAuthorization,
        Stage::ReleaseInhibitor,
    ] {
        let mut observed = ObservedStages {
            failure: Some(failure),
            ..ObservedStages::default()
        };
        let error = workflow(&mut observed, true)
            .await
            .expect_err("critical stage failure");
        assert!(format!("{error:#}").contains("inert stage failure"));
        assert!(
            observed.stages.contains(&Stage::ReleaseAuthorization),
            "{failure:?}"
        );
        if observed.stages.contains(&Stage::InhibitSleep) {
            assert!(
                observed.stages.contains(&Stage::ReleaseInhibitor),
                "{failure:?}"
            );
        }
        assert!(
            !observed.stages.contains(&Stage::RebootPrompt),
            "{failure:?}"
        );
    }
    for failure in [Stage::Preflight, Stage::MigrationPreflight] {
        let mut observed = ObservedStages {
            failure: Some(failure),
            ..ObservedStages::default()
        };
        workflow(&mut observed, false)
            .await
            .expect_err("preflight refusal");
        assert!(!observed.stages.contains(&Stage::Authorize));
    }
}

#[tokio::test]
async fn workflow_retains_operation_and_all_cleanup_failures() {
    struct FailingStages {
        events: Vec<Stage>,
    }

    impl StageExecutor for FailingStages {
        async fn execute(&mut self, stage: Stage) -> Result<Outcome> {
            self.events.push(stage);
            match stage {
                Stage::NativePackage(NativeOmarchyOperation::UpgradeRepositories) => {
                    anyhow::bail!("official package operation failed")
                }
                Stage::ReleaseAuthorization => {
                    anyhow::bail!("authorization release failed")
                }
                Stage::ReleaseInhibitor => anyhow::bail!("sleep inhibitor release failed"),
                _ => Ok(Outcome::Success),
            }
        }
    }

    let mut observed = FailingStages { events: Vec::new() };
    let error = workflow(&mut observed, true)
        .await
        .expect_err("operation and both releases fail");
    for stage in [Stage::ReleaseAuthorization, Stage::ReleaseInhibitor] {
        assert_eq!(
            observed
                .events
                .iter()
                .filter(|event| **event == stage)
                .count(),
            1,
            "{stage:?} must be attempted once despite the other failures"
        );
    }
    assert!(
        !observed.events.contains(&Stage::RebootPrompt),
        "failed operation and cleanup cannot invite reboot"
    );
    let diagnostic = format!("{error:#}");
    for failure in [
        "official package operation failed",
        "authorization release failed",
        "sleep inhibitor release failed",
    ] {
        assert!(
            diagnostic.contains(failure),
            "returned error lost {failure:?}: {diagnostic}"
        );
    }
}

#[tokio::test]
async fn optional_failures_do_not_skip_native_aur_or_boot_verification() {
    for failure in [
        Stage::NativePackage(NativeOmarchyOperation::PruneCache),
        Stage::Snapshot,
        Stage::RestartShell,
        Stage::Mise,
    ] {
        let mut observed = ObservedStages {
            failure: Some(failure),
            ..ObservedStages::default()
        };
        workflow(&mut observed, true)
            .await
            .expect("optional stage permits completion");
        assert!(observed.stages.contains(&Stage::NativeAur));
        assert!(observed.stages.contains(&Stage::VerifyBoot));
        assert_eq!(observed.stages.last(), Some(&Stage::RebootPrompt));
    }
    let mut observed = ObservedStages {
        missing_snapshot: true,
        decline: Some(Stage::MigrationsPending),
        ..ObservedStages::default()
    };
    workflow(&mut observed, true)
        .await
        .expect("no snapshot and no pending migration");
    assert!(!observed.stages.contains(&Stage::RestartShell));
    assert!(!observed.stages.contains(&Stage::Confirm));
}

#[tokio::test]
async fn declined_confirmation_has_no_authorization_or_mutating_stages() {
    let mut observed = ObservedStages {
        decline: Some(Stage::Confirm),
        ..ObservedStages::default()
    };
    workflow(&mut observed, false)
        .await
        .expect("declined update");
    assert_eq!(
        observed.stages,
        [Stage::Preflight, Stage::MigrationPreflight, Stage::Confirm]
    );
}

#[test]
fn mutation_context_never_allows_the_test_harness_to_run_host_helpers() {
    let error = ensure_mutation_context().expect_err("unit test mutation guard");
    assert!(error.to_string().contains("test/development mode"));
}

#[test]
fn omarchy_full_updates_include_distro_coordination() {
    for yes in [false, true] {
        assert_eq!(
            plan(
                ArchFlavor::Omarchy,
                UpdateIntent::Standard {
                    yes,
                    no_sync: false,
                },
            )
            .expect("a full Omarchy update is supported"),
            UpdatePlan::Omarchy { yes },
            "full updates must run Omarchy's surrounding update lifecycle"
        );
    }
}

#[test]
fn normal_arch_preserves_native_update_modes() {
    for intent in [
        UpdateIntent::Check,
        UpdateIntent::DryRun,
        UpdateIntent::AurOnly,
        UpdateIntent::Standard {
            yes: false,
            no_sync: false,
        },
        UpdateIntent::Standard {
            yes: true,
            no_sync: true,
        },
    ] {
        assert_eq!(
            plan(ArchFlavor::Arch, intent).expect("native Arch update mode"),
            UpdatePlan::Native,
            "normal Arch must retain its existing behavior for {intent:?}"
        );
    }
    require_native_scope(ArchFlavor::Arch).expect("fast and turbo stay native on ordinary Arch");
}

#[test]
fn omarchy_read_only_and_aur_only_requests_never_run_system_stages() {
    for intent in [
        UpdateIntent::Check,
        UpdateIntent::DryRun,
        UpdateIntent::AurOnly,
    ] {
        assert_eq!(
            plan(ArchFlavor::Omarchy, intent).expect("scoped native operation"),
            UpdatePlan::Native,
            "{intent:?} must not invoke the mutating Omarchy coordinator"
        );
    }
}

#[test]
fn omarchy_refuses_cached_and_official_only_modes_before_mutation() {
    let intent = UpdateIntent::Standard {
        yes: false,
        no_sync: true,
    };
    assert!(
        plan(ArchFlavor::Omarchy, intent).is_err(),
        "{intent:?} cannot silently widen into a refreshing full Omarchy update"
    );
    assert!(
        require_native_scope(ArchFlavor::Omarchy).is_err(),
        "fast and turbo cannot omit Omarchy system stages"
    );
}

#[test]
fn cleanup_composition_preserves_values_and_primary_os_cause() {
    assert_eq!(
        finish_cleanup(Ok(17), Ok(())).expect("successful operation"),
        17
    );
    let cleanup = finish_cleanup(Ok(17), Err(anyhow::anyhow!("lease release failed")))
        .expect_err("cleanup failure prevents success");
    assert!(format!("{cleanup:#}").contains("lease release failed"));
    for cleanup in [Ok(()), Err(anyhow::anyhow!("terminal restoration failed"))] {
        let failed_cleanup = cleanup.is_err();
        let primary: Result<usize> =
            Err(std::io::Error::from_raw_os_error(nix::libc::ECHILD).into());
        let error = finish_cleanup(primary, cleanup).expect_err("primary wait failed");
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .expect("original OS error remains the cause")
                .raw_os_error(),
            Some(nix::libc::ECHILD)
        );
        assert_eq!(
            format!("{error:#}").contains("terminal restoration failed"),
            failed_cleanup
        );
    }
}

#[test]
fn coordinator_attended_from_respects_outer_attendance_env() {
    use std::ffi::OsStr;

    assert!(coordinator_attended_from(Some(OsStr::new("1")), false));
    assert!(!coordinator_attended_from(Some(OsStr::new("0")), true));
    assert!(coordinator_attended_from(None, true));
    assert!(!coordinator_attended_from(None, false));
    assert!(coordinator_attended_from(Some(OsStr::new("other")), true));
    assert!(!coordinator_attended_from(Some(OsStr::new("other")), false));
}

#[test]
fn native_confirm_update_declines_when_unattended() {
    assert_eq!(native_confirm_update(false).unwrap(), Outcome::Declined);
}

#[test]
fn native_preflight_free_space_covers_statvfs_and_force_paths() {
    assert_eq!(statvfs_unit_size(4096, 512), 4096);
    assert_eq!(statvfs_unit_size(0, 4096), 4096);
    let _ = temp_env::with_var(
        "OMARCHY_UPDATE_FORCE",
        None::<&str>,
        native_preflight_free_space,
    );
    temp_env::with_var("OMARCHY_UPDATE_FORCE", Some("1"), || {
        assert!(native_preflight_free_space().is_ok());
    });
}

#[test]
fn confirm_outcome_maps_user_choice() {
    assert_eq!(confirm_outcome(true), Outcome::Success);
    assert_eq!(confirm_outcome(false), Outcome::Declined);
}

#[test]
fn stage_exit_outcome_maps_declined_unavailable_and_errors() {
    use std::os::unix::process::ExitStatusExt;

    assert_eq!(
        stage_exit_outcome(
            Stage::MigrationsPending,
            ExitStatus::from_raw(1 << 8),
            "omarchy-migrate",
        )
        .unwrap(),
        Outcome::Declined
    );
    assert_eq!(
        stage_exit_outcome(
            Stage::Snapshot,
            ExitStatus::from_raw(127 << 8),
            "omarchy-snapshot",
        )
        .unwrap(),
        Outcome::Unavailable
    );
    assert!(
        stage_exit_outcome(
            Stage::DevelopmentCheckout,
            ExitStatus::from_raw(2 << 8),
            "omarchy-update-dev",
        )
        .is_err()
    );
}
