use anyhow::{Context, Result};

use crate::cli::packages::common::try_daemon_list_updates;
use crate::cli::{modern_ui, style, ui};
use crate::core::history::PackageChange;
use crate::core::security::{PolicyError, SecurityPolicy};
use crate::package_managers::{
    get_package_manager,
    types::{SecurityOrigin, UpdateInfo, Version},
};

/// Hard bounds for `OMG_AUR_PARALLEL`: builds are process-heavy (makepkg
/// spawns compilers), so fan-out beyond a handful helps nobody and starves
/// the machine at the top end.
const MIN_AUR_BUILD_CONCURRENCY: usize = 1;
const MAX_AUR_BUILD_CONCURRENCY: usize = 8;

/// Parse the `OMG_AUR_PARALLEL` override, clamping to `[1, 8]` and warning on
/// invalid input instead of silently substituting the default.
fn aur_build_concurrency(raw: Option<&str>, configured_default: usize) -> usize {
    let configured_default =
        configured_default.clamp(MIN_AUR_BUILD_CONCURRENCY, MAX_AUR_BUILD_CONCURRENCY);
    let Some(raw) = raw else {
        return configured_default;
    };
    match raw.parse::<usize>() {
        Ok(parsed) if (MIN_AUR_BUILD_CONCURRENCY..=MAX_AUR_BUILD_CONCURRENCY).contains(&parsed) => {
            parsed
        }
        Ok(parsed) => {
            let clamped = parsed.clamp(MIN_AUR_BUILD_CONCURRENCY, MAX_AUR_BUILD_CONCURRENCY);
            tracing::warn!(
                "OMG_AUR_PARALLEL={parsed} is outside {MIN_AUR_BUILD_CONCURRENCY}..={MAX_AUR_BUILD_CONCURRENCY}; clamping to {clamped}"
            );
            clamped
        }
        Err(error) => {
            tracing::warn!(
                "OMG_AUR_PARALLEL={raw:?} is not a valid number ({error}); using {configured_default}"
            );
            configured_default
        }
    }
}

/// Outcome of the AUR check lane, run concurrently with the official
/// check. Policy and client construction failures stay hard errors (the
/// future resolves them through `?`); only a failed update listing degrades
/// to the warn-and-continue path when official updates exist.
enum AurCheck {
    Skipped,
    Ready {
        policy: SecurityPolicy,
        raw: Vec<(String, Version, Version)>,
    },
    Failed(anyhow::Error),
}

#[derive(Clone, Copy)]
enum AurUpdateMode {
    Standard,
    Omarchy { attended: bool },
}

/// AUR update candidates split by the user's security policy.
struct ScreenedAurUpdates {
    allowed: Vec<(String, Version, Version)>,
    skipped: Vec<(String, PolicyError)>,
}

/// Screen AUR update candidates against the user's security policy.
///
/// Mirrors the install lane: AUR sources are Community grade, so each
/// candidate goes through [`SecurityPolicy::check_source`]. A violation
/// skips that candidate only (fail closed per candidate), never the whole
/// update run; the caller must surface each skip with the violated rule.
fn screen_aur_updates_against_policy(
    policy: &SecurityPolicy,
    candidates: Vec<(String, Version, Version)>,
) -> ScreenedAurUpdates {
    let mut screened = ScreenedAurUpdates {
        allowed: Vec::with_capacity(candidates.len()),
        skipped: Vec::new(),
    };
    for (name, old_version, new_version) in candidates {
        if let Err(violation) = policy.check_source(&name, &SecurityOrigin::AurArchive, None) {
            tracing::warn!("Security policy blocks AUR update for {name}: {violation}");
            screened.skipped.push((name, violation));
            continue;
        }
        screened.allowed.push((name, old_version, new_version));
    }
    screened
}

fn check_aur_build_policy(
    policy: &SecurityPolicy,
    jobs: &[crate::package_managers::aur::BuildJob],
) -> Result<()> {
    policy.validate_advisory_scope()?;
    for job in jobs {
        // A split output can select a different package base whose build script runs.
        policy.check_source(&job.package, &SecurityOrigin::AurArchive, None)?;
        for output in &job.outputs {
            policy.check_source(output, &SecurityOrigin::AurArchive, None)?;
        }
    }
    Ok(())
}

const fn includes_official_updates(aur_only: bool) -> bool {
    !aur_only
}

const fn should_sync_official_databases(
    no_sync: bool,
    check_only: bool,
    dry_run: bool,
    aur_only: bool,
) -> bool {
    includes_official_updates(aur_only) && should_sync(no_sync, check_only, dry_run)
}

const fn update_phase_context(
    check_only: bool,
    dry_run: bool,
    no_sync: bool,
    aur_only: bool,
) -> &'static str {
    if aur_only {
        return if dry_run {
            "Dry run · AUR only"
        } else {
            "AUR only"
        };
    }
    if dry_run {
        if no_sync {
            "Dry run · cached"
        } else {
            "Dry run · checking for updates"
        }
    } else if check_only || no_sync {
        "Checking for updates · cached"
    } else {
        "Refreshing catalogs"
    }
}

const fn should_sync(no_sync: bool, check_only: bool, dry_run: bool) -> bool {
    !no_sync && !check_only && !dry_run
}

pub async fn update_fast() -> Result<()> {
    super::omarchy::ensure_native_update_scope()?;
    modern_ui::print_phase_header("⚡", "Fast System Update", "sync + upgrade");
    crate::package_managers::arch::run_privileged_operation(
        "fullupdate",
        &[],
        &[],
        run_full_sysupgrade,
    )
    .await
}

/// Refresh package databases before a root-side fast update.
async fn run_full_sysupgrade() -> anyhow::Result<()> {
    crate::package_managers::sync_databases_parallel().await?;
    run_sysupgrade().await
}

async fn list_updates_blocking() -> Result<Vec<UpdateInfo>> {
    tokio::task::spawn_blocking(crate::package_managers::get_update_list)
        .await
        .context("Update listing task failed")?
}

async fn run_sysupgrade_with<FL, FE>(
    history: &crate::core::history::HistoryManager,
    list_updates: FL,
    execute_upgrade: FE,
) -> anyhow::Result<()>
where
    FL: std::future::Future<Output = Result<Vec<UpdateInfo>>>,
    FE: std::future::Future<Output = Result<()>>,
{
    let updates = list_updates.await?;
    let changes = history_changes(updates);
    let result = execute_upgrade.await;
    history.finish_operation(
        crate::core::history::TransactionType::Update,
        changes,
        result,
    )
}

/// Execute a full system upgrade and record it in history.
///
/// Used by the privileged arms of `update --fast` / `--turbo`: previously
/// these closures were no-ops, so an already-privileged invocation claimed
/// success without upgrading anything.
async fn run_sysupgrade() -> anyhow::Result<()> {
    let history = crate::core::history::HistoryManager::new()?;
    run_sysupgrade_with(&history, list_updates_blocking(), async {
        tokio::task::spawn_blocking(|| {
            crate::package_managers::execute_transaction(
                Vec::new(),
                crate::package_managers::TransactionKind::SystemUpgrade,
                None,
            )
        })
        .await
        .context("System upgrade task failed")?
    })
    .await
}

pub async fn update_turbo() -> Result<()> {
    super::omarchy::ensure_native_update_scope()?;
    modern_ui::print_phase_header("🚀", "TURBO System Update", "cached, no sync");
    println!(
        "  {} Checking for updates (cached, no sync)...",
        style::caution("⚡")
    );

    let updates = list_updates_blocking().await?;
    if updates.is_empty() {
        println!();
        println!("  {} System is up to date!", style::positive("✓"));
        println!();
        return Ok(());
    }

    println!(
        "  {} Found {} update(s) - upgrading now...",
        style::accent("→"),
        style::caution(&updates.len().to_string())
    );
    println!();

    crate::package_managers::arch::run_privileged_operation("turboupdate", &[], &[], run_sysupgrade)
        .await
}

fn update_history(
    updates: Vec<UpdateInfo>,
    official_count: usize,
) -> (Vec<PackageChange>, Vec<PackageChange>) {
    // Discovery appends AUR candidates after the official list. A repository
    // name is a display label and cannot identify which transaction ran.
    let mut official = history_changes(updates);
    let aur = official.split_off(official_count);
    (official, aur)
}

fn history_changes(updates: Vec<UpdateInfo>) -> Vec<PackageChange> {
    updates
        .into_iter()
        .map(|update| PackageChange {
            architecture: update.architecture,
            name: update.name,
            old_version: Some(update.old_version),
            new_version: Some(update.new_version),
            source: update.repo,
        })
        .collect()
}

fn take_installed_outputs(
    changes: &mut Vec<PackageChange>,
    installed: &[String],
) -> Vec<PackageChange> {
    let names: std::collections::HashSet<_> = installed.iter().map(String::as_str).collect();
    changes
        .extract_if(.., |change| names.contains(change.name.as_str()))
        .collect()
}

fn refresh_aur_history_versions(changes: &mut [PackageChange]) {
    for change in changes {
        change.new_version = match crate::package_managers::get_local_package(&change.name) {
            Ok(package) => package.map(|package| package.version.to_string()),
            Err(error) => {
                tracing::warn!(package = %change.name, %error, "Could not read installed AUR version for update history");
                None
            }
        };
    }
}

fn enforce_selected_update_scope(
    aur_only: bool,
    official_count: usize,
    updates: &[UpdateInfo],
) -> Result<()> {
    if !aur_only {
        return Ok(());
    }
    anyhow::ensure!(
        official_count == 0
            && updates
                .iter()
                .all(|update| update.repo.eq_ignore_ascii_case("aur")),
        "AUR-only update scope contained an official package; refusing the transaction"
    );
    Ok(())
}

#[expect(clippy::fn_params_excessive_bools)] // Maps directly to CLI update flags
pub async fn update(
    check_only: bool,
    yes: bool,
    dry_run: bool,
    no_sync: bool,
    aur_only: bool,
) -> Result<()> {
    let intent = if aur_only {
        super::omarchy::UpdateIntent::AurOnly
    } else if check_only {
        super::omarchy::UpdateIntent::Check
    } else if dry_run {
        super::omarchy::UpdateIntent::DryRun
    } else {
        super::omarchy::UpdateIntent::Standard { yes, no_sync }
    };
    if super::omarchy::maybe_coordinate(intent).await? {
        return Ok(());
    }
    update_packages(
        check_only,
        yes,
        dry_run,
        no_sync,
        aur_only,
        AurUpdateMode::Standard,
    )
    .await
}

pub(super) async fn update_omarchy_aur(yes: bool, attended: bool) -> Result<()> {
    update_packages(
        false,
        yes,
        false,
        true,
        true,
        AurUpdateMode::Omarchy { attended },
    )
    .await
}

async fn refresh_aur_history_versions_blocking(
    mut installed: Vec<PackageChange>,
) -> Result<Vec<PackageChange>> {
    tokio::task::spawn_blocking(move || {
        refresh_aur_history_versions(&mut installed);
        installed
    })
    .await
    .context("AUR history version refresh task failed")
}

fn record_update_wave(
    history: &crate::core::history::HistoryManager,
    changes: Vec<PackageChange>,
    result: Result<()>,
    installed_count: usize,
) -> Result<()> {
    if let Err(error) = history.finish_operation(
        crate::core::history::TransactionType::Update,
        changes,
        result,
    ) {
        crate::core::usage::track_update_result(installed_count, false);
        return Err(error);
    }
    Ok(())
}

fn print_no_updates_notice(policy_skipped: usize, aur_check_incomplete: bool, dry_run: bool) {
    if policy_skipped == 0 && !aur_check_incomplete {
        modern_ui::print_up_to_date();
    } else {
        modern_ui::print_info("No eligible updates from the completed checks");
    }
    if dry_run {
        ui::print_dry_run_footer();
    }
}

fn print_update_completion(
    installed_count: usize,
    policy_skipped: usize,
    aur_check_incomplete: bool,
) {
    crate::core::usage::track_update_result(installed_count, true);
    if installed_count > 0 {
        modern_ui::print_success(&format!("Upgraded {installed_count} packages"));
    } else if policy_skipped == 0 && !aur_check_incomplete {
        modern_ui::print_up_to_date();
    }
}

fn noop_deferred_upgrade() -> std::future::Ready<Result<()>> {
    std::future::ready(Ok(()))
}

async fn apply_official_updates<FDef, FDir>(
    official_count: usize,
    needs_deferred_sync: bool,
    run_deferred: FDef,
    run_direct: FDir,
) -> Result<()>
where
    FDef: std::future::Future<Output = Result<()>>,
    FDir: std::future::Future<Output = Result<()>>,
{
    if needs_deferred_sync {
        // Databases were refreshed before the prompt (or skipped via
        // `--no-sync`). The child only commits the upgrade. `fullupdate`
        // would download every repository again.
        println!(
            "  {} Upgrading {official_count} official packages...",
            style::community("→")
        );
        run_deferred.await
    } else {
        let pb =
            modern_ui::modern_spinner("Upgrading", &format!("{official_count} official packages"));
        let result = run_direct.await;
        if result.is_ok() {
            modern_ui::finish_success(&pb, "Upgraded", &format!("{official_count} packages"));
        } else {
            modern_ui::finish_clear(&pb);
        }
        result
    }
}

fn finish_update_history_op(
    history: &crate::core::history::HistoryManager,
    changes: Vec<PackageChange>,
    result: Result<()>,
) -> Result<()> {
    history.finish_operation(
        crate::core::history::TransactionType::Update,
        changes,
        result,
    )
}

fn finalize_aur_build_outputs(
    aur_updates: &mut Vec<PackageChange>,
    installed: Vec<PackageChange>,
    installed_count: usize,
    failures: &[(&str, &anyhow::Error)],
    skipped_outputs: &[String],
    history: &crate::core::history::HistoryManager,
    record: fn(&crate::core::history::HistoryManager, Vec<PackageChange>, Result<()>) -> Result<()>,
) -> Result<()> {
    let failed_count = failures.len() + skipped_outputs.len();
    for (package_base, error) in failures {
        let error = style::sanitize_terminal_text(&format!("{error:#}"));
        println!(
            "  {} {}: {error}",
            style::negative("✗"),
            style::package(package_base)
        );
    }
    if !skipped_outputs.is_empty() {
        modern_ui::print_warning(&format!(
            "Skipped {} AUR output(s) after prerequisite failures: {}",
            skipped_outputs.len(),
            skipped_outputs.join(", ")
        ));
    }
    if failed_count > 0 {
        modern_ui::print_warning(&format!(
            "Upgraded {installed_count} packages, {failed_count} failed"
        ));
        // Keep installed split-package outputs available for rollback
        // even when a different base fails in the same build wave.
        if !installed.is_empty() {
            record(history, installed, Ok(())).with_context(|| {
                format!(
                    "{failed_count} update failures and an error recording installed AUR packages"
                )
            })?;
        }
        anyhow::bail!("{failed_count} package(s) failed to update");
    }
    *aur_updates = installed;
    Ok(())
}

#[derive(Clone, Copy)]
struct UpdateOptions {
    check_only: bool,
    yes: bool,
    dry_run: bool,
    no_sync: bool,
    aur_only: bool,
    aur_mode: AurUpdateMode,
}

async fn execute_aur_update_wave(
    history: &crate::core::history::HistoryManager,
    aur_packages: &[String],
    mut aur_updates: Vec<PackageChange>,
    installed_count: &mut usize,
    effective_attended: bool,
) -> Result<()> {
    if aur_updates.is_empty() {
        return Ok(());
    }
    let operation_result: Result<()> = async {
        use crate::package_managers::aur::{BuildJob, ParallelBuilder};
        use std::sync::Arc;

        let client =
            Arc::new(crate::package_managers::AurClient::new()?.with_attended(effective_attended));
        let max_concurrent = aur_build_concurrency(
            std::env::var("OMG_AUR_PARALLEL").ok().as_deref(),
            client.build_concurrency(),
        );
        println!();
        if max_concurrent == 1 || aur_packages.len() == 1 {
            println!(
                "  {} Building {} AUR package{}...",
                style::community("→"),
                aur_packages.len(),
                if aur_packages.len() == 1 { "" } else { "s" }
            );
        } else {
            println!(
                "  {} Building {} AUR packages in parallel...",
                style::community("→"),
                aur_packages.len()
            );
        }
        // AUR updates are reported per installed output, but split packages
        // share one PackageBase checkout and must be built together. Resolve
        // the package-base graph only after confirmation so check-only and
        // cancelled updates do not pay an extra network request.
        let jobs: Vec<BuildJob> = client.build_jobs_for_updates(aur_packages).await?;
        check_aur_build_policy(&SecurityPolicy::load_current()?, &jobs)?;
        let builder = ParallelBuilder::new(client, max_concurrent);

        let build_summary = builder.build_packages(jobs).await?;
        *installed_count += build_summary.succeeded_output_count();
        let installed = take_installed_outputs(&mut aur_updates, build_summary.succeeded_outputs());
        let installed = refresh_aur_history_versions_blocking(installed).await?;
        let failures: Vec<(&str, &anyhow::Error)> = build_summary.failures().collect();
        finalize_aur_build_outputs(
            &mut aur_updates,
            installed,
            *installed_count,
            &failures,
            build_summary.skipped_outputs(),
            history,
            finish_update_history_op,
        )
    }
    .await;
    record_update_wave(history, aur_updates, operation_result, *installed_count)
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "Existing CLI flags enter the shared update implementation"
)]
async fn update_packages(
    check_only: bool,
    yes: bool,
    dry_run: bool,
    no_sync: bool,
    aur_only: bool,
    aur_mode: AurUpdateMode,
) -> Result<()> {
    Box::pin(update_packages_with(
        UpdateOptions {
            check_only,
            yes,
            dry_run,
            no_sync,
            aur_only,
            aur_mode,
        },
        crate::core::caps::can_write_pacman_db(),
        None,
        crate::cli::packages::common::confirm_upgrade,
    ))
    .await
}

async fn update_packages_with<FConfirm, FutConfirm>(
    opts: UpdateOptions,
    can_write_db: bool,
    aur_override: Option<AurCheck>,
    confirm_fn: FConfirm,
) -> Result<()>
where
    FConfirm: FnOnce(bool, bool) -> FutConfirm,
    FutConfirm: std::future::Future<Output = Result<bool>>,
{
    let UpdateOptions {
        check_only,
        yes,
        dry_run,
        no_sync,
        aur_only,
        aur_mode,
    } = opts;
    let pm = get_package_manager()?;
    let effective_attended = match aur_mode {
        AurUpdateMode::Standard => console::user_attended(),
        AurUpdateMode::Omarchy { attended } => attended,
    };

    let needs_deferred_sync = !aur_only && !check_only && !dry_run && !can_write_db;

    modern_ui::print_phase_header(
        "🔄",
        "Update",
        update_phase_context(check_only, dry_run, no_sync, aur_only),
    );

    if should_sync_official_databases(no_sync, check_only, dry_run, aur_only) {
        // Do not animate here. `pm.sync()` elevates and the child owns the
        // per-repository lanes; a parent spinner hides the sudo prompt and
        // reprints itself as a second "Syncing package databases" bar.
        // `pm.sync()` already refreshes the daemon index after writing.
        println!();
        pm.sync().await?;
    }

    let skip_aur = crate::core::paths::test_mode() || crate::core::env::distro::is_debian_like();
    let check_detail = if aur_only {
        "AUR"
    } else if skip_aur {
        "official repositories"
    } else {
        "official and AUR"
    };
    let check_pb = modern_ui::modern_spinner("Checking", check_detail);
    let check_start = std::time::Instant::now();

    // The official and AUR checks touch independent state (sync databases
    // vs the AUR index or RPC): overlap them instead of paying the sum.
    // Rendering below stays ordered, so output matches the serial run.
    let official_fut = async {
        if !includes_official_updates(aur_only) {
            return Ok(Vec::new());
        }
        match try_daemon_list_updates().await {
            Some(updates) => Ok(updates),
            None => pm.list_updates().await,
        }
    };
    let aur_fut = async {
        if let Some(check) = aur_override {
            return Ok(check);
        }
        if skip_aur {
            return Ok(AurCheck::Skipped);
        }
        // The AUR lane must enforce the user's security policy the same
        // way install does; a corrupt policy file aborts the update
        // rather than silently upgrading off-policy packages.
        let policy =
            crate::core::security::SecurityPolicy::load_default().map_err(anyhow::Error::from)?;
        let client = crate::package_managers::AurClient::new()?.with_attended(effective_attended);
        match client.get_update_list().await {
            Ok(raw) => Ok(AurCheck::Ready { policy, raw }),
            Err(error) => Ok(AurCheck::Failed(error)),
        }
    };
    let (official_result, aur_result): (Result<Vec<UpdateInfo>>, Result<AurCheck>) =
        tokio::join!(official_fut, aur_fut);

    let check_elapsed = check_start.elapsed();
    modern_ui::finish_clear(&check_pb);
    let official_updates = official_result?;
    if !aur_only {
        modern_ui::print_source_lane("official", official_updates.len(), check_elapsed);
    }

    let official_count = official_updates.len();
    let mut all_updates = official_updates;
    let mut aur_check_incomplete = false;
    let mut policy_skipped = 0;

    let aur_packages = match aur_result? {
        AurCheck::Skipped => Vec::new(),
        AurCheck::Failed(error) => {
            if matches!(aur_mode, AurUpdateMode::Omarchy { .. })
                && crate::package_managers::aur::update_source_unavailable(&error)
            {
                modern_ui::print_warning(&format!(
                    "AUR is unavailable. Skipping AUR updates and continuing to Omarchy boot verification: {error:#}"
                ));
                return Ok(());
            }
            if official_count == 0 {
                return Err(error).context("Failed to check AUR updates");
            }
            modern_ui::print_warning(&format!(
                "AUR update check failed; continuing with official updates: {error:#}"
            ));
            aur_check_incomplete = true;
            Vec::new()
        }
        AurCheck::Ready { policy, mut raw } => {
            if matches!(aur_mode, AurUpdateMode::Omarchy { .. }) {
                raw.retain(|(name, _, _)| !matches!(name.as_str(), "gcc14" | "gcc14-libs"));
            }
            let aur_elapsed = check_start.elapsed();
            let count = raw.len();
            let ScreenedAurUpdates { allowed, skipped } =
                screen_aur_updates_against_policy(&policy, raw);
            policy_skipped = skipped.len();
            for (name, old_ver, new_ver) in &allowed {
                all_updates.push(UpdateInfo {
                    architecture: None,
                    name: name.clone(),
                    old_version: old_ver.to_string(),
                    new_version: new_ver.to_string(),
                    repo: "AUR".to_string(),
                });
            }
            modern_ui::print_source_lane("aur", count, aur_elapsed);
            for (name, violation) in &skipped {
                modern_ui::print_warning(&format!(
                    "Skipping AUR update for {}: {violation}",
                    style::package(name)
                ));
            }
            allowed.into_iter().map(|(name, _, _)| name).collect()
        }
    };

    // Fail closed at the transaction boundary as well as at discovery. This
    // prevents a future refactor from feeding an official package into the
    // install phase merely because it bypassed the earlier scope branches.
    enforce_selected_update_scope(aur_only, official_count, &all_updates)?;

    println!();

    if all_updates.is_empty() {
        print_no_updates_notice(policy_skipped, aur_check_incomplete, dry_run);
        return Ok(());
    }

    modern_ui::print_update_summary(&all_updates);
    if dry_run {
        ui::print_dry_run_footer();
        return Ok(());
    }

    if check_only {
        println!();
        println!(
            "  {} Run {} to install updates",
            style::dim("→"),
            style::runtime(if aur_only {
                "omg update --aur-only"
            } else {
                "omg update"
            })
        );
        println!();
        return Ok(());
    }

    if !confirm_fn(yes, effective_attended).await? {
        return Ok(());
    }

    println!();
    modern_ui::print_section("Installing updates");

    let history = crate::core::history::HistoryManager::new()?;
    let (official_updates, aur_updates) = update_history(all_updates, official_count);
    let mut installed_count = 0;

    if !official_updates.is_empty() {
        let result = apply_official_updates(
            official_count,
            needs_deferred_sync,
            crate::package_managers::arch::run_privileged_operation(
                "update",
                &[],
                &[],
                noop_deferred_upgrade,
            ),
            pm.update(),
        )
        .await;
        if result.is_ok() {
            installed_count += official_count;
        }
        record_update_wave(&history, official_updates, result, installed_count)?;
    }

    Box::pin(execute_aur_update_wave(
        &history,
        &aur_packages,
        aur_updates,
        &mut installed_count,
        effective_attended,
    ))
    .await?;
    print_update_completion(installed_count, policy_skipped, aur_check_incomplete);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update_info(name: &str, repo: &str) -> UpdateInfo {
        UpdateInfo {
            architecture: None,
            name: name.to_string(),
            old_version: "1.0".to_string(),
            new_version: "2.0".to_string(),
            repo: repo.to_string(),
        }
    }

    #[test]
    fn delegated_official_updates_remain_in_the_parent_history() -> Result<()> {
        // The elevated child now writes a separate store, so its record cannot
        // replace the parent entry used by unprivileged history and rollback.
        let all = vec![
            update_info("linux", "core"),
            update_info("firefox", "extra"),
            update_info("paru", "aur"),
        ];
        let recorded = history_changes(all.clone());
        let expected =
            [("linux", "core"), ("firefox", "extra"), ("paru", "aur")].map(|(name, source)| {
                crate::core::history::PackageChange {
                    architecture: None,
                    name: name.to_string(),
                    old_version: Some("1.0".to_string()),
                    new_version: Some("2.0".to_string()),
                    source: source.to_string(),
                }
            });
        assert_eq!(recorded, expected);

        assert_eq!(
            recorded
                .iter()
                .map(|change| change.name.as_str())
                .collect::<Vec<_>>(),
            ["linux", "firefox", "paru"],
            "delegation must not remove official changes from the parent store"
        );
        let directory = tempfile::tempdir()?;
        let parent = crate::core::history::HistoryManager::new_in(
            directory.path().join("user/history.json"),
        )?;
        let child = crate::core::history::HistoryManager::new_in(
            directory.path().join("root/history.json"),
        )?;
        child.add_transaction(
            crate::core::history::TransactionType::Update,
            history_changes(all[..2].to_vec()),
            true,
        )?;
        parent.add_transaction(
            crate::core::history::TransactionType::Update,
            recorded,
            true,
        )?;
        let parent_history = parent.load()?;
        assert_eq!(parent_history.len(), 1);
        assert_eq!(parent_history[0].changes, expected);
        let child_history = child.load()?;
        assert_eq!(child_history.len(), 1);
        assert_eq!(child_history[0].changes, expected[..2]);
        Ok(())
    }

    #[test]
    fn partial_aur_history_separates_installed_outputs_from_failed_and_skipped() {
        let mut changes = history_changes(
            ["split-libs", "failed", "split-docs", "skipped"]
                .map(|name| update_info(name, "AUR"))
                .into(),
        );
        let installed = take_installed_outputs(
            &mut changes,
            &["split-docs".to_string(), "split-libs".to_string()],
        );
        assert_eq!(
            installed.into_iter().map(|c| c.name).collect::<Vec<_>>(),
            ["split-libs", "split-docs"]
        );
        assert_eq!(
            changes.into_iter().map(|c| c.name).collect::<Vec<_>>(),
            ["failed", "skipped"]
        );
    }

    #[test]
    fn update_history_keeps_aur_candidates_out_of_the_official_commit() {
        let all = vec![update_info("linux", "core"), update_info("paru", "AUR")];
        let (official, aur) = update_history(all, 1);
        assert_eq!(official.len(), 1);
        assert_eq!(official[0].name, "linux");
        assert_eq!(aur.len(), 1);
        assert_eq!(aur[0].name, "paru");
    }

    #[test]
    #[serial_test::serial]
    fn refresh_aur_history_versions_reads_installed_and_handles_missing_db() {
        struct RestoreAlpm;
        impl Drop for RestoreAlpm {
            fn drop(&mut self) {
                crate::core::paths::reset_test_overrides();
                crate::package_managers::alpm_direct::clear_alpm_cache();
            }
        }

        let dir = tempfile::tempdir().expect("alpm fixture");
        let root = dir.path().join("root");
        let db = dir.path().join("db");
        let local = db.join("local");
        let sync = db.join("sync");
        std::fs::create_dir_all(&root).expect("root");
        std::fs::create_dir_all(local.join("demo-2.0-1")).expect("local pkg");
        std::fs::create_dir_all(&sync).expect("sync");
        std::fs::write(local.join("ALPM_DB_VERSION"), "9\n").expect("db ver");
        std::fs::write(
            local.join("demo-2.0-1/desc"),
            "%NAME%\ndemo\n\n%VERSION%\n2.0-1\n\n%ARCH%\nx86_64\n\n%SIZE%\n1024\n\n",
        )
        .expect("desc");
        for repo in crate::core::pacman_conf::get_configured_repos().expect("configured repos") {
            let file =
                std::fs::File::create(sync.join(format!("{repo}.db"))).expect("create sync db");
            let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            let mut tar = tar::Builder::new(encoder);
            tar.finish().expect("finish empty sync db");
        }

        let _restore = RestoreAlpm;
        crate::package_managers::alpm_direct::clear_alpm_cache();
        crate::core::paths::set_test_overrides(Some(root.clone()), Some(db));

        let mut changes = vec![PackageChange {
            architecture: None,
            name: "demo".into(),
            old_version: Some("1.0-1".into()),
            new_version: None,
            source: "AUR".into(),
        }];
        temp_env::with_vars(
            [("OMG_TEST_MODE", None::<&str>), ("OMG_TEST_DISTRO", None)],
            || {
                refresh_aur_history_versions(&mut changes);
                assert_eq!(changes[0].new_version.as_deref(), Some("2.0-1"));
            },
        );
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some("1")),
                ("OMG_TEST_DISTRO", Some("arch")),
            ],
            || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("turbo runtime");
                rt.block_on(update_turbo()).expect("up-to-date turbo");
            },
        );

        let blocking_file = dir.path().join("not-a-db-dir");
        std::fs::write(&blocking_file, b"x").expect("blocking file");
        crate::package_managers::alpm_direct::clear_alpm_cache();
        crate::core::paths::set_test_overrides(Some(root), Some(blocking_file));
        temp_env::with_vars(
            [("OMG_TEST_MODE", None::<&str>), ("OMG_TEST_DISTRO", None)],
            || {
                refresh_aur_history_versions(&mut changes);
                assert_eq!(changes[0].new_version, None);
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn mock_arch_update_dry_run_and_check_only_cover_summary_paths() {
        struct RestoreAlpm;
        impl Drop for RestoreAlpm {
            fn drop(&mut self) {
                crate::core::paths::reset_test_overrides();
                crate::package_managers::alpm_direct::clear_alpm_cache();
            }
        }

        let dir = tempfile::tempdir().expect("mock update fixture");
        let root = dir.path().join("root");
        let db = dir.path().join("db");
        let pacman_conf = dir.path().join("pacman.conf");
        std::fs::create_dir_all(&root).expect("root");
        std::fs::create_dir_all(db.join("local")).expect("local db");
        std::fs::create_dir_all(db.join("sync")).expect("sync db");
        std::fs::write(&pacman_conf, "[options]\nSigLevel = Never\n").expect("pacman.conf");
        let _restore = RestoreAlpm;
        crate::core::paths::set_test_overrides(Some(root), Some(db));

        let manager = crate::package_managers::mock::MockPackageManager::new_in("arch", dir.path());
        manager
            .set_installed_version("git", "1.0.0")
            .expect("set installed");
        manager
            .set_available_version("git", "2.0.0")
            .expect("set available");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("mock update runtime");
        let confirm_true = |_: bool, _: bool| std::future::ready(Ok(true));
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some("1")),
                ("OMG_TEST_DISTRO", Some("arch")),
                ("OMG_DISABLE_DAEMON", Some("1")),
                ("OMG_NATIVE_TEST_DATA_DIR", Some("1")),
                ("OMG_DATA_DIR", Some(dir.path().to_str().expect("data"))),
                (
                    "OMG_PACMAN_CONF",
                    Some(pacman_conf.to_str().expect("pacman conf")),
                ),
            ],
            || {
                rt.block_on(async {
                    update(false, true, true, true, false)
                        .await
                        .expect("dry-run update");
                    update(true, true, false, true, false)
                        .await
                        .expect("check-only update");
                    let direct_result = update(false, true, false, true, false).await;
                    assert_eq!(direct_result.is_ok(), crate::core::privilege::is_root());
                    update_omarchy_aur(true, false)
                        .await
                        .expect("omarchy aur-only mock update");
                    let _ = run_sysupgrade().await;

                    // Cover confirm decline, AurCheck::Failed, and direct official+AUR waves
                    // deterministically even as non-root.
                    manager
                        .set_installed_version("git", "1.0.0")
                        .expect("reseed installed");
                    manager
                        .set_available_version("git", "2.0.0")
                        .expect("reseed available");
                    update_packages_with(
                        UpdateOptions {
                            check_only: false,
                            yes: false,
                            dry_run: false,
                            no_sync: true,
                            aur_only: false,
                            aur_mode: AurUpdateMode::Standard,
                        },
                        true,
                        None,
                        |_, _| std::future::ready(Ok(false)),
                    )
                    .await
                    .expect("declined confirmation exits cleanly");

                    update_packages_with(
                        UpdateOptions {
                            check_only: false,
                            yes: true,
                            dry_run: false,
                            no_sync: true,
                            aur_only: false,
                            aur_mode: AurUpdateMode::Standard,
                        },
                        true,
                        Some(AurCheck::Failed(anyhow::anyhow!(
                            "aur check transient failure"
                        ))),
                        confirm_true,
                    )
                    .await
                    .expect("official wave succeeds with aur warning");

                    assert!(
                        update_packages_with(
                            UpdateOptions {
                                check_only: false,
                                yes: true,
                                dry_run: false,
                                no_sync: true,
                                aur_only: true,
                                aur_mode: AurUpdateMode::Standard,
                            },
                            true,
                            Some(AurCheck::Failed(anyhow::anyhow!("aur only failure"))),
                            confirm_true,
                        )
                        .await
                        .is_err()
                    );
                });

                let history = crate::core::history::HistoryManager::new_in(
                    dir.path().join("aur-wave-history.json"),
                )
                .expect("aur wave history");
                let mut installed_count = 0;
                let aur_change = history_changes(vec![update_info("demo-aur", "AUR")]);
                temp_env::with_var("OMG_AUR_PARALLEL", Some("1"), || {
                    rt.block_on(execute_aur_update_wave(
                        &history,
                        &[],
                        aur_change.clone(),
                        &mut installed_count,
                        false,
                    ))
                    .expect("serial aur update wave");
                });
                temp_env::with_var("OMG_AUR_PARALLEL", Some("2"), || {
                    rt.block_on(execute_aur_update_wave(
                        &history,
                        &[],
                        aur_change,
                        &mut installed_count,
                        false,
                    ))
                    .expect("parallel aur update wave");
                });
            },
        );
    }

    #[test]
    #[serial_test::serial]
    fn update_reporting_official_apply_and_aur_finalization_helpers_cover_all_branches() {
        let data_dir = tempfile::tempdir().expect("data tempdir");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("update helper runtime");
        temp_env::with_vars(
            [
                ("OMG_NATIVE_TEST_DATA_DIR", Some("1")),
                (
                    "OMG_DATA_DIR",
                    Some(data_dir.path().to_str().expect("utf8")),
                ),
            ],
            || {
                rt.block_on(async {
                    fn record_err(
                        _: &crate::core::history::HistoryManager,
                        _: Vec<PackageChange>,
                        _: Result<()>,
                    ) -> Result<()> {
                        anyhow::bail!("history write failed")
                    }

                    print_no_updates_notice(0, false, false);
                    print_no_updates_notice(1, true, true);
                    print_update_completion(2, 0, false);
                    print_update_completion(0, 0, false);
                    print_update_completion(0, 1, false);

                    noop_deferred_upgrade().await.expect("noop upgrade");
                    apply_official_updates(
                        2,
                        true,
                        std::future::ready(Ok(())),
                        std::future::ready(Ok(())),
                    )
                    .await
                    .expect("deferred official update");
                    apply_official_updates(
                        2,
                        false,
                        std::future::ready(Ok(())),
                        std::future::ready(Ok(())),
                    )
                    .await
                    .expect("direct official update ok");
                    assert!(
                        apply_official_updates(
                            2,
                            false,
                            std::future::ready(Ok(())),
                            std::future::ready(Err(anyhow::anyhow!("alpm err"))),
                        )
                        .await
                        .is_err()
                    );

                    let hist_dir = tempfile::tempdir().expect("history tempdir");
                    let history = crate::core::history::HistoryManager::new_in(
                        hist_dir.path().join("history.json"),
                    )
                    .expect("history manager");

                    let mut aur_ok = history_changes(vec![update_info("paru", "AUR")]);
                    let installed_ok = aur_ok.clone();
                    finalize_aur_build_outputs(
                        &mut aur_ok,
                        installed_ok,
                        1,
                        &[],
                        &[],
                        &history,
                        finish_update_history_op,
                    )
                    .expect("clean aur build wave");

                    let mut aur_partial = history_changes(vec![update_info("paru", "AUR")]);
                    let installed_partial = aur_partial.clone();
                    let build_err = anyhow::anyhow!("makepkg failed");
                    let skipped = vec!["paru-dep".to_owned()];

                    run_sysupgrade_with(
                        &history,
                        std::future::ready(Ok(vec![update_info("linux", "core")])),
                        std::future::ready(Ok(())),
                    )
                    .await
                    .expect("sysupgrade helper succeeds");
                    record_update_wave(&history, Vec::new(), Ok(()), 0).expect("wave ok");
                    assert!(
                        record_update_wave(&history, Vec::new(), Err(anyhow::anyhow!("fail")), 0)
                            .is_err()
                    );
                    let refreshed = refresh_aur_history_versions_blocking(Vec::new())
                        .await
                        .expect("empty refresh");
                    assert!(refreshed.is_empty());

                    assert!(
                        finalize_aur_build_outputs(
                            &mut aur_partial,
                            Vec::new(),
                            0,
                            &[("broken-aur", &build_err)],
                            &skipped,
                            &history,
                            finish_update_history_op,
                        )
                        .is_err()
                    );
                    assert!(
                        finalize_aur_build_outputs(
                            &mut aur_partial,
                            installed_partial.clone(),
                            1,
                            &[("broken-aur", &build_err)],
                            &skipped,
                            &history,
                            finish_update_history_op,
                        )
                        .is_err()
                    );
                    assert!(
                        finalize_aur_build_outputs(
                            &mut aur_partial,
                            installed_partial,
                            1,
                            &[("broken-aur", &build_err)],
                            &skipped,
                            &history,
                            record_err,
                        )
                        .is_err()
                    );
                });
            },
        );
    }

    #[test]
    fn update_phase_context_keeps_check_wording() {
        assert_eq!(
            update_phase_context(false, false, false, false),
            "Refreshing catalogs"
        );
        assert_eq!(
            update_phase_context(false, false, true, false),
            "Checking for updates · cached"
        );
        assert_eq!(
            update_phase_context(false, true, false, false),
            "Dry run · checking for updates"
        );
        assert_eq!(
            update_phase_context(true, false, false, false),
            "Checking for updates · cached"
        );
        assert_eq!(update_phase_context(false, false, false, true), "AUR only");
        assert_eq!(
            update_phase_context(false, true, false, true),
            "Dry run · AUR only"
        );
    }

    #[test]
    fn previews_and_checks_never_refresh_package_databases() {
        assert!(should_sync(false, false, false));
        assert!(!should_sync(false, false, true));
        assert!(!should_sync(false, true, false));
        assert!(!should_sync(true, false, false));
    }

    #[test]
    fn aur_only_excludes_every_official_update_entry_point() {
        assert!(!includes_official_updates(true));
        assert!(!should_sync_official_databases(false, false, false, true));
        assert!(!should_sync_official_databases(true, false, false, true));

        assert!(includes_official_updates(false));
        assert!(should_sync_official_databases(false, false, false, false));
        assert!(!should_sync_official_databases(true, false, false, false));
        assert!(!should_sync_official_databases(false, true, false, false));
        assert!(!should_sync_official_databases(false, false, true, false));
    }

    #[test]
    fn aur_only_transaction_guard_rejects_official_packages() {
        let aur = update_info("paru", "AUR");
        enforce_selected_update_scope(true, 0, std::slice::from_ref(&aur))
            .expect("AUR-only selection must accept AUR packages");

        let official = update_info("linux", "core");
        assert!(enforce_selected_update_scope(true, 1, &[aur, official]).is_err());
        assert!(enforce_selected_update_scope(true, 1, &[]).is_err());
        enforce_selected_update_scope(false, 1, &[])
            .expect("full updates may contain official packages");
    }

    #[test]
    fn aur_parallel_unset_uses_default() {
        assert_eq!(aur_build_concurrency(None, 5), 5);
        assert_eq!(aur_build_concurrency(None, 0), 1);
        assert_eq!(aur_build_concurrency(None, usize::MAX), 8);
    }

    #[test]
    fn aur_parallel_in_range_is_honored() {
        assert_eq!(aur_build_concurrency(Some("4"), 6), 4);
        assert_eq!(aur_build_concurrency(Some("1"), 6), 1);
        assert_eq!(aur_build_concurrency(Some("8"), 6), 8);
    }

    #[test]
    fn aur_parallel_out_of_range_is_clamped() {
        assert_eq!(aur_build_concurrency(Some("0"), 5), 1);
        assert_eq!(aur_build_concurrency(Some("1000000"), 5), 8);
    }

    #[test]
    fn aur_parallel_invalid_falls_back_to_default() {
        assert_eq!(aur_build_concurrency(Some("abc"), 5), 5);
        assert_eq!(aur_build_concurrency(Some(""), 5), 5);
        assert_eq!(aur_build_concurrency(Some("-2"), 5), 5);
        assert_eq!(aur_build_concurrency(Some("abc"), usize::MAX), 8);
    }

    #[test]
    fn update_history_preserves_versions_and_sources() {
        let changes = history_changes(vec![UpdateInfo {
            architecture: Some("x86_64".to_string()),
            name: "example".to_string(),
            old_version: "1.0".to_string(),
            new_version: "2.0".to_string(),
            repo: "core".to_string(),
        }]);

        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].name, "example");
        assert_eq!(changes[0].architecture.as_deref(), Some("x86_64"));
        assert_eq!(changes[0].old_version.as_deref(), Some("1.0"));
        assert_eq!(changes[0].new_version.as_deref(), Some("2.0"));
        assert_eq!(changes[0].source, "core");
    }

    fn aur_update(name: &str) -> (String, Version, Version) {
        (
            name.to_string(),
            crate::package_managers::parse_version_or_zero("1.0-1"),
            crate::package_managers::parse_version_or_zero("2.0-1"),
        )
    }

    #[test]
    fn split_update_rechecks_base_and_outputs_before_build() {
        let jobs = [crate::package_managers::aur::BuildJob::for_package_base(
            "base-pkg".into(),
            vec!["split-pkg".into()],
            Vec::new(),
        )];
        assert!(check_aur_build_policy(&SecurityPolicy::default(), &jobs).is_ok());
        for banned in ["base-pkg", "split-pkg"] {
            let policy = SecurityPolicy {
                banned_packages: vec![banned.into()],
                ..SecurityPolicy::default()
            };
            assert!(check_aur_build_policy(&policy, &jobs).is_err());
        }
    }

    #[test]
    fn banned_package_is_skipped_while_other_candidates_still_update() {
        let policy = SecurityPolicy {
            banned_packages: vec!["evil".to_string()],
            ..SecurityPolicy::default()
        };

        let ScreenedAurUpdates { allowed, skipped } = screen_aur_updates_against_policy(
            &policy,
            vec![aur_update("evil"), aur_update("good")],
        );

        assert_eq!(
            allowed
                .iter()
                .map(|(name, old, new)| (name.as_str(), old.to_string(), new.to_string()))
                .collect::<Vec<_>>(),
            [("good", "1.0-1".to_string(), "2.0-1".to_string())],
            "only the banned candidate may be skipped"
        );
        assert_eq!(
            skipped
                .iter()
                .map(|(name, violation)| (name.as_str(), violation.to_string()))
                .collect::<Vec<_>>(),
            [(
                "evil",
                "Package 'evil' is banned by security policy".to_string()
            )],
            "the skip report must name the violated policy rule"
        );
    }

    #[test]
    fn allow_aur_false_blocks_every_aur_candidate() {
        let policy = SecurityPolicy {
            allow_aur: false,
            ..SecurityPolicy::default()
        };

        let ScreenedAurUpdates { allowed, skipped } =
            screen_aur_updates_against_policy(&policy, vec![aur_update("paru"), aur_update("yay")]);

        assert!(allowed.is_empty(), "no AUR candidate may survive");
        assert_eq!(
            skipped
                .iter()
                .map(|(name, violation)| (name.as_str(), violation.to_string()))
                .collect::<Vec<_>>(),
            [
                (
                    "paru",
                    "Package 'paru' is from AUR, which is disabled by security policy".to_string()
                ),
                (
                    "yay",
                    "Package 'yay' is from AUR, which is disabled by security policy".to_string()
                ),
            ]
        );
    }

    #[test]
    fn missing_policy_file_leaves_aur_updates_unscreened() {
        let temp = tempfile::TempDir::new().expect("temporary directory");
        // Same fallback path as load_default: an absent policy.toml resolves
        // to the built-in defaults, so the update lane must behave exactly as
        // it did before enforcement existed.
        let policy = SecurityPolicy::load_optional(temp.path().join("policy.toml"))
            .expect("a missing policy file must fall back to the built-in defaults");

        let ScreenedAurUpdates { allowed, skipped } =
            screen_aur_updates_against_policy(&policy, vec![aur_update("paru"), aur_update("yay")]);

        assert_eq!(
            allowed
                .iter()
                .map(|(name, old, new)| (name.as_str(), old.to_string(), new.to_string()))
                .collect::<Vec<_>>(),
            [
                ("paru", "1.0-1".to_string(), "2.0-1".to_string()),
                ("yay", "1.0-1".to_string(), "2.0-1".to_string()),
            ],
            "no policy file means no enforcement and zero behavior change"
        );
        assert!(skipped.is_empty());
    }
}
