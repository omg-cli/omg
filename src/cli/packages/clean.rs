//! Clean/orphan functionality for packages

#[cfg(any(feature = "arch", feature = "debian"))]
use anyhow::Context;
use anyhow::Result;

use crate::cli::style;

#[cfg(feature = "arch")]
use crate::package_managers::alpm_ops::cache_deletion_candidate_versions;
#[cfg(feature = "arch")]
use crate::package_managers::{
    AurClient, clean_cache, clean_cache_preview, list_orphans_direct, remove_orphans,
};

fn clean_phase_detail(backend: crate::package_managers::Backend) -> &'static str {
    if backend == crate::package_managers::Backend::Debian {
        "removing orphan packages"
    } else {
        "removing orphans and cache"
    }
}

#[cfg(feature = "arch")]
struct ArchCleanOptions {
    do_orphans: bool,
    do_cache: bool,
    do_aur: bool,
    dry_run: bool,
    yes: bool,
    test_mode: bool,
    is_root: bool,
}

#[cfg(feature = "arch")]
impl ArchCleanOptions {
    const fn should_elevate(&self) -> bool {
        !self.dry_run && (self.do_orphans || self.do_cache) && !self.test_mode && !self.is_root
    }
}

#[cfg(feature = "arch")]
fn arch_elevated_clean_args(do_orphans: bool, do_cache: bool) -> Vec<&'static str> {
    let mut elevated_args = vec!["clean", "--yes"];
    if do_orphans {
        elevated_args.push("--orphans");
    }
    if do_cache {
        elevated_args.push("--cache");
    }
    elevated_args
}

#[cfg(feature = "arch")]
struct ArchCleanHooks<FConf, FAur, FElev, FOrph> {
    confirm: FConf,
    warn_rollback: fn(),
    clean_aur: FAur,
    elevate: FElev,
    remove_orphans: FOrph,
    preview_cache: fn(usize) -> Result<(usize, u64)>,
    apply_cache: fn(usize) -> Result<(usize, u64)>,
}

#[cfg(feature = "arch")]
async fn run_arch_clean_mutations<FConf, FAur, FElev, FOrph>(
    opts: ArchCleanOptions,
    hooks: ArchCleanHooks<FConf, FAur, FElev, FOrph>,
) -> Result<()>
where
    FConf: std::future::Future<Output = Result<bool>>,
    FAur: FnOnce() -> Result<()>,
    FElev: std::future::Future<Output = Result<()>>,
    FOrph: std::future::Future<Output = Result<()>>,
{
    if !opts.dry_run && opts.do_cache && !(opts.yes && opts.is_root) {
        (hooks.warn_rollback)();
    }

    if !opts.dry_run && !hooks.confirm.await? {
        crate::cli::modern_ui::print_warning("Cleanup cancelled");
        return Ok(());
    }

    // Perform caller-owned AUR cache cleanup in the unprivileged process
    // before elevating system-scoped orphan/cache operations.
    if opts.do_aur {
        if opts.dry_run {
            println!(
                "  {} Would clean all AUR build directories",
                style::accent("→")
            );
        } else {
            (hooks.clean_aur)()?;
        }
    }

    if opts.should_elevate() {
        return hooks.elevate.await;
    }

    if opts.do_orphans {
        if opts.dry_run {
            let orphan_list = tokio::task::spawn_blocking(list_orphans_direct)
                .await
                .context("Orphan listing task failed")?
                .context("Failed to list orphan packages")?;
            println!(
                "  {} Would remove {} orphan packages:",
                style::accent("→"),
                orphan_list.len()
            );
            for pkg in orphan_list.iter().take(10) {
                println!(
                    "    {} {}",
                    style::dim("·"),
                    style::sanitize_terminal_text(pkg)
                );
            }
            if orphan_list.len() > 10 {
                println!(
                    "    {} and {} more...",
                    style::dim("·"),
                    orphan_list.len() - 10
                );
            }
        } else {
            hooks.remove_orphans.await?;
        }
    }

    if opts.do_cache {
        let result = if opts.dry_run {
            (hooks.preview_cache)(1)
        } else {
            crate::cli::modern_ui::print_info("Clearing package cache...");
            (hooks.apply_cache)(1)
        };
        report_cache_clean(result, opts.dry_run)?;
    }

    if opts.dry_run {
        crate::cli::ui::print_dry_run_footer();
    } else {
        crate::cli::modern_ui::print_success("Cleanup complete!");
    }
    Ok(())
}

fn validate_debian_clean_flags(cache: bool, aur: bool, all: bool) -> Result<()> {
    if aur {
        #[cfg(feature = "arch")]
        anyhow::bail!("AUR cleanup is not available on Debian-like systems");
        #[cfg(not(feature = "arch"))]
        anyhow::bail!("AUR cleanup is not available without the Arch backend");
    }
    if cache || all {
        anyhow::bail!("Cache and AUR cleanup are not supported on the APT backend");
    }
    Ok(())
}

#[cfg(any(feature = "debian", test))]
fn debian_orphan_history_changes(
    plan: &[crate::package_managers::types::RemovalPackage],
) -> Vec<crate::core::history::PackageChange> {
    plan.iter()
        .map(|package| {
            let (name, architecture) = package
                .name
                .split_once(':')
                .map_or((package.name.as_str(), None), |(name, arch)| {
                    (name, Some(arch.to_owned()))
                });
            crate::core::history::PackageChange {
                architecture,
                name: name.to_owned(),
                old_version: Some(package.version.clone()),
                new_version: None,
                source: "apt".to_owned(),
            }
        })
        .collect()
}

#[cfg(any(feature = "debian", test))]
async fn record_debian_orphan_removal(
    history: &crate::core::history::HistoryManager,
    changes: Vec<crate::core::history::PackageChange>,
    operation: impl std::future::Future<Output = Result<usize>>,
) -> Result<usize> {
    let mut removed = 0;
    let record_result = match operation.await {
        Ok(count) => {
            removed = count;
            Ok(())
        }
        Err(error) => Err(error),
    };
    history.finish_operation(
        crate::core::history::TransactionType::Remove,
        changes,
        record_result,
    )?;
    Ok(removed)
}

/// Clean up orphans and caches.
#[cfg_attr(
    not(any(feature = "arch", feature = "debian", feature = "fedora")),
    allow(clippy::unused_async)
)]
pub async fn clean(
    orphans: bool,
    cache: bool,
    aur: bool,
    all: bool,
    dry_run: bool,
    yes: bool,
) -> Result<()> {
    use crate::package_managers::Backend;

    #[cfg(not(any(feature = "arch", feature = "debian", feature = "fedora")))]
    let _ = yes;
    let backend = crate::package_managers::resolve_backend()?;
    if backend == Backend::Mock {
        return clean_mock(
            crate::core::env::distro::detect_distro(),
            orphans,
            cache,
            aur,
            all,
            dry_run,
        );
    }
    anyhow::ensure!(
        backend != Backend::MacOS,
        "Package cleanup is not implemented for the Homebrew backend"
    );
    #[cfg(feature = "fedora")]
    if backend == Backend::Fedora {
        anyhow::ensure!(!aur, "AUR cleanup is not available on Fedora");
        return handle_fedora_clean(orphans, cache, all, dry_run, yes).await;
    }
    if dry_run {
        crate::cli::modern_ui::print_phase_header("🧹", "Clean Preview", "dry run");
    } else {
        crate::cli::modern_ui::print_phase_header("🧹", "Clean", clean_phase_detail(backend));
    }
    println!();

    #[cfg(feature = "debian")]
    if backend == Backend::Debian {
        validate_debian_clean_flags(cache, aur, all)?;
        if !orphans {
            println!(
                "  {} To remove orphan packages: {}",
                style::dim("·"),
                style::accent("omg clean --orphans")
            );
            println!();
            return Ok(());
        }
        if !dry_run && !crate::core::is_root() {
            // Elevate before planning and confirmation so the exact approved
            // orphan plan is revalidated under the native APT lock.
            let mut elevated_args = vec!["clean", "--orphans"];
            if yes {
                elevated_args.push("--yes");
            }
            return crate::core::privilege::run_privileged_child(&elevated_args).await;
        }
        let orphan_list = tokio::task::spawn_blocking(crate::package_managers::apt::list_orphans)
            .await
            .context("APT orphan listing task failed")??;
        if orphan_list.is_empty() {
            println!("  {} No orphan packages found", style::positive("✓"));
            if dry_run {
                crate::cli::ui::print_dry_run_footer();
            }
            return Ok(());
        }
        let plan = {
            let targets = orphan_list.clone();
            tokio::task::spawn_blocking(move || {
                crate::package_managers::apt::plan_orphan_removal(&targets)
            })
            .await
            .context("APT orphan planning task failed")??
        };
        if dry_run {
            println!(
                "  {} Would remove {} orphan packages:",
                style::accent("→"),
                plan.len()
            );
            for pkg in plan.iter().take(10) {
                println!(
                    "    {} {} ({})",
                    style::dim("·"),
                    style::sanitize_terminal_text(&pkg.name),
                    style::sanitize_terminal_text(&pkg.version)
                );
            }
            if plan.len() > 10 {
                println!("    {} and {} more...", style::dim("·"), plan.len() - 10);
            }
            println!(
                "    Run: {} without --dry-run to apply",
                style::accent("omg clean --orphans")
            );
            crate::cli::ui::print_dry_run_footer();
            return Ok(());
        }
        if !yes {
            println!(
                "  {} Orphan packages to remove ({}):",
                style::accent("→"),
                plan.len()
            );
            for pkg in &plan {
                println!(
                    "    {} {} ({})",
                    style::dim("·"),
                    style::sanitize_terminal_text(&pkg.name),
                    style::sanitize_terminal_text(&pkg.version)
                );
            }
            if !super::common::confirm_cleanup(yes).await? {
                crate::cli::modern_ui::print_warning("Cancelled orphan removal");
                return Ok(());
            }
        }
        let history = crate::core::history::HistoryManager::new()?;
        let changes = debian_orphan_history_changes(&plan);
        let removed = record_debian_orphan_removal(
            &history,
            changes,
            crate::package_managers::apt::replay_orphan_removal(orphan_list, plan),
        )
        .await?;
        let noun = if removed == 1 { "package" } else { "packages" };
        crate::cli::modern_ui::print_success(&format!("Removed {removed} orphan {noun}"));
        return Ok(());
    }

    #[cfg(not(feature = "arch"))]
    anyhow::bail!("The selected {backend:?} package backend is not compiled in");

    #[cfg(feature = "arch")]
    {
        let do_orphans = orphans || all;
        let do_cache = cache || all;
        let do_aur = aur || all;

        if !do_orphans && !do_cache && !do_aur {
            let orphan_list = tokio::task::spawn_blocking(list_orphans_direct)
                .await
                .context("Orphan listing task failed")?
                .context("Failed to list orphan packages")?;
            if !orphan_list.is_empty() {
                println!(
                    "  {} {} orphan packages can be removed",
                    style::dim("·"),
                    style::caution(&orphan_list.len().to_string())
                );
                println!("    Run: {}", style::accent("omg clean --orphans"));
            }

            println!(
                "  {} To clear package cache: {}",
                style::dim("·"),
                style::accent("omg clean --cache")
            );
            println!(
                "  {} To clear AUR builds: {}",
                style::dim("·"),
                style::accent("omg clean --aur")
            );
            println!(
                "  {} To clean everything: {}",
                style::dim("·"),
                style::accent("omg clean --all")
            );
            println!();
            return Ok(());
        }

        let elevated_args = arch_elevated_clean_args(do_orphans, do_cache);
        Box::pin(run_arch_clean_mutations(
            ArchCleanOptions {
                do_orphans,
                do_cache,
                do_aur,
                dry_run,
                yes,
                test_mode: crate::core::paths::test_mode(),
                is_root: crate::core::privilege::is_root(),
            },
            ArchCleanHooks {
                confirm: super::common::confirm_cleanup(yes),
                warn_rollback: warn_rollback_default_cache_deletions,
                clean_aur: clean_aur_cache,
                elevate: crate::core::privilege::run_privileged_child(&elevated_args),
                remove_orphans: remove_orphans(),
                preview_cache: clean_cache_preview,
                apply_cache: clean_cache,
            },
        ))
        .await
    }
}

#[cfg(feature = "arch")]
fn warn_rollback_default_cache_deletions() {
    warn_rollback_referenced_cache_deletions(1);
}

#[cfg(feature = "arch")]
fn clean_aur_cache() -> Result<()> {
    AurClient::new()?.clean_all()
}

#[cfg(feature = "arch")]
fn warn_rollback_referenced_cache_deletions(keep_versions: usize) {
    let rollback_versions = crate::core::history::HistoryManager::new()
        .and_then(|history| history.rollback_referenced_versions(30));
    let deletion_candidates = cache_deletion_candidate_versions(keep_versions);
    warn_rollback_referenced_cache_deletions_with(rollback_versions, deletion_candidates);
}

#[cfg(feature = "arch")]
fn warn_rollback_referenced_cache_deletions_with(
    rollback_versions: Result<Vec<(String, String)>>,
    deletion_candidates: Result<std::collections::HashSet<(String, String)>>,
) {
    let rollback_versions = match rollback_versions {
        Ok(referenced) if !referenced.is_empty() => referenced,
        Ok(_) => return,
        Err(history_error) => {
            tracing::debug!(
                "Could not check history for rollback-referenced versions: {history_error}"
            );
            return;
        }
    };
    let deletion_candidates = match deletion_candidates {
        Ok(candidates) => candidates,
        Err(error) => {
            tracing::debug!("Could not inspect cache deletion candidates: {error}");
            return;
        }
    };
    let impacted: Vec<(String, String)> = rollback_versions
        .into_iter()
        .filter(|pair| deletion_candidates.contains(pair))
        .collect();
    if impacted.is_empty() {
        return;
    }
    println!(
        "  {} Cleaning will remove cached versions referenced by recent rollback plans:",
        style::caution("⚠")
    );
    for (name, version) in &impacted {
        println!(
            "    - {} {}",
            style::sanitize_terminal_text(name),
            style::sanitize_terminal_text(version)
        );
    }
    println!("  After this, 'omg rollback' cannot restore those versions.");
}

fn clean_mock(
    distro: crate::core::env::distro::Distro,
    orphans: bool,
    cache: bool,
    aur: bool,
    all: bool,
    dry_run: bool,
) -> Result<()> {
    use crate::core::env::distro::Distro;

    let requested = orphans || cache || aur || all;
    if requested {
        anyhow::ensure!(
            dry_run,
            "Mock cleanup cannot mutate native package databases or caches; use --dry-run"
        );
    }
    let options = match distro {
        Distro::Arch => "--orphans, --cache, --aur, or --all",
        Distro::Debian | Distro::Ubuntu => {
            validate_debian_clean_flags(cache, aur, all)?;
            "--orphans"
        }
        Distro::Fedora => {
            anyhow::ensure!(!aur, "AUR cleanup is not available on Fedora");
            "--orphans, --cache, or --all"
        }
        Distro::MacOS => anyhow::bail!("Package cleanup is not implemented for Homebrew"),
        Distro::Unknown => anyhow::bail!("Package cleanup requires a supported distribution"),
    };

    if !requested {
        println!("Mock cleanup preview; use {options} with --dry-run");
        return Ok(());
    }
    crate::cli::modern_ui::print_phase_header("🧹", "Clean Preview", "dry run");
    println!();
    if orphans || all {
        println!(
            "  {} Would remove orphan packages (mock has no dependency graph)",
            style::accent("→")
        );
    }
    if cache || all {
        println!(
            "  {} Would clear package cache (mock has no native archives)",
            style::accent("→")
        );
    }
    if aur || (all && distro == Distro::Arch) {
        println!(
            "  {} Would clean AUR build directories (mock has no AUR cache)",
            style::accent("→")
        );
    }
    crate::cli::ui::print_dry_run_footer();
    Ok(())
}

#[cfg(feature = "fedora")]
async fn handle_fedora_clean(
    orphans: bool,
    cache: bool,
    all: bool,
    dry_run: bool,
    yes: bool,
) -> Result<()> {
    use crate::package_managers::dnf::{DnfCleanup, DnfPackageManager};

    let orphans = orphans || all;
    let cache = cache || all;
    let scope = match (orphans, cache) {
        (true, true) => "Unneeded packages and downloaded archives",
        (true, false) => "Unneeded packages",
        (false, true) => "Downloaded package archives",
        (false, false) => "Available cleanup options",
    };
    let phase = if dry_run { "Clean Preview" } else { "Clean" };
    crate::cli::modern_ui::print_phase_header("🧹", phase, scope);
    println!();

    if !orphans && !cache {
        let count = DnfPackageManager::orphan_count().await?;
        println!(
            "DNF found {count} unneeded packages (omg clean --orphans --dry-run to preview removals)"
        );
        println!("To clear downloaded package archives: omg clean --cache");
        return Ok(());
    }
    let manager = DnfPackageManager::new();
    // No top-level prompt here: DnfPackageManager::cleanup owns the y/n
    // contract. A second prompt would double-consume piped answers; forward
    // explicit confirmation to the native transaction instead.
    if orphans {
        if dry_run {
            let preview = DnfPackageManager::preview_orphan_cleanup().await?;
            super::common::print_dnf_preview(&preview);
        } else {
            let history = crate::core::history::HistoryManager::new()?;
            manager
                .cleanup(DnfCleanup::Orphans { yes }, Some(&history))
                .await?;
        }
    }
    if cache {
        if dry_run {
            println!("Would clear downloaded package archives (dnf clean packages)");
        } else {
            manager.cleanup(DnfCleanup::PackageCache, None).await?;
        }
    }
    if dry_run {
        crate::cli::ui::print_dry_run_footer();
    }
    Ok(())
}

#[cfg(any(test, feature = "arch"))]
fn report_cache_clean(result: Result<(usize, u64)>, dry_run: bool) -> Result<()> {
    let (removed, freed) = result.map_err(|error| {
        let action = if dry_run { "preview" } else { "clear" };
        error.context(format!("Failed to {action} package cache"))
    })?;
    let freed_mb = freed as f64 / 1024.0 / 1024.0;
    if dry_run {
        println!(
            "  {} Would clear package cache: {removed} archive(s) ({freed_mb:.2} MB, keep 1 recent version)",
            style::accent("→")
        );
    } else {
        println!(
            "  {} Removed {removed} files, freed {freed_mb:.2} MB",
            style::positive("✓")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "arch"))]
    fn run_without_test_mode<F: std::future::Future<Output = ()>>(
        name: &str,
        fixture: impl FnOnce() -> F,
    ) {
        if crate::core::testing::run_isolated_test(name) {
            return;
        }
        temp_env::with_vars(
            [("OMG_TEST_MODE", None::<&str>), ("OMG_TEST_DISTRO", None)],
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("create isolated test runtime")
                    .block_on(fixture());
            },
        );
    }

    #[test]
    fn mock_cleanup_respects_distribution_and_dry_run() {
        use crate::core::env::distro::Distro;
        #[cfg(feature = "arch")]
        const DEBIAN_AUR_ERROR: &str = "AUR cleanup is not available on Debian-like systems";
        #[cfg(not(feature = "arch"))]
        const DEBIAN_AUR_ERROR: &str = "AUR cleanup is not available without the Arch backend";
        for distro in [Distro::Debian, Distro::Ubuntu] {
            clean_mock(distro, true, false, false, false, true).unwrap();
            for (cache, aur, all, expected) in [
                (
                    true,
                    false,
                    false,
                    "Cache and AUR cleanup are not supported on the APT backend",
                ),
                (false, true, false, DEBIAN_AUR_ERROR),
                (
                    false,
                    false,
                    true,
                    "Cache and AUR cleanup are not supported on the APT backend",
                ),
            ] {
                let error = clean_mock(distro, true, cache, aur, all, true).unwrap_err();
                assert_eq!(error.to_string(), expected);
            }
        }
        clean_mock(Distro::Fedora, false, false, false, true, true).unwrap();
        let error = clean_mock(Distro::Fedora, false, false, true, true, true).unwrap_err();
        assert_eq!(error.to_string(), "AUR cleanup is not available on Fedora");
        clean_mock(Distro::Arch, false, false, true, false, true).unwrap();
        clean_mock(Distro::Arch, false, false, false, false, true).unwrap();
        let error = clean_mock(Distro::Arch, false, false, false, true, false).unwrap_err();
        assert!(error.to_string().contains("use --dry-run"));
    }

    #[test]
    fn cache_clean_failure_returns_err() {
        let result = report_cache_clean(Err(anyhow::anyhow!("permission denied")), false);
        assert!(
            result.is_err(),
            "failed cache cleanup must be a CLI error so the process exits non-zero"
        );
        assert!(
            format!("{:#}", result.unwrap_err()).contains("permission denied"),
            "original cache cleanup error must be preserved"
        );
    }

    #[test]
    fn cache_clean_success_returns_ok() {
        assert!(report_cache_clean(Ok((3, 4096)), false).is_ok());
        assert!(report_cache_clean(Ok((2, 8192)), true).is_ok());
    }

    #[test]
    #[serial_test::serial]
    fn debian_orphan_cleanup_records_success_and_failure_history() -> Result<()> {
        use crate::core::history::{HistoryManager, TransactionType};
        use crate::package_managers::types::RemovalPackage;

        let dir = tempfile::tempdir()?;
        let data = dir.path().to_str().expect("tempdir path is UTF-8");
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some("1")),
                ("OMG_NATIVE_TEST_DATA_DIR", Some("1")),
                ("OMG_DATA_DIR", Some(data)),
            ],
            || {
                let history = HistoryManager::new_in(dir.path().join("history.json"))?;
                let plan = vec![
                    RemovalPackage {
                        name: "libunused".to_owned(),
                        version: "1.2-3".to_owned(),
                    },
                    RemovalPackage {
                        name: "libforeign:i386".to_owned(),
                        version: "4.5-6".to_owned(),
                    },
                ];
                let changes = debian_orphan_history_changes(&plan);
                assert_eq!(changes.len(), 2);
                assert_eq!(changes[0].name, "libunused");
                assert_eq!(changes[0].architecture, None);
                assert_eq!(changes[0].old_version.as_deref(), Some("1.2-3"));
                assert_eq!(changes[0].new_version, None);
                assert_eq!(changes[0].source, "apt");
                assert_eq!(changes[1].name, "libforeign");
                assert_eq!(changes[1].architecture.as_deref(), Some("i386"));
                assert_eq!(changes[1].old_version.as_deref(), Some("4.5-6"));

                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                runtime.block_on(async {
                    let removed = record_debian_orphan_removal(
                        &history,
                        changes.clone(),
                        std::future::ready(Ok(2)),
                    )
                    .await?;
                    assert_eq!(removed, 2);

                    let err = record_debian_orphan_removal(
                        &history,
                        changes,
                        std::future::ready(Err(anyhow::anyhow!("APT orphan commit failed"))),
                    )
                    .await
                    .expect_err("failed orphan removal must propagate error");
                    assert!(
                        err.to_string().contains("APT orphan commit failed"),
                        "{err:#}"
                    );
                    Ok::<_, anyhow::Error>(())
                })?;

                let transactions = history.load()?;
                assert_eq!(transactions.len(), 2);
                assert_eq!(transactions[0].transaction_type, TransactionType::Remove);
                assert!(transactions[0].success);
                assert_eq!(transactions[0].changes.len(), 2);
                assert_eq!(transactions[1].transaction_type, TransactionType::Remove);
                assert!(!transactions[1].success);
                assert_eq!(transactions[1].changes.len(), 2);
                Ok(())
            },
        )
    }

    #[cfg(feature = "arch")]
    #[test]
    #[serial_test::serial]
    fn arch_clean_dry_run_aur_and_rollback_warning_paths() {
        use std::collections::HashSet;

        let noop_warn: fn() = || {};
        let ok_unit = || Ok(());
        let ok_cache: fn(usize) -> Result<(usize, u64)> = |_| Ok((1, 1024));

        // Cover every branch of rollback-referenced cache warnings deterministically
        // without relying on env vars that are ignored under UID 0.
        assert_eq!(
            clean_phase_detail(crate::package_managers::Backend::Debian),
            "removing orphan packages"
        );
        assert_eq!(
            clean_phase_detail(crate::package_managers::Backend::Arch),
            "removing orphans and cache"
        );
        assert_eq!(
            arch_elevated_clean_args(true, true),
            ["clean", "--yes", "--orphans", "--cache"]
        );
        assert_eq!(arch_elevated_clean_args(false, false), ["clean", "--yes"]);
        warn_rollback_default_cache_deletions();
        warn_rollback_referenced_cache_deletions_with(Ok(Vec::new()), Ok(HashSet::new()));
        warn_rollback_referenced_cache_deletions_with(
            Err(anyhow::anyhow!("corrupt history")),
            Ok(HashSet::new()),
        );
        warn_rollback_referenced_cache_deletions_with(
            Ok(vec![("foo".into(), "1.0-1".into())]),
            Err(anyhow::anyhow!("unreadable cache")),
        );
        warn_rollback_referenced_cache_deletions_with(
            Ok(vec![("foo".into(), "1.0-1".into())]),
            Ok(HashSet::from([("bar".into(), "2.0-1".into())])),
        );
        warn_rollback_referenced_cache_deletions_with(
            Ok(vec![("foo".into(), "1.0-1".into())]),
            Ok(HashSet::from([("foo".into(), "1.0-1".into())])),
        );

        let (dir, root, db) = super::super::test_support::create_alpm_fixture();
        let local = db.join("local");
        for idx in 0..11 {
            let pkg_dir = local.join(format!("orphan-{idx:02}-1.0-1"));
            std::fs::create_dir_all(&pkg_dir).expect("orphan dir");
            std::fs::write(
                pkg_dir.join("desc"),
                format!(
                    "%NAME%\norphan-{idx:02}\n\n%VERSION%\n1.0-1\n\n%ARCH%\nx86_64\n\n%SIZE%\n1024\n\n%REASON%\n1\n\n"
                ),
            )
            .expect("orphan desc");
        }

        let _restore = super::super::test_support::RestoreAlpm;
        crate::package_managers::alpm_direct::clear_alpm_cache();
        crate::core::paths::set_test_overrides(Some(root), Some(db));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("clean test runtime");

        let aur_cache = dir.path().join("aur-cache");
        std::fs::create_dir_all(&aur_cache).expect("aur cache");

        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None::<&str>),
                ("OMG_TEST_DISTRO", None),
                (
                    "OMG_CACHE_DIR",
                    Some(aur_cache.to_str().expect("aur cache utf8")),
                ),
            ],
            || {
                clean_aur_cache().expect("isolated AUR clean");
                rt.block_on(async {
                    clean(false, false, false, false, false, true)
                        .await
                        .expect("no-flags clean overview");
                    clean(true, true, true, false, true, true)
                        .await
                        .expect("dry-run clean all");
                    run_arch_clean_mutations(
                        ArchCleanOptions {
                            do_orphans: true,
                            do_cache: true,
                            do_aur: true,
                            dry_run: false,
                            yes: false,
                            test_mode: false,
                            is_root: false,
                        },
                        ArchCleanHooks {
                            confirm: std::future::ready(Ok(false)),
                            warn_rollback: noop_warn,
                            clean_aur: ok_unit,
                            elevate: std::future::ready(Ok(())),
                            remove_orphans: std::future::ready(Ok(())),
                            preview_cache: ok_cache,
                            apply_cache: ok_cache,
                        },
                    )
                    .await
                    .expect("cancelled cleanup path");
                    run_arch_clean_mutations(
                        ArchCleanOptions {
                            do_orphans: true,
                            do_cache: true,
                            do_aur: true,
                            dry_run: false,
                            yes: true,
                            test_mode: false,
                            is_root: false,
                        },
                        ArchCleanHooks {
                            confirm: std::future::ready(Ok(true)),
                            warn_rollback: noop_warn,
                            clean_aur: ok_unit,
                            elevate: std::future::ready(Ok(())),
                            remove_orphans: std::future::ready(Ok(())),
                            preview_cache: ok_cache,
                            apply_cache: ok_cache,
                        },
                    )
                    .await
                    .expect("elevated non-root path");
                    run_arch_clean_mutations(
                        ArchCleanOptions {
                            do_orphans: true,
                            do_cache: true,
                            do_aur: true,
                            dry_run: false,
                            yes: true,
                            test_mode: false,
                            is_root: true,
                        },
                        ArchCleanHooks {
                            confirm: std::future::ready(Ok(true)),
                            warn_rollback: noop_warn,
                            clean_aur: ok_unit,
                            elevate: std::future::ready(Ok(())),
                            remove_orphans: std::future::ready(Ok(())),
                            preview_cache: ok_cache,
                            apply_cache: ok_cache,
                        },
                    )
                    .await
                    .expect("root in-process clean path");
                    run_arch_clean_mutations(
                        ArchCleanOptions {
                            do_orphans: false,
                            do_cache: false,
                            do_aur: false,
                            dry_run: false,
                            yes: true,
                            test_mode: false,
                            is_root: true,
                        },
                        ArchCleanHooks {
                            confirm: std::future::ready(Ok(true)),
                            warn_rollback: noop_warn,
                            clean_aur: ok_unit,
                            elevate: std::future::ready(Ok(())),
                            remove_orphans: std::future::ready(Ok(())),
                            preview_cache: ok_cache,
                            apply_cache: ok_cache,
                        },
                    )
                    .await
                    .expect("noop flags path");
                });
            },
        );
    }

    #[test]
    fn cache_preview_propagates_lookup_errors() {
        let error = report_cache_clean(Err(anyhow::anyhow!("unreadable cache")), true).unwrap_err();
        assert_eq!(error.to_string(), "Failed to preview package cache");
        assert_eq!(error.root_cause().to_string(), "unreadable cache");
    }

    #[test]
    #[cfg(not(any(
        feature = "arch",
        feature = "debian",
        feature = "debian-pure",
        feature = "fedora"
    )))]
    fn clean_orphans_without_backend_fails() {
        run_without_test_mode(
            "cli::packages::clean::tests::clean_orphans_without_backend_fails",
            clean_orphans_without_backend_fixture,
        );
    }

    #[cfg(not(any(
        feature = "arch",
        feature = "debian",
        feature = "debian-pure",
        feature = "fedora"
    )))]
    async fn clean_orphans_without_backend_fixture() {
        let error = clean(true, false, false, false, false, true)
            .await
            .expect_err("orphan removal with no backend must not look like success");
        let expected = super::super::test_support::expected_missing_backend_error(
            crate::core::env::distro::detect_distro(),
        );
        assert_eq!(
            error.to_string(),
            expected,
            "selected backend must fail with its own unsupported-operation cause: {error}"
        );
    }

    #[test]
    #[cfg(not(any(
        feature = "arch",
        feature = "debian",
        feature = "debian-pure",
        feature = "fedora"
    )))]
    fn clean_cache_without_backend_fails() {
        run_without_test_mode(
            "cli::packages::clean::tests::clean_cache_without_backend_fails",
            clean_cache_without_backend_fixture,
        );
    }

    #[cfg(not(any(
        feature = "arch",
        feature = "debian",
        feature = "debian-pure",
        feature = "fedora"
    )))]
    async fn clean_cache_without_backend_fixture() {
        let error = clean(false, true, false, false, false, true)
            .await
            .expect_err("cache cleanup with no backend must not look like success");
        let expected = super::super::test_support::expected_missing_backend_error(
            crate::core::env::distro::detect_distro(),
        );
        assert_eq!(
            error.to_string(),
            expected,
            "selected backend must fail with its own unsupported-operation cause: {error}"
        );
    }

    #[test]
    #[cfg(not(feature = "arch"))]
    fn clean_aur_without_arch_fails() {
        run_without_test_mode(
            "cli::packages::clean::tests::clean_aur_without_arch_fails",
            clean_aur_without_arch_fixture,
        );
    }

    #[cfg(not(feature = "arch"))]
    async fn clean_aur_without_arch_fixture() {
        let error = clean(false, false, true, false, false, true)
            .await
            .expect_err("AUR cleanup without the Arch backend must not look like success");
        use crate::core::env::distro::Distro;
        let distro = crate::core::env::distro::detect_distro();
        let expected = match distro {
            Distro::Debian | Distro::Ubuntu if cfg!(feature = "debian") => {
                "AUR cleanup is not available without the Arch backend"
            }
            Distro::Debian | Distro::Ubuntu if cfg!(feature = "debian-pure") => {
                "The Debian indexing feature is not a live APT backend. Install the Debian/Ubuntu omg build, or rebuild with --no-default-features --features debian,pgp,license"
            }
            Distro::Fedora if cfg!(feature = "fedora") => "AUR cleanup is not available on Fedora",
            other => super::super::test_support::expected_missing_backend_error(other),
        };
        assert_eq!(
            error.to_string(),
            expected,
            "AUR cleanup without Arch must fail closed; got: {error}"
        );
    }
}
