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
fn warn_rollback_cache_default() {
    warn_rollback_referenced_cache_deletions(1);
}

#[cfg(feature = "arch")]
fn clean_aur_default() -> Result<()> {
    AurClient::new()?.clean_all()
}

#[cfg(feature = "arch")]
#[expect(clippy::too_many_arguments)]
async fn run_arch_clean_mutations<FConf, FAur, FElev, FOrph>(
    opts: ArchCleanOptions,
    confirm: FConf,
    warn_rollback: fn(),
    clean_aur: FAur,
    elevate: FElev,
    remove_orphans_op: FOrph,
    preview_cache: fn(usize) -> Result<(usize, u64)>,
    apply_cache: fn(usize) -> Result<(usize, u64)>,
) -> Result<()>
where
    FConf: std::future::Future<Output = Result<bool>>,
    FAur: FnOnce() -> Result<()>,
    FElev: std::future::Future<Output = Result<()>>,
    FOrph: std::future::Future<Output = Result<()>>,
{
    if !opts.dry_run && opts.do_cache && !(opts.yes && opts.is_root) {
        warn_rollback();
    }

    if !opts.dry_run && !confirm.await? {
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
            clean_aur()?;
        }
    }

    if opts.should_elevate() {
        return elevate.await;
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
            remove_orphans_op.await?;
        }
    }

    if opts.do_cache {
        let result = if opts.dry_run {
            preview_cache(1)
        } else {
            crate::cli::modern_ui::print_info("Clearing package cache...");
            apply_cache(1)
        };
        report_cache_clean(result, opts.dry_run)?;
    }

    if opts.dry_run {
        println!();
        println!("  {} No changes made (dry run)", style::info("ℹ"));
        println!();
    } else {
        crate::cli::modern_ui::print_success("Cleanup complete!");
    }
    Ok(())
}

fn apt_cleanup_requests_unsupported_work(cache: bool, aur: bool, all: bool) -> bool {
    cache || aur || all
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
        if aur {
            #[cfg(feature = "arch")]
            anyhow::bail!("AUR cleanup is not available on Debian-like systems");
            #[cfg(not(feature = "arch"))]
            anyhow::bail!("AUR cleanup is not available without the Arch backend");
        }
        if apt_cleanup_requests_unsupported_work(cache, aur, all) {
            anyhow::bail!("Cache and AUR cleanup are not supported on the APT backend");
        }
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
                println!();
                println!("  {} No changes made (dry run)", style::info("ℹ"));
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
            println!();
            println!("  {} No changes made (dry run)", style::info("ℹ"));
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
        let removed =
            crate::package_managers::apt::replay_orphan_removal(orphan_list, plan).await?;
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
            super::common::confirm_cleanup(yes),
            warn_rollback_cache_default,
            clean_aur_default,
            crate::core::privilege::run_privileged_child(&elevated_args),
            remove_orphans(),
            clean_cache_preview,
            clean_cache,
        ))
        .await
    }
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
            anyhow::ensure!(
                !apt_cleanup_requests_unsupported_work(cache, aur, all),
                "Cache and AUR cleanup are not supported on the APT backend"
            );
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
    println!("  {} No changes made (dry run)", style::info("ℹ"));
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
        println!("No changes made (dry run)");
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
        for distro in [Distro::Debian, Distro::Ubuntu] {
            clean_mock(distro, true, false, false, false, true).unwrap();
            for (cache, aur, all) in [
                (true, false, false),
                (false, true, false),
                (false, false, true),
            ] {
                let error = clean_mock(distro, true, cache, aur, all, true).unwrap_err();
                assert_eq!(
                    error.to_string(),
                    "Cache and AUR cleanup are not supported on the APT backend"
                );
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

    #[cfg(feature = "arch")]
    #[test]
    #[serial_test::serial]
    fn arch_clean_dry_run_aur_and_rollback_warning_paths() {
        use std::collections::HashSet;

        struct RestoreAlpm;
        impl Drop for RestoreAlpm {
            fn drop(&mut self) {
                crate::core::paths::reset_test_overrides();
                crate::package_managers::alpm_direct::clear_alpm_cache();
            }
        }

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
        warn_rollback_cache_default();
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

        let dir = tempfile::tempdir().expect("arch clean fixture");
        let root = dir.path().join("root");
        let db = dir.path().join("db");
        let local = db.join("local");
        let sync = db.join("sync");
        std::fs::create_dir_all(&root).expect("root dir");
        std::fs::create_dir_all(&local).expect("local dir");
        std::fs::create_dir_all(&sync).expect("sync dir");
        std::fs::write(local.join("ALPM_DB_VERSION"), "9\n").expect("db version");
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

        let _restore = RestoreAlpm;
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
                clean_aur_default().expect("isolated AUR clean");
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
                        std::future::ready(Ok(false)),
                        noop_warn,
                        ok_unit,
                        std::future::ready(Ok(())),
                        std::future::ready(Ok(())),
                        ok_cache,
                        ok_cache,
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
                        std::future::ready(Ok(true)),
                        noop_warn,
                        ok_unit,
                        std::future::ready(Ok(())),
                        std::future::ready(Ok(())),
                        ok_cache,
                        ok_cache,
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
                        std::future::ready(Ok(true)),
                        noop_warn,
                        ok_unit,
                        std::future::ready(Ok(())),
                        std::future::ready(Ok(())),
                        ok_cache,
                        ok_cache,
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
                        std::future::ready(Ok(true)),
                        noop_warn,
                        ok_unit,
                        std::future::ready(Ok(())),
                        std::future::ready(Ok(())),
                        ok_cache,
                        ok_cache,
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
        use crate::core::env::distro::Distro;
        let expected = match crate::core::env::distro::detect_distro() {
            Distro::MacOS => "Package cleanup is not implemented for the Homebrew backend",
            Distro::Arch => {
                "This omg binary lacks the arch package backend required by Arch. Install the matching distro build, or rebuild with --no-default-features --features arch,pgp,license"
            }
            Distro::Debian => {
                "This omg binary lacks the debian package backend required by Debian. Install the matching distro build, or rebuild with --no-default-features --features debian,pgp,license"
            }
            Distro::Ubuntu => {
                "This omg binary lacks the debian package backend required by Ubuntu. Install the matching distro build, or rebuild with --no-default-features --features debian,pgp,license"
            }
            Distro::Fedora => {
                "This omg binary lacks the fedora package backend required by Fedora. Install the matching distro build, or rebuild with --no-default-features --features fedora,pgp,license"
            }
            Distro::Unknown => {
                "Unsupported Linux distribution: no live package backend can be selected"
            }
        };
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
        use crate::core::env::distro::Distro;
        let expected = match crate::core::env::distro::detect_distro() {
            Distro::MacOS => "Package cleanup is not implemented for the Homebrew backend",
            Distro::Arch => {
                "This omg binary lacks the arch package backend required by Arch. Install the matching distro build, or rebuild with --no-default-features --features arch,pgp,license"
            }
            Distro::Debian => {
                "This omg binary lacks the debian package backend required by Debian. Install the matching distro build, or rebuild with --no-default-features --features debian,pgp,license"
            }
            Distro::Ubuntu => {
                "This omg binary lacks the debian package backend required by Ubuntu. Install the matching distro build, or rebuild with --no-default-features --features debian,pgp,license"
            }
            Distro::Fedora => {
                "This omg binary lacks the fedora package backend required by Fedora. Install the matching distro build, or rebuild with --no-default-features --features fedora,pgp,license"
            }
            Distro::Unknown => {
                "Unsupported Linux distribution: no live package backend can be selected"
            }
        };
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
        let expected = match crate::core::env::distro::detect_distro() {
            Distro::MacOS => "Package cleanup is not implemented for the Homebrew backend",
            Distro::Debian | Distro::Ubuntu if cfg!(feature = "debian") => {
                "AUR cleanup is not available without the Arch backend"
            }
            Distro::Debian | Distro::Ubuntu if cfg!(feature = "debian-pure") => {
                "The Debian indexing feature is not a live APT backend. Install the Debian/Ubuntu omg build, or rebuild with --no-default-features --features debian,pgp,license"
            }
            Distro::Fedora if cfg!(feature = "fedora") => "AUR cleanup is not available on Fedora",
            Distro::Arch => {
                "This omg binary lacks the arch package backend required by Arch. Install the matching distro build, or rebuild with --no-default-features --features arch,pgp,license"
            }
            Distro::Debian => {
                "This omg binary lacks the debian package backend required by Debian. Install the matching distro build, or rebuild with --no-default-features --features debian,pgp,license"
            }
            Distro::Ubuntu => {
                "This omg binary lacks the debian package backend required by Ubuntu. Install the matching distro build, or rebuild with --no-default-features --features debian,pgp,license"
            }
            Distro::Fedora => {
                "This omg binary lacks the fedora package backend required by Fedora. Install the matching distro build, or rebuild with --no-default-features --features fedora,pgp,license"
            }
            Distro::Unknown => {
                "Unsupported Linux distribution: no live package backend can be selected"
            }
        };
        assert_eq!(
            error.to_string(),
            expected,
            "AUR cleanup without Arch must fail closed; got: {error}"
        );
    }
}
