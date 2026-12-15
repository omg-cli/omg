//! Clean/orphan functionality for packages

#[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure"))]
use anyhow::Context;
use anyhow::Result;

use crate::cli::style;

#[cfg(any(feature = "debian", feature = "debian-pure"))]
use crate::core::env::distro::is_debian_like;

#[cfg(feature = "arch")]
use crate::package_managers::{
    AurClient, clean_cache, clean_cache_preview, list_orphans_direct, remove_orphans,
};

#[cfg(all(feature = "debian-pure", not(feature = "debian")))]
use crate::package_managers::debian_db::{clean_package_cache, list_orphans_fast};

#[cfg(any(test, feature = "debian"))]
fn apt_cleanup_requests_unsupported_work(cache: bool, aur: bool, all: bool) -> bool {
    cache || aur || all
}

/// Clean up orphans and caches.
#[allow(
    clippy::needless_return,
    reason = "additive backend feature branches return before compiled fallbacks"
)]
pub async fn clean(
    orphans: bool,
    cache: bool,
    aur: bool,
    all: bool,
    dry_run: bool,
    yes: bool,
) -> Result<()> {
    let backend = crate::package_managers::resolve_backend()?;
    if backend == crate::package_managers::Backend::Mock {
        return clean_mock(orphans, cache, aur, all, dry_run);
    }
    anyhow::ensure!(
        backend != crate::package_managers::Backend::MacOS,
        "Package cleanup is not implemented for the Homebrew backend"
    );
    #[cfg(feature = "fedora")]
    if backend == crate::package_managers::Backend::Fedora {
        anyhow::ensure!(!aur, "AUR cleanup is not available on Fedora");
        return handle_fedora_clean(orphans, cache, all, dry_run, yes).await;
    }
    if dry_run {
        crate::cli::modern_ui::print_phase_header("🧹", "Clean Preview", "dry run");
    } else {
        crate::cli::modern_ui::print_phase_header("🧹", "Clean", "removing orphans and cache");
    }
    println!();

    #[cfg(not(feature = "arch"))]
    if aur {
        anyhow::bail!("AUR cleanup is not available without the Arch backend");
    }

    // AUR cleanup needs an Arch-style package database. On Debian-like hosts
    // the Debian backends own routing below and cannot serve AUR, so fail
    // explicitly instead of silently ignoring the flag — including when the
    // Arch backend is compiled in for use on other hosts.
    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    if aur && is_debian_like() {
        anyhow::bail!("AUR cleanup is not available on Debian-like systems");
    }

    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    if is_debian_like() {
        #[cfg(all(feature = "debian-pure", not(feature = "debian")))]
        {
            return handle_debian_pure_clean(orphans, cache, all, dry_run, yes).await;
        }

        #[cfg(feature = "debian")]
        {
            if apt_cleanup_requests_unsupported_work(cache, aur, all) {
                anyhow::bail!("Cache and AUR cleanup are not supported on the APT backend");
            }
            let do_orphans = orphans || all;
            if !do_orphans {
                println!(
                    "  {} To remove orphan packages: {}",
                    style::dim("·"),
                    style::accent("omg clean --orphans")
                );
                println!();
                return Ok(());
            }
            let orphan_list =
                tokio::task::spawn_blocking(crate::package_managers::apt::list_orphans)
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
            if dry_run {
                println!(
                    "  {} Would remove {} orphan packages:",
                    style::accent("→"),
                    orphan_list.len()
                );
                for pkg in orphan_list.iter().take(10) {
                    println!("    {} {}", style::dim("·"), pkg);
                }
                if orphan_list.len() > 10 {
                    println!(
                        "    {} and {} more...",
                        style::dim("·"),
                        orphan_list.len() - 10
                    );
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
                    orphan_list.len()
                );
                for pkg in &orphan_list {
                    println!("    {} {}", style::dim("·"), pkg);
                }
                print!("  Proceed with removal? [y/N] ");
                use std::io::Write;
                std::io::stdout().flush().ok();
                let mut answer = String::new();
                std::io::stdin()
                    .read_line(&mut answer)
                    .context("Failed to read confirmation input")?;
                if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                    println!("  {} Cancelled orphan removal", style::info("ℹ"));
                    return Ok(());
                }
            }
            let removed = crate::package_managers::apt::remove_orphan_list(orphan_list).await?;
            let noun = if removed == 1 { "package" } else { "packages" };
            println!("  {} Removed {removed} orphan {noun}", style::positive("✓"));
            return Ok(());
        }
    }

    // Compiled with only the Debian backends but running somewhere that is
    // not Debian-like: there is no Debian package database here to clean.
    // (With the Arch backend also compiled in, execution continues into the
    // Arch-capable block below instead.)
    #[cfg(all(
        feature = "debian-pure",
        not(feature = "arch"),
        not(feature = "debian")
    ))]
    {
        anyhow::bail!(
            "Clean requires a Debian-like system (or an Arch-enabled build); \
             no supported package database was found"
        );
    }

    #[cfg(any(feature = "arch", feature = "debian", not(feature = "debian-pure")))]
    {
        let do_orphans = orphans || all;
        let do_cache = cache || all;
        let do_aur = aur || all;

        if !do_orphans && !do_cache && !do_aur {
            // Default: show what can be cleaned
            #[cfg(feature = "arch")]
            {
                let orphan_list =
                    list_orphans_direct().context("Failed to list orphan packages")?;
                if !orphan_list.is_empty() {
                    println!(
                        "  {} {} orphan packages can be removed",
                        style::dim("·"),
                        style::caution(&orphan_list.len().to_string())
                    );
                    println!("    Run: {}", style::accent("omg clean --orphans"));
                }
            }

            println!(
                "  {} To clear package cache: {}",
                style::dim("·"),
                style::accent("omg clean --cache")
            );
            #[cfg(feature = "arch")]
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

        #[cfg(feature = "arch")]
        if !dry_run && do_cache {
            // Warn BEFORE confirmation, and intersect rollback-referenced
            // versions with the actual archive versions that cleanup will delete.
            warn_rollback_referenced_cache_deletions(1);
        }

        if !dry_run && !super::common::confirm_cleanup(yes).await? {
            crate::cli::modern_ui::print_warning("Cleanup cancelled");
            return Ok(());
        }

        // Perform caller-owned AUR cache cleanup in the unprivileged process
        // before elevating system-scoped orphan/cache operations.
        if do_aur {
            #[cfg(feature = "arch")]
            {
                if dry_run {
                    println!(
                        "  {} Would clean all AUR build directories",
                        style::accent("→")
                    );
                } else {
                    let aur_client = AurClient::new()?;
                    aur_client.clean_all()?;
                }
            }
            #[cfg(not(feature = "arch"))]
            {
                anyhow::bail!("AUR cleanup is not available without the Arch backend");
            }
        }

        #[cfg(feature = "arch")]
        if !dry_run
            && (do_orphans || do_cache)
            && !crate::core::paths::test_mode()
            && !crate::core::privilege::is_root()
        {
            let mut elevated_args = vec!["clean", "--yes"];
            if do_orphans {
                elevated_args.push("--orphans");
            }
            if do_cache {
                elevated_args.push("--cache");
            }
            return crate::core::privilege::run_self_sudo(&elevated_args).await;
        }

        if do_orphans {
            #[cfg(feature = "arch")]
            {
                if dry_run {
                    let orphan_list =
                        list_orphans_direct().context("Failed to list orphan packages")?;
                    println!(
                        "  {} Would remove {} orphan packages:",
                        style::accent("→"),
                        orphan_list.len()
                    );
                    for pkg in orphan_list.iter().take(10) {
                        println!("    {} {}", style::dim("·"), pkg);
                    }
                    if orphan_list.len() > 10 {
                        println!(
                            "    {} and {} more...",
                            style::dim("·"),
                            orphan_list.len() - 10
                        );
                    }
                } else {
                    remove_orphans().await?;
                }
            }
            #[cfg(not(any(feature = "arch", feature = "debian", feature = "debian-pure")))]
            {
                anyhow::bail!(
                    "Orphan removal is not available without an Arch or Debian package backend"
                );
            }
            #[cfg(all(
                feature = "debian",
                not(feature = "arch"),
                not(feature = "debian-pure")
            ))]
            {
                anyhow::bail!(
                    "Clean requires a Debian-like system (or an Arch-enabled build); \
                     no supported package database was found"
                );
            }
        }

        if do_cache {
            #[cfg(feature = "arch")]
            {
                if dry_run {
                    match clean_cache_preview(1) {
                        Ok((removed, freed)) => {
                            let freed_mb = freed as f64 / 1024.0 / 1024.0;
                            println!(
                                "  {} Would clear package cache: {} archive(s) ({:.2} MB, keep 1 recent version)",
                                style::accent("→"),
                                removed,
                                freed_mb
                            );
                        }
                        Err(e) => {
                            println!(
                                "  {} Would clear package cache (keep 1 recent version): {e}",
                                style::accent("→")
                            );
                        }
                    }
                } else {
                    crate::cli::modern_ui::print_info("Clearing package cache...");
                    match clean_cache(1) {
                        // Keep 1 version by default
                        Ok((removed, freed)) => {
                            println!(
                                "  {} Removed {} files, freed {:.2} MB",
                                style::positive("✓"),
                                removed,
                                freed as f64 / 1024.0 / 1024.0
                            );
                        }
                        Err(e) => {
                            return Err(e).context("Failed to clear package cache");
                        }
                    }
                }
            }
            #[cfg(all(feature = "debian", not(feature = "arch")))]
            {
                anyhow::bail!("Package cache cleanup is not supported on the APT backend");
            }
            #[cfg(not(any(feature = "arch", feature = "debian", feature = "debian-pure")))]
            {
                anyhow::bail!(
                    "Package cache cleanup is not available without a package manager backend"
                );
            }
        }

        if dry_run {
            println!();
            println!("  {} No changes made (dry run)", style::info("ℹ"));
            println!();
        } else {
            crate::cli::modern_ui::print_success("Cleanup complete!");
        }
        Ok(())
    }
}

#[cfg(feature = "arch")]
fn warn_rollback_referenced_cache_deletions(keep_versions: usize) {
    let rollback_versions = match crate::core::history::HistoryManager::new()
        .and_then(|history| history.rollback_referenced_versions(30))
    {
        Ok(referenced) if !referenced.is_empty() => referenced,
        Ok(_) => return,
        Err(history_error) => {
            tracing::debug!(
                "Could not check history for rollback-referenced versions: {history_error}"
            );
            return;
        }
    };
    let deletion_candidates = match cache_deletion_candidate_versions(keep_versions) {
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
        println!("    - {name} {version}");
    }
    println!("  After this, 'omg rollback' cannot restore those versions.");
}

#[cfg(feature = "arch")]
fn cache_deletion_candidate_versions(
    keep_versions: usize,
) -> Result<std::collections::HashSet<(String, String)>> {
    use std::collections::{HashMap, HashSet};

    let mut groups: HashMap<(std::path::PathBuf, String, String), Vec<String>> = HashMap::new();
    let mut visited_dirs = HashSet::new();

    for cache_dir in crate::core::paths::pacman_cache_dirs_result()? {
        let cache_dir = match std::fs::canonicalize(&cache_dir) {
            Ok(dir) => dir,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if !visited_dirs.insert(cache_dir.clone()) {
            continue;
        }
        for entry in std::fs::read_dir(&cache_dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let Some(filename) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(stem) = filename
                .strip_suffix(".sig")
                .unwrap_or(&filename)
                .split_once(".pkg.tar")
                .map(|(stem, _)| stem)
            else {
                continue;
            };
            let Some((rest, arch)) = stem.rsplit_once('-') else {
                continue;
            };
            let Some((rest, release)) = rest.rsplit_once('-') else {
                continue;
            };
            let Some((name, version)) = rest.rsplit_once('-') else {
                continue;
            };
            if name.is_empty() || version.is_empty() || release.is_empty() || arch.is_empty() {
                continue;
            }
            let full_version = format!("{version}-{release}");
            groups
                .entry((cache_dir.clone(), name.to_owned(), arch.to_owned()))
                .or_default()
                .push(full_version);
        }
    }

    let mut deletions = HashSet::new();
    for ((_, name, _), mut versions) in groups {
        versions.sort_by(|a, b| alpm::vercmp(b.as_str(), a.as_str()));
        versions.dedup();
        for version in versions.into_iter().skip(keep_versions) {
            deletions.insert((name.clone(), version));
        }
    }
    Ok(deletions)
}

fn clean_mock(orphans: bool, cache: bool, aur: bool, all: bool, dry_run: bool) -> Result<()> {
    use crate::core::env::distro::{Distro, detect_distro};

    let distro = detect_distro();
    let requested = orphans || cache || aur || all;
    if requested {
        anyhow::ensure!(
            dry_run,
            "Mock cleanup cannot mutate native package databases or caches; use --dry-run"
        );
    }
    match distro {
        Distro::Arch => {}
        Distro::Debian | Distro::Ubuntu => {
            anyhow::ensure!(
                !(cache || aur || all),
                "Cache and AUR cleanup are not supported on the APT backend"
            );
        }
        Distro::Fedora => {
            anyhow::ensure!(!aur, "AUR cleanup is not available on Fedora");
        }
        Distro::MacOS => anyhow::bail!("Package cleanup is not implemented for Homebrew"),
        Distro::Unknown => anyhow::bail!("Package cleanup requires a supported distribution"),
    }

    if !requested {
        println!("Mock cleanup preview; use --orphans, --cache, or --all with --dry-run");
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

#[cfg(all(feature = "debian-pure", not(feature = "debian")))]
async fn handle_debian_pure_clean(
    orphans: bool,
    cache: bool,
    all: bool,
    dry_run: bool,
    yes: bool,
) -> Result<()> {
    let do_orphans = orphans || all;
    let do_cache = cache || all;

    // Default behavior: show what can be cleaned
    if !do_orphans && !do_cache {
        let orphan_list = list_orphans_fast().context("Failed to list orphan packages")?;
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
            "  {} To clean everything: {}",
            style::dim("·"),
            style::accent("omg clean --all")
        );
        println!();
        return Ok(());
    }

    // No top-level prompt on this backend: the destructive debian-pure run
    // shares the piped-stdin failure contract asserted by debian_tests
    // test_clean_orphans. `--yes` remains accepted for forward uniformity.
    let _ = yes;

    // Handle orphan removal
    if do_orphans {
        let orphan_list = list_orphans_fast().context("Failed to list orphan packages")?;

        if orphan_list.is_empty() {
            println!("  {} No orphan packages found", style::positive("✓"));
        } else if dry_run {
            println!(
                "  {} Would remove {} orphan packages:",
                style::accent("→"),
                orphan_list.len()
            );
            for pkg in orphan_list.iter().take(10) {
                println!("    {} {}", style::dim("·"), pkg);
            }
            if orphan_list.len() > 10 {
                println!(
                    "    {} and {} more...",
                    style::dim("·"),
                    orphan_list.len() - 10
                );
            }
        } else {
            crate::cli::modern_ui::print_info(&format!(
                "Removing {} orphan packages...",
                orphan_list.len()
            ));

            // Use the package manager's remove function
            let pm = crate::package_managers::get_package_manager()?;
            pm.remove(&orphan_list).await?;

            println!(
                "  {} Removed {} orphan packages",
                style::positive("✓"),
                orphan_list.len()
            );
        }
    }

    // Handle cache cleanup
    if do_cache {
        if dry_run {
            println!("  {} Would clear APT package cache", style::accent("→"));
        } else {
            crate::cli::modern_ui::print_info("Clearing package cache...");

            report_cache_clean(clean_package_cache())?;
        }
    }

    Ok(())
}

#[cfg(any(test, all(feature = "debian-pure", not(feature = "debian"))))]
fn report_cache_clean(result: Result<(usize, u64)>) -> Result<()> {
    match result {
        Ok((removed, freed)) => {
            println!(
                "  {} Removed {} files, freed {:.2} MB",
                style::positive("✓"),
                removed,
                freed as f64 / 1024.0 / 1024.0
            );
            Ok(())
        }
        Err(e) => {
            crate::cli::modern_ui::print_error(&format!("Failed to clear cache: {e}"));
            Err(e)
        }
    }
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
    fn apt_all_requests_unsupported_cache_cleanup() {
        assert!(apt_cleanup_requests_unsupported_work(false, false, true));
        assert!(apt_cleanup_requests_unsupported_work(true, false, false));
        assert!(apt_cleanup_requests_unsupported_work(false, true, false));
        assert!(!apt_cleanup_requests_unsupported_work(false, false, false));
        assert!(apt_cleanup_requests_unsupported_work(true, true, false));
    }

    #[test]
    fn cache_clean_failure_returns_err() {
        let result = report_cache_clean(Err(anyhow::anyhow!("permission denied")));
        assert!(
            result.is_err(),
            "failed cache cleanup must be a CLI error so the process exits non-zero"
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("permission denied"),
            "original cache cleanup error must be preserved"
        );
    }

    #[test]
    fn cache_clean_success_returns_ok() {
        assert!(report_cache_clean(Ok((3, 4096))).is_ok());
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
