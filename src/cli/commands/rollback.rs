//! Select and validate a recorded transaction before restoring its packages.

use super::history::short_id;
use crate::cli::{style, ui};
#[cfg(feature = "arch")]
use crate::package_managers::PackageManager;
use anyhow::{Context, Result};
use dialoguer::{Confirm, Select};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RollbackAction {
    Restore {
        /// Official packages restorable from the pacman cache: (name, old version).
        official: Vec<(String, String)>,
        /// AUR packages to downgrade by rebuilding the historical commit from
        /// the AUR git history: (name, old version).
        rebuild_from_aur: Vec<(String, String)>,
    },
    /// Nothing to reverse (e.g. a database sync transaction).
    NothingToDo,
}

pub(super) fn normalize_transaction_id(id: &str) -> Result<String> {
    let normalized = id.to_ascii_lowercase();
    let is_hex_prefix = (1..=32).contains(&normalized.len())
        && normalized
            .chars()
            .all(|character| character.is_ascii_hexdigit());
    if is_hex_prefix {
        return Ok(normalized);
    }
    let uuid = uuid::Uuid::parse_str(&normalized).context("Invalid transaction ID format")?;
    Ok(uuid.to_string())
}

pub(super) fn validate_rollback_consent(attended: bool, yes: bool) -> Result<()> {
    anyhow::ensure!(
        attended || yes,
        "This destructive command requires --yes flag in non-interactive mode.\n\n\
         For automation/CI, use: omg rollback <id> --yes\n\
         Or run in interactive mode to select a transaction."
    );
    Ok(())
}

pub(super) fn rollback_action(
    transaction: &crate::core::history::Transaction,
) -> Result<RollbackAction> {
    anyhow::ensure!(
        transaction.success,
        "Cannot automatically roll back a failed or partially applied transaction"
    );

    match transaction.transaction_type {
        crate::core::history::TransactionType::Install => anyhow::bail!(
            "Cannot automatically reverse an install: history does not prove which packages were newly installed. Review the installed state and use an explicit remove or downgrade instead"
        ),
        crate::core::history::TransactionType::Remove
        | crate::core::history::TransactionType::Update => {
            // Plan every change before restoring any package. A local archive
            // has no recorded AUR origin, even if a package shares its name.
            let mut official = Vec::new();
            let mut rebuild_from_aur = Vec::new();
            for change in &transaction.changes {
                // Both restore paths need the recorded old version.
                let version = change.old_version.clone().with_context(|| {
                    format!(
                        "Transaction does not record the old version of '{}'",
                        change.name
                    )
                })?;
                if change.is_official_source() {
                    official.push((change.name.clone(), version));
                } else if change.source.eq_ignore_ascii_case("aur") {
                    rebuild_from_aur.push((change.name.clone(), version));
                } else {
                    anyhow::bail!(
                        "Cannot automatically restore local package '{}'. Restore the original archive manually.",
                        change.name
                    );
                }
            }
            Ok(RollbackAction::Restore {
                official,
                rebuild_from_aur,
            })
        }
        crate::core::history::TransactionType::Sync => Ok(RollbackAction::NothingToDo),
    }
}

#[cfg(feature = "arch")]
pub(super) fn find_cached_arch_package_in(
    cache_dir: &std::path::Path,
    package: &str,
    version: &str,
) -> Result<Option<std::path::PathBuf>> {
    let prefix = format!("{package}-{version}-");
    let mut matches = Vec::new();
    for entry in std::fs::read_dir(cache_dir)
        .with_context(|| format!("Failed to read pacman cache: {}", cache_dir.display()))?
    {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let filename = entry.file_name();
        let filename = filename.to_string_lossy();
        let is_package = [".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz", ".pkg.tar.bz2"]
            .iter()
            .any(|extension| filename.ends_with(extension));
        if is_package && filename.starts_with(&prefix) {
            matches.push(entry.path());
        }
    }
    matches.sort_unstable();
    let Some(candidate) = matches.into_iter().next() else {
        return Ok(None);
    };
    // SECURITY (audit sec04 F2): this archive feeds a privileged restore.
    // Verify its embedded .PKGINFO actually names the requested package and
    // version before trusting a user-writable cache file.
    // FAIL CLOSED (audit sec2 F-04): an unreadable .PKGINFO must reject the
    // archive, not skip the identity check.
    let Some((archive_name, archive_version)) =
        crate::package_managers::AurClient::pkg_name_and_version_from_archive(&candidate)
    else {
        anyhow::bail!(
            "Cached archive {} has no readable .PKGINFO; refusing to install \
             during rollback",
            candidate.display()
        );
    };
    if archive_name != package || !archive_version.eq_ignore_ascii_case(version) {
        anyhow::bail!(
            "Cached archive {} claims '{archive_name} {archive_version}' but rollback \
             expects '{package} {version}'; refusing to install",
            candidate.display()
        );
    }
    Ok(Some(candidate))
}

#[cfg(feature = "arch")]
fn find_cached_arch_package(package: &str, version: &str) -> Result<std::path::PathBuf> {
    let cache_dirs = crate::core::paths::pacman_cache_dirs_result()?;
    for cache_dir in &cache_dirs {
        if !cache_dir.exists() {
            continue;
        }
        if let Some(path) = find_cached_arch_package_in(cache_dir, package, version)? {
            return Ok(path);
        }
    }

    let initial = package.chars().next().unwrap_or('a');
    anyhow::bail!(
        "Package {package} {version} is not available in configured pacman caches: {}.\n\
         Tip: To restore, download the package archive from the Arch Linux Archive:\n\
         https://archive.archlinux.org/packages/{initial}/{package}/\n\
         and install it with: omg install <downloaded-archive.pkg.tar.zst> --allow-local-file",
        cache_dirs
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

pub(super) fn history_entry_by_prefix<'a>(
    entries: &'a [crate::core::history::Transaction],
    prefix: &str,
) -> Result<&'a crate::core::history::Transaction> {
    // History stores hyphenated UUIDs. Compare longer compact prefixes
    // without discarding the ambiguity check used for displayed short IDs.
    let compact = prefix.replace('-', "");
    let mut matches = entries.iter().filter(|entry| {
        if let Ok(id) = uuid::Uuid::parse_str(&entry.id) {
            return id
                .simple()
                .encode_lower(&mut uuid::Uuid::encode_buffer())
                .starts_with(&compact);
        }
        entry.id.starts_with(prefix)
    });
    let first = matches.next().context("Transaction ID not found")?;
    anyhow::ensure!(
        matches.next().is_none(),
        "Transaction ID prefix '{prefix}' is ambiguous; provide more characters"
    );
    Ok(first)
}

pub async fn rollback(id: Option<String>, yes: bool) -> Result<()> {
    rollback_with_aur_rebuild(
        id,
        yes,
        #[cfg(feature = "arch")]
        crate::package_managers::AurClient::downgrade_from_history,
    )
    .await
}

#[allow(
    clippy::unused_async,
    reason = "feature-gated implementations await while fallback builds do not"
)]
pub(super) async fn rollback_with_aur_rebuild(
    id: Option<String>,
    yes: bool,
    #[cfg(feature = "arch")] rebuild: impl AsyncFn(
        &crate::package_managers::AurClient,
        &str,
        &str,
    ) -> Result<String>,
) -> Result<()> {
    let backend = crate::package_managers::resolve_backend()?;
    anyhow::ensure!(
        !matches!(
            backend,
            crate::package_managers::Backend::Fedora | crate::package_managers::Backend::MacOS
        ),
        "Package rollback is not implemented for the selected {backend:?} backend"
    );
    let id = match id {
        Some(id) => Some(normalize_transaction_id(&id)?),
        None => None,
    };

    let history_mgr = crate::core::history::HistoryManager::new()?;
    let entries = history_mgr.load()?;

    let target = if let Some(target_id) = id {
        history_entry_by_prefix(&entries, &target_id)?
    } else {
        // Interactive selection
        if entries.is_empty() {
            anyhow::bail!("No history entries available for rollback");
        }

        ui::print_header("OMG", "Rollback Transaction");
        ui::print_spacer();

        let options: Vec<String> = entries
            .iter()
            .rev()
            .take(10)
            .map(|e| {
                format!(
                    "{} [{}] - {:?} ({} changes)",
                    e.timestamp.strftime("%Y-%m-%d %H:%M"),
                    short_id(&e.id),
                    e.transaction_type,
                    e.changes.len()
                )
            })
            .collect();

        let selection = Select::with_theme(&ui::prompt_theme())
            .items(&options)
            .default(0)
            .interact()?;

        entries
            .get(entries.len() - 1 - selection)
            .ok_or_else(|| anyhow::anyhow!("Invalid selection"))?
    };

    println!(
        "\n{} Rolling back to state from {} [{}]",
        style::warning("⚠"),
        target.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        style::info(short_id(&target.id))
    );

    let action = rollback_action(target)?;

    let attended = console::user_attended();
    if !yes
        && attended
        && !Confirm::with_theme(&ui::prompt_theme())
            .with_prompt("Proceed with rollback?")
            .default(false)
            .interact()?
    {
        return Ok(());
    }
    validate_rollback_consent(attended, yes)?;

    match action {
        RollbackAction::NothingToDo => {
            println!("{}", style::success("Nothing to roll back"));
        }
        RollbackAction::Restore {
            official: packages,
            rebuild_from_aur,
        } if packages.is_empty() && rebuild_from_aur.is_empty() => {
            println!("{}", style::success("Nothing to roll back"));
        }
        RollbackAction::Restore {
            official: packages,
            rebuild_from_aur,
        } => {
            #[cfg(any(feature = "debian", feature = "debian-pure"))]
            if crate::core::env::distro::is_debian_like() {
                #[cfg(feature = "debian")]
                {
                    if !rebuild_from_aur.is_empty() {
                        anyhow::bail!(
                            "Cannot restore {} AUR package(s) on Debian; no AUR rollback backend is available",
                            rebuild_from_aur.len()
                        );
                    }
                    println!(
                        "{} Restoring {} package(s)...",
                        style::info("→"),
                        packages.len()
                    );
                    let apt = crate::package_managers::AptPackageManager::new();
                    // The generic action groups names by source. Keep the
                    // original transaction for architecture-exact restoration.
                    apt.restore_with_history(target, &history_mgr).await?;
                    println!("{}", style::success("✓ Rollback completed successfully"));
                    return Ok(());
                }
                #[cfg(not(feature = "debian"))]
                {
                    let names = packages
                        .iter()
                        .chain(&rebuild_from_aur)
                        .map(|(name, _)| name.clone())
                        .collect::<Vec<_>>();
                    return rollback_requires_backend(&names);
                }
            }

            #[cfg(feature = "arch")]
            if !packages.is_empty() {
                let cached_packages = packages
                    .iter()
                    .map(|(name, version)| {
                        find_cached_arch_package(name, version)
                            .map(|path| path.to_string_lossy().into_owned())
                    })
                    .collect::<Result<Vec<_>>>()?;
                println!(
                    "{} Restoring {} package(s) from the pacman cache...",
                    style::info("→"),
                    cached_packages.len()
                );
                let pacman = crate::package_managers::ArchPackageManager::new();
                let result = pacman.install(&cached_packages).await;
                let changes = packages
                    .iter()
                    .map(|(name, version)| crate::core::history::PackageChange {
                        architecture: None,
                        name: name.clone(),
                        old_version: None,
                        new_version: Some(version.clone()),
                        source: "rollback".to_string(),
                    })
                    .collect();
                crate::core::history::HistoryManager::new()?.finish_operation(
                    crate::core::history::TransactionType::Install,
                    changes,
                    result,
                )?;
            }

            #[cfg(not(feature = "arch"))]
            {
                let names = packages
                    .iter()
                    .chain(&rebuild_from_aur)
                    .map(|(name, _)| name.clone())
                    .collect::<Vec<_>>();
                return rollback_requires_backend(&names);
            }

            #[cfg(feature = "arch")]
            if !rebuild_from_aur.is_empty() {
                // Rebuild the historical revision matching each old version.
                println!(
                    "{} Downgrading {} AUR package(s) from git history...",
                    style::info("→"),
                    rebuild_from_aur.len()
                );
                let client = crate::package_managers::AurClient::new()?;
                let mut restored = Vec::new();
                let mut failed: Vec<(String, String)> = Vec::new();
                for (name, version) in &rebuild_from_aur {
                    match rebuild(&client, name, version).await {
                        Ok(installed) => {
                            println!("  {} {name} restored as {installed}", style::success("✓"));
                            restored.push((name.clone(), installed));
                        }
                        Err(error) => {
                            println!("  {} {name} {version}: {error:#}", style::warning("⚠"));
                            failed.push((name.clone(), version.clone()));
                        }
                    }
                }
                if !restored.is_empty() {
                    let changes = restored
                        .iter()
                        .map(|(name, version)| crate::core::history::PackageChange {
                            architecture: None,
                            name: name.clone(),
                            old_version: None,
                            new_version: Some(version.clone()),
                            source: "rollback-aur".to_string(),
                        })
                        .collect();
                    crate::core::history::HistoryManager::new()?.finish_operation(
                        crate::core::history::TransactionType::Install,
                        changes,
                        Ok(()),
                    )?;
                }
                if !failed.is_empty() {
                    anyhow::bail!(
                        "{} official package(s) restored; {} AUR package(s) could not be downgraded automatically (see messages above)",
                        packages.len(),
                        failed.len()
                    );
                }
            }

            #[cfg(feature = "arch")]
            println!("{}", style::success("✓ Rollback completed successfully"));
        }
    }

    Ok(())
}

#[cfg(any(not(feature = "arch"), feature = "debian-pure", test))]
pub(super) fn rollback_requires_backend(packages: &[String]) -> Result<()> {
    if packages.is_empty() {
        anyhow::bail!("Package rollback is not available without the Arch or APT backend");
    }
    anyhow::bail!(
        "Package rollback is not available without the Arch or APT backend. Packages to restore: {}",
        packages.join(", ")
    )
}
