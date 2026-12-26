use anyhow::{Context, Result};
use dialoguer::Select;
use futures::future::BoxFuture;

use crate::cli::{modern_ui, style, ui};
#[cfg(unix)]
use crate::core::client::DaemonClient;
use crate::core::security::is_local_package_file;
use crate::package_managers::alpm_ops::{MISSING_FROM_REPOS_MARKER, get_install_pkg_info};
use crate::package_managers::{AurClient, get_package_manager};

use super::{MAX_REPLACEMENT_HOPS, enforce_install_policy};

pub async fn install(packages: &[String], yes: bool, replacement_hops: u32) -> Result<()> {
    let pm = get_package_manager()?;
    let policy = std::sync::Arc::new(
        crate::core::security::SecurityPolicy::load_default().map_err(anyhow::Error::from)?,
    );
    let vulnerability_scanner =
        std::sync::Arc::new(crate::core::security::vulnerability::VulnerabilityScanner::new());

    modern_ui::print_phase_header(
        "📦",
        "Install",
        &crate::cli::packages::common::pluralize_packages(packages.len()),
    );

    let pb = modern_ui::modern_spinner("Resolving", "package sources");

    let mut missing_packages = Vec::new();
    for pkg in packages {
        if is_local_package_file(pkg) {
            // A local archive has no repository-signature evidence at this
            // boundary. Keep it Community so require_pgp/minimum-grade policy
            // cannot mistake a path for a verified official package.
            policy.check_package(
                pkg,
                false,
                None,
                crate::core::security::SecurityGrade::Community,
            )?;
            modern_ui::finish_info(
                &pb,
                &format!(
                    "Local package: {}",
                    crate::core::security::artifact::display_target(pkg)
                ),
            );
            continue;
        }

        let official_info = lookup_official_package(pkg).await?;

        if let Some(info) = official_info {
            enforce_install_policy(
                &policy,
                vulnerability_scanner.as_ref(),
                &info.name,
                &info.version,
                policy.arch_repository_origin(&info.repo),
                crate::core::security::policy::combined_license_expression(
                    info.licenses.iter().map(String::as_str),
                )
                .as_deref(),
            )
            .await?;
        } else {
            anyhow::ensure!(
                !pkg.contains('/'),
                "Package '{pkg}' was not found in its explicitly selected repository"
            );
            missing_packages.push(pkg.clone());
        }
    }

    let official = packages_excluding(packages, &missing_packages);
    modern_ui::finish_success(
        &pb,
        "Resolved",
        &format!(
            "{} official · {} AUR",
            official.len(),
            missing_packages.len()
        ),
    );

    let mut recorded_official = official;
    let operation_result: Result<()> = async {
        if !recorded_official.is_empty()
            && let Err(error) = pm.install(&recorded_official).await
        {
            handle_official_install_error(
                &pm,
                &mut recorded_official,
                error,
                yes,
                replacement_hops,
                &policy,
                &vulnerability_scanner,
            )
            .await?;
        }

        for missing_pkg in missing_packages {
            handle_missing_package(
                missing_pkg,
                anyhow::anyhow!("Package not found in official repos"),
                yes,
                replacement_hops,
                std::sync::Arc::clone(&policy),
                std::sync::Arc::clone(&vulnerability_scanner),
            )
            .await?;
        }
        Ok(())
    }
    .await;

    if recorded_official.is_empty() {
        operation_result?;
    } else {
        record_install_history(&recorded_official, operation_result)?;
    }
    Ok(())
}

async fn handle_official_install_error(
    pm: &std::sync::Arc<dyn crate::package_managers::PackageManager>,
    recorded_official: &mut Vec<String>,
    error: anyhow::Error,
    yes: bool,
    replacement_hops: u32,
    policy: &std::sync::Arc<crate::core::security::SecurityPolicy>,
    vulnerability_scanner: &std::sync::Arc<
        crate::core::security::vulnerability::VulnerabilityScanner,
    >,
) -> Result<()> {
    let Some(name) = extract_missing_package(&error.to_string(), recorded_official)
        .filter(|name| !name.contains('/'))
    else {
        return Err(error);
    };
    // The failed ALPM transaction was atomic. Retry only its siblings.
    retry_official_siblings_and_handle_missing(
        pm,
        recorded_official,
        &name,
        handle_missing_package(
            name.clone(),
            error,
            yes,
            replacement_hops,
            std::sync::Arc::clone(policy),
            std::sync::Arc::clone(vulnerability_scanner),
        ),
    )
    .await
}

fn packages_excluding(packages: &[String], excluded: &[String]) -> Vec<String> {
    let excluded: std::collections::HashSet<&str> = excluded.iter().map(String::as_str).collect();
    packages
        .iter()
        .filter(|package| !excluded.contains(package.as_str()))
        .cloned()
        .collect()
}

fn record_install_history(packages: &[String], operation_result: Result<()>) -> Result<()> {
    use crate::core::history::{HistoryManager, TransactionType};

    let changes = parent_install_changes(packages);
    HistoryManager::new()?.finish_operation(TransactionType::Install, changes, operation_result)?;
    crate::core::usage::track_install_result(packages, true);
    Ok(())
}

fn parent_install_changes(packages: &[String]) -> Vec<crate::core::history::PackageChange> {
    use crate::core::history::PackageChange;

    packages
        .iter()
        .map(|package| PackageChange {
            architecture: None,
            name: history_package_name(package),
            old_version: None,
            new_version: None,
            source: if is_local_package_file(package) {
                "local"
            } else {
                "pacman"
            }
            .to_string(),
        })
        .collect()
}

fn history_package_name(package: &str) -> String {
    if !is_local_package_file(package) {
        return package
            .split_once('/')
            .map_or(package, |(_, name)| name)
            .to_owned();
    }

    crate::package_managers::alpm_ops::load_local_package_metadata(package).map_or_else(
        |error| {
            // History must retain the package operation's original error even when
            // an invalid local archive has no readable metadata.
            tracing::warn!("Could not read local package name for history: {error}");
            crate::core::security::artifact::handoff_original(package)
                .unwrap_or(package)
                .to_string()
        },
        |metadata| metadata.name,
    )
}

fn local_archive_preview(
    package: &str,
) -> Result<Option<crate::package_managers::alpm_ops::LocalPackageMetadata>> {
    if !is_local_package_file(package) {
        return Ok(None);
    }

    crate::package_managers::alpm_ops::load_local_package_metadata(package).map(Some)
}

pub async fn install_dry_run(packages: &[String]) -> Result<()> {
    modern_ui::print_phase_header("📋", "Install Preview", "dry run");

    let mut table = super::install_preview_table();

    let mut total_size: u64 = 0;
    for pkg_name in packages {
        if let Some(info) = local_archive_preview(pkg_name)? {
            let size_mb = info.installed_size as f64 / 1024.0 / 1024.0;
            table.add_row(vec![
                style::emphasis(&style::sanitize_terminal_text(&info.name)),
                style::accent(&style::sanitize_terminal_text(&info.version.to_string())),
                format!("{size_mb:.2} MB installed"),
                format!("{} Local archive", style::positive("✓")),
            ]);
            continue;
        }

        match lookup_official_package(pkg_name).await {
            Ok(Some(info)) => {
                let size_mb = info.download_size.unwrap_or(0) as f64 / 1024.0 / 1024.0;
                total_size += info.download_size.unwrap_or(0);

                table.add_row(vec![
                    style::emphasis(&style::sanitize_terminal_text(&info.name)),
                    style::accent(&style::sanitize_terminal_text(&info.version.to_string())),
                    format!("{size_mb:.2} MB"),
                    format!("{} Official", style::positive("✓")),
                ]);
            }
            Ok(None) => {
                if pkg_name.contains('/')
                    || crate::package_managers::resolve_backend()?
                        == crate::package_managers::Backend::Mock
                {
                    anyhow::bail!("Package '{pkg_name}' was not found");
                }
                let aur = AurClient::new()?;
                let (info, _) = resolve_aur_package(&aur, pkg_name)
                    .await
                    .with_context(|| format!("Package '{pkg_name}' was not found"))?;
                table.add_row(vec![
                    style::emphasis(&style::sanitize_terminal_text(&info.name)),
                    style::community(&style::sanitize_terminal_text(&info.version.to_string())),
                    String::new(),
                    format!("{} AUR", style::positive("✓")),
                ]);
            }
            Err(error) => return Err(error),
        }
    }

    println!("{table}");
    println!();
    println!(
        "  {} Total download size: {}",
        style::accent("→"),
        style::emphasis(&format!("{:.2} MB", total_size as f64 / 1024.0 / 1024.0))
    );
    ui::print_dry_run_preview_footer();

    Ok(())
}

/// Identify which requested package caused a transaction failure.
///
/// Only the transaction layer's canonical missing-package diagnostic
/// ([`MISSING_FROM_REPOS_MARKER`]) may redirect an install into the AUR
/// fallback. The package name is extracted from the quoted diagnostic and
/// matched exactly against the request, so unrelated failures that merely
/// mention a package name (conflicts, commit errors, disk-full) are never
/// misrouted.
fn extract_missing_package(msg: &str, packages: &[String]) -> Option<String> {
    // A policy or commit failure can quote a lookup diagnostic in its details.
    // Only the transaction's own leading diagnostic permits retrying siblings.
    let reported = msg
        .lines()
        .next()?
        .strip_prefix("✗ Package '")?
        .strip_suffix('.')?
        .strip_suffix(MISSING_FROM_REPOS_MARKER)?
        .strip_suffix("' ")?;
    packages.iter().find(|p| p.as_str() == reported).cloned()
}

/// Resolve against the local install catalog, whose order and usage match ALPM.
async fn lookup_official_package(
    package: &str,
) -> Result<Option<crate::package_managers::types::PackageInfo>> {
    let pkg = package.to_string();
    tokio::task::spawn_blocking(move || get_install_pkg_info(&pkg))
        .await
        .context("Official package lookup task failed")?
        .with_context(|| format!("Failed to look up {package} in official repositories"))
}

/// Handle a package that could not be resolved in the official repositories:
/// try the AUR (preferring `-bin` builds), offer suggestions, or fail with the
/// original error.
///
/// Returns a boxed future because accepting a suggestion recurses back into
/// [`install`] through the public entry point; the box breaks the otherwise
/// infinitely-sized future type.
fn handle_missing_package(
    pkg_name: String,
    original_error: anyhow::Error,
    yes: bool,
    replacement_hops: u32,
    policy: std::sync::Arc<crate::core::security::SecurityPolicy>,
    vulnerability_scanner: std::sync::Arc<
        crate::core::security::vulnerability::VulnerabilityScanner,
    >,
) -> BoxFuture<'static, Result<()>> {
    Box::pin(async move {
        if crate::package_managers::resolve_backend()? == crate::package_managers::Backend::Mock {
            return Err(mock_missing_error(&pkg_name, original_error));
        }
        let aur_client = AurClient::new()?;
        match try_aur_package(&aur_client, &pkg_name).await {
            Ok(aur_pkg) => {
                return handle_aur_package(
                    aur_pkg,
                    yes,
                    &policy,
                    &vulnerability_scanner,
                    Some(&aur_client),
                )
                .await;
            }
            Err(error) if is_aur_not_found(&error) => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed to look up {pkg_name} on the AUR after official lookup missed")
                });
            }
        }

        let suggestions = try_get_suggestions(&pkg_name).await;
        if suggestions.is_empty() {
            return Err(original_error);
        }

        modern_ui::print_error(&format!("Package '{pkg_name}' not found"));
        modern_ui::print_info("Did you mean one of these?");
        println!();

        if !yes && console::user_attended() {
            // The interactive picker performs blocking TTY reads; run it on a
            // blocking thread so the async executor is never stalled.
            let (selection, suggestions) = tokio::task::spawn_blocking(move || {
                let selection = Select::with_theme(&ui::prompt_theme())
                    .with_prompt("Select a replacement (or Esc to abort)")
                    .default(0)
                    .items(&suggestions)
                    .interact_opt();
                (selection, suggestions)
            })
            .await
            .map_err(|error| anyhow::anyhow!("Suggestion prompt task failed: {error}"))?;

            if let Some(index) = selection? {
                let new_pkg = suggestions[index].clone();
                println!();
                println!(
                    "  {} Replacing {} with {}",
                    style::accent("→"),
                    style::emphasis(&pkg_name),
                    style::positive(&new_pkg)
                );
                println!();
                let remaining_hops = consume_replacement_hop(replacement_hops, &new_pkg)?;
                return super::install_with_replacement_budget(
                    &[new_pkg],
                    yes,
                    false,
                    false,
                    remaining_hops,
                    super::MutationConfirmation::AlreadyConfirmed,
                )
                .await;
            }
        } else {
            for (i, suggestion) in suggestions.iter().enumerate().take(5) {
                println!(
                    "    {}. {}",
                    style::accent(&(i + 1).to_string()),
                    style::emphasis(suggestion)
                );
            }
            println!();
        }

        Err(original_error)
    })
}

fn mock_missing_error(package: &str, original_error: anyhow::Error) -> anyhow::Error {
    original_error.context(format!(
        "Package '{package}' not found. Suggestion: use 'omg search' to check available package names"
    ))
}

fn consume_replacement_hop(remaining_hops: u32, replacement: &str) -> Result<u32> {
    remaining_hops.checked_sub(1).ok_or_else(|| {
        anyhow::anyhow!(
            "Aborting after {MAX_REPLACEMENT_HOPS} replacement attempts; install '{replacement}' explicitly if intended"
        )
    })
}

async fn try_get_suggestions(query: &str) -> Vec<String> {
    #[cfg(unix)]
    if let Ok(mut client) = DaemonClient::connect().await
        && let Ok(suggestions) = client.suggest(query, Some(15)).await
        && !suggestions.is_empty()
    {
        return suggestions;
    }
    let Ok(names) = crate::cli::commands::available_package_names().await else {
        return Vec::new();
    };
    crate::core::completion::CompletionEngine::new()
        .fuzzy_match(query, names)
        .into_iter()
        .take(15)
        .collect()
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
enum AurLookupError {
    #[error("Package not found in AUR")]
    NotFound,
}

fn is_aur_not_found(error: &anyhow::Error) -> bool {
    error.downcast_ref::<AurLookupError>() == Some(&AurLookupError::NotFound)
}

fn select_aur_candidate(
    results: &[crate::core::Package],
    pkg_name: &str,
) -> Option<(crate::core::Package, bool)> {
    let exact_match = results.iter().find(|package| package.name == pkg_name);
    let bin_name = format!("{pkg_name}-bin");
    let bin_match = results.iter().find(|package| package.name == bin_name);

    bin_match
        .map(|package| (package.clone(), exact_match.is_some()))
        .or_else(|| exact_match.cloned().map(|package| (package, false)))
}

async fn resolve_aur_package(
    aur: &AurClient,
    pkg_name: &str,
) -> Result<(crate::core::Package, bool)> {
    let results = aur.search(pkg_name).await?;
    select_aur_candidate(&results, pkg_name).ok_or_else(|| AurLookupError::NotFound.into())
}

async fn try_aur_package(aur: &AurClient, pkg_name: &str) -> Result<crate::core::Package> {
    let (package, preferred_binary) = resolve_aur_package(aur, pkg_name).await?;

    if preferred_binary {
        println!();
        println!(
            "  {} Found pre-built binary package: {}",
            style::accent("→"),
            style::positive(&style::sanitize_terminal_text(&package.name))
        );
        println!(
            "  {} This installs in seconds instead of compiling from source",
            style::info("ℹ")
        );
    }

    Ok(package)
}

async fn handle_aur_package(
    aur_pkg: crate::core::Package,
    yes: bool,
    policy: &crate::core::security::SecurityPolicy,
    vulnerability_scanner: &crate::core::security::vulnerability::VulnerabilityScanner,
    aur_client: Option<&AurClient>,
) -> Result<()> {
    let confirm_label = format!(
        "Install {} from AUR?",
        style::sanitize_terminal_text(&aur_pkg.name)
    );
    handle_aur_package_with(
        aur_pkg,
        yes,
        policy,
        vulnerability_scanner,
        crate::cli::packages::common::confirm_prompt(
            confirm_label,
            false,
            yes,
            console::user_attended(),
            "AUR installation",
        ),
        |name| async move {
            let owned_client;
            let aur_client = if let Some(client) = aur_client {
                client
            } else {
                owned_client = AurClient::new()?;
                &owned_client
            };
            aur_client.install(&name).await
        },
    )
    .await
}

async fn handle_aur_package_with<C, I, Fut>(
    aur_pkg: crate::core::Package,
    yes: bool,
    policy: &crate::core::security::SecurityPolicy,
    vulnerability_scanner: &crate::core::security::vulnerability::VulnerabilityScanner,
    confirm: C,
    install_fn: I,
) -> Result<()>
where
    C: std::future::Future<Output = Result<bool>>,
    I: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    enforce_install_policy(
        policy,
        vulnerability_scanner,
        &aur_pkg.name,
        &aur_pkg.version,
        crate::package_managers::types::SecurityOrigin::AurArchive,
        None,
    )
    .await?;
    modern_ui::print_aur_package_info(
        &aur_pkg.name,
        &aur_pkg.version.to_string(),
        &aur_pkg.description,
    );

    if yes {
        modern_ui::print_info("Auto-accepting (--yes flag)");
    }
    let should_install = confirm.await?;

    if !should_install {
        modern_ui::print_error("Installation cancelled");
        return record_aur_history(
            &aur_pkg.name,
            None,
            Err(anyhow::anyhow!("Installation cancelled by user")),
        );
    }

    modern_ui::print_aur_build_phase("Building", &aur_pkg.name);

    let outcome = install_fn(aur_pkg.name.clone()).await;
    // Record with the identity actually present in the local database: AUR
    // builds can produce package names/versions that differ from the AUR
    // metadata the user requested.
    let installed_version = if outcome.is_ok() {
        let name = aur_pkg.name.clone();
        tokio::task::spawn_blocking(move || installed_package_version(&name))
            .await
            .unwrap_or(None)
    } else {
        None
    };
    // Success output and usage tracking must reflect the actual outcome:
    // record_aur_history persists the attempt and returns the install result.
    record_aur_history(&aur_pkg.name, installed_version, outcome)?;

    modern_ui::print_success(&format!("Built and installed {} from AUR", aur_pkg.name));
    crate::core::usage::track_install(std::slice::from_ref(&aur_pkg.name));
    Ok(())
}

/// Record one AUR install attempt in package history.
///
/// `installed_version` comes from the local pacman database after a
/// successful build so split-package renames are captured accurately.
fn record_aur_history(
    name: &str,
    installed_version: Option<String>,
    outcome: Result<()>,
) -> Result<()> {
    use crate::core::history::{HistoryManager, PackageChange, TransactionType};
    let change = PackageChange {
        architecture: None,
        name: name.to_string(),
        old_version: None,
        new_version: installed_version,
        source: "aur".to_string(),
    };
    HistoryManager::new()?.finish_operation(TransactionType::Install, vec![change], outcome)
}

async fn retry_official_siblings_and_handle_missing<F>(
    pm: &std::sync::Arc<dyn crate::package_managers::PackageManager>,
    recorded_official: &mut Vec<String>,
    missing_name: &str,
    handle_missing: F,
) -> Result<()>
where
    F: std::future::Future<Output = Result<()>> + Send,
{
    *recorded_official = packages_excluding(recorded_official, &[missing_name.to_owned()]);
    if !recorded_official.is_empty() {
        pm.install(recorded_official).await?;
    }
    handle_missing.await
}
fn installed_package_version(name: &str) -> Option<String> {
    crate::package_managers::get_local_package(name)
        .ok()
        .flatten()
        .map(|package| package.version.to_string())
}

#[cfg(test)]
mod tests {
    use super::super::test_double::{StubOutcome, StubScanner};
    use super::*;

    #[test]
    fn installed_package_version_returns_none_for_absent_package() {
        assert_eq!(
            installed_package_version("nonexistent-omg-coverage-fixture-pkg"),
            None
        );
    }

    #[tokio::test]
    async fn retry_official_siblings_excludes_missing_and_retries_remaining() {
        let dir = tempfile::tempdir().expect("mock dir");
        let pm: std::sync::Arc<dyn crate::package_managers::PackageManager> = std::sync::Arc::new(
            crate::package_managers::mock::MockPackageManager::new_in("arch", dir.path()),
        );

        let mut recorded = vec!["git".to_owned(), "missing-pkg".to_owned()];
        retry_official_siblings_and_handle_missing(
            &pm,
            &mut recorded,
            "missing-pkg",
            std::future::ready(Ok(())),
        )
        .await
        .expect("sibling retry succeeds");
        assert_eq!(recorded, ["git"]);
        assert!(pm.is_installed("git").await.expect("installed check"));

        let mut single = vec!["only-missing".to_owned()];
        retry_official_siblings_and_handle_missing(
            &pm,
            &mut single,
            "only-missing",
            std::future::ready(Ok(())),
        )
        .await
        .expect("empty sibling list skips reinstall");
        assert!(single.is_empty());
    }

    #[test]
    fn mock_missing_keeps_original_operation_error() {
        let original =
            std::io::Error::new(std::io::ErrorKind::NotFound, "official fixture missing");
        let error = mock_missing_error("missing-fixture-package", original.into());
        assert_eq!(
            error.to_string(),
            "Package 'missing-fixture-package' not found. Suggestion: use 'omg search' to check available package names"
        );
        let original = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .expect("original I/O error remains in the chain");
        assert_eq!(original.kind(), std::io::ErrorKind::NotFound);
        assert!(format!("{error:#}").contains("official fixture missing"));
    }

    #[test]
    fn install_source_denials_precede_advisory_lookups() {
        use crate::core::security::{PolicyError, SecurityGrade, SecurityPolicy};
        use crate::package_managers::types::SecurityOrigin;
        let cases = [
            (
                SecurityPolicy {
                    banned_packages: vec!["example".into()],
                    ..SecurityPolicy::default()
                },
                SecurityOrigin::OtherRepository {
                    repository: "fixture".into(),
                },
                Some("MIT"),
            ),
            (
                SecurityPolicy {
                    allow_aur: false,
                    ..SecurityPolicy::default()
                },
                SecurityOrigin::AurArchive,
                None,
            ),
            (
                SecurityPolicy {
                    minimum_grade: SecurityGrade::Verified,
                    ..SecurityPolicy::default()
                },
                SecurityOrigin::Unknown,
                Some("MIT"),
            ),
            (
                SecurityPolicy {
                    allowed_licenses: vec!["MIT".into()],
                    ..SecurityPolicy::default()
                },
                SecurityOrigin::OtherRepository {
                    repository: "fixture".into(),
                },
                None,
            ),
        ];
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let version = crate::package_managers::parse_version_or_zero("1.0-1");
        for (mut policy, origin, license) in cases {
            policy.advisory_requirement =
                crate::core::security::policy::AdvisoryRequirement::Review;
            let scanner = StubScanner::new(StubOutcome::Clean);
            let error = runtime
                .block_on(enforce_install_policy(
                    &policy, &scanner, "example", &version, origin, license,
                ))
                .expect_err("source policy must reject the package");
            assert!(error.downcast_ref::<PolicyError>().is_some(), "{error:#}");
            assert_eq!(
                scanner.calls.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "source policy denial contacted the advisory provider"
            );
        }
    }

    #[test]
    fn fresh_snapshot_preflight_requires_prepared_native_admission() {
        use crate::core::security::policy::AdvisoryRequirement;
        use crate::core::security::{PolicyError, SecurityPolicy};
        use crate::package_managers::types::SecurityOrigin;

        const NAME: &str = "cli::packages::install::arch::tests::fresh_snapshot_preflight_requires_prepared_native_admission";
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("private admission runtime");
        let policy = SecurityPolicy {
            advisory_requirement: AdvisoryRequirement::FreshSnapshot,
            ..SecurityPolicy::default()
        };
        let version = crate::package_managers::parse_version_or_zero("1.0-1");
        let scanner = StubScanner::new(StubOutcome::Clean);
        temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
            let error = runtime
                .block_on(enforce_install_policy(
                    &policy,
                    &scanner,
                    "example",
                    &version,
                    SecurityOrigin::ArchRepository {
                        repository: "core".into(),
                    },
                    Some("MIT"),
                ))
                .expect_err("mock backend cannot own fresh native admission");
            let error = error
                .downcast::<PolicyError>()
                .expect("native admission refusal must retain its policy error type");
            assert!(matches!(error, PolicyError::PreparedAdmissionRequired));
            assert_eq!(
                scanner.calls.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "unsupported fresh admission must refuse before contacting a provider"
            );
        });
    }

    #[test]
    #[ignore = "requires native Arch; mandatory in the native coverage VM"]
    fn native_fresh_snapshot_preflight_defers_evidence_but_enforces_source_policy() {
        use crate::core::security::policy::AdvisoryRequirement;
        use crate::core::security::{PolicyError, SecurityPolicy};
        use crate::package_managers::types::SecurityOrigin;

        const NAME: &str = "cli::packages::install::arch::tests::native_fresh_snapshot_preflight_defers_evidence_but_enforces_source_policy";
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        if crate::config::Settings::rerun_test_unprivileged(NAME) {
            return;
        }
        temp_env::with_vars(
            [("OMG_TEST_MODE", None::<&str>), ("OMG_TEST_DISTRO", None)],
            || {
                assert_eq!(
                    crate::core::env::distro::detect_distro(),
                    crate::core::env::distro::Distro::Arch,
                    "native prepared-admission fixture requires the actual Arch backend"
                );
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("private native admission runtime");
                let mut policy = SecurityPolicy {
                    advisory_requirement: AdvisoryRequirement::FreshSnapshot,
                    ..SecurityPolicy::default()
                };
                let scanner = StubScanner::new(StubOutcome::Clean);
                let version = crate::package_managers::parse_version_or_zero("1.0-1");
                let origin = SecurityOrigin::ArchRepository {
                    repository: "core".into(),
                };
                runtime
                    .block_on(enforce_install_policy(
                        &policy,
                        &scanner,
                        "example",
                        &version,
                        origin.clone(),
                        Some("MIT"),
                    ))
                    .expect("preflight must defer evidence to the prepared native transaction");
                assert_eq!(
                    scanner.calls.load(std::sync::atomic::Ordering::SeqCst),
                    0,
                    "preflight must not substitute an OSV lookup for fresh transaction evidence"
                );
                policy.allowed_licenses = vec!["Apache-2.0".into()];
                let error = runtime
                    .block_on(enforce_install_policy(
                        &policy,
                        &scanner,
                        "example",
                        &version,
                        origin,
                        Some("MIT"),
                    ))
                    .expect_err("deferred advisory evidence must not bypass license policy");
                assert!(
                    matches!(error.downcast_ref::<PolicyError>(), Some(PolicyError::LicenseNotAllowed { name, license }) if name == "example" && license == "MIT"),
                    "{error:#}"
                );
                assert_eq!(scanner.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
            },
        );
    }

    #[test]
    fn install_policy_rejects_known_vulnerabilities() {
        const NAME: &str =
            "cli::packages::install::arch::tests::install_policy_rejects_known_vulnerabilities";
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        temp_env::with_var_unset("OMG_TEST_MODE", || {
            use crate::core::security::vulnerability::{AssessmentUse, VulnerabilitySource as _};

            let policy = crate::core::security::SecurityPolicy {
                advisory_requirement: crate::core::security::policy::AdvisoryRequirement::Review,
                ..crate::core::security::SecurityPolicy::default()
            };
            let version = crate::package_managers::parse_version_or_zero("1.0-1");
            let scanner = StubScanner::new(StubOutcome::Vulnerable);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("private test runtime");
            runtime
                .block_on(enforce_install_policy(
                    &policy,
                    &scanner,
                    "example",
                    &version,
                    crate::package_managers::types::SecurityOrigin::OtherRepository {
                        repository: "fixture".into(),
                    },
                    Some("MIT"),
                ))
                .expect("valid findings must reach the resolved native consent gate");
            assert_eq!(scanner.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            let reported = runtime
                .block_on(scanner.assess_packages(
                    &[crate::package_managers::types::SecurityPackage {
                        origin: crate::package_managers::types::SecurityOrigin::OtherRepository {
                            repository: "fixture".into(),
                        },
                        name: "example".into(),
                        version: "1.0-1".into(),
                        advisory_source: None,
                        architecture: None,
                        description: String::new(),
                        licenses: vec!["MIT".into()],
                    }],
                    AssessmentUse::Admission,
                ))
                .expect("complete reported finding");
            let error = policy
                .check_assessments(&reported)
                .map_err(anyhow::Error::from)
                .expect_err("vulnerable packages must be below the default Community grade");

            assert!(error.to_string().contains("below required minimum"));
            assert!(matches!(
                error.downcast_ref::<crate::core::security::PolicyError>(),
                Some(crate::core::security::PolicyError::GradeTooLow {
                    name,
                    grade: crate::core::security::SecurityGrade::Risk,
                    minimum: crate::core::security::SecurityGrade::Community,
                }) if name == "example"
            ));
            assert_eq!(scanner.calls.load(std::sync::atomic::Ordering::SeqCst), 2);

            let clean_scanner = StubScanner::new(StubOutcome::Clean);
            runtime
                .block_on(enforce_install_policy(
                    &policy,
                    &clean_scanner,
                    "example",
                    &version,
                    crate::package_managers::types::SecurityOrigin::OtherRepository {
                        repository: "fixture".into(),
                    },
                    Some("MIT"),
                ))
                .expect("clean official package must be accepted");
            assert_eq!(
                clean_scanner
                    .calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                1
            );
        });
    }

    #[test]
    fn dry_run_rejects_unreadable_local_archive_metadata() {
        const NAME: &str = "cli::packages::install::arch::tests::dry_run_rejects_unreadable_local_archive_metadata";
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        let directory = tempfile::tempdir().expect("temporary directory");
        let database = directory.path().join("var/lib/pacman");
        let local = database.join("local");
        std::fs::create_dir_all(&local).expect("private package database");
        std::fs::write(local.join("ALPM_DB_VERSION"), b"9\n").expect("database version");
        crate::core::paths::set_test_overrides(
            Some(directory.path().to_path_buf()),
            Some(database.clone()),
        );
        let _reset = super::super::super::test_support::RestoreAlpm;
        let handle =
            crate::package_managers::alpm_ops::open_default_alpm().expect("private ALPM handle");
        assert_eq!(std::path::Path::new(handle.root()), directory.path());
        assert_eq!(std::path::Path::new(handle.dbpath()), database);
        drop(handle);
        let archive = directory.path().join("fixture.pkg.tar.zst");
        std::fs::write(&archive, b"not a package archive").expect("write archive fixture");

        let error = local_archive_preview(archive.to_str().expect("UTF-8 path"))
            .expect_err("preview must parse the embedded package identity");
        assert!(
            error
                .to_string()
                .contains("Failed to read local package metadata")
        );
        assert_eq!(std::fs::read(archive).unwrap(), b"not a package archive");
    }

    fn aur_package(name: &str) -> crate::core::Package {
        crate::core::Package {
            name: name.to_string(),
            version: crate::package_managers::parse_version_or_zero("1.0-1"),
            description: String::new(),
            source: crate::core::PackageSource::Aur,
            installed: false,
        }
    }

    #[test]
    fn aur_source_denial_precedes_confirmation_history_and_build() -> Result<()> {
        const NAME: &str = "cli::packages::install::arch::tests::aur_source_denial_precedes_confirmation_history_and_build";
        if crate::core::testing::run_isolated_test(NAME) {
            return Ok(());
        }
        if crate::config::Settings::rerun_test_unprivileged(NAME) {
            return Ok(());
        }
        let directory = tempfile::tempdir()?;
        std::fs::write(directory.path().join("policy.toml"), "allow_aur = false\n")?;
        let data = directory.path().join("data");
        let cache = directory.path().join("cache");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        temp_env::with_vars(
            [
                ("OMG_CONFIG_DIR", Some(directory.path().as_os_str())),
                ("OMG_DATA_DIR", Some(data.as_os_str())),
                ("OMG_CACHE_DIR", Some(cache.as_os_str())),
            ],
            || {
                let policy = crate::core::security::SecurityPolicy::load_default()
                    .expect("load fixture policy");
                let scanner = crate::core::security::vulnerability::VulnerabilityScanner::new();
                for yes in [false, true] {
                    let error = runtime
                        .block_on(handle_aur_package(
                            aur_package("policy-denied-aur"),
                            yes,
                            &policy,
                            &scanner,
                            None,
                        ))
                        .expect_err("source policy must refuse before confirmation or build");
                    assert!(
                        matches!(
                            error.downcast_ref::<crate::core::security::PolicyError>(),
                            Some(crate::core::security::PolicyError::AurDisabled { name })
                                if name == "policy-denied-aur"
                        ),
                        "unexpected AUR admission error: {error:#}"
                    );
                }
            },
        );
        assert!(
            !data.exists(),
            "a denied install must not record a transaction"
        );
        assert!(!cache.exists(), "a denied install must not prepare a build");
        Ok(())
    }

    #[test]
    fn aur_not_found_classification_is_typed() {
        let not_found = anyhow::Error::new(AurLookupError::NotFound);
        assert!(is_aur_not_found(&not_found));
        assert!(!is_aur_not_found(&anyhow::anyhow!(
            "Package not found in AUR"
        )));
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn aur_install_resolution_preserves_exact_candidates_beyond_cached_search_cap() -> Result<()> {
        use std::io::Write as _;
        use std::os::unix::fs::MetadataExt as _;
        const NAME: &str = "cli::packages::install::arch::tests::aur_install_resolution_preserves_exact_candidates_beyond_cached_search_cap";
        if crate::core::testing::run_isolated_test(NAME) {
            return Ok(());
        }
        if crate::config::Settings::rerun_test_unprivileged(NAME) {
            return Ok(());
        }
        anyhow::ensure!(
            !crate::core::is_root(),
            "fixture must use ordinary cache overrides"
        );
        #[derive(Debug, PartialEq, Eq)]
        struct FixtureFileState {
            bytes: Vec<u8>,
            device: u64,
            inode: u64,
            mode: u32,
            uid: u32,
            gid: u32,
            modified: (i64, i64),
            changed: (i64, i64),
        }
        fn file_state(path: &std::path::Path) -> Result<FixtureFileState> {
            let meta = std::fs::symlink_metadata(path)?;
            anyhow::ensure!(meta.is_file(), "fixture remains a regular file");
            Ok(FixtureFileState {
                bytes: std::fs::read(path)?,
                device: meta.dev(),
                inode: meta.ino(),
                mode: meta.mode(),
                uid: meta.uid(),
                gid: meta.gid(),
                modified: (meta.mtime(), meta.mtime_nsec()),
                changed: (meta.ctime(), meta.ctime_nsec()),
            })
        }
        for (decoy_count, source_version, binary_version, expected) in [
            (50, None, None, None),
            (
                50,
                Some("1.0-1"),
                Some("2.0-1"),
                Some(("ztool-bin", "2.0-1", true)),
            ),
            (50, Some("1.0-1"), None, Some(("ztool", "1.0-1", false))),
            (50, None, Some("2.0-1"), Some(("ztool-bin", "2.0-1", false))),
            (
                50,
                Some("1.0-1"),
                Some("not a version"),
                Some(("ztool", "1.0-1", false)),
            ),
            (
                3,
                Some("1.0-1"),
                Some("2.0-1"),
                Some(("ztool-bin", "2.0-1", true)),
            ),
        ] {
            let directory = tempfile::tempdir()?;
            let cache = directory.path().join("cache");
            let meta_dir = cache.join("aur/_meta");
            let config = directory.path().join("config");
            std::fs::create_dir_all(&meta_dir)?;
            std::fs::create_dir_all(&config)?;
            let config_path = config.join("config.toml");
            std::fs::write(
                &config_path,
                "[aur]\nuse_metadata_archive = true\nmetadata_cache_ttl_secs = 300\n",
            )?;
            let archive_path = meta_dir.join("packages-meta-ext-v1.json.gz");
            let index_path = meta_dir.join("packages-meta-ext-v1.rkyv");
            let mut records: Vec<_> = (0..decoy_count).map(|index| serde_json::json!({
                "Name": format!("aaa-{index:03}"), "Version": "1.0-1",
                "Description": "description mentions ztool", "Maintainer": null, "LastModified": 1
            })).collect();
            for (name, version) in [("ztool", source_version), ("ztool-bin", binary_version)] {
                if let Some(version) = version {
                    records.push(serde_json::json!({"Name":name,"Version":version,
                        "Description":"exact install fixture","Maintainer":null,"LastModified":1}));
                }
            }
            let mut gzip = flate2::write::GzEncoder::new(
                std::fs::File::create(&archive_path)?,
                flate2::Compression::fast(),
            );
            gzip.write_all(&serde_json::to_vec(&records)?)?;
            gzip.finish()?;
            crate::package_managers::build_test_aur_index(&archive_path, &index_path)?;
            let index = crate::package_managers::TestAurIndex::open(&index_path)?;
            // Independent producer/legacy-order controls: exact records exist,
            // while the generic capped substring API has fifty earlier matches.
            assert_eq!(index.get("ztool").is_some(), source_version.is_some());
            assert_eq!(index.get("ztool-bin").is_some(), binary_version.is_some());
            let decoys = index.search("ztool", 50);
            let visible = if decoy_count == 50 { 50 } else { 5 };
            assert_eq!(decoys.len(), visible);
            let mut expected_names = Vec::new();
            if source_version.is_some() {
                expected_names.push("ztool".to_string());
            }
            if binary_version.is_some() {
                expected_names.push("ztool-bin".to_string());
            }
            expected_names.extend((0..decoy_count).map(|number| format!("aaa-{number:03}")));
            expected_names.truncate(visible);
            let actual_names: Vec<&str> = decoys.iter().map(|entry| entry.name.as_str()).collect();
            assert_eq!(actual_names, expected_names);
            let before_archive = file_state(&archive_path)?;
            let before_index = file_state(&index_path)?;
            let before_config = file_state(&config_path)?;
            temp_env::with_vars(
                [
                    ("OMG_CACHE_DIR", Some(cache.as_os_str())),
                    ("OMG_CONFIG_DIR", Some(config.as_os_str())),
                    ("OMG_TEST_MODE", None),
                    ("OMG_TEST_DISTRO", None),
                    ("SUDO_USER", None),
                    ("SUDO_HOME", None),
                    ("DOAS_USER", None),
                ],
                || -> Result<()> {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    crate::package_managers::aur_metadata::publish_test_metadata(&archive_path)?;
                    runtime.block_on(async {
                        anyhow::ensure!(!crate::core::paths::test_mode());
                        let client = AurClient::new()?;
                        let results = tokio::time::timeout(
                            std::time::Duration::from_secs(2),
                            client.search("ztool"),
                        )
                        .await??;
                        assert!(
                            !results.is_empty() && results.len() <= 50,
                            "search remains bounded"
                        );
                        if decoy_count == 3 {
                            assert_eq!(
                                results.len(),
                                5,
                                "uncapped exact entries must not be duplicated"
                            );
                        }
                        let result = tokio::time::timeout(
                            std::time::Duration::from_secs(2),
                            resolve_aur_package(&client, "ztool"),
                        )
                        .await?;
                        if let Some((name, version, preferred)) = expected {
                            let (package, preferred_binary) = result?;
                            assert_eq!(
                                (
                                    package.name.as_str(),
                                    package.version.to_string(),
                                    preferred_binary
                                ),
                                (name, version.to_string(), preferred)
                            );
                            assert_eq!(
                                results
                                    .iter()
                                    .filter(|package| package.name == name)
                                    .count(),
                                1
                            );
                        } else {
                            let error = result.expect_err(
                                "decoys must not masquerade as exact install candidates",
                            );
                            assert!(is_aur_not_found(&error), "literal typed absence: {error:#}");
                        }
                        Ok::<_, anyhow::Error>(())
                    })
                },
            )?;
            assert_eq!(file_state(&archive_path)?, before_archive);
            assert_eq!(file_state(&index_path)?, before_index);
            assert_eq!(file_state(&config_path)?, before_config);
            eprintln!(
                "[aur-cap-fixture] uid={} source={source_version:?} binary={binary_version:?} expected={expected:?} metadata_unchanged=true",
                nix::unistd::geteuid()
            );
            directory.close()?;
        }
        Ok(())
    }

    #[test]
    fn dry_run_and_install_share_aur_binary_preference() {
        let packages = vec![aur_package("example"), aur_package("example-bin")];
        let (selected, preferred_binary) =
            select_aur_candidate(&packages, "example").expect("candidate");
        assert_eq!(selected.name, "example-bin");
        assert!(preferred_binary);

        let only_binary = vec![aur_package("binary-only-bin")];
        let (selected, preferred_binary) =
            select_aur_candidate(&only_binary, "binary-only").expect("binary candidate");
        assert_eq!(selected.name, "binary-only-bin");
        assert!(!preferred_binary);
    }

    #[test]
    fn missing_target_is_extracted_from_canonical_diagnostic() {
        let error = "✗ Package 'firefox' not found in any configured repository.\n  \
                     → Run 'omg sync' to update package databases";
        assert_eq!(
            extract_missing_package(error, &["firefox".to_string()]).as_deref(),
            Some("firefox")
        );
    }

    #[test]
    fn parent_outcome_excludes_packages_recorded_by_the_aur_path() {
        let requested = vec!["aur-only".to_string()];
        assert!(packages_excluding(&requested, &requested).is_empty());

        let mixed = vec![
            "official-a".to_string(),
            "aur-only".to_string(),
            "official-b".to_string(),
        ];
        let aur = vec!["aur-only".to_string()];
        let expected =
            ["official-a", "official-b"].map(|name| crate::core::history::PackageChange {
                architecture: None,
                name: name.to_string(),
                old_version: None,
                new_version: None,
                source: "pacman".to_string(),
            });
        let official = packages_excluding(&mixed, &aur);
        assert_eq!(parent_install_changes(&official), expected);
        assert_eq!(official, ["official-a", "official-b"]);
    }

    #[test]
    fn cancelled_aur_install_keeps_a_failed_history_entry() -> Result<()> {
        const CASE: &str = "cli::packages::install::arch::tests::cancelled_aur_install_keeps_a_failed_history_entry";
        if crate::config::Settings::rerun_test_unprivileged(CASE)
            || crate::core::testing::run_isolated_test(CASE)
        {
            return Ok(());
        }
        let data = tempfile::tempdir()?;
        temp_env::with_var("OMG_DATA_DIR", Some(data.path()), || -> Result<()> {
            record_install_history(&["official-fixture".to_string()], Ok(()))?;
            let result = record_aur_history(
                "history-fixture",
                None,
                Err(anyhow::anyhow!("Installation cancelled by user")),
            );
            assert_eq!(
                result.unwrap_err().to_string(),
                "Installation cancelled by user"
            );

            let history = crate::core::history::HistoryManager::load_existing()?;
            assert_eq!(history.len(), 2);
            let official = history
                .iter()
                .find(|tx| tx.success)
                .context("missing success")?;
            assert_eq!(official.changes[0].name, "official-fixture");
            let attempt = history
                .iter()
                .find(|tx| !tx.success)
                .context("missing cancellation")?;
            assert!(!attempt.success);
            assert_eq!(attempt.changes.len(), 1);
            let change = &attempt.changes[0];
            assert_eq!(change.name, "history-fixture");
            assert_eq!(change.source, "aur");
            assert!(change.architecture.is_none() && change.new_version.is_none());
            Ok(())
        })
    }

    #[test]
    fn retry_plan_keeps_official_siblings_after_a_missing_package() {
        let packages = vec![
            "official-a".to_string(),
            "missing".to_string(),
            "official-b".to_string(),
        ];
        assert_eq!(
            packages_excluding(&packages, &["missing".to_string()]),
            ["official-a".to_string(), "official-b".to_string()]
        );
    }

    #[test]
    fn unrelated_failure_mentioning_a_package_never_triggers_aur_fallback() {
        // Regression: previously ANY error containing a requested name was
        // misrouted into the AUR/suggestion flow.
        let error = "✗ Transaction preparation failed: conflicting files for firefox\n  \
                     → Try running: omg update && omg install <package>";
        assert_eq!(
            extract_missing_package(error, &["firefox".to_string()]),
            None
        );
    }

    #[test]
    fn embedded_lookup_diagnostic_cannot_redirect_a_denied_transaction() {
        let missing = "✗ Package 'firefox' not found in any configured repository.";
        for error in [
            format!("Admission denied: {missing}"),
            format!("Admission denied\n{missing}"),
            format!("{missing} Transaction rejected"),
        ] {
            assert_eq!(extract_missing_package(&error, &["firefox".into()]), None);
        }
    }

    #[test]
    fn diagnostic_naming_a_different_package_does_not_match() {
        let error = "✗ Package 'firefox-esr' not found in any configured repository.";
        assert_eq!(
            extract_missing_package(error, &["firefox".to_string()]),
            None
        );
    }

    #[test]
    fn empty_or_unrelated_errors_yield_none() {
        assert_eq!(extract_missing_package("", &["vim".to_string()]), None);
        assert_eq!(
            extract_missing_package(
                "Failed to initialize ALPM (are you root?)",
                &["vim".to_string()]
            ),
            None
        );
    }

    #[test]
    fn replacement_budget_bounds_interactive_recursion() {
        assert_eq!(consume_replacement_hop(2, "next").unwrap(), 1);
        assert_eq!(consume_replacement_hop(1, "next").unwrap(), 0);
        let error = consume_replacement_hop(0, "next").unwrap_err();
        assert!(error.to_string().contains("replacement attempts"));
        assert!(error.to_string().contains("install 'next' explicitly"));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn handle_official_install_error_retries_siblings_and_invokes_missing_handler() {
        let dir = tempfile::tempdir().expect("mock dir");
        let pm: std::sync::Arc<dyn crate::package_managers::PackageManager> = std::sync::Arc::new(
            crate::package_managers::mock::MockPackageManager::new_in("arch", dir.path()),
        );
        let policy = std::sync::Arc::new(crate::core::security::SecurityPolicy::default());
        let scanner =
            std::sync::Arc::new(crate::core::security::vulnerability::VulnerabilityScanner::new());
        let mut unrelated = vec!["vim".to_string()];
        let passthrough = handle_official_install_error(
            &pm,
            &mut unrelated,
            anyhow::anyhow!("other error"),
            true,
            0,
            &policy,
            &scanner,
        )
        .await
        .expect_err("unrelated error must propagate");
        assert!(passthrough.to_string().contains("other error"));

        let mut recorded = vec!["missing-wave4".to_string()];
        let err =
            anyhow::anyhow!("✗ Package 'missing-wave4' not found in any configured repository.");
        let result = temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some("1")),
                ("OMG_TEST_DISTRO", Some("arch")),
                ("OMG_DISABLE_DAEMON", Some("1")),
            ],
            || {
                futures::executor::block_on(handle_official_install_error(
                    &pm,
                    &mut recorded,
                    err,
                    true,
                    0,
                    &policy,
                    &scanner,
                ))
            },
        );
        assert!(result.is_err());
        assert!(recorded.is_empty());
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn aur_dry_run_missing_package_and_handler_cover_offline_paths() -> Result<()> {
        const NAME: &str = "cli::packages::install::arch::tests::aur_dry_run_missing_package_and_handler_cover_offline_paths";
        (!crate::config::Settings::rerun_test_unprivileged(NAME)
            && !crate::core::testing::run_isolated_test(NAME))
        .then(aur_dry_run_missing_package_and_handler_cover_offline_paths_inner)
        .transpose()?;
        Ok(())
    }

    #[cfg(unix)]
    fn aur_dry_run_missing_package_and_handler_cover_offline_paths_inner() -> Result<()> {
        use std::io::Write as _;

        let (_alpm_dir, root, db) = super::super::super::test_support::create_alpm_fixture();
        let mut core_db = flate2::write::GzEncoder::new(
            std::fs::File::create(db.join("sync/core.db"))?,
            flate2::Compression::fast(),
        );
        core_db.write_all(&[0u8; 1024])?;
        core_db.finish()?;
        let _restore = super::super::super::test_support::RestoreAlpm;
        crate::package_managers::alpm_direct::clear_alpm_cache();
        crate::core::paths::set_test_overrides(Some(root.clone()), Some(db.clone()));

        let directory = tempfile::tempdir()?;
        let pacman_conf = directory.path().join("pacman.conf");
        let pacman_conf_body = format!(
            "[options]\nRootDir = {}\nDBPath = {}\nSigLevel = Never\n\n[core]\nServer = file:///nonexistent\n",
            root.display(),
            db.display()
        );
        std::fs::write(&pacman_conf, pacman_conf_body)?;
        let cache = directory.path().join("cache");
        let meta_dir = cache.join("aur/_meta");
        let config = directory.path().join("config");
        let data = directory.path().join("data");
        std::fs::create_dir_all(&meta_dir)?;
        std::fs::create_dir_all(&config)?;
        std::fs::create_dir_all(&data)?;
        let config_body = "[aur]\nuse_metadata_archive = true\nmetadata_cache_ttl_secs = 300\n";
        std::fs::write(config.join("config.toml"), config_body)?;

        let archive_path = meta_dir.join("packages-meta-ext-v1.json.gz");
        let index_path = meta_dir.join("packages-meta-ext-v1.rkyv");
        let records = vec![
            serde_json::json!({
                "Name": "ztool",
                "Version": "1.0-1",
                "Description": "source fixture",
                "Maintainer": null,
                "LastModified": 1
            }),
            serde_json::json!({
                "Name": "ztool-bin",
                "Version": "2.0-1",
                "Description": "binary fixture",
                "Maintainer": null,
                "LastModified": 1
            }),
        ];
        let mut gzip = flate2::write::GzEncoder::new(
            std::fs::File::create(&archive_path)?,
            flate2::Compression::fast(),
        );
        gzip.write_all(&serde_json::to_vec(&records)?)?;
        gzip.finish()?;
        crate::package_managers::build_test_aur_index(&archive_path, &index_path)?;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;

        temp_env::with_vars(
            [
                ("OMG_CACHE_DIR", Some(cache.as_os_str())),
                ("OMG_CONFIG_DIR", Some(config.as_os_str())),
                ("OMG_DATA_DIR", Some(data.as_os_str())),
                ("OMG_PACMAN_CONF", Some(pacman_conf.as_os_str())),
                ("OMG_NATIVE_TEST_DATA_DIR", Some(std::ffi::OsStr::new("1"))),
                ("OMG_DISABLE_DAEMON", Some(std::ffi::OsStr::new("1"))),
                ("OMG_TEST_MODE", None),
                ("OMG_TEST_DISTRO", None),
                ("SUDO_USER", None),
                ("SUDO_HOME", None),
                ("DOAS_USER", None),
            ],
            || -> Result<()> {
                crate::package_managers::aur_metadata::publish_test_metadata(&archive_path)?;
                runtime.block_on(async {
                    install_dry_run(&["ztool".to_string()]).await?;

                    let scanner = std::sync::Arc::new(
                        crate::core::security::vulnerability::VulnerabilityScanner::new(),
                    );
                    let deny_aur = std::sync::Arc::new(crate::core::security::SecurityPolicy {
                        allow_aur: false,
                        ..crate::core::security::SecurityPolicy::default()
                    });
                    let denied = handle_missing_package(
                        "ztool".to_string(),
                        anyhow::anyhow!("missing official"),
                        true,
                        0,
                        deny_aur,
                        std::sync::Arc::clone(&scanner),
                    )
                    .await
                    .expect_err("AUR policy denial must stop before build");
                    assert!(
                        denied
                            .downcast_ref::<crate::core::security::PolicyError>()
                            .is_some()
                    );

                    let allow_aur =
                        std::sync::Arc::new(crate::core::security::SecurityPolicy::default());
                    let absent = handle_missing_package(
                        "absent-aur-coverage-fixture".to_string(),
                        anyhow::anyhow!("missing official"),
                        true,
                        0,
                        std::sync::Arc::clone(&allow_aur),
                        std::sync::Arc::clone(&scanner),
                    )
                    .await
                    .expect_err("absent AUR package must propagate original error");
                    assert!(absent.to_string().contains("missing official"));

                    let aur_client = AurClient::new()?;
                    let _ = handle_aur_package(
                        aur_package("../invalid"),
                        true,
                        &allow_aur,
                        &scanner,
                        None,
                    )
                    .await
                    .expect_err("invalid AUR package name must fail offline");
                    let _ = handle_aur_package(
                        aur_package("../invalid"),
                        true,
                        &allow_aur,
                        &scanner,
                        Some(&aur_client),
                    )
                    .await
                    .expect_err("invalid AUR package name with client must fail offline");

                    fn noop_aur_install(_: String) -> std::future::Ready<Result<()>> {
                        std::future::ready(Ok(()))
                    }

                    let cancelled = handle_aur_package_with(
                        aur_package("demo-aur"),
                        false,
                        &allow_aur,
                        &scanner,
                        std::future::ready(Ok(false)),
                        noop_aur_install,
                    )
                    .await
                    .expect_err("cancelled AUR install must return error");
                    assert!(cancelled.to_string().contains("cancelled"));

                    handle_aur_package_with(
                        aur_package("demo-aur"),
                        true,
                        &allow_aur,
                        &scanner,
                        std::future::ready(Ok(true)),
                        noop_aur_install,
                    )
                    .await?;
                    Ok(())
                })
            },
        )
    }
}
