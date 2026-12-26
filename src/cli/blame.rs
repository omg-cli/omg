//! `omg blame` - Show when and why a package was installed

use anyhow::Result;

use crate::cli::tea::Cmd;
use crate::core::history::{HistoryManager, PackageChange, TransactionType};
use crate::package_managers::Backend;

#[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure", test))]
const REVERSE_DEPENDENCY_DISPLAY_LIMIT: usize = 20;

/// Show package installation history
#[cfg_attr(
    not(feature = "fedora"),
    expect(
        clippy::unused_async,
        reason = "Shared async entry point for the Fedora backend"
    )
)]
pub async fn run(package: &str) -> Result<()> {
    let backend = crate::package_managers::resolve_backend()?;
    anyhow::ensure!(
        backend != crate::package_managers::Backend::MacOS,
        "Package installation history is not implemented for Homebrew"
    );
    anyhow::ensure!(
        backend != crate::package_managers::Backend::Mock,
        "Package installation history is not implemented for the mock backend"
    );
    #[cfg(feature = "fedora")]
    if backend == Backend::Fedora {
        crate::cli::tea::run_report(build_blame_fedora(package).await?)?;
        return Ok(());
    }
    crate::core::security::validate_package_name(package)?;

    let cmd = build_blame_output(backend, package)?;
    // Fails (non-zero exit) when the command tree contains Cmd::Error.
    crate::cli::tea::run_report(cmd)?;

    Ok(())
}

#[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure", test))]
fn required_by_card(title_prefix: &str, empty_message: &str, dependents: Vec<String>) -> Cmd<()> {
    if dependents.is_empty() {
        Cmd::info(empty_message)
    } else {
        crate::cli::components::Components::limited_card(
            format!("{title_prefix} ({} packages)", dependents.len()),
            dependents,
            REVERSE_DEPENDENCY_DISPLAY_LIMIT,
        )
    }
}

#[cfg(feature = "fedora")]
async fn build_blame_fedora(package: &str) -> Result<Cmd<()>> {
    use crate::cli::components::Components;
    use crate::package_managers::dnf::{DnfPackageManager, InstalledReasonQuery};
    use anyhow::Context as _;

    DnfPackageManager::validate_query_selector(package)?;
    let selected = DnfPackageManager::installed_package_details(package).await?;
    let root =
        DnfPackageManager::select_installed_build(package, selected, |row| row.identity.clone())?
            .with_context(|| format!("Package '{package}' is not installed"))?;
    let mut dependents = DnfPackageManager::installed_package_reasons(
        InstalledReasonQuery::RequiredBy(&root.identity),
    )
    .await?;
    dependents.retain(|entry| entry.identity != root.identity);
    dependents.sort_by(|left, right| left.identity.cmp(&right.identity));
    let (_, architecture) = root
        .identity
        .rsplit_once('.')
        .context("Missing RPM architecture")?;
    let safe_identity = crate::cli::style::sanitize_terminal_text(&root.identity);
    let safe_name = crate::cli::style::sanitize_terminal_text(&root.name);
    let safe_version = crate::cli::style::sanitize_terminal_text(&root.version);
    let safe_reason = crate::cli::style::sanitize_terminal_text(&root.reason);
    let mut commands = vec![
        Cmd::header("Package History", safe_identity),
        Components::kv_list(
            Some("Native Package Information"),
            vec![
                ("Name", safe_name.as_str()),
                ("Version", safe_version.as_str()),
                ("Install Reason", safe_reason.as_str()),
            ],
        ),
    ];
    commands.extend(transaction_history(HistorySubject {
        name: &root.name,
        architecture: Some(architecture),
    })?);
    if dependents.is_empty() {
        commands.push(Cmd::info(
            "No other installed packages directly require this package.",
        ));
    } else {
        commands.push(Cmd::card(
            format!("Currently required by ({} packages)", dependents.len()),
            dependents
                .into_iter()
                .map(|entry| crate::cli::style::sanitize_terminal_text(&entry.identity))
                .collect(),
        ));
    }
    Ok(Cmd::batch(commands))
}

#[derive(Clone, Copy)]
struct HistorySubject<'a> {
    name: &'a str,
    architecture: Option<&'a str>,
}

impl HistorySubject<'_> {
    fn matches(self, change: &PackageChange) -> bool {
        change.name == self.name
            && self
                .architecture
                .zip(change.architecture.as_deref())
                .is_none_or(|(requested, recorded)| requested == recorded)
    }
}

fn newest_transactions_for_package<'a>(
    transactions: &'a [crate::core::history::Transaction],
    subject: HistorySubject<'_>,
) -> Vec<&'a crate::core::history::Transaction> {
    let mut relevant: Vec<_> = transactions
        .iter()
        .filter(|transaction| {
            transaction
                .changes
                .iter()
                .any(|change| subject.matches(change))
        })
        .collect();
    relevant.sort_by_key(|entry| std::cmp::Reverse(entry.timestamp));
    relevant
}

fn build_blame_output(backend: Backend, package: &str) -> Result<Cmd<()>> {
    // First check if package is installed
    let Some((version, install_reason)) = get_package_info(backend, package)? else {
        use crate::cli::components::Components;
        return Ok(Components::error_with_suggestion(
            format!("Package '{package}' is not installed"),
            "Try 'omg search' to find available packages",
        ));
    };

    let safe_package = crate::cli::style::sanitize_terminal_text(package);
    let safe_version = crate::cli::style::sanitize_terminal_text(&version);
    let mut commands = vec![
        Cmd::header("Package History", safe_package.as_str()),
        Cmd::spacer(),
    ];

    use crate::cli::components::Components;
    commands.push(Components::kv_list(
        Some("Package Information"),
        vec![
            ("Name", safe_package.as_str()),
            ("Version", safe_version.as_str()),
            ("Install Reason", &install_reason),
        ],
    ));

    commands.extend(transaction_history(HistorySubject {
        name: package,
        architecture: None,
    })?);
    commands.push(Cmd::spacer());
    commands.push(show_required_by(backend, package)?);
    Ok(Cmd::batch(commands))
}

fn transaction_history(subject: HistorySubject<'_>) -> Result<Vec<Cmd<()>>> {
    let transactions = HistoryManager::load_existing()?;
    Ok(history_report(&transactions, subject))
}

fn history_report(
    transactions: &[crate::core::history::Transaction],
    subject: HistorySubject<'_>,
) -> Vec<Cmd<()>> {
    let mut commands = Vec::new();
    let relevant = newest_transactions_for_package(transactions, subject);

    if relevant.is_empty() {
        use crate::cli::tea::{StyledTextConfig, TextStyle};
        commands.push(Cmd::spacer());
        commands.push(Cmd::styled_text(StyledTextConfig {
            text: "No OMG transaction history found for this package".to_string(),
            style: TextStyle::Muted,
        }));
    } else {
        let txn_content: Vec<String> = relevant
            .iter()
            .take(10)
            .flat_map(|txn| {
                let action = match (txn.transaction_type, txn.success) {
                    (TransactionType::Install, true) => "installed",
                    (TransactionType::Remove, true) => "removed",
                    (TransactionType::Update, true) => "updated",
                    (TransactionType::Sync, true) => "synced",
                    (TransactionType::Install, false) => "failed to install",
                    (TransactionType::Remove, false) => "failed to remove",
                    (TransactionType::Update, false) => "failed to update",
                    (TransactionType::Sync, false) => "failed to sync",
                };

                let time = format_timestamp(txn.timestamp.as_second());
                txn.changes
                    .iter()
                    .filter(move |change| subject.matches(change))
                    .map(move |change| {
                        let version_info = match (&change.old_version, &change.new_version) {
                            (None, Some(new)) => {
                                format!("→ {}", crate::cli::style::sanitize_terminal_text(new))
                            }
                            (Some(old), Some(new)) => format!(
                                "{} → {}",
                                crate::cli::style::sanitize_terminal_text(old),
                                crate::cli::style::sanitize_terminal_text(new)
                            ),
                            (Some(old), None) => format!(
                                "{} → (removed)",
                                crate::cli::style::sanitize_terminal_text(old)
                            ),
                            (None, None) => String::new(),
                        };
                        let legacy =
                            if subject.architecture.is_some() && change.architecture.is_none() {
                                ", architecture unrecorded"
                            } else {
                                ""
                            };
                        format!(
                            "{} {} {} ({}{legacy})",
                            time,
                            action,
                            version_info,
                            crate::cli::style::sanitize_terminal_text(&change.source)
                        )
                    })
            })
            .collect();

        commands.push(Cmd::spacer());
        commands.push(Cmd::card(
            format!("OMG Transaction History ({})", relevant.len()),
            txn_content,
        ));

        if relevant.len() > 10 {
            use crate::cli::tea::{StyledTextConfig, TextStyle};
            commands.push(Cmd::styled_text(StyledTextConfig {
                text: format!("... and {} more transactions", relevant.len() - 10),
                style: TextStyle::Muted,
            }));
        }
    }

    commands
}

fn get_package_info(backend: Backend, package: &str) -> Result<Option<(String, String)>> {
    match backend {
        #[cfg(feature = "arch")]
        Backend::Arch => get_package_info_arch(package),
        #[cfg(any(feature = "debian", feature = "debian-pure"))]
        Backend::Debian => get_package_info_debian(package),
        _ => {
            let _ = package;
            anyhow::bail!(
                "Package information is not available without an Arch or Debian package backend"
            );
        }
    }
}

#[cfg(feature = "arch")]
fn get_package_info_arch(package: &str) -> Result<Option<(String, String)>> {
    use crate::cli::style;

    let handle = crate::cli::open_local_alpm()?;

    let localdb = handle.localdb();

    match localdb.pkg(package) {
        Ok(pkg) => {
            let reason = match pkg.reason() {
                alpm::PackageReason::Explicit => style::version("explicit (user installed)"),
                alpm::PackageReason::Depend => style::path("dependency"),
            };
            Ok(Some((pkg.version().to_string(), reason)))
        }
        Err(alpm::Error::PkgNotFound) => Ok(None),
        Err(error) => Err(anyhow::anyhow!(
            "Failed to look up '{package}' in the local database: {error}"
        )),
    }
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
fn get_package_info_debian(package: &str) -> Result<Option<(String, String)>> {
    use crate::cli::style;
    use crate::package_managers::debian_db;

    match debian_db::get_package_version(package)? {
        Some(version) => {
            let is_auto = debian_db::is_package_auto_installed(package)?;

            let reason = if is_auto {
                style::path("dependency (auto-installed)")
            } else {
                style::version("explicit (user installed)")
            };

            Ok(Some((version, reason)))
        }
        None => Ok(None),
    }
}

fn show_required_by(backend: Backend, package: &str) -> Result<Cmd<()>> {
    match backend {
        #[cfg(feature = "arch")]
        Backend::Arch => show_required_by_arch(package),
        #[cfg(any(feature = "debian", feature = "debian-pure"))]
        Backend::Debian => show_required_by_debian(package),
        _ => {
            let _ = package;
            anyhow::bail!(
                "Dependency information is not available without an Arch or Debian package backend"
            );
        }
    }
}

#[cfg(feature = "arch")]
fn show_required_by_arch(package: &str) -> Result<Cmd<()>> {
    let handle = crate::cli::open_local_alpm()?;
    let required_by: Vec<String> = crate::cli::local_reverse_deps(&handle, package)
        .into_iter()
        .map(|dep| crate::cli::style::sanitize_terminal_text(&dep))
        .collect();

    Ok(required_by_card(
        "Required by",
        "Nothing depends on this package",
        required_by,
    ))
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
fn show_required_by_debian(package: &str) -> Result<Cmd<()>> {
    use crate::package_managers::debian_db;

    let (_, reverse_deps) = debian_db::get_package_dependencies(package)?;

    let deps: Vec<_> = reverse_deps
        .into_iter()
        .filter(|d| !d.is_empty())
        .map(|d| crate::cli::style::sanitize_terminal_text(&d))
        .collect();

    Ok(required_by_card(
        "Required by",
        "Nothing depends on this package",
        deps,
    ))
}

fn format_timestamp(ts: i64) -> String {
    crate::cli::format_short_timestamp(ts)
}

#[cfg(test)]
mod ordering_tests {
    use super::*;
    use crate::core::history::{PackageChange, Transaction};

    fn transaction(id: &str, timestamp: &str, package: &str) -> Transaction {
        Transaction {
            id: id.to_string(),
            timestamp: timestamp.parse().expect("timestamp"),
            transaction_type: TransactionType::Install,
            changes: vec![PackageChange {
                architecture: None,
                name: package.to_string(),
                old_version: None,
                new_version: Some("1.0".to_string()),
                source: "test".to_string(),
            }],
            success: true,
        }
    }

    #[test]
    fn package_history_is_sorted_by_timestamp_not_storage_order() {
        let history = vec![
            transaction("new", "2026-01-02T00:00:00Z", "vim"),
            transaction("other", "2026-01-03T00:00:00Z", "bash"),
            transaction("old", "2026-01-01T00:00:00Z", "vim"),
        ];

        let relevant = newest_transactions_for_package(
            &history,
            HistorySubject {
                name: "vim",
                architecture: None,
            },
        );
        assert_eq!(
            relevant
                .iter()
                .map(|entry| entry.id.as_str())
                .collect::<Vec<_>>(),
            ["new", "old"]
        );
    }

    #[test]
    fn history_report_preserves_each_matching_change() {
        use crate::cli::tea::View;

        let mut entry = transaction("update", "2026-01-02T00:00:00Z", "glibc");
        entry.transaction_type = TransactionType::Update;
        entry.changes[0].new_version = Some("3.0".into());
        entry.changes.extend([
            PackageChange {
                architecture: None,
                name: "glibc".into(),
                old_version: Some("1.0".into()),
                new_version: Some("2.0".into()),
                source: "dnf".into(),
            },
            PackageChange {
                architecture: None,
                name: "glibc".into(),
                old_version: Some("1.1".into()),
                new_version: None,
                source: "dnf".into(),
            },
            PackageChange {
                architecture: None,
                name: "glibc".into(),
                old_version: None,
                new_version: None,
                source: "unknown-version".into(),
            },
            transaction("other", "2026-01-02T00:00:00Z", "bash")
                .changes
                .remove(0),
        ]);

        let report = history_report(
            std::slice::from_ref(&entry),
            HistorySubject {
                name: "glibc",
                architecture: None,
            },
        );
        assert_eq!(report.len(), 2);
        assert!(matches!(report.first(), Some(Cmd::View(View::Spacer))));
        let (title, rows) = report
            .iter()
            .find_map(|command| match command {
                Cmd::View(View::Card(title, rows)) => Some((title, rows)),
                _ => None,
            })
            .expect("expected one history card");
        assert_eq!(title, "OMG Transaction History (1)");
        assert_eq!(rows.len(), 4);
        assert!(rows[0].contains("→ 3.0"));
        assert!(rows[1].contains("1.0 → 2.0"));
        assert!(rows[2].contains("1.1 → (removed)"));
        assert!(rows[3].ends_with("(unknown-version)"));

        entry.changes[0].architecture = Some("x86_64".into());
        entry.changes[1].architecture = Some("i686".into());
        let filtered = history_report(
            &[entry],
            HistorySubject {
                name: "glibc",
                architecture: Some("x86_64"),
            },
        );
        let rows = filtered
            .iter()
            .find_map(|command| match command {
                Cmd::View(View::Card(_, rows)) => Some(rows),
                _ => None,
            })
            .expect("expected one history card");
        assert_eq!(rows.len(), 3);
        assert!(rows[0].ends_with("→ 3.0 (test)"));
        assert!(rows[1].ends_with("1.1 → (removed) (dnf, architecture unrecorded)"));
        assert!(rows[2].ends_with("(unknown-version, architecture unrecorded)"));
    }

    #[test]
    fn required_by_card_caps_dependents_and_handles_empty() {
        use crate::cli::tea::View;

        let empty = required_by_card("Currently required by", "none", Vec::new());
        assert!(matches!(empty, Cmd::View(View::Info(msg)) if msg == "none"));

        let many: Vec<String> = (0..25).map(|i| format!("dep-{i}")).collect();
        let capped = required_by_card("Currently required by", "none", many);
        match capped {
            Cmd::View(View::Card(title, rows)) => {
                assert_eq!(title, "Currently required by (25 packages)");
                assert_eq!(rows.len(), REVERSE_DEPENDENCY_DISPLAY_LIMIT + 1);
                assert!(rows.last().is_some_and(|line| line.contains("5 more")));
            }
            other => panic!("expected limited card, got {other:?}"),
        }
    }

    #[test]
    fn unsupported_backend_dispatch_fails_explicitly() {
        assert!(get_package_info(Backend::Mock, "bash").is_err());
        assert!(show_required_by(Backend::Mock, "bash").is_err());
    }
}

#[cfg(all(
    test,
    not(any(
        feature = "arch",
        feature = "debian",
        feature = "debian-pure",
        feature = "fedora"
    ))
))]
mod tests {
    use super::*;

    #[test]
    fn blame_without_backend_does_not_pretend_the_package_is_missing() {
        const NAME: &str =
            "cli::blame::tests::blame_without_backend_does_not_pretend_the_package_is_missing";
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        temp_env::with_vars(
            [("OMG_TEST_MODE", None::<&str>), ("OMG_TEST_DISTRO", None)],
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("create isolated test runtime")
                    .block_on(blame_without_backend_fixture());
            },
        );
    }

    async fn blame_without_backend_fixture() {
        let error = run("bash")
            .await
            .expect_err("blame with no backend must not look like not-installed");
        use crate::core::env::distro::Distro;
        let expected = match crate::core::env::distro::detect_distro() {
            Distro::MacOS => "Package installation history is not implemented for Homebrew",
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
    fn required_by_without_backend_is_an_error() {
        let error = show_required_by(Backend::Arch, "bash")
            .expect_err("dependency lookup with no backend must not look like success");
        assert!(
            error
                .to_string()
                .contains("not available without an Arch or Debian package backend")
        );
    }
}
