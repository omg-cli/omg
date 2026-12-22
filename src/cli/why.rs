//! `omg why` - Explain why a package is installed (dependency chain)

use anyhow::Result;
#[cfg(feature = "arch")]
use std::collections::{HashMap, HashSet, VecDeque};

#[cfg(any(
    feature = "arch",
    feature = "debian",
    feature = "debian-pure",
    feature = "fedora"
))]
use crate::cli::tea::Cmd;

#[cfg(feature = "arch")]
const REVERSE_DEPENDENCY_DISPLAY_LIMIT: usize = 20;

/// Explain why a package is installed
#[allow(
    clippy::needless_return,
    reason = "additive backend feature branches return before compiled fallbacks"
)]
#[cfg_attr(
    not(feature = "fedora"),
    expect(
        clippy::unused_async,
        reason = "Shared async entry point for the Fedora backend"
    )
)]
pub async fn run(package: &str, reverse: bool) -> Result<()> {
    let backend = crate::package_managers::resolve_backend()?;
    anyhow::ensure!(
        backend != crate::package_managers::Backend::MacOS,
        "Package dependency analysis is not implemented for Homebrew"
    );
    anyhow::ensure!(
        backend != crate::package_managers::Backend::Mock,
        "Package dependency analysis is not implemented for the mock backend"
    );
    #[cfg(feature = "fedora")]
    if backend == crate::package_managers::Backend::Fedora {
        crate::cli::tea::run_report(show_reason_fedora(package, reverse).await?)?;
        return Ok(());
    }
    crate::core::security::validate_package_name(package)?;

    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    if backend == crate::package_managers::Backend::Debian {
        let cmd = if reverse {
            show_reverse_deps_debian(package)
        } else {
            show_deps_debian(package)
        };
        crate::cli::tea::run_report(cmd)?;
        return Ok(());
    }

    #[cfg(feature = "arch")]
    {
        let cmd = if reverse {
            show_reverse_deps(package)?
        } else {
            show_dependency_chain(package)?
        };
        crate::cli::tea::run_report(cmd)?;
        Ok(())
    }

    #[cfg(not(feature = "arch"))]
    {
        let _ = reverse;
        anyhow::bail!("Package dependency analysis requires a supported package backend")
    }
}

#[cfg(feature = "fedora")]
async fn show_reason_fedora(package: &str, reverse: bool) -> Result<Cmd<()>> {
    use crate::cli::components::Components;
    use crate::package_managers::dnf::{DnfPackageManager, InstalledReasonQuery};
    use anyhow::Context as _;

    let selected =
        DnfPackageManager::installed_package_reasons(InstalledReasonQuery::Package(package))
            .await?;
    let root =
        DnfPackageManager::select_installed_build(package, selected, |row| row.identity.clone())?
            .with_context(|| format!("Package '{package}' is not installed"))?;
    let safe_identity = crate::cli::style::sanitize_terminal_text(&root.identity);
    let safe_package = crate::cli::style::sanitize_terminal_text(package);
    if !reverse {
        return Ok(Cmd::batch(vec![
            Cmd::header("Recorded Install Reason", safe_identity),
            Components::kv_list(
                Some("DNF metadata"),
                vec![(
                    "Reason",
                    crate::cli::style::sanitize_terminal_text(&root.reason),
                )],
            ),
            Cmd::info(format!(
                "Use 'omg why --reverse {safe_package}' for current direct requiring packages."
            )),
        ]));
    }
    let mut dependents = DnfPackageManager::installed_package_reasons(
        InstalledReasonQuery::RequiredBy(&root.identity),
    )
    .await?;
    dependents.retain(|entry| entry.identity != root.identity);
    dependents.sort_by(|left, right| left.identity.cmp(&right.identity));
    let count = dependents.len();
    let mut commands = vec![Cmd::header(
        "Reverse Dependencies",
        format!("current direct requirements on {safe_identity}"),
    )];
    if dependents.is_empty() {
        commands.push(Cmd::info(
            "No other installed packages directly require this package.",
        ));
    } else {
        commands.push(Components::kv_list(
            Some(format!("Dependents ({count})")),
            dependents
                .into_iter()
                .map(|entry| {
                    (
                        crate::cli::style::sanitize_terminal_text(&entry.identity),
                        crate::cli::style::sanitize_terminal_text(&entry.reason),
                    )
                })
                .collect(),
        ));
    }
    commands.push(Cmd::info(
        "Current requirements do not prove historical cause or removal safety.",
    ));
    Ok(Cmd::batch(commands))
}

#[cfg(feature = "arch")]
fn show_dependency_chain(package: &str) -> Result<Cmd<()>> {
    let handle = crate::cli::open_local_alpm()?;

    let localdb = handle.localdb();

    // Check if package is installed
    match localdb.pkg(package) {
        Ok(pkg) => Ok(show_dependency_chain_for_pkg(&handle, pkg, package)),
        Err(alpm::Error::PkgNotFound) => Ok(not_installed(package)),
        Err(error) => Err(anyhow::anyhow!(
            "Failed to look up '{package}' in the local database: {error}"
        )),
    }
}

#[cfg(feature = "arch")]
fn not_installed(package: &str) -> Cmd<()> {
    use crate::cli::components::Components;
    Components::error_with_suggestion(
        format!("Package '{package}' is not installed"),
        "Try 'omg search' to find available packages",
    )
}

#[cfg(feature = "arch")]
fn show_dependency_chain_for_pkg(
    handle: &alpm::Alpm,
    pkg: &alpm::Package,
    package: &str,
) -> Cmd<()> {
    use crate::cli::components::Components;

    let localdb = handle.localdb();

    // Check install reason
    let reason = pkg.reason();
    let reason_str = match reason {
        alpm::PackageReason::Explicit => "explicitly installed",
        alpm::PackageReason::Depend => "installed as a dependency",
    };

    let safe_package = crate::cli::style::sanitize_terminal_text(package);
    let safe_version = crate::cli::style::sanitize_terminal_text(pkg.version().as_str());
    let mut commands = vec![
        Cmd::header("Package Analysis", format!("for {safe_package}")),
        Cmd::spacer(),
        Components::kv_list(
            Some("Package Information"),
            vec![
                ("Name", safe_package.as_str()),
                ("Version", safe_version.as_str()),
                ("Reason", reason_str),
            ],
        ),
        Cmd::spacer(),
    ];

    // Single shared scan of the local DB for both the "Required by" card and
    // the safety assessment below.
    let required_by: Vec<String> = pkg
        .required_by()
        .into_iter()
        .map(|dep| crate::cli::style::sanitize_terminal_text(&dep))
        .collect();
    let optional_report = if required_by.is_empty() {
        optional_dependency_report(pkg.optional_for().into_iter().collect())
    } else {
        None
    };

    if matches!(reason, alpm::PackageReason::Depend) {
        if required_by.is_empty() {
            if optional_report.is_none() {
                commands.push(Cmd::info("Required by: (orphan - can be removed)"));
            }
        } else {
            commands.push(Components::limited_card(
                format!("Required by ({} packages)", required_by.len()),
                required_by.clone(),
                REVERSE_DEPENDENCY_DISPLAY_LIMIT,
            ));

            // Show one dependency chain up to an explicitly installed ancestor
            if let Some(path) = build_dependency_path(handle, package) {
                commands.push(Cmd::spacer());
                commands.push(Components::kv_list(Some("Dependency Path Example"), path));
            }
        }
    } else {
        // Show what this package depends on
        let deps: Vec<_> = pkg.depends().into_iter().collect();
        if deps.is_empty() {
            commands.push(Cmd::info("Dependencies: (no dependencies)"));
        } else {
            let dep_list: Vec<(String, String)> = deps
                .iter()
                .take(10)
                .map(|dep| {
                    let installed = localdb.pkgs().find_satisfier(dep.to_string()).is_some();
                    let status = if installed {
                        "✓ installed"
                    } else {
                        "✗ not installed"
                    };
                    (
                        crate::cli::style::sanitize_terminal_text(dep.name()),
                        status.to_string(),
                    )
                })
                .collect();

            commands.push(Components::kv_list(Some("Dependencies"), dep_list));

            if deps.len() > 10 {
                use crate::cli::tea::{StyledTextConfig, TextStyle};
                commands.push(Cmd::styled_text(StyledTextConfig {
                    text: format!("... and {} more dependencies", deps.len() - 10),
                    style: TextStyle::Muted,
                }));
            }
        }
    }

    // Safety assessment (reuses the shared scan above)
    commands.push(Cmd::spacer());
    commands.push(if let Some(report) = optional_report {
        report
    } else if !required_by.is_empty() {
        Cmd::warning(format!(
            "Safe to remove: NO - {} packages depend on it",
            required_by.len()
        ))
    } else if matches!(reason, alpm::PackageReason::Depend) {
        Cmd::success("Safe to remove: YES - orphan dependency")
    } else {
        Cmd::info("Safe to remove: User decision - explicitly installed")
    });

    Cmd::batch(commands)
}

#[cfg(feature = "arch")]
fn optional_dependency_report(mut users: Vec<String>) -> Option<Cmd<()>> {
    if users.is_empty() {
        return None;
    }
    users.sort_unstable();
    let safe_users: Vec<String> = users
        .into_iter()
        .map(|user| crate::cli::style::sanitize_terminal_text(&user))
        .collect();
    Some(Cmd::batch([
        crate::cli::components::Components::limited_card(
            format!("Optional dependency for ({} total)", safe_users.len()),
            safe_users,
            REVERSE_DEPENDENCY_DISPLAY_LIMIT,
        ),
        Cmd::warning("Removing this package may disable optional features"),
    ]))
}

#[cfg(feature = "arch")]
fn build_dependency_path(handle: &alpm::Alpm, target: &str) -> Option<Vec<(String, String)>> {
    // BFS upward through reverse dependencies until we reach an explicitly
    // installed root package (or fall back to the furthest discovered root).
    let localdb = handle.localdb();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    // child_of[dependent] = dependency closer to `target`
    let mut child_of: HashMap<String, String> = HashMap::new();

    visited.insert(target.to_string());
    queue.push_back(target.to_string());

    let mut chosen_root: Option<String> = None;
    let mut fallback_root: Option<String> = None;

    while let Some(current) = queue.pop_front() {
        let rev_deps = crate::cli::local_reverse_deps(handle, &current);
        for parent in rev_deps {
            if !visited.insert(parent.clone()) {
                continue;
            }
            child_of.insert(parent.clone(), current.clone());
            let is_explicit = localdb
                .pkg(parent.as_bytes())
                .ok()
                .is_some_and(|pkg| matches!(pkg.reason(), alpm::PackageReason::Explicit));
            if is_explicit {
                chosen_root = Some(parent);
                break;
            }
            fallback_root = Some(parent.clone());
            queue.push_back(parent);
        }
        if chosen_root.is_some() {
            break;
        }
    }

    let root = chosen_root.or(fallback_root)?;
    let mut path = vec![root.clone()];
    let mut cursor = root.as_str();
    while let Some(next) = child_of.get(cursor) {
        path.push(next.clone());
        cursor = next.as_str();
        if cursor == target {
            break;
        }
    }

    let mut result = Vec::with_capacity(path.len());
    for (i, p) in path.iter().enumerate() {
        let role = if i == path.len() - 1 {
            "target package"
        } else if localdb
            .pkg(p.as_bytes())
            .ok()
            .is_some_and(|pkg| matches!(pkg.reason(), alpm::PackageReason::Explicit))
        {
            "explicit"
        } else {
            "dependency"
        };
        result.push((
            format!("└─ {}", crate::cli::style::sanitize_terminal_text(p)),
            role.to_string(),
        ));
    }
    Some(result)
}

#[cfg(feature = "arch")]
fn lookup_dependent_reason(localdb: &alpm::Db, name: String) -> Result<(String, bool)> {
    let dependent = localdb
        .pkg(name.as_bytes())
        .map_err(|error| anyhow::anyhow!("Failed to look up dependent '{name}': {error}"))?;
    Ok((
        name,
        matches!(dependent.reason(), alpm::PackageReason::Explicit),
    ))
}

#[cfg(feature = "arch")]
fn show_reverse_deps(package: &str) -> Result<Cmd<()>> {
    let handle = crate::cli::open_local_alpm()?;
    show_reverse_deps_in(&handle, package)
}

#[cfg(feature = "arch")]
fn map_local_pkg_lookup<'a>(
    result: alpm::Result<&'a alpm::Package>,
    package: &str,
) -> Result<Option<&'a alpm::Package>> {
    match result {
        Ok(pkg) => Ok(Some(pkg)),
        Err(alpm::Error::PkgNotFound) => Ok(None),
        Err(error) => anyhow::bail!("Failed to look up '{package}' in the local database: {error}"),
    }
}

#[cfg(feature = "arch")]
fn show_reverse_deps_in(handle: &alpm::Alpm, package: &str) -> Result<Cmd<()>> {
    use crate::cli::components::Components;

    let localdb = handle.localdb();

    // Check if package is installed
    let Some(pkg) = map_local_pkg_lookup(localdb.pkg(package), package)? else {
        return Ok(not_installed(package));
    };

    let mut dependents: Vec<(String, bool)> = pkg
        .required_by()
        .into_iter()
        .map(|name| lookup_dependent_reason(localdb, name))
        .collect::<Result<_>>()?;

    let mut commands = vec![
        Cmd::header(
            "Reverse Dependencies",
            format!(
                "packages that depend on {}",
                crate::cli::style::sanitize_terminal_text(package)
            ),
        ),
        Cmd::spacer(),
    ];

    if dependents.is_empty() {
        if let Some(report) = optional_dependency_report(pkg.optional_for().into_iter().collect()) {
            commands.push(report);
        } else {
            commands.push(Cmd::success("Nothing depends on this package"));
            commands.push(Cmd::info("Safe to remove: YES (if not needed)"));
        }
    } else {
        dependents.sort_by_key(|&(_, is_explicit)| std::cmp::Reverse(is_explicit)); // Explicit first

        let explicit_count = dependents.iter().filter(|(_, e)| *e).count();
        let dep_count = dependents.len() - explicit_count;

        commands.push(Components::limited_card(
            format!("Dependents ({} total)", dependents.len()),
            dependents
                .iter()
                .map(|(name, is_explicit)| {
                    let marker = if *is_explicit {
                        "explicit"
                    } else {
                        "dependency"
                    };
                    format!(
                        "{}: {marker}",
                        crate::cli::style::sanitize_terminal_text(name)
                    )
                })
                .collect(),
            REVERSE_DEPENDENCY_DISPLAY_LIMIT,
        ));

        commands.push(Cmd::spacer());
        commands.push(Cmd::warning(format!(
            "Safe to remove: NO (would break {} dependents: {} explicit, {} dependencies)",
            dependents.len(),
            explicit_count,
            dep_count
        )));
    }

    Ok(Cmd::batch(commands))
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
fn show_deps_debian(package: &str) -> Cmd<()> {
    use crate::cli::components::Components;
    use crate::package_managers::debian_db;

    let safe_package = crate::cli::style::sanitize_terminal_text(package);
    let (deps, _) = match debian_db::lookup_package_dependencies(package) {
        Ok(Some(edges)) => edges,
        Ok(None) => {
            return Components::error_with_suggestion(
                format!("Package '{safe_package}' is not installed"),
                "Try 'omg search' to find available packages",
            );
        }
        Err(err) => {
            return Cmd::error(format!(
                "Failed to read Debian package database for '{safe_package}': {}",
                crate::cli::style::sanitize_terminal_text(&err.to_string())
            ));
        }
    };

    if deps.is_empty() {
        Cmd::batch(vec![
            Cmd::header("Package Analysis", safe_package),
            Cmd::spacer(),
            Cmd::info("No dependencies found"),
        ])
    } else {
        let safe_deps: Vec<String> = deps
            .into_iter()
            .map(|dep| crate::cli::style::sanitize_terminal_text(&dep))
            .collect();
        Cmd::batch(vec![
            Cmd::header("Package Analysis", safe_package),
            Cmd::spacer(),
            Cmd::card(format!("Dependencies ({})", safe_deps.len()), safe_deps),
        ])
    }
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
fn show_reverse_deps_debian(package: &str) -> Cmd<()> {
    use crate::cli::components::Components;
    use crate::package_managers::debian_db;

    let safe_package = crate::cli::style::sanitize_terminal_text(package);
    let (_, deps) = match debian_db::lookup_package_dependencies(package) {
        Ok(Some(edges)) => edges,
        Ok(None) => {
            return Components::error_with_suggestion(
                format!("Package '{safe_package}' is not installed"),
                "Try 'omg search' to find available packages",
            );
        }
        Err(err) => {
            return Cmd::error(format!(
                "Failed to read Debian package database for '{safe_package}': {}",
                crate::cli::style::sanitize_terminal_text(&err.to_string())
            ));
        }
    };

    if deps.is_empty() {
        return Cmd::batch(vec![
            Cmd::header(
                "Reverse Dependencies",
                format!("packages that depend on {safe_package}"),
            ),
            Cmd::spacer(),
            Cmd::info(format!("No installed packages depend on {safe_package}")),
        ]);
    }

    Cmd::batch(vec![
        Cmd::header(
            "Reverse Dependencies",
            format!("packages that depend on {safe_package}"),
        ),
        Cmd::spacer(),
        Components::kv_list(
            Some(format!("Dependents ({})", deps.len())),
            deps.into_iter()
                .map(|d| (crate::cli::style::sanitize_terminal_text(&d), String::new()))
                .collect(),
        ),
    ])
}

#[cfg(all(test, feature = "arch"))]
#[test]
fn optional_users_require_a_warning_instead_of_an_orphan_verdict() {
    use crate::cli::tea::View;
    assert!(optional_dependency_report(Vec::new()).is_none());
    let report: Vec<Cmd<()>> = [
        optional_dependency_report(vec!["player".into()]).expect("optional dependency report"),
        Cmd::spacer(),
    ]
    .into_iter()
    .flat_map(|cmd| match cmd {
        Cmd::Batch(inner) => inner,
        _ => Vec::new(),
    })
    .collect();
    assert!(
        matches!(report.as_slice(), [Cmd::View(View::Card(_, users)), Cmd::View(View::Warning(message))]
        if users.as_slice() == ["player"] && message.contains("optional features"))
    );
}

#[cfg(all(test, feature = "arch"))]
#[test]
fn arch_dependency_path_and_reverse_deps_cover_diamond_optional_and_errors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("var/lib/pacman");
    std::fs::create_dir_all(db.join("local")).expect("local db");
    std::fs::write(db.join("local/ALPM_DB_VERSION"), "9\n").expect("db version");

    let write_pkg = |name: &str, reason: u8, extra: &str| {
        let pkg_dir = db.join("local").join(format!("{name}-1.0-1"));
        std::fs::create_dir_all(&pkg_dir).expect("pkg dir");
        std::fs::write(
            pkg_dir.join("desc"),
            format!(
                "%NAME%\n{name}\n\n%VERSION%\n1.0-1\n\n%ARCH%\nany\n\n%REASON%\n{reason}\n\n{extra}"
            ),
        )
        .expect("desc");
    };

    // Diamond of dependency-only packages (no explicit root) -> exercises visited duplicate,
    // fallback_root, and "dependency" role.
    write_pkg("leaf", 1, "");
    write_pkg("mid1", 1, "%DEPENDS%\nleaf\n\n");
    write_pkg("mid2", 1, "%DEPENDS%\nleaf\n\n");
    write_pkg("top", 1, "%DEPENDS%\nmid1\nmid2\n\n");
    // Optional dependency package -> exercises optional_report in both chain & reverse_deps.
    write_pkg("optlib", 1, "");
    write_pkg("player", 0, "%OPTDEPENDS%\noptlib: codec\n\n");

    let handle = alpm::Alpm::new(
        dir.path().to_string_lossy().into_owned(),
        db.to_string_lossy().into_owned(),
    )
    .expect("alpm handle");

    let path = build_dependency_path(&handle, "leaf").expect("dependency path");
    assert!(path.iter().any(|(_, role)| role == "dependency"));

    let opt_pkg = handle.localdb().pkg("optlib").expect("optlib pkg");
    let _chain = show_dependency_chain_for_pkg(&handle, opt_pkg, "optlib");
    let _rev_opt = show_reverse_deps_in(&handle, "optlib").expect("optlib reverse deps");
    let _rev_missing = show_reverse_deps_in(&handle, "does-not-exist").expect("missing pkg");
    let _rev_err =
        map_local_pkg_lookup(Err(alpm::Error::WrongArgs), "broken").expect_err("alpm error");
    let _dep_err =
        lookup_dependent_reason(handle.localdb(), "missing-dep".to_string()).expect_err("missing");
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
    fn why_without_backend_is_an_error() {
        const NAME: &str = "cli::why::tests::why_without_backend_is_an_error";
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
                    .block_on(why_without_backend_fixture());
            },
        );
    }

    async fn why_without_backend_fixture() {
        let error = run("tree", false)
            .await
            .expect_err("why requires a backend");
        use crate::core::env::distro::Distro;
        let expected = match crate::core::env::distro::detect_distro() {
            Distro::MacOS => "Package dependency analysis is not implemented for Homebrew",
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
}
