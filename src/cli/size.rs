//! `omg size` - Show disk usage by packages

use anyhow::Result;

#[cfg(any(
    feature = "arch",
    feature = "debian",
    feature = "debian-pure",
    feature = "fedora"
))]
use crate::cli::tea::Cmd;

/// Show disk usage analysis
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
pub async fn run(tree: Option<&str>, limit: usize) -> Result<()> {
    let backend = crate::package_managers::resolve_backend()?;
    anyhow::ensure!(
        backend != crate::package_managers::Backend::MacOS,
        "Package size analysis is not implemented for Homebrew"
    );
    anyhow::ensure!(
        backend != crate::package_managers::Backend::Mock,
        "Package size analysis is not implemented for the mock backend"
    );
    #[cfg(feature = "fedora")]
    if backend == crate::package_managers::Backend::Fedora {
        crate::cli::tea::run_report(show_sizes_fedora(tree, limit).await?)?;
        return Ok(());
    }
    if let Some(package) = tree {
        crate::core::security::validate_package_name(package)?;
    }

    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    if crate::core::env::distro::is_debian_like() {
        let cmd = if let Some(package) = tree {
            show_package_tree_debian(package)?
        } else {
            show_top_packages_debian(limit)?
        };
        crate::cli::tea::run_report(cmd)?;
        return Ok(());
    }

    #[cfg(feature = "arch")]
    {
        let cmd = if let Some(package) = tree {
            show_package_tree(package)?
        } else {
            show_top_packages(limit)?
        };
        crate::cli::tea::run_report(cmd)?;
        return Ok(());
    }

    #[cfg(not(feature = "arch"))]
    {
        let _ = (tree, limit);
        anyhow::bail!("Size analysis requires a supported package backend");
    }
}

#[cfg(feature = "fedora")]
async fn show_sizes_fedora(tree: Option<&str>, limit: usize) -> Result<Cmd<()>> {
    use crate::cli::components::Components;
    use crate::package_managers::dnf::{DnfPackageManager, InstalledSizeQuery};
    use anyhow::Context as _;

    let (mut packages, root_description) = if let Some(package) = tree {
        let selected =
            DnfPackageManager::installed_package_sizes(InstalledSizeQuery::Package(package))
                .await?;
        let root =
            DnfPackageManager::select_installed_build(package, selected, |row| row.0.clone())?
                .with_context(|| format!("Package '{package}' is not installed"))?;
        let mut providers = DnfPackageManager::installed_package_sizes(
            InstalledSizeQuery::RequirementProviders(&root.0),
        )
        .await?;
        providers.retain(|(identity, _)| identity != &root.0);
        let description = format!("Package: {} ({})", root.0, format_size(root.1));
        providers.push(root);
        (providers, Some(description))
    } else {
        (
            DnfPackageManager::installed_package_sizes(InstalledSizeQuery::All).await?,
            None,
        )
    };
    packages.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    let total = packages.iter().try_fold(0_i64, |total, (_, size)| {
        total
            .checked_add(*size)
            .ok_or_else(|| anyhow::anyhow!("Installed package size total overflow"))
    })?;
    let mut commands = if let Some(description) = root_description {
        vec![
            Cmd::header("Installed Requirement Providers", description),
            Cmd::info(
                "Includes installed providers of direct requirements, not a minimal dependency closure.",
            ),
        ]
    } else {
        vec![Cmd::header("Disk Usage Analysis", "by installed size")]
    };
    commands.push(Cmd::spacer());
    commands.push(Cmd::card(
        format!("Top {limit} Packages"),
        top_packages_content(&packages, limit),
    ));
    commands.push(Components::kv_list(
        Some("Summary"),
        vec![
            ("Total Installed Size", format_size(total)),
            ("Number of Packages", packages.len().to_string()),
        ],
    ));
    Ok(Cmd::batch(commands))
}

#[cfg(feature = "arch")]
fn show_top_packages(limit: usize) -> Result<Cmd<()>> {
    use crate::cli::components::Components;

    let handle = crate::cli::open_local_alpm()?;

    let localdb = handle.localdb();
    let mut packages: Vec<(String, i64)> = localdb
        .pkgs()
        .into_iter()
        .map(|p: &alpm::Package| (p.name().to_string(), p.isize()))
        .collect();

    packages.sort_by_key(|&(_, size)| std::cmp::Reverse(size));

    let total: i64 = packages.iter().map(|(_, s)| s).sum();

    let mut commands = vec![
        Cmd::header("Disk Usage Analysis", "by installed size"),
        Cmd::spacer(),
        Cmd::card(
            format!("Top {limit} Packages"),
            top_packages_content(&packages, limit),
        ),
        Cmd::spacer(),
        Components::kv_list(
            Some("Summary"),
            vec![
                ("Total Disk Usage", &format_size(total)),
                ("Number of Packages", &packages.len().to_string()),
            ],
        ),
    ];

    // Show cache size
    if let Ok(cache_size) = get_cache_size() {
        commands.push(Cmd::spacer());
        commands.push(Cmd::info(format!(
            "Cache: {} (run 'omg clean --cache' to clear)",
            format_size(cache_size)
        )));
    }

    Ok(Cmd::batch(commands))
}

#[cfg(feature = "arch")]
fn show_package_tree(package: &str) -> Result<Cmd<()>> {
    use crate::cli::components::Components;
    use std::collections::HashSet;

    let handle = crate::cli::open_local_alpm()?;

    let localdb = handle.localdb();

    let pkg = localdb
        .pkg(package)
        .map_err(|_| anyhow::anyhow!("Package '{package}' not installed"))?;

    let pkg_size = pkg.isize();

    // Get dependencies and their sizes
    let mut visited = HashSet::new();
    visited.insert(package.to_string());

    let mut dep_sizes: Vec<(String, i64)> = Vec::new();
    let mut total_dep_size: i64 = 0;

    for dep in pkg.depends() {
        let Some(dep_pkg) = localdb.pkgs().find_satisfier(dep.to_string()) else {
            continue;
        };
        if !visited.insert(dep_pkg.name().to_string()) {
            continue;
        }
        let size = dep_pkg.isize();
        dep_sizes.push((dep_pkg.name().to_string(), size));
        total_dep_size += size;
    }

    dep_sizes.sort_by_key(|&(_, size)| std::cmp::Reverse(size));

    let mut commands = vec![Cmd::header("Package Size Tree", package), Cmd::spacer()];

    // Package info
    commands.push(Components::kv_list(
        Some("Package Size"),
        vec![
            (package, format_size(pkg_size)),
            ("Type", "installed package".to_string()),
        ],
    ));

    // Dependencies
    if !dep_sizes.is_empty() {
        let dep_content: Vec<String> = dep_sizes
            .iter()
            .take(10)
            .map(|(name, size)| format!("├─ {} {}", name, format_size(*size)))
            .collect();

        commands.push(Cmd::spacer());
        commands.push(Cmd::card(
            format!("Dependencies ({} total)", dep_sizes.len()),
            dep_content,
        ));

        if dep_sizes.len() > 10 {
            use crate::cli::tea::{StyledTextConfig, TextStyle};
            commands.push(Cmd::styled_text(StyledTextConfig {
                text: format!("... and {} more dependencies", dep_sizes.len() - 10),
                style: TextStyle::Muted,
            }));
        }
    }

    // Total footprint
    let total = pkg_size + total_dep_size;
    commands.push(Cmd::spacer());
    commands.push(Components::kv_list(
        Some("Total Footprint"),
        vec![
            ("Combined Total", &format_size(total)),
            ("Package Size", &format_size(pkg_size)),
            ("Dependencies", &format_size(total_dep_size)),
        ],
    ));

    Ok(Cmd::batch(commands))
}

#[cfg(any(
    feature = "arch",
    feature = "debian",
    feature = "debian-pure",
    feature = "fedora"
))]
fn top_packages_content(packages: &[(String, i64)], limit: usize) -> Vec<String> {
    // An empty package list must render an empty card, not panic on [0].
    let max_size = packages.first().map_or(0, |&(_, size)| size);
    packages
        .iter()
        .take(limit)
        .enumerate()
        .map(|(i, (name, size))| {
            let size_str = format_size(*size);
            let bar = generate_bar(*size, max_size, 20);
            format!("{:>3}. {} {:>10}  {}", i + 1, bar, size_str, name)
        })
        .collect()
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
fn show_top_packages_debian(limit: usize) -> Result<Cmd<()>> {
    use crate::cli::components::Components;
    use crate::package_managers::debian_db;

    let mut packages = debian_db::get_all_packages_with_sizes()?;

    packages.sort_by_key(|(_, size)| std::cmp::Reverse(*size));

    let total = debian_size_total(0, &packages)?;

    Ok(Cmd::batch(vec![
        Cmd::header("Disk Usage Analysis", "by installed size"),
        Cmd::spacer(),
        Cmd::card(
            format!("Top {limit} Packages"),
            top_packages_content(&packages, limit),
        ),
        Cmd::spacer(),
        Components::kv_list(
            Some("Summary"),
            vec![
                ("Total Disk Usage", &format_size(total)),
                ("Number of Packages", &packages.len().to_string()),
            ],
        ),
    ]))
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
fn show_package_tree_debian(package: &str) -> Result<Cmd<()>> {
    use crate::cli::components::Components;
    use crate::package_managers::debian_db;

    let (size, mut dep_sizes) = debian_db::package_size_tree(package)?;
    dep_sizes.sort_by_key(|(_, size)| std::cmp::Reverse(*size));
    let total = debian_size_total(size, &dep_sizes)?;
    let total_deps = total - size;

    let mut commands = vec![
        Cmd::header("Package Size Tree", package),
        Cmd::spacer(),
        Components::kv_list(
            Some("Package Size"),
            vec![
                (package, format_size(size)),
                ("Type", "installed package".to_string()),
            ],
        ),
    ];

    if !dep_sizes.is_empty() {
        let dep_content: Vec<String> = dep_sizes
            .iter()
            .take(10)
            .map(|(name, dep_size)| format!("├─ {} {}", name, format_size(*dep_size)))
            .collect();

        commands.push(Cmd::spacer());
        commands.push(Cmd::card(
            format!("Dependencies ({} total)", dep_sizes.len()),
            dep_content,
        ));
    }

    commands.push(Cmd::spacer());
    commands.push(Components::kv_list(
        Some("Total Footprint"),
        vec![
            ("Combined Total", &format_size(total)),
            ("Package Size", &format_size(size)),
            ("Dependencies", &format_size(total_deps)),
        ],
    ));

    Ok(Cmd::batch(commands))
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
fn debian_size_total(initial: i64, packages: &[(String, i64)]) -> Result<i64> {
    packages.iter().try_fold(initial, |total, (_, size)| {
        total
            .checked_add(*size)
            .ok_or_else(|| anyhow::anyhow!("Installed package size total overflow"))
    })
}

#[cfg(any(
    feature = "arch",
    feature = "debian",
    feature = "debian-pure",
    feature = "fedora"
))]
fn format_size(bytes: i64) -> String {
    const KB: i64 = 1024;
    const MB: i64 = KB * 1024;
    const GB: i64 = MB * 1024;

    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.0} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(any(
    feature = "arch",
    feature = "debian",
    feature = "debian-pure",
    feature = "fedora"
))]
fn generate_bar(value: i64, max: i64, width: usize) -> String {
    let ratio = if max > 0 {
        (value as f64 / max as f64).min(1.0)
    } else {
        0.0
    };
    let filled = (ratio * width as f64) as usize;
    let empty = width - filled;
    format!("{}{}", "█".repeat(filled), "░".repeat(empty))
}

#[cfg(feature = "arch")]
fn get_cache_size() -> Result<i64> {
    use std::fs;

    let mut total: i64 = 0;
    for cache_dir in crate::core::paths::pacman_cache_dirs_result()? {
        if !cache_dir.exists() {
            continue;
        }
        for entry in fs::read_dir(&cache_dir)? {
            if let Ok(entry) = entry
                && let Ok(metadata) = entry.metadata()
            {
                // Use saturating_add to prevent overflow on extremely large caches
                total = total.saturating_add(metadata.len().try_into().unwrap_or(i64::MAX));
            }
        }
    }

    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure"))]
    #[test]
    fn tree_limits_rows_without_changing_unique_package_totals() -> Result<()> {
        use crate::cli::tea::View;
        let deps = [
            ("small".to_string(), 2048),
            ("big".to_string(), 4096),
            ("big".to_string(), 4096),
            ("app".to_string(), 12_288),
        ];
        for (limit, expected) in [
            (0, &[][..]),
            (1, &["├─ big 4 KB"][..]),
            (20, &["├─ big 4 KB", "├─ small 2 KB"][..]),
        ] {
            let Cmd::Batch(commands) = package_tree_report("app", 12_288, &deps, limit)? else {
                panic!("expected a size report");
            };
            let card = |label: &str| {
                commands.iter().find_map(|cmd| match cmd {
                    Cmd::View(View::Card(title, rows)) if title == label => Some(rows.as_slice()),
                    _ => None,
                })
            };
            assert_eq!(card("Dependencies (2 total)").unwrap(), expected);
            assert_eq!(
                card("Total Footprint").unwrap(),
                [
                    "Combined Total: 18 KB",
                    "Package Size: 12 KB",
                    "Dependencies: 6 KB",
                ]
            );
        }
        assert!(package_tree_report("app", i64::MAX, &deps, 0).is_err());
        Ok(())
    }

    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    #[test]
    fn debian_size_total_checks_the_root_and_dependencies() -> Result<()> {
        let large = i64::MAX - 1023;
        let dep = ("lib".to_owned(), 1024);
        assert_eq!(debian_size_total(2048, std::slice::from_ref(&dep))?, 3072);
        assert!(debian_size_total(large, std::slice::from_ref(&dep)).is_err());
        assert!(debian_size_total(0, &[("root".to_owned(), large), dep]).is_err());
        Ok(())
    }

    #[cfg(not(any(
        feature = "arch",
        feature = "debian",
        feature = "debian-pure",
        feature = "fedora"
    )))]
    #[test]
    fn size_without_backend_is_an_error() {
        const NAME: &str = "cli::size::tests::size_without_backend_is_an_error";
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
                    .block_on(size_without_backend_fixture());
            },
        );
    }

    #[cfg(not(any(
        feature = "arch",
        feature = "debian",
        feature = "debian-pure",
        feature = "fedora"
    )))]
    async fn size_without_backend_fixture() {
        let error = run(None, 20).await.expect_err("size requires a backend");
        use crate::core::env::distro::Distro;
        let expected = match crate::core::env::distro::detect_distro() {
            Distro::MacOS => "Package size analysis is not implemented for Homebrew",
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

    #[cfg(any(
        feature = "arch",
        feature = "debian",
        feature = "debian-pure",
        feature = "fedora"
    ))]
    #[test]
    fn empty_package_list_renders_empty_content_instead_of_panicking() {
        let content = top_packages_content(&[], 20);
        assert!(
            content.is_empty(),
            "no packages must not index out of bounds"
        );
    }

    #[cfg(any(
        feature = "arch",
        feature = "debian",
        feature = "debian-pure",
        feature = "fedora"
    ))]
    #[test]
    fn top_packages_content_ranks_and_truncates() {
        let packages = vec![
            ("a".to_string(), 3_000_000_000_i64),
            ("b".to_string(), 2_000),
        ];
        let content = top_packages_content(&packages, 1);
        assert_eq!(content.len(), 1, "limit must truncate the listing");
        assert!(
            content[0].contains('a'),
            "largest package first, got {content:?}"
        );
    }
}
