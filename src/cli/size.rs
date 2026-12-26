//! `omg size` - Show disk usage by packages

use anyhow::Result;

#[cfg(any(
    feature = "arch",
    feature = "debian",
    feature = "debian-pure",
    feature = "fedora"
))]
use crate::cli::tea::Cmd;

pub(crate) fn resolve_analysis_backend(
    operation: &str,
) -> Result<crate::package_managers::Backend> {
    validate_analysis_backend(crate::package_managers::resolve_backend()?, operation)
}

fn validate_analysis_backend(
    backend: crate::package_managers::Backend,
    operation: &str,
) -> Result<crate::package_managers::Backend> {
    anyhow::ensure!(
        backend != crate::package_managers::Backend::MacOS,
        "{operation} is not implemented for Homebrew"
    );
    anyhow::ensure!(
        backend != crate::package_managers::Backend::Mock,
        "{operation} is not implemented for the mock backend"
    );
    Ok(backend)
}

/// Show disk usage analysis
pub async fn run(tree: Option<&str>, limit: usize) -> Result<()> {
    let backend = resolve_analysis_backend("Package size analysis")?;
    run_for_backend(backend, tree, limit).await
}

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
async fn run_for_backend(
    backend: crate::package_managers::Backend,
    tree: Option<&str>,
    limit: usize,
) -> Result<()> {
    #[cfg(feature = "fedora")]
    if backend == crate::package_managers::Backend::Fedora {
        crate::cli::tea::run_report(show_sizes_fedora(tree, limit).await?)?;
        return Ok(());
    }
    if let Some(package) = tree {
        crate::core::security::validate_package_name(package)?;
    }

    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    if backend == crate::package_managers::Backend::Debian {
        let cmd = if let Some(package) = tree {
            show_package_tree_debian(package, limit)?
        } else {
            show_top_packages_debian(limit)?
        };
        crate::cli::tea::run_report(cmd)?;
        return Ok(());
    }

    #[cfg(feature = "arch")]
    if backend == crate::package_managers::Backend::Arch {
        let cmd = if let Some(package) = tree {
            show_package_tree(package, limit)?
        } else {
            show_top_packages(limit)?
        };
        crate::cli::tea::run_report(cmd)?;
        return Ok(());
    }

    let _ = (backend, tree, limit);
    anyhow::bail!("Size analysis requires a supported package backend");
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
        let description = format!(
            "Package: {} ({})",
            crate::cli::style::sanitize_terminal_text(&root.0),
            format_size(root.1)
        );
        providers.push(root);
        (providers, Some(description))
    } else {
        (
            DnfPackageManager::installed_package_sizes(InstalledSizeQuery::All).await?,
            None,
        )
    };
    packages.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    let total = installed_total(&packages)?;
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
    let handle = crate::cli::open_local_alpm()?;

    let localdb = handle.localdb();
    let packages: Vec<(String, i64)> = localdb
        .pkgs()
        .into_iter()
        .map(|p: &alpm::Package| (p.name().to_string(), p.isize()))
        .collect();

    let mut commands = top_package_commands(packages, limit)?;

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
fn show_package_tree(package: &str, limit: usize) -> Result<Cmd<()>> {
    use std::collections::HashSet;

    let handle = crate::cli::open_local_alpm()?;

    let localdb = handle.localdb();

    let pkg = localdb
        .pkg(package)
        .map_err(|_| anyhow::anyhow!("Package '{package}' not installed"))?;

    let pkg_size = pkg.isize();

    let mut visited = HashSet::from([pkg.name().to_owned()]);
    let mut dep_sizes = Vec::new();
    for dep in pkg.depends() {
        let Some(dep_pkg) = localdb.pkgs().find_satisfier(dep.to_string()) else {
            continue;
        };
        if visited.insert(dep_pkg.name().to_owned()) {
            dep_sizes.push((dep_pkg.name().to_owned(), dep_pkg.isize()));
        }
    }
    package_tree(package, pkg_size, dep_sizes, limit)
}

#[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure"))]
fn package_tree(
    package: &str,
    pkg_size: i64,
    mut dep_sizes: Vec<(String, i64)>,
    limit: usize,
) -> Result<Cmd<()>> {
    use crate::cli::components::Components;

    let total_dep_size = installed_total(&dep_sizes)?;
    let total = pkg_size
        .checked_add(total_dep_size)
        .ok_or_else(|| anyhow::anyhow!("Installed package size total overflow"))?;
    dep_sizes.sort_by_key(|&(_, size)| std::cmp::Reverse(size));

    let safe_package = crate::cli::style::sanitize_terminal_text(package);
    let mut commands = vec![
        Cmd::header("Package Size Tree", safe_package.as_str()),
        Cmd::spacer(),
    ];

    commands.push(Components::kv_list(
        Some("Package Size"),
        vec![
            (safe_package.as_str(), format_size(pkg_size)),
            ("Type", "installed package".to_string()),
        ],
    ));

    if !dep_sizes.is_empty() {
        let dep_content: Vec<String> = dep_sizes
            .iter()
            .take(limit)
            .map(|(name, size)| {
                format!(
                    "├─ {} {}",
                    crate::cli::style::sanitize_terminal_text(name),
                    format_size(*size)
                )
            })
            .collect();

        commands.push(Cmd::spacer());
        commands.push(Cmd::card(
            format!("Dependencies ({} total)", dep_sizes.len()),
            dep_content,
        ));

        if dep_sizes.len() > limit {
            use crate::cli::tea::{StyledTextConfig, TextStyle};
            commands.push(Cmd::styled_text(StyledTextConfig {
                text: format!("... and {} more dependencies", dep_sizes.len() - limit),
                style: TextStyle::Muted,
            }));
        }
    }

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
            format!(
                "{:>3}. {} {:>10}  {}",
                i + 1,
                bar,
                size_str,
                crate::cli::style::sanitize_terminal_text(name)
            )
        })
        .collect()
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
fn show_top_packages_debian(limit: usize) -> Result<Cmd<()>> {
    let packages = crate::package_managers::debian_db::get_all_packages_with_sizes()?;
    Ok(Cmd::batch(top_package_commands(packages, limit)?))
}

#[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure"))]
fn top_package_commands(mut packages: Vec<(String, i64)>, limit: usize) -> Result<Vec<Cmd<()>>> {
    use crate::cli::components::Components;

    packages.sort_by_key(|&(_, size)| std::cmp::Reverse(size));

    let total = installed_total(&packages)?;

    Ok(vec![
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
    ])
}

#[cfg(any(feature = "debian", feature = "debian-pure"))]
fn show_package_tree_debian(package: &str, limit: usize) -> Result<Cmd<()>> {
    use crate::package_managers::debian_db;

    let (size, dep_sizes) = debian_db::get_package_size_tree(package)?
        .ok_or_else(|| anyhow::anyhow!("Package '{package}' is not installed"))?;
    package_tree(package, size, dep_sizes, limit)
}

#[cfg(any(
    feature = "arch",
    feature = "debian",
    feature = "debian-pure",
    feature = "fedora"
))]
fn installed_total(packages: &[(String, i64)]) -> Result<i64> {
    packages.iter().try_fold(0_i64, |total, (_, size)| {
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
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;

    let abs = bytes.unsigned_abs();
    let sign = if bytes < 0 { "-" } else { "" };
    if abs >= GB {
        format!("{sign}{:.1} GB", abs as f64 / GB as f64)
    } else if abs >= MB {
        format!("{sign}{:.1} MB", abs as f64 / MB as f64)
    } else if abs >= KB {
        format!("{sign}{:.0} KB", abs as f64 / KB as f64)
    } else {
        format!("{sign}{abs} B")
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

#[cfg(all(
    test,
    not(any(
        feature = "arch",
        feature = "debian",
        feature = "debian-pure",
        feature = "fedora"
    ))
))]
pub(crate) fn assert_without_backend_error(error: &anyhow::Error, macos_message: &str) {
    use crate::core::env::distro::Distro;
    let expected = match crate::core::env::distro::detect_distro() {
        Distro::MacOS => macos_message,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_analysis_backend_rejects_macos_and_mock_and_accepts_linux_backends() {
        use crate::package_managers::Backend;

        let mac_err = validate_analysis_backend(Backend::MacOS, "Package size analysis")
            .expect_err("macOS must be rejected");
        assert_eq!(
            mac_err.to_string(),
            "Package size analysis is not implemented for Homebrew"
        );
        let mock_err = validate_analysis_backend(Backend::Mock, "Package size analysis")
            .expect_err("mock must be rejected");
        assert_eq!(
            mock_err.to_string(),
            "Package size analysis is not implemented for the mock backend"
        );
        assert_eq!(
            validate_analysis_backend(Backend::Debian, "Package size analysis").expect("debian"),
            Backend::Debian
        );
        assert_eq!(
            validate_analysis_backend(Backend::Arch, "Package size analysis").expect("arch"),
            Backend::Arch
        );
        assert_eq!(
            validate_analysis_backend(Backend::Fedora, "Package size analysis").expect("fedora"),
            Backend::Fedora
        );
    }

    #[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure"))]
    #[test]
    fn tree_limit_shows_largest_dependency_only() -> Result<()> {
        use crate::cli::tea::View;

        let deps = vec![("small".into(), 1), ("large".into(), 2)];
        let commands: Vec<Cmd<()>> = [package_tree("root", 3, deps, 1)?, Cmd::spacer()]
            .into_iter()
            .flat_map(|cmd| match cmd {
                Cmd::Batch(inner) => inner,
                _ => Vec::new(),
            })
            .collect();
        let dependencies = commands.iter().find_map(|command| match command {
            Cmd::View(View::Card(title, rows)) if title == "Dependencies (2 total)" => Some(rows),
            _ => None,
        });
        assert_eq!(dependencies.expect("dependency card"), &["├─ large 2 B"]);
        Ok(())
    }

    #[cfg(any(feature = "arch", feature = "debian", feature = "debian-pure"))]
    #[test]
    fn tree_rejects_combined_footprint_overflow() {
        assert!(package_tree("root", i64::MAX, vec![("dep".into(), 1)], 1).is_err());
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
        assert_without_backend_error(
            &error,
            "Package size analysis is not implemented for Homebrew",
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

    #[cfg(any(
        feature = "arch",
        feature = "debian",
        feature = "debian-pure",
        feature = "fedora"
    ))]
    #[test]
    fn format_size_formats_units_and_handles_negatives() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(2048), "2 KB");
        assert_eq!(format_size(-2048), "-2 KB");
        assert_eq!(format_size(1_572_864), "1.5 MB");
        assert!(format_size(i64::MIN).starts_with('-'));
    }

    #[tokio::test]
    async fn run_for_backend_rejects_uncompiled_backend() {
        let error = run_for_backend(crate::package_managers::Backend::Mock, None, 20)
            .await
            .expect_err("mock backend must fail in run_for_backend");
        assert_eq!(
            error.to_string(),
            "Size analysis requires a supported package backend"
        );
    }
}
