use anyhow::{Context, Result};

use crate::cli::{modern_ui, style};
use crate::package_managers::{VersionDisplay, get_package_manager};

use super::enforce_install_policy;

/// Parse `Inst <name> [<old>] (<version> ... [<arch>])` lines from
/// `apt-get -s install` into exact `SecurityPackage` coordinates covering
/// both requested packages and their resolved transitive APT dependencies.
pub(crate) fn parse_apt_simulation_inventory(
    stdout: &str,
) -> Vec<crate::package_managers::types::SecurityPackage> {
    let mut inventory = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for line in stdout.lines() {
        let Some(rest) = line.strip_prefix("Inst ") else {
            continue;
        };
        let rest = rest.trim();
        let Some(raw_name) = rest.split_whitespace().next() else {
            continue;
        };
        let name = raw_name.split_once(':').map_or(raw_name, |(base, _)| base);
        let Some((_, after_open)) = rest.split_once('(') else {
            continue;
        };
        let Some(raw_version) = after_open.split_whitespace().next() else {
            continue;
        };
        let version = raw_version.trim_end_matches(')');
        if name.is_empty() || version.is_empty() {
            continue;
        }
        let architecture = after_open
            .rsplit_once('[')
            .and_then(|(_, tail)| tail.split_once(']'))
            .map(|(arch, _)| arch.trim().to_string())
            .filter(|arch| !arch.is_empty());
        if !seen.insert((name.to_string(), version.to_string(), architecture.clone())) {
            continue;
        }
        inventory.push(crate::package_managers::types::SecurityPackage {
            name: name.to_string(),
            version: version.to_string(),
            description: String::new(),
            origin: crate::package_managers::types::SecurityOrigin::DistributionPackage,
            architecture,
            advisory_source: None,
            licenses: Vec::new(),
        });
    }
    inventory
}

fn resolve_apt_review_inventory(
    sim_stdout: Option<&str>,
    fallback_inventory: Vec<crate::package_managers::types::SecurityPackage>,
) -> (
    Vec<crate::package_managers::types::SecurityPackage>,
    Vec<String>,
) {
    match sim_stdout {
        Some(stdout) => {
            let parsed = parse_apt_simulation_inventory(stdout);
            if parsed.is_empty() {
                (fallback_inventory, Vec::new())
            } else {
                (parsed, Vec::new())
            }
        }
        None => (
            fallback_inventory,
            vec![
                "APT dependency simulation unavailable; transitive dependencies unreviewed"
                    .to_string(),
            ],
        ),
    }
}

async fn review_apt_inventory(
    policy: &crate::core::security::SecurityPolicy,
    vulnerability_scanner: &crate::core::security::vulnerability::VulnerabilityScanner,
    install_targets: &[String],
    inventory: &[crate::package_managers::types::SecurityPackage],
    gaps: &[String],
) -> Result<()> {
    if policy.advisory_requirement
        == crate::core::security::policy::AdvisoryRequirement::FreshSnapshot
    {
        return Err(crate::core::security::PolicyError::PreparedAdmissionRequired.into());
    }
    let context = serde_json::to_string(&("apt-install", install_targets))?;
    let _review = crate::core::security::package_review::review_async(
        inventory,
        &context,
        gaps,
        vulnerability_scanner,
    )
    .await?;
    Ok(())
}
pub async fn install(packages: &[String]) -> Result<()> {
    crate::core::security::validate_debian_package_names_or_files(packages)?;
    let pm = get_package_manager()?;
    let policy =
        crate::core::security::SecurityPolicy::load_default().map_err(anyhow::Error::from)?;
    let vulnerability_scanner = crate::core::security::vulnerability::VulnerabilityScanner::new();
    let mut install_targets = Vec::with_capacity(packages.len());
    let mut fallback_inventory = Vec::with_capacity(packages.len());
    for package in packages {
        if crate::core::security::is_local_debian_package_file(package) {
            policy.check_package(
                package,
                false,
                None,
                crate::core::security::SecurityGrade::Community,
            )?;
            install_targets.push(package.clone());
            continue;
        }
        let (name, requested_version) = package
            .split_once('=')
            .map_or((package.as_str(), None), |(name, version)| {
                (name, Some(version))
            });
        #[cfg(feature = "debian")]
        let selected = if crate::core::paths::test_mode() {
            let info = pm
                .info(name)
                .await?
                .with_context(|| format!("Package not found: {name}"))?;
            (info.name, info.version)
        } else {
            let name = name.to_string();
            let requested = requested_version.map(str::to_string);
            let info = tokio::task::spawn_blocking(move || {
                crate::package_managers::apt::get_sync_pkg_info_for_version(
                    &name,
                    requested.as_deref(),
                )
            })
            .await
            .context("APT version lookup task failed")??
            .with_context(|| format!("No installable APT candidate for: {package}"))?;
            (info.name, info.version)
        };
        #[cfg(not(feature = "debian"))]
        let selected = {
            let info = pm
                .info(name)
                .await?
                .with_context(|| format!("Package not found: {name}"))?;
            (info.name, info.version)
        };
        let (selected_name, selected_version) = selected;
        if crate::core::paths::test_mode() {
            enforce_install_policy(
                &policy,
                &vulnerability_scanner,
                &selected_name,
                &selected_version,
                crate::package_managers::types::SecurityOrigin::DistributionPackage,
                None,
            )
            .await?;
        } else {
            fallback_inventory.push(crate::package_managers::types::SecurityPackage {
                name: selected_name.clone(),
                version: selected_version.version_string(),
                description: String::new(),
                origin: crate::package_managers::types::SecurityOrigin::DistributionPackage,
                architecture: None,
                advisory_source: None,
                licenses: Vec::new(),
            });
        }
        let pinned_name = if name.contains(':') {
            name
        } else {
            selected_name.as_str()
        };
        install_targets.push(
            if crate::core::paths::test_mode() || requested_version.is_some() {
                package.clone()
            } else {
                format!("{pinned_name}={selected_version}")
            },
        );
    }

    if !crate::core::paths::test_mode() && !fallback_inventory.is_empty() {
        let sim_targets = install_targets.clone();
        let sim_stdout = tokio::task::spawn_blocking(move || {
            crate::core::privilege::system_command("apt-get").and_then(|mut cmd| {
                cmd.args(["-s", "install", "--"])
                    .args(&sim_targets)
                    .output()
                    .context("Failed to simulate APT install")
            })
        })
        .await
        .context("APT simulation task failed")?
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned());
        let (inventory, gaps) =
            resolve_apt_review_inventory(sim_stdout.as_deref(), fallback_inventory);
        review_apt_inventory(
            &policy,
            &vulnerability_scanner,
            &install_targets,
            &inventory,
            &gaps,
        )
        .await?;
    }

    modern_ui::print_phase_header(
        "📦",
        "Install",
        &format!(
            "{} {}",
            packages.len(),
            if packages.len() == 1 {
                "package"
            } else {
                "packages"
            }
        ),
    );

    pm.install(&install_targets).await?;

    let labels = packages
        .iter()
        .map(|package| crate::core::security::artifact::display_target(package).to_owned())
        .collect::<Vec<_>>();
    modern_ui::print_success_with_packages(
        &format!(
            "Installed {} {}",
            packages.len(),
            if packages.len() == 1 {
                "package"
            } else {
                "packages"
            }
        ),
        &labels,
    );
    crate::core::usage::track_install_result(&labels, true);
    Ok(())
}

pub async fn install_dry_run(packages: &[String]) -> Result<()> {
    crate::core::security::validate_debian_package_names_or_files(packages)?;
    if crate::core::paths::test_mode() {
        return install_dry_run_fixture(packages);
    }

    // Preview the same APT transaction that the live backend requests. The
    // index resolver cannot reproduce preferences, backports, or custom pins.
    let sim_packages = packages.to_vec();
    let output = tokio::task::spawn_blocking(move || {
        crate::core::privilege::system_command("apt-get").and_then(|mut cmd| {
            cmd.args(["-s", "install", "--"])
                .args(&sim_packages)
                .output()
                .context("Failed to simulate APT install")
        })
    })
    .await
    .context("APT dry-run simulation task failed")??;
    if !output.status.success() {
        anyhow::bail!(
            "APT install simulation failed: {}",
            style::sanitize_terminal_text(&String::from_utf8_lossy(&output.stderr))
        );
    }

    modern_ui::print_phase_header("📋", "Install Preview", "dry run");
    print!("{}", String::from_utf8_lossy(&output.stdout));
    println!(
        "  {} {} No changes will be made (dry run)",
        style::info("ℹ"),
        style::dim("•")
    );
    Ok(())
}

fn install_dry_run_fixture(packages: &[String]) -> Result<()> {
    use comfy_table::{Table, modifiers::UTF8_ROUND_CORNERS, presets::UTF8_FULL};

    use crate::package_managers::debian_db;
    use crate::package_managers::debian_db::resolver::DependencyResolver;

    modern_ui::print_phase_header("📋", "Install Preview", "dry run");

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .apply_modifier(UTF8_ROUND_CORNERS)
        .set_header(vec!["Package", "Version", "Size", "Status"]);

    let mut resolver = DependencyResolver::new()?;
    for pkg in packages {
        resolver.add_package(pkg)?;
    }
    let resolution = resolver.resolve()?;

    let upgrade_set: std::collections::HashSet<&str> = resolution
        .to_upgrade
        .iter()
        .map(|(name, _, _)| name.as_str())
        .collect();

    for pkg_name in packages {
        match debian_db::get_info_fast(pkg_name)? {
            Some(info) => {
                let status = if upgrade_set.contains(pkg_name.as_str()) {
                    format!("{} Upgrade", style::caution("↺"))
                } else if debian_db::is_installed_fast(pkg_name)? {
                    format!("{} Installed", style::informative("•"))
                } else {
                    format!("{} Install", style::positive("✓"))
                };

                table.add_row(vec![
                    style::emphasis(&info.name),
                    style::accent(&info.version.to_string()),
                    "--".to_string(),
                    status,
                ]);
            }
            None => {
                table.add_row(vec![
                    style::emphasis(pkg_name),
                    String::new(),
                    String::new(),
                    format!("{} Not found", style::negative("!")),
                ]);
            }
        }
    }

    println!("{table}");
    println!();
    println!(
        "  {} Total download size: {}",
        style::accent("→"),
        style::emphasis(&format!(
            "{:.2} MB",
            resolution.download_size as f64 / 1024.0 / 1024.0
        ))
    );
    if !resolution.to_install.is_empty() || !resolution.to_upgrade.is_empty() {
        println!(
            "  {} Plan: {} install, {} upgrade",
            style::accent("→"),
            resolution.to_install.len(),
            resolution.to_upgrade.len()
        );
    }
    println!();
    println!(
        "  {} {} No changes will be made (dry run)",
        style::info("ℹ"),
        style::dim("•")
    );
    println!();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        parse_apt_simulation_inventory, resolve_apt_review_inventory, review_apt_inventory,
    };
    use crate::core::security::policy::{AdvisoryRequirement, SecurityPolicy};
    use crate::core::security::vulnerability::VulnerabilityScanner;
    use crate::package_managers::types::{SecurityOrigin, SecurityPackage};

    #[test]
    fn parse_apt_simulation_inventory_extracts_installs_upgrades_and_transitive_deps() {
        let output = "\
Reading package lists...
Building dependency tree...
Inst 
Inst no-paren-pkg
Inst empty-ver ()
Inst libonig5 (6.9.9-1build1 Ubuntu:24.04/noble [amd64])
Inst libjq1:amd64 (1.7.1-3ubuntu0.24.04.3 Ubuntu:24.04/noble-security [amd64])
Inst curl [7.81.0-1ubuntu1.13] (7.81.0-1ubuntu1.14 Ubuntu:22.04/jammy-security [amd64])
Inst curl [7.81.0-1ubuntu1.13] (7.81.0-1ubuntu1.14 Ubuntu:22.04/jammy-security [amd64])
Conf libonig5 (6.9.9-1build1 Ubuntu:24.04/noble [amd64])
";
        let inventory = parse_apt_simulation_inventory(output);
        assert_eq!(inventory.len(), 3);
        assert_eq!(inventory[0].name, "libonig5");
        assert_eq!(inventory[0].version, "6.9.9-1build1");
        assert_eq!(inventory[0].architecture.as_deref(), Some("amd64"));
        assert_eq!(inventory[0].origin, SecurityOrigin::DistributionPackage);

        assert_eq!(inventory[1].name, "libjq1");
        assert_eq!(inventory[1].version, "1.7.1-3ubuntu0.24.04.3");

        assert_eq!(inventory[2].name, "curl");
        assert_eq!(inventory[2].version, "7.81.0-1ubuntu1.14");
    }

    #[test]
    fn resolve_apt_review_inventory_handles_parsed_empty_and_unavailable_simulation() {
        let fallback = vec![SecurityPackage {
            name: "jq".to_string(),
            version: "1.7.1-3".to_string(),
            description: String::new(),
            origin: SecurityOrigin::DistributionPackage,
            architecture: None,
            advisory_source: None,
            licenses: Vec::new(),
        }];

        let (parsed_inv, parsed_gaps) = resolve_apt_review_inventory(
            Some("Inst libonig5 (6.9.9-1build1 Ubuntu:24.04/noble [amd64])\n"),
            fallback.clone(),
        );
        assert_eq!(parsed_inv.len(), 1);
        assert_eq!(parsed_inv[0].name, "libonig5");
        assert!(parsed_gaps.is_empty());

        let (empty_inv, empty_gaps) = resolve_apt_review_inventory(Some(""), fallback.clone());
        assert_eq!(empty_inv.len(), 1);
        assert_eq!(empty_inv[0].name, "jq");
        assert!(empty_gaps.is_empty());

        let (unavail_inv, unavail_gaps) = resolve_apt_review_inventory(None, fallback);
        assert_eq!(unavail_inv.len(), 1);
        assert_eq!(unavail_inv[0].name, "jq");
        assert_eq!(unavail_gaps.len(), 1);
    }

    #[tokio::test]
    async fn review_apt_inventory_enforces_fresh_snapshot_and_runs_review() -> anyhow::Result<()> {
        let strict_policy = SecurityPolicy {
            advisory_requirement: AdvisoryRequirement::FreshSnapshot,
            ..Default::default()
        };
        let scanner = VulnerabilityScanner::new();
        let err = review_apt_inventory(
            &strict_policy,
            &scanner,
            &["jq=1.7.1".to_string()],
            &[],
            &[],
        )
        .await
        .expect_err("FreshSnapshot must fail closed without prepared admission");
        assert!(
            err.downcast_ref::<crate::core::security::PolicyError>()
                .is_some(),
            "{err:#}"
        );

        let open_policy = SecurityPolicy {
            advisory_requirement: AdvisoryRequirement::Optional,
            ..Default::default()
        };
        let empty_err =
            review_apt_inventory(&open_policy, &scanner, &["jq=1.7.1".to_string()], &[], &[])
                .await
                .expect_err("package_review must reject an empty proposed inventory");
        assert!(
            empty_err
                .to_string()
                .contains("nonempty proposed inventory"),
            "{empty_err:#}"
        );
        Ok(())
    }
}
