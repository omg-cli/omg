use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::cli::{modern_ui, style};
use crate::package_managers::apt::preflight::{
    apt_package_identity, apt_subject, pin_mixed_requests, prepare_install_review,
};
use crate::package_managers::get_package_manager;
use crate::package_managers::types::{SecurityOrigin, SecurityPackage};

use super::enforce_install_policy;

/// Parse `Inst <name> [<old>] (<version> ... [<arch>])` lines from
/// `apt-get -s install` into exact `SecurityPackage` coordinates covering
/// both requested packages and their resolved transitive APT dependencies.
pub(crate) fn parse_apt_simulation_inventory(stdout: &str) -> Vec<SecurityPackage> {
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
        let (name, qualifier) = apt_package_identity(raw_name);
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
        // APT can append a bracketed list of broken packages after the
        // closing parenthesis. Only the version details contain the arch.
        let architecture = after_open
            .split_once(')')
            .map_or(after_open, |(details, _)| details)
            .rsplit_once('[')
            .and_then(|(_, tail)| tail.split_once(']'))
            .map(|(arch, _)| arch.trim())
            .filter(|arch| !arch.is_empty())
            .or(qualifier);
        if !seen.insert((name, version, architecture)) {
            continue;
        }
        inventory.push(apt_subject(name, version, architecture));
    }
    inventory
}

fn resolve_apt_review_inventory(
    sim_stdout: Option<&str>,
    fallback_inventory: Vec<SecurityPackage>,
) -> (Vec<SecurityPackage>, Vec<String>) {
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
    inventory: &[SecurityPackage],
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

#[derive(Debug, PartialEq, Eq)]
enum InstallRoute {
    Native,
    LocalOrMock,
    SystemChild,
}

fn install_route(
    packages: &[String],
    test_mode: bool,
    has_override: bool,
    root: bool,
) -> Result<InstallRoute> {
    if test_mode {
        return Ok(InstallRoute::LocalOrMock);
    }
    if has_override {
        // libapt reads process-wide configuration. Never resolve against
        // caller overrides then elevate the pins into a different database.
        anyhow::ensure!(
            !root,
            "Live APT installs require system configuration. Unset APT_CONFIG, DPKG_ROOT and DPKG_ADMINDIR before running as root."
        );
        return Ok(InstallRoute::SystemChild);
    }
    if packages
        .iter()
        .any(|pkg| crate::core::security::is_local_debian_package_file(pkg))
    {
        return Ok(InstallRoute::LocalOrMock);
    }
    Ok(InstallRoute::Native)
}

async fn prepare_special_install(
    packages: &[String],
    pm: &dyn crate::package_managers::PackageManager,
    policy: &crate::core::security::SecurityPolicy,
    vulnerability_scanner: &crate::core::security::vulnerability::VulnerabilityScanner,
    test_mode: bool,
) -> Result<Vec<String>> {
    for package in packages {
        if crate::core::security::is_local_debian_package_file(package) {
            policy.check_package(
                package,
                false,
                None,
                crate::core::security::SecurityGrade::Community,
            )?;
        } else if test_mode {
            let name = package
                .split_once('=')
                .map_or(package.as_str(), |(name, _)| name);
            let info = pm
                .info(name)
                .await?
                .with_context(|| format!("Package not found: {name}"))?;
            enforce_install_policy(
                policy,
                vulnerability_scanner,
                &info.name,
                &info.version,
                SecurityOrigin::DistributionPackage,
                None,
            )
            .await?;
        }
    }
    if test_mode {
        return Ok(packages.to_vec());
    }

    let requests = packages.to_vec();
    let (install_targets, fallback_inventory) =
        tokio::task::spawn_blocking(move || pin_mixed_requests(&requests))
            .await
            .context("APT version lookup task failed")??;
    if !fallback_inventory.is_empty() {
        // An incomplete simulation must produce an explicit coverage gap,
        // never a partial list of apparently reviewed dependencies.
        let sim_stdout = simulate_install(&install_targets).await.ok();
        let (inventory, gaps) =
            resolve_apt_review_inventory(sim_stdout.as_deref(), fallback_inventory);
        review_apt_inventory(
            policy,
            vulnerability_scanner,
            &install_targets,
            &inventory,
            &gaps,
        )
        .await?;
    }

    Ok(install_targets)
}

pub async fn install(packages: &[String]) -> Result<()> {
    crate::core::security::validate_debian_package_names_or_files(packages)?;
    let pm = get_package_manager()?;
    let policy =
        crate::core::security::SecurityPolicy::load_default().map_err(anyhow::Error::from)?;
    let vulnerability_scanner = crate::core::security::vulnerability::VulnerabilityScanner::new();
    let test_mode = crate::core::paths::test_mode();
    let has_override = ["APT_CONFIG", "DPKG_ROOT", "DPKG_ADMINDIR"]
        .iter()
        .any(|name| std::env::var_os(name).is_some());
    let install_targets =
        match install_route(packages, test_mode, has_override, crate::core::is_root())? {
            // The outer command already checked archive consent and confirmed
            // the operation. The scrubbed child performs the entire review.
            InstallRoute::SystemChild => return pm.install(packages).await,
            InstallRoute::Native => {
                let requests = packages.to_vec();
                let review = tokio::task::spawn_blocking(move || prepare_install_review(&requests))
                    .await
                    .context("APT install review task failed")??;
                review_apt_inventory(
                    &policy,
                    &vulnerability_scanner,
                    &review.targets,
                    &review.inventory,
                    &review.gaps,
                )
                .await?;
                review.targets
            }
            InstallRoute::LocalOrMock => {
                prepare_special_install(
                    packages,
                    pm.as_ref(),
                    &policy,
                    &vulnerability_scanner,
                    test_mode,
                )
                .await?
            }
        };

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

async fn simulate_install(packages: &[String]) -> Result<String> {
    // Preview the same APT transaction that the live backend requests. The
    // index resolver cannot reproduce preferences, backports, or custom pins.
    let command = tokio::task::spawn_blocking(|| crate::core::privilege::system_command("apt-get"))
        .await
        .context("APT executable lookup task failed")??;
    let mut command = tokio::process::Command::from(command);
    command
        .args(["-s", "install", "--"])
        .args(packages)
        .env("LC_ALL", "C");
    run_apt_simulation(command, Duration::from_mins(1)).await
}

async fn read_simulation_stream(
    stream: impl tokio::io::AsyncRead + Unpin,
    limit: u64,
) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    stream.take(limit + 1).read_to_end(&mut bytes).await?;
    if bytes.len() as u64 > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "APT simulation output exceeded its size limit",
        ));
    }
    Ok(bytes)
}

async fn run_apt_simulation(
    mut command: tokio::process::Command,
    deadline: Duration,
) -> Result<String> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("Failed to simulate APT install")?;
    let stdout = child
        .stdout
        .take()
        .context("Missing APT simulation stdout")?;
    let stderr = child
        .stderr
        .take()
        .context("Missing APT simulation stderr")?;
    // Drain both pipes concurrently. Reap on failure and retain kill-on-drop
    // for cancellation of the entire preview task.
    let result = tokio::time::timeout(deadline, async {
        tokio::try_join!(
            child.wait(),
            read_simulation_stream(stdout, 4 * 1024 * 1024),
            read_simulation_stream(stderr, 256 * 1024),
        )
    })
    .await
    .context("APT install simulation timed out");
    if !matches!(result, Ok(Ok(_))) && child.id().is_some() {
        tokio::time::timeout(Duration::from_secs(2), child.kill())
            .await
            .context("Timed out stopping APT install simulation")?
            .context("Failed to stop APT install simulation")?;
    }
    let (status, stdout, stderr) = result??;
    if !status.success() {
        anyhow::bail!(
            "APT install simulation failed: {}",
            style::sanitize_terminal_text(&String::from_utf8_lossy(&stderr))
        );
    }
    String::from_utf8(stdout).context("APT simulation output is not UTF-8")
}

pub async fn install_dry_run(packages: &[String]) -> Result<()> {
    crate::core::security::validate_debian_package_names_or_files(packages)?;
    if crate::core::paths::test_mode() {
        let packages = packages.to_vec();
        return tokio::task::spawn_blocking(move || install_dry_run_fixture(&packages))
            .await
            .context("APT fixture preview task failed")?;
    }

    let output = simulate_install(packages).await?;
    modern_ui::print_phase_header("📋", "Install Preview", "dry run");
    let mut stdout = tokio::io::stdout();
    stdout.write_all(output.as_bytes()).await?;
    stdout.flush().await?;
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
    fn native_review_requires_system_repository_requests() -> anyhow::Result<()> {
        use super::{InstallRoute, install_route};
        let packages = ["libjq1:i386=1:1.7.1-3".into(), "apt".into()];
        let mixed = ["apt".into(), "./local.deb".into()];
        assert_eq!(
            install_route(&packages, false, false, false)?,
            InstallRoute::Native
        );
        assert_eq!(
            install_route(&mixed, false, false, false)?,
            InstallRoute::LocalOrMock
        );
        for requests in [&packages, &mixed] {
            assert_eq!(
                install_route(requests, true, true, true)?,
                InstallRoute::LocalOrMock
            );
            assert_eq!(
                install_route(requests, false, true, false)?,
                InstallRoute::SystemChild
            );
            let error = install_route(requests, false, true, true).unwrap_err();
            assert!(error.to_string().contains("APT_CONFIG"));
        }
        Ok(())
    }

    #[test]
    fn apt_pins_and_reviews_the_requested_architecture() {
        let (target, subject) =
            crate::package_managers::apt::preflight::apt_target("libjq1:i386", "1:1.7.1-3");
        assert_eq!(target, "libjq1:i386=1:1.7.1-3");
        assert_eq!(subject.name, "libjq1");
        assert_eq!(subject.version, "1:1.7.1-3");
        assert_eq!(subject.architecture.as_deref(), Some("i386"));
        let (native, subject) =
            crate::package_managers::apt::preflight::apt_target("libjq1", "1:1.7.1-3");
        assert_eq!(native, "libjq1=1:1.7.1-3");
        assert!(subject.architecture.is_none());
    }

    #[test]
    fn apt_simulation_distinguishes_sibling_architectures_and_ignores_breakage_lists() {
        let inventory = parse_apt_simulation_inventory(
            "Inst libjq1 (1:1.7.1-3 Debian [amd64]) [broken-package]\n\
             Inst libjq1:i386 (1:1.7.1-3 Debian)\n\
             Inst libjq1:i386 (1:1.7.1-3 Debian [i386]) [broken-package]\n",
        );
        assert_eq!(inventory.len(), 2);
        assert_eq!(inventory[0].architecture.as_deref(), Some("amd64"));
        assert_eq!(inventory[1].architecture.as_deref(), Some("i386"));
    }

    #[tokio::test]
    async fn apt_simulation_rejects_oversized_output_without_returning_a_prefix() {
        let stream = b"abcd".as_slice();
        assert_eq!(
            super::read_simulation_stream(stream, 4).await.unwrap(),
            stream
        );
        let error = super::read_simulation_stream(stream, 3).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn apt_simulation_bounds_wait_and_reports_command_errors() {
        use std::time::Duration;
        use tokio::process::Command;

        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("pid");
        let mut slow = Command::new("/bin/sh");
        slow.args(["-c", r#"echo $$ > "$1"; exec /bin/sleep 5"#, "fixture"])
            .arg(&marker);
        let timeout = super::run_apt_simulation(slow, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(timeout.to_string().contains("timed out"), "{timeout}");
        #[cfg(target_os = "linux")]
        {
            let pid = std::fs::read_to_string(marker).expect("fixture must have started");
            assert!(
                !std::path::Path::new("/proc").join(pid.trim()).exists(),
                "timed-out simulation was not reaped"
            );
        }

        let mut failed = Command::new("/bin/sh");
        failed.args(["-c", "printf partial; printf 'no candidate' >&2; exit 1"]);
        let error = super::run_apt_simulation(failed, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("no candidate"), "{error}");
        assert!(!error.to_string().contains("partial"));
    }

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
