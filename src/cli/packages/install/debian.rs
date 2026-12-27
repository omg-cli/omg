use anyhow::{Context, Result};

use crate::cli::{modern_ui, style};
use crate::package_managers::{VersionDisplay, get_package_manager};

use super::enforce_install_policy;

use crate::package_managers::apt::parse_apt_simulation_inventory;

const MAX_DEB_CONTROL_MEMBER_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DEB_CONTROL_TAR_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DEB_CONTROL_FILE_BYTES: u64 = 1024 * 1024;

/// Extract and validate the `Package:` control field from a Debian control file.
fn parse_deb_control_package_name(control: &str) -> Result<String> {
    let mut package_name: Option<String> = None;
    for line in control.lines() {
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            continue;
        }
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        if field.trim().eq_ignore_ascii_case("Package") {
            anyhow::ensure!(
                package_name.is_none(),
                "Debian control file contains duplicate Package fields"
            );
            let name = value.trim();
            anyhow::ensure!(
                !name.is_empty(),
                "Debian control file has an empty Package field"
            );
            crate::core::security::validation::validate_debian_package_selector(name)
                .map_err(anyhow::Error::from)
                .with_context(|| format!("Invalid Package field in Debian control file: {name}"))?;
            package_name = Some(name.to_owned());
        }
    }
    package_name.context("Debian control file is missing required Package field")
}

fn read_control_from_tar<R: std::io::Read>(reader: R) -> Result<String> {
    use std::io::Read as _;

    let mut archive = tar::Archive::new(reader.take(MAX_DEB_CONTROL_TAR_BYTES));
    for entry in archive
        .entries()
        .context("Failed to read Debian control tar archive")?
    {
        let entry = entry.context("Failed to read entry from Debian control tar archive")?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry
            .path()
            .context("Invalid path in Debian control tar archive")?;
        let text = path.to_string_lossy();
        let normalized = text.strip_prefix("./").unwrap_or(&text);
        if normalized == "control" {
            let mut contents = String::new();
            entry
                .take(MAX_DEB_CONTROL_FILE_BYTES + 1)
                .read_to_string(&mut contents)
                .context("Failed to read control file from Debian archive")?;
            anyhow::ensure!(
                contents.len() as u64 <= MAX_DEB_CONTROL_FILE_BYTES,
                "Debian control file exceeds maximum size limit"
            );
            return parse_deb_control_package_name(&contents);
        }
    }
    anyhow::bail!("Debian control archive is missing its control file")
}

/// Read the authoritative `Package:` name from a local `.deb` archive so
/// renaming the `.deb` file cannot bypass `banned_packages` policy rules.
fn extract_deb_package_name(path: &std::path::Path) -> Result<String> {
    let file = crate::core::security::artifact::ArchiveSnapshot::capture(path)
        .with_context(|| {
            format!(
                "Failed to open local Debian package: {}",
                crate::core::security::artifact::display_target(&path.to_string_lossy())
            )
        })?
        .reader()?;
    let mut archive = ar::Archive::new(file);
    while let Some(entry) = archive.next_entry() {
        let entry = entry.context("Failed to read Debian .deb ar archive entry")?;
        let name = String::from_utf8_lossy(entry.header().identifier())
            .trim_end_matches('/')
            .to_owned();
        if !name.starts_with("control.tar") {
            continue;
        }
        anyhow::ensure!(
            entry.header().size() <= MAX_DEB_CONTROL_MEMBER_BYTES,
            "Debian control member {name} exceeds size limit"
        );
        return match name.as_str() {
            "control.tar" => read_control_from_tar(entry),
            "control.tar.gz" => read_control_from_tar(flate2::read::GzDecoder::new(entry)),
            "control.tar.xz" => {
                read_control_from_tar(lzma_rust2::XzReader::new_mem_limit(entry, true, 64 * 1024))
            }
            "control.tar.zst" | "control.tar.zstd" => {
                let decoder = ruzstd::decoding::StreamingDecoder::new(entry).map_err(|error| {
                    anyhow::anyhow!("Failed to decode zstd control tar: {error}")
                })?;
                read_control_from_tar(decoder)
            }
            _ => anyhow::bail!("Unsupported Debian control archive compression: {name}"),
        };
    }
    anyhow::bail!(
        "Local Debian package {} is missing its control.tar member",
        path.display()
    )
}

/// Filter repository install targets that require APT simulation and review,
/// excluding local `.deb` files (which are staged and reviewed by the native
/// backend) so mixing `.deb` files never skips review for repository targets.
fn repo_targets_for_review(install_targets: &[String]) -> Vec<String> {
    install_targets
        .iter()
        .filter(|target| !crate::core::security::is_local_debian_package_file(target))
        .cloned()
        .collect()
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
            let (mut parsed, incomplete) = parse_apt_simulation_inventory(stdout);
            let mut gaps = Vec::new();
            if incomplete {
                gaps.push("APT simulation contained unreadable install records".to_owned());
            }
            if parsed.is_empty() {
                parsed = fallback_inventory;
            }
            (parsed, gaps)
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

fn local_deb_install_change(control_name: String) -> crate::core::history::PackageChange {
    crate::core::history::PackageChange {
        architecture: None,
        name: control_name,
        old_version: None,
        new_version: None,
        source: "local".to_owned(),
    }
}

fn repo_install_change(
    selector: &str,
    selected_name: &str,
    selected_version: &crate::package_managers::types::Version,
) -> crate::core::history::PackageChange {
    let (base_name, selected_arch) = selected_name
        .split_once(':')
        .map_or((selected_name, None), |(base, arch)| (base, Some(arch)));
    let architecture = selector
        .split_once(':')
        .map(|(_, arch)| arch)
        .or(selected_arch)
        .map(str::to_owned);
    crate::core::history::PackageChange {
        architecture,
        name: base_name.to_owned(),
        old_version: None,
        new_version: Some(selected_version.version_string()),
        source: "apt".to_owned(),
    }
}

pub async fn install(packages: &[String]) -> Result<()> {
    crate::core::security::validate_debian_package_names_or_files(packages)?;
    let pm = get_package_manager()?;
    let policy =
        crate::core::security::SecurityPolicy::load_default().map_err(anyhow::Error::from)?;
    let vulnerability_scanner = crate::core::security::vulnerability::VulnerabilityScanner::new();
    let mut install_targets = Vec::with_capacity(packages.len());
    let mut fallback_inventory = Vec::with_capacity(packages.len());
    let mut changes = Vec::with_capacity(packages.len());
    for package in packages {
        if crate::core::security::is_local_debian_package_file(package) {
            let deb_path = std::path::PathBuf::from(package);
            let control_name =
                tokio::task::spawn_blocking(move || extract_deb_package_name(&deb_path))
                    .await
                    .context("Debian archive inspection task failed")??;
            policy.check_package(
                &control_name,
                false,
                None,
                crate::core::security::SecurityGrade::Community,
            )?;
            changes.push(local_deb_install_change(control_name));
            install_targets.push(package.clone());
            continue;
        }
        let (name, requested_version) = package
            .split_once('=')
            .map_or((package.as_str(), None), |(name, version)| {
                (name, Some(version))
            });
        let (selected_name, selected_version) = if crate::core::paths::test_mode() {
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
        changes.push(repo_install_change(name, &selected_name, &selected_version));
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

    // Local archives are simulated and reviewed after staging in the native
    // backend, but repository targets in a mixed invocation must still go
    // through APT simulation and advisory review.
    let repo_targets = repo_targets_for_review(&install_targets);
    if !crate::core::paths::test_mode() && !repo_targets.is_empty() {
        let sim_targets = repo_targets.clone();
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
        let inventory = tokio::task::spawn_blocking(move || {
            crate::package_managers::apt::resolve_simulation_sources(inventory)
        })
        .await
        .context("APT source lookup failed")??;
        super::review_install_inventory(
            "apt-install",
            &policy,
            &vulnerability_scanner,
            &repo_targets,
            &inventory,
            &gaps,
        )
        .await?;
    }

    let pkg_count = crate::cli::packages::common::pluralize_packages(packages.len());
    modern_ui::print_phase_header("📦", "Install", &pkg_count);

    let history = crate::core::history::HistoryManager::new()?;
    let result = pm.install(&install_targets).await;
    history.finish_operation(
        crate::core::history::TransactionType::Install,
        changes,
        result,
    )?;

    let labels = packages
        .iter()
        .map(|package| crate::core::security::artifact::display_target(package).to_owned())
        .collect::<Vec<_>>();
    modern_ui::print_success_with_packages(&format!("Installed {pkg_count}"), &labels);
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
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        println!("{}", style::sanitize_terminal_text(line));
    }
    crate::cli::ui::print_dry_run_preview_footer();
    Ok(())
}

fn install_dry_run_fixture(packages: &[String]) -> Result<()> {
    use crate::package_managers::debian_db;
    use crate::package_managers::debian_db::resolver::DependencyResolver;

    modern_ui::print_phase_header("📋", "Install Preview", "dry run");

    let mut table = super::install_preview_table();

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
                    style::emphasis(&style::sanitize_terminal_text(&info.name)),
                    style::accent(&style::sanitize_terminal_text(&info.version.to_string())),
                    "--".to_string(),
                    status,
                ]);
            }
            None => {
                table.add_row(vec![
                    style::emphasis(&style::sanitize_terminal_text(pkg_name)),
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
    crate::cli::ui::print_dry_run_preview_footer();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        extract_deb_package_name, parse_apt_simulation_inventory, parse_deb_control_package_name,
        repo_targets_for_review, resolve_apt_review_inventory,
    };
    use crate::core::security::policy::{AdvisoryRequirement, SecurityPolicy};
    use crate::core::security::vulnerability::VulnerabilityScanner;
    use crate::package_managers::types::{SecurityOrigin, SecurityPackage};

    fn write_test_deb(path: &std::path::Path, control_contents: &str) -> anyhow::Result<()> {
        use std::os::unix::fs::OpenOptionsExt as _;

        let mut tar_bytes = Vec::new();
        {
            let encoder =
                flate2::write::GzEncoder::new(&mut tar_bytes, flate2::Compression::fast());
            let mut tar_builder = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(control_contents.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            tar_builder.append_data(&mut header, "./control", control_contents.as_bytes())?;
            tar_builder.into_inner()?.finish()?;
        }
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        let mut ar_builder = ar::Builder::new(file);
        let debian_binary = b"2.0\n";
        let mut header = ar::Header::new(b"debian-binary".to_vec(), debian_binary.len() as u64);
        header.set_mode(0o644);
        ar_builder.append(&header, &debian_binary[..])?;
        let mut control_header =
            ar::Header::new(b"control.tar.gz".to_vec(), tar_bytes.len() as u64);
        control_header.set_mode(0o644);
        ar_builder.append(&control_header, tar_bytes.as_slice())?;
        Ok(())
    }

    #[test]
    fn local_deb_policy_check_uses_control_package_name_not_filename() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let renamed = dir.path().join("harmless-utility.deb");
        write_test_deb(
            &renamed,
            "Package: banned-evil\nVersion: 1.0-1\nArchitecture: amd64\n",
        )?;

        let extracted = extract_deb_package_name(&renamed)?;
        assert_eq!(extracted, "banned-evil");

        let missing = dir.path().join("missing.deb");
        let missing_err = extract_deb_package_name(&missing)
            .expect_err("missing local .deb must report open context");
        assert!(
            missing_err
                .to_string()
                .contains("Failed to open local Debian package:"),
            "{missing_err:#}"
        );

        let policy = SecurityPolicy {
            banned_packages: vec!["banned-evil".to_owned()],
            ..SecurityPolicy::default()
        };
        let err = policy
            .check_package(
                &extracted,
                false,
                None,
                crate::core::security::SecurityGrade::Community,
            )
            .expect_err("renaming a .deb file must not bypass banned_packages");
        assert!(err.to_string().contains("banned-evil"), "{err:#}");

        assert!(parse_deb_control_package_name("Version: 1.0\n").is_err());
        assert!(parse_deb_control_package_name("Package: a\nPackage: b\n").is_err());
        Ok(())
    }

    #[cfg(all(debug_assertions, target_os = "linux"))]
    #[test]
    #[serial_test::serial]
    fn snapshot_inputs_handoff_and_debian_install_record_history() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        use crate::core::history::{HistoryManager, TransactionType};
        use crate::core::security::artifact::{SnapshotInputs, is_handoff};
        use crate::package_managers::mock::MockPackageManager;

        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let data = dir.path().to_str().expect("tempdir path is UTF-8");
        let deb_path = dir.path().join("harmless-alias.deb");
        write_test_deb(
            &deb_path,
            "Package: demo-local-deb\nVersion: 1.0-1\nArchitecture: amd64\n",
        )?;
        let unlisted_deb = dir.path().join("unlisted-alias.deb");
        write_test_deb(
            &unlisted_deb,
            "Package: unlisted-local-deb\nVersion: 2.0-1\nArchitecture: amd64\n",
        )?;

        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some("1")),
                ("OMG_TEST_DISTRO", Some("debian")),
                ("OMG_DISABLE_DAEMON", Some("1")),
                ("OMG_NATIVE_TEST_DATA_DIR", Some("1")),
                ("OMG_DATA_DIR", Some(data)),
                ("OMG_CONFIG_DIR", Some(data)),
            ],
            || {
                let deb_arg = deb_path.to_str().expect("deb path is UTF-8").to_owned();
                let pinned = SnapshotInputs::capture(&[deb_arg])?;
                assert!(
                    is_handoff(&pinned.targets[0]),
                    "local .deb must be rewritten to a sealed handoff token: {}",
                    pinned.targets[0]
                );
                // Remove the source file to prove inspection reads from the sealed snapshot.
                std::fs::remove_file(&deb_path)?;
                assert_eq!(
                    extract_deb_package_name(std::path::Path::new(&pinned.targets[0]))?,
                    "demo-local-deb"
                );

                let mock = MockPackageManager::new_in("debian", dir.path());
                mock.set_available_version(&pinned.targets[0], "1.0-1")?;
                mock.set_available_version("libc6:i386", "2.36-1")?;

                let unlisted_arg = unlisted_deb
                    .to_str()
                    .expect("unlisted deb path is UTF-8")
                    .to_owned();
                let pinned_unlisted = SnapshotInputs::capture(&[unlisted_arg])?;
                assert!(is_handoff(&pinned_unlisted.targets[0]));

                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                runtime.block_on(async {
                    super::install(&[
                        pinned.targets[0].clone(),
                        "git".to_owned(),
                        "libc6:i386".to_owned(),
                    ])
                    .await?;

                    let err = super::install(&pinned_unlisted.targets)
                        .await
                        .expect_err("unlisted mock local .deb must fail pm.install");
                    assert!(err.to_string().contains("not found"), "{err:#}");
                    Ok::<_, anyhow::Error>(())
                })?;

                let transactions =
                    HistoryManager::new_in(dir.path().join("history.json"))?.load()?;
                assert_eq!(transactions.len(), 2);
                assert_eq!(transactions[0].transaction_type, TransactionType::Install);
                assert!(transactions[0].success);
                assert_eq!(transactions[0].changes.len(), 3);
                assert_eq!(transactions[0].changes[0].name, "demo-local-deb");
                assert_eq!(transactions[0].changes[0].architecture, None);
                assert_eq!(transactions[0].changes[0].new_version, None);
                assert_eq!(transactions[0].changes[0].source, "local");
                assert_eq!(transactions[0].changes[1].name, "git");
                assert_eq!(transactions[0].changes[1].architecture, None);
                assert_eq!(
                    transactions[0].changes[1].new_version.as_deref(),
                    Some("2.39.2")
                );
                assert_eq!(transactions[0].changes[1].source, "apt");
                assert_eq!(transactions[0].changes[2].name, "libc6");
                assert_eq!(
                    transactions[0].changes[2].architecture.as_deref(),
                    Some("i386")
                );
                assert_eq!(
                    transactions[0].changes[2].new_version.as_deref(),
                    Some("2.36-1")
                );
                assert_eq!(transactions[0].changes[2].source, "apt");

                assert_eq!(transactions[1].transaction_type, TransactionType::Install);
                assert!(!transactions[1].success);
                assert_eq!(transactions[1].changes.len(), 1);
                assert_eq!(transactions[1].changes[0].name, "unlisted-local-deb");
                assert_eq!(transactions[1].changes[0].source, "local");
                Ok(())
            },
        )
    }

    #[test]
    fn mixed_local_deb_and_repo_targets_still_select_repo_targets_for_review() {
        let mixed = vec![
            "./local-pkg.deb".to_owned(),
            "curl=8.5.0-2".to_owned(),
            "/tmp/other.deb".to_owned(),
            "jq=1.7.1-3".to_owned(),
        ];
        assert_eq!(
            repo_targets_for_review(&mixed),
            vec!["curl=8.5.0-2".to_owned(), "jq=1.7.1-3".to_owned()]
        );
        assert!(repo_targets_for_review(&["./only-local.deb".to_owned()]).is_empty());
    }

    #[test]
    fn apt_inventory_ignores_trailing_breakage_and_keeps_multiarch_variants() {
        let (inventory, incomplete) = parse_apt_simulation_inventory(
            "Inst foo (1 stable [amd64]) [bar:amd64]\nInst foo:i386 (1 stable) [bar:amd64]",
        );
        assert_eq!(inventory.len(), 2);
        assert!(!incomplete);
        assert_eq!(inventory[0].architecture.as_deref(), Some("amd64"));
        assert_eq!(inventory[1].architecture.as_deref(), Some("i386"));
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
        let (inventory, incomplete) = parse_apt_simulation_inventory(output);
        assert!(incomplete);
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
    fn partial_apt_simulation_keeps_findings_and_marks_coverage_incomplete() {
        let (inventory, gaps) = resolve_apt_review_inventory(
            Some("Inst broken\nInst dependency (1 vendor (stable) [amd64])"),
            vec![],
        );
        assert_eq!(inventory.len(), 1);
        assert_eq!(inventory[0].architecture.as_deref(), Some("amd64"));
        assert_eq!(gaps.len(), 1);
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
        let err = super::super::review_install_inventory(
            "apt-install",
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
        let empty_err = super::super::review_install_inventory(
            "apt-install",
            &open_policy,
            &scanner,
            &["jq=1.7.1".to_string()],
            &[],
            &[],
        )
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
