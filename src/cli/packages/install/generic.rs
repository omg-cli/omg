use anyhow::{Context, Result};

use crate::cli::{modern_ui, style};
use crate::package_managers::{PackageManager, VersionDisplay, get_package_manager};

use super::enforce_install_policy;

fn origin_for_backend(
    backend: crate::package_managers::Backend,
) -> crate::package_managers::types::SecurityOrigin {
    if backend == crate::package_managers::Backend::MacOS {
        crate::package_managers::types::SecurityOrigin::DistributionPackage
    } else {
        crate::package_managers::types::SecurityOrigin::Unknown
    }
}

fn build_generic_inventory_item(
    info: crate::core::Package,
    origin: crate::package_managers::types::SecurityOrigin,
) -> crate::package_managers::types::SecurityPackage {
    crate::package_managers::types::SecurityPackage {
        name: info.name,
        version: info.version.version_string(),
        description: info.description,
        origin,
        architecture: None,
        advisory_source: None,
        licenses: Vec::new(),
    }
}

async fn review_generic_inventory(
    policy: &crate::core::security::SecurityPolicy,
    vulnerability_scanner: &crate::core::security::vulnerability::VulnerabilityScanner,
    packages: &[String],
    inventory: &[crate::package_managers::types::SecurityPackage],
) -> Result<()> {
    if policy.advisory_requirement
        == crate::core::security::policy::AdvisoryRequirement::FreshSnapshot
    {
        return Err(crate::core::security::PolicyError::PreparedAdmissionRequired.into());
    }
    let context = serde_json::to_string(&("generic-install", packages))?;
    let _review = crate::core::security::package_review::review_async(
        inventory,
        &context,
        &[],
        vulnerability_scanner,
    )
    .await?;
    Ok(())
}

async fn review_generic_install_items(
    test_mode: bool,
    policy: &crate::core::security::SecurityPolicy,
    vulnerability_scanner: &crate::core::security::vulnerability::VulnerabilityScanner,
    packages: &[String],
    infos: Vec<crate::core::Package>,
    origin: crate::package_managers::types::SecurityOrigin,
) -> Result<()> {
    if test_mode {
        for info in &infos {
            enforce_install_policy(
                policy,
                vulnerability_scanner,
                &info.name,
                &info.version,
                origin.clone(),
                None,
            )
            .await?;
        }
        return Ok(());
    }
    let inventory: Vec<_> = infos
        .into_iter()
        .map(|info| build_generic_inventory_item(info, origin.clone()))
        .collect();
    if !inventory.is_empty() {
        review_generic_inventory(policy, vulnerability_scanner, packages, &inventory).await?;
    }
    Ok(())
}

pub async fn install(packages: &[String]) -> Result<()> {
    let pm = get_package_manager()?;
    let backend = crate::package_managers::resolve_backend()?;
    #[cfg(feature = "fedora")]
    if backend == crate::package_managers::Backend::Fedora {
        // DNF reviews the complete stored transaction, including capability providers.
        return apply_install(pm.as_ref(), packages, "Install request complete for").await;
    }

    let policy =
        crate::core::security::SecurityPolicy::load_default().map_err(anyhow::Error::from)?;
    let vulnerability_scanner = crate::core::security::vulnerability::VulnerabilityScanner::new();
    let origin = origin_for_backend(backend);
    let mut infos = Vec::with_capacity(packages.len());
    for package in packages {
        let info = pm
            .info(package)
            .await?
            .with_context(|| format!("Package not found: {package}"))?;
        infos.push(info);
    }
    review_generic_install_items(
        crate::core::paths::test_mode(),
        &policy,
        &vulnerability_scanner,
        packages,
        infos,
        origin,
    )
    .await?;
    apply_install(pm.as_ref(), packages, "Installed").await
}

async fn apply_install(pm: &dyn PackageManager, packages: &[String], summary: &str) -> Result<()> {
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

    let history = crate::core::history::HistoryManager::new()?;
    if let Some(operation) = pm.transact_with_history(
        crate::core::history::TransactionType::Install,
        packages,
        Some(&history),
    ) {
        operation.await?;
    } else {
        pm.install(packages).await?;
    }

    modern_ui::print_success_with_packages(
        &format!(
            "{summary} {} {}",
            packages.len(),
            if packages.len() == 1 {
                "package"
            } else {
                "packages"
            }
        ),
        packages,
    );
    crate::core::usage::track_install_result(packages, true);
    Ok(())
}

async fn preview_packages(
    pm: &dyn PackageManager,
    packages: &[String],
) -> Result<Vec<crate::core::Package>> {
    crate::core::security::validate_package_names(packages)?;
    let mut preview = Vec::with_capacity(packages.len());
    for package in packages {
        let info = pm
            .info(package)
            .await
            .with_context(|| format!("Failed to query package: {package}"))?
            .with_context(|| format!("Package not found: {package}"))?;
        preview.push(info);
    }
    Ok(preview)
}

pub async fn install_dry_run(packages: &[String]) -> Result<()> {
    use comfy_table::{Table, modifiers::UTF8_ROUND_CORNERS, presets::UTF8_FULL};

    let pm = get_package_manager()?;
    let preview = preview_packages(pm.as_ref(), packages).await?;

    modern_ui::print_phase_header("📋", "Install Preview", "dry run");

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .apply_modifier(UTF8_ROUND_CORNERS)
        .set_header(vec!["Package", "Version", "Size", "Status"]);

    for package in preview {
        table.add_row(vec![
            style::emphasis(&package.name),
            style::accent(&package.version.to_string()),
            String::new(),
            format!("{} {}", style::positive("✓"), package.source),
        ]);
    }

    println!("{table}");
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
    use super::preview_packages;
    use crate::core::PackageSource;
    use crate::package_managers::mock::MockPackageManager;

    #[tokio::test]
    async fn preview_uses_catalog_metadata_without_mutation() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let pm = MockPackageManager::new_in("arch", directory.path());
        let packages = preview_packages(&pm, &["git".to_string()]).await?;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "git");
        assert_eq!(packages[0].version.to_string(), "2.43.0");
        assert_eq!(packages[0].description, "Version control");
        assert_eq!(packages[0].source, PackageSource::Official);
        assert!(!packages[0].installed);
        assert_eq!(std::fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn preview_refuses_missing_package() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let pm = MockPackageManager::new_in("arch", directory.path());
        let error = preview_packages(&pm, &["missing-fixture-package".to_string()])
            .await
            .expect_err("unknown package must not become a Pending success");
        assert_eq!(
            error.to_string(),
            "Package not found: missing-fixture-package"
        );
        assert_eq!(std::fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn preview_validates_all_names_before_querying() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        std::fs::write(directory.path().join("mock_state_pacman.json"), b"not json")?;
        let pm = MockPackageManager::new_in("arch", directory.path());
        let error = preview_packages(&pm, &["git".to_string(), "invalid\nname".to_string()])
            .await
            .expect_err("validate the whole request before touching the catalog");
        assert!(error.to_string().contains("Invalid"), "{error:#}");
        assert!(!format!("{error:#}").contains("mock state"));
        Ok(())
    }

    #[tokio::test]
    async fn preview_preserves_request_order_and_duplicates() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let pm = MockPackageManager::new_in("arch", directory.path());
        let packages = preview_packages(
            &pm,
            &[
                "firefox".to_string(),
                "git".to_string(),
                "firefox".to_string(),
            ],
        )
        .await?;
        assert_eq!(
            packages
                .iter()
                .map(|package| package.name.as_str())
                .collect::<Vec<_>>(),
            ["firefox", "git", "firefox"]
        );
        Ok(())
    }

    #[tokio::test]
    async fn preview_late_missing_refuses_partial_success() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let pm = MockPackageManager::new_in("arch", directory.path());
        let error = preview_packages(
            &pm,
            &["git".to_string(), "missing-fixture-package".to_string()],
        )
        .await
        .expect_err("a later miss must fail the entire preview before rendering");
        assert_eq!(
            error.to_string(),
            "Package not found: missing-fixture-package"
        );
        Ok(())
    }

    #[tokio::test]
    async fn preview_preserves_query_failure_chain() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("mock_state_pacman.json");
        std::fs::write(&path, b"not json")?;
        let pm = MockPackageManager::new_in("arch", directory.path());
        let error = preview_packages(&pm, &["git".to_string()])
            .await
            .expect_err("catalog failure must not be changed into missing-package success");
        assert_eq!(error.to_string(), "Failed to query package: git");
        assert!(format!("{error:#}").contains("failed to parse mock state"));
        assert!(
            error
                .chain()
                .any(|cause| cause.downcast_ref::<serde_json::Error>().is_some())
        );
        assert_eq!(std::fs::read(path)?, b"not json");
        Ok(())
    }

    #[test]
    fn homebrew_uses_distribution_origin_for_advisory_screening() {
        assert_eq!(
            super::origin_for_backend(crate::package_managers::Backend::MacOS),
            crate::package_managers::types::SecurityOrigin::DistributionPackage
        );
        assert_eq!(
            super::origin_for_backend(crate::package_managers::Backend::Arch),
            crate::package_managers::types::SecurityOrigin::Unknown
        );
    }

    #[tokio::test]
    async fn generic_inventory_builder_and_review_gate_work() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let pm = MockPackageManager::new_in("arch", directory.path());
        let packages = preview_packages(&pm, &["git".to_string()]).await?;
        let item = super::build_generic_inventory_item(
            packages[0].clone(),
            crate::package_managers::types::SecurityOrigin::DistributionPackage,
        );
        assert_eq!(item.name, "git");
        assert_eq!(item.version, "2.43.0");
        assert_eq!(
            item.origin,
            crate::package_managers::types::SecurityOrigin::DistributionPackage
        );

        let strict_policy = crate::core::security::SecurityPolicy {
            advisory_requirement: crate::core::security::policy::AdvisoryRequirement::FreshSnapshot,
            ..Default::default()
        };
        let scanner = crate::core::security::vulnerability::VulnerabilityScanner::new();
        let err =
            super::review_generic_inventory(&strict_policy, &scanner, &["git".to_string()], &[])
                .await
                .expect_err("FreshSnapshot must require prepared admission");
        assert!(
            err.downcast_ref::<crate::core::security::PolicyError>()
                .is_some(),
            "{err:#}"
        );

        let open_policy = crate::core::security::SecurityPolicy {
            minimum_grade: crate::core::security::SecurityGrade::Risk,
            advisory_requirement: crate::core::security::policy::AdvisoryRequirement::Optional,
            ..Default::default()
        };
        let empty_err =
            super::review_generic_inventory(&open_policy, &scanner, &["git".to_string()], &[])
                .await
                .expect_err("package_review must reject an empty proposed inventory");
        assert!(
            empty_err
                .to_string()
                .contains("nonempty proposed inventory"),
            "{empty_err:#}"
        );
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.expect("accept osv request");
                let mut buf = [0_u8; 2048];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"vulns":[]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        let clean_scanner =
            crate::core::security::vulnerability::VulnerabilityScanner::with_osv_endpoint(
                format!("http://{addr}/v1/query"),
                "Debian:12".to_string(),
            );
        super::review_generic_install_items(
            false,
            &open_policy,
            &clean_scanner,
            &["git".to_string()],
            packages.clone(),
            crate::package_managers::types::SecurityOrigin::DistributionPackage,
        )
        .await?;
        server.await?;
        super::review_generic_install_items(
            false,
            &open_policy,
            &scanner,
            &[],
            Vec::new(),
            crate::package_managers::types::SecurityOrigin::Unknown,
        )
        .await?;
        super::review_generic_install_items(
            true,
            &open_policy,
            &scanner,
            &["git".to_string()],
            packages,
            crate::package_managers::types::SecurityOrigin::Unknown,
        )
        .await?;
        Ok(())
    }
}
