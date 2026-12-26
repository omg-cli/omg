use anyhow::Result;

use crate::cli::{style, ui};

/// Preview the native solver's complete removal set.
pub async fn remove_dry_run(packages: &[String]) -> Result<()> {
    preview(packages, true).await?;
    Ok(())
}

pub(super) async fn confirmation_count(packages: &[String]) -> Result<usize> {
    preview(packages, false).await
}

async fn preview(packages: &[String], dry_run: bool) -> Result<usize> {
    super::validate_removal_targets(packages, Some(crate::package_managers::resolve_backend()?))?;
    let manager = crate::package_managers::get_package_manager()?;
    let native = matches!(manager.name(), "apt" | "dnf");
    let selected = if native {
        manager.removal_plan(packages).await?
    } else if dry_run {
        let installed = manager.list_installed().await?;
        let installed_by_name: std::collections::HashMap<&str, _> = installed
            .iter()
            .map(|pkg| (pkg.name.as_str(), pkg))
            .collect();
        packages
            .iter()
            .map(|name| {
                let package = installed_by_name
                    .get(name.as_str())
                    .copied()
                    .ok_or_else(|| anyhow::anyhow!("Package '{name}' is not installed"))?;
                Ok(crate::package_managers::types::RemovalPackage {
                    name: package.name.clone(),
                    version: package.version.to_string(),
                })
            })
            .collect::<Result<Vec<_>>>()?
    } else {
        return Ok(packages.len());
    };

    report_preview(&selected, native, dry_run);
    Ok(selected.len())
}

pub(super) fn report_preview(
    selected: &[crate::package_managers::types::RemovalPackage],
    native: bool,
    dry_run: bool,
) {
    crate::cli::modern_ui::print_phase_header(
        "🗑️",
        if native {
            "Remove Preview"
        } else {
            "Requested Removal Targets"
        },
        if dry_run { "dry run" } else { "confirmation" },
    );
    println!();
    println!(
        "  {} {}:\n",
        style::info("→"),
        if native {
            "The following packages would be removed"
        } else {
            "Requested installed packages"
        }
    );

    for package in selected {
        println!(
            "    {} {} {}",
            style::error("✗"),
            style::package(&style::sanitize_terminal_text(&package.name)),
            style::version(&style::sanitize_terminal_text(&package.version))
        );
    }

    ui::print_spacer();
    if !native {
        println!(
            "  Only requested installed packages are shown; this backend does not simulate the transaction."
        );
    }
    println!("  {} Space that would be freed: unknown", style::info("→"));
    if dry_run {
        ui::print_dry_run_footer();
    }
}

#[cfg(all(test, debug_assertions))]
mod tests {
    use super::*;

    #[test]
    fn generic_preview_reports_selected_installed_targets_without_removing_them() -> Result<()> {
        const NAME: &str = "cli::packages::remove::generic::tests::generic_preview_reports_selected_installed_targets_without_removing_them";
        if crate::core::testing::run_isolated_test(NAME) {
            return Ok(());
        }
        let fixture = tempfile::tempdir()?;
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("1"))),
                ("OMG_TEST_DISTRO", Some(std::ffi::OsStr::new("arch"))),
                ("OMG_DATA_DIR", Some(fixture.path().as_os_str())),
            ],
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(async {
                        assert_eq!(
                            crate::package_managers::resolve_backend()?,
                            crate::package_managers::Backend::Mock
                        );
                        let manager = crate::package_managers::get_package_manager()?;
                        let packages = ["git".to_owned()];
                        manager.install(&packages).await?;
                        assert_eq!(preview(&packages, true).await?, 1);
                        assert!(manager.is_installed("git").await?);
                        Ok(())
                    })
            },
        )
    }
}
