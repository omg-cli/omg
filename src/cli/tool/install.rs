//! Select a source, stage the reviewed install and activate it with rollback.

use super::binaries::{
    cleanup_broken_managed_links, link_binaries, validate_tool_binary_containment,
};
use super::security::validate_managed_package;
use super::{
    active_security_overrides, find_registry_entry, gem, get_dirs, relocate_venv_entry_points,
    write_security_receipt,
};
use crate::cli::style;
use crate::runtimes::npm::install_reviewed_npm;
use anyhow::{Context, Result};
use console::user_attended;
use dialoguer::{Select, theme::ColorfulTheme};
use std::fs;
use std::path::Path;

/// Unique suffix for transient staging/backup install directories.
fn unique_install_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    format!("{}-{nanos}", std::process::id())
}

pub async fn install(name: &str) -> Result<()> {
    #[derive(Clone, Copy)]
    enum Source {
        System,
        Cargo,
        Npm,
        Pip,
        Go,
    }

    if let Some(request) = name.strip_prefix("gem:") {
        return gem::install_request(
            request,
            get_dirs(),
            std::sync::Arc::new(crate::core::security::vulnerability::VulnerabilityScanner::new()),
            crate::runtimes::security::RuntimeSecurity::default(),
        )
        .await;
    }

    // SECURITY: Validate tool name
    crate::core::security::validate_package_name(name)?;

    println!(
        "{} Installing tool '{}'...",
        style::header("OMG Tool"),
        style::package(name)
    );

    let (tools_dir, bin_dir) = get_dirs();
    crate::core::paths::create_private_data_directory(&tools_dir)?;
    crate::core::paths::create_private_data_directory(&bin_dir)?;

    // 1. Check Registry
    if let Some(resolved) = find_registry_entry(name) {
        let (manager, pkg, desc) = resolved?;
        println!(
            "{} Found in registry: {} ({})",
            style::success("✓"),
            style::package(pkg),
            style::info(manager)
        );
        println!("  {} {}", style::dim("→"), desc);
        return install_managed(manager, pkg, name, &tools_dir, &bin_dir).await;
    }

    // 2. Interactive Fallback
    // In test mode or non-interactive terminals, fail immediately
    if !user_attended() || crate::core::paths::test_mode() {
        anyhow::bail!(
            "Tool '{name}' not in registry. Re-run in an interactive shell to choose a source.\n\
             Available sources: Pacman, Cargo, NPM, Pip, Go\n\
             Example: omg install {name}  # for system installation"
        );
    }
    let choices = [
        ("Pacman (System)", Source::System),
        ("Cargo (Isolated)", Source::Cargo),
        ("NPM (Isolated)", Source::Npm),
        ("Pip (Isolated)", Source::Pip),
        ("Go (Isolated)", Source::Go),
    ];
    let selection = Select::with_theme(&ColorfulTheme::default())
        .with_prompt(format!("Tool '{name}' not in registry. Source?"))
        .default(0)
        .items(choices.map(|(label, _)| label))
        .interact()?;

    match choices[selection].1 {
        Source::System => {
            crate::cli::packages::install(&[name.to_string()], false, false, false).await
        }
        Source::Cargo => install_managed("cargo", name, name, &tools_dir, &bin_dir).await,
        Source::Npm => {
            let spec = crate::core::security::npm::NpmSpec::parse(name)?;
            let install_name = spec.name.replace('/', "__");
            install_managed("npm", name, &install_name, &tools_dir, &bin_dir).await
        }
        Source::Pip => install_managed("pip", name, name, &tools_dir, &bin_dir).await,
        Source::Go => install_managed("go", name, name, &tools_dir, &bin_dir).await,
    }
}

// Admit at most one managed installation per process, including workers whose
// async caller has been dropped. Waiting callers do not consume blocking threads.
static MANAGED_INSTALL_PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

pub(super) async fn install_managed(
    manager: &str,
    pkg: &str,
    install_name: &str,
    tools_dir: &Path,
    bin_dir: &Path,
) -> Result<()> {
    install_managed_with_advisories(
        manager,
        pkg,
        install_name,
        tools_dir,
        bin_dir,
        std::sync::Arc::new(crate::core::security::vulnerability::VulnerabilityScanner::new()),
        crate::runtimes::security::RuntimeSecurity::default(),
    )
    .await
}

pub(super) async fn install_managed_with_advisories(
    manager: &str,
    pkg: &str,
    install_name: &str,
    tools_dir: &Path,
    bin_dir: &Path,
    advisories: std::sync::Arc<dyn crate::core::security::vulnerability::VulnerabilitySource>,
    runtime_security: crate::runtimes::security::RuntimeSecurity,
) -> Result<()> {
    crate::core::security::validate_package_name(install_name)?;
    validate_managed_package(manager, pkg)?;
    let permit = MANAGED_INSTALL_PERMITS
        .acquire()
        .await
        .context("Managed installation admission closed")?;
    // Keep storage flat and keyed by the user-facing registry name. Package
    // identifiers such as Go module paths are installer inputs, not paths.
    let install_dir = tools_dir.join(manager).join(install_name);
    let has_previous_install = match tokio::fs::symlink_metadata(&install_dir).await {
        Ok(metadata) if metadata.is_dir() => true,
        Ok(_) => {
            anyhow::bail!(
                "Refusing to replace non-directory tool path: {}",
                install_dir.display()
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "Failed to inspect existing tool path {}",
                    install_dir.display()
                )
            });
        }
    };

    if manager == "pacman" {
        // Pacman installs globally, breaks isolation pattern but is preferred for OS tools
        // We just delegate and return
        return crate::cli::packages::install(&[pkg.to_string()], false, false, false).await;
    }

    let manager = manager.to_owned();
    let pkg = pkg.to_owned();
    let install_name = install_name.to_owned();
    let tools_dir = tools_dir.to_path_buf();
    let bin_dir = bin_dir.to_path_buf();
    // A started blocking task cannot be aborted. Keep the complete transaction
    // and its permit in the worker: caller cancellation must not orphan a child,
    // remove its staging tree early, or interrupt verification/rollback.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let outcome = install_managed_blocking(
            &manager,
            &pkg,
            &install_name,
            &tools_dir,
            &bin_dir,
            has_previous_install,
            &advisories,
            &runtime_security,
        );
        if let Err(error) = &outcome {
            tracing::warn!(%manager, %pkg, %error, "managed tool installation failed");
        }
        outcome
    })
    .await
    .context("Managed tool installation worker failed")?
}

fn activate_commands(install_dir: &Path, bin_dir: &Path) -> Result<()> {
    // PEP 405 base interpreter files are environment plumbing. Exclude them
    // when counting the commands a managed tool actually made available.
    let is_venv = install_dir.join("pyvenv.cfg").is_file();
    let linked = link_binaries(install_dir, bin_dir, is_venv)?;
    anyhow::ensure!(
        linked > 0,
        "No tool commands could be linked in {}",
        bin_dir.display()
    );
    Ok(())
}

fn install_managed_blocking(
    manager: &str,
    pkg: &str,
    install_name: &str,
    tools_dir: &Path,
    bin_dir: &Path,
    has_previous_install: bool,
    advisories: &std::sync::Arc<dyn crate::core::security::vulnerability::VulnerabilitySource>,
    runtime_security: &crate::runtimes::security::RuntimeSecurity,
) -> Result<()> {
    let install_dir = tools_dir.join(manager).join(install_name);
    for variable in active_security_overrides(manager, pkg) {
        eprintln!(
            "{} {variable} weakens install security for {manager}:{pkg}",
            style::warning("Security override:")
        );
    }

    // Stage the new version in a hidden sibling directory so a failed install
    // never destroys the previously working tool (W4-A-01): the old install is
    // only replaced after the package manager has succeeded.
    let staging_dir = tools_dir.join(manager).join(format!(
        ".{install_name}.staging-{}",
        unique_install_suffix()
    ));
    fs::create_dir_all(&staging_dir)?;

    let pb = style::spinner(&format!("Installing {pkg} via {manager}..."));

    // The closure keeps `?`/`bail!` exits inside `outcome` so the staging
    // directory is always cleaned up on failure.
    let mut npm_admission = None;
    let mut tool_admission: Option<Box<dyn crate::runtimes::package_manager::ReviewedTool>> = None;
    let mut run_install = || -> Result<()> {
        match manager {
            "npm" => {
                npm_admission = Some(install_reviewed_npm(
                    pkg,
                    &staging_dir,
                    &install_dir,
                    tools_dir,
                    advisories.as_ref(),
                    runtime_security,
                )?);
            }
            "gem" => {
                tool_admission = Some(gem::install(
                    pkg,
                    &staging_dir,
                    tools_dir,
                    runtime_security,
                    advisories.as_ref(),
                )?);
            }
            "cargo" | "go" | "pip" => {
                let install = match manager {
                    "cargo" => crate::runtimes::cargo_tool::install_reviewed,
                    "go" => crate::runtimes::go_tool::install_reviewed,
                    _ => crate::runtimes::pip_tool::install_reviewed,
                };
                tool_admission = Some(install(
                    pkg,
                    &staging_dir,
                    &install_dir,
                    tools_dir,
                    std::sync::Arc::clone(advisories),
                    runtime_security,
                )?);
            }
            _ => anyhow::bail!(
                "Unknown package manager '{manager}'. Supported: npm, cargo, pip, go, gem, pacman"
            ),
        }
        if let Some(admission) = &npm_admission {
            admission.verify(&staging_dir)?;
        }
        if let Some(admission) = &tool_admission {
            admission.verify(&staging_dir)?;
        }
        Ok(())
    };
    let outcome: Result<()> = run_install();

    if let Err(error) = outcome {
        pb.finish_and_clear();
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(error);
    }
    if let Err(error) = validate_tool_binary_containment(&staging_dir) {
        pb.finish_and_clear();
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(error);
    }
    if let Err(error) = relocate_venv_entry_points(&staging_dir, &install_dir) {
        pb.finish_and_clear();
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(error);
    }
    if let Err(error) = write_security_receipt(&staging_dir, manager, pkg).and_then(|()| {
        tool_admission
            .as_ref()
            .map_or(Ok(()), |admission| admission.verify(&staging_dir))
    }) {
        pb.finish_and_clear();
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(error);
    }

    // Keep the backup until shared-bin activation also succeeds. Directory
    // promotion and command linking are one logical transaction.
    let mut backup_dir = None;
    if has_previous_install {
        let backup = tools_dir.join(manager).join(format!(
            ".{install_name}.backup-{}",
            unique_install_suffix()
        ));
        fs::rename(&install_dir, &backup).with_context(|| {
            format!("Failed to move previous install of '{install_name}' aside")
        })?;
        if let Err(error) = fs::rename(&staging_dir, &install_dir) {
            let _ = fs::rename(&backup, &install_dir);
            let _ = fs::remove_dir_all(&staging_dir);
            pb.finish_and_clear();
            return Err(error)
                .with_context(|| format!("Failed to promote staged install of '{install_name}'"));
        }
        backup_dir = Some(backup);
    } else if let Err(error) = fs::rename(&staging_dir, &install_dir) {
        let _ = fs::remove_dir_all(&staging_dir);
        pb.finish_and_clear();
        return Err(error)
            .with_context(|| format!("Failed to promote staged install of '{install_name}'"));
    }

    pb.finish_and_clear();
    let activation = npm_admission
        .as_ref()
        .map_or(Ok(()), |admission| admission.verify(&install_dir))
        .and_then(|()| {
            tool_admission
                .as_ref()
                .map_or(Ok(()), |admission| admission.verify(&install_dir))
        })
        .and_then(|()| activate_commands(&install_dir, bin_dir));
    if let Err(error) = activation {
        let failed_dir = tools_dir.join(manager).join(format!(
            ".{install_name}.failed-{}",
            unique_install_suffix()
        ));
        fs::rename(&install_dir, &failed_dir)
            .context("Managed tool activation failed and rollback could not move it aside")?;
        let message = if let Some(backup) = &backup_dir {
            fs::rename(backup, &install_dir).context(
                "Managed tool activation failed and the previous version could not be restored",
            )?;
            // The linker rolls back only its own changes. Re-enumerating the
            // old payload here would expose previously unlinked commands.
            "Failed to activate managed tool; previous files restored"
        } else {
            "Failed to activate managed tool"
        };
        let _ = fs::remove_dir_all(&failed_dir);
        return Err(error).context(message);
    }
    cleanup_broken_managed_links(bin_dir, &install_dir)?;
    if let Some(backup) = backup_dir
        && let Err(error) = fs::remove_dir_all(&backup)
    {
        tracing::warn!(path = %backup.display(), %error, "failed to remove previous tool backup");
    }

    println!("  {} Installation successful", style::success("✓"));
    Ok(())
}
