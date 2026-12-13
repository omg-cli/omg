//! Discover, list, remove and update installed tools.

use super::{TOOL_REGISTRY, find_registry_entry, get_dirs, install::install_managed};
use crate::cli::style;
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub fn installed_tool_names() -> Result<Vec<String>> {
    let (tools_dir, _bin_dir) = get_dirs();
    installed_tool_names_in(&tools_dir)
}

pub(super) fn installed_tool_names_in(tools_dir: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    let mut legacy_registry_paths = std::collections::HashSet::new();

    for (name, _, _, _) in TOOL_REGISTRY {
        let Some(entry) = find_registry_entry(name) else {
            continue;
        };
        let (manager, package, _) = entry?;
        if manager == "pacman" {
            continue;
        }
        let current = tools_dir.join(manager).join(name);
        let legacy = tools_dir.join(manager).join(package);
        if current.is_dir() || legacy.is_dir() {
            names.push((*name).to_string());
        }
        if current != legacy {
            legacy_registry_paths.insert(legacy);
        }
    }

    for manager in ["cargo", "npm", "pip", "go", "gem"] {
        let manager_dir = tools_dir.join(manager);
        let entries = match fs::read_dir(&manager_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed to list managed tools in {}", manager_dir.display())
                });
            }
        };
        for entry in entries {
            let entry = entry.with_context(|| {
                format!(
                    "Failed to read managed tool entry in {}",
                    manager_dir.display()
                )
            })?;
            let path = entry.path();
            // Hidden siblings (.name.staging-*, .name.backup-*) are transient
            // install-swap directories, never installed tools.
            let hidden = entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with('.'));
            if hidden || legacy_registry_paths.contains(&path) || !looks_like_tool_install(&path) {
                continue;
            }
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_string());
            }
        }
    }

    names.sort();
    names.dedup();
    Ok(names)
}

fn looks_like_tool_install(path: &Path) -> bool {
    path.is_dir()
        && (path.join("bin").is_dir()
            || path.join("node_modules/.bin").is_dir()
            || path.join("pyvenv.cfg").is_file())
}

pub fn list() -> Result<()> {
    let (_, bin_dir) = get_dirs();
    if !crate::runtimes::common::is_runtime_payload_dir(&bin_dir) {
        println!("{}", style::dim("No tools installed via omg tool."));
        return Ok(());
    }

    println!("{} Installed Tools:", style::header("OMG"));

    for entry in fs::read_dir(bin_dir)? {
        let entry = entry?;
        let path = entry.path();
        if let Ok(target) = fs::read_link(&path) {
            println!(
                "  {} {} -> {}",
                style::package(
                    &path
                        .file_name()
                        .map(|f| f.to_string_lossy())
                        .unwrap_or_default()
                ),
                style::arrow("points to"),
                style::dim(&target.to_string_lossy())
            );
        }
    }
    Ok(())
}

pub async fn remove(name: &str) -> Result<()> {
    crate::core::security::validate_package_name(name)?;

    let (tools_dir, bin_dir) = get_dirs();
    let mut candidates = Vec::new();
    if let Some(entry) = find_registry_entry(name) {
        let (manager, package, _) = entry?;
        if manager == "pacman" {
            return crate::cli::packages::remove(&[package.to_string()], false, false, false).await;
        }
        candidates.push((manager, tools_dir.join(manager).join(name)));
        let legacy = tools_dir.join(manager).join(package);
        if legacy != candidates[0].1 {
            candidates.push((manager, legacy));
        }
    } else {
        candidates.extend(
            ["cargo", "npm", "pip", "go", "gem"]
                .into_iter()
                .map(|manager| (manager, tools_dir.join(manager).join(name))),
        );
        if name.contains('/') {
            candidates.push(("npm", tools_dir.join("npm").join(name.replace('/', "__"))));
        }
    }

    let mut found = false;
    let mut removed_installs = Vec::new();
    for (manager, install_path) in candidates {
        if crate::runtimes::common::is_runtime_payload_dir(&install_path) {
            println!(
                "{} Removing {} from {}...",
                style::header("OMG"),
                name,
                manager
            );
            fs::remove_dir_all(&install_path)?;
            removed_installs.push(install_path);
            found = true;
        }
    }

    anyhow::ensure!(found, "Tool '{name}' not found in managed storage");

    // Cleanup symlinks (broken links)
    println!("  {} Cleaning symlinks...", style::dim("→"));
    match fs::read_dir(&bin_dir) {
        Ok(entries) => {
            for entry in entries {
                let path = entry?.path();
                if let Ok(target) = fs::read_link(&path) {
                    let target = if target.is_absolute() {
                        target
                    } else {
                        bin_dir.join(target)
                    };
                    let mut normalized = PathBuf::new();
                    for component in target.components() {
                        if component == std::path::Component::ParentDir {
                            normalized.pop();
                        } else if component != std::path::Component::CurDir {
                            normalized.push(component.as_os_str());
                        }
                    }
                    if !removed_installs.iter().any(|install| {
                        normalized
                            .strip_prefix(install)
                            .is_ok_and(|relative| relative.components().next().is_some())
                    }) || path.exists()
                    {
                        continue;
                    }
                    fs::remove_file(&path)?;
                    println!(
                        "    {} Removed link {}",
                        style::error("-"),
                        path.file_name()
                            .map(|f| f.to_string_lossy())
                            .unwrap_or_default()
                    );
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Failed to inspect tool links in {}", bin_dir.display()));
        }
    }

    println!("\n{}", style::success("Removal complete"));
    Ok(())
}

/// Update an installed tool to latest version
pub async fn update(name: &str) -> Result<()> {
    // SECURITY: Validate tool name (or 'all')
    if name != "all" {
        crate::core::security::validate_package_name(name)?;
    }

    let (tools_dir, bin_dir) = get_dirs();

    if name == "all" {
        println!("{} Updating all tools...\n", style::header("OMG Tool"));
        let installed = installed_tool_names()?;
        if installed.is_empty() {
            println!("{}", style::dim("No tools installed."));
            return Ok(());
        }
        let mut failed = Vec::new();
        for tool in installed {
            println!(
                "\n{} Updating {}...",
                style::dim("→"),
                style::package(&tool)
            );
            match find_registry_entry(&tool) {
                Some(Ok((manager, pkg, _))) => {
                    if let Err(error) =
                        install_managed(manager, pkg, &tool, &tools_dir, &bin_dir).await
                    {
                        println!(
                            "  {}",
                            style::error(&format!("Failed to update {tool}: {error}"))
                        );
                        failed.push(tool);
                    }
                }
                Some(Err(error)) => {
                    println!("  {}", style::error(&format!("{error}")));
                    failed.push(tool);
                }
                None => {
                    println!(
                        "  {}",
                        style::error(&format!("{tool} is not in the tool registry"))
                    );
                    failed.push(tool);
                }
            }
        }
        if failed.is_empty() {
            println!("\n{}", style::success("All tools updated!"));
            return Ok(());
        }
        anyhow::bail!(
            "Failed to update {} tool(s): {}",
            failed.len(),
            failed.join(", ")
        );
    }

    println!(
        "{} Updating tool '{}'...",
        style::header("OMG Tool"),
        style::package(name)
    );

    // Find the tool in registry or installed
    match find_registry_entry(name) {
        Some(resolved) => {
            let (manager, pkg, _) = resolved?;
            install_managed(manager, pkg, name, &tools_dir, &bin_dir).await?;
            println!("\n{}", style::success("Update complete!"));
        }
        None => {
            anyhow::bail!("Tool '{name}' not found in registry. Cannot determine update source.");
        }
    }

    Ok(())
}
