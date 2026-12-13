//! Resolve project runtime requirements during serialized task setup.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use dialoguer::{Confirm, theme::ColorfulTheme};
use semver::{Version, VersionReq};

use super::admission::same_executable_file;
use super::discovery::detect_js_runtime;
use crate::core::runtime_resolver::find_in_path;
use crate::hooks;
use crate::runtimes::rust::RustManager;
use crate::runtimes::{BunManager, NodeManager};

pub(super) fn select_runtime_paths(
    cmd: &str,
    current_dir: &Path,
) -> Result<Vec<(String, PathBuf)>> {
    if let Some(toolchain_file) = find_rust_toolchain_file(current_dir) {
        // Only rustup proxy executables honor rust-toolchain files. A distro
        // rustc/cargo on PATH must not silently bypass the project pin.
        if !rustup_controls_system_rust() {
            let rust_manager = RustManager::new();
            let request = RustManager::parse_toolchain_file(&toolchain_file)?;
            let status = rust_manager.toolchain_status(&request)?;

            if status.needs_install
                || !status.missing_components.is_empty()
                || !status.missing_targets.is_empty()
            {
                let prompt = format!("Rust toolchain '{}' is missing. Install now?", status.name);
                if confirm_interactively(&prompt)? {
                    run_async(rust_manager.ensure_toolchain(&request))?;
                } else {
                    anyhow::bail!("Rust toolchain setup cancelled");
                }
            }
        }
        // Runtime selection below still requires reviewed managed bytes when
        // rustup owns PATH; do not silently install a competing toolchain here.
    }
    let mut versions = hooks::detect_versions(current_dir)?;
    if let Some((runtime, default_version)) = detect_js_runtime(current_dir)? {
        versions.entry(runtime).or_insert(default_version);
    }
    ensure_js_package_manager(cmd)?;
    // Resolve all required runtimes. Sequential processing is required because
    // individual resolvers may ask the user to confirm an installation.
    let runtime_resolvers: &[(&str, fn(&str) -> Result<String>)] = &[
        ("node", ensure_node_runtime),
        ("bun", ensure_bun_runtime),
        ("python", ensure_python_runtime),
        ("go", ensure_go_runtime),
        ("ruby", ensure_ruby_runtime),
        ("java", ensure_java_runtime),
    ];

    for (runtime_name, resolver) in runtime_resolvers {
        if let Some(version) = versions.get(*runtime_name).cloned() {
            let resolved = resolver(&version)?;
            versions.insert((*runtime_name).to_string(), resolved);
        }
    }
    let selected_paths = hooks::selected_runtime_paths(&versions)?;
    for runtime in versions.keys() {
        anyhow::ensure!(
            !crate::runtimes::SUPPORTED_RUNTIMES.contains(&runtime.as_str())
                || selected_paths
                    .iter()
                    .any(|(selected, _)| selected == runtime),
            "Requested {runtime} has no selected installation with advisory authority; run omg use {runtime} <version> before this task"
        );
    }
    Ok(selected_paths)
}

fn confirm_interactively(prompt: &str) -> Result<bool> {
    if !console::user_attended() {
        anyhow::bail!(
            "Interactive confirmation required: {prompt} Install the dependency manually or rerun from an attended terminal."
        );
    }
    Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt(prompt)
        .default(true)
        .interact()
        .context("Failed to read interactive confirmation")
}

fn run_async<F, T>(future: F) -> Result<T>
where
    F: Future<Output = Result<T>> + Send,
    T: Send,
{
    if let Ok(_handle) = tokio::runtime::Handle::try_current() {
        // We're inside an async context. `block_in_place` PANICS on a
        // current-thread runtime (the production flavor), so instead isolate
        // this work on a dedicated thread with its own runtime — the same
        // pattern privilege.rs uses for elevation from async contexts.
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?
                        .block_on(future)
                })
                .join()
                .map_err(|_| anyhow::anyhow!("async task worker panicked"))?
        })
    } else {
        // No runtime exists, create a minimal one
        // Use current_thread for sync operations - faster startup than multi_thread
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(future)
    }
}

/// Generic runtime installation helper - DRY implementation for all runtimes
///
/// Handles version normalization, installation check, and interactive prompting.
macro_rules! ensure_runtime_impl {
    ($runtime_name:expr, $normalized:expr, $manager:expr, $satisfies:expr) => {{
        let normalized = $normalized;
        let installed = $manager
            .list_installed()
            .with_context(|| format!("Failed to list installed {} versions", $runtime_name))?;

        if installed
            .iter()
            .any(|version| ($satisfies)(version.as_str(), normalized.as_str()))
        {
            return Ok(normalized);
        }

        let prompt = format!(
            "{} '{}' is missing. Install now?",
            $runtime_name, normalized
        );
        if confirm_interactively(&prompt)? {
            run_async($manager.install(&normalized))?;
            Ok(normalized)
        } else {
            anyhow::bail!("{} setup cancelled", $runtime_name)
        }
    }};
}

fn ensure_python_runtime(version: &str) -> Result<String> {
    let manager = crate::runtimes::PythonManager::new();
    ensure_runtime_impl!(
        "Python",
        version.trim_start_matches('v').to_string(),
        manager,
        runtime_version_satisfies
    )
}

fn ensure_go_runtime(version: &str) -> Result<String> {
    let manager = crate::runtimes::GoManager::new();
    ensure_runtime_impl!(
        "Go",
        version.trim_start_matches('v').to_string(),
        manager,
        runtime_version_satisfies
    )
}

fn ensure_ruby_runtime(version: &str) -> Result<String> {
    let manager = crate::runtimes::RubyManager::new();
    ensure_runtime_impl!(
        "Ruby",
        version.trim_start_matches('v').to_string(),
        manager,
        runtime_version_satisfies
    )
}

pub(super) fn ensure_java_runtime(version: &str) -> Result<String> {
    // The manager publishes a JDK under its feature number, e.g. 21.
    let feature = crate::runtimes::java::java_feature_number(version.trim())?;
    let manager = crate::runtimes::JavaManager::new();
    ensure_runtime_impl!("Java", feature, manager, str::eq)
}

fn rustup_controls_system_rust() -> bool {
    let Ok(rustup) = which::which("rustup") else {
        return false;
    };
    ["rustc", "cargo"].into_iter().all(|command| {
        which::which(command).is_ok_and(|executable| same_executable_file(&rustup, &executable))
    })
}

fn find_rust_toolchain_file(start: &Path) -> Option<PathBuf> {
    let mut current = Some(start);
    while let Some(dir) = current {
        let rust_toml = dir.join("rust-toolchain.toml");
        if rust_toml.exists() {
            return Some(rust_toml);
        }
        let rust_plain = dir.join("rust-toolchain");
        if rust_plain.exists() {
            return Some(rust_plain);
        }
        current = dir.parent();
    }
    None
}

pub(super) fn ensure_node_runtime(version: &str) -> Result<String> {
    let normalized = version.trim_start_matches('v');

    // A system executable is usable only when its reported version satisfies
    // the project pin. Merely finding `node` used to bypass the pin entirely.
    if let Some(selected) = matching_path_runtime("node", normalized) {
        return Ok(selected);
    }

    // Check OMG-managed Node
    let node_manager = NodeManager::new();
    let installed = node_manager
        .list_installed()
        .context("Failed to list installed Node.js versions")?;
    if let Some(selected) = installed
        .iter()
        .find_map(|version| matching_js_version(version, normalized))
    {
        return Ok(selected);
    }

    // Check nvm-managed Node
    if let Some(nvm_version) = nvm_resolve_version(normalized)? {
        return Ok(nvm_version);
    }

    let prompt = format!("Node.js '{normalized}' is missing. Install now?");
    if confirm_interactively(&prompt)? {
        let resolved = run_async(node_manager.resolve_alias(normalized))?;
        run_async(node_manager.install(&resolved))?;
        Ok(resolved)
    } else {
        anyhow::bail!("Node.js setup cancelled");
    }
}

fn ensure_bun_runtime(version: &str) -> Result<String> {
    let normalized = version.trim_start_matches('v');

    // Check the executable's version instead of treating any Bun on PATH as
    // a match for the project's pin.
    if let Some(selected) = matching_path_runtime("bun", normalized) {
        return Ok(selected);
    }

    // Check OMG-managed Bun
    let bun_manager = BunManager::new();
    let installed = bun_manager
        .list_installed()
        .context("Failed to list installed Bun versions")?;
    if let Some(selected) = installed
        .iter()
        .find_map(|version| matching_js_version(version, normalized))
    {
        return Ok(selected);
    }

    let prompt = format!("Bun '{normalized}' is missing. Install now?");
    if confirm_interactively(&prompt)? {
        let resolved = run_async(bun_manager.resolve_alias(normalized))?;
        run_async(bun_manager.install(&resolved))?;
        Ok(resolved)
    } else {
        anyhow::bail!("Bun setup cancelled");
    }
}

pub(super) fn matching_path_runtime(command: &str, requested: &str) -> Option<String> {
    let executable = which::which(command).ok()?.canonicalize().ok()?;
    let admission = crate::runtimes::security::admit_selected_path(
        command,
        executable.parent()?,
        crate::runtimes::security::ReviewMode::CachedOnly,
    )
    .ok()?;
    admission.verify_before_execution().ok()?;
    let output = Command::new(executable).arg("--version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    matching_js_version(std::str::from_utf8(&output.stdout).ok()?.trim(), requested)
}

pub(super) fn matching_js_version(actual: &str, requested: &str) -> Option<String> {
    // Hooks require a concrete directory for floating task defaults. Installed
    // versions are listed newest first. Never infer a named LTS from SemVer.
    if matches!(requested, "latest" | "lts") {
        let actual = actual.strip_prefix('v').unwrap_or(actual);
        return Version::parse(actual)
            .ok()?
            .pre
            .is_empty()
            .then(|| actual.to_owned());
    }
    if requested.starts_with("lts/") {
        return None;
    }
    runtime_version_satisfies(actual, requested).then(|| requested.to_owned())
}

fn is_floating_runtime_request(requested: &str) -> bool {
    let requested = requested.trim_start_matches('v');
    matches!(requested, "latest" | "lts") || requested.starts_with("lts/")
}

pub(super) fn runtime_version_satisfies(actual: &str, requested: &str) -> bool {
    let Ok(actual) = Version::parse(actual.trim_start_matches('v')) else {
        return false;
    };
    let requested = requested.trim_start_matches('v');
    if is_floating_runtime_request(requested) {
        return true;
    }
    VersionReq::parse(requested).is_ok_and(|requirement| requirement.matches(&actual))
}

fn nvm_resolve_version(version: &str) -> Result<Option<String>> {
    let nvm_dir = std::env::var_os("NVM_DIR")
        .map(PathBuf::from)
        .or_else(|| home::home_dir().map(|dir| dir.join(".nvm")));
    let Some(nvm_dir) = nvm_dir else {
        return Ok(None);
    };

    let resolved = match resolve_nvm_alias(&nvm_dir, version)? {
        Some(alias) => alias,
        None => version.to_string(),
    };
    let normalized = resolved.trim_start_matches('v');
    let bin_path = nvm_dir
        .join("versions/node")
        .join(format!("v{normalized}"))
        .join("bin");
    // An empty or partially installed bin directory cannot satisfy a runtime
    // requirement. Check this exact executable without falling back to PATH.
    Ok(which::which(bin_path.join("node"))
        .is_ok()
        .then(|| normalized.to_string()))
}

pub(super) fn resolve_nvm_alias(nvm_dir: &std::path::Path, alias: &str) -> Result<Option<String>> {
    crate::core::runtime_resolver::resolve_nvm_alias(nvm_dir, alias)
}

pub(super) fn ensure_js_package_manager(command: &str) -> Result<()> {
    let command = command.to_lowercase();
    if command != "pnpm" && command != "yarn" {
        return Ok(());
    }

    if find_in_path(&command).is_some() {
        return Ok(());
    }

    if find_in_path("corepack").is_none() {
        anyhow::bail!(
            "{command} is missing and corepack is unavailable. Install {command} or enable corepack."
        );
    }

    anyhow::bail!(
        "{command} is missing. Install it through the reviewed npm tool path: omg tool install {command}. Automatic corepack bootstrap cannot establish package advisory or signature admission."
    )
}
