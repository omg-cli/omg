//! Candidate generation for shell completion.

#[cfg(feature = "debian")]
use crate::core::env::distro::use_debian_backend;
#[cfg(feature = "debian")]
use crate::package_managers::apt_list_all_package_names;
use anyhow::{Context, Result};

// Const slices for completion - avoids allocation on every call
pub(super) const TOOL_COMMANDS: &[&str] =
    &["install", "list", "remove", "update", "search", "registry"];
const ENV_COMMANDS: &[&str] = &["export", "plan", "capture", "check", "share", "sync"];
const NEW_TEMPLATES: &[&str] = &["rust", "react", "node", "python", "go"];
const SHELL_COMPLETIONS: &[&str] = &["bash", "zsh", "fish", "powershell", "elvish"];

pub async fn complete(_shell: &str, current: &str, last: &str, full: Option<&str>) -> Result<()> {
    let engine = crate::core::completion::CompletionEngine::new();

    let full = full.unwrap_or_default();
    let root = full
        .split_whitespace()
        .skip(1)
        .find(|word| !word.starts_with('-'));
    let in_tool = root == Some("tool");
    let in_env = root == Some("env");
    let last = package_completion_command(root, last);

    // Fast path: empty current means show top suggestions only (limit 50 for speed)
    let limit = if current.is_empty() { 50 } else { 200 };

    let suggestions = match last {
        "install" | "i" | "info" => {
            let mut results = complete_package_names(&engine, current, last, in_tool).await?;
            results.truncate(limit);
            results
        }
        "remove" | "r" => {
            let mut results = if in_tool {
                complete_installed_tools(&engine, current, false)?
            } else {
                complete_installed_packages(&engine, current)?
            };
            results.truncate(limit);
            results
        }
        "use" | "sy" | "ls" | "list" | "which" => complete_runtime_names(&engine, current),
        "tool" => complete_static_candidates(&engine, current, TOOL_COMMANDS),
        "env" => complete_static_candidates(&engine, current, ENV_COMMANDS),
        "run" => complete_task_names(&engine, current)?,
        "new" => complete_static_candidates(&engine, current, NEW_TEMPLATES),
        "completions" => complete_static_candidates(&engine, current, SHELL_COMPLETIONS),
        _ => {
            let mut results = complete_fallback(&engine, current, last, in_tool, in_env)?;
            results.truncate(limit);
            results
        }
    };

    for suggestion in suggestions {
        // The shell inserts completion output into the user's command line
        // verbatim (`COMPREPLY` in bash, `compadd` in zsh), and this text can
        // originate in untrusted project files (`.nvmrc`, `package.json`
        // scripts) or remote metadata. Emit only plain words so a crafted value
        // can never become a live shell construct such as `$(…)`.
        if is_safe_completion(&suggestion) {
            println!("{suggestion}");
        }
    }
    Ok(())
}

/// Whether a completion suggestion is safe to hand to a shell verbatim.
///
/// Deliberately excludes every shell metacharacter — `$`, backticks, quotes,
/// semicolons, pipes, redirections, globs, whitespace and control characters —
/// so a suggestion can only ever expand to a single literal word.
pub(super) fn is_safe_completion(suggestion: &str) -> bool {
    !suggestion.is_empty()
        && suggestion.len() <= 512
        && suggestion.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '.' | '_' | '+' | '@' | '/' | ':' | '-' | '=')
        })
}

fn package_completion_command<'a>(root: Option<&'a str>, last: &'a str) -> &'a str {
    match root {
        Some(command @ ("install" | "i" | "remove" | "r" | "info")) => command,
        _ => last,
    }
}

/// Complete package names for install/remove/info commands
async fn complete_package_names(
    engine: &crate::core::completion::CompletionEngine,
    current: &str,
    last: &str,
    in_tool: bool,
) -> Result<Vec<String>> {
    // Handle tool subcommands
    if in_tool && last == "install" {
        return Ok(engine.fuzzy_match(current, crate::cli::tool::registry_tool_names()));
    }
    if !current.is_empty() {
        #[cfg(unix)]
        if let Ok(mut client) = crate::core::client::DaemonClient::connect().await
            && let Ok(suggestions) = client.suggest(current, Some(200)).await
            && !suggestions.is_empty()
        {
            return Ok(suggestions);
        }
    }
    Ok(engine.fuzzy_match(current, available_package_names().await?))
}

pub(crate) async fn available_package_names() -> Result<Vec<String>> {
    let backend = crate::package_managers::resolve_backend()?;
    // Official lookup failures fail closed; AUR names remain optional enrichment.
    let names = if matches!(
        backend,
        crate::package_managers::Backend::Fedora
            | crate::package_managers::Backend::MacOS
            | crate::package_managers::Backend::Mock
    ) {
        crate::package_managers::get_package_manager()?
            .package_index()
            .await?
            .into_iter()
            .map(|package| package.name)
            .collect()
    } else {
        tokio::task::spawn_blocking(official_package_names).await??
    };
    let names = catalog_completion_names(backend, names);

    // Mock Arch completion can consume its isolated cache but never refresh it.
    #[cfg(feature = "arch")]
    let names = {
        let aur_names = if backend == crate::package_managers::Backend::Arch {
            crate::core::completion::CompletionEngine::new()
                .get_aur_package_names()
                .await
                .ok()
        } else if backend == crate::package_managers::Backend::Mock
            && crate::core::env::distro::detect_distro() == crate::core::env::distro::Distro::Arch
        {
            crate::core::completion::CompletionEngine::cached_aur_package_names()
        } else {
            None
        };
        let mut names = names;
        if let Some(aur_names) = aur_names {
            names.extend(aur_names);
            names.sort();
            names.dedup();
        }
        names
    };

    #[cfg(not(feature = "arch"))]
    let _ = backend;

    Ok(names)
}

pub(super) fn catalog_completion_names(
    backend: crate::package_managers::Backend,
    mut names: Vec<String>,
) -> Vec<String> {
    if backend == crate::package_managers::Backend::Fedora {
        names.sort_unstable();
        names.dedup();
    }
    names
}

/// Complete installed package names for remove command
fn complete_installed_packages(
    engine: &crate::core::completion::CompletionEngine,
    current: &str,
) -> Result<Vec<String>> {
    let names = get_installed_package_names()?;
    Ok(engine.fuzzy_match(current, names))
}

fn complete_installed_tools(
    engine: &crate::core::completion::CompletionEngine,
    current: &str,
    include_all: bool,
) -> Result<Vec<String>> {
    let mut names = crate::cli::tool::installed_tool_names()?;
    if include_all {
        names.push("all".to_string());
    }
    Ok(engine.fuzzy_match(current, names))
}

/// Get installed package names for remove completion
#[allow(
    clippy::needless_return,
    reason = "additive backend feature branches return before compiled fallbacks"
)]
fn get_installed_package_names() -> Result<Vec<String>> {
    let backend = crate::package_managers::resolve_backend()?;
    if matches!(
        backend,
        crate::package_managers::Backend::Fedora
            | crate::package_managers::Backend::MacOS
            | crate::package_managers::Backend::Mock
    ) {
        return crate::package_managers::list_installed_fast()
            .map(|installed| {
                catalog_completion_names(
                    backend,
                    installed.into_iter().map(|package| package.name).collect(),
                )
            })
            .context("Failed to list installed packages for completion");
    }
    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    if crate::core::env::distro::is_debian_like() {
        return crate::package_managers::debian_db::list_installed_fast()
            .map(|installed| installed.into_iter().map(|pkg| pkg.name).collect())
            .context("Failed to list installed packages for completion");
    }

    #[cfg(feature = "arch")]
    {
        #[allow(
            clippy::needless_return,
            reason = "required when additive backend features compile later fallback blocks"
        )]
        return crate::package_managers::list_installed_fast()
            .map(|installed| installed.into_iter().map(|pkg| pkg.name).collect())
            .context("Failed to list installed packages for completion");
    }

    #[cfg(all(
        any(feature = "debian", feature = "debian-pure"),
        not(feature = "arch")
    ))]
    {
        return crate::package_managers::debian_db::list_installed_fast()
            .map(|installed| installed.into_iter().map(|pkg| pkg.name).collect())
            .context("Failed to list installed packages for completion");
    }

    #[cfg(not(any(feature = "arch", feature = "debian", feature = "debian-pure")))]
    package_completion_requires_backend()
}

/// Read the complete local catalog, not a capped daemon search result.
#[allow(
    clippy::needless_return,
    reason = "additive backend feature branches return before compiled fallbacks"
)]
fn official_package_names() -> Result<Vec<String>> {
    let backend = crate::package_managers::resolve_backend()?;
    anyhow::ensure!(
        matches!(
            backend,
            crate::package_managers::Backend::Arch | crate::package_managers::Backend::Debian
        ),
        "This backend has no ALPM or APT package-name reader"
    );
    #[cfg(feature = "debian")]
    if use_debian_backend() {
        return apt_list_all_package_names()
            .context("Failed to list official package names for completion");
    }

    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    if crate::core::env::distro::is_debian_like() {
        return crate::package_managers::debian_db::search_fast("")
            .map(|packages| packages.into_iter().map(|pkg| pkg.name).collect())
            .context("Failed to list official package names for completion");
    }

    #[cfg(feature = "arch")]
    return crate::package_managers::alpm_direct::list_all_package_names()
        .context("Failed to list official package names for completion");

    #[cfg(all(feature = "debian", not(feature = "arch")))]
    return apt_list_all_package_names()
        .context("Failed to list official package names for completion");

    #[cfg(all(
        feature = "debian-pure",
        not(feature = "arch"),
        not(feature = "debian")
    ))]
    {
        return crate::package_managers::debian_db::search_fast("")
            .map(|packages| packages.into_iter().map(|pkg| pkg.name).collect())
            .context("Failed to list official package names for completion");
    }

    #[cfg(not(any(feature = "arch", feature = "debian", feature = "debian-pure")))]
    package_completion_requires_backend()
}

#[cfg(any(
    not(any(feature = "arch", feature = "debian", feature = "debian-pure")),
    test
))]
pub(super) fn package_completion_requires_backend() -> Result<Vec<String>> {
    anyhow::bail!(
        "Package name completion is not available without an Arch or Debian package backend"
    )
}

/// Complete runtime names
#[inline]
fn complete_runtime_names(
    engine: &crate::core::completion::CompletionEngine,
    current: &str,
) -> Vec<String> {
    let runtimes = crate::cli::runtimes::known_runtimes().unwrap_or_else(|error| {
        tracing::debug!("Failed to list supported runtimes for completion: {error}");
        crate::runtimes::SUPPORTED_RUNTIMES
            .iter()
            .map(std::string::ToString::to_string)
            .collect()
    });
    engine.fuzzy_match(current, runtimes)
}

fn complete_static_candidates(
    engine: &crate::core::completion::CompletionEngine,
    current: &str,
    candidates: &[&str],
) -> Vec<String> {
    engine.fuzzy_match(
        current,
        candidates.iter().map(ToString::to_string).collect(),
    )
}

/// Complete task runner task names
#[inline]
fn complete_task_names(
    engine: &crate::core::completion::CompletionEngine,
    current: &str,
) -> Result<Vec<String>> {
    let tasks = crate::core::task_runner::detect_tasks()
        .context("Failed to detect project tasks for completion")?;
    let names = tasks.into_iter().map(|task| task.name).collect();
    Ok(engine.fuzzy_match(current, names))
}

/// Fallback completion for runtime versions and other contexts
fn complete_fallback(
    engine: &crate::core::completion::CompletionEngine,
    current: &str,
    last: &str,
    in_tool: bool,
    in_env: bool,
) -> Result<Vec<String>> {
    // Check if completing runtime version (e.g., 'omg use node <TAB>')
    if crate::cli::runtimes::known_runtimes()
        .unwrap_or_else(|_| {
            crate::runtimes::SUPPORTED_RUNTIMES
                .iter()
                .map(std::string::ToString::to_string)
                .collect()
        })
        .iter()
        .any(|rt| rt == last)
    {
        return complete_runtime_versions(engine, current, last);
    }

    // Fallback to tool/env subcommands if in those contexts.
    if in_env {
        return Ok(complete_static_candidates(engine, current, ENV_COMMANDS));
    }
    if in_tool && last == "update" {
        return complete_installed_tools(engine, current, true);
    }
    if in_tool {
        return Ok(complete_static_candidates(engine, current, TOOL_COMMANDS));
    }

    Ok(Vec::new())
}

/// Complete runtime version numbers
pub(super) fn complete_runtime_versions(
    engine: &crate::core::completion::CompletionEngine,
    current: &str,
    runtime: &str,
) -> Result<Vec<String>> {
    // Priority 1: Context awareness (package.json, .nvmrc, etc.)
    let mut suggestions = engine.probe_context(runtime)?;

    // Priority 2: Installed versions
    let data_dir = crate::core::paths::data_dir();
    let runtime_dir = data_dir.join("versions").join(runtime);
    let installed_versions = crate::runtimes::common::list_installed_versions(&runtime_dir)
        .with_context(|| format!("Failed to list installed {runtime} versions for completion"))?;

    suggestions.extend(installed_versions);
    let mut seen = std::collections::HashSet::new();
    suggestions.retain(|suggestion| seen.insert(suggestion.clone()));
    Ok(engine.fuzzy_match(current, suggestions))
}

#[cfg(test)]
mod tests {
    use super::{complete_fallback, complete_package_names, package_completion_command};
    use crate::core::completion::CompletionEngine;

    #[test]
    fn package_arguments_named_like_commands_keep_the_root_operation() {
        for (root, last) in [("remove", "install"), ("r", "tool"), ("info", "node")] {
            assert_eq!(package_completion_command(Some(root), last), root);
        }
        assert_eq!(package_completion_command(Some("tool"), "remove"), "remove");
        assert_eq!(package_completion_command(None, "info"), "info");
    }

    #[test]
    fn fallback_filters_the_current_word_within_the_active_command() -> anyhow::Result<()> {
        let engine = CompletionEngine::new();
        let mut env = complete_fallback(&engine, "RE", "--quiet", false, true)?;
        env.sort_unstable();
        assert_eq!(env, ["capture", "share"]);
        let tools = complete_fallback(&engine, "RE", "--quiet", true, false)?;
        assert_eq!(tools, ["remove", "registry"]);
        assert!(complete_fallback(&engine, "RE", "--quiet", false, false)?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn tool_install_ranks_the_alias_before_its_fuzzy_match() -> anyhow::Result<()> {
        let engine = CompletionEngine::new();
        let names = complete_package_names(&engine, "rg", "install", true).await?;
        assert_eq!(names.first().map(String::as_str), Some("rg"));
        assert!(names.iter().any(|name| name == "ripgrep"));
        Ok(())
    }
}
