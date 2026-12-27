//! Command implementations for OMG CLI
//!
//! Uses direct libalpm access for 10-100x faster queries.

use anyhow::{Context, Result};
use std::process::{Command, Stdio};

#[cfg(feature = "arch")]
use crate::package_managers::PackageManager;
#[cfg(feature = "debian")]
use crate::package_managers::{apt_get_system_status, apt_list_all_package_names};

use crate::cli::{TransactionTypeFilter, style, ui};
use crate::core::env::distro::use_debian_backend;
use dialoguer::{Confirm, Select};

#[cfg(feature = "arch")]
use crate::package_managers::get_system_status;

fn subcommand_names(parent: &str) -> Vec<String> {
    use clap::CommandFactory as _;

    crate::cli::Cli::command()
        .find_subcommand(parent)
        .map(|command| {
            command
                .get_subcommands()
                .filter(|subcommand| !subcommand.is_hide_set())
                .map(|subcommand| subcommand.get_name().to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn value_enum_names<T: clap::ValueEnum>() -> Vec<String> {
    T::value_variants()
        .iter()
        .filter_map(|variant| {
            variant
                .to_possible_value()
                .map(|value| value.get_name().to_string())
        })
        .collect()
}

fn tool_command_names() -> &'static [String] {
    static NAMES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    NAMES.get_or_init(|| subcommand_names("tool"))
}

fn env_command_names() -> &'static [String] {
    static NAMES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    NAMES.get_or_init(|| subcommand_names("env"))
}

fn new_template_names() -> &'static [String] {
    static NAMES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    NAMES.get_or_init(value_enum_names::<crate::cli::args::ProjectStack>)
}

fn shell_completion_names() -> &'static [String] {
    static NAMES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    NAMES.get_or_init(value_enum_names::<crate::cli::ShellKind>)
}

/// Convert runtime internal name to human-readable display label.
///
/// Maps short names like "node" to proper branding like "Node.js".
#[inline]
#[must_use]
fn runtime_display_name(name: &str) -> &str {
    match name {
        "node" => "Node.js",
        "python" => "Python",
        "rust" => "Rust",
        "go" => "Go",
        "bun" => "Bun",
        "java" => "Java",
        "ruby" => "Ruby",
        _ => name,
    }
}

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
        "list" | "registry" if in_tool => Vec::new(),
        "search" if in_tool => engine.fuzzy_match(current, crate::cli::tool::registry_tool_names()),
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
        "use" | "ls" | "list" | "which" => complete_runtime_names(&engine, current),
        "tool" => complete_static_candidates(&engine, current, tool_command_names()),
        "env" => complete_static_candidates(&engine, current, env_command_names()),
        "run" => complete_task_names(&engine, current)?,
        "new" | "create" => complete_static_candidates(&engine, current, new_template_names()),
        "completions" => complete_static_candidates(&engine, current, shell_completion_names()),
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
fn is_safe_completion(suggestion: &str) -> bool {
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
            names.sort_unstable();
            names.dedup();
        }
        names
    };

    Ok(names)
}

fn catalog_completion_names(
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
        crate::package_managers::list_installed_fast()
            .map(|installed| installed.into_iter().map(|pkg| pkg.name).collect())
            .context("Failed to list installed packages for completion")
    }

    #[cfg(all(
        any(feature = "debian", feature = "debian-pure"),
        not(feature = "arch")
    ))]
    {
        crate::package_managers::debian_db::list_installed_fast()
            .map(|installed| installed.into_iter().map(|pkg| pkg.name).collect())
            .context("Failed to list installed packages for completion")
    }

    #[cfg(not(any(feature = "arch", feature = "debian", feature = "debian-pure")))]
    package_completion_requires_backend()
}

/// Read the complete local catalog, not a capped daemon search result.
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
    {
        crate::package_managers::alpm_direct::list_all_package_names()
            .context("Failed to list official package names for completion")
    }

    #[cfg(all(feature = "debian", not(feature = "arch")))]
    {
        apt_list_all_package_names().context("Failed to list official package names for completion")
    }

    #[cfg(all(
        feature = "debian-pure",
        not(feature = "arch"),
        not(feature = "debian")
    ))]
    {
        crate::package_managers::debian_db::search_fast("")
            .map(|packages| packages.into_iter().map(|pkg| pkg.name).collect())
            .context("Failed to list official package names for completion")
    }

    #[cfg(not(any(feature = "arch", feature = "debian", feature = "debian-pure")))]
    package_completion_requires_backend()
}

#[cfg(any(
    not(any(feature = "arch", feature = "debian", feature = "debian-pure")),
    test
))]
fn package_completion_requires_backend() -> Result<Vec<String>> {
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
    candidates: &[String],
) -> Vec<String> {
    engine.fuzzy_match(current, candidates.to_vec())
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
        return Ok(complete_static_candidates(
            engine,
            current,
            env_command_names(),
        ));
    }
    if in_tool && last == "update" {
        return complete_installed_tools(engine, current, true);
    }
    if in_tool {
        return Ok(complete_static_candidates(
            engine,
            current,
            tool_command_names(),
        ));
    }

    Ok(Vec::new())
}

/// Complete runtime version numbers
fn complete_runtime_versions(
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

type StatusSnapshot = (
    usize,
    usize,
    usize,
    usize,
    Option<(usize, usize)>,
    Option<Vec<(String, String)>>,
);

/// Read a status snapshot, failing closed when the underlying lookup fails.
/// A missing daemon or binary cache falls back to a direct query, but a failed
/// direct query is an error rather than a fake "healthy" zero report.
fn read_status_snapshot() -> Result<StatusSnapshot> {
    let backend = crate::package_managers::resolve_backend()?;
    // Use the same isolated fixture as JSON and async status. Native fast
    // readers may provide their own fixed test records and must not override
    // the explicit adapter (or read a real daemon cache in root-run tests).
    if matches!(
        backend,
        crate::package_managers::Backend::Mock | crate::package_managers::Backend::MacOS
    ) {
        let counts = crate::package_managers::get_system_status()?;
        return Ok((counts.0, counts.1, counts.2, counts.3, None, None));
    }

    // ULTRA FAST: Try binary status file first (zero IPC, sub-ms). The path is
    // environment-selected, so read through the same parent-directory
    // validation the daemon applies before binding (csf_fdd4999c).
    if let Some(fast) = crate::core::fast_status::FastStatus::read_default() {
        return Ok((
            fast.total_packages as usize,
            fast.explicit_packages as usize,
            fast.orphan_packages as usize,
            fast.updates_available as usize,
            None,
            None,
        ));
    }

    if use_debian_backend() {
        #[cfg(feature = "debian")]
        {
            let s = apt_get_system_status().context("Failed to query system status from apt")?;
            return Ok((s.0, s.1, s.2, s.3, None, None));
        }
        #[cfg(not(feature = "debian"))]
        {
            anyhow::bail!("Debian backend is not compiled in");
        }
    }

    // Try the daemon on Unix, then fall back to the platform's direct query.
    #[cfg(unix)]
    if let Ok(mut client) = crate::core::client::SyncDaemonClient::acquire()
        && let Ok(crate::daemon::protocol::ResponseResult::Status(res)) =
            client.call(&crate::daemon::protocol::Request::Status { id: 0 })
    {
        return Ok((
            res.total_packages,
            res.explicit_packages,
            res.orphan_packages,
            res.updates_available,
            res.scanned_vulnerability_summary(),
            Some(res.runtime_versions),
        ));
    }

    #[cfg(any(feature = "debian", feature = "debian-pure"))]
    if crate::core::env::distro::is_debian_like() {
        let s = crate::package_managers::debian_db::get_counts_fast()
            .context("Failed to query system status from the Debian package database")?;
        return Ok((s.0, s.1, s.2, s.3, None, None));
    }

    #[cfg(feature = "arch")]
    {
        let s = get_system_status().context("Failed to query system status via ALPM")?;
        Ok((s.0, s.1, s.2, s.3, None, None))
    }
    #[cfg(all(
        any(feature = "debian", feature = "debian-pure"),
        not(feature = "arch")
    ))]
    {
        let s = crate::package_managers::debian_db::get_counts_fast()
            .context("Failed to query system status from the Debian package database")?;
        Ok((s.0, s.1, s.2, s.3, None, None))
    }
    #[cfg(not(any(feature = "arch", feature = "debian", feature = "debian-pure")))]
    status_requires_backend()
}

#[cfg(any(
    not(any(feature = "arch", feature = "debian", feature = "debian-pure")),
    test
))]
fn status_requires_backend() -> Result<StatusSnapshot> {
    anyhow::bail!("No supported package manager backend available")
}

pub fn status_sync() -> Result<()> {
    status_sync_with_fast(false)
}

pub fn status_sync_with_fast(fast: bool) -> Result<()> {
    #[cfg(all(unix, feature = "fedora"))]
    if matches!(
        crate::package_managers::resolve_backend(),
        Ok(crate::package_managers::Backend::Fedora)
    ) {
        return crate::cli::tea::async_bridge::run_blocking_future(crate::cli::packages::status(
            fast,
        ))?;
    }

    let (total, explicit, orphans, updates, security_vulnerabilities, cached_runtimes) =
        read_status_snapshot()?;

    let report = crate::cli::tea::StatusData {
        total_packages: total,
        explicit_packages: explicit,
        orphan_packages: orphans,
        updates_available: updates,
        fast_mode: fast,
        advisory_coverage: security_vulnerabilities,
        ..crate::cli::tea::StatusData::default()
    };
    print_system_status(
        &report,
        cached_runtimes,
        #[cfg(unix)]
        false,
    );
    Ok(())
}

pub(super) fn print_system_status(
    report: &crate::cli::tea::StatusData,
    cached_runtimes: Option<Vec<(String, String)>>,
    #[cfg(unix)] confirmed_running: bool,
) {
    print!("{}", report.render());

    // Daemon status: a stale socket node is not a running daemon.
    #[cfg(unix)]
    {
        let running = confirmed_running
            || crate::core::client::SyncDaemonClient::acquire()
                .and_then(|mut client| client.ping())
                .is_ok();
        if running {
            println!(
                "  {} {}",
                style::emphasis("Daemon"),
                style::positive("Running")
            );
        } else {
            println!("  {} {}", style::emphasis("Daemon"), style::dim("Offline"));
        }
    }

    // Runtimes - INSTANT FROM CACHE (Unix only, from daemon)
    #[cfg(unix)]
    {
        let versions = cached_runtimes.unwrap_or_else(|| {
            crate::runtimes::SUPPORTED_RUNTIMES
                .iter()
                .filter_map(|name| {
                    crate::runtimes::probe_version(name)
                        .map(|version| ((*name).to_string(), version))
                })
                .collect()
        });
        if !versions.is_empty() {
            println!("\n  {}", style::emphasis("Runtimes"));
            for (name, version) in &versions {
                println!(
                    "    {} {}",
                    style::sanitize_terminal_text(runtime_display_name(name)),
                    style::sanitize_terminal_text(version)
                );
            }
        }
    }

    #[cfg(not(unix))]
    let _ = cached_runtimes;

    if report.advisory_coverage != Some((0, 0)) {
        println!(
            "\n  Check vulnerabilities with {}",
            style::accent("omg audit")
        );
    }

    println!();
}

/// Show system metrics in Prometheus format
#[cfg(unix)]
pub async fn metrics() -> Result<()> {
    let response = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let mut client = crate::core::client::DaemonClient::connect().await.context(
            "Daemon not running. Performance metrics require the daemon (start it with: omg daemon)",
        )?;
        client
            .call(crate::daemon::protocol::Request::Metrics { id: 0 })
            .await
    })
    .await
    .context("Timed out waiting for daemon metrics")??;

    match response {
        crate::daemon::protocol::ResponseResult::Metrics(snapshot) => {
            // Output in Prometheus text format
            println!("# HELP omg_requests_total Total number of requests handled");
            println!("# TYPE omg_requests_total counter");
            println!("omg_requests_total {}", snapshot.requests_total);

            println!("# HELP omg_requests_failed_total Total number of failed requests");
            println!("# TYPE omg_requests_failed_total counter");
            println!("omg_requests_failed_total {}", snapshot.requests_failed);

            println!("# HELP omg_rate_limit_hits_total Total number of rate limit exceeded events");
            println!("# TYPE omg_rate_limit_hits_total counter");
            println!("omg_rate_limit_hits_total {}", snapshot.rate_limit_hits);

            println!(
                "# HELP omg_validation_failures_total Total number of input validation failures"
            );
            println!("# TYPE omg_validation_failures_total counter");
            println!(
                "omg_validation_failures_total {}",
                snapshot.validation_failures
            );

            println!("# HELP omg_active_connections Number of currently active client connections");
            println!("# TYPE omg_active_connections gauge");
            println!("omg_active_connections {}", snapshot.active_connections);

            println!(
                "# HELP omg_security_audit_requests_total Total number of security audits performed"
            );
            println!("# TYPE omg_security_audit_requests_total counter");
            println!(
                "omg_security_audit_requests_total {}",
                snapshot.security_audit_requests
            );

            println!(
                "# HELP omg_search_requests_total Package search requests handled by the daemon"
            );
            println!("# TYPE omg_search_requests_total counter");
            println!("omg_search_requests_total {}", snapshot.search_requests);

            println!("# HELP omg_info_requests_total Package info requests handled by the daemon");
            println!("# TYPE omg_info_requests_total counter");
            println!("omg_info_requests_total {}", snapshot.info_requests);

            println!("# HELP omg_bytes_received_total Total bytes received by daemon");
            println!("# TYPE omg_bytes_received_total counter");
            println!("omg_bytes_received_total {}", snapshot.bytes_received);

            println!("# HELP omg_bytes_sent_total Total bytes sent by daemon");
            println!("# TYPE omg_bytes_sent_total counter");
            println!("omg_bytes_sent_total {}", snapshot.bytes_sent);
        }
        _ => anyhow::bail!("Unexpected response from daemon"),
    }
    Ok(())
}

#[cfg(unix)]
fn detach_daemon_process(command: &mut Command) {
    use std::os::unix::process::CommandExt as _;

    command.stdin(Stdio::null()).process_group(0);
}

#[cfg(unix)]
fn format_daemon_already_running(socket_path: &std::path::Path) -> String {
    format!(
        "{} Daemon is already running at {}",
        style::success("✓"),
        style::sanitize_terminal_text(&socket_path.display().to_string())
    )
}

/// Start the daemon
#[cfg(unix)]
pub fn daemon(foreground: bool) -> Result<()> {
    let socket_path = crate::core::client::default_socket_path();
    daemon_at(&socket_path, foreground)
}

#[cfg(unix)]
fn daemon_at(socket_path: &std::path::Path, foreground: bool) -> Result<()> {
    let socket_path = socket_path.to_path_buf();
    if let Ok(mut client) = crate::core::client::SyncDaemonClient::acquire_at(
        &socket_path,
        std::time::Duration::from_secs(5),
    ) && client.ping().is_ok()
    {
        println!("{}", format_daemon_already_running(&socket_path));
        return Ok(());
    }

    if foreground {
        // Honor --foreground: run omgd with inherited stdio and wait for it,
        // mirroring running `omgd` directly in the terminal.
        let mut command = Command::new(resolve_omgd_path()?);
        return run_daemon_foreground(&mut command);
    }

    {
        // SECURITY: never unlink the socket from the launcher. A live but
        // momentarily unresponsive daemon would lose its listening pathname,
        // and the replacement omgd would then fail its singleton lock —
        // leaving the original daemon unreachable. omgd itself verifies
        // staleness (type + ownership) under the singleton lock before any
        // removal.

        // Start daemon in background
        // Prefer the omgd binary next to the current executable
        // (ensures version match), falling back only to a root-controlled
        // system path.
        let omgd_path = resolve_omgd_path()?;

        let mut command = Command::new(omgd_path);
        command
            .arg("--")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        detach_daemon_process(&mut command);
        let status = command.spawn();

        let spawn = status.map(|_| ()).map_err(|e| e.to_string());
        // Poll for daemon readiness: 30 attempts × 100ms = 3 seconds max.
        // The daemon needs time to build its in-memory index and bind the socket,
        // which can take >500ms on large package databases.
        // NOTE: this is an intentional short synchronous block on the CLI's own
        // current-thread runtime; the command does nothing else while waiting and
        // the process exits right after, so no other task is starved.
        let ready = if spawn.is_ok() {
            crate::core::client::wait_for_daemon_ready(
                &socket_path,
                30,
                std::time::Duration::from_millis(100),
            )
        } else {
            false
        };

        daemon_start_result(spawn, ready, socket_path.exists())
    }
}

/// Resolve the omgd binary to launch without consulting the caller's PATH.
#[cfg(unix)]
fn resolve_omgd_path() -> Result<std::path::PathBuf> {
    resolve_omgd_path_from(crate::core::paths::sibling_binary("omgd"), || {
        crate::core::privilege::root_controlled_program_path("omgd")
            .context("omgd is not installed beside omg or in a root-controlled system path")
    })
}

#[cfg(unix)]
fn resolve_omgd_path_from(
    sibling: Option<std::path::PathBuf>,
    trusted: impl FnOnce() -> Result<std::path::PathBuf>,
) -> Result<std::path::PathBuf> {
    sibling.map_or_else(trusted, Ok)
}

/// Run omgd in the foreground with inherited stdio, blocking until it exits.
#[cfg(unix)]
fn run_daemon_foreground(command: &mut Command) -> Result<()> {
    let status = command
        .status()
        .map_err(|e| anyhow::anyhow!("Failed to start daemon: {e}"))?;
    foreground_exit_result(status)
}

/// Map the foreground daemon's exit status to a CLI result: a nonzero exit
/// must surface as an error (nonzero CLI exit), never a silent success.
#[cfg(unix)]
fn foreground_exit_result(status: std::process::ExitStatus) -> Result<()> {
    if status.success() {
        Ok(())
    } else {
        anyhow::bail!("daemon exited with {status}")
    }
}

#[cfg(unix)]
fn daemon_start_result(spawn: Result<(), String>, ready: bool, socket_exists: bool) -> Result<()> {
    // Failure branches report through the error return only; the top-level
    // error handler prints it once (no duplicate println+bail reporting).
    match spawn {
        Ok(()) if ready => {
            println!("{} Daemon started", style::success("✓"));
            Ok(())
        }
        Ok(()) if socket_exists => {
            anyhow::bail!("Daemon started but not responding (check logs)")
        }
        Ok(()) => {
            anyhow::bail!("Daemon started but socket not created (check logs)")
        }
        Err(e) => {
            anyhow::bail!("Failed to start daemon: {e}")
        }
    }
}

#[cfg(all(test, unix))]
mod daemon_start_tests {
    use super::{
        daemon_start_result, detach_daemon_process, foreground_exit_result, resolve_omgd_path_from,
        run_daemon_foreground,
    };
    use anyhow::anyhow;
    use std::path::PathBuf;
    use std::process::Command;

    #[test]
    fn daemon_path_prefers_the_sibling_binary() {
        let sibling = PathBuf::from("/opt/omg/bin/omgd");
        let resolved = resolve_omgd_path_from(Some(sibling.clone()), || {
            Err(anyhow!("trusted lookup must not run"))
        })
        .expect("sibling path");
        assert_eq!(resolved, sibling);
    }

    #[test]
    fn daemon_path_fails_closed_when_no_trusted_binary_exists() {
        let error = resolve_omgd_path_from(None, || Err(anyhow!("no trusted omgd")))
            .expect_err("ambient PATH must not be used as a fallback");
        assert!(error.to_string().contains("no trusted omgd"));
    }

    #[test]
    fn daemon_child_starts_in_its_own_process_group() {
        let directory = tempfile::tempdir().expect("tempdir");
        let output = directory.path().join("process-group");
        let mut command = std::process::Command::new("sh");
        command
            .args([
                "-c",
                "printf '%s %s' \"$$\" \"$(ps -o pgid= -p $$ | tr -d ' ')\" > \"$OMG_TEST_OUTPUT\"",
            ])
            .env("OMG_TEST_OUTPUT", &output);
        detach_daemon_process(&mut command);

        let status = command.status().expect("spawn process-group probe");
        assert!(status.success());
        let result = std::fs::read_to_string(output).expect("read process-group probe");
        let fields = result.split_whitespace().collect::<Vec<_>>();
        assert_eq!(fields.len(), 2, "unexpected probe output: {result:?}");
        assert_eq!(
            fields[0], fields[1],
            "child PID must equal its process group"
        );
    }

    #[test]
    fn foreground_success_is_ok() {
        use std::os::unix::process::ExitStatusExt as _;

        let status = std::process::ExitStatus::from_raw(0);
        assert!(foreground_exit_result(status).is_ok());
    }

    #[test]
    fn foreground_child_failure_is_an_error_not_silent_success() {
        let mut command = Command::new("sh");
        command.args(["-c", "exit 23"]);
        let result = run_daemon_foreground(&mut command);
        assert!(
            result.is_err(),
            "a foreground daemon that exits nonzero must fail the CLI"
        );
        let error = result.unwrap_err().to_string();
        assert!(
            error.contains("daemon exited") && error.contains("23"),
            "error must name the daemon exit: {error}"
        );
    }

    #[test]
    fn foreground_signal_termination_is_an_error() {
        let mut command = Command::new("sh");
        command.args(["-c", "kill -TERM $$"]);
        let error = run_daemon_foreground(&mut command)
            .expect_err("a terminated child must not report success")
            .to_string();
        assert!(
            error.contains("daemon exited") && error.contains("signal"),
            "{error}"
        );
    }

    #[test]
    fn foreground_spawn_failure_is_an_error() {
        let mut command = Command::new("/nonexistent/omgd-should-not-exist");
        let result = run_daemon_foreground(&mut command);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Failed to start daemon"),
            "spawn failure must surface the clear daemon-start error"
        );
    }

    #[test]
    fn spawn_failure_returns_err() {
        let result = daemon_start_result(Err("omgd not found".to_string()), false, false);
        assert!(
            result.is_err(),
            "failed daemon spawn must be a CLI error so the process exits non-zero"
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Failed to start daemon: omgd not found"),
            "original spawn error must be preserved"
        );
    }

    #[test]
    fn not_ready_returns_err() {
        let result = daemon_start_result(Ok(()), false, true);
        assert!(
            result.is_err(),
            "a daemon that never becomes ready must be a CLI error"
        );
        assert!(
            result.unwrap_err().to_string().contains("not responding"),
            "not-ready error must describe the failure"
        );
    }

    #[test]
    fn socket_missing_returns_err() {
        let result = daemon_start_result(Ok(()), false, false);
        assert!(
            result.is_err(),
            "a daemon that never creates its socket must be a CLI error"
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("socket not created"),
            "missing-socket error must describe the failure"
        );
    }

    #[test]
    fn ready_returns_ok() {
        assert!(
            daemon_start_result(Ok(()), true, true).is_ok(),
            "a ready daemon is a successful start"
        );
    }
}

/// First 8 characters of a transaction ID, tolerating shorter persisted IDs.
fn short_id(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

pub fn history(
    limit: usize,
    search: Option<&str>,
    transaction_type: Option<TransactionTypeFilter>,
    from: Option<&str>,
    to: Option<&str>,
    json: bool,
) -> Result<()> {
    let history_mgr = crate::core::history::HistoryManager::new()?;
    let entries = history_mgr.load()?;

    let type_filter = transaction_type.map(|filter| match filter {
        TransactionTypeFilter::Install => crate::core::history::TransactionType::Install,
        TransactionTypeFilter::Remove => crate::core::history::TransactionType::Remove,
        TransactionTypeFilter::Update => crate::core::history::TransactionType::Update,
        TransactionTypeFilter::Sync => crate::core::history::TransactionType::Sync,
    });

    let parse_date = |value: &str| {
        jiff::civil::Date::strptime("%Y-%m-%d", value)
            .with_context(|| format!("Invalid date '{value}'; expected YYYY-MM-DD"))
    };
    let from_date = from.map(parse_date).transpose()?;
    let to_date = to.map(parse_date).transpose()?;
    let search_lower = search.map(str::to_lowercase);

    let tz = (from_date.is_some() || to_date.is_some()).then(jiff::tz::TimeZone::system);

    // Filter entries
    let filtered: Vec<_> = entries
        .iter()
        .rev()
        .filter(|entry| {
            // Filter by transaction type
            if let Some(ref t) = type_filter
                && entry.transaction_type != *t
            {
                return false;
            }

            // Filter by search term (package name).
            if let Some(query_lower) = &search_lower {
                let matches = entry
                    .changes
                    .iter()
                    .any(|change| change.display_name().to_lowercase().contains(query_lower));
                if !matches {
                    return false;
                }
            }

            // Filter by date range
            if let Some(ref tz) = tz {
                let entry_date = entry.timestamp.to_zoned(tz.clone()).date();
                if let Some(ref from_d) = from_date
                    && entry_date < *from_d
                {
                    return false;
                }
                if let Some(ref to_d) = to_date
                    && entry_date > *to_d
                {
                    return false;
                }
            }

            true
        })
        .take(limit)
        .collect();

    if json {
        println!("{}", serde_json::to_string_pretty(&filtered)?);
        return Ok(());
    }

    let header = if search.is_some() || transaction_type.is_some() || from.is_some() || to.is_some()
    {
        "Transaction History (filtered)".to_string()
    } else {
        format!("Transaction History (last {limit})")
    };
    println!("{} {}\n", style::header("OMG"), header);

    if filtered.is_empty() {
        println!("  {}", style::dim("No matching transactions found"));
        if search.is_some() {
            println!(
                "  {}",
                style::dim("Try a different search term or remove filters.")
            );
        }
        return Ok(());
    }

    for entry in filtered {
        let timestamp = entry.timestamp.strftime("%Y-%m-%d %H:%M:%S");
        let status = if entry.success {
            style::success("✓")
        } else {
            style::error("✗")
        };

        println!(
            "{} {} [{}] - {} {}",
            status,
            style::dim(&timestamp.to_string()),
            style::info(&style::sanitize_terminal_text(short_id(&entry.id))),
            style::warning(&entry.transaction_type.to_string()),
            style::dim(&format!("({} changes)", entry.changes.len()))
        );

        // If searching, highlight matching packages.
        for change in &entry.changes {
            let name = crate::cli::style::sanitize_terminal_text(&change.display_name());
            let pkg_display = if let Some(ref query_lower) = search_lower {
                if name.to_lowercase().contains(query_lower) {
                    style::success(&name)
                } else {
                    style::package(&name)
                }
            } else {
                style::package(&name)
            };

            let old_version =
                style::sanitize_terminal_text(change.old_version.as_deref().unwrap_or("None"));
            let new_version =
                style::sanitize_terminal_text(change.new_version.as_deref().unwrap_or("None"));
            println!(
                "    {} {} {} → {}",
                style::arrow("→"),
                pkg_display,
                style::dim(&old_version),
                style::version(&new_version)
            );
        }
        println!();
    }

    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum RollbackAction {
    Restore {
        /// Official packages restorable from the pacman cache: (name, old version).
        official: Vec<(String, String)>,
        /// AUR packages to downgrade by rebuilding the historical commit from
        /// the AUR git history: (name, old version).
        rebuild_from_aur: Vec<(String, String)>,
    },
    /// Nothing to reverse (e.g. a database sync transaction).
    NothingToDo,
}

fn normalize_transaction_id(id: &str) -> Result<String> {
    let normalized = id.to_ascii_lowercase();
    let is_hex_prefix = (1..=32).contains(&normalized.len())
        && normalized
            .chars()
            .all(|character| character.is_ascii_hexdigit());
    let is_uuid = uuid::Uuid::parse_str(&normalized).is_ok();

    if !is_hex_prefix && !is_uuid {
        anyhow::bail!("Invalid transaction ID format");
    }

    Ok(normalized)
}

fn validate_rollback_consent(attended: bool, yes: bool) -> Result<()> {
    anyhow::ensure!(
        attended || yes,
        "This destructive command requires --yes flag in non-interactive mode.\n\n\
         For automation/CI, use: omg rollback <id> --yes\n\
         Or run in interactive mode to select a transaction."
    );
    Ok(())
}

fn rollback_action(transaction: &crate::core::history::Transaction) -> Result<RollbackAction> {
    anyhow::ensure!(
        transaction.success,
        "Cannot automatically roll back a failed or partially applied transaction"
    );

    match transaction.transaction_type {
        crate::core::history::TransactionType::Install => anyhow::bail!(
            "Cannot automatically reverse an install: history does not prove which packages were newly installed. Review the installed state and use an explicit remove or downgrade instead"
        ),
        crate::core::history::TransactionType::Remove
        | crate::core::history::TransactionType::Update => {
            // A local archive can share a name with an unrelated AUR project.
            // Validate every source before restoring any part of a transaction.
            let mut official = Vec::new();
            let mut rebuild_from_aur = Vec::new();
            for change in &transaction.changes {
                // Both restore paths need the recorded old version.
                let version = change.old_version.clone().with_context(|| {
                    format!(
                        "Transaction does not record the old version of '{}'",
                        change.name
                    )
                })?;
                if change.is_official_source() {
                    official.push((change.name.clone(), version));
                } else if change.source.eq_ignore_ascii_case("aur") {
                    rebuild_from_aur.push((change.name.clone(), version));
                } else {
                    anyhow::bail!(
                        "Cannot automatically restore local package '{}'. Restore the original archive explicitly",
                        change.name
                    );
                }
            }
            Ok(RollbackAction::Restore {
                official,
                rebuild_from_aur,
            })
        }
        crate::core::history::TransactionType::Sync => Ok(RollbackAction::NothingToDo),
    }
}

#[cfg(feature = "arch")]
fn find_cached_arch_package_in(
    cache_dir: &std::path::Path,
    package: &str,
    version: &str,
) -> Result<Option<std::path::PathBuf>> {
    let prefix = format!("{package}-{version}-");
    let mut matches = Vec::new();
    for entry in std::fs::read_dir(cache_dir)
        .with_context(|| format!("Failed to read pacman cache: {}", cache_dir.display()))?
    {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let filename = entry.file_name();
        let filename = filename.to_string_lossy();
        let is_package = [".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz", ".pkg.tar.bz2"]
            .iter()
            .any(|extension| filename.ends_with(extension));
        if is_package && filename.starts_with(&prefix) {
            matches.push(entry.path());
        }
    }
    matches.sort_unstable();
    let Some(candidate) = matches.into_iter().next() else {
        return Ok(None);
    };
    // SECURITY (audit sec04 F2): this archive feeds a privileged restore.
    // Verify its embedded .PKGINFO actually names the requested package and
    // version before trusting a user-writable cache file.
    // FAIL CLOSED (audit sec2 F-04): an unreadable .PKGINFO must reject the
    // archive, not skip the identity check.
    let Some((archive_name, archive_version)) =
        crate::package_managers::AurClient::pkg_name_and_version_from_archive(&candidate)
    else {
        anyhow::bail!(
            "Cached archive {} has no readable .PKGINFO; refusing to install \
             during rollback",
            candidate.display()
        );
    };
    if archive_name != package || !archive_version.eq_ignore_ascii_case(version) {
        anyhow::bail!(
            "Cached archive {} claims '{archive_name} {archive_version}' but rollback \
             expects '{package} {version}'; refusing to install",
            candidate.display()
        );
    }
    Ok(Some(candidate))
}

#[cfg(feature = "arch")]
fn find_cached_arch_package(package: &str, version: &str) -> Result<std::path::PathBuf> {
    let cache_dirs = crate::core::paths::pacman_cache_dirs_result()?;
    for cache_dir in &cache_dirs {
        if !cache_dir.exists() {
            continue;
        }
        if let Some(path) = find_cached_arch_package_in(cache_dir, package, version)? {
            return Ok(path);
        }
    }

    let initial = package.chars().next().unwrap_or('a');
    anyhow::bail!(
        "Package {package} {version} is not available in configured pacman caches: {}.\n\
         Tip: To restore, download the package archive from the Arch Linux Archive:\n\
         https://archive.archlinux.org/packages/{initial}/{package}/\n\
         and install it with: omg install <downloaded-archive.pkg.tar.zst> --allow-local-file",
        cache_dirs
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn history_entry_by_prefix<'a>(
    entries: &'a [crate::core::history::Transaction],
    prefix: &str,
) -> Result<&'a crate::core::history::Transaction> {
    let requested_id = uuid::Uuid::try_parse(prefix).ok();
    let mut matches = entries.iter().filter(|entry| {
        entry.id.starts_with(prefix)
            || uuid::Uuid::try_parse(&entry.id).is_ok_and(|id| match requested_id {
                Some(requested) => id == requested,
                None => id
                    .simple()
                    .encode_lower(&mut uuid::Uuid::encode_buffer())
                    .starts_with(prefix),
            })
    });
    let first = matches.next().context("Transaction ID not found")?;
    anyhow::ensure!(
        matches.next().is_none(),
        "Transaction ID prefix '{prefix}' is ambiguous; provide more characters"
    );
    Ok(first)
}

fn rollback_options(entries: &[crate::core::history::Transaction]) -> Vec<String> {
    entries
        .iter()
        .rev()
        .take(10)
        .map(format_rollback_option)
        .collect()
}

fn format_rollback_option(e: &crate::core::history::Transaction) -> String {
    format!(
        "{} [{}] - {:?} ({} changes)",
        e.timestamp.strftime("%Y-%m-%d %H:%M"),
        style::sanitize_terminal_text(short_id(&e.id)),
        e.transaction_type,
        e.changes.len()
    )
}

#[cfg(feature = "arch")]
async fn default_aur_rebuild(
    client: &crate::package_managers::AurClient,
    name: &str,
    version: &str,
) -> Result<String> {
    default_aur_rebuild_with(
        client,
        crate::package_managers::resolve_backend()?,
        name,
        version,
    )
    .await
}

#[cfg(feature = "arch")]
async fn default_aur_rebuild_with(
    client: &crate::package_managers::AurClient,
    backend: crate::package_managers::Backend,
    name: &str,
    version: &str,
) -> Result<String> {
    ensure_arch_rollback_backend(backend)?;
    client.downgrade_from_history(name, version).await
}

pub async fn rollback(id: Option<String>, yes: bool) -> Result<()> {
    rollback_with_aur_rebuild(
        id,
        yes,
        #[cfg(feature = "arch")]
        default_aur_rebuild,
    )
    .await
}

#[cfg(feature = "arch")]
async fn restore_arch_cached_packages(
    backend: crate::package_managers::Backend,
    cached_packages: &[String],
) -> Result<()> {
    if backend == crate::package_managers::Backend::Arch {
        install_arch_rollback_packages(cached_packages).await
    } else {
        // Preserve archive diagnostics and failure history in mock mode.
        cached_packages
            .iter()
            .try_for_each(|path| {
                crate::core::security::validate_local_package_file(path).map(|_| ())
            })
            .and_then(|()| ensure_arch_rollback_backend(backend))
    }
}

#[cfg(feature = "arch")]
async fn install_arch_rollback_packages(cached_packages: &[String]) -> Result<()> {
    let pacman = crate::package_managers::ArchPackageManager::new();
    pacman.install(cached_packages).await
}

#[cfg(feature = "arch")]
fn ensure_arch_rollback_backend(backend: crate::package_managers::Backend) -> Result<()> {
    anyhow::ensure!(
        backend == crate::package_managers::Backend::Arch,
        "Cannot restore Arch packages with the selected {backend:?} backend"
    );
    Ok(())
}

fn select_rollback_target_with<'a>(
    entries: &'a [crate::core::history::Transaction],
    id: Option<&str>,
    attended: bool,
    yes: bool,
    select_interactive: impl FnOnce(&[crate::core::history::Transaction]) -> Result<usize>,
) -> Result<&'a crate::core::history::Transaction> {
    if let Some(target_id) = id {
        return history_entry_by_prefix(entries, target_id);
    }
    if entries.is_empty() {
        anyhow::bail!("No history entries available for rollback");
    }
    if !attended || yes {
        validate_rollback_consent(attended, yes)?;
        return entries
            .last()
            .ok_or_else(|| anyhow::anyhow!("No history entries available for rollback"));
    }
    let selection = select_interactive(entries)?;
    entries
        .len()
        .checked_sub(1 + selection)
        .and_then(|index| entries.get(index))
        .ok_or_else(|| anyhow::anyhow!("Invalid selection"))
}

#[cfg(any(feature = "arch", feature = "debian"))]
fn record_rollback_changes(
    history_mgr: &crate::core::history::HistoryManager,
    restored: &[(String, String)],
    source: &str,
    result: Result<()>,
) -> Result<()> {
    let changes = restored
        .iter()
        .map(|(name, version)| crate::core::history::PackageChange {
            architecture: None,
            name: name.clone(),
            old_version: None,
            new_version: Some(version.clone()),
            source: source.to_string(),
        })
        .collect();
    history_mgr.finish_operation(
        crate::core::history::TransactionType::Install,
        changes,
        result,
    )?;
    Ok(())
}

#[cfg(any(feature = "arch", test))]
fn format_aur_rollback_failure(official_restored: usize, aur_failed: usize) -> String {
    if official_restored == 0 {
        format!(
            "{aur_failed} AUR package(s) could not be downgraded automatically (see messages above)"
        )
    } else {
        format!(
            "{official_restored} official package(s) restored; {aur_failed} AUR package(s) could not be downgraded automatically (see messages above)"
        )
    }
}

fn prompt_rollback_selection(entries: &[crate::core::history::Transaction]) -> Result<usize> {
    ui::print_header("OMG", "Rollback Transaction");
    ui::print_spacer();

    let options = rollback_options(entries);
    Select::with_theme(&ui::prompt_theme())
        .items(&options)
        .default(0)
        .interact()
        .map_err(anyhow::Error::from)
}

#[cfg_attr(
    not(any(feature = "arch", feature = "debian")),
    expect(
        clippy::unused_async,
        reason = "Arch and Debian rollback branches await while fallback builds do not"
    )
)]
async fn rollback_with_aur_rebuild(
    id: Option<String>,
    yes: bool,
    #[cfg(feature = "arch")] rebuild: impl AsyncFn(
        &crate::package_managers::AurClient,
        &str,
        &str,
    ) -> Result<String>,
) -> Result<()> {
    let backend = crate::package_managers::resolve_backend()?;
    anyhow::ensure!(
        !matches!(
            backend,
            crate::package_managers::Backend::Fedora | crate::package_managers::Backend::MacOS
        ),
        "Package rollback is not implemented for the selected {backend:?} backend"
    );
    let id = match id {
        Some(id) => Some(normalize_transaction_id(&id)?),
        None => None,
    };

    let history_mgr = crate::core::history::HistoryManager::new()?;
    let entries = history_mgr.load()?;
    let attended = console::user_attended();

    let target_res = select_rollback_target_with(
        &entries,
        id.as_deref(),
        attended,
        yes,
        prompt_rollback_selection,
    );
    let target = target_res?;

    println!(
        "\n{} Rolling back to state from {} [{}]",
        style::warning("⚠"),
        target.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        style::info(&style::sanitize_terminal_text(short_id(&target.id)))
    );

    let action = rollback_action(target)?;

    if !yes
        && attended
        && !Confirm::with_theme(&ui::prompt_theme())
            .with_prompt("Proceed with rollback?")
            .default(false)
            .interact()?
    {
        return Ok(());
    }
    validate_rollback_consent(attended, yes)?;

    match action {
        RollbackAction::NothingToDo => {
            println!("{}", style::success("Nothing to roll back"));
        }
        RollbackAction::Restore {
            official: packages,
            rebuild_from_aur,
        } if packages.is_empty() && rebuild_from_aur.is_empty() => {
            println!("{}", style::success("Nothing to roll back"));
        }
        RollbackAction::Restore {
            official: packages,
            #[cfg(any(feature = "arch", feature = "debian"))]
            rebuild_from_aur,
            #[cfg(not(any(feature = "arch", feature = "debian")))]
                rebuild_from_aur: _,
        } => {
            #[cfg(any(feature = "debian", feature = "debian-pure"))]
            if backend == crate::package_managers::Backend::Debian {
                #[cfg(feature = "debian")]
                {
                    if !rebuild_from_aur.is_empty() {
                        anyhow::bail!(
                            "Cannot restore {} AUR package(s) on Debian; no AUR rollback backend is available",
                            rebuild_from_aur.len()
                        );
                    }
                    let to_install: Vec<String> = packages
                        .iter()
                        .map(|(name, version)| format!("{name}={version}"))
                        .collect();
                    crate::core::security::validate_debian_package_specs(&to_install)?;
                    println!(
                        "{} Restoring {} package(s)...",
                        style::info("→"),
                        to_install.len()
                    );
                    let apt = crate::package_managers::AptPackageManager::new();
                    use crate::package_managers::PackageManager as _;
                    let result = apt.install(&to_install).await;
                    record_rollback_changes(&history_mgr, &packages, "rollback", result)?;
                    println!("{}", style::success("✓ Rollback completed successfully"));
                    return Ok(());
                }
                #[cfg(not(feature = "debian"))]
                {
                    let names = packages
                        .iter()
                        .map(|(name, _)| name.clone())
                        .collect::<Vec<_>>();
                    return rollback_requires_backend(&names);
                }
            }

            #[cfg(feature = "arch")]
            anyhow::ensure!(
                backend == crate::package_managers::Backend::Arch
                    || crate::cli::packages::mock_arch_backend()?,
                "Arch rollback requires an Arch backend or fixture"
            );

            #[cfg(feature = "arch")]
            if !packages.is_empty() {
                let cached_packages = packages
                    .iter()
                    .map(|(name, version)| {
                        find_cached_arch_package(name, version)
                            .map(|path| path.to_string_lossy().into_owned())
                    })
                    .collect::<Result<Vec<_>>>()?;
                println!(
                    "{} Restoring {} package(s) from the pacman cache...",
                    style::info("→"),
                    cached_packages.len()
                );
                let result = restore_arch_cached_packages(backend, &cached_packages).await;
                record_rollback_changes(&history_mgr, &packages, "rollback", result)?;
            }

            #[cfg(not(feature = "arch"))]
            {
                let names = packages
                    .iter()
                    .map(|(name, _)| name.clone())
                    .collect::<Vec<_>>();
                return rollback_requires_backend(&names);
            }

            #[cfg(feature = "arch")]
            if !rebuild_from_aur.is_empty() {
                // AUR downgrades rebuild the historical commit from the AUR
                // repository's git history — machinery yay/paru don't have.
                println!(
                    "{} Downgrading {} AUR package(s) from git history...",
                    style::info("→"),
                    rebuild_from_aur.len()
                );
                let client = crate::package_managers::AurClient::new()?;
                let mut restored = Vec::new();
                let mut failed: Vec<(String, String)> = Vec::new();
                for (name, version) in &rebuild_from_aur {
                    let safe_name = style::sanitize_terminal_text(name);
                    match rebuild(&client, name, version).await {
                        Ok(installed) => {
                            let safe_installed = style::sanitize_terminal_text(&installed);
                            println!(
                                "  {} {safe_name} restored as {safe_installed}",
                                style::success("✓")
                            );
                            restored.push((name.clone(), installed));
                        }
                        Err(error) => {
                            let safe_version = style::sanitize_terminal_text(version);
                            let safe_error = style::sanitize_terminal_text(&format!("{error:#}"));
                            println!(
                                "  {} {safe_name} {safe_version}: {safe_error}",
                                style::warning("⚠")
                            );
                            failed.push((name.clone(), version.clone()));
                        }
                    }
                }
                if !restored.is_empty() {
                    record_rollback_changes(&history_mgr, &restored, "rollback-aur", Ok(()))?;
                }
                if !failed.is_empty() {
                    anyhow::bail!(
                        "{}",
                        format_aur_rollback_failure(packages.len(), failed.len())
                    );
                }
            }

            #[cfg(feature = "arch")]
            println!("{}", style::success("✓ Rollback completed successfully"));
        }
    }

    Ok(())
}

#[cfg(any(not(feature = "arch"), feature = "debian-pure", test))]
fn rollback_requires_backend(packages: &[String]) -> Result<()> {
    if packages.is_empty() {
        anyhow::bail!("Package rollback is not available without the Arch or APT backend");
    }
    anyhow::bail!(
        "Package rollback is not available without the Arch or APT backend. Packages to restore: {}",
        packages.join(", ")
    )
}

/// Show usage statistics
pub fn stats(json: bool) -> Result<()> {
    use crate::cli::style;
    use crate::core::usage::UsageStats;

    // Value-estimate model: average software-engineer compensation spread over
    // a standard 2080-hour work year. Presentation-only estimate.
    const ASSUMED_ANNUAL_SALARY_USD: f64 = 150_000.0;
    const ASSUMED_WORK_HOURS_PER_YEAR: f64 = 2080.0;

    let stats = UsageStats::load().context("Failed to load usage statistics")?;
    if json {
        println!("{}", serde_json::to_string_pretty(&stats)?);
        return Ok(());
    }

    println!("\n{}", style::header("OMG Usage Statistics"));
    println!("{}", style::dim(&"─".repeat(50)));

    // Time saved
    println!(
        "\n  {} {}",
        style::success("Time Saved:"),
        style::header(&stats.time_saved_human())
    );

    // Total commands
    println!(
        "  {} {}",
        style::info("Total Commands:"),
        stats.total_commands
    );

    // Today's activity
    println!(
        "  {} {}",
        style::info("Queries Today:"),
        stats.queries_today
    );
    println!(
        "  {} {}",
        style::info("Queries This Month:"),
        stats.queries_this_month
    );

    // Top commands
    let top = stats.top_commands();
    if !top.is_empty() {
        println!("\n  {}", style::header("Most Used Commands:"));
        for (cmd, count) in top {
            let safe_cmd = style::sanitize_terminal_text(&cmd);
            println!(
                "    {} {} ({}x)",
                style::arrow("→"),
                style::command(&safe_cmd),
                count
            );
        }
    }

    // Streak info
    if stats.current_streak > 0 {
        println!(
            "\n  {} {} day streak {}",
            style::success("🔥 Current Streak:"),
            stats.current_streak,
            if stats.current_streak == stats.longest_streak {
                "(personal best!)"
            } else {
                ""
            }
        );
        if stats.longest_streak > stats.current_streak {
            println!(
                "    {} Longest: {} days",
                style::dim("📊"),
                stats.longest_streak
            );
        }
    }

    // Achievements
    if !stats.achievements.is_empty() {
        println!("\n  {}", style::header("🏆 Achievements:"));
        for achievement in &stats.achievements {
            println!(
                "    {} {} - {}",
                achievement.emoji(),
                style::success(achievement.name()),
                style::dim(achievement.description())
            );
        }
    }

    // Pro features (if applicable)
    if stats.sbom_generated > 0 || stats.vulnerabilities_found > 0 {
        println!("\n  {}", style::header("Security Stats:"));
        println!(
            "    {} SBOMs Generated: {}",
            style::arrow("→"),
            stats.sbom_generated
        );
        println!(
            "    {} Vulnerabilities Found: {}",
            style::arrow("→"),
            stats.vulnerabilities_found
        );
    }

    // Dollar savings calculation
    let time_saved_hours = stats.time_saved_ms as f64 / 3_600_000.0;
    let hourly_rate = ASSUMED_ANNUAL_SALARY_USD / ASSUMED_WORK_HOURS_PER_YEAR;
    let dollar_savings = time_saved_hours * hourly_rate;

    if dollar_savings > 0.01 {
        println!(
            "\n  {} ${:.2}",
            style::success("Estimated Value Saved:"),
            dollar_savings
        );
        println!(
            "    {}",
            style::dim("(Based on $150k/yr avg software engineer salary)")
        );
    }

    println!();

    // Configuration is known locally; displaying it does not prove an upload.
    let telemetry_enabled = !crate::core::telemetry::is_telemetry_opt_out();
    let dashboard_configured = telemetry_enabled
        && crate::core::license::load_license().is_some_and(|license| license.is_token_valid());
    print_dashboard_sync_hint(telemetry_enabled, dashboard_configured);

    println!();
    Ok(())
}

fn print_dashboard_sync_hint(telemetry_enabled: bool, dashboard_configured: bool) {
    if !telemetry_enabled {
        println!("  {}", style::dim("Dashboard sync disabled"));
    } else if dashboard_configured {
        println!("  {}", style::info("Dashboard sync configured"));
    } else {
        #[cfg(feature = "license")]
        println!(
            "  {} {}",
            style::dim("Tip:"),
            style::dim("omg account link --token-stdin  — read your dashboard token from stdin")
        );
        #[cfg(not(feature = "license"))]
        println!("  {}", style::dim("Dashboard sync not configured"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fedora_completion_only_deduplicates_exact_rpm_identities() {
        use crate::package_managers::Backend;

        let candidates =
            ["widget.lib.x86_64", "widget.lib.i686", "widget.lib.x86_64"].map(str::to_owned);
        assert_eq!(
            catalog_completion_names(Backend::Fedora, Vec::from(candidates)),
            ["widget.lib.i686", "widget.lib.x86_64"]
        );
    }

    #[serial_test::serial]
    #[test]
    fn complete_runtime_versions_returns_installed_versions() {
        let dir = tempfile::tempdir().expect("temp dir");
        let version_dir = dir.path().join("versions/node/20.11.0");
        std::fs::create_dir_all(&version_dir).expect("create installed runtime dir");
        std::fs::write(version_dir.join(".omg-install-complete"), b"")
            .expect("write install marker");
        let data_dir = dir.path().to_path_buf();
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("1"))),
                ("OMG_DATA_DIR", Some(data_dir.as_os_str())),
            ],
            || {
                let engine = crate::core::completion::CompletionEngine::new();
                let results = complete_runtime_versions(&engine, "20", "node")
                    .expect("complete node versions");
                assert!(results.iter().any(|version| version == "20.11.0"));
            },
        );
    }

    #[cfg(unix)]
    fn presentation_fixture_output(case: &str) -> String {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cli::commands::tests::presentation_fixture_child",
                "--ignored",
                "--nocapture",
            ])
            .env("OMG_PRESENTATION_FIXTURE", case)
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            output.status.success(),
            "presentation fixture failed: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(stdout.contains("PRESENTATION_FIXTURE_COMPLETED"));
        stdout
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "invoked by presentation_fixture_output with an isolated environment"]
    fn presentation_fixture_child() {
        use std::os::unix::fs::PermissionsExt;

        let case = std::env::var("OMG_PRESENTATION_FIXTURE").expect("presentation fixture case");
        let directory = tempfile::tempdir_in("/var/tmp").unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let data = directory.path().join("data");
        std::fs::create_dir(&data).unwrap();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = directory.path().join("omg");
        std::fs::create_dir(&config).unwrap();
        std::fs::write(config.join("config.toml"), "telemetry_enabled = true\n").unwrap();
        if case == "remove" {
            std::fs::write(
                data.join("mock_state_apt.json"),
                br#"{"installed":["widget.i686","widget.x86_64"],"available":{"uninstalled":"1"}}"#,
            )
            .unwrap();
        }
        let fixture = directory.path().to_str().unwrap();
        let config = config.to_str().unwrap();
        let data = data.to_str().unwrap();
        temp_env::with_vars(
            [
                ("HOME", Some(fixture)),
                ("XDG_CONFIG_HOME", Some(fixture)),
                ("OMG_CONFIG_DIR", Some(config)),
                ("XDG_DATA_HOME", Some(fixture)),
                ("OMG_DATA_DIR", Some(data)),
                ("OMG_NATIVE_TEST_DATA_DIR", Some("1")),
                ("OMG_TEST_MODE", (case == "remove").then_some("1")),
                ("OMG_TEST_DISTRO", (case == "remove").then_some("debian")),
                (
                    "OMG_DISABLE_TELEMETRY",
                    if case == "stats-stored" {
                        Some("1")
                    } else {
                        None
                    },
                ),
                ("OMG_TELEMETRY", None),
                ("OMG_DASHBOARD_TOKEN", None),
                ("NO_COLOR", Some("1")),
            ],
            || {
                if case.starts_with("stats-") {
                    assert_eq!(
                        crate::config::Settings::config_path().unwrap(),
                        std::path::Path::new(config).join("config.toml"),
                        "presentation fixture must use its private configuration"
                    );
                    assert!(
                        crate::config::Settings::load().unwrap().telemetry_enabled,
                        "private settings must preserve explicit telemetry consent"
                    );
                }
                match case.as_str() {
                    "stats-stored" | "stats-unlinked" | "stats-tokenless" | "stats-invalid" => {
                        if case != "stats-unlinked" {
                            let record = crate::core::license::StoredLicense {
                                key: "fixture-only".to_string(),
                                tier: "free".to_string(),
                                features: Vec::new(),
                                customer: None,
                                expires_at: None,
                                validated_at: 0,
                                token: (case == "stats-invalid")
                                    .then(|| "fixture-invalid-token".to_string()),
                                machine_id: None,
                            };
                            std::fs::write(
                                std::path::Path::new(data).join("license.json"),
                                serde_json::to_vec(&record).unwrap(),
                            )
                            .unwrap();
                        }
                        stats(false).unwrap();
                    }
                    "env" | "new" | "tool" | "tool list" | "tool search" | "use" | "sy"
                    | "remove" => {
                        println!("COMPLETIONS_BEGIN");
                        tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .unwrap()
                            .block_on(complete(
                                "bash",
                                "",
                                case.split_whitespace().next_back().unwrap(),
                                Some(&format!("omg {case} ")),
                            ))
                            .unwrap();
                        println!("COMPLETIONS_END");
                    }
                    "stats-valid-presentation" => {
                        // Classification seam: signature verification is covered
                        // by license tests, not bypassed in production stats.
                        let telemetry_enabled = !crate::core::telemetry::is_telemetry_opt_out();
                        assert!(telemetry_enabled, "private config must opt in");
                        print_dashboard_sync_hint(telemetry_enabled, true);
                    }
                    _ => panic!("unknown presentation fixture {case}"),
                }
            },
        );
        println!("PRESENTATION_FIXTURE_COMPLETED");
    }

    #[cfg(unix)]
    #[test]
    fn stats_stored_license_does_not_claim_disabled_sync_succeeded() {
        let output = presentation_fixture_output("stats-stored");
        assert!(!output.contains("Synced to dashboard"), "{output}");
        assert!(output.contains("Dashboard sync disabled"), "{output}");
    }

    #[cfg(all(unix, feature = "license"))]
    #[test]
    fn stats_unlinked_hint_uses_an_accepted_secret_input_option() {
        use clap::Parser;

        let output = presentation_fixture_output("stats-unlinked");
        assert!(
            output.contains("omg account link --token-stdin"),
            "{output}"
        );
        assert!(!output.contains("<token>"), "{output}");
        crate::cli::Cli::try_parse_from(["omg", "account", "link", "--token-stdin"])
            .expect("the printed hint must parse without placing a token in argv");
    }

    #[cfg(all(unix, feature = "license"))]
    #[test]
    fn stats_tokenless_or_invalid_license_does_not_imply_dashboard_configuration() {
        for case in ["stats-tokenless", "stats-invalid"] {
            let output = presentation_fixture_output(case);
            assert!(!output.contains("Synced to dashboard"), "{output}");
            assert!(!output.contains("Dashboard sync configured"), "{output}");
            assert!(
                output.contains("omg account link --token-stdin"),
                "{output}"
            );
            assert!(!output.contains("fixture-invalid-token"), "{output}");
            assert!(!output.contains("fixture-only"), "{output}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn stats_valid_configuration_is_not_presented_as_a_completed_upload() {
        let output = presentation_fixture_output("stats-valid-presentation");
        assert!(output.contains("Dashboard sync configured"), "{output}");
        assert!(!output.contains("Synced to dashboard"), "{output}");
        assert!(!output.contains("--token-stdin"), "{output}");
    }

    #[cfg(unix)]
    fn emitted_completion_words(case: &str) -> Vec<String> {
        let output = presentation_fixture_output(case);
        output
            .split_once("COMPLETIONS_BEGIN\n")
            .unwrap()
            .1
            .split_once("COMPLETIONS_END")
            .unwrap()
            .0
            .lines()
            .map(str::to_string)
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn sync_alias_does_not_complete_runtime_names() {
        let runtimes = emitted_completion_words("use");
        assert!(runtimes.iter().any(|runtime| runtime == "node"));
        assert!(emitted_completion_words("sy").is_empty());
    }

    #[cfg(all(unix, debug_assertions))]
    #[test]
    fn remove_completion_uses_the_installed_catalog() {
        let mut packages = emitted_completion_words("remove");
        packages.sort_unstable();
        assert_eq!(packages, ["widget.i686", "widget.x86_64"]);
    }

    #[cfg(unix)]
    #[test]
    fn tool_completion_respects_subcommand_arguments() {
        assert!(emitted_completion_words("tool list").is_empty());
        let tools = emitted_completion_words("tool search");
        assert!(tools.iter().any(|name| name == "ripgrep"));
        assert!(!tools.iter().any(|name| name == "registry"));
    }

    #[cfg(unix)]
    #[test]
    fn env_completion_exposes_every_accepted_subcommand() {
        use clap::{CommandFactory, Parser};

        let words = emitted_completion_words("env");
        let parser = crate::cli::Cli::command();
        for command in parser.find_subcommand("env").unwrap().get_subcommands() {
            assert!(
                words.iter().any(|word| word == command.get_name()),
                "missing {} in {words:?}",
                command.get_name()
            );
        }
        for (command, option) in [("export", "--source-target"), ("plan", "--target")] {
            crate::cli::Cli::try_parse_from(["omg", "env", command, option, "fedora-x86_64"])
                .expect("completed portable commands must accept Fedora");
        }
    }

    #[cfg(unix)]
    #[test]
    fn project_completion_only_offers_accepted_templates() {
        use clap::{Parser, ValueEnum};

        let words = emitted_completion_words("new");
        for word in &words {
            crate::cli::Cli::try_parse_from(["omg", "new", word, "fixture-project"])
                .unwrap_or_else(|error| panic!("offered template {word} is rejected: {error}"));
        }
        for stack in crate::cli::args::ProjectStack::value_variants() {
            let value = stack.to_possible_value().unwrap();
            assert!(
                words.iter().any(|word| word == value.get_name()),
                "missing {} in {words:?}",
                value.get_name()
            );
        }
    }

    #[test]
    fn tool_subcommand_completion_matches_the_command_enum() {
        assert_eq!(
            tool_command_names(),
            &["install", "list", "remove", "update", "search", "registry"]
        );
        assert_eq!(
            env_command_names(),
            &["export", "plan", "capture", "check", "share", "sync"]
        );
        assert_eq!(
            new_template_names(),
            &["rust", "react", "node", "python", "go"]
        );
        assert_eq!(
            shell_completion_names(),
            &["bash", "zsh", "fish", "powershell", "elvish"]
        );

        #[cfg(unix)]
        {
            use clap::{CommandFactory, Parser};
            use std::collections::BTreeSet;

            let words = emitted_completion_words("tool");
            let expected =
                BTreeSet::from(["install", "list", "remove", "update", "search", "registry"]);
            let offered = words.iter().map(String::as_str).collect::<BTreeSet<_>>();
            assert_eq!(
                offered, expected,
                "live tool completion must expose the accepted inventory"
            );
            assert_eq!(
                words.len(),
                6,
                "live tool completion must not duplicate candidates"
            );
            let parser = crate::cli::Cli::command();
            let accepted = parser
                .find_subcommand("tool")
                .expect("tool command")
                .get_subcommands()
                .map(clap::Command::get_name)
                .collect::<BTreeSet<_>>();
            assert_eq!(
                accepted, expected,
                "tool completion must agree with the actual parser"
            );
            crate::cli::Cli::try_parse_from(["omg", "tool", "registry"])
                .expect("emitted registry command must be accepted");
        }
    }

    #[test]
    fn package_completion_without_backend_is_an_error() {
        let error = package_completion_requires_backend()
            .expect_err("completion with no backend must not look like an empty catalog");
        assert!(
            error
                .to_string()
                .contains("not available without an Arch or Debian package backend"),
            "got: {error}"
        );
    }

    #[test]
    fn rollback_consent_accepts_interactive_confirmation_or_yes_flag() {
        assert!(validate_rollback_consent(true, false).is_ok());
        assert!(validate_rollback_consent(true, true).is_ok());
        assert!(validate_rollback_consent(false, true).is_ok());
        let error = validate_rollback_consent(false, false)
            .expect_err("unattended rollback without --yes must fail");
        assert!(error.to_string().contains("requires --yes"));
    }

    #[test]
    fn rollback_without_backend_is_an_error() {
        let error = rollback_requires_backend(&["bash=5.2".to_string()])
            .expect_err("rollback with no backend must not look like success");
        let message = error.to_string();
        assert!(
            message.contains("not available without the Arch or APT backend"),
            "got: {message}"
        );
        assert!(
            message.contains("bash=5.2"),
            "packages to restore must be in the error, got: {message}"
        );
    }

    fn transaction(
        transaction_type: crate::core::history::TransactionType,
        source: &str,
        old_version: Option<&str>,
        success: bool,
    ) -> crate::core::history::Transaction {
        crate::core::history::Transaction {
            id: "test".to_string(),
            timestamp: jiff::Timestamp::now(),
            transaction_type,
            changes: vec![crate::core::history::PackageChange {
                architecture: None,
                name: "example".to_string(),
                old_version: old_version.map(str::to_string),
                new_version: Some("2.0-1".to_string()),
                source: source.to_string(),
            }],
            success,
        }
    }

    #[cfg(feature = "arch")]
    #[test]
    fn aur_rollback_records_the_rebuilt_version_on_partial_success() -> Result<()> {
        use crate::core::history::{HistoryManager, PackageChange, TransactionType};

        const CASE: &str =
            "cli::commands::tests::aur_rollback_records_the_rebuilt_version_on_partial_success";
        const CHILD: &str = "OMG_TEST_AUR_ROLLBACK_HISTORY_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let directory = tempfile::tempdir()?;
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", CASE, "--nocapture"])
                .env(CHILD, "1")
                .env("OMG_TEST_MODE", "1")
                .env("OMG_TEST_DISTRO", "arch")
                .env("OMG_DATA_DIR", directory.path())
                .env("OMG_CONFIG_DIR", directory.path().join("config"))
                .output()?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{stdout}\n{stderr}");
            assert!(stdout.contains("example restored as 1.1-1"), "{stdout}");
            return Ok(());
        }

        let mut target = transaction(TransactionType::Update, "aur", Some("1.0-1"), true);
        target.id = "a1b2".to_owned();
        target.changes.push(PackageChange {
            architecture: None,
            name: "unavailable".to_owned(),
            old_version: Some("1.0-1".to_owned()),
            new_version: Some("2.0-1".to_owned()),
            source: "aur".to_owned(),
        });
        let history = HistoryManager::new()?;
        history.save(std::slice::from_ref(&target))?;
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        let result = runtime.block_on(rollback_with_aur_rebuild(
            Some(target.id),
            true,
            async |_, name, requested| {
                assert_eq!(requested, "1.0-1");
                anyhow::ensure!(name == "example", "historical source unavailable");
                Ok("1.1-1".to_owned())
            },
        ));
        let error = result.expect_err("one archive could not be restored");
        assert!(
            error
                .to_string()
                .contains("1 AUR package(s) could not be downgraded")
        );
        assert!(
            !error.to_string().contains("0 official package(s) restored"),
            "AUR-only failure must not report 0 official packages restored: {error}"
        );
        let entries = history.load()?;
        assert_eq!(entries.len(), 2);
        assert!(entries[1].success);
        assert_eq!(entries[1].changes.len(), 1);
        assert_eq!(entries[1].changes[0].name, "example");
        assert_eq!(entries[1].changes[0].new_version.as_deref(), Some("1.1-1"));
        Ok(())
    }

    #[test]
    fn install_rollback_refuses_unproven_package_removal() {
        for source in ["pacman", "local", "aur"] {
            let mut recorded = transaction(
                crate::core::history::TransactionType::Install,
                source,
                None,
                true,
            );
            for version in [None, Some("1-1".to_owned())] {
                recorded.changes[0].new_version = version;
                let error = rollback_action(&recorded)
                    .expect_err("install history does not prove this package was newly installed");
                assert!(error.to_string().contains("newly installed"), "{error:#}");
            }
        }
    }

    #[test]
    fn rollback_plan_restores_official_updates() -> Result<()> {
        assert_eq!(
            rollback_action(&transaction(
                crate::core::history::TransactionType::Update,
                "core",
                Some("1.0-1"),
                true,
            ))?,
            RollbackAction::Restore {
                official: vec![("example".to_string(), "1.0-1".to_string())],
                rebuild_from_aur: vec![],
            }
        );
        Ok(())
    }

    #[test]
    fn mixed_official_and_aur_updates_roll_back_officials_and_report_aur() -> Result<()> {
        // Regression: mixed transactions used to be refused outright, making
        // the most common real-world update permanently unrollbackable.
        let mut mixed = transaction(
            crate::core::history::TransactionType::Update,
            "core",
            Some("6.6.0"),
            true,
        );
        mixed.changes.push(crate::core::history::PackageChange {
            architecture: None,
            name: "paru".to_string(),
            old_version: Some("1.9.0".to_string()),
            new_version: Some("2.0.0".to_string()),
            source: "aur".to_string(),
        });

        assert_eq!(
            rollback_action(&mixed)?,
            RollbackAction::Restore {
                official: vec![("example".to_string(), "6.6.0".to_string())],
                rebuild_from_aur: vec![("paru".to_string(), "1.9.0".to_string())],
            }
        );
        Ok(())
    }

    #[test]
    fn rollback_accepts_displayed_prefixes_and_persisted_uuids() -> Result<()> {
        assert_eq!(normalize_transaction_id("A1B2C3D4")?, "a1b2c3d4");
        assert_eq!(
            normalize_transaction_id("b69d428a-f73b-441c-8d8c-628550e063af")?,
            "b69d428a-f73b-441c-8d8c-628550e063af"
        );
        assert!(normalize_transaction_id("").is_err());
        assert!(normalize_transaction_id("../../history").is_err());
        assert!(normalize_transaction_id("b69d428a-f73b-441c-8d8c").is_err());
        Ok(())
    }

    #[test]
    fn rollback_finds_a_persisted_uuid_by_compact_id_or_long_prefix() -> Result<()> {
        let mut entry = transaction(
            crate::core::history::TransactionType::Update,
            "core",
            Some("1.0"),
            true,
        );
        entry.id = "b69d428a-f73b-441c-8d8c-628550e063af".into();
        let entries = [entry];
        for query in [
            "b69d428af73b",
            "B69D428AF73B441C8D8C628550E063AF",
            "b69d428a-f73b-441c-8d8c-628550e063af",
            "urn:uuid:b69d428a-f73b-441c-8d8c-628550e063af",
        ] {
            let normalized = normalize_transaction_id(query)?;
            assert_eq!(
                history_entry_by_prefix(&entries, &normalized)?.id,
                entries[0].id
            );
        }
        let mut other = entries[0].clone();
        other.id = "b69d428a-f73b-4930-874f-30fe96cc6539".into();
        let ambiguous = [entries[0].clone(), other];
        assert!(
            history_entry_by_prefix(&ambiguous, "b69d428af73b")
                .unwrap_err()
                .to_string()
                .contains("ambiguous")
        );
        Ok(())
    }

    #[test]
    fn rollback_rejects_ambiguous_transaction_prefixes() {
        let mut first = transaction(
            crate::core::history::TransactionType::Install,
            "core",
            None,
            true,
        );
        first.id = "abcd1111".to_string();
        let mut second = first.clone();
        second.id = "abcd2222".to_string();

        let error = history_entry_by_prefix(&[first, second], "abcd")
            .expect_err("ambiguous prefixes must not pick an arbitrary transaction");
        assert!(error.to_string().contains("ambiguous"), "{error}");
    }

    #[cfg(feature = "arch")]
    #[test]
    fn arch_rollback_requires_live_arch_backend() {
        use crate::package_managers::Backend;

        assert!(ensure_arch_rollback_backend(Backend::Arch).is_ok());
        for backend in [
            Backend::Debian,
            Backend::Fedora,
            Backend::MacOS,
            Backend::Mock,
        ] {
            assert!(ensure_arch_rollback_backend(backend).is_err());
        }
    }

    #[test]
    fn rollback_never_rebuilds_local_archives_from_aur() {
        for source in ["local", "LOCAL"] {
            let recorded = transaction(
                crate::core::history::TransactionType::Remove,
                source,
                Some("1.0-1"),
                true,
            );
            let error =
                rollback_action(&recorded).expect_err("local archive has no AUR provenance");
            assert!(error.to_string().contains("original archive"));
        }
    }

    #[test]
    fn rollback_plan_rejects_failed_and_non_restorable_transactions() -> Result<()> {
        assert!(
            rollback_action(&transaction(
                crate::core::history::TransactionType::Update,
                "core",
                Some("1.0-1"),
                false,
            ))
            .is_err()
        );
        // Explicit AUR history allows a historical rebuild.
        assert_eq!(
            rollback_action(&transaction(
                crate::core::history::TransactionType::Update,
                "aur",
                Some("1.0-1"),
                true,
            ))?,
            RollbackAction::Restore {
                official: vec![],
                rebuild_from_aur: vec![("example".to_string(), "1.0-1".to_string())],
            }
        );
        Ok(())
    }

    #[cfg(feature = "arch")]
    #[test]
    fn arch_rollback_requires_the_exact_cached_version() -> Result<()> {
        use flate2::write::GzEncoder;

        let directory = tempfile::tempdir()?;

        // Build real archives with embedded .PKGINFO (the rollback identity
        // check now fails closed when it cannot read one).
        let make_archive = |path: &std::path::Path, pkgname: &str, pkgver: &str| -> Result<()> {
            let enc = GzEncoder::new(std::fs::File::create(path)?, flate2::Compression::fast());
            let mut tar = tar::Builder::new(enc);
            let pkginfo = format!("pkgname = {pkgname}\npkgver = {pkgver}\npkgrel = 1\n");
            let mut header = tar::Header::new_gnu();
            header.set_size(pkginfo.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, ".PKGINFO", pkginfo.as_bytes())?;
            tar.into_inner()?.finish()?;
            Ok(())
        };

        let expected = directory.path().join("example-1.0-1-x86_64.pkg.tar.gz");
        make_archive(&expected, "example", "1.0-1")?;
        make_archive(
            &directory.path().join("example-2.0-1-x86_64.pkg.tar.gz"),
            "example",
            "2.0-1",
        )?;

        assert_eq!(
            find_cached_arch_package_in(directory.path(), "example", "1.0-1")?,
            Some(expected)
        );
        assert!(find_cached_arch_package_in(directory.path(), "example", "3.0-1")?.is_none());

        let mismatched = directory.path().join("example-4.0-1-x86_64.pkg.tar.gz");
        make_archive(&mismatched, "other", "4.0-1")?;
        let error = find_cached_arch_package_in(directory.path(), "example", "4.0-1")
            .expect_err("mismatched archive identity must fail closed");
        assert!(error.to_string().contains("claims"), "got: {error}");
        Ok(())
    }

    #[test]
    fn status_without_backend_is_an_error() {
        let error = status_requires_backend()
            .expect_err("status with no backend must not invent a healthy zero report");
        assert!(
            error
                .to_string()
                .contains("No supported package manager backend available"),
            "got: {error}"
        );
    }

    #[test]
    fn completion_suggestions_cannot_inject_shell_syntax() {
        // Plain identifiers, versions, paths and flags stay available.
        for accepted in [
            "node",
            "lib32-orc",
            "1.2.3",
            "@scope/pkg",
            "aur.allow_network",
            "run-tests",
            "--json",
            "tools/node/v20",
            "key=value",
        ] {
            assert!(is_safe_completion(accepted), "{accepted:?} must be allowed");
        }

        // Anything that the shell would interpret as more than a literal word
        // is dropped: this is exactly how a hostile `.nvmrc` escalated into a
        // live command line.
        for rejected in [
            "",
            "$(touch /tmp/pwned)",
            "`id`",
            "a;id",
            "a|id",
            "a&&id",
            "a$(id)",
            "a b",
            "a\nb",
            "a'b",
            "a\"b",
            "a> /etc/passwd",
            "a<b",
            "*",
            "~root",
            "a\\b",
        ] {
            assert!(
                !is_safe_completion(rejected),
                "{rejected:?} must be rejected"
            );
        }

        assert!(is_safe_completion(&"a".repeat(512)));
        assert!(!is_safe_completion(&"a".repeat(513)));
    }

    #[test]
    fn daemon_already_running_and_rollback_option_sanitize_control_sequences() {
        #[cfg(unix)]
        {
            let sock = std::path::Path::new("/tmp/omg\x1b[31m.sock");
            let msg = format_daemon_already_running(sock);
            assert!(msg.contains("Daemon is already running at"));
            assert!(!msg.contains('\x1b'));
        }
        let tx = crate::core::history::Transaction {
            id: "abcd1234\x1b[31m".to_string(),
            timestamp: jiff::Timestamp::UNIX_EPOCH,
            transaction_type: crate::core::history::TransactionType::Install,
            changes: Vec::new(),
            success: true,
        };
        let options = rollback_options(&[tx]);
        assert_eq!(options.len(), 1);
        assert!(options[0].contains("abcd1234"));
        assert!(!options[0].contains('\x1b'));
    }

    #[test]
    fn select_rollback_target_respects_non_interactive_consent_and_most_recent_default()
    -> Result<()> {
        let mut older = transaction(
            crate::core::history::TransactionType::Update,
            "core",
            Some("1.0-1"),
            true,
        );
        older.id = "aaaa1111".to_string();
        let mut latest = transaction(
            crate::core::history::TransactionType::Update,
            "core",
            Some("2.0-1"),
            true,
        );
        latest.id = "bbbb2222".to_string();
        let entries = [older, latest];

        let select_index = std::cell::Cell::new(0usize);
        let prompted = std::cell::Cell::new(0usize);
        let prompt_fn = |_: &[crate::core::history::Transaction]| -> Result<usize> {
            prompted.set(prompted.get() + 1);
            Ok(select_index.get())
        };

        let consent_err = select_rollback_target_with(&entries, None, false, false, prompt_fn)
            .expect_err("unattended rollback without --yes must fail before prompting");
        assert!(consent_err.to_string().contains("requires --yes"));
        assert_eq!(prompted.get(), 0);

        let chosen = select_rollback_target_with(&entries, None, false, true, prompt_fn)?;
        assert_eq!(chosen.id, "bbbb2222");
        assert_eq!(prompted.get(), 0);

        let chosen_attended_yes =
            select_rollback_target_with(&entries, None, true, true, prompt_fn)?;
        assert_eq!(chosen_attended_yes.id, "bbbb2222");
        assert_eq!(prompted.get(), 0);

        select_index.set(1);
        let chosen_interactive =
            select_rollback_target_with(&entries, None, true, false, prompt_fn)?;
        assert_eq!(chosen_interactive.id, "aaaa1111");
        assert_eq!(prompted.get(), 1);

        select_index.set(5);
        let invalid_selection = select_rollback_target_with(&entries, None, true, false, prompt_fn)
            .expect_err("out-of-range selection must fail");
        assert!(invalid_selection.to_string().contains("Invalid selection"));
        assert_eq!(prompted.get(), 2);

        let chosen_by_id =
            select_rollback_target_with(&entries, Some("aaaa"), false, false, prompt_fn)?;
        assert_eq!(chosen_by_id.id, "aaaa1111");
        assert_eq!(prompted.get(), 2);

        let empty_err = select_rollback_target_with(&[], None, false, true, prompt_fn)
            .expect_err("empty history must fail");
        assert!(empty_err.to_string().contains("No history entries"));

        let empty_interactive_err = select_rollback_target_with(&[], None, true, false, prompt_fn)
            .expect_err("empty interactive history must fail");
        assert!(
            empty_interactive_err
                .to_string()
                .contains("No history entries")
        );

        assert!(prompt_rollback_selection(&[]).is_err());

        Ok(())
    }

    #[test]
    fn complete_fallback_covers_env_and_tool_subcommands() -> Result<()> {
        let engine = crate::core::completion::CompletionEngine::new();
        let env_results = complete_fallback(&engine, "", "other", false, true)?;
        assert!(!env_results.is_empty());

        let tool_results = complete_fallback(&engine, "", "other", true, false)?;
        assert!(!tool_results.is_empty());
        Ok(())
    }

    #[test]
    fn format_aur_rollback_failure_omits_zero_official_prefix() {
        let aur_only = format_aur_rollback_failure(0, 2);
        assert!(aur_only.starts_with("2 AUR package(s) could not be downgraded"));
        assert!(!aur_only.contains("official"));

        let mixed = format_aur_rollback_failure(3, 1);
        assert!(mixed.starts_with("3 official package(s) restored; 1 AUR package(s)"));
    }

    #[cfg(feature = "arch")]
    #[tokio::test]
    async fn install_arch_rollback_packages_accepts_empty_slice() {
        restore_arch_cached_packages(crate::package_managers::Backend::Arch, &[])
            .await
            .expect("empty rollback package list succeeds");
        let client = crate::package_managers::AurClient::new().expect("aur client");
        let err = default_aur_rebuild_with(
            &client,
            crate::package_managers::Backend::Mock,
            "pkg",
            "1.0",
        )
        .await
        .expect_err("mock backend must refuse arch AUR rollback");
        assert!(err.to_string().contains("Cannot restore Arch packages"));
        let err = default_aur_rebuild_with(
            &client,
            crate::package_managers::Backend::Arch,
            "bad/pkg",
            "1.0",
        )
        .await
        .expect_err("invalid package name fails downgrade_from_history");
        assert!(!err.to_string().is_empty());
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn daemon_reports_already_running_when_socket_responds_to_ping() {
        use std::io::{Read as _, Write as _};
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().expect("sock dir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod sock dir");
        let sock_path = dir.path().join("omg.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock daemon");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut len_buf = [0_u8; 4];
            stream.read_exact(&mut len_buf).expect("read len");
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut frame = vec![0_u8; len];
            stream.read_exact(&mut frame).expect("read frame");
            let (_, payload) = crate::daemon::protocol::split_frame(&frame).expect("split");
            let req: crate::daemon::protocol::Request =
                bitcode::deserialize(payload).expect("decode");
            let resp = crate::daemon::protocol::Response::Success {
                id: req.id(),
                result: crate::daemon::protocol::ResponseResult::Ping("pong".to_owned()),
            };
            let wire = crate::daemon::protocol::encode_frame(&resp).expect("encode");
            let wire_len = u32::try_from(wire.len()).expect("frame len");
            stream
                .write_all(&wire_len.to_be_bytes())
                .expect("write len");
            stream.write_all(&wire).expect("write wire");
            stream.flush().expect("flush");
        });
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None::<&std::ffi::OsStr>),
                ("OMG_DISABLE_DAEMON", None::<&std::ffi::OsStr>),
            ],
            || {
                daemon_at(&sock_path, false).expect("daemon reports already running");
            },
        );
        server.join().expect("server thread");
    }

    #[cfg(all(unix, feature = "arch"))]
    #[test]
    fn arch_package_name_completions_read_private_alpm_database() -> Result<()> {
        const NAME: &str =
            "cli::commands::tests::arch_package_name_completions_read_private_alpm_database";
        let _ = (!crate::config::Settings::rerun_test_unprivileged(NAME)
            && !crate::core::testing::run_isolated_test(NAME))
        .then(|| -> Result<()> {
            let directory = tempfile::tempdir()?;
            let root = directory.path().join("root");
            let database = root.join("var/lib/pacman");
            let local = database.join("local");
            let sync = database.join("sync");
            std::fs::create_dir_all(local.join("pacman-1.0-1"))?;
            std::fs::create_dir_all(&sync)?;
            std::fs::write(local.join("ALPM_DB_VERSION"), "9\n")?;
            let desc = "%NAME%\npacman\n\n%VERSION%\n1.0-1\n\n%DESC%\nfixture\n\n%ARCH%\nx86_64\n\n%REASON%\n0\n";
            std::fs::write(local.join("pacman-1.0-1/desc"), desc)?;
            let config = directory.path().join("pacman.conf");
            std::fs::write(&config, "[options]\nSigLevel = Never\n")?;

            struct OverrideGuard;
            impl Drop for OverrideGuard {
                fn drop(&mut self) {
                    crate::core::paths::reset_test_overrides();
                }
            }
            let _guard = OverrideGuard;
            crate::core::paths::set_test_overrides(Some(root), Some(database));

            temp_env::with_vars(
                [
                    ("OMG_TEST_MODE", None::<&std::ffi::OsStr>),
                    ("OMG_PACMAN_CONF", Some(config.as_os_str())),
                    ("OMG_PACMAN_LOCAL_DIR", None),
                    ("OMG_PACMAN_SYNC_DIR", None),
                    ("OMG_CONFIG_DIR", Some(directory.path().as_os_str())),
                ],
                || -> Result<()> {
                    assert_eq!(
                        crate::package_managers::resolve_backend().ok(),
                        Some(crate::package_managers::Backend::Arch)
                    );
                    assert_eq!(get_installed_package_names()?, ["pacman"]);
                    assert_eq!(official_package_names()?, ["pacman"]);
                    Ok(())
                },
            )
        })
        .transpose()?;
        Ok(())
    }
}
