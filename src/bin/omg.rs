//! OMG CLI Binary
//!
//! The main command-line interface for OMG package manager.
//!
//! Uses a single tokio runtime for all async operations (Rust 2024 best practice).

// Use mimalloc as global allocator for 10-20% faster allocations
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use anyhow::Result;
use clap::Parser;

use omg_lib::cli::{Cli, Commands, SnapshotCommands};
use omg_lib::core::{is_root, set_yes_flag};

#[path = "omg/dispatch.rs"]
mod dispatch;
#[cfg(feature = "arch")]
#[path = "omg/elevated.rs"]
mod elevated;
#[path = "omg/fast.rs"]
mod fast;

fn strip_internal_invocation_markers(args: &mut Vec<String>, is_root: bool) -> (bool, bool) {
    let reexec_elevated = is_root
        && args.get(1).map(String::as_str) == Some(omg_lib::core::privilege::ELEVATED_MARKER);
    if !reexec_elevated {
        return (false, false);
    }
    args.remove(1);

    let parent_records =
        args.get(1).map(String::as_str) == Some(omg_lib::core::privilege::FLOW_PARENT_RECORDS);
    if parent_records {
        args.remove(1);
    }
    (true, parent_records)
}

fn direct_root_warning_required(args: &[String], is_root: bool, reexec_elevated: bool) -> bool {
    // Root bypasses normal discretionary-access checks, so keeping the full CLI
    // under root needlessly enlarges its authority:
    // https://man7.org/linux/man-pages/man7/capabilities.7.html
    is_root
        && !reexec_elevated
        && !args.iter().skip(1).any(|argument| {
            matches!(
                argument.as_str(),
                "-h" | "--help" | "-V" | "--version" | "--json" | "-q" | "--quiet"
            )
        })
}

fn try_native_dnf_admission(args: &[String], reexec_elevated: bool) -> Option<Result<()>> {
    if args.get(1).map(String::as_str) != Some("dnf-native") {
        return None;
    }
    Some((|| {
        anyhow::ensure!(
            reexec_elevated && omg_lib::core::privilege::is_root(),
            "Native DNF admission requires authenticated root re-execution"
        );
        anyhow::ensure!(
            args.get(2).map(String::as_str) == Some("--"),
            "Native DNF admission requires its fixed argument separator"
        );
        #[cfg(feature = "fedora")]
        {
            omg_lib::package_managers::dnf::DnfPackageManager::validate_admission_args(&args[3..])?;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(
                    omg_lib::package_managers::dnf::DnfPackageManager::execute_elevated_admission(
                        &args[3..],
                    ),
                )
        }
        #[cfg(not(feature = "fedora"))]
        anyhow::bail!("This build does not include native DNF admission")
    })())
}

#[cfg(unix)]
fn restore_sigpipe_default() -> Result<()> {
    use nix::sys::signal::{SigHandler, Signal, signal};

    // SAFETY: This runs once, before the runtime or any worker thread exists.
    // SIG_DFL restores normal Unix pipeline behavior without installing a
    // callback or accessing shared state from a signal handler.
    #[expect(
        unsafe_code,
        reason = "setting process signal disposition is inherently unsafe"
    )]
    unsafe {
        signal(Signal::SIGPIPE, SigHandler::SigDfl)?;
    }
    Ok(())
}

fn main() {
    #[cfg(unix)]
    if let Err(error) = restore_sigpipe_default() {
        finish(Err(error.context("Failed to configure Unix pipe handling")));
    }

    // Validate before dispatch. Panic diagnostics from env::args would print
    // the offending bytes, which may belong to a private argument.
    let mut args = Vec::new();
    for (index, value) in std::env::args_os().enumerate() {
        let Ok(argument) = value.into_string() else {
            finish(Err(anyhow::anyhow!("Argument {index} is not valid UTF-8")));
        };
        args.push(argument);
    }

    #[cfg(feature = "arch")]
    if let Err(error) = omg_lib::cli::packages::contain_inherited_transport(&args) {
        finish(Err(error));
    }

    if omg_lib::cli::update_notice::try_handle(&args) {
        std::process::exit(0);
    }

    if let Some(show_all) = fast::root_help_selection(&args) {
        finish(omg_lib::cli::help::print_root_help(show_all));
    }

    // Strip the sudo re-exec marker. Elevation travels via argv because
    // sudo's env_reset strips OMG_ELEVATED from the child environment (see
    // ELEVATED_MARKER in core::privilege). The marker is honored ONLY for a
    // root process: anyone else invoking the reserved token keeps their
    // arguments untouched and gets clap's unknown-command error.
    let (reexec_elevated, parent_records) =
        strip_internal_invocation_markers(&mut args, omg_lib::core::privilege::is_root());
    if reexec_elevated
        && args
            .get(1)
            .is_some_and(|arg| arg.starts_with(omg_lib::core::security::policy::POLICY_MARKER))
        && let Err(error) = omg_lib::core::security::policy::inherit_policy(&args.remove(1))
    {
        finish(Err(error));
    }
    if console::user_attended()
        && direct_root_warning_required(&args, omg_lib::core::privilege::is_root(), reexec_elevated)
    {
        eprintln!(
            "Warning: direct root execution is deprecated. Run OMG as your regular user; OMG requests sudo only for validated package transactions."
        );
    }
    // The marker has already been authenticated by root re-exec parsing.
    // Preserve its history-ownership contract if flags route the child through
    // the full clap path instead of the minimal transaction path.
    omg_lib::core::privilege::set_parent_owns_history(parent_records);

    if let Some(result) = try_native_dnf_admission(&args, reexec_elevated) {
        finish(result);
    }

    // FASTEST PATH: Elevated re-exec - skip ALL initialization
    // This runs when sudo omg re-execs us as root. Arch-only: the elevated
    // transaction path does not exist in backend-less builds, so the whole
    // block is gated out there instead of stubbed — no no-op stand-ins.
    fast::configure_fast_path_output(&args);

    #[cfg(feature = "arch")]
    {
        if let Some(result) = elevated::try_fast_elevated(&args, reexec_elevated, parent_records) {
            finish(result);
        }
    }

    match fast::try_fast_paths(&args) {
        Ok(true) => finish(Ok(())),
        Ok(false) => {}
        Err(error) => finish(Err(error)),
    }

    // None delegates to clap. Some(false) selects the direct backend fallback.
    let fast_result = fast::try_fast_search(&args).or_else(|| fast::try_fast_info(&args));
    if fast_result == Some(true) {
        finish(Ok(()));
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let result = match runtime {
        Ok(runtime) => runtime.block_on(async_main(args, fast_result == Some(false))),
        Err(error) => Err(anyhow::Error::new(error).context("Failed to initialize async runtime")),
    };

    finish(result);
}

/// Single owner of process-level error reporting.
///
/// Prints the error chain exactly once, followed by actionable guidance on
/// stderr (user-facing content, not a trace diagnostic), and selects the
/// process exit code. Returning `!` replaces the old `Result`-returning main,
/// whose anyhow `Termination` impl printed errors but could never show
/// suggestions or differentiate exit codes.
fn finish(result: Result<()>) -> ! {
    let result = complete_audit(
        result,
        omg_lib::core::security::audit::flush_pending_audit_events(),
    );
    match result {
        Ok(()) => {
            omg_lib::cli::update_notice::after_command();
            std::process::exit(0);
        }
        Err(error) => {
            use std::io::Write;
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "Error: {error:#}");
            if let Some(suggestion) = omg_lib::core::error::suggest_for_anyhow(&error) {
                let _ = writeln!(stderr, "\nSuggestion: {suggestion}");
            }
            std::process::exit(1);
        }
    }
}

fn complete_audit(operation: Result<()>, audit: Result<()>) -> Result<()> {
    match (operation, audit) {
        (result, Ok(())) => result,
        (Ok(()), Err(error)) => Err(error.context("Failed to flush audit events before exit")),
        (Err(error), Err(audit_error)) => Err(error.context(format!(
            "Failed to flush audit events before exit: {audit_error:#}"
        ))),
    }
}

async fn async_main(args: Vec<String>, fast_missed: bool) -> Result<()> {
    // Record startup time for telemetry
    omg_lib::core::telemetry::record_startup_time();

    let cmd_start = std::time::Instant::now();
    let cli = Cli::parse_from(&args);

    // A command already running when another process opts in has no
    // startup consent for its duration or exit status.
    let allow_telemetry =
        command_allows_telemetry(&cli.command) && !omg_lib::core::telemetry::is_telemetry_opt_out();
    if allow_telemetry {
        omg_lib::core::telemetry::track_session_start();
    }

    // Set the yes flag globally based on command
    let yes_flag = matches!(
        &cli.command,
        Commands::Install { yes: true, .. }
            | Commands::Remove { yes: true, .. }
            | Commands::Update { yes: true, .. }
            | Commands::Clean { yes: true, .. }
            | Commands::Rollback { yes: true, .. }
            | Commands::Workspace {
                command: omg_lib::cli::WorkspaceCommands::Run { yes: true, .. },
            }
            | Commands::Snapshot {
                command: SnapshotCommands::Restore { yes: true, .. }
            }
    );
    set_yes_flag(yes_flag);

    if let Commands::Install {
        packages,
        allow_local_file,
        ..
    } = &cli.command
    {
        omg_lib::core::security::ensure_local_archive_consent(packages, *allow_local_file)?;
    }

    // Reject a binary built for another distro before package commands can
    // connect to a daemon, request elevation, or touch a package database.
    if command_uses_package_backend(&cli.command) {
        omg_lib::package_managers::resolve_backend()?;
    }

    // SECURITY: Validate package names
    validate_package_security(&cli.command)?;

    // Configure terminal rendering before any long-running command starts.
    omg_lib::cli::modern_ui::configure_output(cli.verbose, cli.quiet || cli.json);

    // Initialize logging. JSON mode implies quiet logging: the
    // advertised contract (tests/arch_cli_contracts.rs
    // advertised_json_outputs_are_valid_json) requires empty stderr on
    // success, so warnings such as the missing-config-dir notice must not
    // leak there. Explicit RUST_LOG still wins inside init_logging.
    init_logging(cli.verbose, cli.quiet || cli.json);

    let telemetry_ping = if allow_telemetry {
        spawn_telemetry_ping()
    } else {
        None
    };

    if matches!(
        &cli.command,
        Commands::Install { .. }
            | Commands::Remove { .. }
            | Commands::Update { .. }
            | Commands::Sync
            | Commands::Clean { .. }
    ) {
        omg_lib::core::maybe_show_turbo_hint();
    }

    if !omg_lib::core::paths::test_mode() && command_requires_root(&cli.command) && !is_root() {
        // Use run_self_sudo directly — elevate_if_needed creates a nested tokio
        // runtime which panics with "Cannot start a runtime from within a runtime"
        let args_refs: Vec<&str> = args.iter().skip(1).map(String::as_str).collect();
        return omg_lib::core::privilege::run_self_sudo(&args_refs).await;
    }

    let ctx = omg_lib::cli::CliContext { json: cli.json };

    let result = dispatch::dispatch_command(&cli.command, &ctx, fast_missed).await;
    if allow_telemetry {
        finish_command_telemetry(cmd_start, command_name(&cli.command), result.is_ok()).await;
    }
    if let Some(task) = telemetry_ping {
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::debug!("Install telemetry ping failed: {error}"),
            Err(error) => tracing::debug!("Install telemetry task failed: {error}"),
        }
    }
    result
}

/// Cleanup confirms intent as the caller and delegates only native writes.
/// DNF also refreshes the caller's cache before elevating its system sync.
fn command_requires_root(command: &Commands) -> bool {
    let native_fedora = cfg!(feature = "fedora")
        && matches!(
            omg_lib::core::env::distro::detect_distro(),
            omg_lib::core::env::distro::Distro::Fedora,
        );
    matches!(command, Commands::Sync) && !native_fedora
}

const fn command_uses_package_backend(command: &Commands) -> bool {
    matches!(
        command,
        Commands::Search { .. }
            | Commands::Install { .. }
            | Commands::Remove { .. }
            | Commands::Update { .. }
            | Commands::Info { .. }
            | Commands::Why { .. }
            | Commands::Blame { .. }
            | Commands::Outdated
            | Commands::Size { .. }
            | Commands::Clean { .. }
            | Commands::Explicit { .. }
            | Commands::ExplicitCount
            | Commands::TotalCount
            | Commands::OrphanCount
            | Commands::UpdateCount
            | Commands::Sync
            | Commands::Status { .. }
            | Commands::Rollback { .. }
            | Commands::Dash
    )
}

fn validate_package_security(command: &Commands) -> Result<()> {
    match command {
        Commands::Install { packages, .. } => {
            #[cfg(feature = "fedora")]
            if omg_lib::package_managers::resolve_backend()?
                == omg_lib::package_managers::Backend::Fedora
            {
                return omg_lib::package_managers::DnfPackageManager::validate_install_selectors(
                    packages,
                );
            }
            #[cfg(any(feature = "debian", feature = "debian-pure"))]
            if omg_lib::core::env::distro::is_debian_like() {
                omg_lib::core::security::validate_debian_package_names_or_files(packages)?;
            } else {
                omg_lib::core::security::validate_package_names_or_files(packages)?;
            }
            #[cfg(not(any(feature = "debian", feature = "debian-pure")))]
            omg_lib::core::security::validate_package_names_or_files(packages)?;
        }
        Commands::Remove { packages, .. } => {
            #[cfg(feature = "debian")]
            if omg_lib::package_managers::resolve_backend()?
                == omg_lib::package_managers::Backend::Debian
            {
                return omg_lib::package_managers::AptPackageManager::validate_removal_selectors(
                    packages,
                );
            }
            #[cfg(feature = "fedora")]
            if omg_lib::package_managers::resolve_backend()?
                == omg_lib::package_managers::Backend::Fedora
            {
                return omg_lib::package_managers::DnfPackageManager::validate_package_selectors(
                    packages,
                );
            }
            omg_lib::core::security::validate_package_names(packages)?;
        }
        Commands::Info { package } => omg_lib::cli::packages::validate_info_selector(package)?,
        Commands::Why { package, .. } | Commands::Blame { package } => {
            #[cfg(feature = "fedora")]
            if omg_lib::package_managers::resolve_backend()?
                == omg_lib::package_managers::Backend::Fedora
            {
                omg_lib::package_managers::DnfPackageManager::validate_query_selector(package)?;
            } else {
                omg_lib::core::security::validate_package_name(package)?;
            }
            #[cfg(not(feature = "fedora"))]
            omg_lib::core::security::validate_package_name(package)?;
        }
        _ => {}
    }
    Ok(())
}

/// Initialize tracing/logging subsystem
fn init_logging(verbose: u8, quiet: bool) {
    let env_filter = if std::env::var("RUST_LOG").is_ok() {
        // RUST_LOG owns filtering verbatim; do not override the user's choice.
        tracing_subscriber::EnvFilter::from_default_env()
    } else if quiet {
        // Quiet mode: errors only.
        tracing_subscriber::EnvFilter::new("error")
    } else {
        // Map -v counts to levels (0=WARN, 1=INFO, 2=DEBUG, 3+=TRACE).
        let level = match verbose {
            0 => tracing::Level::WARN,
            1 => tracing::Level::INFO,
            2 => tracing::Level::DEBUG,
            _ => tracing::Level::TRACE,
        };
        tracing_subscriber::EnvFilter::new(level.to_string())
    };

    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .with_ansi(console::colors_enabled())
        .without_time()
        .init();
}

/// Privacy and account commands do not trigger background uploads. Never
/// flush queued events across a change in consent or account identity.
fn command_allows_telemetry(command: &Commands) -> bool {
    use omg_lib::cli::ConfigCommands;
    match command {
        #[cfg(feature = "license")]
        Commands::Account { .. } => false,
        Commands::Privacy { .. }
        | Commands::Init {
            defaults: false, ..
        }
        | Commands::Config {
            command: Some(ConfigCommands::Reset { .. }),
        } => false,
        Commands::Config {
            command: Some(ConfigCommands::Set { key, .. }),
        } => key != "telemetry.enabled",
        _ => true,
    }
}

/// Spawn telemetry ping on first run
fn spawn_telemetry_ping() -> Option<tokio::task::JoinHandle<Result<()>>> {
    (omg_lib::core::telemetry::is_first_run() && !omg_lib::core::telemetry::is_telemetry_opt_out())
        .then(|| tokio::spawn(omg_lib::core::telemetry::ping_install()))
}

/// Track command analytics and flush
/// Canonical command name for analytics, independent of user-facing aliases
/// (`s`, `i`, `u`, `sy`, …) and of argument order.
const fn command_name(command: &Commands) -> &'static str {
    match command {
        Commands::Search { .. } => "search",
        Commands::Install { .. } => "install",
        Commands::Remove { .. } => "remove",
        Commands::Update { .. } => "update",
        Commands::Info { .. } => "info",
        Commands::Why { .. } => "why",
        Commands::Outdated => "outdated",
        Commands::Size { .. } => "size",
        Commands::Blame { .. } => "blame",
        Commands::Diff { .. } => "diff",
        Commands::Snapshot { .. } => "snapshot",
        Commands::Ci { .. } => "ci",
        Commands::Migrate { .. } => "migrate",
        Commands::Clean { .. } => "clean",
        Commands::Explicit { .. } => "explicit",
        Commands::ExplicitCount => "ec",
        Commands::TotalCount => "tc",
        Commands::OrphanCount => "oc",
        Commands::UpdateCount => "uc",
        Commands::Sync => "sync",
        Commands::Use { .. } => "use",
        Commands::List { .. } => "list",
        Commands::Hook { .. } => "hook",
        Commands::Hooks { .. } => "hooks",
        Commands::Workspace { .. } => "workspace",
        Commands::HookEnv { .. } => "hook-env",
        #[cfg(unix)]
        Commands::Daemon { .. } => "daemon",
        Commands::Config { .. } => "config",
        Commands::Privacy { .. } => "privacy",
        Commands::SelfUpdate { .. } => "self-update",
        Commands::Completions { .. } => "completions",
        Commands::Which { .. } => "which",
        Commands::Complete { .. } => "complete",
        Commands::Status { .. } => "status",
        Commands::Doctor { .. } => "doctor",
        Commands::GenerateMan { .. } => "generate-man",
        #[cfg(unix)]
        Commands::DaemonStatus => "daemon-status",
        Commands::Audit { .. } => "audit",
        Commands::New { .. } => "new",
        Commands::Run { .. } => "run",
        Commands::Tool { .. } => "tool",
        Commands::Env { .. } => "env",
        Commands::Team { .. } => "team",
        Commands::Container { .. } => "container",
        #[cfg(feature = "license")]
        Commands::Account { .. } => "account",
        Commands::Fleet { .. } => "fleet",
        Commands::Enterprise { .. } => "enterprise",
        Commands::History { .. } => "history",
        Commands::Rollback { .. } => "rollback",
        Commands::Dash => "dash",
        Commands::Stats => "stats",
        #[cfg(unix)]
        Commands::Metrics => "metrics",
        Commands::Init { .. } => "init",
    }
}

async fn finish_command_telemetry(
    command_started: std::time::Instant,
    command_name: &str,
    success: bool,
) {
    let duration_ms = command_started.elapsed().as_millis() as u64;
    let backend = omg_lib::core::telemetry::get_backend();
    omg_lib::core::telemetry::track_command_event(
        command_name,
        duration_ms,
        success,
        Some(&backend),
    );
    omg_lib::core::telemetry::end_session_and_flush().await;
    omg_lib::core::usage::sync_usage_now().await;
}

#[cfg(test)]
#[path = "omg/fast_path_tests.rs"]
mod fast_path_tests;
#[cfg(test)]
#[path = "omg/tests.rs"]
mod tests;
