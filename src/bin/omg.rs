//! OMG CLI Binary
//!
//! The main command-line interface for OMG package manager.
//!
//! Uses a single tokio runtime for all async operations (Rust 2024 best practice).

// Use mimalloc as global allocator for 10-20% faster allocations
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use anyhow::{Context, Result};
use clap::Parser;

#[cfg(feature = "license")]
use omg_lib::cli::AccountCommands;
use omg_lib::cli::doctor;
use omg_lib::cli::new;
use omg_lib::cli::packages;
use omg_lib::cli::runtimes;
use omg_lib::cli::security;

use omg_lib::cli::{
    CiCommands, Cli, Commands, ContainerCommands, LocalCommandRunner, MigrateCommands,
    SnapshotCommands, commands,
};
use omg_lib::cli::{blame, ci, diff, migrate, outdated, size, snapshot, why};
use omg_lib::core::{is_root, set_yes_flag};
use omg_lib::hooks;

/// Print minimal success message for fast elevated path
#[cfg(feature = "arch")]
fn print_fast_success(packages: &[String], action: &str) {
    let packages: Vec<String> = packages
        .iter()
        .map(|pkg| omg_lib::core::security::artifact::display_target(pkg).to_owned())
        .collect();
    let msg = if packages.len() == 1 {
        format!("1 package {action}")
    } else {
        format!("{} packages {action}", packages.len())
    };
    omg_lib::cli::modern_ui::print_success_with_packages(&msg, &packages);
}

#[cfg(feature = "arch")]
fn execute_fast_system_update(suffix: &str) -> Result<()> {
    use omg_lib::core::history::HistoryManager;

    let history = HistoryManager::new()?;
    let updates = omg_lib::package_managers::get_update_list()?;
    execute_recorded_system_update(&history, updates, || {
        omg_lib::package_managers::execute_transaction(
            Vec::new(),
            omg_lib::package_managers::TransactionKind::SystemUpgrade,
            None,
        )
    })?;
    println!(
        "\n  {} System updated successfully{suffix}\n",
        omg_lib::cli::style::positive("✓")
    );
    Ok(())
}

#[cfg(feature = "arch")]
fn execute_recorded_system_update(
    history: &omg_lib::core::history::HistoryManager,
    updates: Vec<omg_lib::package_managers::types::UpdateInfo>,
    operation: impl FnOnce() -> Result<()>,
) -> Result<()> {
    use omg_lib::core::history::{PackageChange, TransactionType};

    let changes: Vec<PackageChange> = updates
        .into_iter()
        .map(|update| PackageChange {
            architecture: None,
            name: update.name,
            old_version: Some(update.old_version),
            new_version: Some(update.new_version),
            source: update.repo,
        })
        .collect();

    history.finish_operation(TransactionType::Update, changes, operation())
}

/// Split an elevated re-exec invocation into its sub-command and trailing
/// package tokens (`omg <command> ... -- <packages...>`).
///
/// Returns `None` when the invocation must fall through to full clap parsing:
/// missing sub-command or `--` separator, any token between the command and
/// separator, or any flag-looking package token. The minimal path accepts only
/// the internal protocol shape `omg <command> -- <packages...>`. Install and
/// remove without a history-owning parent use the normal CLI history owner.
#[cfg(feature = "arch")]
fn split_elevated_invocation(args: &[String], parent_records: bool) -> Option<(&str, &[String])> {
    let command = args.get(1)?;
    if matches!(command.as_str(), "install" | "install-plan" | "remove") && !parent_records {
        return None;
    }
    let separator_pos = args.iter().position(|a| a == "--")?;
    if separator_pos != 2 {
        return None;
    }
    // Flag-looking package tokens select behavior this path cannot honor, so
    // the full CLI re-dispatch must handle them instead. Silently dropping
    // `--check` or `--dry-run` would turn a read-only request into a
    // destructive mutation.
    if args[separator_pos + 1..]
        .iter()
        .any(|arg| arg.starts_with('-'))
    {
        return None;
    }
    let packages = &args[separator_pos + 1..];
    // A targeted request must never become a whole-system upgrade.
    if !packages.is_empty()
        && matches!(
            command.as_str(),
            "update" | "upgrade" | "fullupdate" | "turboupdate" | "sync"
        )
    {
        return None;
    }
    Some((command.as_str(), packages))
}

/// Derive the rendering policy for fast paths that bypass clap, so they
/// see the same quiet/verbose contract as normal dispatch. Global flags
/// are scanned directly instead of running full argument parsing to keep
/// the fast path fast; `--` ends flag scanning.
///
/// The global `--json` flag is threaded here as well: JSON results must own
/// stdout while diagnostics stay on stderr, so `--json` implies quiet output.
/// This runs before every fast path, including the sudo re-exec child (whose
/// argv preserves the flag via the elevation payload), keeping stdout
/// pure-JSON on both the normal and the elevated path.
fn configure_fast_path_output(args: &[String]) {
    let mut verbose = 0u8;
    let mut quiet = false;
    let mut json = false;
    for token in args.iter().skip(1) {
        if token == "--" {
            break;
        }
        if let Some(short_flags) = token.strip_prefix('-').filter(|t| !t.starts_with('-')) {
            for flag in short_flags.chars() {
                match flag {
                    'v' => verbose = verbose.saturating_add(1),
                    'q' => quiet = true,
                    _ => {}
                }
            }
        } else {
            match token.as_str() {
                "--verbose" => verbose = verbose.saturating_add(1),
                "--quiet" => quiet = true,
                "--json" => json = true,
                _ => {}
            }
        }
    }
    omg_lib::cli::modern_ui::configure_output(verbose, quiet || json);
}

#[cfg(feature = "arch")]
fn try_fast_elevated(
    args: &[String],
    reexec_elevated: bool,
    parent_records: bool,
) -> Option<Result<()>> {
    try_fast_elevated_with(
        args,
        reexec_elevated,
        omg_lib::core::privilege::is_root(),
        parent_records,
        omg_lib::package_managers::execute_transaction,
    )
}

#[cfg(feature = "arch")]
fn try_fast_elevated_with(
    args: &[String],
    reexec_elevated: bool,
    elevated_root: bool,
    parent_records: bool,
    execute_install: impl FnOnce(
        Vec<String>,
        omg_lib::package_managers::TransactionKind,
        Option<&mut alpm::Alpm>,
    ) -> Result<()>,
) -> Option<Result<()>> {
    // The internal argv marker selects this path. An environment flag is not
    // accepted because permissive sudoers `env_keep`/`SETENV` rules can carry
    // caller-controlled values into the root process.
    if !(reexec_elevated && elevated_root) {
        return None;
    }

    // Privileged re-exec entrypoints: "upgrade", "fullupdate", and "turboupdate"
    // are NOT clap-defined user commands. They exist so internal privileged flows
    // can re-exec `sudo omg …` and land directly on the minimal transaction path
    // (see ALLOWED_ROOT_OPS in src/core/privilege/mod.rs and the run_privileged_operation
    // labels in src/cli/packages/update/arch.rs). They still require the literal `--`
    // separator and accept no targets. Other shapes fall through to clap.
    let (command, package_tokens) = split_elevated_invocation(args, parent_records)?;
    let selected = match omg_lib::package_managers::resolve_backend() {
        Ok(backend) => backend,
        Err(error) => return Some(Err(error)),
    };
    if selected != omg_lib::package_managers::Backend::Arch {
        return Some(Err(anyhow::anyhow!(
            "Privileged ALPM transactions require an Arch host"
        )));
    }
    let packages: Vec<String> = package_tokens.to_vec();

    // Handle commands that may have packages
    match command {
        omg_lib::package_managers::arch_install::ELEVATED_INSTALL => {
            Some(if let [handoff] = packages.as_slice() {
                omg_lib::package_managers::arch_install::execute_handoff(handoff)
            } else {
                Err(anyhow::anyhow!(
                    "Private installation requires exactly one sealed descriptor"
                ))
            })
        }
        "omarchy-native" => Some((|| {
            use omg_lib::package_managers::arch::{
                NativeOmarchyInteraction, NativeOmarchyOperation,
            };
            let [operation, interaction] = packages.as_slice() else {
                anyhow::bail!(
                    "Native Omarchy stages require exactly one operation and interaction mode"
                );
            };
            let operation = NativeOmarchyOperation::from_argument(operation)
                .ok_or_else(|| anyhow::anyhow!("Unknown native Omarchy package operation"))?;
            let interaction = NativeOmarchyInteraction::from_argument(interaction)
                .ok_or_else(|| anyhow::anyhow!("Unknown native Omarchy interaction mode"))?;
            omg_lib::package_managers::arch::execute_native_omarchy_operation(
                operation,
                interaction,
            )
        })()),
        "install" if !packages.is_empty() => {
            // Validate package names or local package files (security).
            omg_lib::core::security::validate_package_names_or_files(&packages).ok()?;
            // Direct transaction with minimal success output
            let is_local_artifact = packages
                .iter()
                .any(|package| omg_lib::core::security::is_local_package_file(package));
            let kind = if is_local_artifact {
                omg_lib::package_managers::TransactionKind::InstallLocalArchive
            } else {
                omg_lib::package_managers::TransactionKind::Install
            };
            let result = execute_install(packages.clone(), kind, None);
            if result.is_ok() {
                print_fast_success(&packages, "installed");
            }
            Some(result)
        }
        "remove" if !packages.is_empty() => {
            // Validate package names (security)
            omg_lib::core::security::validate_package_names(&packages).ok()?;
            let result = omg_lib::package_managers::execute_transaction(
                packages.clone(),
                omg_lib::package_managers::TransactionKind::Remove { recursive: false },
                None,
            );
            if result.is_ok() {
                print_fast_success(&packages, "removed");
            }
            Some(result)
        }
        "update" | "upgrade" => Some(execute_fast_system_update("")),
        "fullupdate" => {
            println!();
            println!(
                "  {} Syncing package databases...",
                omg_lib::cli::style::accent("→")
            );

            let sync_result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(anyhow::Error::from)
                .and_then(|rt| rt.block_on(omg_lib::package_managers::sync_databases_parallel()));

            if let Err(e) = sync_result {
                return Some(Err(e));
            }

            println!("  {} Upgrading system...", omg_lib::cli::style::accent("→"));
            println!();

            Some(execute_fast_system_update(""))
        }
        "turboupdate" => {
            println!(
                "\n  {} Turbo upgrade (skipping sync)...\n",
                omg_lib::cli::style::community("🚀")
            );
            Some(execute_fast_system_update(" (turbo)"))
        }
        "sync" => {
            // Database sync - run in blocking context
            Some(
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(anyhow::Error::from)
                    .and_then(|rt| {
                        rt.block_on(omg_lib::package_managers::sync_databases_parallel())
                    }),
            )
        }
        _ => None,
    }
}

/// Parse a positive `--limit` value accepted by the fast search path.
/// Returns `None` for non-numeric or zero values so the invocation defers to
/// clap/async (which handles zero-limit queries and invalid-value diagnostics).
fn parse_fast_limit(value: &str) -> Option<usize> {
    match value.parse::<usize>() {
        Ok(limit @ 1..) => Some(limit),
        _ => None,
    }
}

fn has_help_flag(args: &[String]) -> bool {
    args.iter().any(|a| matches!(a.as_str(), "--help" | "-h"))
}

fn root_help_selection(args: &[String]) -> Option<bool> {
    let tail = args.get(1..)?;
    if tail.is_empty()
        || tail.len() > 2
        || tail
            .iter()
            .any(|arg| !matches!(arg.as_str(), "--help" | "-h" | "help" | "--all-commands"))
    {
        return None;
    }

    tail.iter()
        .any(|arg| matches!(arg.as_str(), "--help" | "-h" | "help"))
        .then(|| tail.iter().any(|arg| arg == "--all-commands"))
}

/// True when the global `--json` flag appears anywhere in the raw arguments.
/// Pre-parse fast paths that cannot render JSON must defer to clap when set.
fn has_json_flag(args: &[String]) -> bool {
    args.iter().any(|a| a == "--json")
}

/// Prompt counter commands folded from the former omg-fast binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FastCounter {
    Explicit,
    Total,
    Orphan,
    Updates,
}

fn parse_fast_counter_cmd(args: &[String]) -> Option<FastCounter> {
    if has_help_flag(args) || has_json_flag(args) || args.len() != 2 {
        return None;
    }
    match args[1].as_str() {
        "ec" => Some(FastCounter::Explicit),
        "tc" => Some(FastCounter::Total),
        "oc" => Some(FastCounter::Orphan),
        "uc" => Some(FastCounter::Updates),
        _ => None,
    }
}

fn print_fast_counter(
    counter: FastCounter,
    total: u32,
    explicit: u32,
    orphans: u32,
    updates: u32,
    json: bool,
) {
    let value = match counter {
        FastCounter::Total => total,
        FastCounter::Explicit => explicit,
        FastCounter::Orphan => orphans,
        FastCounter::Updates => updates,
    };
    print_counter_value(value, json);
}

fn print_counter_value(value: u32, json: bool) {
    if json {
        println!("{}", serde_json::json!({"count": value}));
    } else {
        println!("{value}");
    }
}

#[cfg(unix)]
fn fast_status_from_daemon() -> Result<(u32, u32, u32, u32)> {
    use omg_lib::core::client::{PROMPT_COUNTER_TIMEOUT, SyncDaemonClient};
    use omg_lib::daemon::protocol::{Request, ResponseResult};

    let mut client = SyncDaemonClient::acquire_with_timeout(PROMPT_COUNTER_TIMEOUT)?;
    let ResponseResult::Status(status) = client.call(&Request::Status { id: 0 })? else {
        anyhow::bail!("Unexpected response from daemon");
    };
    Ok((
        status.total_packages as u32,
        status.explicit_packages as u32,
        status.orphan_packages as u32,
        status.updates_available as u32,
    ))
}

/// Ultra-fast path for prompt counters (`omg ec|tc|oc|uc`).
fn try_fast_counter(args: &[String]) -> Result<bool> {
    let Some(counter) = parse_fast_counter_cmd(args) else {
        return Ok(false);
    };
    try_print_counter(counter, false)
}

async fn run_counter(counter: FastCounter, json: bool) -> Result<()> {
    if try_print_counter(counter, json)? {
        return Ok(());
    }
    let manager = omg_lib::package_managers::get_package_manager()?;
    #[cfg(feature = "fedora")]
    if manager.name() == "dnf" {
        let count = match counter {
            FastCounter::Orphan => {
                Some(omg_lib::package_managers::DnfPackageManager::orphan_count().await?)
            }
            FastCounter::Updates => {
                Some(omg_lib::package_managers::DnfPackageManager::update_count().await?)
            }
            FastCounter::Explicit | FastCounter::Total => None,
        };
        if let Some(count) = count {
            print_counter_value(count.try_into()?, json);
            return Ok(());
        }
    }
    let (total, explicit, orphans, updates) = manager.get_status(false).await?;
    print_fast_counter(
        counter,
        total.try_into()?,
        explicit.try_into()?,
        orphans.try_into()?,
        updates.try_into()?,
        json,
    );
    Ok(())
}

fn try_print_counter(counter: FastCounter, json: bool) -> Result<bool> {
    let selected_backend = omg_lib::package_managers::resolve_backend()?;
    if counter == FastCounter::Explicit {
        packages::explicit_sync_with_json(true, json)?;
        return Ok(true);
    }

    if omg_lib::core::paths::test_mode() {
        let (total, explicit, orphans, updates) = omg_lib::package_managers::get_system_status()?;
        print_fast_counter(
            counter,
            total.try_into()?,
            explicit.try_into()?,
            orphans.try_into()?,
            updates.try_into()?,
            json,
        );
        return Ok(true);
    }

    #[cfg(feature = "fedora")]
    if selected_backend == omg_lib::package_managers::Backend::Fedora {
        if counter == FastCounter::Total {
            let total = omg_lib::package_managers::DnfPackageManager::new().installed_count()?;
            print_counter_value(total.try_into()?, json);
            return Ok(true);
        }
        // DNF reasons and repository metadata can change independently of
        // RPM. Query only the selected count on the dispatched path.
        return Ok(false);
    }

    if let Some(status) = omg_lib::core::fast_status::FastStatus::read_default() {
        print_fast_counter(
            counter,
            status.total_packages,
            status.explicit_packages,
            status.orphan_packages,
            status.updates_available,
            json,
        );
        return Ok(true);
    }

    #[cfg(target_os = "macos")]
    if selected_backend == omg_lib::package_managers::Backend::MacOS
        && matches!(counter, FastCounter::Total | FastCounter::Orphan)
    {
        let (total, _, orphans) = omg_lib::package_managers::get_counts()?;
        print_fast_counter(counter, total.try_into()?, 0, orphans.try_into()?, 0, json);
        return Ok(true);
    }

    #[cfg(unix)]
    if let Ok((total, explicit, orphans, updates)) = fast_status_from_daemon() {
        print_fast_counter(counter, total, explicit, orphans, updates, json);
        return Ok(true);
    }

    #[cfg(feature = "arch")]
    if selected_backend == omg_lib::package_managers::Backend::Arch
        && let Ok((total, explicit, orphans)) =
            omg_lib::package_managers::pacman_db::get_counts_fast()
    {
        let updates = if counter == FastCounter::Updates {
            omg_lib::package_managers::pacman_db::check_updates_cached()?
                .len()
                .try_into()?
        } else {
            0 // Other counter selections do not consume the updates field.
        };
        print_fast_counter(
            counter,
            total as u32,
            explicit as u32,
            orphans as u32,
            updates,
            json,
        );
        return Ok(true);
    }

    #[cfg(not(any(feature = "arch", feature = "fedora", target_os = "macos")))]
    let _ = selected_backend;

    // A cache/daemon miss must reach the selected backend through the normal
    // async dispatcher, including Debian and Fedora. Do not invent zero counts.
    Ok(false)
}

/// Ultra-fast path for explicit --count (bypasses tokio entirely)
fn try_fast_explicit_count(args: &[String]) -> Result<bool> {
    try_fast_explicit_count_with(
        args,
        omg_lib::package_managers::resolve_backend,
        omg_lib::core::fast_status::FastStatus::read_explicit_count,
        packages::explicit_sync,
    )
}

fn try_fast_explicit_count_with(
    args: &[String],
    resolve_backend: impl FnOnce() -> Result<omg_lib::package_managers::Backend>,
    read_explicit_count: impl FnOnce() -> Option<usize>,
    explicit_sync: impl FnOnce(bool) -> Result<()>,
) -> Result<bool> {
    if has_help_flag(args) || has_json_flag(args) {
        return Ok(false);
    }

    if args.len() == 3 && args[1] == "explicit" && matches!(args[2].as_str(), "--count" | "-c") {
        let backend = resolve_backend()?;
        #[cfg(feature = "fedora")]
        if backend == omg_lib::package_managers::Backend::Fedora {
            return Ok(false);
        }
        if backend == omg_lib::package_managers::Backend::Mock {
            explicit_sync(true)?;
            return Ok(true);
        }
        if let Some(count) = read_explicit_count() {
            println!("{count}");
            return Ok(true);
        }
        explicit_sync(true)?;
        return Ok(true);
    }
    Ok(false)
}

/// Ultra-fast path for simple search
///
/// Handles: `omg search <query>`, `omg s <query>`, `omg search <query> --no-aur`
/// Falls through to the async path for `--detailed` or `--json`.
fn try_fast_search(args: &[String]) -> Result<bool> {
    if has_help_flag(args) {
        return Ok(false);
    }

    // Need at least: ["omg", "search", "<query>"]
    if args.len() < 3 {
        return Ok(false);
    }

    let cmd = &args[1];
    if cmd != "search" && cmd != "s" {
        return Ok(false);
    }

    // Find query (first non-flag arg after the command) and parse flags
    let mut query: Option<&str> = None;
    let mut no_aur = false;
    let mut limit: usize = 15;
    let mut saw_limit = false;
    let mut i = 2usize;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "--no-aur" if !no_aur => no_aur = true,
            "--limit" if !saw_limit => {
                saw_limit = true;
                i += 1;
                if i >= args.len() {
                    return Ok(false);
                }
                let Some(parsed) = parse_fast_limit(&args[i]) else {
                    return Ok(false);
                };
                limit = parsed;
            }
            s if s.starts_with("--limit=") && !saw_limit => {
                saw_limit = true;
                let Some(parsed) = parse_fast_limit(&s["--limit=".len()..]) else {
                    return Ok(false);
                };
                limit = parsed;
            }
            // Any other flag means this search needs the full async path
            s if s.starts_with('-') => return Ok(false),
            s => {
                if query.is_some() {
                    // Multiple positional args — not a simple search
                    return Ok(false);
                }
                query = Some(s);
            }
        }
        i += 1;
    }

    let Some(query) = query else {
        return Ok(false);
    };

    packages::search_sync_cli_with_limit(query, false, no_aur, limit)
}

/// Ultra-fast path for simple info
fn try_fast_info(args: &[String]) -> Result<Option<bool>> {
    if has_help_flag(args) || has_json_flag(args) {
        return Ok(None);
    }

    let Some(package) = info_package_from_fast_args(args) else {
        return Ok(None);
    };
    Ok(Some(packages::info_sync(package)?))
}

/// `omg info fd` plus global quiet/verbose flags in any order.
fn info_package_from_fast_args(args: &[String]) -> Option<&str> {
    let mut package = None;
    let mut saw_info = false;
    let mut saw_quiet = false;
    for token in args.iter().skip(1) {
        if token == "--" {
            return None;
        }
        match token.as_str() {
            "info" if !saw_info => saw_info = true,
            "-v" | "--verbose" => {}
            "--quiet" if !saw_quiet => saw_quiet = true,
            s if s.starts_with("--") => return None,
            s if s.starts_with('-') => {
                for flag in s.chars().skip(1) {
                    match flag {
                        'v' => {}
                        'q' if !saw_quiet => saw_quiet = true,
                        _ => return None,
                    }
                }
            }
            s => {
                if !saw_info || package.is_some() || s.is_empty() {
                    return None;
                }
                package = Some(s);
            }
        }
    }
    package.filter(|_| saw_info)
}

fn try_fast_completions(args: &[String]) -> Result<bool> {
    if has_help_flag(args) {
        return Ok(false);
    }

    if matches!(args.len(), 3 | 4)
        && args[1] == "completions"
        && (args.len() == 3 || args[3] == "--stdout")
        && !has_json_flag(args)
    {
        let shell = &args[2];
        if shell.starts_with('-') {
            return Ok(false);
        }

        let stdout = args.len() == 4;

        match shell.to_lowercase().as_str() {
            "bash" | "zsh" | "fish" => {
                hooks::completions::generate_completions(shell, stdout)?;
                return Ok(true);
            }
            _ => {
                return Ok(false);
            }
        }
    }
    Ok(false)
}

/// Ultra-fast path for which command
fn try_fast_which(args: &[String]) -> Result<bool> {
    if has_help_flag(args) {
        return Ok(false);
    }

    if args.len() == 3 && args[1] == "which" {
        let runtime = &args[2];
        if runtime.starts_with('-') {
            return Ok(false);
        }
        handle_which_command(runtime)?;
        return Ok(true);
    }
    Ok(false)
}

/// Parsed form of a pre-parse `omg list|ls` invocation tail: optional runtime
/// plus whether the global `--json` flag was set. `None` means any token forces
/// the full clap path (which also owns unknown-flag error reporting).
fn parse_fast_list_tail(tail: &[String]) -> Option<(Option<&str>, bool)> {
    let mut runtime = None;
    let mut json = false;
    for arg in tail {
        match arg.as_str() {
            "--json" if !json => json = true,
            s if s.starts_with('-') => return None,
            s => {
                if runtime.is_some() {
                    return None;
                }
                runtime = Some(s);
            }
        }
    }
    Some((runtime, json))
}

/// Ultra-fast path for list command
fn try_fast_list(args: &[String]) -> Result<bool> {
    if has_help_flag(args) {
        return Ok(false);
    }

    if args.len() >= 2 && matches!(args[1].as_str(), "list" | "ls") {
        if args
            .iter()
            .any(|a| matches!(a.as_str(), "--available" | "-a"))
        {
            return Ok(false);
        }

        let Some((runtime, json)) = parse_fast_list_tail(&args[2..]) else {
            return Ok(false);
        };

        // The invocation is fully parsed. A backend failure belongs to the
        // standard error reporter, not a second execution through clap.
        runtimes::list_versions_sync(runtime, json)?;
        return Ok(true);
    }
    Ok(false)
}

fn parse_fast_status(args: &[String]) -> Option<bool> {
    if has_help_flag(args) {
        return None;
    }

    match args {
        [_, cmd] if cmd == "status" => Some(false),
        [_, cmd, flag] if cmd == "status" && matches!(flag.as_str(), "--fast" | "-f") => Some(true),
        _ => None,
    }
}

/// Ultra-fast path for status command
fn try_fast_status(args: &[String]) -> Result<bool> {
    let Some(fast) = parse_fast_status(args) else {
        return Ok(false);
    };

    if fast {
        commands::status_sync_with_fast(true).context("Status check failed")?;
    } else {
        commands::status_sync().context("Status check failed")?;
    }
    Ok(true)
}

fn parse_fast_hook_env_shell(tail: &[String]) -> Option<&str> {
    let shell = match tail {
        [] => Some("zsh"),
        [flag, shell] if matches!(flag.as_str(), "-s" | "--shell") && !shell.starts_with('-') => {
            Some(shell.as_str())
        }
        [flag] => flag.strip_prefix("--shell="),
        _ => None,
    }?;
    matches!(shell, "bash" | "zsh" | "fish").then_some(shell)
}

/// Ultra-fast path for hook commands
fn try_fast_hooks(args: &[String]) -> Result<bool> {
    if has_help_flag(args) {
        return Ok(false);
    }

    if args.len() >= 2 {
        match args[1].as_str() {
            "hook" if args.len() == 3 => {
                let shell = args[2].as_str();
                if matches!(shell, "bash" | "zsh" | "fish") {
                    hooks::print_hook(shell)?;
                    return Ok(true);
                }
            }
            "hook-env" if let Some(shell) = parse_fast_hook_env_shell(&args[2..]) => {
                hooks::hook_env(shell)?;
                return Ok(true);
            }
            _ => {}
        }
    }
    Ok(false)
}

fn try_fast_paths(args: &[String]) -> Result<bool> {
    if try_fast_counter(args)?
        || try_fast_explicit_count(args)?
        || try_fast_search(args)?
        || try_fast_which(args)?
        || try_fast_list(args)?
        || try_fast_status(args)?
        || try_fast_hooks(args)?
    {
        return Ok(true);
    }

    try_fast_completions(args)
}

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
    // Stop flag scanning at POSIX `--` and honor combined short flags like `-vq`.
    if !is_root || reexec_elevated {
        return false;
    }
    !args
        .iter()
        .skip(1)
        .take_while(|argument| argument.as_str() != "--")
        .any(|argument| {
            if let Some(short_flags) = argument.strip_prefix('-').filter(|s| !s.starts_with('-')) {
                short_flags
                    .chars()
                    .any(|flag| matches!(flag, 'h' | 'V' | 'q'))
            } else {
                matches!(
                    argument.as_str(),
                    "--help" | "--version" | "--json" | "--quiet"
                )
            }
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

fn prepare_startup(args: &mut Vec<String>) -> Result<Option<(bool, bool)>> {
    prepare_startup_with(
        args,
        #[cfg(unix)]
        restore_sigpipe_default,
        omg_lib::core::privilege::is_root(),
        omg_lib::core::security::policy::inherit_policy,
    )
}

fn prepare_startup_with(
    args: &mut Vec<String>,
    #[cfg(unix)] restore_sigpipe: impl FnOnce() -> Result<()>,
    is_root: bool,
    inherit_policy: impl FnOnce(&str) -> Result<()>,
) -> Result<Option<(bool, bool)>> {
    #[cfg(unix)]
    restore_sigpipe().context("Failed to configure Unix pipe handling")?;

    #[cfg(feature = "arch")]
    omg_lib::cli::packages::contain_inherited_transport(args)?;

    if omg_lib::cli::update_notice::try_handle(args) {
        std::process::exit(0);
    }

    if let Some(show_all) = root_help_selection(args) {
        omg_lib::cli::help::print_root_help(show_all)?;
        return Ok(None);
    }

    // Strip the sudo re-exec marker. Elevation travels via argv because
    // sudo's env_reset strips OMG_ELEVATED from the child environment (see
    // ELEVATED_MARKER in core::privilege). The marker is honored ONLY for a
    // root process: anyone else invoking the reserved token keeps their
    // arguments untouched and gets clap's unknown-command error.
    let (reexec_elevated, parent_records) = strip_internal_invocation_markers(args, is_root);
    if reexec_elevated
        && args
            .get(1)
            .is_some_and(|arg| arg.starts_with(omg_lib::core::security::policy::POLICY_MARKER))
    {
        inherit_policy(&args.remove(1))?;
    }
    Ok(Some((reexec_elevated, parent_records)))
}

fn main() {
    let mut args: Vec<String> = std::env::args().collect();

    let (reexec_elevated, parent_records) = match prepare_startup(&mut args) {
        Ok(Some(markers)) => markers,
        Ok(None) => finish(Ok(()), &args),
        Err(error) => finish(Err(error), &args),
    };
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
        finish(result, &args);
    }

    // FASTEST PATH: Elevated re-exec - skip ALL initialization
    // This runs when sudo omg re-execs us as root. Arch-only: the elevated
    // transaction path does not exist in backend-less builds, so the whole
    // block is gated out there instead of stubbed — no no-op stand-ins.
    configure_fast_path_output(&args);

    #[cfg(feature = "arch")]
    {
        if let Some(result) = try_fast_elevated(&args, reexec_elevated, parent_records) {
            finish(result, &args);
        }
    }

    match try_fast_paths(&args) {
        Ok(true) => finish(Ok(()), &args),
        Ok(false) => {}
        Err(error) => finish(Err(error), &args),
    }

    let info_fast_result = match try_fast_info(&args) {
        Ok(Some(true)) => finish(Ok(()), &args),
        Ok(other) => other,
        Err(error) => finish(Err(error), &args),
    };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let result = match runtime {
        Ok(runtime) => runtime.block_on(async_main(&args, info_fast_result == Some(false))),
        Err(error) => Err(anyhow::Error::new(error).context("Failed to initialize async runtime")),
    };

    finish(result, &args);
}

/// Single owner of process-level error reporting.
///
/// Prints the error chain exactly once, followed by actionable guidance on
/// stderr (user-facing content, not a trace diagnostic), and selects the
/// process exit code. Returning `!` replaces the old `Result`-returning main,
/// whose anyhow `Termination` impl printed errors but could never show
/// suggestions or differentiate exit codes.
fn finish_with_exit(result: Result<()>, args: &[String]) -> i32 {
    let audit = omg_lib::core::security::audit::flush_pending_audit_events();
    if audit.is_ok()
        && let Err(ref error) = result
        && let Some(exit) = error.downcast_ref::<omg_lib::cli::ProcessExit>()
    {
        if exit.0 == 0 {
            omg_lib::cli::update_notice::after_command(args);
        }
        return exit.0;
    }
    let result = complete_audit(result, audit);
    match result {
        Ok(()) => {
            omg_lib::cli::update_notice::after_command(args);
            0
        }
        Err(error) => {
            use std::io::Write;
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "Error: {error:#}");
            if let Some(suggestion) = omg_lib::core::error::suggest_for_anyhow(&error) {
                let _ = writeln!(stderr, "\nSuggestion: {suggestion}");
            }
            1
        }
    }
}

fn finish(result: Result<()>, args: &[String]) -> ! {
    std::process::exit(finish_with_exit(result, args));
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

async fn async_main(args: &[String], info_fast_missed: bool) -> Result<()> {
    // Record startup time for telemetry
    omg_lib::core::telemetry::record_startup_time();

    let cmd_start = std::time::Instant::now();
    let cli = Cli::parse_from(args);
    validate_json_output(&cli.command, cli.json)?;

    // Initialize session tracking (will create new session if expired)
    omg_lib::core::telemetry::track_session_start();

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

    let telemetry_ping = spawn_telemetry_ping();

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

    // Record CLI startup latency right before command dispatch so execution
    // time is measured separately from startup overhead.
    if let Some(startup_ms) = omg_lib::core::telemetry::get_startup_duration_ms() {
        omg_lib::core::telemetry::track_performance_event("cli_startup", startup_ms);
    }

    let result = dispatch_command(&cli.command, &ctx, info_fast_missed).await;
    let succeeded = match &result {
        Ok(()) => true,
        Err(error) => error
            .downcast_ref::<omg_lib::cli::ProcessExit>()
            .is_some_and(|exit| exit.0 == 0),
    };
    finish_command_telemetry(cmd_start, command_name(&cli.command), succeeded).await;
    if let Some(task) = telemetry_ping {
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::debug!("Install telemetry ping failed: {error}"),
            Err(error) => tracing::debug!("Install telemetry task failed: {error}"),
        }
    }
    result
}

fn command_requires_root(command: &Commands) -> bool {
    let native_fedora = cfg!(feature = "fedora")
        && matches!(
            omg_lib::core::env::distro::detect_distro(),
            omg_lib::core::env::distro::Distro::Fedora,
        );
    match command {
        // DNF refreshes the caller's cache before requesting elevation for
        // the system cache. Re-executing the whole command skips that refresh.
        Commands::Sync => !native_fedora,
        Commands::Clean {
            orphans,
            cache,
            aur,
            all,
            dry_run,
            ..
        } => {
            let distro = omg_lib::core::env::distro::detect_distro();
            // macOS clean is unsupported; reject unprivileged without prompting for root.
            if matches!(distro, omg_lib::core::env::distro::Distro::MacOS) {
                return false;
            }
            // On Debian/Ubuntu, only `--orphans` is supported; let `--cache`/`--all` fail
            // cleanly in `clean.rs` without triggering a root prompt first.
            #[cfg(any(feature = "debian", feature = "debian-pure"))]
            let debian_unsupported = matches!(
                distro,
                omg_lib::core::env::distro::Distro::Debian
                    | omg_lib::core::env::distro::Distro::Ubuntu
            ) && (*cache || *aur || *all);
            #[cfg(not(any(feature = "debian", feature = "debian-pure")))]
            let debian_unsupported = false;
            // On Arch, `--aur` / `--all` must clean the unprivileged caller's
            // AUR cache before elevating only system-scoped `--orphans`/`--cache`.
            let arch_user_aur_clean = cfg!(feature = "arch")
                && matches!(distro, omg_lib::core::env::distro::Distro::Arch)
                && (*aur || *all);
            !dry_run
                && (*orphans || *cache || *all)
                && !native_fedora
                && !arch_user_aur_clean
                && !debian_unsupported
        }
        _ => false,
    }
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
            #[cfg(feature = "fedora")]
            if omg_lib::package_managers::resolve_backend()?
                == omg_lib::package_managers::Backend::Fedora
            {
                return omg_lib::package_managers::DnfPackageManager::validate_package_selectors(
                    packages,
                );
            }
            #[cfg(feature = "debian")]
            if omg_lib::package_managers::resolve_backend()?
                == omg_lib::package_managers::Backend::Debian
            {
                omg_lib::package_managers::apt::validate_removal_selectors(packages)?;
                return Ok(());
            }
            omg_lib::core::security::validate_package_names(packages)?;
        }
        Commands::Info { package }
        | Commands::Why { package, .. }
        | Commands::Blame { package } => {
            let backend = omg_lib::package_managers::resolve_backend()?;
            #[cfg(feature = "fedora")]
            if backend == omg_lib::package_managers::Backend::Fedora {
                omg_lib::package_managers::DnfPackageManager::validate_query_selector(package)?;
                return Ok(());
            }
            #[cfg(any(feature = "debian", feature = "debian-pure"))]
            if backend == omg_lib::package_managers::Backend::Debian
                && matches!(command, Commands::Info { .. })
            {
                omg_lib::core::security::validation::validate_debian_package_selector(package)?;
                return Ok(());
            }
            let _ = backend;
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
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        tokio::join!(
            omg_lib::core::telemetry::end_session_and_flush(),
            omg_lib::core::usage::sync_usage_now(),
        );
    })
    .await;
}

fn handle_hooks_command(command: &omg_lib::cli::HooksCommands) -> Result<()> {
    use omg_lib::cli::HooksCommands;
    match command {
        HooksCommands::Install { force } => omg_lib::cli::git_hooks::install(*force),
        HooksCommands::Uninstall => omg_lib::cli::git_hooks::uninstall(),
        HooksCommands::Status => omg_lib::cli::git_hooks::status(),
        HooksCommands::Run { hook } => omg_lib::cli::git_hooks::run_hook(hook),
    }
}

async fn handle_workspace_command(command: &omg_lib::cli::WorkspaceCommands) -> Result<()> {
    use omg_lib::cli::WorkspaceCommands;
    match command {
        WorkspaceCommands::Init { name } => omg_lib::cli::workspace::init(name),
        WorkspaceCommands::Add { path, name } => {
            omg_lib::cli::workspace::add(path, name.as_deref())
        }
        WorkspaceCommands::Remove { project } => omg_lib::cli::workspace::remove(project),
        WorkspaceCommands::List => omg_lib::cli::workspace::list(),
        WorkspaceCommands::Run {
            command: cmd,
            args,
            parallel,
            filter,
            ..
        } => omg_lib::cli::workspace::run(cmd, args, *parallel, filter.as_deref()).await,
        WorkspaceCommands::Diff { branch } => omg_lib::cli::workspace::diff(branch),
        WorkspaceCommands::Check => omg_lib::cli::workspace::check(),
        WorkspaceCommands::Status => omg_lib::cli::workspace::status(),
    }
}

fn handle_config_command(command: Option<&omg_lib::cli::ConfigCommands>) -> Result<()> {
    use omg_lib::cli::ConfigCommands;
    match command {
        Some(ConfigCommands::Get { key }) => omg_lib::cli::config::get(key),
        Some(ConfigCommands::Set { key, value }) => omg_lib::cli::config::set(key, value),
        Some(ConfigCommands::List) | None => omg_lib::cli::config::list(),
        Some(ConfigCommands::Validate) => omg_lib::cli::config::validate(),
        Some(ConfigCommands::Reset { yes }) => omg_lib::cli::config::reset(*yes),
        Some(ConfigCommands::Path) => omg_lib::cli::config::path(),
    }
}

fn handle_privacy_command(command: Option<&omg_lib::cli::PrivacyCommands>) -> Result<()> {
    use omg_lib::cli::PrivacyCommands;
    use omg_lib::cli::telemetry;

    match command {
        Some(PrivacyCommands::Status) | None => telemetry::privacy_status(),
        Some(PrivacyCommands::Export { output }) => telemetry::export_data(output.as_deref()),
        Some(PrivacyCommands::OptOut) => telemetry::opt_out_api(),
        Some(PrivacyCommands::OptIn) => telemetry::opt_in_api(),
    }
}

fn handle_container_command(command: &ContainerCommands) -> Result<()> {
    use omg_lib::cli::container;
    match command {
        ContainerCommands::Status => container::status(),
        ContainerCommands::Run {
            image,
            command: cmd,
            name,
            detach,
            interactive,
            env,
            volume,
            workdir,
        } => container::run(
            image,
            cmd,
            name.clone(),
            *detach,
            *interactive,
            env,
            volume,
            workdir.clone(),
        ),
        ContainerCommands::Shell {
            image,
            workdir,
            env,
            volume,
        } => container::shell(image.clone(), workdir.clone(), env, volume),
        ContainerCommands::Build {
            dockerfile,
            tag,
            no_cache,
            build_arg,
            target,
        } => container::build(dockerfile.clone(), tag, *no_cache, build_arg, target),
        ContainerCommands::List => container::list(),
        ContainerCommands::Images => container::images(),
        ContainerCommands::Pull { image } => container::pull(image),
        ContainerCommands::Stop { container: c } => container::stop(c),
        ContainerCommands::Exec {
            container: c,
            command: cmd,
        } => container::exec(c, cmd),
        ContainerCommands::Init {
            base,
            installer_digests,
        } => container::init_with_installer_digests(base.clone(), installer_digests),
    }
}

#[cfg(feature = "license")]
async fn handle_license_command(command: &AccountCommands) -> Result<()> {
    use omg_lib::cli::license;
    match command {
        AccountCommands::Link { token_stdin } => {
            let token = if *token_stdin {
                use std::io::Read;
                let mut token = String::new();
                std::io::stdin().take(16385).read_to_string(&mut token)?;
                anyhow::ensure!(
                    token.len() <= 16384,
                    "Dashboard token exceeds the input limit"
                );
                token.trim_end().to_owned()
            } else {
                std::env::var("OMG_DASHBOARD_TOKEN")
                    .context("Set OMG_DASHBOARD_TOKEN or use --token-stdin")?
            };
            anyhow::ensure!(!token.is_empty(), "Dashboard token is empty");
            license::activate(&token).await
        }
        AccountCommands::Status => license::status(),
        AccountCommands::Unlink => license::deactivate(),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum UpdateExecution {
    Standard,
    SyncFast,
    CachedFast,
}

const fn update_execution(fast: bool, turbo: bool, no_sync: bool) -> UpdateExecution {
    if turbo || (fast && no_sync) {
        UpdateExecution::CachedFast
    } else if fast {
        UpdateExecution::SyncFast
    } else {
        UpdateExecution::Standard
    }
}

fn validate_update_flags(
    check: bool,
    dry_run: bool,
    aur_only: bool,
    fast: bool,
    turbo: bool,
) -> Result<()> {
    if aur_only && (fast || turbo) {
        anyhow::bail!(
            "--aur-only cannot be combined with --fast/--turbo: those modes execute system-update paths"
        );
    }
    if (fast || turbo) && (check || dry_run) {
        anyhow::bail!(
            "--{} cannot be combined with --fast/--turbo: fast and turbo updates run non-interactively without preview",
            if check { "check" } else { "dry-run" }
        );
    }
    Ok(())
}

async fn handle_update_command(
    check: bool,
    yes: bool,
    dry_run: bool,
    no_sync: bool,
    aur_only: bool,
    fast: bool,
    turbo: bool,
) -> Result<()> {
    // Revalidate Clap conflicts here so internal callers and future dispatch
    // refactors cannot route a scoped request into a privileged fast path.
    validate_update_flags(check, dry_run, aur_only, fast, turbo)?;
    match update_execution(fast, turbo, no_sync) {
        UpdateExecution::CachedFast => packages::update_turbo().await,
        UpdateExecution::SyncFast => packages::update_fast().await,
        UpdateExecution::Standard => packages::update(check, yes, dry_run, no_sync, aur_only).await,
    }
}

async fn handle_init_command(defaults: bool, skip_shell: bool, skip_daemon: bool) -> Result<()> {
    if defaults {
        omg_lib::cli::init::run_defaults(skip_shell, skip_daemon).await
    } else {
        omg_lib::cli::init::run_interactive(skip_shell, skip_daemon).await
    }
}

async fn handle_doctor_command(network: bool, eol: bool, turbo: bool) -> Result<()> {
    if turbo {
        doctor::enable_turbo_mode()
    } else {
        doctor::run(network, eol).await
    }
}

fn handle_which_command(runtime: &str) -> Result<()> {
    match runtimes::resolve_active_version(runtime) {
        Ok(Some(version)) => {
            println!(
                "{} {}",
                omg_lib::cli::style::runtime(runtime),
                omg_lib::cli::style::version(&version)
            );
        }
        Ok(None) => return Err(no_version_set_error(runtime)),
        Err(error) => {
            // Propagate instead of only printing so the process exits non-zero.
            anyhow::bail!(
                "failed to resolve active version for {runtime}: {error}; check that a version is set (.tool-versions, .nvmrc) or run `omg use {runtime} <version>`"
            );
        }
    }
    Ok(())
}

fn no_version_set_error(runtime: &str) -> anyhow::Error {
    anyhow::Error::msg(format!(
        "{runtime}: no version set (check .tool-versions, .nvmrc, etc.)"
    ))
}

async fn handle_audit_command(
    command: Option<&omg_lib::cli::AuditCommands>,
    ctx: &omg_lib::cli::CliContext,
) -> Result<()> {
    if let Some(cmd) = command {
        cmd.execute(ctx).await
    } else {
        security::scan(ctx).await
    }
}

async fn handle_snapshot_command(command: &SnapshotCommands) -> Result<()> {
    match command {
        SnapshotCommands::Create { message } => snapshot::create(message.clone()).await,
        SnapshotCommands::List => snapshot::list(),
        SnapshotCommands::Restore { id, dry_run, yes } => {
            snapshot::restore(id, *dry_run, *yes).await
        }
        SnapshotCommands::Delete { id } => snapshot::delete(id),
    }
}

async fn handle_ci_command(command: &CiCommands) -> Result<()> {
    match command {
        CiCommands::Init { provider, advanced } => ci::init(provider.as_str(), *advanced),
        CiCommands::Validate => ci::validate().await,
        CiCommands::Cache => ci::cache(),
    }
}

async fn handle_migrate_command(command: &MigrateCommands) -> Result<()> {
    match command {
        MigrateCommands::Export { output } => migrate::export(output).await,
        MigrateCommands::Import { manifest, dry_run } => migrate::import(manifest, *dry_run).await,
    }
}

const fn command_supports_json(command: &Commands) -> bool {
    matches!(
        command,
        Commands::Audit {
            command: None
                | Some(
                    omg_lib::cli::AuditCommands::Check { .. }
                        | omg_lib::cli::AuditCommands::Scan { .. }
                )
        } | Commands::Search { .. }
            | Commands::Info { .. }
            | Commands::Explicit { .. }
            | Commands::ExplicitCount
            | Commands::TotalCount
            | Commands::OrphanCount
            | Commands::UpdateCount
            | Commands::List { .. }
            | Commands::Status { .. }
            | Commands::History { .. }
            | Commands::Stats
            | Commands::Outdated
    )
}

fn validate_json_output(command: &Commands, json: bool) -> Result<()> {
    // Global --json contract: reject unsupported combinations explicitly instead
    // of silently emitting human-readable output (or requesting elevation first).
    if json && !command_supports_json(command) {
        anyhow::bail!(
            "--json is not supported for `{}`; supported: audit, audit scan, audit check, search, info, explicit, list, status, history, stats, outdated, ec, tc, oc, uc",
            command_name(command)
        );
    }
    Ok(())
}

/// Main command dispatcher - routes commands to appropriate handlers
async fn dispatch_command(
    command: &Commands,
    ctx: &omg_lib::cli::CliContext,
    info_fast_missed: bool,
) -> Result<()> {
    match command {
        // Single dispatcher: each group runner is invoked directly here; there is
        // deliberately no blanket `impl LocalCommandRunner for Commands` fallback.
        Commands::Run {
            task,
            args,
            watch,
            parallel,
            using,
            all,
        } => {
            omg_lib::cli::run::execute_run(task, args, *watch, *parallel, using.as_deref(), *all)
                .await?;
        }
        Commands::Tool { command } => command.execute(ctx).await?,
        Commands::Env { command } => command.execute(ctx).await?,
        Commands::Fleet { command } => command.execute(ctx).await?,
        Commands::Team { command } => command.execute(ctx).await?,
        Commands::Enterprise { command } => command.execute(ctx).await?,
        Commands::Search {
            query,
            detailed,
            no_aur,
            limit,
        } => {
            packages::search_with_json(query, *detailed, ctx.json, *no_aur, *limit).await?;
        }
        Commands::Install {
            packages: pkgs,
            yes,
            dry_run,
            review,
            allow_local_file,
        } => {
            if *review {
                omg_lib::config::Settings::enable_cli_review_pkgbuild();
            }
            packages::install(pkgs, *yes, *dry_run, *allow_local_file).await?;
        }
        Commands::Remove {
            packages: pkgs,
            recursive,
            yes,
            dry_run,
        } => {
            packages::remove(pkgs, *recursive, *yes, *dry_run).await?;
        }
        Commands::Update {
            check,
            yes,
            dry_run,
            review,
            no_sync,
            aur_only,
            fast,
            turbo,
        } => {
            if *review {
                omg_lib::config::Settings::enable_cli_review_pkgbuild();
            }
            handle_update_command(*check, *yes, *dry_run, *no_sync, *aur_only, *fast, *turbo)
                .await?;
        }
        Commands::Info { package } if info_fast_missed => {
            packages::info_after_fast_miss(package).await?;
        }
        Commands::Info { package } => packages::info_with_json(package, ctx.json).await?,
        Commands::Clean {
            orphans,
            cache,
            aur,
            all,
            dry_run,
            yes,
        } => {
            packages::clean(*orphans, *cache, *aur, *all, *dry_run, *yes).await?;
        }
        Commands::Explicit { count } => {
            packages::explicit_sync_with_json(*count, ctx.json)?;
        }
        Commands::ExplicitCount => run_counter(FastCounter::Explicit, ctx.json).await?,
        Commands::TotalCount => run_counter(FastCounter::Total, ctx.json).await?,
        Commands::OrphanCount => run_counter(FastCounter::Orphan, ctx.json).await?,
        Commands::UpdateCount => run_counter(FastCounter::Updates, ctx.json).await?,
        Commands::Sync => {
            packages::sync().await?;
        }
        Commands::Use {
            runtime,
            version,
            uninstall,
        } => {
            if *uninstall {
                let Some(version) = version.as_deref() else {
                    anyhow::bail!(
                        "--uninstall requires a version: omg use <runtime> <version> --uninstall"
                    );
                };
                runtimes::uninstall_version(runtime, version)?;
            } else {
                runtimes::use_version(runtime, version.as_deref()).await?;
            }
        }
        Commands::List { runtime, available } => {
            runtimes::list_versions(runtime.as_deref(), *available, ctx.json).await?;
        }
        Commands::Hook { shell, uninstall } => {
            if *uninstall {
                if hooks::remove_hook(shell.as_str())? {
                    println!("Shell integration removed (rc file backed up with .omg-backup)");
                } else {
                    println!("No OMG shell integration found");
                }
            } else {
                hooks::print_hook(shell.as_str())?;
            }
        }
        Commands::Hooks { command } => handle_hooks_command(command)?,
        Commands::Workspace { command } => handle_workspace_command(command).await?,
        Commands::HookEnv { shell } => {
            hooks::hook_env(shell.as_str())?;
        }
        #[cfg(unix)]
        Commands::Daemon { foreground } => {
            commands::daemon(*foreground)?;
        }
        Commands::Config { command } => handle_config_command(command.as_ref())?,
        Commands::Privacy { command } => handle_privacy_command(command.as_ref())?,
        Commands::SelfUpdate { force, version } => {
            omg_lib::cli::self_update::run(*force, version.clone()).await?;
        }
        Commands::Completions { shell, stdout } => {
            hooks::completions::generate_completions(shell.as_str(), *stdout)?;
        }
        Commands::Which { runtime } => handle_which_command(runtime)?,
        Commands::Complete {
            shell,
            current,
            last,
            full,
        } => {
            commands::complete(shell.as_str(), current, last, full.as_deref()).await?;
        }
        Commands::Status { fast } => {
            packages::status_with_json(*fast, ctx.json).await?;
        }
        Commands::Doctor {
            network,
            eol,
            turbo,
        } => {
            handle_doctor_command(*network, *eol, *turbo).await?;
        }
        Commands::GenerateMan { output } => {
            omg_lib::cli::man::generate(output.clone())?;
        }
        #[cfg(unix)]
        Commands::DaemonStatus => {
            omg_lib::cli::daemon_status::run().await?;
        }
        Commands::Audit { command } => handle_audit_command(command.as_ref(), ctx).await?,
        Commands::New { stack, name } => {
            new::run(stack.as_str(), name)?;
        }
        Commands::Container { command } => handle_container_command(command)?,
        #[cfg(feature = "license")]
        Commands::Account { command } => handle_license_command(command).await?,
        Commands::History {
            limit,
            search,
            transaction_type,
            from,
            to,
        } => {
            commands::history(
                *limit,
                search.as_deref(),
                *transaction_type,
                from.as_deref(),
                to.as_deref(),
                ctx.json,
            )?;
        }
        Commands::Rollback { id, yes } => {
            commands::rollback(id.clone(), *yes).await?;
        }
        Commands::Dash => {
            omg_lib::cli::tui::run().await?;
        }
        Commands::Stats => {
            commands::stats(ctx.json)?;
        }
        #[cfg(unix)]
        Commands::Metrics => {
            commands::metrics().await?;
        }
        Commands::Init {
            defaults,
            skip_shell,
            skip_daemon,
        } => {
            handle_init_command(*defaults, *skip_shell, *skip_daemon).await?;
        }
        Commands::Why { package, reverse } => {
            why::run(package, *reverse).await?;
        }
        Commands::Outdated => {
            outdated::run(ctx.json).await?;
        }
        Commands::Size { tree, limit } => {
            size::run(tree.as_deref(), *limit).await?;
        }
        Commands::Blame { package } => {
            blame::run(package).await?;
        }
        Commands::Diff { from, to } => {
            diff::run(from.as_deref(), to).await?;
        }
        Commands::Snapshot { command } => handle_snapshot_command(command).await?,
        Commands::Ci { command } => handle_ci_command(command).await?,
        Commands::Migrate { command } => handle_migrate_command(command).await?,
    }

    Ok(())
}

#[cfg(test)]
mod fast_path_tests {
    use super::{
        FastCounter, configure_fast_path_output, direct_root_warning_required, has_json_flag,
        info_package_from_fast_args, parse_fast_counter_cmd, parse_fast_hook_env_shell,
        parse_fast_list_tail, root_help_selection, try_fast_completions, try_fast_explicit_count,
        try_fast_hooks,
    };

    #[cfg(feature = "arch")]
    use super::{split_elevated_invocation, strip_internal_invocation_markers};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(std::string::ToString::to_string).collect()
    }

    #[test]
    fn verbose_info_stays_on_the_fast_path() {
        assert_eq!(
            info_package_from_fast_args(&args(&["omg", "info", "fd"])),
            Some("fd")
        );
        assert_eq!(
            info_package_from_fast_args(&args(&["omg", "info", "-v", "fd"])),
            Some("fd")
        );
        assert_eq!(
            info_package_from_fast_args(&args(&["omg", "-v", "info", "fd"])),
            Some("fd")
        );
        assert_eq!(
            info_package_from_fast_args(&args(&["omg", "info", "fd", "--verbose"])),
            Some("fd")
        );
        assert_eq!(
            info_package_from_fast_args(&args(&["omg", "-vv", "info", "fd"])),
            Some("fd")
        );
        assert_eq!(
            info_package_from_fast_args(&args(&["omg", "--json", "info", "fd"])),
            None
        );
        assert_eq!(
            info_package_from_fast_args(&args(&["omg", "info", "-v"])),
            None
        );
    }

    #[test]
    fn info_fast_path_defers_duplicate_quiet_flags_to_clap() {
        for flags in [
            vec!["-q", "-q"],
            vec!["-qq"],
            vec!["--quiet", "-q"],
            vec!["-vqvq"],
        ] {
            let mut invocation = args(&["omg", "info", "bash"]);
            invocation.extend(args(&flags));
            assert_eq!(
                info_package_from_fast_args(&invocation),
                None,
                "{invocation:?}"
            );
        }
        for flag in ["-q", "--quiet", "-vvq", "-qvv"] {
            assert_eq!(
                info_package_from_fast_args(&args(&["omg", "info", "bash", flag])),
                Some("bash")
            );
        }
    }

    #[test]
    fn direct_root_warning_excludes_internal_reexec_and_metadata_commands() {
        assert!(direct_root_warning_required(
            &args(&["omg", "sync"]),
            true,
            false
        ));
        assert!(!direct_root_warning_required(
            &args(&["omg", "sync"]),
            true,
            true
        ));
        assert!(!direct_root_warning_required(
            &args(&["omg", "sync"]),
            false,
            false
        ));
        assert!(!direct_root_warning_required(
            &args(&["omg", "--help"]),
            true,
            false
        ));
        assert!(!direct_root_warning_required(
            &args(&["omg", "--version"]),
            true,
            false
        ));
        assert!(!direct_root_warning_required(
            &args(&["omg", "--json", "sync"]),
            true,
            false
        ));
        assert!(!direct_root_warning_required(
            &args(&["omg", "--quiet", "sync"]),
            true,
            false
        ));
        assert!(!direct_root_warning_required(
            &args(&["omg", "-vq", "sync"]),
            true,
            false
        ));
        assert!(!direct_root_warning_required(
            &args(&["omg", "-qv", "sync"]),
            true,
            false
        ));
        assert!(direct_root_warning_required(
            &args(&["omg", "install", "--", "-q"]),
            true,
            false
        ));
        assert!(direct_root_warning_required(
            &args(&["omg", "install", "--", "--json"]),
            true,
            false
        ));
    }

    #[test]
    fn prompt_counter_commands_stay_on_the_fast_path() {
        assert_eq!(
            parse_fast_counter_cmd(&args(&["omg", "ec"])),
            Some(FastCounter::Explicit)
        );
        assert_eq!(
            parse_fast_counter_cmd(&args(&["omg", "tc"])),
            Some(FastCounter::Total)
        );
        assert_eq!(
            parse_fast_counter_cmd(&args(&["omg", "oc"])),
            Some(FastCounter::Orphan)
        );
        assert_eq!(
            parse_fast_counter_cmd(&args(&["omg", "uc"])),
            Some(FastCounter::Updates)
        );
        assert_eq!(parse_fast_counter_cmd(&args(&["omg", "explicit"])), None);
        assert_eq!(parse_fast_counter_cmd(&args(&["omg", "ec", "extra"])), None);
        assert_eq!(
            parse_fast_counter_cmd(&args(&["omg", "ec", "--help"])),
            None
        );
        assert_eq!(
            parse_fast_counter_cmd(&args(&["omg", "--json", "ec"])),
            None
        );
    }

    #[cfg(feature = "arch")]
    #[test]
    #[serial_test::serial]
    fn fast_elevated_install_classifies_local_archives_as_local_archive() {
        use omg_lib::package_managers::TransactionKind;

        temp_env::with_var("OMG_TEST_MODE", None::<&str>, || {
            let mut seen = None;
            let local_argv = args(&[
                "omg",
                "install",
                "--",
                "/var/cache/pkg/example-1.0-1-x86_64.pkg.tar.zst",
            ]);
            let local_result = super::try_fast_elevated_with(
                &local_argv,
                true,
                true,
                true,
                |pkgs, kind, _: Option<&mut alpm::Alpm>| {
                    seen = Some((pkgs, kind));
                    Ok(())
                },
            );
            assert!(local_result.expect("local fast elevated install").is_ok());
            assert_eq!(
                seen,
                Some((
                    vec!["/var/cache/pkg/example-1.0-1-x86_64.pkg.tar.zst".to_owned()],
                    TransactionKind::InstallLocalArchive,
                ))
            );

            let mut repo_seen = None;
            let repo_argv = args(&["omg", "install", "--", "ripgrep"]);
            let repo_result = super::try_fast_elevated_with(
                &repo_argv,
                true,
                true,
                true,
                |pkgs, kind, _: Option<&mut alpm::Alpm>| {
                    repo_seen = Some((pkgs, kind));
                    Ok(())
                },
            );
            assert!(repo_result.expect("repo fast elevated install").is_ok());
            assert_eq!(
                repo_seen,
                Some((vec!["ripgrep".to_owned()], TransactionKind::Install))
            );

            let mut mixed_seen = None;
            let mixed_argv = args(&[
                "omg",
                "install",
                "--",
                "ripgrep",
                "/tmp/local-1.0-1-any.pkg.tar.zst",
            ]);
            let mixed_result = super::try_fast_elevated_with(
                &mixed_argv,
                true,
                true,
                true,
                |pkgs, kind, _: Option<&mut alpm::Alpm>| {
                    mixed_seen = Some((pkgs, kind));
                    anyhow::bail!("simulated install failure")
                },
            );
            assert!(mixed_result.expect("mixed fast elevated install").is_err());
            assert_eq!(
                mixed_seen,
                Some((
                    vec![
                        "ripgrep".to_owned(),
                        "/tmp/local-1.0-1-any.pkg.tar.zst".to_owned(),
                    ],
                    TransactionKind::InstallLocalArchive,
                ))
            );

            let invalid_argv = args(&["omg", "install", "--", "/tmp/../evil.pkg.tar.zst"]);
            assert!(
                super::try_fast_elevated_with(
                    &invalid_argv,
                    true,
                    true,
                    true,
                    omg_lib::package_managers::execute_transaction,
                )
                .is_none()
            );
        });
    }

    #[cfg(feature = "arch")]
    #[test]
    fn elevated_local_archive_requires_parent_validated_consent() {
        let argv = args(&[
            "omg",
            "install",
            "--",
            "/var/cache/pkg/example-1.0-1-x86_64.pkg.tar.zst",
        ]);
        assert!(
            split_elevated_invocation(&argv, false).is_none(),
            "unowned local archives must use normal CLI consent validation"
        );
        assert_eq!(
            split_elevated_invocation(&argv, true),
            Some(("install", &argv[3..]))
        );
    }

    #[cfg(feature = "arch")]
    #[test]
    fn parent_history_marker_is_accepted_only_inside_root_reexec_protocol() {
        let mut internal = args(&[
            "omg",
            omg_lib::core::privilege::ELEVATED_MARKER,
            omg_lib::core::privilege::FLOW_PARENT_RECORDS,
            "install",
            "--",
            "ripgrep",
        ]);
        assert_eq!(
            strip_internal_invocation_markers(&mut internal, true),
            (true, true)
        );
        assert_eq!(internal, args(&["omg", "install", "--", "ripgrep"]));

        let mut direct = args(&[
            "omg",
            "install",
            "--",
            "ripgrep",
            omg_lib::core::privilege::FLOW_PARENT_RECORDS,
        ]);
        let original = direct.clone();
        assert_eq!(
            strip_internal_invocation_markers(&mut direct, true),
            (false, false)
        );
        assert_eq!(
            direct, original,
            "direct root argv must not gain protocol authority"
        );

        let mut non_root = args(&[
            "omg",
            omg_lib::core::privilege::ELEVATED_MARKER,
            omg_lib::core::privilege::FLOW_PARENT_RECORDS,
            "install",
        ]);
        let original = non_root.clone();
        assert_eq!(
            strip_internal_invocation_markers(&mut non_root, false),
            (false, false)
        );
        assert_eq!(non_root, original);
    }

    #[cfg(feature = "arch")]
    #[test]
    fn elevated_flags_after_separator_fall_through_to_clap() {
        // Regression for the blocker: `update -- --check` previously discarded
        // the flag tokens and force-ran a full system upgrade.
        assert!(
            split_elevated_invocation(&args(&["omg", "update", "--", "--check"]), true).is_none(),
            "check-only update must not take the transaction fast path"
        );
        assert!(
            split_elevated_invocation(&args(&["omg", "update", "--", "--dry-run"]), true).is_none(),
            "dry-run must not perform a real upgrade"
        );
        assert!(
            split_elevated_invocation(&args(&["omg", "install", "--", "-y", "ripgrep"]), true)
                .is_none(),
            "flag-looking package tokens must defer to clap"
        );
    }

    #[cfg(feature = "arch")]
    #[test]
    fn elevated_package_lists_require_the_exact_internal_shape() {
        assert!(
            split_elevated_invocation(
                &args(&["omg", "install", "extra", "--", "ripgrep", "jq"]),
                true
            )
            .is_none(),
            "pre-separator packages must fall through instead of disappearing"
        );
        let argv = args(&["omg", "install", "--", "ripgrep", "jq"]);
        let parsed = split_elevated_invocation(&argv, true)
            .map(|(command, packages)| (command, packages.to_vec()));
        assert_eq!(
            parsed,
            Some(("install", vec!["ripgrep".to_string(), "jq".to_string()]))
        );
    }

    #[cfg(feature = "arch")]
    #[test]
    fn elevated_invocations_without_separator_or_command_are_rejected() {
        assert!(split_elevated_invocation(&args(&["omg"]), true).is_none());
        assert!(split_elevated_invocation(&args(&["omg", "update"]), true).is_none());
        assert!(split_elevated_invocation(&args(&["--", "update"]), true).is_none());
        assert!(split_elevated_invocation(&args(&["omg", "--", "update"]), true).is_none());
        // `update --` with no trailing tokens stays on the fast path (empty
        // package list), matching the original elevated behavior.
        let argv = args(&["omg", "update", "--"]);
        let parsed =
            split_elevated_invocation(&argv, false).map(|(command, pkgs)| (command, pkgs.to_vec()));
        assert_eq!(parsed, Some(("update", Vec::new())));
    }

    #[cfg(feature = "arch")]
    #[test]
    fn elevated_system_operations_never_discard_targets() {
        for command in ["update", "upgrade", "fullupdate", "turboupdate", "sync"] {
            let argv = args(&["omg", command, "--", "ripgrep"]);
            assert!(split_elevated_invocation(&argv, false).is_none());
            assert!(split_elevated_invocation(&argv, true).is_none());
        }
    }

    #[cfg(feature = "arch")]
    #[test]
    fn unowned_elevated_mutations_defer_to_full_history_owner() {
        for command in ["remove", "install", "install-plan"] {
            let argv = args(&["omg", command, "--", "ripgrep"]);
            assert!(
                split_elevated_invocation(&argv, false).is_none(),
                "unowned {command} must use the normal history owner"
            );
            assert_eq!(
                split_elevated_invocation(&argv, true),
                Some((command, &argv[3..]))
            );
        }
        for command in ["update", "upgrade", "fullupdate", "turboupdate", "sync"] {
            let argv = args(&["omg", command, "--"]);
            assert_eq!(
                split_elevated_invocation(&argv, false),
                Some((command, &argv[3..]))
            );
        }
    }

    #[cfg(feature = "arch")]
    #[test]
    fn private_install_plan_rejects_missing_or_invalid_descriptors() {
        for argv in [
            args(&["omg", "install-plan", "--"]),
            args(&["omg", "install-plan", "--", "invalid"]),
            args(&["omg", "install-plan", "--", "invalid", "extra"]),
            args(&["omg", "omarchy-native", "--"]),
            args(&["omg", "omarchy-native", "--", "cache-prune"]),
            args(&[
                "omg",
                "omarchy-native",
                "--",
                "cache-prune",
                "attended",
                "extra",
            ]),
            args(&["omg", "omarchy-native", "--", "invalid", "attended"]),
            args(&["omg", "omarchy-native", "--", "cache-prune", "invalid"]),
        ] {
            let result = super::try_fast_elevated(&argv, true, true);
            if omg_lib::core::privilege::is_root() {
                assert!(result.expect("private protocol dispatch").is_err());
            } else {
                assert!(
                    result.is_none(),
                    "unprivileged callers cannot dispatch root operations"
                );
            }
        }
    }

    #[test]
    fn malformed_fast_path_tails_defer_to_clap() {
        assert!(
            !try_fast_explicit_count(&args(&["omg", "explicit", "extra", "--count"]))
                .expect("malformed explicit count defers to clap")
        );
        assert!(
            !try_fast_completions(&args(&["omg", "completions", "bash", "--stdout", "extra",]))
                .expect("fast completion parser")
        );
        for argv in [
            vec!["omg", "hook-env", "bash"],
            vec!["omg", "hook-env", "bash", "extra"],
            vec!["omg", "hook-env", "-s"],
            vec!["omg", "hook-env", "-s", "-v"],
            vec!["omg", "hook-env", "-s", "zsh", "extra"],
            vec!["omg", "hook-env", "--shell="],
            vec!["omg", "hook-env", "--shell=powershell"],
        ] {
            assert!(
                !try_fast_hooks(&args(&argv)).expect("malformed hook defers to clap"),
                "unexpected fast hook dispatch for {argv:?}"
            );
        }
    }

    #[test]
    fn hook_env_fast_path_matches_args_hook_env_flags() {
        assert_eq!(parse_fast_hook_env_shell(&args_or_panic(&[])), Some("zsh"));
        assert_eq!(
            parse_fast_hook_env_shell(&args_or_panic(&["-s", "bash"])),
            Some("bash")
        );
        assert_eq!(
            parse_fast_hook_env_shell(&args_or_panic(&["--shell", "fish"])),
            Some("fish")
        );
        assert_eq!(
            parse_fast_hook_env_shell(&args_or_panic(&["--shell=zsh"])),
            Some("zsh")
        );
        assert_eq!(parse_fast_hook_env_shell(&args_or_panic(&["bash"])), None);
        assert_eq!(
            parse_fast_hook_env_shell(&args_or_panic(&["-s", "--verbose"])),
            None
        );
        assert_eq!(
            parse_fast_hook_env_shell(&args_or_panic(&["-s", "bash", "--quiet"])),
            None
        );
        assert!(try_fast_hooks(&args(&["omg", "hook-env"])).unwrap());
        assert!(try_fast_hooks(&args(&["omg", "hook-env", "-s", "zsh"])).unwrap());
        assert!(try_fast_hooks(&args(&["omg", "hook-env", "--shell", "bash"])).unwrap());
        assert!(try_fast_hooks(&args(&["omg", "hook-env", "--shell=fish"])).unwrap());
    }

    #[test]
    fn list_tail_parses_runtime_and_json_flag() {
        let args = args_or_panic(&["node"]);
        assert_eq!(parse_fast_list_tail(&args), Some((Some("node"), false)));

        let args = args_or_panic(&[]);
        assert_eq!(parse_fast_list_tail(&args), Some((None, false)));
    }

    #[test]
    fn list_json_flag_is_detected_instead_of_breaking_the_fast_path() {
        // Regression: `omg list --json` previously rendered human output.
        let args = args_or_panic(&["--json"]);
        assert_eq!(parse_fast_list_tail(&args), Some((None, true)));

        let args = args_or_panic(&["python", "--json"]);
        assert_eq!(parse_fast_list_tail(&args), Some((Some("python"), true)));
    }

    #[test]
    fn list_unknown_flags_and_extra_positionals_defer_to_clap() {
        assert_eq!(parse_fast_list_tail(&args_or_panic(&["--jsonx"])), None);
        assert_eq!(
            parse_fast_list_tail(&args_or_panic(&["node", "python"])),
            None
        );
        for tail in [
            vec!["--json", "--json"],
            vec!["--json", "node", "--json"],
            vec!["node", "--json", "--json"],
        ] {
            assert_eq!(parse_fast_list_tail(&args_or_panic(&tail)), None);
        }
    }

    #[test]
    fn json_flag_detector_matches_global_long_flag_only() {
        assert!(has_json_flag(&args_or_panic(&[
            "explicit", "--count", "--json"
        ])));
        assert!(!has_json_flag(&args_or_panic(&["explicit", "--count"])));
        for token in ["--jsonx", "--json=1", "-j"] {
            assert!(
                !has_json_flag(&args_or_panic(&["explicit", "--count", token])),
                "{token} is not the global --json flag"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn fast_path_json_flag_implies_quiet_output() {
        use omg_lib::cli::modern_ui::{OutputMode, configure_output, output_mode};

        // Regression: `omg --json <cmd>` rendered with the normal policy on
        // the fast path, so human chrome could share stdout with the JSON
        // payload. Threading `--json` as quiet keeps stdout pure-JSON while
        // diagnostics stay on stderr, on both the normal and the sudo
        // re-exec path (the elevation payload preserves argv verbatim).
        configure_fast_path_output(&args(&["omg", "--json", "list"]));
        assert_eq!(output_mode(), OutputMode::Quiet);
        configure_fast_path_output(&args(&["omg", "list", "--json"]));
        assert_eq!(output_mode(), OutputMode::Quiet);

        // A `--json` token after `--` is a package name, not the global flag.
        configure_fast_path_output(&args(&["omg", "install", "--", "--json"]));
        assert_ne!(output_mode(), OutputMode::Quiet);

        // No flag: policy unchanged from a plain configure_output call.
        configure_output(0, false);
        let baseline = output_mode();
        configure_fast_path_output(&args(&["omg", "list"]));
        assert_eq!(output_mode(), baseline);
        configure_output(0, false);
    }

    #[test]
    fn root_help_selection_rejects_subcommand_scoped_flags() {
        assert_eq!(
            root_help_selection(&args_or_panic(&["omg", "--help", "--all-commands"])),
            Some(true)
        );
        assert_eq!(
            root_help_selection(&args_or_panic(&["omg", "help"])),
            Some(false)
        );
        assert_eq!(
            root_help_selection(&args_or_panic(&["omg", "clean", "--all"])),
            None
        );
        assert_eq!(
            root_help_selection(&args_or_panic(&["omg", "completions", "bash", "--help"])),
            None
        );
    }

    fn args_or_panic(list: &[&str]) -> Vec<String> {
        list.iter().map(std::string::ToString::to_string).collect()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn native_dnf_private_entrypoint_refuses_unmarked_requests() {
        let args = [
            "omg",
            "dnf-native",
            "--",
            "replay",
            "-y",
            "/tmp/caller-plan",
        ]
        .map(str::to_owned);
        let error = super::try_native_dnf_admission(&args, false)
            .expect("reserved native verb")
            .expect_err("unmarked call");
        assert!(error.to_string().contains("authenticated root"));
        assert!(super::try_native_dnf_admission(&["omg".into(), "update".into()], false).is_none());
    }

    #[test]
    fn native_dnf_root_marker_requires_fixed_separator_and_validates_before_dispatch() {
        let root = omg_lib::core::privilege::is_root();
        for tail in [
            vec!["dnf-native"],
            vec!["dnf-native", "not-a-separator"],
            vec!["dnf-native", "--"],
        ] {
            let mut arguments = vec![
                "omg".to_owned(),
                omg_lib::core::privilege::ELEVATED_MARKER.to_owned(),
            ];
            arguments.extend(tail.iter().map(|argument| (*argument).to_owned()));
            let original = arguments.clone();
            let (authenticated, parent_records) =
                super::strip_internal_invocation_markers(&mut arguments, root);
            assert!(!parent_records);
            if !root {
                assert!(
                    !authenticated,
                    "A positional marker cannot grant root privilege"
                );
                assert_eq!(arguments, original);
                assert!(super::try_native_dnf_admission(&arguments, authenticated).is_none());
                continue;
            }
            assert!(
                authenticated,
                "Actual root must consume the reserved re-exec marker"
            );
            let error = super::try_native_dnf_admission(&arguments, authenticated)
                .expect("reserved native dispatch")
                .expect_err("Missing protocol fields must refuse before native execution");
            if tail.get(1) == Some(&"--") {
                #[cfg(not(feature = "fedora"))]
                assert!(
                    error
                        .to_string()
                        .contains("does not include native DNF admission")
                );
                #[cfg(feature = "fedora")]
                assert!(
                    !error.to_string().contains("authenticated root"),
                    "Authenticated empty DNF arguments must reach validation, never replay"
                );
            } else {
                assert!(error.to_string().contains("fixed argument separator"));
            }
        }
    }

    #[test]
    fn audit_exit_fixture() -> anyhow::Result<()> {
        use omg_lib::core::security::audit::{
            AuditEventType, AuditSeverity, audit_log_nonblocking, init_audit_logger,
        };
        use std::io::{Read, Write};

        let Some(outcome) = std::env::var_os("OMG_AUDIT_EXIT_FIXTURE") else {
            return Ok(());
        };
        init_audit_logger()?;
        println!("audit-ready");
        std::io::stdout().flush()?;
        std::io::stdin().read_exact(&mut [0])?;
        audit_log_nonblocking(
            AuditEventType::SecurityAudit,
            AuditSeverity::Info,
            "exit-fixture",
            "accepted before exit\nretained intact",
        );
        super::finish(
            if outcome == "success" {
                Ok(())
            } else {
                Err(anyhow::anyhow!("inert audit exit failure"))
            },
            &[],
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn process_exit_persists_pending_audit_on_success_and_failure() -> anyhow::Result<()> {
        use anyhow::Context as _;
        use omg_lib::core::security::audit::AuditEntry;
        use std::process::Stdio;
        use std::time::Duration;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        use tokio::time::{sleep, timeout};

        for (outcome, code, corrupt) in [
            ("success", 0, false),
            ("failure", 1, false),
            ("success", 0, true),
            ("failure", 1, true),
        ] {
            let directory = tempfile::tempdir()?;
            let log = directory.path().join("audit/audit.jsonl");
            if corrupt {
                std::fs::create_dir_all(log.parent().context("audit directory")?)?;
                std::fs::write(&log, b"{truncated historical event\n")?;
            }
            let mut child = tokio::process::Command::new(std::env::current_exe()?)
                .args(["--exact", "tests::audit_exit_fixture", "--nocapture"])
                .env("OMG_AUDIT_EXIT_FIXTURE", outcome)
                .env("OMG_DATA_DIR", directory.path())
                .env("OMG_NATIVE_TEST_DATA_DIR", "1")
                .env("OMG_NO_UPDATE_CHECK", "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()?;
            let mut lines = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
            timeout(Duration::from_secs(5), async {
                loop {
                    let line = lines
                        .next_line()
                        .await?
                        .context("audit child exited before readiness")?;
                    if line == "audit-ready" {
                        break Ok::<(), anyhow::Error>(());
                    }
                }
            })
            .await??;
            let lock = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(log.with_extension("lock"))?;
            lock.lock()?;
            child.stdin.take().unwrap().write_all(b"1").await?;
            sleep(Duration::from_millis(200)).await;
            let exited_before_unlock = child.try_wait()?.is_some();
            lock.unlock()?;
            let status = timeout(Duration::from_secs(5), child.wait()).await??;
            assert!(
                !exited_before_unlock,
                "{outcome}: exited before accepted audit event was persisted"
            );
            let body = std::fs::read_to_string(&log)?;
            assert!(
                !body.is_empty(),
                "{outcome}: accepted audit event was lost at exit"
            );
            assert_eq!(status.code(), Some(code), "{outcome}");
            let entries = body
                .lines()
                .map(serde_json::from_str::<AuditEntry>)
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(entries.len(), 1, "{outcome}");
            assert_eq!(entries[0].resource, "exit-fixture");
            assert_eq!(
                entries[0].description,
                "accepted before exit\nretained intact"
            );
            assert!(entries[0].verify(), "{outcome}: audit integrity");
            let marker = log.with_file_name("incomplete");
            assert_eq!(
                marker.exists(),
                corrupt,
                "{outcome}: recovery must preserve history loss"
            );
            if corrupt {
                let error = omg_lib::core::security::audit::ensure_complete_collection(&marker)
                    .expect_err("recovered history remains incomplete");
                assert!(error.to_string().contains("incomplete"), "{error}");
                let quarantined = std::fs::read_dir(log.parent().context("audit directory")?)?
                    .map(|entry| entry.map(|entry| entry.path()))
                    .collect::<Result<Vec<_>, _>>()?
                    .into_iter()
                    .filter(|path| {
                        path.file_name().is_some_and(|name| {
                            name.to_string_lossy().starts_with("audit.jsonl.corrupt-")
                        })
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    quarantined.len(),
                    1,
                    "{outcome}: original corrupt history retained"
                );
                assert_eq!(
                    std::fs::read(&quarantined[0])?,
                    b"{truncated historical event\n"
                );
            }
            let logger = omg_lib::core::security::audit::AuditLogger::new_in(log)?;
            assert!(logger.verify_integrity()?.chain_valid, "{outcome}");
        }
        Ok(())
    }

    #[test]
    fn audit_completion_keeps_operation_and_durability_failures() {
        assert!(super::complete_audit(Ok(()), Ok(())).is_ok());
        let error =
            super::complete_audit(Err(anyhow::anyhow!("operation failed")), Ok(())).unwrap_err();
        assert_eq!(error.to_string(), "operation failed");
        let error =
            super::complete_audit(Ok(()), Err(anyhow::anyhow!("writer unavailable"))).unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "Failed to flush audit events before exit: writer unavailable"
        );
        let error = super::complete_audit(
            Err(anyhow::anyhow!("operation failed")),
            Err(anyhow::anyhow!("writer unavailable")),
        )
        .unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "Failed to flush audit events before exit: writer unavailable: operation failed"
        );
    }

    #[test]
    fn error_reporting_fixture() {
        if std::env::var_os("OMG_ERROR_REPORTING_FIXTURE").is_some() {
            super::finish(
                Err(anyhow::anyhow!(
                    "package not found: inert error-reporting fixture"
                )),
                &[],
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn disconnected_error_output_preserves_failure_exit_status() {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        use std::process::Stdio;

        for disconnected in [false, true] {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", "tests::error_reporting_fixture", "--nocapture"])
                .env("OMG_ERROR_REPORTING_FIXTURE", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::null());
            if disconnected {
                let (writer, peer) = UnixStream::pair().unwrap();
                drop(peer);
                command.stderr(Stdio::from(OwnedFd::from(writer)));
            } else {
                command.stderr(Stdio::piped());
            }
            let output = command.output().expect("isolated error-reporting fixture");
            assert_eq!(output.status.code(), Some(1), "disconnected={disconnected}");
            if !disconnected {
                let diagnostic = String::from_utf8(output.stderr).unwrap();
                assert!(
                    diagnostic.contains("Error: package not found: inert error-reporting fixture")
                );
                assert!(diagnostic.contains("Suggestion: Try: omg search"));
            }
        }
    }

    #[test]
    fn privacy_commands_cannot_advertise_unimplemented_json() {
        use omg_lib::cli::PrivacyCommands;
        for command in [
            None,
            Some(PrivacyCommands::Status),
            Some(PrivacyCommands::OptOut),
            Some(PrivacyCommands::OptIn),
            Some(PrivacyCommands::Export { output: None }),
        ] {
            assert!(!super::command_supports_json(&super::Commands::Privacy {
                command
            }));
        }
    }
    #[test]
    fn update_flags_preserve_cached_execution() {
        use super::{UpdateExecution, update_execution};
        for (fast, turbo, no_sync, expected) in [
            (false, false, false, UpdateExecution::Standard),
            (false, false, true, UpdateExecution::Standard),
            (true, false, false, UpdateExecution::SyncFast),
            (true, false, true, UpdateExecution::CachedFast),
            (false, true, false, UpdateExecution::CachedFast),
            (false, true, true, UpdateExecution::CachedFast),
            (true, true, false, UpdateExecution::CachedFast),
            (true, true, true, UpdateExecution::CachedFast),
        ] {
            assert_eq!(update_execution(fast, turbo, no_sync), expected);
        }
    }

    #[test]
    fn update_flag_validation_rejects_aur_only_fast_paths() {
        for (fast, turbo) in [(true, false), (false, true), (true, true)] {
            let error = validate_update_flags(false, false, true, fast, turbo)
                .expect_err("AUR-only must never select a system-update path");
            assert!(error.to_string().contains("system-update paths"));
        }

        validate_update_flags(true, false, true, false, false)
            .expect("AUR-only check mode must remain available");
    }
    use super::*;

    #[cfg(feature = "arch")]
    fn pending_update() -> Vec<omg_lib::package_managers::types::UpdateInfo> {
        vec![omg_lib::package_managers::types::UpdateInfo {
            architecture: None,
            name: "example".to_string(),
            old_version: "1.0".to_string(),
            new_version: "2.0".to_string(),
            repo: "core".to_string(),
        }]
    }

    #[cfg(feature = "arch")]
    #[test]
    fn system_update_reports_history_failure_after_mutation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("history.json");
        std::fs::create_dir(&path)?;
        let history = omg_lib::core::history::HistoryManager::new_in(path)?;
        let mut mutated = false;

        let result = execute_recorded_system_update(&history, pending_update(), || {
            mutated = true;
            Ok(())
        });

        assert!(mutated);
        let error = result.expect_err("history failure must not report complete success");
        assert!(error.to_string().contains("Package operation succeeded"));
        Ok(())
    }

    #[cfg(feature = "arch")]
    #[test]
    fn system_update_preserves_both_operation_and_history_failures() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("history.json");
        std::fs::create_dir(&path)?;
        let history = omg_lib::core::history::HistoryManager::new_in(path)?;

        let error = execute_recorded_system_update(&history, pending_update(), || {
            Err(anyhow::anyhow!("transaction failed"))
        })
        .expect_err("both failures must be returned");
        let message = format!("{error:#}");
        assert!(message.contains("transaction failed"));
        assert!(message.contains("history persistence also failed"));
        Ok(())
    }

    #[cfg(feature = "arch")]
    #[test]
    fn system_update_records_versions_and_preserves_operation_error() -> Result<()> {
        use omg_lib::core::history::{HistoryManager, TransactionType};

        let directory = tempfile::tempdir()?;
        let history = HistoryManager::new_in(directory.path().join("history.json"))?;
        execute_recorded_system_update(&history, pending_update(), || Ok(()))?;
        let error = execute_recorded_system_update(&history, pending_update(), || {
            Err(anyhow::anyhow!("transaction failed"))
        })
        .expect_err("operation failure must be returned");
        assert_eq!(error.to_string(), "transaction failed");

        let transactions = history.load()?;
        assert_eq!(transactions.len(), 2);
        assert!(transactions[0].success);
        assert!(!transactions[1].success);
        for transaction in transactions {
            assert_eq!(transaction.transaction_type, TransactionType::Update);
            assert_eq!(transaction.changes[0].old_version.as_deref(), Some("1.0"));
            assert_eq!(transaction.changes[0].new_version.as_deref(), Some("2.0"));
        }
        Ok(())
    }

    #[test]
    #[cfg(feature = "debian")]
    fn debian_removal_accepts_multiarch_package_names() {
        if omg_lib::package_managers::resolve_backend()
            .is_ok_and(|backend| backend == omg_lib::package_managers::Backend::Debian)
        {
            let cli = Cli::try_parse_from(["omg", "remove", "--dry-run", "libc6:amd64"]).unwrap();
            validate_package_security(&cli.command).unwrap();
            let invalid = Cli::try_parse_from(["omg", "remove", "--dry-run", "libc6:"]).unwrap();
            assert!(validate_package_security(&invalid.command).is_err());
        }
    }

    #[serial_test::serial]
    #[test]
    fn removal_preview_reaches_backend_before_elevation() {
        let cli = Cli::try_parse_from(["omg", "remove", "--dry-run", "jq"]).unwrap();
        assert!(!command_requires_root(&cli.command));
    }

    #[serial_test::serial]
    #[test]
    fn removal_dispatch_retains_the_callers_history_context() {
        let cli = Cli::try_parse_from(["omg", "remove", "jq"]).unwrap();
        assert!(!command_requires_root(&cli.command));
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn native_fedora_removal_recursive_mode_refuses_without_elevation() {
        for dry_run in [false, true] {
            let command = Commands::Remove {
                packages: vec!["jq".to_owned()],
                recursive: true,
                yes: false,
                dry_run,
            };
            assert!(!command_requires_root(&command));
            #[cfg(feature = "fedora")]
            if matches!(
                omg_lib::core::env::distro::detect_distro(),
                omg_lib::core::env::distro::Distro::Fedora
            ) {
                let error =
                    omg_lib::cli::packages::remove(&["jq".to_owned()], true, false, dry_run)
                        .await
                        .expect_err("Fedora recursion must refuse before a plan or confirmation");
                assert!(
                    error
                        .to_string()
                        .contains("Recursive removal is not supported")
                );
            }
        }
    }

    #[serial_test::serial]
    #[test]
    fn native_fedora_removal_reexec_preserves_dry_run_and_validation() {
        let expected: Vec<String> = ["omg", "remove", "--dry-run", "--", "jq"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let mut args = expected.clone();
        args.insert(1, omg_lib::core::privilege::ELEVATED_MARKER.to_owned());
        assert_eq!(
            strip_internal_invocation_markers(&mut args, true),
            (true, false)
        );
        assert_eq!(args, expected);
        #[cfg(feature = "arch")]
        assert!(split_elevated_invocation(&args, false).is_none());
        let cli = Cli::try_parse_from(args).unwrap();
        assert!(
            matches!(&cli.command, Commands::Remove { dry_run: true, packages, .. }
            if packages == &["jq"])
        );
        validate_package_security(&cli.command).unwrap();
        #[cfg(feature = "fedora")]
        if omg_lib::package_managers::resolve_backend()
            .is_ok_and(|backend| backend == omg_lib::package_managers::Backend::Fedora)
        {
            let exact =
                Cli::try_parse_from(["omg", "remove", "--dry-run", "jq-0:1.8-1.fc44.x86_64"])
                    .unwrap();
            validate_package_security(&exact.command).unwrap();
        }
        let invalid = Cli::try_parse_from(["omg", "remove", "--dry-run", "--", "jq;id"]).unwrap();
        assert!(validate_package_security(&invalid.command).is_err());
        for args in [["omg", "search", "jq"], ["omg", "info", "jq"]] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert!(!command_requires_root(&cli.command));
        }
    }

    #[serial_test::serial]
    #[test]
    fn dry_run_clean_never_requires_root() {
        let command = Commands::Clean {
            orphans: true,
            cache: true,
            aur: true,
            all: true,
            dry_run: true,
            yes: false,
        };
        assert!(!command_requires_root(&command));
    }

    #[serial_test::serial]
    #[test]
    fn cleanup_and_sync_elevation_use_the_selected_backend() {
        let aur_only = Commands::Clean {
            orphans: false,
            cache: false,
            aur: true,
            all: false,
            dry_run: false,
            yes: false,
        };
        let cache = Commands::Clean {
            orphans: false,
            cache: true,
            aur: false,
            all: false,
            dry_run: false,
            yes: false,
        };
        let orphans = Commands::Clean {
            orphans: true,
            cache: false,
            aur: false,
            all: false,
            dry_run: false,
            yes: false,
        };
        assert!(!command_requires_root(&aur_only));
        let distro = omg_lib::core::env::distro::detect_distro();
        #[cfg(feature = "fedora")]
        let native_fedora = matches!(distro, omg_lib::core::env::distro::Distro::Fedora);
        #[cfg(not(feature = "fedora"))]
        let native_fedora = false;
        #[cfg(any(feature = "debian", feature = "debian-pure"))]
        let native_debian = matches!(
            distro,
            omg_lib::core::env::distro::Distro::Debian | omg_lib::core::env::distro::Distro::Ubuntu
        );
        #[cfg(not(any(feature = "debian", feature = "debian-pure")))]
        let native_debian = false;
        let macos = matches!(distro, omg_lib::core::env::distro::Distro::MacOS);
        assert_eq!(command_requires_root(&orphans), !native_fedora && !macos);
        assert_eq!(
            command_requires_root(&cache),
            !native_fedora && !native_debian && !macos
        );
        assert_eq!(command_requires_root(&Commands::Sync), !native_fedora);
    }

    #[test]
    fn fast_search_and_which_fall_through_on_invalid_or_ambiguous_args() {
        let to_args = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(
            !try_fast_search(&to_args(&["omg", "search", "foo", "--limit"]))
                .expect("missing limit falls through")
        );
        assert!(
            !try_fast_search(&to_args(&["omg", "search", "foo", "--limit", "abc"]))
                .expect("invalid limit falls through")
        );
        assert!(
            !try_fast_search(&to_args(&["omg", "search", "foo", "--limit=abc"]))
                .expect("invalid inline limit falls through")
        );
        assert!(
            !try_fast_search(&to_args(&["omg", "search", "foo", "bar"]))
                .expect("multiple positionals fall through")
        );
        assert!(
            !try_fast_search(&to_args(&["omg", "search", "--no-aur"]))
                .expect("missing query falls through")
        );
        assert!(
            !try_fast_which(&to_args(&["omg", "which", "--bad"]))
                .expect("flag runtime falls through")
        );
    }

    #[serial_test::serial]
    #[test]
    fn clean_command_does_not_require_root_on_macos() {
        let clean = Commands::Clean {
            orphans: true,
            cache: false,
            aur: false,
            all: false,
            dry_run: false,
            yes: false,
        };
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", Some("1")),
                ("OMG_TEST_DISTRO", Some("macos")),
            ],
            || {
                assert!(!command_requires_root(&clean));
            },
        );
    }

    #[test]
    fn fast_explicit_count_prepare_startup_and_finish_cover_branches() {
        let noop_sync = |_: bool| Ok(());
        #[cfg(unix)]
        let ok_sigpipe = || Ok(());
        let ok_policy = |_: &str| Ok(());

        let count_args = vec![
            "omg".to_string(),
            "explicit".to_string(),
            "--count".to_string(),
        ];
        assert!(
            try_fast_explicit_count_with(
                &count_args,
                || Ok(omg_lib::package_managers::Backend::Arch),
                || Some(7),
                noop_sync,
            )
            .expect("fast status count succeeds")
        );
        assert!(
            try_fast_explicit_count_with(
                &count_args,
                || Ok(omg_lib::package_managers::Backend::Arch),
                || None,
                noop_sync,
            )
            .expect("fallback explicit_sync succeeds")
        );

        let mut policy_ok_args = vec![
            "omg".to_string(),
            omg_lib::core::privilege::ELEVATED_MARKER.to_string(),
            format!("{}ok", omg_lib::core::security::policy::POLICY_MARKER),
        ];
        assert_eq!(
            prepare_startup_with(
                &mut policy_ok_args,
                #[cfg(unix)]
                ok_sigpipe,
                true,
                ok_policy,
            )
            .expect("valid policy marker succeeds"),
            Some((true, false))
        );

        let mut policy_args = vec![
            "omg".to_string(),
            omg_lib::core::privilege::ELEVATED_MARKER.to_string(),
            format!("{}bad", omg_lib::core::security::policy::POLICY_MARKER),
        ];
        let policy_err = prepare_startup_with(
            &mut policy_args,
            #[cfg(unix)]
            ok_sigpipe,
            true,
            |_| anyhow::bail!("bad policy marker"),
        )
        .expect_err("invalid policy marker fails startup");
        assert!(policy_err.to_string().contains("bad policy marker"));

        #[cfg(unix)]
        {
            let mut sigpipe_args = vec!["omg".to_string()];
            let sigpipe_err = prepare_startup_with(
                &mut sigpipe_args,
                || anyhow::bail!("sigpipe fail"),
                false,
                ok_policy,
            )
            .expect_err("sigpipe error fails startup");
            assert!(
                sigpipe_err
                    .to_string()
                    .contains("Failed to configure Unix pipe handling")
            );
        }

        let mut help_args = vec!["omg".to_string(), "--help".to_string()];
        assert!(
            prepare_startup_with(
                &mut help_args,
                #[cfg(unix)]
                ok_sigpipe,
                false,
                ok_policy,
            )
            .expect("help startup returns None")
            .is_none()
        );

        assert_eq!(
            finish_with_exit(Err(omg_lib::cli::ProcessExit(0).into()), &[]),
            0
        );
        assert_eq!(
            finish_with_exit(Err(omg_lib::cli::ProcessExit(9).into()), &[]),
            9
        );
        assert_eq!(finish_with_exit(Ok(()), &[]), 0);
        assert_eq!(finish_with_exit(Err(anyhow::anyhow!("boom")), &[]), 1);
    }

    #[test]
    fn parse_fast_status_accepts_plain_and_fast_flags_only() {
        let s = |args: &[&str]| {
            args.iter()
                .map(|arg| (*arg).to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(parse_fast_status(&s(&["omg", "status"])), Some(false));
        assert_eq!(
            parse_fast_status(&s(&["omg", "status", "--fast"])),
            Some(true)
        );
        assert_eq!(parse_fast_status(&s(&["omg", "status", "-f"])), Some(true));
        assert_eq!(parse_fast_status(&s(&["omg", "status", "--json"])), None);
        assert_eq!(parse_fast_status(&s(&["omg", "status", "--help"])), None);
        assert_eq!(parse_fast_status(&s(&["omg", "list"])), None);
    }
}
