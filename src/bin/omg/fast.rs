//! Shortcuts for read-only invocations that can avoid starting the async runtime.

use super::dispatch::handle_which_command;
use anyhow::Result;
use omg_lib::cli::{commands, packages, runtimes};
use omg_lib::hooks;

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
pub(super) fn configure_fast_path_output(args: &[String]) {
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

/// Parse a `--limit` value accepted by the fast search path.
/// Returns `None` for non-numeric or zero values so the invocation defers to
/// clap, whose own validation owns the user-facing error.
fn parse_fast_limit(value: &str) -> Option<usize> {
    match value.parse::<usize>() {
        Ok(limit @ 1..) => Some(limit),
        _ => None,
    }
}

fn has_help_flag(args: &[String]) -> bool {
    args.iter().any(|a| matches!(a.as_str(), "--help" | "-h"))
}

pub(super) fn root_help_selection(args: &[String]) -> Option<bool> {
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
pub(super) fn has_json_flag(args: &[String]) -> bool {
    args.iter().any(|a| a == "--json")
}

/// Prompt counter commands folded from the former omg-fast binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FastCounter {
    Explicit,
    Total,
    Orphan,
    Updates,
}

pub(super) fn parse_fast_counter_cmd(args: &[String]) -> Option<FastCounter> {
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

pub(super) async fn run_counter(counter: FastCounter, json: bool) -> Result<()> {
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
pub(super) fn try_fast_explicit_count(args: &[String]) -> bool {
    if has_help_flag(args) || has_json_flag(args) {
        return false;
    }

    if args.len() == 3
        && args[1] == "explicit"
        && matches!(args[2].as_str(), "--count" | "-c")
        && let Ok(backend) = omg_lib::package_managers::resolve_backend()
    {
        #[cfg(feature = "fedora")]
        if backend == omg_lib::package_managers::Backend::Fedora {
            return false;
        }
        if backend == omg_lib::package_managers::Backend::Mock {
            return packages::explicit_sync(true).is_ok();
        }
        if let Some(count) = omg_lib::core::fast_status::FastStatus::read_explicit_count() {
            println!("{count}");
            return true;
        }
        if packages::explicit_sync(true).is_ok() {
            return true;
        }
    }
    false
}

/// Ultra-fast path for simple search
///
/// Handles: `omg search <query>`, `omg s <query>`, `omg search <query> --no-aur`
/// Falls through to the async path for `--detailed` or `--json`.
fn try_fast_search(args: &[String]) -> bool {
    if has_help_flag(args) {
        return false;
    }

    // Need at least: ["omg", "search", "<query>"]
    if args.len() < 3 {
        return false;
    }

    let cmd = &args[1];
    if cmd != "search" && cmd != "s" {
        return false;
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
                    return false;
                }
                let Some(parsed) = parse_fast_limit(&args[i]) else {
                    return false;
                };
                limit = parsed;
            }
            s if s.starts_with("--limit=") && !saw_limit => {
                saw_limit = true;
                let Some(parsed) = parse_fast_limit(&s["--limit=".len()..]) else {
                    return false;
                };
                limit = parsed;
            }
            // Any other flag means this search needs the full async path
            s if s.starts_with('-') => return false,
            s => {
                if query.is_some() {
                    // Multiple positional args — not a simple search
                    return false;
                }
                query = Some(s);
            }
        }
        i += 1;
    }

    let Some(query) = query else {
        return false;
    };

    match packages::search_sync_cli_with_limit(query, false, no_aur, limit) {
        Ok(handled) => handled,
        Err(error) => {
            tracing::debug!("Fast search path failed, deferring to async path: {error}");
            false
        }
    }
}

/// Ultra-fast path for simple info
pub(super) fn try_fast_info(args: &[String]) -> Option<bool> {
    if has_help_flag(args) || has_json_flag(args) {
        return None;
    }

    packages::info_sync(info_package_from_fast_args(args)?).ok()
}

/// `omg info fd` plus global quiet/verbose flags in any order.
pub(super) fn info_package_from_fast_args(args: &[String]) -> Option<&str> {
    let mut package = None;
    let mut saw_info = false;
    let mut saw_quiet = false;
    for token in args.iter().skip(1) {
        if matches!(token.as_str(), "-" | "--") {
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

// Accept only canonical names from ShellKind. Other spellings and the
// remaining shells must reach clap before any files can be installed.
fn fast_shell(shell: &str) -> bool {
    matches!(shell, "bash" | "zsh" | "fish")
}

pub(super) fn try_fast_completions(args: &[String]) -> Result<bool> {
    if matches!(args.len(), 3 | 4)
        && args[1] == "completions"
        && fast_shell(&args[2])
        && (args.len() == 3 || args[3] == "--stdout")
    {
        hooks::completions::generate_completions(&args[2], args.len() == 4)?;
        return Ok(true);
    }
    Ok(false)
}

/// Ultra-fast path for which command
fn try_fast_which(args: &[String]) -> bool {
    if has_help_flag(args) {
        return false;
    }

    if args.len() == 3 && args[1] == "which" {
        let runtime = &args[2];
        if runtime.starts_with('-') {
            return false;
        }
        // On failure, defer so the standard error reporter owns the message and
        // the process exits non-zero.
        return handle_which_command(runtime).is_ok();
    }
    false
}

/// Parsed form of a pre-parse `omg list|ls` invocation tail: optional runtime
/// plus whether the global `--json` flag was set. `None` means any token forces
/// the full clap path (which also owns unknown-flag error reporting).
pub(super) fn parse_fast_list_tail(tail: &[String]) -> Option<(Option<&str>, bool)> {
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

/// Ultra-fast path for status command
fn try_fast_status(args: &[String]) -> bool {
    if has_help_flag(args) {
        return false;
    }

    if args.len() == 2 && args[1] == "status" && commands::status_sync().is_ok() {
        return true;
    }
    false
}

pub(super) fn parse_fast_hook_env_shell(tail: &[String]) -> Option<&str> {
    match tail {
        [] => Some("zsh"),
        [flag, shell] if matches!(flag.as_str(), "-s" | "--shell") && !shell.starts_with('-') => {
            Some(shell.as_str())
        }
        [flag] => flag.strip_prefix("--shell="),
        _ => None,
    }
}

/// Ultra-fast path for hook commands
pub(super) fn try_fast_hooks(args: &[String]) -> bool {
    if has_help_flag(args) {
        return false;
    }

    if args.len() >= 2 {
        match args[1].as_str() {
            "hook" if args.len() == 3 => {
                let shell = &args[2];
                if fast_shell(shell) && hooks::print_hook(shell).is_ok() {
                    return true;
                }
            }
            "hook-env"
                if let Some(shell) = parse_fast_hook_env_shell(&args[2..])
                    && fast_shell(shell)
                    && hooks::hook_env(shell).is_ok() =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

pub(super) fn try_fast_paths(args: &[String]) -> Result<bool> {
    #[cfg(all(unix, feature = "fedora"))]
    if args.len() == 2
        && args[1] == "status"
        && matches!(
            omg_lib::package_managers::resolve_backend(),
            Ok(omg_lib::package_managers::Backend::Fedora)
        )
    {
        // Fedora status owns the daemon request and direct fallback.
        commands::status_sync()?;
        return Ok(true);
    }

    if try_fast_counter(args)?
        || try_fast_explicit_count(args)
        || try_fast_search(args)
        || try_fast_which(args)
        || try_fast_list(args)?
        || try_fast_status(args)
        || try_fast_hooks(args)
    {
        return Ok(true);
    }

    try_fast_completions(args)
}
