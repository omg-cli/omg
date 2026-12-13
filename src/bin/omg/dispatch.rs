//! Dispatch a parsed command after startup checks.

use super::command_name;
use super::fast::{FastCounter, run_counter};
use anyhow::Result;
#[cfg(feature = "license")]
use omg_lib::cli::AccountCommands;
use omg_lib::cli::{
    CiCommands, Commands, ContainerCommands, LocalCommandRunner, MigrateCommands, SnapshotCommands,
    blame, ci, commands, diff, doctor, migrate, new, outdated, packages, runtimes, security, size,
    snapshot, why,
};
use omg_lib::hooks;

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
pub(super) fn dashboard_token_env_error(error: &std::env::VarError) -> anyhow::Error {
    match error {
        std::env::VarError::NotPresent => {
            anyhow::anyhow!("Set OMG_DASHBOARD_TOKEN or use --token-stdin")
        }
        // The original error contains the entire token.
        std::env::VarError::NotUnicode(_) => {
            anyhow::anyhow!("OMG_DASHBOARD_TOKEN is not valid Unicode")
        }
    }
}

#[cfg(feature = "license")]
fn read_dashboard_token() -> Result<String> {
    use std::io::{IsTerminal, Read};
    const MAX_BYTES: usize = 16 * 1024;
    let stdin = std::io::stdin();
    let mut token = if stdin.is_terminal() {
        let term = console::Term::stderr();
        anyhow::ensure!(
            term.is_term(),
            "Use a private terminal or pipe the dashboard token on stdin"
        );
        term.write_str("Dashboard token (input hidden): ")?;
        term.read_secure_line()?
    } else {
        let mut token = String::new();
        stdin
            .take(MAX_BYTES as u64 + 1)
            .read_to_string(&mut token)?;
        token
    };
    anyhow::ensure!(
        token.len() <= MAX_BYTES,
        "Dashboard token exceeds the input limit"
    );
    token.truncate(token.trim_end().len());
    Ok(token)
}

#[cfg(feature = "license")]
async fn handle_license_command(command: &AccountCommands) -> Result<()> {
    use omg_lib::cli::license;
    match command {
        AccountCommands::Link { token_stdin } => {
            let token = if *token_stdin {
                read_dashboard_token()?
            } else {
                std::env::var("OMG_DASHBOARD_TOKEN")
                    .map_err(|error| dashboard_token_env_error(&error))?
            };
            anyhow::ensure!(!token.is_empty(), "Dashboard token is empty");
            license::activate(&token).await
        }
        AccountCommands::Status => license::status(),
        AccountCommands::Unlink => license::deactivate(),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum UpdateExecution {
    Standard,
    SyncFast,
    CachedFast,
}

pub(super) const fn update_execution(fast: bool, turbo: bool, no_sync: bool) -> UpdateExecution {
    if turbo || (fast && no_sync) {
        UpdateExecution::CachedFast
    } else if fast {
        UpdateExecution::SyncFast
    } else {
        UpdateExecution::Standard
    }
}

pub(super) fn validate_update_flags(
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

#[expect(clippy::fn_params_excessive_bools)] // Maps directly to CLI update flags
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

pub(super) fn handle_which_command(runtime: &str) -> Result<()> {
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

pub(super) const fn command_supports_json(command: &Commands) -> bool {
    matches!(
        command,
        Commands::Search { .. }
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

/// Main command dispatcher - routes commands to appropriate handlers
#[expect(clippy::too_many_lines)]
pub(super) async fn dispatch_command(
    command: &Commands,
    ctx: &omg_lib::cli::CliContext,
    fast_missed: bool,
) -> Result<()> {
    // Global --json contract: reject unsupported combinations explicitly instead
    // of silently emitting human-readable output.
    if ctx.json && !command_supports_json(command) {
        anyhow::bail!(
            "--json is not supported for `{}`; supported: search, info, explicit, list, status, history, stats, outdated, ec, tc, oc, uc",
            command_name(command)
        );
    }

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
            let run_cmd = omg_lib::cli::run::RunCommand {
                task: task.clone(),
                args: args.clone(),
                watch: *watch,
                parallel: *parallel,
                using: using.clone(),
                all: *all,
            };
            run_cmd.execute(ctx).await?;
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
            if fast_missed {
                packages::search_after_fast_miss(query, *limit).await?;
            } else {
                packages::search_with_json(query, *detailed, ctx.json, *no_aur, *limit).await?;
            }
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
        Commands::Info { package } if fast_missed => {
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
