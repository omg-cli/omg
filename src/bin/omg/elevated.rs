//! Validated Arch re-exec protocol and transaction history.

use anyhow::Result;

/// Print minimal success message for fast elevated path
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

pub(super) fn execute_recorded_system_update(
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
pub(super) fn split_elevated_invocation(
    args: &[String],
    parent_records: bool,
) -> Option<(&str, &[String])> {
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
    Some((command.as_str(), packages))
}

pub(super) fn try_fast_elevated(
    args: &[String],
    reexec_elevated: bool,
    parent_records: bool,
) -> Option<Result<()>> {
    // The internal argv marker selects this path. An environment flag is not
    // accepted because permissive sudoers `env_keep`/`SETENV` rules can carry
    // caller-controlled values into the root process.
    if !(reexec_elevated && omg_lib::core::privilege::is_root()) {
        return None;
    }

    // Privileged re-exec entrypoints: "upgrade", "fullupdate", and "turboupdate"
    // are NOT clap-defined user commands. They exist so internal privileged flows
    // can re-exec `sudo omg …` and land directly on the minimal transaction path
    // (see ALLOWED_ROOT_OPS in src/core/privilege.rs and the run_privileged_operation
    // labels in src/cli/packages/update/arch.rs). They still require the literal `--`
    // separator, and every token after it must be a package name; anything else
    // falls through to clap via split_elevated_invocation.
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
                omg_lib::package_managers::TransactionKind::InstallAurArtifact
            } else {
                omg_lib::package_managers::TransactionKind::Install
            };
            let result =
                omg_lib::package_managers::execute_transaction(packages.clone(), kind, None);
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
