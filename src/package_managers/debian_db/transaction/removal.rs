//! Validate removal requests and run the ordered dpkg removal steps.

use std::fs;

use anyhow::{Context, Result};

use super::super::{get_package_version, is_installed_fast};
use super::Transaction;
use super::guards::TransactionGuards;
use super::info::{cleanup_dpkg_info_files, existing_dpkg_info_file, remove_package_files};
use super::removal_plan::plan_debian_removal;
use super::scripts::run_maintainer_script;
use super::status::update_dpkg_status_for_removal;
use crate::cli::progress::{Accent, Outcome, ProgressTask, TaskKind, TaskSpec};

impl Transaction {
    /// Installed packages must have a version in dpkg status; an empty string is not a version.
    pub(super) fn require_installed_version(name: &str, version: Option<String>) -> Result<String> {
        match version {
            Some(version) if !version.is_empty() => Ok(version),
            Some(_) | None => {
                anyhow::bail!("installed package {name} has no version in dpkg status")
            }
        }
    }

    pub(super) fn require_package_installed(name: &str, installed: bool) -> Result<()> {
        if installed {
            Ok(())
        } else {
            anyhow::bail!("package {name} is not installed")
        }
    }

    /// Execute package removal
    ///
    /// The whole removal loop (maintainer scripts via `Command`, dpkg status
    /// rewrites with fsync, filesystem walks) is synchronous and unbounded in
    /// wall time, so it runs on the blocking pool instead of the executor.
    /// `indicatif` progress bars are thread-safe and keep drawing from the
    /// blocking thread.
    pub async fn execute_removal(&mut self) -> Result<()> {
        self.execute_removal_with(is_installed_fast, execute_removal_native)
            .await
    }

    pub(super) async fn execute_removal_with<L, C, F>(
        &self,
        lookup: L,
        continuation: C,
    ) -> Result<()>
    where
        L: Fn(&str) -> Result<bool> + Send + 'static,
        C: FnOnce(Vec<String>) -> F,
        F: std::future::Future<Output = Result<()>>,
    {
        anyhow::ensure!(
            cfg!(test),
            "Pure Debian mutations are disabled; use the native APT backend"
        );
        self.validate_action_identifiers()?;
        if self.to_remove.is_empty() {
            return Ok(());
        }

        let package_names: Vec<String> = self.to_remove.iter().map(|a| a.name.clone()).collect();
        let names_to_validate = package_names.clone();
        tokio::task::spawn_blocking(move || {
            for name in names_to_validate {
                Self::require_package_installed(&name, lookup(&name)?)?;
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .context("Debian removal validation task failed")??;

        continuation(package_names).await
    }
}

async fn execute_removal_native(package_names: Vec<String>) -> Result<()> {
    let guards = TransactionGuards::acquire("remove", package_names.clone()).await?;
    removal_on_blocking_pool(guards, move |begin_mutation| {
        execute_removal_blocking(&package_names, begin_mutation)
    })
    .await
}

pub(super) async fn removal_on_blocking_pool(
    guards: TransactionGuards,
    worker: impl FnOnce(&mut dyn FnMut()) -> Result<()> + Send + 'static,
) -> Result<()> {
    // A started blocking worker outlives an aborted async waiter. It must
    // own the guards through mutation/finalization, dropping the journal
    // before the filesystem locks and the process lock last.
    tokio::task::spawn_blocking(move || guards.run_removal(worker))
        .await
        .context("Package removal task failed")?
}

/// Synchronous body of [`Transaction::execute_removal`], executed on the
/// blocking pool so maintainer scripts and fsync-heavy status rewrites never
/// stall the async executor.
fn execute_removal_blocking(
    packages_to_remove: &[String],
    begin_mutation: &mut dyn FnMut(),
) -> Result<()> {
    tracing::info!("Starting removal of {} packages", packages_to_remove.len());
    let status = fs::read_to_string("/var/lib/dpkg/status")
        .context("Failed to read dpkg status before package removal")?;
    let removal_order = plan_debian_removal(&status, packages_to_remove)?;

    // Setup progress display
    let overall = ProgressTask::start(&TaskSpec {
        label: "Removing".to_string(),
        kind: TaskKind::Items {
            total: packages_to_remove.len() as u64,
        },
        accent: Accent::System,
    });

    remove_packages_sequentially(&removal_order, &overall, begin_mutation)?;

    overall.finish(Outcome::Done);
    tracing::info!("Successfully removed {} packages", removal_order.len());
    Ok(())
}

/// Remove `packages_to_remove` one at a time, driving the per-package and
/// overall lanes. Split from [`execute_removal_blocking`] so tests can
/// exercise the removal step sequence without lane setup.
fn remove_packages_sequentially(
    packages_to_remove: &[String],
    overall: &ProgressTask,
    begin_mutation: &mut dyn FnMut(),
) -> Result<()> {
    // Process packages in dependency order (leaves first).
    for package_name in packages_to_remove {
        let task = ProgressTask::start(&TaskSpec {
            label: package_name.clone(),
            kind: TaskKind::Items { total: 6 },
            accent: Accent::System,
        });

        task.set_message("validating");
        task.inc(1);
        Transaction::require_package_installed(package_name, is_installed_fast(package_name)?)?;

        let version = Transaction::require_installed_version(
            package_name,
            get_package_version(package_name)?,
        )?;

        task.set_message("prerm");
        task.inc(1);
        // prerm can modify the system before the first unlink. Keep the
        // marker armed across subsequent packages, including their validation.
        begin_mutation();
        run_removal_maintainer_script(package_name, "prerm").map_err(|error| {
            removal_step_failed(&task, overall, package_name, "prerm script", error)
        })?;

        task.set_message("removing files");
        task.inc(1);
        remove_package_files(package_name).map_err(|error| {
            removal_step_failed(&task, overall, package_name, "file removal", error)
        })?;

        task.set_message("postrm");
        task.inc(1);
        run_removal_maintainer_script(package_name, "postrm").map_err(|error| {
            removal_step_failed(&task, overall, package_name, "postrm script", error)
        })?;

        task.set_message("updating status");
        task.inc(1);
        update_dpkg_status_for_removal(package_name).map_err(|error| {
            removal_step_failed(&task, overall, package_name, "status update", error)
        })?;

        task.set_message("cleanup");
        task.inc(1);
        cleanup_dpkg_info_files(package_name)
            .map_err(|error| removal_step_failed(&task, overall, package_name, "cleanup", error))?;

        task.finish(Outcome::Done);
        overall.inc(1);
        tracing::info!("Removed {} v{}", package_name, version);
    }

    Ok(())
}

fn removal_step_failed(
    task: &ProgressTask,
    overall: &ProgressTask,
    package_name: &str,
    step: &str,
    error: anyhow::Error,
) -> anyhow::Error {
    task.set_message(&format!("{step} failed: {error}"));
    task.finish(Outcome::Failed);
    overall.inc(1);
    // Debug-level here: the propagated chain below carries the full detail to
    // the single boundary that owns user-facing error reporting.
    tracing::debug!(
        target: "pkg_removal",
        package_name = %package_name,
        step = %step,
        "removal step failed: {error:#}"
    );
    error.context(format!(
        "package removal failed during {step} for {package_name}"
    ))
}

fn run_removal_maintainer_script(package_name: &str, kind: &str) -> Result<()> {
    let Some(script) = existing_dpkg_info_file(package_name, kind) else {
        tracing::debug!("No {kind} script found for {package_name}");
        return Ok(());
    };
    run_maintainer_script(&script, package_name, "remove")
}
