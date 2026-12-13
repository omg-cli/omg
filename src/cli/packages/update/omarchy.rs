//! Omarchy's update lifecycle, with AUR builds owned by OMG.

mod migrations;
mod pty;

use std::fs::File;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::process::Command;

use self::migrations::{ensure_migrations_use_native_aur, pending_migrations, run_migration_plan};
use self::pty::{execute_logged, interrupt};
use crate::package_managers::arch::NativeOmarchyOperation;

const LOG_PATH: &str = "/tmp/omarchy-update.log";
const LOCK_FD: &str = "OMG_OMARCHY_LOCK_FD";
const LOG_FD: &str = "OMG_OMARCHY_LOG_FD";
const ATTENDED_ENV: &str = "OMG_OMARCHY_ATTENDED";
const AUTHORIZATION_INTERVAL: Duration = Duration::from_mins(1);
const TERMINATION_GRACE: Duration = Duration::from_secs(10);
const DEVELOPMENT_UPDATE_DEADLINE: Duration = Duration::from_mins(2);
const OMARCHY_DEV_CONFIG: &str = "/etc/omarchy.conf";
const MAX_DEV_CONFIG_BYTES: u64 = 4096;
const MIN_UPDATE_FREE_BYTES: u128 = 10 * 1024 * 1024 * 1024;
const INCOMPLETE_UPDATE_SCOPE: &str = "Omarchy requires its complete update lifecycle; --fast, --turbo and mutating --no-sync cannot preserve that scope. Use omg update, or --check/--dry-run/--aur-only for a scoped operation.";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ArchFlavor {
    Arch,
    Omarchy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum UpdateIntent {
    Check,
    DryRun,
    AurOnly,
    Standard { yes: bool, no_sync: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UpdatePlan {
    Native,
    Omarchy { yes: bool },
}

fn plan(flavor: ArchFlavor, intent: UpdateIntent) -> Result<UpdatePlan> {
    if flavor == ArchFlavor::Arch
        || matches!(
            intent,
            UpdateIntent::Check | UpdateIntent::DryRun | UpdateIntent::AurOnly
        )
    {
        return Ok(UpdatePlan::Native);
    }
    match intent {
        UpdateIntent::Standard {
            yes,
            no_sync: false,
        } => Ok(UpdatePlan::Omarchy { yes }),
        _ => anyhow::bail!(INCOMPLETE_UPDATE_SCOPE),
    }
}

fn require_native_scope(flavor: ArchFlavor) -> Result<()> {
    anyhow::ensure!(flavor == ArchFlavor::Arch, INCOMPLETE_UPDATE_SCOPE);
    Ok(())
}

pub(super) fn ensure_native_update_scope() -> Result<()> {
    require_native_scope(update_flavor()?)
}

fn update_flavor() -> Result<ArchFlavor> {
    if cfg!(test) || crate::core::paths::test_mode() || crate::cli::packages::mock_arch_backend()? {
        return Ok(ArchFlavor::Arch);
    }
    Ok(if crate::core::env::distro::is_omarchy() {
        ArchFlavor::Omarchy
    } else {
        ArchFlavor::Arch
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    Preflight,
    Confirm,
    Authorize,
    NativePackage(NativeOmarchyOperation),
    Snapshot,
    InhibitSleep,
    DevelopmentCheckout,
    MigrationPreflight,
    MigrationsPending,
    RestartShell,
    Migrations,
    AnalyzeLog,
    ClearIndicator,
    RestartServices,
    PostUpdateHooks,
    Mise,
    NativeAur,
    VerifyBoot,
    ReleaseAuthorization,
    ReleaseInhibitor,
    RebootPrompt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Success,
    Declined,
    Unavailable,
}

trait StageExecutor {
    async fn execute(&mut self, stage: Stage) -> Result<Outcome>;
}

fn finish_cleanup<T>(primary: Result<T>, cleanup: Result<()>) -> Result<T> {
    match (primary, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Ok(_), Err(error)) | (Err(error), Ok(())) => Err(error),
        (Err(error), Err(cleanup)) => {
            Err(error).context(format!("Omarchy cleanup failed: {cleanup:#}"))
        }
    }
}

async fn workflow(executor: &mut impl StageExecutor, yes: bool) -> Result<()> {
    executor.execute(Stage::Preflight).await?;
    executor.execute(Stage::MigrationPreflight).await?;
    if !yes && executor.execute(Stage::Confirm).await? == Outcome::Declined {
        return Ok(());
    }
    let mut authorization_attempted = false;
    let mut inhibitor_attempted = false;
    let update = async {
        authorization_attempted = true;
        executor.execute(Stage::Authorize).await?;
        if let Err(error) = executor
            .execute(Stage::NativePackage(NativeOmarchyOperation::PruneCache))
            .await
        {
            crate::cli::modern_ui::print_warning(&format!(
                "Continuing the Omarchy update without pruning the package cache: {error:#}"
            ));
        }
        if let Err(error) = executor.execute(Stage::Snapshot).await {
            crate::cli::modern_ui::print_warning(&format!(
                "Continuing the Omarchy update without a snapshot: {error:#}"
            ));
        }
        inhibitor_attempted = true;
        executor.execute(Stage::InhibitSleep).await?;
        for stage in [
            Stage::DevelopmentCheckout,
            Stage::NativePackage(NativeOmarchyOperation::RefreshKeyrings),
            Stage::NativePackage(NativeOmarchyOperation::UpgradeRepositories),
        ] {
            executor.execute(stage).await?;
        }
        executor.execute(Stage::MigrationPreflight).await?;
        if executor.execute(Stage::MigrationsPending).await? == Outcome::Success
            && let Err(error) = executor.execute(Stage::RestartShell).await
        {
            tracing::warn!("Omarchy shell restart before migration failed: {error:#}");
        }
        for stage in [
            Stage::Migrations,
            Stage::NativePackage(NativeOmarchyOperation::RemoveOrphans),
            Stage::AnalyzeLog,
            Stage::ClearIndicator,
            Stage::RestartServices,
            Stage::PostUpdateHooks,
        ] {
            executor.execute(stage).await?;
        }
        let mise_result = executor.execute(Stage::Mise).await;
        if let Err(error) = mise_result {
            crate::cli::modern_ui::print_warning(&format!(
                "Some mise tools could not be updated; retry with omarchy update mise: {error:#}"
            ));
        }
        executor.execute(Stage::NativeAur).await?;
        executor.execute(Stage::VerifyBoot).await?;
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let mut cleanup = Ok(());
    for (attempted, stage) in [
        (authorization_attempted, Stage::ReleaseAuthorization),
        (inhibitor_attempted, Stage::ReleaseInhibitor),
    ] {
        if attempted && let Err(error) = executor.execute(stage).await {
            tracing::error!("Omarchy cleanup {stage:?} failed: {error:#}");
            cleanup = finish_cleanup(
                cleanup,
                Err(error).with_context(|| format!("Omarchy cleanup {stage:?} failed")),
            );
        }
    }
    finish_cleanup(
        update.context("Omarchy update did not complete; inspect its update log before rebooting"),
        cleanup.context("Omarchy update cleanup did not complete"),
    )?;
    executor.execute(Stage::RebootPrompt).await?;
    Ok(())
}

fn stage_command(stage: Stage) -> Option<(&'static str, &'static [&'static str])> {
    Some(match stage {
        Stage::Authorize => ("sudo", &["true"]),
        Stage::Snapshot => ("omarchy-snapshot", &["create"]),
        Stage::InhibitSleep => ("omarchy-update-stay-awake", &["start"]),
        Stage::DevelopmentCheckout => ("omarchy-update-dev", &[]),
        Stage::MigrationsPending => ("omarchy-migrate", &["--pending"]),
        Stage::RestartShell => ("omarchy-restart-shell", &[]),
        Stage::Migrations => ("omarchy-migrate", &[]),
        Stage::AnalyzeLog => ("omarchy-update-analyze-logs", &[]),
        Stage::ClearIndicator => ("omarchy-shell", &["-q", "omarchy.system-update", "clear"]),
        Stage::RestartServices => ("omarchy-update-restart", &["--services-only"]),
        Stage::PostUpdateHooks => ("omarchy-hook", &["post-update"]),
        Stage::Mise => ("omarchy-update-mise", &[]),
        Stage::VerifyBoot => ("omarchy-update-boot", &[]),
        Stage::ReleaseInhibitor => ("omarchy-update-stay-awake", &["stop"]),
        #[expect(
            clippy::match_same_arms,
            reason = "keep native preflight/confirm distinct from package stages"
        )]
        Stage::Preflight | Stage::Confirm => return None,
        Stage::NativePackage(_)
        | Stage::MigrationPreflight
        | Stage::NativeAur
        | Stage::ReleaseAuthorization
        | Stage::RebootPrompt => return None,
    })
}

fn check_free_space_bytes(available_bytes: u128, force: bool) -> Result<()> {
    if force || available_bytes >= MIN_UPDATE_FREE_BYTES {
        return Ok(());
    }
    let available_gib = available_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    anyhow::bail!(
        "At least 10 GiB of free space is required on / before updating ({available_gib:.2} GiB available). Free up space or set OMARCHY_UPDATE_FORCE=1 to bypass this check."
    );
}

const fn statvfs_unit_size(fragment_size: u64, block_size: u64) -> u64 {
    if fragment_size > 0 {
        fragment_size
    } else {
        block_size
    }
}

fn native_preflight_free_space() -> Result<()> {
    if std::env::var("OMARCHY_UPDATE_FORCE").as_deref() == Ok("1") {
        return Ok(());
    }
    let stat =
        nix::sys::statvfs::statvfs("/").context("Failed to check available disk space on /")?;
    let unit = statvfs_unit_size(stat.fragment_size(), stat.block_size());
    let available = u128::from(stat.blocks_available()) * u128::from(unit);
    check_free_space_bytes(available, false)
}

fn coordinator_attended_from(value: Option<&std::ffi::OsStr>, fallback: bool) -> bool {
    match value.and_then(|value| value.to_str()) {
        Some("1") => true,
        Some("0") => false,
        _ => fallback,
    }
}

fn confirm_outcome(accepted: bool) -> Outcome {
    if accepted {
        Outcome::Success
    } else {
        println!("Update cancelled.");
        Outcome::Declined
    }
}

fn native_confirm_update(attended: bool) -> Result<Outcome> {
    println!("Ready to update?");
    println!("  • You cannot stop the update once you start!");
    println!("  • Make sure you're connected to power or have a full battery");
    println!("  What's new: https://github.com/omacom/omarchy/releases/latest\n");
    if !attended {
        println!(
            "Update cancelled (non-interactive terminal; pass -y to proceed without confirmation)."
        );
        return Ok(Outcome::Declined);
    }
    let _quiesce = crate::cli::modern_ui::quiesce_terminal();
    let accepted = dialoguer::Confirm::with_theme(&crate::cli::ui::prompt_theme())
        .with_prompt("Start system update?")
        .default(true)
        .interact()?;
    Ok(confirm_outcome(accepted))
}

#[derive(Clone, Debug)]
struct OmarchyRuntime {
    root: PathBuf,
    migration_state: PathBuf,
}

fn parse_configured_omarchy_root(contents: &str) -> Result<PathBuf> {
    let literal = contents
        .trim_end_matches('\n')
        .strip_prefix("export OMARCHY_PATH=\"")
        .and_then(|value| value.strip_suffix('"'))
        .context("Invalid Omarchy dev-link configuration")?;
    let mut decoded = String::with_capacity(literal.len());
    let mut chars = literal.chars();
    while let Some(character) = chars.next() {
        match character {
            '\\' => {
                let escaped = chars
                    .next()
                    .filter(|character| matches!(character, '\\' | '"' | '$' | '`'))
                    .context("Invalid Omarchy dev-link escape")?;
                decoded.push(escaped);
            }
            '"' | '$' | '`' => anyhow::bail!("Omarchy dev-link path must be literal"),
            character if character.is_control() => {
                anyhow::bail!("Invalid character in Omarchy dev-link path")
            }
            character => decoded.push(character),
        }
    }
    let path = PathBuf::from(decoded);
    anyhow::ensure!(path.is_absolute(), "Omarchy dev-link path must be absolute");
    Ok(path)
}

impl OmarchyRuntime {
    fn discover() -> Result<Self> {
        if let Some(requested) = std::env::var_os("OMARCHY_PATH") {
            anyhow::ensure!(!requested.is_empty(), "OMARCHY_PATH must be non-empty");
        }
        let migration_state = Self::migration_state()?;
        let migrate = crate::core::privilege::root_controlled_program_path("omarchy-migrate")?;
        let root = Self::root_for_migrate(&migrate)?;
        Self::validate_root_directory(&root)?;
        let runtime = Self {
            root,
            migration_state,
        };
        runtime.validate_available_helpers()?;
        Ok(runtime)
    }

    fn root_for_migrate(program: &Path) -> Result<PathBuf> {
        if program == Path::new("/usr/bin/omarchy-migrate") {
            return Ok(PathBuf::from("/usr/share/omarchy"));
        }
        let bin = program
            .parent()
            .context("Omarchy migration helper lacks parent")?;
        anyhow::ensure!(
            program.is_absolute()
                && program
                    .file_name()
                    .is_some_and(|name| name == "omarchy-migrate")
                && bin.file_name().is_some_and(|name| name == "bin"),
            "Trusted Omarchy migration helper has an unsupported runtime layout"
        );
        Ok(bin
            .parent()
            .context("Omarchy runtime root is missing")?
            .to_owned())
    }

    fn validate_root_directory(root: &Path) -> Result<()> {
        anyhow::ensure!(
            std::fs::canonicalize(root).context("Cannot resolve selected Omarchy runtime")? == root,
            "Selected Omarchy runtime must be canonical"
        );
        for path in root.ancestors() {
            let metadata = std::fs::metadata(path)?;
            anyhow::ensure!(
                metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
                "Selected Omarchy runtime directory is not root-controlled"
            );
        }
        Ok(())
    }

    fn migration_state() -> Result<PathBuf> {
        let state = match std::env::var_os("OMARCHY_MIGRATION_STATE") {
            Some(path) => PathBuf::from(path),
            None => dirs::home_dir()
                .context("Omarchy update requires the session user's home")?
                .join(".local/state/omarchy/migrations"),
        };
        anyhow::ensure!(
            !state.as_os_str().is_empty(),
            "OMARCHY_MIGRATION_STATE must be non-empty"
        );
        std::path::absolute(state).context("Cannot resolve Omarchy migration state")
    }

    fn check_helper_layout(&self, name: &str, program: &Path) -> Result<()> {
        let packaged = self.root == Path::new("/usr/share/omarchy")
            && program == Path::new("/usr/bin").join(name);
        anyhow::ensure!(
            packaged || program == self.root.join("bin").join(name),
            "Trusted Omarchy helper {name} does not match the selected runtime"
        );
        Ok(())
    }

    fn validate_available_helpers(&self) -> Result<()> {
        for stage in [
            Stage::InhibitSleep,
            Stage::DevelopmentCheckout,
            Stage::MigrationsPending,
            Stage::Migrations,
            Stage::AnalyzeLog,
            Stage::ClearIndicator,
            Stage::RestartServices,
            Stage::PostUpdateHooks,
            Stage::VerifyBoot,
            Stage::ReleaseInhibitor,
        ] {
            let (name, _) = stage_command(stage).context("Missing Omarchy helper mapping")?;
            if let Ok(program) = crate::core::privilege::root_controlled_program_path(name) {
                self.check_helper_layout(name, &program)?;
            }
        }
        Ok(())
    }

    fn check_pending_migrations(&self) -> Result<()> {
        anyhow::ensure!(
            !self.root.as_os_str().is_empty(),
            "OMARCHY_PATH must be non-empty"
        );
        anyhow::ensure!(
            !self.migration_state.as_os_str().is_empty(),
            "OMARCHY_MIGRATION_STATE must be non-empty"
        );
        ensure_migrations_use_native_aur(&self.root.join("migrations"), &self.migration_state)
    }

    fn development_root(&self) -> Result<PathBuf> {
        use std::io::Read;

        let config = match File::options()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(OMARCHY_DEV_CONFIG)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(self.root.clone());
            }
            Err(error) => return Err(error).context("Cannot open Omarchy dev-link configuration"),
        };
        let metadata = config.metadata()?;
        anyhow::ensure!(
            metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
            "Omarchy dev-link configuration must be a root-controlled regular file"
        );
        let mut contents = String::new();
        config
            .take(MAX_DEV_CONFIG_BYTES + 1)
            .read_to_string(&mut contents)?;
        anyhow::ensure!(
            contents.len() as u64 <= MAX_DEV_CONFIG_BYTES,
            "Omarchy dev-link configuration exceeds its size limit"
        );
        let checkout = parse_configured_omarchy_root(&contents)?;
        if checkout == Path::new("/usr/share/omarchy") || checkout == self.root {
            return Ok(self.root.clone());
        }
        anyhow::ensure!(
            std::fs::canonicalize(&checkout).context("Cannot resolve Omarchy dev checkout")?
                == checkout
                && checkout.is_dir(),
            "Omarchy dev checkout must be a canonical directory"
        );
        Ok(checkout)
    }

    fn notice_normalization(&self) {
        if std::env::var_os("OMARCHY_PATH")
            .is_some_and(|requested| Path::new(&requested) != self.root)
        {
            crate::cli::modern_ui::print_info(&format!(
                "Using Omarchy runtime {} selected by trusted system helpers.",
                crate::cli::style::sanitize_terminal_text(&self.root.display().to_string())
            ));
        }
    }
}

struct Commands {
    yes: bool,
    attended: bool,
    runtime: OmarchyRuntime,
    authorization: Option<tokio::task::JoinHandle<()>>,
    inhibitor_attempted: bool,
    active: Option<tokio::process::Child>,
    foreground: Option<nix::unistd::Pid>,
    #[cfg(test)]
    native_fixture: Option<NativeMigrationFixture>,
    #[cfg(test)]
    migration_overrides: Option<MigrationTestOverrides>,
}

#[cfg(test)]
struct NativeMigrationFixture {
    operations: Vec<NativeOmarchyOperation>,
    failure: Option<NativeOmarchyOperation>,
    desktop_database_program: &'static str,
}

#[cfg(test)]
#[derive(Default)]
struct MigrationTestOverrides {
    helper_overrides: std::collections::BTreeMap<&'static str, PathBuf>,
    absent_optional_helpers: std::collections::BTreeSet<&'static str>,
    installed_packages: Option<std::collections::BTreeSet<&'static str>>,
    sudo_program: Option<PathBuf>,
}

fn foreground_group() -> Result<Option<nix::unistd::Pid>> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return Ok(None);
    }
    nix::unistd::tcgetpgrp(std::io::stdin())
        .map(Some)
        .context("Cannot read the update terminal foreground group")
}

fn set_foreground(group: nix::unistd::Pid) -> Result<()> {
    use nix::sys::signal::{SigSet, SigmaskHow, Signal, pthread_sigmask};
    let mut blocked = SigSet::empty();
    blocked.add(Signal::SIGTTOU);
    let mut previous = SigSet::empty();
    pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&blocked), Some(&mut previous))?;
    let result = nix::unistd::tcsetpgrp(std::io::stdin(), group);
    let restored = previous.thread_set_mask();
    result.context("Cannot assign the update terminal foreground group")?;
    restored.context("Cannot restore the update terminal signal mask")?;
    Ok(())
}

impl Commands {
    const fn new(yes: bool, runtime: OmarchyRuntime) -> Self {
        Self {
            yes,
            attended: false,
            runtime,
            authorization: None,
            inhibitor_attempted: false,
            active: None,
            foreground: None,
            #[cfg(test)]
            migration_overrides: None,
            #[cfg(test)]
            native_fixture: None,
        }
    }

    async fn run_program(&mut self, program: &Path, args: &[&str]) -> Result<ExitStatus> {
        self.run_program_at(program, args, self.runtime.root.clone())
            .await
    }

    const fn with_attended(mut self, attended: bool) -> Self {
        self.attended = attended;
        self
    }

    async fn run_development_checkout(
        &mut self,
        program: &Path,
        args: &[&str],
        checkout: PathBuf,
        deadline: Duration,
    ) -> Result<ExitStatus> {
        let Ok(result) =
            tokio::time::timeout(deadline, self.run_program_at(program, args, checkout)).await
        else {
            let cleanup = self.stop_active().await;
            return finish_cleanup(
                Err(anyhow::anyhow!(
                    "Omarchy dev checkout update timed out after {} seconds. Check GitHub connectivity and checkout credentials before retrying.",
                    deadline.as_secs()
                )),
                cleanup,
            );
        };
        result
    }

    fn build_program_command(
        &self,
        program: &Path,
        args: &[&str],
        omarchy_root: &Path,
    ) -> Result<Command> {
        let path = std::env::join_paths(
            std::iter::once(self.runtime.root.join("bin"))
                .chain(std::env::split_paths(crate::core::privilege::SYSTEM_PATH)),
        )
        .context("Cannot build the selected Omarchy runtime's command path")?;
        let mut command = Command::new(program);
        command
            .args(args)
            .kill_on_drop(true)
            .env("PATH", path)
            .env_remove("BASH_ENV")
            .env_remove("ENV")
            .env("OMARCHY_PATH", omarchy_root)
            .env("OMARCHY_MIGRATION_STATE", &self.runtime.migration_state)
            .env_remove(LOCK_FD)
            .env_remove(LOG_FD)
            .env_remove(ATTENDED_ENV);
        if self.yes {
            command.env("OMARCHY_UPDATE_UNATTENDED", "1");
        }
        Ok(command)
    }

    async fn run_program_at(
        &mut self,
        program: &Path,
        args: &[&str],
        omarchy_root: PathBuf,
    ) -> Result<ExitStatus> {
        anyhow::ensure!(self.active.is_none(), "An Omarchy stage is already running");
        let mut command = self.build_program_command(program, args, &omarchy_root)?;
        command.process_group(0);
        self.run_command(command, &program.display().to_string())
            .await
    }

    async fn run_command(&mut self, mut command: Command, label: &str) -> Result<ExitStatus> {
        anyhow::ensure!(self.active.is_none(), "An Omarchy stage is already running");
        command.kill_on_drop(true).process_group(0);
        command
            .env_remove(LOCK_FD)
            .env_remove(LOG_FD)
            .env_remove(ATTENDED_ENV);
        self.start(&mut command)
            .await
            .with_context(|| format!("Failed to start Omarchy stage {label}"))?;
        let result = self
            .active
            .as_mut()
            .context("Missing owned stage child")?
            .wait()
            .await;
        match result {
            Ok(status) => {
                self.active = None;
                self.restore_foreground()?;
                Ok(status)
            }
            Err(error) => {
                let cleanup = self.stop_active().await;
                finish_cleanup(
                    Err(error).with_context(|| format!("Failed to wait for {label}")),
                    cleanup,
                )
            }
        }
    }

    async fn start(&mut self, command: &mut Command) -> Result<()> {
        self.foreground = foreground_group()?;
        self.active = Some(command.spawn()?);
        if self.foreground.is_some() {
            let pid = self
                .active
                .as_ref()
                .and_then(tokio::process::Child::id)
                .context("Missing owned terminal child")?;
            let group = nix::unistd::Pid::from_raw(
                i32::try_from(pid).context("Invalid owned terminal group")?,
            );
            let assigned = set_foreground(group).and_then(|()| {
                nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGCONT)
                    .context("Cannot resume the owned foreground stage")
            });
            if let Err(error) = assigned {
                let cleanup = self.stop_active().await;
                return finish_cleanup(Err(error), cleanup);
            }
        }
        Ok(())
    }

    fn restore_foreground(&mut self) -> Result<()> {
        if let Some(group) = self.foreground.take() {
            match set_foreground(group) {
                Err(error)
                    if matches!(
                        error.downcast_ref::<nix::errno::Errno>(),
                        Some(nix::errno::Errno::ENOTTY | nix::errno::Errno::EIO)
                    ) =>
                {
                    tracing::debug!("Update terminal detached before foreground restoration");
                }
                result => result?,
            }
        }
        Ok(())
    }

    async fn stop_active(&mut self) -> Result<()> {
        let Some(mut child) = self.active.take() else {
            return self.restore_foreground();
        };
        let result: Result<()> = async {
            if let Some(pid) = child.id() {
                let pid = i32::try_from(pid).context("Invalid owned Omarchy process group")?;
                let result = nix::sys::signal::killpg(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGTERM,
                );
                if let Err(error) = result
                    && error != nix::errno::Errno::ESRCH
                {
                    tracing::warn!("Unable to stop owned Omarchy stage group: {error}");
                }
                if let Ok(result) = tokio::time::timeout(TERMINATION_GRACE, child.wait()).await {
                    result.context("Failed to reap interrupted Omarchy stage")?;
                }
                let result = nix::sys::signal::killpg(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGKILL,
                );
                if let Err(error) = result
                    && error != nix::errno::Errno::ESRCH
                {
                    tracing::warn!("Unable to kill owned Omarchy stage group: {error}");
                }
            }
            child
                .wait()
                .await
                .context("Failed to reap owned Omarchy stage")?;
            Ok(())
        }
        .await;
        let restored = self.restore_foreground();
        finish_cleanup(result, restored)
    }

    async fn run_native_package(&mut self, operation: NativeOmarchyOperation) -> Result<()> {
        #[cfg(test)]
        let fixture_result = self.native_fixture.as_mut().map(|fixture| {
            fixture.operations.push(operation);
            anyhow::ensure!(
                fixture.failure != Some(operation),
                "Fixture package operation failed"
            );
            Ok(())
        });
        #[cfg(not(test))]
        let fixture_result = None;
        match fixture_result {
            Some(result) => result,
            None => self.run_native_package_command(operation).await,
        }
    }

    async fn run_native_package_command(
        &mut self,
        operation: NativeOmarchyOperation,
    ) -> Result<()> {
        use crate::package_managers::arch::NativeOmarchyInteraction;
        let interaction = if self.yes {
            NativeOmarchyInteraction::Unattended
        } else {
            NativeOmarchyInteraction::Attended
        };
        let command = crate::core::privilege::native_omarchy_command(operation, interaction)?;
        crate::package_managers::arch::finish_native_write(async {
            let status = self.run_command(command, operation.argument()).await?;
            anyhow::ensure!(
                status.success(),
                "Native Omarchy {operation:?} failed: {status}"
            );
            Ok(())
        })
        .await
    }

    async fn release_authorization(&mut self) {
        if let Some(task) = self.authorization.take() {
            task.abort();
            if let Err(error) = task.await
                && !error.is_cancelled()
            {
                tracing::warn!("Omarchy authorization worker failed: {error}");
            }
        }
    }

    async fn cleanup(&mut self) -> Result<()> {
        let active = self.stop_active().await;
        self.release_authorization().await;
        let inhibition = if self.inhibitor_attempted {
            self.execute(Stage::ReleaseInhibitor).await.map(|_| ())
        } else {
            Ok(())
        };
        finish_cleanup(active, inhibition)
    }
}

impl StageExecutor for Commands {
    async fn execute(&mut self, stage: Stage) -> Result<Outcome> {
        match stage {
            Stage::Preflight => {
                native_preflight_free_space()?;
                return Ok(Outcome::Success);
            }
            Stage::Confirm => return native_confirm_update(self.attended),
            Stage::NativePackage(operation) => {
                self.run_native_package(operation).await?;
                return Ok(Outcome::Success);
            }
            Stage::RebootPrompt => {
                if let Some(reason) = native_reboot_reason()? {
                    if self.yes || !self.attended {
                        println!("{reason} Run omarchy-system reboot when ready.");
                    } else {
                        let _quiesce = crate::cli::modern_ui::quiesce_terminal();
                        if dialoguer::Confirm::with_theme(&crate::cli::ui::prompt_theme())
                            .with_prompt(format!("{reason} Reboot now?"))
                            .default(false)
                            .interact()?
                        {
                            let executable = crate::core::privilege::root_controlled_program_path(
                                "omarchy-system",
                            )?;
                            self.runtime
                                .check_helper_layout("omarchy-system", &executable)?;
                            let status = self.run_program(&executable, &["reboot"]).await?;
                            anyhow::ensure!(status.success(), "Omarchy reboot failed: {status}");
                        }
                    }
                }
                return Ok(Outcome::Success);
            }
            Stage::NativeAur => {
                super::arch::update_omarchy_aur(self.yes).await?;
                return Ok(Outcome::Success);
            }
            Stage::Migrations => {
                let plan = pending_migrations(
                    &self.runtime.root.join("migrations"),
                    &self.runtime.migration_state,
                )?;
                if plan.iter().any(|migration| migration.native.is_some()) {
                    let state = self.runtime.migration_state.clone();
                    run_migration_plan(&plan, &state, self).await?;
                    if let Ok(helper) = crate::core::privilege::root_controlled_program_path(
                        "omarchy-notification-dismiss",
                    ) {
                        self.runtime
                            .check_helper_layout("omarchy-notification-dismiss", &helper)?;
                        if let Err(error) = self.run_program(&helper, &["Omarchy Migrations"]).await
                        {
                            tracing::warn!(
                                "Cannot dismiss the Omarchy migration notification: {error:#}"
                            );
                        }
                    }
                    return Ok(Outcome::Success);
                }
            }
            Stage::MigrationPreflight => {
                OmarchyRuntime::validate_root_directory(&self.runtime.root)?;
                self.runtime.validate_available_helpers()?;
                self.runtime.check_pending_migrations()?;
                return Ok(Outcome::Success);
            }
            Stage::ReleaseAuthorization => {
                self.release_authorization().await;
                return Ok(Outcome::Success);
            }
            _ => {}
        }
        let (program, args) = stage_command(stage).context("Missing Omarchy stage command")?;
        let executable = match crate::core::privilege::root_controlled_program_path(program) {
            Ok(path) => path,
            Err(error) if stage == Stage::Snapshot => {
                tracing::warn!("Omarchy snapshot helper is unavailable: {error:#}");
                return Ok(Outcome::Unavailable);
            }
            Err(error) => return Err(error),
        };
        if program.starts_with("omarchy-") {
            OmarchyRuntime::validate_root_directory(&self.runtime.root)?;
            self.runtime.check_helper_layout(program, &executable)?;
        }
        if stage == Stage::InhibitSleep {
            self.inhibitor_attempted = true;
        }
        let status = if stage == Stage::DevelopmentCheckout {
            // The vendor helper only fast-forwards Git. Its command lookup and
            // every other stage keep using the packaged runtime.
            let checkout = self.runtime.development_root()?;
            self.run_development_checkout(&executable, args, checkout, DEVELOPMENT_UPDATE_DEADLINE)
                .await?
        } else {
            self.run_program(&executable, args).await?
        };
        if stage == Stage::ReleaseInhibitor && status.success() {
            self.inhibitor_attempted = false;
        }
        if status.success() {
            if stage == Stage::Authorize {
                self.authorization = Some(tokio::spawn(async {
                    loop {
                        tokio::time::sleep(AUTHORIZATION_INTERVAL).await;
                        let result = async {
                            let mut command = crate::core::privilege::sudo_command()?;
                            command.args(["-n", "true"]).kill_on_drop(true);
                            command.stdout(Stdio::null()).stderr(Stdio::null());
                            Ok::<_, anyhow::Error>(command.status().await?.success())
                        }
                        .await;
                        if !matches!(result, Ok(true)) {
                            tracing::warn!("Omarchy update authorization refresh stopped");
                            break;
                        }
                    }
                }));
            }
            return Ok(Outcome::Success);
        }
        stage_exit_outcome(stage, status, program)
    }
}

fn stage_exit_outcome(stage: Stage, status: ExitStatus, program: &str) -> Result<Outcome> {
    if stage == Stage::MigrationsPending && status.code() == Some(1) {
        return Ok(Outcome::Declined);
    }
    if stage == Stage::Snapshot && status.code() == Some(127) {
        return Ok(Outcome::Unavailable);
    }
    anyhow::bail!("Omarchy stage {program} did not complete: {status}")
}

fn native_reboot_reason() -> Result<Option<&'static str>> {
    let home = dirs::home_dir();
    let inspection = RebootInspection {
        root: Path::new("/"),
        processes: Path::new("/proc"),
        home: home.as_deref(),
        uid: rustix::process::getuid().as_raw(),
    };
    reboot_reason_at(&inspection, |modules| {
        crate::package_managers::alpm_direct::with_handle(|handle| {
            Ok(handle.localdb().pkgs().iter().any(|package| {
                package
                    .files()
                    .files()
                    .iter()
                    .any(|file| file.name() == modules.as_bytes())
            }))
        })
    })
}

#[derive(Debug)]
struct RebootInspection<'a> {
    root: &'a Path,
    processes: &'a Path,
    home: Option<&'a Path>,
    uid: u32,
}

fn reboot_reason_at(
    inspection: &RebootInspection<'_>,
    owns_modules: impl FnOnce(&str) -> Result<bool>,
) -> Result<Option<&'static str>> {
    let running = std::fs::read_to_string(inspection.processes.join("sys/kernel/osrelease"))
        .context("Cannot inspect the running kernel")?;
    let running = running.trim();
    anyhow::ensure!(
        !running.is_empty() && !running.contains('/'),
        "Invalid running kernel release"
    );
    let modules = format!("usr/lib/modules/{running}/modules.builtin");
    if !inspection.root.join(&modules).is_file() || !owns_modules(&modules)? {
        return Ok(Some(
            "The installed kernel differs from the running kernel.",
        ));
    }
    if inspection
        .home
        .is_some_and(|home| home.join(".local/state/omarchy/reboot-required").is_file())
    {
        return Ok(Some("Omarchy marked this update as requiring a reboot."));
    }
    for entry in std::fs::read_dir(inspection.processes)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_none_or(|name| name.parse::<u32>().is_err())
        {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = std::fs::metadata(&path) else {
            continue;
        };
        if metadata.uid() != inspection.uid {
            continue;
        }
        if std::fs::read_to_string(path.join("comm")).is_ok_and(|name| name.trim() == "Hyprland")
            && std::fs::read_link(path.join("exe")).is_ok_and(|executable| {
                executable
                    .as_os_str()
                    .as_encoded_bytes()
                    .ends_with(b" (deleted)")
            })
        {
            return Ok(Some(
                "The running Hyprland executable was replaced during the update.",
            ));
        }
    }
    Ok(None)
}

fn lock_path() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from)
        .join("omarchy-update.lock")
}

fn open_owned_file(path: &Path) -> Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    let file = match options.create_new(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            options.create_new(false).open(path)?
        }
        Err(error) => return Err(error).with_context(|| format!("Cannot open {}", path.display())),
    };
    validate_file(&file, path)?;
    Ok(file)
}

fn validate_file(file: &File, path: &Path) -> Result<()> {
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file()
            && metadata.nlink() == 1
            && metadata.uid() == nix::unistd::geteuid().as_raw()
            && metadata.mode() & 0o022 == 0,
        "Omarchy coordination file must be single-link, owned by the current user and not group/other writable: {}",
        path.display()
    );
    let named = std::fs::symlink_metadata(path)?;
    anyhow::ensure!(
        !named.file_type().is_symlink()
            && named.dev() == metadata.dev()
            && named.ino() == metadata.ino(),
        "Omarchy coordination pathname changed: {}",
        path.display()
    );
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum DescriptorOperation {
    ReadFlags,
    WriteFlags(i32),
}

fn descriptor_control(raw: i32, operation: DescriptorOperation) -> std::io::Result<i32> {
    let (operation, flags) = match operation {
        DescriptorOperation::ReadFlags => (nix::libc::F_GETFD, 0),
        DescriptorOperation::WriteFlags(flags) => (nix::libc::F_SETFD, flags),
    };
    // SAFETY: fcntl only inspects or changes descriptor flags. It does not
    // borrow, close or adopt the descriptor. This helper also runs after fork,
    // so it uses only async-signal-safe calls and raw OS error capture.
    #[expect(
        unsafe_code,
        reason = "raw descriptor flags are needed before ownership is established"
    )]
    let result = unsafe { nix::libc::fcntl(raw, operation, flags) };
    if result == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn set_descriptor_inheritance(raw: i32, enabled: bool) -> std::io::Result<()> {
    let flags = descriptor_control(raw, DescriptorOperation::ReadFlags)?;
    let updated = if enabled {
        flags & !nix::libc::FD_CLOEXEC
    } else {
        flags | nix::libc::FD_CLOEXEC
    };
    descriptor_control(raw, DescriptorOperation::WriteFlags(updated)).map(|_| ())
}

fn transport_inheritance_action(lock: i32, log: i32) -> impl FnMut() -> std::io::Result<()> {
    move || {
        set_descriptor_inheritance(lock, true)?;
        set_descriptor_inheritance(log, true)
    }
}

fn transport_descriptor(value: &str) -> Result<i32> {
    let raw: i32 = value
        .parse()
        .context("Invalid Omarchy transport descriptor")?;
    anyhow::ensure!(
        raw >= 3,
        "Omarchy transport cannot use standard descriptors"
    );
    Ok(raw)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct InheritedTransport {
    lock: i32,
    log: i32,
}

fn inherited_transport(
    lock: Option<std::ffi::OsString>,
    log: Option<std::ffi::OsString>,
) -> Result<Option<InheritedTransport>> {
    let (lock, log) = match (lock, log) {
        (None, None) => return Ok(None),
        (Some(lock), Some(log)) => (lock, log),
        _ => anyhow::bail!("Incomplete Omarchy update transport"),
    };
    let lock = transport_descriptor(
        lock.to_str()
            .context("Invalid Omarchy lock descriptor encoding")?,
    )?;
    let log = transport_descriptor(
        log.to_str()
            .context("Invalid Omarchy log descriptor encoding")?,
    )?;
    anyhow::ensure!(lock != log, "Omarchy transport descriptors overlap");
    Ok(Some(InheritedTransport { lock, log }))
}

/// Restrict update transport inheritance before CLI initialization can launch helpers.
#[doc(hidden)]
pub fn contain_inherited_transport(args: &[String]) -> Result<()> {
    use clap::Parser;
    let lock = std::env::var_os(LOCK_FD);
    let log = std::env::var_os(LOG_FD);
    let update = args.get(1).map(String::as_str) == Some("update")
        || ((lock.is_some() || log.is_some())
            && crate::cli::Cli::try_parse_from(args)
                .is_ok_and(|cli| matches!(cli.command, crate::cli::Commands::Update { .. })));
    if update && let Some(transport) = inherited_transport(lock, log)? {
        set_descriptor_inheritance(transport.lock, false)
            .context("Cannot contain inherited Omarchy lock")?;
        set_descriptor_inheritance(transport.log, false)
            .context("Cannot contain inherited Omarchy log")?;
    }
    Ok(())
}

fn duplicate_inherited(raw: i32, expected: &Path) -> Result<File> {
    let proc_path = PathBuf::from(format!("/proc/self/fd/{raw}"));
    let metadata =
        std::fs::metadata(&proc_path).context("Omarchy transport descriptor is closed")?;
    let named = std::fs::symlink_metadata(expected)?;
    anyhow::ensure!(
        metadata.is_file()
            && !named.file_type().is_symlink()
            && metadata.dev() == named.dev()
            && metadata.ino() == named.ino(),
        "Omarchy transport descriptor does not match its coordination file"
    );
    set_descriptor_inheritance(raw, false)
        .context("Cannot contain inherited Omarchy descriptor")?;
    // SAFETY: the inherited descriptor was just verified open against the
    // fixed coordination inode. No Rust owner in this process closes it.
    #[expect(
        unsafe_code,
        reason = "inherited descriptors have no Rust owner to borrow from"
    )]
    let borrowed = unsafe { BorrowedFd::borrow_raw(raw) };
    let duplicate = borrowed.try_clone_to_owned()?;
    let file = File::from(duplicate);
    validate_file(&file, expected)?;
    Ok(file)
}

fn probe_existing_lock(probe: &File) -> Result<bool> {
    match probe.try_lock() {
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Ok(()) => {
            // A concurrent fork may retain this open description after close.
            probe
                .unlock()
                .context("Cannot release the Omarchy lock probe")?;
            Ok(false)
        }
        Err(std::fs::TryLockError::Error(error)) => {
            Err(error).context("Cannot verify the inherited Omarchy lock")
        }
    }
}

fn inherited_lock(raw: i32, path: &Path) -> Result<File> {
    let inherited = duplicate_inherited(raw, path)?;
    let independent = open_owned_file(path)?;
    anyhow::ensure!(
        probe_existing_lock(&independent)?,
        "Omarchy transport has no existing lock lease"
    );
    inherited
        .try_lock()
        .context("Omarchy transport does not own its lock")?;
    Ok(inherited)
}

fn ensure_mutation_context() -> Result<()> {
    anyhow::ensure!(
        !cfg!(test)
            && !crate::core::paths::test_mode()
            && std::env::var_os("CARGO_PRIMARY_PACKAGE").is_none(),
        "Omarchy update mutation is unavailable in test/development mode"
    );
    anyhow::ensure!(
        !crate::core::is_root(),
        "Run omg update as your session user on Omarchy; it authorizes individual system stages itself"
    );
    Ok(())
}

pub(super) async fn maybe_coordinate(intent: UpdateIntent) -> Result<bool> {
    let UpdatePlan::Omarchy { yes } = plan(update_flavor()?, intent)? else {
        return Ok(false);
    };
    ensure_mutation_context()?;
    let transport = inherited_transport(std::env::var_os(LOCK_FD), std::env::var_os(LOG_FD))?;
    let runtime = OmarchyRuntime::discover()?;
    runtime.check_pending_migrations()?;
    match transport {
        None => {
            runtime.notice_normalization();
            let lock = open_owned_file(&lock_path())?;
            lock.try_lock()
                .context("An Omarchy update is already running")?;
            let log = open_owned_file(Path::new(LOG_PATH))?;
            use std::os::unix::fs::PermissionsExt;
            log.set_permissions(std::fs::Permissions::from_mode(0o600))
                .context("Cannot make the current Omarchy transcript private")?;
            log.set_len(0)
                .context("Cannot start a fresh Omarchy update log")?;
            let executable = std::env::current_exe()?;
            let settings = crate::config::Settings::load()?;
            let mut arguments = vec!["update"];
            if yes {
                arguments.push("--yes");
            }
            if settings.aur.review_pkgbuild {
                arguments.push("--review");
            }
            execute_logged(&executable, &arguments, &lock, &log, &runtime).await?;
        }
        Some(transport) => {
            anyhow::ensure!(
                std::env::var_os("OMARCHY_PATH")
                    .is_some_and(|path| Path::new(&path) == runtime.root)
                    && std::env::var_os("OMARCHY_MIGRATION_STATE")
                        .is_some_and(|path| Path::new(&path) == runtime.migration_state),
                "Omarchy runtime changed during coordinator handoff"
            );
            let lock = inherited_lock(transport.lock, &lock_path())?;
            let log = duplicate_inherited(transport.log, Path::new(LOG_PATH))?;
            use std::io::IsTerminal;
            anyhow::ensure!(
                std::io::stdin().is_terminal()
                    && std::io::stdout().is_terminal()
                    && log.metadata()?.len() > 0,
                "Omarchy update transport has no active PTY transcript"
            );
            let attended = coordinator_attended_from(
                std::env::var_os(ATTENDED_ENV).as_deref(),
                console::user_attended(),
            );
            let mut executor = Commands::new(yes, runtime).with_attended(attended);
            let result = tokio::select! {
                result = workflow(&mut executor, yes) => result,
                signal = interrupt() => {
                    signal?;
                    Err(anyhow::anyhow!("Omarchy update interrupted"))
                }
            };
            let cleanup = executor.cleanup().await;
            finish_cleanup(result, cleanup)?;
            drop((lock, log));
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests;
