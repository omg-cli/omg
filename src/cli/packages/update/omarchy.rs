//! Omarchy's update lifecycle, with AUR builds owned by OMG.

use std::fs::File;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use anyhow::{Context, Result};
#[cfg(test)]
use nix::fcntl::FdFlag;
use nix::fcntl::{FcntlArg, fcntl};
use tokio::process::Command;

use crate::package_managers::arch::NativeOmarchyOperation;

const LOG_PATH: &str = "/tmp/omarchy-update.log";
const LOCK_FD: &str = "OMG_OMARCHY_LOCK_FD";
const LOG_FD: &str = "OMG_OMARCHY_LOG_FD";
const ATTENDED_ENV: &str = "OMG_OMARCHY_ATTENDED";
const AUTHORIZATION_INTERVAL: Duration = Duration::from_mins(1);
const TERMINATION_GRACE: Duration = Duration::from_secs(10);
const DEVELOPMENT_UPDATE_DEADLINE: Duration = Duration::from_mins(2);
const MAX_MIGRATIONS: usize = 4096;
const MAX_MIGRATION_BYTES: u64 = 1024 * 1024;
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

/// Parse the outer terminal's attendance flag propagated across the PTY
/// boundary. Missing or unrecognized values fail closed (`false`) so the
/// inner PTY slave can never be mistaken for an attended outer terminal.
fn coordinator_attended_from(value: Option<&std::ffi::OsStr>) -> bool {
    match value.and_then(std::ffi::OsStr::to_str) {
        Some("1") => true,
        Some("0") => false,
        other => {
            tracing::warn!(
                ?other,
                "Missing or invalid {ATTENDED_ENV}; failing closed to unattended mode"
            );
            false
        }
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
    authorization_attempted: bool,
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
            authorization_attempted: false,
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

    /// Scrub dangerous loader, shell-startup, OpenSSL, glibc, and toolchain
    /// injection variables from unprivileged desktop Omarchy helpers while
    /// preserving the caller's session context (`HOME`, `XDG_*`, D-Bus,
    /// Wayland, `OMARCHY_*`). Privileged root commands still go through
    /// `elevation::scrub_std_env`'s strict `env_clear()` allowlist.
    fn scrub_unprivileged_helper_env(command: &mut std::process::Command) {
        const DANGEROUS_EXACT: &[&str] = &[
            "BASH_ENV",
            "ENV",
            "CDPATH",
            "GLOBIGNORE",
            "IFS",
            "PROMPT_COMMAND",
            "SHELLOPTS",
            "PS4",
            "OPENSSL_CONF",
            "OPENSSL_ENGINES",
            "OPENSSL_MODULES",
            "GLIBC_TUNABLES",
            "GCONV_PATH",
            "HOSTALIASES",
            "LOCALDOMAIN",
            "RES_OPTIONS",
            "GNUPGHOME",
            "GIT_SSH_COMMAND",
            "GIT_EXEC_PATH",
            "GIT_TEMPLATE_DIR",
            "RPM_POPTEXEC_PATH",
            "PYTHONPATH",
            "PYTHONSTARTUP",
            "PERL5LIB",
            "PERL5OPT",
            "RUBYLIB",
            "RUBYOPT",
            "NODE_OPTIONS",
            "NODE_PATH",
            "ZDOTDIR",
            "FPATH",
            "SUDO_HOME",
            "SUDO_ASKPASS",
        ];
        for key in DANGEROUS_EXACT {
            command.env_remove(key);
        }
        for (key, _) in std::env::vars_os() {
            let name = key.to_string_lossy();
            if name.starts_with("LD_")
                || name.starts_with("DYLD_")
                || name.starts_with("BASH_FUNC_")
                || name.starts_with("GIT_CONFIG_")
            {
                command.env_remove(&key);
            }
        }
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
        Self::scrub_unprivileged_helper_env(command.as_std_mut());
        command
            .args(args)
            .kill_on_drop(true)
            .env("PATH", path)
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

    async fn capture_program_stdout(
        &self,
        program: &Path,
        args: &[&str],
    ) -> Result<std::process::Output> {
        let mut command = self.build_program_command(program, args, &self.runtime.root)?;
        command
            .output()
            .await
            .with_context(|| format!("Failed to run {}", program.display()))
    }

    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "uses self.migration_overrides in unit tests"
        )
    )]
    fn sudo_command(&self) -> Result<Command> {
        #[cfg(test)]
        if let Some(program) = self
            .migration_overrides
            .as_ref()
            .and_then(|overrides| overrides.sudo_program.as_ref())
        {
            return Ok(Command::new(program));
        }
        crate::core::privilege::sudo_command()
    }

    fn resolve_migration_helper(&self, name: &str) -> Result<PathBuf> {
        #[cfg(test)]
        if let Some(path) = self
            .migration_overrides
            .as_ref()
            .and_then(|overrides| overrides.helper_overrides.get(name))
        {
            return Ok(path.clone());
        }
        let helper = crate::core::privilege::root_controlled_program_path(name)?;
        self.runtime.check_helper_layout(name, &helper)?;
        Ok(helper)
    }

    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "uses self.migration_overrides in unit tests"
        )
    )]
    fn resolve_optional_helper(&self, name: &str) -> Option<PathBuf> {
        #[cfg(test)]
        if let Some(overrides) = self.migration_overrides.as_ref() {
            if overrides.absent_optional_helpers.contains(name) {
                return None;
            }
            if let Some(path) = overrides.helper_overrides.get(name) {
                return Some(path.clone());
            }
        }
        crate::core::privilege::root_controlled_program_path(name).ok()
    }

    async fn is_package_installed(&self, name: &str) -> Result<bool> {
        #[cfg(test)]
        if let Some(packages) = self
            .migration_overrides
            .as_ref()
            .and_then(|overrides| overrides.installed_packages.as_ref())
        {
            return Ok(packages.contains(name));
        }
        let name = name.to_owned();
        tokio::task::spawn_blocking(move || crate::package_managers::is_installed_fast(&name))
            .await
            .context("Package installation check task failed")?
    }

    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "uses self.migration_overrides in unit tests"
        )
    )]
    fn resolve_sudo_program(&self, program: &str) -> Result<PathBuf> {
        #[cfg(test)]
        if let Some(overrides) = self.migration_overrides.as_ref() {
            if let Some(path) = overrides.helper_overrides.get(program) {
                return Ok(path.clone());
            }
            if overrides.sudo_program.is_some() {
                return Ok(PathBuf::from(program));
            }
        }
        crate::core::privilege::root_controlled_program_path(program)
    }

    fn resolve_facetimehd_dropin_source(runtime_root: &Path) -> Result<PathBuf> {
        let root_canonical = runtime_root
            .canonicalize()
            .context("Failed to canonicalize Omarchy runtime root")?;
        let source_path =
            runtime_root.join("default/systemd/system/omarchy-facetimehd-hibernate.conf");
        let source_meta = std::fs::symlink_metadata(&source_path)
            .context("Failed to inspect FaceTime HD systemd drop-in")?;
        anyhow::ensure!(
            !source_meta.file_type().is_symlink() && source_meta.file_type().is_file(),
            "Refusing symlink or non-regular FaceTime HD drop-in: {}",
            source_path.display()
        );
        let source_canonical = source_path
            .canonicalize()
            .context("Failed to canonicalize FaceTime HD systemd drop-in")?;
        anyhow::ensure!(
            source_canonical.starts_with(&root_canonical),
            "FaceTime HD drop-in escapes Omarchy runtime root: {}",
            source_canonical.display()
        );
        Ok(source_canonical)
    }

    async fn run_sudo(&mut self, args: &[&str], error_context: &str) -> Result<()> {
        let (&program, rest) = args
            .split_first()
            .context("Refusing empty sudo command in Omarchy migration")?;
        let resolved = self.resolve_sudo_program(program)?;
        let mut command = self.sudo_command()?;
        command.args(["-n", "--"]).arg(&resolved).args(rest);
        let label = format!("sudo {}", args.join(" "));
        let status = self.run_command(command, &label).await?;
        anyhow::ensure!(status.success(), "{error_context}: {status}");
        Ok(())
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

    async fn invalidate_sudo_credentials(command: Result<Command>) {
        // Invalidate the cached sudo timestamp (sudo(8) `-k`) so the
        // elevated session does not outlive the Omarchy update.
        match command {
            Ok(mut command) => {
                command
                    .arg("-k")
                    .kill_on_drop(true)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                match command.status().await {
                    Ok(status) if status.success() => {}
                    Ok(status) => {
                        tracing::warn!(
                            "Omarchy sudo credential invalidation (sudo -k) exited with {status}"
                        );
                    }
                    Err(error) => {
                        tracing::warn!(
                            "Failed to invalidate Omarchy sudo credentials (sudo -k): {error}"
                        );
                    }
                }
            }
            Err(error) => {
                tracing::warn!("Could not resolve sudo to invalidate Omarchy credentials: {error}");
            }
        }
    }

    async fn release_authorization(&mut self) {
        let should_invalidate = self.authorization.is_some() || self.authorization_attempted;
        self.authorization_attempted = false;
        if let Some(task) = self.authorization.take() {
            task.abort();
            if let Err(error) = task.await
                && !error.is_cancelled()
            {
                tracing::warn!("Omarchy authorization worker failed: {error}");
            }
        }
        if should_invalidate {
            Self::invalidate_sudo_credentials(self.sudo_command()).await;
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
            Stage::Confirm => {
                let attended = self.attended;
                return tokio::task::spawn_blocking(move || native_confirm_update(attended))
                    .await
                    .context("Omarchy update confirmation task failed")?;
            }
            Stage::Authorize => {
                self.authorization_attempted = true;
                let mut command = self.sudo_command()?;
                command.arg("true");
                let status = self.run_command(command, "sudo true").await?;
                if status.success() {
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
                    return Ok(Outcome::Success);
                }
                return stage_exit_outcome(stage, status, "sudo");
            }
            Stage::NativePackage(operation) => {
                self.run_native_package(operation).await?;
                return Ok(Outcome::Success);
            }
            Stage::RebootPrompt => {
                if let Some(reason) = tokio::task::spawn_blocking(native_reboot_reason)
                    .await
                    .context("Omarchy reboot inspection task failed")??
                {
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
                super::arch::update_omarchy_aur(self.yes, self.attended).await?;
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NativeMigration {
    TrayMenuDependency,
    OmnibookAudio,
    MediaViewer,
    SkipQualcommHardware,
    FacetimeHdCamera,
    PiCodingAgent,
    Kmscon,
    PodmanAndCrun,
}

#[derive(Debug)]
struct PendingMigration {
    path: PathBuf,
    digest: [u8; 32],
    native: Option<NativeMigration>,
}

fn read_migration(path: &Path) -> Result<String> {
    use std::io::Read;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("Cannot inspect Omarchy migration {}", path.display()))?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file() && metadata.len() <= MAX_MIGRATION_BYTES,
        "Invalid or oversized Omarchy migration {}",
        path.display()
    );
    let mut contents = String::new();
    file.take(MAX_MIGRATION_BYTES + 1)
        .read_to_string(&mut contents)?;
    anyhow::ensure!(
        contents.len() as u64 <= MAX_MIGRATION_BYTES,
        "Omarchy migration grew beyond its limit"
    );
    Ok(contents)
}

fn migration_digest(contents: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(contents.as_bytes()).into()
}

fn qualcomm_migration_for_machine(
    machine: &std::ffi::OsStr,
    path: &Path,
) -> Result<NativeMigration> {
    anyhow::ensure!(
        machine == "x86_64",
        "Omarchy hardware migration {} requires a native ARM equivalent",
        path.display()
    );
    Ok(NativeMigration::SkipQualcommHardware)
}

fn migration_completed(marker: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(marker) {
        Ok(metadata) => {
            anyhow::ensure!(
                metadata.is_file(),
                "Expected a regular Omarchy migration marker at {}",
                marker.display()
            );
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| {
            format!(
                "Cannot inspect Omarchy migration marker {}",
                marker.display()
            )
        }),
    }
}

fn pending_migrations(migrations: &Path, state: &Path) -> Result<Vec<PendingMigration>> {
    let entries = match std::fs::read_dir(migrations) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("Cannot inspect pending Omarchy migrations"),
    };
    let mut pending = Vec::new();
    for (index, entry) in entries.enumerate() {
        anyhow::ensure!(
            index < MAX_MIGRATIONS,
            "Omarchy migration inventory exceeds its limit"
        );
        let path = entry?.path();
        if path.extension().is_none_or(|extension| extension != "sh") {
            continue;
        }
        let name = path.file_name().context("Invalid Omarchy migration name")?;
        if migration_completed(&state.join(name))? {
            continue;
        }
        let contents = read_migration(&path)?;
        let digest = migration_digest(&contents);
        // Each equivalent replaces the entire published script, including its guards.
        let native = match (name.to_str(), hex::encode(digest).as_str()) {
            (
                Some("1794518371.sh"),
                "d3652d3d03b33d3d250f0681065dbaee2c17b3baee330be681248cc2139f74ea",
            ) => Some(NativeMigration::TrayMenuDependency),
            (
                Some("1794675791.sh"),
                "51547c19027f82b16bfddc3121fb1c14ff01425322afc0bce0ea207f069d4eac",
            ) => Some(NativeMigration::OmnibookAudio),
            (
                Some("1794774234.sh"),
                "2e4a9686547c5615eceb9c23cb3b079df491d000078da10b7d995ea1caf9a954",
            ) => Some(NativeMigration::MediaViewer),
            (
                Some("1795284903.sh"),
                "28a0c1d32f634efe9c005c42fe4353b8ead88914867abccc7dbb310d4a7c937b",
            ) => Some(NativeMigration::FacetimeHdCamera),
            (
                Some("1795318856.sh"),
                "559ed11ca9d1dcb21b3a2f4cfcc2907cd8ee68e056b60e549f6fed532f152b70",
            ) => Some(NativeMigration::PiCodingAgent),
            (
                Some("1795354955.sh"),
                "c5328f65a8d4afa9157339f4821f0121e911e741f7d9cee581586a6d241e6bfd",
            ) => Some(NativeMigration::Kmscon),
            (
                Some("1795354646.sh"),
                "a40d46ed75d0701a64c72fba2a6dd0a46d8608ef0966b59723cc553e1dc921fe",
            ) => Some(NativeMigration::PodmanAndCrun),
            (
                Some("1794864665.sh"),
                "21a57acd1251ef82766a31004f6b260493917ae0d1890e430f698b01f3ad6373",
            )
            | (
                Some("1794909082.sh"),
                "61102765f4dc278d004a38ecdb91f25f6dca1751ba2e7e34ccbaac5e23a2f084",
            )
            | (
                Some("1795274792.sh"),
                "30bd8bec776d5797f1b08b76ffa3ef17b0d497152828b09a846cd1894594b711",
            )
            | (
                Some("1795337583.sh"),
                "bc0609dfe8064c3ea023ccf834b414e45e9195449f00ee68c53bf043f4d46255",
            ) => {
                let platform = nix::sys::utsname::uname()
                    .context("Cannot read the Omarchy machine architecture")?;
                Some(qualcomm_migration_for_machine(platform.machine(), &path)?)
            }
            (Some("1794864665.sh" | "1794909082.sh" | "1795274792.sh" | "1795337583.sh"), _) => {
                anyhow::bail!(
                    "Omarchy hardware migration {} differs from the reviewed script",
                    path.display()
                )
            }
            _ => None,
        };
        let known_external_aur = [
            "omarchy-pkg-aur-",
            "yay ",
            "yay\n",
            "aura ",
            "paru ",
            "pacman",
            "paccache",
            "omarchy-pkg-add",
            "omarchy-pkg-drop",
            "omarchy-pkg-present",
            "omarchy-pkg-missing",
        ];
        let references_external_helper = known_external_aur
            .iter()
            .any(|command| contents.contains(command))
            || contents
                .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
                .any(|word| matches!(word, "yay" | "aura" | "paru"));
        anyhow::ensure!(
            native.is_some() || !references_external_helper,
            "Native AUR integration refuses pending Omarchy migration {} because it references an external package helper. A native migration equivalent is required before continuing.",
            path.display()
        );
        pending.push(PendingMigration {
            path,
            digest,
            native,
        });
    }
    pending.sort_by(|left, right| left.path.file_name().cmp(&right.path.file_name()));
    Ok(pending)
}

fn ensure_migrations_use_native_aur(migrations: &Path, state: &Path) -> Result<()> {
    pending_migrations(migrations, state).map(|_| ())
}

trait MigrationExecutor {
    async fn execute_migration(&mut self, migration: &PendingMigration) -> Result<()>;
}

async fn run_migration_plan(
    plan: &[PendingMigration],
    state: &Path,
    executor: &mut impl MigrationExecutor,
) -> Result<()> {
    for migration in plan {
        let marker = state.join(
            migration
                .path
                .file_name()
                .context("Migration name is missing")?,
        );
        if migration_completed(&marker)? {
            continue;
        }
        anyhow::ensure!(
            migration_digest(&read_migration(&migration.path)?) == migration.digest,
            "Omarchy migration changed after preflight: {}",
            migration.path.display()
        );
        std::fs::create_dir_all(state)?;
        executor.execute_migration(migration).await?;
        anyhow::ensure!(
            migration_digest(&read_migration(&migration.path)?) == migration.digest,
            "Omarchy migration changed during execution: {}",
            migration.path.display()
        );
        open_owned_file(&marker)?.sync_all()?;
        File::open(state)?.sync_all()?;
    }
    Ok(())
}

impl MigrationExecutor for Commands {
    async fn execute_migration(&mut self, migration: &PendingMigration) -> Result<()> {
        OmarchyRuntime::validate_root_directory(
            migration
                .path
                .parent()
                .context("Migration directory is missing")?,
        )?;
        let metadata = std::fs::symlink_metadata(&migration.path)?;
        anyhow::ensure!(
            metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
            "Omarchy migration must be a root-controlled regular file"
        );
        println!(
            "Running Omarchy migration {}",
            migration
                .path
                .file_stem()
                .context("Migration name")?
                .display()
        );
        let Some(native) = migration.native else {
            let shell = crate::core::privilege::root_controlled_program_path("bash")?;
            let status = self
                .run_program(
                    &shell,
                    &[
                        "-euo",
                        "pipefail",
                        migration
                            .path
                            .to_str()
                            .context("Migration path is not UTF-8")?,
                    ],
                )
                .await?;
            anyhow::ensure!(
                status.success(),
                "Omarchy migration {} failed: {status}",
                migration.path.display()
            );
            return Ok(());
        };
        self.run_native_migration(native, dirs::home_dir()).await
    }
}

impl Commands {
    async fn run_native_migration(
        &mut self,
        native: NativeMigration,
        home: Option<PathBuf>,
    ) -> Result<()> {
        let operation = match native {
            NativeMigration::TrayMenuDependency => {
                NativeOmarchyOperation::InstallTrayMenuDependency
            }
            NativeMigration::OmnibookAudio => {
                for (name, args) in [
                    ("omarchy-hw-aarch64-qualcomm", &[][..]),
                    ("omarchy-hw-match", &["OmniBook 3 Laptop"][..]),
                ] {
                    let helper = crate::core::privilege::root_controlled_program_path(name)?;
                    self.runtime.check_helper_layout(name, &helper)?;
                    let status = self.run_program(&helper, args).await?;
                    if status.code() == Some(1)
                        || name == "omarchy-hw-match" && status.code() == Some(2)
                    {
                        return Ok(());
                    }
                    anyhow::ensure!(
                        status.success(),
                        "Omarchy hardware detection {name} failed: {status}"
                    );
                }
                if self.is_package_installed("hp-omnibook-3-audio").await? {
                    return Ok(());
                }
                NativeOmarchyOperation::InstallOmnibookAudio
            }
            NativeMigration::MediaViewer => return self.replace_media_viewer(home).await,
            NativeMigration::FacetimeHdCamera => return self.install_facetimehd_camera().await,
            NativeMigration::PiCodingAgent => return self.install_pi_coding_agent().await,
            NativeMigration::Kmscon => NativeOmarchyOperation::InstallKmscon,
            NativeMigration::PodmanAndCrun => NativeOmarchyOperation::InstallPodmanAndCrun,
            NativeMigration::SkipQualcommHardware => {
                println!("  Qualcomm hardware migration does not apply on x86_64");
                return Ok(());
            }
        };
        self.run_native_package(operation).await?;
        if native == NativeMigration::OmnibookAudio {
            self.mark_reboot_required(
                "Cannot mark the Omarchy audio migration as requiring a reboot",
            )
            .await?;
        }
        Ok(())
    }

    async fn replace_media_viewer(&mut self, home: Option<PathBuf>) -> Result<()> {
        const SHIPPED_LAUNCHERS: &[&str] = &[
            "120d30326a77e1f23d050e52293d0acf1aeb9499bf9cd47b93996d6e2be99480",
            "a7a75999f161c6a409ff4c5da26ad9c79fc1ffdd4e633aac87f972ad72fc85d4",
            "d105a16b60ecc1c67f6cc37e5bb7831ca8a08d0e602cb64dd4a1386703362385",
            "9844e9d22d1b4b9801965afea1eb250103cfc6f12e6e62e542ac47abd4b8094d",
        ];
        self.run_native_package(NativeOmarchyOperation::InstallMediaViewer)
            .await?;
        let applications = home
            .context("Cannot locate the Omarchy user's home")?
            .join(".local/share/applications");
        if remove_shipped_media_launchers(&applications, SHIPPED_LAUNCHERS)? {
            let program = "update-desktop-database";
            #[cfg(test)]
            let program = self
                .native_fixture
                .as_ref()
                .map_or(program, |fixture| fixture.desktop_database_program);
            let updater = crate::core::privilege::root_controlled_program_path(program)?;
            let path = applications
                .to_str()
                .context("Desktop application directory is not UTF-8")?;
            let status = self.run_program(&updater, &[path]).await?;
            anyhow::ensure!(
                status.success(),
                "Cannot refresh the desktop application database: {status}"
            );
        }
        self.run_native_package(NativeOmarchyOperation::RemoveLegacyMediaViewers)
            .await
    }

    async fn mark_reboot_required(&mut self, error_context: &str) -> Result<()> {
        let helper = self.resolve_migration_helper("omarchy-state")?;
        let status = self
            .run_program(&helper, &["set", "reboot-required"])
            .await?;
        anyhow::ensure!(status.success(), "{error_context}");
        Ok(())
    }

    async fn install_facetimehd_camera(&mut self) -> Result<()> {
        let detector = self.resolve_migration_helper("omarchy-hw-facetimehd")?;
        let status = self.run_program(&detector, &[]).await?;
        if status.code() == Some(1) {
            return Ok(());
        }
        anyhow::ensure!(
            status.success(),
            "Omarchy hardware detection omarchy-hw-facetimehd failed: {status}"
        );
        let missing_driver = !self.is_package_installed("facetimehd-dkms").await?
            && !self.is_package_installed("bcwc-pcie").await?
            && !self.is_package_installed("bcwc-pcie-dkms").await?;
        let missing_firmware = !self.is_package_installed("facetimehd-firmware").await?
            && !self.is_package_installed("bcwc-pcie-firmware").await?
            && !self
                .is_package_installed("facetimehd-firmware-fetcher")
                .await?;
        if missing_driver || missing_firmware {
            self.run_native_package(NativeOmarchyOperation::InstallFacetimeHd)
                .await?;
            self.mark_reboot_required(
                "Cannot mark the FaceTime HD migration as requiring a reboot",
            )
            .await?;
        }
        if self
            .is_package_installed("facetimehd-firmware-fetcher")
            .await?
        {
            self.run_sudo(
                &["systemctl", "enable", "facetimehd-firmware-fetcher.service"],
                "Failed to enable facetimehd-firmware-fetcher.service",
            )
            .await?;
            self.run_sudo(
                &[
                    "systemctl",
                    "start",
                    "--no-block",
                    "facetimehd-firmware-fetcher.service",
                ],
                "Failed to start facetimehd-firmware-fetcher.service",
            )
            .await?;
        }
        let source_canonical = Self::resolve_facetimehd_dropin_source(&self.runtime.root)?;
        let source = source_canonical
            .to_str()
            .context("FaceTime HD systemd drop-in path is not UTF-8")?;
        for unit in [
            "systemd-hibernate",
            "systemd-hybrid-sleep",
            "systemd-suspend-then-hibernate",
        ] {
            let destination =
                format!("/etc/systemd/system/{unit}.service.d/omarchy-facetimehd.conf");
            self.run_sudo(
                &["install", "-Dm644", "--", source, &destination],
                "Failed to install FaceTime HD hibernation drop-in",
            )
            .await?;
        }
        self.run_sudo(
            &["systemctl", "daemon-reload"],
            "Failed to reload systemd units",
        )
        .await
    }

    async fn install_pi_coding_agent(&mut self) -> Result<()> {
        let helper = self.resolve_migration_helper("omarchy-mise-default-tools")?;
        let output = self.capture_program_stdout(&helper, &["list"]).await?;
        anyhow::ensure!(
            output.status.success(),
            "Failed to check Omarchy default mise tools: {}",
            output.status
        );
        let stdout = std::str::from_utf8(&output.stdout)
            .context("omarchy-mise-default-tools output is not valid UTF-8")?;
        anyhow::ensure!(
            !stdout.lines().any(|line| line == "pi"),
            "Waiting for the omarchy-settings package that drops Pi from the default mise tools"
        );
        self.run_native_package(NativeOmarchyOperation::InstallPiCodingAgent)
            .await?;
        if let Some(mise) = self.resolve_optional_helper("mise") {
            let mise_output = self
                .capture_program_stdout(&mise, &["ls", "pi", "--json"])
                .await?;
            if mise_output.status.success() {
                let items: serde_json::Value = serde_json::from_slice(&mise_output.stdout)
                    .context("Invalid JSON from `mise ls pi --json`")?;
                let entries = items
                    .as_array()
                    .context("Expected JSON array from `mise ls pi --json`")?;
                let user_declared = entries.iter().any(|entry| {
                    entry.get("source").is_some_and(|source| {
                        !source.is_null() && *source != serde_json::Value::Bool(false)
                    })
                });
                if !user_declared {
                    if !entries.is_empty() {
                        let status = self
                            .run_program(&mise, &["uninstall", "--all", "pi"])
                            .await?;
                        anyhow::ensure!(status.success(), "Failed to uninstall mise pi: {status}");
                    }
                    let status = self.run_program(&mise, &["reshim"]).await?;
                    anyhow::ensure!(status.success(), "Failed to run mise reshim: {status}");
                }
            }
        }
        Ok(())
    }
}

fn remove_shipped_media_launchers(applications: &Path, shipped_digests: &[&str]) -> Result<bool> {
    use std::io::Read;

    const MAX_LAUNCHER_BYTES: u64 = 64 * 1024;
    let directory = match std::fs::symlink_metadata(applications) {
        Ok(directory) => directory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).context("Cannot inspect the desktop application directory");
        }
    };
    if !directory.is_dir() {
        return Ok(false);
    }
    for name in ["imv.desktop", "mpv.desktop"] {
        let path = applications.join(name);
        let file = match File::options()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => file,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(nix::libc::ELOOP) =>
            {
                continue;
            }
            Err(error) => return Err(error).with_context(|| format!("Cannot inspect {name}")),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > MAX_LAUNCHER_BYTES {
            continue;
        }
        let mut contents = Vec::new();
        file.take(MAX_LAUNCHER_BYTES + 1)
            .read_to_end(&mut contents)?;
        use sha2::{Digest, Sha256};
        let digest = hex::encode(Sha256::digest(&contents));
        if contents.len() as u64 <= MAX_LAUNCHER_BYTES && shipped_digests.contains(&digest.as_str())
        {
            let current = std::fs::symlink_metadata(&path)?;
            anyhow::ensure!(
                current.is_file()
                    && current.dev() == metadata.dev()
                    && current.ino() == metadata.ino()
                    && current.mtime() == metadata.mtime()
                    && current.mtime_nsec() == metadata.mtime_nsec()
                    && current.ctime() == metadata.ctime()
                    && current.ctime_nsec() == metadata.ctime_nsec(),
                "Desktop entry {name} changed while it was being checked"
            );
            std::fs::remove_file(path)
                .with_context(|| format!("Cannot remove the old Omarchy launcher {name}"))?;
        }
    }
    Ok(true)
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

fn lock_path_from(xdg_runtime_dir: Option<&std::ffi::OsStr>) -> PathBuf {
    if let Some(dir) = xdg_runtime_dir
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        let candidate = dir.join("omarchy-update.lock");
        if crate::core::paths::validate_socket_parent(&candidate).is_ok() {
            return candidate;
        }
    }
    crate::core::paths::data_dir().join("run/omarchy-update.lock")
}

fn lock_path() -> PathBuf {
    lock_path_from(std::env::var_os("XDG_RUNTIME_DIR").as_deref())
}

fn private_log_path() -> PathBuf {
    lock_path().with_file_name("omarchy-update.log")
}

fn open_log_file_at(primary: &Path, fallback: &Path) -> Result<File> {
    match open_owned_file(primary) {
        Ok(file) => Ok(file),
        Err(error) => {
            tracing::warn!(
                "Cannot open shared Omarchy update log; falling back to UID-private log: {error}"
            );
            crate::core::paths::prepare_socket_parent(fallback).with_context(|| {
                format!(
                    "Cannot prepare private log directory for {}",
                    fallback.display()
                )
            })?;
            open_owned_file(fallback)
        }
    }
}

fn prepare_lock_parent(lock_file_path: &Path) -> Result<()> {
    crate::core::paths::prepare_socket_parent(lock_file_path).with_context(|| {
        format!(
            "Cannot prepare Omarchy update lock directory for {}",
            lock_file_path.display()
        )
    })
}

fn handle_pty_resize_result(result: std::result::Result<(), rustix::io::Errno>) -> Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(rustix::io::Errno::NOTTY | rustix::io::Errno::IO) => {
            tracing::debug!(
                "Ignoring transient PTY resize error on detached terminal during Omarchy update"
            );
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

fn coordinator_arguments(yes: bool, review_pkgbuild: bool, quiet: bool) -> Vec<&'static str> {
    let mut arguments = vec!["update"];
    if yes {
        arguments.push("--yes");
    }
    if review_pkgbuild {
        arguments.push("--review");
    }
    if quiet {
        arguments.push("--quiet");
    }
    arguments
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

struct Interruptions {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
    hangup: tokio::signal::unix::Signal,
    // The CLI restores SIGPIPE's default at startup. Keep pipe writes fallible
    // during an update so the relay can drain the coordinator's cleanup.
    _broken_pipe: tokio::signal::unix::Signal,
}

impl Interruptions {
    fn new() -> Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            hangup: signal(SignalKind::hangup())?,
            _broken_pipe: signal(SignalKind::pipe())?,
        })
    }

    async fn receive(&mut self) {
        // Tokio's Unix signal streams never close.
        tokio::select! {
            _ = self.interrupt.recv() => {},
            _ = self.terminate.recv() => {},
            _ = self.hangup.recv() => {},
        }
    }
}

async fn interrupt() -> Result<()> {
    Interruptions::new()?.receive().await;
    Ok(())
}

struct TerminalMode {
    file: File,
    saved: nix::sys::termios::Termios,
}

impl Drop for TerminalMode {
    fn drop(&mut self) {
        if let Err(error) = nix::sys::termios::tcsetattr(
            &self.file,
            nix::sys::termios::SetArg::TCSANOW,
            &self.saved,
        ) && !matches!(error, nix::errno::Errno::ENOTTY | nix::errno::Errno::EIO)
        {
            tracing::warn!("Cannot restore update terminal settings: {error}");
        }
    }
}

enum PtyInput {
    Pollable(tokio::io::unix::AsyncFd<File>),
    Regular(tokio::fs::File),
    Eof,
    // EOF has already been forwarded to the coordinator.
    Closed,
}

impl PtyInput {
    async fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        use tokio::io::AsyncReadExt;
        match self {
            Self::Pollable(input) => read_pty(input, buffer).await,
            Self::Regular(input) => input.read(buffer).await,
            Self::Eof => Ok(0),
            Self::Closed => std::future::pending().await,
        }
    }
}

fn register_file(file: File) -> Result<tokio::io::unix::AsyncFd<File>> {
    // SAFETY: AsyncFd owns this File. Its descriptor is never closed or replaced
    // independently, and no mutable reference to the owned File escapes.
    #[expect(
        unsafe_code,
        reason = "Tokio requires an explicit owned descriptor proof"
    )]
    let registered = unsafe { tokio::io::unix::AsyncFd::register(file) };
    Ok(registered?)
}

fn terminal_input() -> Result<(PtyInput, Option<TerminalMode>)> {
    use std::io::IsTerminal;
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOCTTY | nix::libc::O_CLOEXEC)
        .open("/proc/self/fd/0")
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((PtyInput::Eof, None));
        }
        Err(error) => return Err(error).context("Cannot open update input"),
    };
    if file.is_terminal() {
        let saved = nix::sys::termios::tcgetattr(&file)?;
        let mut raw = saved.clone();
        nix::sys::termios::cfmakeraw(&mut raw);
        let restoration = TerminalMode {
            file: file.try_clone()?,
            saved,
        };
        nix::sys::termios::tcsetattr(&file, nix::sys::termios::SetArg::TCSANOW, &raw)?;
        return Ok((PtyInput::Pollable(register_file(file)?), Some(restoration)));
    }
    let metadata = file.metadata()?;
    if metadata.is_file() || metadata.rdev() == std::fs::metadata("/dev/null")?.rdev() {
        return Ok((PtyInput::Regular(tokio::fs::File::from_std(file)), None));
    }
    Ok((PtyInput::Pollable(register_file(file)?), None))
}

async fn read_pty(
    file: &tokio::io::unix::AsyncFd<File>,
    buffer: &mut [u8],
) -> std::io::Result<usize> {
    loop {
        let mut ready = file.readable().await?;
        match ready
            .try_io(|file| nix::unistd::read(file.get_ref(), buffer).map_err(std::io::Error::from))
        {
            Ok(Err(error)) if error.raw_os_error() == Some(nix::libc::EIO) => return Ok(0),
            Ok(result) => return result,
            Err(_) => {}
        }
    }
}

async fn write_pty(file: &tokio::io::unix::AsyncFd<File>, buffer: &[u8]) -> std::io::Result<usize> {
    loop {
        let mut ready = file.writable().await?;
        if let Ok(result) = ready
            .try_io(|file| nix::unistd::write(file.get_ref(), buffer).map_err(std::io::Error::from))
        {
            return result;
        }
    }
}

fn interrupt_coordinator(child: &tokio::process::Child) -> Result<()> {
    if let Some(pid) = child.id() {
        let pid =
            nix::unistd::Pid::from_raw(i32::try_from(pid).context("Invalid coordinator PID")?);
        match nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM) {
            Ok(()) | Err(nix::errno::Errno::ESRCH) => {}
            Err(error) => return Err(error).context("Cannot interrupt the owned coordinator"),
        }
    }
    Ok(())
}

async fn drain_interrupted_coordinator(
    child: &mut tokio::process::Child,
    master: tokio::io::unix::AsyncFd<File>,
) -> Result<ExitStatus> {
    let interruption = interrupt_coordinator(child);
    let mut output = vec![0_u8; 4096];
    let mut output_open = true;
    loop {
        tokio::select! {
            status = child.wait() => {
                let status = status.context("Cannot reap interrupted Omarchy coordinator")?;
                interruption?;
                return Ok(status);
            }
            result = read_pty(&master, &mut output), if output_open => {
                match result {
                    Ok(0) => output_open = false,
                    Ok(_) => {},
                    Err(error) => {
                        drop(master);
                        child.wait().await.context("Cannot reap coordinator after terminal failure")?;
                        return Err(error).context("Cannot drain interrupted Omarchy terminal");
                    }
                }
            }
        }
    }
}

async fn drain_completed_coordinator(
    master: &tokio::io::unix::AsyncFd<File>,
    mut transcript: &File,
    terminal: &mut impl std::io::Write,
) -> Result<()> {
    use std::io::Write;
    let drain = async {
        let mut output = vec![0_u8; 4096];
        loop {
            let count = read_pty(master, &mut output).await?;
            if count == 0 {
                return Ok::<_, anyhow::Error>(());
            }
            transcript.write_all(&output[..count])?;
            let _ = terminal
                .write_all(&output[..count])
                .and_then(|()| terminal.flush());
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(TERMINATION_GRACE, drain)
        .await
        .context("Omarchy terminal remained open after the coordinator exited")?
}

#[cfg(target_os = "linux")]
fn open_transport_pty(saved: Option<&nix::sys::termios::Termios>) -> Result<(File, File)> {
    use rustix::pty::{OpenptFlags, ioctl_tiocgptpeer, openpt, unlockpt};
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let master = openpt(flags).context("Cannot open update terminal master")?;
    unlockpt(&master).context("Cannot unlock update terminal")?;
    let slave = ioctl_tiocgptpeer(&master, flags).context("Cannot open update terminal peer")?;
    if let Some(saved) = saved {
        nix::sys::termios::tcsetattr(&slave, nix::sys::termios::SetArg::TCSANOW, saved)
            .context("Cannot configure update terminal peer")?;
    }
    Ok((File::from(master), File::from(slave)))
}

#[cfg(not(target_os = "linux"))]
fn open_transport_pty(_saved: Option<&nix::sys::termios::Termios>) -> Result<(File, File)> {
    anyhow::bail!("Omarchy update terminals require Linux")
}

async fn execute_logged(
    program: &Path,
    args: &[&str],
    lock: &File,
    log: &File,
    runtime: &OmarchyRuntime,
) -> Result<()> {
    use std::io::Write;
    let mut interruptions = Interruptions::new()?;
    let (mut input, terminal) = terminal_input()?;
    let outer_attended = terminal.is_some() && console::user_attended();
    let (master, slave) = open_transport_pty(terminal.as_ref().map(|terminal| &terminal.saved))?;
    let flags = nix::fcntl::OFlag::from_bits_truncate(fcntl(&master, FcntlArg::F_GETFL)?);
    fcntl(
        &master,
        FcntlArg::F_SETFL(flags | nix::fcntl::OFlag::O_NONBLOCK),
    )?;
    if let Some(terminal) = &terminal {
        rustix::termios::tcsetwinsize(&master, rustix::termios::tcgetwinsize(&terminal.file)?)?;
    }
    let resize_terminal = terminal
        .as_ref()
        .map(|terminal| terminal.file.try_clone())
        .transpose()?;
    let master = register_file(master)?;
    let mut transcript = log;
    transcript.write_all(b"OMG Omarchy update started\n")?;
    let launcher = crate::core::privilege::root_controlled_program_path("setsid")?;
    let mut resized =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())?;
    let handoff_lock = lock.try_clone()?;
    let handoff_log = log.try_clone()?;
    let lock_fd = handoff_lock.as_raw_fd();
    let log_fd = handoff_log.as_raw_fd();
    let mut command = Command::new(launcher);
    command
        .args(["--ctty", "--"])
        .arg(program)
        .args(args)
        .stdin(Stdio::from(slave.try_clone()?))
        .stdout(Stdio::from(slave.try_clone()?))
        .stderr(Stdio::from(slave))
        .env(LOCK_FD, lock_fd.to_string())
        .env(LOG_FD, log_fd.to_string())
        .env(ATTENDED_ENV, if outer_attended { "1" } else { "0" })
        .env("OMARCHY_PATH", &runtime.root)
        .env("OMARCHY_MIGRATION_STATE", &runtime.migration_state)
        .kill_on_drop(true);
    // SAFETY: only integer descriptor operations run after fork. The local
    // handoff Files remain open through spawn, their clones are above stdio,
    // and this Command is dropped before those Files can be released.
    #[expect(
        unsafe_code,
        reason = "only the coordinator child may inherit its transport"
    )]
    unsafe {
        command.pre_exec(transport_inheritance_action(lock_fd, log_fd));
    }
    // Inherit the outer process group so setsid can exec directly without
    // forking. Child::id then remains the inner coordinator's session leader.
    let spawned = command.spawn();
    drop(command);
    drop((handoff_lock, handoff_log));
    let mut child = spawned.context("Cannot start the Omarchy update terminal")?;
    let mut output = vec![0_u8; 4096];
    let mut incoming = vec![0_u8; 4096];
    let mut queued = vec![0_u8; 4096];
    let mut pending = (0, 0);
    let mut output_open = true;
    let mut cancellation = None;
    let relay = async {
        loop {
            tokio::select! {
                status = child.wait() => {
                    let status = status?;
                    drain_completed_coordinator(&master, transcript, &mut std::io::stdout()).await?;
                    return Ok::<_, anyhow::Error>(status);
                }
                result = read_pty(&master, &mut output), if output_open => {
                    let count = result?;
                    if count == 0 {
                        output_open = false;
                    } else {
                        transcript.write_all(&output[..count])?;
                        if let Err(error) = std::io::stdout()
                            .write_all(&output[..count])
                            .and_then(|()| std::io::stdout().flush())
                            && cancellation.is_none()
                        {
                            cancellation = Some(anyhow::Error::new(error).context("Update output disconnected"));
                            interrupt_coordinator(&child)?;
                        }
                    }
                }
                result = input.read(&mut incoming), if pending.0 == pending.1 && cancellation.is_none() => {
                    let count = result?;
                    if count == 0 {
                        input = PtyInput::Closed;
                        queued[0] = 4;
                        pending = (0, 1);
                    } else {
                        queued[..count].copy_from_slice(&incoming[..count]);
                        pending = (0, count);
                    }
                }
                result = write_pty(&master, &queued[pending.0..pending.1]), if pending.0 < pending.1 && output_open => {
                    pending.0 += result?;
                }
                () = interruptions.receive(), if cancellation.is_none() => {
                    cancellation = Some(anyhow::anyhow!("Omarchy update interrupted; inspect the update log before retrying"));
                    interrupt_coordinator(&child)?;
                }
                Some(terminal) = async { resized.recv().await.and(resize_terminal.as_ref()) }, if resize_terminal.is_some() => {
                    handle_pty_resize_result(
                        rustix::termios::tcgetwinsize(terminal)
                            .and_then(|winsize| rustix::termios::tcsetwinsize(master.get_ref(), winsize)),
                    )?;
                }
            }
        }
    }.await;
    let status = match relay {
        Ok(status) => status,
        Err(error) => {
            return match drain_interrupted_coordinator(&mut child, master).await {
                Ok(status) => {
                    if let Err(footer) =
                        writeln!(transcript, "\nOMG Omarchy update finished: {status}")
                    {
                        tracing::warn!("Cannot finish interrupted update transcript: {footer}");
                    }
                    Err(error)
                }
                Err(cleanup) => {
                    Err(error).context(format!("Transport cleanup failed: {cleanup:#}"))
                }
            };
        }
    };
    writeln!(transcript, "\nOMG Omarchy update finished: {status}")?;
    if let Some(error) = cancellation {
        return Err(error);
    }
    anyhow::ensure!(
        status.success(),
        "Omarchy update did not complete: {status}"
    );
    Ok(())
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
            let lock_file_path = lock_path();
            prepare_lock_parent(&lock_file_path)?;
            let lock = open_owned_file(&lock_file_path)?;
            lock.try_lock()
                .context("An Omarchy update is already running")?;
            let log = open_log_file_at(Path::new(LOG_PATH), &private_log_path())?;
            use std::os::unix::fs::PermissionsExt;
            log.set_permissions(std::fs::Permissions::from_mode(0o600))
                .context("Cannot make the current Omarchy transcript private")?;
            log.set_len(0)
                .context("Cannot start a fresh Omarchy update log")?;
            let executable = std::env::current_exe()?;
            let settings = crate::config::Settings::load()?;
            let arguments = coordinator_arguments(
                yes,
                settings.aur.review_pkgbuild,
                crate::cli::modern_ui::output_mode() == crate::cli::modern_ui::OutputMode::Quiet,
            );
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
            let log = duplicate_inherited(transport.log, Path::new(LOG_PATH))
                .or_else(|_| duplicate_inherited(transport.log, &private_log_path()))?;
            use std::io::IsTerminal;
            anyhow::ensure!(
                std::io::stdin().is_terminal()
                    && std::io::stdout().is_terminal()
                    && log.metadata()?.len() > 0,
                "Omarchy update transport has no active PTY transcript"
            );
            let attended = coordinator_attended_from(std::env::var_os(ATTENDED_ENV).as_deref());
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
mod tests {
    use super::*;

    // Only the private x86-64 fixture thread receives these kernel fault filters.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn deny_fixture_syscall_argument(syscall: nix::libc::c_long, argument: usize, value: u32) {
        use nix::libc::{seccomp_data, sock_filter, sock_fprog};
        assert!(argument < 6);
        // Linux classic BPF: load a word, compare a constant, return an action.
        const LOAD: u16 = 0x20;
        const EQUAL: u16 = 0x15;
        const RETURN: u16 = 0x06;
        // Linux audit.h: ELF machine 62, 64-bit and little-endian ABI flags.
        const X86_64_AUDIT_ARCH: u32 = 0xc000_003e;
        let instruction = |code, jt, jf, k| sock_filter { code, jt, jf, k };
        let argument_offset = std::mem::offset_of!(seccomp_data, args) + argument * 8;
        let mut filter = [
            instruction(
                LOAD,
                0,
                0,
                u32::try_from(std::mem::offset_of!(seccomp_data, arch)).unwrap(),
            ),
            instruction(EQUAL, 0, 5, X86_64_AUDIT_ARCH),
            instruction(
                LOAD,
                0,
                0,
                u32::try_from(std::mem::offset_of!(seccomp_data, nr)).unwrap(),
            ),
            instruction(EQUAL, 0, 3, u32::try_from(syscall).unwrap()),
            instruction(LOAD, 0, 0, u32::try_from(argument_offset).unwrap()),
            instruction(EQUAL, 0, 1, value),
            instruction(
                RETURN,
                0,
                0,
                nix::libc::SECCOMP_RET_ERRNO | u32::try_from(nix::libc::EPERM).unwrap(),
            ),
            instruction(RETURN, 0, 0, nix::libc::SECCOMP_RET_ALLOW),
        ];
        let program = sock_fprog {
            len: u16::try_from(filter.len()).unwrap(),
            filter: filter.as_mut_ptr(),
        };
        nix::sys::prctl::set_no_new_privs().unwrap();
        // SAFETY: program and every instruction remain valid for prctl, which
        // copies them. This runs only in a disposable child fixture thread.
        #[expect(
            unsafe_code,
            reason = "install a kernel fault in the owned fixture only"
        )]
        let result = unsafe {
            nix::libc::prctl(
                nix::libc::PR_SET_SECCOMP,
                nix::libc::SECCOMP_MODE_FILTER,
                &raw const program,
            )
        };
        assert_eq!(result, 0, "private seccomp fault installation");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[tokio::test]
    async fn kernel_boundary_fixture() {
        use nix::libc;
        use std::sync::{Arc, Barrier, atomic::AtomicBool};
        let Some(case) = std::env::var_os("OMG_OMARCHY_KERNEL_BOUNDARY_FIXTURE") else {
            return;
        };
        let case = case.to_str().expect("known kernel fixture case");
        let _tracing = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .finish(),
        );
        let owner = private_directory();
        match case {
            "empty-runtime" => {
                assert_eq!(
                    std::env::var_os("OMARCHY_PATH"),
                    Some(std::ffi::OsString::new())
                );
                let error = OmarchyRuntime::discover()
                    .expect_err("empty runtime hint is rejected before helper discovery");
                assert!(error.to_string().contains("OMARCHY_PATH must be non-empty"));
            }
            "runtime-unset" | "runtime-unset-invalid-state" => {
                assert!(std::env::var_os("OMARCHY_PATH").is_none());
                let discovered = OmarchyRuntime::discover();
                if case == "runtime-unset-invalid-state" {
                    assert!(
                        discovered
                            .as_ref()
                            .expect_err("empty migration state must be rejected")
                            .to_string()
                            .contains("OMARCHY_MIGRATION_STATE must be non-empty")
                    );
                }
                assert!(discovered.as_ref().err().is_none_or(|error| {
                    !error.to_string().contains("OMARCHY_PATH must be non-empty")
                }));
            }
            "stage-grace" => {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let shell = crate::core::privilege::root_controlled_program_path("sh").unwrap();
                let mut child = Command::new(shell)
                    .args([
                        "-c",
                        "trap '' TERM; read -r gate && test \"$gate\" = ready || exit 1; printf ready; sleep 30",
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .process_group(0)
                    .kill_on_drop(true)
                    .spawn()
                    .unwrap();
                let mut gate = child.stdin.take().expect("private readiness input");
                let mut readiness = child.stdout.take().expect("private readiness output");
                let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id().unwrap()).unwrap());
                let mut cleanup = FixtureGroup(Some(pid));
                let mut commands = Commands::new(false, transport_runtime());
                commands.active = Some(child);
                tokio::time::timeout(Duration::from_secs(3), async {
                    gate.write_all(b"ready\n").await.unwrap();
                    let mut reply = [0; 5];
                    readiness.read_exact(&mut reply).await.unwrap();
                    assert_eq!(&reply, b"ready");
                })
                .await
                .expect("TERM-ignore handler installed before cleanup");
                let start = std::time::Instant::now();
                commands.stop_active().await.unwrap();
                assert!(start.elapsed() >= TERMINATION_GRACE);
                assert!(commands.active.is_none());
                assert_eq!(
                    nix::sys::signal::kill(pid, None),
                    Err(nix::errno::Errno::ESRCH)
                );
                cleanup.0 = None;
            }
            "lock-probe-denied" | "lock-probe-release-denied" => {
                let probe = open_owned_file(&owner.path().join("probe")).unwrap();
                let operation = if case == "lock-probe-denied" {
                    libc::LOCK_EX | libc::LOCK_NB
                } else {
                    libc::LOCK_UN
                };
                deny_fixture_syscall_argument(
                    libc::SYS_flock,
                    1,
                    u32::try_from(operation).unwrap(),
                );
                let error = inherited_lock(probe.as_raw_fd(), &owner.path().join("probe"))
                    .expect_err("kernel lock denial must propagate through inherited handoff");
                let expected = if case == "lock-probe-denied" {
                    "Cannot verify the inherited Omarchy lock"
                } else {
                    "Cannot release the Omarchy lock probe"
                };
                assert!(error.to_string().contains(expected));
                assert!(format!("{error:#}").contains("Operation not permitted"));
            }
            "foreground-assignment" => {
                let before = foreground_group()
                    .unwrap()
                    .expect("private controlling terminal");
                let sleep = crate::core::privilege::root_controlled_program_path("sleep").unwrap();
                let mut command = Command::new(sleep);
                command.arg("30").process_group(0).kill_on_drop(true);
                let mut commands = Commands::new(false, transport_runtime());
                deny_fixture_syscall_argument(
                    libc::SYS_ioctl,
                    1,
                    u32::try_from(libc::TIOCSPGRP).unwrap(),
                );
                let error = commands
                    .start(&mut command)
                    .await
                    .expect_err("foreground denied");
                assert_eq!(
                    error.downcast_ref::<nix::errno::Errno>(),
                    Some(&nix::errno::Errno::EPERM)
                );
                assert!(commands.active.is_none());
                assert!(commands.foreground.is_none());
                assert_eq!(foreground_group().unwrap(), Some(before));
            }
            "foreground-detached" => {
                let mut commands = Commands::new(false, transport_runtime());
                commands.foreground = foreground_group().unwrap();
                assert!(commands.foreground.is_some());
                nix::unistd::dup2_stdin(File::open("/dev/null").unwrap()).unwrap();
                commands
                    .restore_foreground()
                    .expect("detached terminal is benign");
                assert!(commands.foreground.is_none());
            }
            "terminal-restore" => {
                let (_input, restoration) = terminal_input().unwrap();
                let restoration = restoration.expect("private terminal restoration guard");
                deny_fixture_syscall_argument(
                    libc::SYS_ioctl,
                    1,
                    u32::try_from(libc::TCSETS).unwrap(),
                );
                // glibc 2.42 and later use the termios2 ioctl ABI.
                deny_fixture_syscall_argument(
                    libc::SYS_ioctl,
                    1,
                    u32::try_from(libc::TCSETS2).unwrap(),
                );
                assert_eq!(
                    nix::sys::termios::tcsetattr(
                        &restoration.file,
                        nix::sys::termios::SetArg::TCSANOW,
                        &restoration.saved
                    ),
                    Err(nix::errno::Errno::EPERM)
                );
                drop(restoration);
            }
            "resize" | "transport-nonblocking" => {
                let before = nix::sys::termios::tcgetattr(std::io::stdin()).unwrap();
                let lock = open_owned_file(&owner.path().join("lock")).unwrap();
                let log = open_owned_file(&owner.path().join("log")).unwrap();
                let program = crate::core::privilege::root_controlled_program_path("true").unwrap();
                if case == "resize" {
                    deny_fixture_syscall_argument(
                        libc::SYS_ioctl,
                        1,
                        u32::try_from(libc::TIOCSWINSZ).unwrap(),
                    );
                } else {
                    deny_fixture_syscall_argument(
                        libc::SYS_fcntl,
                        1,
                        u32::try_from(libc::F_SETFL).unwrap(),
                    );
                }
                let error = execute_logged(&program, &[], &lock, &log, &transport_runtime())
                    .await
                    .expect_err("resize denied before spawn");
                assert!(error.to_string().contains("Operation not permitted"));
                assert_eq!(
                    nix::sys::termios::tcgetattr(std::io::stdin()).unwrap(),
                    before
                );
                assert_eq!(log.metadata().unwrap().len(), 0);
            }
            "descriptor-inspection" => {
                let file = Arc::new(open_owned_file(&owner.path().join("probe")).unwrap());
                deny_fixture_syscall_argument(
                    libc::SYS_fcntl,
                    1,
                    u32::try_from(libc::F_GETFD).unwrap(),
                );
                let observed = observe_coordination_descriptors(
                    &[Arc::clone(&file), Arc::clone(&file)],
                    &Barrier::new(1),
                    &AtomicBool::new(true),
                    std::time::Instant::now(),
                );
                assert_eq!(
                    observed.inspection_error,
                    Some((0, nix::errno::Errno::EPERM))
                );
                assert_eq!(observed.inherited, [0, 0]);
                assert_eq!(observed.samples, 1);
                assert!(!observed.expired);
                assert!(fcntl(file.as_ref(), FcntlArg::F_GETFL).is_ok());
            }
            "coordinator-interrupt" | "stage-stop" => {
                let program =
                    crate::core::privilege::root_controlled_program_path("sleep").unwrap();
                let mut unrelated = Command::new(&program)
                    .arg("30")
                    .process_group(0)
                    .kill_on_drop(true)
                    .spawn()
                    .unwrap();
                let mut child = Command::new(program)
                    .arg("0.2")
                    .process_group(0)
                    .kill_on_drop(true)
                    .spawn()
                    .unwrap();
                let pid = i32::try_from(child.id().unwrap()).unwrap();
                if case == "coordinator-interrupt" {
                    deny_fixture_syscall_argument(
                        libc::SYS_kill,
                        1,
                        u32::try_from(libc::SIGTERM).unwrap(),
                    );
                    let error =
                        interrupt_coordinator(&child).expect_err("owned coordinator signal denied");
                    assert_eq!(
                        error.downcast_ref::<nix::errno::Errno>(),
                        Some(&nix::errno::Errno::EPERM)
                    );
                    tokio::time::timeout(Duration::from_secs(3), child.wait())
                        .await
                        .unwrap()
                        .unwrap();
                } else {
                    deny_fixture_syscall_argument(
                        libc::SYS_kill,
                        0,
                        u32::from_ne_bytes((-pid).to_ne_bytes()),
                    );
                    let mut commands = Commands::new(false, transport_runtime());
                    commands.active = Some(child);
                    tokio::time::timeout(Duration::from_secs(3), commands.stop_active())
                        .await
                        .unwrap()
                        .unwrap();
                    assert!(commands.active.is_none());
                    assert_eq!(
                        nix::sys::wait::waitpid(
                            nix::unistd::Pid::from_raw(pid),
                            Some(nix::sys::wait::WaitPidFlag::WNOHANG)
                        ),
                        Err(nix::errno::Errno::ECHILD)
                    );
                }
                assert!(unrelated.try_wait().unwrap().is_none());
                unrelated
                    .kill()
                    .await
                    .expect("unrelated owned control remains manageable");
            }
            _ => {
                assert!(
                    matches!(
                        case,
                        "transcript-write"
                            | "transcript-cleanup"
                            | "resize-during-update"
                            | "resize-forwarded"
                    ),
                    "unknown kernel fixture case"
                );
                let lock = open_owned_file(&owner.path().join("lock")).unwrap();
                let log = open_owned_file(&owner.path().join("log")).unwrap();
                let ready = owner.path().join("go");
                let shell = crate::core::privilege::root_controlled_program_path("sh").unwrap();
                let sleep = crate::core::privilege::root_controlled_program_path("sleep").unwrap();
                let stty = crate::core::privilege::root_controlled_program_path("stty").unwrap();
                let runtime = transport_runtime();
                let fault = async {
                    while log.metadata().unwrap().len() == 0 {
                        tokio::task::yield_now().await;
                    }
                    if case == "resize-forwarded" {
                        rustix::termios::tcsetwinsize(
                            std::io::stdin(),
                            rustix::termios::Winsize {
                                ws_row: 37,
                                ws_col: 111,
                                ws_xpixel: 0,
                                ws_ypixel: 0,
                            },
                        )
                        .unwrap();
                        nix::sys::signal::kill(
                            nix::unistd::getpid(),
                            nix::sys::signal::Signal::SIGWINCH,
                        )
                        .unwrap();
                    } else if case == "resize-during-update" {
                        deny_fixture_syscall_argument(
                            libc::SYS_ioctl,
                            1,
                            u32::try_from(libc::TIOCSWINSZ).unwrap(),
                        );
                        nix::sys::signal::kill(
                            nix::unistd::getpid(),
                            nix::sys::signal::Signal::SIGWINCH,
                        )
                        .unwrap();
                    } else {
                        deny_fixture_syscall_argument(
                            libc::SYS_write,
                            0,
                            u32::try_from(log.as_raw_fd()).unwrap(),
                        );
                    }
                    if case == "transcript-cleanup" {
                        deny_fixture_syscall_argument(
                            libc::SYS_kill,
                            1,
                            u32::try_from(libc::SIGTERM).unwrap(),
                        );
                    }
                    std::fs::write(&ready, b"ready").unwrap();
                };
                let script = if case == "resize-forwarded" {
                    "until test -f \"$1\"; do \"$2\" 0.01; done; until test \"$(\"$3\" size)\" = '37 111'; do \"$2\" 0.01; done; printf resized"
                } else {
                    "until test -f \"$1\"; do sleep 0.01; done; printf payload; sleep 1"
                };
                let arguments = [
                    "-c",
                    script,
                    "fixture",
                    ready.to_str().unwrap(),
                    sleep.to_str().unwrap(),
                    stty.to_str().unwrap(),
                ];
                let execution = execute_logged(&shell, &arguments, &lock, &log, &runtime);
                let ((), result) = tokio::join!(fault, execution);
                if case == "resize-forwarded" {
                    result.expect("successful window forwarding completes the coordinator");
                } else {
                    let error = result.expect_err("private transcript write denied");
                    if case == "transcript-cleanup" {
                        assert!(format!("{error:#}").contains("Transport cleanup failed"));
                    } else {
                        assert!(!format!("{error:#}").contains("Transport cleanup failed"));
                    }
                }
                let transcript = std::fs::read_to_string(owner.path().join("log")).unwrap();
                if matches!(case, "resize-during-update" | "resize-forwarded") {
                    if case == "resize-forwarded" {
                        assert!(transcript.contains("resized"));
                    }
                    assert!(transcript.starts_with("OMG Omarchy update started\n"));
                    assert!(transcript.contains("OMG Omarchy update finished:"));
                } else {
                    assert_eq!(transcript, "OMG Omarchy update started\n");
                }
            }
        }
        println!("kernel boundary verified: {case}");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[tokio::test]
    async fn kernel_failures_preserve_owned_cleanup_and_diagnostics() {
        let launcher = crate::core::privilege::root_controlled_program_path("setsid").unwrap();
        for (case, diagnostic) in [
            ("empty-runtime", None),
            ("runtime-unset", None),
            ("runtime-unset-invalid-state", None),
            ("resize-forwarded", None),
            ("stage-grace", None),
            ("lock-probe-denied", None),
            ("lock-probe-release-denied", None),
            ("transport-nonblocking", None),
            ("resize-during-update", None),
            ("foreground-assignment", None),
            ("foreground-detached", Some("Update terminal detached")),
            (
                "terminal-restore",
                Some("Cannot restore update terminal settings"),
            ),
            ("resize", None),
            ("descriptor-inspection", None),
            ("coordinator-interrupt", None),
            (
                "stage-stop",
                Some("Unable to kill owned Omarchy stage group"),
            ),
            (
                "transcript-write",
                Some("Cannot finish interrupted update transcript"),
            ),
            ("transcript-cleanup", None),
        ] {
            let (master, slave) = open_transport_pty(None).unwrap();
            let mut command = Command::new(&launcher);
            if case.starts_with("runtime-unset") {
                command.env_remove("OMARCHY_PATH");
            } else {
                command.env("OMARCHY_PATH", "");
            }
            if case == "runtime-unset-invalid-state" {
                command.env("OMARCHY_MIGRATION_STATE", "");
            }
            let deadline = if case == "stage-grace" {
                TERMINATION_GRACE + Duration::from_secs(3)
            } else {
                Duration::from_secs(10)
            };
            let output = tokio::time::timeout(
                deadline,
                command
                    .args(["--ctty", "--"])
                    .arg(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "cli::packages::update::omarchy::tests::kernel_boundary_fixture",
                        "--nocapture",
                    ])
                    .env("OMG_OMARCHY_KERNEL_BOUNDARY_FIXTURE", case)
                    .stdin(Stdio::from(slave))
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .expect("kernel fixture deadline")
            .expect("owned kernel fixture runs");
            drop(master);
            fixture_success(&output, format_args!("kernel boundary {case}: "))
                .expect("owned fixture must succeed");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stdout.contains(&format!("kernel boundary verified: {case}")),
                "{stdout}"
            );
            if let Some(diagnostic) = diagnostic {
                assert!(
                    stdout.contains(diagnostic) || stderr.contains(diagnostic),
                    "{case}: {stdout}{stderr}"
                );
            }
        }
    }

    struct FixtureOutput<'a>(&'a std::process::Output);

    impl std::fmt::Display for FixtureOutput<'_> {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                formatter,
                "{}; stdout: {}; stderr: {}",
                self.0.status,
                String::from_utf8_lossy(&self.0.stdout),
                String::from_utf8_lossy(&self.0.stderr)
            )
        }
    }

    fn fixture_success(
        output: &std::process::Output,
        context: std::fmt::Arguments<'_>,
    ) -> Result<()> {
        if output.status.success() {
            return Ok(());
        }
        anyhow::bail!("{context}{}", FixtureOutput(output));
    }

    #[test]
    fn fixture_diagnostics_preserve_status_and_non_utf8_output() {
        use std::os::unix::process::ExitStatusExt;
        for code in [0, 7] {
            let output = std::process::Output {
                status: ExitStatus::from_raw(code << 8),
                stdout: b"out\xff".to_vec(),
                stderr: b"err\xfe".to_vec(),
            };
            let result = fixture_success(&output, format_args!("probe: "));
            if code == 0 {
                result.expect("successful fixture accepted");
            } else {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    format!("probe: exit status: {code}; stdout: out\u{fffd}; stderr: err\u{fffd}")
                );
            }
            assert_eq!(
                FixtureOutput(&output).to_string(),
                format!("exit status: {code}; stdout: out\u{fffd}; stderr: err\u{fffd}")
            );
        }
    }

    async fn fixture_ready<T: std::fmt::Debug>(
        operation: impl std::future::Future<Output = T>,
        ready: impl std::future::Future<Output = ()>,
        context: &str,
    ) -> Result<()> {
        tokio::select! {
            result = operation => anyhow::bail!("{context}: {result:?}"),
            () = ready => Ok(()),
        }
    }

    #[tokio::test]
    async fn fixture_readiness_preserves_early_completion_and_success() {
        use std::os::unix::process::ExitStatusExt;
        fixture_ready(
            std::future::pending::<Result<()>>(),
            std::future::ready(()),
            "ready",
        )
        .await
        .unwrap();
        let error = fixture_ready(
            std::future::ready(Err::<(), _>(anyhow::anyhow!("inert failure"))),
            std::future::pending(),
            "early failure",
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("early failure"));
        assert!(error.to_string().contains("inert failure"));
        let status = ExitStatus::from_raw(7 << 8);
        let error = fixture_ready(
            std::future::ready(Ok::<_, anyhow::Error>(status)),
            std::future::pending(),
            "early exit",
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("early exit"));
        assert!(error.to_string().contains(&format!("{status:?}")));
    }

    async fn finish_fixture_prompt(
        child: &mut tokio::process::Child,
        prompt: std::result::Result<Result<()>, tokio::time::error::Elapsed>,
        observed: &[u8],
    ) -> Result<()> {
        if matches!(prompt, Ok(Ok(()))) {
            return Ok(());
        }
        child.kill().await?;
        anyhow::bail!(
            "partial prompt was not visible before input: {prompt:?}; observed {:?}",
            String::from_utf8_lossy(observed)
        );
    }

    #[tokio::test]
    async fn prompt_failure_reaps_the_owned_fixture_and_keeps_diagnostics() {
        let program = crate::core::privilege::root_controlled_program_path("sleep").unwrap();
        for expired in [false, true] {
            let mut child = Command::new(&program)
                .arg("30")
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            finish_fixture_prompt(&mut child, Ok(Ok(())), b"Enter value: ")
                .await
                .unwrap();
            assert!(child.try_wait().unwrap().is_none());
            let prompt = if expired {
                tokio::time::timeout(
                    Duration::from_millis(1),
                    std::future::pending::<Result<()>>(),
                )
                .await
            } else {
                Ok(Err(anyhow::anyhow!(
                    "fixture closed output before its prompt"
                )))
            };
            let error = finish_fixture_prompt(&mut child, prompt, b"partial\xff")
                .await
                .expect_err("failed prompt must stop its owned child");
            let diagnostic = error.to_string();
            assert!(diagnostic.contains("partial\u{fffd}"), "{diagnostic}");
            assert!(
                diagnostic.contains(if expired {
                    "Elapsed"
                } else {
                    "fixture closed output"
                }),
                "{diagnostic}"
            );
            assert!(child.id().is_none());
        }
    }

    struct FixtureGroup(Option<nix::unistd::Pid>);

    impl Drop for FixtureGroup {
        fn drop(&mut self) {
            if let Some(group) = self.0 {
                let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL);
            }
        }
    }

    struct PendingFixtureGroup(Option<PathBuf>);

    fn pending_fixture_group(root: &Path) -> Option<nix::unistd::Pid> {
        let pid: i32 = std::fs::read_to_string(root.join("ready"))
            .ok()?
            .parse()
            .ok()?;
        (pid > 1 && pid != nix::unistd::getpgrp().as_raw()).then(|| nix::unistd::Pid::from_raw(pid))
    }

    impl Drop for PendingFixtureGroup {
        fn drop(&mut self) {
            if let Some(root) = &self.0 {
                drop(FixtureGroup(pending_fixture_group(root)));
            }
        }
    }

    #[tokio::test]
    async fn pending_group_guard_rejects_invalid_ids_and_reaps_its_owned_fixture() {
        let owner = private_directory();
        assert_eq!(pending_fixture_group(owner.path()), None);
        for value in [
            String::new(),
            "not-a-pid".to_owned(),
            "0".to_owned(),
            "-1".to_owned(),
            "1".to_owned(),
            nix::unistd::getpgrp().to_string(),
        ] {
            std::fs::write(owner.path().join("ready"), value).unwrap();
            assert_eq!(pending_fixture_group(owner.path()), None);
        }
        let program = crate::core::privilege::root_controlled_program_path("sleep").unwrap();
        let mut child = Command::new(program)
            .arg("30")
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        std::fs::write(owner.path().join("ready"), pid.to_string()).unwrap();
        assert_eq!(
            pending_fixture_group(owner.path()).unwrap().as_raw(),
            i32::try_from(pid).unwrap()
        );
        let mut disarmed = PendingFixtureGroup(Some(owner.path().to_owned()));
        disarmed.0 = None;
        drop(disarmed);
        assert!(child.try_wait().unwrap().is_none());
        drop(PendingFixtureGroup(Some(owner.path().to_owned())));
        let status = tokio::time::timeout(Duration::from_secs(3), child.wait())
            .await
            .unwrap()
            .unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(nix::libc::SIGKILL));
    }

    #[derive(Debug, Default)]
    struct DescriptorObservation {
        samples: u64,
        inherited: [u64; 2],
        inspection_error: Option<(usize, nix::errno::Errno)>,
        expired: bool,
    }

    fn observe_coordination_descriptors(
        files: &[std::sync::Arc<File>; 2],
        ready: &std::sync::Barrier,
        done: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
    ) -> DescriptorObservation {
        let mut observed = DescriptorObservation::default();
        loop {
            for (index, file) in files.iter().enumerate() {
                match fcntl(file.as_ref(), FcntlArg::F_GETFD) {
                    Ok(flags) => {
                        if !FdFlag::from_bits_truncate(flags).contains(FdFlag::FD_CLOEXEC) {
                            observed.inherited[index] += 1;
                        }
                    }
                    Err(error) => {
                        observed.inspection_error.get_or_insert((index, error));
                    }
                }
            }
            observed.samples += 1;
            if observed.samples == 1 {
                ready.wait();
            }
            if done.load(std::sync::atomic::Ordering::Acquire) {
                return observed;
            }
            if std::time::Instant::now() >= deadline {
                observed.expired = true;
                return observed;
            }
        }
    }

    #[test]
    fn descriptor_observer_detects_inheritable_files_and_deadline_expiry() {
        use std::sync::{Arc, Barrier, atomic::AtomicBool};
        let owner = private_directory();
        let lock = Arc::new(open_owned_file(&owner.path().join("probe-lock")).unwrap());
        let log = Arc::new(open_owned_file(&owner.path().join("probe-log")).unwrap());
        for (flags, finished, expected) in [
            (FdFlag::empty(), false, [1, 0]),
            (FdFlag::FD_CLOEXEC, true, [0, 0]),
        ] {
            fcntl(lock.as_ref(), FcntlArg::F_SETFD(flags)).unwrap();
            let ready = Arc::new(Barrier::new(2));
            let observer = std::thread::spawn({
                let files = [Arc::clone(&lock), Arc::clone(&log)];
                let ready = Arc::clone(&ready);
                move || {
                    observe_coordination_descriptors(
                        &files,
                        &ready,
                        &AtomicBool::new(finished),
                        std::time::Instant::now(),
                    )
                }
            });
            ready.wait();
            let observed = observer.join().unwrap();
            assert_eq!(observed.samples, 1);
            assert_eq!(observed.inherited, expected);
            assert_eq!(observed.inspection_error, None);
            assert_eq!(observed.expired, !finished);
        }
    }

    fn private_directory() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .expect("private Omarchy fixture")
    }

    fn transport_runtime() -> OmarchyRuntime {
        OmarchyRuntime {
            root: PathBuf::from("/usr/share/omarchy"),
            migration_state: std::path::absolute("markers")
                .expect("private transport migration state"),
        }
    }

    #[derive(Default)]
    struct ObservedStages {
        stages: Vec<Stage>,
        failure: Option<Stage>,
        decline: Option<Stage>,
        missing_snapshot: bool,
    }

    impl StageExecutor for ObservedStages {
        async fn execute(&mut self, stage: Stage) -> Result<Outcome> {
            self.stages.push(stage);
            if self.failure == Some(stage) {
                anyhow::bail!("inert stage failure {stage:?}");
            }
            Ok(if self.decline == Some(stage) {
                Outcome::Declined
            } else if self.missing_snapshot && stage == Stage::Snapshot {
                Outcome::Unavailable
            } else {
                Outcome::Success
            })
        }
    }

    #[tokio::test]
    async fn lifecycle_preserves_omarchy_order_with_native_aur() {
        let mut observed = ObservedStages::default();
        workflow(&mut observed, false)
            .await
            .expect("complete inert lifecycle");
        assert_eq!(
            observed.stages,
            [
                Stage::Preflight,
                Stage::MigrationPreflight,
                Stage::Confirm,
                Stage::Authorize,
                Stage::NativePackage(NativeOmarchyOperation::PruneCache),
                Stage::Snapshot,
                Stage::InhibitSleep,
                Stage::DevelopmentCheckout,
                Stage::NativePackage(NativeOmarchyOperation::RefreshKeyrings),
                Stage::NativePackage(NativeOmarchyOperation::UpgradeRepositories),
                Stage::MigrationPreflight,
                Stage::MigrationsPending,
                Stage::RestartShell,
                Stage::Migrations,
                Stage::NativePackage(NativeOmarchyOperation::RemoveOrphans),
                Stage::AnalyzeLog,
                Stage::ClearIndicator,
                Stage::RestartServices,
                Stage::PostUpdateHooks,
                Stage::Mise,
                Stage::NativeAur,
                Stage::VerifyBoot,
                Stage::ReleaseAuthorization,
                Stage::ReleaseInhibitor,
                Stage::RebootPrompt,
            ]
        );
        for stage in observed.stages {
            if let Some((program, _)) = stage_command(stage) {
                assert!(
                    ![
                        "yay",
                        "aura",
                        "paru",
                        "omarchy-update-aur-pkgs",
                        "omarchy-update"
                    ]
                    .contains(&program)
                );
            }
        }
        for stage in [
            Stage::Preflight,
            Stage::Confirm,
            Stage::NativePackage(NativeOmarchyOperation::PruneCache),
            Stage::NativePackage(NativeOmarchyOperation::RefreshKeyrings),
            Stage::NativePackage(NativeOmarchyOperation::UpgradeRepositories),
            Stage::NativePackage(NativeOmarchyOperation::RemoveOrphans),
            Stage::RebootPrompt,
        ] {
            assert!(
                stage_command(stage).is_none(),
                "{stage:?} must execute natively, never via an external helper"
            );
        }
        assert!(stage_command(Stage::NativeAur).is_none());
    }

    #[test]
    fn native_preflight_checks_ten_gib_threshold_and_force_override() {
        let low = check_free_space_bytes(MIN_UPDATE_FREE_BYTES - 1, false)
            .expect_err("below 10 GiB must fail preflight");
        assert!(low.to_string().contains("10 GiB"), "{low:#}");
        assert!(
            low.to_string().contains("OMARCHY_UPDATE_FORCE=1"),
            "{low:#}"
        );
        check_free_space_bytes(MIN_UPDATE_FREE_BYTES, false)
            .expect("exact 10 GiB threshold must succeed");
        check_free_space_bytes(MIN_UPDATE_FREE_BYTES + 1024, false)
            .expect("above 10 GiB threshold must succeed");
        check_free_space_bytes(0, true).expect("OMARCHY_UPDATE_FORCE=1 bypasses free space check");
    }

    #[tokio::test]
    async fn failures_never_report_completion_or_leave_lifecycle_cleanup_out() {
        for failure in [
            Stage::Authorize,
            Stage::InhibitSleep,
            Stage::DevelopmentCheckout,
            Stage::NativePackage(NativeOmarchyOperation::RefreshKeyrings),
            Stage::NativePackage(NativeOmarchyOperation::UpgradeRepositories),
            Stage::MigrationsPending,
            Stage::Migrations,
            Stage::NativePackage(NativeOmarchyOperation::RemoveOrphans),
            Stage::AnalyzeLog,
            Stage::ClearIndicator,
            Stage::RestartServices,
            Stage::PostUpdateHooks,
            Stage::NativeAur,
            Stage::VerifyBoot,
            Stage::ReleaseAuthorization,
            Stage::ReleaseInhibitor,
        ] {
            let mut observed = ObservedStages {
                failure: Some(failure),
                ..ObservedStages::default()
            };
            let error = workflow(&mut observed, true)
                .await
                .expect_err("critical stage failure");
            assert!(format!("{error:#}").contains("inert stage failure"));
            assert!(
                observed.stages.contains(&Stage::ReleaseAuthorization),
                "{failure:?}"
            );
            if observed.stages.contains(&Stage::InhibitSleep) {
                assert!(
                    observed.stages.contains(&Stage::ReleaseInhibitor),
                    "{failure:?}"
                );
            }
            assert!(
                !observed.stages.contains(&Stage::RebootPrompt),
                "{failure:?}"
            );
        }
        for failure in [Stage::Preflight, Stage::MigrationPreflight] {
            let mut observed = ObservedStages {
                failure: Some(failure),
                ..ObservedStages::default()
            };
            workflow(&mut observed, false)
                .await
                .expect_err("preflight refusal");
            assert!(!observed.stages.contains(&Stage::Authorize));
        }
    }

    #[tokio::test]
    async fn workflow_retains_operation_and_all_cleanup_failures() {
        struct FailingStages {
            events: Vec<Stage>,
        }

        impl StageExecutor for FailingStages {
            async fn execute(&mut self, stage: Stage) -> Result<Outcome> {
                self.events.push(stage);
                match stage {
                    Stage::NativePackage(NativeOmarchyOperation::UpgradeRepositories) => {
                        anyhow::bail!("official package operation failed")
                    }
                    Stage::ReleaseAuthorization => {
                        anyhow::bail!("authorization release failed")
                    }
                    Stage::ReleaseInhibitor => anyhow::bail!("sleep inhibitor release failed"),
                    _ => Ok(Outcome::Success),
                }
            }
        }

        let mut observed = FailingStages { events: Vec::new() };
        let error = workflow(&mut observed, true)
            .await
            .expect_err("operation and both releases fail");
        for stage in [Stage::ReleaseAuthorization, Stage::ReleaseInhibitor] {
            assert_eq!(
                observed
                    .events
                    .iter()
                    .filter(|event| **event == stage)
                    .count(),
                1,
                "{stage:?} must be attempted once despite the other failures"
            );
        }
        assert!(
            !observed.events.contains(&Stage::RebootPrompt),
            "failed operation and cleanup cannot invite reboot"
        );
        let diagnostic = format!("{error:#}");
        for failure in [
            "official package operation failed",
            "authorization release failed",
            "sleep inhibitor release failed",
        ] {
            assert!(
                diagnostic.contains(failure),
                "returned error lost {failure:?}: {diagnostic}"
            );
        }
    }

    #[tokio::test]
    async fn optional_failures_do_not_skip_native_aur_or_boot_verification() {
        for failure in [
            Stage::NativePackage(NativeOmarchyOperation::PruneCache),
            Stage::Snapshot,
            Stage::RestartShell,
            Stage::Mise,
        ] {
            let mut observed = ObservedStages {
                failure: Some(failure),
                ..ObservedStages::default()
            };
            workflow(&mut observed, true)
                .await
                .expect("optional stage permits completion");
            assert!(observed.stages.contains(&Stage::NativeAur));
            assert!(observed.stages.contains(&Stage::VerifyBoot));
            assert_eq!(observed.stages.last(), Some(&Stage::RebootPrompt));
        }
        let mut observed = ObservedStages {
            missing_snapshot: true,
            decline: Some(Stage::MigrationsPending),
            ..ObservedStages::default()
        };
        workflow(&mut observed, true)
            .await
            .expect("no snapshot and no pending migration");
        assert!(!observed.stages.contains(&Stage::RestartShell));
        assert!(!observed.stages.contains(&Stage::Confirm));
    }

    #[tokio::test]
    async fn nested_omarchy_commands_use_the_selected_runtime() -> Result<()> {
        let directory = private_directory();
        let bin = directory.path().join("bin");
        std::fs::create_dir(&bin)?;
        let helper = bin.join("omarchy-fixture-nested");
        let script = "#!/bin/bash\n[[ \"$OMARCHY_PATH/bin/omarchy-fixture-nested\" == \"$0\" ]]\n";
        std::fs::write(&helper, script)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700))?;
        let shell = crate::core::privilege::root_controlled_program_path("bash")?;
        let mut commands = Commands::new(
            false,
            OmarchyRuntime {
                root: directory.path().to_owned(),
                migration_state: directory.path().join("markers"),
            },
        );
        let status = commands
            .run_program(
                &shell,
                &["--noprofile", "--norc", "-c", "omarchy-fixture-nested"],
            )
            .await?;
        assert!(
            status.success(),
            "nested helper was not found in the selected runtime: {status}"
        );
        Ok(())
    }

    #[test]
    fn dev_link_uses_the_literal_path_written_by_omarchy() -> Result<()> {
        let config = r#"export OMARCHY_PATH="/home/dev/checkout with \$ and \"quotes\"""#;
        assert_eq!(
            parse_configured_omarchy_root(config)?,
            Path::new(r#"/home/dev/checkout with $ and "quotes""#),
        );
        for invalid in [
            r#"export OMARCHY_PATH="checkout""#,
            r#"export OMARCHY_PATH="/home/$USER/checkout""#,
            "export OMARCHY_PATH=\"/home/dev\"\ntrue\n",
            "export OMARCHY_PATH=\"/home/dev`true`\"\n",
        ] {
            assert!(parse_configured_omarchy_root(invalid).is_err());
        }
        let invalid = "export OMARCHY_PATH=\"/home/dev\tcheckout\"";
        assert!(
            parse_configured_omarchy_root(invalid)
                .expect_err("a control character must refuse the configured path")
                .to_string()
                .contains("Invalid character in Omarchy dev-link path")
        );
        Ok(())
    }

    #[tokio::test]
    async fn declined_confirmation_has_no_authorization_or_mutating_stages() {
        let mut observed = ObservedStages {
            decline: Some(Stage::Confirm),
            ..ObservedStages::default()
        };
        workflow(&mut observed, false)
            .await
            .expect("declined update");
        assert_eq!(
            observed.stages,
            [Stage::Preflight, Stage::MigrationPreflight, Stage::Confirm]
        );
    }

    #[test]
    fn standard_migration_fixture() {
        if std::env::var_os("OMG_OMARCHY_MIGRATION_FIXTURE").is_none() {
            return;
        }
        assert_eq!(
            crate::config::Settings::load()
                .expect("private standard settings")
                .aur
                .security_profile,
            crate::config::AurSecurityProfile::Standard
        );
        let runtime = OmarchyRuntime {
            root: PathBuf::from(std::env::var_os("OMARCHY_PATH").expect("private migration root")),
            migration_state: PathBuf::from(
                std::env::var_os("OMARCHY_MIGRATION_STATE").expect("private migration state"),
            ),
        };
        let error = runtime
            .check_pending_migrations()
            .expect_err("Standard must refuse a known external AUR helper");
        assert!(
            error.to_string().contains("external package helper"),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn checkout_migration_fixture() {
        let Some(root) = std::env::var_os("OMG_OMARCHY_CHECKOUT_FIXTURE") else {
            return;
        };
        let root = PathBuf::from(root);
        let runtime = OmarchyRuntime {
            root: PathBuf::from(std::env::var_os("OMARCHY_PATH").expect("private checkout root")),
            migration_state: PathBuf::from(
                std::env::var_os("OMARCHY_MIGRATION_STATE").expect("private checkout state"),
            ),
        };
        let commands = Commands::new(false, runtime);
        if let Ok(variable) = std::env::var("OMG_OMARCHY_EMPTY_VARIABLE_FIXTURE") {
            let error = commands
                .runtime
                .check_pending_migrations()
                .expect_err("explicitly empty migration paths must fail preflight");
            let diagnostic = error.to_string();
            assert!(
                diagnostic.contains(&variable) && diagnostic.contains("non-empty"),
                "{error:#}"
            );
            assert!(
                !root.join("executed").exists(),
                "invalid migration paths must not execute checkout programs"
            );
            return;
        }
        commands
            .runtime
            .check_pending_migrations()
            .expect("user checkout migration data must pass preflight");
        std::fs::write(
            root.join("migrations/0002.sh"),
            "omarchy-pkg-aur-add brave-origin-bin\n",
        )
        .expect("inert external helper migration");
        let error = commands
            .runtime
            .check_pending_migrations()
            .expect_err("user checkout must still refuse external AUR migrations");
        assert!(
            error.to_string().contains("external package helper"),
            "{error:#}"
        );
        assert!(
            !root.join("executed").exists(),
            "migration preflight must not execute checkout programs"
        );
    }

    #[test]
    fn user_checkout_migration_data_passes_preflight_without_executing_checkout_programs() {
        use std::os::unix::fs::PermissionsExt;
        let owner = private_directory();
        let root = owner.path().join("omarchy");
        let markers = owner.path().join("markers");
        for path in [root.join("migrations"), root.join("bin"), markers.clone()] {
            std::fs::create_dir_all(path).expect("private checkout directories");
        }
        std::fs::write(
            root.join("migrations/0001.sh"),
            "echo native configuration\n",
        )
        .expect("inert native migration");
        let executable = root.join("bin/omarchy-migrate");
        std::fs::write(
            &executable,
            "#!/bin/sh\nprintf executed > \"$OMARCHY_PATH/executed\"\nexit 88\n",
        )
        .expect("checkout executable sentinel");
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))
            .expect("user checkout executable permissions");
        for empty_variable in [None, Some("OMARCHY_PATH"), Some("OMARCHY_MIGRATION_STATE")] {
            let mut command =
                std::process::Command::new(std::env::current_exe().expect("test executable"));
            command
                .args([
                    "--exact",
                    "cli::packages::update::omarchy::tests::checkout_migration_fixture",
                    "--nocapture",
                ])
                .current_dir(owner.path())
                .env("OMG_OMARCHY_CHECKOUT_FIXTURE", &root)
                .env("OMARCHY_PATH", &root)
                .env("OMARCHY_MIGRATION_STATE", &markers)
                .env_remove("OMG_OMARCHY_EMPTY_VARIABLE_FIXTURE");
            if let Some(variable) = empty_variable {
                command
                    .env("OMG_OMARCHY_EMPTY_VARIABLE_FIXTURE", variable)
                    .env(variable, "");
            }
            let output = command
                .output()
                .expect("isolated checkout migration preflight");
            fixture_success(&output, format_args!("empty variable {empty_variable:?}: "))
                .expect("owned fixture must succeed");
        }
    }

    #[test]
    fn standard_updates_refuse_pending_external_aur_helpers() {
        let owner = private_directory();
        let root = owner.path().join("omarchy");
        let migrations = root.join("migrations");
        let markers = owner.path().join("markers");
        let config = owner.path().join("config");
        for path in [&migrations, &markers, &config] {
            std::fs::create_dir_all(path).expect("private migration directories");
        }
        std::fs::write(
            migrations.join("0001.sh"),
            "omarchy-pkg-aur-add brave-origin-bin\n",
        )
        .expect("inert known external helper payload");
        std::fs::write(
            config.join("config.toml"),
            toml::to_string(&crate::config::Settings::default())
                .expect("serialize Standard config"),
        )
        .expect("private Standard config");
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "cli::packages::update::omarchy::tests::standard_migration_fixture",
                "--nocapture",
            ])
            .env("OMG_OMARCHY_MIGRATION_FIXTURE", "1")
            .env("OMG_CONFIG_DIR", config)
            .env("OMARCHY_PATH", root)
            .env("OMARCHY_MIGRATION_STATE", markers)
            .output()
            .expect("isolated Standard migration admission test");
        fixture_success(
            &output,
            format_args!("Standard migration admission failed: "),
        )
        .expect("owned fixture must succeed");
    }

    fn native_package_migration_fixtures() -> [(&'static str, &'static str); 3] {
        [
            (
                "1794518371.sh",
                r#"echo "Install xrandr so Wine tray menus open at the pointer"

# omarchy-tray-context-menu reads Xwayland's monitor layout with xrandr to
# place a Wine app's own tray menu where it was right-clicked.
omarchy-pkg-add xorg-xrandr
"#,
            ),
            (
                "1794675791.sh",
                r#"echo "Give the HP OmniBook 3 working speakers and microphones"

# See install/hardware/hp/fix-hp-omnibook-3-speakers.sh. The sound card comes
# with linux-omarchy-dtbs' OmniBook 3 tree, so it comes up from the next boot.
# Migrations run once per user, so a later user finds the package installed
# and leaves the machine as it is.
if ! omarchy-hw-aarch64-qualcomm || ! omarchy-hw-match "OmniBook 3 Laptop" || omarchy-pkg-present hp-omnibook-3-audio; then
  exit 0
fi

omarchy-pkg-add hp-omnibook-3-audio
omarchy-state set reboot-required
"#,
            ),
            (
                "1794774234.sh",
                r#"echo "Replace imv and mpv with Omaview"

omarchy-pkg-add omaview

# Omarchy's own Image Viewer (imv) and Media Player (mpv) launchers give way to
# Omaview's Media Viewer. Only a copy still as Omarchy shipped it goes, so one
# the user changed, or linked from their dotfiles, stays theirs.
applications="$HOME/.local/share/applications"
for entry in imv.desktop mpv.desktop; do
  file="$applications/$entry"
  [[ -f $file && ! -L $file ]] || continue
  case $(sha256sum <"$file") in
    120d30326a77e1f23d050e52293d0acf1aeb9499bf9cd47b93996d6e2be99480* | \
      a7a75999f161c6a409ff4c5da26ad9c79fc1ffdd4e633aac87f972ad72fc85d4* | \
      d105a16b60ecc1c67f6cc37e5bb7831ca8a08d0e602cb64dd4a1386703362385* | \
      9844e9d22d1b4b9801965afea1eb250103cfc6f12e6e62e542ac47abd4b8094d*)
      rm -f "$file"
      ;;
  esac
done
if [[ -d $applications ]]; then
  update-desktop-database "$applications"
fi

# imv and mpv-mpris go. mpv stays, as Omarchy's wallpaper engine, owe, plays
# video wallpapers through it. A mimeapps.list line naming imv.desktop stops
# resolving, and Omarchy's default, Omaview, opens those files instead.
omarchy-pkg-drop imv mpv-mpris
"#,
            ),
        ]
    }

    #[test]
    fn deployed_package_migrations_have_native_equivalents() {
        let owner = private_directory();
        let migrations = owner.path().join("migrations");
        let markers = owner.path().join("markers");
        std::fs::create_dir(&migrations).expect("migration directory");
        for (name, contents) in native_package_migration_fixtures() {
            std::fs::write(migrations.join(name), contents).expect("deployed migration fixture");
        }
        ensure_migrations_use_native_aur(&migrations, &markers)
            .expect("all exact deployed scripts must use native package equivalents");
        assert!(!markers.exists(), "preflight must not claim completion");
    }

    #[test]
    fn media_viewer_migration_keeps_custom_and_linked_launchers() -> Result<()> {
        let owner = private_directory();
        let applications = owner.path().join("applications");
        assert!(!remove_shipped_media_launchers(&applications, &[])?);
        std::fs::create_dir(&applications)?;
        let imv = applications.join("imv.desktop");
        let mpv = applications.join("mpv.desktop");
        let dotfile = owner.path().join("mpv.desktop");
        let shipped = "unmodified vendor launch command\n";
        let digest = hex::encode(migration_digest(shipped));
        std::fs::write(&imv, shipped)?;
        std::fs::write(&mpv, "modified launcher\n")?;
        assert!(remove_shipped_media_launchers(&applications, &[&digest])?);
        assert!(!imv.exists());
        assert_eq!(std::fs::read_to_string(&mpv)?, "modified launcher\n");
        std::fs::remove_file(&mpv)?;
        std::fs::write(&dotfile, shipped)?;
        std::os::unix::fs::symlink(&dotfile, &mpv)?;
        assert!(remove_shipped_media_launchers(&applications, &[&digest])?);
        assert_eq!(std::fs::read_link(&mpv)?, dotfile);
        assert_eq!(std::fs::read_to_string(dotfile)?, shipped);
        Ok(())
    }

    #[test]
    fn media_launcher_cleanup_refuses_unreadable_locations_and_keeps_non_files() -> Result<()> {
        let owner = private_directory();
        let applications = owner.path().join("applications");
        std::fs::write(&applications, "not a directory")?;
        assert!(!remove_shipped_media_launchers(&applications, &[])?);
        assert!(
            remove_shipped_media_launchers(&applications.join("nested"), &[])
                .expect_err("path beneath a file must fail")
                .to_string()
                .contains("Cannot inspect the desktop application directory")
        );

        std::fs::remove_file(&applications)?;
        std::fs::create_dir(&applications)?;
        let launcher = applications.join("imv.desktop");
        std::fs::create_dir(&launcher)?;
        assert!(remove_shipped_media_launchers(&applications, &[])?);
        assert!(launcher.is_dir());
        std::fs::remove_dir(&launcher)?;

        let socket = std::os::unix::net::UnixListener::bind(&launcher)?;
        assert!(
            remove_shipped_media_launchers(&applications, &[])
                .expect_err("a launcher socket must not be opened")
                .to_string()
                .contains("Cannot inspect imv.desktop")
        );
        drop(socket);
        Ok(())
    }

    #[test]
    fn media_launcher_cleanup_reports_a_matching_launcher_it_cannot_remove() -> Result<()> {
        const TEST: &str = "cli::packages::update::omarchy::tests::media_launcher_cleanup_reports_a_matching_launcher_it_cannot_remove";
        if crate::config::Settings::rerun_test_unprivileged(TEST) {
            return Ok(());
        }
        use std::os::unix::fs::PermissionsExt;

        let owner = private_directory();
        let applications = owner.path().join("applications");
        std::fs::create_dir(&applications)?;
        let launcher = applications.join("imv.desktop");
        let shipped = "vendor image viewer\n";
        std::fs::write(&launcher, shipped)?;
        let digest = hex::encode(migration_digest(shipped));
        std::fs::set_permissions(&applications, std::fs::Permissions::from_mode(0o500))?;
        let result = remove_shipped_media_launchers(&applications, &[&digest]);
        std::fs::set_permissions(&applications, std::fs::Permissions::from_mode(0o700))?;

        let error = result.expect_err("the read-only directory must prevent removing the launcher");
        assert_eq!(
            error.to_string(),
            "Cannot remove the old Omarchy launcher imv.desktop"
        );
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(std::io::ErrorKind::PermissionDenied)
        );
        assert_eq!(std::fs::read_to_string(launcher)?, shipped);
        Ok(())
    }

    #[test]
    fn native_package_stage_refuses_malformed_security_policy_before_launch() -> Result<()> {
        const TEST: &str = "cli::packages::update::omarchy::tests::native_package_stage_refuses_malformed_security_policy_before_launch";
        if crate::core::testing::run_isolated_test(TEST)
            || crate::config::Settings::rerun_test_unprivileged(TEST)
        {
            return Ok(());
        }

        let owner = private_directory();
        let policy = "require_pgp = 'not-a-boolean'\n";
        std::fs::write(owner.path().join("policy.toml"), policy)
            .expect("write invalid policy fixture");
        let runtime = OmarchyRuntime {
            root: owner.path().to_path_buf(),
            migration_state: owner.path().join("markers"),
        };
        let executor = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let mut commands = Commands::new(false, runtime);
        let result = temp_env::with_var("OMG_CONFIG_DIR", Some(owner.path()), || {
            executor
                .block_on(commands.run_native_package(NativeOmarchyOperation::InstallMediaViewer))
        });
        let error = result.expect_err("malformed policy must refuse the native package stage");
        assert!(
            error
                .downcast_ref::<crate::core::security::policy::PolicyError>()
                .is_some()
        );
        assert!(
            commands.active.is_none(),
            "no subprocess may launch before policy admission"
        );
        Ok(())
    }

    #[tokio::test]
    async fn native_media_migration_removes_legacy_packages_only_after_install_and_refresh()
    -> Result<()> {
        use NativeOmarchyOperation::{InstallMediaViewer, RemoveLegacyMediaViewers};

        let owner = private_directory();
        let home = owner.path().join("home");
        let applications = home.join(".local/share/applications");
        for (present, updater, failure, expected) in [
            (
                false,
                "true",
                Some(InstallMediaViewer),
                &[InstallMediaViewer][..],
            ),
            (
                false,
                "false",
                None,
                &[InstallMediaViewer, RemoveLegacyMediaViewers][..],
            ),
            (true, "false", None, &[InstallMediaViewer][..]),
            (
                true,
                "true",
                None,
                &[InstallMediaViewer, RemoveLegacyMediaViewers][..],
            ),
        ] {
            if present {
                std::fs::create_dir_all(&applications)?;
            }
            let runtime = OmarchyRuntime {
                root: owner.path().to_path_buf(),
                migration_state: owner.path().join("markers"),
            };
            let mut commands = Commands::new(false, runtime);
            commands.native_fixture = Some(NativeMigrationFixture {
                operations: Vec::new(),
                failure,
                desktop_database_program: updater,
            });
            let result = commands
                .run_native_migration(NativeMigration::MediaViewer, Some(home.clone()))
                .await;
            assert_eq!(
                result.is_ok(),
                failure.is_none() && (!present || updater == "true")
            );
            assert_eq!(
                commands
                    .native_fixture
                    .expect("native fixture is retained")
                    .operations,
                expected
            );
        }
        Ok(())
    }

    #[test]
    fn native_migration_equivalents_require_the_exact_name_and_contents() {
        let owner = private_directory();
        let migrations = owner.path().join("migrations");
        let markers = owner.path().join("markers");
        std::fs::create_dir(&migrations).expect("migration directory");
        for (name, contents) in native_package_migration_fixtures() {
            for (filename, text) in [
                (name, format!("{contents}\n")),
                ("other.sh", contents.to_owned()),
                (name, format!("{contents}omarchy-pkg-add extra-package\n")),
            ] {
                let path = migrations.join(filename);
                std::fs::write(&path, text).expect("changed migration");
                ensure_migrations_use_native_aur(&migrations, &markers)
                    .expect_err("a changed or renamed package script has no native equivalent");
                std::fs::remove_file(path).expect("remove changed migration");
            }
        }
        assert!(!markers.exists());
    }

    #[tokio::test]
    async fn native_migration_plan_preserves_order_and_retries_only_unfinished_actions()
    -> Result<()> {
        struct Recorder {
            calls: Vec<String>,
            fail: bool,
        }
        impl MigrationExecutor for Recorder {
            async fn execute_migration(&mut self, migration: &PendingMigration) -> Result<()> {
                self.calls.push(
                    migration
                        .path
                        .file_name()
                        .expect("migration name")
                        .to_string_lossy()
                        .into_owned(),
                );
                anyhow::ensure!(
                    !self.fail || migration.native != Some(NativeMigration::OmnibookAudio),
                    "fixture installation refused"
                );
                Ok(())
            }
        }
        let owner = private_directory();
        let migrations = owner.path().join("migrations");
        let markers = owner.path().join("markers");
        std::fs::create_dir(&migrations)?;
        for (name, contents) in native_package_migration_fixtures().into_iter().rev() {
            std::fs::write(migrations.join(name), contents)?;
        }
        for name in ["9999999999.sh", "0000000000.sh"] {
            std::fs::write(migrations.join(name), "echo configuration\n")?;
        }
        let plan = pending_migrations(&migrations, &markers)?;
        let mut recorder = Recorder {
            calls: Vec::new(),
            fail: true,
        };
        let error = run_migration_plan(&plan, &markers, &mut recorder)
            .await
            .expect_err("failed package action stays pending");
        assert!(error.to_string().contains("fixture installation refused"));
        assert_eq!(
            recorder.calls,
            ["0000000000.sh", "1794518371.sh", "1794675791.sh"]
        );
        assert!(markers.join("0000000000.sh").is_file());
        assert!(markers.join("1794518371.sh").is_file());
        assert!(!markers.join("1794675791.sh").exists());
        assert!(!markers.join("1794774234.sh").exists());
        assert!(!markers.join("9999999999.sh").exists());
        recorder.calls.clear();
        recorder.fail = false;
        run_migration_plan(&plan, &markers, &mut recorder).await?;
        assert_eq!(
            recorder.calls,
            ["1794675791.sh", "1794774234.sh", "9999999999.sh"]
        );
        assert!(pending_migrations(&migrations, &markers)?.is_empty());
        recorder.calls.clear();
        run_migration_plan(&plan, &markers, &mut recorder).await?;
        assert!(
            recorder.calls.is_empty(),
            "completed migrations are not repeated"
        );
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    #[tokio::test]
    async fn published_qualcomm_migrations_are_inapplicable_only_on_x86_64() -> Result<()> {
        let owner = private_directory();
        let migrations = owner.path().join("migrations");
        let markers = owner.path().join("markers");
        std::fs::create_dir(&migrations)?;
        let mut commands = Commands::new(
            false,
            OmarchyRuntime {
                root: owner.path().to_path_buf(),
                migration_state: markers.clone(),
            },
        );
        commands.native_fixture = Some(NativeMigrationFixture {
            operations: Vec::new(),
            failure: None,
            desktop_database_program: "false",
        });
        for (name, script) in [
            (
                "1794909082.sh",
                r#"echo "Show the Samsung Galaxy Book4 Edge 14's disk unlock prompt and add its keyboard and Bluetooth support"

# See install/hardware/samsung/galaxy-book4-edge-14.sh. The initramfs hook and
# the kernel command line are in the boot image, so they take a rebuild. The
# marker records the rebuild as owed before the setup runs, so a retry rebuilds
# even when the files are already there.
if ! omarchy-hw-aarch64-qualcomm || ! omarchy-hw-match-device-tree samsung,galaxy-book4-edge-14; then
  exit 0
fi

drop_in=/etc/limine-entry-tool.d/samsung-galaxy-book4-edge-14.conf
hook=/etc/initcpio/install/samsung-galaxy-book4-edge-14
rebuild_pending=/var/lib/omarchy/migrations/1794909082-rebuild-pending
if [[ -e $rebuild_pending ]] || [[ ! -f $hook ]] ||
  ! grep -q 'usbcore.autosuspend=-1' "$drop_in" 2>/dev/null ||
  omarchy-pkg-missing samsung-galaxy-book4-edge-14-support; then
  sudo install -Dm644 /dev/null "$rebuild_pending" || exit 1
  sudo env PATH="$PATH" OMARCHY_PATH="$OMARCHY_PATH" bash -euo pipefail -c '
    source "$OMARCHY_PATH/install/hardware/samsung/galaxy-book4-edge-14.sh"
  '
fi

if [[ -e $rebuild_pending ]]; then
  rebuild_log=$(mktemp)
  trap 'rm -f "$rebuild_log"' EXIT
  sudo limine-mkinitcpio 2>&1 | tee "$rebuild_log"

  # limine-mkinitcpio reports a kernel it could not rebuild and still exits 0.
  if grep -q 'mkinitcpio failed for kernel' "$rebuild_log"; then
    echo "A boot image was not rebuilt. Fix the error above, then run omarchy-migrate again before rebooting." >&2
    exit 1
  fi

  # Ask for the reboot before clearing the marker, so a run cut short in
  # between still asks on the next one.
  omarchy-state set reboot-required
  sudo rm -f "$rebuild_pending"
fi
"#,
            ),
            (
                "1795274792.sh",
                r#"echo "Show the disk unlock prompt on Snapdragon X laptops"

# See install/hardware/qualcomm/hamoa-display.sh. The prompt needs the display
# chain in the boot image, so it takes a rebuild. The Surface Laptop 7 13.8"
# needs its keyboard there as well, which microsoft/surface-laptop-7.sh adds
# and no earlier migration ran for it. A machine-wide marker, written only
# after a rebuild, records that this one is done, and a retry after a failed
# rebuild runs the setup and the rebuild again.
if ! omarchy-hw-aarch64-qualcomm || ! omarchy-hw-match-device-tree qcom,x1e80100 qcom,x1p42100; then
  exit 0
fi

done_marker=/var/lib/omarchy/migrations/1795274792-done
if [[ -e $done_marker ]]; then
  exit 0
fi

sudo env PATH="$PATH" OMARCHY_PATH="$OMARCHY_PATH" bash -euo pipefail -c '
  source "$OMARCHY_PATH/install/hardware/qualcomm/hamoa-display.sh"
  if omarchy-hw-match-device-tree microsoft,romulus13; then
    source "$OMARCHY_PATH/install/hardware/microsoft/surface-laptop-7.sh"
  fi
' || exit 1

rebuild_log=$(mktemp)
trap 'rm -f "$rebuild_log"' EXIT
sudo limine-mkinitcpio 2>&1 | tee "$rebuild_log"

# limine-mkinitcpio reports a kernel it could not rebuild and still exits 0.
if grep -q 'mkinitcpio failed for kernel' "$rebuild_log"; then
  echo "A boot image was not rebuilt. Fix the error above, then run omarchy-migrate again before rebooting." >&2
  exit 1
fi

sudo install -Dm644 /dev/null "$done_marker"
omarchy-state set reboot-required
"#,
            ),
        ] {
            let path = migrations.join(name);
            std::fs::write(&path, script)?;
            let plan = pending_migrations(&migrations, &markers)?;
            assert_eq!(plan.len(), 1);
            let migration = plan[0].native.expect("published hardware migration");
            assert_eq!(migration, NativeMigration::SkipQualcommHardware);
            assert!(!markers.exists(), "preflight must not claim completion");
            commands.run_native_migration(migration, None).await?;
            assert!(
                commands.active.is_none()
                    && commands
                        .native_fixture
                        .as_ref()
                        .unwrap()
                        .operations
                        .is_empty(),
                "x86_64 requires no hardware or package action"
            );

            let arm_error = qualcomm_migration_for_machine("aarch64".as_ref(), &path)
                .expect_err("the hardware update needs a native ARM implementation");
            assert!(arm_error.to_string().contains("native ARM equivalent"));
            std::fs::write(&path, format!("{script}# modified\n"))?;
            let changed_error = pending_migrations(&migrations, &markers)
                .expect_err("the published filename cannot authorize changed bytes");
            assert!(changed_error.to_string().contains("reviewed script"));
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn invalid_migration_state_directory_prevents_every_action() -> Result<()> {
        struct Recorder {
            calls: usize,
        }
        impl MigrationExecutor for Recorder {
            async fn execute_migration(&mut self, _migration: &PendingMigration) -> Result<()> {
                self.calls += 1;
                Ok(())
            }
        }
        let owner = private_directory();
        let migrations = owner.path().join("migrations");
        let state = owner.path().join("state-file");
        std::fs::create_dir(&migrations)?;
        std::fs::write(migrations.join("0001.sh"), "echo configuration\n")?;
        let plan = pending_migrations(&migrations, &state)?;
        std::fs::write(&state, "preserve state file\n")?;
        assert!(pending_migrations(&migrations, &state).is_err());
        let mut executor = Recorder { calls: 0 };
        run_migration_plan(&plan, &state, &mut executor)
            .await
            .expect_err("state must be writable before package/configuration actions");
        assert_eq!(
            executor.calls, 0,
            "invalid state must not permit a partial update"
        );
        assert_eq!(std::fs::read_to_string(&state)?, "preserve state file\n");
        std::fs::remove_file(&state)?;
        let marker = state.join("0001.sh");
        std::fs::create_dir_all(&marker)?;
        assert!(pending_migrations(&migrations, &state).is_err());
        assert!(
            run_migration_plan(&plan, &state, &mut executor)
                .await
                .is_err()
        );
        assert_eq!(executor.calls, 0);
        std::fs::remove_dir(&marker)?;
        std::os::unix::fs::symlink(migrations.join("0001.sh"), &marker)?;
        assert!(pending_migrations(&migrations, &state).is_err());
        assert!(
            run_migration_plan(&plan, &state, &mut executor)
                .await
                .is_err()
        );
        assert_eq!(executor.calls, 0);
        std::fs::remove_file(&marker)?;
        run_migration_plan(&plan, &state, &mut executor).await?;
        assert_eq!(
            executor.calls, 1,
            "repairing state permits exactly one action"
        );
        assert!(state.join("0001.sh").is_file());
        run_migration_plan(&plan, &state, &mut executor).await?;
        assert_eq!(executor.calls, 1, "the repaired migration remains complete");
        Ok(())
    }

    #[tokio::test]
    async fn native_migration_commands_reject_untrusted_inventory_without_spawning() -> Result<()> {
        let owner = private_directory();
        let runtime = OmarchyRuntime {
            root: owner.path().join("runtime"),
            migration_state: owner.path().join("markers"),
        };
        std::fs::create_dir(&runtime.root)?;
        std::fs::write(runtime.root.join("migrations"), "invalid directory\n")?;
        let mut commands = Commands::new(true, runtime);
        let error = commands
            .execute(Stage::Migrations)
            .await
            .expect_err("invalid inventory");
        assert!(format!("{error:#}").contains("Cannot inspect pending Omarchy migrations"));
        let script = owner.path().join("0001.sh");
        std::fs::write(&script, "echo must-not-run > observed\n")?;
        let migration = PendingMigration {
            path: script,
            digest: migration_digest("echo must-not-run > observed\n"),
            native: None,
        };
        let error = commands
            .execute_migration(&migration)
            .await
            .expect_err("user-owned runtime");
        assert!(format!("{error:#}").contains("root-controlled"));
        assert!(commands.active.is_none());
        assert!(!owner.path().join("observed").exists());
        assert!(!owner.path().join("markers").exists());
        Ok(())
    }

    #[tokio::test]
    async fn migration_source_changes_never_create_a_completion_marker() -> Result<()> {
        struct ChangingExecutor {
            calls: usize,
            rewrite: bool,
        }
        impl MigrationExecutor for ChangingExecutor {
            async fn execute_migration(&mut self, migration: &PendingMigration) -> Result<()> {
                self.calls += 1;
                if self.rewrite {
                    std::fs::write(&migration.path, "echo changed during execution\n")?;
                }
                Ok(())
            }
        }
        let owner = private_directory();
        let migrations = owner.path().join("migrations");
        let markers = owner.path().join("markers");
        std::fs::create_dir(&migrations)?;
        let path = migrations.join("0001.sh");
        std::fs::write(&path, "echo initial\n")?;
        let plan = pending_migrations(&migrations, &markers)?;
        let mut executor = ChangingExecutor {
            calls: 0,
            rewrite: true,
        };
        std::fs::write(&path, "echo changed before execution\n")?;
        let error = run_migration_plan(&plan, &markers, &mut executor)
            .await
            .expect_err("changed preflight source");
        assert!(error.to_string().contains("changed after preflight"));
        assert_eq!(executor.calls, 0);
        let plan = pending_migrations(&migrations, &markers)?;
        let error = run_migration_plan(&plan, &markers, &mut executor)
            .await
            .expect_err("changed running source");
        assert!(error.to_string().contains("changed during execution"));
        assert_eq!(executor.calls, 1);
        assert!(
            !markers.join("0001.sh").exists(),
            "neither changed script is marked complete"
        );
        let repaired = pending_migrations(&migrations, &markers)?;
        executor.rewrite = false;
        run_migration_plan(&repaired, &markers, &mut executor).await?;
        assert_eq!(
            executor.calls, 2,
            "freshly reviewed source may complete once"
        );
        assert!(markers.join("0001.sh").is_file());
        run_migration_plan(&repaired, &markers, &mut executor).await?;
        assert_eq!(
            executor.calls, 2,
            "completed repaired migration is not repeated"
        );
        Ok(())
    }

    #[test]
    fn known_external_aur_migrations_are_refused_until_marked_complete() {
        let owner = private_directory();
        let migrations = owner.path().join("migrations");
        let markers = owner.path().join("markers");
        std::fs::create_dir(&migrations).expect("migration directory");
        std::fs::create_dir(&markers).expect("marker directory");
        std::fs::write(migrations.join("0001.sh"), "echo native configuration\n")
            .expect("inert migration");
        ensure_migrations_use_native_aur(&migrations, &markers).expect("ordinary vendor migration");
        for command in [
            "omarchy-pkg-aur-add brave-origin-bin\n",
            "yay -Sua\n",
            "aura -Au\n",
            "paru -Sua\n",
            "sudo pacman -Syu\n",
            "pacman-key --populate\n",
            "paccache -rk2\n",
            "omarchy-pkg-add package\n",
            "omarchy-pkg-drop package\n",
            "omarchy-pkg-present package\n",
            "omarchy-pkg-missing package\n",
        ] {
            std::fs::write(migrations.join("0002.sh"), command)
                .expect("inert helper-bearing migration");
            let error = ensure_migrations_use_native_aur(&migrations, &markers)
                .expect_err("known external AUR helper");
            assert!(error.to_string().contains("0002.sh"));
        }
        std::fs::write(markers.join("0002.sh"), b"").expect("upstream completion marker");
        ensure_migrations_use_native_aur(&migrations, &markers)
            .expect("completed migration is not rerun");
        ensure_migrations_use_native_aur(&owner.path().join("absent"), &markers)
            .expect("no migrations");
        std::fs::write(
            migrations.join("0003.sh"),
            vec![b'x'; MAX_MIGRATION_BYTES as usize + 1],
        )
        .expect("oversized inert payload");
        assert!(ensure_migrations_use_native_aur(&migrations, &markers).is_err());
    }

    #[test]
    fn pending_migration_helper_names_do_not_depend_on_shell_spacing() -> Result<()> {
        let owner = private_directory();
        let migrations = owner.path().join("migrations");
        let state = owner.path().join("markers");
        std::fs::create_dir(&migrations)?;
        let source = migrations.join("0001.sh");
        for contents in [
            "aura",
            "paru",
            "yay",
            "aura\n",
            "paru\n",
            "yay\t-Syu\n",
            "aura\t-Au\n",
            "paru\t-Sua\n",
            "sudo /usr/bin/yay\n",
            "\"/usr/bin/aura\" -Au\n",
            "'paru' -Sua\n",
            "yay;-Sua\n",
            "$(aura)\n",
            "exec yay\r\n",
        ] {
            std::fs::write(&source, contents)?;
            let result = pending_migrations(&migrations, &state);
            assert!(
                result.is_err(),
                "external helper must be refused: {contents:?}"
            );
            assert_eq!(std::fs::read_to_string(&source)?, contents);
            assert!(
                !state.exists(),
                "inspection must not create completion markers"
            );
        }
        for contents in [
            "echo 'railway configuration'\n",
            "printf 'aurora'\n",
            "echo not_yay_helper\n",
        ] {
            std::fs::write(&source, contents)?;
            let pending = pending_migrations(&migrations, &state)?;
            assert_eq!(
                pending.len(),
                1,
                "unrelated words are not package helper names"
            );
            assert_eq!(pending[0].native, None);
        }
        Ok(())
    }

    #[test]
    fn coordination_refuses_aliases_writable_files_and_replaced_names() {
        use std::os::unix::fs::PermissionsExt;
        let owner = private_directory();
        let path = owner.path().join("update.lock");
        let original = open_owned_file(&path).expect("owned lock");
        original.try_lock().expect("first updater");
        assert!(
            open_owned_file(&path)
                .expect("same lock inode")
                .try_lock()
                .is_err()
        );
        let displaced = owner.path().join("displaced");
        std::fs::rename(&path, &displaced).expect("private replacement fault");
        std::fs::write(&path, b"replacement").expect("replacement inode");
        assert!(validate_file(&original, &path).is_err());
        std::fs::remove_file(&path).expect("remove replacement");
        std::os::unix::fs::symlink(&displaced, &path).expect("private alias");
        assert!(open_owned_file(&path).is_err());
        std::fs::remove_file(&path).expect("remove symlink");
        std::fs::hard_link(&displaced, &path).expect("private hardlink");
        assert!(open_owned_file(&path).is_err());
        std::fs::remove_file(&path).expect("remove hardlink");
        std::fs::rename(&displaced, &path).expect("restore original name");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))
            .expect("private mode fault");
        assert!(open_owned_file(&path).is_err());
        assert!(open_owned_file(&owner.path().join("missing/file")).is_err());
    }

    #[test]
    fn migration_inventory_errors_cannot_admit_an_uninspected_update() {
        let owner = private_directory();
        let inventory = owner.path().join("inventory");
        let markers = owner.path().join("markers");
        std::fs::write(&inventory, b"not a directory").expect("invalid inventory fixture");
        let error = ensure_migrations_use_native_aur(&inventory, &markers)
            .expect_err("a non-directory inventory must fail closed");
        assert!(
            error
                .to_string()
                .contains("Cannot inspect pending Omarchy migrations")
        );
        assert!(error.downcast_ref::<std::io::Error>().is_some());
    }

    #[test]
    fn migration_preflight_ignores_non_scripts_but_refuses_unreadable_scripts() {
        let owner = private_directory();
        let inventory = owner.path().join("migrations");
        let markers = owner.path().join("markers");
        std::fs::create_dir(&inventory).expect("private migration inventory");
        for name in ["README", "notes.txt", "0001.SH"] {
            std::fs::write(inventory.join(name), b"yay -Sua\n")
                .expect("non-script helper documentation");
        }
        ensure_migrations_use_native_aur(&inventory, &markers)
            .expect("non-shell entries are not pending migrations");
        let script = inventory.join("0002.sh");
        std::fs::create_dir(&script).expect("directory masquerading as a script");
        let error = ensure_migrations_use_native_aur(&inventory, &markers)
            .expect_err("a shell migration must be a regular file");
        assert!(error.to_string().contains("0002.sh"));
        std::fs::remove_dir(&script).expect("retire private directory fixture");
        std::os::unix::fs::symlink(owner.path().join("absent"), &script)
            .expect("dangling migration link");
        let error = ensure_migrations_use_native_aur(&inventory, &markers)
            .expect_err("missing migration contents must fail closed");
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .expect("symlink refusal")
                .raw_os_error(),
            Some(nix::libc::ELOOP)
        );
        std::fs::remove_file(&script).expect("retire dangling link");
        std::fs::write(&script, [0xff, 0xfe]).expect("non-UTF8 shell contents");
        let error = ensure_migrations_use_native_aur(&inventory, &markers)
            .expect_err("uninspectable shell contents must fail closed");
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .expect("decoding error")
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn authorization_worker_failure_does_not_prevent_cleanup_or_reuse() {
        let mut commands = Commands::new(false, transport_runtime());
        let worker = tokio::spawn(async { panic!("isolated authorization worker failure") });
        tokio::time::timeout(Duration::from_secs(5), async {
            while !worker.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("worker failure is observable before cleanup");
        commands.authorization = Some(worker);
        commands
            .cleanup()
            .await
            .expect("panicked worker is released");
        commands
            .cleanup()
            .await
            .expect("cleanup remains idempotent");
        let shell =
            crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
        assert!(
            commands
                .run_program(&shell, &["-c", "exit 0"])
                .await
                .expect("next inert stage can run after worker failure")
                .success()
        );
        assert!(commands.authorization.is_none());
    }

    #[tokio::test]
    async fn auto_reaped_stage_wait_error_fixture() {
        use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};

        if std::env::var_os("OMG_OMARCHY_AUTOREAP_FIXTURE").is_none() {
            return;
        }
        let owner = private_directory();
        let marker = owner.path().join("stage-pid");
        let program =
            crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
        let primer =
            crate::core::privilege::root_controlled_program_path("true").expect("system true");
        assert!(
            Command::new(primer)
                .status()
                .await
                .expect("prime and reap Tokio's process driver")
                .success()
        );

        // SAFETY: this exact-test subprocess has reaped its sole child before
        // changing SIGCHLD. No parent test process changes signal disposition.
        // Keeping Tokio's registered handler lets its signal reaper wake while
        // SA_NOCLDWAIT makes the kernel reap the next inert child automatically.
        #[expect(
            unsafe_code,
            reason = "isolated child exercises real kernel auto-reaping"
        )]
        let previous = unsafe {
            let previous = sigaction(
                Signal::SIGCHLD,
                &SigAction::new(SigHandler::SigIgn, SaFlags::empty(), SigSet::empty()),
            )
            .expect("save isolated fixture SIGCHLD disposition");
            let autoreap = SigAction::new(
                previous.handler(),
                previous.flags() | SaFlags::SA_NOCLDWAIT,
                previous.mask(),
            );
            sigaction(Signal::SIGCHLD, &autoreap).expect("enable kernel auto-reaping");
            previous
        };
        let mut commands = Commands::new(false, transport_runtime());
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            commands.run_program(
                &program,
                &[
                    "-c",
                    "printf '%s\\n' \"$$\" > \"$1\"",
                    "fixture",
                    marker.to_str().expect("private stage marker path"),
                ],
            ),
        )
        .await;
        // SAFETY: previous is the disposition saved in this same isolated
        // process; the owned inert child has exited or remains owned by cleanup.
        #[expect(unsafe_code, reason = "restore isolated fixture SIGCHLD disposition")]
        let restored = unsafe { sigaction(Signal::SIGCHLD, &previous) };
        let cleanup = commands.cleanup().await;

        restored.expect("restore fixture signal disposition before assertions");
        cleanup.expect("cleanup remains reusable after auto-reaping");
        let error = result
            .expect("auto-reaped stage reports its wait failure promptly")
            .expect_err("the kernel already reaped the stage");
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .expect("actual OS wait failure")
                .raw_os_error(),
            Some(nix::libc::ECHILD),
            "{error:#}"
        );
        let pid: i32 = std::fs::read_to_string(&marker)
            .expect("real stage wrote its own PID")
            .trim()
            .parse()
            .expect("owned inert stage PID");
        assert_eq!(
            nix::sys::wait::waitpid(
                nix::unistd::Pid::from_raw(pid),
                Some(nix::sys::wait::WaitPidFlag::WNOHANG)
            ),
            Err(nix::errno::Errno::ECHILD),
            "kernel auto-reaping left no waitable stage"
        );
        // waitpid can report ECHILD before the kernel detaches an auto-reaped PID.
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut poll = tokio::time::interval(Duration::from_millis(10));
            let mut pid_visible = true;
            while pid_visible {
                poll.tick().await;
                pid_visible = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None)
                    != Err(nix::errno::Errno::ESRCH);
            }
        })
        .await
        .expect("the inert stage no longer exists");
        assert!(
            commands.active.is_none(),
            "cleanup released child ownership"
        );
        let diagnostic = format!("{error:#}");
        assert!(
            diagnostic.contains(&format!("Failed to wait for {}", program.display())),
            "original stage wait context must survive cleanup failure: {diagnostic}"
        );
        assert!(
            diagnostic.contains("Failed to reap"),
            "cleanup's real reaping failure must remain visible: {diagnostic}"
        );
    }

    #[tokio::test]
    async fn auto_reaped_stage_preserves_wait_and_cleanup_errors() {
        let output = tokio::time::timeout(
            Duration::from_secs(15),
            Command::new(std::env::current_exe().expect("test executable"))
                .args([
                    "--exact",
                    "cli::packages::update::omarchy::tests::auto_reaped_stage_wait_error_fixture",
                    "--nocapture",
                ])
                .env("OMG_OMARCHY_AUTOREAP_FIXTURE", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("isolated auto-reaping fixture finishes within its deadline")
        .expect("isolated auto-reaping fixture status");
        fixture_success(&output, format_args!("auto-reaping fixture failed: "))
            .expect("owned fixture must succeed");
    }

    #[tokio::test]
    async fn concurrent_stage_rejection_preserves_the_owned_child() {
        let owner = private_directory();
        let shell =
            crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
        let mut commands = Commands::new(false, transport_runtime());
        let mut first = Command::new(&shell);
        first
            .args(["-c", "exec sleep 30"])
            .process_group(0)
            .kill_on_drop(true);
        commands.start(&mut first).await.expect("owned inert stage");
        let pid = commands
            .active
            .as_ref()
            .and_then(tokio::process::Child::id)
            .expect("owned active child");
        let marker = owner.path().join("unexpected-second-stage");
        let error = commands
            .run_program(
                &shell,
                &[
                    "-c",
                    "printf unexpected > \"$1\"",
                    "fixture",
                    marker.to_str().expect("marker path"),
                ],
            )
            .await
            .expect_err("overlapping stage must be refused");
        assert!(error.to_string().contains("already running"));
        assert!(!marker.exists(), "the rejected stage must never execute");
        assert_eq!(
            commands.active.as_ref().and_then(tokio::process::Child::id),
            Some(pid)
        );
        commands
            .cleanup()
            .await
            .expect("original child still belongs to cleanup");
        assert_eq!(
            nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(i32::try_from(pid).expect("pid")),
                None
            ),
            Err(nix::errno::Errno::ESRCH)
        );
    }

    #[tokio::test]
    async fn terminal_input_pipe_fixture() {
        let Some(root) = std::env::var_os("OMG_OMARCHY_PIPE_FIXTURE") else {
            return;
        };
        let root = PathBuf::from(root);
        let lock = open_owned_file(&root.join("lock")).expect("private pipe lock");
        lock.try_lock().expect("private pipe lease");
        let log = open_owned_file(&root.join("log")).expect("private pipe transcript");
        let shell =
            crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
        if std::env::var_os("OMG_OMARCHY_MISSING_STDIN_FIXTURE").is_some() {
            let _signals = Interruptions::new().expect("register signals before closing stdin");
            nix::unistd::close(nix::libc::STDIN_FILENO)
                .expect("close input only in isolated fixture");
            tokio::time::timeout(
                Duration::from_secs(3),
                execute_logged(
                    &shell,
                    &[
                        "-c",
                        "if IFS= read -r answer; then exit 19; fi; printf 'EOF received\\n'",
                    ],
                    &lock,
                    &log,
                    &transport_runtime(),
                ),
            )
            .await
            .expect("closed stdin must forward EOF instead of stranding the coordinator")
            .expect("coordinator accepts absent input as EOF");
            let transcript =
                std::fs::read_to_string(root.join("log")).expect("absent-input transcript");
            assert!(transcript.contains("EOF received"));
            assert!(transcript.contains("OMG Omarchy update finished: exit status: 0"));
            return;
        }
        execute_logged(
            &shell,
            &["-c", "printf 'Enter value: '; IFS= read -r value; printf 'received:<%s>\\n' \"$value\"; if IFS= read -r extra; then exit 19; fi"],
            &lock,
            &log, &transport_runtime()).await.expect("pipe bytes and EOF reach the owned terminal");
        let transcript = std::fs::read_to_string(root.join("log")).expect("pipe transcript");
        assert!(
            transcript.contains("received:<literal; $(not-a-command) \\tail>"),
            "{transcript}"
        );
        assert!(
            transcript.contains("OMG Omarchy update finished: exit status: 0"),
            "{transcript}"
        );
    }

    #[tokio::test]
    async fn already_closed_input_forwards_eof_to_the_owned_coordinator() {
        let owner = private_directory();
        let output = tokio::time::timeout(
            Duration::from_secs(8),
            Command::new(std::env::current_exe().expect("test executable"))
                .args([
                    "--exact",
                    "cli::packages::update::omarchy::tests::terminal_input_pipe_fixture",
                    "--nocapture",
                ])
                .env("OMG_OMARCHY_PIPE_FIXTURE", owner.path())
                .env("OMG_OMARCHY_MISSING_STDIN_FIXTURE", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("absent input fixture stays bounded")
        .expect("absent input fixture output");
        fixture_success(&output, format_args!("closed-input fixture failed: "))
            .expect("owned fixture must succeed");
    }

    #[tokio::test]
    async fn partial_prompt_is_visible_before_the_terminal_requires_input() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let owner = private_directory();
        let mut child = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "cli::packages::update::omarchy::tests::terminal_input_pipe_fixture",
                "--nocapture",
            ])
            .env("OMG_OMARCHY_PIPE_FIXTURE", owner.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut output = child.stdout.take().context("fixture stdout")?;
        let mut observed = Vec::new();
        let prompt = tokio::time::timeout(Duration::from_secs(2), async {
            let mut buffer = [0_u8; 256];
            loop {
                let count = output.read(&mut buffer).await?;
                anyhow::ensure!(count > 0, "fixture closed output before its prompt");
                observed.extend_from_slice(&buffer[..count]);
                anyhow::ensure!(
                    observed.len() <= 16 * 1024,
                    "fixture output exceeded budget"
                );
                if observed.ends_with(b"Enter value: ") {
                    return Ok::<_, anyhow::Error>(());
                }
            }
        })
        .await;
        finish_fixture_prompt(&mut child, prompt, &observed).await?;
        child
            .stdin
            .take()
            .context("fixture stdin")?
            .write_all(b"literal; $(not-a-command) \\tail\n")
            .await?;
        tokio::time::timeout(Duration::from_secs(5), output.read_to_end(&mut observed))
            .await
            .context("fixture output did not close after its answer")??;
        let result = child.wait_with_output().await?;
        anyhow::ensure!(
            result.status.success(),
            "fixture rejected its literal answer"
        );
        assert!(
            String::from_utf8_lossy(&observed)
                .contains("received:<literal; $(not-a-command) \\tail>")
        );
        Ok(())
    }

    #[tokio::test]
    async fn real_pipe_input_reaches_the_pty_without_shell_interpretation() {
        use tokio::io::AsyncWriteExt;
        let owner = private_directory();
        let mut child = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "cli::packages::update::omarchy::tests::terminal_input_pipe_fixture",
                "--nocapture",
            ])
            .env("OMG_OMARCHY_PIPE_FIXTURE", owner.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("isolated pipe transport fixture");
        let mut input = child.stdin.take().expect("owned pipe input");
        input
            .write_all(b"literal; $(not-a-command) \\tail\n")
            .await
            .expect("write real pipe bytes");
        drop(input);
        let output = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
            .await
            .expect("pipe EOF must not strand the coordinator")
            .expect("pipe fixture status");
        fixture_success(&output, format_args!("pipe fixture failed: "))
            .expect("owned fixture must succeed");
    }

    #[tokio::test]
    async fn terminal_input_socket_fixture() {
        if std::env::var_os("OMG_OMARCHY_SOCKET_FIXTURE").is_none() {
            return;
        }
        let error = terminal_input()
            .err()
            .expect("socket stdin cannot be reopened as terminal input");
        assert!(error.to_string().contains("Cannot open update input"));
        assert!(error.downcast_ref::<std::io::Error>().is_some());
    }

    #[tokio::test]
    async fn unsupported_socket_input_fails_before_launching_a_coordinator() {
        use std::os::fd::OwnedFd;
        let (input, _peer) = std::os::unix::net::UnixStream::pair().expect("private socket pair");
        let descriptor: OwnedFd = input.into();
        let output = tokio::time::timeout(
            Duration::from_secs(5),
            Command::new(std::env::current_exe().expect("test executable"))
                .args([
                    "--exact",
                    "cli::packages::update::omarchy::tests::terminal_input_socket_fixture",
                    "--nocapture",
                ])
                .env("OMG_OMARCHY_SOCKET_FIXTURE", "1")
                .stdin(Stdio::from(descriptor))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("socket rejection is bounded")
        .expect("socket fixture status");
        fixture_success(&output, format_args!("socket fixture failed: "))
            .expect("owned fixture must succeed");
    }

    #[test]
    fn reboot_inspection_distinguishes_kernel_marker_and_replaced_executable() -> Result<()> {
        let owner = private_directory();
        let root = owner.path().join("root");
        let processes = owner.path().join("proc");
        let home = owner.path().join("home");
        std::fs::create_dir_all(processes.join("sys/kernel"))?;
        std::fs::write(processes.join("sys/kernel/osrelease"), "fixture-kernel\n")?;
        let modules = root.join("usr/lib/modules/fixture-kernel/modules.builtin");
        std::fs::create_dir_all(modules.parent().expect("module directory"))?;
        std::fs::write(&modules, "fixture module inventory\n")?;
        let paths = RebootInspection {
            root: &root,
            processes: &processes,
            home: Some(&home),
            uid: rustix::process::getuid().as_raw(),
        };
        let owns_running_modules = std::cell::Cell::new(false);
        let owns_modules = |_: &str| Ok(owns_running_modules.get());
        assert_eq!(
            reboot_reason_at(&paths, owns_modules)?,
            Some("The installed kernel differs from the running kernel.")
        );
        owns_running_modules.set(true);
        assert_eq!(reboot_reason_at(&paths, owns_modules)?, None);
        std::os::unix::fs::symlink(owner.path().join("exited-process"), processes.join("124"))?;
        assert_eq!(reboot_reason_at(&paths, owns_modules)?, None);
        let marker = home.join(".local/state/omarchy/reboot-required");
        std::fs::create_dir_all(marker.parent().expect("marker directory"))?;
        std::fs::write(&marker, "reboot requested\n")?;
        assert_eq!(
            reboot_reason_at(&paths, owns_modules)?,
            Some("Omarchy marked this update as requiring a reboot.")
        );
        std::fs::remove_file(marker)?;
        let hyprland = processes.join("123");
        std::fs::create_dir(&hyprland)?;
        std::fs::write(hyprland.join("comm"), "Hyprland\n")?;
        std::os::unix::fs::symlink("/inert/Hyprland", hyprland.join("exe"))?;
        assert_eq!(reboot_reason_at(&paths, owns_modules)?, None);
        std::fs::remove_file(hyprland.join("exe"))?;
        std::os::unix::fs::symlink("/inert/Hyprland (deleted)", hyprland.join("exe"))?;
        assert_eq!(
            reboot_reason_at(&paths, owns_modules)?,
            Some("The running Hyprland executable was replaced during the update.")
        );
        let other_user = RebootInspection {
            uid: paths.uid.checked_add(1).expect("test uid fits"),
            ..paths
        };
        assert_eq!(reboot_reason_at(&other_user, owns_modules)?, None);
        std::fs::remove_file(modules)?;
        assert_eq!(
            reboot_reason_at(&paths, owns_modules)?,
            Some("The installed kernel differs from the running kernel.")
        );
        Ok(())
    }

    #[test]
    fn reboot_inspection_rejects_invalid_kernel_data_and_tolerates_process_churn() -> Result<()> {
        use std::cell::Cell;
        use std::os::unix::ffi::OsStringExt;
        let owner = private_directory();
        let root = owner.path().join("root");
        let processes = owner.path().join("proc");
        std::fs::create_dir_all(processes.join("sys/kernel"))?;
        let release = processes.join("sys/kernel/osrelease");
        let paths = RebootInspection {
            root: &root,
            processes: &processes,
            home: None,
            uid: rustix::process::getuid().as_raw(),
        };
        let queries = Cell::new(0);
        let owns = |_: &str| {
            queries.set(queries.get() + 1);
            Ok(true)
        };
        assert!(reboot_reason_at(&paths, owns).is_err());
        for invalid in [b"".as_slice(), b"../escape", b"/absolute", b"\xff"] {
            std::fs::write(&release, invalid)?;
            assert!(reboot_reason_at(&paths, owns).is_err());
            assert_eq!(
                queries.get(),
                0,
                "invalid kernel data must not query native ownership"
            );
        }
        std::fs::write(&release, "fixture\n")?;
        let modules = root.join("usr/lib/modules/fixture/modules.builtin");
        std::fs::create_dir_all(modules.parent().expect("module directory"))?;
        std::fs::write(modules, "inert module inventory")?;
        std::fs::write(processes.join("not-a-process"), "ignored")?;
        std::fs::write(
            processes.join(std::ffi::OsString::from_vec(vec![0xff])),
            "ignored",
        )
        .expect("non-UTF8 process fixture entry");
        std::os::unix::fs::symlink(
            owner.path().join("disappeared-process"),
            processes.join("123"),
        )
        .expect("disappearing process fixture entry");
        assert_eq!(reboot_reason_at(&paths, owns)?, None);
        assert_eq!(queries.get(), 1);
        let result = reboot_reason_at(&paths, |_| {
            std::fs::remove_dir_all(&processes)?;
            Ok(true)
        });
        assert_eq!(
            result
                .expect_err("lost process inventory must remain an error")
                .downcast_ref::<std::io::Error>()
                .expect("filesystem cause")
                .kind(),
            std::io::ErrorKind::NotFound
        );
        Ok(())
    }

    #[test]
    fn migration_state_defaults_to_the_session_home() -> Result<()> {
        const CHILD: &str = "OMG_OMARCHY_DEFAULT_STATE_FIXTURE";
        if std::env::var_os(CHILD).is_some() {
            let home = PathBuf::from(std::env::var_os("HOME").context("fixture home")?);
            assert_eq!(
                OmarchyRuntime::migration_state()?,
                home.join(".local/state/omarchy/migrations")
            );
            return Ok(());
        }
        let owner = private_directory();
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "cli::packages::update::omarchy::tests::migration_state_defaults_to_the_session_home",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("HOME", owner.path())
            .env_remove("OMARCHY_MIGRATION_STATE")
            .output()?;
        let diagnostic = format!("default migration state: {}", FixtureOutput(&output));
        assert!(output.status.success(), "{diagnostic}");
        Ok(())
    }

    #[test]
    fn transport_inheritance_action_contains_failures_and_preserves_file_identity() -> Result<()> {
        use crate::core::testing::run_isolated_test;
        if run_isolated_test(
            "cli::packages::update::omarchy::tests::transport_inheritance_action_contains_failures_and_preserves_file_identity",
        ) {
            return Ok(());
        }
        let owner = private_directory();
        let lock = open_owned_file(&owner.path().join("lock"))?;
        let log = open_owned_file(&owner.path().join("log"))?;
        let lock_identity = lock.metadata()?.ino();
        let log_identity = log.metadata()?.ino();
        let mut expose = transport_inheritance_action(lock.as_raw_fd(), log.as_raw_fd());
        expose()?;
        for file in [&lock, &log] {
            assert!(
                !FdFlag::from_bits_truncate(fcntl(file, FcntlArg::F_GETFD)?)
                    .contains(FdFlag::FD_CLOEXEC)
            );
            set_descriptor_inheritance(file.as_raw_fd(), false)?;
        }
        assert_eq!(lock.metadata()?.ino(), lock_identity);
        assert_eq!(log.metadata()?.ino(), log_identity);
        for operation in [
            DescriptorOperation::ReadFlags,
            DescriptorOperation::WriteFlags(nix::libc::FD_CLOEXEC),
        ] {
            assert_eq!(
                descriptor_control(-1, operation)
                    .expect_err("invalid descriptor cannot be inspected or changed")
                    .raw_os_error(),
                Some(nix::libc::EBADF)
            );
        }
        for (lock_fd, log_fd) in [(-1, log.as_raw_fd()), (lock.as_raw_fd(), -1)] {
            let result = transport_inheritance_action(lock_fd, log_fd)();
            set_descriptor_inheritance(lock.as_raw_fd(), false)?;
            set_descriptor_inheritance(log.as_raw_fd(), false)?;
            assert_eq!(
                result
                    .expect_err("invalid transport descriptor refuses exec")
                    .raw_os_error(),
                Some(nix::libc::EBADF)
            );
        }
        Ok(())
    }

    #[test]
    fn inherited_transport_has_one_validated_pair_or_no_handoff() -> Result<()> {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        assert_eq!(inherited_transport(None, None)?, None);
        assert_eq!(
            inherited_transport(Some("3".into()), Some("4".into()))?,
            Some(InheritedTransport { lock: 3, log: 4 })
        );
        for (lock, log) in [
            (Some("3"), None),
            (None, Some("4")),
            (Some("3"), Some("03")),
            (Some("garbage"), Some("4")),
            (Some("3"), Some("2147483648")),
            (Some("0"), Some("4")),
            (Some("3"), Some("-1")),
        ] {
            assert!(
                inherited_transport(lock.map(OsString::from), log.map(OsString::from)).is_err()
            );
        }
        for (lock, log) in [
            (OsString::from_vec(vec![0xff]), "4".into()),
            ("3".into(), OsString::from_vec(vec![0xff])),
            (
                OsString::from_vec(vec![0xff]),
                OsString::from_vec(vec![0xff]),
            ),
        ] {
            assert!(inherited_transport(Some(lock), Some(log)).is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejected_lock_probe_releases_its_lease_while_child_retains_descriptor() {
        use tokio::io::AsyncReadExt;
        let owner = private_directory();
        let path = owner.path().join("probe");
        let probe = open_owned_file(&path).unwrap();
        let raw = probe.as_raw_fd();
        let inert_log = open_owned_file(&owner.path().join("inert-log")).unwrap();
        let shell = crate::core::privilege::root_controlled_program_path("sh").unwrap();
        let mut command = Command::new(shell);
        command
            .args(["-c", "printf ready; IFS= read -r line || :"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        // SAFETY: the owned probe stays open until spawn completes. Only the
        // async-signal-safe integer fcntl helper runs in the child after fork.
        #[expect(
            unsafe_code,
            reason = "inherit one inert descriptor in the owned regression fixture"
        )]
        unsafe {
            command.pre_exec(transport_inheritance_action(raw, inert_log.as_raw_fd()));
        }
        let mut child = command.spawn().unwrap();
        drop(command);
        drop(inert_log);
        let mut ready = [0_u8; 5];
        tokio::time::timeout(
            Duration::from_secs(3),
            child.stdout.as_mut().unwrap().read_exact(&mut ready),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&ready, b"ready");
        assert!(!probe_existing_lock(&probe).unwrap());
        drop(probe);
        assert!(child.try_wait().unwrap().is_none());
        let independent = open_owned_file(&path).unwrap();
        let result = independent.try_lock();
        drop(child.stdin.take());
        assert!(
            tokio::time::timeout(Duration::from_secs(3), child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
        result.expect("rejected probe must release its lease before an inherited copy closes");
        independent.unlock().unwrap();
    }

    #[test]
    fn inherited_descriptors_are_bound_to_their_owned_inodes() {
        let owner = private_directory();
        let path = owner.path().join("handoff");
        let file = open_owned_file(&path).expect("owned handoff");
        let raw = file.as_raw_fd();
        assert!(inherited_lock(raw, &path).is_err());
        file.try_lock().expect("original inherited lease");
        inherited_lock(raw, &path).expect("verified existing lock lease");
        let duplicate = duplicate_inherited(raw, &path).expect("matching inherited inode");
        duplicate
            .try_lock()
            .expect("duplicated open description owns the same lock");
        assert!(
            FdFlag::from_bits_truncate(
                fcntl(&duplicate, FcntlArg::F_GETFD).expect("duplicate flags")
            )
            .contains(FdFlag::FD_CLOEXEC)
        );
        for invalid in ["garbage", "-1", "0", "1", "2", "2147483647"] {
            assert!(
                transport_descriptor(invalid)
                    .and_then(|raw| duplicate_inherited(raw, &path))
                    .is_err(),
                "{invalid}"
            );
        }
        let different = owner.path().join("different");
        drop(open_owned_file(&different).expect("different inode"));
        assert!(duplicate_inherited(raw, &different).is_err());
    }

    #[tokio::test]
    async fn terminal_reader_recovers_from_stale_readiness() {
        use std::io::Write;
        use tokio::io::AsyncWriteExt;
        tokio::time::timeout(Duration::from_secs(3), async {
            let (socket, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
            socket.set_nonblocking(true).unwrap();
            peer.set_nonblocking(true).unwrap();
            peer.write_all(b"old").unwrap();
            let reader = register_file(File::from(std::os::fd::OwnedFd::from(socket))).unwrap();
            reader.readable().await.unwrap().retain_ready();
            let mut old = [0_u8; 3];
            assert_eq!(nix::unistd::read(reader.get_ref(), &mut old).unwrap(), 3);
            assert_eq!(&old, b"old");
            let mut peer = tokio::net::UnixStream::from_std(peer).unwrap();
            let supply = tokio::spawn(async move { peer.write_all(b"new").await.unwrap() });
            let mut received = [0_u8; 3];
            assert_eq!(read_pty(&reader, &mut received).await.unwrap(), 3);
            assert_eq!(&received, b"new");
            supply.await.unwrap();
        })
        .await
        .expect("stale readability must clear and await new input");
    }

    #[tokio::test]
    async fn terminal_writer_recovers_from_stale_readiness() {
        use tokio::io::AsyncReadExt;
        tokio::time::timeout(Duration::from_secs(3), async {
            let (socket, peer) = std::os::unix::net::UnixStream::pair().unwrap();
            socket.set_nonblocking(true).unwrap();
            peer.set_nonblocking(true).unwrap();
            let writer = register_file(File::from(std::os::fd::OwnedFd::from(socket))).unwrap();
            writer.writable().await.unwrap().retain_ready();
            let mut queued = 0usize;
            let stopped = loop {
                match nix::unistd::write(writer.get_ref(), &[b'x'; 8192]) {
                    Ok(count) => {
                        assert!(count > 0);
                        queued += count;
                        assert!(queued < 4 * 1024 * 1024, "private socket fill budget");
                    }
                    Err(error) => break error,
                }
            };
            assert_eq!(stopped, nix::errno::Errno::EAGAIN);
            let mut peer = tokio::net::UnixStream::from_std(peer).unwrap();
            let drain = tokio::spawn(async move {
                let mut received = Vec::new();
                peer.read_to_end(&mut received).await.unwrap();
                received
            });
            assert_eq!(write_pty(&writer, b"!").await.unwrap(), 1);
            drop(writer);
            let received = drain.await.unwrap();
            assert_eq!(received.len(), queued + 1);
            assert_eq!(&received[..queued], vec![b'x'; queued]);
            assert_eq!(received.last(), Some(&b'!'));
        })
        .await
        .expect("stale writability must clear and resume after peer drain");
    }

    #[tokio::test]
    async fn reaped_coordinator_and_stage_cleanup_are_idempotent() {
        let program = crate::core::privilege::root_controlled_program_path("true").unwrap();
        let mut child = Command::new(program).kill_on_drop(true).spawn().unwrap();
        assert!(child.wait().await.unwrap().success());
        assert!(child.id().is_none());
        interrupt_coordinator(&child).expect("reaped coordinator needs no signal");
        let mut commands = Commands::new(false, transport_runtime());
        commands.active = Some(child);
        commands
            .stop_active()
            .await
            .expect("reap already completed stage");
        assert!(commands.active.is_none());
        commands.stop_active().await.expect("repeat empty cleanup");
    }

    #[tokio::test]
    async fn fixture_group_guard_stops_only_its_owned_group_and_can_disarm() {
        let program = crate::core::privilege::root_controlled_program_path("sleep").unwrap();
        let spawn = || {
            Command::new(&program)
                .arg("30")
                .process_group(0)
                .kill_on_drop(true)
                .spawn()
                .unwrap()
        };
        let mut owned = spawn();
        let mut unrelated = spawn();
        let group = nix::unistd::Pid::from_raw(i32::try_from(owned.id().unwrap()).unwrap());
        drop(FixtureGroup(Some(group)));
        let status = tokio::time::timeout(Duration::from_secs(3), owned.wait())
            .await
            .expect("owned group is stopped promptly")
            .unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(nix::libc::SIGKILL));
        assert!(unrelated.try_wait().unwrap().is_none());

        let mut guard = FixtureGroup(Some(nix::unistd::Pid::from_raw(
            i32::try_from(unrelated.id().unwrap()).unwrap(),
        )));
        guard.0 = None;
        drop(guard);
        assert!(unrelated.try_wait().unwrap().is_none());
        unrelated.kill().await.expect("reap private control child");
    }

    #[tokio::test]
    async fn private_commands_preserve_status_and_cancelled_children_are_reaped() {
        let mut commands = Commands::new(false, transport_runtime());
        let program =
            crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
        assert_eq!(
            commands
                .run_program(&program, &["-c", "exit 7"])
                .await
                .expect("inert child")
                .code(),
            Some(7)
        );
        assert!(commands.active.is_none());
        let owner = private_directory();
        let ready = owner.path().join("ready");
        let script = "printf ready > \"$1\"; exec sleep 30";
        let arguments = [
            "-c",
            script,
            "omg-fixture",
            ready.to_str().expect("fixture path"),
        ];
        let mut operation = Box::pin(commands.run_program(&program, &arguments));
        let started = async {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !ready.is_file() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("owned child started");
        };
        fixture_ready(
            &mut operation,
            started,
            "owned child finished before cancellation",
        )
        .await
        .expect("fixture must reach readiness");
        drop(operation);
        let pid = commands
            .active
            .as_ref()
            .and_then(tokio::process::Child::id)
            .expect("owned active child");
        commands
            .stop_active()
            .await
            .expect("stop and reap cancellation");
        assert!(commands.active.is_none());
        assert_eq!(
            nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(i32::try_from(pid).expect("pid")),
                None
            ),
            Err(nix::errno::Errno::ESRCH)
        );
        commands.cleanup().await.expect("idempotent cleanup");
        assert!(
            commands
                .run_program(&owner.path().join("absent"), &[])
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cancellation_terminates_surviving_descendants() {
        let owner = private_directory();
        let ready = owner.path().join("descendant");
        let program =
            crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
        let mut commands = Commands::new(false, transport_runtime());
        let arguments = [
            "-c",
            r#"sh -c 'trap "" TERM; printf %s "$$" > "$1"; exec sleep 30' fixture "$1" & wait"#,
            "fixture",
            ready.to_str().expect("private descendant path"),
        ];
        let mut operation = Box::pin(commands.run_program(&program, &arguments));
        fixture_ready(
            &mut operation,
            async {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while std::fs::read_to_string(&ready)
                        .unwrap_or_default()
                        .is_empty()
                    {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("descendant installed its TERM handler");
            },
            "stage ended before cancellation",
        )
        .await
        .expect("fixture must reach readiness");
        drop(operation);
        let leader = commands
            .active
            .as_ref()
            .and_then(tokio::process::Child::id)
            .expect("owned leader");
        let mut cleanup = FixtureGroup(Some(nix::unistd::Pid::from_raw(
            i32::try_from(leader).expect("leader PID"),
        )));
        let descendant: i32 = std::fs::read_to_string(&ready)
            .expect("descendant identity")
            .parse()
            .expect("descendant PID");
        let running = tokio::sync::Notify::new();
        let mut stopped = Box::pin(async {
            while std::fs::read_to_string(format!("/proc/{descendant}/stat")).is_ok_and(|stat| {
                stat.rsplit_once(')')
                    .is_some_and(|(_, fields)| !fields.trim_start().starts_with('Z'))
            }) {
                running.notify_one();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        fixture_ready(
            &mut stopped,
            running.notified(),
            "descendant stopped before cleanup could be tested",
        )
        .await
        .expect("a live descendant must be observed before cancellation");
        commands
            .cleanup()
            .await
            .expect("cancel complete stage group");
        tokio::time::timeout(Duration::from_secs(5), stopped)
            .await
            .expect("TERM-ignoring stage descendant must stop after cleanup");
        cleanup.0 = None;
    }

    #[tokio::test]
    async fn hangup_fixture() {
        if std::env::var_os("OMG_OMARCHY_HANGUP_FIXTURE").is_none() {
            return;
        }
        let mut commands = Commands::new(false, transport_runtime());
        commands.authorization = Some(tokio::spawn(std::future::pending()));
        let mut interrupted = Box::pin(interrupt());
        fixture_ready(
            &mut interrupted,
            tokio::task::yield_now(),
            "signal preceded fixture",
        )
        .await
        .expect("fixture must reach readiness");
        nix::sys::signal::kill(nix::unistd::getpid(), nix::sys::signal::Signal::SIGHUP)
            .expect("private subprocess hangup signal");
        tokio::time::timeout(Duration::from_secs(5), interrupted)
            .await
            .expect("hangup reaches graceful cancellation")
            .expect("receive hangup");
        commands.cleanup().await.expect("hangup cleanup");
        assert!(
            commands.authorization.is_none(),
            "hangup stops authorization refresh"
        );
    }

    #[tokio::test]
    async fn terminal_disconnect_fixture() {
        let Some(root) = std::env::var_os("OMG_OMARCHY_DISCONNECT_FIXTURE") else {
            return;
        };
        let root = PathBuf::from(root);
        let mut commands = Commands::new(false, transport_runtime());
        commands.foreground = Some(
            foreground_group()
                .expect("attached fixture terminal")
                .expect("controlling PTY"),
        );
        commands.authorization = Some(tokio::spawn(std::future::pending()));
        let mut interrupted = Box::pin(interrupt());
        fixture_ready(
            &mut interrupted,
            tokio::task::yield_now(),
            "signal preceded disconnect fixture",
        )
        .await
        .expect("fixture must reach readiness");
        std::fs::write(
            root.join("ready"),
            nix::unistd::getpid().as_raw().to_string(),
        )
        .expect("private disconnect readiness");
        tokio::time::timeout(Duration::from_secs(5), interrupted)
            .await
            .expect("closed PTY delivers hangup")
            .expect("receive terminal hangup");
        use std::io::IsTerminal;
        assert!(
            !std::io::stdin().is_terminal(),
            "fixture must lose the actual terminal"
        );
        commands
            .cleanup()
            .await
            .expect("cleanup after controlling terminal disconnect");
        assert!(
            commands.authorization.is_none(),
            "disconnect stops authorization refresh"
        );
        std::fs::write(root.join("complete"), b"cleaned")
            .expect("private disconnect cleanup receipt");
    }

    #[tokio::test]
    async fn real_pty_master_disconnect_preserves_cleanup() {
        let owner = private_directory();
        let (master, slave) = open_transport_pty(None).expect("private PTY pair");
        let program =
            crate::core::privilege::root_controlled_program_path("setsid").expect("system setsid");
        let mut child = Command::new(program)
            .args(["--ctty", "--fork", "--wait"])
            .arg(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "cli::packages::update::omarchy::tests::terminal_disconnect_fixture",
                "--nocapture",
            ])
            .env("OMG_OMARCHY_DISCONNECT_FIXTURE", owner.path())
            .stdin(Stdio::from(slave))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("private controlling-terminal fixture");
        let mut group = FixtureGroup(None);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(value) = std::fs::read_to_string(owner.path().join("ready"))
                    && let Ok(pid) = value.parse()
                {
                    group.0 = Some(nix::unistd::Pid::from_raw(pid));
                    break;
                }
                assert!(
                    child.try_wait().expect("fixture status").is_none(),
                    "disconnect fixture exited before readiness"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("private controlling terminal is ready");
        drop(master);
        let output = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output())
            .await
            .expect("disconnected fixture exits")
            .expect("fixture exit status");
        fixture_success(&output, format_args!("disconnected fixture failed: "))
            .expect("owned fixture must succeed");
        assert_eq!(
            std::fs::read(owner.path().join("complete")).expect("cleanup receipt survives hangup"),
            b"cleaned"
        );
        group.0 = None;
    }

    #[tokio::test]
    async fn transcript_error_cleanup_fixture() {
        use std::io::Write;
        let Some(root) = std::env::var_os("OMG_OMARCHY_TRANSCRIPT_ERROR_FIXTURE") else {
            return;
        };
        let root = PathBuf::from(root);
        let mut interrupted = Box::pin(interrupt());
        fixture_ready(
            &mut interrupted,
            tokio::task::yield_now(),
            "signal preceded output readiness",
        )
        .await
        .expect("fixture must reach readiness");
        std::fs::write(root.join("ready"), b"ready").expect("private signal readiness");
        tokio::time::timeout(Duration::from_secs(5), async {
            while !root.join("sealed").is_file() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("private transcript sealed");
        println!("trigger the transcript failure");
        interrupted
            .await
            .expect("inner receives transcript cancellation");
        std::io::stdout()
            .write_all(&vec![b'x'; 1024 * 1024])
            .expect("cleanup output drains before coordinator reaping");
        std::fs::write(root.join("complete"), b"cleaned").expect("output cleanup completed");
    }

    async fn terminal_read_failure_coordinator(
        shell: impl AsRef<std::ffi::OsStr>,
        ready: &std::path::Path,
        armed: &std::path::Path,
        release: &std::path::Path,
        complete: &std::path::Path,
    ) -> Result<tokio::process::Child> {
        let mut coordinator = Command::new(shell);
        coordinator.args([
            "-c",
            "trap '' TERM; while test ! -f \"$1.armed\"; do sleep 0.01; done; printf ready > \"$1\"; while test ! -f \"$2\"; do sleep 0.01; done; printf cleaned > \"$3\"",
            "fixture",
        ]);
        coordinator.args([ready.as_os_str(), release.as_os_str(), complete.as_os_str()]);
        coordinator
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .kill_on_drop(true);
        let coordinator = coordinator.spawn()?;
        tokio::time::timeout_at(
            tokio::time::Instant::now() + Duration::from_secs(3),
            async {
                let mut released_child = false;
                while !ready.is_file() {
                    tokio::task::yield_now().await;
                    if !released_child {
                        std::fs::write(armed, b"armed").expect("release fixture readiness gate");
                        released_child = true;
                    }
                }
            },
        )
        .await
        .context("owned coordinator must register its signal handling")?;
        Ok(coordinator)
    }

    #[tokio::test]
    async fn terminal_read_failure_reaps_owned_coordinator_before_returning() -> Result<()> {
        use std::os::fd::OwnedFd;
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::AsyncReadExt;

        let owner = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")?;
        let listener = std::os::unix::net::UnixListener::bind(owner.path().join("read-error"))?;
        listener.set_nonblocking(true)?;
        let peer = std::os::unix::net::UnixStream::connect(owner.path().join("read-error"))?;
        peer.set_nonblocking(true)?;
        let mut peer = tokio::net::UnixStream::from_std(peer)?;
        let descriptor: OwnedFd = listener.into();
        let master = register_file(File::from(descriptor))?;
        let ready = owner.path().join("ready");
        let armed = ready.with_extension("armed");
        let release = owner.path().join("release");
        let complete = owner.path().join("complete");
        let shell = crate::core::privilege::root_controlled_program_path("sh")?;
        let mut coordinator =
            terminal_read_failure_coordinator(shell, &ready, &armed, &release, &complete).await?;
        let finish = tokio::spawn(async move {
            let reset = peer
                .read(&mut [0_u8; 1])
                .await
                .expect_err("failed terminal closes before reaping");
            assert_eq!(reset.kind(), std::io::ErrorKind::ConnectionReset);
            std::fs::write(release, b"release")
        });
        let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let drain_result = tokio::time::timeout_at(
            drain_deadline,
            drain_interrupted_coordinator(&mut coordinator, master),
        );
        let drain_result = drain_result.await;
        let error = drain_result
            .context("terminal read failure must still reap the owned child")?
            .expect_err("listening socket cannot serve as terminal input");
        finish.await??;
        assert!(format!("{error:#}").contains("Cannot drain interrupted Omarchy terminal"));
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error),
            Some(nix::libc::EINVAL)
        );
        assert_eq!(std::fs::read(complete)?, b"cleaned");
        assert_eq!(
            coordinator.id(),
            None,
            "the owned coordinator has been reaped"
        );
        Ok(())
    }

    #[tokio::test]
    async fn transcript_failure_drains_cleanup_before_returning_original_error() {
        use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
        fn assert_send<T: Send>(future: T) -> T {
            future
        }
        let owner = private_directory();
        let lock = open_owned_file(&owner.path().join("lock")).expect("private transport lock");
        lock.try_lock().expect("private transport lease");
        let log = File::from(
            memfd_create(
                "omg-test-transcript",
                MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
            )
            .expect("private sealable transcript"),
        );
        let seal = log.try_clone().expect("private transcript sealing handle");
        let trigger = tokio::spawn({
            let root = owner.path().to_owned();
            async move {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while !root.join("ready").is_file() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("inner signal handler ready");
                fcntl_add_seals(&seal, SealFlags::WRITE).expect("inject real transcript EPERM");
                std::fs::write(root.join("sealed"), b"sealed").expect("release private output");
            }
        });
        let executable = std::env::current_exe().expect("test executable");
        let env = crate::core::privilege::root_controlled_program_path("env").expect("system env");
        let assignment = format!(
            "OMG_OMARCHY_TRANSCRIPT_ERROR_FIXTURE={}",
            owner.path().display()
        );
        let arguments = [
            assignment.as_str(),
            executable.to_str().expect("test executable path"),
            "--exact",
            "cli::packages::update::omarchy::tests::transcript_error_cleanup_fixture",
            "--nocapture",
        ];
        let result = tokio::time::timeout(
            Duration::from_secs(8),
            assert_send(execute_logged(
                &env,
                &arguments,
                &lock,
                &log,
                &transport_runtime(),
            )),
        )
        .await
        .expect("transcript failure must drain and reap inner cleanup");
        trigger.await.expect("private transcript failure trigger");
        let error = result.expect_err("retain the original transcript failure");
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error),
            Some(nix::libc::EPERM),
            "{error:#}"
        );
        assert_eq!(
            std::fs::read(owner.path().join("complete")).expect("cleanup completed before return"),
            b"cleaned"
        );
    }

    #[tokio::test]
    async fn transport_inner_cleanup_fixture() {
        let Some(root) = std::env::var_os("OMG_OMARCHY_INNER_CLEANUP_FIXTURE") else {
            return;
        };
        let root = PathBuf::from(root);
        let mut interrupted = Box::pin(interrupt());
        fixture_ready(
            &mut interrupted,
            tokio::task::yield_now(),
            "signal preceded inner readiness",
        )
        .await
        .expect("fixture must reach readiness");
        std::fs::write(
            root.join("ready"),
            nix::unistd::getpid().as_raw().to_string(),
        )
        .expect("inner signal handler ready");
        interrupted.await.expect("inner receives cancellation");
        tokio::time::sleep(Duration::from_secs(4)).await;
        std::fs::write(root.join("complete"), b"cleaned").expect("slow cleanup completed");
    }

    #[tokio::test]
    async fn transport_outer_cleanup_fixture() {
        let Some(root) = std::env::var_os("OMG_OMARCHY_OUTER_CLEANUP_FIXTURE") else {
            return;
        };
        let root = PathBuf::from(root);
        let lock = open_owned_file(&root.join("lock")).expect("private transport lock");
        lock.try_lock().expect("private transport lease");
        let log = open_owned_file(&root.join("log")).expect("private transport transcript");
        let trigger = tokio::spawn({
            let root = root.clone();
            async move {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while !root.join("ready").is_file() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("inner became ready");
                if std::env::var_os("OMG_OMARCHY_OUTER_DISCONNECT_FIXTURE").is_none() {
                    nix::sys::signal::kill(
                        nix::unistd::getpid(),
                        nix::sys::signal::Signal::SIGTERM,
                    )
                    .expect("interrupt isolated outer coordinator");
                }
            }
        });
        let executable = std::env::current_exe().expect("test executable");
        let env = crate::core::privilege::root_controlled_program_path("env").expect("system env");
        let assignment = format!("OMG_OMARCHY_INNER_CLEANUP_FIXTURE={}", root.display());
        let result = execute_logged(
            &env,
            &[
                &assignment,
                executable.to_str().expect("test executable path"),
                "--exact",
                "cli::packages::update::omarchy::tests::transport_inner_cleanup_fixture",
                "--nocapture",
            ],
            &lock,
            &log,
            &transport_runtime(),
        )
        .await;
        trigger.await.expect("isolated signal trigger");
        assert!(
            result.is_err(),
            "cancellation must retain a failed update result"
        );
        assert_eq!(
            std::fs::read(root.join("complete")).expect("outer must await complete inner cleanup"),
            b"cleaned"
        );
    }

    #[tokio::test]
    async fn outer_transport_waits_for_inner_cleanup() {
        let owner = private_directory();
        let output = tokio::time::timeout(
            Duration::from_secs(15),
            Command::new(std::env::current_exe().expect("test executable"))
                .args([
                    "--exact",
                    "cli::packages::update::omarchy::tests::transport_outer_cleanup_fixture",
                    "--nocapture",
                ])
                .env("OMG_OMARCHY_OUTER_CLEANUP_FIXTURE", owner.path())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("isolated outer cancellation is bounded")
        .expect("outer fixture runs");
        fixture_success(
            &output,
            format_args!("outer transport abandoned inner cleanup: "),
        )
        .expect("owned fixture must succeed");
    }

    #[tokio::test]
    async fn outer_terminal_disconnect_waits_for_inner_cleanup() {
        let owner = private_directory();
        let mut cleanup = PendingFixtureGroup(Some(owner.path().to_owned()));
        let (master, slave) = open_transport_pty(None).expect("private outer terminal");
        let launcher = crate::core::privilege::root_controlled_program_path("setsid")
            .expect("system session launcher");
        let mut child = Command::new(launcher)
            .args(["--ctty", "--"])
            .arg(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "cli::packages::update::omarchy::tests::transport_outer_cleanup_fixture",
                "--nocapture",
            ])
            .env("OMG_OMARCHY_OUTER_CLEANUP_FIXTURE", owner.path())
            .env("OMG_OMARCHY_OUTER_DISCONNECT_FIXTURE", "1")
            .stdin(Stdio::from(slave))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("isolated outer controlling terminal");
        tokio::time::timeout(Duration::from_secs(5), async {
            while !owner.path().join("ready").is_file() {
                assert!(
                    child.try_wait().expect("outer status").is_none(),
                    "outer exited before terminal disconnect"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("inner ready before physical outer hangup");
        drop(master);
        let output = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
            .await
            .expect("physical outer disconnect completes")
            .expect("outer disconnect status");
        fixture_success(
            &output,
            format_args!("outer terminal hangup abandoned inner cleanup: "),
        )
        .expect("owned fixture must succeed");
        assert_eq!(
            std::fs::read(owner.path().join("complete"))
                .expect("inner cleanup complete before outer exit"),
            b"cleaned"
        );
        let transcript =
            std::fs::read_to_string(owner.path().join("log")).expect("complete native transcript");
        assert!(
            transcript.starts_with("OMG Omarchy update started\n"),
            "{transcript}"
        );
        assert!(
            transcript.contains("\nOMG Omarchy update finished: "),
            "{transcript}"
        );
        cleanup.0 = None;
    }

    #[tokio::test]
    async fn real_pty_hangup_reaches_cleanup() {
        let owner = private_directory();
        let lock = open_owned_file(&owner.path().join("lock")).expect("private PTY lock");
        lock.try_lock().expect("private PTY lease");
        let log = open_owned_file(&owner.path().join("log")).expect("private PTY log");
        let executable = std::env::current_exe().expect("test executable");
        let program =
            crate::core::privilege::root_controlled_program_path("env").expect("system env");
        execute_logged(
            &program,
            &[
                "OMG_OMARCHY_HANGUP_FIXTURE=1",
                executable.to_str().expect("test path"),
                "--exact",
                "cli::packages::update::omarchy::tests::hangup_fixture",
                "--nocapture",
            ],
            &lock,
            &log,
            &transport_runtime(),
        )
        .await
        .expect("PTY hangup fixture completes graceful cleanup");
        let transcript = std::fs::read_to_string(owner.path().join("log")).expect("PTY transcript");
        assert!(transcript.contains("1 passed"), "{transcript}");
    }

    #[tokio::test]
    async fn completed_coordinator_waits_for_terminal_eof() {
        use std::io::Write;
        struct ReapChild(std::process::Child);
        impl Drop for ReapChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let owner = private_directory();
        let transcript = open_owned_file(&owner.path().join("transcript"))
            .expect("private pending-tail transcript");
        let (master, slave) = open_transport_pty(None).expect("private pending-tail PTY");
        let sleep =
            crate::core::privilege::root_controlled_program_path("sleep").expect("system sleeper");
        let mut unrelated = ReapChild(
            std::process::Command::new(sleep)
                .arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("owned unrelated child"),
        );
        fcntl(&master, FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK))
            .expect("nonblocking pending-tail master");
        let master = register_file(master).expect("owned pending-tail master");
        let mut slave = slave;
        slave
            .write_all(b"before-")
            .expect("initial terminal output");
        let pending_output = async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            slave.write_all(b"after").expect("pending terminal tail");
            drop(slave);
        };
        let mut terminal = Vec::new();
        let (drained, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                drain_completed_coordinator(&master, &transcript, &mut terminal),
                pending_output
            )
        })
        .await
        .expect("terminal tail reaches EOF without hanging");
        drained.expect("complete terminal stream");
        assert!(
            unrelated
                .0
                .try_wait()
                .expect("unrelated child state")
                .is_none(),
            "terminal EOF must not depend on unrelated child termination"
        );
        assert_eq!(
            std::fs::read(owner.path().join("transcript")).expect("pending-tail transcript"),
            b"before-after",
            "completion must include output pending before terminal EOF"
        );
        assert_eq!(terminal, b"before-after");
    }

    #[tokio::test]
    async fn completed_coordinator_preserves_all_pty_tail_bytes() {
        let owner = private_directory();
        let transcript =
            open_owned_file(&owner.path().join("transcript")).expect("private transcript");
        let program =
            crate::core::privilege::root_controlled_program_path("printf").expect("system printf");
        let payload = "x".repeat(257);
        let mut terminal = Vec::with_capacity(payload.len());
        for attempt in 0..2000 {
            let (master, slave) = open_transport_pty(None).expect("private tail PTY");
            fcntl(&master, FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK))
                .expect("nonblocking tail master");
            let master = register_file(master).expect("owned tail master");
            transcript.set_len(0).expect("reset private transcript");
            use std::io::{Seek, SeekFrom};
            let mut transcript = &transcript;
            transcript
                .seek(SeekFrom::Start(0))
                .expect("reset transcript position");
            let mut command = std::process::Command::new(&program);
            command
                .arg("%s")
                .arg(&payload)
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .stdout(Stdio::from(slave));
            let mut child = command.spawn().expect("private tail writer");
            drop(command);
            assert!(child.wait().expect("tail writer reap").success());
            terminal.clear();
            drain_completed_coordinator(&master, transcript, &mut terminal)
                .await
                .expect("drain exited coordinator output");
            assert_eq!(
                std::fs::read(owner.path().join("transcript")).expect("tail transcript"),
                payload.as_bytes(),
                "all child bytes must survive reap on attempt {attempt}"
            );
            assert_eq!(
                terminal,
                payload.as_bytes(),
                "all child bytes must reach the terminal on attempt {attempt}"
            );
        }
    }

    #[tokio::test]
    async fn parent_coordination_descriptors_stay_close_on_exec_during_launch() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Barrier};

        let owner = private_directory();
        let lock = Arc::new(open_owned_file(&owner.path().join("lock")).expect("private lease"));
        lock.try_lock().expect("exclusive fixture lease");
        let log = Arc::new(open_owned_file(&owner.path().join("log")).expect("private transcript"));
        let program =
            crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
        for file in [&lock, &log] {
            assert!(
                FdFlag::from_bits_truncate(
                    fcntl(file.as_ref(), FcntlArg::F_GETFD).expect("initial coordination flags")
                )
                .contains(FdFlag::FD_CLOEXEC),
                "parent coordination descriptors start close-on-exec"
            );
        }

        let ready = Arc::new(Barrier::new(2));
        let done = Arc::new(AtomicBool::new(false));
        let observer = {
            let lock = Arc::clone(&lock);
            let log = Arc::clone(&log);
            let ready = Arc::clone(&ready);
            let done = Arc::clone(&done);
            std::thread::spawn(move || {
                observe_coordination_descriptors(
                    &[lock, log],
                    &ready,
                    &done,
                    std::time::Instant::now() + Duration::from_secs(20),
                )
            })
        };
        ready.wait();
        let mut launches = 0;
        let result = tokio::time::timeout(Duration::from_secs(10), async {
            for _ in 0..32 {
                execute_logged(
                    &program,
                    &[
                        "-c",
                        "test -t 0 && test -t 1 && test -f \"/proc/self/fd/$OMG_OMARCHY_LOCK_FD\" && test -f \"/proc/self/fd/$OMG_OMARCHY_LOG_FD\"",
                    ],
                    &lock,
                    &log, &transport_runtime())
                .await?;
                launches += 1;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await;
        done.store(true, Ordering::Release);
        let observation = observer.join();

        let DescriptorObservation {
            samples,
            inherited,
            inspection_error,
            expired,
        } = observation.expect("descriptor observer joins before checking launch results");
        assert!(
            !expired,
            "descriptor observer exceeded its independent deadline"
        );
        assert_eq!(
            inspection_error, None,
            "owned descriptors remain inspectable"
        );
        assert!(
            samples > 1,
            "observer sampled both descriptors during launches"
        );
        result
            .expect("inert transport launches finish within ten seconds")
            .expect("child receives both genuine coordination descriptors");
        assert_eq!(launches, 32, "every real transport launch completes");
        assert_eq!(
            inherited,
            [0, 0],
            "parent lock/log became inheritable in {inherited:?} of {samples} observations; concurrent exec could retain the update lease or transcript"
        );
    }

    #[tokio::test]
    async fn real_pty_transcript_preserves_literal_arguments_and_child_failure() {
        let owner = private_directory();
        let lock = open_owned_file(&owner.path().join("lock")).expect("private transcript lock");
        lock.try_lock().expect("transcript ownership");
        let log = open_owned_file(&owner.path().join("log")).expect("private transcript file");
        let program =
            crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
        let literal = "value; $(printf must-not-execute) 'quoted'";
        execute_logged(
            &program,
            &[
                "-c",
                "test -t 1 && printf '%s\\n' \"$1\"",
                "fixture",
                literal,
            ],
            &lock,
            &log,
            &transport_runtime(),
        )
        .await
        .expect("inert PTY child");
        let text =
            std::fs::read_to_string(owner.path().join("log")).expect("real current-run transcript");
        assert!(text.contains(literal), "{text}");
        assert!(
            FdFlag::from_bits_truncate(
                fcntl(&lock, FcntlArg::F_GETFD).expect("restored lock flags")
            )
            .contains(FdFlag::FD_CLOEXEC)
        );
        log.set_len(0).expect("new private transcript");
        let error = execute_logged(
            &program,
            &["-c", "printf failed-stage; exit 7"],
            &lock,
            &log,
            &transport_runtime(),
        )
        .await
        .expect_err("failed PTY command");
        assert!(error.to_string().contains("did not complete"));
        assert!(
            std::fs::read_to_string(owner.path().join("log"))
                .expect("failed-stage transcript")
                .contains("failed-stage")
        );
    }

    #[tokio::test]
    async fn foreground_fixture() {
        if std::env::var_os("OMG_OMARCHY_FOREGROUND_FIXTURE").is_none() {
            return;
        }
        let initial = foreground_group()
            .expect("fixture terminal")
            .expect("PTY foreground");
        let program =
            crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
        let mut commands = Commands::new(false, transport_runtime());
        let status = commands
            .run_program(
                &program,
                &[
                    "-c",
                    "test -t 0 && test \"$(ps -o pgid= -p $$)\" = \"$(ps -o tpgid= -p $$)\"",
                ],
            )
            .await
            .expect("foreground fixture child");
        assert!(status.success(), "interactive stage must own the terminal");
        assert_eq!(
            foreground_group().expect("restored foreground"),
            Some(initial)
        );
        let mut operation = Box::pin(commands.run_program(&program, &["-c", "exec sleep 30"]));
        fixture_ready(
            &mut operation,
            tokio::time::sleep(Duration::from_millis(100)),
            "foreground child finished unexpectedly",
        )
        .await
        .expect("fixture must reach readiness");
        drop(operation);
        assert_ne!(
            foreground_group().expect("active foreground"),
            Some(initial)
        );
        commands
            .cleanup()
            .await
            .expect("foreground cancellation cleanup");
        assert_eq!(
            foreground_group().expect("cancelled foreground"),
            Some(initial)
        );
        assert!(commands.active.is_none());
    }

    #[tokio::test]
    async fn real_pty_stages_restore_foreground_on_completion_and_cancellation() {
        let owner = private_directory();
        let lock = open_owned_file(&owner.path().join("lock")).expect("PTY fixture lock");
        lock.try_lock().expect("PTY fixture lease");
        let log = open_owned_file(&owner.path().join("log")).expect("PTY fixture transcript");
        let executable = std::env::current_exe().expect("test executable");
        let program =
            crate::core::privilege::root_controlled_program_path("env").expect("system env");
        execute_logged(
            &program,
            &[
                "OMG_OMARCHY_FOREGROUND_FIXTURE=1",
                executable.to_str().expect("test executable path"),
                "--exact",
                "cli::packages::update::omarchy::tests::foreground_fixture",
                "--nocapture",
            ],
            &lock,
            &log,
            &transport_runtime(),
        )
        .await
        .expect("inert foreground PTY workflow");
        let transcript =
            std::fs::read_to_string(owner.path().join("log")).expect("foreground transcript");
        assert!(transcript.contains("1 passed"), "{transcript}");
    }

    #[test]
    fn mutation_context_never_allows_the_test_harness_to_run_host_helpers() {
        let error = ensure_mutation_context().expect_err("unit test mutation guard");
        assert!(error.to_string().contains("test/development mode"));
    }

    #[test]
    fn omarchy_full_updates_include_distro_coordination() {
        for yes in [false, true] {
            assert_eq!(
                plan(
                    ArchFlavor::Omarchy,
                    UpdateIntent::Standard {
                        yes,
                        no_sync: false,
                    },
                )
                .expect("a full Omarchy update is supported"),
                UpdatePlan::Omarchy { yes },
                "full updates must run Omarchy's surrounding update lifecycle"
            );
        }
    }

    #[test]
    fn normal_arch_preserves_native_update_modes() {
        for intent in [
            UpdateIntent::Check,
            UpdateIntent::DryRun,
            UpdateIntent::AurOnly,
            UpdateIntent::Standard {
                yes: false,
                no_sync: false,
            },
            UpdateIntent::Standard {
                yes: true,
                no_sync: true,
            },
        ] {
            assert_eq!(
                plan(ArchFlavor::Arch, intent).expect("native Arch update mode"),
                UpdatePlan::Native,
                "normal Arch must retain its existing behavior for {intent:?}"
            );
        }
        require_native_scope(ArchFlavor::Arch)
            .expect("fast and turbo stay native on ordinary Arch");
    }

    #[test]
    fn omarchy_read_only_and_aur_only_requests_never_run_system_stages() {
        for intent in [
            UpdateIntent::Check,
            UpdateIntent::DryRun,
            UpdateIntent::AurOnly,
        ] {
            assert_eq!(
                plan(ArchFlavor::Omarchy, intent).expect("scoped native operation"),
                UpdatePlan::Native,
                "{intent:?} must not invoke the mutating Omarchy coordinator"
            );
        }
    }

    #[test]
    fn omarchy_refuses_cached_and_official_only_modes_before_mutation() {
        let intent = UpdateIntent::Standard {
            yes: false,
            no_sync: true,
        };
        assert!(
            plan(ArchFlavor::Omarchy, intent).is_err(),
            "{intent:?} cannot silently widen into a refreshing full Omarchy update"
        );
        assert!(
            require_native_scope(ArchFlavor::Omarchy).is_err(),
            "fast and turbo cannot omit Omarchy system stages"
        );
    }

    #[test]
    fn cleanup_composition_preserves_values_and_primary_os_cause() {
        assert_eq!(
            finish_cleanup(Ok(17), Ok(())).expect("successful operation"),
            17
        );
        let cleanup = finish_cleanup(Ok(17), Err(anyhow::anyhow!("lease release failed")))
            .expect_err("cleanup failure prevents success");
        assert!(format!("{cleanup:#}").contains("lease release failed"));
        for cleanup in [Ok(()), Err(anyhow::anyhow!("terminal restoration failed"))] {
            let failed_cleanup = cleanup.is_err();
            let primary: Result<usize> =
                Err(std::io::Error::from_raw_os_error(nix::libc::ECHILD).into());
            let error = finish_cleanup(primary, cleanup).expect_err("primary wait failed");
            assert_eq!(
                error
                    .downcast_ref::<std::io::Error>()
                    .expect("original OS error remains the cause")
                    .raw_os_error(),
                Some(nix::libc::ECHILD)
            );
            assert_eq!(
                format!("{error:#}").contains("terminal restoration failed"),
                failed_cleanup
            );
        }
    }

    #[test]
    fn inherited_transport_startup_fixture() {
        let Some(mode) = std::env::var_os("OMG_OMARCHY_CONTAIN_FIXTURE") else {
            return;
        };
        let mode = mode.to_str().expect("fixture mode");
        let command = if mode == "other" { "status" } else { "update" };
        let args = match mode {
            "alias" => vec!["omg", "u"],
            "global-prefix" => vec!["omg", "--verbose", "--json", "update"],
            "clustered-prefix" => vec!["omg", "-vvq", "u"],
            _ => vec!["omg", command],
        }
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
        if matches!(mode, "alias" | "global-prefix" | "clustered-prefix") {
            use clap::Parser;
            assert!(matches!(
                crate::cli::Cli::try_parse_from(&args)
                    .expect("supported update invocation")
                    .command,
                crate::cli::Commands::Update { .. }
            ));
        }
        let result = contain_inherited_transport(&args);
        if matches!(
            mode,
            "valid" | "alias" | "global-prefix" | "clustered-prefix" | "absent" | "other"
        ) {
            result.expect("valid transport or unrelated command is admitted");
        } else {
            result.expect_err("malformed transport is refused before initialization");
            return;
        }
        if !matches!(
            mode,
            "valid" | "alias" | "global-prefix" | "clustered-prefix"
        ) {
            return;
        }
        contain_inherited_transport(&args).expect("containment is idempotent");
        let lock = std::env::var(LOCK_FD).expect("fixture lock descriptor");
        let log = std::env::var(LOG_FD).expect("fixture log descriptor");
        for raw in [&lock, &log] {
            let raw = transport_descriptor(raw).expect("fixture descriptor");
            // SAFETY: F_GETFD observes the inherited integer without adopting ownership.
            #[expect(unsafe_code, reason = "observe isolated startup descriptor flags")]
            let flags = unsafe { nix::libc::fcntl(raw, nix::libc::F_GETFD) };
            assert!(
                flags >= 0 && flags & nix::libc::FD_CLOEXEC != 0,
                "transport is contained before any helper exec"
            );
        }
        let program =
            crate::core::privilege::root_controlled_program_path("sh").expect("system shell");
        let status = std::process::Command::new(program)
            .args([
                "-c",
                "test ! /proc/self/fd/$1 -ef \"$2\" && test ! /proc/self/fd/$3 -ef \"$4\"",
                "fixture",
                &lock,
                &std::env::var("OMG_OMARCHY_CONTAIN_LOCK_PATH").expect("fixture lock path"),
                &log,
                &std::env::var("OMG_OMARCHY_CONTAIN_LOG_PATH").expect("fixture log path"),
            ])
            .status()
            .expect("unrelated real helper runs");
        assert!(
            status.success(),
            "unrelated exec cannot retain either transport inode"
        );
    }

    #[tokio::test]
    async fn startup_contains_only_complete_canonical_update_transports() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let owner = private_directory();
        let lock_path = owner.path().join("startup-lock");
        let log_path = owner.path().join("startup-log");
        let lock = open_owned_file(&lock_path)
            .expect("private startup lock")
            .try_clone()
            .expect("lock above stdio");
        let log = open_owned_file(&log_path)
            .expect("private startup log")
            .try_clone()
            .expect("log above stdio");
        let lock_fd = lock.as_raw_fd();
        let log_fd = log.as_raw_fd();
        for mode in [
            "alias",
            "global-prefix",
            "clustered-prefix",
            "valid",
            "absent",
            "other",
            "missing-lock",
            "missing-log",
            "malformed",
            "negative",
            "overflow",
            "stdio",
            "overlap",
            "encoding",
            "log-encoding",
            "log-malformed",
            "both-encoding",
            "closed",
        ] {
            let mut command = Command::new(std::env::current_exe().expect("test executable"));
            command
                .args([
                    "--exact",
                    "cli::packages::update::omarchy::tests::inherited_transport_startup_fixture",
                    "--nocapture",
                ])
                .env("OMG_OMARCHY_CONTAIN_FIXTURE", mode)
                .env("OMG_OMARCHY_CONTAIN_LOCK_PATH", &lock_path)
                .env("OMG_OMARCHY_CONTAIN_LOG_PATH", &log_path)
                .env_remove(LOCK_FD)
                .env_remove(LOG_FD)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            if mode != "absent" {
                if mode != "missing-lock" {
                    let value = match mode {
                        "other" | "malformed" => OsString::from("invalid"),
                        "negative" => OsString::from("-3"),
                        "overflow" => OsString::from("2147483648"),
                        "stdio" => OsString::from("0"),
                        "encoding" | "both-encoding" => OsString::from_vec(vec![0xff]),
                        "closed" => OsString::from(i32::MAX.to_string()),
                        _ => OsString::from(lock_fd.to_string()),
                    };
                    command.env(LOCK_FD, value);
                }
                if mode != "missing-log" && mode != "other" {
                    command.env(
                        LOG_FD,
                        match mode {
                            "overlap" => OsString::from(format!("0{lock_fd}")),
                            "log-encoding" | "both-encoding" => OsString::from_vec(vec![0xff]),
                            "log-malformed" => OsString::from("invalid"),
                            _ => OsString::from(log_fd.to_string()),
                        },
                    );
                }
            }
            // SAFETY: the closure only changes flags in this isolated fork. The
            // parent retains both Files until output has spawned and reaped it.
            #[expect(
                unsafe_code,
                reason = "pass real descriptors to isolated startup fixture"
            )]
            unsafe {
                command.pre_exec(transport_inheritance_action(lock_fd, log_fd));
            }
            let output = tokio::time::timeout(Duration::from_secs(10), command.output())
                .await
                .expect("startup fixture finishes within its deadline")
                .expect("startup fixture output");
            fixture_success(&output, format_args!("{mode}: ")).expect("owned fixture must succeed");
        }
        for file in [&lock, &log] {
            assert!(
                FdFlag::from_bits_truncate(
                    fcntl(file, FcntlArg::F_GETFD).expect("parent descriptor remains open")
                )
                .contains(FdFlag::FD_CLOEXEC),
                "child handoff never changes parent's descriptor flags"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn atomic_transport_pty_retains_terminal_attributes() {
        let (_source_master, source) = open_transport_pty(None).expect("initial private terminal");
        let mut saved = nix::sys::termios::tcgetattr(&source).expect("original terminal settings");
        saved
            .local_flags
            .remove(nix::sys::termios::LocalFlags::ECHO);
        let (master, slave) =
            open_transport_pty(Some(&saved)).expect("configured private terminal");
        for file in [&master, &slave] {
            assert!(
                FdFlag::from_bits_truncate(
                    fcntl(file, FcntlArg::F_GETFD).expect("terminal descriptor flags")
                )
                .contains(FdFlag::FD_CLOEXEC),
                "terminal starts close-on-exec"
            );
        }
        assert_eq!(
            nix::sys::termios::tcgetattr(&slave).expect("configured terminal attributes"),
            saved,
            "new slave receives saved terminal settings"
        );
    }

    #[tokio::test]
    async fn stalled_development_fetch_releases_the_stage_for_cleanup() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let runtime = OmarchyRuntime {
            root: directory.path().to_path_buf(),
            migration_state: directory.path().join("markers"),
        };
        let shell = crate::core::privilege::root_controlled_program_path("sh")?;
        let mut commands = Commands::new(false, runtime);
        let early = commands
            .run_development_checkout(
                &shell,
                &["-c", "exit 7"],
                directory.path().to_path_buf(),
                Duration::from_secs(2),
            )
            .await?;
        assert_eq!(early.code(), Some(7));
        let error = commands
            .run_development_checkout(
                &shell,
                &["-c", "exec /usr/bin/sleep 1"],
                directory.path().to_path_buf(),
                Duration::from_millis(50),
            )
            .await
            .expect_err("a stalled development helper must fail the update");
        assert!(
            error
                .to_string()
                .contains("Omarchy dev checkout update timed out")
        );
        assert!(
            commands
                .run_program(&shell, &["-c", "exit 0"])
                .await?
                .success()
        );
        Ok(())
    }

    #[tokio::test]
    async fn runtime_environment_fixture() -> Result<()> {
        let Some(mode) = std::env::var_os("OMG_OMARCHY_RUNTIME_ENV_FIXTURE") else {
            return Ok(());
        };
        let directory = std::env::current_dir()?;
        let observed = directory.join("observed-environment");
        let shell = crate::core::privilege::root_controlled_program_path("sh")?;
        let runtime = OmarchyRuntime {
            root: PathBuf::from("/usr/share/omarchy"),
            migration_state: OmarchyRuntime::migration_state()?,
        };
        let args = [
            "-c",
            "printf '%s\\n%s\\n' \"$OMARCHY_PATH\" \"$OMARCHY_MIGRATION_STATE\" > \"$1\"",
            "runtime-fixture",
            observed
                .to_str()
                .context("private runtime observation path is UTF8")?,
        ];
        if mode == "stage" {
            let mut commands = Commands::new(false, runtime.clone());
            let status =
                tokio::time::timeout(Duration::from_secs(10), commands.run_program(&shell, &args))
                    .await
                    .context("inert stage environment observation timed out")??;
            anyhow::ensure!(status.success(), "inert stage observation failed");
        } else {
            anyhow::ensure!(mode == "coordinator", "unknown runtime environment fixture");
            let lock = open_owned_file(&directory.join("lock"))?;
            lock.try_lock()?;
            let log = open_owned_file(&directory.join("log"))?;
            tokio::time::timeout(
                Duration::from_secs(10),
                execute_logged(&shell, &args, &lock, &log, &runtime),
            )
            .await
            .context("inert coordinator environment observation timed out")??;
        }
        assert_eq!(
            std::fs::read_to_string(observed)?,
            format!(
                "/usr/share/omarchy\n{}\n",
                directory.join("markers").display()
            ),
            "selected installed runtime and resolved migration state must reach the actual child instead of caller checkout/relative environment"
        );
        Ok(())
    }

    fn check_runtime_environment(mode: &str) {
        use std::os::unix::fs::PermissionsExt;
        let owner = private_directory();
        let checkout = owner.path().join("caller-checkout");
        std::fs::create_dir_all(checkout.join("bin")).expect("private caller checkout");
        std::fs::create_dir(owner.path().join("markers")).expect("private migration markers");
        let sentinel = checkout.join("bin/omarchy-migrate");
        std::fs::write(
            &sentinel,
            "#!/bin/sh\nprintf executed > \"$OMARCHY_PATH/executed\"\nexit 88\n",
        )
        .expect("caller checkout executable sentinel");
        std::fs::set_permissions(&sentinel, std::fs::Permissions::from_mode(0o700))
            .expect("caller sentinel mode");
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "cli::packages::update::omarchy::tests::runtime_environment_fixture",
                "--nocapture",
                "--test-threads=1",
            ])
            .current_dir(owner.path())
            .env("OMG_OMARCHY_RUNTIME_ENV_FIXTURE", mode)
            .env("OMARCHY_PATH", &checkout)
            .env("OMARCHY_MIGRATION_STATE", "markers")
            .stdin(Stdio::null())
            .output()
            .expect("isolated inert runtime observation");
        assert!(
            !checkout.join("executed").exists(),
            "caller checkout executable must never run"
        );
        fixture_success(
            &output,
            format_args!("{mode} runtime environment observation failed: "),
        )
        .expect("owned fixture must succeed");
    }

    #[test]
    fn stage_children_receive_selected_runtime_instead_of_caller_checkout() {
        check_runtime_environment("stage");
    }

    #[test]
    fn coordinator_child_receives_selected_runtime_instead_of_caller_checkout() {
        check_runtime_environment("coordinator");
    }

    #[test]
    fn runtime_layout_binds_packaged_and_trusted_checkout_helpers_without_mixing_roots() {
        let packaged = OmarchyRuntime::root_for_migrate(Path::new("/usr/bin/omarchy-migrate"))
            .expect("packaged migration layout");
        assert_eq!(packaged, Path::new("/usr/share/omarchy"));
        let runtime = OmarchyRuntime {
            root: packaged,
            migration_state: PathBuf::from("/private/markers"),
        };
        runtime
            .check_helper_layout(
                "omarchy-update-stay-awake",
                Path::new("/usr/bin/omarchy-update-stay-awake"),
            )
            .expect("packaged protected helper layout");
        assert!(
            runtime
                .check_helper_layout(
                    "omarchy-update-stay-awake",
                    Path::new("/opt/other/bin/omarchy-update-stay-awake")
                )
                .is_err()
        );
        let checkout =
            OmarchyRuntime::root_for_migrate(Path::new("/opt/trusted-omarchy/bin/omarchy-migrate"))
                .expect("trusted selected executable can define its own checkout layout");
        assert_eq!(checkout, Path::new("/opt/trusted-omarchy"));
        let runtime = OmarchyRuntime {
            root: checkout,
            migration_state: PathBuf::from("/private/markers"),
        };
        runtime
            .check_helper_layout(
                "omarchy-update-stay-awake",
                Path::new("/opt/trusted-omarchy/bin/omarchy-update-stay-awake"),
            )
            .expect("same selected checkout layout");
        assert!(
            runtime
                .check_helper_layout(
                    "omarchy-update-stay-awake",
                    Path::new("/usr/bin/omarchy-update-stay-awake")
                )
                .is_err()
        );
        for invalid in [
            "omarchy-migrate",
            "/opt/omarchy/tools/omarchy-migrate",
            "/opt/omarchy/bin/other",
        ] {
            assert!(
                OmarchyRuntime::root_for_migrate(Path::new(invalid)).is_err(),
                "{invalid}"
            );
        }
        let private = private_directory();
        assert!(
            OmarchyRuntime::validate_root_directory(private.path()).is_err(),
            "a user-writable ancestor cannot become a trusted runtime root"
        );
    }

    #[tokio::test]
    async fn selected_migration_runtime_fixture() -> Result<()> {
        let Some(selected) = std::env::var_os("OMG_OMARCHY_SELECTED_RUNTIME_FIXTURE") else {
            return Ok(());
        };
        if let Ok(variable) = std::env::var("OMG_OMARCHY_EMPTY_VARIABLE_FIXTURE") {
            let error = OmarchyRuntime::discover()
                .expect_err("explicit empty runtime variables refuse before helper discovery");
            assert!(
                error.to_string().contains(&variable) && error.to_string().contains("non-empty"),
                "{error:#}"
            );
            return Ok(());
        }
        let selected = PathBuf::from(selected);
        let runtime = OmarchyRuntime {
            root: selected.clone(),
            migration_state: OmarchyRuntime::migration_state()?,
        };
        assert_eq!(
            runtime.migration_state,
            std::env::current_dir()?.join("markers")
        );
        let mut commands = Commands::new(false, runtime);
        if std::env::var_os("OMG_OMARCHY_SELECTED_FORBIDDEN_FIXTURE").is_some() {
            let error = commands
                .runtime
                .check_pending_migrations()
                .expect_err("selected runtime external AUR migration must refuse");
            assert!(
                error.to_string().contains("external package helper"),
                "{error:#}"
            );
            std::fs::write(
                commands.runtime.migration_state.join("0001.sh"),
                b"complete",
            )
            .expect("completed selected-runtime migration fixture");
            commands.runtime.check_pending_migrations()?;
        } else {
            commands.runtime.check_pending_migrations()?;
        }
        let shell = crate::core::privilege::root_controlled_program_path("sh")?;
        let output = std::env::current_dir()?.join("selected-runtime-observed");
        let status = commands
            .run_program(
                &shell,
                &[
                    "-c",
                    "printf '%s' \"$OMARCHY_PATH\" > \"$1\"",
                    "runtime-fixture",
                    output.to_str().context("private output UTF8")?,
                ],
            )
            .await?;
        assert!(status.success());
        assert_eq!(
            std::fs::read_to_string(output)?,
            selected.to_str().context("selected root UTF8")?
        );
        Ok(())
    }

    #[test]
    fn selected_runtime_migrations_are_scanned_instead_of_the_caller_checkout() {
        for (selected_forbidden, empty) in [
            (false, None),
            (true, None),
            (false, Some("OMARCHY_PATH")),
            (false, Some("OMARCHY_MIGRATION_STATE")),
        ] {
            let owner = private_directory();
            let selected = owner.path().join("selected-runtime");
            let caller = owner.path().join("caller-checkout");
            for path in [
                selected.join("migrations"),
                caller.join("migrations"),
                caller.join("bin"),
                owner.path().join("markers"),
            ] {
                std::fs::create_dir_all(path).expect("private split-runtime directory");
            }
            let (selected_text, caller_text) = if selected_forbidden {
                (
                    "omarchy-pkg-aur-add forbidden-fixture\n",
                    "echo inert migration\n",
                )
            } else {
                (
                    "echo inert migration\n",
                    "omarchy-pkg-aur-add forbidden-caller-fixture\n",
                )
            };
            std::fs::write(selected.join("migrations/0001.sh"), selected_text)
                .expect("selected runtime migration");
            std::fs::write(caller.join("migrations/0001.sh"), caller_text)
                .expect("caller migration");
            std::fs::write(
                caller.join("bin/omarchy-migrate"),
                "#!/bin/sh\nprintf executed > \"$OMARCHY_PATH/executed\"\nexit 88\n",
            )
            .expect("caller executable sentinel");
            let mut command =
                std::process::Command::new(std::env::current_exe().expect("test executable"));
            command
                .args([
                    "--exact",
                    "cli::packages::update::omarchy::tests::selected_migration_runtime_fixture",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .current_dir(owner.path())
                .env("OMG_OMARCHY_SELECTED_RUNTIME_FIXTURE", &selected)
                .env("OMARCHY_PATH", &caller)
                .env("OMARCHY_MIGRATION_STATE", "markers")
                .env_remove("OMG_OMARCHY_SELECTED_FORBIDDEN_FIXTURE")
                .env_remove("OMG_OMARCHY_EMPTY_VARIABLE_FIXTURE");
            if selected_forbidden {
                command.env("OMG_OMARCHY_SELECTED_FORBIDDEN_FIXTURE", "1");
            }
            if let Some(variable) = empty {
                command
                    .env("OMG_OMARCHY_EMPTY_VARIABLE_FIXTURE", variable)
                    .env(variable, "");
            }
            let output = command
                .output()
                .expect("isolated split-runtime migration data check");
            fixture_success(
                &output,
                format_args!("selected_forbidden={selected_forbidden}, empty={empty:?}: "),
            )
            .expect("owned fixture must succeed");
            assert!(
                !caller.join("executed").exists(),
                "caller checkout program must never execute"
            );
        }
    }

    #[test]
    fn coordinator_attended_from_fails_closed_on_missing_or_invalid_env() {
        use std::ffi::OsStr;

        assert!(coordinator_attended_from(Some(OsStr::new("1"))));
        assert!(!coordinator_attended_from(Some(OsStr::new("0"))));
        assert!(!coordinator_attended_from(None));
        assert!(!coordinator_attended_from(Some(OsStr::new("other"))));
        assert!(!coordinator_attended_from(Some(OsStr::new(""))));
    }

    #[tokio::test]
    async fn run_sudo_passes_non_interactive_end_of_options_and_release_runs_sudo_k() {
        let owner = private_directory();
        let runtime = OmarchyRuntime {
            root: owner.path().to_path_buf(),
            migration_state: owner.path().join("markers"),
        };
        let log = owner.path().join("sudo.log");
        let sudo_stub = owner.path().join("sudo-stub");
        write_test_executable(
            &sudo_stub,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n",
                log.display()
            ),
        );
        let mut commands = Commands::new(false, runtime);
        commands.migration_overrides = Some(MigrationTestOverrides {
            sudo_program: Some(sudo_stub),
            ..Default::default()
        });
        commands.authorization_attempted = true;
        commands
            .run_sudo(&["systemctl", "daemon-reload"], "test sudo")
            .await
            .expect("sudo stub succeeds");
        commands.release_authorization().await;
        let recorded = std::fs::read_to_string(&log).expect("sudo invocations logged");
        let lines: Vec<&str> = recorded.lines().collect();
        assert_eq!(lines, ["-n -- systemctl daemon-reload", "-k"]);
    }

    #[test]
    fn build_program_command_scrubs_dangerous_env_vars() {
        let owner = private_directory();
        let runtime = OmarchyRuntime {
            root: owner.path().to_path_buf(),
            migration_state: owner.path().join("markers"),
        };
        let commands = Commands::new(false, runtime.clone());
        let envs = temp_env::with_vars(
            [
                ("SUDO_ASKPASS", Some("/tmp/fake-askpass")),
                ("LD_PRELOAD", Some("/tmp/evil.so")),
                ("SHELLOPTS", Some("xtrace")),
                ("OPENSSL_CONF", Some("/tmp/evil-openssl.cnf")),
                ("GLIBC_TUNABLES", Some("glibc.malloc.check=1")),
                ("BASH_FUNC_test%%", Some("() { echo pwned; }")),
            ],
            || {
                let command = commands
                    .build_program_command(Path::new("/usr/bin/true"), &[], &runtime.root)
                    .expect("build scrubbed program command");
                command
                    .as_std()
                    .get_envs()
                    .map(|(k, v)| (k.to_os_string(), v.map(std::ffi::OsStr::to_os_string)))
                    .collect::<std::collections::BTreeMap<_, _>>()
            },
        );
        for key in [
            "SUDO_ASKPASS",
            "LD_PRELOAD",
            "SHELLOPTS",
            "OPENSSL_CONF",
            "GLIBC_TUNABLES",
            "BASH_FUNC_test%%",
        ] {
            assert_eq!(
                envs.get(std::ffi::OsStr::new(key)),
                Some(&None),
                "{key} must be removed from Omarchy helper command env"
            );
        }
    }

    #[test]
    fn lock_path_rejects_empty_and_relative_xdg_runtime_dir_and_avoids_tmp() {
        use std::ffi::OsStr;

        let expected_fallback = crate::core::paths::data_dir().join("run/omarchy-update.lock");
        for invalid in [
            None,
            Some(OsStr::new("")),
            Some(OsStr::new("relative/dir")),
            Some(OsStr::new("/tmp")),
        ] {
            let resolved = lock_path_from(invalid);
            assert_eq!(resolved, expected_fallback, "input={invalid:?}");
            assert_ne!(resolved, Path::new("/tmp/omarchy-update.lock"));
        }

        let valid_runtime = private_directory();
        let resolved = lock_path_from(Some(valid_runtime.path().as_os_str()));
        assert_eq!(resolved, valid_runtime.path().join("omarchy-update.lock"));
    }

    #[test]
    fn open_log_file_falls_back_to_private_path_when_primary_is_contested() {
        let dir = private_directory();
        let target = dir.path().join("target.log");
        std::fs::write(&target, b"other").expect("create symlink target");
        let contested = dir.path().join("contested.log");
        std::os::unix::fs::symlink(&target, &contested).expect("create contested symlink");
        let fallback = dir.path().join("run/omarchy-update.log");

        let file = open_log_file_at(&contested, &fallback)
            .expect("contested primary log must fall back cleanly to private path");
        assert!(fallback.is_file());
        assert_eq!(
            file.metadata().expect("opened fallback metadata").ino(),
            std::fs::metadata(&fallback)
                .expect("fallback metadata")
                .ino()
        );

        let blocking_file = dir.path().join("not-a-dir");
        std::fs::write(&blocking_file, b"x").expect("create blocking file");
        assert!(open_log_file_at(&contested, &blocking_file.join("log")).is_err());
    }

    #[tokio::test]
    async fn authorize_failure_and_release_authorization_warnings_are_handled() {
        let owner = private_directory();
        let runtime = OmarchyRuntime {
            root: owner.path().to_path_buf(),
            migration_state: owner.path().join("markers"),
        };
        let sudo_fail = owner.path().join("sudo-fail");
        write_test_executable(&sudo_fail, "#!/bin/sh\nexit 1\n");

        let mut commands = Commands::new(false, runtime.clone());
        commands.migration_overrides = Some(MigrationTestOverrides {
            sudo_program: Some(sudo_fail),
            ..Default::default()
        });
        assert!(commands.execute(Stage::Authorize).await.is_err());
        commands.release_authorization().await;

        let mut missing_sudo = Commands::new(false, runtime);
        missing_sudo.migration_overrides = Some(MigrationTestOverrides {
            sudo_program: Some(owner.path().join("no-such-sudo")),
            ..Default::default()
        });
        missing_sudo.authorization_attempted = true;
        missing_sudo.release_authorization().await;

        Commands::invalidate_sudo_credentials(Err(anyhow::anyhow!("sudo missing"))).await;
        handle_pty_resize_result(Ok(())).expect("ok resize");
        handle_pty_resize_result(Err(rustix::io::Errno::NOTTY)).expect("notty ignored");
        handle_pty_resize_result(Err(rustix::io::Errno::IO)).expect("io ignored");
        assert!(handle_pty_resize_result(Err(rustix::io::Errno::INVAL)).is_err());

        let lock_dir = private_directory();
        prepare_lock_parent(&lock_dir.path().join("run/omarchy-update.lock"))
            .expect("valid lock parent");
        let blocker = lock_dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        assert!(prepare_lock_parent(&blocker.join("omarchy-update.lock")).is_err());

        assert_eq!(coordinator_arguments(false, false, false), ["update"]);
        assert_eq!(
            coordinator_arguments(true, true, true),
            ["update", "--yes", "--review", "--quiet"]
        );
    }

    #[test]
    fn native_confirm_update_declines_when_unattended() {
        assert_eq!(native_confirm_update(false).unwrap(), Outcome::Declined);
    }

    #[test]
    fn native_preflight_free_space_covers_statvfs_and_force_paths() {
        assert_eq!(statvfs_unit_size(4096, 512), 4096);
        assert_eq!(statvfs_unit_size(0, 4096), 4096);
        let _ = temp_env::with_var(
            "OMARCHY_UPDATE_FORCE",
            None::<&str>,
            native_preflight_free_space,
        );
        temp_env::with_var("OMARCHY_UPDATE_FORCE", Some("1"), || {
            assert!(native_preflight_free_space().is_ok());
        });
    }

    #[test]
    fn confirm_outcome_maps_user_choice() {
        assert_eq!(confirm_outcome(true), Outcome::Success);
        assert_eq!(confirm_outcome(false), Outcome::Declined);
    }

    #[test]
    fn stage_exit_outcome_maps_declined_unavailable_and_errors() {
        use std::os::unix::process::ExitStatusExt;

        assert_eq!(
            stage_exit_outcome(
                Stage::MigrationsPending,
                ExitStatus::from_raw(1 << 8),
                "omarchy-migrate",
            )
            .unwrap(),
            Outcome::Declined
        );
        assert_eq!(
            stage_exit_outcome(
                Stage::Snapshot,
                ExitStatus::from_raw(127 << 8),
                "omarchy-snapshot",
            )
            .unwrap(),
            Outcome::Unavailable
        );
        assert!(
            stage_exit_outcome(
                Stage::DevelopmentCheckout,
                ExitStatus::from_raw(2 << 8),
                "omarchy-update-dev",
            )
            .is_err()
        );
    }

    fn write_test_executable(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;

        std::fs::write(path, body).expect("write test executable");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod test executable");
    }

    #[tokio::test]
    async fn native_facetimehd_migration_covers_unmatched_and_full_install_flow() {
        let owner = private_directory();
        let runtime = OmarchyRuntime {
            root: owner.path().to_path_buf(),
            migration_state: owner.path().join("markers"),
        };

        let bare = Commands::new(false, runtime.clone());
        let _ = bare.sudo_command();
        let _ = bare.resolve_migration_helper("sh");
        let _ = bare.resolve_optional_helper("sh");
        let _ = bare.resolve_sudo_program("sh");
        let _ = bare.is_package_installed("nonexistent-omg-pkg").await;

        // Verify FaceTime HD drop-in containment rejects symlinks and parent-dir escapes.
        let outside = private_directory();
        let outside_file = outside.path().join("outside.conf");
        std::fs::write(&outside_file, "[Service]\n").expect("write outside drop-in");
        let sym_root = owner.path().join("sym-root");
        let sym_dropin = sym_root.join("default/systemd/system/omarchy-facetimehd-hibernate.conf");
        std::fs::create_dir_all(sym_dropin.parent().expect("parent")).expect("mkdir sym dropin");
        std::os::unix::fs::symlink(&outside_file, &sym_dropin).expect("symlink dropin");
        assert!(Commands::resolve_facetimehd_dropin_source(&sym_root).is_err());

        let esc_root = owner.path().join("esc-root");
        std::fs::create_dir_all(esc_root.join("default/systemd")).expect("mkdir esc");
        let outside_sys = outside.path().join("sys");
        std::fs::create_dir(&outside_sys).expect("mkdir outside sys");
        std::fs::write(
            outside_sys.join("omarchy-facetimehd-hibernate.conf"),
            "[Service]\n",
        )
        .expect("write outside sys dropin");
        std::os::unix::fs::symlink(&outside_sys, esc_root.join("default/systemd/system"))
            .expect("symlink parent dir");
        assert!(Commands::resolve_facetimehd_dropin_source(&esc_root).is_err());

        let empty_fixture = || NativeMigrationFixture {
            operations: Vec::new(),
            failure: None,
            desktop_database_program: "false",
        };

        let hw_miss = owner.path().join("hw-miss");
        write_test_executable(&hw_miss, "#!/bin/sh\nexit 1\n");
        let mut unmatched = Commands::new(false, runtime.clone());
        unmatched.native_fixture = Some(empty_fixture());
        unmatched.migration_overrides = Some(MigrationTestOverrides {
            helper_overrides: std::collections::BTreeMap::from([(
                "omarchy-hw-facetimehd",
                hw_miss,
            )]),
            ..Default::default()
        });
        assert!(
            unmatched
                .resolve_sudo_program("omarchy-hw-facetimehd")
                .is_ok()
        );
        let _ = unmatched.resolve_sudo_program("sh");
        unmatched
            .run_native_migration(NativeMigration::FacetimeHdCamera, None)
            .await
            .expect("non-facetimehd hardware exits early cleanly");
        assert!(
            unmatched
                .native_fixture
                .as_ref()
                .unwrap()
                .operations
                .is_empty()
        );

        let dropin_dir = runtime.root.join("default/systemd/system");
        std::fs::create_dir_all(&dropin_dir).expect("create facetimehd dropin dir");
        std::fs::write(
            dropin_dir.join("omarchy-facetimehd-hibernate.conf"),
            "[Service]\nExecStartPre=/bin/true\n",
        )
        .expect("write facetimehd dropin fixture");

        let hw_hit = owner.path().join("hw-hit");
        write_test_executable(&hw_hit, "#!/bin/sh\nexit 0\n");
        let state_ok = owner.path().join("omarchy-state");
        write_test_executable(&state_ok, "#!/bin/sh\nexit 0\n");
        let sudo_ok = owner.path().join("sudo-ok");
        write_test_executable(&sudo_ok, "#!/bin/sh\nexit 0\n");
        let mut matched = Commands::new(false, runtime.clone());
        matched.native_fixture = Some(empty_fixture());
        matched.migration_overrides = Some(MigrationTestOverrides {
            helper_overrides: std::collections::BTreeMap::from([
                ("omarchy-hw-facetimehd", hw_hit.clone()),
                ("omarchy-state", state_ok),
            ]),
            installed_packages: Some(std::collections::BTreeSet::from([
                "facetimehd-firmware-fetcher",
            ])),
            sudo_program: Some(sudo_ok.clone()),
            ..Default::default()
        });
        matched
            .run_native_migration(NativeMigration::FacetimeHdCamera, None)
            .await
            .expect("matched facetimehd hardware installs driver and units");
        assert_eq!(
            matched.native_fixture.as_ref().unwrap().operations,
            vec![NativeOmarchyOperation::InstallFacetimeHd]
        );

        let mut preinstalled = Commands::new(false, runtime);
        preinstalled.native_fixture = Some(empty_fixture());
        preinstalled.migration_overrides = Some(MigrationTestOverrides {
            helper_overrides: std::collections::BTreeMap::from([("omarchy-hw-facetimehd", hw_hit)]),
            installed_packages: Some(std::collections::BTreeSet::from([
                "bcwc-pcie",
                "facetimehd-firmware",
            ])),
            sudo_program: Some(sudo_ok),
            ..Default::default()
        });
        preinstalled
            .run_native_migration(NativeMigration::FacetimeHdCamera, None)
            .await
            .expect("preinstalled facetimehd hardware skips package install and fetcher service");
        assert!(
            preinstalled
                .native_fixture
                .as_ref()
                .unwrap()
                .operations
                .is_empty()
        );
    }

    #[tokio::test]
    async fn native_pi_coding_agent_and_kmscon_migrations_cover_mise_cleanup_and_install() {
        let owner = private_directory();
        let runtime = OmarchyRuntime {
            root: owner.path().to_path_buf(),
            migration_state: owner.path().join("markers"),
        };
        let empty_fixture = || NativeMigrationFixture {
            operations: Vec::new(),
            failure: None,
            desktop_database_program: "false",
        };

        let mut kmscon = Commands::new(false, runtime.clone());
        kmscon.native_fixture = Some(empty_fixture());
        kmscon.migration_overrides = Some(MigrationTestOverrides::default());
        let _ = kmscon.resolve_optional_helper("sh");
        kmscon
            .run_native_migration(NativeMigration::Kmscon, None)
            .await
            .expect("kmscon migration runs native package install");
        kmscon
            .run_native_migration(NativeMigration::PodmanAndCrun, None)
            .await
            .expect("podman and crun migration runs native package install");
        assert_eq!(
            kmscon.native_fixture.as_ref().unwrap().operations,
            vec![
                NativeOmarchyOperation::InstallKmscon,
                NativeOmarchyOperation::InstallPodmanAndCrun,
            ]
        );

        let default_tools = owner.path().join("omarchy-mise-default-tools");
        write_test_executable(&default_tools, "#!/bin/sh\nprintf 'node\\n'\n");
        let mise_cleanup = owner.path().join("mise-cleanup");
        write_test_executable(
            &mise_cleanup,
            "#!/bin/sh\nif [ \"$1\" = ls ]; then printf '[{\"version\":\"1.0\",\"source\":null}]'; fi\nexit 0\n",
        );
        let mut pi_cleanup = Commands::new(false, runtime.clone());
        pi_cleanup.native_fixture = Some(empty_fixture());
        pi_cleanup.migration_overrides = Some(MigrationTestOverrides {
            helper_overrides: std::collections::BTreeMap::from([
                ("omarchy-mise-default-tools", default_tools.clone()),
                ("mise", mise_cleanup),
            ]),
            ..Default::default()
        });
        pi_cleanup
            .run_native_migration(NativeMigration::PiCodingAgent, None)
            .await
            .expect("pi migration removes non-user-declared mise tool");
        assert_eq!(
            pi_cleanup.native_fixture.as_ref().unwrap().operations,
            vec![NativeOmarchyOperation::InstallPiCodingAgent]
        );

        let mise_declared = owner.path().join("mise-declared");
        write_test_executable(
            &mise_declared,
            "#!/bin/sh\nprintf '[{\"version\":\"1.0\",\"source\":{\"type\":\"mise.toml\"}}]'\n",
        );
        let mut pi_declared = Commands::new(false, runtime.clone());
        pi_declared.native_fixture = Some(empty_fixture());
        pi_declared.migration_overrides = Some(MigrationTestOverrides {
            helper_overrides: std::collections::BTreeMap::from([
                ("omarchy-mise-default-tools", default_tools.clone()),
                ("mise", mise_declared),
            ]),
            ..Default::default()
        });
        pi_declared
            .run_native_migration(NativeMigration::PiCodingAgent, None)
            .await
            .expect("pi migration keeps user-declared mise tool");

        let mise_empty = owner.path().join("mise-empty");
        write_test_executable(
            &mise_empty,
            "#!/bin/sh\nif [ \"$1\" = ls ]; then printf '[]'; fi\nexit 0\n",
        );
        let mut pi_empty = Commands::new(false, runtime.clone());
        pi_empty.native_fixture = Some(empty_fixture());
        pi_empty.migration_overrides = Some(MigrationTestOverrides {
            helper_overrides: std::collections::BTreeMap::from([
                ("omarchy-mise-default-tools", default_tools.clone()),
                ("mise", mise_empty),
            ]),
            ..Default::default()
        });
        pi_empty
            .run_native_migration(NativeMigration::PiCodingAgent, None)
            .await
            .expect("pi migration skips uninstall when mise list is empty");

        let mise_fail = owner.path().join("mise-fail");
        write_test_executable(&mise_fail, "#!/bin/sh\nexit 1\n");
        let mut pi_mise_fail = Commands::new(false, runtime.clone());
        pi_mise_fail.native_fixture = Some(empty_fixture());
        pi_mise_fail.migration_overrides = Some(MigrationTestOverrides {
            helper_overrides: std::collections::BTreeMap::from([
                ("omarchy-mise-default-tools", default_tools.clone()),
                ("mise", mise_fail),
            ]),
            ..Default::default()
        });
        pi_mise_fail
            .run_native_migration(NativeMigration::PiCodingAgent, None)
            .await
            .expect("pi migration tolerates non-zero mise ls exit");

        let mut pi_no_mise = Commands::new(false, runtime);
        pi_no_mise.native_fixture = Some(empty_fixture());
        pi_no_mise.migration_overrides = Some(MigrationTestOverrides {
            helper_overrides: std::collections::BTreeMap::from([(
                "omarchy-mise-default-tools",
                default_tools,
            )]),
            absent_optional_helpers: std::collections::BTreeSet::from(["mise"]),
            ..Default::default()
        });
        pi_no_mise
            .run_native_migration(NativeMigration::PiCodingAgent, None)
            .await
            .expect("pi migration succeeds when mise is absent");
    }

    #[test]
    fn published_surface_and_podman_migrations_resolve_to_native_equivalents() {
        let owner = private_directory();
        let migrations = owner.path().join("migrations");
        let markers = owner.path().join("markers");
        std::fs::create_dir(&migrations).expect("create migrations dir");
        std::fs::write(
            migrations.join("1794864665.sh"),
            concat!(
                "echo \"Install the Surface Laptop 7 15\\\"'s support package on installs made before it existed\"\n\n",
                "# microsoft-surface-laptop-7-support reads the battery pack's cycle count from\n",
                "# the Surface controller (surface-laptop-7-battery) and keeps the infrared\n",
                "# camera out of camera pickers. Its timer checks for this laptop itself and\n",
                "# starts at the next boot.\n",
                "if ! omarchy-hw-aarch64-qualcomm || ! omarchy-hw-match-device-tree microsoft,romulus15; then\n",
                "  exit 0\n",
                "fi\n\n",
                "omarchy-pkg-add microsoft-surface-laptop-7-support\n",
            ),
        )
        .expect("write 1794864665.sh");
        std::fs::write(
            migrations.join("1795337583.sh"),
            concat!(
                "echo \"Install the Surface Laptop 7 13.8\\\"'s Wi-Fi and Bluetooth addresses, iptsd and camera relay\"\n\n",
                "# See install/hardware/microsoft/surface-laptop-7.sh. Without the addresses\n",
                "# Bluetooth has no controller, iptsd gives the touchpad its gestures and runs\n",
                "# the touchscreen, and microsoft-surface-laptop-7-support relays the front\n",
                "# camera to a webcam device. Packages already installed are skipped.\n",
                "if ! omarchy-hw-aarch64-qualcomm || ! omarchy-hw-match-device-tree microsoft,romulus13; then\n",
                "  exit 0\n",
                "fi\n\n",
                "omarchy-pkg-add microsoft-surface-snapdragon-addresses iptsd microsoft-surface-laptop-7-support\n",
            ),
        )
        .expect("write 1795337583.sh");
        std::fs::write(
            migrations.join("1795284903.sh"),
            r#"echo "Install the FaceTime HD camera driver on Intel Macs that have one"

# Fresh installs get this from install/hardware/apple/fix-facetimehd.sh. Existing
# Macs only pick it up on omarchy update via this migration.
if omarchy-hw-facetimehd; then
  source "$OMARCHY_PATH/install/hardware/apple/fix-facetimehd.sh"

  # The module only loads at boot, so the camera stays missing until then.
  (( ${#packages[@]} == 0 )) || omarchy-state set reboot-required

  # The leaf only enables the fetch for the next boot; on a running system it can start now.
  if pacman -Q facetimehd-firmware-fetcher &>/dev/null; then
    sudo systemctl start --no-block facetimehd-firmware-fetcher.service
  fi
fi
"#,
        )
        .expect("write 1795284903.sh");
        std::fs::write(
            migrations.join("1795318856.sh"),
            r#"echo "Install Pi as a package instead of a mise tool"

# The settings package drops Pi's mise declaration. Until it has, stay pending:
# the declaration would only install Pi through mise again.
if omarchy-mise-default-tools list | grep -qx pi; then
  echo "Waiting for the omarchy-settings package that drops Pi from the default mise tools" >&2
  exit 75
fi

omarchy-pkg-add pi-coding-agent

# mise's shims come before /usr/bin on PATH, and the shim left by the dropped
# declaration fails rather than falling through to the package. A Pi the user
# declared in a mise config of their own is theirs and stays.
if ! mise ls pi --json | jq -e 'any(.[]; .source)' >/dev/null; then
  mise uninstall --all pi
  mise reshim
fi
"#,
        )
        .expect("write 1795318856.sh");
        std::fs::write(
            migrations.join("1795354955.sh"),
            r#"echo "Install kmscon, which setup after a factory reset is drawn in"

omarchy-pkg-add kmscon
"#,
        )
        .expect("write 1795354955.sh");
        std::fs::write(
            migrations.join("1795354646.sh"),
            concat!(
                "echo \"Install Podman and crun, which run local models, on machines installed before they were base packages\"\n\n",
                "omarchy-pkg-add podman crun\n",
            ),
        )
        .expect("write 1795354646.sh");

        let pending =
            pending_migrations(&migrations, &markers).expect("resolve published migrations");
        assert_eq!(pending.len(), 6);
        assert_eq!(
            pending[0].native,
            Some(NativeMigration::SkipQualcommHardware)
        );
        assert_eq!(pending[1].native, Some(NativeMigration::FacetimeHdCamera));
        assert_eq!(pending[2].native, Some(NativeMigration::PiCodingAgent));
        assert_eq!(
            pending[3].native,
            Some(NativeMigration::SkipQualcommHardware)
        );
        assert_eq!(pending[4].native, Some(NativeMigration::PodmanAndCrun));
        assert_eq!(pending[5].native, Some(NativeMigration::Kmscon));
    }
}
