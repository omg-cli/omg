//! Prepare reviewed runtimes and launch tasks with per-command arguments and environment.

use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};

use super::admission::{admitted_runtime_for_command, validate_venv_python};
use super::discovery::load_native_mise_tasks;
use super::environment::{apply_resolved_environment, command_environment};
use super::runtime::select_runtime_paths;

static TASK_SETUP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(super) fn lock_task_setup() -> std::sync::MutexGuard<'static, ()> {
    TASK_SETUP_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Validate an executable command spawned argv-directly (no shell).
pub(super) fn validate_executable_command(cmd: &str) -> anyhow::Result<()> {
    if cmd.is_empty() {
        anyhow::bail!("Command must not be empty");
    }
    if let Some(c) = cmd.chars().find(|c| c.is_control()) {
        anyhow::bail!("Invalid control character {c:?} in command");
    }
    Ok(())
}

pub(super) fn execute_native_mise_task(
    directory: &Path,
    name: &str,
    extra_args: &[String],
) -> Result<()> {
    // Use one fresh declaration snapshot for both commands and env.
    // Validate the entire graph before any dependency can execute.
    let declarations = load_native_mise_tasks(directory)?;
    let plan = crate::config::mise_tasks::plan(&declarations, name)?;
    for native in plan {
        if native.runs.is_empty() {
            continue;
        }
        let args = vec!["-c".to_string(), native.script(), native.name.clone()];
        let forwarded = if native.name == name { extra_args } else { &[] };
        execute_process_in(
            "sh",
            &args,
            forwarded,
            Some(&native.env),
            directory,
            &native.directory,
            &native.root,
        )
        .with_context(|| format!("Mise task {:?} failed", native.name))?;
    }
    Ok(())
}

pub(super) fn execute_process(
    cmd: &str,
    args: &[String],
    extra_args: &[String],
    task_env: Option<&crate::config::mise_env::MiseEnv>,
) -> Result<()> {
    let directory = std::env::current_dir()?;
    execute_process_in(
        cmd, args, extra_args, task_env, &directory, &directory, &directory,
    )
}

pub(super) fn execute_process_in(
    cmd: &str,
    args: &[String],
    extra_args: &[String],
    task_env: Option<&crate::config::mise_env::MiseEnv>,
    current_dir: &Path,
    working_dir: &Path,
    task_root: &Path,
) -> Result<()> {
    // Project selection remains tied to the invocation directory. Each task
    // gets its own cwd and declaring root without changing process-global cwd.
    anyhow::ensure!(
        working_dir.is_dir(),
        "Task directory does not exist: {}",
        working_dir.display()
    );
    // Parallel tasks share one terminal and one managed-runtime store. Keep
    // prompts and runtime/corepack installation inside a single setup owner,
    // then release the lock before running the actual task processes.
    let setup_guard = lock_task_setup();
    let mut selected_paths = select_runtime_paths(cmd, current_dir)?;
    let mut runtime_admissions = Vec::with_capacity(selected_paths.len());
    let mut path_additions = Vec::with_capacity(selected_paths.len());
    for (runtime, bin_path) in &selected_paths {
        runtime_admissions.push(crate::runtimes::security::admit_selected_path(
            runtime,
            bin_path,
            crate::runtimes::security::ReviewMode::FreshAttended,
        )?);
        path_additions.push(bin_path.display().to_string());
    }

    // Auto-activate python virtual environment if present
    // Check for .venv or venv in current directory
    let venv_path = [".venv", "venv"]
        .into_iter()
        .map(|name| current_dir.join(name))
        .find(|path| path.exists());

    let mut command = Command::new(cmd);
    command.current_dir(working_dir);
    // SECURITY: cmd is spawned argv-directly (no shell), so metacharacters are
    // inert. Reject only what makes an executable path unusable: emptiness and
    // control characters (including NUL). Package-name rules would wrongly
    // reject legitimate relative-path tools like `./gradlew` or `./mvnw`.
    validate_executable_command(cmd)?;

    // Arguments are passed directly to `Command::args` without a shell.
    // Preserve metacharacters verbatim for filters, regular expressions, and
    // literal values such as `$HOME`.

    command.args(args);
    command.args(extra_args);

    // Inject virtual env
    if let Some(venv) = &venv_path {
        let bin_path = venv.join("bin");
        if bin_path.is_dir() {
            let selected = selected_paths
                .iter()
                .find(|(runtime, _)| runtime == "python");
            let base = validate_venv_python(venv, selected.map(|(_, bin)| bin.as_path()))?;
            runtime_admissions.push(crate::runtimes::security::admit_selected_path(
                "python",
                &base,
                crate::runtimes::security::ReviewMode::FreshAttended,
            )?);
            if selected.is_none() {
                selected_paths.push(("python".to_owned(), base));
            }
            // Prepend venv/bin to path additions (higher priority)
            path_additions.insert(0, bin_path.display().to_string());

            // Set VIRTUAL_ENV
            command.env("VIRTUAL_ENV", venv.display().to_string());
            // Unset PYTHONHOME if set, to ensure venv is used correctly
            command.env_remove("PYTHONHOME");
        }
    }

    // mise `[env]` parity (strict: tasks fail closed on missing files and
    // unmet `required` entries). Resolved against the tool-augmented PATH so
    // `tools = true` entries see their final value; `_.path` dirs slot after
    // the tool bin dirs above.
    let base_env = command_environment(&command)?;
    let overlaid = crate::config::mise_env::with_path_overlay(&base_env, &path_additions);
    let mise_env = crate::config::mise_env::load_mise_env_chain(
        current_dir,
        &overlaid,
        crate::config::mise_env::Strictness::Strict,
    )?;

    if !path_additions.is_empty()
        && let Ok(current_path) = std::env::var("PATH")
    {
        let new_path = format!("{}:{}", path_additions.join(":"), current_path);
        command.env("PATH", new_path);
    }

    apply_resolved_environment(&mut command, &mise_env)?;

    if let Some(parsed) = task_env {
        let effective = command_environment(&command)?;
        let resolved = crate::config::mise_env::resolve_task_env(parsed, &effective, task_root)?;
        apply_resolved_environment(&mut command, &resolved)?;
    }

    if let Some(venv) = venv_path.as_ref().filter(|path| path.join("bin").is_dir()) {
        let selected = selected_paths
            .iter()
            .find(|(runtime, _)| runtime == "python");
        validate_venv_python(venv, selected.map(|(_, bin)| bin.as_path()))?;
    }
    if let Some((executable, argv0, admission)) =
        admitted_runtime_for_command(&command, &selected_paths, venv_path.as_deref())?
    {
        let mut pinned = Command::new(executable);
        #[cfg(unix)]
        if let Some(argv0) = argv0 {
            use std::os::unix::process::CommandExt as _;
            pinned.arg0(argv0);
        }
        #[cfg(not(unix))]
        anyhow::ensure!(
            argv0.is_none(),
            "Virtualenv invocation requires Unix argument support"
        );
        pinned.args(command.get_args());
        if let Some(directory) = command.get_current_dir() {
            pinned.current_dir(directory);
        }
        for (key, value) in command.get_envs() {
            if let Some(value) = value {
                pinned.env(key, value);
            } else {
                pinned.env_remove(key);
            }
        }
        command = pinned;
        runtime_admissions.push(admission);
    }
    for admission in &runtime_admissions {
        admission.verify_before_execution()?;
    }
    drop(setup_guard);
    let status = command
        .status()
        .with_context(|| format!("Failed to execute '{cmd}'"))?;

    if !status.success() {
        anyhow::bail!("Task failed with exit code: {:?}", status.code());
    }

    Ok(())
}
