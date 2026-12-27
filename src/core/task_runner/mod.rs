//! Polyglot task runner: detection, runtime admission, execution, watch, and parallel modes.

mod detect;
mod modes;
mod project_install;
mod project_manager;
mod runtime;

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};

#[cfg(test)]
use self::detect::parse_package_manager_name;
use self::detect::{detect_js_package_manager, detect_js_runtime, load_native_mise_tasks};
#[cfg(test)]
use self::modes::{
    MAX_PARALLEL_TASKS, is_ignored_watch_path, parse_parallel_task_names, process_watch_events,
    run_on_blocking_worker,
};
use self::runtime::{
    admitted_runtime_for_command, confirm_interactively, ensure_bun_runtime, ensure_go_runtime,
    ensure_java_runtime, ensure_js_package_manager, ensure_node_runtime, ensure_python_runtime,
    ensure_ruby_runtime, find_rust_toolchain_file, resolve_program_from_path, run_async,
    rustup_controls_system_rust, validate_venv_python,
};
#[cfg(test)]
use self::runtime::{
    resolve_nvm_alias, runtime_version_satisfies, same_executable_file, system_runtime_satisfies,
};
use crate::cli::style;
use crate::hooks;
use crate::runtimes::rust::RustManager;

pub use self::detect::{Ecosystem, OmgProjectConfig, Task, TaskDetector, detect_tasks};
pub use self::modes::{run_task_watch, run_tasks_parallel};

static TASK_SETUP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_task_setup() -> std::sync::MutexGuard<'static, ()> {
    TASK_SETUP_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Canonicalize a JavaScript package-manager executable name (CWE-178:
/// strips directory prefixes, ASCII-lowercases, strips Windows executable
/// extensions, and maps `yarnpkg` -> `yarn`).
pub(super) fn normalize_js_manager(program: &OsStr) -> Option<&'static str> {
    let raw = program.to_str()?;
    let basename = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let lower = basename.to_ascii_lowercase();
    let stem = [".exe", ".cmd", ".bat", ".ps1", ".com"]
        .into_iter()
        .find_map(|ext| lower.strip_suffix(ext))
        .unwrap_or(&lower);
    match stem {
        "npm" => Some("npm"),
        "pnpm" => Some("pnpm"),
        "yarn" | "yarnpkg" => Some("yarn"),
        "bun" => Some("bun"),
        _ => None,
    }
}

/// Package managers that consume flags meant for the underlying script unless
/// the flags follow a `--` separator.
fn needs_arg_separator(command: &str) -> bool {
    matches!(
        normalize_js_manager(OsStr::new(command)),
        Some("npm" | "yarn")
    ) || command.eq_ignore_ascii_case("composer")
}

fn validate_task_name(task_name: &str) -> Result<()> {
    if task_name.is_empty()
        || task_name.starts_with('-')
        || task_name
            .chars()
            .any(|c| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | ':' | '.'))
    {
        anyhow::bail!("Invalid task name: {task_name}");
    }
    Ok(())
}

/// Execute a task with advanced options.
///
/// Task resolution order:
/// 1. Detected tasks from project manifests (`package.json`, `Cargo.toml`, …).
/// 2. Ordered manifest-driven fallbacks (`make`, `npm run`, `task`, …).
/// 3. As a final resort, `task_name` itself is executed as a command resolved
///    from `PATH`. This passthrough is intentional and bounded: the name was
///    validated against `[A-Za-z0-9._:-]` up front, so `omg run <tool>` behaves
///    like invoking `<tool>` directly.
pub fn run_task_advanced(
    task_name: &str,
    extra_args: &[String],
    using: Option<&str>,
    all: bool,
) -> Result<()> {
    let current_dir = std::env::current_dir()?;
    run_task_advanced_in(&current_dir, task_name, extra_args, using, all)
}

pub(super) fn run_task_in(
    current_dir: &Path,
    task_name: &str,
    extra_args: &[String],
) -> Result<()> {
    run_task_advanced_in(current_dir, task_name, extra_args, None, false)
}

fn run_task_advanced_in(
    current_dir: &Path,
    task_name: &str,
    extra_args: &[String],
    using: Option<&str>,
    all: bool,
) -> Result<()> {
    validate_task_name(task_name)?;

    let detector = TaskDetector::new(current_dir.to_path_buf())?;
    let matches = detector.resolve(task_name, using, all)?;

    if matches.is_empty() {
        anyhow::ensure!(!all, "No detected task named '{task_name}'");
        if project_install::is_manager_operation(task_name, extra_args)
            || project_manager::is_scoped_operation(task_name, extra_args)
        {
            return execute_process_in(
                task_name,
                &[],
                extra_args,
                None,
                current_dir,
                current_dir,
                current_dir,
            );
        }
        // Ordered fallback table: (marker_files, command, args_before_task).
        // `None` resolves the JS package manager lazily from `package.json`
        // only when that fallback entry is actually selected.
        const FALLBACKS: &[(&[&str], Option<&str>, &[&str])] = &[
            (&["Makefile"], Some("make"), &[]),
            (&["package.json"], None, &["run"]),
            (&["Taskfile.yml", "Taskfile.yaml"], Some("task"), &[]),
            (&["Rakefile"], Some("rake"), &[]),
            (&["Pipfile"], Some("pipenv"), &["run"]),
            (&["deno.json"], Some("deno"), &["task"]),
            (&["composer.json"], Some("composer"), &["run-script"]),
        ];

        for (markers, cmd, prefix_args) in FALLBACKS {
            if markers.iter().any(|f| current_dir.join(f).exists()) {
                let resolved_cmd;
                let cmd = if let Some(cmd) = cmd {
                    *cmd
                } else {
                    resolved_cmd = detect_js_package_manager(current_dir)?
                        .unwrap_or_else(|| "npm".to_string());
                    resolved_cmd.as_str()
                };
                let display_cmd = if prefix_args.is_empty() {
                    format!("{cmd} {task_name}")
                } else {
                    format!("{cmd} {} {task_name}", prefix_args.join(" "))
                };
                println!(
                    "{} Task '{task_name}' not found, trying '{display_cmd}'...",
                    style::caution("→")
                );
                let mut args: Vec<String> = prefix_args
                    .iter()
                    .map(std::string::ToString::to_string)
                    .collect();
                args.push(task_name.to_string());
                return execute_process_in(
                    cmd,
                    &with_arg_separator(cmd, args, extra_args),
                    extra_args,
                    None,
                    current_dir,
                    current_dir,
                    current_dir,
                );
            }
        }

        return execute_process_in(
            task_name,
            &[],
            extra_args,
            None,
            current_dir,
            current_dir,
            current_dir,
        );
    }

    for task in matches {
        println!(
            "{} Running task '{}' via {} ({})...",
            style::runtime("OMG"),
            style::package(&task.name),
            style::community(&task.ecosystem.to_string()),
            style::accent(&task.source)
        );

        if task.ecosystem == Ecosystem::Mise {
            execute_native_mise_task(current_dir, &task.name, extra_args)?;
        } else {
            execute_process_in(
                &task.command,
                &with_arg_separator(&task.command, task.args, extra_args),
                extra_args,
                None,
                current_dir,
                current_dir,
                current_dir,
            )?;
        }
    }

    Ok(())
}

pub fn run_task(task_name: &str, extra_args: &[String]) -> Result<()> {
    run_task_advanced(task_name, extra_args, None, false)
}

/// Prepend a `--` separator before user extra args for package managers that
/// would otherwise swallow script-intended flags (e.g. `npm run build --minify`
/// is consumed by npm itself).
fn with_arg_separator(
    command: &str,
    mut task_args: Vec<String>,
    extra_args: &[String],
) -> Vec<String> {
    if !extra_args.is_empty()
        && matches!(
            task_args.first().map(String::as_str),
            Some("run" | "run-script")
        )
        && needs_arg_separator(command)
    {
        task_args.push("--".to_string());
    }
    task_args
}

/// Validate an executable command spawned argv-directly (no shell).
fn validate_executable_command(cmd: &str) -> Result<()> {
    if cmd.is_empty() {
        anyhow::bail!("Command must not be empty");
    }
    if let Some(c) = cmd.chars().find(|c| c.is_control()) {
        anyhow::bail!("Invalid control character {c:?} in command");
    }
    Ok(())
}

fn command_environment(command: &Command) -> Result<HashMap<String, String>> {
    let mut effective = HashMap::new();
    for (key, value) in std::env::vars_os() {
        let Ok(key) = key.into_string() else {
            continue; // A non-Unicode name cannot be referenced by a mise template.
        };
        let value = value
            .into_string()
            .map_err(|_| anyhow::anyhow!("Inherited environment value for {key:?} is not UTF-8"))?;
        effective.insert(key, value);
    }
    for (key, value) in command.get_envs() {
        let key = key.to_str().context("Environment name is not UTF-8")?;
        if let Some(value) = value {
            effective.insert(
                key.to_string(),
                value
                    .to_str()
                    .context("Environment value is not UTF-8")?
                    .to_string(),
            );
        } else {
            effective.remove(key);
        }
    }
    Ok(effective)
}

fn apply_resolved_environment(
    command: &mut Command,
    resolved: &crate::config::mise_env::ResolvedEnv,
) {
    for (key, value) in &resolved.set {
        command.env(key, value);
    }
    for key in &resolved.unset {
        command.env_remove(key);
    }
}

fn execute_native_mise_task(directory: &Path, name: &str, extra_args: &[String]) -> Result<()> {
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

fn maybe_install_rust_toolchain(
    rust_manager: &RustManager,
    request: &crate::runtimes::rust::RustToolchainRequest,
    status: &crate::runtimes::rust::RustToolchainStatus,
    confirm: impl FnOnce(&str) -> Result<bool>,
) -> Result<()> {
    if rust_toolchain_needs_install(status, confirm)? {
        run_async(rust_manager.ensure_toolchain(request))?;
    }
    Ok(())
}

fn rust_toolchain_needs_install(
    status: &crate::runtimes::rust::RustToolchainStatus,
    confirm: impl FnOnce(&str) -> Result<bool>,
) -> Result<bool> {
    if status.needs_install
        || !status.missing_components.is_empty()
        || !status.missing_targets.is_empty()
    {
        let prompt = format!("Rust toolchain '{}' is missing. Install now?", status.name);
        if confirm(&prompt)? {
            return Ok(true);
        }
        anyhow::bail!("Rust toolchain setup cancelled");
    }
    Ok(false)
}

fn ensure_js_manager_available(
    name: &str,
    has_managed_node: bool,
    current_path: Option<&str>,
) -> Result<()> {
    if !has_managed_node && resolve_program_from_path(OsStr::new("corepack"), current_path).is_err()
    {
        anyhow::bail!(
            "{name} is missing and corepack is unavailable. Install {name} or enable corepack."
        );
    }
    Ok(())
}

fn execute_process_in(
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
    let operation_args: Vec<_> = args.iter().chain(extra_args).cloned().collect();
    let reviewed_operation = project_manager::requires_review(cmd, &operation_args);
    anyhow::ensure!(
        !reviewed_operation || task_env.is_none_or(|env| env.sources.is_empty()),
        "A reviewed dependency operation cannot source task environment scripts before resolution"
    );
    if let Some(toolchain_file) = find_rust_toolchain_file(current_dir) {
        // Only rustup proxy executables honor rust-toolchain files. A distro
        // rustc/cargo on PATH must not silently bypass the project pin.
        if !rustup_controls_system_rust() {
            let rust_manager = RustManager::new();
            let request = RustManager::parse_toolchain_file(&toolchain_file)?;
            let status = rust_manager.toolchain_status(&request)?;
            maybe_install_rust_toolchain(&rust_manager, &request, &status, confirm_interactively)?;
        }
        // Runtime selection below still requires reviewed managed bytes when
        // rustup owns PATH; do not silently install a competing toolchain here.
    }
    let mut versions = hooks::detect_versions(current_dir)?;
    if let Some((runtime, default_version)) = detect_js_runtime(current_dir)? {
        versions.entry(runtime).or_insert(default_version);
    }
    let cmd_name = Path::new(cmd).file_name().and_then(OsStr::to_str);
    if !current_dir.join("mise.toml").exists()
        && let Some(name @ ("pnpm" | "yarn")) = cmd_name
    {
        let current_path = std::env::var("PATH").ok();
        let has_manager =
            resolve_program_from_path(OsStr::new(name), current_path.as_deref()).is_ok();
        if !has_manager {
            let has_managed_node = crate::runtimes::NodeManager::new()
                .list_installed()
                .is_ok_and(|installed| !installed.is_empty());
            ensure_js_manager_available(name, has_managed_node, current_path.as_deref())?;
        }
    }
    // Resolve all required runtimes. Sequential processing is required because
    // individual resolvers may ask the user to confirm an installation.
    let runtime_resolvers: &[(&str, fn(&str) -> Result<String>)] = &[
        ("node", ensure_node_runtime),
        ("bun", ensure_bun_runtime),
        ("python", ensure_python_runtime),
        ("go", ensure_go_runtime),
        ("ruby", ensure_ruby_runtime),
        ("java", ensure_java_runtime),
    ];

    for (runtime_name, resolver) in runtime_resolvers {
        if let Some(version) = versions.get(*runtime_name).cloned() {
            let resolved = resolver(&version)?;
            versions.insert((*runtime_name).to_string(), resolved);
        }
    }
    let mut selected_paths = hooks::selected_runtime_paths(&versions)?;
    for runtime in versions.keys() {
        anyhow::ensure!(
            !crate::runtimes::SUPPORTED_RUNTIMES.contains(&runtime.as_str())
                || selected_paths
                    .iter()
                    .any(|(selected, _)| selected == runtime),
            "Requested {runtime} has no selected installation with advisory authority; run omg use {runtime} <version> before this task"
        );
    }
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

    let venv_path = [".venv", "venv"]
        .into_iter()
        .map(|name| current_dir.join(name))
        .find(|path| path.exists());

    let mut command = Command::new(cmd);
    command.current_dir(working_dir);
    // Spawned argv-directly (no shell); reject only empty names and control chars.
    validate_executable_command(cmd)?;

    command.args(args);
    command.args(extra_args);

    let mut validated_venv_base = None;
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
                selected_paths.push(("python".to_owned(), base.clone()));
            }
            validated_venv_base = Some(base);
            path_additions.insert(0, bin_path.display().to_string());
            command.env("VIRTUAL_ENV", venv.display().to_string());
            command.env_remove("PYTHONHOME");
        }
    }

    // mise `[env]` parity (strict: tasks fail closed on missing files and
    // unmet `required` entries). Resolved against the tool-augmented PATH so
    // `tools = true` entries see their final value; `_.path` dirs slot after
    // the tool bin dirs above.
    let base_env = command_environment(&command)?;
    let overlaid = crate::config::mise_env::with_path_overlay(&base_env, &path_additions);
    let mise_env = crate::config::mise_env::load_mise_env_chain_with_sources(
        current_dir,
        &overlaid,
        !reviewed_operation,
    )?;

    if !path_additions.is_empty()
        && let Some(new_path) = overlaid.get("PATH")
    {
        command.env("PATH", new_path);
    }

    apply_resolved_environment(&mut command, &mise_env);

    if let Some(parsed) = task_env {
        let effective = command_environment(&command)?;
        let resolved = crate::config::mise_env::resolve_task_env(parsed, &effective, task_root)?;
        apply_resolved_environment(&mut command, &resolved);
    }

    ensure_js_package_manager(&mut command)?;
    if let Some((executable, argv0, admission)) = admitted_runtime_for_command(
        &command,
        &selected_paths,
        venv_path.as_deref(),
        validated_venv_base.as_deref(),
    )? {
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
    verify_runtime_admissions(&runtime_admissions)?;
    drop(setup_guard);
    run_project_manager_or_continue(
        cmd,
        &mut command,
        working_dir,
        &runtime_admissions,
        |c, cmd, dir, verify| project_manager::execute(c, cmd, dir, verify),
    )
}

fn run_project_manager_or_continue<F>(
    cmd: &str,
    command: &mut Command,
    working_dir: &Path,
    runtime_admissions: &[crate::runtimes::security::RuntimeAdmission],
    execute_fn: F,
) -> Result<()>
where
    F: FnOnce(&str, &Command, &Path, &dyn Fn() -> Result<()>) -> Result<bool>,
{
    let verify = || verify_runtime_admissions(runtime_admissions);
    if execute_fn(cmd, command, working_dir, &verify)? {
        return Ok(());
    }
    let project = project_install::review(cmd, command, working_dir)?;
    verify()?;
    let status = command
        .status()
        .with_context(|| format!("Failed to execute '{cmd}'"))?;

    if let Some(project) = project {
        project.report_changes(working_dir);
    }
    anyhow::ensure!(
        status.success(),
        "Task failed with exit code: {:?}",
        status.code()
    );

    Ok(())
}

fn verify_runtime_admissions(
    runtime_admissions: &[crate::runtimes::security::RuntimeAdmission],
) -> Result<()> {
    for admission in runtime_admissions {
        admission.verify_before_execution()?;
    }
    Ok(())
}

#[cfg(test)]
#[expect(clippy::unwrap_used)] // Idiomatic in tests: panics on failure with clear error context
mod tests;

#[cfg(test)]
mod wave3_tests;

#[cfg(test)]
mod coverage_tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[cfg(unix)]
    struct CwdGuard(std::path::PathBuf);
    #[cfg(unix)]
    impl Drop for CwdGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn run_task_advanced_covers_manager_passthrough_and_native_mise_task() {
        let original = std::env::current_dir().expect("cwd");
        let _guard = CwdGuard(original);

        let empty = TempDir::new().expect("empty tempdir");
        std::env::set_current_dir(empty.path()).expect("chdir empty");
        temp_env::with_var("PATH", Some(""), || {
            let err = run_task_advanced("yarn", &["install".to_string()], None, false)
                .expect_err("missing yarn must fail");
            assert!(err.to_string().contains("yarn"));
        });

        let mise_dir = TempDir::new().expect("mise tempdir");
        fs::write(
            mise_dir.path().join("mise.toml"),
            "[tasks.child]\nrun = \"true\"\n[tasks.parent]\ndepends = [\"child\"]\n",
        )
        .expect("write mise.toml");
        std::env::set_current_dir(mise_dir.path()).expect("chdir mise");
        run_task_advanced("parent", &[], None, false).expect("native mise task succeeds");
    }

    #[test]
    #[serial_test::serial]
    fn execute_process_in_rejects_missing_working_dir_and_checks_rust_toolchain() {
        let root = TempDir::new().expect("tempdir");
        let missing = root.path().join("does-not-exist");
        let err = execute_process_in("true", &[], &[], None, root.path(), &missing, root.path())
            .expect_err("missing working dir must fail");
        assert!(err.to_string().contains("Task directory does not exist"));

        // Cover rust_toolchain_needs_install: up-to-date, confirmed install, and cancelled.
        let satisfied = crate::runtimes::rust::RustToolchainStatus {
            name: "1.80.0".into(),
            needs_install: false,
            missing_components: vec![],
            missing_targets: vec![],
        };
        assert!(
            !rust_toolchain_needs_install(&satisfied, |_| Ok(false)).expect("satisfied toolchain")
        );
        let missing_comp = crate::runtimes::rust::RustToolchainStatus {
            name: "1.80.0".into(),
            needs_install: false,
            missing_components: vec!["clippy".into()],
            missing_targets: vec![],
        };
        assert!(
            rust_toolchain_needs_install(&missing_comp, |_| Ok(true))
                .expect("confirmed rust install")
        );
        let missing_target = crate::runtimes::rust::RustToolchainStatus {
            name: "1.80.0".into(),
            needs_install: false,
            missing_components: vec![],
            missing_targets: vec!["wasm32-unknown-unknown".into()],
        };
        assert!(
            rust_toolchain_needs_install(&missing_target, |_| Ok(false))
                .expect_err("cancelled rust install")
                .to_string()
                .contains("Rust toolchain setup cancelled")
        );
        let rust_manager = RustManager::new();
        let bad_req = crate::runtimes::rust::RustToolchainRequest {
            channel: "../invalid".into(),
            components: vec![],
            targets: vec![],
            profile: None,
        };
        maybe_install_rust_toolchain(&rust_manager, &bad_req, &satisfied, |_| Ok(false))
            .expect("satisfied skips install");
        assert!(
            maybe_install_rust_toolchain(&rust_manager, &bad_req, &missing_comp, |_| Ok(true))
                .is_err()
        );

        // Cover .venv without bin/ subdir and strict mise.toml load error.
        let mise_err_dir = TempDir::new().expect("mise err dir");
        fs::create_dir(mise_err_dir.path().join(".venv")).expect("empty venv");
        fs::write(
            mise_err_dir.path().join("mise.toml"),
            "[env]\nREQ = { required = true }\n",
        )
        .expect("strict mise");
        assert!(
            execute_process_in(
                "true",
                &[],
                &[],
                None,
                mise_err_dir.path(),
                mise_err_dir.path(),
                mise_err_dir.path(),
            )
            .is_err()
        );

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            use std::os::unix::fs::PermissionsExt as _;

            // Cover non-UTF-8 env key skip in command_environment.
            let non_utf8_key = OsStr::from_bytes(b"OMG_NON_UTF8_\xff");
            temp_env::with_var(non_utf8_key, Some("val"), || {
                let env = command_environment(&Command::new("sh")).expect("env skips non-utf8 key");
                assert!(!env.contains_key("OMG_NON_UTF8_\u{fffd}"));
            });

            // Cover pnpm provided via mise.toml [env._].path when ambient PATH is empty.
            let sandbox = TempDir::new().expect("sandbox");
            let bin_dir = sandbox.path().join("bin");
            let proj = sandbox.path().join("proj");
            let home = sandbox.path().join("home");
            for d in [&bin_dir, &proj, &home] {
                fs::create_dir_all(d).expect("mkdir");
            }
            let pnpm_path = bin_dir.join("pnpm");
            fs::write(&pnpm_path, "#!/bin/sh\nexit 0\n").expect("write pnpm");
            fs::set_permissions(&pnpm_path, fs::Permissions::from_mode(0o755)).expect("chmod");
            fs::write(
                proj.join("mise.toml"),
                format!("[env._]\npath = ['{}']\n", bin_dir.display()),
            )
            .expect("write mise.toml");
            temp_env::with_vars(
                [
                    ("PATH", Some(OsStr::new(""))),
                    ("HOME", Some(home.as_os_str())),
                ],
                || {
                    execute_process_in(
                        "pnpm",
                        &["--version".into()],
                        &[],
                        None,
                        &proj,
                        &proj,
                        &proj,
                    )
                    .expect("pnpm from mise.toml PATH overlay succeeds with empty ambient PATH");

                    let err = execute_process_in(
                        "yarn",
                        &["--version".into()],
                        &[],
                        None,
                        &proj,
                        &proj,
                        &proj,
                    )
                    .expect_err("missing yarn fails via ensure_js_package_manager");
                    assert!(err.to_string().contains("omg tool install yarn"));
                },
            );

            // Cover run_task_in resolving tasks in the passed directory instead of process cwd.
            let task_dir = sandbox.path().join("task-dir");
            fs::create_dir_all(&task_dir).expect("task dir");
            fs::write(
                task_dir.join("mise.toml"),
                "[tasks.ping]\nrun = \"printf ok > ran\"\n",
            )
            .expect("write task mise.toml");
            run_task_in(&task_dir, "ping", &[]).expect("run_task_in runs task in target dir");
            assert_eq!(fs::read_to_string(task_dir.join("ran")).expect("ran"), "ok");

            // Cover Makefile fallback without parsing unrelated fallback manifests.
            let fallback_dir = sandbox.path().join("fallback-dir");
            fs::create_dir_all(&fallback_dir).expect("fallback dir");
            fs::write(fallback_dir.join("Makefile"), "").expect("write Makefile");
            let make_bin = bin_dir.join("make");
            fs::write(&make_bin, "#!/bin/sh\nprintf \"%s\" \"$1\" > made\n").expect("write make");
            fs::set_permissions(&make_bin, fs::Permissions::from_mode(0o755)).expect("chmod make");
            temp_env::with_var("PATH", Some(bin_dir.as_os_str()), || {
                run_task_in(&fallback_dir, "custom", &[]).expect("Makefile fallback succeeds");
            });
            assert_eq!(
                fs::read_to_string(fallback_dir.join("made")).expect("made"),
                "custom"
            );
            ensure_js_manager_available("yarn", true, None)
                .expect("managed node satisfies yarn availability");
            assert!(ensure_js_manager_available("yarn", false, Some("")).is_err());
        }

        fs::write(
            root.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.99.99\"\n",
        )
        .expect("write rust-toolchain.toml");
        temp_env::with_var("PATH", Some(""), || {
            let err = execute_process_in(
                "true",
                &[],
                &[],
                None,
                root.path(),
                root.path(),
                root.path(),
            )
            .expect_err("missing rust toolchain must prompt in non-TTY");
            assert!(
                err.to_string()
                    .contains("Interactive confirmation required")
            );
        });
        let mut fake_pnpm = Command::new("pnpm");
        run_project_manager_or_continue("pnpm", &mut fake_pnpm, root.path(), &[], |_, _, _, v| {
            v()?;
            Ok(true)
        })
        .expect("project manager dispatch invokes verify closure and returns early");
    }

    #[test]
    #[serial_test::serial]
    fn ensure_js_package_manager_keeps_registry_environment_clean() {
        let sandbox = TempDir::new().expect("sandbox tempdir");
        let bin_dir = sandbox.path().join("bin");
        fs::create_dir_all(&bin_dir).expect("create bin dir");
        for manager in ["pnpm", "yarn"] {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let path = bin_dir.join(manager);
                fs::write(&path, "#!/bin/sh\nexit 0\n").expect("write manager shim");
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
                    .expect("chmod manager shim");
            }
            #[cfg(not(unix))]
            {
                let path = bin_dir.join(format!("{manager}.cmd"));
                fs::write(&path, "@echo off\r\nexit /b 0\r\n").expect("write manager shim");
            }
        }

        crate::core::security::project_lock::with_clean_registry_env(|| {
            let mut npm_cmd = Command::new("npm");
            npm_cmd.arg("ci");
            ensure_js_package_manager(&mut npm_cmd).expect("ensure npm");
            assert!(
                npm_cmd.get_envs().any(|(k, v)| {
                    k == OsStr::new("COREPACK_ENABLE_NETWORK") && v == Some(OsStr::new("0"))
                }),
                "ensure_js_package_manager must set COREPACK_ENABLE_NETWORK=0 on npm"
            );
            assert!(
                crate::core::security::project_lock::registry_environment_clean(&npm_cmd),
                "ensure_js_package_manager must keep npm command clean"
            );

            for manager in ["pnpm", "yarn"] {
                let mut cmd = Command::new(manager);
                cmd.arg("install").env("PATH", bin_dir.as_os_str());
                ensure_js_package_manager(&mut cmd).expect("ensure js package manager");
                assert!(
                    cmd.get_envs().any(|(k, v)| {
                        k == OsStr::new("COREPACK_ENABLE_NETWORK") && v == Some(OsStr::new("0"))
                    }),
                    "ensure_js_package_manager must set COREPACK_ENABLE_NETWORK=0 on {manager}"
                );
                assert!(
                    crate::core::security::project_lock::registry_environment_clean(&cmd),
                    "ensure_js_package_manager must keep {manager} command clean"
                );
            }

            temp_env::with_var("COREPACK_ENABLE_NETWORK", Some("1"), || {
                let mut cmd = Command::new("pnpm");
                cmd.arg("install").env("PATH", bin_dir.as_os_str());
                ensure_js_package_manager(&mut cmd).expect("ensure pnpm overrides ambient var");
                assert!(
                    crate::core::security::project_lock::registry_environment_clean(&cmd),
                    "overriding ambient COREPACK_ENABLE_NETWORK=1 to 0 must be clean"
                );
            });

            temp_env::with_var("COREPACK_HOME", Some(sandbox.path()), || {
                let mut cmd = Command::new("pnpm");
                cmd.arg("install").env("PATH", bin_dir.as_os_str());
                ensure_js_package_manager(&mut cmd).expect("ensure pnpm");
                assert!(
                    !crate::core::security::project_lock::registry_environment_clean(&cmd),
                    "ambient COREPACK_HOME must still fail registry_environment_clean"
                );
            });

            #[cfg(unix)]
            {
                let home = sandbox.path().join("home");
                let cache = sandbox.path().join("cache");
                let config = sandbox.path().join("config");
                let pnpm_proj = sandbox.path().join("pnpm-proj");
                let yarn_proj = sandbox.path().join("yarn-proj");
                for dir in [&home, &cache, &config, &pnpm_proj, &yarn_proj] {
                    fs::create_dir_all(dir).expect("mkdir");
                }
                fs::write(
                    pnpm_proj.join("package.json"),
                    br#"{"name":"p","version":"1.0.0"}"#,
                )
                .expect("write pnpm package.json");
                fs::write(
                    pnpm_proj.join("pnpm-lock.yaml"),
                    b"lockfileVersion: '9.0'\n",
                )
                .expect("write pnpm-lock.yaml");
                fs::write(
                    yarn_proj.join("package.json"),
                    br#"{"name":"y","packageManager":"yarn@4.5.0"}"#,
                )
                .expect("write yarn package.json");
                fs::write(yarn_proj.join("yarn.lock"), b"__metadata:\n  version: 8\n")
                    .expect("write yarn.lock");

                temp_env::with_vars(
                    [
                        ("HOME", Some(home.as_os_str())),
                        ("OMG_CACHE_DIR", Some(cache.as_os_str())),
                        ("OMG_CONFIG_DIR", Some(config.as_os_str())),
                        ("OMG_TEST_MODE", Some(OsStr::new("1"))),
                        ("PATH", Some(bin_dir.as_os_str())),
                        ("LOCALAPPDATA", None),
                        ("APPDATA", None),
                    ],
                    || {
                        for (manager, proj) in [("pnpm", &pnpm_proj), ("yarn", &yarn_proj)] {
                            let mut cmd = Command::new(manager);
                            cmd.arg("install").current_dir(proj);
                            ensure_js_package_manager(&mut cmd).expect("ensure js package manager");
                            assert!(
                                project_manager::execute(manager, &cmd, proj, || Ok(()))
                                    .expect("project_manager::execute succeeds after ensure_js_package_manager"),
                                "{manager} execute must handle reviewed install"
                            );
                        }
                    },
                );
            }
        });
    }
}
