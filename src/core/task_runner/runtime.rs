//! Runtime version resolution, interactive installation, and execution admission.

use std::ffi::OsStr;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use dialoguer::{Confirm, theme::ColorfulTheme};
use semver::Version;

use super::command_environment;
use super::detect::read_optional_file;
use crate::runtimes::{BunManager, NodeManager};

pub(super) fn confirm_interactively(prompt: &str) -> Result<bool> {
    confirm_interactively_with(prompt, console::user_attended(), &console::Term::stderr())
}

fn confirm_interactively_with(prompt: &str, attended: bool, term: &console::Term) -> Result<bool> {
    if !attended {
        anyhow::bail!(
            "Interactive confirmation required: {prompt} Install the dependency manually or rerun from an attended terminal."
        );
    }
    Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt(prompt)
        .default(true)
        .interact_on(term)
        .context("Failed to read interactive confirmation")
}

pub(super) fn run_async<F, T>(future: F) -> Result<T>
where
    F: Future<Output = Result<T>> + Send,
    T: Send,
{
    if let Ok(_handle) = tokio::runtime::Handle::try_current() {
        // We're inside an async context. `block_in_place` PANICS on a
        // current-thread runtime (the production flavor), so instead isolate
        // this work on a dedicated thread with its own runtime — the same
        // pattern privilege.rs uses for elevation from async contexts.
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?
                        .block_on(future)
                })
                .join()
                .map_err(|_| anyhow::anyhow!("async task worker panicked"))?
        })
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(future)
    }
}

fn needs_runtime_install(
    runtime_name: &str,
    normalized: &str,
    installed: &[String],
    confirm: impl FnOnce(&str) -> Result<bool>,
) -> Result<bool> {
    if installed
        .iter()
        .any(|version| runtime_version_satisfies(version, normalized))
    {
        return Ok(false);
    }
    let prompt = format!("{runtime_name} '{normalized}' is missing. Install now?");
    if confirm(&prompt)? {
        Ok(true)
    } else {
        anyhow::bail!("{runtime_name} setup cancelled")
    }
}

fn ensure_managed_runtime<F>(
    display_name: &str,
    version: &str,
    installed: Result<Vec<String>>,
    install_fut: F,
    confirm: impl FnOnce(&str) -> Result<bool>,
) -> Result<String>
where
    F: Future<Output = Result<()>> + Send,
{
    let normalized = version.trim_start_matches('v').to_string();
    let installed =
        installed.with_context(|| format!("Failed to list installed {display_name} versions"))?;
    if needs_runtime_install(display_name, &normalized, &installed, confirm)? {
        run_async(install_fut)?;
    }
    Ok(normalized)
}

pub(super) fn ensure_python_runtime(version: &str) -> Result<String> {
    let manager = crate::runtimes::PythonManager::new();
    let normalized = version.trim_start_matches('v');
    ensure_managed_runtime(
        "Python",
        version,
        manager.list_installed(),
        manager.install(normalized),
        confirm_interactively,
    )
}

pub(super) fn ensure_go_runtime(version: &str) -> Result<String> {
    let manager = crate::runtimes::GoManager::new();
    let normalized = version.trim_start_matches('v');
    ensure_managed_runtime(
        "Go",
        version,
        manager.list_installed(),
        manager.install(normalized),
        confirm_interactively,
    )
}

pub(super) fn ensure_ruby_runtime(version: &str) -> Result<String> {
    let manager = crate::runtimes::RubyManager::new();
    let normalized = version.trim_start_matches('v');
    ensure_managed_runtime(
        "Ruby",
        version,
        manager.list_installed(),
        manager.install(normalized),
        confirm_interactively,
    )
}

fn java_version_installed(installed: &[String], feature: &str) -> bool {
    installed.iter().any(|installed_version| {
        installed_version == feature
            || crate::runtimes::java::java_feature_number(installed_version)
                .ok()
                .as_deref()
                == Some(feature)
    })
}

fn java_needs_install(
    feature: &str,
    installed: &[String],
    confirm: impl FnOnce(&str) -> Result<bool>,
) -> Result<bool> {
    if java_version_installed(installed, feature) {
        return Ok(false);
    }
    let prompt = format!("Java '{feature}' is missing. Install now?");
    if confirm(&prompt)? {
        Ok(true)
    } else {
        anyhow::bail!("Java setup cancelled")
    }
}

fn ensure_java_runtime_with<F>(
    feature: &str,
    installed: Result<Vec<String>>,
    install_fut: F,
    confirm: impl FnOnce(&str) -> Result<bool>,
) -> Result<String>
where
    F: Future<Output = Result<()>> + Send,
{
    let installed = installed.context("Failed to list installed Java versions")?;
    if java_needs_install(feature, &installed, confirm)? {
        run_async(install_fut)?;
    }
    Ok(feature.to_string())
}

pub(super) fn ensure_java_runtime(version: &str) -> Result<String> {
    let feature = crate::runtimes::java::java_feature_number(version.trim())?;
    let manager = crate::runtimes::JavaManager::new();
    ensure_java_runtime_with(
        &feature,
        manager.list_installed(),
        manager.install(&feature),
        confirm_interactively,
    )
}

fn js_runtime_ready_or_confirm(
    display_name: &str,
    normalized: &str,
    system_ok: bool,
    installed: &[String],
    fallback_version: Option<String>,
    confirm: impl FnOnce(&str) -> Result<bool>,
) -> Result<Option<String>> {
    if system_ok {
        return Ok(Some(normalized.to_string()));
    }
    if installed
        .iter()
        .any(|installed_version| runtime_version_satisfies(installed_version, normalized))
    {
        return Ok(Some(normalized.to_string()));
    }
    if let Some(version) = fallback_version {
        return Ok(Some(version));
    }
    let prompt = format!("{display_name} '{normalized}' is missing. Install now?");
    if confirm(&prompt)? {
        Ok(None)
    } else {
        anyhow::bail!("{display_name} setup cancelled");
    }
}

struct JsRuntimeHooks<'a, M, L, FB, RF, IN, C> {
    display_name: &'static str,
    system_ok: bool,
    manager: &'a M,
    list_installed: L,
    fallback_version: FB,
    resolve_alias: RF,
    install: IN,
    confirm: C,
}

fn ensure_js_runtime<M, L, FB, RF, IN, C>(
    version: &str,
    hooks: JsRuntimeHooks<'_, M, L, FB, RF, IN, C>,
) -> Result<String>
where
    L: FnOnce(&M) -> Result<Vec<String>>,
    FB: FnOnce(&str) -> Result<Option<String>>,
    RF: Future<Output = Result<String>> + Send,
    IN: FnOnce(&M, &str) -> Result<()>,
    C: FnOnce(&str) -> Result<bool>,
{
    let normalized = version.trim_start_matches('v');
    let installed = if hooks.system_ok {
        Vec::new()
    } else {
        (hooks.list_installed)(hooks.manager)
            .with_context(|| format!("Failed to list installed {} versions", hooks.display_name))?
    };
    let fallback = if hooks.system_ok
        || installed
            .iter()
            .any(|installed_version| runtime_version_satisfies(installed_version, normalized))
    {
        None
    } else {
        (hooks.fallback_version)(normalized)?
    };
    if let Some(ready) = js_runtime_ready_or_confirm(
        hooks.display_name,
        normalized,
        hooks.system_ok,
        &installed,
        fallback,
        hooks.confirm,
    )? {
        return Ok(ready);
    }
    let resolved = run_async(hooks.resolve_alias)?;
    (hooks.install)(hooks.manager, &resolved)?;
    Ok(resolved)
}

fn install_node_version(manager: &NodeManager, version: &str) -> Result<()> {
    run_async(manager.install(version))
}

fn install_bun_version(manager: &BunManager, version: &str) -> Result<()> {
    run_async(manager.install(version))
}

#[expect(clippy::unnecessary_wraps)]
fn no_js_fallback(_: &str) -> Result<Option<String>> {
    Ok(None)
}

pub(super) fn ensure_node_runtime(version: &str) -> Result<String> {
    let normalized = version.trim_start_matches('v');
    let manager = NodeManager::new();
    ensure_js_runtime(
        version,
        JsRuntimeHooks {
            display_name: "Node.js",
            system_ok: system_runtime_satisfies("node", normalized),
            manager: &manager,
            list_installed: NodeManager::list_installed,
            fallback_version: nvm_resolve_version,
            resolve_alias: manager.resolve_alias(normalized),
            install: install_node_version,
            confirm: confirm_interactively,
        },
    )
}

pub(super) fn ensure_bun_runtime(version: &str) -> Result<String> {
    let normalized = version.trim_start_matches('v');
    let manager = BunManager::new();
    ensure_js_runtime(
        version,
        JsRuntimeHooks {
            display_name: "Bun",
            system_ok: system_runtime_satisfies("bun", normalized),
            manager: &manager,
            list_installed: BunManager::list_installed,
            fallback_version: no_js_fallback,
            resolve_alias: manager.resolve_alias(normalized),
            install: install_bun_version,
            confirm: confirm_interactively,
        },
    )
}

pub(super) fn admitted_runtime_for_command(
    command: &Command,
    selected_paths: &[(String, PathBuf)],
    venv: Option<&Path>,
    validated_venv_base: Option<&Path>,
) -> Result<
    Option<(
        PathBuf,
        Option<PathBuf>,
        crate::runtimes::security::RuntimeAdmission,
    )>,
> {
    let name = command
        .get_program()
        .to_str()
        .context("Task command is not UTF-8")?;
    // Explicit scripts and paths remain intentional user commands.
    if Path::new(name).components().count() != 1 || name.contains(['/', '\\']) {
        return Ok(None);
    }
    let runtime = match name {
        "node" | "nodejs" => "node",
        "python" | "python3" => "python",
        _ if name.strip_prefix("python3.").is_some_and(|minor| {
            !minor.is_empty() && minor.bytes().all(|byte| byte.is_ascii_digit())
        }) =>
        {
            "python"
        }
        "rustc" | "cargo" => "rust",
        "java" | "javac" => "java",
        "erl" | "erlc" => "erlang",
        "swift" | "swiftc" => "swift",
        "go" | "ruby" | "bun" | "pi" | "deno" | "zig" | "dotnet" | "php" => name,
        _ => return Ok(None),
    };
    let environment = command_environment(command)?;
    let directory = command
        .get_current_dir()
        .context("Task runtime executable has no working directory")?;
    let resolved =
        which::which_in(name, environment.get("PATH"), directory).with_context(|| {
            format!("Task runtime executable {name} is missing from its final PATH")
        })?;
    let mut executable = resolved.canonicalize()?;
    let selected = selected_paths
        .iter()
        .find(|(selected, _)| selected == runtime)
        .map(|(_, bin)| bin.as_path());
    let mut binary_dir = resolved
        .parent()
        .context("Task runtime executable has no containing directory")?
        .canonicalize()?;
    let copied_venv = if runtime == "python"
        && let Some(venv) = venv
        && venv.join("bin").is_dir()
        && binary_dir == venv.join("bin").canonicalize()?
    {
        let base = match validated_venv_base {
            Some(base) => base.to_path_buf(),
            None => validate_venv_python(venv, selected)?,
        };
        let original = [name, "python3", "python"]
            .into_iter()
            .map(|name| base.join(name))
            .find(|path| path.is_file())
            .context("Task runtime executable has no reviewed virtualenv base")?
            .canonicalize()?;
        let runtime_root = base
            .parent()
            .context("Task virtualenv base has no reviewed runtime root")?;
        anyhow::ensure!(
            original.starts_with(runtime_root),
            "Task virtualenv base Python executable escapes its reviewed runtime"
        );
        anyhow::ensure!(
            same_executable_file(&executable, &original)
                || crate::runtimes::security::file_digest(&executable, 512 * 1024 * 1024)?.0
                    == crate::runtimes::security::file_digest(&original, 512 * 1024 * 1024)?.0,
            "Task runtime executable differs from its reviewed virtualenv base"
        );
        executable = original;
        binary_dir = base;
        true
    } else {
        false
    };
    if let Some(selected) = selected
        && !copied_venv
    {
        let expected = selected.join(if name == "nodejs" { "node" } else { name });
        anyhow::ensure!(
            same_executable_file(&executable, &expected),
            "Task runtime executable {name} differs from the selected reviewed {runtime}; adjust task PATH or select that runtime explicitly"
        );
        binary_dir = selected.canonicalize()?;
    }
    let admission = crate::runtimes::security::admit_selected_path(
        runtime,
        &binary_dir,
        crate::runtimes::security::ReviewMode::FreshAttended,
    )
    .with_context(|| format!("Task runtime executable {name} lacks managed advisory authority"))?;
    admission.verify_before_execution()?;
    // Keep virtualenv discovery in argv[0] while the kernel executes the
    // reviewed base, independently of later replacement of the venv entry.
    Ok(Some((
        executable,
        copied_venv.then_some(resolved),
        admission,
    )))
}

pub(super) fn validate_venv_python(venv: &Path, selected: Option<&Path>) -> Result<PathBuf> {
    let config = read_optional_file(&venv.join("pyvenv.cfg"))?.context(
        "Virtualenv has no base interpreter metadata; recreate it from a reviewed OMG Python",
    )?;
    let mut homes = config.lines().filter_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "home").then_some(value.trim())
    });
    let home = Path::new(homes.next().context("Virtualenv has no base Python home")?);
    anyhow::ensure!(
        home.is_absolute() && homes.next().is_none(),
        "Virtualenv base Python home is invalid or ambiguous"
    );
    let base = home
        .canonicalize()
        .context("Virtualenv base Python is unavailable")?;
    if let Some(selected) = selected {
        anyhow::ensure!(
            base == selected.canonicalize()?,
            "Virtualenv base differs from the selected reviewed Python; recreate the virtualenv with that version"
        );
    }
    let interpreter = ["python3", "python"]
        .into_iter()
        .map(|name| venv.join("bin").join(name))
        .find(|path| path.is_file())
        .context("Virtualenv Python interpreter is missing")?
        .canonicalize()?;
    let original = ["python3", "python"]
        .into_iter()
        .map(|name| base.join(name))
        .find(|path| path.is_file())
        .context("Virtualenv base Python interpreter is missing")?
        .canonicalize()?;
    anyhow::ensure!(
        same_executable_file(&interpreter, &original)
            || crate::runtimes::security::file_digest(&interpreter, 512 * 1024 * 1024)?.0
                == crate::runtimes::security::file_digest(&original, 512 * 1024 * 1024)?.0,
        "Virtualenv interpreter differs from its reviewed base Python; recreate the virtualenv"
    );
    Ok(base)
}

#[cfg(unix)]
pub(super) fn same_executable_file(left: &Path, right: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    let Ok(left) = left.metadata() else {
        return false;
    };
    let Ok(right) = right.metadata() else {
        return false;
    };
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(not(unix))]
pub(super) fn same_executable_file(left: &Path, right: &Path) -> bool {
    match (left.canonicalize(), right.canonicalize()) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

pub(super) fn rustup_controls_system_rust() -> bool {
    let Ok(rustup) = which::which("rustup") else {
        return false;
    };
    ["rustc", "cargo"].into_iter().all(|command| {
        which::which(command).is_ok_and(|executable| same_executable_file(&rustup, &executable))
    })
}

pub(super) fn find_rust_toolchain_file(start: &Path) -> Option<PathBuf> {
    let mut current = Some(start);
    while let Some(dir) = current {
        let rust_toml = dir.join("rust-toolchain.toml");
        if rust_toml.exists() {
            return Some(rust_toml);
        }
        let rust_plain = dir.join("rust-toolchain");
        if rust_plain.exists() {
            return Some(rust_plain);
        }
        current = dir.parent();
    }
    None
}

pub(super) fn system_runtime_satisfies(command: &str, requested: &str) -> bool {
    let Some(executable) = which::which(command)
        .ok()
        .and_then(|path| path.canonicalize().ok())
    else {
        return false;
    };
    let checked = executable
        .parent()
        .context("Runtime executable has no containing directory")
        .and_then(|binary_dir| {
            crate::runtimes::security::admit_selected_path(
                command,
                binary_dir,
                crate::runtimes::security::ReviewMode::CachedOnly,
            )
        })
        .and_then(|admission| {
            admission.verify_before_execution()?;
            Ok(admission)
        });
    let Ok(_admission) = checked else {
        return false;
    };
    let Ok(output) = Command::new(executable).arg("--version").output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    if is_floating_runtime_request(requested) {
        return true;
    }
    let Ok(actual) = std::str::from_utf8(&output.stdout) else {
        return false;
    };
    runtime_version_satisfies(actual.trim().trim_start_matches('v'), requested)
}

fn is_floating_runtime_request(requested: &str) -> bool {
    let requested = requested.trim_start_matches('v');
    matches!(requested, "latest" | "lts") || requested.starts_with("lts/")
}

pub(super) fn runtime_version_satisfies(actual: &str, requested: &str) -> bool {
    let Ok(actual) = Version::parse(actual.trim_start_matches('v')) else {
        return false;
    };
    let requested = requested.trim_start_matches('v');
    if is_floating_runtime_request(requested) {
        return true;
    }
    if let Ok(exact) = Version::parse(requested) {
        return actual == exact;
    }
    crate::hooks::normalize_version_req(requested)
        .is_some_and(|requirement| requirement.matches(&actual))
}

fn nvm_resolve_version_in(nvm_dir: Option<&Path>, version: &str) -> Result<Option<String>> {
    let Some(nvm_dir) = nvm_dir else {
        return Ok(None);
    };

    let resolved = match resolve_nvm_alias(nvm_dir, version)? {
        Some(alias) => alias,
        None => version.to_string(),
    };
    let normalized = resolved.trim_start_matches('v');
    let bin_path = nvm_dir
        .join("versions/node")
        .join(format!("v{normalized}"))
        .join("bin");
    // An empty or partially installed bin directory cannot satisfy a runtime
    // requirement. Check this exact executable without falling back to PATH.
    Ok(which::which(bin_path.join("node"))
        .is_ok()
        .then(|| normalized.to_string()))
}

fn nvm_resolve_version(version: &str) -> Result<Option<String>> {
    let nvm_dir = std::env::var_os("NVM_DIR")
        .map(PathBuf::from)
        .or_else(|| home::home_dir().map(|dir| dir.join(".nvm")));
    nvm_resolve_version_in(nvm_dir.as_deref(), version)
}

pub(super) fn resolve_nvm_alias(nvm_dir: &Path, alias: &str) -> Result<Option<String>> {
    crate::core::runtime_resolver::resolve_nvm_alias(nvm_dir, alias)
}

/// Resolve an executable from absolute `PATH` entries only, never probing an
/// untrusted project working directory or relative `PATH` segments (CWE-426/494).
pub(super) fn resolve_program_from_path(
    program: &OsStr,
    path_env: Option<&str>,
) -> Result<PathBuf> {
    let candidate = Path::new(program);
    if candidate.is_absolute() {
        if candidate.is_file() {
            return Ok(candidate.to_path_buf());
        }
        #[cfg(windows)]
        if let (Some(parent), Some(file_name)) = (candidate.parent(), candidate.file_name())
            && let Ok(mut matches) = which::which_in_global(file_name, Some(parent.as_os_str()))
            && let Some(found) = matches.find(|path| path.is_file())
        {
            return Ok(found);
        }
        anyhow::bail!("Executable {} is missing", candidate.display());
    }
    anyhow::ensure!(
        candidate.components().count() == 1 && !program.to_string_lossy().contains(['/', '\\']),
        "Refusing to resolve package manager from a relative path"
    );
    let path_env = path_env.context("PATH is not set")?;
    let absolute_entries: Vec<PathBuf> = std::env::split_paths(path_env)
        .filter(|entry| entry.is_absolute())
        .collect();
    let filtered_path = std::env::join_paths(absolute_entries)?;
    let mut matches = which::which_in_global(program, Some(&filtered_path))?;
    matches
        .find(|path| path.is_file())
        .with_context(|| format!("Executable {} is missing from PATH", candidate.display()))
}

pub(super) fn ensure_js_package_manager(command: &mut Command) -> Result<()> {
    let Some(name) = super::normalize_js_manager(command.get_program()) else {
        return Ok(());
    };
    if !matches!(name, "pnpm" | "yarn" | "npm") {
        return Ok(());
    }
    // A manager already on PATH can itself be a Corepack shim. Apply this
    // after project and task overlays so it cannot bootstrap a missing pin.
    command.env("COREPACK_ENABLE_NETWORK", "0");
    if name != "npm" {
        let environment = command_environment(command)?;
        resolve_program_from_path(
            command.get_program(),
            environment.get("PATH").map(String::as_str),
        )
        .with_context(|| format!("Missing {name}. Install it with omg tool install {name}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn run_async_works_outside_tokio_runtime() {
        let value = run_async(async { Ok::<_, anyhow::Error>(42usize) }).expect("run_async sync");
        assert_eq!(value, 42);
    }

    #[tokio::test]
    async fn run_async_works_inside_tokio_runtime() {
        let value = run_async(async { Ok::<_, anyhow::Error>(99usize) }).expect("run_async tokio");
        assert_eq!(value, 99);
    }

    #[test]
    fn ensure_runtimes_prompt_in_non_tty_when_version_missing() {
        assert!(java_version_installed(&["21".to_string()], "21"));
        assert!(java_version_installed(&["21.0".to_string()], "21"));
        assert!(!java_version_installed(&["17".to_string()], "21"));

        let go_err = ensure_go_runtime("99.99.99").expect_err("missing go must prompt");
        assert!(
            go_err
                .to_string()
                .contains("Interactive confirmation required")
        );

        let ruby_err = ensure_ruby_runtime("99.99.99").expect_err("missing ruby must prompt");
        assert!(
            ruby_err
                .to_string()
                .contains("Interactive confirmation required")
        );

        let java_err = ensure_java_runtime("99").expect_err("missing java must prompt");
        assert!(
            java_err
                .to_string()
                .contains("Interactive confirmation required")
        );

        let bun_err = ensure_bun_runtime("99.99.99").expect_err("missing bun must prompt");
        assert!(
            bun_err
                .to_string()
                .contains("Interactive confirmation required")
        );
    }

    #[test]
    fn same_executable_file_handles_missing_paths_and_runtime_version_handles_invalid() {
        let dir = TempDir::new().expect("tempdir");
        let existing = dir.path().join("bin");
        let missing = dir.path().join("missing");
        fs::write(&existing, b"x").expect("write existing");

        assert!(!same_executable_file(&missing, &existing));
        assert!(!same_executable_file(&existing, &missing));
        assert!(!runtime_version_satisfies("not-a-semver", "1.0.0"));
    }

    #[test]
    fn find_rust_toolchain_file_detects_toml_and_plain() {
        let toml_dir = TempDir::new().expect("toml tempdir");
        let toml_path = toml_dir.path().join("rust-toolchain.toml");
        fs::write(&toml_path, "[toolchain]\nchannel = \"stable\"\n").expect("write toml");
        assert_eq!(find_rust_toolchain_file(toml_dir.path()), Some(toml_path));

        let plain_dir = TempDir::new().expect("plain tempdir");
        let plain_path = plain_dir.path().join("rust-toolchain");
        fs::write(&plain_path, "stable\n").expect("write plain");
        assert_eq!(find_rust_toolchain_file(plain_dir.path()), Some(plain_path));
    }

    #[test]
    #[serial_test::serial]
    fn rustup_controls_system_rust_checks_hardlinked_proxies() {
        temp_env::with_var("PATH", Some(""), || {
            assert!(!rustup_controls_system_rust());
        });

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = TempDir::new().expect("rustup tempdir");
            let rustup = dir.path().join("rustup");
            fs::write(&rustup, b"#!/bin/sh\n").expect("write rustup");
            fs::set_permissions(&rustup, fs::Permissions::from_mode(0o755)).expect("chmod");
            fs::hard_link(&rustup, dir.path().join("rustc")).expect("link rustc");
            fs::hard_link(&rustup, dir.path().join("cargo")).expect("link cargo");
            temp_env::with_var("PATH", Some(dir.path().as_os_str()), || {
                assert!(rustup_controls_system_rust());
            });
        }
    }

    #[test]
    fn resolve_program_from_path_handles_absolute_existing_and_missing() {
        let dir = TempDir::new().expect("tempdir");
        let existing = dir.path().join("tool");
        fs::write(&existing, b"#!/bin/sh\n").expect("write tool");
        let resolved =
            resolve_program_from_path(existing.as_os_str(), None).expect("existing absolute");
        assert_eq!(resolved, existing);

        let missing = dir.path().join("missing-tool");
        let err = resolve_program_from_path(missing.as_os_str(), None)
            .expect_err("missing absolute must fail");
        assert!(err.to_string().contains("is missing"));
    }

    #[test]
    #[serial_test::serial]
    fn ensure_runtime_helpers_cover_installed_install_cancel_and_missing_nvm_home() {
        if !crate::core::testing::run_isolated_test(
            "core::task_runner::runtime::tests::ensure_runtime_helpers_cover_installed_install_cancel_and_missing_nvm_home",
        ) {
            let confirm_yes = |_: &str| Ok(true);
            let confirm_no = |_: &str| Ok(false);
            let install_ok = |(): &(), _: &str| Ok(());
            let list_empty = |(): &()| Ok(Vec::new());
            let fallback_none = |_: &str| Ok(None);

            // Generic managed runtime helper: installed, confirmed, cancelled.
            assert_eq!(
                ensure_managed_runtime(
                    "Python",
                    "v3.12.0",
                    Ok(vec!["3.12.0".into()]),
                    std::future::ready(Ok(())),
                    confirm_no,
                )
                .expect("installed python"),
                "3.12.0"
            );
            assert_eq!(
                ensure_managed_runtime(
                    "Go",
                    "1.23.0",
                    Ok(vec![]),
                    std::future::ready(Ok(())),
                    confirm_yes,
                )
                .expect("confirmed go"),
                "1.23.0"
            );
            assert!(
                ensure_managed_runtime(
                    "Ruby",
                    "3.3.0",
                    Ok(vec![]),
                    std::future::ready(Ok(())),
                    confirm_no,
                )
                .expect_err("cancelled ruby")
                .to_string()
                .contains("Ruby setup cancelled")
            );

            // Java: installed, confirmed install, and cancelled.
            assert_eq!(
                ensure_java_runtime_with(
                    "21",
                    Ok(vec!["21".into()]),
                    std::future::ready(Ok(())),
                    confirm_no,
                )
                .expect("installed java"),
                "21"
            );
            assert_eq!(
                ensure_java_runtime_with("21", Ok(vec![]), std::future::ready(Ok(())), confirm_yes)
                    .expect("confirmed java"),
                "21"
            );
            assert!(
                ensure_java_runtime_with("21", Ok(vec![]), std::future::ready(Ok(())), confirm_no)
                    .expect_err("cancelled java")
                    .to_string()
                    .contains("Java setup cancelled")
            );

            // Node/Bun shared helper: system_ok, installed, fallback, confirm install, cancel.
            assert_eq!(
                ensure_js_runtime(
                    "1.2.0",
                    JsRuntimeHooks {
                        display_name: "Bun",
                        system_ok: true,
                        manager: &(),
                        list_installed: list_empty,
                        fallback_version: fallback_none,
                        resolve_alias: std::future::ready(Ok("1.2.0".to_string())),
                        install: install_ok,
                        confirm: confirm_no,
                    },
                )
                .expect("system bun"),
                "1.2.0"
            );
            assert_eq!(
                ensure_js_runtime(
                    "1.2.0",
                    JsRuntimeHooks {
                        display_name: "Bun",
                        system_ok: false,
                        manager: &(),
                        list_installed: |(): &()| Ok(vec!["1.2.0".into()]),
                        fallback_version: fallback_none,
                        resolve_alias: std::future::ready(Ok("1.2.0".to_string())),
                        install: install_ok,
                        confirm: confirm_no,
                    },
                )
                .expect("installed bun"),
                "1.2.0"
            );
            assert_eq!(
                ensure_js_runtime(
                    "20.0.0",
                    JsRuntimeHooks {
                        display_name: "Node.js",
                        system_ok: false,
                        manager: &(),
                        list_installed: list_empty,
                        fallback_version: |_: &str| Ok(Some("20.0.0".into())),
                        resolve_alias: std::future::ready(Ok("20.0.0".to_string())),
                        install: install_ok,
                        confirm: confirm_no,
                    },
                )
                .expect("nvm fallback"),
                "20.0.0"
            );
            assert_eq!(
                ensure_js_runtime(
                    "20.0.0",
                    JsRuntimeHooks {
                        display_name: "Node.js",
                        system_ok: false,
                        manager: &(),
                        list_installed: list_empty,
                        fallback_version: fallback_none,
                        resolve_alias: std::future::ready(Ok("20.0.0".to_string())),
                        install: install_ok,
                        confirm: confirm_yes,
                    },
                )
                .expect("confirmed node"),
                "20.0.0"
            );
            assert!(
                ensure_js_runtime(
                    "1.2.0",
                    JsRuntimeHooks {
                        display_name: "Bun",
                        system_ok: false,
                        manager: &(),
                        list_installed: list_empty,
                        fallback_version: fallback_none,
                        resolve_alias: std::future::ready(Ok("1.2.0".to_string())),
                        install: install_ok,
                        confirm: confirm_no,
                    },
                )
                .expect_err("cancelled bun")
                .to_string()
                .contains("Bun setup cancelled")
            );

            temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
                assert!(install_node_version(&NodeManager::new(), "../invalid").is_err());
                assert!(install_bun_version(&BunManager::new(), "../invalid").is_err());
            });

            assert!(
                confirm_interactively_with("Install now?", true, &console::Term::buffered_stderr())
                    .is_err()
            );

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let sandbox = TempDir::new().expect("runtime sandbox");
                let data = sandbox.path().join("data");
                let config = sandbox.path().join("config");
                fs::create_dir_all(&config).expect("config dir");
                for (rt, ver, bin_name, script) in [
                    ("python", "3.12.0", "python3", "#!/bin/sh\nexit 0\n"),
                    ("go", "1.23.0", "go", "#!/bin/sh\nexit 0\n"),
                    ("ruby", "3.3.0", "ruby", "#!/bin/sh\nexit 0\n"),
                    ("java", "21", "java", "#!/bin/sh\nexit 0\n"),
                    ("node", "20.0.0", "node", "#!/bin/sh\necho v20.0.0\n"),
                    ("bun", "1.2.0", "bun", "#!/bin/sh\necho 1.2.0\n"),
                ] {
                    let bin_dir = data.join("versions").join(rt).join(ver).join("bin");
                    fs::create_dir_all(&bin_dir).expect("rt bin dir");
                    let exe = bin_dir.join(bin_name);
                    fs::write(&exe, script).expect("write rt bin");
                    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).expect("chmod");
                    if rt == "bun" {
                        let top_bun = data.join("versions/bun").join(ver).join("bun");
                        fs::write(&top_bun, script).expect("write top bun");
                        fs::set_permissions(&top_bun, fs::Permissions::from_mode(0o755))
                            .expect("chmod top bun");
                    }
                }
                temp_env::with_vars(
                    [
                        ("OMG_DATA_DIR", Some(data.as_os_str())),
                        ("OMG_CONFIG_DIR", Some(config.as_os_str())),
                        ("OMG_NATIVE_TEST_DATA_DIR", Some(OsStr::new("1"))),
                        ("OMG_TEST_MODE", Some(OsStr::new("1"))),
                    ],
                    || {
                        assert!(ensure_python_runtime("3.99.99").is_err());
                        assert_eq!(
                            ensure_python_runtime("3.12.0").expect("python ok"),
                            "3.12.0"
                        );
                        assert_eq!(ensure_go_runtime("1.23.0").expect("go ok"), "1.23.0");
                        assert_eq!(ensure_ruby_runtime("3.3.0").expect("ruby ok"), "3.3.0");
                        assert_eq!(ensure_java_runtime("21").expect("java ok"), "21");
                        assert_eq!(ensure_node_runtime("20.0.0").expect("node ok"), "20.0.0");
                        assert_eq!(ensure_bun_runtime("1.2.0").expect("bun ok"), "1.2.0");
                    },
                );
            }

            // nvm_resolve_version_in(None, ...) returns Ok(None) deterministically.
            assert!(
                nvm_resolve_version_in(None, "20")
                    .expect("no nvm dir")
                    .is_none()
            );
        }
    }
}
