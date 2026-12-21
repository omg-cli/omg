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
    if !console::user_attended() {
        anyhow::bail!(
            "Interactive confirmation required: {prompt} Install the dependency manually or rerun from an attended terminal."
        );
    }
    Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt(prompt)
        .default(true)
        .interact()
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

macro_rules! ensure_runtime_impl {
    ($runtime_name:expr, $normalized:expr, $manager:expr) => {{
        let normalized = $normalized;
        let installed = $manager
            .list_installed()
            .with_context(|| format!("Failed to list installed {} versions", $runtime_name))?;

        if installed
            .iter()
            .any(|version| runtime_version_satisfies(version, &normalized))
        {
            return Ok(normalized);
        }

        let prompt = format!(
            "{} '{}' is missing. Install now?",
            $runtime_name, normalized
        );
        if confirm_interactively(&prompt)? {
            run_async($manager.install(&normalized))?;
            Ok(normalized)
        } else {
            anyhow::bail!("{} setup cancelled", $runtime_name)
        }
    }};
}

pub(super) fn ensure_python_runtime(version: &str) -> Result<String> {
    let manager = crate::runtimes::PythonManager::new();
    ensure_runtime_impl!(
        "Python",
        version.trim_start_matches('v').to_string(),
        manager
    )
}

pub(super) fn ensure_go_runtime(version: &str) -> Result<String> {
    let manager = crate::runtimes::GoManager::new();
    ensure_runtime_impl!("Go", version.trim_start_matches('v').to_string(), manager)
}

pub(super) fn ensure_ruby_runtime(version: &str) -> Result<String> {
    let manager = crate::runtimes::RubyManager::new();
    ensure_runtime_impl!("Ruby", version.trim_start_matches('v').to_string(), manager)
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

pub(super) fn ensure_java_runtime(version: &str) -> Result<String> {
    let manager = crate::runtimes::JavaManager::new();
    let feature = crate::runtimes::java::java_feature_number(version.trim())?;
    let installed = manager
        .list_installed()
        .context("Failed to list installed Java versions")?;

    if java_version_installed(&installed, &feature) {
        return Ok(feature);
    }

    let prompt = format!("Java '{feature}' is missing. Install now?");
    if confirm_interactively(&prompt)? {
        run_async(manager.install(&feature))?;
        Ok(feature)
    } else {
        anyhow::bail!("Java setup cancelled")
    }
}

pub(super) fn ensure_node_runtime(version: &str) -> Result<String> {
    let normalized = version.trim_start_matches('v');

    // A system executable is usable only when its reported version satisfies
    // the project pin. Merely finding `node` used to bypass the pin entirely.
    if system_runtime_satisfies("node", normalized) {
        return Ok(normalized.to_string());
    }

    // Check OMG-managed Node
    let node_manager = NodeManager::new();
    let installed = node_manager
        .list_installed()
        .context("Failed to list installed Node.js versions")?;
    if installed
        .iter()
        .any(|installed_version| runtime_version_satisfies(installed_version, normalized))
    {
        return Ok(normalized.to_string());
    }

    // Check nvm-managed Node
    if let Some(nvm_version) = nvm_resolve_version(normalized)? {
        return Ok(nvm_version);
    }

    let prompt = format!("Node.js '{normalized}' is missing. Install now?");
    if confirm_interactively(&prompt)? {
        let resolved = run_async(node_manager.resolve_alias(normalized))?;
        run_async(node_manager.install(&resolved))?;
        Ok(resolved)
    } else {
        anyhow::bail!("Node.js setup cancelled");
    }
}

pub(super) fn ensure_bun_runtime(version: &str) -> Result<String> {
    let normalized = version.trim_start_matches('v');

    // Check the executable's version instead of treating any Bun on PATH as
    // a match for the project's pin.
    if system_runtime_satisfies("bun", normalized) {
        return Ok(normalized.to_string());
    }

    // Check OMG-managed Bun
    let bun_manager = BunManager::new();
    let installed = bun_manager
        .list_installed()
        .context("Failed to list installed Bun versions")?;
    if installed
        .iter()
        .any(|installed_version| runtime_version_satisfies(installed_version, normalized))
    {
        return Ok(normalized.to_string());
    }

    let prompt = format!("Bun '{normalized}' is missing. Install now?");
    if confirm_interactively(&prompt)? {
        let resolved = run_async(bun_manager.resolve_alias(normalized))?;
        run_async(bun_manager.install(&resolved))?;
        Ok(resolved)
    } else {
        anyhow::bail!("Bun setup cancelled");
    }
}

pub(super) fn admitted_runtime_for_command(
    command: &Command,
    selected_paths: &[(String, PathBuf)],
    venv: Option<&Path>,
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
        let base = validate_venv_python(venv, selected)?;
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

fn nvm_resolve_version(version: &str) -> Result<Option<String>> {
    let nvm_dir = std::env::var_os("NVM_DIR")
        .map(PathBuf::from)
        .or_else(|| home::home_dir().map(|dir| dir.join(".nvm")));
    let Some(nvm_dir) = nvm_dir else {
        return Ok(None);
    };

    let resolved = match resolve_nvm_alias(&nvm_dir, version)? {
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
}
