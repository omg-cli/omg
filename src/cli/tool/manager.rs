//! Isolated package manager commands and their execution environment.

use super::host_environment_is_allowed;
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(unix)]
pub(super) const TOOL_SYSTEM_PATH: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Spawn configuration for a package-manager command.
///
/// cargo and npm discover configuration by walking up from the current
/// working directory, so running an install from inside a project would let
/// that project's `.cargo/config.toml` or `.npmrc` inject build settings,
/// source replacements, and environment into a tool build executed with the
/// user's trust. Commands are therefore always rooted at the isolated
/// staging directory, never at (or below) the user's project.
pub(super) fn manager_command(
    program: impl AsRef<std::ffi::OsStr>,
    staging_dir: impl AsRef<Path>,
) -> Command {
    let mut command = Command::new(program);
    command.current_dir(staging_dir);
    command
}

fn restrict_manager_process(command: &mut Command) {
    // Package-manager builds are non-interactive children of OMG. Closing
    // stdin prevents publisher-controlled install hooks from borrowing the
    // caller's terminal to request credentials or sudo authentication.
    command.stdin(std::process::Stdio::null());
}

#[cfg(target_os = "linux")]
pub(super) fn restricted_manager_command(
    program: impl AsRef<std::ffi::OsStr>,
    staging_dir: &Path,
) -> Result<Command> {
    let mut command = manager_command(
        crate::core::privilege::root_controlled_program_path("setpriv")?,
        staging_dir,
    );
    command
        .arg("--no-new-privs")
        .arg("--")
        .arg(program.as_ref());
    Ok(command)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn restricted_manager_command(
    program: impl AsRef<std::ffi::OsStr>,
    staging_dir: &Path,
) -> Result<Command> {
    Ok(manager_command(program, staging_dir))
}

/// Construct a package-manager command with a minimal environment.
///
/// Package build and lifecycle scripts inherit their manager's environment.
/// Clearing it here prevents an untrusted package from reading ambient registry,
/// Git, SSH, cloud, and CI credentials. Private registries can opt out for one
/// exact manager/package pair through `OMG_TOOL_ALLOW_HOST_ENV`.
pub(crate) fn secured_manager_command(
    program: impl AsRef<std::ffi::OsStr>,
    staging_dir: &Path,
    manager: &str,
    package: &str,
) -> Result<Command> {
    let allow_host_environment = host_environment_is_allowed(manager, package);

    let requested_program = Path::new(program.as_ref());
    let resolved_program = if requested_program.components().count() == 1 {
        which::which(requested_program).with_context(|| {
            format!(
                "Failed to resolve {manager} executable '{}'",
                requested_program.display()
            )
        })?
    } else {
        requested_program.to_path_buf()
    };
    let manager_bin = resolved_program
        .parent()
        .context("Package-manager executable has no parent directory")?;
    if let Ok(project_dir) = std::env::current_dir() {
        let is_project = [
            ".git",
            "package.json",
            "Cargo.toml",
            "pyproject.toml",
            "go.mod",
        ]
        .iter()
        .any(|marker| project_dir.join(marker).exists());
        if is_project
            && manager_bin.starts_with(&project_dir)
            && !manager_bin.starts_with(staging_dir)
        {
            anyhow::bail!(
                "Refusing project-local {manager} executable: {}",
                resolved_program.display()
            );
        }
    }
    let mut command = restricted_manager_command(&resolved_program, staging_dir)?;
    if allow_host_environment {
        restrict_manager_process(&mut command);
        return Ok(command);
    }
    #[cfg(unix)]
    command.current_dir("/");

    let home = staging_dir.join(".manager-home");
    let config = home.join("config");
    let cache = home.join("cache");
    let data = home.join("data");
    let temp = home.join("tmp");
    for directory in [&home, &config, &cache, &data, &temp] {
        fs::create_dir_all(directory)?;
    }

    command.env_clear();
    #[cfg(unix)]
    {
        let mut paths = vec![manager_bin.to_path_buf()];
        paths.extend(std::env::split_paths(TOOL_SYSTEM_PATH));
        command.env(
            "PATH",
            std::env::join_paths(paths).context("Manager executable path is not representable")?,
        );
    }
    #[cfg(windows)]
    if let Some(path) = std::env::var_os("PATH") {
        // Windows development builds need the discovered manager and its
        // runtime on PATH. Production OMG package installs run on Unix, where
        // the fixed root-controlled path above is enforced.
        command.env("PATH", path);
    }
    for variable in ["SystemRoot", "WINDIR", "PATHEXT"] {
        if let Some(value) = std::env::var_os(variable) {
            command.env(variable, value);
        }
    }
    command
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &config)
        .env("XDG_CACHE_HOME", &cache)
        .env("XDG_DATA_HOME", &data)
        .env("TMPDIR", &temp)
        .env("TMP", &temp)
        .env("TEMP", &temp)
        .env("LC_ALL", "C.UTF-8")
        .env("LANG", "C.UTF-8");

    if manager == "cargo" {
        command
            .env("CARGO_HOME", home.join(".cargo"))
            .env("CARGO_NET_GIT_FETCH_WITH_CLI", "false")
            .env("CARGO_REGISTRIES_CRATES_IO_PROTOCOL", "sparse");
    }
    if manager == "pip" {
        #[cfg(unix)]
        command.env("PIP_CONFIG_FILE", "/dev/null");
        #[cfg(windows)]
        command.env("PIP_CONFIG_FILE", "NUL");
    }

    // A rustup-installed `cargo` is a proxy and still needs the existing
    // toolchain store. Cargo configuration remains isolated in the staged
    // HOME; only rustup's immutable toolchain location crosses the boundary.
    if manager == "cargo" {
        let rustup_home = std::env::var_os("RUSTUP_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .or_else(|| std::env::var_os("USERPROFILE"))
                    .map(PathBuf::from)
                    .map(|home| home.join(".rustup"))
            });
        if let Some(rustup_home) = rustup_home.filter(|path| path.is_absolute()) {
            command.env("RUSTUP_HOME", rustup_home);
        }
    }

    restrict_manager_process(&mut command);
    Ok(command)
}
