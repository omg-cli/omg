//! Check the final runtime executable and bind virtualenv commands to their reviewed base.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};

use super::discovery::read_optional_file;
use super::environment::command_environment;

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
