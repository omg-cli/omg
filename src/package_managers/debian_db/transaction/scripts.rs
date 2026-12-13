//! Run maintainer scripts with a bounded lifetime and a dpkg-compatible environment.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result};

use super::super::debian_arch;

const MAINTAINER_SCRIPT_TIMEOUT: Duration = Duration::from_mins(15);

fn maintainer_script_name(script: &Path) -> Result<&str> {
    let filename = script
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .context("Maintainer script path has no UTF-8 filename")?;
    let name = filename.rsplit_once('.').map_or(filename, |(_, name)| name);
    anyhow::ensure!(
        matches!(name, "preinst" | "postinst" | "prerm" | "postrm"),
        "Unsupported maintainer script name: {name}"
    );
    Ok(name)
}

pub(super) fn run_maintainer_script_with_timeout(
    script: &Path,
    package_name: &str,
    arg: &str,
    timeout: Duration,
) -> Result<()> {
    use std::os::unix::process::CommandExt;

    let script_name = maintainer_script_name(script)?;
    let mut permissions = fs::metadata(script)?.permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(script, permissions)?;

    let mut command = Command::new(script);
    command
        // Maintainer scripts are package-controlled code. Do not expose the
        // caller's credentials, agent sockets, proxy secrets, or language
        // injection variables to them merely because omg was invoked from a
        // privileged administrative shell.
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("HOME", "/root")
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8")
        .arg(arg)
        .env("DPKG_ROOT", "")
        .env("DPKG_ADMINDIR", "/var/lib/dpkg")
        .env("DPKG_MAINTSCRIPT_PACKAGE", package_name)
        .env("DPKG_MAINTSCRIPT_ARCH", debian_arch())
        .env("DPKG_MAINTSCRIPT_NAME", script_name)
        .env("DPKG_MAINTSCRIPT_DEBUG", "0")
        .process_group(0);
    let mut child = command
        .spawn()
        .with_context(|| format!("Failed to run {}", script.display()))?;
    let process_group = nix::unistd::Pid::from_raw(
        i32::try_from(child.id()).context("Maintainer script process ID exceeds i32")?,
    );
    let started = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("Failed to wait for {}", script.display()))?
        {
            break status;
        }
        if started.elapsed() >= timeout {
            if let Err(error) =
                nix::sys::signal::killpg(process_group, nix::sys::signal::Signal::SIGKILL)
            {
                tracing::warn!(%error, script = %script.display(), "Failed to kill timed-out maintainer script process group");
                let _ = child.kill();
            }
            let _ = child.wait();
            anyhow::bail!(
                "Maintainer script {} timed out after {} seconds",
                script.display(),
                timeout.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    if !status.success() {
        anyhow::bail!(
            "Maintainer script {} failed with exit code {:?}",
            script.display(),
            status.code()
        );
    }
    Ok(())
}

/// Run a maintainer script (preinst, postinst, prerm, postrm).
pub(super) fn run_maintainer_script(script: &Path, package_name: &str, arg: &str) -> Result<()> {
    run_maintainer_script_with_timeout(script, package_name, arg, MAINTAINER_SCRIPT_TIMEOUT)
}
