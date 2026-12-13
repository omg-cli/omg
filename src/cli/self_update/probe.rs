//! Bound the output and lifetime of a candidate's version probe.

use anyhow::{Context, Result};
use semver::Version;
use std::fs;

use crate::cli::style;

pub(super) async fn probe_update_binary(
    binary: &std::path::Path,
    name: &str,
    version: &Version,
    deadline: std::time::Duration,
) -> Result<()> {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;

    const OUTPUT_LIMIT: u64 = 4096;
    anyhow::ensure!(
        fs::symlink_metadata(binary)
            .with_context(|| format!("Missing {name} update candidate"))?
            .file_type()
            .is_file(),
        "{name} update candidate is not a regular file"
    );
    let mut command = tokio::process::Command::new(binary);
    command
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    let mut child = command
        .spawn()
        .with_context(|| format!("Failed to execute {name} version probe"))?;
    #[cfg(unix)]
    let probe_group = child.id().context("Version probe has no process ID")?;
    let stdout = child
        .stdout
        .take()
        .context("Missing version probe stdout")?;
    let stderr = child
        .stderr
        .take()
        .context("Missing version probe stderr")?;
    let read_output = |stream: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send>>| async move {
        let mut bytes = Vec::new();
        stream
            .take(OUTPUT_LIMIT + 1)
            .read_to_end(&mut bytes)
            .await?;
        anyhow::ensure!(
            bytes.len() <= OUTPUT_LIMIT as usize,
            "version probe output exceeds {OUTPUT_LIMIT} bytes"
        );
        Ok::<_, anyhow::Error>(bytes)
    };
    let probe = tokio::time::timeout(deadline, async {
        tokio::try_join!(
            read_output(Box::pin(stdout)),
            read_output(Box::pin(stderr)),
            wait_for_probe_exit_without_reaping(probe_group),
        )
    })
    .await
    .with_context(|| format!("{name} version probe timed out"))
    .and_then(std::convert::identity);
    let (stdout, stderr, ()) = match probe {
        Ok(result) => result,
        Err(error) => {
            // Kill the isolated group before reaping the leader. A candidate
            // may fork a helper which inherits the output pipes and otherwise
            // keeps the timed-out probe alive after its direct child exits.
            #[cfg(unix)]
            if probe_group_has_descendants(probe_group)? {
                kill_probe_group(probe_group)?;
            } else {
                kill_probe_leader(probe_group)?;
            }
            child
                .wait()
                .await
                .with_context(|| format!("Failed to reap {name} version probe after {error:#}"))?;
            return Err(error);
        }
    };
    #[cfg(unix)]
    if probe_group_has_descendants(probe_group)? {
        kill_probe_group(probe_group)?;
        child.wait().await.context("Failed to reap version probe")?;
        anyhow::bail!("{name} version probe left descendant processes running");
    }
    let status = child.wait().await.context("Failed to reap version probe")?;
    anyhow::ensure!(
        status.success(),
        "{name} version probe failed ({status}): {}",
        style::sanitize_terminal_text(&String::from_utf8_lossy(&stderr))
    );
    let expected = format!("{name} {version}");
    anyhow::ensure!(
        std::str::from_utf8(&stdout)?.trim() == expected,
        "Update candidate does not report {expected}"
    );
    Ok(())
}

#[cfg(unix)]
async fn wait_for_probe_exit_without_reaping(group: u32) -> Result<()> {
    use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};

    let pid = i32::try_from(group)
        .ok()
        .and_then(Pid::from_raw)
        .context("Version probe process ID was invalid")?;
    tokio::task::spawn_blocking(move || {
        waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )
        .context("Failed to observe version probe exit without reaping")?
        .context("Version probe exit was not reported")?;
        Ok(())
    })
    .await
    .context("Version probe exit observer panicked")?
}

#[cfg(unix)]
fn probe_group_has_descendants(group: u32) -> Result<bool> {
    let ps = if cfg!(target_os = "macos") {
        "/bin/ps"
    } else {
        "/usr/bin/ps"
    };
    let output = std::process::Command::new(ps)
        .args(["-eo", "pid=,pgid="])
        .output()
        .context("Failed to inspect version probe process group")?;
    anyhow::ensure!(
        output.status.success(),
        "Process-group inspection failed with {}",
        output.status
    );
    for line in String::from_utf8(output.stdout)?.lines() {
        let mut fields = line.split_whitespace();
        let Some(pid) = fields.next() else { continue };
        let Some(pgid) = fields.next() else {
            continue;
        };
        let pid = pid.parse::<u32>().context("Invalid PID from ps")?;
        let pgid = pgid.parse::<u32>().context("Invalid PGID from ps")?;
        if pgid == group && pid != group {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(unix)]
fn kill_probe_group(group: u32) -> Result<()> {
    use nix::errno::Errno;
    use nix::sys::signal::{Signal, killpg};
    use nix::unistd::Pid;

    let group = i32::try_from(group).context("Version probe process ID exceeded i32")?;
    let group_pid = Pid::from_raw(group);
    match killpg(group_pid, Signal::SIGKILL) {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        Err(error) => Err(error).context("Failed to kill version probe group"),
    }
}

#[cfg(unix)]
fn kill_probe_leader(pid: u32) -> Result<()> {
    use nix::errno::Errno;
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    let pid = i32::try_from(pid).context("Version probe process ID exceeded i32")?;
    match kill(Pid::from_raw(pid), Signal::SIGKILL) {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        Err(error) => Err(error).context("Failed to kill version probe leader"),
    }
}
