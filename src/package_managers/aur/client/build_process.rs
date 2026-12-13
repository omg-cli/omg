//! Supervise an AUR build and capture both streams under one log budget.
//! Cancellation, timeouts and capture errors must also stop descendants.

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use super::AurClient;

pub(super) const MAX_AUR_BUILD_LOG_BYTES: u64 = 64 * 1024 * 1024;
const MAX_AUR_BUILD_DURATION: Duration = Duration::from_hours(2);

#[derive(Clone, Copy)]
pub(super) enum BuildOutputStream {
    Stdout,
    Stderr,
}

pub(super) struct BuildLog {
    pub(super) file: tokio::fs::File,
    pub(super) bytes: u64,
    pub(super) limit: u64,
}

#[derive(Clone, Copy)]
pub(super) enum BuildIsolation {
    ProcessGroup,
    NativeSession,
}

struct BuildProcess {
    child: Option<tokio::process::Child>,
    group: u32,
    reaper: tokio::runtime::Handle,
}

impl BuildProcess {
    fn terminate(&mut self) -> Result<()> {
        // Stop the launcher first: setsid may not have established the
        // session yet. Once killed, it cannot create descendants after killpg.
        let launcher_result = self.child.as_mut().map_or(Ok(()), |child| {
            child
                .start_kill()
                .context("Failed to stop AUR build launcher")
        });
        let group_result = terminate_build_group(self.group);
        launcher_result?;
        group_result
    }

    async fn terminate_and_reap(&mut self) -> Result<()> {
        self.terminate()?;
        if let Some(child) = &mut self.child {
            child.wait().await.context("Failed to reap AUR build")?;
        }
        self.child = None;
        Ok(())
    }
}

impl Drop for BuildProcess {
    fn drop(&mut self) {
        if self.child.is_none() {
            return;
        }
        if let Err(error) = self.terminate() {
            tracing::warn!(%error, "Failed to terminate cancelled AUR build");
        }
        if let Some(mut child) = self.child.take() {
            // Caller cancellation cannot await here. Keep the Child owned by a
            // reap task instead of relying only on Tokio's best-effort Drop.
            self.reaper.spawn(async move {
                if let Err(error) = child.wait().await {
                    tracing::warn!(%error, "Failed to reap cancelled AUR build");
                }
            });
        }
    }
}

pub(super) fn terminate_build_group(group: u32) -> Result<()> {
    use nix::errno::Errno;
    use nix::sys::signal::{Signal, killpg};
    use nix::unistd::Pid;

    let group = i32::try_from(group).context("AUR build process ID exceeded i32")?;
    match killpg(Pid::from_raw(group), Signal::SIGKILL) {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        Err(error) => Err(error).context("Failed to terminate AUR build process group"),
    }
}

/// Keep draining after terminal errors. Log failures propagate to the supervisor,
/// which terminates and reaps the build before returning the error.
pub(super) async fn drain_build_output<R>(
    mut reader: R,
    log: Arc<tokio::sync::Mutex<BuildLog>>,
    stream: BuildOutputStream,
    verbose: bool,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut buffer = [0_u8; 16 * 1024];
    let mut terminal_writable = verbose;
    let mut stdout = tokio::io::stdout();
    let mut stderr = tokio::io::stderr();

    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];

        {
            let mut log = log.lock().await;
            let next = log
                .bytes
                .checked_add(read as u64)
                .ok_or_else(|| std::io::Error::other("AUR build log byte count overflowed"))?;
            if next > log.limit {
                return Err(std::io::Error::other(
                    "AUR build log exceeded its byte limit",
                ));
            }
            log.file.write_all(chunk).await?;
            log.bytes = next;
        }

        if terminal_writable {
            let result = match stream {
                BuildOutputStream::Stdout => stdout.write_all(chunk).await,
                BuildOutputStream::Stderr => stderr.write_all(chunk).await,
            };
            if result.is_err() {
                // A closed output consumer must not stop us draining the child.
                terminal_writable = false;
            }
        }
    }

    Ok(())
}

impl AurClient {
    pub(super) fn build_log_path(&self, package: &str) -> PathBuf {
        self.build_dir.join("_logs").join(format!("{package}.log"))
    }

    pub(super) async fn run_logged_build_command(
        &self,
        command: &mut Command,
        package: &str,
        isolation: BuildIsolation,
    ) -> Result<std::process::ExitStatus> {
        self.run_logged_build_command_with_limits(
            command,
            package,
            MAX_AUR_BUILD_LOG_BYTES,
            MAX_AUR_BUILD_DURATION,
            isolation,
        )
        .await
    }

    pub(super) async fn run_logged_build_command_with_limits(
        &self,
        command: &mut Command,
        package: &str,
        max_log_bytes: u64,
        max_duration: Duration,
        isolation: BuildIsolation,
    ) -> Result<std::process::ExitStatus> {
        let log_path = self.build_log_path(package);
        let log_dir = log_path
            .parent()
            .context("AUR build log path must have a parent directory")?;
        tokio::fs::create_dir_all(log_dir).await.with_context(|| {
            format!(
                "Failed to create build log directory: {}",
                log_dir.display()
            )
        })?;
        let log = tokio::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&log_path)
            .await
            .with_context(|| format!("Failed to create build log: {}", log_path.display()))?;
        let log = Arc::new(tokio::sync::Mutex::new(BuildLog {
            file: log,
            bytes: 0,
            limit: max_log_bytes,
        }));

        let progress = crate::cli::modern_ui::aur_build_progress(package, &log_path);
        let verbose =
            crate::cli::modern_ui::output_mode() == crate::cli::modern_ui::OutputMode::Verbose;

        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        match isolation {
            BuildIsolation::ProcessGroup => {
                command.process_group(0);
            }
            BuildIsolation::NativeSession => {
                // A group leader makes util-linux setsid fork, losing the PID
                // tracked below. Inherit our group so setsid execs in-place;
                // the build then owns a detached session whose PGID is child.id().
                let parent_group = nix::unistd::getpgrp().as_raw();
                // Zero can denote a group outside our PID namespace. Passing
                // it to setpgid creates a child group instead of inheriting it.
                if parent_group != 0 {
                    command.process_group(parent_group);
                }
            }
        }
        let child = command
            .spawn()
            .with_context(|| format!("Failed to start AUR build for '{package}'"))?;
        let process_group = child.id().context("AUR build has no process ID")?;
        let mut build = BuildProcess {
            child: Some(child),
            group: process_group,
            reaper: tokio::runtime::Handle::current(),
        };
        let child = build
            .child
            .as_mut()
            .context("AUR build child was not available")?;
        let stdout = child
            .stdout
            .take()
            .context("AUR build stdout pipe was not available")?;
        let stderr = child
            .stderr
            .take()
            .context("AUR build stderr pipe was not available")?;

        let stdout_capture = Box::pin(drain_build_output(
            stdout,
            Arc::clone(&log),
            BuildOutputStream::Stdout,
            verbose,
        ));
        let stderr_capture = Box::pin(drain_build_output(
            stderr,
            Arc::clone(&log),
            BuildOutputStream::Stderr,
            verbose,
        ));
        let result = tokio::time::timeout(max_duration, async {
            tokio::try_join!(child.wait(), stdout_capture, stderr_capture)
        })
        .await;

        let status = match result {
            Ok(Ok((status, (), ()))) => status,
            Ok(Err(error)) => {
                build.terminate_and_reap().await?;
                progress.finish(false);
                return Err(error).context("AUR build output capture failed");
            }
            Err(_) => {
                build.terminate_and_reap().await?;
                progress.finish(false);
                anyhow::bail!(
                    "AUR build exceeded the {}-second duration limit",
                    max_duration.as_secs()
                );
            }
        };
        build.child = None;
        let capture_result: Result<()> = async {
            log.lock()
                .await
                .file
                .flush()
                .await
                .context("Failed to flush AUR build log")?;
            Ok(())
        }
        .await;

        progress.finish(status.success() && capture_result.is_ok());
        capture_result?;
        Ok(status)
    }
}
