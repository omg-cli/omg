//! Process ownership, bounded query capture, and native command diagnostics.

use std::path::PathBuf;

use anyhow::{Context, Result};

use super::DnfPackageManager;
use crate::cli::style::sanitize_terminal_diagnostic;
use crate::core::is_root;

struct CancelStoredQuery(Option<tokio::sync::oneshot::Sender<()>>);

impl Drop for CancelStoredQuery {
    fn drop(&mut self) {
        if let Some(cancel) = self.0.take() {
            let _ = cancel.send(());
        }
    }
}

impl DnfPackageManager {
    pub(super) fn native_package_command(program: &str) -> Result<std::process::Command> {
        let mut command = crate::core::privilege::system_command(program)?;
        // Libdnf loads RPM macros too. Use the same system database as RPM
        // queries, while retaining DNF's writable user cache and log paths.
        command.env("HOME", "/").env_remove("XDG_STATE_HOME");
        if !is_root() {
            let home = home::home_dir()
                .filter(|path| path.is_absolute())
                .context("DNF requires an absolute home directory for user cache and state")?;
            let state = std::env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .unwrap_or_else(|| home.join(".local/state"));
            command
                .env("XDG_CACHE_HOME", home.join(".cache"))
                .env("XDG_STATE_HOME", state);
        }
        Ok(command)
    }

    pub(super) async fn query_output(command: tokio::process::Command) -> Result<Vec<u8>> {
        Self::query_output_with_deadline(command, std::time::Duration::from_mins(1)).await
    }

    pub(super) async fn query_output_with_deadline(
        command: tokio::process::Command,
        deadline: std::time::Duration,
    ) -> Result<Vec<u8>> {
        Self::controlled_query_output("DNF", command, deadline, None).await
    }

    pub(super) async fn controlled_query_output(
        program: &str,
        command: tokio::process::Command,
        deadline: std::time::Duration,
        cancelled: Option<tokio::sync::oneshot::Receiver<()>>,
    ) -> Result<Vec<u8>> {
        let output = Self::capture_query(program, command, deadline, cancelled, false).await?;
        Self::require_query_success(program, &output)?;
        Ok(output.stdout)
    }

    pub(super) fn require_query_success(
        program: &str,
        output: &std::process::Output,
    ) -> Result<()> {
        if output.status.success() {
            return Ok(());
        }
        let diagnostics = String::from_utf8_lossy(&output.stderr);
        if let Some(detail) = diagnostics
            .lines()
            .map(str::trim)
            .rfind(|line| !line.is_empty())
        {
            let detail = sanitize_terminal_diagnostic(detail);
            anyhow::bail!("{program} query failed: {}: {detail}", output.status);
        }
        anyhow::bail!("{program} query failed: {}", output.status);
    }

    const MAX_NATIVE_LINE_BYTES: usize = 64 * 1024;

    async fn capture_query_diagnostics(
        stderr: tokio::process::ChildStderr,
        forward: bool,
    ) -> std::io::Result<Vec<u8>> {
        let limit = Self::MAX_NATIVE_LINE_BYTES;
        let mut bytes = std::collections::VecDeque::new();
        let mut forward_budget = if forward { limit } else { 0 };
        Self::read_native_lines(stderr, |line| {
            if line.len() <= forward_budget {
                let raw = String::from_utf8_lossy(line);
                eprintln!("{}", sanitize_terminal_diagnostic(raw.trim_end()));
            }
            forward_budget = forward_budget.saturating_sub(line.len());
            // DNF puts the final error or preview outcome after progress.
            // Evict complete lines so a URL cannot be clipped before redaction.
            while bytes.len() + line.len() > limit {
                let oldest_line_bytes = bytes
                    .iter()
                    .position(|&byte| byte == b'\n')
                    .map_or(bytes.len(), |index| index + 1);
                bytes.drain(..oldest_line_bytes);
            }
            bytes.extend(line);
        })
        .await?;
        Ok(bytes.into())
    }

    pub(super) async fn capture_query(
        program: &str,
        mut command: tokio::process::Command,
        deadline: std::time::Duration,
        mut cancelled: Option<tokio::sync::oneshot::Receiver<()>>,
        forward_diagnostics: bool,
    ) -> Result<std::process::Output> {
        use tokio::io::AsyncReadExt;
        const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;
        if let Some(cancelled) = cancelled.as_mut() {
            anyhow::ensure!(
                matches!(
                    cancelled.try_recv(),
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                ),
                "{program} stored query cancelled before execution"
            );
        }
        let mut child = command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("Could not start {program} query"))?;
        let result = {
            let operation = async {
                let stdout = child
                    .stdout
                    .take()
                    .with_context(|| format!("{program} stdout was not captured"))?;
                let stderr = child
                    .stderr
                    .take()
                    .with_context(|| format!("{program} stderr was not captured"))?;
                let output = async {
                    let mut bytes = Vec::new();
                    stdout
                        .take(MAX_OUTPUT_BYTES + 1)
                        .read_to_end(&mut bytes)
                        .await?;
                    anyhow::ensure!(
                        bytes.len() as u64 <= MAX_OUTPUT_BYTES,
                        "{program} query output exceeds 64 MiB"
                    );
                    Ok(bytes)
                };
                let diagnostics = async {
                    Ok(Self::capture_query_diagnostics(stderr, forward_diagnostics).await?)
                };
                let (stdout, stderr) = tokio::try_join!(output, diagnostics)?;
                let status = child
                    .wait()
                    .await
                    .with_context(|| format!("Could not wait for {program} query"))?;
                Ok(std::process::Output {
                    status,
                    stdout,
                    stderr,
                })
            };
            let cancellation = async {
                match cancelled {
                    Some(cancelled) => {
                        let _ = cancelled.await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                result = tokio::time::timeout(deadline, operation) => match result {
                    Ok(result) => result,
                    Err(error) => Err(anyhow::Error::new(error).context(format!("{program} query timed out after {} seconds", deadline.as_secs()))),
                },
                () = cancellation => Err(anyhow::anyhow!("{program} stored query cancelled")),
            }
        };
        if result.is_err() {
            if let Err(error) = child.start_kill() {
                tracing::debug!(%error, %program, "Query may have exited before cancellation kill");
            }
            child
                .wait()
                .await
                .with_context(|| format!("Could not reap {program} query"))?;
        }
        result
    }

    pub(super) async fn owned_stored_transaction(
        mut command: tokio::process::Command,
        directory: tempfile::TempDir,
        deadline: std::time::Duration,
    ) -> Result<Option<(tempfile::TempDir, Vec<u8>)>> {
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        let _cancel_on_drop = CancelStoredQuery(Some(cancel));
        command.env("LC_ALL", "C");
        tokio::task::spawn_blocking(move || -> Result<_> {
            use std::io::Read;
            let output = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(Self::controlled_query_output(
                    "DNF",
                    command,
                    deadline,
                    Some(cancelled),
                ))?;
            let path = directory.path().join("transaction.json");
            let metadata = match path.symlink_metadata() {
                // DNF prints the empty-transaction line after any skipped packages.
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound
                        && output.trim_ascii_end().rsplit(|&byte| byte == b'\n').next()
                            == Some(b"Nothing to do.".as_slice()) =>
                {
                    return Ok(None);
                }
                result => result.context("DNF5 did not store a transaction")?,
            };
            anyhow::ensure!(
                metadata.is_file(),
                "DNF stored transaction is not a regular file"
            );
            let file =
                std::fs::File::open(path).context("Cannot read the stored DNF transaction")?;
            let mut bytes = Vec::new();
            file.take(64 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
            anyhow::ensure!(
                bytes.len() <= 64 * 1024 * 1024,
                "DNF stored transaction exceeds 64 MiB"
            );
            Ok(Some((directory, bytes)))
        })
        .await
        .context("DNF stored transaction owner failed")?
    }

    /// Run DNF on its blocking owner. Foreground transactions retain stdout
    /// for prompts and progress. Cache cleanup also inspects native stdout.
    pub(crate) fn run_native_command(
        mut command: std::process::Command,
        cache_cleanup: bool,
    ) -> std::io::Result<std::process::ExitStatus> {
        if cache_cleanup {
            command
                .env("LC_ALL", "C")
                .stdout(std::process::Stdio::piped());
        }
        std::thread::Builder::new()
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                runtime.block_on(Self::native_command_status(command.into(), cache_cleanup))
            })?
            .join()
            .map_err(|_| std::io::Error::other("DNF command owner panicked"))?
    }

    async fn native_command_status(
        mut command: tokio::process::Command,
        cache_cleanup: bool,
    ) -> std::io::Result<std::process::ExitStatus> {
        let mut child = command.stderr(std::process::Stdio::piped()).spawn()?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take().expect("DNF stderr is piped");
        #[cfg(unix)]
        let forward = {
            use nix::sys::signal::{SigSet, Signal};
            // Only the relay thread blocks SIGPIPE. DNF has already spawned,
            // and the thread exits without unblocking a pending write signal.
            let mut signals = SigSet::empty();
            signals.add(Signal::SIGPIPE);
            signals.thread_block().is_ok()
        };
        #[cfg(not(unix))]
        let forward = true;
        let mut removal_failed = false;
        let mut repository_failed = false;
        let (status, diagnostic_result) = {
            let diagnostics = async {
                let stdout = async {
                    if let Some(stdout) = stdout {
                        Self::forward_native_lines(stdout, std::io::stdout(), forward, |line| {
                            removal_failed |= Self::cache_cleanup_report_has_errors(line);
                        })
                        .await?;
                    }
                    Ok(())
                };
                let stderr =
                    Self::forward_native_lines(stderr, std::io::stderr(), forward, |line| {
                        repository_failed |= cache_cleanup
                            && line.starts_with("Failed to cleanup repository cache in path ");
                    });
                let (stdout, stderr) = tokio::join!(stdout, stderr);
                stdout.and(stderr)
            };
            tokio::pin!(diagnostics);
            tokio::select! {
                result = &mut diagnostics => (child.wait().await?, result),
                status = child.wait() => {
                    // Descendants can retain pipes after DNF itself has exited.
                    let result = tokio::time::timeout(
                        std::time::Duration::from_secs(1),
                        &mut diagnostics,
                    ).await.unwrap_or_else(|_| Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "Timed out reading DNF diagnostics",
                    )));
                    (status?, result)
                }
            }
        };
        if cache_cleanup && status.success() {
            if removal_failed || repository_failed {
                return Err(std::io::Error::other(
                    "DNF reported package cache cleanup errors",
                ));
            }
            diagnostic_result?;
        } else if let Err(error) = diagnostic_result {
            tracing::debug!(%error, "Could not forward DNF diagnostics");
        }
        Ok(status)
    }

    fn cache_cleanup_report_has_errors(line: &str) -> bool {
        // DNF5 can exit zero even after reporting failed cache deletions.
        line.strip_prefix("Removed ")
            .and_then(|line| line.rsplit_once("). "))
            .and_then(|(_, report)| report.strip_suffix(" errors occurred."))
            .and_then(|count| count.parse::<u64>().ok())
            .is_some_and(|count| count != 0)
    }

    async fn read_native_lines(
        input: impl tokio::io::AsyncRead + Unpin,
        mut inspect_line: impl FnMut(&[u8]),
    ) -> std::io::Result<()> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

        let mut reader = BufReader::new(input);
        let mut line = Vec::new();
        let mut discarding_line = false;
        loop {
            line.clear();
            let count = (&mut reader)
                .take(Self::MAX_NATIVE_LINE_BYTES as u64 + 1)
                .read_until(b'\n', &mut line)
                .await?;
            if count == 0 {
                break;
            }
            if discarding_line || count > Self::MAX_NATIVE_LINE_BYTES {
                discarding_line = !line.ends_with(b"\n");
                continue;
            }
            inspect_line(&line);
        }
        Ok(())
    }

    async fn forward_native_lines(
        input: impl tokio::io::AsyncRead + Unpin,
        mut terminal: impl std::io::Write,
        mut forward: bool,
        mut inspect_line: impl FnMut(&str),
    ) -> std::io::Result<()> {
        Self::read_native_lines(input, |line| {
            let raw = String::from_utf8_lossy(line);
            let raw = raw.trim_end_matches(['\r', '\n']);
            inspect_line(raw);
            if forward {
                let mut safe = sanitize_terminal_diagnostic(raw);
                safe.push('\n');
                // Continue inspecting after a log reader closes its pipe.
                forward = terminal.write_all(safe.as_bytes()).is_ok();
            }
        })
        .await?;
        if forward && let Err(error) = terminal.flush() {
            tracing::debug!(%error, "Could not flush DNF diagnostics to terminal");
        }
        Ok(())
    }
}
