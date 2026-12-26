//! Keep sudo credentials alive during long operations with `sudo -v -n`.
//!
//! ## Example
//!
//! ```no_run
//! use omg_lib::core::sudoloop::{can_use_sudoloop, SudoLoop};
//!
//! if can_use_sudoloop() {
//!     let _sudoloop = SudoLoop::start();
//!     // ... long operation that needs sudo ...
//!     // sudoloop automatically stops when _sudoloop is dropped
//! }
//! ```

use std::time::Duration;
use tokio::time::{sleep, timeout};

const REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const REFRESH_TIMEOUT: Duration = Duration::from_secs(5);

async fn refresh() -> bool {
    refresh_with(crate::core::privilege::sudo_command(), REFRESH_TIMEOUT).await
}

async fn refresh_with(
    command: anyhow::Result<tokio::process::Command>,
    refresh_timeout: Duration,
) -> bool {
    let mut command = match command {
        Ok(command) => command,
        Err(error) => {
            tracing::warn!("Sudoloop: cannot locate sudo: {error}");
            return false;
        }
    };
    command.args(["-v", "-n"]).kill_on_drop(true);
    match timeout(refresh_timeout, command.output()).await {
        Ok(Ok(output)) if output.status.success() => return true,
        Ok(Ok(output)) => {
            let stderr =
                crate::cli::style::sanitize_terminal_text(&String::from_utf8_lossy(&output.stderr));
            let trimmed = stderr.trim();
            tracing::warn!("Sudoloop: refresh failed ({}): {trimmed}", output.status);
        }
        Ok(Err(error)) => tracing::warn!("Sudoloop: error running sudo: {error}"),
        Err(_) => tracing::warn!("Sudoloop: refresh timed out after {refresh_timeout:?}"),
    }
    false
}

/// Dropping this handle cancels the periodic sudo refresh.
pub struct SudoLoop {
    handle: Option<tokio::task::JoinHandle<()>>,
}

fn next_failure_count(current: u8, refreshed: bool) -> u8 {
    if refreshed {
        0
    } else {
        current.saturating_add(1)
    }
}

impl SudoLoop {
    /// Refresh cached credentials noninteractively every 30 seconds.
    pub fn start() -> Self {
        Self::start_with_interval(REFRESH_INTERVAL)
    }

    fn start_with_interval(interval: Duration) -> Self {
        Self::start_with_refresher(interval, refresh)
    }

    fn start_with_refresher<F, Fut>(interval: Duration, mut refresh_fn: F) -> Self
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = bool> + Send,
    {
        let handle = tokio::runtime::Handle::try_current().ok().map(|rt| {
            rt.spawn(async move {
                let mut consecutive_failures: u8 = 0;
                loop {
                    sleep(interval).await;
                    let refreshed = refresh_fn().await;
                    consecutive_failures = next_failure_count(consecutive_failures, refreshed);
                    if consecutive_failures >= 3 {
                        tracing::warn!(
                            "Sudoloop: stopping after {consecutive_failures} consecutive refresh failures"
                        );
                        break;
                    }
                }
            })
        });

        Self { handle }
    }

    /// Cancel the background task and any pending refresh.
    pub fn stop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }

    #[must_use]
    pub fn is_running(&self) -> bool {
        self.handle
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
    }

    /// Returns false if the loop has stopped or sudo failed to refresh.
    pub async fn refresh_now(&self) -> bool {
        self.is_running() && refresh().await
    }
}

impl Drop for SudoLoop {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Check if we can use sudoloop (sudo is available and we're not root)
///
/// Returns `false` if:
/// - Already running as root (no need for sudo)
/// - sudo is not installed
#[must_use]
pub fn can_use_sudoloop() -> bool {
    !crate::core::is_root() && crate::core::privilege::root_controlled_program_path("sudo").is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_sudoloop_start_stop() {
        let mut loop_handle = SudoLoop::start();

        assert!(loop_handle.is_running());
        loop_handle.stop();
        assert!(!loop_handle.is_running());
        assert!(!loop_handle.refresh_now().await);
    }

    #[test]
    fn runtime_shutdown_stops_refreshes() -> std::io::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let loop_handle = runtime.block_on(async { SudoLoop::start() });
        drop(runtime);
        assert!(!loop_handle.is_running());
        Ok(())
    }

    async fn await_cancel_signal(receiver: tokio::sync::oneshot::Receiver<()>) {
        let _ = receiver.await;
    }

    #[tokio::test]
    async fn dropping_loop_cancels_task() {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let _ = done_tx.send(());
        await_cancel_signal(done_rx).await;

        let (mut sender, receiver) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(await_cancel_signal(receiver));
        tokio::task::yield_now().await;
        drop(SudoLoop { handle: Some(task) });
        timeout(Duration::from_secs(1), sender.closed())
            .await
            .expect("dropping the loop must cancel its task");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refresh_with_covers_missing_failure_spawn_error_and_timeout() {
        assert!(!refresh_with(Err(anyhow::anyhow!("sudo absent")), Duration::from_secs(1)).await);

        let mut failing = tokio::process::Command::new("/bin/sh");
        failing.args(["-c", "printf 'bad\\033[31merr' >&2; exit 1", "--"]);
        assert!(!refresh_with(Ok(failing), Duration::from_secs(2)).await);

        let missing_bin = tokio::process::Command::new("/nonexistent/omg-missing-sudo");
        assert!(!refresh_with(Ok(missing_bin), Duration::from_secs(2)).await);

        let mut slow = tokio::process::Command::new("/bin/sh");
        slow.args(["-c", "sleep 5", "--"]);
        assert!(!refresh_with(Ok(slow), Duration::from_millis(50)).await);

        // Exercise refresh() once and then drive the periodic loop deterministically to its 3-failure stop.
        let _ = refresh().await;
        let mut fast_loop =
            SudoLoop::start_with_refresher(Duration::from_millis(1), || async { false });
        timeout(Duration::from_secs(5), async {
            while fast_loop.is_running() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("sudoloop should stop after 3 consecutive refresh failures");
        assert!(!fast_loop.is_running());
        fast_loop.stop();
    }

    #[test]
    fn start_outside_tokio_runtime_does_not_panic() {
        assert_eq!(next_failure_count(2, true), 0);
        assert_eq!(next_failure_count(2, false), 3);
        let mut loop_handle = SudoLoop::start_with_interval(Duration::from_millis(10));
        assert!(!loop_handle.is_running());
        loop_handle.stop();
    }
}
