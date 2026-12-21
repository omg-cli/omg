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
    let mut command = match crate::core::privilege::sudo_command() {
        Ok(command) => command,
        Err(error) => {
            tracing::warn!("Sudoloop: cannot locate sudo: {error}");
            return false;
        }
    };
    command.args(["-v", "-n"]).kill_on_drop(true);
    match timeout(REFRESH_TIMEOUT, command.output()).await {
        Ok(Ok(output)) if output.status.success() => return true,
        Ok(Ok(output)) => {
            let stderr =
                crate::cli::style::sanitize_terminal_text(&String::from_utf8_lossy(&output.stderr));
            tracing::warn!(
                "Sudoloop: refresh failed ({}): {}",
                output.status,
                stderr.trim()
            );
        }
        Ok(Err(error)) => tracing::warn!("Sudoloop: error running sudo: {error}"),
        Err(_) => tracing::warn!("Sudoloop: refresh timed out after {REFRESH_TIMEOUT:?}"),
    }
    false
}

/// Dropping this handle cancels the periodic sudo refresh.
pub struct SudoLoop {
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl SudoLoop {
    /// Refresh cached credentials noninteractively every 30 seconds.
    pub fn start() -> Self {
        let handle = tokio::spawn(async {
            loop {
                sleep(REFRESH_INTERVAL).await;
                refresh().await;
            }
        });

        Self {
            handle: Some(handle),
        }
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

    #[tokio::test]
    async fn dropping_loop_cancels_task() {
        let (mut sender, receiver) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = receiver.await;
        });
        drop(SudoLoop { handle: Some(task) });
        timeout(Duration::from_secs(1), sender.closed())
            .await
            .expect("dropping the loop must cancel its task");
    }
}
