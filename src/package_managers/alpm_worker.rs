use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc as std_mpsc;
use std::thread;

use anyhow::{Context, Result};
use tokio::sync::oneshot;

use super::alpm_direct::EpochValidatedAlpm;
use super::alpm_ops::collect_updates;
use super::types::UpdateInfo;

type UpdateReply = oneshot::Sender<Result<Vec<UpdateInfo>>>;

pub struct AlpmWorker {
    tx: Option<tokio::sync::mpsc::Sender<UpdateReply>>,
    shutdown: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

const ALPM_REQUEST_QUEUE_CAPACITY: usize = 128;

const ALPM_WORKER_LOAD_CONTEXT: &str = "Failed to load a stable ALPM worker snapshot";

fn request_channel() -> (
    tokio::sync::mpsc::Sender<UpdateReply>,
    tokio::sync::mpsc::Receiver<UpdateReply>,
) {
    tokio::sync::mpsc::channel(ALPM_REQUEST_QUEUE_CAPACITY)
}

fn log_join_result(result: &thread::Result<()>, phase: &str) {
    if result.is_err() {
        tracing::error!("ALPM worker panicked during {phase}");
    }
}

fn map_worker_init_recv(
    res: std::result::Result<Result<()>, std::sync::mpsc::RecvTimeoutError>,
) -> Result<()> {
    match res {
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(anyhow::anyhow!(
            "ALPM worker timed out during initialization"
        )),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err(anyhow::anyhow!("ALPM worker exited during initialization"))
        }
    }
}

fn finish_worker_init(
    tx: tokio::sync::mpsc::Sender<UpdateReply>,
    ready_rx: std_mpsc::Receiver<Result<()>>,
    shutdown: Arc<AtomicBool>,
    thread: thread::JoinHandle<()>,
    timeout: std::time::Duration,
) -> Result<AlpmWorker> {
    let ready = map_worker_init_recv(ready_rx.recv_timeout(timeout));
    if let Err(error) = ready {
        shutdown.store(true, Ordering::Release);
        drop(ready_rx);
        drop(tx);
        log_join_result(&thread.join(), "initialization");
        return Err(error);
    }
    Ok(AlpmWorker {
        tx: Some(tx),
        shutdown,
        thread: Some(thread),
    })
}

impl AlpmWorker {
    pub fn new() -> Result<Self> {
        let (tx, mut rx) = request_channel();
        let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_shutdown = Arc::clone(&shutdown);

        let thread = thread::Builder::new()
            .name("omg-alpm".into())
            .spawn(move || {
                let mut loaded = match EpochValidatedAlpm::load_stable(ALPM_WORKER_LOAD_CONTEXT) {
                    Ok(loaded) => loaded,
                    Err(error) => {
                        let message = format!("{error:#}");
                        tracing::error!("Failed to initialize ALPM worker: {message}");
                        let _ = ready_tx.send(Err(error));
                        return;
                    }
                };

                tracing::info!(
                    "ALPM hot worker ready ({} repos)",
                    loaded.handle().syncdbs().len()
                );
                if ready_tx.send(Ok(())).is_err() || worker_shutdown.load(Ordering::Acquire) {
                    return;
                }

                while let Some(reply) = rx.blocking_recv() {
                    if worker_shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    if reply.is_closed() {
                        continue;
                    }
                    let result = loaded
                        .refresh_if_changed(ALPM_WORKER_LOAD_CONTEXT)
                        .and_then(|()| loaded.with_stable_read(collect_updates));
                    let _ = reply.send(result);
                }
                tracing::debug!("ALPM worker shutting down");
            })
            .context("Failed to spawn ALPM worker")?;

        finish_worker_init(
            tx,
            ready_rx,
            shutdown,
            thread,
            std::time::Duration::from_secs(30),
        )
    }

    pub async fn list_updates(&self) -> Result<Vec<UpdateInfo>> {
        if self.shutdown.load(Ordering::Acquire) {
            anyhow::bail!("ALPM worker is shutting down");
        }
        let (tx, rx) = oneshot::channel();
        let sender = self.tx.as_ref().context("ALPM worker is shutting down")?;
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::time::timeout(std::time::Duration::from_secs(30), sender.send(tx))
                .await
                .context("Timed out queuing ALPM worker update request")?
                .context("ALPM worker request queue closed")?;
            tokio::time::timeout(std::time::Duration::from_mins(2), rx)
                .await
                .context("Timed out waiting for ALPM worker updates")?
                .context("ALPM worker disconnected (it may have failed to initialize)")?
        } else {
            sender
                .send(tx)
                .await
                .context("ALPM worker request queue closed")?;
            rx.await
                .context("ALPM worker disconnected (it may have failed to initialize)")?
        }
    }

    /// Shut down the native worker thread asynchronously without blocking a
    /// Tokio runtime worker thread.
    ///
    /// Prefer calling this from async contexts before dropping [`AlpmWorker`];
    /// [`Drop`] remains as a synchronous fallback that joins inline.
    pub async fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.tx.take();
        if let Some(thread) = self.thread.take()
            && let Ok(result) = tokio::task::spawn_blocking(move || thread.join()).await
        {
            log_join_result(&result, "shutdown");
        }
    }
}

impl Drop for AlpmWorker {
    fn drop(&mut self) {
        // Signal immediate shutdown before dropping the sender so queued
        // requests are not scanned after Drop begins.
        self.shutdown.store(true, Ordering::Release);
        // Closing the last request sender lets the owner thread leave
        // blocking_recv and destroy its native libalpm handle. Join before
        // process/runtime teardown so native destruction cannot race exit.
        self.tx.take();
        if let Some(thread) = self.thread.take() {
            log_join_result(&thread.join(), "shutdown");
        }
    }
}

#[cfg(test)]
pub(crate) fn worker_with_shutdown_gate(
    started: std_mpsc::Sender<()>,
    shutdown_started: std::sync::Arc<tokio::sync::Notify>,
    release: std_mpsc::Receiver<()>,
) -> AlpmWorker {
    let (tx, mut rx) = request_channel();
    let shutdown = Arc::new(AtomicBool::new(false));
    let worker_shutdown = Arc::clone(&shutdown);
    let thread = thread::spawn(move || {
        while rx.blocking_recv().is_some() {
            if worker_shutdown.load(Ordering::Acquire) {
                break;
            }
        }
        started.send(()).expect("fixture controller is alive");
        shutdown_started.notify_one();
        release.recv().expect("fixture releases native shutdown");
    });
    AlpmWorker {
        tx: Some(tx),
        shutdown,
        thread: Some(thread),
    }
}

#[cfg(test)]
mod tests {
    use super::{AlpmWorker, request_channel};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::oneshot;

    #[test]
    fn drop_waits_for_the_native_owner_thread() {
        let (tx, mut rx) = request_channel();
        let exited = Arc::new(AtomicBool::new(false));
        let exited_on_thread = Arc::clone(&exited);
        let thread = std::thread::spawn(move || {
            while rx.blocking_recv().is_some() {}
            std::thread::sleep(std::time::Duration::from_millis(25));
            exited_on_thread.store(true, Ordering::Release);
        });
        let worker = AlpmWorker {
            tx: Some(tx),
            thread: Some(thread),
            shutdown: Arc::new(AtomicBool::new(false)),
        };

        drop(worker);

        assert!(
            exited.load(Ordering::Acquire),
            "drop returned before the native-owner thread exited"
        );
    }

    #[test]
    fn shutdown_joins_native_owner_thread_without_blocking_runtime() {
        let (tx, mut rx) = request_channel();
        let exited = Arc::new(AtomicBool::new(false));
        let exited_on_thread = Arc::clone(&exited);
        let thread = std::thread::spawn(move || {
            while rx.blocking_recv().is_some() {}
            std::thread::sleep(std::time::Duration::from_millis(25));
            exited_on_thread.store(true, Ordering::Release);
        });
        let worker = AlpmWorker {
            tx: Some(tx),
            thread: Some(thread),
            shutdown: Arc::new(AtomicBool::new(false)),
        };

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("single-threaded Tokio runtime");
        runtime.block_on(worker.shutdown());

        assert!(
            exited.load(Ordering::Acquire),
            "async shutdown returned before the native-owner thread exited"
        );
    }

    #[test]
    fn request_queue_applies_backpressure_at_its_capacity() {
        use tokio::sync::mpsc::error::TrySendError;

        let (tx, mut rx) = request_channel();
        for _ in 0..128 {
            let (reply, _response) = oneshot::channel();
            tx.try_send(reply)
                .expect("request within the daemon connection cap must fit");
        }
        let (reply, _response) = oneshot::channel();
        let overflow = tx
            .try_send(reply)
            .expect_err("queue must refuse request 129");
        assert!(
            matches!(&overflow, TrySendError::Full(_)),
            "capacity must refuse a request while the worker remains connected"
        );
        drop(
            rx.try_recv()
                .expect("the worker can drain a queued request"),
        );
        tx.try_send(overflow.into_inner())
            .expect("draining the queue admits the original request");
    }

    #[test]
    fn initialization_rejects_non_utf8_paths_instead_of_opening_lossy_aliases() -> anyhow::Result<()>
    {
        use std::os::unix::ffi::OsStringExt;

        const NAME: &str = "package_managers::alpm_worker::tests::initialization_rejects_non_utf8_paths_instead_of_opening_lossy_aliases";
        if crate::core::testing::run_isolated_test(NAME)
            || crate::config::Settings::rerun_test_unprivileged(NAME)
        {
            return Ok(());
        }
        assert!(!crate::core::is_root());
        let owner = tempfile::tempdir()?;
        let root = owner.path().join("root");
        let database = owner.path().join("database");
        let byte_root = owner
            .path()
            .join(std::ffi::OsString::from_vec(b"root-\xff".to_vec()));
        let byte_database = owner
            .path()
            .join(std::ffi::OsString::from_vec(b"database-\xff".to_vec()));
        let alias_root = owner.path().join("root-\u{fffd}");
        let alias_database = owner.path().join("database-\u{fffd}");
        for path in [&root, &byte_root, &alias_root] {
            std::fs::create_dir(path)?;
        }
        for path in [&database, &byte_database, &alias_database] {
            std::fs::create_dir_all(path.join("local"))?;
            std::fs::create_dir(path.join("sync"))?;
            std::fs::write(path.join("local/ALPM_DB_VERSION"), b"9\n")?;
        }
        let sentinel = alias_database.join("local/alias-only-99-1/desc");
        std::fs::create_dir(sentinel.parent().expect("private sentinel parent"))?;
        let sentinel_bytes = b"%NAME%\nalias-only\n\n%VERSION%\n99-1\n\n%REASON%\n0\n\n";
        std::fs::write(&sentinel, sentinel_bytes)?;
        let config = owner.path().join("pacman.conf");
        let settings = "[options]\nSigLevel = Never\nArchitecture = x86_64\n";
        std::fs::write(&config, settings)?;
        temp_env::with_vars(
            [
                ("OMG_PACMAN_CONF", Some(config.as_os_str())),
                ("OMG_CONFIG_DIR", Some(owner.path().as_os_str())),
                ("OMG_PACMAN_ROOT", Some(root.as_os_str())),
                ("OMG_PACMAN_DB_DIR", Some(database.as_os_str())),
                ("OMG_PACMAN_LOCAL_DIR", None),
                ("OMG_PACMAN_SYNC_DIR", None),
            ],
            || -> anyhow::Result<()> {
                crate::core::paths::reset_test_overrides();
                let valid = AlpmWorker::new()?;
                assert!(futures::executor::block_on(valid.list_updates())?.is_empty());
                drop(valid);
                let mut outcomes = Vec::new();
                for (field, selected_root, selected_database) in [
                    ("root", &byte_root, &database),
                    ("database", &root, &byte_database),
                ] {
                    let outcome = temp_env::with_vars(
                        [
                            ("OMG_PACMAN_ROOT", Some(selected_root.as_os_str())),
                            ("OMG_PACMAN_DB_DIR", Some(selected_database.as_os_str())),
                        ],
                        || AlpmWorker::new().err().map(|error| format!("{error:#}")),
                    );
                    outcomes.push((field, outcome));
                }
                assert_eq!(std::fs::read(&sentinel)?, sentinel_bytes);
                assert!(!alias_database.join("db.lck").exists());
                for (field, outcome) in outcomes {
                    let diagnostic = outcome.unwrap_or_else(|| panic!("native worker must refuse non-UTF8 {field} instead of opening a replacement-character alias"));
                    assert!(
                        diagnostic.to_ascii_lowercase().contains("utf-8"),
                        "{field}: {diagnostic}"
                    );
                }
                Ok(())
            },
        )
    }

    #[test]
    #[serial_test::serial]
    fn list_updates_refreshes_sync_config_and_local_catalogs() -> anyhow::Result<()> {
        const NAME: &str = "package_managers::alpm_worker::tests::list_updates_refreshes_sync_config_and_local_catalogs";
        if crate::config::Settings::rerun_test_unprivileged(NAME)
            || crate::core::testing::run_isolated_test(NAME)
        {
            return Ok(());
        }
        assert!(!crate::core::is_root(), "fixture must run as ordinary user");
        let directory = tempfile::tempdir()?;
        let root = directory.path().join("root");
        let database = root.join("var/lib/pacman");
        let local = database.join("local");
        let sync = database.join("sync");
        std::fs::create_dir_all(local.join("widget-1-1"))?;
        std::fs::create_dir(&sync)?;
        std::fs::write(local.join("ALPM_DB_VERSION"), "9\n")?;
        let local_desc =
            |version: &str| format!("%NAME%\nwidget\n\n%VERSION%\n{version}\n\n%REASON%\n0\n\n");
        std::fs::write(local.join("widget-1-1/desc"), local_desc("1-1"))?;
        let write_sync = |version: &str| -> anyhow::Result<()> {
            let content = format!("%NAME%\nwidget\n\n%VERSION%\n{version}\n\n%ARCH%\nx86_64\n\n");
            let encoder = flate2::write::GzEncoder::new(
                std::fs::File::create(sync.join("core.db.next"))?,
                flate2::Compression::fast(),
            );
            let mut archive = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive
                .append_data(
                    &mut header,
                    format!("widget-{version}/desc"),
                    content.as_bytes(),
                )
                .expect("private widget sync record is writable");
            archive.into_inner()?.finish()?;
            std::fs::rename(sync.join("core.db.next"), sync.join("core.db"))?;
            Ok(())
        };
        write_sync("2-1")?;
        let config = directory.path().join("pacman.conf");
        let configuration = "[options]\nSigLevel = Never\nArchitecture = x86_64\n[core]\n";
        std::fs::write(&config, configuration)?;
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None),
                ("OMG_CONFIG_DIR", Some(directory.path().as_os_str())),
                ("OMG_PACMAN_CONF", Some(config.as_os_str())),
                ("OMG_PACMAN_ROOT", Some(root.as_os_str())),
                ("OMG_PACMAN_DB_DIR", Some(database.as_os_str())),
                ("OMG_PACMAN_LOCAL_DIR", None),
                ("OMG_PACMAN_SYNC_DIR", None),
            ],
            || -> anyhow::Result<()> {
                let worker = AlpmWorker::new()?;
                let assert_update = |old_version: &str, new_version: &str| -> anyhow::Result<()> {
                    let updates = futures::executor::block_on(worker.list_updates())?;
                    assert_eq!(updates.len(), 1, "expected the private widget update");
                    let update = &updates[0];
                    assert_eq!(
                        (
                            update.name.as_str(),
                            update.old_version.as_str(),
                            update.new_version.as_str(),
                            update.repo.as_str(),
                        ),
                        ("widget", old_version, new_version, "core")
                    );
                    Ok(())
                };
                assert_update("1-1", "2-1")?;
                assert_update("1-1", "2-1")?;

                let saved_config = config.with_extension("saved");
                std::fs::rename(&config, &saved_config)?;
                let refresh = futures::executor::block_on(worker.list_updates());
                std::fs::rename(&saved_config, &config)?;
                let error = refresh.expect_err("worker must return a catalog observation failure");
                let diagnostic = format!("{error:#}");
                assert!(
                    diagnostic.contains("Failed to observe ALPM catalog epoch")
                        && diagnostic.contains("Failed to resolve pacman configuration"),
                    "{diagnostic}"
                );
                assert_update("1-1", "2-1")?;

                write_sync("3-1")?;
                assert_update("1-1", "3-1")?;

                std::fs::write(
                    &config,
                    "[options]\nSigLevel = Never\nArchitecture = x86_64\nIgnorePkg = widget\n[core]\n",
                )
                .expect("private ignore-package configuration is writable");
                assert!(futures::executor::block_on(worker.list_updates())?.is_empty());
                std::fs::write(&config, configuration)?;
                assert_update("1-1", "3-1")?;

                std::fs::rename(local.join("widget-1-1"), local.join("widget-2-1"))?;
                std::fs::write(local.join("widget-2-1/desc"), local_desc("2-1"))?;
                assert_update("2-1", "3-1")?;

                std::fs::rename(local.join("widget-2-1"), local.join("widget-3-1"))?;
                std::fs::write(local.join("widget-3-1/desc"), local_desc("3-1"))?;
                assert!(futures::executor::block_on(worker.list_updates())?.is_empty());
                Ok(())
            },
        )
    }

    #[test]
    #[serial_test::serial]
    fn initialization_errors_are_returned_to_the_caller() {
        const NAME: &str = "package_managers::alpm_worker::tests::initialization_errors_are_returned_to_the_caller";
        if crate::config::Settings::rerun_test_unprivileged(NAME) {
            return;
        }
        if crate::core::testing::run_isolated_test(NAME) {
            return;
        }
        assert!(!crate::core::is_root(), "fixture must run as ordinary user");
        let directory = tempfile::tempdir().expect("temporary ALPM paths");
        let database = directory.path().join("db");
        std::fs::create_dir(&database).expect("database directory");
        let config = directory.path().join("pacman.conf");
        std::fs::write(
            &config,
            "[options]\nSigLevel = PackageSometimes\n\n[core]\nServer = https://example.invalid\n",
        )
        .expect("pacman config");

        temp_env::with_vars(
            [
                ("OMG_PACMAN_DB_DIR", Some(database.as_os_str())),
                ("OMG_PACMAN_CONF", Some(config.as_os_str())),
            ],
            || {
                let error = AlpmWorker::new()
                    .err()
                    .expect("invalid worker policy must fail");
                assert!(
                    format!("{error:#}").contains("PackageSometimes"),
                    "{error:#}"
                );
            },
        );
    }

    #[tokio::test]
    async fn shutdown_and_closed_reply_paths_behave_cleanly() {
        let shutting_down = AlpmWorker {
            tx: None,
            shutdown: Arc::new(AtomicBool::new(true)),
            thread: None,
        };
        let error = shutting_down
            .list_updates()
            .await
            .expect_err("worker marked shutting down must reject requests");
        assert!(error.to_string().contains("shutting down"));

        let panicking = AlpmWorker {
            tx: None,
            shutdown: Arc::new(AtomicBool::new(false)),
            thread: Some(std::thread::spawn(|| panic!("simulated worker panic"))),
        };
        panicking.shutdown().await;

        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let shutdown_started = Arc::new(tokio::sync::Notify::new());
        let gated =
            super::worker_with_shutdown_gate(started_tx, Arc::clone(&shutdown_started), release_rx);
        gated.shutdown.store(true, Ordering::Release);
        let (reply_tx, _reply_rx) = oneshot::channel();
        gated
            .tx
            .as_ref()
            .expect("gated sender")
            .send(reply_tx)
            .await
            .expect("send shutdown wakeup");
        started_rx.recv().expect("worker exited loop on shutdown");
        release_tx.send(()).expect("release gated shutdown");
        gated.shutdown().await;
    }

    #[test]
    #[serial_test::serial]
    fn worker_skips_closed_replies_and_exits_on_shutdown_flag() {
        let worker = AlpmWorker::new().expect("start ALPM worker");
        let (closed_tx, closed_rx) = oneshot::channel();
        drop(closed_rx);
        worker
            .tx
            .as_ref()
            .expect("worker sender")
            .blocking_send(closed_tx)
            .expect("enqueue closed reply");
        let updates = futures::executor::block_on(worker.list_updates())
            .expect("worker continues after closed reply");
        let _ = updates.len();

        worker.shutdown.store(true, Ordering::Release);
        let (wake_tx, _wake_rx) = oneshot::channel();
        worker
            .tx
            .as_ref()
            .expect("worker sender")
            .blocking_send(wake_tx)
            .expect("enqueue shutdown wakeup");
        drop(worker);
        assert!(super::map_worker_init_recv(Ok(Ok(()))).is_ok());
        assert!(
            super::map_worker_init_recv(Err(std::sync::mpsc::RecvTimeoutError::Timeout)).is_err()
        );
        assert!(
            super::map_worker_init_recv(Err(std::sync::mpsc::RecvTimeoutError::Disconnected))
                .is_err()
        );
    }

    #[test]
    fn initialization_timeout_drops_channels_and_joins_without_deadlocking() {
        let (tx, mut rx) = request_channel();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_shutdown = Arc::clone(&shutdown);
        let thread = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(25));
            let _ = ready_tx.send(Ok(()));
            if worker_shutdown.load(Ordering::Acquire) {
                return;
            }
            while rx.blocking_recv().is_some() {}
        });

        let error = super::finish_worker_init(
            tx,
            ready_rx,
            shutdown,
            thread,
            std::time::Duration::from_millis(5),
        )
        .err()
        .expect("slow worker initialization must time out");
        assert!(
            error.to_string().contains("timed out"),
            "unexpected error: {error:#}"
        );
    }
}
