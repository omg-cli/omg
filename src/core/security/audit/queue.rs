//! Global non-blocking audit writer queue, recovery, and completeness markers.

#[cfg(unix)]
use nix::libc;
use std::fs::OpenOptions;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::core::paths;

use super::storage::{
    DEFAULT_AUDIT_ARCHIVES, DEFAULT_MAX_AUDIT_BYTES, bounded_audit_field, finish_locked_operation,
    open_err, open_lock_file, quarantine_corrupt_audit_log, sync_audit_directory,
    tracing_safe_audit_text, unlock_err,
};
use super::{AuditError, AuditEventType, AuditLogger, AuditSeverity};

/// Global audit logger instance
pub(super) static AUDIT_LOGGER: std::sync::Mutex<Option<AuditLogger>> = std::sync::Mutex::new(None);
// Queue overflow must find the active collection without waiting for the
// writer's logger mutex, which can be held through file locking and fsync.
pub(super) static AUDIT_INCOMPLETE_MARKER: std::sync::RwLock<Option<PathBuf>> =
    std::sync::RwLock::new(None);
/// Coalesces repeated queue-saturation marker writes so a burst of dropped
/// events performs at most one filesystem write per active audit collection.
static AUDIT_INCOMPLETE_RECORDED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
/// Rate-limits retries after a failed non-blocking marker write (e.g. ENOSPC/EROFS)
/// so flooded requests do not repeat fsync storms.
static AUDIT_INCOMPLETE_RETRY_AFTER: std::sync::Mutex<Option<std::time::Instant>> =
    std::sync::Mutex::new(None);
const MARKER_RETRY_BACKOFF: std::time::Duration = std::time::Duration::from_secs(5);

pub(super) const AUDIT_QUEUE_CAPACITY: usize = 1024;

pub(super) struct QueuedAuditEvent {
    pub(super) event: AuditEventType,
    pub(super) severity: AuditSeverity,
    pub(super) resource: String,
    pub(super) description: String,
}

pub(super) enum AuditQueueMessage {
    Event(QueuedAuditEvent),
    Drain(std::sync::mpsc::SyncSender<()>),
}

/// Daemon callers enqueue owned events so filesystem locking, serialization,
/// and durability syncs run on one dedicated blocking writer thread rather
/// than a Tokio executor thread.
pub(super) static AUDIT_QUEUE: std::sync::OnceLock<std::sync::mpsc::SyncSender<AuditQueueMessage>> =
    std::sync::OnceLock::new();

fn init_audit_queue_with(
    spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> io::Result<()>,
) -> std::sync::mpsc::SyncSender<AuditQueueMessage> {
    let (sender, receiver) =
        std::sync::mpsc::sync_channel::<AuditQueueMessage>(AUDIT_QUEUE_CAPACITY);
    if let Err(error) = spawn(Box::new(move || {
        while let Ok(message) = receiver.recv() {
            match message {
                AuditQueueMessage::Event(message) => record_global(
                    message.event,
                    message.severity,
                    &message.resource,
                    &message.description,
                ),
                AuditQueueMessage::Drain(done) => {
                    let _ = done.send(());
                }
            }
        }
    })) {
        let error = tracing_safe_audit_text(&error.to_string());
        tracing::error!("Failed to start audit writer thread: {error}");
    }
    sender
}

fn audit_queue() -> &'static std::sync::mpsc::SyncSender<AuditQueueMessage> {
    AUDIT_QUEUE.get_or_init(|| {
        init_audit_queue_with(|task| {
            std::thread::Builder::new()
                .name("omg-audit-writer".to_string())
                .spawn(task)
                .map(|_| ())
        })
    })
}

/// Diagnose and recover under the cooperating appenders' exclusive lock.
/// A live writer may be between JSONL writes; only inspect its tail after it
/// releases the lock. Keep diagnosis, quarantine and logger selection together.
pub(super) fn recover_audit_logger(log_path: &Path) -> Result<AuditLogger, AuditError> {
    let parent = log_path.parent().ok_or_else(|| AuditError::CreateDir {
        path: log_path.display().to_string(),
        source: io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"),
    })?;
    paths::create_private_data_directory(parent).map_err(|source| AuditError::CreateDir {
        path: parent.display().to_string(),
        source,
    })?;
    let lock_path = log_path.with_extension("lock");
    let lock = open_lock_file(&lock_path)?;
    lock.lock().map_err(|source| open_err(&lock_path, source))?;
    let result = (|| {
        match AuditLogger::new_in_with_limits_unlocked(
            log_path,
            DEFAULT_MAX_AUDIT_BYTES,
            DEFAULT_AUDIT_ARCHIVES,
        ) {
            Ok(logger) => Ok(logger),
            Err(AuditError::CorruptLine { .. } | AuditError::MissingHash { .. }) => {
                // Publish the known history gap before removing active history.
                // Failure leaves the original bytes in place and refuses startup.
                let marker = log_path.with_file_name("incomplete");
                mark_audit_incomplete_at(&marker)?;
                let quarantined = quarantine_corrupt_audit_log(log_path)?;
                sync_audit_directory(parent)?;
                let fresh = AuditLogger::new_in_with_limits_unlocked(
                    log_path,
                    DEFAULT_MAX_AUDIT_BYTES,
                    DEFAULT_AUDIT_ARCHIVES,
                );
                let logger = fresh?;
                let path = tracing_safe_audit_text(&quarantined.display().to_string());
                tracing::warn!(
                    "Audit log was corrupt; quarantined to {path} and started fresh log"
                );
                Ok(logger)
            }
            Err(error) => Err(error),
        }
    })();
    let unlock = lock
        .unlock()
        .map_err(|source| unlock_err(&lock_path, source));
    finish_locked_operation(result, unlock, "recovery")
}

/// Open the global audit logger before accepting daemon requests.
///
/// Quarantines corrupt audit logs rather than permanently wedging daemon startup.
pub fn init_audit_logger() -> Result<(), AuditError> {
    init_audit_logger_in(paths::data_dir().join("audit/audit.jsonl"))
}

/// Initialize the global audit logger at a daemon state's explicit location.
/// Isolated daemon state must not recover an ambient process data directory.
pub(crate) fn init_audit_logger_in(log_path: impl AsRef<Path>) -> Result<(), AuditError> {
    let logger = recover_audit_logger(log_path.as_ref())?;
    let mut guard = AUDIT_LOGGER
        .lock()
        .map_err(|_| AuditError::LoggerPoisoned)?;
    remember_audit_marker(&logger);
    *guard = Some(logger);
    Ok(())
}

/// Persist one event through the global audit logger.
///
/// The global is lazily created on first use: daemon code paths call this
/// without a prior `init_audit_logger`, and security events must reach the
/// tamper-evident log rather than silently degrade to `tracing` output.
pub(super) fn record_global(
    event: AuditEventType,
    severity: AuditSeverity,
    resource: &str,
    description: &str,
) {
    record_into_global(
        &AUDIT_LOGGER,
        event,
        severity,
        resource,
        description,
        mark_audit_incomplete,
    );
}

fn record_into_global(
    mutex: &std::sync::Mutex<Option<AuditLogger>>,
    event: AuditEventType,
    severity: AuditSeverity,
    resource: &str,
    description: &str,
    on_poison: fn(),
) {
    let safe_resource = tracing_safe_audit_text(&bounded_audit_field(resource));
    let Ok(mut guard) = mutex.lock() else {
        on_poison();
        tracing::error!(
            "Audit logger state is poisoned; dropping event {event} for {safe_resource}"
        );
        return;
    };
    let logger = if let Some(logger) = guard.as_mut() {
        logger
    } else {
        let log_path = paths::data_dir().join("audit/audit.jsonl");
        match recover_audit_logger(&log_path) {
            Ok(logger) => {
                remember_audit_marker(&logger);
                guard.insert(logger)
            }
            Err(error) => {
                mark_audit_incomplete_at_or_log(&log_path.with_file_name("incomplete"));
                let error = tracing_safe_audit_text(&error.to_string());
                tracing::warn!(
                    "Audit logger unavailable, dropping event {event} for {safe_resource}: {error}"
                );
                return;
            }
        }
    };
    if let Err(error) = logger.log(event, severity, resource, description) {
        mark_audit_incomplete_at_or_log(&logger.log_path.with_file_name("incomplete"));
        let error = tracing_safe_audit_text(&error.to_string());
        tracing::warn!("Failed to persist audit event {event} for {safe_resource}: {error}");
    }
}

/// Queue an audit event. Only a dropped event can require marker I/O here.
///
/// The bounded queue deliberately drops events after emitting a tracing error
/// when saturated: untrusted daemon clients cannot create unbounded memory or
/// blocked-task growth by flooding the audit path.
pub fn audit_log_nonblocking(
    event: AuditEventType,
    severity: AuditSeverity,
    resource: &str,
    description: &str,
) {
    enqueue_audit_event(audit_queue(), event, severity, resource, description);
}

pub(super) fn enqueue_audit_event(
    sender: &std::sync::mpsc::SyncSender<AuditQueueMessage>,
    event: AuditEventType,
    severity: AuditSeverity,
    resource: &str,
    description: &str,
) {
    let bounded_resource = bounded_audit_field(resource);
    let safe_resource = tracing_safe_audit_text(&bounded_resource);
    let message = QueuedAuditEvent {
        event,
        severity,
        resource: bounded_resource,
        description: bounded_audit_field(description),
    };
    match sender.try_send(AuditQueueMessage::Event(message)) {
        Ok(()) => {}
        Err(std::sync::mpsc::TrySendError::Full(_)) => {
            mark_audit_incomplete_nonblocking();
            tracing::error!("Audit queue is full; dropping event {event} for {safe_resource}");
        }
        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
            mark_audit_incomplete_nonblocking();
            tracing::error!(
                "Audit writer is unavailable; dropping event {event} for {safe_resource}"
            );
        }
    }
}

fn finish_audit_drain_join(
    joined: Result<anyhow::Result<()>, tokio::task::JoinError>,
    on_join_error: impl FnOnce(),
) -> anyhow::Result<()> {
    match joined {
        Ok(inner) => inner,
        Err(error) => {
            on_join_error();
            Err(error.into())
        }
    }
}

/// Wait until all events submitted before this barrier have been written or
/// marked incomplete. A stopped daemon must not leave its audit writer using
/// a collection after the daemon's state has been torn down.
pub(crate) async fn drain_audit_queue() -> anyhow::Result<()> {
    if AUDIT_QUEUE.get().is_none() {
        return Ok(());
    }
    finish_audit_drain_join(
        tokio::task::spawn_blocking(flush_pending_audit_events).await,
        mark_audit_incomplete,
    )
}

/// Flush accepted audit events before a synchronous process or collection exits.
///
/// An unused queue remains uninitialized. Callers must stop submitting events
/// before flushing; the barrier covers events accepted before this call.
///
/// # Errors
/// Returns an error and marks the collection incomplete if the writer is
/// unavailable or fails to acknowledge the barrier within ten seconds.
pub fn flush_pending_audit_events() -> anyhow::Result<()> {
    let Some(sender) = AUDIT_QUEUE.get() else {
        return Ok(());
    };
    let result = wait_for_audit_drain(sender, std::time::Duration::from_secs(10));
    if result.is_err() {
        mark_audit_incomplete();
    }
    result
}

pub(super) fn wait_for_audit_drain(
    sender: &std::sync::mpsc::SyncSender<AuditQueueMessage>,
    timeout: std::time::Duration,
) -> anyhow::Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    let (done, received) = std::sync::mpsc::sync_channel(0);
    let mut message = AuditQueueMessage::Drain(done);
    loop {
        match sender.try_send(message) {
            Ok(()) => break,
            Err(std::sync::mpsc::TrySendError::Full(pending)) => {
                message = pending;
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                anyhow::ensure!(
                    !remaining.is_zero(),
                    "audit queue drain timed out before enqueue"
                );
                std::thread::sleep(remaining.min(std::time::Duration::from_millis(10)));
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                anyhow::bail!("audit writer is unavailable");
            }
        }
    }
    received
        .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
        .map_err(|error| anyhow::anyhow!("audit writer did not drain: {error}"))
}

pub fn ensure_complete_collection(marker: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(marker) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
        Ok(_) => anyhow::bail!(
            "Audit collection is incomplete: events were lost; chain consistency cannot establish completeness"
        ),
    }
}

fn marker_retry_backed_off(now: std::time::Instant) -> bool {
    AUDIT_INCOMPLETE_RETRY_AFTER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_some_and(|retry_after| now < retry_after)
}

fn record_marker_retry_backoff(duration: std::time::Duration) {
    *AUDIT_INCOMPLETE_RETRY_AFTER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some(std::time::Instant::now() + duration);
}

fn clear_marker_retry_backoff() {
    *AUDIT_INCOMPLETE_RETRY_AFTER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

/// Persist the incompleteness marker without running blocking fsync I/O on a
/// Tokio worker thread or repeating fsync storms when marker writes fail.
fn mark_audit_incomplete_nonblocking() {
    if marker_retry_backed_off(std::time::Instant::now())
        || AUDIT_INCOMPLETE_RECORDED.swap(true, std::sync::atomic::Ordering::AcqRel)
    {
        return;
    }
    let marker = AUDIT_INCOMPLETE_MARKER
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .unwrap_or_else(|| paths::data_dir().join("audit/incomplete"));
    let persist = move || {
        if !mark_audit_incomplete_at_or_log(&marker) {
            record_marker_retry_backoff(MARKER_RETRY_BACKOFF);
            AUDIT_INCOMPLETE_RECORDED.store(false, std::sync::atomic::Ordering::Release);
        }
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        drop(handle.spawn_blocking(persist));
    } else {
        persist();
    }
}

pub(super) fn mark_audit_incomplete() {
    let guard = AUDIT_INCOMPLETE_MARKER
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if AUDIT_INCOMPLETE_RECORDED.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return;
    }
    let marker = guard
        .clone()
        .unwrap_or_else(|| paths::data_dir().join("audit/incomplete"));
    drop(guard);
    if !mark_audit_incomplete_at_or_log(&marker) {
        AUDIT_INCOMPLETE_RECORDED.store(false, std::sync::atomic::Ordering::Release);
    }
}

fn remember_audit_marker(logger: &AuditLogger) {
    let mut marker = AUDIT_INCOMPLETE_MARKER
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *marker = Some(logger.log_path.with_file_name("incomplete"));
    AUDIT_INCOMPLETE_RECORDED.store(false, std::sync::atomic::Ordering::Release);
    clear_marker_retry_backoff();
}

fn mark_audit_incomplete_at_or_log(path: &Path) -> bool {
    if let Err(error) = mark_audit_incomplete_at(path) {
        let error = tracing_safe_audit_text(&error.to_string());
        tracing::error!("Cannot persist audit incompleteness marker: {error}");
        return false;
    }
    true
}

pub(super) fn mark_audit_incomplete_at(path: &Path) -> Result<(), AuditError> {
    let parent = path.parent().ok_or_else(|| AuditError::CreateDir {
        path: path.display().to_string(),
        source: io::Error::new(io::ErrorKind::InvalidInput, "marker has no parent"),
    })?;
    paths::create_private_data_directory(parent).map_err(|source| AuditError::CreateDir {
        path: parent.display().to_string(),
        source,
    })?;
    write_audit_marker(path).map_err(|source| AuditError::Write {
        path: path.display().to_string(),
        source,
    })?;
    // A previous attempt may have created the file but failed to sync its name.
    sync_audit_directory(parent)
}

fn write_audit_marker(path: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    match options.open(path) {
        Ok(mut file) => {
            file.write_all(b"Audit events were lost; this collection is incomplete.\n")?;
            file.sync_all()
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod queue_coverage_tests {
    use super::*;

    #[test]
    fn queue_edge_cases_cover_parentless_paths_symlinks_and_marker_errors() {
        assert!(recover_audit_logger(Path::new("")).is_err());
        assert!(mark_audit_incomplete_at(Path::new("")).is_err());

        let dir = tempfile::tempdir().expect("tempdir");
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("write blocker");
        assert!(ensure_complete_collection(&blocker.join("incomplete")).is_err());

        #[cfg(unix)]
        {
            let target = dir.path().join("real.jsonl");
            let link = dir.path().join("link.jsonl");
            std::fs::write(&target, b"").expect("write target");
            std::os::unix::fs::symlink(&target, &link).expect("symlink");
            assert!(recover_audit_logger(&link).is_err());
        }

        let poisoned = std::sync::Mutex::new(None);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = poisoned.lock().expect("lock");
            panic!("poison local mutex");
        }));
        static POISON_MARKED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        POISON_MARKED.store(false, std::sync::atomic::Ordering::SeqCst);
        record_into_global(
            &poisoned,
            AuditEventType::SecurityAudit,
            AuditSeverity::Warning,
            "res",
            "poisoned logger drop",
            || POISON_MARKED.store(true, std::sync::atomic::Ordering::SeqCst),
        );
        assert!(POISON_MARKED.load(std::sync::atomic::Ordering::SeqCst));

        // Verify nonblocking marker retry backoff suppresses immediate repeated writes.
        clear_marker_retry_backoff();
        assert!(!marker_retry_backed_off(std::time::Instant::now()));
        record_marker_retry_backoff(std::time::Duration::from_mins(1));
        assert!(marker_retry_backed_off(std::time::Instant::now()));
        clear_marker_retry_backoff();
        assert!(!marker_retry_backed_off(std::time::Instant::now()));

        // Cover writer thread spawn failure logging.
        let _sender = init_audit_queue_with(|_| Err(io::Error::other("spawn failed")));
    }

    #[test]
    #[serial_test::serial]
    fn nonblocking_marker_records_backoff_when_write_fails_outside_tokio() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("write blocker");

        let previous_marker = AUDIT_INCOMPLETE_MARKER
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(blocker.join("incomplete"));
        let previous_recorded =
            AUDIT_INCOMPLETE_RECORDED.swap(false, std::sync::atomic::Ordering::AcqRel);
        clear_marker_retry_backoff();

        mark_audit_incomplete_nonblocking();
        assert!(marker_retry_backed_off(std::time::Instant::now()));
        assert!(!AUDIT_INCOMPLETE_RECORDED.load(std::sync::atomic::Ordering::Acquire));

        // Second call while backed off returns immediately without retrying.
        mark_audit_incomplete_nonblocking();

        *AUDIT_INCOMPLETE_MARKER
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = previous_marker;
        AUDIT_INCOMPLETE_RECORDED.store(previous_recorded, std::sync::atomic::Ordering::Release);
        clear_marker_retry_backoff();
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn drain_join_error_and_tokio_nonblocking_marker_paths() {
        assert!(finish_audit_drain_join(Ok(Ok(())), || {}).is_ok());

        let joined = tokio::task::spawn_blocking(|| -> anyhow::Result<()> {
            panic!("simulated drain worker panic");
        })
        .await;
        let mut marked = false;
        assert!(finish_audit_drain_join(joined, || marked = true).is_err());
        assert!(marked);

        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("incomplete");
        let previous_marker = AUDIT_INCOMPLETE_MARKER
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(marker.clone());
        let previous_recorded =
            AUDIT_INCOMPLETE_RECORDED.swap(false, std::sync::atomic::Ordering::AcqRel);
        clear_marker_retry_backoff();

        mark_audit_incomplete_nonblocking();
        for _ in 0..50 {
            if marker.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(marker.exists());

        *AUDIT_INCOMPLETE_MARKER
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = previous_marker;
        AUDIT_INCOMPLETE_RECORDED.store(previous_recorded, std::sync::atomic::Ordering::Release);
        clear_marker_retry_backoff();
    }
}
