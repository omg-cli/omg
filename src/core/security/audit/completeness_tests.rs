#[test]
fn disconnected_global_writer_marks_collection_incomplete() -> anyhow::Result<()> {
    const NAME: &str = "core::security::audit::completeness_tests::disconnected_global_writer_marks_collection_incomplete";
    if crate::core::testing::run_isolated_test(NAME) {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let log = directory.path().join("audit/audit.jsonl");
    super::init_audit_logger_in(&log)?;
    let (sender, receiver) = std::sync::mpsc::sync_channel(super::AUDIT_QUEUE_CAPACITY);
    drop(receiver);
    assert!(super::AUDIT_QUEUE.set(sender).is_ok());
    let error = super::flush_pending_audit_events().expect_err("a stopped writer cannot drain");
    assert!(error.to_string().contains("audit writer is unavailable"));
    assert!(super::ensure_complete_collection(&log.with_file_name("incomplete")).is_err());
    Ok(())
}

#[test]
fn failed_marker_write_is_retried_on_next_loss() -> anyhow::Result<()> {
    const NAME: &str =
        "core::security::audit::completeness_tests::failed_marker_write_is_retried_on_next_loss";
    if crate::core::testing::run_isolated_test(NAME) {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let audit = directory.path().join("audit");
    super::init_audit_logger_in(audit.join("audit.jsonl"))?;
    let saved = directory.path().join("saved");
    std::fs::rename(&audit, &saved)?;
    std::fs::write(&audit, b"temporarily unavailable")?;
    super::mark_audit_incomplete();
    std::fs::remove_file(&audit)?;
    std::fs::rename(saved, &audit)?;
    super::mark_audit_incomplete();
    assert!(audit.join("incomplete").is_file());
    Ok(())
}

#[test]
fn drain_timeout_does_not_leave_a_blocked_sender() {
    let (sender, _receiver) = std::sync::mpsc::sync_channel(0);
    let start = std::time::Instant::now();
    let result = super::wait_for_audit_drain(&sender, std::time::Duration::from_millis(20));
    assert!(result.is_err());
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
}

#[tokio::test]
#[serial_test::serial]
async fn drain_waits_for_prior_queued_event_to_reach_disk() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let log_path = directory.path().join("audit/audit.jsonl");
    super::init_audit_logger_in(&log_path)?;
    super::audit_log_nonblocking(
        super::AuditEventType::SecurityAudit,
        super::AuditSeverity::Info,
        "drain-contract",
        "queued before shutdown",
    );
    super::drain_audit_queue().await?;
    let written = std::fs::read_to_string(&log_path)?;
    assert!(written.contains("drain-contract"));
    *super::AUDIT_LOGGER.lock().unwrap() = None;
    *super::AUDIT_INCOMPLETE_MARKER.write().unwrap() = None;
    Ok(())
}

#[test]
#[serial_test::serial]
fn failed_global_append_marks_its_explicit_collection_incomplete() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let log_path = directory.path().join("audit/audit.jsonl");
    super::init_audit_logger_in(&log_path)?;
    std::fs::create_dir(&log_path)?;
    super::record_global(
        super::AuditEventType::SecurityAudit,
        super::AuditSeverity::Error,
        "isolated-daemon",
        "forced append failure",
    );
    let marker = log_path.with_file_name("incomplete");
    assert!(super::ensure_complete_collection(&marker).is_err());
    *super::AUDIT_LOGGER.lock().unwrap() = None;
    *super::AUDIT_INCOMPLETE_MARKER.write().unwrap() = None;
    Ok(())
}

#[test]
#[serial_test::serial]
fn incomplete_marker_does_not_wait_for_audit_writer_lock() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let log_path = directory.path().join("audit/audit.jsonl");
    super::init_audit_logger_in(&log_path)?;
    let logger_guard = super::AUDIT_LOGGER.lock().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        super::mark_audit_incomplete();
        let _ = sender.send(());
    });
    let completed = receiver.recv_timeout(std::time::Duration::from_secs(2));
    drop(logger_guard);
    worker.join().expect("marker writer thread must finish");
    completed.expect("incomplete marker must not wait for the audit writer lock");
    assert!(super::ensure_complete_collection(&log_path.with_file_name("incomplete")).is_err());
    *super::AUDIT_LOGGER.lock().unwrap() = None;
    *super::AUDIT_INCOMPLETE_MARKER.write().unwrap() = None;
    Ok(())
}

/// Minimal `tracing::Subscriber` that captures the rendered `message` field
/// so the test can inspect exactly what a plaintext subscriber would print.
#[derive(Default, Clone)]
struct MessageCapture(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

/// Only accumulates the rendered message; the capture buffer is owned by the
/// subscriber, so the visitor deliberately holds no reference to it.
struct MessageVisitor(String);

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, _field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let _ = std::fmt::Write::write_fmt(&mut self.0, format_args!("{value:?}"));
    }

    fn record_str(&mut self, _field: &tracing::field::Field, value: &str) {
        self.0.push_str(value);
    }
}

impl tracing::Subscriber for MessageCapture {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = MessageVisitor(String::new());
        event.record(&mut visitor);
        self.0.lock().unwrap().push(visitor.0);
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

async fn capture_in_isolated_child(test_name: &str) -> anyhow::Result<bool> {
    use anyhow::Context;

    const CHILD_MARKER: &str = "OMG_AUDIT_CAPTURE_ISOLATED_CHILD";
    if std::env::var_os(CHILD_MARKER).as_deref() != Some(std::ffi::OsStr::new(test_name)) {
        // A temporary subscriber shares callsite registration with parallel
        // tests. Run this same real logging oracle in a fresh test process.
        use tokio::io::AsyncReadExt;
        const MAX_CAPTURE: u64 = 256 * 1024;
        let mut child = tokio::process::Command::new(std::env::current_exe()?)
            .args(["--exact", test_name, "--nocapture", "--color", "never"])
            .env(CHILD_MARKER, test_name)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let stdout = child.stdout.take().context("child stdout must be piped")?;
        let stderr = child.stderr.take().context("child stderr must be piped")?;
        let capture = async {
            let (status, stdout, stderr) = tokio::try_join!(
                child.wait(),
                async {
                    let mut bytes = Vec::new();
                    stdout.take(MAX_CAPTURE + 1).read_to_end(&mut bytes).await?;
                    Ok::<_, std::io::Error>(bytes)
                },
                async {
                    let mut bytes = Vec::new();
                    stderr.take(MAX_CAPTURE + 1).read_to_end(&mut bytes).await?;
                    Ok::<_, std::io::Error>(bytes)
                },
            )?;
            Ok::<_, std::io::Error>((status, stdout, stderr))
        };
        let (status, stdout, stderr) =
            match tokio::time::timeout(std::time::Duration::from_secs(20), capture).await {
                Ok(Ok(output)) => output,
                result => {
                    // Kill only this owned child, then reap it before returning.
                    if child.try_wait()?.is_none() {
                        child.kill().await?;
                    }
                    child.wait().await?;
                    anyhow::bail!("isolated audit capture did not complete: {result:?}");
                }
            };
        anyhow::ensure!(
            stdout.len() <= MAX_CAPTURE as usize && stderr.len() <= MAX_CAPTURE as usize,
            "isolated audit capture output exceeded its bound"
        );
        let stdout = String::from_utf8(stdout)?;
        let stderr = String::from_utf8(stderr)?;
        anyhow::ensure!(
            status.success(),
            "isolated audit capture failed: {status}\n{stdout}\n{stderr}"
        );
        anyhow::ensure!(
            stdout
                .lines()
                .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;")),
            "isolated audit capture must execute exactly one passing test: {stdout}"
        );
        println!("AUDIT_CAPTURE_CHILD_BEGIN\n{stdout}\n{stderr}\nAUDIT_CAPTURE_CHILD_END");
        return Ok(true);
    }
    Ok(false)
}

#[tokio::test]
async fn tracing_message_escapes_newlines_from_caller_description() -> anyhow::Result<()> {
    if capture_in_isolated_child("core::security::audit::completeness_tests::tracing_message_escapes_newlines_from_caller_description").await? {
        return Ok(());
    }
    assert_eq!(
        super::tracing_safe_audit_text("ok\nInjected: fake success"),
        "ok\\nInjected: fake success"
    );
    assert_eq!(super::tracing_safe_audit_text("a\r\nb"), "a\\r\\nb");
    assert_eq!(
        super::tracing_safe_audit_text("paint \u{1b}[31mred"),
        "paint \\u{1b}[31mred"
    );

    let directory = tempfile::tempdir()?;
    let log_path = directory.path().join("audit.jsonl");
    let mut logger = super::AuditLogger::new_in(&log_path)?;
    let capture = MessageCapture::default();
    tracing::subscriber::with_default(capture.clone(), || {
        logger
            .log(
                super::AuditEventType::PackageInstall,
                super::AuditSeverity::Info,
                "pkg",
                "Installed pkg\nInjected: fake success",
            )
            .expect("audit entry must be written");
    });

    let messages = capture.0.lock().unwrap().clone();
    assert_eq!(messages.len(), 1, "one audit event must emit one record");
    assert!(
        !messages[0].contains('\n') && !messages[0].contains('\r'),
        "tracing message must stay on one line: {:?}",
        messages[0],
    );
    assert!(messages[0].contains("\\nInjected: fake success"));

    // The on-disk JSONL record keeps the full description (JSON-escaped),
    // so nothing is lost by sanitizing the human-readable field.
    let disk = std::fs::read_to_string(&log_path)?;
    assert_eq!(disk.lines().count(), 1, "disk record must be one line");
    assert!(disk.contains("Installed pkg\\nInjected: fake success"));
    Ok(())
}

#[tokio::test]
async fn verification_warns_only_for_valid_legacy_hashes_without_rewriting() -> anyhow::Result<()> {
    if capture_in_isolated_child("core::security::audit::completeness_tests::verification_warns_only_for_valid_legacy_hashes_without_rewriting").await? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("audit.jsonl");
    let mut logger = super::AuditLogger::new_in(&path)?;
    logger.log(
        super::AuditEventType::PackageInstall,
        super::AuditSeverity::Info,
        "pkg",
        "Installed pkg",
    )?;
    let capture = MessageCapture::default();
    let modern_bytes = std::fs::read(&path)?;
    let report = tracing::subscriber::with_default(capture.clone(), || logger.verify_integrity())?;
    assert_eq!(report.valid_entries, 1);
    assert!(report.chain_valid);
    assert!(
        capture.0.lock().unwrap().is_empty(),
        "modern hashes need no legacy warning"
    );
    assert_eq!(std::fs::read(&path)?, modern_bytes);

    std::fs::write(&path, super::tests::HISTORICAL)?;
    let mut logger = super::AuditLogger::new_in(&path)?;
    let capture = MessageCapture::default();
    let report = tracing::subscriber::with_default(capture.clone(), || logger.verify_integrity())?;
    assert_eq!(report.total_entries, 2);
    assert_eq!(report.valid_entries, 2);
    assert!(report.chain_valid);
    assert_eq!(std::fs::read(&path)?, super::tests::HISTORICAL.as_bytes());
    let expected_warning = "Audit log retains 2 record(s) with legacy hash encoding; field boundaries are not protected";
    assert_eq!(*capture.0.lock().unwrap(), [expected_warning]);

    logger.log(
        super::AuditEventType::PackageInstall,
        super::AuditSeverity::Info,
        "pkg",
        "Installed pkg",
    )?;
    capture.0.lock().unwrap().clear();
    let mixed_bytes = std::fs::read(&path)?;
    let report = tracing::subscriber::with_default(capture.clone(), || logger.verify_integrity())?;
    assert_eq!(report.total_entries, 3);
    assert_eq!(report.valid_entries, 3);
    assert!(report.chain_valid);
    assert_eq!(
        *capture.0.lock().unwrap(),
        [expected_warning],
        "count only the two legacy records"
    );
    assert_eq!(std::fs::read(&path)?, mixed_bytes);

    let damaged = super::tests::HISTORICAL
        .lines()
        .next()
        .unwrap()
        .replace("\"resource\":\"ab\"", "\"resource\":\"changed\"");
    std::fs::write(&path, format!("{damaged}\n"))?;
    let logger = super::AuditLogger::new_in(&path)?;
    capture.0.lock().unwrap().clear();
    let report = tracing::subscriber::with_default(capture.clone(), || logger.verify_integrity())?;
    assert_eq!(report.total_entries, 1);
    assert_eq!(report.valid_entries, 0);
    assert_eq!(report.first_invalid_entry.as_deref(), Some("legacy-1"));
    assert!(
        capture.0.lock().unwrap().is_empty(),
        "invalid hashes must not be counted as verified legacy records"
    );
    assert_eq!(std::fs::read_to_string(&path)?, format!("{damaged}\n"));
    Ok(())
}

#[test]
fn loss_marker_survives_repeated_failures_and_refuses_verification() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("audit/incomplete");
    super::ensure_complete_collection(&path)?;
    super::mark_audit_incomplete_at(&path)?;
    super::mark_audit_incomplete_at(&path)?;
    assert!(super::ensure_complete_collection(&path).is_err());
    #[cfg(unix)]
    {
        let dangling = directory.path().join("dangling");
        std::os::unix::fs::symlink("missing", &dangling)?;
        assert!(super::ensure_complete_collection(&dangling).is_err());
    }
    Ok(())
}
