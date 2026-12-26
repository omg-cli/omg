use super::*;
use anyhow::Context;
use std::fs::File;

#[cfg(unix)]
async fn special_file_contract(name: &str, mode: &str) -> anyhow::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    const MARKER: &str = "OMG_AUDIT_SPECIAL_FILE_CHILD";
    if let Some(path) = std::env::var_os(MARKER) {
        let path = PathBuf::from(path);
        let mut logger = AuditLogger::new_in(&path)?;
        logger.log(
            AuditEventType::SecurityAudit,
            AuditSeverity::Info,
            "pkg",
            "retained",
        )?;
        let original = std::fs::read(&path)?;
        let target = if mode == "lock" {
            path.with_extension("lock")
        } else {
            path.clone()
        };
        let retained = target.with_extension("retained");
        std::fs::rename(&target, &retained)?;
        nix::unistd::mkfifo(
            &target,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )?;
        let error = match mode {
            "constructor" | "lock" => AuditLogger::new_in(&path).err(),
            "recent" => logger.get_recent(10).err(),
            "verify" => logger.verify_integrity().err(),
            _ => anyhow::bail!("unknown special-file fixture"),
        }
        .context("audit storage must refuse a special file")?;
        anyhow::ensure!(
            matches!(error, AuditError::Open { ref source, .. }
            if source.kind() == io::ErrorKind::InvalidInput),
            "{error:?}"
        );
        if mode == "lock" {
            assert_eq!(std::fs::read(&path)?, original);
        } else {
            assert_eq!(std::fs::read(&retained)?, original);
        }
        assert!(std::fs::symlink_metadata(&target)?.file_type().is_fifo());
        println!("AUDIT_SPECIAL_FILE_COMPLETED {mode}");
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("audit.jsonl");
    isolated_child(name, MARKER, path.as_os_str()).await?;
    let retained = if mode == "lock" {
        path.with_extension("lock").with_extension("retained")
    } else {
        path.with_extension("retained")
    };
    anyhow::ensure!(
        retained.is_file(),
        "owned child must execute the storage fixture"
    );
    directory.close()?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn audit_constructor_refuses_fifo_without_waiting() -> anyhow::Result<()> {
    special_file_contract("core::security::audit::recovery_diagnostic_tests::audit_constructor_refuses_fifo_without_waiting", "constructor").await
}

#[cfg(unix)]
#[tokio::test]
async fn audit_recent_refuses_fifo_without_waiting() -> anyhow::Result<()> {
    special_file_contract("core::security::audit::recovery_diagnostic_tests::audit_recent_refuses_fifo_without_waiting", "recent").await
}

#[cfg(unix)]
#[tokio::test]
async fn audit_verify_refuses_fifo_without_waiting() -> anyhow::Result<()> {
    special_file_contract("core::security::audit::recovery_diagnostic_tests::audit_verify_refuses_fifo_without_waiting", "verify").await
}

#[cfg(unix)]
#[tokio::test]
async fn audit_lock_refuses_fifo_without_waiting() -> anyhow::Result<()> {
    special_file_contract(
        "core::security::audit::recovery_diagnostic_tests::audit_lock_refuses_fifo_without_waiting",
        "lock",
    )
    .await
}

fn quarantines(parent: &Path) -> anyhow::Result<Vec<PathBuf>> {
    Ok(std::fs::read_dir(parent)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?
        .into_iter()
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .contains(".corrupt-")
        })
        .collect())
}

fn clear_global() {
    *AUDIT_LOGGER.lock().unwrap() = None;
    *AUDIT_INCOMPLETE_MARKER.write().unwrap() = None;
}

#[test]
#[serial_test::serial]
fn explicit_recovery_preserves_quarantine_and_persistent_gap() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("audit/audit.jsonl");
    paths::create_private_data_directory(path.parent().unwrap())?;
    let corrupt = b"{\"id\":\"interrupted";
    std::fs::write(&path, corrupt)?;
    init_audit_logger_in(&path)?;
    record_global(
        AuditEventType::SecurityAudit,
        AuditSeverity::Info,
        "after-gap",
        "persisted",
    );
    clear_global();
    let files = quarantines(path.parent().unwrap())?;
    assert_eq!(files.len(), 1);
    assert_eq!(std::fs::read(&files[0])?, corrupt);
    let report = AuditLogger::new_in(&path)?.verify_integrity()?;
    assert!(report.is_valid());
    assert_eq!(report.total_entries, 1);
    let marker = path.with_file_name("incomplete");
    assert!(ensure_complete_collection(&marker).is_err());
    init_audit_logger_in(&path)?;
    clear_global();
    assert!(ensure_complete_collection(&marker).is_err());
    assert_eq!(quarantines(path.parent().unwrap())?, files);
    Ok(())
}

#[test]
#[serial_test::serial]
fn lazy_recovery_preserves_quarantine_and_persistent_gap() -> anyhow::Result<()> {
    if crate::config::Settings::rerun_test_unprivileged(
        "core::security::audit::recovery_diagnostic_tests::lazy_recovery_preserves_quarantine_and_persistent_gap",
    ) {
        return Ok(());
    }
    assert!(
        !crate::core::is_root(),
        "this fixture requires an unprivileged process"
    );
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("audit/audit.jsonl");
    paths::create_private_data_directory(path.parent().unwrap())?;
    std::fs::write(&path, b"not-json\n")?;
    clear_global();
    temp_env::with_var("OMG_DATA_DIR", Some(directory.path()), || {
        record_global(
            AuditEventType::SecurityAudit,
            AuditSeverity::Info,
            "lazy-after-gap",
            "persisted",
        );
    });
    clear_global();
    let files = quarantines(path.parent().unwrap())?;
    assert_eq!(files.len(), 1);
    assert_eq!(std::fs::read(&files[0])?, b"not-json\n");
    assert!(AuditLogger::new_in(&path)?.verify_integrity()?.is_valid());
    assert!(ensure_complete_collection(&path.with_file_name("incomplete")).is_err());
    init_audit_logger_in(&path)?;
    clear_global();
    assert!(ensure_complete_collection(&path.with_file_name("incomplete")).is_err());
    Ok(())
}

#[test]
#[cfg(unix)]
fn recovery_marker_failure_keeps_original_history() -> anyhow::Result<()> {
    if crate::config::Settings::rerun_test_unprivileged(
        "core::security::audit::recovery_diagnostic_tests::recovery_marker_failure_keeps_original_history",
    ) {
        return Ok(());
    }
    use std::os::unix::fs::PermissionsExt;
    assert!(
        !crate::core::is_root(),
        "permission fixture requires unprivileged process"
    );
    let directory = tempfile::tempdir()?;
    let parent = directory.path().join("audit");
    paths::create_private_data_directory(&parent)?;
    let path = parent.join("audit.jsonl");
    std::fs::write(&path, b"not-json\n")?;
    drop(open_lock_file(&path.with_extension("lock"))?);
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o500))?;
    let result = recover_audit_logger(&path);
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))?;
    let error = result
        .err()
        .context("recovery must refuse an unpersisted marker")?;
    assert!(
        matches!(error, AuditError::Write { source, .. } if source.kind() == io::ErrorKind::PermissionDenied)
    );
    assert_eq!(std::fs::read(&path)?, b"not-json\n");
    assert!(quarantines(&parent)?.is_empty());
    assert!(!path.with_file_name("incomplete").exists());
    let logger = recover_audit_logger(&path)?;
    assert!(ensure_complete_collection(&path.with_file_name("incomplete")).is_err());
    assert_eq!(logger.last_hash, "genesis");
    assert_eq!(quarantines(&parent)?.len(), 1);
    Ok(())
}

pub(super) async fn isolated_child(
    name: &str,
    marker: &str,
    value: &std::ffi::OsStr,
) -> anyhow::Result<()> {
    isolated_child_with_environment(name, marker, value, &[]).await
}

async fn isolated_child_with_environment(
    name: &str,
    marker: &str,
    value: &std::ffi::OsStr,
    environment: &[(&str, &std::ffi::OsStr)],
) -> anyhow::Result<()> {
    let mut command = tokio::process::Command::new(std::env::current_exe()?);
    command
        .args(["--exact", name, "--nocapture", "--color", "never"])
        .env(marker, value)
        .envs(environment.iter().copied());
    let (status, stdout, stderr) = capture_owned_command(command).await?;
    anyhow::ensure!(
        status.success(),
        "owned audit child failed: {status}\n{stdout}\n{stderr}"
    );
    anyhow::ensure!(
        stdout
            .lines()
            .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;")),
        "owned audit child must execute exactly one test: {stdout}"
    );
    println!("AUDIT_RECOVERY_CHILD_BEGIN\n{stdout}\n{stderr}\nAUDIT_RECOVERY_CHILD_END");
    Ok(())
}

async fn capture_owned_command(
    mut command: tokio::process::Command,
) -> anyhow::Result<(std::process::ExitStatus, String, String)> {
    use tokio::io::AsyncReadExt;
    const MAX_CAPTURE: u64 = 256 * 1024;
    let mut child = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child.stdout.take().context("piped child stdout")?;
    let stderr = child.stderr.take().context("piped child stderr")?;
    let capture = async {
        let (status, stdout, stderr) = tokio::try_join!(
            child.wait(),
            async {
                let mut bytes = Vec::new();
                stdout.take(MAX_CAPTURE + 1).read_to_end(&mut bytes).await?;
                Ok::<_, io::Error>(bytes)
            },
            async {
                let mut bytes = Vec::new();
                stderr.take(MAX_CAPTURE + 1).read_to_end(&mut bytes).await?;
                Ok::<_, io::Error>(bytes)
            },
        )?;
        Ok::<_, io::Error>((status, stdout, stderr))
    };
    let result = tokio::time::timeout(std::time::Duration::from_secs(20), capture).await;
    let (status, stdout, stderr) = match result {
        Ok(Ok(output)) => output,
        failure => {
            if child.try_wait()?.is_none() {
                child.kill().await?;
            }
            child.wait().await?;
            anyhow::bail!("owned audit child failed to finish: {failure:?}");
        }
    };
    anyhow::ensure!(
        stdout.len() <= MAX_CAPTURE as usize && stderr.len() <= MAX_CAPTURE as usize,
        "child output bound exceeded"
    );
    let stdout = String::from_utf8(stdout)?;
    let stderr = String::from_utf8(stderr)?;
    Ok((status, stdout, stderr))
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[tokio::test]
async fn native_unlock_failure_preserves_append_and_operation_error() -> anyhow::Result<()> {
    const NAME: &str = "core::security::audit::recovery_diagnostic_tests::native_unlock_failure_preserves_append_and_operation_error";
    const MARKER: &str = "OMG_AUDIT_NATIVE_UNLOCK_CHILD";
    if let Some(log_path) = std::env::var_os(MARKER) {
        let log_path = PathBuf::from(log_path);
        let marker =
            PathBuf::from(std::env::var_os("OMG_AUDIT_UNLOCK_MARKER").context("unlock marker")?);
        let mut logger = AuditLogger::new_in(&log_path)?;
        std::fs::write(&marker, b"")?;

        let unrelated = std::fs::File::create_new(log_path.with_file_name("unrelated.lock"))?;
        unrelated.lock()?;
        unrelated.unlock()?;
        assert!(
            std::fs::read(&marker)?.is_empty(),
            "unrelated unlock must pass through"
        );

        let error = logger
            .log(
                AuditEventType::PackageInstall,
                AuditSeverity::Info,
                "pkg",
                "durable append",
            )
            .expect_err("native unlock must fail");
        assert!(matches!(error, AuditError::Unlock { ref path, ref source }
            if path == &log_path.with_extension("lock").display().to_string() && source.raw_os_error() == Some(nix::libc::EIO)));
        assert_eq!(
            std::fs::read(&marker)?,
            b"1",
            "the real unlock fault must fire once"
        );
        std::fs::remove_file(&marker)?;
        let entry: AuditEntry = serde_json::from_str(&std::fs::read_to_string(&log_path)?)?;
        assert_eq!(entry.description, "durable append");
        assert!(entry.verify());
        let lock = std::fs::File::open(log_path.with_extension("lock"))?;
        lock.try_lock()?;
        lock.unlock()?;

        std::fs::remove_file(&log_path)?;
        std::fs::create_dir(&log_path)?;
        let original = logger
            .log(
                AuditEventType::PackageInstall,
                AuditSeverity::Info,
                "pkg",
                "refused",
            )
            .expect_err("directory must be refused");
        assert!(
            matches!(original, AuditError::Open { ref source, .. } if source.kind() == io::ErrorKind::InvalidInput)
        );
        std::fs::write(&marker, b"")?;
        let combined = logger
            .log(
                AuditEventType::PackageInstall,
                AuditSeverity::Info,
                "pkg",
                "refused",
            )
            .expect_err("operation and unlock both fail");
        assert!(matches!(combined, AuditError::Open { ref path, ref source }
            if path == &log_path.display().to_string() && source.kind() == io::ErrorKind::InvalidInput));
        assert_eq!(combined.to_string(), original.to_string());
        assert_eq!(
            std::fs::read(&marker)?,
            b"1",
            "operation error must not hide an inactive fixture"
        );
        std::fs::remove_file(&marker)?;
        return Ok(());
    }

    let directory = tempfile::tempdir()?;
    let source = directory.path().join("unlock.c");
    std::fs::write(
        &source,
        include_str!("../../../../tests/fixtures/audit_unlock_failure.c"),
    )?;
    let library = directory.path().join("unlock.so");
    let mut compiler = tokio::process::Command::new("cc");
    compiler
        .args(["-shared", "-fPIC", "-Wall", "-Wextra", "-Werror"])
        .arg(&source)
        .arg("-ldl")
        .arg("-o")
        .arg(&library);
    let (status, stdout, stderr) = capture_owned_command(compiler).await?;
    anyhow::ensure!(
        status.success(),
        "native fixture compilation failed: {status}\n{stdout}\n{stderr}"
    );
    let log_path = directory.path().join("audit.jsonl");
    let lock_path = log_path.with_extension("lock");
    let marker_path = directory.path().join("armed");
    isolated_child_with_environment(
        NAME,
        MARKER,
        log_path.as_os_str(),
        &[
            ("LD_PRELOAD", library.as_os_str()),
            ("OMG_AUDIT_UNLOCK_FILE", lock_path.as_os_str()),
            ("OMG_AUDIT_UNLOCK_MARKER", marker_path.as_os_str()),
        ],
    )
    .await
}

#[derive(Clone, Default)]
struct Plaintext(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl io::Write for Plaintext {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Plaintext {
    fn capture(&self, operation: impl FnOnce()) {
        let writer = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_target(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, operation);
    }
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

#[tokio::test]
async fn debug_event_emits_escaped_trace_and_valid_disk_record() -> anyhow::Result<()> {
    const NAME: &str = "core::security::audit::recovery_diagnostic_tests::debug_event_emits_escaped_trace_and_valid_disk_record";
    const MARKER: &str = "OMG_AUDIT_DEBUG_TRACE_CHILD";
    if std::env::var_os(MARKER).as_deref() != Some(std::ffi::OsStr::new("1")) {
        return isolated_child(NAME, MARKER, std::ffi::OsStr::new("1")).await;
    }
    let directory = tempfile::tempdir()?;
    let log_path = directory.path().join("audit.jsonl");
    let mut logger = AuditLogger::new_in(&log_path)?;
    let capture = Plaintext::default();
    let description = "debug diagnostic\nforged success\r\u{1b}[31m";
    capture.capture(|| {
        logger
            .log(
                AuditEventType::SecurityAudit,
                AuditSeverity::Debug,
                "pkg",
                description,
            )
            .expect("debug audit record must persist");
    });
    let text = capture.text();
    assert_eq!(text.lines().count(), 1);
    assert!(text.contains("DEBUG"));
    assert!(text.contains("debug diagnostic\\nforged success\\r\\u{1b}[31m"));
    assert!(!text.contains('\r') && !text.contains('\u{1b}'));
    let entry: AuditEntry = serde_json::from_str(&std::fs::read_to_string(&log_path)?)?;
    assert_eq!(entry.severity, AuditSeverity::Debug);
    assert_eq!(entry.description, description);
    assert_eq!(entry.prev_hash, "genesis");
    assert!(entry.verify());
    Ok(())
}

#[tokio::test]
async fn queue_loss_plaintext_escapes_resource_and_marks_gap() -> anyhow::Result<()> {
    const NAME: &str = "core::security::audit::recovery_diagnostic_tests::queue_loss_plaintext_escapes_resource_and_marks_gap";
    const MARKER: &str = "OMG_AUDIT_QUEUE_PLAINTEXT_CHILD";
    if std::env::var_os(MARKER).as_deref() != Some(std::ffi::OsStr::new("1")) {
        return isolated_child(NAME, MARKER, std::ffi::OsStr::new("1")).await;
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("audit/audit.jsonl");
    init_audit_logger_in(&path)?;
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let resource = "pkg\nFORGED\r\t\u{1b}[31m";
    enqueue_audit_event(
        &sender,
        AuditEventType::SecurityAudit,
        AuditSeverity::Info,
        "first",
        "kept",
    );
    let output = Plaintext::default();
    // Loss marking must also remain independent of the blocked global writer.
    let guard = AUDIT_LOGGER.lock().unwrap();
    output.capture(|| {
        enqueue_audit_event(
            &sender,
            AuditEventType::SecurityAudit,
            AuditSeverity::Info,
            resource,
            "lost-full",
        );
    });
    // Non-blocking queue overflow offloads marker persistence via spawn_blocking
    // inside a Tokio runtime; wait briefly for the offloaded marker to land.
    let marker_path = path.with_file_name("incomplete");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while ensure_complete_collection(&marker_path).is_ok() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(ensure_complete_collection(&marker_path).is_err());
    drop(receiver);
    output.capture(|| {
        enqueue_audit_event(
            &sender,
            AuditEventType::SecurityAudit,
            AuditSeverity::Info,
            resource,
            "lost-disconnected",
        );
    });
    drop(guard);
    let text = output.text();
    assert_eq!(text.lines().count(), 2, "{text:?}");
    assert!(text.contains("Audit queue is full"));
    assert!(text.contains("Audit writer is unavailable"));
    assert_eq!(text.matches("pkg\\nFORGED\\r\\t\\u{1b}[31m").count(), 2);
    assert!(!text.contains('\r') && !text.contains('\u{1b}'));
    clear_global();
    Ok(())
}

#[tokio::test]
async fn failure_plaintext_escapes_paths_resources_and_keeps_raw_disk() -> anyhow::Result<()> {
    if crate::config::Settings::rerun_test_unprivileged(
        "core::security::audit::recovery_diagnostic_tests::failure_plaintext_escapes_paths_resources_and_keeps_raw_disk",
    ) {
        return Ok(());
    }
    const NAME: &str = "core::security::audit::recovery_diagnostic_tests::failure_plaintext_escapes_paths_resources_and_keeps_raw_disk";
    const MARKER: &str = "OMG_AUDIT_FAILURE_PLAINTEXT_CHILD";
    if std::env::var_os(MARKER).as_deref() != Some(std::ffi::OsStr::new("1")) {
        return isolated_child(NAME, MARKER, std::ffi::OsStr::new("1")).await;
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("audit\nFORGED/audit.jsonl");
    paths::create_private_data_directory(path.parent().unwrap())?;
    std::fs::write(&path, b"not-json\n")?;
    let output = Plaintext::default();
    output.capture(|| {
        init_audit_logger_in(&path).unwrap();
    });
    let text = output.text();
    assert_eq!(text.lines().count(), 1, "{text:?}");
    assert!(text.contains("audit\\nFORGED"));
    assert_eq!(
        std::fs::read(&quarantines(path.parent().unwrap())?[0])?,
        b"not-json\n"
    );
    record_global(
        AuditEventType::SecurityAudit,
        AuditSeverity::Info,
        "pkg\nraw",
        "description\nraw",
    );
    let entry: AuditEntry = serde_json::from_slice(&std::fs::read(&path)?)?;
    assert_eq!(entry.resource, "pkg\nraw");
    assert_eq!(entry.description, "description\nraw");
    assert!(entry.verify());
    // A directory at the log path forces a genuine typed append/read error.
    std::fs::rename(&path, path.with_extension("kept"))?;
    std::fs::create_dir(&path)?;
    output.capture(|| {
        record_global(
            AuditEventType::SecurityAudit,
            AuditSeverity::Error,
            "pkg\nFORGED\r\u{1b}",
            "failed",
        );
    });
    let text = output.text();
    assert_eq!(text.lines().count(), 2, "{text:?}");
    assert!(text.contains("pkg\\nFORGED\\r\\u{1b}"));
    assert!(text.contains("Failed to persist audit event"));
    assert!(!text.contains('\r') && !text.contains('\u{1b}'));
    clear_global();
    assert!(!crate::core::is_root());
    let unavailable = directory.path().join("unavailable\nFORGED");
    paths::create_private_data_directory(&unavailable)?;
    std::fs::write(unavailable.join("audit"), b"not a directory")?;
    temp_env::with_var("OMG_DATA_DIR", Some(&unavailable), || {
        output.capture(|| {
            record_global(
                AuditEventType::SecurityAudit,
                AuditSeverity::Error,
                "pkg\nFORGED",
                "unavailable",
            );
        });
    });
    let text = output.text();
    assert!(text.contains("Audit logger unavailable"));
    assert!(text.contains("unavailable\\nFORGED"));
    assert_eq!(
        text.lines().count(),
        4,
        "marker error plus logger warning: {text:?}"
    );
    clear_global();
    Ok(())
}

#[tokio::test]
async fn constructor_waits_for_cross_process_partial_append() -> anyhow::Result<()> {
    const NAME: &str = "core::security::audit::recovery_diagnostic_tests::constructor_waits_for_cross_process_partial_append";
    const MARKER: &str = "OMG_AUDIT_CONSTRUCTOR_PARTIAL_APPEND_CHILD";
    if let Some(path) = std::env::var_os(MARKER) {
        let path = PathBuf::from(path);
        std::fs::write(path.with_extension("ready"), b"ready")?;
        let mut logger = AuditLogger::new_in(&path)?;
        logger.log(
            AuditEventType::SecurityAudit,
            AuditSeverity::Info,
            "second",
            "after constructor waited for writer",
        )?;
        let report = logger.verify_integrity()?;
        assert!(report.is_valid());
        assert_eq!(report.total_entries, 2);
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("audit.jsonl");
    let mut logger = AuditLogger::new_in(&path)?;
    logger.log(
        AuditEventType::SecurityAudit,
        AuditSeverity::Info,
        "first",
        "writer in progress",
    )?;
    let original = std::fs::read(&path)?;
    let lock = open_lock_file(&path.with_extension("lock"))?;
    lock.lock()?;
    std::fs::write(&path, &original[..original.len() / 2])?;
    let child = isolated_child(NAME, MARKER, path.as_os_str());
    tokio::pin!(child);
    let mut early_child = None;
    let observed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            tokio::select! {
                result = &mut child => {
                    early_child = Some(result);
                    anyhow::bail!("constructor completed while writer held a partial record");
                }
                () = tokio::time::sleep(std::time::Duration::from_millis(10)) => {
                    if path.with_extension("ready").exists() { break; }
                }
            }
        }
        tokio::select! {
            result = &mut child => {
                early_child = Some(result);
                anyhow::bail!("constructor failed to wait for writer lock");
            }
            () = tokio::time::sleep(std::time::Duration::from_millis(200)) => {}
        }
        Ok::<_, anyhow::Error>(())
    })
    .await;
    let restored = std::fs::write(&path, &original).and_then(|()| File::open(&path)?.sync_all());
    lock.unlock()?;
    let child_result = match early_child {
        Some(result) => result,
        None => child.await,
    };
    restored?;
    observed.context("constructor child readiness deadline")??;
    child_result?;
    assert!(std::fs::read(&path)?.starts_with(&original));
    let report = AuditLogger::new_in(&path)?.verify_integrity()?;
    assert!(report.is_valid());
    assert_eq!(report.total_entries, 2);
    assert!(quarantines(directory.path())?.is_empty());
    assert!(!path.with_file_name("incomplete").exists());
    Ok(())
}

#[tokio::test]
async fn startup_waits_for_cross_process_partial_append() -> anyhow::Result<()> {
    const NAME: &str = "core::security::audit::recovery_diagnostic_tests::startup_waits_for_cross_process_partial_append";
    const MARKER: &str = "OMG_AUDIT_PARTIAL_APPEND_CHILD";
    if let Some(path) = std::env::var_os(MARKER) {
        let path = PathBuf::from(path);
        std::fs::write(path.with_extension("ready"), b"ready")?;
        init_audit_logger_in(&path)?;
        record_global(
            AuditEventType::SecurityAudit,
            AuditSeverity::Info,
            "second",
            "after writer lock",
        );
        clear_global();
        let report = AuditLogger::new_in(&path)?.verify_integrity()?;
        assert!(report.is_valid());
        assert_eq!(report.total_entries, 2);
        assert!(quarantines(path.parent().unwrap())?.is_empty());
        assert!(!path.with_file_name("incomplete").exists());
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("audit.jsonl");
    let mut logger = AuditLogger::new_in(&path)?;
    logger.log(
        AuditEventType::SecurityAudit,
        AuditSeverity::Info,
        "first",
        "writer in progress",
    )?;
    let original = std::fs::read(&path)?;
    let lock = open_lock_file(&path.with_extension("lock"))?;
    lock.lock()?;
    std::fs::write(&path, &original[..original.len() / 2])?;
    let child = isolated_child(NAME, MARKER, path.as_os_str());
    tokio::pin!(child);
    let ready = path.with_extension("ready");
    let observed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            tokio::select! {
                result = &mut child => { result?; anyhow::bail!("startup completed while writer held a partial record"); }
                () = tokio::time::sleep(std::time::Duration::from_millis(10)) => {
                    if ready.exists() { break; }
                }
            }
        }
        tokio::select! {
            result = &mut child => { result?; anyhow::bail!("startup failed to wait for writer lock"); }
            () = tokio::time::sleep(std::time::Duration::from_millis(200)) => {}
        }
        anyhow::ensure!(quarantines(directory.path())?.is_empty(), "live append was quarantined");
        anyhow::ensure!(!path.with_file_name("incomplete").exists(), "live append was marked incomplete");
        Ok::<_, anyhow::Error>(())
    }).await;
    // Always release the owned lock, then collect the bounded owned child.
    let completed = std::fs::write(&path, &original).and_then(|()| File::open(&path)?.sync_all());
    lock.unlock()?;
    let child_result = child.await;
    completed?;
    observed.context("child readiness deadline")??;
    child_result?;
    let final_bytes = std::fs::read(&path)?;
    assert!(final_bytes.starts_with(&original));
    let entries = read_all_entries(&path)?;
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries[1].prev_hash,
        entries[0].hash.as_ref().unwrap().as_str()
    );
    assert!(AuditLogger::new_in(&path)?.verify_integrity()?.is_valid());
    println!(
        "AUDIT_PARTIAL_APPEND_JSON {}",
        serde_json::json!({"entries":entries.len(),"originalSHA256":hex::encode(Sha256::digest(&original)),"finalSHA256":hex::encode(Sha256::digest(&final_bytes)),"quarantines":0,"incomplete":false})
    );
    Ok(())
}
