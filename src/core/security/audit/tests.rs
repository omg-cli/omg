#[cfg(unix)]
#[test]
fn fresh_audit_store_creates_private_data_ancestors() -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir()?;
    let data = root.path().join("data");
    let store = data.join("audit");
    let _logger = super::AuditLogger::new_in(store.join("audit.jsonl"))?;
    for path in [&data, &store] {
        assert_eq!(std::fs::metadata(path)?.permissions().mode() & 0o777, 0o700);
    }
    Ok(())
}
use super::*;

#[test]
fn existing_empty_audit_log_starts_a_valid_genesis_chain() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("audit.jsonl");
    std::fs::write(&path, b"")?;
    let mut logger = AuditLogger::new_in(&path)?;
    assert!(std::fs::read(&path)?.is_empty());
    logger.log(
        AuditEventType::PackageInstall,
        AuditSeverity::Info,
        "fixture",
        "first event in an existing empty log",
    )?;
    let entries = logger.get_recent(1)?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].prev_hash, "genesis");
    assert!(entries[0].verify());
    let report = logger.verify_integrity()?;
    assert!(report.is_valid());
    assert_eq!(report.total_entries, 1);
    Ok(())
}

#[test]
fn append_open_failure_preserves_native_cause_and_target() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("audit.jsonl");
    std::fs::create_dir(&path)?;
    let Err(AuditError::Open {
        path: reported,
        source,
    }) = open_append_file(&path)
    else {
        anyhow::bail!("an audit append target directory must return its native open failure");
    };
    assert_eq!(reported, path.display().to_string());
    assert!(source.raw_os_error().is_some());
    assert!(path.is_dir());
    assert_eq!(std::fs::read_dir(&path)?.count(), 0);
    Ok(())
}

#[cfg(target_os = "linux")]
mod system_directory {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    #[test]
    fn fresh_install_uses_private_storage_without_changing_syslog_permissions() -> anyhow::Result<()>
    {
        let parent = tempfile::tempdir()?;
        let syslog = tempfile::tempdir()?;
        std::fs::set_permissions(syslog.path(), std::fs::Permissions::from_mode(0o775))?;
        let directory = prepare_system_audit_directory(parent.path(), syslog.path())?;
        assert_eq!(std::fs::metadata(&directory)?.mode() & 0o777, 0o700);
        assert_eq!(
            std::fs::metadata(&directory)?.uid(),
            rustix::process::geteuid().as_raw()
        );
        assert_eq!(std::fs::metadata(syslog.path())?.mode() & 0o777, 0o775);
        assert!(!syslog.path().join("omg").exists());
        Ok(())
    }

    #[test]
    fn world_writable_parent_is_rejected_before_creation() -> anyhow::Result<()> {
        let parent = tempfile::tempdir()?;
        let legacy = tempfile::tempdir()?;
        std::fs::set_permissions(parent.path(), std::fs::Permissions::from_mode(0o777))?;
        assert!(prepare_system_audit_directory(parent.path(), legacy.path()).is_err());
        assert_eq!(std::fs::read_dir(parent.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn writable_existing_audit_directory_is_not_adopted() -> anyhow::Result<()> {
        let parent = tempfile::tempdir()?;
        let legacy = tempfile::tempdir()?;
        let child = parent.path().join("audit");
        std::fs::create_dir(&child)?;
        for mode in [0o770, 0o777] {
            std::fs::set_permissions(&child, std::fs::Permissions::from_mode(mode))?;
            assert!(prepare_system_audit_directory(parent.path(), legacy.path()).is_err());
            assert_eq!(std::fs::metadata(&child)?.mode() & 0o777, mode);
        }
        Ok(())
    }

    #[test]
    fn symlink_parent_and_child_are_rejected() -> anyhow::Result<()> {
        let parent = tempfile::tempdir()?;
        let target = tempfile::tempdir()?;
        let legacy = tempfile::tempdir()?;
        let link = parent.path().join("link");
        symlink(target.path(), &link)?;
        assert!(prepare_system_audit_directory(&link, legacy.path()).is_err());
        symlink(target.path(), legacy.path().join("omg"))?;
        assert!(prepare_system_audit_directory(parent.path(), legacy.path()).is_err());
        assert_eq!(std::fs::read_dir(target.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn migration_preserves_history_archives_and_chain_continuity() -> anyhow::Result<()> {
        let parent = tempfile::tempdir()?;
        let legacy = tempfile::tempdir()?;
        let original = legacy.path().join("omg");
        std::fs::create_dir(&original)?;
        std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o755))?;
        AuditLogger::new_in(original.join("audit.jsonl"))?.log(
            AuditEventType::PackageInstall,
            AuditSeverity::Info,
            "tree",
            "existing history",
        )?;
        let original_bytes = std::fs::read(original.join("audit.jsonl"))?;
        std::fs::write(original.join("audit.jsonl.1"), &original_bytes)?;
        let directory = prepare_system_audit_directory(parent.path(), legacy.path())?;
        assert!(!original.exists());
        assert_eq!(
            std::fs::read(directory.join("audit.jsonl.1"))?,
            original_bytes
        );
        AuditLogger::new_in(directory.join("audit.jsonl"))?.log(
            AuditEventType::PackageRemove,
            AuditSeverity::Info,
            "tree",
            "after migration",
        )?;
        assert!(std::fs::read(directory.join("audit.jsonl"))?.starts_with(&original_bytes));
        let report = AuditLogger::new_in(directory.join("audit.jsonl"))?.verify_integrity()?;
        assert!(report.is_valid());
        assert_eq!(report.total_entries, 2);
        assert_eq!(
            prepare_system_audit_directory(parent.path(), legacy.path())?,
            directory
        );
        Ok(())
    }

    #[test]
    fn untrusted_legacy_data_is_not_discarded() -> anyhow::Result<()> {
        let parent = tempfile::tempdir()?;
        let legacy = tempfile::tempdir()?;
        std::fs::create_dir(legacy.path().join("omg"))?;
        let history = legacy.path().join("omg/audit.jsonl");
        std::fs::write(&history, b"retained history")?;
        std::fs::set_permissions(legacy.path(), std::fs::Permissions::from_mode(0o775))?;
        assert!(prepare_system_audit_directory(parent.path(), legacy.path()).is_err());
        assert_eq!(std::fs::read(history)?, b"retained history");
        assert!(!parent.path().join("audit").exists());
        Ok(())
    }

    #[test]
    fn cross_filesystem_migration_copies_history_byte_for_byte() -> anyhow::Result<()> {
        let parent = tempfile::tempdir_in("/var/tmp")?;
        let legacy = tempfile::tempdir_in("/dev/shm")?;
        assert_ne!(
            std::fs::metadata(parent.path())?.dev(),
            std::fs::metadata(legacy.path())?.dev()
        );
        let original = legacy.path().join("omg");
        std::fs::create_dir(&original)?;
        AuditLogger::new_in(original.join("audit.jsonl"))?.log(
            AuditEventType::PackageInstall,
            AuditSeverity::Info,
            "tree",
            "existing history",
        )?;
        let original_bytes = std::fs::read(original.join("audit.jsonl"))?;
        std::fs::write(original.join("audit.jsonl.1"), &original_bytes)?;
        std::fs::set_permissions(
            original.join("audit.jsonl.1"),
            std::fs::Permissions::from_mode(0o640),
        )?;
        let nested = original.join("archives");
        std::fs::create_dir(&nested)?;
        std::fs::write(nested.join("segment"), b"archived segment")?;
        let directory = prepare_system_audit_directory(parent.path(), legacy.path())?;
        assert!(!original.exists());
        assert_eq!(
            std::fs::read(directory.join("audit.jsonl"))?,
            original_bytes
        );
        assert_eq!(
            std::fs::read(directory.join("audit.jsonl.1"))?,
            original_bytes
        );
        assert_eq!(
            std::fs::metadata(directory.join("audit.jsonl.1"))?.mode() & 0o777,
            0o640
        );
        assert_eq!(
            std::fs::read(directory.join("archives/segment"))?,
            b"archived segment"
        );
        AuditLogger::new_in(directory.join("audit.jsonl"))?.log(
            AuditEventType::PackageRemove,
            AuditSeverity::Info,
            "tree",
            "after migration",
        )?;
        let report = AuditLogger::new_in(directory.join("audit.jsonl"))?.verify_integrity()?;
        assert!(report.is_valid());
        assert_eq!(report.total_entries, 2);
        assert_eq!(
            prepare_system_audit_directory(parent.path(), legacy.path())?,
            directory
        );
        Ok(())
    }

    #[test]
    fn cross_filesystem_migration_refuses_symlinks_without_touching_legacy() -> anyhow::Result<()> {
        let parent = tempfile::tempdir_in("/var/tmp")?;
        let legacy = tempfile::tempdir_in("/dev/shm")?;
        assert_ne!(
            std::fs::metadata(parent.path())?.dev(),
            std::fs::metadata(legacy.path())?.dev()
        );
        let original = legacy.path().join("omg");
        std::fs::create_dir(&original)?;
        let history = original.join("audit.jsonl");
        std::fs::write(&history, b"retained history")?;
        let alias = original.join("alias");
        symlink(&history, &alias)?;
        let error = prepare_system_audit_directory(parent.path(), legacy.path())
            .expect_err("symlinked history must be refused");
        let cause = error
            .downcast_ref::<std::io::Error>()
            .expect("original I/O error must remain available");
        assert_eq!(cause.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            cause.to_string(),
            format!("Refusing to migrate symlink at {}", alias.display())
        );
        assert_eq!(std::fs::read(&history)?, b"retained history");
        assert!(!parent.path().join("audit").exists());
        Ok(())
    }

    #[test]
    fn concurrent_migrations_select_the_same_history() -> anyhow::Result<()> {
        let parent = tempfile::tempdir()?;
        let legacy = tempfile::tempdir()?;
        std::fs::create_dir(legacy.path().join("omg"))?;
        std::fs::write(legacy.path().join("omg/audit.jsonl"), b"retained history")?;
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| -> anyhow::Result<()> {
            let run = || {
                barrier.wait();
                prepare_system_audit_directory(parent.path(), legacy.path())
            };
            let first = scope.spawn(run);
            let second = scope.spawn(run);
            assert_eq!(
                first.join().expect("migration thread panicked")?,
                second.join().expect("migration thread panicked")?
            );
            Ok(())
        })?;
        assert_eq!(
            std::fs::read(parent.path().join("audit/audit.jsonl"))?,
            b"retained history"
        );
        Ok(())
    }

    #[test]
    fn competing_histories_require_explicit_reconciliation() -> anyhow::Result<()> {
        let parent = tempfile::tempdir()?;
        let legacy = tempfile::tempdir()?;
        let current = prepare_system_audit_directory(parent.path(), legacy.path())?;
        std::fs::write(current.join("audit.jsonl"), b"current history")?;
        std::fs::create_dir(legacy.path().join("omg"))?;
        let old = legacy.path().join("omg/audit.jsonl");
        std::fs::write(&old, b"legacy history")?;
        assert!(prepare_system_audit_directory(parent.path(), legacy.path()).is_err());
        assert_eq!(std::fs::read(old)?, b"legacy history");
        assert_eq!(
            std::fs::read(current.join("audit.jsonl"))?,
            b"current history"
        );
        Ok(())
    }
}

#[test]
fn failed_audit_write_does_not_advance_the_chain() {
    let temp = tempfile::TempDir::new().unwrap();
    let log_path = temp.path().join("audit.jsonl");
    let mut logger = AuditLogger::new_in(log_path.clone()).unwrap();

    logger
        .log(
            AuditEventType::PackageInstall,
            AuditSeverity::Info,
            "firefox",
            "Installed firefox",
        )
        .unwrap();
    let hash_after_first = logger.last_hash.clone();
    assert_ne!(hash_after_first, "genesis");

    std::fs::remove_file(&log_path).unwrap();
    std::fs::create_dir(&log_path).unwrap();

    let error = logger
        .log(
            AuditEventType::PackageRemove,
            AuditSeverity::Info,
            "firefox",
            "Removed firefox",
        )
        .expect_err("appending over a directory must fail");
    // The failure surfaces either at the locked tail re-read (Read) or
    // at the append open (Open); both must abort before the chain moves.
    assert!(
        matches!(error, AuditError::Open { .. } | AuditError::Read { .. }),
        "got: {error}"
    );
    assert_eq!(logger.last_hash, hash_after_first);
}

fn expect_audit_err<T>(result: Result<T, AuditError>, what: &str) -> AuditError {
    match result {
        Ok(_) => panic!("{what}"),
        Err(err) => err,
    }
}

#[test]
fn corrupt_line_is_not_used_as_chain_head() {
    let temp = tempfile::TempDir::new().unwrap();
    let log_path = temp.path().join("audit.jsonl");
    std::fs::write(&log_path, "not-json\n").unwrap();
    let err = expect_audit_err(
        AuditLogger::new_in(log_path),
        "corrupt log must not initialize a chain",
    );
    assert!(
        matches!(err, AuditError::CorruptLine { line: 1, .. }),
        "got: {err}"
    );
}

#[test]
#[serial_test::serial]
fn init_quarantines_corrupt_log_before_fresh_append() {
    if crate::core::testing::run_isolated_test(
        "core::security::audit::tests::init_quarantines_corrupt_log_before_fresh_append",
    ) {
        return;
    }
    if crate::core::is_root() {
        // Elevated processes resolve data paths to real system
        // directories regardless of OMG_DATA_DIR, so concurrent fixture
        // processes would collide on the real audit log. Unprivileged
        // CI (portable job) covers this test.
        eprintln!("skipped: elevated processes ignore caller path overrides");
        return;
    }
    let temp = tempfile::TempDir::new().unwrap();
    let audit_dir = temp.path().join("audit");
    let log_path = audit_dir.join("audit.jsonl");
    std::fs::create_dir_all(&audit_dir).unwrap();
    std::fs::write(&log_path, "{\"id\":\"interrupted").unwrap();

    temp_env::with_var("OMG_DATA_DIR", Some(temp.path()), || {
        *AUDIT_LOGGER.lock().unwrap() = None;
        init_audit_logger().expect("production initialization must recover the corrupt log");
        record_global(
            AuditEventType::PackageInstall,
            AuditSeverity::Info,
            "firefox",
            "Installed firefox",
        );
        *AUDIT_LOGGER.lock().unwrap() = None;
    });

    let quarantined = std::fs::read_dir(&audit_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("audit.jsonl.corrupt-"))
        })
        .expect("corrupt log must be quarantined");
    assert_eq!(
        std::fs::read_to_string(quarantined).unwrap(),
        "{\"id\":\"interrupted"
    );

    let logger = AuditLogger::new_in(&log_path).unwrap();
    let report = logger.verify_integrity().unwrap();
    assert_eq!(report.total_entries, 1);
    assert!(report.is_valid());
    assert_eq!(
        logger.get_recent(1).unwrap()[0].description,
        "Installed firefox"
    );
}

#[test]
fn append_restores_missing_record_separator() {
    let temp = tempfile::TempDir::new().unwrap();
    let log_path = temp.path().join("audit.jsonl");
    let mut logger = AuditLogger::new_in(&log_path).unwrap();
    logger
        .log(
            AuditEventType::PackageInstall,
            AuditSeverity::Info,
            "firefox",
            "Installed firefox",
        )
        .unwrap();

    let mut first_entry = std::fs::read(&log_path).unwrap();
    assert_eq!(first_entry.pop(), Some(b'\n'));
    std::fs::write(&log_path, first_entry).unwrap();

    logger
        .log(
            AuditEventType::PackageRemove,
            AuditSeverity::Info,
            "firefox",
            "Removed firefox",
        )
        .unwrap();
    let contents = std::fs::read_to_string(&log_path).unwrap();
    assert_eq!(contents.lines().count(), 2);
    assert!(logger.verify_integrity().unwrap().is_valid());
}

#[test]
fn missing_hash_is_not_used_as_chain_head() {
    let temp = tempfile::TempDir::new().unwrap();
    let log_path = temp.path().join("audit.jsonl");
    std::fs::write(
        &log_path,
        r#"{"id":"x","timestamp":"2026-01-16T00:00:00Z","event_type":"package_install","severity":"info","user":"test","resource":"firefox","description":"Installed firefox","prev_hash":"genesis"}
"#,
    )
    .unwrap();
    let err = expect_audit_err(
        AuditLogger::new_in(log_path),
        "entry without a hash must not initialize a chain",
    );
    assert!(
        matches!(err, AuditError::MissingHash { line: 1, .. }),
        "got: {err}"
    );
}

#[test]
fn get_recent_rejects_corrupt_lines() {
    let temp = tempfile::TempDir::new().unwrap();
    let log_path = temp.path().join("audit.jsonl");
    let mut logger = AuditLogger::new_in(log_path.clone()).unwrap();
    logger
        .log(
            AuditEventType::PackageInstall,
            AuditSeverity::Info,
            "firefox",
            "Installed firefox",
        )
        .unwrap();
    std::fs::write(&log_path, "not-json\n").unwrap();
    let err = logger
        .get_recent(10)
        .expect_err("viewing a corrupt log must fail closed");
    assert!(
        matches!(err, AuditError::CorruptLine { line: 1, .. }),
        "got: {err}"
    );
}

#[test]
fn verify_integrity_reports_corrupt_json() {
    let temp = tempfile::TempDir::new().unwrap();
    let log_path = temp.path().join("audit.jsonl");
    std::fs::write(&log_path, "not-json\n").unwrap();
    let logger = AuditLogger {
        log_path,
        last_hash: "genesis".to_string(),
        max_bytes: DEFAULT_MAX_AUDIT_BYTES,
        max_archives: DEFAULT_AUDIT_ARCHIVES,
    };
    let report = logger.verify_integrity().unwrap();
    assert!(!report.is_valid());
    assert_eq!(report.total_entries, 1);
    assert_eq!(report.valid_entries, 0);
    assert!(!report.chain_valid);
}

#[test]
fn test_audit_entry_hash() {
    let entry = AuditEntry {
        id: "test-id".to_string(),
        timestamp: "2026-01-16T00:00:00Z".to_string(),
        event_type: AuditEventType::PackageInstall,
        severity: AuditSeverity::Info,
        user: "test".to_string(),
        resource: "firefox".to_string(),
        description: "Installed firefox".to_string(),
        metadata: None,
        prev_hash: "genesis".to_string(),
        hash_version: HASH_VERSION_LENGTH_PREFIXED,
        hash: None,
    };

    let hash = entry.compute_hash();
    assert!(!hash.is_empty());
    assert_eq!(hash.len(), 64); // SHA-256 hex
}

#[test]
fn test_audit_entry_verify() {
    let mut entry = AuditEntry {
        id: "test-id".to_string(),
        timestamp: "2026-01-16T00:00:00Z".to_string(),
        event_type: AuditEventType::PackageInstall,
        severity: AuditSeverity::Info,
        user: "test".to_string(),
        resource: "firefox".to_string(),
        description: "Installed firefox".to_string(),
        metadata: None,
        prev_hash: "genesis".to_string(),
        hash_version: HASH_VERSION_LENGTH_PREFIXED,
        hash: None,
    };

    entry.hash = Some(entry.compute_hash());
    assert!(entry.verify());

    // Tamper with the entry
    entry.description = "Tampered".to_string();
    assert!(!entry.verify());
}

// Independent baseline concatenation and UTF-8 fixtures, checked with Python hashlib.
pub(super) const HISTORICAL: &str = concat!(
    r#"{"id":"legacy-1","timestamp":"2026-01-16T00:00:00Z","event_type":"package_install","severity":"info","user":"test","resource":"ab","description":"","prev_hash":"genesis","hash":"0c1d6273c4d0c09be7a190c6bf7f76e62ce3ebe4c16f08f11fa9b6d5cd57113b"}"#,
    "\n",
    r#"{"id":"legacy-2","timestamp":"2026-01-16T00:00:00Z","event_type":"package_install","severity":"info","user":"test","resource":"café","description":"line\nx","prev_hash":"0c1d6273c4d0c09be7a190c6bf7f76e62ce3ebe4c16f08f11fa9b6d5cd57113b","hash":"c2c9a3b5fad8ec6f962ceae36d69be6f375d3b9b1d6eeeebdc0edc585920023d","metadata":{"ok":true}}"#,
    "\n",
);

fn historical_entry() -> AuditEntry {
    serde_json::from_str(HISTORICAL.lines().next().unwrap()).unwrap()
}

#[test]
fn hash_domain_rejects_cross_version_substitution_and_unknown_versions() {
    let mut modern = historical_entry();
    modern.hash_version = HASH_VERSION_LENGTH_PREFIXED;
    modern.id = "12345678-1234-1234-1234-123456789abc".into();
    modern.resource = "PackageInstallInfo".into();
    modern.hash = Some(modern.compute_hash());
    assert!(modern.verify());

    // AH-2's previous version-only prefix is valid UTF-8, including controls.
    let mut prefix = vec![1u8];
    for field in [
        &modern.id,
        &modern.timestamp,
        &"PackageInstall".into(),
        &"Info".into(),
        &modern.user,
    ] {
        prefix.extend_from_slice(&(field.len() as u64).to_be_bytes());
        prefix.extend_from_slice(field.as_bytes());
    }
    prefix.extend_from_slice(&(modern.resource.len() as u64).to_be_bytes());
    let mut suffix = Vec::new();
    for n in [0u64, 0, modern.prev_hash.len() as u64] {
        suffix.extend_from_slice(&n.to_be_bytes());
    }
    let mut legacy = modern.clone();
    legacy.hash_version = HASH_VERSION_LEGACY;
    legacy.id = String::from_utf8(prefix).unwrap();
    legacy.timestamp.clear();
    legacy.user = String::from_utf8(suffix).unwrap();
    legacy.resource.clear();
    legacy.description.clear();
    // Literal digest of the old v1 bytes, independently checked with hashlib.
    assert_eq!(
        legacy.compute_hash(),
        "8990f1ee97380347c877d3141ed63f1bceab7d3e6e5ca0177f600b0dc58b5805"
    );
    assert_ne!(legacy.compute_hash(), modern.compute_hash());
    // Keep the modern digest and previous hash instead of rehashing the substitution.
    assert_eq!(legacy.prev_hash, modern.prev_hash);
    assert!(!legacy.verify());
    let serialized = serde_json::to_string(&legacy).unwrap();
    let substituted: AuditEntry = serde_json::from_str(&serialized).unwrap();
    assert!(
        !substituted.verify(),
        "escaped controls must not bypass domain separation"
    );
    let mut swapped = modern.clone();
    swapped.hash_version = HASH_VERSION_LEGACY;
    assert!(!swapped.verify());
    for version in [2, 255] {
        let mut unknown = modern.clone();
        unknown.hash_version = version;
        assert!(!unknown.verify());
        unknown.hash = Some(unknown.compute_hash());
        assert!(
            !unknown.verify(),
            "recomputed unknown encodings must also be refused"
        );
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("audit.jsonl");
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string(&unknown).unwrap()),
        )
        .unwrap();
        let logger = AuditLogger::new_in(&path).unwrap();
        let report = logger.verify_integrity().unwrap();
        assert_eq!(report.total_entries, 1);
        assert!(!report.is_valid());
    }
}

fn collision_test_entry(resource: &str, description: &str) -> AuditEntry {
    AuditEntry {
        id: "test-id".to_string(),
        timestamp: "2026-01-16T00:00:00Z".to_string(),
        event_type: AuditEventType::PackageInstall,
        severity: AuditSeverity::Info,
        user: "test".to_string(),
        resource: resource.to_string(),
        description: description.to_string(),
        metadata: None,
        prev_hash: "genesis".to_string(),
        hash_version: HASH_VERSION_LENGTH_PREFIXED,
        hash: None,
    }
}

#[test]
fn length_prefixed_hash_separates_shifted_field_boundaries() {
    // The pre-fix concatenation hashed `resource` and `description` back to
    // back, so these two attacker-influenced entries collided.
    let first = collision_test_entry("ab", "");
    let second = collision_test_entry("a", "b");
    assert_ne!(
        first.compute_hash(),
        second.compute_hash(),
        "length-prefixed encoding must keep field boundaries injective"
    );

    assert_legacy_collision_modern_distinction(first, second);

    // Both legacy user/resource pairs concatenate to "testbc".
    let third = collision_test_entry("bc", "");
    let mut fourth = collision_test_entry("c", "");
    fourth.user = "testb".to_string();
    assert_legacy_collision_modern_distinction(third, fourth);

    // A JSON empty string contributes two quote bytes, not zero bytes.
    // This checks distinct metadata values, not a claimed legacy collision.

    let mut with_empty_metadata = collision_test_entry("pkg", "d");
    with_empty_metadata.metadata = Some(serde_json::json!(""));
    let without_metadata = collision_test_entry("pkg", "d");
    assert_ne!(
        with_empty_metadata.compute_hash(),
        without_metadata.compute_hash()
    );
}

#[test]
fn legacy_entries_without_a_version_marker_keep_verifying() {
    assert!(!HISTORICAL.contains("hash_version"));
    for line in HISTORICAL.lines() {
        let entry: AuditEntry = serde_json::from_str(line).unwrap();
        assert_eq!(entry.hash_version, HASH_VERSION_LEGACY);
        assert_eq!(entry.compute_hash(), entry.hash.as_ref().unwrap().as_str());
        assert!(entry.verify());
        let mut relabeled = entry.clone();
        relabeled.hash_version = HASH_VERSION_LENGTH_PREFIXED;
        assert!(!relabeled.verify());
        let mut explicit_zero: serde_json::Value = serde_json::from_str(line).unwrap();
        explicit_zero["hash_version"] = serde_json::json!(0);
        let explicit_zero: AuditEntry = serde_json::from_value(explicit_zero).unwrap();
        assert_eq!(explicit_zero.hash_version, HASH_VERSION_LEGACY);
        assert!(explicit_zero.verify());
        assert_eq!(entry.compute_hash(), explicit_zero.compute_hash());
    }
    let temp = tempfile::TempDir::new().unwrap();
    let log_path = temp.path().join("audit.jsonl");
    std::fs::write(&log_path, HISTORICAL).unwrap();
    let mut logger = AuditLogger::new_in(&log_path).expect("open legacy log");
    let report = logger.verify_integrity().expect("verify legacy log");
    assert!(
        report.is_valid(),
        "legacy chain must stay valid: {report:?}"
    );
    assert_eq!(report.total_entries, 2);
    assert_eq!(report.valid_entries, 2);
    logger
        .log(
            AuditEventType::PackageInstall,
            AuditSeverity::Info,
            "firefox",
            "Installed firefox",
        )
        .expect("append to legacy log");
    let bytes = std::fs::read(&log_path).unwrap();
    assert!(
        bytes.starts_with(HISTORICAL.as_bytes()),
        "append must not rewrite retained bytes"
    );
    let appended: AuditEntry = serde_json::from_slice(&bytes[HISTORICAL.len()..]).unwrap();
    assert_eq!(appended.hash_version, HASH_VERSION_LENGTH_PREFIXED);
    assert_eq!(
        appended.prev_hash,
        "c2c9a3b5fad8ec6f962ceae36d69be6f375d3b9b1d6eeeebdc0edc585920023d"
    );
    assert!(appended.verify());
    let report = logger.verify_integrity().expect("verify mixed log");
    assert!(
        report.is_valid(),
        "mixed legacy/new chain must stay valid: {report:?}"
    );
    assert_eq!(report.total_entries, 3);
    assert_eq!(report.valid_entries, 3);
    assert_eq!(report.first_invalid_entry, None);
    let entries = read_all_entries(&log_path).expect("read mixed log");
    assert_eq!(entries[0].hash_version, HASH_VERSION_LEGACY);
    assert_eq!(entries[1].hash_version, HASH_VERSION_LEGACY);
    assert_eq!(entries[2].hash_version, HASH_VERSION_LENGTH_PREFIXED);
}

fn assert_legacy_collision_modern_distinction(mut a: AuditEntry, mut b: AuditEntry) {
    a.hash_version = HASH_VERSION_LEGACY;
    b.hash_version = HASH_VERSION_LEGACY;
    assert_eq!(
        a.compute_hash(),
        b.compute_hash(),
        "must be a genuine legacy collision"
    );
    a.hash_version = HASH_VERSION_LENGTH_PREFIXED;
    b.hash_version = HASH_VERSION_LENGTH_PREFIXED;
    assert_ne!(a.compute_hash(), b.compute_hash());
    b.hash = Some(a.compute_hash());
    assert!(!b.verify());
}

#[test]
fn hash_delimits_utf8_controls_empty_fields_and_metadata() {
    let mut reference: AuditEntry =
        serde_json::from_str(HISTORICAL.lines().nth(1).unwrap()).unwrap();
    reference.hash_version = HASH_VERSION_LENGTH_PREFIXED;
    assert_eq!(
        reference.compute_hash(),
        "8ab74d0af48d5e68df48933fff842f9d15b01c94bed662079d7b68a402092705"
    );
    for (left, shifted, right) in [("ab", "a", "b"), ("éx", "é", "x"), ("\0\n", "\0", "\n")] {
        let mut a = historical_entry();
        a.resource = left.into();
        let mut b = a.clone();
        b.resource = shifted.into();
        b.description = right.into();
        assert_legacy_collision_modern_distinction(a, b);
    }
    let mut a = historical_entry();
    a.id = "i".into();
    a.timestamp = "ts".into();
    let mut b = a.clone();
    b.id = "it".into();
    b.timestamp = "s".into();
    assert_legacy_collision_modern_distinction(a, b);
    // Shift actual serialized JSON bytes across description/metadata.
    for value in [
        serde_json::Value::Null,
        serde_json::json!(""),
        serde_json::json!({"text":"é\n"}),
    ] {
        let mut a = historical_entry();
        a.description = value.to_string();
        let mut b = a.clone();
        b.description.clear();
        b.metadata = Some(value);
        assert_legacy_collision_modern_distinction(a, b);
    }
    let mut entry = historical_entry();
    entry.hash_version = HASH_VERSION_LENGTH_PREFIXED;
    let mut hashes = std::collections::HashSet::new();
    for meta in [
        None,
        Some(serde_json::Value::Null),
        Some(serde_json::json!("")),
        Some(serde_json::json!({})),
    ] {
        entry.metadata = meta;
        assert!(hashes.insert(entry.compute_hash()));
    }
}

#[test]
fn hash_rejects_shifted_field_boundaries() {
    let mut entry = collision_test_entry("ab", "");
    entry.hash = Some(entry.compute_hash());
    entry.resource = "a".into();
    entry.description = "b".into();
    assert!(
        !entry.verify(),
        "shifting fields must invalidate the retained hash"
    );
}

#[test]
fn unknown_hash_versions_fail_closed() {
    let mut entry = collision_test_entry("pkg", "d");
    entry.hash_version = HASH_VERSION_LENGTH_PREFIXED + 1;
    entry.hash = Some(entry.compute_hash());
    assert!(
        !entry.verify(),
        "unknown preimage encodings must not be accepted as valid"
    );
}

#[test]
fn concurrent_writers_keep_the_integrity_chain_valid() {
    // Regression: each writer used to cache the tail hash at logger
    // creation, so concurrent CLI + daemon writers forked the chain.
    const WRITERS: usize = 8;
    const EVENTS_PER_WRITER: usize = 4;
    let temp = tempfile::TempDir::new().unwrap();
    let log_path = temp.path().join("audit.jsonl");

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(WRITERS));
    let mut writers = Vec::new();
    for writer_index in 0..WRITERS {
        let log_path = log_path.clone();
        let barrier = std::sync::Arc::clone(&barrier);
        writers.push(std::thread::spawn(move || {
            let mut logger = AuditLogger::new_in(log_path).unwrap();
            barrier.wait();
            for event_index in 0..EVENTS_PER_WRITER {
                logger
                    .log(
                        AuditEventType::PackageInstall,
                        AuditSeverity::Info,
                        "firefox",
                        &format!(
                            "concurrent writer {writer_index} event {event_index} {}",
                            "x".repeat(MAX_AUDIT_FIELD_BYTES)
                        ),
                    )
                    .unwrap();
            }
        }));
    }
    for writer in writers {
        writer.join().expect("audit writer panicked");
    }

    let file_len = std::fs::metadata(&log_path).unwrap().len();
    assert!(
        file_len > u64::try_from(MAX_AUDIT_ENTRY_BYTES + 3).unwrap_or(u64::MAX),
        "concurrent fixture must exceed the audit tail window: {file_len}"
    );

    let report = AuditLogger::new_in(log_path)
        .unwrap()
        .verify_integrity()
        .unwrap();
    assert_eq!(report.total_entries, WRITERS * EVENTS_PER_WRITER);
    assert!(
        report.is_valid(),
        "chain broke under concurrency: {report:?}"
    );
}

#[test]
fn full_audit_reads_enforce_entry_limit_before_the_tail() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("audit.jsonl");
    let logger = AuditLogger::new_in(&path)?;
    for extra in [0, 1] {
        let mut log = serde_json::to_vec(&historical_entry())?;
        log.resize(MAX_AUDIT_ENTRY_BYTES + extra, b' ');
        log.extend_from_slice(b"\r\n");
        log.extend_from_slice(HISTORICAL.as_bytes());
        std::fs::write(&path, log)?;
        if extra == 0 {
            assert!(!logger.get_recent(1)?.is_empty());
            logger.verify_integrity()?;
        } else {
            for result in [
                logger.get_recent(1).map(drop),
                logger.verify_integrity().map(drop),
            ] {
                assert!(matches!(
                    result,
                    Err(AuditError::Read { source, .. }) if source.kind() == io::ErrorKind::InvalidData
                ));
            }
        }
    }
    Ok(())
}

#[test]
fn audit_tail_rejects_hidden_history_and_oversized_entries() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("audit.jsonl");
    let entry = historical_entry();
    let mut line = serde_json::to_vec(&entry)?;
    line.resize(MAX_AUDIT_ENTRY_BYTES, b' ');
    let mut log = HISTORICAL.as_bytes().to_vec();
    log.extend_from_slice(&line);
    log.extend_from_slice(b"\r\n");
    std::fs::write(&path, &log)?;
    assert_eq!(Some(get_last_hash(&path)?), entry.hash);

    line.push(b' ');
    log.extend(std::iter::repeat_n(b'\n', MAX_AUDIT_ENTRY_BYTES + 3));
    for invalid in [line, log] {
        std::fs::write(&path, invalid)?;
        assert!(matches!(
            get_last_hash(&path),
            Err(AuditError::Read { source, .. }) if source.kind() == io::ErrorKind::InvalidData
        ));
    }
    Ok(())
}

// macOS APFS enforces valid UTF-8 filenames and rejects raw non-UTF-8 bytes with EILSEQ.
#[cfg(target_os = "linux")]
#[test]
fn audit_archives_preserve_non_utf8_names() -> anyhow::Result<()> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let directory = tempfile::tempdir()?;
    let path = directory
        .path()
        .join(OsStr::from_bytes(b"audit-\xff.jsonl"));
    assert_eq!(
        rotated_path(&path, 1),
        directory
            .path()
            .join(OsStr::from_bytes(b"audit-\xff.jsonl.1"))
    );
    std::fs::write(&path, b"corrupt")?;
    let quarantine = storage::quarantine_corrupt_audit_log(&path)?;
    let name = quarantine
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("missing filename"))?;
    assert!(name.as_bytes().starts_with(b"audit-\xff.jsonl.corrupt-"));
    assert_eq!(std::fs::read(quarantine)?, b"corrupt");
    Ok(())
}

#[cfg(unix)]
#[test]
fn audit_log_rotates_with_valid_chains_and_restrictive_modes() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().expect("temporary audit directory");
    let log_path = temp.path().join("audit.jsonl");
    let mut logger =
        AuditLogger::new_in_with_limits(&log_path, 1, 2).expect("create bounded logger");

    logger
        .log(
            AuditEventType::DaemonStarted,
            AuditSeverity::Info,
            "daemon",
            "first",
        )
        .expect("write first event");
    logger
        .log(
            AuditEventType::DaemonStopped,
            AuditSeverity::Info,
            "daemon",
            "second",
        )
        .expect("rotate and write second event");

    let archive_path = rotated_path(&log_path, 1);
    assert!(archive_path.is_file());
    assert!(
        AuditLogger::new_in(&archive_path)
            .expect("open archive")
            .verify_integrity()
            .expect("verify archive")
            .is_valid()
    );
    assert!(logger.verify_integrity().expect("verify active").is_valid());
    assert_eq!(
        std::fs::metadata(&log_path)
            .expect("active mode")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(log_path.with_extension("lock"))
            .expect("lock mode")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[cfg(unix)]
#[test]
fn audit_logger_refuses_symlink_log_paths() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().expect("temporary audit directory");
    let target = temp.path().join("target");
    std::fs::write(&target, b"").expect("create target");
    let link = temp.path().join("audit.jsonl");
    symlink(&target, &link).expect("create symlink");

    let Err(error) = AuditLogger::new_in(&link) else {
        panic!("symlink must fail closed");
    };
    assert!(matches!(error, AuditError::Open { .. }));
}

#[test]
#[serial_test::serial]
fn global_writer_lazy_initializes_and_persists_events() {
    if crate::core::testing::run_isolated_test(
        "core::security::audit::tests::global_writer_lazy_initializes_and_persists_events",
    ) {
        return;
    }
    if crate::core::is_root() {
        // Same elevated-path isolation as
        // init_quarantines_corrupt_log_before_fresh_append.
        eprintln!("skipped: elevated processes ignore caller path overrides");
        return;
    }
    // The writer must initialize lazily so daemon events do not degrade to
    // tracing warnings when startup has not opened the log yet.
    let temp = tempfile::TempDir::new().unwrap();
    // SAFETY: test-only environment override, serialized via #[serial]
    #[expect(unsafe_code)]
    unsafe {
        std::env::set_var("OMG_DATA_DIR", temp.path());
    }

    record_global(
        AuditEventType::PolicyViolation,
        AuditSeverity::Warning,
        "daemon_handler",
        "lazy-init regression event",
    );

    // SAFETY: test cleanup, serialized
    #[expect(unsafe_code)]
    unsafe {
        std::env::remove_var("OMG_DATA_DIR");
    }

    let log_path = temp.path().join("audit/audit.jsonl");
    let report = AuditLogger::new_in(&log_path)
        .expect("global writer must have created the audit log")
        .verify_integrity()
        .unwrap();
    assert_eq!(report.total_entries, 1, "event must be persisted");
    assert!(report.is_valid(), "persisted event must chain: {report:?}");
    let entries = AuditLogger::new_in(&log_path)
        .unwrap()
        .get_recent(10)
        .unwrap();
    assert_eq!(entries[0].description, "lazy-init regression event");
    assert_eq!(entries[0].event_type, AuditEventType::PolicyViolation);
}

#[cfg(unix)]
#[test]
fn get_recent_rejects_dangling_symlink_log_path() {
    let temp = tempfile::TempDir::new().unwrap();
    let log_path = temp.path().join("audit.jsonl");
    let logger = AuditLogger::new_in(&log_path).expect("logger for absent path");
    std::os::unix::fs::symlink(temp.path().join("missing.jsonl"), &log_path)
        .expect("create dangling symlink");
    let err = logger
        .get_recent(10)
        .expect_err("dangling symlink must not look like an empty log");
    assert!(matches!(err, AuditError::Open { .. }), "got: {err:?}");
}
