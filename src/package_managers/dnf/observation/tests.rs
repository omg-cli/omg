use super::*;

const HEADER: &[u8] = include_bytes!("../../../../tests/data/fedora-publicsuffix.rpmhdr");

fn database(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    db.execute(
        "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)",
        [],
    )?;
    db.execute("INSERT INTO Packages (blob) VALUES (?1)", [HEADER])?;
    Ok(db)
}

fn manager(path: &Path) -> DnfPackageManager {
    DnfPackageManager {
        rpm_database: RpmDatabaseSource::Fixture(path.to_owned()),
        ..DnfPackageManager::new()
    }
}

#[tokio::test]
async fn cold_load_shares_the_observer_and_warm_load_reuses_only_matching_rows() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("rpmdb.sqlite");
    let db = database(&path)?;
    let manager = manager(&path);
    let mut observed = manager.observe_installed_catalog()?;
    let cold = manager
        .load_observed_packages(Arc::clone(&observed))
        .await?
        .expect("stable inventory");
    assert_eq!(cold.len(), 1);
    assert_eq!(cold[0].name, "publicsuffix-list-dafsa");
    {
        let cache = manager.cache_read();
        let snapshot = cache.as_ref().expect("published snapshot");
        assert!(Arc::ptr_eq(
            &snapshot.observation.connection,
            &observed.database.connection,
        ));
        assert_eq!(
            Some(snapshot.observation.inventory_fingerprint),
            observed.rpm_inventory_fingerprint(),
        );
    }
    assert!(observed.is_current()?);
    let warm = manager
        .load_observed_packages(manager.observe_installed_catalog()?)
        .await?
        .expect("stable inventory");
    assert!(Arc::ptr_eq(&cold, &warm));

    // Even a currently valid connection cannot lend packages to a catalog
    // whose fingerprint differs from the cached inventory's.
    manager
        .cache_write()
        .as_mut()
        .expect("warm cache")
        .observation
        .inventory_fingerprint[0] ^= 1;
    let reread = manager
        .load_observed_packages(manager.observe_installed_catalog()?)
        .await?
        .expect("stable inventory");
    assert!(!Arc::ptr_eq(&cold, &reread));
    assert_eq!(reread[0].name, cold[0].name);

    // A configuration change after loading still invalidates the catalog.
    Arc::get_mut(&mut observed).expect("sole observer").source =
        RpmDatabaseSource::Fixture(dir.path().join("moved.sqlite"));
    assert!(!observed.is_current()?);

    db.execute("DELETE FROM Packages", [])?;
    let fresh = manager
        .load_observed_packages(manager.observe_installed_catalog()?)
        .await?
        .expect("empty inventory is valid");
    assert!(fresh.is_empty());
    Ok(())
}

#[tokio::test]
async fn observed_load_retries_after_a_commit_even_if_file_stamps_match() -> Result<()> {
    for mode in ["DELETE", "WAL"] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("rpmdb.sqlite");
        let db = database(&path)?;
        db.pragma_update(None, "journal_mode", mode)?;
        let manager = manager(&path);
        let mut observed = manager.observe_installed_catalog()?;
        db.execute("DELETE FROM Packages", [])?;
        // Simulate metadata too coarse to distinguish the new generation.
        Arc::get_mut(&mut observed)
            .expect("sole observer")
            .database
            .identity = RpmDatabaseIdentity::read(&path).expect("database files");
        assert!(
            manager
                .load_observed_packages(Arc::clone(&observed))
                .await?
                .is_none()
        );
        assert!(manager.cache_read().is_none());
        assert!(observed.database.connection.lock().unwrap().is_autocommit());
        let busy: i64 = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
        assert_eq!(busy, 0, "read transaction retained in {mode} mode");
    }
    Ok(())
}

#[tokio::test]
async fn observed_load_retries_after_database_replacement_even_with_identical_rows() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("rpmdb.sqlite");
    let replacement = dir.path().join("replacement.sqlite");
    drop(database(&path)?);
    drop(database(&replacement)?);
    let manager = manager(&path);
    let observed = manager.observe_installed_catalog()?;
    std::fs::rename(replacement, &path)?;
    assert!(!observed.is_current()?);
    assert!(manager.load_observed_packages(observed).await?.is_none());
    assert!(manager.cache_read().is_none());
    Ok(())
}

#[test]
fn malformed_observed_header_falls_back_for_the_whole_inventory_without_caching() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("rpmdb.sqlite");
    let db = database(&path)?;
    db.execute("INSERT INTO Packages (blob) VALUES (X'01')", [])?;
    let manager = manager(&path);
    let observed = manager.observe_installed_catalog()?;
    let packages = manager
        .read_observed_packages(&observed, || {
            Ok(vec![DnfPackageManager::parse_rpm_qa_line(
                b"fallback\t1\t2\t0\tnoarch\tfixture",
            )?])
        })?
        .expect("native fallback");
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0].name, "fallback");
    assert!(manager.cache_read().is_none());
    assert!(
        manager
            .read_observed_packages(&observed, || anyhow::bail!("rpm unavailable"))
            .is_err()
    );
    Ok(())
}
