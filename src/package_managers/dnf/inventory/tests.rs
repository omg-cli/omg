use super::*;
use crate::package_managers::PackageManager;
use rusqlite::Connection;

const NONZERO_EPOCH: &[u8] = include_bytes!("../../../../tests/data/fedora-xz-libs.rpmhdr");
const ZERO_EPOCH: &[u8] = include_bytes!("../../../../tests/data/fedora-gnat-srpm.rpmhdr");

#[tokio::test]
async fn configured_sqlite_inventory_matches_dnf_without_fallback() -> Result<()> {
    let source = RpmDatabaseSource::System;
    if source.sqlite_path()?.is_none() {
        // Non-SQLite backends intentionally use DNF.
        return Ok(());
    }
    let mut native = read_with_fallback(source, async || {
        anyhow::bail!("configured SQLite inventory fell back to DNF")
    })
    .await?;
    let mut reference = query_dnf().await?;
    let identity =
        |p: &SecurityPackage| (p.name.clone(), p.architecture.clone(), p.version.clone());
    native.sort_by_cached_key(identity);
    reference.sort_by_cached_key(identity);
    assert_eq!(native, reference);
    Ok(())
}

#[tokio::test]
async fn audit_reads_fresh_native_headers_including_empty_snapshots_without_dnf() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("rpmdb.sqlite");
    let db = Connection::open(&path)?;
    db.execute(
        "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)",
        [],
    )?;
    db.execute(
        "INSERT INTO Packages (blob) VALUES (?1), (?2)",
        [NONZERO_EPOCH, ZERO_EPOCH],
    )?;
    let manager = DnfPackageManager {
        rpm_database: RpmDatabaseSource::Fixture(path),
        ..DnfPackageManager::new()
    };
    let fail_on_dnf = async || anyhow::bail!("unexpected DNF fallback");
    let packages = read_with_fallback(manager.rpm_database.clone(), fail_on_dnf).await?;
    assert_eq!(packages.len(), 2);
    assert_eq!(packages[0].name, "xz-libs");
    assert_eq!(packages[0].architecture.as_deref(), Some("x86_64"));
    assert_eq!(packages[0].version, "1:5.8.2-2.fc44");
    assert_eq!(packages[1].name, "gnat-srpm-macros");
    assert_eq!(packages[1].architecture.as_deref(), Some("noarch"));
    assert_eq!(packages[1].version, "0:7-2.fc44");
    assert_eq!(manager.security_inventory().await?, packages);

    db.execute("DELETE FROM Packages", [])?;
    assert!(
        read_with_fallback(manager.rpm_database, fail_on_dnf)
            .await?
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn missing_or_partially_unreadable_database_requires_a_complete_fallback() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("rpmdb.sqlite");
    let source = RpmDatabaseSource::Fixture(path.clone());
    let fallback = async || {
        Ok(vec![identity(
            "fallback".into(),
            "noarch".into(),
            "0:2-1".into(),
        )])
    };
    assert_eq!(
        read_with_fallback(source.clone(), fallback).await?,
        fallback().await?
    );
    assert!(!path.exists());

    let db = Connection::open(&path)?;
    db.execute(
        "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)",
        [],
    )?;
    db.execute(
        "INSERT INTO Packages (blob) VALUES (?1), (X'00')",
        [NONZERO_EPOCH],
    )?;
    assert_eq!(
        read_with_fallback(source.clone(), fallback).await?,
        fallback().await?
    );
    let error = read_with_fallback(source, async || anyhow::bail!("DNF offline"))
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("DNF offline"));
    Ok(())
}

#[test]
fn inventory_keeps_parallel_versions_multilib_and_real_packages_named_like_keys() -> Result<()> {
    let rpm = |name: &str, version: &str, architecture: &str| InstalledPackage {
        name: name.to_owned(),
        version: version.to_owned(),
        release: "1.fc44".to_owned(),
        architecture: architecture.to_owned(),
        summary: String::new(),
    };
    let packages = installed_identities(vec![
        rpm("gpg-pubkey", "1", ""),
        rpm("gpg-pubkey", "2", "noarch"),
        rpm("lib", "1", "x86_64"),
        rpm("lib", "2", "x86_64"),
        rpm("lib", "2", "i686"),
    ])?;
    assert_eq!(
        packages
            .iter()
            .map(|package| (
                package.name.as_str(),
                package.version.as_str(),
                package.architecture.as_deref(),
            ))
            .collect::<Vec<_>>(),
        [
            ("gpg-pubkey", "0:2-1.fc44", Some("noarch")),
            ("lib", "0:1-1.fc44", Some("x86_64")),
            ("lib", "0:2-1.fc44", Some("x86_64")),
            ("lib", "0:2-1.fc44", Some("i686")),
        ]
    );
    assert!(installed_identities(vec![rpm("bad\tname", "1", "noarch")]).is_err());
    Ok(())
}

#[tokio::test]
async fn reports_match_system_tools_without_fallback() -> Result<()> {
    use super::super::{InstalledSizeQuery, RepositoryQuery};
    let Some(path) = RpmDatabaseSource::System.sqlite_path()? else {
        return Ok(());
    };
    let (mut native, mut sizes) = tokio::task::spawn_blocking(move || {
        Ok::<_, anyhow::Error>((reports::sbom(&path)?, reports::sizes(&path)?))
    })
    .await??;
    let mut reference = query_rpm_sbom().await?;
    let order = |row: &SbomPackage| {
        (
            row.package.name.clone(),
            row.package.architecture.clone(),
            row.package.version.clone(),
            row.rpm_vendor.clone(),
            row.package.licenses.clone(),
        )
    };
    native.sort_by_cached_key(order);
    reference.sort_by_cached_key(order);
    assert_eq!(native, reference);

    let bytes = DnfPackageManager::repository_output(RepositoryQuery::InstalledSizes(
        InstalledSizeQuery::All,
    ))
    .await?;
    let mut expected = DnfPackageManager::parse_installed_sizes(&bytes)?;
    sizes.sort_unstable();
    expected.sort_unstable();
    assert_eq!(sizes, expected);
    Ok(())
}

#[tokio::test]
async fn reports_read_native_metadata_and_discard_a_partial_result() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("rpmdb.sqlite");
    let db = Connection::open(&path)?;
    db.execute(
        "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)",
        [],
    )?;
    assert!(reports::sbom(&path)?.is_empty());
    assert!(reports::sizes(&path)?.is_empty());
    db.execute(
        "INSERT INTO Packages (blob) VALUES (?1), (?2)",
        [NONZERO_EPOCH, ZERO_EPOCH],
    )?;
    let contents = reports::sbom(&path)?;
    assert_eq!(contents.len(), 2);
    assert_eq!(contents[0].rpm_vendor.as_deref(), Some("Fedora Project"));
    assert_eq!(contents[0].package.licenses, ["0BSD"]);
    assert_eq!(contents[1].package.licenses, ["FSFAP"]);
    assert_eq!(
        reports::sizes(&path)?,
        [
            ("xz-libs-1:5.8.2-2.fc44.x86_64".into(), 222_941),
            ("gnat-srpm-macros-0:7-2.fc44.noarch".into(), 1019),
        ]
    );
    db.execute("INSERT INTO Packages (blob) VALUES (X'00')", [])?;
    let source = RpmDatabaseSource::Fixture(path);
    let fallback = async || Ok(vec![("replacement".to_owned(), 42)]);
    assert_eq!(sizes(source.clone(), fallback).await?, fallback().await?);
    let empty = read_snapshot(source, reports::sbom, async || Ok(Vec::new())).await?;
    assert!(empty.is_empty());
    Ok(())
}

#[test]
fn sbom_rejects_inconsistent_package_identities() -> Result<()> {
    for row in [
        "widget noarch 0 2:1 1 vendor license",
        "widget noarch 4294967296 1 1 vendor license",
        "widget '(none)' 0 1 1 vendor license",
    ] {
        assert!(
            DnfPackageManager::parse_rpm_sbom_inventory(row.as_bytes()).is_err(),
            "{row:?}"
        );
    }
    let row = DnfPackageManager::parse_rpm_sbom_inventory(b"widget noarch 3 1 2 vendor license")?;
    assert_eq!(row[0].package.version, "3:1-2");
    Ok(())
}

#[test]
fn dnf_inventory_requires_complete_identities_without_losing_installed_builds() -> Result<()> {
    let valid = concat!(
        "lib\tx86_64\t0:1~rc1-1.fc44\t@System\n",
        "lib\tx86_64\t1:1^git-1.fc44\t@System\n",
        "lib\ti686\t1:1^git-1.fc44\t@System\n",
        "gpg-pubkey\tnoarch\t4294967295:1-2\t@System\n",
    );
    let packages = parse_dnf_inventory(valid.as_bytes())?;
    assert_eq!(packages.len(), 4);
    assert_eq!(packages[0].version, "0:1~rc1-1.fc44");
    assert_eq!(packages[1].version, "1:1^git-1.fc44");
    assert_eq!(packages[2].architecture.as_deref(), Some("i686"));
    assert_eq!(packages[3].name, "gpg-pubkey");
    for bad in [
        "lib\t(none)\t0:1-1",
        "lib\tnoarch\t1-1",
        "lib\tnoarch\t+1:1-1",
        "lib\tnoarch\t4294967296:1-1",
        "lib\tnoarch\t0:1:2-1",
        "lib\tnoarch\t0:-1",
        "lib\tnoarch\t0:1-",
        "lib\tnoarch\t0:1",
    ] {
        let output = format!("{valid}{bad}\t@System\n");
        assert!(parse_dnf_inventory(output.as_bytes()).is_err(), "{bad:?}");
    }
    Ok(())
}
