use super::super::dependencies::compute_required_names;
use super::super::{
    AFTER_LOCAL_PARSE, DbCache, LOCAL_DB_CACHE, LocalDbCache, SYNC_DB_CACHE, UnsatisfiedDependency,
    check_local_db_health, parse_local_db, write_lock,
};
use anyhow::Result;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub(super) fn batch2_write_sync(path: &Path, version: &str) {
    let content = format!("%NAME%\nwidget\n\n%VERSION%\n{version}\n\n");
    let mut archive = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(content.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    archive
        .append_data(
            &mut header,
            format!("widget-{version}/desc").replace('\0', "_"),
            content.as_bytes(),
        )
        .unwrap();
    let raw = archive.into_inner().unwrap();
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(&raw).unwrap();
    fs::write(path, gzip.finish().unwrap()).unwrap();
}

// Cache validation rejects group-writable ancestors and files even with umask 0002.
pub(super) fn private_cache_tempdir() -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt;

    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
}

pub(super) fn create_private_cache_file(path: &Path) -> std::io::Result<File> {
    File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

pub(super) fn batch2_catalog_fixture(test_name: &str, repos: &str, run: impl FnOnce(&Path)) {
    if crate::core::testing::run_isolated_test(test_name)
        || crate::config::Settings::rerun_test_unprivileged(test_name)
    {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "catalog overrides require unprivileged caller"
    );
    let temp = private_cache_tempdir().unwrap();
    let root = temp.path().join("root");
    let db = root.join("var/lib/pacman");
    fs::create_dir_all(db.join("sync")).unwrap();
    fs::create_dir_all(db.join("local/widget-1")).unwrap();
    fs::write(db.join("local/ALPM_DB_VERSION"), "9\n").unwrap();
    fs::write(
        db.join("local/widget-1/desc"),
        "%NAME%\nwidget\n\n%VERSION%\n1-1\n\n%REASON%\n0\n",
    )
    .unwrap();
    let conf = temp.path().join("pacman.conf");
    fs::write(
        &conf,
        format!("[options]\nSigLevel = Never\nArchitecture = x86_64\n{repos}"),
    )
    .unwrap();
    let cache = temp.path().join("cache");
    let config_dir = temp.path().join("config");
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            crate::core::paths::reset_test_overrides();
            *write_lock(&SYNC_DB_CACHE) = DbCache::default();
            *write_lock(&LOCAL_DB_CACHE) = LocalDbCache::default();
            AFTER_LOCAL_PARSE.with(|hook| {
                hook.borrow_mut().take();
            });
        }
    }
    let _restore = Restore;
    crate::core::paths::set_test_overrides(Some(root), Some(db.clone()));
    temp_env::with_vars(
        [
            ("OMG_TEST_MODE", None),
            ("OMG_PACMAN_CONF", Some(conf.to_str().unwrap())),
            ("OMG_CACHE_DIR", Some(cache.to_str().unwrap())),
            ("OMG_CONFIG_DIR", Some(config_dir.to_str().unwrap())),
        ],
        || run(&db),
    );
}

pub(super) fn write_sync_identity_fixture(path: &Path, entries: &[(&str, &str)]) {
    let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::fast(),
    ));
    for (entry, content) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, entry, content.as_bytes())
            .unwrap();
    }
    fs::write(path, archive.into_inner().unwrap().finish().unwrap()).unwrap();
}

/// Fixture helper: writes local desc files shaped like modern pacman's
/// output — no `%REQUIREDBY%`/`%OPTFOR%` sections ever — so reverse
/// dependencies exist only in other packages' `%DEPENDS%`/`%OPTDEPENDS%`
/// sections, exactly like `pacman -Qdt` sees them.
pub(super) fn write_local_desc(temp: &tempfile::TempDir, name: &str, reason: &str, extra: &str) {
    let dir = temp.path().join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("desc"),
        format!("%NAME%\n{name}\n\n%VERSION%\n1.0-1\n\n%REASON%\n{reason}\n{extra}"),
    )
    .unwrap();
}

pub(super) fn health_fixture() -> tempfile::TempDir {
    let temp = tempfile::TempDir::new().unwrap();
    write_local_desc(&temp, "app", "0", "");
    fs::write(temp.path().join("app/files"), "%FILES%\nusr/bin/app\n").unwrap();
    temp
}

pub(super) fn health_relation_missing(
    required: &str,
    provision: &str,
) -> Vec<UnsatisfiedDependency> {
    let temp = health_fixture();
    write_local_desc(&temp, "app", "0", &format!("\n%DEPENDS%\n{required}\n"));
    write_local_desc(
        &temp,
        "provider",
        "1",
        &format!("\n%PROVIDES%\n{provision}\n"),
    );
    fs::write(temp.path().join("provider/files"), "").unwrap();
    check_local_db_health(temp.path()).unwrap().1
}

pub(super) fn check_local_db_consistency(path: &Path) -> Result<usize> {
    check_local_db_health(path).map(|(count, _)| count)
}

/// Parse the fixture db and apply the canonical orphan rule with
/// reverse dependencies derived from `%DEPENDS%`/`%PROVIDES%`.
pub(super) fn fixture_orphans(temp: &tempfile::TempDir) -> Vec<String> {
    let packages = parse_local_db(temp.path()).unwrap();
    let required = compute_required_names(&packages).unwrap();
    let mut orphans: Vec<String> = packages
        .iter()
        .filter(|(name, pkg)| {
            crate::package_managers::types::is_orphan_package(
                pkg.explicit,
                !required.contains(name.as_str()),
            )
        })
        .map(|(name, _)| name.clone())
        .collect();
    orphans.sort();
    orphans
}
