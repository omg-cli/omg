use super::super::{AlpmCatalogEpoch, SyncDbEpoch, get_counts_fast};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub(super) fn assert_configuration_change_updates_catalog_epoch(test_name: &str, included: bool) {
    if crate::core::testing::run_isolated_test(test_name) {
        return;
    }
    if crate::config::Settings::rerun_test_unprivileged(test_name) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "configuration fixture requires ordinary UID"
    );
    let temp = tempfile::TempDir::new().unwrap();
    let root = temp.path().join("root");
    let db = root.join("var/lib/pacman");
    let sync = db.join("sync");
    std::fs::create_dir_all(&sync).unwrap();
    std::fs::create_dir_all(db.join("local")).unwrap();
    std::fs::write(db.join("local/ALPM_DB_VERSION"), "9\n").unwrap();
    let conf = temp.path().join("pacman.conf");
    let repos = temp.path().join("repositories.conf");
    let first = "[first]\nServer = file:///no-network\n[second]\nServer = file:///no-network\n";
    let second = "[second]\nServer = file:///no-network\n[first]\nServer = file:///no-network\n";
    let options = "[options]\nSigLevel = Never\nArchitecture = x86_64\n";
    let changed = if included {
        std::fs::write(&conf, format!("{options}Include = repositories.conf\n")).unwrap();
        std::fs::write(&repos, first).unwrap();
        repos
    } else {
        std::fs::write(&conf, format!("{options}{first}")).unwrap();
        conf.clone()
    };
    let database = soname_fixture_catalog(&db);
    let top_level = std::fs::read(&conf).unwrap();
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            crate::core::paths::reset_test_overrides();
        }
    }
    let _restore = Restore;
    crate::core::paths::set_test_overrides(Some(root), Some(db.clone()));
    temp_env::with_vars(
        [
            ("OMG_TEST_MODE", None),
            ("OMG_PACMAN_CONF", Some(conf.to_str().unwrap())),
        ],
        || {
            let metadata = SyncDbEpoch::from_sync_dir(&sync).unwrap();
            let before = AlpmCatalogEpoch::observe().unwrap();
            assert_eq!(
                before,
                AlpmCatalogEpoch::observe().unwrap(),
                "unchanged configuration is stable"
            );
            std::fs::write(
                &changed,
                if included {
                    second.to_owned()
                } else {
                    format!("{options}{second}")
                },
            )
            .unwrap();
            let after = AlpmCatalogEpoch::observe().unwrap();
            assert_eq!(
                metadata,
                SyncDbEpoch::from_sync_dir(&sync).unwrap(),
                "database metadata is unchanged"
            );
            assert_eq!(
                soname_fixture_catalog(&db),
                database,
                "catalog reads preserve fixture bytes and metadata"
            );
            if included {
                assert_eq!(
                    std::fs::read(&conf).unwrap(),
                    top_level,
                    "only included file changed"
                );
            }
            assert_eq!(before.local, after.local, "local catalog did not change");
            println!(
                "[config-epoch-fixture] included={included} uid={} before={before:?} after={after:?}",
                nix::unistd::geteuid()
            );
            assert_ne!(
                before, after,
                "repository-order configuration change must invalidate catalog state"
            );
            assert_eq!(
                after,
                AlpmCatalogEpoch::observe().unwrap(),
                "new configuration is stable"
            );
        },
    );
}

#[derive(Debug, PartialEq)]
struct SonameFixtureEntry {
    path: PathBuf,
    contents: Option<Vec<u8>>,
    device: u64,
    inode: u64,
    length: u64,
    modified: SystemTime,
}

fn soname_fixture_catalog(path: &Path) -> Vec<SonameFixtureEntry> {
    let metadata = std::fs::symlink_metadata(path).expect("fixture metadata");
    let mut entries = vec![SonameFixtureEntry {
        path: path.to_path_buf(),
        contents: metadata
            .is_file()
            .then(|| std::fs::read(path).expect("fixture contents")),
        device: metadata.dev(),
        inode: metadata.ino(),
        length: metadata.len(),
        modified: metadata.modified().expect("fixture modification time"),
    }];
    if metadata.is_dir() {
        for entry in std::fs::read_dir(path).expect("fixture directory") {
            entries.extend(soname_fixture_catalog(
                &entry.expect("fixture directory entry").path(),
            ));
        }
    }
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    entries
}

pub(super) fn assert_distinct_soname_providers_have_one_orphan(
    test_name: &str,
    app_relation: &str,
) {
    if crate::config::Settings::rerun_test_unprivileged(test_name) {
        return;
    }
    println!(
        "[omg-count-fixture-identity] uid={} euid={} groups={:?}",
        nix::unistd::getuid().as_raw(),
        nix::unistd::geteuid().as_raw(),
        nix::unistd::getgroups().expect("read fixture supplementary groups")
    );
    if crate::core::testing::run_isolated_test(test_name) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "SONAME fixture must run unprivileged"
    );

    let temp = tempfile::TempDir::new().expect("SONAME fixture directory");
    let root = temp.path().join("root");
    let db_dir = root.join("var/lib/pacman");
    let local_dir = db_dir.join("local");
    std::fs::create_dir_all(&local_dir).expect("private local database");
    std::fs::create_dir_all(db_dir.join("sync")).expect("private sync directory");
    std::fs::write(local_dir.join("ALPM_DB_VERSION"), "9\n")
        .expect("real libalpm local database version");
    for (name, reason, relations) in [
        ("app", "0", app_relation),
        ("used", "1", "\n%PROVIDES%\nlib:libfoo.so.1\n"),
        ("unrelated", "1", "\n%PROVIDES%\nlib:libbar.so.1\n"),
    ] {
        let directory = local_dir.join(format!("{name}-1.0-1"));
        std::fs::create_dir_all(&directory).expect("private package directory");
        std::fs::write(
            directory.join("desc"),
            format!("%NAME%\n{name}\n\n%VERSION%\n1.0-1\n\n%REASON%\n{reason}\n{relations}"),
        )
        .expect("private package description");
    }

    let conf = temp.path().join("pacman.conf");
    std::fs::write(&conf, "[options]\n").expect("private pacman configuration");
    let cache_dir = temp.path().join("omg-cache");
    std::fs::create_dir_all(&cache_dir).expect("private OMG cache");
    let config_dir = temp.path().join("omg-config");
    std::fs::create_dir_all(&config_dir).expect("private OMG config");
    let database_before = soname_fixture_catalog(&db_dir);
    let configuration_before = soname_fixture_catalog(&conf);

    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            crate::core::paths::reset_test_overrides();
            crate::package_managers::alpm_direct::clear_alpm_cache();
        }
    }
    let _restore = Restore;
    crate::package_managers::alpm_direct::clear_alpm_cache();
    crate::core::paths::set_test_overrides(Some(root), Some(db_dir.clone()));
    temp_env::with_vars(
        [
            ("OMG_TEST_MODE", None),
            ("OMG_TEST_DISTRO", None),
            ("OMG_PACMAN_LOCAL_DIR", None),
            ("OMG_PACMAN_SYNC_DIR", None),
            ("HOME", Some(temp.path().to_str().unwrap())),
            ("XDG_CONFIG_HOME", Some(temp.path().to_str().unwrap())),
            ("OMG_CONFIG_DIR", Some(config_dir.to_str().unwrap())),
            (
                "OMG_PACMAN_CONF",
                Some(conf.to_str().expect("configuration path")),
            ),
            (
                "OMG_CACHE_DIR",
                Some(cache_dir.to_str().expect("cache path")),
            ),
        ],
        || {
            assert!(std::env::var_os("OMG_TEST_MODE").is_none());
            assert!(!crate::core::paths::test_mode());
            assert_eq!(
                crate::core::paths::pacman_local_dir_result().unwrap(),
                local_dir
            );
            assert_eq!(
                crate::core::paths::pacman_sync_dir_result().unwrap(),
                db_dir.join("sync")
            );
            assert_eq!(crate::core::paths::cache_dir(), cache_dir);
            assert_eq!(crate::core::paths::config_dir(), config_dir);
            let native =
                crate::package_managers::alpm_direct::get_counts().expect("real libalpm counts");
            assert_eq!(
                soname_fixture_catalog(&db_dir),
                database_before,
                "libalpm count reads must preserve the private database"
            );
            assert_eq!(soname_fixture_catalog(&conf), configuration_before);
            assert_eq!(native, (3, 1, 1), "native literal positive control");

            let fast = get_counts_fast().expect("real fast-path counts");
            assert_eq!(
                soname_fixture_catalog(&db_dir),
                database_before,
                "fast count reads must preserve the private database"
            );
            assert_eq!(soname_fixture_catalog(&conf), configuration_before);
            println!(
                "[omg-soname-fixture] test={test_name} uid={} test_mode=false native={native:?} fast={fast:?} expected=(3, 1, 1)",
                nix::unistd::geteuid()
            );
            assert_eq!(
                fast,
                (3, 1, 1),
                "distinct SONAME providers must leave unrelated as the only orphan"
            );
        },
    );
}
