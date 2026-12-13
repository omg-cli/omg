//! Keep tests selected by subprocesses, CI and the test audit at this module path.

mod disk_cache;
mod fixtures;
mod local_packages;
mod native_fixtures;
mod relations;
mod sync_archive;
mod sync_lookup;

use super::dependencies::{compute_required_names, health_relation, unsatisfied_dependencies};
use super::disk::{
    load_cache_from_disk_in, remove_cache_file, save_cache_to_disk, save_cache_to_disk_in,
};
use super::health::LocalHealthSnapshot;
use super::local::parse_local_desc;
use super::queries::package_is_ignored;
use super::records::require_package_version;
use super::*;
use alpm_types::Version;
use fixtures::{
    batch2_catalog_fixture, batch2_write_sync, check_local_db_consistency,
    create_private_cache_file, fixture_orphans, health_fixture, health_relation_missing,
    private_cache_tempdir, write_local_desc, write_sync_identity_fixture,
};
use native_fixtures::{
    assert_configuration_change_updates_catalog_epoch,
    assert_distinct_soname_providers_have_one_orphan,
};
use std::fs::{self, File};
use std::io::{Cursor, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::str::FromStr;

#[test]
#[serial_test::serial]
fn batch2_empty_configuration_is_empty_repository_universe() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::batch2_empty_configuration_is_empty_repository_universe",
        "",
        |db| {
            batch2_write_sync(&db.join("sync/unconfigured.db"), "99-1");
            assert!(check_updates_cached().unwrap().is_empty());
            assert_eq!(
                get_potential_aur_package_records()
                    .unwrap()
                    .into_iter()
                    .map(|package| package.name)
                    .collect::<Vec<_>>(),
                ["widget"]
            );
        },
    );
}

#[test]
#[serial_test::serial]
fn foreign_package_records_keep_identity_and_groups_across_cache_refresh() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::foreign_package_records_keep_identity_and_groups_across_cache_refresh",
        "",
        |db| {
            let desc = db.join("local/widget-1/desc");
            fs::write(
                &desc,
                "%NAME%\nwidget\n\n%VERSION%\n1-1\n\n%REASON%\n0\n\n%GROUPS%\nreviewed-group\n",
            )
            .expect("write original private package metadata");
            let held = get_potential_aur_package_records().expect("original foreign records");
            assert_eq!(held.len(), 1);
            assert_eq!(held[0].name, "widget");
            assert_eq!(held[0].version.to_string(), "1-1");
            assert_eq!(held[0].groups, ["reviewed-group"]);
            assert_eq!(
                get_potential_aur_package_records()
                    .unwrap()
                    .into_iter()
                    .map(|package| package.name)
                    .collect::<Vec<_>>(),
                ["widget"]
            );

            fs::write(
                &desc,
                "%NAME%\nwidget\n\n%VERSION%\n2-1\n\n%REASON%\n0\n\n%GROUPS%\nnew-group\n",
            )
            .expect("replace private package metadata");
            invalidate_caches().expect("refresh private package catalogs");
            let fresh = get_potential_aur_package_records().expect("refreshed foreign records");
            assert_eq!(fresh.len(), 1);
            assert_eq!(fresh[0].name, "widget");
            assert_eq!(fresh[0].version.to_string(), "2-1");
            assert_eq!(fresh[0].groups, ["new-group"]);
            assert_eq!(
                get_potential_aur_package_records()
                    .unwrap()
                    .into_iter()
                    .map(|package| package.name)
                    .collect::<Vec<_>>(),
                ["widget"]
            );

            assert_eq!(held[0].name, "widget");
            assert_eq!(held[0].version.to_string(), "1-1");
            assert_eq!(held[0].groups, ["reviewed-group"]);
        },
    );
}

#[test]
#[serial_test::serial]
fn batch2_native_search_respects_usage() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::batch2_native_search_respects_usage",
        "[hidden]\nUsage = Sync Upgrade\n[visible]\nUsage = Search\n",
        |db| {
            batch2_write_sync(&db.join("sync/hidden.db"), "9-1");
            batch2_write_sync(&db.join("sync/visible.db"), "2-1");
            let matches = crate::package_managers::alpm_direct::search_sync("widget").unwrap();
            assert_eq!(
                matches.len(),
                1,
                "search must exclude repositories without Search usage"
            );
            assert_eq!(matches[0].repo, "visible");
            assert_eq!(get_detailed_packages().unwrap()[0].repo, "visible");
        },
    );
}

#[test]
#[serial_test::serial]
fn batch2_unreadable_local_desc_rejects_installed_and_counts() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::batch2_unreadable_local_desc_rejects_installed_and_counts",
        "",
        |db| {
            use std::os::unix::fs::PermissionsExt;
            let desc = db.join("local/widget-1/desc");
            fs::set_permissions(&desc, fs::Permissions::from_mode(0o000)).unwrap();
            let installed = crate::package_managers::alpm_direct::is_installed_fast("widget");
            let counts = get_counts_fast();
            fs::set_permissions(&desc, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                installed.is_err(),
                "unreadable installed package cannot become absence"
            );
            assert!(
                counts.is_err(),
                "unreadable local metadata cannot produce complete counts"
            );
        },
    );
}

#[test]
#[serial_test::serial]
fn batch2_updates_choose_lower_eligible_repository() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::batch2_updates_choose_lower_eligible_repository",
        "[testing]\nUsage = Sync Search\n[stable]\n",
        |db| {
            batch2_write_sync(&db.join("sync/testing.db"), "9-1");
            batch2_write_sync(&db.join("sync/stable.db"), "2-1");
            let updates = check_updates_cached().unwrap();
            assert_eq!(updates.len(), 1);
            assert_eq!(
                updates[0].repo, "stable",
                "Upgrade must select first eligible repository"
            );
            assert_eq!(updates[0].new_version.to_string(), "2-1");
            assert_eq!(get_detailed_packages().unwrap()[0].repo, "testing");
            assert_eq!(get_sync_package("widget").unwrap().unwrap().repo, "stable");
            assert_eq!(check_updates_cached().unwrap()[0].repo, "stable");
            temp_env::with_var("OMG_TEST_MODE", Some("1"), || {
                let projected = crate::package_managers::alpm_ops::get_update_list()
                    .expect("cached native upgrades");
                assert_eq!(projected.len(), 1);
                assert_eq!(projected[0].name, "widget");
                assert_eq!(projected[0].repo, "stable");
                assert_eq!(projected[0].new_version, "2-1");
                assert_eq!(projected[0].architecture, None);
            });
        },
    );
}

#[test]
#[serial_test::serial]
fn batch2_missing_required_repository_rejects_updates_and_foreign() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::batch2_missing_required_repository_rejects_updates_and_foreign",
        "[core]\n[extra]\n",
        |db| {
            batch2_write_sync(&db.join("sync/core.db"), "2-1");
            let updates = check_updates_cached();
            assert!(
                updates.is_err(),
                "incomplete update catalog succeeded: {updates:?}"
            );
            let foreign = get_potential_aur_package_records();
            assert!(
                foreign.is_err(),
                "incomplete foreign catalog succeeded: {foreign:?}"
            );
            batch2_write_sync(&db.join("sync/extra.db"), "3-1");
            assert_eq!(check_updates_cached().unwrap()[0].repo, "core");
            assert!(get_potential_aur_package_records().unwrap().is_empty());
        },
    );
}

#[test]
#[serial_test::serial]
fn batch2_missing_ineligible_repository_allows_updates_but_not_foreign() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::batch2_missing_ineligible_repository_allows_updates_but_not_foreign",
        "[testing]\nUsage = Search\n[stable]\n",
        |db| {
            batch2_write_sync(&db.join("sync/stable.db"), "2-1");
            assert_eq!(check_updates_cached().unwrap()[0].repo, "stable");
            let foreign = get_potential_aur_package_records();
            assert!(
                foreign.is_err(),
                "foreign requires every configured repository: {foreign:?}"
            );
        },
    );
}

#[test]
#[serial_test::serial]
fn batch2_absent_sync_directory_does_not_block_local_only_queries() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::batch2_absent_sync_directory_does_not_block_local_only_queries",
        "[core]\n",
        |db| {
            fs::remove_dir(db.join("sync")).unwrap();
            assert!(get_local_package("widget").unwrap().is_some());
            assert!(
                check_updates_cached().is_err(),
                "absent sync directory is not a complete configured universe"
            );
        },
    );
}

#[test]
#[serial_test::serial]
fn batch2_corrupt_high_priority_sync_entry_is_not_absence() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::batch2_corrupt_high_priority_sync_entry_is_not_absence",
        "[first]\n[second]\n",
        |db| {
            batch2_write_sync(&db.join("sync/first.db"), "not a version!!!");
            batch2_write_sync(&db.join("sync/second.db"), "2-1");
            let result = check_updates_cached();
            assert!(
                result.is_err(),
                "corrupt first repository fell through: {result:?}"
            );
        },
    );
}

#[test]
#[serial_test::serial]
fn batch2_local_parse_rejects_observed_epoch_change() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::batch2_local_parse_rejects_observed_epoch_change",
        "",
        |db| {
            let desc = db.join("local/widget-1/desc");
            AFTER_LOCAL_PARSE.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    fs::write(desc, "%NAME%\nwidget\n\n%VERSION%\n22-1\n\n").unwrap();
                }));
            });
            let result = get_local_package("widget");
            assert!(
                result.is_err(),
                "changed local snapshot was returned: {result:?}"
            );
            assert_eq!(
                get_local_package("widget")
                    .unwrap()
                    .unwrap()
                    .version
                    .to_string(),
                "22-1"
            );
        },
    );
}

#[test]
#[serial_test::serial]
fn sync_cache_cannot_reuse_metadata_from_before_complete_stream_validation() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::sync_cache_cannot_reuse_metadata_from_before_complete_stream_validation",
        "[core]\n",
        |db| {
            let source = db.join("sync/core.db");
            batch2_write_sync(&source, "2-1");
            let mut damaged = fs::read(&source).unwrap();
            let checksum = damaged.len() - 8;
            damaged[checksum] ^= 1;
            fs::write(&source, damaged).unwrap();
            let old = DbCache {
                packages: vec![RepositoryPackages {
                    name: "core".to_owned(),
                    usage: RepoUsage::all(),
                    packages: Ok(HashMap::from([(
                        "widget".to_owned(),
                        SyncDbPackage {
                            name: "widget".to_owned(),
                            version: require_package_version("2-1").unwrap(),
                            repo: "core".to_owned(),
                            ..SyncDbPackage::default()
                        },
                    )])),
                }],
                last_modified: Some(
                    SyncDbEpoch::from_configured_sync_dir(&db.join("sync")).unwrap(),
                ),
                ..DbCache::default()
            };
            let original = bitcode::serialize(&old).unwrap();
            let cache_dir = paths::cache_dir();
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&cache_dir)
                .unwrap();
            create_private_cache_file(&cache_dir.join("sync_db_source_v3.bin"))
                .unwrap()
                .write_all(&original)
                .unwrap();
            assert!(
                check_updates_cached().is_err(),
                "an older derived cache must not bless a source whose compression checksum has never been checked"
            );
            assert_eq!(
                fs::read(paths::cache_dir().join("sync_db_source_v3.bin")).unwrap(),
                original
            );
        },
    );
}

#[test]
#[serial_test::serial]
fn older_caches_cannot_skip_descriptor_cardinality_validation() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::older_caches_cannot_skip_descriptor_cardinality_validation",
        "[core]\n",
        |db| {
            let sync_dir = db.join("sync");
            let sync = "%NAME%\nwidget\n\n%VERSION%\n2-1\n\n%NAME%\nwidget\n\n";
            write_sync_identity_fixture(&sync_dir.join("core.db"), &[("widget-2-1/desc", sync)]);
            let old_sync = DbCache {
                packages: vec![RepositoryPackages {
                    name: "core".into(),
                    usage: RepoUsage::ALL,
                    packages: Ok(HashMap::from([(
                        "widget".into(),
                        SyncDbPackage {
                            name: "widget".into(),
                            version: require_package_version("2-1").unwrap(),
                            repo: "core".into(),
                            ..SyncDbPackage::default()
                        },
                    )])),
                }],
                last_modified: Some(SyncDbEpoch::from_configured_sync_dir(&sync_dir).unwrap()),
                ..DbCache::default()
            };
            save_cache_to_disk(&old_sync, "sync_db_source_v4").unwrap();
            let error = check_updates_cached().expect_err("validate source before showing updates");
            assert!(format!("{error:#}").contains("Duplicate descriptor section %NAME%"));

            let local_dir = db.join("local");
            fs::write(
                local_dir.join("widget-1/desc"),
                "%NAME%\nwidget\n\n%VERSION%\n1-1\n\n%NAME%\nwidget\n\n",
            )
            .unwrap();
            let old_local = LocalDbCache {
                packages: HashMap::from([(
                    "widget".into(),
                    LocalDbPackage {
                        name: "widget".into(),
                        version: require_package_version("1-1").unwrap(),
                        ..LocalDbPackage::default()
                    },
                )]),
                last_modified: Some(LocalDbEpoch::from_local_dir(&local_dir).unwrap()),
                ..LocalDbCache::default()
            };
            save_cache_to_disk(&old_local, "local_db_source_v4").unwrap();
            let error =
                get_local_package("widget").expect_err("validate installed source metadata");
            assert!(format!("{error:#}").contains("Duplicate descriptor section %NAME%"));
        },
    );
}

#[test]
#[serial_test::serial]
fn installed_info_uses_source_metadata_instead_of_derived_cache() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::installed_info_uses_source_metadata_instead_of_derived_cache",
        "",
        |db| {
            fs::write(
                db.join("local/widget-1/desc"),
                "%NAME%\nwidget\n\n%VERSION%\n1-1\n\n%DESC%\nsource description\n\n",
            )
            .unwrap();
            assert_eq!(
                get_local_package("widget").unwrap().unwrap().desc,
                "source description"
            );
            write_lock(&LOCAL_DB_CACHE)
                .packages
                .get_mut("widget")
                .unwrap()
                .desc = "untrusted derived metadata".to_owned();
            let info = crate::package_managers::alpm_direct::get_package_info("widget")
                .unwrap()
                .unwrap();
            assert_eq!(info.description, "source description");
            save_cache_to_disk(&*read_lock(&LOCAL_DB_CACHE), LOCAL_CACHE_NAME).unwrap();
            *write_lock(&LOCAL_DB_CACHE) = LocalDbCache::default();
            assert_eq!(
                get_local_package("widget").unwrap().unwrap().desc,
                "untrusted derived metadata"
            );
            let info = crate::package_managers::alpm_direct::get_package_info("widget")
                .unwrap()
                .unwrap();
            assert_eq!(info.description, "source description");
        },
    );
}

#[test]
#[serial_test::serial]
fn cached_updates_preserve_installed_ignore_groups_across_disk_reuse() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::cached_updates_preserve_installed_ignore_groups_across_disk_reuse",
        "IgnoreGroup = pinned\n[core]\n",
        |db| {
            for (groups, expected) in [("pinned", 0), ("other", 1), ("misc\npinned", 0)] {
                fs::write(
                    db.join("local/widget-1/desc"),
                    format!(
                        "%NAME%\nwidget\n\n%VERSION%\n1-1\n\n%REASON%\n0\n\n%GROUPS%\n{groups}\n\n"
                    ),
                )
                .unwrap();
                batch2_write_sync(&db.join("sync/core.db"), "2-1");
                invalidate_caches().unwrap();
                assert_eq!(
                    check_updates_cached().unwrap().len(),
                    expected,
                    "groups {groups:?}"
                );
                *write_lock(&LOCAL_DB_CACHE) = LocalDbCache::default();
                *write_lock(&SYNC_DB_CACHE) = DbCache::default();
                assert_eq!(
                    check_updates_cached().unwrap().len(),
                    expected,
                    "disk groups {groups:?}"
                );
            }
        },
    );
}

#[test]
#[serial_test::serial]
fn cached_updates_do_not_reuse_group_unaware_local_cache() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::cached_updates_do_not_reuse_group_unaware_local_cache",
        "IgnoreGroup = pinned\n[core]\n",
        |db| {
            fs::write(
                db.join("local/widget-1/desc"),
                "%NAME%\nwidget\n\n%VERSION%\n1-1\n\n%REASON%\n0\n\n%GROUPS%\npinned\n\n",
            )
            .unwrap();
            batch2_write_sync(&db.join("sync/core.db"), "2-1");
            let legacy = LocalDbCache {
                packages: HashMap::from([(
                    "widget".to_owned(),
                    LocalDbPackage {
                        name: "widget".to_owned(),
                        version: Version::from_str("1-1").unwrap(),
                        ..LocalDbPackage::default()
                    },
                )]),
                last_modified: Some(LocalDbEpoch::from_local_dir(&db.join("local")).unwrap()),
                ..LocalDbCache::default()
            };
            let bytes = bitcode::serialize(&legacy).unwrap();
            let cache_dir = paths::cache_dir();
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&cache_dir)
                .unwrap();
            let old_path = cache_dir.join("local_db_source_v2.bin");
            create_private_cache_file(&old_path)
                .unwrap()
                .write_all(&bytes)
                .unwrap();
            assert!(
                check_updates_cached().unwrap().is_empty(),
                "old cache must not erase installed IgnoreGroup membership"
            );
            assert_eq!(fs::read(&old_path).unwrap(), bytes);
            assert!(cache_dir.join(format!("{LOCAL_CACHE_NAME}.bin")).is_file());
        },
    );
}

#[test]
#[serial_test::serial]
fn incompatible_cache_is_rebuilt_from_package_metadata() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::incompatible_cache_is_rebuilt_from_package_metadata",
        "[core]\n",
        |db| {
            fs::write(
                db.join("local/widget-1/desc"),
                "%NAME%\nwidget\n\n%VERSION%\n1-1\n\n%REASON%\n0\n\n",
            )
            .unwrap();
            batch2_write_sync(&db.join("sync/core.db"), "2-1");
            assert_eq!(check_updates_cached().unwrap().len(), 1);
            let path = paths::cache_dir().join(format!("{LOCAL_CACHE_NAME}.bin"));
            let mut unknown = fs::read(&path).unwrap();
            assert!(unknown.starts_with(b"OMGPDB\0\x01"));
            unknown[7] = 2;
            fs::write(&path, &unknown).unwrap();
            *write_lock(&LOCAL_DB_CACHE) = LocalDbCache::default();
            assert_eq!(check_updates_cached().unwrap().len(), 1);
            assert!(fs::read(&path).unwrap().starts_with(b"OMGPDB\0\x01"));
            load_cache_from_disk_in::<LocalDbCache>(&paths::cache_dir(), LOCAL_CACHE_NAME).unwrap();
        },
    );
}

#[test]
#[serial_test::serial]
fn batch3_cached_updates_reject_nul_before_native_comparison() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::batch3_cached_updates_reject_nul_before_native_comparison",
        "[core]\n",
        |db| {
            for (installed, available) in [("1\0-1", "0:2-1"), ("1-1", "0:2\0-1")] {
                fs::write(
                    db.join("local/widget-1/desc"),
                    format!("%NAME%\nwidget\n\n%VERSION%\n{installed}\n\n%REASON%\n0\n"),
                )
                .unwrap();
                batch2_write_sync(&db.join("sync/core.db"), available);
                invalidate_caches().unwrap();
                let error =
                    check_updates_cached().expect_err("malformed versions must fail closed");
                assert!(
                    format!("{error:#}").contains("Invalid package version"),
                    "installed {installed:?}, available {available:?}: {error:#}"
                );
            }
        },
    );
}

#[test]
#[serial_test::serial]
fn batch2_cached_updates_preserve_optional_epoch_and_release_semantics() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::batch2_cached_updates_preserve_optional_epoch_and_release_semantics",
        "[core]\n",
        |db| {
            for (installed, available, expected_count) in [
                ("0:2.0-1", "3.0-1", 1),
                ("3.0-1", "0:2.0-1", 0),
                ("0:1.0-1", "1.0-1", 0),
                ("1.0-1", "0:1.0-1", 0),
                ("2.0-1", "0:3.0-1", 1),
                ("0:3.0-1", "2.0-1", 0),
                ("9.0-1", "1:1.0-1", 1),
                ("1:1.0-1", "0:9.0-1", 0),
                ("1.0", "1.0-1", 0),
                ("1.0-1", "1.0", 0),
                ("1.0", "2.0-1", 1),
                ("2.0-1", "1.0", 0),
                ("1.0-1", "2.0", 1),
                ("2.0", "1.0-1", 0),
            ] {
                fs::write(
                    db.join("local/widget-1/desc"),
                    format!("%NAME%\nwidget\n\n%VERSION%\n{installed}\n\n%REASON%\n0\n"),
                )
                .unwrap();
                batch2_write_sync(&db.join("sync/core.db"), available);
                invalidate_caches().unwrap();

                let result = check_updates_cached();
                if !available.contains('-') {
                    assert!(
                        result.is_err(),
                        "a sync archive without a release has no native package identity"
                    );
                    assert_eq!(
                        usize::from(
                            crate::package_managers::types::compare_versions(
                                &Version::from_str(installed).unwrap(),
                                &Version::from_str(available).unwrap(),
                            )
                            .is_lt()
                        ),
                        expected_count,
                        "standalone version semantics remain valid for {installed} / {available}"
                    );
                    continue;
                }
                let updates = result.unwrap();
                assert_eq!(
                    updates.len(),
                    expected_count,
                    "installed {installed}, available {available}: {updates:?}"
                );
                for update in updates {
                    assert_eq!(update.name, "widget");
                    assert_eq!(
                        update.old_version.to_string(),
                        installed.strip_prefix("0:").unwrap_or(installed)
                    );
                    assert_eq!(
                        update.new_version.to_string(),
                        available.strip_prefix("0:").unwrap_or(available)
                    );
                    assert_eq!(update.repo, "core");
                }
            }
        },
    );
}

/// Regression for ARCH-N1: `alpm_types::Version`'s `Ord` impl unwraps
/// `parse::<usize>()` on numeric segments above `usize::MAX` and panics
/// inside comparators reached from `check_updates_cached`. Ordering must
/// route through `compare_versions`, stay deterministic, and preserve
/// the upstream ordering for valid versions that fit in `usize`.
#[test]
fn version_comparison_with_overflow_numeric_segment_does_not_panic() {
    use std::cmp::Ordering;

    let huge = crate::package_managers::parse_version_or_zero("1.18446744073709551616-1");
    let one = crate::package_managers::parse_version_or_zero("1.0-1");
    let compare = |a: &alpm_types::Version, b: &alpm_types::Version| {
        crate::package_managers::types::compare_versions(a, b)
    };

    // Deterministic and antisymmetric on both sides of the overflow.
    assert_eq!(compare(&huge, &one), Ordering::Greater);
    assert_eq!(compare(&one, &huge), Ordering::Less);
    assert_eq!(compare(&huge, &one), compare(&huge, &one));
    assert_eq!(compare(&huge, &huge), Ordering::Equal);

    // Versions without overflowing segments must keep the exact
    // upstream ordering (the helper must be a pure passthrough there).
    let battery = ["1.0-1", "2.0", "1:2.3.4-5", "10.1-2", "1.10", "1.9"];
    for a in battery {
        for b in battery {
            let va = crate::package_managers::parse_version_or_zero(a);
            let vb = crate::package_managers::parse_version_or_zero(b);
            assert_eq!(compare(&va, &vb), va.cmp(&vb), "{a} vs {b}");
        }
    }
}

#[test]
fn sync_catalog_remains_readable_when_worker_creation_is_refused() {
    const TEST: &str = "package_managers::pacman_db::db::tests::sync_catalog_remains_readable_when_worker_creation_is_refused";
    if crate::config::Settings::rerun_test_unprivileged(TEST) {
        return;
    }
    if std::env::var_os("OMG_SYNC_THREAD_LIMIT_FIXTURE").is_some() {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
        assert!(
            !nix::unistd::Uid::current().is_root(),
            "run resource-limit checks with the unprivileged fixture runner"
        );
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("core.db");
        write_sync_identity_fixture(
            &path,
            &[("helper-1-1/desc", "%NAME%\nhelper\n\n%VERSION%\n1-1\n")],
        );
        let saved = getrlimit(Resource::Nproc);
        setrlimit(
            Resource::Nproc,
            Rlimit {
                current: Some(0),
                maximum: saved.maximum,
            },
        )
        .expect("restrict only the fixture process's worker creation");
        let parsed = std::panic::catch_unwind(|| parse_sync_db(&path, "core"));
        setrlimit(Resource::Nproc, saved).expect("restore fixture process limit");
        let packages = parsed
            .expect("worker creation failure must not panic")
            .expect("metadata must remain readable without workers");
        assert_eq!(packages["helper"].version.to_string(), "1-1");
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "package_managers::pacman_db::db::tests::sync_catalog_remains_readable_when_worker_creation_is_refused",
            "--nocapture",
        ])
        .env("OMG_SYNC_THREAD_LIMIT_FIXTURE", "1")
        .output()
        .expect("isolated resource-limit fixture");
    assert!(output.status.success(), "{output:?}");
}

#[test]
#[serial_test::serial]
fn sync_archive_identity_does_not_reuse_unvalidated_legacy_cache() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::sync_archive_identity_does_not_reuse_unvalidated_legacy_cache",
        "[core]\n",
        |db| {
            write_sync_identity_fixture(
                &db.join("sync/core.db"),
                &[("actual-1-1/desc", "%NAME%\nother\n\n%VERSION%\n1-1\n")],
            );
            let legacy = DbCache {
                packages: vec![RepositoryPackages {
                    name: "core".to_owned(),
                    usage: RepoUsage::ALL,
                    packages: Ok(HashMap::from([(
                        "widget".to_owned(),
                        SyncDbPackage {
                            name: "widget".to_owned(),
                            repo: "core".to_owned(),
                            version: Version::from_str("2-1").unwrap(),
                            ..SyncDbPackage::default()
                        },
                    )])),
                }],
                last_modified: Some(
                    SyncDbEpoch::from_configured_sync_dir(&db.join("sync")).unwrap(),
                ),
                ..DbCache::default()
            };
            save_cache_to_disk_in(&legacy, &paths::cache_dir(), "sync_db_source_v2").unwrap();
            assert!(
                check_updates_cached().is_err(),
                "old cache must not conceal inconsistent source identities"
            );
        },
    );
}

#[test]
fn sync_database_fifo_is_refused_without_waiting_for_a_writer() {
    const TEST: &str = "package_managers::pacman_db::db::tests::sync_database_fifo_is_refused_without_waiting_for_a_writer";
    if crate::core::testing::run_isolated_test_with_timeout(TEST, std::time::Duration::from_secs(1))
    {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("core.db");
    nix::unistd::mkfifo(
        &path,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .expect("create the nonregular repository database fixture");
    let error = parse_sync_db(&path, "core").expect_err("reject a FIFO with no writer");
    assert!(format!("{error:#}").contains("regular"));
}

/// Regression: the compression-format probe must rewind the stream before
/// handing it to a decoder. It previously consumed the first 4 bytes, so
/// every real sync database failed to parse ("invalid gzip header" /
/// "zstd init: BadMagicNumber").
#[test]
fn parse_sync_db_handles_gzip_and_zstd_after_magic_probe() {
    let temp = tempfile::TempDir::new().unwrap();

    // Modeled on a real core.db desc entry (single-percent sections).
    let desc = b"%FILENAME%\nbash-5.3.15-1-x86_64.pkg.tar.zst\n\n\
%NAME%\nbash\n\n\
%BASE%\nbash\n\n\
%VERSION%\n5.3.15-1\n\n\
%DESC%\nThe GNU Bourne Again shell\n\n\
%CSIZE%\n150821\n\n\
%ISIZE%\n353496\n\n\
%SHA256SUM%\ndca9ec50cf51243b86a67367a55e78b1851d31240b1edaf9c011f8511765d999\n\n\
%URL%\nhttps://www.gnu.org/software/bash/\n\n\
%LICENSE%\nGPL-3.0-or-later\n\n\
%ARCH%\nx86_64\n\n\
%BUILDDATE%\n1700000000\n\n\
%PACKAGER%\nArch Linux <archlinux@archlinux.org>\n\n";

    let build_tar = || -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(desc.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "bash-5.3.15-1/desc", &desc[..])
            .unwrap();
        tar.into_inner().unwrap()
    };
    let raw = build_tar();

    let mut gzip_bytes = Vec::new();
    flate2::write::GzEncoder::new(&mut gzip_bytes, flate2::Compression::fast())
        .write_all(&raw)
        .unwrap();
    let gzip_path = temp.path().join("core.db");
    std::fs::write(&gzip_path, &gzip_bytes).unwrap();
    let parsed = parse_sync_db(&gzip_path, "core").expect("gzip db must parse after probe");
    assert!(
        parsed.contains_key("bash"),
        "bash must be found, got keys {:?}",
        parsed.keys()
    );

    let zstd_bytes = zstd::stream::encode_all(&raw[..], 3).unwrap();
    let mut xz_bytes = Vec::new();
    lzma_rs::xz_compress(&mut Cursor::new(&raw), &mut xz_bytes).unwrap();
    let mut lz4_encoder = lz4_flex::frame::FrameEncoder::new(Vec::new());
    lz4_encoder.write_all(&raw).unwrap();
    let lz4_bytes = lz4_encoder.finish().unwrap();
    let mut bzip2 = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
    bzip2.write_all(&raw).unwrap();
    let bzip2_bytes = bzip2.finish().unwrap();

    for (name, bytes) in [
        ("bzip2", bzip2_bytes),
        ("zstd", zstd_bytes),
        ("xz", xz_bytes),
        ("lz4", lz4_bytes),
        ("raw tar", raw),
    ] {
        let path = temp.path().join(format!("{name}.db"));
        std::fs::write(&path, bytes).unwrap();
        let parsed = parse_sync_db(&path, "custom")
            .unwrap_or_else(|error| panic!("{name} db must parse: {error:#}"));
        assert!(parsed.contains_key("bash"), "{name} db omitted bash");
    }

    let unknown = temp.path().join("unknown.db");
    std::fs::write(&unknown, b"not an archive").unwrap();
    let error = parse_sync_db(&unknown, "unknown").unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Unsupported pacman database compression")
    );
}

#[test]
fn parse_sync_db_accepts_sha256_checked_xz() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("fixture.db");
    std::fs::write(
        &path,
        include_bytes!("../../../../tests/data/xz-subset/pacman-sync-sha256.db.xz"),
    )
    .expect("write repository database");
    let packages = parse_sync_db(&path, "fixture").expect("decode SHA-256 checked database");
    assert_eq!(packages.len(), 1);
    assert_eq!(packages["fixture"].name, "fixture");
}

#[test]
fn malformed_sync_package_rejects_incomplete_repository() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("custom.db");
    let invalid = b"%NAME%\nbroken\n\n%VERSION%\nnot a version!!!\n\n";
    let valid = b"%NAME%\ngood\n\n%VERSION%\n1.0-1\n\n";

    let mut tar = tar::Builder::new(Vec::new());
    for (entry_path, content) in [
        ("broken-1/desc", invalid.as_slice()),
        ("good-1.0-1/desc", valid.as_slice()),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, entry_path, content).unwrap();
    }
    let raw = tar.into_inner().unwrap();
    let mut compressed = Vec::new();
    {
        let mut encoder =
            flate2::write::GzEncoder::new(&mut compressed, flate2::Compression::fast());
        encoder.write_all(&raw).unwrap();
        encoder.finish().unwrap();
    }
    std::fs::write(&path, compressed).unwrap();

    let error = parse_sync_db(&path, "custom").unwrap_err();
    assert_eq!(
        error.to_string(),
        "Malformed desc broken-1/desc from repository custom"
    );
    assert!(format!("{error:#}").contains("broken-1/desc"));
    assert!(format!("{error:#}").contains("Invalid package version"));
}

#[test]
fn oversized_sync_and_local_desc_are_rejected_before_materialization() {
    let temp = tempfile::tempdir().unwrap();
    let oversized = vec![b'a'; MAX_DESC_BYTES as usize + 1];
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(oversized.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, "oversized-1/desc", oversized.as_slice())
        .unwrap();
    let raw = tar.into_inner().unwrap();
    let mut compressed = Vec::new();
    flate2::write::GzEncoder::new(&mut compressed, flate2::Compression::fast())
        .write_all(&raw)
        .unwrap();
    let sync_path = temp.path().join("oversized.db");
    std::fs::write(&sync_path, compressed).unwrap();
    assert!(
        format!("{:#}", parse_sync_db(&sync_path, "oversized").unwrap_err())
            .contains("desc exceeds")
    );

    let local_path = temp.path().join("desc");
    std::fs::write(&local_path, oversized).unwrap();
    assert!(format!("{:#}", parse_local_desc(&local_path).unwrap_err()).contains("desc exceeds"));
}

#[test]
fn cached_update_filters_honour_ignored_packages_and_groups() {
    let mut package = SyncDbPackage {
        name: "linux".to_string(),
        groups: vec!["kernel".to_string()],
        ..SyncDbPackage::default()
    };
    let packages = compile_package_patterns(&["linux".to_string()], "IgnorePkg").unwrap();
    let groups = compile_package_patterns(&["kernel".to_string()], "IgnoreGroup").unwrap();
    let none = compile_package_patterns(&[], "empty").unwrap();
    assert!(package_is_ignored(
        &package.name,
        &package.groups,
        &packages,
        &none
    ));
    assert!(package_is_ignored(
        &package.name,
        &package.groups,
        &none,
        &groups
    ));
    let base = compile_package_patterns(&["base".to_string()], "IgnoreGroup").unwrap();
    assert!(!package_is_ignored(
        &package.name,
        &package.groups,
        &none,
        &base
    ));

    package.name = "linux-zen".to_string();
    package.groups = vec!["kernel-zen".to_string()];
    let packages = compile_package_patterns(&["linux-*".to_string()], "IgnorePkg").unwrap();
    let groups = compile_package_patterns(&["kernel-*".to_string()], "IgnoreGroup").unwrap();
    assert!(package_is_ignored(
        &package.name,
        &package.groups,
        &packages,
        &none
    ));
    assert!(package_is_ignored(
        &package.name,
        &package.groups,
        &none,
        &groups
    ));
}

#[test]
#[serial_test::serial]
fn sync_database_order_follows_pacman_configuration() {
    if crate::core::testing::run_isolated_test(
        "package_managers::pacman_db::db::tests::sync_database_order_follows_pacman_configuration",
    ) {
        return;
    }
    if crate::config::Settings::rerun_test_unprivileged(
        "package_managers::pacman_db::db::tests::sync_database_order_follows_pacman_configuration",
    ) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "caller path fixture must not run as root"
    );
    let temp_dir = tempfile::tempdir().unwrap();
    std::fs::write(temp_dir.path().join("core.db"), b"core").unwrap();
    std::fs::write(temp_dir.path().join("custom.db"), b"custom").unwrap();
    let config = temp_dir.path().join("pacman.conf");
    std::fs::write(
        &config,
        "[options]\n[custom]\nServer = https://custom.example/$repo/$arch\n[core]\nServer = https://core.example/$repo/$arch\n",
    )
    .unwrap();

    temp_env::with_var("OMG_PACMAN_CONF", Some(config.as_os_str()), || {
        let names = collect_sync_db_paths(temp_dir.path())
            .unwrap()
            .into_iter()
            .map(|(_, name)| name)
            .collect::<Vec<_>>();
        assert_eq!(names, ["custom", "core"]);
    });
    println!(
        "[omg-config-fixture] test=package_managers::pacman_db::db::tests::sync_database_order_follows_pacman_configuration uid={}",
        nix::unistd::geteuid()
    );
}

#[test]
#[serial_test::serial]
fn test_collect_sync_db_paths_excludes_sig_files() {
    if crate::core::testing::run_isolated_test(
        "package_managers::pacman_db::db::tests::test_collect_sync_db_paths_excludes_sig_files",
    ) {
        return;
    }
    if crate::config::Settings::rerun_test_unprivileged(
        "package_managers::pacman_db::db::tests::test_collect_sync_db_paths_excludes_sig_files",
    ) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "caller path fixture must not run as root"
    );
    let temp_dir = tempfile::TempDir::new().unwrap();
    let config = temp_dir.path().join("pacman.conf");
    std::fs::write(
        &config,
        "[options]\n[core]\nServer = https://core.example/$repo/$arch\n[extra]\nServer = https://extra.example/$repo/$arch\n[custom-repo]\nServer = https://custom.example/$repo/$arch\n",
    )
    .unwrap();

    std::fs::write(temp_dir.path().join("core.db"), b"dummy").unwrap();
    std::fs::write(temp_dir.path().join("core.db.sig"), b"signature").unwrap();
    std::fs::write(temp_dir.path().join("extra.db"), b"dummy").unwrap();
    std::fs::write(temp_dir.path().join("extra.db.sig"), b"signature").unwrap();
    std::fs::write(temp_dir.path().join("custom-repo.db"), b"dummy").unwrap();
    std::fs::write(temp_dir.path().join("custom-repo.db.sig"), b"signature").unwrap();
    std::fs::write(temp_dir.path().join("not-a-db.txt"), b"text").unwrap();

    let db_paths = temp_env::with_var("OMG_PACMAN_CONF", Some(config.as_os_str()), || {
        collect_sync_db_paths(temp_dir.path()).unwrap()
    });

    let collected_names: Vec<_> = db_paths
        .iter()
        .map(|(path, _)| path.file_name().unwrap().to_str().unwrap())
        .collect();

    assert!(
        collected_names.contains(&"core.db"),
        "Should include core.db"
    );
    assert!(
        collected_names.contains(&"extra.db"),
        "Should include extra.db"
    );
    assert!(
        collected_names.contains(&"custom-repo.db"),
        "Should include custom-repo.db"
    );
    assert!(
        !collected_names.contains(&"core.db.sig"),
        "Should NOT include .sig files"
    );
    assert!(
        !collected_names.contains(&"extra.db.sig"),
        "Should NOT include .sig files"
    );
    assert!(
        !collected_names.contains(&"custom-repo.db.sig"),
        "Should NOT include .sig files"
    );
    assert!(
        !collected_names.contains(&"not-a-db.txt"),
        "Should NOT include non-.db files"
    );
    println!(
        "[omg-config-fixture] test=package_managers::pacman_db::db::tests::test_collect_sync_db_paths_excludes_sig_files uid={}",
        nix::unistd::geteuid()
    );
}

#[test]
fn test_collect_sync_db_paths_missing_dir_is_empty() {
    let missing = tempfile::TempDir::new()
        .unwrap()
        .path()
        .join("does-not-exist");
    let db_paths = collect_sync_db_paths(&missing).unwrap();
    assert!(db_paths.is_empty());
}

#[cfg(unix)]
#[test]
#[serial_test::serial]
fn test_collect_sync_db_paths_unreadable_dir_errors() {
    if crate::core::testing::run_isolated_test(
        "package_managers::pacman_db::db::tests::test_collect_sync_db_paths_unreadable_dir_errors",
    ) {
        return;
    }
    if crate::config::Settings::rerun_test_unprivileged(
        "package_managers::pacman_db::db::tests::test_collect_sync_db_paths_unreadable_dir_errors",
    ) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "permission fixture must not run as root"
    );
    let config_dir = tempfile::TempDir::new().unwrap();
    let config = config_dir.path().join("pacman.conf");
    std::fs::write(
        &config,
        "[options]\n[core]\nServer = https://core.example/$repo/$arch\n",
    )
    .unwrap();
    let temp_dir = tempfile::TempDir::new().unwrap();
    let original = std::fs::metadata(temp_dir.path()).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o000)).unwrap();
    let denied =
        std::fs::read_dir(temp_dir.path()).expect_err("fixture must enforce permission denial");
    assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
    println!(
        "[omg-permission-fixture] test=package_managers::pacman_db::db::tests::test_collect_sync_db_paths_unreadable_dir_errors uid={} errno=PermissionDenied",
        nix::unistd::geteuid()
    );
    let result = temp_env::with_var("OMG_PACMAN_CONF", Some(config.as_os_str()), || {
        collect_sync_db_paths(temp_dir.path())
    });
    std::fs::set_permissions(temp_dir.path(), original).expect("restore fixture permissions");
    let error = result.expect_err("unreadable sync dir must fail closed");
    assert!(
        error.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
        "production must retain the permission denial: {error:#}"
    );
}

#[test]
fn local_identity_missing_dir_is_absent() {
    let missing = tempfile::TempDir::new()
        .unwrap()
        .path()
        .join("does-not-exist");
    assert_eq!(
        LocalDbEpoch::from_local_dir(&missing).unwrap(),
        LocalDbEpoch::UNIX_EPOCH
    );
}

#[test]
fn test_parse_local_db_missing_dir_is_empty() {
    let missing = tempfile::TempDir::new()
        .unwrap()
        .path()
        .join("does-not-exist");
    let packages = parse_local_db(&missing).unwrap();
    assert!(packages.is_empty());
}

#[test]
#[cfg(unix)]
fn inaccessible_local_database_is_not_an_empty_catalog() {
    use std::os::unix::fs::PermissionsExt;
    const TEST: &str = "package_managers::pacman_db::db::tests::inaccessible_local_database_is_not_an_empty_catalog";
    if crate::config::Settings::rerun_test_unprivileged(TEST) {
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let parent = directory.path().join("blocked");
    let local = parent.join("local");
    fs::create_dir_all(&local).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o000)).unwrap();
    let result = parse_local_db(&local);
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    let error =
        result.expect_err("an inaccessible local database must not become an empty catalog");
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert!(format!("{error:#}").contains(&local.display().to_string()));
}

#[test]
fn test_parse_local_desc_invalid_version_errors() {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let pkg_dir = temp_dir.path().join("vim-bad");
    std::fs::create_dir(&pkg_dir).unwrap();
    std::fs::write(
        pkg_dir.join("desc"),
        "%NAME%\nvim\n\n%VERSION%\nnot a version!!!\n\n%DESC%\nVi Improved\n",
    )
    .unwrap();
    let error = parse_local_db(temp_dir.path()).unwrap_err();
    assert!(format!("{error:#}").contains("Invalid package version"));
}

#[test]
fn sync_identity_missing_directory_is_absent() {
    let missing = tempfile::TempDir::new()
        .unwrap()
        .path()
        .join("does-not-exist");
    let identity = SyncDbEpoch::from_sync_dir(&missing).unwrap();
    assert_eq!(identity, SyncDbEpoch::UNIX_EPOCH);
}

#[test]
#[ignore = "bounded filesystem metadata benchmark; run optimized with --ignored --nocapture"]
fn local_identity_scan_benchmark() -> Result<()> {
    for packages in [100, 1_000, 3_000] {
        let directory = tempfile::tempdir()?;
        for number in 0..packages {
            let package = directory.path().join(format!("fixture-{number}-1"));
            fs::create_dir(&package)?;
            for name in ["desc", "files", "mtree"] {
                fs::write(package.join(name), b"synthetic metadata")?;
            }
        }
        let expected = LocalDbEpoch::from_local_dir(directory.path())?;
        let mut micros = Vec::new();
        for _ in 0..7 {
            let start = std::time::Instant::now();
            let observed = LocalDbEpoch::from_local_dir(directory.path())?;
            micros.push(start.elapsed().as_micros());
            assert_eq!(observed, expected);
            std::hint::black_box(observed);
        }
        println!(
            "LOCAL_SCAN {}",
            serde_json::json!({
                "packages": packages, "files_per_package": 3, "microseconds": micros,
                "cache_state": "one warmup; OS cache not flushed"
            })
        );
    }
    Ok(())
}

#[test]
fn local_identity_tracks_package_symlinks_and_file_removal() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let local = directory.path().join("local");
    let target = directory.path().join("package");
    fs::create_dir(&local)?;
    fs::create_dir(&target)?;
    fs::write(target.join("desc"), b"metadata")?;
    std::os::unix::fs::symlink(&target, local.join("demo-1"))?;
    let before = LocalDbEpoch::from_local_dir(&local)?;
    assert_eq!(before, LocalDbEpoch::from_local_dir(&local)?);
    fs::remove_file(target.join("desc"))?;
    let after = LocalDbEpoch::from_local_dir(&local)?;
    assert_ne!(before, after);
    assert!(!is_cache_reusable(Some(before), after, true, None));
    fs::remove_dir(&target)?;
    assert!(LocalDbEpoch::from_local_dir(&local).is_err());
    Ok(())
}

#[test]
fn local_identity_detects_desc_edits_without_root_changes() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let package = directory.path().join("demo-1");
    fs::create_dir(&package)?;
    let desc = package.join("desc");
    fs::write(&desc, b"%REASON%\n0\n")?;
    let root_mtime = fs::metadata(directory.path())?.modified()?;
    let before = LocalDbEpoch::from_local_dir(directory.path())?;
    fs::write(&desc, b"%REASON%\n1\n")?;
    File::open(&desc)?.set_times(fs::FileTimes::new().set_modified(SystemTime::UNIX_EPOCH))?;
    assert_eq!(fs::metadata(directory.path())?.modified()?, root_mtime);
    assert_ne!(
        before,
        LocalDbEpoch::from_local_dir(directory.path())?,
        "desc changes must invalidate the local source identity"
    );
    Ok(())
}

#[test]
fn catalog_load_preserves_stable_values_and_observation_failures() -> Result<()> {
    let epoch = AlpmCatalogEpoch::UNIX_EPOCH;
    let (value, observed) = AlpmCatalogEpoch::load_stable(|| Ok(epoch), || Ok("snapshot"))?;
    assert_eq!((value, observed), ("snapshot", epoch));
    let called = std::cell::Cell::new(false);
    let result = AlpmCatalogEpoch::load_stable(
        || anyhow::bail!("observation unavailable"),
        || {
            called.set(true);
            Ok(())
        },
    );
    assert!(result.is_err());
    assert!(
        !called.get(),
        "do not initialize when the initial observation fails"
    );
    let mut observations = 0;
    let result = AlpmCatalogEpoch::load_stable(
        || {
            observations += 1;
            if observations == 1 {
                Ok(epoch)
            } else {
                anyhow::bail!("source disappeared")
            }
        },
        || Ok("unpublishable"),
    );
    assert!(result.is_err());
    assert_eq!(observations, 2);
    Ok(())
}

#[test]
fn catalog_load_rejects_changes_during_construction() -> Result<()> {
    struct Probe<'a>(&'a std::cell::Cell<bool>);
    impl Drop for Probe<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }
    let directory = tempfile::tempdir()?;
    let database = directory.path().join("core.db");
    fs::write(&database, b"old")?;
    let dropped = std::cell::Cell::new(false);
    let result = AlpmCatalogEpoch::load_stable(
        || {
            Ok(AlpmCatalogEpoch {
                sync: SyncDbEpoch::from_sync_dir(directory.path())?,
                local: LocalDbEpoch::UNIX_EPOCH,
            })
        },
        || {
            fs::write(&database, b"new generation")?;
            Ok(Probe(&dropped))
        },
    );
    assert!(
        result.is_err(),
        "a load must not be tagged with a later source identity"
    );
    assert!(dropped.get(), "discard the unpublished loaded resource");
    Ok(())
}

#[test]
fn sync_identity_detects_changes_hidden_by_a_future_timestamp() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let future = directory.path().join("core.db");
    let changed = directory.path().join("extra.db");
    fs::write(&future, b"future")?;
    fs::write(&changed, b"before")?;
    File::open(&future)?.set_times(
        fs::FileTimes::new().set_modified(SystemTime::now() + std::time::Duration::from_hours(24)),
    )?;
    File::open(&changed)?.set_times(
        fs::FileTimes::new()
            .set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(10)),
    )?;
    let before = SyncDbEpoch::from_sync_dir(directory.path())?;
    fs::write(&changed, b"after!")?;
    File::open(&changed)?.set_times(
        fs::FileTimes::new()
            .set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(20)),
    )?;
    let after = SyncDbEpoch::from_sync_dir(directory.path())?;
    assert_ne!(
        before, after,
        "a future-dated neighbor must not mask source changes"
    );
    Ok(())
}

#[test]
fn sync_identity_detects_replacement_with_preserved_mtime() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("core.db");
    fs::write(&path, b"before")?;
    let mtime = fs::metadata(&path)?.modified()?;
    let before = SyncDbEpoch::from_sync_dir(directory.path())?;
    assert_eq!(before, SyncDbEpoch::from_sync_dir(directory.path())?);
    let replacement = directory.path().join("replacement");
    fs::write(&replacement, b"after!")?;
    File::open(&replacement)?.set_times(fs::FileTimes::new().set_modified(mtime))?;
    fs::rename(&replacement, &path)?;
    let after = SyncDbEpoch::from_sync_dir(directory.path())?;
    assert_ne!(before, after);
    assert!(!is_cache_reusable(
        Some(before),
        after,
        true,
        Some(SystemTime::now())
    ));
    assert!(is_cache_reusable(
        Some(after),
        after,
        true,
        Some(SystemTime::now())
    ));
    Ok(())
}

#[test]
fn sync_identity_tracks_symlink_targets_and_rejects_dangling_links() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let sync = directory.path().join("sync");
    fs::create_dir(&sync)?;
    let target = directory.path().join("target.db");
    fs::write(&target, b"one")?;
    std::os::unix::fs::symlink(&target, sync.join("core.db"))?;
    let before = SyncDbEpoch::from_sync_dir(&sync)?;
    fs::write(&target, b"different size")?;
    assert_ne!(before, SyncDbEpoch::from_sync_dir(&sync)?);
    fs::remove_file(&target)?;
    assert!(SyncDbEpoch::from_sync_dir(&sync).is_err());
    Ok(())
}

#[test]
fn sync_identity_cache_uses_versioned_namespace() -> Result<()> {
    let directory = private_cache_tempdir()?;
    let cache = DbCache {
        last_modified: Some(SyncDbEpoch::from_sync_dir(directory.path())?),
        ..DbCache::default()
    };
    for name in ["sync_db_source_v5.bin", "local_db_source_v6.bin"] {
        fs::write(directory.path().join(name), b"unframed cache")?;
    }
    fs::write(directory.path().join("sync_db.bin"), b"legacy cache")?;
    fs::write(
        directory.path().join("sync_db_source_v4.bin"),
        b"older derived cache",
    )
    .expect("write the previous cache namespace sentinel");
    save_cache_to_disk_in(&cache, directory.path(), SYNC_CACHE_NAME)?;
    let decoded: DbCache = load_cache_from_disk_in(directory.path(), SYNC_CACHE_NAME)?;
    assert_eq!(decoded.last_modified, cache.last_modified);
    save_cache_to_disk_in(&LocalDbCache::default(), directory.path(), LOCAL_CACHE_NAME)?;
    for name in ["sync_db_source_v5.bin", "local_db_source_v6.bin"] {
        assert_eq!(fs::read(directory.path().join(name))?, b"unframed cache");
    }
    assert_eq!(
        fs::read(directory.path().join("sync_db_source_v4.bin"))?,
        b"older derived cache"
    );
    assert_eq!(
        fs::read(directory.path().join("sync_db.bin"))?,
        b"legacy cache"
    );
    Ok(())
}

#[test]
fn invalidate_derived_cache_files_removes_live_and_legacy_names() -> Result<()> {
    let directory = tempfile::tempdir()?;
    for name in [
        "sync_db_source_v6.bin",
        "sync_db_source_v5.bin",
        "sync_db_source_v4.bin",
        "sync_db_source_v3.bin",
        "sync_db_source_v2.bin",
        "local_db_source_v7.bin",
        "local_db_source_v6.bin",
        "local_db_source_v5.bin",
        "local_db_source_v4.bin",
        "local_db_source_v3.bin",
        "local_db_source_v2.bin",
        "sync_db_source_v1.bin",
        "local_db_source_v1.bin",
        "sync_db.bin",
        "local_db_rdeps.bin",
        "local_db.bin",
        "unrelated.bin",
    ] {
        fs::write(directory.path().join(name), b"cache")?;
    }
    invalidate_derived_cache_files(directory.path())?;
    for name in [
        "sync_db_source_v6.bin",
        "sync_db_source_v5.bin",
        "sync_db_source_v4.bin",
        "sync_db_source_v3.bin",
        "sync_db_source_v2.bin",
        "local_db_source_v7.bin",
        "local_db_source_v6.bin",
        "local_db_source_v5.bin",
        "local_db_source_v4.bin",
        "local_db_source_v3.bin",
        "local_db_source_v2.bin",
        "sync_db_source_v1.bin",
        "local_db_source_v1.bin",
        "sync_db.bin",
        "local_db_rdeps.bin",
        "local_db.bin",
    ] {
        assert!(
            !directory.path().join(name).exists(),
            "{name} must be removed"
        );
    }
    assert_eq!(fs::read(directory.path().join("unrelated.bin"))?, b"cache");
    invalidate_derived_cache_files(directory.path())?;
    Ok(())
}

#[test]
fn sync_directory_additions_and_removals_change_cache_identity() {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let database = temp_dir.path().join("core.db");
    let empty = SyncDbEpoch::from_sync_dir(temp_dir.path()).unwrap();
    assert_ne!(empty, SyncDbEpoch::UNIX_EPOCH);

    std::fs::write(&database, b"database").unwrap();
    let populated = SyncDbEpoch::from_sync_dir(temp_dir.path()).unwrap();
    assert_ne!(populated, empty);

    std::fs::remove_file(database).unwrap();
    let removed = SyncDbEpoch::from_sync_dir(temp_dir.path()).unwrap();
    assert_ne!(removed, populated);
}

#[test]
#[serial_test::serial]
fn catalog_epoch_tracks_repository_order_configuration() {
    assert_configuration_change_updates_catalog_epoch(
        "package_managers::pacman_db::db::tests::catalog_epoch_tracks_repository_order_configuration",
        false,
    );
}

#[test]
#[serial_test::serial]
fn catalog_epoch_tracks_included_repository_order_configuration() {
    assert_configuration_change_updates_catalog_epoch(
        "package_managers::pacman_db::db::tests::catalog_epoch_tracks_included_repository_order_configuration",
        true,
    );
}

#[test]
fn catalog_epoch_changes_when_local_db_changes() {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let older = AlpmCatalogEpoch::UNIX_EPOCH;
    std::fs::write(temp_dir.path().join("ALPM_DB_VERSION"), b"9\n").unwrap();
    let before = LocalDbEpoch::from_local_dir(temp_dir.path()).unwrap();
    assert_eq!(
        before,
        LocalDbEpoch::from_local_dir(temp_dir.path()).unwrap()
    );
    let package = temp_dir.path().join("fixture-1.0-1");
    std::fs::create_dir(&package).unwrap();
    std::fs::write(package.join("desc"), b"%NAME%\nfixture\n").unwrap();
    let newer = AlpmCatalogEpoch {
        sync: SyncDbEpoch::UNIX_EPOCH,
        local: LocalDbEpoch::from_local_dir(temp_dir.path()).unwrap(),
    };
    assert_ne!(
        newer.local, before,
        "local package change must alter the epoch"
    );
    assert_eq!(
        newer.local,
        LocalDbEpoch::from_local_dir(temp_dir.path()).unwrap(),
        "unchanged local database must keep the same epoch"
    );
    assert_ne!(newer, older);
    assert_ne!(newer.local, older.local);
    assert_eq!(newer.sync, older.sync);
}

#[cfg(unix)]
#[test]
fn sync_identity_unreadable_directory_errors() {
    if crate::config::Settings::rerun_test_unprivileged(
        "package_managers::pacman_db::db::tests::sync_identity_unreadable_directory_errors",
    ) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "permission fixture must not run as root"
    );
    let temp_dir = tempfile::TempDir::new().unwrap();
    let original = std::fs::metadata(temp_dir.path()).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o000)).unwrap();
    let denied =
        std::fs::read_dir(temp_dir.path()).expect_err("fixture must enforce permission denial");
    assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
    println!(
        "[omg-permission-fixture] test=package_managers::pacman_db::db::tests::sync_identity_unreadable_directory_errors uid={} errno=PermissionDenied",
        nix::unistd::geteuid()
    );
    let result = SyncDbEpoch::from_sync_dir(temp_dir.path());
    std::fs::set_permissions(temp_dir.path(), original).expect("restore fixture permissions");
    let error = result.expect_err("unreadable sync dir must fail closed");
    assert!(
        error.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
        "production must retain the permission denial: {error:#}"
    );
}

#[test]
fn test_remove_cache_file_allows_missing() {
    let missing = tempfile::TempDir::new()
        .unwrap()
        .path()
        .join("does-not-exist.bin");
    remove_cache_file(&missing).unwrap();
}

#[test]
fn test_remove_cache_file_rejects_directory() {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let error = remove_cache_file(temp_dir.path()).expect_err("directory is not a cache file");
    assert!(
        error
            .to_string()
            .contains("Failed to remove package cache file"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn test_get_local_package() {
    // Only run if we have a real system
    if crate::core::paths::pacman_local_dir().exists() {
        // pacman should always be installed
        if let Ok(Some(pkg)) = get_local_package("pacman") {
            assert!(!pkg.version.to_string().is_empty());
        }
    }
}

#[test]
fn test_get_package_counts_consistent_on_real_systems() {
    if crate::core::paths::pacman_local_dir().exists() {
        let (total, explicit, deps) = match get_counts_fast() {
            Ok(counts) => counts,
            Err(e) => unreachable!("Failed to get counts: {e}"),
        };
        assert!(total > 0);
        // `deps` counts TRUE ORPHANS only, which are a subset of the
        // non-explicit packages — not a disjoint class that closes the
        // accounting equation (most dependencies have dependants).
        assert!(explicit <= total);
        assert!(explicit + deps <= total);
    }
}

#[test]
fn doctor_rejects_local_entries_that_package_queries_skip() {
    let temp = tempfile::TempDir::new().unwrap();
    write_local_desc(&temp, "healthy-1.0-1", "0", "");
    let healthy = temp.path().join("healthy-1.0-1");
    std::fs::write(healthy.join("files"), "%FILES%\nusr/bin/healthy\n").unwrap();
    assert_eq!(check_local_db_consistency(temp.path()).unwrap(), 1);

    std::fs::remove_file(healthy.join("files")).unwrap();
    assert!(check_local_db_consistency(temp.path()).is_err());
    std::fs::write(healthy.join("files"), "%FILES%\nusr/bin/healthy\n").unwrap();

    let corrupt = temp.path().join("corrupt-1.0-1");
    std::fs::create_dir(&corrupt).unwrap();
    std::fs::write(corrupt.join("desc"), "%VERSION%\n1.0-1\n").unwrap();
    std::fs::write(corrupt.join("files"), "%FILES%\nusr/bin/corrupt\n").unwrap();
    assert!(check_local_db_consistency(temp.path()).is_err());
}

#[test]
fn health_observation_healthy_snapshot_and_missing_dependency() {
    let temp = health_fixture();
    assert_eq!(check_local_db_health(temp.path()).unwrap(), (1, Vec::new()));
    write_local_desc(&temp, "app", "0", "\n%DEPENDS%\nabsent\n");
    assert_eq!(
        check_local_db_health(temp.path()).unwrap(),
        (
            1,
            vec![UnsatisfiedDependency {
                package: "app".into(),
                dependency: "absent".into()
            }]
        )
    );
}

#[test]
fn health_observation_rejects_missing_empty_and_not_directory() {
    let temp = tempfile::TempDir::new().unwrap();
    assert!(check_local_db_health(temp.path()).is_err());
    assert!(check_local_db_health(&temp.path().join("absent")).is_err());
    let file = temp.path().join("not-directory");
    fs::write(&file, "file").unwrap();
    assert!(check_local_db_health(&file).is_err());
}

#[test]
fn health_observation_rejects_required_file_and_malformed_declaration() {
    let temp = health_fixture();
    fs::remove_file(temp.path().join("app/files")).unwrap();
    assert!(check_local_db_health(temp.path()).is_err());
    fs::write(temp.path().join("app/files"), "").unwrap();
    fs::write(temp.path().join("app/desc"), "%VERSION%\n1.0-1\n").unwrap();
    assert!(check_local_db_health(temp.path()).is_err());
}

#[test]
fn health_observation_rejects_duplicate_package_names() {
    let temp = health_fixture();
    fs::create_dir(temp.path().join("duplicate")).unwrap();
    fs::copy(
        temp.path().join("app/desc"),
        temp.path().join("duplicate/desc"),
    )
    .unwrap();
    fs::write(temp.path().join("duplicate/files"), "").unwrap();
    assert!(
        check_local_db_health(temp.path())
            .unwrap_err()
            .to_string()
            .contains("Duplicate local package name")
    );
}

#[test]
fn health_observation_rejects_symlinks() {
    let temp = health_fixture();
    let link = temp.path().join("alias");
    std::os::unix::fs::symlink(temp.path().join("app"), &link).unwrap();
    assert!(check_local_db_health(temp.path()).is_err());
    fs::remove_file(link).unwrap();
    fs::remove_file(temp.path().join("app/files")).unwrap();
    std::os::unix::fs::symlink(temp.path().join("app/desc"), temp.path().join("app/files"))
        .unwrap();
    assert!(check_local_db_health(temp.path()).is_err());
}

#[test]
fn health_observation_rejects_unreadable_declaring_entry() {
    use std::os::unix::fs::PermissionsExt;
    if crate::config::Settings::rerun_test_unprivileged(
        "package_managers::pacman_db::db::tests::health_observation_rejects_unreadable_declaring_entry",
    ) {
        return;
    }
    let uid = nix::unistd::geteuid().as_raw();
    assert_ne!(
        uid, 0,
        "permission fixture must execute without root DAC bypass"
    );
    let temp = health_fixture();
    assert_eq!(fs::metadata(temp.path()).unwrap().uid(), uid);
    let path = temp.path().join("app/desc");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o0)).unwrap();
    let error = check_local_db_health(temp.path()).unwrap_err();
    assert!(
        error.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
        "production health read must preserve PermissionDenied: {error:#}"
    );
    println!("[omg-alpm-permission] cause={error:#}");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn health_observation_rejects_changed_desc_files_and_entry_set() {
    for relative in ["app/desc", "app/files"] {
        let temp = health_fixture();
        let snapshot = LocalHealthSnapshot::capture(temp.path()).unwrap();
        fs::write(temp.path().join(relative), "changed").unwrap();
        assert!(snapshot.revalidate(temp.path()).is_err());
    }
    let temp = health_fixture();
    let snapshot = LocalHealthSnapshot::capture(temp.path()).unwrap();
    fs::write(temp.path().join("new-entry"), "").unwrap();
    assert!(snapshot.revalidate(temp.path()).is_err());
}

#[test]
fn health_observation_rejects_vanished_or_replaced_root() {
    let temp = health_fixture();
    let snapshot = LocalHealthSnapshot::capture(temp.path()).unwrap();
    let moved = temp.path().with_extension("moved");
    fs::rename(temp.path(), &moved).unwrap();
    assert!(snapshot.revalidate(temp.path()).is_err());
    fs::create_dir(temp.path()).unwrap();
    assert!(snapshot.revalidate(temp.path()).is_err());
    fs::remove_dir(temp.path()).unwrap();
    fs::rename(moved, temp.path()).unwrap();
}

#[test]
fn health_matching_literal_and_self_versions_preserve_raw_diagnostics() {
    let temp = health_fixture();
    write_local_desc(&temp, "app", "0", "\n%DEPENDS%\napp>=9\nliteral>=9\n");
    write_local_desc(&temp, "literal", "1", "");
    fs::write(temp.path().join("literal/files"), "").unwrap();
    assert_eq!(
        check_local_db_health(temp.path()).unwrap().1,
        vec![
            UnsatisfiedDependency {
                package: "app".into(),
                dependency: "app>=9".into()
            },
            UnsatisfiedDependency {
                package: "app".into(),
                dependency: "literal>=9".into()
            },
        ]
    );
    write_local_desc(&temp, "app", "0", "\n%DEPENDS%\napp>=1\nliteral=1.0\n");
    assert!(check_local_db_health(temp.path()).unwrap().1.is_empty());
}

#[test]
fn health_matching_versioned_provisions_and_alternate_providers() {
    assert!(health_relation_missing("virtual>=9", "virtual").len() == 1);
    assert!(health_relation_missing("virtual>=9", "virtual=1").len() == 1);
    assert!(health_relation_missing("virtual>=9", "virtual=9").is_empty());
    let temp = health_fixture();
    write_local_desc(&temp, "app", "0", "\n%DEPENDS%\nvirtual>=9\n");
    for (name, version) in [("old", "1"), ("new", "9")] {
        write_local_desc(
            &temp,
            name,
            "1",
            &format!("\n%PROVIDES%\nvirtual={version}\n"),
        );
        fs::write(temp.path().join(name).join("files"), "").unwrap();
    }
    assert!(check_local_db_health(temp.path()).unwrap().1.is_empty());
}

#[test]
fn health_matching_soname_v1_basic_explicit_and_cross_relation() {
    assert!(health_relation_missing("libfoo.so", "libfoo.so=1-64").is_empty());
    assert_eq!(alpm::vercmp("1-64", "1"), std::cmp::Ordering::Equal);
    assert!(health_relation_missing("libfoo.so=1", "libfoo.so=1-64").is_empty());
    assert!(health_relation_missing("libfoo.so=1-64", "libfoo.so=1").is_empty());
    assert!(health_relation_missing("libfoo.so=1-64", "libfoo.so=1-64").is_empty());
    for provided in ["libfoo.so=2-64", "libfoo.so=1-32", "libfoo.so"] {
        assert_eq!(
            health_relation_missing("libfoo.so=1-64", provided).len(),
            1,
            "{provided}"
        );
    }
    assert!(health_relation_missing("libfoo.so=libfoo.so-64", "libfoo.so=libfoo.so-64").is_empty());
    assert_eq!(
        health_relation_missing("libfoo.so=libfoo.so-64", "libfoo.so=libfoo.so-32").len(),
        1
    );
}

#[test]
fn health_matching_soname_v2_preserves_prefix_and_name() {
    assert!(health_relation_missing("lib:libfoo.so.1", "lib:libfoo.so.1").is_empty());
    for provided in ["lib64:libfoo.so.1", "lib:libbar.so.1", "lib:libfoo.so.2"] {
        assert_eq!(
            health_relation_missing("lib:libfoo.so.1", provided).len(),
            1,
            "{provided}"
        );
    }
}

#[test]
fn health_matching_all_operators_epochs_releases_and_equivalent_versions() {
    for (required, provision, satisfied) in [
        ("virtual<2", "virtual=1", true),
        ("virtual<1", "virtual=1", false),
        ("virtual<=1", "virtual=1", true),
        ("virtual<=1", "virtual=2", false),
        ("virtual>1", "virtual=2", true),
        ("virtual>1", "virtual=1", false),
        ("virtual>=1", "virtual=1", true),
        ("virtual>=2", "virtual=1", false),
        ("virtual=1", "virtual=01", true),
        ("virtual=1", "virtual=2", false),
        ("virtual>1:9-9", "virtual=2:1-1", true),
        ("virtual>1.0-1", "virtual=1.0-2", true),
        ("virtual=1.0-2", "virtual=1.0-1", false),
    ] {
        assert_eq!(
            health_relation_missing(required, provision).is_empty(),
            satisfied,
            "{required} / {provision}"
        );
    }
}

#[test]
fn health_matching_optional_dependencies_remain_optional() {
    let temp = health_fixture();
    write_local_desc(&temp, "app", "0", "\n%OPTDEPENDS%\nabsent>=9: optional\n");
    assert!(check_local_db_health(temp.path()).unwrap().1.is_empty());
}

#[test]
fn health_matching_rejects_malformed_or_unsupported_relations() {
    for extra in [
        "\n%DEPENDS%\nvirtual>=\n",
        "\n%DEPENDS%\nvirtual==1\n",
        "\n%PROVIDES%\nvirtual>=9\n",
        "\n%PROVIDES%\nvirtual=\n",
    ] {
        let temp = health_fixture();
        write_local_desc(&temp, "app", "0", extra);
        assert!(check_local_db_health(temp.path()).is_err(), "{extra}");
    }
}

#[test]
fn health_matching_cpu_comparator_controls_relation_decisions() {
    for (candidate, required) in [
        ("1-64", "1"),
        ("01", "1"),
        ("2:1-1", "1:9-9"),
        ("1.0-2", "1.0-1"),
    ] {
        let comparison = alpm::vercmp(candidate, required);
        for (operator, expected) in [
            ("=", comparison.is_eq()),
            ("<", comparison.is_lt()),
            ("<=", !comparison.is_gt()),
            (">", comparison.is_gt()),
            (">=", !comparison.is_lt()),
        ] {
            let raw = format!("virtual{operator}{required}");
            assert_eq!(
                health_relation(&raw).unwrap().accepts(Some(candidate)),
                expected,
                "{raw} / {candidate}"
            );
        }
    }
}

/// #687: a local database that parses cleanly can still declare a
/// dependency nothing installed satisfies, which is what a half-removed
/// package looks like. Doctor previously accepted it.
#[test]
fn unsatisfied_dependencies_reports_only_genuinely_missing_names() {
    let temp = tempfile::TempDir::new().unwrap();
    // Direct dependency, satisfied.
    write_local_desc(&temp, "app-main", "0", "\n%DEPENDS%\nlib-used>=1.0\n");
    write_local_desc(&temp, "lib-used", "1", "");
    // Virtual dependency, satisfied only through %PROVIDES%.
    write_local_desc(&temp, "app-virtual", "0", "\n%DEPENDS%\nvirtual-svc\n");
    write_local_desc(&temp, "provider", "1", "\n%PROVIDES%\nvirtual-svc\n");
    // Self-reference and an unmet dependency on the same package.
    write_local_desc(
        &temp,
        "app-broken",
        "0",
        "\n%DEPENDS%\napp-broken\ngone-lib\n",
    );
    // optdepends are optional and must not be reported.
    write_local_desc(
        &temp,
        "app-opt",
        "0",
        "\n%OPTDEPENDS%\nnever-installed: does things\n",
    );

    let packages = parse_local_db(temp.path()).unwrap();
    let missing = unsatisfied_dependencies(&packages);

    assert_eq!(
        missing,
        vec![UnsatisfiedDependency {
            package: "app-broken".to_string(),
            dependency: "gone-lib".to_string(),
        }],
        "expected only the unmet name, with constraints and self-references resolved"
    );
}

#[test]
fn unsatisfied_local_dependencies_is_empty_for_an_unreadable_database() {
    let temp = tempfile::TempDir::new().unwrap();
    let absent = temp.path().join("absent");
    assert!(unsatisfied_local_dependencies(&absent).is_empty());
    assert!(try_unsatisfied_local_dependencies(&absent).is_err());
}

/// Regression (audit ARCH-R1): a dependency whose desc lacks the dead
/// `%REQUIREDBY%` section — as every modern pacman desc does — but which
/// another package's `%DEPENDS%` names is NOT an orphan. The fast path
/// previously counted every such package as an orphan.
#[test]
fn required_dependency_without_requireby_section_is_not_an_orphan() {
    let temp = tempfile::TempDir::new().unwrap();
    write_local_desc(&temp, "app-main", "0", "\n%DEPENDS%\nlib-used>=1.0\n");
    write_local_desc(&temp, "lib-used", "1", "");

    let packages = parse_local_db(temp.path()).unwrap();
    assert_eq!(packages["app-main"].depends, ["lib-used>=1.0".to_string()]);
    assert!(packages["lib-used"].depends.is_empty());

    assert!(!fixture_orphans(&temp).contains(&"lib-used".to_string()));
}

/// Under `pacman -Qdt` rules ("print only packages neither required nor
/// optionally required by any currently installed package"), a dependency
/// that appears in another package's `%OPTDEPENDS%` is NOT an orphan.
#[test]
fn optdepend_package_is_not_orphan_under_pacman_qdt_rules() {
    let temp = tempfile::TempDir::new().unwrap();
    write_local_desc(
        &temp,
        "app-main",
        "0",
        "\n%OPTDEPENDS%\nlib-opt: extra features\n",
    );
    write_local_desc(&temp, "lib-opt", "1", "");

    assert!(fixture_orphans(&temp).is_empty());
}

/// A dependency with neither direct dependents nor optional dependents IS an orphan.
#[test]
fn unrequired_dependency_is_counted_as_orphan() {
    let temp = tempfile::TempDir::new().unwrap();
    write_local_desc(&temp, "app-main", "0", "");
    write_local_desc(&temp, "lonely-dep", "1", "");

    assert_eq!(fixture_orphans(&temp), ["lonely-dep"]);
}

/// Explicitly installed packages are never orphans, even when unrequired.
#[test]
fn explicit_packages_are_never_orphans() {
    let temp = tempfile::TempDir::new().unwrap();
    write_local_desc(&temp, "explicit-tool", "0", "");
    write_local_desc(&temp, "explicit-with-deps", "0", "\n%DEPENDS%\nsome-lib\n");
    write_local_desc(&temp, "some-lib", "1", "");
    write_local_desc(&temp, "lonely-dep", "1", "");

    let orphans = fixture_orphans(&temp);
    assert_eq!(orphans, ["lonely-dep"]);
    assert!(!orphans.contains(&"explicit-tool".to_string()));
    assert!(!orphans.contains(&"explicit-with-deps".to_string()));
}

/// A dependency satisfied through `%PROVIDES%` keeps its provider alive,
/// matching libalpm's reverse-dependency resolution.
#[test]
fn provides_satisfies_virtual_dependency_for_orphan_counting() {
    let temp = tempfile::TempDir::new().unwrap();
    write_local_desc(&temp, "app-virtual", "0", "\n%DEPENDS%\nvirtual-svc\n");
    write_local_desc(&temp, "lib-provides", "1", "\n%PROVIDES%\nvirtual-svc\n");
    write_local_desc(&temp, "lonely-dep", "1", "");

    assert_eq!(fixture_orphans(&temp), ["lonely-dep"]);
}

/// Isolated fixture pinning the orphan-accounting rule end to end:
/// under `pacman -Qdt` semantics exactly the never-required dependency
/// is an orphan, while required, virtually-required, and explicit
/// packages are not.
#[test]
fn orphan_accounting_matches_is_orphan_package_on_synthetic_local_db() {
    let temp = tempfile::TempDir::new().unwrap();
    write_local_desc(&temp, "explicit-tool", "0", "");
    write_local_desc(
        &temp,
        "app-main",
        "0",
        "\n%DEPENDS%\nlib-used>=1.0\n\n%OPTDEPENDS%\nlib-opt: extra features\n",
    );
    write_local_desc(&temp, "lib-used", "1", "");
    write_local_desc(&temp, "lib-opt", "1", "");
    write_local_desc(&temp, "lib-provides", "1", "\n%PROVIDES%\nvirtual-svc\n");
    write_local_desc(&temp, "app-virtual", "0", "\n%DEPENDS%\nvirtual-svc\n");
    write_local_desc(&temp, "lonely-orphan", "1", "");

    let packages = parse_local_db(temp.path()).unwrap();
    assert_eq!(packages.len(), 7);
    let required = compute_required_names(&packages).unwrap();
    assert_eq!(
        required.len(),
        3,
        "lib-used + lib-opt + lib-provides: {required:?}"
    );
    assert_eq!(fixture_orphans(&temp), ["lonely-orphan"]);
}

/// The pure-Rust fast path and the libalpm-backed path must agree on the
/// same fixture local database (counts including orphan classification).
#[test]
#[serial_test::serial]
fn fast_path_and_libalpm_counts_agree_on_fixture_local_db() {
    if crate::config::Settings::rerun_test_unprivileged(
        "package_managers::pacman_db::db::tests::fast_path_and_libalpm_counts_agree_on_fixture_local_db",
    ) {
        return;
    }
    println!(
        "[omg-count-fixture-identity] uid={} euid={} groups={:?}",
        nix::unistd::getuid().as_raw(),
        nix::unistd::geteuid().as_raw(),
        nix::unistd::getgroups().expect("read fixture supplementary groups")
    );
    if crate::core::testing::run_isolated_test(
        "package_managers::pacman_db::db::tests::fast_path_and_libalpm_counts_agree_on_fixture_local_db",
    ) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "count fixture must run unprivileged"
    );
    let temp = tempfile::TempDir::new().unwrap();
    let root = temp.path().join("root");
    let db_dir = root.join("var/lib/pacman");
    let local_dir = db_dir.join("local");
    std::fs::create_dir_all(&local_dir).unwrap();
    // libalpm refuses a local database without its schema version file.
    std::fs::write(local_dir.join("ALPM_DB_VERSION"), "9\n").unwrap();

    let write_alpm_desc = |name: &str, reason: &str, extra: &str| {
        let dir = local_dir.join(format!("{name}-1.0-1"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("desc"),
            format!("%NAME%\n{name}\n\n%VERSION%\n1.0-1\n\n%REASON%\n{reason}\n{extra}"),
        )
        .unwrap();
    };
    write_alpm_desc("explicit-tool", "0", "");
    write_alpm_desc(
        "app-main",
        "0",
        "\n%DEPENDS%\nlib-used>=1.0\n\n%OPTDEPENDS%\nlib-opt: extra features\n",
    );
    write_alpm_desc("lib-used", "1", "");
    write_alpm_desc("lib-opt", "1", "");
    write_alpm_desc("lib-provides", "1", "\n%PROVIDES%\nvirtual-svc\n");
    write_alpm_desc("app-virtual", "0", "\n%DEPENDS%\nvirtual-svc\n");
    write_alpm_desc("lonely-orphan", "1", "");

    let conf = temp.path().join("pacman.conf");
    std::fs::write(&conf, "[options]\n").unwrap();
    let cache_dir = temp.path().join("cache");
    std::fs::create_dir_all(&cache_dir).unwrap();
    let config_dir = temp.path().join("omg-config");
    std::fs::create_dir_all(&config_dir).unwrap();

    crate::package_managers::alpm_direct::clear_alpm_cache();
    crate::core::paths::set_test_overrides(Some(root), Some(db_dir.clone()));
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            crate::core::paths::reset_test_overrides();
            crate::package_managers::alpm_direct::clear_alpm_cache();
        }
    }
    let _restore = Restore;

    let expected = (7, 3, 1);
    temp_env::with_vars(
        [
            ("OMG_TEST_MODE", None),
            ("OMG_TEST_DISTRO", None),
            ("OMG_PACMAN_LOCAL_DIR", None),
            ("OMG_PACMAN_SYNC_DIR", None),
            ("HOME", Some(temp.path().to_str().unwrap())),
            ("XDG_CONFIG_HOME", Some(temp.path().to_str().unwrap())),
            ("OMG_CONFIG_DIR", Some(config_dir.to_str().unwrap())),
            ("OMG_PACMAN_CONF", Some(conf.to_str().unwrap())),
            ("OMG_CACHE_DIR", Some(cache_dir.to_str().unwrap())),
        ],
        || {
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
            let fast = get_counts_fast().expect("fast-path counts must succeed");
            let ffi = crate::package_managers::alpm_direct::get_counts()
                .expect("libalpm counts must succeed");
            let public =
                crate::package_managers::get_counts().expect("public package counts must succeed");
            assert_eq!(fast, expected, "fast path diverged on fixture");
            assert_eq!(ffi, expected, "libalpm path diverged on fixture");
            assert_eq!(public, expected, "public count routing diverged on fixture");
            assert_eq!(fast, ffi, "fast path and libalpm path must agree");
            assert_eq!(get_explicit_count().unwrap(), expected.1);
        },
    );
}

#[test]
#[serial_test::serial]
fn fast_path_and_libalpm_counts_preserve_distinct_soname_dependencies() {
    assert_distinct_soname_providers_have_one_orphan(
        "package_managers::pacman_db::db::tests::fast_path_and_libalpm_counts_preserve_distinct_soname_dependencies",
        "\n%DEPENDS%\nlib:libfoo.so.1\n",
    );
}

#[test]
#[serial_test::serial]
fn fast_path_and_libalpm_counts_preserve_described_soname_optdependencies() {
    assert_distinct_soname_providers_have_one_orphan(
        "package_managers::pacman_db::db::tests::fast_path_and_libalpm_counts_preserve_described_soname_optdependencies",
        "\n%OPTDEPENDS%\nlib:libfoo.so.1: optional runtime support\n",
    );
}

#[test]
fn test_is_cache_reusable_rejects_expired_entries() {
    let now = SystemTime::now();
    let expired = now - std::time::Duration::from_secs(CACHE_TTL_SECS + 5);

    assert!(!is_cache_reusable(Some(now), now, true, Some(expired)));
}

#[test]
fn test_is_cache_reusable_rejects_empty_entries() {
    let now = SystemTime::now();
    let fresh = now - std::time::Duration::from_secs(1);

    assert!(!is_cache_reusable(Some(now), now, false, Some(fresh)));
}

#[test]
fn package_cache_reports_read_only_parent_without_publishing() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    const TEST: &str = "package_managers::pacman_db::db::tests::package_cache_reports_read_only_parent_without_publishing";
    if crate::config::Settings::rerun_test_unprivileged(TEST) {
        return Ok(());
    }
    let owner = tempfile::tempdir()?;
    let existing = owner.path().join("existing");
    let missing = owner.path().join("missing");
    fs::create_dir(&existing)?;
    let writable = fs::Permissions::from_mode(0o700);
    let read_only = fs::Permissions::from_mode(0o500);
    fs::set_permissions(&existing, read_only.clone())?;
    fs::set_permissions(owner.path(), read_only)?;

    let cache = LocalDbCache::default();
    let create_directory = save_cache_to_disk_in(&cache, &missing, "fixture");
    let create_archive = save_cache_to_disk_in(&cache, &existing, "fixture");

    fs::set_permissions(owner.path(), writable.clone())?;
    fs::set_permissions(&existing, writable)?;
    for result in [create_directory, create_archive] {
        let error = result.expect_err("read-only cache setup must refuse publication");
        assert_eq!(
            error.downcast_ref::<rustix::io::Errno>(),
            Some(&rustix::io::Errno::ACCESS)
        );
    }
    assert!(!missing.exists());
    assert_eq!(fs::read_dir(existing)?.count(), 0);
    Ok(())
}

#[test]
fn package_cache_refuses_fifo_without_waiting_for_its_writer() -> Result<()> {
    const TEST: &str = "package_managers::pacman_db::db::tests::package_cache_refuses_fifo_without_waiting_for_its_writer";
    if crate::core::testing::run_isolated_test_with_timeout(TEST, std::time::Duration::from_secs(5))
    {
        return Ok(());
    }
    let owner = private_cache_tempdir()?;
    let path = owner.path().join("fixture.bin");
    nix::unistd::mkfifo(
        &path,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .expect("create the derived cache's nonregular-file fixture");
    let error = load_cache_from_disk_in::<LocalDbCache>(owner.path(), "fixture")
        .err()
        .context("reject a FIFO with no writer")?;
    assert!(format!("{error:#}").contains("regular"), "{error:#}");
    Ok(())
}

#[test]
fn package_cache_round_trips_through_atomic_persist() {
    let temp = private_cache_tempdir().unwrap();
    let cache = LocalDbCache {
        packages: HashMap::from([(
            "firefox".to_string(),
            LocalDbPackage {
                name: "firefox".to_string(),
                ..Default::default()
            },
        )]),
        last_modified: Some(LocalDbEpoch::from_local_dir(temp.path()).unwrap()),
        last_accessed: None,
    };

    fs::write(temp.path().join("local_db_rdeps.bin"), b"legacy cache").unwrap();
    save_cache_to_disk_in(&cache, temp.path(), LOCAL_CACHE_NAME).unwrap();
    let loaded: LocalDbCache = load_cache_from_disk_in(temp.path(), LOCAL_CACHE_NAME).unwrap();
    assert!(loaded.packages.contains_key("firefox"));
    assert_eq!(loaded.last_modified, cache.last_modified);
    assert_eq!(
        fs::read(temp.path().join("local_db_rdeps.bin")).unwrap(),
        b"legacy cache"
    );
}

#[test]
fn package_cache_persist_refuses_to_clobber_a_directory() {
    let temp = private_cache_tempdir().unwrap();
    std::fs::create_dir(temp.path().join("local_db.bin")).unwrap();

    let error = save_cache_to_disk_in(&LocalDbCache::default(), temp.path(), "local_db")
        .expect_err("must refuse to persist over a directory");
    assert!(!error.to_string().is_empty());
}

#[test]
fn test_is_cache_reusable_accepts_fresh_matching_cache() {
    let now = SystemTime::now();
    let fresh = now - std::time::Duration::from_secs(2);

    assert!(is_cache_reusable(Some(now), now, true, Some(fresh)));
}

#[test]
#[serial_test::serial]
fn duplicate_installed_names_reject_fresh_and_legacy_cached_queries() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::duplicate_installed_names_reject_fresh_and_legacy_cached_queries",
        "",
        |db| {
            let local = db.join("local");
            let packages = parse_local_db(&local).unwrap();
            fs::create_dir(local.join("widget-2")).unwrap();
            fs::write(
                local.join("widget-2/desc"),
                "%NAME%\nwidget\n\n%VERSION%\n2-1\n\n%REASON%\n0\n",
            )
            .unwrap();
            let legacy = LocalDbCache {
                packages,
                last_modified: Some(LocalDbEpoch::from_local_dir(&local).unwrap()),
                ..LocalDbCache::default()
            };
            save_cache_to_disk(&legacy, "local_db_source_v5").unwrap();

            for error in [
                parse_local_db(&local).unwrap_err(),
                get_local_package("widget").unwrap_err(),
                get_counts_fast().unwrap_err(),
            ] {
                assert_eq!(error.to_string(), "Duplicate local package name widget");
            }
            assert!(
                !paths::cache_dir()
                    .join(format!("{LOCAL_CACHE_NAME}.bin"))
                    .exists()
            );
        },
    );
}

#[test]
#[serial_test::serial]
fn catalog_queries_reject_invalidation_between_cache_loads() {
    batch2_catalog_fixture(
        "package_managers::pacman_db::db::tests::catalog_queries_reject_invalidation_between_cache_loads",
        "[stable]\n",
        |db| {
            batch2_write_sync(&db.join("sync/stable.db"), "2-1");
            let interrupt = || {
                invalidate_caches().unwrap();
                AFTER_LOCAL_PARSE.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(|| invalidate_caches().unwrap()));
                });
            };

            interrupt();
            let error = check_updates_cached().unwrap_err();
            assert!(
                error.to_string().contains("Package caches changed"),
                "{error:#}"
            );
            assert_eq!(check_updates_cached().unwrap()[0].name, "widget");

            interrupt();
            let error = get_potential_aur_package_records().unwrap_err();
            assert!(
                error.to_string().contains("Package caches changed"),
                "{error:#}"
            );
            assert!(get_potential_aur_package_records().unwrap().is_empty());
        },
    );
}
