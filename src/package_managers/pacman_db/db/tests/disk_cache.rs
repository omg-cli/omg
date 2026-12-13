use super::super::disk::{
    MAX_DERIVED_CACHE_BYTES, load_cache_from_disk_in, open_package_cache_directory,
    remove_temporary_package_cache, save_cache_to_disk_in,
};
use super::super::{
    DbCache, LOCAL_CACHE_NAME, LocalDbCache, LocalDbPackage, RepoUsage, RepositoryPackages,
    SYNC_CACHE_NAME, SyncDbPackage,
};
use super::fixtures::{create_private_cache_file, private_cache_tempdir};
use alpm_types::Version;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::str::FromStr;

#[test]
fn cache_write_limit_includes_header_and_preserves_last_good_file() -> Result<()> {
    let directory = private_cache_tempdir()?;
    let cache = DbCache::default();
    let exact = bitcode::serialize(&cache)?.len() as u64 + 8;
    let save = |limit| {
        super::super::disk::save_cache_with_limit(&cache, directory.path(), SYNC_CACHE_NAME, limit)
    };
    save(exact)?;
    let path = directory.path().join(format!("{SYNC_CACHE_NAME}.bin"));
    let before = fs::metadata(&path)?;
    assert_eq!(before.len(), exact);
    assert!(save(exact - 1).is_err());
    assert_eq!(fs::metadata(path)?.ino(), before.ino());
    let _: DbCache = load_cache_from_disk_in(directory.path(), SYNC_CACHE_NAME)?;
    Ok(())
}

#[test]
fn persisted_caches_reject_nul_versions_and_accept_healthy_versions() -> Result<()> {
    let directory = private_cache_tempdir()?;
    for raw in ["1\0-1", "0:2-1"] {
        let version = Version::from_str(raw)?;
        let sync = DbCache {
            packages: vec![RepositoryPackages {
                name: "core".to_owned(),
                usage: RepoUsage::UPGRADE,
                packages: Ok(HashMap::from([(
                    "widget".to_owned(),
                    SyncDbPackage {
                        name: "widget".to_owned(),
                        version: version.clone(),
                        ..SyncDbPackage::default()
                    },
                )])),
            }],
            ..DbCache::default()
        };
        save_cache_to_disk_in(&sync, directory.path(), SYNC_CACHE_NAME)?;
        let loaded_sync: Result<DbCache> =
            load_cache_from_disk_in(directory.path(), SYNC_CACHE_NAME);
        assert_eq!(
            loaded_sync.is_ok(),
            !raw.contains('\0'),
            "sync cache {raw:?}"
        );

        let local = LocalDbCache {
            packages: HashMap::from([(
                "widget".to_owned(),
                LocalDbPackage {
                    name: "widget".to_owned(),
                    version,
                    ..LocalDbPackage::default()
                },
            )]),
            ..LocalDbCache::default()
        };
        save_cache_to_disk_in(&local, directory.path(), LOCAL_CACHE_NAME)?;
        let loaded_local: Result<LocalDbCache> =
            load_cache_from_disk_in(directory.path(), LOCAL_CACHE_NAME);
        assert_eq!(
            loaded_local.is_ok(),
            !raw.contains('\0'),
            "local cache {raw:?}"
        );
    }
    Ok(())
}

#[test]
fn package_cache_refuses_symlinked_parent_directories() -> Result<()> {
    use std::os::unix::fs::symlink;
    let owner = private_cache_tempdir()?;
    let destination = owner.path().join("destination");
    fs::DirBuilder::new().mode(0o700).create(&destination)?;
    symlink(&destination, owner.path().join("redirect"))?;
    let cache = owner.path().join("redirect/cache");
    let result = save_cache_to_disk_in(&LocalDbCache::default(), &cache, "fixture");
    assert!(
        result.is_err(),
        "cache persistence followed a symlinked parent"
    );
    assert!(!destination.join("cache/fixture.bin").exists());
    Ok(())
}

#[test]
fn package_cache_rejects_parent_components_and_missing_existing_directories() -> Result<()> {
    let directory = private_cache_tempdir()?;
    let parent = open_package_cache_directory(&directory.path().join(".."), false)
        .expect_err("the cache path must stay within its declared scope");
    assert!(
        parent
            .to_string()
            .contains("must not traverse parent directories")
    );
    let missing = directory.path().join("absent");
    assert!(open_package_cache_directory(&missing, false).is_err());
    assert!(!missing.exists());
    Ok(())
}

#[test]
fn failed_cache_publication_keeps_the_existing_entry_and_cleans_the_temporary_file() -> Result<()> {
    let directory = private_cache_tempdir()?;
    let existing = directory.path().join("fixture.bin");
    fs::create_dir(&existing)?;
    fs::write(existing.join("sentinel"), b"existing cache entry")?;
    assert!(save_cache_to_disk_in(&DbCache::default(), directory.path(), "fixture").is_err());
    let owner = open_package_cache_directory(directory.path(), false)?;
    remove_temporary_package_cache(&owner, "already-gone.tmp");
    remove_temporary_package_cache(&owner, "fixture.bin");
    assert_eq!(
        fs::read(existing.join("sentinel"))?,
        b"existing cache entry"
    );
    assert_eq!(fs::read_dir(directory.path())?.count(), 1);
    Ok(())
}

#[test]
fn persisted_package_cache_rejects_symlink_and_oversized_file() -> Result<()> {
    let directory = private_cache_tempdir()?;
    let target = directory.path().join("valid.bin");
    save_cache_to_disk_in(&DbCache::default(), directory.path(), "valid")?;
    load_cache_from_disk_in::<DbCache>(directory.path(), "valid")?;
    let path = directory.path().join("fixture.bin");
    std::os::unix::fs::symlink(&target, &path)?;
    assert!(load_cache_from_disk_in::<DbCache>(directory.path(), "fixture").is_err());
    assert!(load_cache_from_disk_in::<LocalDbCache>(directory.path(), "fixture").is_err());
    fs::remove_file(&path)?;
    let file = create_private_cache_file(&path)?;
    file.set_len(MAX_DERIVED_CACHE_BYTES + 1)?;
    let error = load_cache_from_disk_in::<DbCache>(directory.path(), "fixture")
        .err()
        .context("oversized cache must fail before decoding")?;
    assert!(error.to_string().contains("size limit"), "{error:#}");
    assert!(load_cache_from_disk_in::<LocalDbCache>(directory.path(), "fixture").is_err());
    Ok(())
}

#[test]
fn package_cache_refuses_shared_writable_directories() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let owner = private_cache_tempdir()?;
    let cache = owner.path().join("shared");
    fs::create_dir(&cache)?;
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o700))?;
    save_cache_to_disk_in(&LocalDbCache::default(), &cache, "fixture")?;
    load_cache_from_disk_in::<LocalDbCache>(&cache, "fixture")?;
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o777))?;
    let loaded = load_cache_from_disk_in::<LocalDbCache>(&cache, "fixture");
    let saved = save_cache_to_disk_in(&LocalDbCache::default(), &cache, "other");
    assert!(
        loaded.is_err(),
        "derived cache trusted a shared writable directory"
    );
    assert!(
        saved.is_err(),
        "derived cache wrote into a shared writable directory"
    );
    assert!(!cache.join("other.bin").exists());
    Ok(())
}

#[test]
fn package_cache_refuses_writable_and_hardlinked_files() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let owner = private_cache_tempdir()?;
    let path = owner.path().join("fixture.bin");
    save_cache_to_disk_in(&LocalDbCache::default(), owner.path(), "fixture")?;
    load_cache_from_disk_in::<LocalDbCache>(owner.path(), "fixture")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666))?;
    let writable_accepted =
        load_cache_from_disk_in::<LocalDbCache>(owner.path(), "fixture").is_ok();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    fs::hard_link(&path, owner.path().join("alias.bin"))?;
    let hardlink_accepted =
        load_cache_from_disk_in::<LocalDbCache>(owner.path(), "fixture").is_ok();
    assert_eq!(
        [writable_accepted, hardlink_accepted],
        [false, false],
        "unsafe cache files were accepted"
    );
    Ok(())
}

#[test]
fn cache_header_rejects_raw_truncated_and_unknown_encodings() -> Result<()> {
    let directory = private_cache_tempdir()?;
    let path = directory.path().join("fixture.bin");
    let payload = bitcode::serialize(&DbCache::default())?;
    create_private_cache_file(&path)?;
    for header in [b"".as_slice(), b"OMGPDB\0\x02", b"BADHDR\0\x01"] {
        fs::write(&path, [header, payload.as_slice()].concat())?;
        assert!(load_cache_from_disk_in::<DbCache>(directory.path(), "fixture").is_err());
    }
    fs::write(&path, b"OMGPDB")?;
    let error = load_cache_from_disk_in::<DbCache>(directory.path(), "fixture")
        .err()
        .context("truncated cache must fail before decoding")?;
    assert!(
        error
            .to_string()
            .contains("Incomplete package cache header")
    );
    save_cache_to_disk_in(&DbCache::default(), directory.path(), "fixture")?;
    assert_eq!(
        fs::read(path)?,
        [b"OMGPDB\0\x01".as_slice(), &payload].concat()
    );
    load_cache_from_disk_in::<DbCache>(directory.path(), "fixture")?;
    Ok(())
}
