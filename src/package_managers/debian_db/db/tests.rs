use super::apt_lists::{parse_packages_file_sync, parse_paragraph_str};
use super::installed::list_installed_from_paths;
use super::native::read_packages_file_content;
use super::search::{fst_mmap_search, fst_search, mmap_qualified_search, simd_search_fallback};
use super::sizes::{package_size_from_status, packages_with_sizes_from_status};
use super::status::{
    auto_installed_names_from_extended_states, build_dependency_map, dependencies_from_status,
    dependency_map_from_status, installed_version_from_status, is_auto_installed_in_set,
    lookup_dependencies_from_status, parse_status_paragraph, read_auto_installed_names,
    status_paragraph_is_installed,
};
use super::*;
use std::fs::File;
use std::io::Write as _;

#[test]
fn index_snapshot_enforces_byte_budget() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("index");
    fs::write(&path, b"abc")?;
    assert_eq!(read_index_snapshot(&path, 3)?.as_slice(), b"abc");
    assert!(read_index_snapshot(&path, 2).is_err());
    File::create(&path)?.set_len(MAX_INDEX_SNAPSHOT_BYTES + 1)?;
    let error = DebianMmapIndex::open(&path)
        .err()
        .expect("oversized index rejected");
    assert!(error.to_string().contains("exceeds"));
    Ok(())
}

#[test]
fn index_snapshot_rejects_symlinks_and_special_files() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let target = directory.path().join("target");
    let link = directory.path().join("link");
    fs::write(&target, b"unchanged")?;
    std::os::unix::fs::symlink(&target, &link)?;
    assert!(read_index_snapshot(&link, 64).is_err());
    assert_eq!(fs::read(&target)?, b"unchanged");
    assert!(read_index_snapshot(directory.path(), 64).is_err());
    let fifo = directory.path().join("fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU)?;
    assert!(read_index_snapshot(&fifo, 64).is_err());
    Ok(())
}

#[test]
fn package_snapshot_survives_external_overwrite_and_truncation() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("index.mmap");
    let mut source = DebianPackageIndex::new();
    source.updated_at = 41;
    let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&source)?;
    fs::write(&path, &bytes)?;
    let mut writer = fs::OpenOptions::new().write(true).open(&path)?;
    let index = DebianMmapIndex::open(&path)?;
    assert_eq!(index.generation(), 41);

    source.updated_at = 42;
    let replacement = rkyv::to_bytes::<rkyv::rancor::Error>(&source)?;
    assert_eq!(bytes.len(), replacement.len());
    writer.write_all(&replacement)?;
    assert_eq!(index.generation(), 41);
    assert_eq!(DebianMmapIndex::open(&path)?.generation(), 42);
    writer.set_len(0)?;
    assert_eq!(index.generation(), 41);
    assert!(index.packages()?.is_empty());
    assert!(DebianMmapIndex::open(&path).is_err());
    Ok(())
}

#[test]
fn fst_snapshot_survives_external_overwrite_and_truncation() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("index.fst");
    let bytes = Map::from_iter([("demo", 1)])?.into_fst().into_inner();
    let replacement = Map::from_iter([("demo", 2)])?.into_fst().into_inner();
    assert_eq!(bytes.len(), replacement.len());
    fs::write(&path, &bytes)?;
    fs::write(path.with_added_extension("gen"), b"41")?;
    let mut writer = fs::OpenOptions::new().write(true).open(&path)?;
    let index = FstIndex::open(&path)?;
    assert_eq!(index.map.get("demo"), Some(1));

    writer.write_all(&replacement)?;
    assert_eq!(index.map.get("demo"), Some(1));
    assert_eq!(FstIndex::open(&path)?.map.get("demo"), Some(2));
    writer.set_len(0)?;
    assert_eq!(index.map.get("demo"), Some(1));
    assert!(FstIndex::open(&path).is_err());
    Ok(())
}

#[test]
fn fst_rejects_different_mapping_with_the_same_timestamp() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let fst_path = directory.path().join("index.fst");
    let mut builder = fst::MapBuilder::memory();
    builder.insert("bash", 0)?;
    builder.insert("zsh", 1)?;
    fs::write(&fst_path, builder.into_inner()?)?;
    fs::write(directory.path().join("index.fst.gen"), b"42")?;
    let fst = FstIndex::open(&fst_path)?;

    let mut index = DebianPackageIndex::new();
    index.updated_at = 42;
    for name in ["zsh", "bash"] {
        index.add_package(parse_paragraph_str(
            &format!("Package: {name}\nVersion: 1\nArchitecture: amd64\nDescription: shell\n"),
            "main",
            "stable",
            "fixture",
        )?);
    }
    let mmap_path = directory.path().join("index.mmap");
    fs::write(
        &mmap_path,
        rkyv::to_bytes::<rkyv::rancor::Error>(&index)
            .map_err(|error| anyhow::anyhow!("fixture serialization: {error}"))?,
    )?;
    let mapped = DebianMmapIndex::open(&mmap_path)?;
    let unchecked = fst_search(&fst.map, &index, "ba", &AHashSet::new());
    assert_eq!(
        unchecked.first().context("unchecked prefix lookup")?.name,
        "zsh",
        "the old timestamp guard admitted the wrong row for a native prefix lookup"
    );
    // Both native and mmap FST helpers index `packages[idx]` directly in O(1),
    // so `fst_mapping` validation is required to prevent row misrouting.
    let mmap_unchecked = fst_mmap_search(&fst.map, &mapped, "bash", &AHashSet::new());
    assert_eq!(
        mmap_unchecked
            .first()
            .context("unchecked mmap exact lookup")?
            .name,
        "zsh"
    );
    assert_ne!(
        fst.mapping, mapped.fst_mapping,
        "same-second indexes with different mappings must not pair"
    );
    let mut cache = DebianIndexCache::default();
    hydrate_index_cache(&mut cache, index, HashMap::new());
    assert_eq!(cache.fst_mapping, Some(mapped.fst_mapping));

    let mut replacement = fst::MapBuilder::memory();
    replacement.insert("bash", 1)?;
    replacement.insert("zsh", 0)?;
    crate::core::safe_ops::atomic_write_file_sync(&fst_path, replacement.into_inner()?)?;
    let current = FstIndex::open(&fst_path)?;
    assert_eq!(current.mapping, mapped.fst_mapping);
    assert_ne!(
        fst.mapping, current.mapping,
        "an open old inode keeps its own identity"
    );
    assert_eq!(fst.map.get("bash"), Some(0));
    let results = fst_mmap_search(&current.map, &mapped, "bash", &AHashSet::new());
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].name, "bash");
    let prefix = fst_search(
        &current.map,
        cache.index.as_ref().context("native index")?,
        "ba",
        &AHashSet::new(),
    );
    assert_eq!(
        prefix.first().context("validated prefix lookup")?.name,
        "bash"
    );
    Ok(())
}

#[test]
fn fst_identity_ignores_sidecars_and_rejects_corrupt_contents() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("index.fst");
    let mut builder = fst::MapBuilder::memory();
    builder.insert("bash", 0)?;
    let mut bytes = builder.into_inner()?;
    fs::write(&path, &bytes)?;
    let index = FstIndex::open(&path)?;
    assert_eq!(index.mapping, FstMappingId::from_names([("bash", 0)]));
    fs::write(
        directory.path().join("index.fst.gen"),
        b"untrusted old generation",
    )?;
    assert_eq!(FstIndex::open(&path)?.mapping, index.mapping);
    *bytes.last_mut().context("FST checksum")? ^= 1;
    let corrupt = directory.path().join("corrupt.fst");
    fs::write(&corrupt, bytes)?;
    assert!(FstIndex::open(&corrupt).is_err());
    Ok(())
}

#[test]
fn fst_identity_preserves_case_collision_policy_and_ignores_input_order() -> Result<()> {
    let names = [("Bash", 0), ("bash", 1), ("Zsh", 2)];
    let expected = FstMappingId::from_names([("bash", 1), ("zsh", 2)]);
    assert_eq!(FstMappingId::from_names(names), expected);
    assert_eq!(FstMappingId::from_names(names.into_iter().rev()), expected);
    assert_ne!(
        FstMappingId::from_names([("bash", 0), ("zsh", 2)]),
        expected
    );

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("index.fst");
    let canonical = Map::from_iter([("bash", 1), ("zsh", 2)])?;
    fs::write(&path, canonical.into_fst().into_inner())?;
    let canonical = FstIndex::open(&path)?;
    assert_eq!(canonical.map.get("bash"), Some(1));
    assert_eq!(canonical.map.get("zsh"), Some(2));
    assert_eq!(canonical.mapping, expected);

    let changed = Map::from_iter([("bash", 0), ("zsh", 2)])?;
    fs::write(&path, changed.into_fst().into_inner())?;
    let changed = FstIndex::open(&path)?;
    assert_eq!(changed.map.get("bash"), Some(0));
    assert_ne!(changed.mapping, expected);
    Ok(())
}

/// Panic-safe RAII guard for setting an environment variable inside an
/// isolated test subprocess.
struct EnvVarGuard {
    key: &'static str,
    previous: Option<std::ffi::OsString>,
}

impl EnvVarGuard {
    fn set(key: &'static str, value: &str) -> Self {
        let previous = std::env::var_os(key);
        // SAFETY: Used only inside `run_isolated_test` single-test subprocesses.
        #[expect(unsafe_code)]
        unsafe {
            std::env::set_var(key, value);
        }
        Self { key, previous }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        // SAFETY: Used only inside `run_isolated_test` single-test subprocesses.
        #[expect(unsafe_code)]
        unsafe {
            if let Some(ref value) = self.previous {
                std::env::set_var(self.key, value);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }
}

/// Application-cold readers, warm OS page cache; not a disk-cold benchmark.
/// Uses owned buffers; earlier mmap measurements do not describe this reader.
#[test]
#[ignore = "benchmark"]
fn snapshot_load_benchmark() -> Result<()> {
    for count in [10_000, 50_000] {
        let directory = tempfile::tempdir()?;
        let mut index = DebianPackageIndex::new();
        index.updated_at = 42;
        let description = "Synthetic package metadata for snapshot loading. ".repeat(6);
        for number in 0..count {
            index.add_package(parse_paragraph_str(&format!(
                "Package: fixture-{number:06}\nVersion: 1.2.3-1\nArchitecture: amd64\nDescription: {description}\nDepends: libc6 (>= 2.34), libgcc-s1, zlib1g\nFilename: pool/main/f/fixture-{number:06}.deb\nInstalled-Size: 1024\nSize: 524288\n",
            ), "main", "stable", "fixture")?);
        }
        let raw = rkyv::to_bytes::<rkyv::rancor::Error>(&index)?;
        let mut compressed = b"ODXI".to_vec();
        compressed.extend_from_slice(&2_u32.to_le_bytes());
        compressed.extend_from_slice(&lz4_flex::compress_prepend_size(&raw));
        let mmap_path = directory.path().join("index.mmap");
        let legacy_path = directory.path().join("index.lz4");
        fs::write(&mmap_path, &raw)?;
        fs::write(&legacy_path, &compressed)?;
        let raw_bytes = raw.len();
        let compressed_bytes = compressed.len();
        drop((raw, compressed, index));

        let measure = |legacy: bool| -> Result<u128> {
            let start = std::time::Instant::now();
            let (index, mapped) = if legacy {
                // Compare redundant LZ4 decoding plus an owned archive
                // snapshot against deriving both views from one snapshot.
                let index = {
                    let framed = fs::read(&legacy_path)?;
                    anyhow::ensure!(
                        framed.get(..8) == Some(b"ODXI\x02\x00\x00\x00"),
                        "fixture header"
                    );
                    let bytes = lz4_flex::decompress_size_prepended(&framed[8..])?;
                    rkyv::from_bytes::<DebianPackageIndex, rkyv::rancor::Error>(&bytes)?
                };
                let mapped = DebianMmapIndex::open(&mmap_path)?;
                anyhow::ensure!(
                    mapped.generation() == index.updated_at,
                    "fixture generation"
                );
                (index, mapped)
            } else {
                let mapped = DebianMmapIndex::open(&mmap_path)?;
                (mapped.deserialize()?, mapped)
            };
            assert_eq!(index.packages.len(), count);
            assert_eq!(
                index
                    .get("fixture-000000")
                    .context("fixture lookup")?
                    .version,
                "1.2.3-1"
            );
            let mut cache = DebianIndexCache::default();
            hydrate_index_cache(&mut cache, index, HashMap::new());
            // Include destruction in both timings; prevent dead-code removal.
            drop(std::hint::black_box((cache, mapped)));
            Ok(start.elapsed().as_micros())
        };
        measure(true)?;
        measure(false)?;
        let mut legacy_us = Vec::new();
        let mut snapshot_us = Vec::new();
        for sample in 0..7 {
            if sample % 2 == 0 {
                legacy_us.push(measure(true)?);
                snapshot_us.push(measure(false)?);
            } else {
                snapshot_us.push(measure(false)?);
                legacy_us.push(measure(true)?);
            }
        }
        println!(
            "SNAPSHOT_BENCH {}",
            serde_json::json!({
                "packages": count, "raw_bytes": raw_bytes, "compressed_bytes": compressed_bytes,
                "legacy_us": legacy_us, "snapshot_us": snapshot_us,
                "cache_state": "fresh readers; warm OS page cache; one warmup per path",
                "storage": "owned bounded buffers; not mmap",
            })
        );
    }
    Ok(())
}

#[test]
fn native_and_mmap_views_use_the_same_snapshot() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let mut index = DebianPackageIndex::new();
    index.updated_at = 42;
    index.add_package(parse_paragraph_str(
        "Package: demo\nVersion: 1\nArchitecture: amd64\nDescription: fixture\n",
        "main",
        "stable",
        "fixture",
    )?);
    let old_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&index)?;
    let mut legacy = b"ODXI".to_vec();
    legacy.extend_from_slice(&2_u32.to_le_bytes());
    legacy.extend_from_slice(&lz4_flex::compress_prepend_size(&old_bytes));
    let legacy_path = directory.path().join("debian_index_v8.lz4");
    fs::write(&legacy_path, &legacy)?;
    index.packages[0].version = "2".to_string();
    let path = directory.path().join("debian_index_v8.mmap");
    let mut pending = tempfile::NamedTempFile::new_in(directory.path())?;
    std::io::Write::write_all(
        pending.as_file_mut(),
        &rkyv::to_bytes::<rkyv::rancor::Error>(&index)?,
    )?;
    pending.as_file().sync_all()?;
    let mapped = DebianMmapIndex::from_file(pending.as_file())?;
    pending.persist(&path)?;
    let native = mapped.deserialize()?;
    assert_eq!(native.updated_at, mapped.generation());
    assert_eq!(
        native.get("demo").context("native package")?.version,
        mapped
            .get("demo")?
            .context("mapped package")?
            .version
            .as_str(),
        "equal timestamps cannot justify combining different metadata snapshots"
    );
    assert_eq!(native.get("demo").context("native package")?.version, "2");
    index.packages[0].version = "3".to_string();
    crate::core::safe_ops::atomic_write_file_sync(
        &path,
        rkyv::to_bytes::<rkyv::rancor::Error>(&index)?,
    )?;
    let replacement = DebianMmapIndex::open(&path)?;
    assert_eq!(
        replacement
            .deserialize()?
            .get("demo")
            .context("replacement package")?
            .version,
        "3"
    );
    assert_eq!(
        mapped
            .deserialize()?
            .get("demo")
            .context("retained package")?
            .version,
        "2"
    );
    assert_eq!(
        fs::read(&legacy_path)?,
        legacy,
        "legacy duplicates remain untouched"
    );
    Ok(())
}

#[test]
fn mapped_index_snapshot_round_trips_to_native() -> Result<()> {
    let mut index = DebianPackageIndex::new();
    index.add_package(DebianPackage {
        name: "demo".to_string(),
        version: "1.0".to_string(),
        description: String::new(),
        section: String::new(),
        priority: String::new(),
        installed_size: 0,
        maintainer: String::new(),
        architecture: debian_arch().to_string(),
        depends: Vec::new(),
        filename: String::new(),
        size: 0,
        sha256: String::new(),
        homepage: String::new(),
        component: "main".to_string(),
        suite: "stable".to_string(),
        source_key: "deb.example_debian".to_string(),
    });
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("index.mmap");
    fs::write(&path, rkyv::to_bytes::<rkyv::rancor::Error>(&index)?)?;
    let decoded = DebianMmapIndex::open(&path)?.deserialize()?;
    assert_eq!(
        decoded.get("demo").map(|package| package.version.as_str()),
        Some("1.0")
    );
    Ok(())
}

#[test]
fn non_archive_inputs_are_rejected_by_snapshot_reader() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("index.mmap");
    for bytes in [
        b"short".as_slice(),
        b"NOPE\x01\x00\x00\x00bad",
        b"ODXI\x02\x00\x00\x00bad",
        b"ODXI\x01\x00\x00\x00bad",
    ] {
        fs::write(&path, bytes)?;
        assert!(DebianMmapIndex::open(&path).is_err());
    }
    Ok(())
}

#[test]
fn empty_snapshot_deserializes_without_becoming_a_cache_miss() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("empty.mmap");
    fs::write(
        &path,
        rkyv::to_bytes::<rkyv::rancor::Error>(&DebianPackageIndex::new())?,
    )?;
    let mapped = DebianMmapIndex::open(&path)?;
    assert!(mapped.deserialize()?.packages.is_empty());
    assert!(mapped.packages()?.is_empty());
    Ok(())
}

#[test]
fn rebuild_package_index_uses_only_current_lists() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let kept = directory
        .path()
        .join("kept_dists_stable_main_binary-amd64_Packages");
    let removed = directory
        .path()
        .join("removed_dists_stable_main_binary-amd64_Packages");
    fs::write(&kept, b"Package: kept\nVersion: 1\nArchitecture: amd64\n\n")?;
    fs::write(
        &removed,
        b"Package: removed\nVersion: 2\nArchitecture: amd64\n\n",
    )?;
    let before = rebuild_package_index(&[kept.clone(), removed.clone()])?;
    assert!(before.get("kept").is_some());
    assert!(before.get("removed").is_some());
    let mut sources = HashMap::from([
        (kept.clone(), required_mtime(&kept)?),
        (removed.clone(), required_mtime(&removed)?),
    ]);
    let mut cache = DebianIndexCache::default();
    assert_eq!(cache.refresh_requirement(&sources), IndexRefresh::Disk);
    hydrate_index_cache(&mut cache, before, sources.clone());
    assert_eq!(cache.refresh_requirement(&sources), IndexRefresh::Memory);

    fs::remove_file(&removed)?;
    sources.remove(&removed);
    assert_eq!(cache.refresh_requirement(&sources), IndexRefresh::Rebuild);
    let after = rebuild_package_index(std::slice::from_ref(&kept))?;
    assert_eq!(after.packages().len(), 1);
    assert!(after.get("kept").is_some());
    assert!(after.get("removed").is_none());
    assert!(after.get_name_arch("removed", "amd64").is_none());
    assert!(
        after
            .get_name_arch_component("removed", "amd64", "main")
            .is_none()
    );
    hydrate_index_cache(&mut cache, after, sources.clone());
    assert_eq!(cache.refresh_requirement(&sources), IndexRefresh::Memory);
    fs::remove_file(kept)?;
    sources.clear();
    assert_eq!(cache.refresh_requirement(&sources), IndexRefresh::Rebuild);
    let empty = rebuild_package_index(&[])?;
    assert!(empty.packages().is_empty());
    assert!(empty.get("kept").is_none());
    assert!(empty.get_name_arch("kept", "amd64").is_none());
    assert!(
        empty
            .get_name_arch_component("kept", "amd64", "main")
            .is_none()
    );
    hydrate_index_cache(&mut cache, empty, sources.clone());
    assert_eq!(cache.refresh_requirement(&sources), IndexRefresh::Memory);
    Ok(())
}

#[test]
fn rebuild_package_index_rejects_incomplete_input() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let good = directory.path().join("good_Packages");
    let bad = directory.path().join("bad_Packages");
    fs::write(&good, b"Package: kept\nVersion: 1\nArchitecture: amd64\n\n")?;
    fs::write(&bad, b"Version: 2\n\n")?;
    assert!(rebuild_package_index(&[good.clone(), bad.clone()]).is_err());
    fs::remove_file(&bad)?;
    assert!(rebuild_package_index(&[good, bad]).is_err());
    Ok(())
}

#[test]
fn disk_cache_rejects_removed_package_lists() -> Result<()> {
    use std::fs::FileTimes;
    use std::time::{Duration, UNIX_EPOCH};

    let directory = tempfile::tempdir()?;
    for extension in ["lz4", "mmap", "fst"] {
        let lists = directory.path().join(extension);
        fs::create_dir(&lists)?;
        let kept = lists.join("kept_dists_stable_main_binary-amd64_Packages");
        let removed = lists.join("removed_dists_stable_main_binary-amd64_Packages");
        for path in [&kept, &removed] {
            fs::write(path, b"Package: fixture\nVersion: 1\n")?;
            File::open(path)?
                .set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(10)))?;
        }
        File::open(&lists)?
            .set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(10)))?;
        let cache = directory.path().join(format!("index.{extension}"));
        fs::write(&cache, b"cache")?;
        File::open(&cache)?
            .set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(20)))?;
        assert!(disk_cache_is_fresh(&cache, &lists));

        fs::remove_file(removed)?;
        File::open(&lists)?
            .set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(30)))?;
        assert!(
            !disk_cache_is_fresh(&cache, &lists),
            "{extension} must not validate only the surviving list's old timestamp"
        );
        fs::remove_file(kept)?;
        assert!(!disk_cache_is_fresh(&cache, &lists));
        fs::remove_dir(lists)?;
        assert!(!disk_cache_is_fresh(
            &cache,
            directory.path().join(extension).as_path()
        ));
    }
    Ok(())
}

#[test]
fn disk_cache_older_than_an_apt_package_list_is_stale() -> Result<()> {
    use std::fs::FileTimes;
    use std::time::{Duration, UNIX_EPOCH};

    let directory = tempfile::tempdir()?;
    let lists = directory.path().join("lists");
    std::fs::create_dir(&lists)?;
    let cache = directory.path().join("debian_index_v8.mmap");
    let packages = lists.join("mirror_dists_stable_main_binary-amd64_Packages");
    std::fs::write(&cache, b"cache")?;
    std::fs::write(&packages, b"Package: demo\n")?;
    std::fs::File::options()
        .write(true)
        .open(&cache)?
        .set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(10)))?;
    std::fs::File::options()
        .write(true)
        .open(&packages)?
        .set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(20)))?;

    assert!(!disk_cache_is_fresh(&cache, &lists));
    File::open(&lists)?
        .set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(10)))?;

    std::fs::File::options()
        .write(true)
        .open(&cache)?
        .set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(30)))?;
    assert!(disk_cache_is_fresh(&cache, &lists));
    Ok(())
}

#[test]
fn parse_paragraph_reads_required_and_numeric_fields() -> Result<()> {
    let paragraph = "Package: vim\nVersion: 2:9.1.0-1\nArchitecture: amd64\nDescription: Vi IMproved - enhanced vi editor\nSection: editors\nPriority: optional\nInstalled-Size: 3500\n";

    let package = parse_paragraph_str(paragraph, "main", "bookworm", "deb.example_debian")?;

    assert_eq!(package.name, "vim");
    assert_eq!(package.source_key, "deb.example_debian");
    assert_eq!(package.version, "2:9.1.0-1");
    assert_eq!(package.description, "Vi IMproved - enhanced vi editor");
    assert_eq!(package.installed_size, 3500 * 1024);
    Ok(())
}

#[test]
fn apt_fields_ignore_case_and_surrounding_whitespace() -> Result<()> {
    let paragraph = "Package: demo \t\nVersion: 1 \nArchitecture: amd64 \nSiZe: 42 \ninstalled-size: 2\npre-DEPENDS: libc6,\n bash\nsha256: abc\n";
    let package = parse_paragraph_str(paragraph, "main", "bookworm", "mirror")?;
    assert_eq!(package.name, "demo");
    assert_eq!(package.version, "1");
    assert_eq!(package.architecture, "amd64");
    assert_eq!(package.size, 42);
    assert_eq!(package.installed_size, 2048);
    assert_eq!(package.depends, ["libc6", "bash"]);
    assert_eq!(package.sha256, "abc");
    assert!(
        parse_paragraph_str(
            &paragraph.replace("42", "invalid"),
            "main",
            "bookworm",
            "mirror"
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn parse_paragraph_preserves_description_continuations() -> Result<()> {
    let paragraph = "Package: curl\nVersion: 8.5.0-1\nArchitecture: amd64\nDescription: command line tool for transferring data\n curl is a tool to transfer data from or to a server\n .\n using one of the supported protocols.\nSection: net\n";

    let package = parse_paragraph_str(paragraph, "main", "bookworm", "deb.example_debian")?;

    assert_eq!(
        package.description,
        "command line tool for transferring data\ncurl is a tool to transfer data from or to a server\n\nusing one of the supported protocols."
    );
    Ok(())
}

#[test]
fn status_parser_preserves_description_continuations() {
    let paragraph = "Package: demo\nVersion: 1.0\nArchitecture: amd64\nDescription: first line\n second line\n .\n final line\n";

    let (_, _, description, _) = parse_status_paragraph(paragraph).expect("valid status paragraph");

    assert_eq!(description, "first line\nsecond line\n\nfinal line");
}

#[test]
fn parse_paragraph_rejects_missing_package_name() {
    assert!(
        parse_paragraph_str(
            "Version: 1.0\nArchitecture: amd64\n",
            "main",
            "bookworm",
            "deb.example_debian"
        )
        .is_err()
    );
}

#[test]
fn parse_paragraph_rejects_invalid_numeric_fields() {
    let error = parse_paragraph_str(
        "Package: curl\nVersion: 1\nArchitecture: amd64\nSize: many\n",
        "main",
        "bookworm",
        "deb.example_debian",
    )
    .expect_err("a nonnumeric package size must be rejected");

    assert!(error.to_string().contains("Invalid Size value"));
}

#[test]
fn parse_paragraph_reads_multiline_dependencies() -> Result<()> {
    let paragraph = "Package: bash\nVersion: 1\nArchitecture: amd64\nDepends: libc6 (>=\n 2.38), libreadline8 (>= 8.1), libtinfo6 |\n ncurses-term\n";

    let package = parse_paragraph_str(paragraph, "main", "bookworm", "deb.example_debian")?;

    assert_eq!(
        package.depends,
        [
            "libc6 (>= 2.38)",
            "libreadline8 (>= 8.1)",
            "libtinfo6 | ncurses-term"
        ]
    );
    let pre_depends = parse_paragraph_str(
        "Package: init-system\nVersion: 1\nArchitecture: amd64\nPre-Depends: libc6 (>= 2.36)\n",
        "main",
        "bookworm",
        "deb.example_debian",
    )?;
    assert_eq!(pre_depends.depends, ["libc6 (>= 2.36)"]);
    Ok(())
}

#[test]
fn test_mmap_index_open_nonexistent_file() {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let test_file = temp_dir.path().join("does_not_exist.rkyv");

    let result = DebianMmapIndex::open(&test_file);
    assert!(result.is_err(), "Should fail to open nonexistent file");
}

#[test]
fn test_mmap_index_get_corrupted_archive() {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let test_file = temp_dir.path().join("corrupted.rkyv");
    std::fs::write(&test_file, b"corrupted data").unwrap();

    let result = DebianMmapIndex::open(&test_file);

    assert!(result.is_err(), "Should reject a corrupted archive at open");
}

#[test]
fn test_mmap_index_open_empty_file() {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let test_file = temp_dir.path().join("empty.rkyv");
    std::fs::write(&test_file, b"").unwrap();

    let result = DebianMmapIndex::open(&test_file);

    assert!(result.is_err(), "Should reject an empty archive at open");
}

#[test]
fn test_mmap_index_packages_corrupted() {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let test_file = temp_dir.path().join("corrupted.rkyv");
    std::fs::write(&test_file, vec![0xFF; 100]).unwrap();

    let result = DebianMmapIndex::open(&test_file);

    assert!(result.is_err(), "Should reject a corrupted archive at open");
}

#[test]
fn test_clean_package_cache_test_mode() {
    if crate::core::testing::run_isolated_test(
        "package_managers::debian_db::db::tests::test_clean_package_cache_test_mode",
    ) {
        return;
    }
    let _guard = EnvVarGuard::set("OMG_TEST_MODE", "1");

    let result = clean_package_cache().unwrap();
    assert_eq!(result.0, 5); // files removed
    assert_eq!(result.1, 50_000_000); // bytes freed
}

#[test]
fn test_list_orphans_test_mode() {
    if crate::core::testing::run_isolated_test(
        "package_managers::debian_db::db::tests::test_list_orphans_test_mode",
    ) {
        return;
    }
    let _guard = EnvVarGuard::set("OMG_TEST_MODE", "1");

    let orphans = list_orphans_fast().unwrap();
    assert_eq!(orphans.len(), 1);
    assert_eq!(orphans[0], "libunused1");
}

#[test]
fn status_sizes_accept_mixed_line_endings_and_unicode_descriptions() {
    let content = "Package: apt\r\nStatus: install ok installed\r\nDescription: café\r\nInstalled-Size: 4\r\n\r\nPackage: vim\nStatus: install ok installed\nDescription: 编辑器\nInstalled-Size: 3\n\nPackage: curl\r\nStatus: install ok installed\r\nInstalled-Size: 2";
    assert_eq!(
        packages_with_sizes_from_status(content).expect("valid mixed control file"),
        vec![
            ("apt".to_string(), 4 * 1024),
            ("vim".to_string(), 3 * 1024),
            ("curl".to_string(), 2 * 1024),
        ]
    );
}

#[test]
fn test_packages_with_sizes_from_status_last_paragraph_without_trailing_blank() {
    let without_blank = "Package: apt\nStatus: install ok installed\nInstalled-Size: 4\n\nPackage: vim\nStatus: install ok installed\nInstalled-Size: 3";
    assert_eq!(
        packages_with_sizes_from_status(without_blank).expect("valid sizes"),
        vec![("apt".to_string(), 4 * 1024), ("vim".to_string(), 3 * 1024),]
    );
    let with_blank = "Package: vim\nStatus: install ok installed\nInstalled-Size: 3\n\n";
    assert_eq!(
        packages_with_sizes_from_status(with_blank).expect("valid sizes"),
        vec![("vim".to_string(), 3 * 1024)]
    );
}

#[test]
fn test_installed_size_parse_rejects_corrupt_values() {
    let corrupt = "Package: vim\nStatus: install ok installed\nInstalled-Size: not-a-number";
    let error = package_size_from_status(corrupt, "vim")
        .expect_err("corrupt Installed-Size must not look like zero bytes");
    assert!(
        error.to_string().contains("invalid Installed-Size"),
        "got: {error}"
    );
    let list_error = packages_with_sizes_from_status(corrupt)
        .expect_err("corrupt Installed-Size must not omit the package as zero");
    assert!(
        list_error.to_string().contains("invalid Installed-Size"),
        "got: {list_error}"
    );
    assert_eq!(
        package_size_from_status(
            "Package: vim\nStatus: install ok installed\nInstalled-Size: 3",
            "vim",
        )
        .expect("valid size")
        .expect("installed"),
        3 * 1024
    );
    assert_eq!(
        package_size_from_status(
            "Package: vim\nStatus: install ok installed\nInstalled-Size: 3",
            "bash",
        )
        .expect("missing package is a miss"),
        None
    );
}

#[test]
fn package_sizes_ignore_removed_and_partial_dpkg_states() {
    let content = "Package: installed\nStatus: install ok installed\nInstalled-Size: 3\n\nPackage: removed\nStatus: deinstall ok config-files\nInstalled-Size: 8\n\nPackage: partial\nStatus: install ok half-installed\nInstalled-Size: 5";

    assert_eq!(package_size_from_status(content, "removed").unwrap(), None);
    assert_eq!(
        packages_with_sizes_from_status(content).unwrap(),
        [("installed".to_string(), 3 * 1024)]
    );
}

#[test]
fn update_candidates_are_deduplicated_with_debian_version_ordering() {
    let updates = best_update_versions([
        ("zlib".to_string(), "1.0".to_string(), "2.0~rc1".to_string()),
        ("zlib".to_string(), "1.0".to_string(), "2.0".to_string()),
        ("apt".to_string(), "1.0".to_string(), "1.1".to_string()),
        ("apt".to_string(), "1.0".to_string(), "1.1".to_string()),
    ]);

    assert_eq!(
        updates,
        [
            ("apt".to_string(), "1.0".to_string(), "1.1".to_string()),
            ("zlib".to_string(), "1.0".to_string(), "2.0".to_string()),
        ]
    );
}

#[test]
fn installed_status_accepts_held_packages_but_not_partial_states() {
    assert!(status_paragraph_is_installed(
        "Package: libc6\nStatus: hold ok installed\nVersion: 2.1"
    ));
    assert!(!status_paragraph_is_installed(
        "Package: libc6\nStatus: install ok half-installed\nVersion: 2.1"
    ));
    assert!(!status_paragraph_is_installed(
        "Package: libc6\nVersion: 2.1"
    ));
}

#[test]
fn installed_version_lookup_matches_exact_installed_architectures() {
    let mut installed = AHashMap::new();
    installed.insert(("libc6", "amd64"), "2.36-1");
    installed.insert(("libc6", "i386"), "2.35-1");

    assert_eq!(
        installed_version_for_arch(&installed, "libc6", "amd64", "amd64"),
        Some("2.36-1")
    );
    assert_eq!(
        installed_version_for_arch(&installed, "libc6", "i386", "amd64"),
        Some("2.35-1")
    );
    assert_eq!(
        installed_version_for_arch(&installed, "libc6", "arm64", "amd64"),
        None
    );
    assert_eq!(
        installed_version_for_arch(&installed, "libc6", "all", "amd64"),
        Some("2.36-1")
    );

    let native_only = AHashMap::from([(("libc6", "amd64"), "2.36-1")]);
    assert_eq!(
        installed_version_for_arch(&native_only, "libc6", "i386", "amd64"),
        None
    );
}

#[test]
fn test_dependencies_from_status_last_paragraph_without_trailing_blank() {
    let last_is_target = "Package: gvim\nStatus: install ok installed\nDepends: vim\n\nPackage: vim\nStatus: install ok installed\nDepends: libc6";
    let (deps, reverse) = dependencies_from_status(last_is_target, "vim");
    assert_eq!(deps, vec!["libc6".to_string()]);
    assert_eq!(reverse, vec!["gvim".to_string()]);

    let last_is_reverse = "Package: vim\nStatus: install ok installed\nDepends: libc6\n\nPackage: gvim\nStatus: install ok installed\nDepends: vim";
    let (deps, reverse) = dependencies_from_status(last_is_reverse, "vim");
    assert_eq!(deps, vec!["libc6".to_string()]);
    assert_eq!(reverse, vec!["gvim".to_string()]);
}

#[test]
fn dependencies_include_pre_depends_and_ignore_removed_reverse_dependencies() {
    let content = "Package: target\nStatus: install ok installed\nPre-Depends: init-system (>= 1)\nDepends: libc6\n\nPackage: live-client\nStatus: install ok installed\nDepends: target\n\nPackage: removed-client\nStatus: deinstall ok config-files\nDepends: target";

    let (dependencies, reverse) = dependencies_from_status(content, "target");
    assert_eq!(dependencies, ["init-system", "libc6"]);
    assert_eq!(reverse, ["live-client"]);
}

#[test]
fn incomplete_dpkg_states_are_not_treated_as_installed() {
    let content = "Package: partial\nStatus: install ok half-installed\nVersion: 1.0\nDepends: libc6\n\nPackage: complete\nStatus: hold ok installed\nVersion: 2.0\nDepends: libc6";

    assert_eq!(installed_version_from_status(content, "partial"), None);
    assert_eq!(
        installed_version_from_status(content, "complete").as_deref(),
        Some("2.0")
    );
    let dependencies = dependency_map_from_status(content);
    assert!(!dependencies.contains_key("partial"));
    assert_eq!(dependencies["complete"], ["libc6"]);
}

#[test]
fn status_dependencies_unfold_forward_and_reverse_edges() {
    let content = "Package: app\nStatus: install ok installed\nDepends: first (>= 1),\n second:any |\n\tthird (= 2)\nPre-Depends: prefirst,\n\tpresecond:native\nDescription: unrelated\n ghost\nRecommends: softfirst,\n softsecond\n\nPackage: removed\nStatus: deinstall ok config-files\nDepends: first,\n second\n";
    assert_eq!(
        dependencies_from_status(content, "app").0,
        ["first", "second", "third", "prefirst", "presecond"]
    );
    assert_eq!(dependencies_from_status(content, "second").1, ["app"]);
    assert_eq!(dependencies_from_status(content, "presecond").1, ["app"]);
}

#[test]
fn status_dependency_map_unfolds_recommends_without_description_leaks() {
    let content = "Package: app\nStatus: install ok installed\nDepends: first,\n\tsecond:any | third\nPre-Depends: prefirst,\n presecond\nRecommends: softfirst,\n\tsoftsecond\nDescription: unrelated\n ghost\n\nPackage: partial\nStatus: install ok half-installed\nDepends: first,\n second\n";
    let dependencies = dependency_map_from_status(content);
    assert_eq!(
        dependencies["app"],
        [
            "first",
            "second",
            "third",
            "prefirst",
            "presecond",
            "softfirst",
            "softsecond"
        ]
    );
    assert!(!dependencies.contains_key("partial"));
}

#[test]
fn status_dependencies_fold_version_constraints_and_alternatives_as_one_value() {
    let content = "Package: app\r\nStatus: install ok installed\r\nDepends: first (>=\r\n 1), second\r\n | third:any\r\n\r\nPackage: client\r\nStatus: install ok installed\r\nPre-Depends: first,\r\n app\r\n";
    let (dependencies, reverse) = dependencies_from_status(content, "app");
    assert_eq!(dependencies, ["first", "second", "third"]);
    assert_eq!(reverse, ["client"]);
    assert_eq!(dependency_map_from_status(content)["app"], dependencies);
}

#[test]
fn test_installed_version_from_status_last_paragraph_without_trailing_blank() {
    let with_blank = "Package: vim\nStatus: install ok installed\nVersion: 2:9.1.0-1\n\n";
    let without_blank = "Package: vim\nStatus: install ok installed\nVersion: 2:9.1.0-1";
    assert_eq!(
        installed_version_from_status(with_blank, "vim").as_deref(),
        Some("2:9.1.0-1")
    );
    assert_eq!(
        installed_version_from_status(without_blank, "vim").as_deref(),
        Some("2:9.1.0-1")
    );
    assert_eq!(installed_version_from_status(without_blank, "bash"), None);
}

#[test]
fn test_build_dependency_map_missing_status_is_an_error() {
    if Path::new("/var/lib/dpkg/status").exists() {
        build_dependency_map().expect("existing dpkg status must parse");
        return;
    }
    let error = build_dependency_map()
        .expect_err("missing dpkg status must not look like zero dependencies");
    assert!(
        error.to_string().contains("dpkg status file not found"),
        "got: {error}"
    );
}

#[test]
fn installed_names_missing_status_is_an_error() {
    if Path::new("/var/lib/dpkg/status").exists() {
        installed_names().expect("existing dpkg status must load");
        return;
    }
    let error = installed_names()
        .expect_err("missing dpkg status must not look like an empty installed set");
    assert!(
        error.to_string().contains("/var/lib/dpkg/status"),
        "got: {error}"
    );
}

#[test]
fn test_extract_component_from_path_binary_pattern() {
    let p = Path::new(
        "/var/lib/apt/lists/deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages",
    );
    assert_eq!(extract_component_from_path(p), "main");
}

#[test]
fn test_extract_component_from_path_simple_pattern() {
    let p = Path::new("/tmp/contrib_amd64_Packages");
    assert_eq!(extract_component_from_path(p), "contrib");
}

#[test]
fn mmap_lookup_preserves_qualified_query_selection() -> Result<()> {
    let mut index = DebianPackageIndex::new();
    for (architecture, component, version) in [
        ("amd64", "main", "1.0"),
        ("amd64", "contrib", "2.0"),
        ("i386", "main", "3.0"),
    ] {
        let paragraph = format!(
            "Package: demo\nVersion: {version}\nArchitecture: {architecture}\nDescription: fixture\n"
        );
        index.add_package(parse_paragraph_str(
            &paragraph, component, "stable", "fixture",
        )?);
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("index.mmap");
    let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&index)
        .map_err(|error| anyhow::anyhow!("fixture serialization: {error}"))?;
    fs::write(&path, &bytes)?;
    let mapped = DebianMmapIndex::open(&path)?;

    for (query, architecture, component, version) in [
        ("demo:amd64", "amd64", "main", "1.0"),
        ("demo:amd64:contrib", "amd64", "contrib", "2.0"),
        ("demo:i386", "i386", "main", "3.0"),
        ("demo:i386:absent", "i386", "main", "3.0"),
    ] {
        let package = mapped
            .get(query)?
            .with_context(|| format!("mmap lost qualified lookup {query}"))?;
        assert_eq!(package.name.as_str(), "demo");
        assert_eq!(package.architecture.as_str(), architecture);
        assert_eq!(package.component.as_str(), component);
        assert_eq!(package.version.as_str(), version);
    }
    let expected = index.get_query("demo").context("normal index result")?;
    let actual = mapped.get("demo")?.context("mapped index result")?;
    assert_eq!(actual.architecture.as_str(), expected.architecture);
    assert_eq!(actual.component.as_str(), expected.component);
    assert_eq!(actual.version.as_str(), expected.version);
    for query in ["demo:unknown", "demo:unknown:absent", "missing:amd64:main"] {
        assert!(
            index.get_query(query).is_none(),
            "normal index must not fall back to another architecture for {query}"
        );
        assert!(
            mapped.get(query)?.is_none(),
            "mapped index must not fall back to another architecture for {query}"
        );
    }
    Ok(())
}

#[test]
fn test_index_get_query_name_arch_component() {
    let mut idx = DebianPackageIndex::new();

    idx.add_package(DebianPackage {
        name: "bash".to_string(),
        version: "5.2.15-2".to_string(),
        description: "GNU shell".to_string(),
        section: "shells".to_string(),
        priority: "required".to_string(),
        installed_size: 100,
        maintainer: "Debian".to_string(),
        architecture: "amd64".to_string(),
        depends: vec![],
        filename: "pool/main/b/bash/bash_amd64.deb".to_string(),
        size: 100,
        sha256: "x".to_string(),
        homepage: "https://example.org".to_string(),
        component: "main".to_string(),
        suite: "bookworm".to_string(),
        source_key: "deb.debian.org_debian".to_string(),
    });

    idx.add_package(DebianPackage {
        name: "bash".to_string(),
        version: "5.2.15-1".to_string(),
        description: "GNU shell".to_string(),
        section: "shells".to_string(),
        priority: "required".to_string(),
        installed_size: 100,
        maintainer: "Debian".to_string(),
        architecture: "amd64".to_string(),
        depends: vec![],
        filename: "pool/contrib/b/bash/bash_amd64.deb".to_string(),
        size: 100,
        sha256: "x".to_string(),
        homepage: "https://example.org".to_string(),
        component: "contrib".to_string(),
        suite: "bookworm".to_string(),
        source_key: "deb.debian.org_debian".to_string(),
    });

    idx.add_package(DebianPackage {
        name: "bash".to_string(),
        version: "5.2.14-1".to_string(),
        description: "GNU shell".to_string(),
        section: "shells".to_string(),
        priority: "required".to_string(),
        installed_size: 100,
        maintainer: "Debian".to_string(),
        architecture: "i386".to_string(),
        depends: vec![],
        filename: "pool/main/b/bash/bash_i386.deb".to_string(),
        size: 100,
        sha256: "x".to_string(),
        homepage: "https://example.org".to_string(),
        component: "main".to_string(),
        suite: "bookworm".to_string(),
        source_key: "deb.debian.org_debian".to_string(),
    });

    let by_name = idx.get_query("bash").expect("name lookup");
    assert_eq!(by_name.architecture, "amd64");
    assert_eq!(by_name.component, "main");
    let best = idx.best_candidates();
    assert_eq!(best.len(), 1);
    assert!(std::ptr::eq(best[0], by_name));

    let by_arch = idx.get_query("bash:i386").expect("arch lookup");
    assert_eq!(by_arch.architecture, "i386");

    let by_arch_component = idx
        .get_query("bash:amd64:contrib")
        .expect("arch+component lookup");
    assert_eq!(by_arch_component.component, "contrib");
}

#[test]
fn is_installed_fast_test_mode_returns_ok_for_known_and_unknown() {
    if crate::core::testing::run_isolated_test(
        "package_managers::debian_db::db::tests::is_installed_fast_test_mode_returns_ok_for_known_and_unknown",
    ) {
        return;
    }
    let _guard = EnvVarGuard::set("OMG_TEST_MODE", "1");

    let installed = is_installed_fast("apt").expect("test-mode install lookup");
    assert!(installed);
    let unknown = is_installed_fast("definitely-not-installed").expect("test-mode missing lookup");
    assert!(!unknown);
}

#[test]
fn read_auto_installed_names_missing_file_is_empty_set() {
    let names = read_auto_installed_names(Path::new("/no/such/extended_states"))
        .expect("missing extended_states is an empty auto-install set");
    assert!(names.is_empty());
}

#[test]
fn auto_installed_names_from_extended_states_reads_auto_flag() {
    let content = concat!(
        "Package: libc6\nAuto-Installed: 1\n\n",
        "package: libcase\narchitecture: i386\nauto-installed: 1\n",
        "Description: folded\n Auto-Installed: 0\n\n",
        "Package: bash\nAuto-Installed: 0\n",
        "Description: folded\n Auto-Installed: 1\n",
    );
    let names = auto_installed_names_from_extended_states(content);
    assert!(names.contains("libc6"));
    assert!(names.contains("libcase:i386"));
    assert!(!names.contains("bash"));
}

#[test]
#[serial_test::serial]
fn installed_auto_flags_apply_native_architecture_only_to_all_packages() {
    let directory = tempfile::tempdir().unwrap();
    let status = directory.path().join("status");
    let extended = directory.path().join("extended_states");
    let foreign_architecture = if debian_arch() == "amd64" {
        "i386"
    } else {
        "amd64"
    };
    fs::write(
        &status,
        format!("Package: all-auto\nStatus: install ok installed\nVersion: 1\nArchitecture: all\n\nPackage: all-manual\nStatus: install ok installed\nVersion: 1\nArchitecture: all\n\nPackage: all-foreign-flag\nStatus: install ok installed\nVersion: 1\nArchitecture: all\n\nPackage: legacy-all\nStatus: install ok installed\nVersion: 1\nArchitecture: all\n\nPackage: foreign-native-flag\nStatus: install ok installed\nVersion: 1\nArchitecture: {foreign_architecture}\n"),
    )
    .unwrap();
    fs::write(
        &extended,
        format!("Package: all-auto\nArchitecture: {}\nAuto-Installed: 1\n\nPackage: all-foreign-flag\nArchitecture: {foreign_architecture}\nAuto-Installed: 1\n\nPackage: legacy-all\nAuto-Installed: 1\n\nPackage: foreign-native-flag\nArchitecture: {}\nAuto-Installed: 1\n", debian_arch(), debian_arch()),
    )
    .unwrap();

    let installed = list_installed_from_paths(&status, &extended).unwrap();
    assert_eq!(installed.len(), 5);
    assert!(
        installed
            .iter()
            .filter(|package| package.name != "foreign-native-flag")
            .all(|package| package.architecture == "all")
    );
    assert!(
        !installed
            .iter()
            .find(|package| package.name == "all-auto")
            .unwrap()
            .is_explicit,
        "APT records an Architecture:all package's automatic flag under the native architecture"
    );
    assert!(
        !installed
            .iter()
            .find(|package| package.name == "legacy-all")
            .unwrap()
            .is_explicit,
        "legacy architecture-free automatic flags must still apply"
    );
    for name in ["all-manual", "all-foreign-flag", "foreign-native-flag"] {
        assert!(
            installed
                .iter()
                .find(|package| package.name == name)
                .unwrap()
                .is_explicit,
            "{name} must not inherit an unrelated foreign-architecture flag"
        );
    }
    directory.close().unwrap();
}

#[test]
#[serial_test::serial]
fn installed_auto_flags_preserve_multilib_architecture() {
    let directory = tempfile::tempdir().unwrap();
    let status = directory.path().join("status");
    let extended = directory.path().join("extended_states");
    fs::write(&status, "Package: libexample\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\nPackage: libexample\nStatus: install ok installed\nVersion: 1\nArchitecture: i386\n").unwrap();
    fs::write(
        &extended,
        "Package: libexample\nArchitecture: i386\nAuto-Installed: 1\n",
    )
    .unwrap();
    let installed = list_installed_from_paths(&status, &extended).unwrap();
    assert!(
        installed
            .iter()
            .find(|package| package.architecture == "amd64")
            .unwrap()
            .is_explicit
    );
    assert!(
        !installed
            .iter()
            .find(|package| package.architecture == "i386")
            .unwrap()
            .is_explicit
    );
}

#[test]
#[serial_test::serial]
fn installed_snapshot_observes_replacement_preserving_mtime() {
    let directory = tempfile::tempdir().unwrap();
    let status = directory.path().join("status");
    let extended = directory.path().join("extended_states");
    fs::write(
        &status,
        "Package: before\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n",
    )
    .unwrap();
    assert_eq!(
        list_installed_from_paths(&status, &extended).unwrap()[0].name,
        "before"
    );
    let mtime = fs::metadata(&status).unwrap().modified().unwrap();
    let replacement = directory.path().join("replacement");
    fs::write(
        &replacement,
        "Package: afterx\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n",
    )
    .unwrap();
    fs::File::open(&replacement)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(mtime))
        .unwrap();
    fs::rename(&replacement, &status).unwrap();
    assert_eq!(
        list_installed_from_paths(&status, &extended).unwrap()[0].name,
        "afterx"
    );
}

#[test]
fn orphan_graph_reaches_installed_alternatives_virtual_providers_and_recommends() {
    let content = "Package: application\nStatus: install ok installed\nDepends: absent | actual-library, virtual-service\nRecommends: recommended\n\nPackage: actual-library\nStatus: install ok installed\n\nPackage: provider\nStatus: install ok installed\nProvides: virtual-service\n\nPackage: recommended\nStatus: install ok installed\n";
    let graph = dependency_map_from_status(content);
    assert!(graph["application"].contains(&"actual-library".to_owned()));
    assert!(graph["application"].contains(&"provider".to_owned()));
    assert!(graph["application"].contains(&"recommended".to_owned()));
}

#[test]
fn read_auto_installed_names_unreadable_file_is_error() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let path = dir.path().join("extended_states");
    std::fs::create_dir(&path).expect("directory is not a readable file");

    let error = read_auto_installed_names(&path)
        .expect_err("unreadable extended_states must not look like all packages are explicit");
    let message = format!("{error:#}");
    assert!(
        message.contains("Failed to read APT extended_states"),
        "got: {message}"
    );
}

#[test]
fn apt_lists_from_read_dir_allows_success() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    apt_lists_from_read_dir(fs::read_dir(dir.path())).expect("readable APT lists directory");
}

#[test]
fn apt_lists_from_read_dir_rejects_unreadable() {
    let error = apt_lists_from_read_dir(Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "denied",
    )))
    .expect_err("unreadable APT lists directory must not look empty");
    assert!(
        error
            .to_string()
            .contains("Failed to read APT lists directory"),
        "got: {error}"
    );
    let cause = error
        .downcast_ref::<std::io::Error>()
        .expect("original I/O error must remain available");
    assert_eq!(cause.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(cause.to_string(), "denied");
}

#[test]
fn apt_lists_entry_allows_success() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    std::fs::write(dir.path().join("foo_Packages"), b"").expect("lists file");
    let entry = fs::read_dir(dir.path())
        .expect("readable temp lists dir")
        .next()
        .expect("temp lists dir should contain one file");
    apt_lists_entry(entry).expect("readable APT lists entry must be kept");
}

#[test]
fn apt_lists_entry_rejects_error() {
    let error = apt_lists_entry(Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "denied",
    )))
    .expect_err("failed APT lists entry must not look like fewer Packages files");
    assert!(
        error
            .to_string()
            .contains("Failed to read APT lists directory entry"),
        "got: {error}"
    );
    let cause = error
        .downcast_ref::<std::io::Error>()
        .expect("original I/O error must remain available");
    assert_eq!(cause.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(cause.to_string(), "denied");
}

#[test]
fn required_mtime_allows_success() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let path = dir.path().join("status");
    std::fs::write(&path, b"").expect("status file");
    required_mtime(&path).expect("readable file mtime must be kept");
}

#[test]
fn required_mtime_rejects_missing() {
    let error = required_mtime(Path::new("/no/such/dpkg/status"))
        .expect_err("missing file mtime must not look like a cache hit");
    assert!(
        error.to_string().contains("Failed to read mtime"),
        "got: {error}"
    );
}

#[test]
fn optional_file_identity_missing_file_is_none() {
    let identity = DpkgFileIdentity::read(Path::new("/no/such/extended_states"))
        .expect("missing extended_states identity is optional");
    assert!(identity.is_none());
}

#[test]
fn optional_file_identity_rejects_unreadable_existing() {
    if crate::config::Settings::rerun_test_unprivileged(
        "package_managers::debian_db::db::tests::optional_file_identity_rejects_unreadable_existing",
    ) {
        return;
    }
    assert!(
        !crate::core::is_root(),
        "permission fixture must not run as root"
    );
    let dir = tempfile::TempDir::new().expect("temp dir");
    let nested = dir.path().join("extended_states");
    std::fs::create_dir(&nested).expect("nested dir");
    let original = std::fs::metadata(dir.path())
        .expect("parent metadata")
        .permissions();
    let mut denied = original.clone();
    std::os::unix::fs::PermissionsExt::set_mode(&mut denied, 0o000);
    std::fs::set_permissions(dir.path(), denied).expect("deny parent");
    let denied = std::fs::metadata(&nested).expect_err("fixture must enforce permission denial");
    assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
    println!(
        "[omg-permission-fixture] test=package_managers::debian_db::db::tests::optional_file_identity_rejects_unreadable_existing uid={} errno=PermissionDenied",
        nix::unistd::geteuid()
    );
    let result = DpkgFileIdentity::read(&nested);
    std::fs::set_permissions(dir.path(), original).expect("restore parent");
    let error = result.expect_err("unreadable existing extended_states must not look missing");
    assert!(
        error.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|cause| cause.kind() == std::io::ErrorKind::PermissionDenied)),
        "production must retain the permission denial: {error:#}"
    );
    assert!(
        error.to_string().contains("Failed to inspect"),
        "got: {error}"
    );
}

#[test]
fn parse_packages_file_sync_rejects_corrupt_paragraph() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let path = dir.path().join("test_Packages");
    std::fs::write(
        &path,
        "Package: vim\nVersion: 1.0\nArchitecture: amd64\n\nVersion: 2.0\n\nPackage: bash\nVersion: 1.0\nArchitecture: amd64\n",
    )
    .expect("packages file");
    let error = parse_packages_file_sync(&path)
        .expect_err("corrupt Packages paragraph must not be skipped");
    assert!(
        error.to_string().contains("missing 'Package' field"),
        "got: {error}"
    );
}

#[test]
fn parse_packages_file_sync_reads_valid_packages() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let path = dir.path().join("test_Packages");
    std::fs::write(
        &path,
        "Package: vim\nVersion: 1.0\nArchitecture: amd64\n\nPackage: bash\nVersion: 1.0\nArchitecture: amd64\n",
    )
    .expect("packages file");
    let packages = parse_packages_file_sync(&path).expect("valid Packages file");
    assert_eq!(packages.len(), 2);
    assert_eq!(packages[0].name, "vim");
    assert_eq!(packages[1].name, "bash");
}

#[test]
fn parse_packages_file_sync_accepts_sha256_checked_xz() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("fixture_Packages.xz");
    std::fs::write(
        &path,
        include_bytes!("../../../../tests/data/xz-subset/apt-packages-sha256.xz"),
    )
    .expect("write APT Packages index");
    let original =
        read_packages_file_content(&path).expect("decode original SHA-256 checked index");
    assert_eq!(original, "Package: fixture\nVersion: 1.0\n\n");
    assert_eq!(
        format!(
            "{:x}",
            Sha256::digest(include_bytes!(
                "../../../../tests/data/xz-subset/apt-packages-sha256.xz"
            ))
        ),
        "29b0e2a1d69f434d4c78d078ee339da6f001141550b5328329f7b16d20b7f5da"
    );
    // The historical decoder fixture omits Architecture. A separate complete
    // SHA256-XZ fixture exercises strict record parsing without changing it.
    let complete = dir.path().join("complete_Packages.xz");
    let complete_bytes: &[u8] = &[
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x0a, 0xe1, 0xfb, 0x0c, 0xa1, 0x02, 0x00, 0x21,
        0x01, 0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3, 0x01, 0x00, 0x32, 0x50, 0x61, 0x63,
        0x6b, 0x61, 0x67, 0x65, 0x3a, 0x20, 0x66, 0x69, 0x78, 0x74, 0x75, 0x72, 0x65, 0x0a, 0x56,
        0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x3a, 0x20, 0x31, 0x2e, 0x30, 0x0a, 0x41, 0x72, 0x63,
        0x68, 0x69, 0x74, 0x65, 0x63, 0x74, 0x75, 0x72, 0x65, 0x3a, 0x20, 0x61, 0x6d, 0x64, 0x36,
        0x34, 0x0a, 0x0a, 0x00, 0x00, 0xce, 0x0c, 0x99, 0x26, 0xfa, 0x61, 0x72, 0xf5, 0x1a, 0x0c,
        0xd7, 0x55, 0xec, 0xcf, 0xc9, 0x77, 0x3a, 0xe9, 0x30, 0xfc, 0x95, 0x7b, 0x57, 0xe5, 0xd8,
        0xe2, 0x8c, 0x55, 0xb8, 0x31, 0xb7, 0x94, 0x00, 0x01, 0x63, 0x33, 0x59, 0xec, 0x86, 0xd1,
        0x18, 0x9b, 0x4b, 0x9a, 0x01, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x59, 0x5a,
    ];
    assert_eq!(
        format!("{:x}", Sha256::digest(complete_bytes)),
        "31a8db8fe67dc3747594c1f7e2ed54d4e891bab408427b9c29facd9f6a404823"
    );
    std::fs::write(&complete, complete_bytes).expect("write complete SHA-256 index");
    assert_eq!(
        read_packages_file_content(&complete).expect("decode complete index"),
        original.replace("Version: 1.0\n", "Version: 1.0\nArchitecture: amd64\n")
    );
    let packages = parse_packages_file_sync(&complete).expect("decode SHA-256 checked index");
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0].name, "fixture");
}

#[test]
fn remove_deb_files_missing_dir_is_empty() {
    let (removed, freed) = remove_deb_files(Path::new("/no/such/apt/archives"))
        .expect("missing APT cache directory is empty");
    assert_eq!(removed, 0);
    assert_eq!(freed, 0);
}

#[test]
fn remove_deb_files_deletes_deb_and_skips_other_files() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let deb = dir.path().join("foo.deb");
    let other = dir.path().join("keep.txt");
    std::fs::write(&deb, b"deb").expect("deb file");
    std::fs::write(&other, b"keep").expect("non-deb file");
    let (removed, freed) = remove_deb_files(dir.path()).expect("cache cleanup");
    assert_eq!(removed, 1);
    assert_eq!(freed, 3);
    assert!(!deb.exists());
    assert!(other.exists());
}

#[test]
fn remove_deb_files_unlinks_symlinks_without_counting_their_targets() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let target = dir.path().join("target");
    let link = dir.path().join("cached.deb");
    std::fs::write(&target, b"large target contents").expect("target");
    std::os::unix::fs::symlink(&target, &link).expect("cache symlink");
    let link_size = std::fs::symlink_metadata(&link)
        .expect("link metadata")
        .len();

    let (removed, freed) = remove_deb_files(dir.path()).expect("cache cleanup");
    assert_eq!(removed, 1);
    assert_eq!(freed, link_size);
    assert!(std::fs::symlink_metadata(&link).is_err());
    assert!(
        target.exists(),
        "cleanup must not remove the symlink target"
    );
}

#[test]
fn loaded_index_cache_populates_all_derived_search_state() {
    let mut index = DebianPackageIndex::new();
    index.add_package(DebianPackage {
        name: "bash".to_string(),
        version: "5.2.15-2".to_string(),
        description: "GNU shell".to_string(),
        section: "shells".to_string(),
        priority: "required".to_string(),
        installed_size: 100,
        maintainer: "Debian".to_string(),
        architecture: "amd64".to_string(),
        depends: vec![],
        filename: "pool/main/b/bash/bash_amd64.deb".to_string(),
        size: 100,
        sha256: "x".to_string(),
        homepage: "https://example.org".to_string(),
        component: "main".to_string(),
        suite: "bookworm".to_string(),
        source_key: "deb.debian.org_debian".to_string(),
    });
    let current_files = HashMap::from([(
        PathBuf::from("/var/lib/apt/lists/example_Packages"),
        std::time::UNIX_EPOCH,
    )]);
    let mut cache = DebianIndexCache::default();

    hydrate_index_cache(&mut cache, index, current_files.clone());

    assert_eq!(cache.file_mtimes, current_files);
    assert_eq!(cache.search_buffer, b"bash gnu shell\0");
    assert_eq!(cache.package_offsets, vec![0, cache.search_buffer.len()]);
    assert_eq!(
        cache.index.as_ref().map(|index| index.packages.len()),
        Some(1)
    );
}

#[test]
fn search_results_follow_status_without_rebuilding_repository() -> Result<()> {
    let mut index = DebianPackageIndex::new();
    index.add_package(parse_paragraph_str(
        "Package: bash\nVersion: 1\nArchitecture: amd64\nDescription: GNU shell\n",
        "main",
        "stable",
        "fixture",
    )?);
    let sources = HashMap::new();
    let mut cache = DebianIndexCache::default();
    hydrate_index_cache(&mut cache, index, sources.clone());

    let directory = tempfile::tempdir()?;
    let fst_path = directory.path().join("index.fst");
    let mut builder = fst::MapBuilder::memory();
    builder.insert("bash", 0)?;
    fs::write(&fst_path, builder.into_inner()?)?;
    fs::write(fst_path.with_added_extension("gen"), b"0")?;
    let fst = FstIndex::open(&fst_path)?;

    for (status, expected) in [
        ("install ok installed", true),
        ("deinstall ok config-files", false),
        ("install ok installed", true),
    ] {
        let content =
            format!("Package: bash\nStatus: {status}\nVersion: 1\nArchitecture: amd64\n\n");
        let installed: AHashSet<String> = status_paragraphs(&content)
            .filter(|paragraph| status_paragraph_is_installed(paragraph))
            .filter_map(parse_status_paragraph)
            .map(|(name, _, _, _)| name)
            .collect();
        assert_eq!(cache.refresh_requirement(&sources), IndexRefresh::Memory);
        let index = cache.index.as_ref().context("repository index")?;
        for query in ["bash", "ba", "ash"] {
            for results in [
                simd_search_fallback(
                    index,
                    query,
                    &cache.search_buffer,
                    &cache.package_offsets,
                    &installed,
                ),
                fst_search(&fst.map, index, query, &installed),
            ] {
                assert_eq!(results.len(), 1, "{query} / {status}");
                assert_eq!(results[0].name, "bash");
                assert_eq!(results[0].installed, expected, "{query} / {status}");
            }
        }
        let package = index.get_query("bash:amd64").context("qualified package")?;
        assert_eq!(
            package_with_installed_state(package, &installed).installed,
            expected
        );
    }
    Ok(())
}

#[test]
fn extract_suite_from_lists_filename() {
    let p = Path::new(
        "/var/lib/apt/lists/deb.debian.org_debian_dists_bookworm-updates_main_binary-amd64_Packages",
    );
    assert_eq!(extract_suite_from_path(p), "bookworm-updates");
    assert_eq!(extract_source_key_from_path(p), "deb.debian.org_debian");

    let flat = Path::new("/var/lib/apt/lists/some-repo_amd64_Packages");
    assert_eq!(extract_suite_from_path(flat), "");
    assert_eq!(extract_source_key_from_path(flat), "");
}

#[test]
fn deb822_queries_agree_on_identity_and_compact_constraints() {
    let data = concat!(
        "Package:app\nStatus: install ok installed\nVersion:\t1.2\n",
        "Depends: lib:any(>= 2) | other, virtual(= 3)\n\n",
        "Package:lib\nStatus: install ok installed\nDepends: app(>= 1)\n",
    );
    assert_eq!(
        installed_version_from_status(data, "app").as_deref(),
        Some("1.2")
    );
    let (forward, reverse) = dependencies_from_status(data, "app");
    assert_eq!(forward, ["lib", "other", "virtual"]);
    assert_eq!(reverse, ["lib"]);
}

#[test]
fn virtual_providers_survive_continuations_and_compact_versions() {
    let graph = dependency_map_from_status(concat!(
        "Package: app\nStatus: install ok installed\nDepends: virtual-two\n\n",
        "Package: provider\nStatus: hold ok installed\nProvides: virtual-one,\n virtual-two(= 1)\n\n",
        "Package: gone\nStatus: deinstall ok config-files\nProvides: virtual-two\n"
    ));
    assert_eq!(graph["app"], ["virtual-two", "provider"]);
}

#[test]
fn pure_multiarch_reads_preserve_selectors_and_installed_identity() -> Result<()> {
    let host_arch = debian_arch();
    let foreign_arch = if host_arch == "i386" { "amd64" } else { "i386" };
    let mut index = DebianPackageIndex::new();
    index.add_package(parse_paragraph_str(
        &format!(
            "Package: libdemo\nVersion: 1.0-1\nArchitecture: {host_arch}\nDescription: native lib\n"
        ),
        "main",
        "stable",
        "fixture",
    )?);
    index.add_package(parse_paragraph_str(
        &format!(
            "Package: libdemo\nVersion: 1.0-2\nArchitecture: {foreign_arch}\nDescription: foreign lib\n"
        ),
        "main",
        "stable",
        "fixture",
    )?);
    let foreign_selector = format!("libdemo:{foreign_arch}");
    let installed_native_only = AHashSet::from(["libdemo".to_string()]);
    let native_pkg = index
        .get_query(&format!("libdemo:{host_arch}"))
        .context("native")?;
    let foreign_pkg = index.get_query(&foreign_selector).context("foreign")?;

    let native_view = package_with_installed_state(native_pkg, &installed_native_only);
    let foreign_view = package_with_installed_state(foreign_pkg, &installed_native_only);
    assert_eq!(native_view.name, "libdemo");
    assert!(native_view.installed);
    assert_eq!(foreign_view.name, foreign_selector);
    assert!(
        !foreign_view.installed,
        "installed native libdemo must not mark foreign libdemo:{foreign_arch} installed"
    );

    let status_text = format!(
        "Package: libdemo\nStatus: install ok installed\nArchitecture: {host_arch}\nVersion: 1.0-1\nDepends: libc6\n\n\
         Package: libdemo\nStatus: install ok installed\nArchitecture: {foreign_arch}\nVersion: 0.9-1\nDepends: libc6\n\n\
         Package: client\nStatus: install ok installed\nArchitecture: {foreign_arch}\nVersion: 1.0-1\nDepends: libdemo\n"
    );
    assert_eq!(
        installed_version_from_status(&status_text, "libdemo").as_deref(),
        Some("1.0-1")
    );
    assert_eq!(
        installed_version_from_status(&status_text, &foreign_selector).as_deref(),
        Some("0.9-1")
    );
    let (_deps, reverse_foreign) = dependencies_from_status(&status_text, &foreign_selector);
    assert_eq!(reverse_foreign, vec![format!("client:{foreign_arch}")]);
    let (_deps, reverse_native) = dependencies_from_status(&status_text, "libdemo");
    assert!(
        reverse_native.is_empty(),
        "foreign client's bare Depends: libdemo must not attach to native libdemo"
    );
    Ok(())
}

#[test]
fn multiarch_all_to_host_arch_and_bare_reverse_deps() {
    let host_arch = debian_arch();
    let foreign_arch = if host_arch == "i386" { "amd64" } else { "i386" };
    let status = format!(
        "Package: libcore\nStatus: install ok installed\nArchitecture: {host_arch}\nVersion: 1.0\nDepends: common-data\n\n\
         Package: libcore\nStatus: install ok installed\nArchitecture: {foreign_arch}\nVersion: 1.0\n\n\
         Package: common-data\nStatus: install ok installed\nArchitecture: all\nVersion: 1.0\nDepends: base-files\n\n\
         Package: script-all\nStatus: install ok installed\nArchitecture: all\nVersion: 1.0\nDepends: libcore\n\n\
         Package: foreign-app\nStatus: install ok installed\nArchitecture: {foreign_arch}\nVersion: 1.0\nDepends: libcore\n"
    );

    // Architecture: all satisfies bare and host_arch queries, never foreign_arch.
    let (all_deps, all_rev) =
        dependencies_from_status(&status, &format!("common-data:{host_arch}"));
    assert_eq!(all_deps, vec!["base-files"]);
    assert_eq!(all_rev, vec!["libcore"]);
    assert_eq!(
        dependencies_from_status(&status, &format!("common-data:{foreign_arch}")),
        (vec![], vec![])
    );

    // Bare native libcore reverse deps include Architecture: all consumers, not foreign-arch bare consumers.
    let (native_deps, native_rev) = dependencies_from_status(&status, "libcore");
    assert_eq!(native_deps, vec!["common-data"]);
    assert_eq!(native_rev, vec!["script-all"]);

    // Foreign libcore reverse deps include only foreign-arch consumers.
    let (foreign_deps, foreign_rev) =
        dependencies_from_status(&status, &format!("libcore:{foreign_arch}"));
    assert!(foreign_deps.is_empty());
    assert_eq!(foreign_rev, vec![format!("foreign-app:{foreign_arch}")]);
}

#[test]
fn sorted_fst_entries_prefers_better_name_candidate_on_case_collision() -> Result<()> {
    let host_arch = debian_arch();
    let foreign_arch = if host_arch == "i386" { "amd64" } else { "i386" };
    let mut index = DebianPackageIndex::new();
    // Insert better candidate FIRST (idx 0) and worse candidate SECOND (idx 1)
    // to prove case-fold resolution uses `is_better_name_candidate`, not `.max(idx)`.
    index.add_package(parse_paragraph_str(
        &format!(
            "Package: Demo\nVersion: 2.0-1\nArchitecture: {host_arch}\nDescription: host pkg\n"
        ),
        "main",
        "stable",
        "fixture",
    )?);
    index.add_package(parse_paragraph_str(
        &format!(
            "Package: demo\nVersion: 1.0-1\nArchitecture: {foreign_arch}\nDescription: foreign pkg\n"
        ),
        "contrib",
        "stable",
        "fixture",
    )?);

    let entries = sorted_fst_entries(&index);
    assert_eq!(entries, vec![("demo".to_owned(), 0)]);

    let directory = tempfile::tempdir()?;
    let mmap_path = directory.path().join("index.mmap");
    fs::write(&mmap_path, rkyv::to_bytes::<rkyv::rancor::Error>(&index)?)?;
    let mapped = DebianMmapIndex::open(&mmap_path)?;
    assert_eq!(mapped.fst_mapping, FstMappingId::from_index(&index));

    let foreign_selector = format!("demo:{foreign_arch}");
    let installed = AHashSet::from([foreign_selector.clone()]);
    let qualified = mmap_qualified_search(&mapped, &foreign_selector, &installed)?
        .context("qualified mmap search")?;
    assert_eq!(qualified.name, foreign_selector);
    assert!(qualified.installed);
    Ok(())
}

#[test]
fn simd_search_fallback_skips_repeated_hits_and_keeps_late_exact_match() -> Result<()> {
    let mut index = DebianPackageIndex::new();
    for i in 0..120 {
        index.add_package(parse_paragraph_str(
            &format!(
                "Package: filler-{i:03}\nVersion: 1.0\nArchitecture: amd64\nDescription: needle needle needle in description\n"
            ),
            "main",
            "stable",
            "fixture",
        )?);
    }
    index.add_package(parse_paragraph_str(
        "Package: needle\nVersion: 2.0\nArchitecture: amd64\nDescription: exact target\n",
        "main",
        "stable",
        "fixture",
    )?);

    let mut cache = DebianIndexCache::default();
    hydrate_index_cache(&mut cache, index, HashMap::new());
    let index = cache.index.as_ref().context("hydrated index")?;
    let results = simd_search_fallback(
        index,
        "needle",
        &cache.search_buffer,
        &cache.package_offsets,
        &AHashSet::new(),
    );
    assert_eq!(results.len(), 100);
    assert_eq!(
        results[0].name, "needle",
        "exact match after >100 description hits must not be truncated away"
    );
    Ok(())
}

#[test]
fn from_serialized_and_fst_from_bytes_preserve_mapping_and_metadata() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let mut index = DebianPackageIndex::new();
    index.updated_at = 77;
    index.add_package(parse_paragraph_str(
        "Package: alpha\nVersion: 1.0\nArchitecture: amd64\nDescription: first\n",
        "main",
        "stable",
        "fixture",
    )?);
    index.add_package(parse_paragraph_str(
        "Package: beta\nVersion: 2.0\nArchitecture: all\nDescription: second\n",
        "main",
        "stable",
        "fixture",
    )?);

    let sorted = sorted_fst_entries(&index);
    let mapping = FstMappingId::from_entries(&sorted);
    let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&index)?;
    let mmap_path = directory.path().join("index.mmap");
    fs::write(&mmap_path, &bytes)?;
    let identity = FileStamp::from_metadata(&fs::metadata(&mmap_path)?);
    let mapped = DebianMmapIndex::from_serialized(bytes, mapping, identity)?;
    assert!(mapped.matches_path(&mmap_path));
    assert_eq!(mapped.fst_mapping, mapping);
    assert_eq!(
        mapped.get("alpha")?.context("alpha")?.version.as_str(),
        "1.0"
    );

    let mut fst_builder = fst::MapBuilder::memory();
    for (name, idx) in &sorted {
        fst_builder.insert(name.as_bytes(), *idx)?;
    }
    let fst_raw = fst_builder.into_inner()?;
    let mut fst_aligned = AlignedVec::with_capacity(fst_raw.len());
    fst_aligned.extend_from_slice(&fst_raw);
    let fst_index = FstIndex::from_bytes_with_mapping(fst_aligned, mapping)?;
    assert_eq!(fst_index.mapping, mapping);
    assert_eq!(fst_index.map.get("beta"), Some(1));

    let mut cache = DebianIndexCache::default();
    hydrate_index_cache_with_mapping(&mut cache, index, HashMap::new(), mapping);
    assert_eq!(cache.fst_mapping, Some(mapping));
    Ok(())
}

#[test]
fn parse_packages_paragraph_with_scratch_reuses_set_and_validates_syntax() -> Result<()> {
    let mut seen_fields = AHashSet::new();
    let first = parse_packages_paragraph_with_scratch(
        "Package: alpha\nVersion: 1.0\nArchitecture: amd64\nDescription: one\n",
        "main",
        "stable",
        "fixture",
        &mut seen_fields,
    )?
    .context("first package")?;
    let second = parse_packages_paragraph_with_scratch(
        "Package: beta\nVersion: 2.0\nArchitecture: all\nDescription: two\n",
        "main",
        "stable",
        "fixture",
        &mut seen_fields,
    )?
    .context("second package")?;
    assert_eq!(first.name, "alpha");
    assert_eq!(second.name, "beta");

    for invalid in [
        " orphan\nPackage: x\nVersion: 1\nArchitecture: all\n",
        "Package: x\n continued\nVersion: 1\nArchitecture: all\n",
        "-BadField: 1\nPackage: x\nVersion: 1\nArchitecture: all\n",
        "Package: x\npackage: y\nVersion: 1\nArchitecture: all\n",
        "Package: x\nVersion: 1\n",
    ] {
        assert!(
            parse_packages_paragraph_with_scratch(
                invalid,
                "main",
                "stable",
                "fixture",
                &mut seen_fields
            )
            .is_err(),
            "accepted invalid paragraph: {invalid:?}"
        );
    }
    Ok(())
}

#[test]
fn is_auto_installed_in_set_handles_all_native_and_foreign_selectors() {
    let host = debian_arch();
    let foreign = if host == "i386" { "amd64" } else { "i386" };
    let auto_installed = AHashSet::from([
        format!("doc-pkg:{host}"),
        "legacy-pkg".to_string(),
        format!("foreign-lib:{foreign}"),
    ]);

    assert!(is_auto_installed_in_set(&auto_installed, "doc-pkg"));
    assert!(is_auto_installed_in_set(&auto_installed, "doc-pkg:all"));
    assert!(is_auto_installed_in_set(
        &auto_installed,
        &format!("doc-pkg:{host}")
    ));
    assert!(!is_auto_installed_in_set(
        &auto_installed,
        &format!("doc-pkg:{foreign}")
    ));
    assert!(is_auto_installed_in_set(&auto_installed, "legacy-pkg"));
    assert!(is_auto_installed_in_set(&auto_installed, "legacy-pkg:all"));
    assert!(is_auto_installed_in_set(
        &auto_installed,
        &format!("foreign-lib:{foreign}")
    ));
    assert!(!is_auto_installed_in_set(&auto_installed, "foreign-lib"));
}

#[test]
fn dependencies_and_lookup_deduplicate_repeated_edges_consistently() {
    let content = concat!(
        "Package: app\nStatus: install ok installed\nArchitecture: all\n",
        "Pre-Depends: libc6 (>= 2.34)\nDepends: libc6 (>= 2.38), libz1 | libc6\n\n",
        "Package: client\nStatus: install ok installed\nArchitecture: all\n",
        "Pre-Depends: app\nDepends: app (>= 1.0)\n",
    );

    let (deps, rev) = dependencies_from_status(content, "app");
    assert_eq!(deps, vec!["libc6", "libz1"]);
    assert_eq!(rev, vec!["client"]);
    assert_eq!(
        lookup_dependencies_from_status(content, "app"),
        Some((deps, rev))
    );
    assert_eq!(lookup_dependencies_from_status(content, "missing"), None);
}

#[test]
fn update_candidate_for_package_handles_upgrade_equal_downgrade_and_foreign_arch() {
    let installed = AHashMap::from([
        (("libssl", "amd64"), "3.0.10-1"),
        (("libssl", "i386"), "3.0.9-1"),
        (("ca-certs", "all"), "20240101"),
    ]);

    assert_eq!(
        update_candidate_for_package(&installed, "libssl", "amd64", "3.0.10-1", "amd64"),
        None
    );
    assert_eq!(
        update_candidate_for_package(&installed, "libssl", "amd64", "3.0.8-1", "amd64"),
        None
    );
    assert_eq!(
        update_candidate_for_package(&installed, "libssl", "amd64", "3.0.11-1", "amd64"),
        Some((
            "libssl".to_string(),
            "3.0.10-1".to_string(),
            "3.0.11-1".to_string()
        ))
    );
    assert_eq!(
        update_candidate_for_package(&installed, "libssl", "i386", "3.0.12-1", "amd64"),
        Some((
            "libssl:i386".to_string(),
            "3.0.9-1".to_string(),
            "3.0.12-1".to_string()
        ))
    );
    assert_eq!(
        update_candidate_for_package(&installed, "ca-certs", "all", "20250101", "amd64"),
        Some((
            "ca-certs".to_string(),
            "20240101".to_string(),
            "20250101".to_string()
        ))
    );
}
