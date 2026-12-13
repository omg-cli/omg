use super::{APT_FETCH_DIRS, apt_install_error, ensure_fetch_dirs};

#[test]
fn elevated_install_preserves_selectors_and_rejects_internal_metadata() -> anyhow::Result<()> {
    let marker = crate::core::privilege::FLOW_PARENT_RECORDS;
    assert!(super::elevated_install_args(&["apt".into(), marker.into()]).is_err());
    assert_eq!(
        super::elevated_install_args(&["apt:amd64=3.0.3".into()])?,
        ["install", "-y", "--", "apt:amd64=3.0.3"]
    );
    assert_eq!(
        super::elevated_install_args(&["./first.deb".into(), "apt".into()])?,
        [
            "install",
            "--allow-local-file",
            "-y",
            "--",
            "./first.deb",
            "apt"
        ]
    );
    Ok(())
}

#[test]
fn native_pinned_install_selects_requested_version_architecture_and_dependencies()
-> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let (_guard, baseline) = super::open_cache_inner(&[], false)?;
    let architecture = baseline
        .get("apt")
        .and_then(|package| package.candidate())
        .map(|version| version.arch().to_owned())
        .expect("native APT architecture");
    drop(baseline);
    let packages = directory.path().join("Packages");
    let record = |name: &str, version: &str, dependency: &str, hash: char| {
        format!(
            "Package: {name}\nVersion: {version}\nArchitecture: {architecture}\n{dependency}Filename: pool/{name}_{version}.deb\nSize: 1\nSHA256: {}\nDescription: controlled pinned solver fixture\n\n",
            hash.to_string().repeat(64)
        )
    };
    std::fs::write(
        &packages,
        [
            record(
                "omg-pin-fixture-app",
                "2:1.0~rc1-3",
                "Depends: omg-pin-fixture-dep (= 2:0.9-1)\n",
                '0',
            ),
            record(
                "omg-pin-fixture-app",
                "3:2.0-1",
                "Depends: omg-pin-fixture-dep (= 3:1.0-1)\n",
                '1',
            ),
            record("omg-pin-fixture-dep", "2:0.9-1", "", '2'),
            record("omg-pin-fixture-dep", "3:1.0-1", "", '3'),
        ]
        .join(""),
    )?;
    let cache = rust_apt::Cache::new(&[packages.to_string_lossy().as_ref()])
        .map_err(|error| anyhow::anyhow!("native pinned fixture cache: {error:?}"))?;
    assert_eq!(
        cache
            .get("omg-pin-fixture-app")
            .and_then(|package| package.candidate())
            .unwrap()
            .version(),
        "3:2.0-1"
    );
    let root_request = format!("omg-pin-fixture-app:{architecture}=2:1.0~rc1-3");
    let requests = [
        root_request.clone(),
        format!("omg-pin-fixture-dep:{architecture}=2:0.9-1"),
    ];
    let review = super::preflight::prepare_in_cache(&cache, &requests)?;
    assert_eq!(review.targets, requests);
    assert_eq!(review.inventory.len(), 2);
    assert_eq!(review.inventory[0].version, "2:1.0~rc1-3");
    assert_eq!(review.inventory[1].version, "2:0.9-1");
    assert!(!review.gaps.is_empty());
    drop(cache);
    let cache = rust_apt::Cache::new(&[packages.to_string_lossy().as_ref()])
        .map_err(|error| anyhow::anyhow!("fresh pinned fixture cache: {error:?}"))?;
    assert!(
        super::preflight::prepare_in_cache(&cache, &["omg-pin-fixture-app=999.0-1".into()])
            .is_err()
    );
    // Native APT will not silently select an older dependency candidate.
    // The CLI simulation also refuses this unresolved root-only request.
    assert!(super::plan_apt_install(&cache, std::slice::from_ref(&root_request)).is_err());
    drop(cache);
    let cache = rust_apt::Cache::new(&[packages.to_string_lossy().as_ref()])
        .map_err(|error| anyhow::anyhow!("fresh pinned fixture cache: {error:?}"))?;
    super::plan_apt_install(
        &cache,
        &[
            root_request,
            format!("omg-pin-fixture-dep:{architecture}=2:0.9-1"),
        ],
    )?;
    let (inventory, actions, gaps) = super::apt_transaction_evidence(&cache)?;
    assert_eq!(inventory.len(), 2);
    assert_eq!(
        (
            &*inventory[0].name,
            &*inventory[0].version,
            inventory[0].architecture.as_deref()
        ),
        (
            "omg-pin-fixture-app",
            "2:1.0~rc1-3",
            Some(architecture.as_str())
        )
    );
    assert_eq!(
        (&*inventory[1].name, &*inventory[1].version),
        ("omg-pin-fixture-dep", "2:0.9-1")
    );
    assert_eq!(actions[0]["sha256"], "0".repeat(64));
    assert!(
        actions[0]["repositories"]
            .as_array()
            .unwrap()
            .iter()
            .all(|record| record.get("native_trusted").is_some()
                && record.get("archive_uri").is_some())
    );
    assert!(!gaps.is_empty());
    let missing =
        super::plan_apt_install(&cache, &["omg-pin-fixture-app=999.0-1".into()]).unwrap_err();
    assert!(missing.to_string().contains("not available"), "{missing:#}");
    Ok(())
}

#[test]
fn native_solver_aggregates_large_transaction_gaps_without_losing_evidence() -> anyhow::Result<()> {
    for count in [128, 129] {
        verify_large_transaction_gaps(count)?;
    }
    Ok(())
}

fn verify_large_transaction_gaps(count: usize) -> anyhow::Result<()> {
    use std::fmt::Write;

    let directory = tempfile::tempdir()?;
    let packages = directory.path().join("Packages");
    let dependencies: Vec<_> = (1..count).map(|n| format!("omg-gap-dep-{n}")).collect();
    let mut records = format!(
        "Package: omg-gap-app\nVersion: 1\nArchitecture: all\nDepends: {}\nFilename: pool/app.deb\nSize: 1\nDescription: missing archive hash\n\n",
        dependencies.join(", ")
    );
    for name in &dependencies {
        writeln!(
            records,
            "Package: {name}\nVersion: 1\nArchitecture: all\nFilename: pool/{name}.deb\nSize: 1\nSHA256: {}\nDescription: unsigned fixture\n",
            "1".repeat(64)
        )?;
    }
    std::fs::write(&packages, records)?;
    let (_guard, cache) =
        super::open_cache_inner(&[packages.to_string_lossy().into_owned()], false)?;
    super::plan_apt_install(&cache, &["omg-gap-app".into()])?;
    let (inventory, actions, gaps) = super::apt_transaction_evidence(&cache)?;
    assert_eq!(inventory.len(), count);
    assert_eq!(actions.len(), inventory.len());
    assert!(actions[0]["sha256"].is_null());
    assert_eq!(actions[count - 1]["sha256"], "1".repeat(64));
    assert!(inventory.iter().all(|subject| matches!(
        subject.origin,
        super::super::types::SecurityOrigin::OtherRepository { .. }
    )));
    assert_eq!(gaps.len(), 2, "{gaps:?}");
    assert!(gaps.iter().all(|gap| gap.len() <= 4096));
    assert!(serde_json::to_vec(&actions)?.len() < 1024 * 1024);
    assert!(gaps[0].contains("SHA256") && gaps[0].contains(&format!("1 of {count}")));
    assert!(gaps[1].contains("publisher") && gaps[1].contains(&format!("{count} of {count}")));
    Ok(())
}

#[test]
fn native_solver_admission_includes_dependencies_source_versions_and_archive_hashes()
-> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let packages = directory.path().join("Packages");
    std::fs::write(
        &packages,
        format!(
            "Package: omg-admission-fixture-app\nVersion: 2:1.0~rc1-3\nArchitecture: all\nDepends: omg-admission-fixture-dep (= 2:0.9-1)\nSource: omg-admission-fixture-source (2:0.8-1)\nFilename: pool/app.deb\nSize: 1\nSHA256: {}\nDescription: controlled solver fixture\n\nPackage: omg-admission-fixture-dep\nVersion: 2:0.9-1\nArchitecture: all\nFilename: pool/dep.deb\nSize: 1\nSHA256: {}\nDescription: controlled dependency fixture\n\n",
            "0".repeat(64),
            "1".repeat(64)
        ),
    )?;
    let (_guard, cache) =
        super::open_cache_inner(&[packages.to_string_lossy().into_owned()], false)?;
    let review = super::preflight::prepare_in_cache(&cache, &["omg-admission-fixture-app".into()])?;
    assert_eq!(review.targets, ["omg-admission-fixture-app=2:1.0~rc1-3"]);
    let (inventory, actions, gaps) = super::apt_transaction_evidence(&cache)?;
    assert_eq!(review.inventory, inventory);
    assert_eq!(review.gaps, gaps);
    assert_eq!(inventory.len(), 2);
    assert_eq!(inventory[0].version, "2:1.0~rc1-3");
    assert_eq!(
        inventory[0].advisory_source,
        Some(("omg-admission-fixture-source".into(), "2:0.8-1".into()))
    );
    assert_eq!(inventory[1].name, "omg-admission-fixture-dep");
    assert_eq!(inventory[1].version, "2:0.9-1");
    assert_eq!(actions[0]["sha256"], "0".repeat(64));
    assert!(
        !gaps.is_empty(),
        "unsigned local Packages fixture must not become distribution coverage"
    );
    assert!(inventory.iter().all(|package| !matches!(
        package.origin,
        super::super::types::SecurityOrigin::DistributionPackage
    )));
    Ok(())
}

#[test]
#[serial_test::serial]
fn concurrent_native_status_queries_preserve_consistent_counts() -> anyhow::Result<()> {
    if crate::core::testing::run_isolated_test_with_timeout(
        "package_managers::apt::tests::concurrent_native_status_queries_preserve_consistent_counts",
        std::time::Duration::from_mins(2),
    ) {
        return Ok(());
    }

    // libapt configuration is process-global. Keep all 32 reads on the same
    // real inventory even when another process refreshes the host database.
    let directory = tempfile::tempdir()?;
    let config = rust_apt::config::Config::new();
    let source = config.file("Dir::State::status", "/var/lib/dpkg/status");
    let status = directory.path().join("status");
    std::fs::copy(source, &status)?;
    config.set("Dir::State::status", status.to_str().unwrap());
    let states = directory.path().join("extended_states");
    let source = config.file(
        "Dir::State::extended_states",
        "/var/lib/apt/extended_states",
    );
    match std::fs::copy(source, &states) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::write(&states, "")?;
        }
        Err(error) => return Err(error.into()),
    }
    config.set("Dir::State::extended_states", states.to_str().unwrap());
    let cache = directory.path().join("pkgcache.bin");
    config.set("Dir::Cache::pkgcache", cache.to_str().unwrap());
    let expected = super::get_system_status().expect("baseline native APT status");
    assert!(
        expected.0 > 0,
        "regression requires a real installed APT database"
    );
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    for _ in 0..8 {
                        assert_eq!(
                            super::get_system_status().expect("concurrent APT query"),
                            expected
                        );
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("native APT query worker");
        }
    });
    Ok(())
}

#[test]
#[serial_test::serial]
fn native_cache_retains_exclusive_lease_until_destroyed() {
    let (guard, cache) = super::open_cache(&[]).expect("native cache");
    assert!(super::APT_CACHE_LOCK.try_lock().is_err());
    // Exercise an actual native cache read while the lease is held.
    assert!(
        cache
            .packages(&rust_apt::cache::PackageSort::default())
            .next()
            .is_some()
    );
    drop(cache);
    assert!(super::APT_CACHE_LOCK.try_lock().is_err());
    drop(guard);
    assert!(super::APT_CACHE_LOCK.try_lock().is_ok());
}

#[test]
fn apt_removal_accepts_only_exact_name_and_architecture_selectors() -> anyhow::Result<()> {
    use super::AptPackageManager;

    for valid in [
        "libexample",
        "libexample:i386",
        "g++",
        "docs:all",
        "libx-1.0:arm64",
    ] {
        AptPackageManager::validate_removal_selectors(&[valid.into()])?;
    }
    for invalid in [
        "",
        "libexample=",
        "libexample:i386=1",
        "libexample:",
        ":amd64",
        "libexample:amd64:i386",
        "libexample:any",
        "libexample:native",
        "libexample/unstable",
        "./app.deb",
        "-y",
        "bad\nname",
    ] {
        assert!(
            AptPackageManager::validate_removal_selectors(&[invalid.into()]).is_err(),
            "{invalid}"
        );
    }
    let native = [super::RemovalPackage {
        name: "libexample:amd64".into(),
        version: "1".into(),
    }];
    super::verify_requested_removals(&["libexample".into()], &native)?;
    super::verify_requested_removals(&["libexample:amd64".into()], &native)?;
    for wrong in ["libexample:all", "libexample:i386", "lib"] {
        assert!(super::verify_requested_removals(&[wrong.into()], &native).is_err());
    }
    Ok(())
}

#[test]
fn apt_removal_refuses_changes_since_confirmation() -> anyhow::Result<()> {
    let package = |name: &str, version: &str| super::RemovalPackage {
        name: name.to_owned(),
        version: version.to_owned(),
    };
    let reviewed = [package("library:i386", "2:1.0-3")];
    super::verify_removal_plan(&reviewed, &reviewed)?;
    for current in [
        vec![package("library:amd64", "2:1.0-3")],
        vec![package("library:i386", "2:1.0-4")],
        vec![package("application:all", "1"), reviewed[0].clone()],
        vec![],
    ] {
        assert!(super::verify_removal_plan(&reviewed, &current).is_err());
    }
    Ok(())
}

fn multiarch_fixture() -> anyhow::Result<tempfile::TempDir> {
    let directory = tempfile::tempdir()?;
    let status = directory.path().join("status");
    let states = directory.path().join("extended_states");
    let sources = directory.path().join("sources.list");
    let record = |arch: &str| {
        format!(
            "Package: libomg-fixture\nStatus: install ok installed\nArchitecture: {arch}\nMulti-Arch: same\nVersion: 1\nDescription: multiarch fixture {arch}\n\n"
        )
    };
    let original = record("amd64") + &record("i386");
    std::fs::write(&status, &original)?;
    std::fs::write(
        &states,
        "Package: libomg-fixture\nArchitecture: i386\nAuto-Installed: 1\n\n",
    )?;
    std::fs::write(&sources, "")?;
    let config = rust_apt::config::Config::new();
    config.set("APT::Architecture", "amd64");
    config.set("APT::Architectures::", "amd64");
    config.set("APT::Architectures::", "i386");
    config.set("Dir::State::status", status.to_str().unwrap());
    config.set("Dir::State::extended_states", states.to_str().unwrap());
    config.set("Dir::Etc::sourcelist", sources.to_str().unwrap());
    config.set("Dir::Etc::sourceparts", directory.path().to_str().unwrap());
    config.set("Dir::Cache::pkgcache", "");
    config.set("Dir::Cache::srcpkgcache", "");

    std::fs::create_dir(directory.path().join("updates"))?;
    Ok(directory)
}

#[test]
fn qualified_queries_accept_only_concrete_debian_names() {
    assert!(super::is_qualified_query("libstdc++6:i386"));
    for query in [
        "repo/pkg:i386",
        "lib@bad:i386",
        "Pkg:i386",
        "pkg:i386:main",
        "pkg:any",
        "pkg:native",
        "apt:amd64=1",
        "apt:",
    ] {
        assert!(!super::is_qualified_query(query), "{query}");
        assert!(
            super::AptPackageManager::validate_query_selector(query).is_err(),
            "{query}"
        );
    }
}

#[test]
fn explicit_list_preserves_multiarch_siblings() -> anyhow::Result<()> {
    if crate::core::testing::run_isolated_test(
        "package_managers::apt::tests::explicit_list_preserves_multiarch_siblings",
    ) {
        return Ok(());
    }
    let directory = multiarch_fixture()?;
    let status = directory.path().join("status");
    let extended = directory.path().join("extended_states");
    let original = std::fs::read(&status)?;
    let native = "libomg-fixture";
    let foreign = "libomg-fixture:i386";
    let pending = directory.path().join("updates/0000");
    std::fs::write(
        &pending,
        b"Package: libomg-fixture\nStatus: install ok unpacked\n",
    )?;
    let error = super::list_explicit().expect_err("libapt must not read a stale status file");
    assert!(
        error.to_string().contains("Pending dpkg database update"),
        "{error}"
    );
    std::fs::remove_file(pending)?;
    for (automatic, expected) in [
        (None, vec![native, foreign]),
        (Some("amd64"), vec![foreign]),
        (Some("i386"), vec![native]),
    ] {
        let state = automatic.map_or_else(String::new, |arch| {
            format!("Package: {native}\nArchitecture: {arch}\nAuto-Installed: 1\n\n")
        });
        std::fs::write(&extended, &state)?;
        assert_eq!(super::list_explicit()?, expected, "{automatic:?}");
        assert_eq!(std::fs::read_to_string(&extended)?, state);
        assert_eq!(std::fs::read(&status)?, original);
    }
    Ok(())
}

#[test]
fn foreign_install_does_not_imply_native_install() -> anyhow::Result<()> {
    use crate::package_managers::PackageManager as _;
    if crate::core::testing::run_isolated_test(
        "package_managers::apt::tests::foreign_install_does_not_imply_native_install",
    ) {
        return Ok(());
    }
    let directory = multiarch_fixture()?;
    let status = directory.path().join("status");
    let records = std::fs::read_to_string(&status)?;
    let (_, foreign) = records
        .split_once("\n\n")
        .expect("two installed architectures");
    std::fs::write(&status, foreign)?;
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let manager = super::AptPackageManager::new();
    assert!(runtime.block_on(manager.is_installed("libomg-fixture:i386"))?);
    assert!(!runtime.block_on(manager.is_installed("libomg-fixture:amd64"))?);
    assert!(
        runtime
            .block_on(manager.search("libomg-fixture:amd64"))?
            .is_empty()
    );
    assert_eq!(std::fs::read_to_string(status)?, foreign);
    Ok(())
}

#[test]
fn native_search_preserves_selected_architecture() -> anyhow::Result<()> {
    use crate::package_managers::PackageManager as _;

    if crate::core::testing::run_isolated_test(
        "package_managers::apt::tests::native_search_preserves_selected_architecture",
    ) {
        return Ok(());
    }
    let directory = multiarch_fixture()?;
    let status = directory.path().join("status");
    let original = std::fs::read(&status)?;
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let manager = super::AptPackageManager::new();
    let catalog = super::candidate_index_packages()?;
    for (arch, name) in [("i386", "libomg-fixture:i386"), ("amd64", "libomg-fixture")] {
        let query = format!("libomg-fixture:{arch}");
        let summary = format!("multiarch fixture {arch}");
        let rows = super::search_sync(&query)?;
        assert_eq!(rows.len(), 1, "{query}");
        assert_eq!(rows[0].name, name);
        assert_eq!(rows[0].description, summary);
        assert!(rows[0].installed);
        let matches = runtime.block_on(manager.search(&query))?;
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].name, name);
        assert_eq!(matches[0].description, summary);
        let info = runtime
            .block_on(manager.info(&query))?
            .expect("qualified package");
        assert_eq!(info.name, name);
        assert_eq!(info.description, summary);
        assert!(info.installed);
        assert!(runtime.block_on(manager.is_installed(&query))?);
        let entries: Vec<_> = catalog.iter().filter(|entry| entry.name == name).collect();
        assert_eq!(entries.len(), 1, "{name}");
        assert_eq!(entries[0].description, summary);
    }
    let missing = "libomg-fixture:arm64";
    assert!(super::search_sync(missing)?.is_empty());
    assert!(runtime.block_on(manager.search(missing))?.is_empty());
    assert!(runtime.block_on(manager.info(missing))?.is_none());
    assert!(!runtime.block_on(manager.is_installed(missing))?);
    assert_eq!(std::fs::read(status)?, original);
    Ok(())
}

#[test]
fn native_orphan_removal_preserves_foreign_architecture() -> anyhow::Result<()> {
    // libapt's multiarch configuration is process-global. Keep the two
    // architectures and the simulated dpkg state inside a fixture process.
    if crate::core::testing::run_isolated_test(
        "package_managers::apt::tests::native_orphan_removal_preserves_foreign_architecture",
    ) {
        return Ok(());
    }
    let directory = multiarch_fixture()?;
    let status = directory.path().join("status");
    let original = std::fs::read_to_string(&status)?;
    let updates = directory.path().join("updates");
    let pending = updates.join("0000");
    std::fs::write(
        &pending,
        original.replace("install ok installed", "install ok unpacked"),
    )?;
    let error = super::list_orphans().expect_err("libapt must not plan against stale status");
    assert!(
        error.to_string().contains("Pending dpkg database update"),
        "{error}"
    );
    std::fs::remove_file(pending)?;

    let foreign = super::get_sync_pkg_info_for_version("libomg-fixture:i386", Some("1"))?
        .expect("foreign sibling metadata");
    assert_eq!(foreign.name, "libomg-fixture:i386");
    let orphans = super::list_orphans()?;
    assert_eq!(orphans, ["libomg-fixture:i386"]);
    let requested = tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(crate::package_managers::PackageManager::removal_plan(
            &super::AptPackageManager::new(),
            &orphans,
        ))?;
    assert_eq!(requested.len(), 1);
    assert_eq!(requested[0].name, "libomg-fixture:i386");
    assert_eq!(requested[0].version, "1");
    let (_guard, cache) = super::open_cache_inner(&[], false)?;
    assert!(super::plan_orphan_removal(&cache, &["libomg-fixture:amd64".into()]).is_err());
    super::plan_orphan_removal(&cache, &orphans)?;
    assert!(cache.get("libomg-fixture:i386").unwrap().marked_delete());
    assert!(!cache.get("libomg-fixture:amd64").unwrap().marked_delete());
    assert_eq!(std::fs::read_to_string(status)?, original);
    Ok(())
}

#[test]
#[serial_test::serial]
fn native_removal_plan_includes_reverse_dependencies_without_writing_status() -> anyhow::Result<()>
{
    let _guard = super::APT_CACHE_LOCK.lock().unwrap();
    let directory = tempfile::tempdir()?;
    let status = directory.path().join("status");
    let original = "Package: application\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.0\nDepends: library\nDescription: application fixture\n\nPackage: library\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\nDescription: library fixture\n";
    std::fs::write(&status, original)?;
    let sources = directory.path().join("sources.list");
    std::fs::write(&sources, "")?;
    let config = rust_apt::config::Config::new();
    let overrides = [
        ("Dir::State::status", status.to_str().unwrap()),
        ("Dir::Etc::sourcelist", sources.to_str().unwrap()),
        ("Dir::Etc::sourceparts", directory.path().to_str().unwrap()),
        ("Dir::Cache::pkgcache", ""),
        ("Dir::Cache::srcpkgcache", ""),
    ];
    struct Restore(Vec<(&'static str, Option<String>)>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let config = rust_apt::config::Config::new();
            for (key, value) in &self.0 {
                config.clear(key);
                if let Some(value) = value {
                    config.set(key, value);
                }
            }
        }
    }
    let _restore = Restore(
        overrides
            .iter()
            .map(|(key, _)| (*key, config.get(key)))
            .collect(),
    );
    for (key, value) in overrides {
        config.set(key, value);
    }
    let cache = rust_apt::Cache::new::<&str>(&[])
        .map_err(|error| anyhow::anyhow!("fixture cache: {error:?}"))?;
    let plan = super::plan_removal_in_cache(&cache, &["library".into()])?;
    assert_eq!(
        plan.iter()
            .map(|package| package.name.as_str())
            .collect::<Vec<_>>(),
        ["application:amd64", "library:amd64"]
    );
    assert_eq!(std::fs::read_to_string(status)?, original);
    Ok(())
}

fn failed_output(stderr: &[u8]) -> std::process::Output {
    use std::os::unix::process::ExitStatusExt as _;
    std::process::Output {
        status: std::process::ExitStatus::from_raw(256),
        stdout: Vec::new(),
        stderr: stderr.to_vec(),
    }
}

#[test]
fn install_error_preserves_apt_diagnosis() {
    let error = apt_install_error(&failed_output(
        b"Err: 2 https://deb.debian.org/debian tree amd64 2.1.0-1\n  Could not open partial file\nError: APT commit error: ordering was unable to handle the media swap\n",
    ));
    let message = format!("{error}");
    for needle in [
        "exit code 1",
        "ordering was unable to handle the media swap",
        "Could not open partial file",
    ] {
        assert!(message.contains(needle), "missing {needle:?} in: {message}");
    }
}

#[test]
fn fetch_dir_repair_creates_nested_partial_dirs_idempotently() {
    assert_eq!(
        APT_FETCH_DIRS,
        [
            "/var/cache/apt/archives/partial",
            "/var/lib/apt/lists/partial"
        ]
    );
    let root = std::env::temp_dir().join(format!("omg-apt-partial-{}", std::process::id()));
    let nested = root.join("archives/partial");
    let target = [nested.to_str().expect("temp path must be UTF-8")];
    ensure_fetch_dirs(&target);
    assert!(nested.is_dir(), "repair must create {nested:?}");
    ensure_fetch_dirs(&target);
    assert!(nested.is_dir(), "repair must be idempotent for {nested:?}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn install_error_caps_long_stderr_to_a_tail() {
    let mut stderr = Vec::new();
    for index in 0..30 {
        stderr.extend_from_slice(format!("progress line {index}\n").as_bytes());
    }
    stderr.extend_from_slice(b"final diagnosis\n");
    let message = format!(
        "{error}",
        error = apt_install_error(&failed_output(&stderr))
    );
    assert!(message.contains("final diagnosis"));
    assert!(!message.contains("progress line 0"));
    assert!(message.contains("progress line 29"));
}

#[test]
fn install_error_sanitizes_terminal_controls_from_repository_text() {
    let message = apt_install_error(&failed_output(
        b"repository package \x1b]52;c;secret\x07 failed\nnext line\n",
    ))
    .to_string();
    assert!(
        !message
            .chars()
            .any(|character| character != '\n' && character.is_control())
    );
    assert!(message.contains("repository package ]52;c;secret failed"));
    assert!(message.contains("\nnext line"));
}
