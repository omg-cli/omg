use super::*;

// S72 fixture methods must run in a dedicated unprivileged receiver. A root
// invocation is a fixture prerequisite error, never the behavioral RED.
pub(super) struct S72Fixture {
    pub(super) directory: tempfile::TempDir,
    pub(super) conf: PathBuf,
    pub(super) db: PathBuf,
}

impl S72Fixture {
    pub(super) fn new(names: &[&str]) -> Result<Self> {
        anyhow::ensure!(
            !crate::core::is_root(),
            "S72 prerequisite: isolated receiver must be unprivileged; do not write canonical root paths"
        );
        let directory = tempfile::tempdir_in("/var/tmp")?;
        let root = directory.path().join("root");
        let db = directory.path().join("db");
        let cache = directory.path().join("cache");
        let conf = directory.path().join("pacman.conf");
        std::fs::create_dir_all(&root)?;
        std::fs::create_dir_all(db.join("sync"))?;
        std::fs::create_dir_all(&cache)?;
        for name in names {
            let dir = db.join("local").join(format!("{name}-1.0-1"));
            std::fs::create_dir_all(&dir)?;
            std::fs::write(
                dir.join("desc"),
                format!(
                    "%NAME%\n{name}\n\n%VERSION%\n1.0-1\n\n%DESC%\nS72 fixture\n\n%REASON%\n0\n\n%INSTALLDATE%\n1\n\n"
                ),
            )?;
        }
        std::fs::write(&conf, "[options]\n")?;
        paths::set_test_overrides(Some(root), Some(db.clone()));
        Ok(Self {
            directory,
            conf,
            db,
        })
    }

    pub(super) fn with_environment(
        &self,
        future: impl std::future::Future<Output = Result<()>>,
    ) -> Result<()> {
        let cache = self.directory.path().join("cache");
        temp_env::with_vars(
            [
                ("OMG_TEST_MODE", None::<&std::ffi::OsStr>),
                ("OMG_PACMAN_CONF", Some(self.conf.as_os_str())),
                ("OMG_CACHE_DIR", Some(cache.as_os_str())),
            ],
            || -> Result<()> {
                assert_eq!(paths::pacman_conf_path(), self.conf);
                assert_eq!(paths::cache_dir(), cache);
                pacman_db::invalidate_caches()?;
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(future)
            },
        )
    }

    pub(super) fn client(&self) -> AurClient {
        let mut settings = Settings::default();
        settings.aur.use_metadata_archive = true;
        settings.aur.metadata_cache_ttl_secs = 3600;
        AurClient {
            build_dir: self.directory.path().join("build"),
            settings,
            package_base_locks: Arc::new(dashmap::DashMap::new()),
        }
    }

    pub(super) fn index(names: &[&str]) -> Result<()> {
        let archive = metadata_path();
        std::fs::create_dir_all(archive.parent().unwrap())?;
        let data = names
            .iter()
            .map(|name| (*name, "2.0-1"))
            .collect::<Vec<_>>();
        let envelope: serde_json::Value = serde_json::from_slice(&s72_rpc_json(&data))?;
        let file = File::create(&archive)?;
        let mut gzip = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        std::io::Write::write_all(&mut gzip, &serde_json::to_vec(&envelope["results"])?)?;
        gzip.finish()?;
        publish_test_metadata(&archive)?;
        anyhow::ensure!(
            open_fresh_metadata_index(Duration::from_hours(1))?.is_some(),
            "fixture index must actually be fresh and coherent"
        );
        Ok(())
    }

    pub(super) fn local_bytes(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(self.db.join("local"))? {
            let entry = entry?;
            files.push((
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path().join("desc"))?,
            ));
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(files)
    }
}

impl Drop for S72Fixture {
    fn drop(&mut self) {
        paths::reset_test_overrides();
    }
}

pub(super) fn write_review_repository(
    database: &Path,
    repository: &str,
    version: &str,
    provided: &str,
) -> Result<()> {
    let desc = format!(
        "%NAME%\nhelper\n\n%VERSION%\n{version}\n\n%DESC%\nreview fixture\n\n%ARCH%\nany\n\n%PACKAGER%\nFixture Maintainer <fixture@example.invalid>\n\n%PROVIDES%\n{provided}\n\n"
    );
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut archive = tar::Builder::new(encoder);
    let mut header = tar::Header::new_gnu();
    header.set_size(desc.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    archive
        .append_data(
            &mut header,
            format!("helper-{version}/desc"),
            desc.as_bytes(),
        )
        .expect("append the fixture package descriptor");
    std::fs::write(
        database.join("sync").join(format!("{repository}.db")),
        archive.into_inner()?.finish()?,
    )
    .expect("write the fixture sync database");
    Ok(())
}

#[test]
fn official_package_lookup_only_skips_a_missing_candidate() {
    assert_eq!(
        optional_official_package("core", "helper", Ok("helper"))
            .expect("a native lookup returned the package"),
        Some("helper")
    );
    assert_eq!(
        optional_official_package::<()>("core", "helper", Err(alpm::Error::PkgNotFound))
            .expect("a missing candidate allows lookup in the next repository"),
        None
    );
    let error = optional_official_package::<()>("core", "helper", Err(alpm::Error::DbInvalidSig))
        .expect_err("invalid repository signatures must stop reconciliation");
    assert_eq!(error.to_string(), "Failed to inspect 'core/helper'");
    assert_eq!(
        error.downcast_ref::<alpm::Error>(),
        Some(&alpm::Error::DbInvalidSig)
    );
}

#[test]
fn official_dependency_selection_preserves_native_repository_and_relation() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path().join("root");
    let database = directory.path().join("db");
    std::fs::create_dir_all(&root)?;
    std::fs::create_dir_all(database.join("sync"))?;
    for (repository, version) in [("high", "1-1"), ("low", "2-1")] {
        let desc = format!(
            "%NAME%\nhelper\n\n%VERSION%\n{version}\n\n%DESC%\nselected identity fixture\n\n%ARCH%\nany\n\n%PACKAGER%\nFixture Maintainer <fixture@example.invalid>\n\n%PROVIDES%\nvirtual-helper={version}\n\n"
        );
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut archive = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(desc.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(
                &mut header,
                format!("helper-{version}/desc"),
                desc.as_bytes(),
            )
            .expect("append the versioned fixture package descriptor");
        std::fs::write(
            database.join("sync").join(format!("{repository}.db")),
            archive.into_inner()?.finish()?,
        )
        .expect("write the versioned fixture sync database");
    }
    let alpm = alpm::Alpm::new(
        root.to_str().context("fixture root is not UTF-8")?,
        database.to_str().context("fixture database is not UTF-8")?,
    )
    .expect("open the versioned AUR dependency fixture database");
    alpm.register_syncdb("high", alpm::SigLevel::NONE)?;
    alpm.register_syncdb("low", alpm::SigLevel::NONE)?;
    for (relation, repository) in [
        ("helper", "high"),
        ("helper>=2", "low"),
        ("virtual-helper>=2", "low"),
    ] {
        assert_eq!(
            resolve_official_dependency(&alpm, relation)?,
            Some(OfficialTarget {
                repository: repository.to_owned(),
                name: "helper".to_owned(),
                relations: vec![relation.to_owned()],
            }),
            "native selection for {relation}"
        );
    }
    assert_eq!(resolve_official_dependency(&alpm, "helper>=3")?, None);
    Ok(())
}

pub(super) fn provision_guest_repository(
    directory: &tempfile::TempDir,
) -> Result<(PathBuf, PathBuf)> {
    let root = directory.path().join("root");
    let database = directory.path().join("db");
    let cache = root.join("var/cache/pacman/pkg");
    for path in [
        root.join("etc/pacman.d/gnupg"),
        database.join("local"),
        database.join("sync"),
        cache.clone(),
    ] {
        std::fs::create_dir_all(path)?;
    }
    std::fs::write(database.join("local/ALPM_DB_VERSION"), "9\n")?;
    let filename = "helper-2-1-any.pkg.tar.gz";
    let package = cache.join(filename);
    write_pkg_archive(
        &package,
        "pkgname = helper\npkgbase = helper\npkgver = 2-1\n",
        None,
    );
    let bytes = std::fs::read(&package)?;
    let desc = format!(
        "%NAME%\nhelper\n\n%VERSION%\n2-1\n\n%DESC%\ninert automatic dependency fixture\n\n%ARCH%\nany\n\n%PACKAGER%\nFixture Maintainer <fixture@example.invalid>\n\n%FILENAME%\n{filename}\n\n%CSIZE%\n{}\n\n%ISIZE%\n0\n\n%SHA256SUM%\n{}\n\n",
        bytes.len(),
        hex::encode(Sha256::digest(&bytes))
    );
    write_tar_gz(
        &database.join("sync/omg-fixture.db"),
        &[("helper-2-1/desc", desc.as_bytes())],
    );
    let configuration = directory.path().join("pacman.conf");
    std::fs::write(
            &configuration,
            format!(
                "[options]\nArchitecture = auto\nSigLevel = Never\n[omg-fixture]\nSigLevel = Never\nServer = file://{}\n",
                cache.display()
            ),
        )
        .expect("write the isolated official-dependency configuration");
    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNS)?;
    assert!(
        std::process::Command::new("mount")
            .args(["--make-rprivate", "/"])
            .status()?
            .success()
    );
    assert!(
        std::process::Command::new("mount")
            .arg("--bind")
            .arg(&configuration)
            .arg("/etc/pacman.conf")
            .status()?
            .success()
    );
    crate::core::paths::set_test_overrides(Some(root.clone()), Some(database.clone()));
    Ok((root, database))
}

pub(super) fn publish_official_package(fixture: &S72Fixture) -> Result<PathBuf> {
    let desc = b"%NAME%\ncore-demo\n\n%VERSION%\n2.0-1\n\n%DESC%\nS72 official fixture\n\n";
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut archive = tar::Builder::new(encoder);
    let mut header = tar::Header::new_gnu();
    header.set_size(desc.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    archive.append_data(&mut header, "core-demo-2.0-1/desc", &desc[..])?;
    let compressed = archive.into_inner()?.finish()?;
    let sync_path = fixture.db.join("sync/core.db");
    std::fs::write(&sync_path, compressed)?;
    std::fs::write(
        &fixture.conf,
        "[options]\n[core]\nServer = https://example.invalid/$repo/$arch\n",
    )?;
    pacman_db::invalidate_caches()?;
    Ok(sync_path)
}
