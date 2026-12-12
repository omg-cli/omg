use super::super::parse_sync_db;
use super::fixtures::write_sync_identity_fixture;
use anyhow::Result;
use std::fs;
use std::io::{Cursor, Read, Write};

#[test]
fn long_sync_paths_preserve_early_identity_rejection() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("core.db");
    let long_path = format!("{}-1-1/desc", "a".repeat(1024 * 1024));
    let desc = b"%NAME%\nhelper\n\n%VERSION%\n1-1\n";
    let mut archive = tar::Builder::new(Vec::new());
    for name in [long_path.as_str(), "later-1-1/desc"] {
        let mut header = tar::Header::new_gnu();
        header.set_size(desc.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, name, desc.as_slice())
            .unwrap();
    }
    let mut raw = archive.into_inner().unwrap();
    let later_header = tar::Archive::new(Cursor::new(&raw))
        .entries()
        .unwrap()
        .nth(1)
        .unwrap()
        .unwrap()
        .raw_header_position();
    raw[usize::try_from(later_header).unwrap() + 148] ^= 1;
    fs::write(&path, raw).unwrap();
    let error = parse_sync_db(&path, "core")
        .expect_err("an oversized path must be validated before buffering later records");
    assert!(
        format!("{error:#}").contains("Inconsistent package identity"),
        "long path buffering consumed the damaged later header first: {error:#}"
    );
}

#[test]
fn large_sync_catalog_preserves_all_records_and_rejects_late_corruption() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("core.db");
    let entries: Vec<_> = (0..129)
        .map(|index| {
            let name = format!("package-{index}");
            (
                format!("{name}-1-1/desc"),
                format!(
                    "%NAME%\n{name}\n\n%VERSION%\n1-1\n\n%DESC%\n{}\n\n",
                    "catalog description ".repeat(900)
                ),
            )
        })
        .collect();
    let write = |records: &[(String, String)]| {
        write_sync_identity_fixture(
            &path,
            &records
                .iter()
                .map(|(path, desc)| (path.as_str(), desc.as_str()))
                .collect::<Vec<_>>(),
        );
    };
    write(&entries);
    let packages = parse_sync_db(&path, "core").expect("complete large catalog");
    assert_eq!(packages.len(), entries.len());
    for index in 0..entries.len() {
        assert_eq!(
            packages[&format!("package-{index}")].version.to_string(),
            "1-1"
        );
    }

    for (replacement, diagnostic) in [
        (entries[0].clone(), "Duplicate package identity"),
        (
            (
                "package-128-1-1/desc".into(),
                "%NAME%\npackage-128\n".into(),
            ),
            "Missing package version",
        ),
        (
            ("nested/package-128-1-1/desc".into(), entries[128].1.clone()),
            "Nested sync package directory identity",
        ),
    ] {
        let mut corrupted = entries.clone();
        corrupted[128] = replacement;
        write(&corrupted);
        let error = parse_sync_db(&path, "core")
            .expect_err("late corruption must reject the entire catalog");
        assert!(format!("{error:#}").contains(diagnostic), "{error:#}");
    }
}

#[test]
fn sync_archive_identity_refuses_conflicting_names_versions_and_duplicates() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("core.db");
    for entries in [
        vec![(
            "nested/actual-1-1/desc",
            "%NAME%\nnested/actual\n\n%VERSION%\n1-1\n",
        )],
        vec![("actual-1-1/desc", "%NAME%\nother\n\n%VERSION%\n1-1\n")],
        vec![("actual-1-1/desc", "%NAME%\nactual\n\n%VERSION%\n2-1\n")],
        vec![
            ("actual-1-1/desc", "%NAME%\nactual\n\n%VERSION%\n1-1\n"),
            ("actual-2-1/desc", "%NAME%\nactual\n\n%VERSION%\n2-1\n"),
        ],
    ] {
        write_sync_identity_fixture(&path, &entries);
        assert!(
            parse_sync_db(&path, "core").is_err(),
            "accepted {entries:?}"
        );
    }
    for version in ["1-1", "1:2-01", "2:1.0-3"] {
        let entry = format!("actual-package-{version}/desc");
        let desc = format!("%NAME%\nactual-package\n\n%VERSION%\n{version}\n");
        write_sync_identity_fixture(&path, &[(&entry, &desc)]);
        assert!(
            parse_sync_db(&path, "core")
                .unwrap()
                .contains_key("actual-package")
        );
    }
}

#[test]
fn sync_archive_identity_reports_invalid_package_names_at_the_flat_entry() {
    use std::os::unix::fs::PermissionsExt;

    let owner = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .expect("private sync archive owner");
    let path = owner.path().join("audit-repo.db");
    let entry = "actual-1-1/desc";
    for name in ["bad/name", "bad name"] {
        let description = format!("%NAME%\n{name}\n\n%VERSION%\n1-1\n");
        write_sync_identity_fixture(&path, &[(entry, &description)]);
        let error = parse_sync_db(&path, "audit-repo")
            .expect_err("an invalid package name must refuse the flat sync entry");
        assert_eq!(
            error.to_string(),
            "Invalid package name in actual-1-1/desc from repository audit-repo",
            "invalid name {name:?} must identify its archive entry and repository"
        );
    }
}

#[test]
fn rust_sync_metadata_preserves_native_bzip2_repository_support() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path().join("root");
    let database = directory.path().join("db");
    fs::create_dir(&root)?;
    fs::create_dir_all(database.join("local"))?;
    fs::create_dir(database.join("sync"))?;
    fs::write(database.join("local/ALPM_DB_VERSION"), "9\n")?;
    let compressed = [
        66, 90, 104, 57, 49, 65, 89, 38, 83, 89, 55, 125, 43, 15, 0, 0, 177, 95, 128, 204, 144, 66,
        3, 255, 3, 47, 103, 221, 16, 127, 173, 94, 114, 4, 8, 48, 0, 185, 33, 170, 102, 166, 147,
        212, 211, 212, 0, 61, 65, 163, 65, 181, 27, 77, 70, 77, 27, 72, 208, 195, 67, 64, 0, 0,
        104, 0, 0, 0, 1, 37, 33, 161, 26, 100, 104, 208, 3, 65, 160, 0, 13, 3, 77, 177, 85, 11, 1,
        4, 45, 16, 33, 235, 80, 12, 172, 235, 200, 16, 192, 109, 20, 252, 130, 94, 87, 6, 64, 5,
        164, 18, 83, 97, 250, 39, 89, 231, 112, 219, 93, 42, 153, 28, 99, 21, 158, 209, 187, 38,
        73, 146, 91, 165, 67, 113, 196, 192, 107, 142, 231, 245, 150, 84, 44, 96, 228, 184, 213,
        206, 93, 163, 114, 216, 210, 130, 23, 4, 52, 55, 95, 25, 220, 107, 228, 138, 19, 10, 78,
        20, 84, 13, 78, 46, 176, 35, 57, 226, 50, 141, 147, 46, 43, 193, 38, 9, 143, 131, 5, 100,
        255, 84, 204, 5, 108, 136, 93, 97, 223, 117, 160, 78, 235, 70, 55, 156, 126, 3, 188, 46,
        91, 27, 80, 76, 31, 171, 5, 69, 231, 240, 36, 131, 248, 187, 146, 41, 194, 132, 129, 187,
        233, 88, 120,
    ];
    let source = database.join("sync/core.db");
    fs::write(&source, compressed)?;
    let native = alpm::Alpm::new(root.to_str().unwrap(), database.to_str().unwrap())?;
    let repository = native.register_syncdb("core", alpm::SigLevel::NONE)?;
    assert_eq!(repository.pkg("fixture")?.version().to_string(), "1-1");
    let parsed = parse_sync_db(&source, "core")
        .expect("Rust metadata must preserve native bzip2 database support");
    let package = parsed.get("fixture").unwrap();
    assert_eq!((package.csize, package.isize), (12, 34));
    assert_eq!(package.depends, ["glibc>=2"]);
    let info =
        crate::package_managers::alpm_ops::get_pkg_info_from_db(&native, "fixture")?.unwrap();
    assert_eq!(info.version.to_string(), "1-1");
    assert_eq!(
        (info.download_size, info.install_size),
        (Some(12), Some(34))
    );
    fs::write(&source, &compressed[..compressed.len() - 4])?;
    parse_sync_db(&source, "core")
        .expect_err("truncated bzip2 footer must not hide behind tar EOF");
    let mut raw = Vec::new();
    bzip2::read::MultiBzDecoder::new(compressed.as_slice()).read_to_end(&mut raw)?;
    let mut joined = Vec::new();
    for segment in [&raw[..512], &raw[512..]] {
        let mut member = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        member.write_all(segment)?;
        joined.extend(member.finish()?);
    }
    fs::write(&source, &joined)?;
    assert_eq!(
        parse_sync_db(&source, "core")?
            .get("fixture")
            .unwrap()
            .csize,
        12
    );
    joined.truncate(joined.len() - 4);
    fs::write(&source, joined)?;
    parse_sync_db(&source, "core")
        .expect_err("each concatenated bzip2 member must finish validation");
    Ok(())
}

#[test]
fn sync_database_checks_compression_footer_after_tar_end() {
    let directory = tempfile::tempdir().unwrap();
    let mut archive = tar::Builder::new(Vec::new());
    let desc = b"%NAME%\nfixture\n\n%VERSION%\n1-1\n\n";
    let mut header = tar::Header::new_gnu();
    header.set_size(desc.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    archive
        .append_data(&mut header, "fixture-1-1/desc", desc.as_slice())
        .unwrap();
    let raw = archive.into_inner().unwrap();
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(&raw).unwrap();
    let mut compressed = gzip.finish().unwrap();
    let path = directory.path().join("core.db");
    fs::write(&path, &compressed).unwrap();
    assert!(
        parse_sync_db(&path, "core")
            .unwrap()
            .contains_key("fixture")
    );
    let crc = compressed.len() - 8;
    compressed[crc] ^= 1;
    fs::write(&path, compressed).unwrap();
    parse_sync_db(&path, "core")
        .expect_err("a valid tar terminator must not hide a corrupted compression checksum");
}

#[test]
fn malformed_sync_desc_rejects_repository_with_healthy_package() {
    let cases: [(&str, &[u8], &str); 3] = [
        (
            "invalid-utf8",
            b"%NAME%\nbroken\n\n%VERSION%\n1-1\n\n%DESC%\n\xff\n",
            "Invalid UTF-8",
        ),
        (
            "absent-name",
            b"%VERSION%\n1-1\n\n%DESC%\nNameless package\n",
            "Missing package name",
        ),
        (
            "empty-name",
            b"%NAME%\n\n%VERSION%\n1-1\n\n",
            "Missing package name",
        ),
    ];
    let temp = tempfile::tempdir().unwrap();
    let healthy = b"%NAME%\nhealthy\n\n%VERSION%\n1-1\n\n";
    for (case, malformed, diagnostic) in cases {
        let path = temp.path().join(format!("{case}.db"));
        let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (entry, content) in [
            ("healthy-1-1/desc", healthy.as_slice()),
            ("broken-1-1/desc", malformed),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive.append_data(&mut header, entry, content).unwrap();
        }
        fs::write(&path, archive.into_inner().unwrap().finish().unwrap()).unwrap();

        let error = parse_sync_db(&path, "custom")
            .expect_err("a healthy package must not conceal malformed repository metadata");
        let message = format!("{error:#}");
        assert!(message.contains(diagnostic), "{case}: {message}");
        assert!(message.contains("broken-1-1/desc"), "{case}: {message}");
        assert!(message.contains("repository custom"), "{case}: {message}");
        if case == "invalid-utf8" {
            assert!(
                error.downcast_ref::<std::string::FromUtf8Error>().is_some(),
                "invalid UTF-8 must retain its decoding cause: {message}"
            );
        }
    }
}

#[test]
fn truncated_sync_desc_payload_retains_entry_and_repository_context() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("custom.db");
    let desc = b"%NAME%\nwidget\n\n%VERSION%\n1-1\n\n";
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(desc.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, "widget-1/desc", desc.as_slice())
        .unwrap();
    let raw = tar.into_inner().unwrap();
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let partial_desc_end = header.as_bytes().len() + desc.len() / 2;
    encoder.write_all(&raw[..partial_desc_end]).unwrap();
    encoder.flush().unwrap();
    let truncated_len = encoder.get_ref().len();
    encoder.write_all(&raw[partial_desc_end..]).unwrap();
    let mut compressed = encoder.finish().unwrap();
    compressed.truncate(truncated_len);
    fs::write(&path, compressed).unwrap();

    let error = parse_sync_db(&path, "custom")
        .expect_err("an interrupted desc payload must reject the repository snapshot");
    assert_eq!(
        error.to_string(),
        "Failed to read desc widget-1/desc from repo custom"
    );
    assert!(
        error.chain().any(|cause| cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|cause| cause.kind() == std::io::ErrorKind::UnexpectedEof)),
        "the truncated compressed payload must retain its I/O cause: {error:#}"
    );
}

#[test]
fn utf8_sync_desc_missing_required_version_retains_repository_context() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("custom.db");
    let desc = "%NAME%\nwidget\n\n%DESC%\nValid UTF-8 description\n\n";
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(desc.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, "widget-1/desc", desc.as_bytes())
        .unwrap();
    let raw = tar.into_inner().unwrap();
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(&raw).unwrap();
    fs::write(&path, encoder.finish().unwrap()).unwrap();

    let error = parse_sync_db(&path, "custom")
        .expect_err("valid UTF-8 cannot make a desc without a package version complete");
    assert_eq!(
        error.to_string(),
        "Malformed desc widget-1/desc from repository custom"
    );
    assert!(format!("{error:#}").contains("Missing package version in repository custom"));
}
