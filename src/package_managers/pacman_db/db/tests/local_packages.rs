use super::super::local::{find_local_package, parse_local_desc_content};
use super::super::records::require_package_version;
use super::super::{compile_package_patterns, parse_local_db, read_local_package_at};
use super::fixtures::write_local_desc;
use alpm_types::Version;
use anyhow::Result;
use std::fs;
use std::str::FromStr;

#[test]
fn official_full_version_conversion_preserves_catalog_versions() {
    for text in [
        "foo-1",
        "1:foo-1",
        "0:1.0-1",
        "2:1.0-01",
        "2026.11.13-1",
        "1.2.3.r45.gabcdef-2.1",
        "42:1.0+git.20261113-3",
    ] {
        let full = alpm_types::FullVersion::from_str(text).expect("valid official version fixture");
        let round_trip = require_package_version(&full.to_string()).unwrap();
        let converted = Version::from(full);
        assert!(
            crate::package_managers::types::compare_versions(&converted, &round_trip).is_eq(),
            "version {text}"
        );
        assert_eq!(
            converted.to_string(),
            round_trip.to_string(),
            "version {text}"
        );
    }
}

#[test]
fn batch2_corrupt_local_entries_reject_complete_catalog() {
    for desc in [
        None,
        Some("%NAME%\nwidget\n\n%VERSION%\nnot a version!!!\n"),
        Some("%VERSION%\n1-1\n"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let entry = temp.path().join("widget-1");
        fs::create_dir(&entry).unwrap();
        if let Some(desc) = desc {
            fs::write(entry.join("desc"), desc).unwrap();
        }
        let result = parse_local_db(temp.path());
        assert!(
            result.is_err(),
            "invalid local desc {desc:?} became successful absence: {result:?}"
        );
    }
}

#[test]
fn local_fallback_rejects_repeated_descriptor_sections_and_values() {
    let descriptor = "%NAME%\nwidget\n\n%VERSION%\n1-1\n\n%LICENSE%\nMIT\nBSD-2-Clause\n\n";
    let ordinary = parse_local_desc_content(descriptor).expect("valid sparse installed metadata");
    assert_eq!(ordinary.licenses, ["MIT", "BSD-2-Clause"]);
    for (malformed, expected) in [
        (
            format!("{descriptor}%NAME%\nwidget\n\n"),
            "Duplicate descriptor section %NAME%",
        ),
        (
            format!("{descriptor}%LICENSE%\nMIT\n\n"),
            "Duplicate descriptor section %LICENSE%",
        ),
        (
            descriptor.replace("%VERSION%\n1-1\n", "%VERSION%\n1-1\n1-1\n"),
            "Multiple values in descriptor section %VERSION%",
        ),
    ] {
        let error = parse_local_desc_content(&malformed).expect_err(expected);
        assert!(format!("{error:#}").contains(expected));
    }
}

#[test]
fn test_parse_local_db_missing_desc_is_rejected() {
    let temp_dir = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(temp_dir.path().join("vim-9.1.0-1")).unwrap();
    let error = parse_local_db(temp_dir.path()).unwrap_err();
    assert!(format!("{error:#}").contains("vim-9.1.0-1/desc"));
}

#[test]
fn incomplete_local_entry_rejects_snapshot_with_healthy_package() {
    let temp = tempfile::tempdir().unwrap();
    write_local_desc(&temp, "healthy", "0", "");
    let healthy_desc = temp.path().join("healthy/desc");
    let healthy_bytes = fs::read(&healthy_desc).unwrap();
    assert_eq!(parse_local_db(temp.path()).unwrap().len(), 1);

    let incomplete = temp.path().join("incomplete-1");
    fs::create_dir(&incomplete).unwrap();
    for desc in [
        None,
        Some("%NAME%\nincomplete\n\n%VERSION%\ninvalid version\n"),
    ] {
        if let Some(desc) = desc {
            fs::write(incomplete.join("desc"), desc).unwrap();
        }
        let error = parse_local_db(temp.path())
            .expect_err("a healthy package cannot conceal an incomplete local entry");
        assert_eq!(
            error.to_string(),
            format!(
                "Incomplete local package entry {}",
                incomplete.join("desc").display()
            )
        );
        assert_eq!(fs::read(&healthy_desc).unwrap(), healthy_bytes);
    }
}

#[test]
fn malformed_local_desc_rejects_snapshot_with_healthy_package() {
    let temp = tempfile::tempdir().unwrap();
    write_local_desc(&temp, "healthy", "0", "");
    let healthy_desc = temp.path().join("healthy/desc");
    let healthy_bytes = fs::read(&healthy_desc).unwrap();
    assert_eq!(parse_local_db(temp.path()).unwrap().len(), 1);
    let broken = temp.path().join("broken-1-1");
    fs::create_dir(&broken).unwrap();
    let cases: [(&str, &[u8]); 3] = [
        ("absent-name", b"%VERSION%\n1-1\n\n%REASON%\n0\n"),
        ("empty-name", b"%NAME%\n\n%VERSION%\n1-1\n\n%REASON%\n0\n"),
        (
            "invalid-utf8",
            b"%NAME%\nbroken\n\n%VERSION%\n1-1\n\n%DESC%\n\xff\n",
        ),
    ];
    for (case, content) in cases {
        fs::write(broken.join("desc"), content).unwrap();
        let error = parse_local_db(temp.path())
            .expect_err("a healthy package must not conceal malformed local metadata");
        let message = format!("{error:#}");
        assert!(
            message.contains("Incomplete local package entry"),
            "{case}: {message}"
        );
        assert!(message.contains("broken-1-1/desc"), "{case}: {message}");
        if case == "invalid-utf8" {
            assert!(
                error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|cause| { cause.kind() == std::io::ErrorKind::InvalidData }),
                "invalid UTF-8 must retain its decoding cause: {message}"
            );
        } else {
            assert!(message.contains("no NAME found"), "{case}: {message}");
        }
        assert_eq!(fs::read(&healthy_desc).unwrap(), healthy_bytes, "{case}");
    }
}

#[test]
fn official_local_desc_formats_preserve_metadata_and_refuse_nul_versions() {
    use std::fmt::Write as _;

    let fields = [
        ("NAME", "widget"),
        ("VERSION", "1:2.3-01"),
        ("BASE", "widget"),
        ("DESC", "Offline metadata fixture"),
        ("URL", "https://example.org/widget"),
        ("ARCH", "x86_64"),
        ("BUILDDATE", "1"),
        ("INSTALLDATE", "2"),
        ("PACKAGER", "Audit Fixture <fixture@example.org>"),
        ("SIZE", "123"),
        ("GROUPS", "pinned\nother"),
        ("REASON", "1"),
        ("LICENSE", "MIT"),
        ("VALIDATION", "pgp"),
        ("REPLACES", "old-widget"),
        ("DEPENDS", "glibc>=2"),
        ("OPTDEPENDS", "extra-widget: optional feature"),
        ("CONFLICTS", "incompatible-widget"),
        ("PROVIDES", "virtual-widget=1"),
    ];
    let mut v1 = String::new();
    for (key, value) in fields {
        writeln!(v1, "%{key}%\n{value}\n").expect("in-memory fixture formatting");
    }
    let v2 = format!("{v1}%XDATA%\npkgtype=pkg\n\n");
    alpm_db::desc::DbDescFileV1::from_str(&v1).expect("complete V1 fixture");
    alpm_db::desc::DbDescFileV2::from_str(&v2).expect("complete V2 fixture");
    let marker = v1
        .replace("Offline metadata fixture", "Literal %XDATA% marker")
        .replace("%INSTALLDATE%\n2\n", "%INSTALLDATE%\n0002\n");
    let explicit = v2.replace("%REASON%\n1\n", "%REASON%\n0\n");
    assert!(matches!(
        alpm_db::desc::DbDescFile::from_str(&v1),
        Ok(alpm_db::desc::DbDescFile::V1(_))
    ));
    assert!(matches!(
        alpm_db::desc::DbDescFile::from_str(&v2),
        Ok(alpm_db::desc::DbDescFile::V2(_))
    ));
    for (body, description, is_explicit) in [
        (&v1, "Offline metadata fixture", false),
        (&v2, "Offline metadata fixture", false),
        (&marker, "Literal %XDATA% marker", false),
        (&explicit, "Offline metadata fixture", true),
    ] {
        let parsed = parse_local_desc_content(body).expect("official local metadata must parse");
        assert_eq!(parsed.name, "widget");
        assert_eq!(parsed.desc, description);
        assert_eq!(parsed.version.to_string(), "1:2.3-1");
        assert_eq!(parsed.groups, ["pinned", "other"]);
        assert_eq!(parsed.explicit, is_explicit);
        assert_eq!(parsed.install_date, "2");
        assert_eq!(parsed.url.as_deref(), Some("https://example.org/widget"));
        assert_eq!(parsed.size, 123);
        assert_eq!(parsed.licenses, ["MIT"]);
        assert_eq!(parsed.depends, ["glibc>=2"]);
        assert_eq!(parsed.provides, ["virtual-widget=1"]);
        assert_eq!(parsed.optdepends, ["extra-widget: optional feature"]);
        let malformed = body.replace("1:2.3-01", "1:2\0.3-01");
        let error = parse_local_desc_content(&malformed)
            .expect_err("a NUL version must be refused by either local metadata format");
        assert!(format!("{error:#}").contains("Invalid package version"));
    }
}

#[test]
fn ignore_patterns_follow_native_fnmatch_grammar() {
    for (pattern, value, expected) in [
        ("widget{,-git}", "widget", false),
        ("widget{,-git}", "widget-git", false),
        ("widget{,-git}", "widget{,-git}", true),
        ("[!a]*", "widget", true),
        ("[!a]*", "arch", false),
        ("widget[", "widget[", true),
        ("widget-*", "widget-git", true),
    ] {
        let compiled = compile_package_patterns(&[pattern.to_owned()], "IgnorePkg")
            .expect("pacman permits literal unmatched brackets");
        assert_eq!(
            compiled.is_match(value),
            expected,
            "{pattern:?} / {value:?}"
        );
    }
}

#[test]
fn read_local_package_distinguishes_missing_records_from_catalog_read_errors() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let local = directory.path().join("local");
    assert!(read_local_package_at(&local, "widget")?.is_none());
    fs::create_dir(&local)?;
    let regular_entry = local.join("widget-1-1");
    fs::write(&regular_entry, b"regular directory entry")?;
    assert!(read_local_package_at(&local, "widget")?.is_none());
    let error = find_local_package(&regular_entry, "widget")
        .expect_err("a regular file cannot serve as a local package catalog");
    assert_eq!(error.to_string(), "Failed to read local package database");
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind),
        Some(std::io::ErrorKind::NotADirectory)
    );
    Ok(())
}
