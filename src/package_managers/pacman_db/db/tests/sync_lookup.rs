use super::super::records::require_package_version;
use super::super::{parse_sync_db, parse_sync_db_package};
use super::fixtures::write_sync_identity_fixture;
use anyhow::Result;
use std::fs;
use std::str::FromStr;

#[test]
fn exact_sync_projection_preserves_complete_typed_and_manual_metadata() {
    let directory = tempfile::tempdir().expect("private mixed-format repository");
    let path = directory.path().join("extra.db");
    let v2 = typed_sync_projection_fixture("typed-v2", "1:2.3-01", false);
    let v1 = typed_sync_projection_fixture("typed-v1", "0:2.3-01", true);
    let manual = "%NAME%\nmanual\n\n%VERSION%\n2.3-01\n\n%PACKAGER%\nUnknown Packager\n\n%ISIZE%\n4096\n\n%CSIZE%\n1024\n\n%DEPENDS%\ntyped-v2>=1\n\n%LICENSE%\nMIT\n\n";
    alpm_repo_db::desc::RepoDescFileV2::from_str(&v2).expect("genuine complete V2 metadata");
    alpm_repo_db::desc::RepoDescFileV1::from_str(&v1).expect("genuine complete V1 metadata");
    assert!(alpm_repo_db::desc::RepoDescFileV2::from_str(&v1).is_err());
    write_sync_identity_fixture(
        &path,
        &[
            ("typed-v2-1:2.3-01/desc", &v2),
            ("typed-v1-0:2.3-01/desc", &v1),
            ("manual-2.3-01/desc", manual),
        ],
    );
    let all = parse_sync_db(&path, "extra").expect("full mixed-format repository");
    assert_eq!(all.len(), 3);
    for name in ["typed-v2", "typed-v1", "manual"] {
        let exact = parse_sync_db_package(&path, "extra", name)
            .expect("exact lookup validates every typed and manual record")
            .expect("selected package");
        assert_eq!(
            serde_json::to_value(&exact).expect("exact complete metadata"),
            serde_json::to_value(&all[name]).expect("original full metadata"),
            "every projected field and canonical version must match for {name}"
        );
        assert!(!exact.depends.is_empty());
        assert!(!exact.licenses.is_empty());
        assert_eq!(exact.repo, "extra");
    }
    assert_eq!(all["typed-v2"].version.to_string(), "1:2.3-1");
    assert_eq!(all["typed-v1"].version.to_string(), "2.3-1");
    assert_eq!(all["typed-v2"].groups, ["fixture-group"]);
    assert_eq!(all["typed-v2"].makedepends, ["cmake>=3"]);
    assert_eq!(all["typed-v2"].optdepends, ["optional: runtime support"]);
    assert_eq!(all["typed-v2"].provides, ["virtual-widget=1"]);
    assert_eq!(all["typed-v2"].conflicts, ["incompatible-widget<2"]);
    assert_eq!(all["typed-v2"].replaces, ["older-widget"]);
    assert!(
        parse_sync_db_package(&path, "extra", "absent")
            .expect("absence requires complete typed/manual validation")
            .is_none()
    );
}

fn typed_sync_projection_fixture(name: &str, version: &str, md5: bool) -> String {
    let file_version = version
        .rsplit(':')
        .next()
        .expect("version has a final component");
    let v1_fields = if md5 {
        // V1 requires PGPSIG. This is the pinned upstream schema's example packet.
        concat!(
            "%MD5SUM%\n0123456789abcdef0123456789abcdef\n\n%PGPSIG%\n",
            "iHUEABYKAB0WIQRizHP4hOUpV7L92IObeih9mi7GCAUCaBZuVAAKCRCbeih9mi7GCIlMAP9ws/jU4f580ZRQlTQKvUiLbAZOdcB7mQQj83hD1Nc/GwD/WIHhO1/OQkpMERejUrLo3AgVmY3b4/uGhx9XufWEbgE=\n\n",
        )
    } else {
        ""
    };
    format!(
        "%FILENAME%\n{name}-{file_version}-x86_64.pkg.tar.zst\n\n%NAME%\n{name}\n\n%BASE%\n{name}\n\n%VERSION%\n{version}\n\n%DESC%\nComplete typed metadata\n\n%GROUPS%\nfixture-group\n\n%CSIZE%\n1024\n\n%ISIZE%\n4096\n\n%SHA256SUM%\n0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n\n{v1_fields}%URL%\nhttps://example.invalid/widget\n\n%LICENSE%\nMIT\n\n%ARCH%\nx86_64\n\n%BUILDDATE%\n1700000000\n\n%PACKAGER%\nOMG Fixture <fixture@example.invalid>\n\n%DEPENDS%\nglibc>=2.40\n\n%MAKEDEPENDS%\ncmake>=3\n\n%CHECKDEPENDS%\npytest\n\n%OPTDEPENDS%\noptional: runtime support\n\n%PROVIDES%\nvirtual-widget=1\n\n%CONFLICTS%\nincompatible-widget<2\n\n%REPLACES%\nolder-widget\n\n"
    )
}

#[test]
fn empty_repository_has_no_full_or_exact_package_matches() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("extra.db");
    write_sync_identity_fixture(&path, &[]);
    assert!(parse_sync_db(&path, "extra")?.is_empty());
    assert!(parse_sync_db_package(&path, "extra", "widget")?.is_none());
    Ok(())
}

#[test]
fn repository_fallback_rejects_repeated_descriptor_sections_and_values() {
    let directory = tempfile::tempdir().expect("private repository fixture");
    let path = directory.path().join("extra.db");
    for legacy in [false, true] {
        let descriptor = typed_sync_projection_fixture("widget", "1-1", legacy);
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
            let upstream_rejected = if legacy {
                alpm_repo_db::desc::RepoDescFileV1::from_str(&malformed).is_err()
            } else {
                alpm_repo_db::desc::RepoDescFileV2::from_str(&malformed).is_err()
            };
            assert!(
                upstream_rejected,
                "upstream requires a single descriptor section"
            );
            write_sync_identity_fixture(&path, &[("widget-1-1/desc", &malformed)]);
            let all = parse_sync_db(&path, "extra").expect_err(expected);
            assert!(format!("{all:#}").contains(expected));
            let exact = parse_sync_db_package(&path, "extra", "widget").expect_err(expected);
            assert!(format!("{exact:#}").contains(expected));
        }
    }
}

#[test]
fn typed_sync_versions_enforce_the_project_nul_boundary() {
    let directory = tempfile::tempdir().expect("private typed-version repository");
    let path = directory.path().join("extra.db");
    let selected = typed_sync_projection_fixture("selected", "1-1", false);
    for v1 in [false, true] {
        let malformed = typed_sync_projection_fixture("unrelated", "1-1", v1)
            .replace("%VERSION%\n1-1", "%VERSION%\n1\0-1");
        // The pinned native grammar accepts ASCII NUL; OMG's shared
        // version boundary rejects it, including on typed-parser success.
        if v1 {
            alpm_repo_db::desc::RepoDescFileV1::from_str(&malformed)
                .expect("pinned V1 grammar accepts NUL in pkgver");
        } else {
            alpm_repo_db::desc::RepoDescFileV2::from_str(&malformed)
                .expect("pinned V2 grammar accepts NUL in pkgver");
        }
        assert!(require_package_version("1\0-1").is_err());
        write_sync_identity_fixture(
            &path,
            &[
                ("selected-1-1/desc", &selected),
                ("unrelated-1-1/desc", &malformed),
            ],
        );
        let full = parse_sync_db(&path, "extra")
            .expect_err("typed full catalog must apply the project version boundary");
        let exact = parse_sync_db_package(&path, "extra", "selected")
            .expect_err("selected target must not conceal an invalid typed version");
        assert!(
            format!("{full:#}").contains("Invalid package version"),
            "{full:#}"
        );
        assert_eq!(format!("{exact:#}"), format!("{full:#}"));
    }
}

#[test]
fn exact_sync_projection_rejects_unrelated_typed_failures_in_archive_order() {
    let directory = tempfile::tempdir().expect("private typed-corruption repository");
    let path = directory.path().join("extra.db");
    let selected = typed_sync_projection_fixture("selected", "1-1", false);
    let unrelated = typed_sync_projection_fixture("unrelated", "1-1", true);
    for (entry, content, diagnostic) in [
        (
            "unrelated-1-1/desc",
            unrelated.replace("%ISIZE%\n4096", "%ISIZE%\ninvalid"),
            "Invalid installed size",
        ),
        (
            "unrelated-1-1/desc",
            unrelated.replace("%VERSION%\n1-1", "%VERSION%\n1\0-1"),
            "Invalid package version",
        ),
        (
            "nested/unrelated-1-1/desc",
            unrelated.clone(),
            "Nested sync package directory identity",
        ),
        (
            "unrelated-2-1/desc",
            unrelated,
            "Inconsistent package identity",
        ),
        (
            "selected-1-1/desc",
            selected.clone(),
            "Duplicate package identity",
        ),
    ] {
        write_sync_identity_fixture(
            &path,
            &[("selected-1-1/desc", &selected), (entry, &content)],
        );
        let full = parse_sync_db(&path, "extra").expect_err("invalid full repository");
        let exact = parse_sync_db_package(&path, "extra", "selected")
            .expect_err("found target cannot conceal unrelated typed failure");
        assert!(format!("{exact:#}").contains(diagnostic), "{exact:#}");
        assert_eq!(format!("{exact:#}"), format!("{full:#}"));
    }
}

#[test]
fn exact_sync_lookup_matches_full_metadata_and_reports_absence() {
    let directory = tempfile::tempdir().expect("private exact lookup catalog");
    let path = directory.path().join("core.db");
    write_sync_identity_fixture(
        &path,
        &[
            ("other-1-1/desc", "%NAME%\nother\n\n%VERSION%\n1-1\n\n"),
            (
                "selected-2:3.4-5/desc",
                "%NAME%\nselected\n\n%VERSION%\n2:3.4-5\n\n%DESC%\nSelected complete metadata\n\n%ISIZE%\n4096\n\n%CSIZE%\n1024\n\n%DEPENDS%\nother>=1\n\n%LICENSE%\nMIT\n\n%URL%\nhttps://example.invalid/selected\n\n",
            ),
        ],
    );
    let mut all = parse_sync_db(&path, "core").expect("full validated catalog");
    let selected = parse_sync_db_package(&path, "core", "selected")
        .expect("exact validated lookup")
        .expect("selected package");
    assert_eq!(selected.name, "selected");
    assert_eq!(selected.version.to_string(), "2:3.4-5");
    assert_eq!(selected.depends, ["other>=1"]);
    assert_eq!(
        serde_json::to_value(selected).unwrap(),
        serde_json::to_value(all.remove("selected").unwrap()).unwrap()
    );
    assert!(
        parse_sync_db_package(&path, "core", "absent")
            .expect("absence only after the complete valid stream")
            .is_none()
    );
}

#[test]
fn exact_sync_lookup_rejects_unrelated_late_metadata_and_duplicates() {
    let directory = tempfile::tempdir().expect("private late-corruption catalog");
    let path = directory.path().join("core.db");
    let mut records = vec![(
        "selected-1-1/desc".to_owned(),
        "%NAME%\nselected\n\n%VERSION%\n1-1\n\n".to_owned(),
    )];
    records.extend((0..512).map(|index| {
        (
            format!("other-{index}-1-1/desc"),
            format!("%NAME%\nother-{index}\n\n%VERSION%\n1-1\n\n"),
        )
    }));
    for (entry, desc, diagnostic) in [
        (
            "broken-1-1/desc",
            "%NAME%\nbroken\n\n",
            "Missing package version",
        ),
        (
            "nested/broken-1-1/desc",
            "%NAME%\nbroken\n\n%VERSION%\n1-1\n\n",
            "Nested sync package directory identity",
        ),
        (
            "broken-2-1/desc",
            "%NAME%\nbroken\n\n%VERSION%\n1-1\n\n",
            "Inconsistent package identity",
        ),
        (
            "other-0-2-1/desc",
            "%NAME%\nother-0\n\n%VERSION%\n2-1\n\n",
            "Duplicate package identity",
        ),
    ] {
        let mut corrupt = records.clone();
        corrupt.push((entry.to_owned(), desc.to_owned()));
        write_sync_identity_fixture(
            &path,
            &corrupt
                .iter()
                .map(|(p, d)| (p.as_str(), d.as_str()))
                .collect::<Vec<_>>(),
        );
        let error = parse_sync_db_package(&path, "core", "selected")
            .expect_err("a found target cannot conceal later invalid unrelated metadata");
        assert!(
            format!("{error:#}").contains(diagnostic),
            "{entry}: {error:#}"
        );
    }
}

#[test]
fn exact_sync_lookup_checks_late_utf8_and_compression_footer() {
    let directory = tempfile::tempdir().expect("private complete-stream lookup");
    let path = directory.path().join("core.db");
    let target = "%NAME%\nselected\n\n%VERSION%\n1-1\n\n";
    write_sync_identity_fixture(&path, &[("selected-1-1/desc", target)]);
    let mut compressed = fs::read(&path).expect("valid small gzip catalog");
    let crc = compressed.len() - 8;
    compressed[crc] ^= 1;
    fs::write(&path, compressed).expect("corrupt only the gzip footer");
    parse_sync_db_package(&path, "core", "selected")
        .expect_err("TAR termination after target must not conceal corrupt gzip CRC");
    let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::fast(),
    ));
    for (entry, bytes) in [
        ("selected-1-1/desc", target.as_bytes()),
        (
            "broken-1-1/desc",
            b"%NAME%\nbroken\n\n%VERSION%\n1-1\n\n%DESC%\n\xff\n".as_slice(),
        ),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, entry, bytes)
            .expect("small bounded archive member");
    }
    fs::write(&path, archive.into_inner().unwrap().finish().unwrap())
        .expect("late invalid UTF-8 catalog");
    let error = parse_sync_db_package(&path, "core", "selected")
        .expect_err("selected package cannot hide unrelated UTF-8 failure");
    assert!(error.downcast_ref::<std::string::FromUtf8Error>().is_some());
}
