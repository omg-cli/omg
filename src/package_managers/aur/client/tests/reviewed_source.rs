use super::*;

async fn replaced_reviewed_source_fixture() -> Result<(tempfile::TempDir, ReviewedSource)> {
    let directory = tempfile::tempdir()?;
    std::fs::write(directory.path().join("PKGBUILD"), "pkgname=demo\n")?;
    let srcinfo = directory.path().join(".SRCINFO");
    std::fs::write(
            &srcinfo,
            "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\nsource = https://example.org/reviewed.tar.gz\nsource = git+https://example.org/reviewed.git\npkgname = demo\n",
        )
        .expect("write the original reviewed source manifest");
    let reviewed = ReviewedSource::capture(directory.path())?;
    tokio::task::yield_now().await;
    std::fs::write(
            &srcinfo,
            "pkgbase = demo\npkgver = 1\npkgrel = 1\narch = any\nsource = https://example.org/replacement.tar.gz\nsource = git+https://example.org/replacement.git\npkgname = demo\n",
        )
        .expect("write the replacement checkout manifest");

    Ok((directory, reviewed))
}

#[tokio::test]
async fn reviewed_http_prefetch_uses_captured_metadata_after_checkout_changes() -> Result<()> {
    let (_directory, reviewed) = replaced_reviewed_source_fixture().await?;
    let http = http_sources(reviewed.required_srcinfo("demo")?.as_ref());
    assert_eq!(http[0].url, "https://example.org/reviewed.tar.gz");
    Ok(())
}

#[tokio::test]
async fn reviewed_vcs_prefetch_uses_captured_metadata_after_checkout_changes() -> Result<()> {
    let (_directory, reviewed) = replaced_reviewed_source_fixture().await?;
    let vcs = vcs_sources(reviewed.required_srcinfo("demo")?.as_ref());
    assert_eq!(vcs[0].url, "https://example.org/reviewed.git");
    Ok(())
}

#[test]
fn reviewed_source_rejects_symlinks_to_the_checkout_root_and_missing_entries() {
    let directory = tempfile::tempdir().expect("test directory");
    let root = directory.path();
    let link = root.join("link");
    let root_error = contained_aur_symlink_target(root, &link, Path::new("."))
        .expect_err("the checkout root is not a reviewed source entry");
    assert!(root_error.to_string().contains("escapes the checkout"));
    std::os::unix::fs::symlink("missing", &link).expect("dangling test symlink");
    let missing = contained_aur_symlink_target(root, &link, Path::new("missing"))
        .expect_err("a symlink needs an existing reviewed entry");
    assert!(
        missing
            .to_string()
            .contains("must resolve to a reviewed checkout entry")
    );
}

#[test]
fn reviewed_source_rejects_symlink_chain_escaping_checkout() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path().join("source");
    std::fs::create_dir_all(root.join("a"))?;
    std::fs::create_dir(root.join("c"))?;
    std::fs::write(root.join("PKGBUILD"), "pkgname=fixture\n")?;
    std::fs::write(root.join(".SRCINFO"), "pkgbase = fixture\n")?;
    std::fs::write(directory.path().join("outside"), "unreviewed")?;
    std::os::unix::fs::symlink("../c", root.join("a/b"))?;
    std::os::unix::fs::symlink("a/b/../../outside", root.join("escape"))?;
    assert_eq!(std::fs::read(root.join("escape"))?, b"unreviewed");
    assert!(ReviewedSource::capture(&root).is_err());
    Ok(())
}

#[test]
fn source_filename_review_errors_escape_hook_and_symlink_names() -> Result<()> {
    let hook = "hook\u{1b}[2J\u{202e}.install";
    let source = ReviewedSource {
        files: std::collections::BTreeMap::from([(
            PathBuf::from(".SRCINFO"),
            format!("install = {hook}\n").into_bytes(),
        )]),
        digest: "a".repeat(64),
        parsed_srcinfo: OnceLock::new(),
    };
    let error = declared_install_hook_previews(&source)
        .unwrap_err()
        .to_string();
    assert!(!error.contains('\u{1b}'));
    assert!(!error.contains('\u{202e}'));
    assert!(error.contains("hook\\u{1b}[2J\\u{202e}.install"));
    let root = tempfile::tempdir()?;
    let error = contained_aur_symlink_target(
        root.path(),
        &root.path().join("file\n\u{1b}[2J"),
        Path::new("/outside\r\u{202e}"),
    )
    .unwrap_err()
    .to_string();
    assert!(!error.contains(['\n', '\r', '\u{1b}', '\u{202e}']));
    assert!(error.contains("file\\n\\u{1b}[2J"));
    Ok(())
}

#[test]
fn reviewed_source_optional_metadata_preserves_absence_and_parse_errors() -> Result<()> {
    let mut source = ReviewedSource {
        files: std::collections::BTreeMap::new(),
        digest: String::new(),
        parsed_srcinfo: OnceLock::new(),
    };
    assert!(source.optional_srcinfo()?.is_none());
    source.files.insert(
        PathBuf::from(".SRCINFO"),
        b"\tnonsense-key with no value structure\n".to_vec(),
    );
    assert!(
        format!(
            "{:#}",
            source.optional_srcinfo().expect_err("malformed metadata")
        )
        .contains("Failed to parse .SRCINFO")
    );
    Ok(())
}
