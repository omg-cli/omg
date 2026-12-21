use super::apt_lists::{parse_packages_file_sync, validate_native_packages_with_limit};
use super::installed::list_installed_from_paths;
use super::native::{
    decode_complete_lz4, read_decoded_bytes, read_native_bytes, read_native_text,
    read_packages_file_content, read_packages_file_content_with_limit, validate_deb822_fields,
};
use super::status::parse_security_inventory;
use super::*;
use std::io::Write;

const PACKAGE: &str = "Package: fixture\nVersion: 1\nArchitecture: amd64\nDescription: fixture\n";
const STATUS: &str =
    "Package: fixture\nVersion: 1\nArchitecture: amd64\nStatus: hold ok installed\n";

#[test]
fn native_inventory_rejects_blank_dpkg_snapshots() -> Result<()> {
    let root = tempfile::tempdir()?;
    let status = root.path().join("status");
    fs::write(&status, " \t\n")?;
    assert!(validate_native_status(&status).is_err());
    Ok(())
}

#[test]
fn status_reader_discards_results_if_dpkg_publishes_during_the_read() -> Result<()> {
    let root = tempfile::tempdir()?;
    let status = root.path().join("status");
    fs::write(&status, STATUS)?;
    let error = with_stable_dpkg_status(&status, || {
        let snapshot = read_native_text(&status)?;
        let updates = root.path().join("updates");
        fs::create_dir(&updates)?;
        fs::write(updates.join("0000"), STATUS)?;
        Ok(snapshot)
    })
    .expect_err("pending journal appeared during read");
    assert!(
        error.to_string().contains("Pending dpkg database update"),
        "{error}"
    );
    fs::remove_file(root.path().join("updates/0000"))?;
    let replacement = root.path().join("status-new");
    fs::write(&replacement, STATUS.replace("Version: 1", "Version: 2"))?;
    let error = with_stable_dpkg_status(&status, || {
        let snapshot = read_native_text(&status)?;
        fs::rename(replacement, &status)?;
        Ok(snapshot)
    })
    .expect_err("dpkg replaced status during read");
    assert!(error.to_string().contains("dpkg status changed"), "{error}");
    Ok(())
}

#[test]
#[serial_test::serial]
fn pending_updates_invalidate_even_a_warm_installed_snapshot() -> Result<()> {
    let root = tempfile::tempdir()?;
    let status = root.path().join("status");
    let extended = root.path().join("extended_states");
    let updates = root.path().join("updates");
    fs::create_dir(&updates)?;
    fs::write(&status, STATUS)?;
    validate_native_status(&status)?;
    assert_eq!(list_installed_from_paths(&status, &extended)?.len(), 1);

    let fragment = updates.join("0000");
    fs::write(
        &fragment,
        STATUS.replace("hold ok installed", "install reinstreq half-installed"),
    )?;
    for error in [
        validate_native_status(&status).expect_err("doctor must reject a pending journal"),
        list_installed_from_paths(&status, &extended)
            .expect_err("a cached package cannot override pending dpkg updates"),
    ] {
        assert!(
            error.to_string().contains("Pending dpkg database update"),
            "{error}"
        );
    }
    fs::remove_file(fragment)?;
    assert_eq!(list_installed_from_paths(&status, &extended)?.len(), 1);
    Ok(())
}

#[test]
fn packages_require_complete_unique_case_insensitive_identities() -> Result<()> {
    for field in [
        "Package: fixture\n",
        "Version: 1\n",
        "Architecture: amd64\n",
    ] {
        assert!(parse_packages_paragraph(&PACKAGE.replace(field, ""), "", "", "").is_err());
        assert!(
            parse_packages_paragraph(
                &format!("{PACKAGE}{}", field.to_ascii_lowercase()),
                "",
                "",
                ""
            )
            .is_err()
        );
        let (name, _) = field.split_once(':').context("fixture field")?;
        assert!(
            parse_packages_paragraph(&PACKAGE.replace(field, &format!("{name}:\n")), "", "", "")
                .is_err()
        );
    }
    let package = parse_packages_paragraph(&PACKAGE.to_ascii_lowercase(), "", "", "")?
        .context("case-insensitive record")?;
    assert_eq!(
        (
            package.name.as_str(),
            package.version.as_str(),
            package.architecture.as_str()
        ),
        ("fixture", "1", "amd64")
    );
    assert!(parse_packages_paragraph("\n", "", "", "")?.is_none());
    assert!(parse_packages_paragraph("Package: fixture\n", "", "", "").is_err());
    Ok(())
}

#[test]
fn malformed_syntax_is_rejected_before_status_filtering() {
    for status in [
        "hold ok installed",
        "deinstall ok config-files",
        "purge ok not-installed",
    ] {
        let record = STATUS.replace("hold ok installed", status);
        for corrupt in [
            format!("{record}garbage\n"),
            format!(" continuation\n{record}"),
            format!("{record}status: purge ok not-installed\n"),
            record.replace("Package: fixture\n", ""),
            record.replace("Architecture: amd64\n", "Architecture:\n"),
            record.replace("Package: fixture\n", "Package: fixture\n continued\n"),
        ] {
            assert!(
                parse_security_inventory(&corrupt).is_err(),
                "accepted {corrupt:?}"
            );
        }
    }
    assert!(parse_security_inventory(&STATUS.replace("Version: 1\n", "")).is_err());
}

#[test]
fn extension_fields_follow_policy_name_grammar() -> Result<()> {
    validate_deb822_fields("X.Custom!: value\nX_Alternate: value\n")?;
    for field in ["#Comment", "-Leading", "With Space", "With\u{7f}Control"] {
        assert!(validate_deb822_fields(&format!("{field}: value\n")).is_err());
    }
    assert!(validate_deb822_fields("X.Custom: value\nx.custom: duplicate\n").is_err());
    Ok(())
}

#[test]
fn status_tombstones_and_legacy_config_files_keep_state_specific_fields() -> Result<()> {
    let tombstone = "Package: fixture\nStatus: purge ok not-installed\n";
    assert!(parse_security_inventory(tombstone)?.is_empty());
    let config = "Package: fixture\nStatus: deinstall ok config-files\nVersion: 1\n";
    assert!(parse_security_inventory(config)?.is_empty());
    assert!(parse_security_inventory(&config.replace("Version: 1\n", "")).is_err());
    for record in [tombstone, config] {
        for invalid in [
            "Architecture:\n",
            "Version:\n",
            "Architecture: amd64 i386\n",
            "Multi-Arch: same\n",
        ] {
            assert!(parse_security_inventory(&format!("{record}{invalid}")).is_err());
        }
    }
    assert!(parse_security_inventory(&STATUS.replace("Architecture: amd64\n", "")).is_err());
    assert!(
        parse_security_inventory(&format!(
            "{}Multi-Arch: same\n",
            STATUS.replace("amd64", "all")
        ))
        .is_err()
    );
    Ok(())
}

#[test]
fn validated_status_preserves_filtered_and_held_semantics() -> Result<()> {
    let removed = "Package: removed\nArchitecture: amd64\nStatus: purge ok not-installed\n";
    let config = STATUS.replace("hold ok installed", "deinstall ok config-files");
    let contents = format!("{STATUS}\n{removed}\n{config}");
    let rows = parse_security_inventory(&contents)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "fixture");
    assert_eq!(rows[0].version, "1");
    assert_eq!(
        parse_security_inventory(&contents.replace('\n', "\r\n"))?.len(),
        1
    );
    assert!(parse_security_inventory(&format!("{STATUS}\n{STATUS}")).is_err());
    Ok(())
}

#[test]
fn native_snapshots_enforce_exact_input_and_output_limits() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("fixture_Packages");
    fs::write(&path, b"12345")?;
    assert_eq!(read_native_bytes(&path, 5)?, b"12345");
    assert!(read_native_bytes(&path, 4).is_err());
    assert_eq!(read_decoded_bytes(b"12345".as_slice(), 5)?, b"12345");
    assert!(read_decoded_bytes(b"12345".as_slice(), 4).is_err());
    fs::write(&path, [0xff])?;
    assert!(read_native_text(&path).is_err());
    Ok(())
}

#[test]
fn native_snapshots_refuse_symlinks_directories_and_fifos() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("status");
    fs::write(&path, STATUS)?;
    let link = root.path().join("link");
    std::os::unix::fs::symlink(&path, &link)?;
    assert!(validate_native_status(&link).is_err());
    assert!(validate_native_status(root.path()).is_err());
    let fifo = root.path().join("fifo");
    nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )?;
    assert!(validate_native_status(&fifo).is_err());
    Ok(())
}

fn gzip(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes)?;
    Ok(encoder.finish()?)
}

#[test]
fn gzip_validates_every_member_and_rejects_truncation_and_tails() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("fixture_Packages.gz");
    let first = gzip(format!("{PACKAGE}\n").as_bytes())?;
    let second = gzip(format!("{}\n", PACKAGE.replace("fixture", "second")).as_bytes())?;
    let mut both = first.clone();
    both.extend_from_slice(&second);
    fs::write(&path, &both)?;
    assert_eq!(parse_packages_file_sync(&path)?.len(), 1 + 1);
    for size in 0..first.len() {
        fs::write(&path, &first[..size])?;
        assert!(
            read_packages_file_content(&path).is_err(),
            "accepted gzip prefix {size}"
        );
    }
    both.extend_from_slice(b"garbage");
    fs::write(&path, &both)?;
    assert!(read_packages_file_content(&path).is_err());
    let expanded = gzip(&vec![b'a'; 256])?;
    assert!(expanded.len() < 64);
    fs::write(&path, &expanded)?;
    assert!(read_packages_file_content_with_limit(&path, 64).is_err());
    Ok(())
}

#[test]
fn lz4_requires_complete_frames_and_validates_every_frame() -> Result<()> {
    let mut encoder = lz4_flex::frame::FrameEncoder::new(Vec::new());
    encoder.write_all(PACKAGE.as_bytes())?;
    let frame = encoder.finish()?;
    assert_eq!(decode_complete_lz4(&frame, 4096)?, PACKAGE.as_bytes());
    for size in 0..frame.len() {
        assert!(
            decode_complete_lz4(&frame[..size], 4096).is_err(),
            "accepted LZ4 prefix {size}"
        );
    }
    let mut both = frame.clone();
    both.extend_from_slice(&frame);
    assert_eq!(decode_complete_lz4(&both, 4096)?.len(), PACKAGE.len() * 2);
    both.push(0);
    assert!(decode_complete_lz4(&both, 4096).is_err());
    assert!(decode_complete_lz4(&frame, PACKAGE.len() as u64 - 1).is_err());
    Ok(())
}

#[test]
fn native_index_set_enforces_an_aggregate_budget() -> Result<()> {
    let root = tempfile::tempdir()?;
    fs::write(root.path().join("a_Packages"), PACKAGE)?;
    fs::write(root.path().join("b_Packages"), PACKAGE)?;
    validate_native_packages_with_limit(root.path(), PACKAGE.len() as u64 * 2)?;
    assert!(
        validate_native_packages_with_limit(root.path(), PACKAGE.len() as u64 * 2 - 1).is_err()
    );
    Ok(())
}

#[test]
fn doctor_validation_reads_every_index_and_never_builds_cache() -> Result<()> {
    let root = tempfile::tempdir()?;
    let status = root.path().join("status");
    let lists = root.path().join("lists");
    fs::create_dir(&lists)?;
    fs::write(&status, STATUS)?;
    validate_native_status(&status)?;
    assert!(validate_native_packages(&lists).is_err());
    let first = lists.join("a_Packages");
    let second = lists.join("b_Packages.gz");
    fs::write(&first, "")?;
    validate_native_packages(&lists)?;
    fs::write(&second, gzip(PACKAGE.as_bytes())?)?;
    validate_native_packages(&lists)?;
    fs::write(&second, b"corrupt")?;
    assert!(validate_native_packages(&lists).is_err());
    fs::write(&status, "")?;
    assert!(validate_native_status(&status).is_err());
    assert_eq!(fs::read_dir(root.path())?.count(), 2);
    assert_eq!(fs::read_dir(&lists)?.count(), 2);
    Ok(())
}
