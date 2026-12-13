use super::*;

#[test]
fn query_rejects_ambiguous_versions_and_invalid_fields() -> Result<()> {
    for bad in [
        "widget\t2:1\t1\t3\tnoarch\tDesc",
        "widget\t1\t1\t+1\tnoarch\tDesc",
        "bad name\t1\t1\t0\tnoarch\tDesc",
        "widget\t1\t1\t0\tno\rarch\tDesc",
    ] {
        assert!(
            DnfPackageManager::parse_rpm_qa_line(bad.as_bytes()).is_err(),
            "{bad:?}"
        );
    }
    let row = DnfPackageManager::parse_rpm_qa_line(b"widget\t1\t1\t3\tnoarch\tA\tB")?;
    assert_eq!(
        (row.version.as_str(), row.summary.as_str()),
        ("3:1", "A\tB")
    );
    Ok(())
}

#[test]
fn header_rejects_query_placeholders_and_invalid_fields() -> Result<()> {
    let mut fields: HashMap<u32, &[u8]> = HashMap::from([
        (rpm_tags::NAME, b"widget".as_slice()),
        (rpm_tags::VERSION, b"1".as_slice()),
        (rpm_tags::RELEASE, b"2".as_slice()),
        (rpm_tags::ARCH, b"noarch".as_slice()),
    ]);
    for tag in [
        rpm_tags::NAME,
        rpm_tags::VERSION,
        rpm_tags::RELEASE,
        rpm_tags::ARCH,
    ] {
        for bad in ["(none)", "a b", "a\nb"] {
            let saved = fields.insert(tag, bad.as_bytes()).unwrap();
            assert!(
                DnfPackageManager::package_from_tags(&fields).is_err(),
                "tag {tag} accepted {bad:?}"
            );
            fields.insert(tag, saved);
        }
    }
    fields.insert(rpm_tags::SUMMARY, b"bad \xff");
    let row = DnfPackageManager::package_from_tags(&fields)?;
    assert_eq!(row.name, "widget");
    assert_eq!(row.summary, "bad \u{fffd}");
    Ok(())
}

#[test]
fn fallback_decodes_only_display_text_lossily() -> Result<()> {
    let valid = b"pkg\t1\t2\t0\tnoarch\tSummary\xff\ttail\r\n";
    let rows = DnfPackageManager::parse_rpm_qa_output(valid)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].summary, "Summary\u{fffd}\ttail");
    for bad in [
        b"bad\xff\t1\t2\t0\tnoarch\ttext".as_slice(),
        b"bad\t1\xff\t2\t0\tnoarch\ttext",
        b"bad\t1\t2\xff\t0\tnoarch\ttext",
        b"bad\t1\t2\t0\tnoarch\xff\ttext",
    ] {
        let output = [valid.as_slice(), bad].concat();
        assert!(DnfPackageManager::parse_rpm_qa_output(&output).is_err());
    }
    let key = DnfPackageManager::parse_rpm_qa_line(b"gpg-pubkey\t1\t2\t0\t(none)\tKey")?;
    assert_eq!(
        (key.name.as_str(), key.architecture.as_str()),
        ("gpg-pubkey", "")
    );
    Ok(())
}
