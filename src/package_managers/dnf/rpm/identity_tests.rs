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
            DnfPackageManager::parse_rpm_qa_line(bad).is_err(),
            "{bad:?}"
        );
    }
    let row = DnfPackageManager::parse_rpm_qa_line("widget\t1\t1\t3\tnoarch\tA\tB")?;
    assert_eq!(
        (row.version.as_str(), row.summary.as_str()),
        ("3:1", "A\tB")
    );
    Ok(())
}

#[test]
fn header_rejects_query_placeholders_and_invalid_fields() -> Result<()> {
    let mut fields: HashMap<u32, &[u8]> = HashMap::from([
        (rpm_tags::NAME, "widget".as_bytes()),
        (rpm_tags::VERSION, "1".as_bytes()),
        (rpm_tags::RELEASE, "2".as_bytes()),
        (rpm_tags::ARCH, "noarch".as_bytes()),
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
