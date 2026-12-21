use super::status::parse_security_inventory;

#[test]
#[expect(
    clippy::literal_string_with_formatting_args,
    reason = "dpkg-query field syntax uses literal ${source:Package} and ${source:Version}"
)]
fn security_inventory_matches_native_dpkg_identities() {
    let output = crate::core::privilege::system_command("dpkg-query")
        .unwrap()
        .args([
            "--show",
            "--showformat=${Package}\t${Architecture}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Status}\n",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let reference = String::from_utf8(output.stdout).unwrap();
    let mut expected: Vec<_> = reference
        .lines()
        .filter_map(|line| {
            let (identity, state) = line.rsplit_once('\t').expect("dpkg query row lacks state");
            (state == "installed").then(|| identity.to_owned())
        })
        .collect();
    let mut actual: Vec<_> = super::security_inventory()
        .unwrap()
        .into_iter()
        .map(|package| {
            let (advisory_name, advisory_version) = package.advisory_identity();
            format!(
                "{}\t{}\t{}\t{}\t{}",
                &package.name,
                package.architecture.as_deref().unwrap(),
                &package.version,
                advisory_name,
                advisory_version
            )
        })
        .collect();
    expected.sort();
    actual.sort();
    assert!(
        !expected.is_empty(),
        "native dpkg fixture must contain installed packages"
    );
    assert_eq!(
        actual, expected,
        "security inventory changed native package identities"
    );
}

#[test]
fn security_inventory_rejects_ambiguous_or_incomplete_package_states() {
    let entry = "Package: fixture\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n";
    for duplicate in [
        "Package: spoofed\n",
        "Version: 999\n",
        "Architecture: i386\n",
    ] {
        assert!(
            parse_security_inventory(&format!("{entry}{duplicate}")).is_err(),
            "duplicate identity accepted: {duplicate}"
        );
    }
    assert!(
        parse_security_inventory(&entry.replace("Status: install ok installed\n", "")).is_err()
    );
    for status in [
        "install ok unpacked",
        "install ok half-installed",
        "install ok half-configured",
        "install ok triggers-awaited",
        "install ok triggers-pending",
        "install reinstreq installed",
        "invalid ok installed",
        "install ok invented",
    ] {
        assert!(
            parse_security_inventory(&entry.replace("install ok installed", status)).is_err(),
            "{status}"
        );
    }
    assert!(
        parse_security_inventory(&entry.replace(
            "Status: install ok installed",
            "Status: install ok installed\nStatus: deinstall ok config-files"
        ))
        .is_err()
    );
    for selection in ["install", "hold", "deinstall", "purge", "unknown"] {
        assert_eq!(
            parse_security_inventory(
                &entry.replace("install ok installed", &format!("{selection} ok installed"))
            )
            .unwrap()
            .len(),
            1
        );
    }
}

#[test]
fn security_inventory_preserves_multiarch_epochs_and_refuses_partial_entries() {
    let first = "Package: libfixture\nStatus: install ok installed\nVersion: 2:1.0~rc1-3\nArchitecture: amd64\nDescription: first\n";
    let second = first.replace("amd64", "i386");
    let fixture = format!("{first}\n{second}");
    let packages = parse_security_inventory(&fixture).unwrap();
    assert_eq!(packages.len(), 2);
    assert_eq!(
        parse_security_inventory(&format!("{fixture}\n\n"))
            .unwrap()
            .len(),
        2
    );
    assert!(parse_security_inventory("\n\n").unwrap().is_empty());
    assert_eq!(packages[0].version, "2:1.0~rc1-3");
    assert_eq!(packages[1].architecture.as_deref(), Some("i386"));
    for missing in [
        "Package: libfixture\n",
        "Version: 2:1.0~rc1-3\n",
        "Architecture: amd64\n",
    ] {
        assert!(parse_security_inventory(&first.replace(missing, "")).is_err());
    }
    assert!(parse_security_inventory(&format!("{first}\n{first}")).is_err());
    assert!(
        parse_security_inventory(
            &first.replace("install ok installed", "deinstall ok config-files")
        )
        .unwrap()
        .is_empty()
    );
}

#[test]
fn security_inventory_keeps_trimmed_identities_for_advisory_lookup() {
    let entry = "Package: libacl1 \t\nVersion: 1:2.3-2 \nArchitecture: amd64 \nStatus: hold ok installed\nsOuRcE: acl \n";
    let packages = parse_security_inventory(entry).unwrap();
    let package = &packages[0];
    assert_eq!(package.name, "libacl1");
    assert_eq!(package.architecture.as_deref(), Some("amd64"));
    assert_eq!(package.advisory_identity(), ("acl", "1:2.3-2"));
}

#[test]
fn security_inventory_uses_source_identity_only_for_advisory_lookups() {
    let status = "Status: install ok installed\nArchitecture: amd64\nDescription: fixture\n";
    let fixture = format!(
        "Package: libacl1\nVersion: 2.3.2-2+b1\nSource: acl (2.3.2-2)\n{status}\n\
         Package: libssl3t64\nVersion: 3.5.5-1ubuntu3.5\nSource: openssl\n{status}\n\
         Package: native\nVersion: 1:2.0-3\n{status}\n\
         Package: native-bnmu\nVersion: 2.0+b1\nSource: native-bnmu (2.0)\n{status}"
    );
    let packages = parse_security_inventory(&fixture).unwrap();
    assert_eq!(packages[0].name, "libacl1");
    assert_eq!(packages[0].version, "2.3.2-2+b1");
    assert_eq!(packages[0].advisory_identity(), ("acl", "2.3.2-2"));
    assert_eq!(
        packages[1].advisory_identity(),
        ("openssl", "3.5.5-1ubuntu3.5")
    );
    assert_eq!(packages[2].advisory_identity(), ("native", "1:2.0-3"));
    assert_eq!(packages[3].advisory_identity(), ("native-bnmu", "2.0"));
    for source in [
        "Source: acl (2.3.2-2\n",
        "Source: acl ()\n",
        "Source: acl ((2.3.2-2)\n",
        "sOuRcE: acl\n (2.3.2-2)\n",
        "Source: acl (2.3.2-2)\nSource: spoofed\n",
        "Source: BadName\n",
    ] {
        let entry = format!("Package: libacl1\nVersion: 2.3.2-2+b1\n{source}{status}");
        assert!(
            parse_security_inventory(&entry).is_err(),
            "accepted {source:?}"
        );
    }
}
