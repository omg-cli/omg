use super::super::dependencies::{compute_required_names, health_relation};
use super::super::{
    UnsatisfiedDependency, check_local_db_health, parse_local_db,
    try_unsatisfied_local_dependencies, unsatisfied_local_dependencies,
};
use super::fixtures::{health_fixture, write_local_desc};
use anyhow::Result;
use std::fs;

#[test]
fn health_matching_refuses_nul_relations_before_native_comparison() {
    for extra in [
        "\n%DEPENDS%\nprovider>=1\0\n",
        "\n%PROVIDES%\nvirtual=1\0\n",
    ] {
        let temp = health_fixture();
        write_local_desc(&temp, "app", "0", extra);
        assert!(check_local_db_health(temp.path()).is_err(), "{extra:?}");
    }
}

#[test]
fn dependency_relations_preserve_version_constraints_and_sonames() {
    assert_eq!(health_relation("curl").unwrap().name, "curl");
    let versioned = health_relation("curl>=7.0").unwrap();
    assert_eq!(versioned.name, "curl");
    assert_eq!(versioned.version, Some("7.0"));
    assert_eq!(health_relation("libfoo.so=1-64").unwrap().name, "libfoo.so");
}

#[test]
fn orphan_versions_match_libalpm_for_direct_and_virtual_dependencies() {
    for section in ["DEPENDS", "OPTDEPENDS"] {
        for (requirement, provision) in [
            ("provider>=2", None),
            ("virtual>=2", Some("virtual")),
            ("virtual>=2", Some("virtual=1")),
            ("virtual>=2", Some("virtual=3")),
            ("virtual=1-64", Some("virtual=1-32")),
            ("virtual", Some("virtual=1")),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let local = directory.path().join("local");
            let root = directory.path().join("root");
            std::fs::create_dir_all(&local).unwrap();
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(local.join("ALPM_DB_VERSION"), "9\n").unwrap();
            for (name, reason, extra) in [
                ("app", "0", format!("%{section}%\n{requirement}\n\n")),
                (
                    "provider",
                    "1",
                    provision.map_or_else(String::new, |value| format!("%PROVIDES%\n{value}\n\n")),
                ),
            ] {
                let entry = local.join(format!("{name}-1.0-1"));
                std::fs::create_dir(&entry).unwrap();
                std::fs::write(
                    entry.join("desc"),
                    format!("%NAME%\n{name}\n\n%VERSION%\n1.0-1\n\n%REASON%\n{reason}\n\n{extra}"),
                )
                .unwrap();
            }
            let packages = parse_local_db(&local).unwrap();
            let required = compute_required_names(&packages).unwrap();
            let alpm = alpm::Alpm::new(root.to_str().unwrap(), directory.path().to_str().unwrap())
                .unwrap();
            let provider = alpm.localdb().pkg("provider").unwrap();
            let native_required =
                !provider.required_by().is_empty() || !provider.optional_for().is_empty();
            assert_eq!(
                required.contains("provider"),
                native_required,
                "{section}: {requirement} / {provision:?}"
            );
        }
    }
}

#[test]
fn checked_local_dependencies_distinguish_satisfied_and_missing_relations() -> Result<()> {
    let temp = health_fixture();
    let path = temp.path();
    write_local_desc(&temp, "provider", "1", "\n%PROVIDES%\nvirtual-svc=2\n");
    fs::write(path.join("provider/files"), "")?;
    write_local_desc(&temp, "app", "0", "\n%DEPENDS%\nprovider\nvirtual-svc>=2\n");
    assert!(try_unsatisfied_local_dependencies(path)?.is_empty());

    write_local_desc(&temp, "app", "0", "\n%DEPENDS%\nprovider\nvirtual-svc>=3\n");
    let missing = try_unsatisfied_local_dependencies(path)?;
    assert_eq!(
        missing,
        vec![UnsatisfiedDependency {
            package: "app".into(),
            dependency: "virtual-svc>=3".into(),
        }]
    );
    assert_eq!(unsatisfied_local_dependencies(path), missing);
    Ok(())
}

#[test]
fn checked_local_dependencies_reject_duplicates_and_malformed_relations() -> Result<()> {
    let temp = health_fixture();
    let path = temp.path();
    write_local_desc(&temp, "app", "0", "\n%DEPENDS%\nvirtual>=\n");
    let error = try_unsatisfied_local_dependencies(path).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Invalid dependency declared by app")
    );

    write_local_desc(&temp, "app", "0", "\n%DEPENDS%\ngone-lib\n");
    write_local_desc(&temp, "widget", "1", "");
    fs::write(path.join("widget/files"), "")?;
    assert_eq!(
        try_unsatisfied_local_dependencies(path)?[0].dependency,
        "gone-lib"
    );
    fs::create_dir(path.join("widget-2"))?;
    fs::write(
        path.join("widget-2/desc"),
        "%NAME%\nwidget\n\n%VERSION%\n2-1\n",
    )?;
    fs::write(path.join("widget-2/files"), "")?;

    let error = try_unsatisfied_local_dependencies(path).unwrap_err();
    assert_eq!(error.to_string(), "Duplicate local package name widget");
    assert!(unsatisfied_local_dependencies(path).is_empty());
    Ok(())
}
