mod fixtures;

#[cfg(unix)]
use super::binaries::{
    cleanup_broken_managed_links, is_managed_link, link_binaries, validate_tool_binary_containment,
};
#[cfg(unix)]
use super::install::install_managed_with_advisories;
use super::installed::installed_tool_names_in;
#[cfg(unix)]
use super::manager::TOOL_SYSTEM_PATH;
use super::manager::manager_command;
use super::security::{
    ALLOW_GO_CGO_ENV, ALLOW_GO_TOOLCHAIN_ENV, ALLOW_HOST_ENV, ALLOW_PIP_SDISTS_ENV,
    validate_managed_package,
};
#[cfg(target_os = "linux")]
use super::venv::is_venv_base_entry;
use super::venv::is_venv_base_tool;
use super::{
    ALLOW_NPM_SCRIPTS_ENV, ALLOW_UNVERIFIED_ENV, active_security_overrides,
    host_environment_is_allowed, package_is_allowed, remove, secured_manager_command,
    write_security_receipt,
};
#[cfg(unix)]
use crate::runtimes::npm::ManagedNpm;
#[cfg(unix)]
use anyhow::Context as _;
#[cfg(unix)]
use anyhow::Result;
#[cfg(target_os = "linux")]
use fixtures::check_real_pip_entry_point_after_promotion;
#[cfg(unix)]
pub(super) use fixtures::prepare_managed_registry_fixture;
use fixtures::{TestNpmAdvisories, install_managed_fixture as install_managed};
#[cfg(unix)]
use fixtures::{
    assert_fresh_owned_npm_publication, prepare_managed_npm_fixture,
    with_managed_fixture_environment,
};
use sha2::{Digest as _, Sha256};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;

#[cfg(target_os = "linux")]
#[test]
fn removing_one_tool_preserves_unrelated_and_relative_user_links() {
    if crate::core::testing::run_isolated_test(
        "cli::tool::tests::removing_one_tool_preserves_unrelated_and_relative_user_links",
    ) {
        return;
    }
    let directory = tempfile::tempdir().expect("private fixture directory");
    let data = directory.path().join("data");
    let install = data.join("tools/cargo/private-fixture");
    let bin = data.join("bin");
    fs::create_dir_all(install.join("bin")).expect("selected installation");
    fs::create_dir_all(&bin).expect("shared binaries");
    fs::write(install.join("bin/owned"), b"selected tool").expect("selected binary");
    symlink(install.join("bin/owned"), bin.join("owned")).expect("owned absolute link");
    symlink(
        "../tools/cargo/private-fixture/bin/owned",
        bin.join("owned-relative"),
    )
    .expect("owned relative link");
    symlink("/missing/private-user-command", bin.join("user-broken"))
        .expect("unrelated dangling link");
    fs::write(bin.join("user-target"), b"preserve user data").expect("user target");
    symlink("user-target", bin.join("user-relative")).expect("valid user relative link");
    let other = data.join("tools/cargo/other/bin/other");
    fs::create_dir_all(other.parent().expect("other parent")).expect("other installation");
    fs::write(&other, b"other tool").expect("other tool binary");
    symlink(&other, bin.join("other")).expect("other tool link");
    temp_env::with_vars(
        [
            ("OMG_DATA_DIR", Some(data.as_os_str())),
            ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("1"))),
        ],
        || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(remove("private-fixture"))
                .expect("remove selected tool");
        },
    );
    assert!(!install.exists(), "selected tool must be removed");
    assert!(fs::symlink_metadata(bin.join("owned")).is_err());
    assert!(fs::symlink_metadata(bin.join("owned-relative")).is_err());
    assert_eq!(
        fs::read_link(bin.join("user-broken")).expect("unrelated dangling link preserved"),
        PathBuf::from("/missing/private-user-command")
    );
    assert_eq!(
        fs::read(bin.join("user-relative")).expect("valid relative user command preserved"),
        b"preserve user data"
    );
    assert_eq!(
        fs::read(bin.join("other")).expect("other tool preserved"),
        b"other tool"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn python_venv_base_alias_is_not_published_as_a_tool_or_rejected_as_foreign() {
    let directory = tempfile::tempdir().expect("fixture directory");
    let venv = directory.path().join("venv");
    let status = Command::new("python3")
        .args(["-m", "venv", "--without-pip"])
        .arg(&venv)
        .status()
        .expect("Python venv prerequisite");
    assert!(status.success(), "real venv creation must succeed");
    // CPython 3.14 generates this alias itself. Characterize the same base
    // executable relation on older supported interpreters too.
    let alias = venv.join("bin/𝜋thon");
    if !alias.exists() {
        symlink("python3", &alias).expect("base interpreter alias");
    }
    let foreign = venv.join("bin/foreign-publisher-command");
    symlink("/bin/sh", &foreign).expect("foreign executable control");
    assert!(validate_tool_binary_containment(&venv).is_err());
    fs::remove_file(foreign).expect("remove negative control");
    validate_tool_binary_containment(&venv).expect("real base interpreter aliases are plumbing");
    write_security_receipt(&venv, "pip", "fixture").expect("receipt excludes base aliases");
    let receipt: serde_json::Value = serde_json::from_slice(
        &fs::read(venv.join(".omg-security-receipt.json")).expect("receipt bytes"),
    )
    .expect("receipt JSON");
    assert_eq!(receipt["executable_sha256"], serde_json::json!({}));
    let bin = directory.path().join("shared-bin");
    fs::create_dir(&bin).expect("shared bin");
    assert_eq!(
        link_binaries(&venv, &bin, true).expect("link actual venv"),
        0
    );
    assert_eq!(fs::read_dir(bin).expect("shared entries").count(), 0);
    fs::remove_file(&alias).expect("replace interpreter alias control");
    symlink("/bin/sh", &alias).expect("foreign executable using alias name");
    let error = validate_tool_binary_containment(&venv)
        .expect_err("alias spelling must not admit a different base executable");
    assert!(error.to_string().contains("outside its installation"));
}

#[cfg(target_os = "linux")]
#[test]
fn python_venv_base_alias_inspection_rejects_nonregular_targets_without_blocking() {
    if crate::core::testing::run_isolated_test(
        "cli::tool::tests::python_venv_base_alias_inspection_rejects_nonregular_targets_without_blocking",
    ) {
        return;
    }
    let directory = tempfile::tempdir().expect("alias fixture");
    let bin = directory.path().join("bin");
    fs::create_dir(&bin).expect("venv bin");
    let base = fs::canonicalize(which::which("python3").expect("Python3 prerequisite"))
        .expect("base interpreter");
    let config = directory.path().join("pyvenv.cfg");
    fs::write(&config, format!("executable = {}\n", base.display())).expect("venv config");
    let alias = bin.join("𝜋thon");
    nix::unistd::mkfifo(&alias, nix::sys::stat::Mode::S_IRWXU).expect("private alias FIFO");
    assert!(
        !is_venv_base_entry(directory.path(), &alias).expect("bounded alias inspection"),
        "a FIFO cannot be executable interpreter plumbing"
    );
    fs::remove_file(&alias).expect("remove alias FIFO");
    fs::copy(&base, &alias).expect("contained interpreter copy");
    let fifo_base = directory.path().join("fifo-base");
    nix::unistd::mkfifo(&fifo_base, nix::sys::stat::Mode::S_IRWXU).expect("private base FIFO");
    fs::write(&config, format!("executable = {}\n", fifo_base.display())).expect("FIFO config");
    assert!(
        !is_venv_base_entry(directory.path(), &alias).expect("bounded base inspection"),
        "a FIFO cannot be the recorded base executable"
    );
    fs::remove_file(&alias).expect("remove interpreter copy");
    symlink(&fifo_base, &alias).expect("alias pointing to nonregular base");
    assert!(!is_venv_base_entry(directory.path(), &alias).expect("nonregular equal target"));
}

#[cfg(target_os = "linux")]
#[test]
fn real_pip_console_entry_point_survives_staging_promotion() {
    check_real_pip_entry_point_after_promotion(
        "cli::tool::tests::real_pip_console_entry_point_survives_staging_promotion",
        false,
    );
}

#[cfg(target_os = "linux")]
#[test]
fn real_pip_console_entry_point_survives_staging_promotion_with_spaces() {
    check_real_pip_entry_point_after_promotion(
        "cli::tool::tests::real_pip_console_entry_point_survives_staging_promotion_with_spaces",
        true,
    );
}

#[cfg(unix)]
#[test]
fn npm_review_identity_rejects_changes_to_imported_manager_code_and_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let tools = temp.path().join("tools");
    let managers = temp.path().join("managers");
    fs::create_dir_all(&managers).unwrap();
    let npm = managers.join("npm");
    fs::write(&npm, b"#!/bin/sh\nexit 0\n").unwrap();
    prepare_managed_npm_fixture(&tools, &npm);
    let version = temp.path().join("versions/node/24.22.3");
    fs::create_dir_all(version.join("lib/node_modules/npm/lib")).unwrap();
    let imported = version.join("lib/node_modules/npm/lib/cli.js");
    fs::write(&imported, b"module.exports = 'reviewed';\n").unwrap();
    let runtime = ManagedNpm::open(&tools).unwrap();
    fs::write(&imported, b"module.exports = 'modified';\n").unwrap();
    assert!(
        runtime.verify().is_err(),
        "changing an imported npm module must invalidate reviewed manager identity"
    );
    fs::write(&imported, b"module.exports = 'reviewed';\n").unwrap();
    runtime.verify().unwrap();
    fs::write(
        version.join("lib/node_modules/npm/package.json"),
        br#"{"version":"11.16.0"}"#,
    )
    .unwrap();
    assert!(
        runtime.verify().is_err(),
        "changing npm package metadata must invalidate reviewed manager identity"
    );
}

#[tokio::test]
async fn sources_without_gem_coverage_cannot_authorize_gems() {
    use crate::core::security::vulnerability::VulnerabilitySource as _;
    assert!(
        TestNpmAdvisories::default()
            .require_clean_gems(&[("fixture".into(), "1".into())])
            .await
            .is_err()
    );
}

#[cfg(unix)]
#[test]
fn language_installs_refuse_ambient_managers_before_execution() {
    if crate::core::testing::run_isolated_test(
        "cli::tool::tests::language_installs_refuse_ambient_managers_before_execution",
    ) {
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;
    for (manager, package, executable) in [
        ("cargo", "fixture-crate", "cargo"),
        ("go", "example.org/fixture", "go"),
        ("pip", "fixture-python", "python3"),
    ] {
        let owner = tempfile::tempdir().unwrap();
        let managers = owner.path().join("managers");
        let tools = owner.path().join("tools");
        let bin = owner.path().join("bin");
        fs::create_dir_all(&managers).unwrap();
        let marker = owner.path().join("ambient-executed");
        let program = managers.join(executable);
        fs::write(
            &program,
            format!(
                "#!/bin/sh\nprintf attempted > '{}'\nexit 1\n",
                marker.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        let old = tools.join(manager).join("fixture-tool/bin/fixture-tool");
        fs::create_dir_all(old.parent().unwrap()).unwrap();
        fs::write(&old, b"previous version").unwrap();
        let mut paths = vec![managers];
        paths.extend(std::env::split_paths(TOOL_SYSTEM_PATH));
        let path = std::env::join_paths(paths).unwrap();
        with_managed_fixture_environment(&path, || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            assert!(
                runtime
                    .block_on(install_managed(
                        manager,
                        package,
                        "fixture-tool",
                        &tools,
                        &bin
                    ))
                    .is_err()
            );
            assert!(
                !marker.exists(),
                "{manager} executed an ambient manager before managed-runtime admission"
            );
            assert_eq!(fs::read(&old).unwrap(), b"previous version");
        });
    }
}

#[cfg(unix)]
#[test]
fn npm_advisory_refusal_precedes_materialization_and_preserves_previous_tool() {
    let name = "cli::tool::tests::npm_advisory_refusal_precedes_materialization_and_preserves_previous_tool";
    if crate::core::testing::run_isolated_test(name) {
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;
    nix::unistd::setsid().expect("disposable fixture owns a session without a terminal");
    let temp = tempfile::tempdir().unwrap();
    let managers = temp.path().join("managers");
    let tools = temp.path().join("tools");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&managers).unwrap();
    let npm = managers.join("npm");
    fs::write(
        &npm,
        br#"#!/bin/sh
fixture=$(dirname "$0")
printf '%s\n' "$1" >> "$fixture/phases"
case "$1" in
install) cp "$fixture/lock.fixture.json" "$3/package-lock.json" ;;
*) mkdir -p "$3/node_modules"; exit 1 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).unwrap();
    prepare_managed_npm_fixture(&tools, &npm);
    let old = tools.join("npm/fixture-tool/bin/fixture-tool");
    fs::create_dir_all(old.parent().unwrap()).unwrap();
    fs::write(&old, b"previous tool").unwrap();
    fs::create_dir_all(&bin).unwrap();
    symlink(&old, bin.join("fixture-tool")).unwrap();
    let source = TestNpmAdvisories {
        findings: vec![crate::core::security::scan::Vulnerability {
            id: "CVE-2021-23337".into(),
            summary: "Synthetic affected-package fixture".into(),
            applicability: crate::core::security::scan::FindingApplicability::Applicable,
            score: None,
            advisory_severity: None,
            native_advisory: None,
            affected_installed: Vec::new(),
        }],
        ..TestNpmAdvisories::default()
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let error = runtime
        .block_on(install_managed_with_advisories(
            "npm",
            "fixture-tool@1.0.0",
            "fixture-tool",
            &tools,
            &bin,
            std::sync::Arc::new(source),
            crate::runtimes::security::RuntimeSecurity::fixture(),
        ))
        .unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("SECURITY WARNING")
            && message.contains("CVE-2021-23337")
            && message.contains("https://www.cve.org/CVERecord?id=CVE-2021-23337"),
        "{message}"
    );
    assert!(
        message.contains("attended controlling terminal"),
        "{message}"
    );
    assert_eq!(
        fs::read_to_string(managers.join("phases")).unwrap(),
        "install\n"
    );
    assert_eq!(
        fs::read(bin.join("fixture-tool")).unwrap(),
        b"previous tool"
    );
    assert_eq!(fs::read_dir(tools.join("npm")).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn npm_requires_managed_node_and_supported_resolver_before_any_manager_executes() {
    let name = "cli::tool::tests::npm_requires_managed_node_and_supported_resolver_before_any_manager_executes";
    if crate::core::testing::run_isolated_test(name) {
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;
    let temp = tempfile::tempdir().unwrap();
    let tools = temp.path().join("tools");
    let bin = temp.path().join("bin");
    let managers = temp.path().join("managers");
    fs::create_dir_all(&managers).unwrap();
    let npm = managers.join("npm");
    fs::write(
        &npm,
        b"#!/bin/sh\nprintf executed > \"$(dirname \"$0\")/executed\"\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).unwrap();
    let mut paths = vec![managers.clone()];
    paths.extend(std::env::split_paths(TOOL_SYSTEM_PATH));
    let path = std::env::join_paths(paths).unwrap();
    with_managed_fixture_environment(&path, || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let error = runtime
            .block_on(install_managed(
                "npm",
                "fixture-tool",
                "fixture-tool",
                &tools,
                &bin,
            ))
            .unwrap_err();
        assert!(format!("{error:#}").contains("active OMG-managed Node"));
        assert!(!managers.join("executed").exists());
        prepare_managed_npm_fixture(&tools, &npm);
        fs::write(
            temp.path()
                .join("versions/node/24.22.3/lib/node_modules/npm/package.json"),
            br#"{"version":"10.9.0"}"#,
        )
        .unwrap();
        let error = runtime
            .block_on(install_managed(
                "npm",
                "fixture-tool",
                "fixture-tool",
                &tools,
                &bin,
            ))
            .unwrap_err();
        assert!(format!("{error:#}").contains("npm >=11.15.0"));
        assert!(!managers.join("executed").exists());
        assert_eq!(fs::read_dir(tools.join("npm")).unwrap().count(), 0);
    });
}

#[cfg(target_os = "linux")]
#[test]
fn npm_terminal_consent_binds_the_transaction_and_keeps_signatures_mandatory() {
    const NAME: &str = "cli::tool::tests::npm_terminal_consent_binds_the_transaction_and_keeps_signatures_mandatory";
    if crate::core::testing::run_isolated_test_with_timeout(
        NAME,
        std::time::Duration::from_secs(90),
    ) {
        return;
    }
    let Ok(case) = std::env::var("OMG_NPM_ADVISORY_CASE") else {
        let output =
            Command::new(crate::core::privilege::root_controlled_program_path("python3").unwrap())
                .arg(
                    Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("scripts/test-npm-advisory-consent.py"),
                )
                .arg("--unit")
                .arg(std::env::current_exe().unwrap())
                .output()
                .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["passed"], 16);
        assert_eq!(result["cases"].as_array().unwrap().len(), 16);
        println!("{}", String::from_utf8_lossy(&output.stdout));
        return;
    };
    use std::os::unix::fs::PermissionsExt as _;
    let root = PathBuf::from(std::env::var_os("OMG_NPM_ADVISORY_ROOT").unwrap());
    assert!(
        root.is_absolute() && root.is_dir() && fs::read_dir(&root).unwrap().count() == 0,
        "the terminal driver must supply an empty owned case directory"
    );
    let managers = root.join("managers");
    let tools = root.join("tools");
    let bin = root.join("bin");
    fs::create_dir_all(&managers).unwrap();
    fs::create_dir_all(&bin).unwrap();
    let npm = managers.join("npm");
    fs::write(
            &npm,
            br#"#!/bin/sh
fixture=$(dirname "$0")
printf '%s\n' "$1" >> "$fixture/phases"
case "$1" in
install) cp "$fixture/lock.fixture.json" "$3/package-lock.json" ;;
ci)
  mkdir -p "$3/node_modules/.bin"
  mkdir -p "$3/node_modules/fixture-tool"
  printf '%s' '{"name":"fixture-tool","version":"1.0.0"}' > "$3/node_modules/fixture-tool/package.json"
  printf '#!/bin/sh\necho accepted-version\n' > "$3/node_modules/.bin/fixture-tool"
  chmod 755 "$3/node_modules/.bin/fixture-tool"
  ;;
audit) test ! -f "$fixture/reject-signature" ;;
rebuild) test -f "$fixture/allow-rebuild" ;;
*) exit 1 ;;
esac
"#,
        )
        .unwrap();
    fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).unwrap();
    prepare_managed_npm_fixture(&tools, &npm);
    if case == "signature-reject" {
        fs::write(managers.join("reject-signature"), b"reject").unwrap();
    }
    if case == "scripts-permitted" {
        fs::write(managers.join("allow-rebuild"), b"allow").unwrap();
    }
    let old = tools.join("npm/fixture-tool/bin/fixture-tool");
    fs::create_dir_all(old.parent().unwrap()).unwrap();
    fs::write(&old, b"previous tool").unwrap();
    symlink(&old, bin.join("fixture-tool")).unwrap();
    let finding = crate::core::security::scan::Vulnerability {
        id: "CVE-2021-23337".into(),
        summary: "Synthetic affected-package fixture".into(),
        applicability: crate::core::security::scan::FindingApplicability::Applicable,
        score: None,
        advisory_severity: None,
        native_advisory: None,
        affected_installed: Vec::new(),
    };
    let mut source = TestNpmAdvisories {
        findings: vec![finding.clone()],
        ..TestNpmAdvisories::default()
    };
    if case == "evidence-change" {
        let mut changed = finding;
        changed.id = "CVE-2026-12345".into();
        source.replacement = Some(vec![changed]);
    }
    let mut paths = vec![managers];
    paths.extend(std::env::split_paths(TOOL_SYSTEM_PATH));
    let path = std::env::join_paths(paths).unwrap();
    with_managed_fixture_environment(&path, || {
        temp_env::with_var(
            ALLOW_NPM_SCRIPTS_ENV,
            if case == "scripts-permitted" {
                Some("fixture-tool@1.0.0")
            } else {
                None
            },
            || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let result = runtime.block_on(install_managed_with_advisories(
                    "npm",
                    "fixture-tool@1.0.0",
                    "fixture-tool",
                    &tools,
                    &bin,
                    std::sync::Arc::new(source),
                    crate::runtimes::security::RuntimeSecurity::fixture(),
                ));
                let expected = matches!(case.as_str(), "accept" | "scripts-permitted");
                assert_eq!(result.is_ok(), expected, "{case}: {result:?}");
                if let Err(error) = &result {
                    let message = format!("{error:#}");
                    let expected = match case.as_str() {
                        "lock-change"
                        | "runtime-change"
                        | "manager-library-change"
                        | "manager-metadata-change"
                        | "evidence-change" => "changed",
                        "signature-reject" => "signature/provenance",
                        "no-tty" => "attended controlling terminal",
                        "eof" => "terminal closed",
                        _ => "declined",
                    };
                    assert!(message.contains(expected), "{case}: {message}");
                    println!("{message}");
                }
                println!(
                    "OMG_NPM_ADVISORY_RESULT={}",
                    serde_json::json!({"case":case,"installed":result.is_ok()})
                );
            },
        );
    });
}

#[cfg(unix)]
#[test]
fn dropping_successful_managed_install_still_verifies_and_activates() {
    if crate::core::testing::run_isolated_test(
        "cli::tool::tests::dropping_successful_managed_install_still_verifies_and_activates",
    ) {
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::Duration;

    let temp = tempfile::tempdir().expect("fixture directory");
    let managers = temp.path().join("managers");
    let tools = temp.path().join("tools");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&managers).expect("manager directory");
    let npm = managers.join("npm");
    fs::write(
            &npm,
            br#"#!/bin/sh
fixture=$(dirname "$0")
case "$1" in
  install)
    printf '%s' '{"lockfileVersion":3,"packages":{"":{"dependencies":{"fixture-tool":"1.0.0"}},"node_modules/fixture-tool":{"version":"1.0.0","resolved":"https://registry.npmjs.org/fixture-tool/-/fixture-tool-1.0.0.tgz","integrity":"sha512-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw=="}}}' > "$3/package-lock.json"
    ;;
  ci)
    mkdir -p "$3/node_modules/.bin"
    mkdir -p "$3/node_modules/fixture-tool"
    printf '%s' '{"name":"fixture-tool","version":"1.0.0"}' > "$3/node_modules/fixture-tool/package.json"
    printf '#!/bin/sh\necho new-version\n' > "$3/node_modules/.bin/fixture-tool"
    chmod 755 "$3/node_modules/.bin/fixture-tool"
    printf started > "$fixture/started"
    attempts=0
    while [ -f "$fixture/hold" ]; do
      [ "$attempts" -lt 1000 ] || exit 124
      attempts=$((attempts + 1))
      sleep 0.01
    done
    ;;
  audit)
    test -f "$4/node_modules/.bin/fixture-tool" || exit 1
    printf verified > "$fixture/verified"
    ;;
  *) exit 1 ;;
esac
"#,
        )
        .expect("disposable manager");
    fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).expect("manager permissions");
    prepare_managed_npm_fixture(&tools, &npm);
    let install_dir = tools.join("npm/fixture-tool");
    let previous = install_dir.join("bin/fixture-tool");
    fs::create_dir_all(previous.parent().expect("previous directory"))
        .expect("previous installation");
    fs::write(&previous, b"previous version").expect("previous tool");
    fs::create_dir_all(&bin).expect("shared bin");
    symlink(&previous, bin.join("fixture-tool")).expect("previous link");
    let mut paths = vec![managers.clone()];
    paths.extend(std::env::split_paths(TOOL_SYSTEM_PATH));
    let path = std::env::join_paths(paths).expect("fixture PATH");
    with_managed_fixture_environment(&path, || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime");
        // Dropping the marker releases the child, including when assertions unwind.
        let hold = tempfile::Builder::new()
            .prefix("hold")
            .rand_bytes(0)
            .tempfile_in(&managers)
            .expect("manager release gate");
        runtime.block_on(async {
                let install = install_managed("npm", "fixture-tool", "fixture-tool", &tools, &bin);
                {
                    tokio::pin!(install);
                    tokio::select! {
                        biased;
                        outcome = &mut install => panic!("install completed before cancellation: {outcome:?}"),
                        () = async {
                            tokio::time::timeout(Duration::from_secs(5), async {
                                while !managers.join("started").exists() {
                                    tokio::time::sleep(Duration::from_millis(10)).await;
                                }
                            }).await.expect("manager must start without blocking the executor");
                        } => {}
                    }
                }
                assert!(!managers.join("verified").exists(), "verification has not run yet");
                assert_eq!(fs::read(bin.join("fixture-tool")).expect("previous link"), b"previous version");
                drop(hold);
                tokio::time::timeout(Duration::from_secs(5), async {
                    while fs::read(bin.join("fixture-tool")).ok().as_deref() != Some(b"#!/bin/sh\necho new-version\n")
                        || fs::read_dir(tools.join("npm")).expect("manager directory").count() != 1
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }).await.expect("owned worker must finish verification and activation");
                assert!(managers.join("verified").exists(), "signatures checked before publication");
                assert_eq!(fs::read_link(bin.join("fixture-tool")).expect("new link"), install_dir.join("node_modules/.bin/fixture-tool"));
            });
    });
    assert_fresh_owned_npm_publication(temp.path(), &path);
}

#[cfg(unix)]
#[test]
fn dropping_managed_install_keeps_child_and_cleanup_owned() {
    if crate::core::testing::run_isolated_test(
        "cli::tool::tests::dropping_managed_install_keeps_child_and_cleanup_owned",
    ) {
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::Duration;

    let temp = tempfile::tempdir().expect("fixture directory");
    let managers = temp.path().join("managers");
    let tools = temp.path().join("tools");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&managers).expect("manager directory");
    let npm = managers.join("npm");
    fs::write(
        &npm,
        br#"#!/bin/sh
fixture=$(dirname "$0")
printf started > "$fixture/started"
attempts=0
while [ -f "$fixture/hold" ]; do
  [ "$attempts" -lt 1000 ] || exit 124
  attempts=$((attempts + 1))
  sleep 0.01
done
printf finished > "$fixture/finished"
exit 1
"#,
    )
    .expect("disposable manager");
    fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).expect("manager permissions");
    prepare_managed_npm_fixture(&tools, &npm);
    let previous = tools.join("npm/fixture-tool/bin/fixture-tool");
    fs::create_dir_all(previous.parent().expect("previous directory"))
        .expect("previous installation");
    fs::write(&previous, b"previous version").expect("previous tool");

    let mut paths = vec![managers.clone()];
    paths.extend(std::env::split_paths(TOOL_SYSTEM_PATH));
    let path = std::env::join_paths(paths).expect("fixture PATH");
    with_managed_fixture_environment(&path, || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime");
        // Dropping the marker releases the child, including when assertions unwind.
        let hold = tempfile::Builder::new()
            .prefix("hold")
            .rand_bytes(0)
            .tempfile_in(&managers)
            .expect("manager release gate");
        runtime.block_on(async {
                let install = install_managed("npm", "fixture-tool", "fixture-tool", &tools, &bin);
                {
                    tokio::pin!(install);
                    tokio::select! {
                        biased;
                        outcome = &mut install => panic!("install completed before cancellation: {outcome:?}"),
                        () = async {
                            tokio::time::timeout(Duration::from_secs(5), async {
                                while !managers.join("started").exists() {
                                    tokio::time::sleep(Duration::from_millis(10)).await;
                                }
                            }).await.expect("manager must start without blocking the executor");
                        } => {}
                    }
                } // Drop the caller while the worker still owns its child and staging tree.
                assert!(!managers.join("finished").exists(), "child is still running");
                assert_eq!(fs::read(&previous).expect("previous tool"), b"previous version");
                assert_eq!(fs::read_dir(tools.join("npm")).expect("manager directory").count(), 2);
                // Caller cancellation must not release the worker's admission
                // permit while its child is still running. A queued, cancelled
                // install must not create another staging tree or child.
                let queued = install_managed("npm", "fixture-tool", "queued-tool", &tools, &bin);
                {
                    tokio::pin!(queued);
                    tokio::select! {
                        biased;
                        outcome = &mut queued => panic!("queued install ran before the worker finished: {outcome:?}"),
                        () = tokio::time::sleep(Duration::from_millis(50)) => {}
                    }
                }
                assert_eq!(
                    fs::read_dir(tools.join("npm")).expect("manager directory").count(),
                    2,
                    "cancelled queued install must not create staging",
                );
                drop(hold);
                tokio::time::timeout(Duration::from_secs(5), async {
                    while !managers.join("finished").exists()
                        || fs::read_dir(tools.join("npm")).expect("manager directory").count() != 1
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }).await.expect("owned worker must wait for the child and clean staging");
                assert_eq!(fs::read(&previous).expect("previous tool"), b"previous version");
            });
    });
}

/// A slow disposable manager must not delay unrelated current-thread work.
/// Exercise the real installation path without contacting a registry.
#[cfg(unix)]
#[test]
fn slow_managed_install_does_not_starve_current_thread_timer() {
    if crate::core::testing::run_isolated_test(
        "cli::tool::tests::slow_managed_install_does_not_starve_current_thread_timer",
    ) {
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::{Duration, Instant};

    let temp = tempfile::tempdir().expect("fixture directory");
    let managers = temp.path().join("managers");
    let tools = temp.path().join("tools");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&managers).expect("manager directory");
    let marker = managers
        .join("started")
        .to_string_lossy()
        .replace('\'', "'\\''");
    for executable in ["npm", "cargo", "python3", "go"] {
        let program = managers.join(executable);
        fs::write(
                &program,
                format!("#!/bin/sh\nif [ \"$1\" = --version ]; then exit 0; fi\nprintf started > '{marker}'\nsleep 1\nexit 1\n"),
            )
            .expect("disposable manager");
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755))
            .expect("manager permissions");
    }
    prepare_managed_npm_fixture(&tools, &managers.join("npm"));
    prepare_managed_registry_fixture(
        &tools,
        "rust",
        &[
            ("cargo", managers.join("cargo").as_path()),
            ("rustc", managers.join("cargo").as_path()),
        ],
    );
    prepare_managed_registry_fixture(
        &tools,
        "python",
        &[("python3", managers.join("python3").as_path())],
    );
    prepare_managed_registry_fixture(&tools, "go", &[("go", managers.join("go").as_path())]);
    fs::create_dir_all(&bin).expect("shared bin directory");

    let mut paths = vec![managers.clone()];
    paths.extend(std::env::split_paths(TOOL_SYSTEM_PATH));
    let path = std::env::join_paths(paths).expect("fixture PATH");
    with_managed_fixture_environment(&path, || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime");
        let mut starved_managers = Vec::new();
        for (manager, expected_error) in [
            ("npm", "NPM install"),
            ("cargo", "Cargo metadata resolution"),
            ("pip", "Create isolated managed-Python installer"),
            ("go", "Go public module metadata"),
        ] {
            let previous = tools.join(manager).join("fixture-tool/bin/fixture-tool");
            fs::create_dir_all(previous.parent().expect("previous tool directory"))
                .expect("previous installation");
            fs::write(&previous, b"previous version").expect("previous tool");
            runtime.block_on(async {
                let started = Instant::now();
                let request = if manager == "go" {
                    "example.com/fixture-tool"
                } else {
                    "fixture-tool"
                };
                let (outcome, tick_elapsed) = tokio::join!(
                    biased;
                    install_managed(manager, request, "fixture-tool", &tools, &bin),
                    async {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        started.elapsed()
                    },
                );
                let error = outcome.expect_err("fixture manager deliberately fails");
                assert!(
                    error.to_string().contains(expected_error),
                    "{manager}: {error:#}"
                );
                assert!(managers.join("started").is_file(), "fixture must run");
                assert!(
                    started.elapsed() >= Duration::from_millis(900),
                    "the slow owned manager must actually execute its delay"
                );
                fs::remove_file(managers.join("started")).expect("reset manager marker");
                assert_eq!(
                    fs::read(&previous).expect("previous tool"),
                    b"previous version"
                );
                assert_eq!(
                    fs::read_dir(tools.join(manager))
                        .expect("manager installation directory")
                        .count(),
                    1,
                    "failed installation must remove staging and retain the old tool",
                );
                eprintln!("{manager}: 50ms timer completed at {tick_elapsed:?}");
                if tick_elapsed >= Duration::from_millis(500) {
                    starved_managers.push((manager, tick_elapsed));
                }
            });
        }
        assert!(
            starved_managers.is_empty(),
            "50ms timer was starved by managers: {starved_managers:?}",
        );
    });
}

#[test]
fn virtualenv_activation_scripts_are_not_linkable_tools() {
    for script in ["activate", "activate.csh", "activate.fish", "Activate.ps1"] {
        assert!(is_venv_base_tool(std::ffi::OsStr::new(script)), "{script}");
    }
    assert!(!is_venv_base_tool(std::ffi::OsStr::new("reactivate")));
}

/// Package-manager commands must be rooted at the isolated staging
/// directory, never at the caller's project: cargo and npm walk up from
/// the CWD to discover `.cargo/config.toml` / `.npmrc`.
#[test]
fn package_manager_commands_run_from_the_staging_directory() {
    let staging = tempfile::tempdir().expect("staging directory");
    for program in ["cargo", "npm", "go", "/tmp/whatever/python3"] {
        let command = manager_command(program, staging.path());
        assert_eq!(command.get_current_dir(), Some(staging.path()), "{program}");
    }
}

#[test]
fn package_exceptions_require_an_exact_comma_delimited_match() {
    temp_env::with_var(
        ALLOW_NPM_SCRIPTS_ENV,
        Some("eslint,@scope/tool, exact "),
        || {
            assert!(package_is_allowed(ALLOW_NPM_SCRIPTS_ENV, "eslint"));
            assert!(package_is_allowed(ALLOW_NPM_SCRIPTS_ENV, "@scope/tool"));
            assert!(package_is_allowed(ALLOW_NPM_SCRIPTS_ENV, "exact"));
            assert!(!package_is_allowed(ALLOW_NPM_SCRIPTS_ENV, "es"));
            assert!(!package_is_allowed(ALLOW_NPM_SCRIPTS_ENV, "tool"));
        },
    );
}

#[test]
fn managed_package_grammar_rejects_alternate_sources() {
    for (manager, package) in [
        ("npm", "owner/repository"),
        ("npm", "@scope/name/extra"),
        ("pip", "relative/package"),
        ("cargo", "relative/crate"),
        ("pacman", "core/fixture-tool"),
        ("pacman", "fixture-tool@stable"),
        ("unknown-manager", "eslint"),
    ] {
        assert!(
            validate_managed_package(manager, package).is_err(),
            "{manager} accepted {package}"
        );
    }
    for (manager, package) in [
        ("npm", "eslint"),
        ("npm", "@angular/cli"),
        ("pip", "yt-dlp"),
        ("cargo", "cargo-audit"),
        ("pacman", "fixture-tool++"),
        ("go", "github.com/rakyll/hey"),
        ("go", "github.com/rakyll/hey@v0.1.4"),
    ] {
        validate_managed_package(manager, package)
            .unwrap_or_else(|error| panic!("{manager} rejected {package}: {error}"));
    }
}

#[test]
fn host_environment_exception_is_scoped_to_manager_and_package() {
    temp_env::with_var(ALLOW_HOST_ENV, Some("npm:private-cli"), || {
        assert!(host_environment_is_allowed("npm", "private-cli"));
        assert!(!host_environment_is_allowed("cargo", "private-cli"));
        assert!(!host_environment_is_allowed("npm", "other"));
    });
}

#[test]
fn active_overrides_report_only_the_matching_manager_and_package() {
    temp_env::with_vars(
        [
            (ALLOW_NPM_SCRIPTS_ENV, Some("reviewed")),
            (ALLOW_PIP_SDISTS_ENV, Some("reviewed")),
            (ALLOW_HOST_ENV, Some("npm:reviewed")),
            (ALLOW_UNVERIFIED_ENV, Some("npm:reviewed")),
            (ALLOW_GO_CGO_ENV, Some("reviewed")),
            (ALLOW_GO_TOOLCHAIN_ENV, Some("reviewed")),
        ],
        || {
            assert_eq!(
                active_security_overrides("npm", "reviewed"),
                vec![ALLOW_NPM_SCRIPTS_ENV, ALLOW_HOST_ENV, ALLOW_UNVERIFIED_ENV]
            );
            assert_eq!(
                active_security_overrides("pip", "reviewed"),
                vec![ALLOW_PIP_SDISTS_ENV]
            );
            assert_eq!(
                active_security_overrides("go", "reviewed"),
                vec![ALLOW_GO_CGO_ENV, ALLOW_GO_TOOLCHAIN_ENV]
            );
            assert!(active_security_overrides("npm", "other").is_empty());
        },
    );
}

#[test]
fn security_receipt_records_effective_policy() {
    let staging = tempfile::tempdir().expect("staging directory");
    fs::create_dir_all(staging.path().join("bin")).expect("bin directory");
    fs::write(staging.path().join("bin/tool"), b"verified executable").expect("tool fixture");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(
            staging.path().join("bin/tool"),
            fs::Permissions::from_mode(0o755),
        )
        .expect("executable fixture");
    }
    temp_env::with_vars(
        [
            (ALLOW_GO_CGO_ENV, Some("example.com/tool")),
            (ALLOW_GO_TOOLCHAIN_ENV, None),
            (ALLOW_HOST_ENV, None),
        ],
        || {
            write_security_receipt(staging.path(), "go", "example.com/tool")
                .expect("security receipt");
        },
    );
    let receipt: serde_json::Value = serde_json::from_slice(
        &fs::read(staging.path().join(".omg-security-receipt.json"))
            .expect("read security receipt"),
    )
    .expect("parse security receipt");
    assert_eq!(receipt["manager"], "go");
    assert_eq!(receipt["source_policy"], "pinned-public");
    assert_eq!(receipt["protections"]["go_checksum_database"], true);
    assert_eq!(receipt["protections"]["go_cgo_disabled"], false);
    assert_eq!(receipt["protections"]["go_local_toolchain_only"], true);
    assert_eq!(receipt["protections"]["installer_stdin_closed"], true);
    assert_eq!(
        receipt["protections"]["linux_no_new_privs"],
        cfg!(target_os = "linux")
    );
    assert_eq!(
        receipt["executable_sha256"]["bin/tool"],
        hex::encode(Sha256::digest(b"verified executable"))
    );
}

#[cfg(unix)]
#[test]
fn binary_preflight_rejects_links_outside_the_installation() {
    let staging = tempfile::tempdir().expect("staging directory");
    let external = tempfile::NamedTempFile::new().expect("external file fixture");
    let bin = staging.path().join("bin");
    fs::create_dir_all(&bin).expect("bin directory");
    symlink(external.path(), bin.join("escaped")).expect("external link fixture");
    let error = validate_tool_binary_containment(staging.path())
        .expect_err("external binary link must fail closed");
    assert!(
        error.to_string().contains("outside its installation"),
        "unexpected rejection: {error:#}"
    );
}

#[cfg(unix)]
#[test]
fn rollback_cleanup_removes_only_broken_links_owned_by_the_tool() {
    let temp = tempfile::tempdir().expect("temp directory");
    let install = temp.path().join("tools/npm/example");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&bin).expect("bin directory");
    symlink(install.join("bin/new-only"), bin.join("new-only")).expect("managed broken link");
    symlink("/missing/foreign", bin.join("foreign")).expect("foreign broken link");

    cleanup_broken_managed_links(&bin, &install).expect("cleanup");

    assert!(fs::symlink_metadata(bin.join("new-only")).is_err());
    assert!(fs::symlink_metadata(bin.join("foreign")).is_ok());
}

#[test]
fn secured_commands_use_an_isolated_home() {
    let staging = tempfile::tempdir().expect("staging directory");
    let executable = staging.path().join("bin/manager");
    fs::create_dir_all(executable.parent().expect("manager parent")).expect("manager directory");
    fs::write(&executable, b"fixture").expect("manager fixture");
    // Use a distinct package from the parallel host-environment opt-out test.
    let command = secured_manager_command(&executable, staging.path(), "npm", "isolated-fixture")
        .expect("secured command");
    let variables: std::collections::HashMap<_, _> = command
        .get_envs()
        .filter_map(|(name, value)| value.map(|value| (name.to_owned(), value.to_owned())))
        .collect();
    assert_eq!(
        variables.get(std::ffi::OsStr::new("HOME")),
        Some(&staging.path().join(".manager-home").into_os_string())
    );
    assert!(!variables.contains_key(std::ffi::OsStr::new("NPM_TOKEN")));
    assert!(!variables.contains_key(std::ffi::OsStr::new("SSH_AUTH_SOCK")));
    assert!(!variables.contains_key(std::ffi::OsStr::new("AWS_SECRET_ACCESS_KEY")));
    #[cfg(unix)]
    {
        assert_eq!(command.get_current_dir(), Some(Path::new("/")));
        let path = variables
            .get(std::ffi::OsStr::new("PATH"))
            .expect("isolated PATH");
        let entries: Vec<_> = std::env::split_paths(path).collect();
        assert_eq!(entries.first().map(PathBuf::as_path), executable.parent());
        assert!(entries.contains(&PathBuf::from("/usr/bin")));
    }
}

#[cfg(unix)]
#[test]
fn secured_commands_resolve_owned_path_and_report_missing_manager() {
    if crate::core::testing::run_isolated_test(
        "cli::tool::tests::secured_commands_resolve_owned_path_and_report_missing_manager",
    ) {
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = tempfile::tempdir().expect("manager fixture directory");
    let executable = fixture.path().join("omg-managed-fixture");
    fs::write(&executable, b"fixture").expect("create owned manager");
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755))
        .expect("make the owned fixture executable");
    let staging = tempfile::tempdir().expect("staging directory");
    with_managed_fixture_environment(fixture.path().as_os_str(), || {
        let command = secured_manager_command(
            "omg-managed-fixture",
            staging.path(),
            "npm",
            "lookup-fixture",
        )
        .expect("resolve the owned manager");
        #[cfg(target_os = "linux")]
        assert_eq!(command.get_args().last(), Some(executable.as_os_str()));
        #[cfg(not(target_os = "linux"))]
        assert_eq!(command.get_program(), executable.as_os_str());

        let error = secured_manager_command(
            "omg-missing-manager",
            staging.path(),
            "npm",
            "lookup-fixture",
        )
        .expect_err("unavailable manager must be rejected");
        let diagnostic = format!("{error:#}");
        assert!(
            diagnostic.contains("Failed to resolve npm executable 'omg-missing-manager'"),
            "{diagnostic}"
        );
    });
}

#[cfg(target_os = "linux")]
#[test]
fn secured_commands_close_stdin_and_forbid_new_privileges() {
    let staging = tempfile::tempdir().expect("staging directory");
    let assert_restricted = || {
        let status = secured_manager_command("/bin/sh", staging.path(), "npm", "eslint")
            .expect("secured command")
            .args([
                "-c",
                "grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status && ! read value",
            ])
            .status()
            .expect("execute secured command");
        assert!(status.success());
    };
    assert_restricted();
    temp_env::with_var(ALLOW_HOST_ENV, Some("npm:eslint"), assert_restricted);
}

/// Tool installs may only swap their own package's links. Other packages,
/// foreign symlinks and plain files must survive an install.
#[cfg(unix)]
#[test]
fn linking_never_replaces_commands_omg_does_not_manage() {
    let temp = tempfile::tempdir().expect("temp directory");
    let tools_dir = temp.path().join("tools");
    let bin_dir = temp.path().join("bin");
    let install_dir = tools_dir.join("cargo").join("fake-tool");
    fs::create_dir_all(install_dir.join("bin")).expect("install fixture");

    #[cfg(unix)]
    let executable = |path: &Path, contents: &[u8]| {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, contents).expect("binary fixture");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("binary permissions");
    };
    #[cfg(not(unix))]
    let executable = |path: &Path, contents: &[u8]| {
        fs::write(path, contents).expect("binary fixture");
    };

    // A previous managed install's link, a foreign symlink, and a plain
    // user file all collide with binaries shipped by the new install.
    executable(&install_dir.join("bin").join("ours"), b"new");
    executable(&install_dir.join("bin").join("foreign"), b"new");
    executable(&install_dir.join("bin").join("userfile"), b"new");
    executable(&install_dir.join("bin").join("fresh"), b"new");
    executable(&install_dir.join("bin").join("upgrade"), b"upgraded");

    let previous_install = tools_dir.join("cargo").join("previous");
    fs::create_dir_all(previous_install.join("bin")).expect("previous fixture");
    executable(&previous_install.join("bin").join("ours"), b"old");

    fs::create_dir_all(&bin_dir).expect("bin fixture");
    symlink(
        previous_install.join("bin").join("ours"),
        bin_dir.join("ours"),
    )
    .expect("managed link fixture");
    symlink(
        install_dir.join("bin").join("upgrade"),
        bin_dir.join("upgrade"),
    )
    .expect("same package link fixture");
    symlink("/etc/hostname", bin_dir.join("foreign")).expect("foreign link fixture");
    fs::write(bin_dir.join("userfile"), b"user data").expect("user file fixture");

    assert_eq!(
        link_binaries(&install_dir, &bin_dir, false).expect("linking"),
        2
    );

    // Another managed package owns this name and must survive installation.
    assert_eq!(
        fs::read_link(bin_dir.join("ours")).expect("other package link preserved"),
        previous_install.join("bin").join("ours")
    );
    // Foreign symlink and user file: untouched.
    assert_eq!(
        fs::read_link(bin_dir.join("foreign")).expect("foreign link preserved"),
        PathBuf::from("/etc/hostname")
    );
    assert_eq!(
        fs::read(bin_dir.join("userfile")).expect("user file preserved"),
        b"user data"
    );
    // Unclaimed names still link.
    assert_eq!(
        fs::read_link(bin_dir.join("fresh")).expect("fresh link created"),
        install_dir.join("bin").join("fresh")
    );
    assert_eq!(
        fs::read(bin_dir.join("upgrade")).expect("same package upgrade available"),
        b"upgraded"
    );
}

#[cfg(unix)]
#[test]
fn late_link_failure_restores_only_preexisting_commands() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir()?;
    let installation = root.path().join("tool");
    let bin = root.path().join("bin");
    let later = installation.join("node_modules/.bin");
    fs::create_dir(&bin)?;
    fs::create_dir_all(installation.join("bin"))?;
    fs::create_dir_all(&later)?;
    let prior = installation.join("prior/command");
    symlink(&prior, bin.join("old"))?;
    for name in ["old", "new"] {
        let path = installation.join("bin").join(name);
        fs::write(&path, b"candidate")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    }
    // The second search directory fails after the first two links were published.
    let foreign = root.path().join("foreign");
    fs::write(&foreign, b"unrelated")?;
    symlink(&foreign, later.join("bad"))?;
    let error = link_binaries(&installation, &bin, false).expect_err("uncontained entry");
    assert!(
        error.to_string().contains("outside its installation"),
        "{error:#}"
    );
    assert_eq!(fs::read_link(bin.join("old"))?, prior);
    assert_eq!(fs::read_dir(bin)?.count(), 1);
    assert_eq!(fs::read(foreign)?, b"unrelated");
    Ok(())
}

#[cfg(unix)]
#[test]
fn link_replacement_requires_the_same_package_and_contained_target() {
    let temp = tempfile::tempdir().expect("temp directory");
    let install = temp.path().join("tools/cargo/package");
    let dest = temp.path().join("command");
    for (target, replaceable) in [
        (install.join("bin/command"), true),
        (install.join("../other/bin/command"), false),
        (temp.path().join("tools/npm/package/bin/command"), false),
    ] {
        symlink(target, &dest).expect("link fixture");
        assert_eq!(is_managed_link(&dest, &install), replaceable);
        fs::remove_file(&dest).expect("remove fixture");
    }
}

#[test]
fn installed_names_resolve_flat_and_legacy_registry_layouts() {
    let temp = tempfile::tempdir().expect("temp directory");
    let tools = temp.path();
    for path in [
        "go/github.com/rakyll/hey/bin",
        "cargo/diesel_cli/bin",
        "go/glow/bin",
        "cargo/custom-tool/bin",
    ] {
        fs::create_dir_all(tools.join(path)).expect("tool fixture");
    }

    let names = installed_tool_names_in(tools).expect("installed names");

    assert!(names.contains(&"hey".to_string()));
    assert!(names.contains(&"diesel".to_string()));
    assert!(names.contains(&"glow".to_string()));
    assert!(names.contains(&"custom-tool".to_string()));
    assert!(!names.contains(&"github.com".to_string()));
    assert!(!names.contains(&"diesel_cli".to_string()));
}

#[cfg(unix)]
#[tokio::test]
async fn reviewed_go_tool_publishes_payload_and_receipts() -> Result<()> {
    let (fixture, advisories) = crate::runtimes::tool_artifacts::managed_go_publication_fixture()?;
    let tools = fixture.path().join("tools");
    let bin = fixture.path().join("bin");
    fs::create_dir(&bin)?;
    install_managed_with_advisories(
        "go",
        "example.com/tool@v1.2.3",
        "fixture-tool",
        &tools,
        &bin,
        advisories,
        crate::runtimes::security::RuntimeSecurity::fixture(),
    )
    .await?;

    let destination = tools.join("go/fixture-tool");
    let launcher = bin.join("fixture-tool");
    let installed_binary = destination.join("bin/fixture-tool");
    let advisory_receipt = destination.join(".omg-package-advisory-review.json");
    assert_eq!(fs::read_link(&launcher)?, installed_binary);
    let launcher_bytes = fs::read(launcher)?;
    assert_eq!(launcher_bytes, b"#!/bin/sh\necho reviewed-tool-success\n");
    assert!(advisory_receipt.is_file());
    assert!(destination.join(".omg-security-receipt.json").is_file());
    assert_eq!(fs::read_dir(tools.join("go"))?.count(), 1);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn managed_tool_reports_success_only_after_activation() -> Result<()> {
    const NAME: &str = "cli::tool::tests::managed_tool_reports_success_only_after_activation";
    const CASE: &str = "OMG_TEST_TOOL_ACTIVATION_OUTPUT";
    if let Ok(case) = std::env::var(CASE) {
        let (fixture, advisories) =
            crate::runtimes::tool_artifacts::managed_go_publication_fixture()?;
        let bin = fixture.path().join("bin");
        let expect_success = case == "available";
        let has_previous = matches!(case.as_str(), "blocked-update" | "collision-update");
        let collision = matches!(case.as_str(), "collision" | "collision-update");
        let destination = fixture.path().join("tools/go/fixture-tool");
        let binary = destination.join("bin/previous-command");
        if has_previous {
            use std::os::unix::fs::PermissionsExt as _;
            fs::create_dir_all(destination.join("bin"))?;
            fs::write(&binary, b"previous version")?;
            fs::set_permissions(&binary, fs::Permissions::from_mode(0o755))?;
            fs::copy(&binary, destination.join("bin/unlinked-command"))?;
        }
        if expect_success || collision {
            fs::create_dir(&bin)?;
            if collision {
                fs::write(bin.join("fixture-tool"), b"user command")?;
                if has_previous {
                    symlink(&binary, bin.join("previous-command"))?;
                }
            }
        } else {
            fs::write(&bin, b"keep this entry")?;
        }
        let result = install_managed_with_advisories(
            "go",
            "example.com/tool@v1.2.3",
            "fixture-tool",
            &fixture.path().join("tools"),
            &bin,
            advisories,
            crate::runtimes::security::RuntimeSecurity::fixture(),
        )
        .await;
        if expect_success {
            result?;
            assert!(bin.join("fixture-tool").is_file());
        } else {
            let error = result.expect_err("activation requires a linked command");
            if collision {
                assert!(
                    format!("{error:#}").contains("No tool commands could be linked"),
                    "{error:#}"
                );
                assert_eq!(fs::read(bin.join("fixture-tool"))?, b"user command");
                if has_previous {
                    assert_eq!(fs::read_link(bin.join("previous-command"))?, binary);
                    assert_eq!(fs::read_dir(&bin)?.count(), 2);
                }
            } else {
                assert!(
                    format!("{error:#}").contains("Failed to inspect command destination"),
                    "{error:#}"
                );
                assert_eq!(fs::read(&bin)?, b"keep this entry");
            }
            assert_eq!(
                error.to_string().contains("previous files restored"),
                has_previous
            );
            if has_previous {
                assert_eq!(fs::read(&binary)?, b"previous version");
            } else {
                assert!(!destination.exists());
            }
            assert_eq!(
                fs::read_dir(fixture.path().join("tools/go"))?.count(),
                usize::from(has_previous)
            );
        }
        return Ok(());
    }

    for (case, expect_success) in [
        ("available", true),
        ("blocked", false),
        ("blocked-update", false),
        ("collision", false),
        ("collision-update", false),
    ] {
        let mut command = tokio::process::Command::new(std::env::current_exe()?);
        command
            .args(["--exact", NAME, "--nocapture"])
            .env(CASE, case)
            .kill_on_drop(true);
        let output =
            tokio::time::timeout(std::time::Duration::from_secs(20), command.output()).await??;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{stderr}"
        );
        assert_eq!(
            stdout.contains("Installation successful"),
            expect_success,
            "{stdout}"
        );
        if expect_success {
            let linked = stdout
                .find("Linked fixture-tool")
                .context("missing launcher announcement")?;
            let success = stdout
                .find("Installation successful")
                .context("missing success announcement")?;
            assert!(linked < success, "{stdout}");
        }
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn failed_tool_receipt_write_preserves_previous_install() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = tempfile::tempdir()?;
    let tools = fixture.path().join("tools");
    let bin = fixture.path().join("bin");
    let previous = tools.join("npm/fixture-tool/bin/fixture-tool");
    fs::create_dir_all(previous.parent().context("previous tool directory")?)?;
    fs::write(&previous, b"previous tool fixture")?;
    fs::create_dir(&bin)?;
    symlink(&previous, bin.join("fixture-tool"))?;

    let npm = fixture.path().join("npm");
    let script = br#"#!/bin/sh
set -eu
fixture=$(dirname "$0")
case "$1" in
  install) cp "$fixture/lock.fixture.json" "$3/package-lock.json" ;;
  ci)
    mkdir -p "$3/node_modules/.bin" "$3/node_modules/fixture-tool" "$3/.omg-security-receipt.json"
    printf '%s' '{"name":"fixture-tool","version":"1.0.0"}' > "$3/node_modules/fixture-tool/package.json"
    printf '#!/bin/sh\nexit 0\n' > "$3/node_modules/.bin/fixture-tool"
    chmod 755 "$3/node_modules/.bin/fixture-tool"
    ;;
  audit)
    test -f "$4/node_modules/.bin/fixture-tool"
    printf verified > "$fixture/verified"
    ;;
  *) exit 1 ;;
esac
"#;
    fs::write(&npm, script)?;
    fs::set_permissions(&npm, fs::Permissions::from_mode(0o755))?;
    prepare_managed_npm_fixture(&tools, &npm);

    let error = install_managed("npm", "fixture-tool", "fixture-tool", &tools, &bin)
        .await
        .expect_err("receipt write failure must stop publication");
    let diagnostic = format!("{error:#}");
    let refused_receipt = diagnostic.contains("Write tool security receipt");
    assert!(refused_receipt, "{diagnostic}");
    assert_eq!(fs::read(fixture.path().join("verified"))?, b"verified");
    assert_eq!(fs::read_link(bin.join("fixture-tool"))?, previous);
    let unchanged_launcher = fs::read(bin.join("fixture-tool"))?;
    assert_eq!(unchanged_launcher, b"previous tool fixture");
    assert_eq!(fs::read_dir(tools.join("npm"))?.count(), 1);
    Ok(())
}

/// W4-A-01 regression: a failed install must leave the previously working
/// tool in place and runnable instead of deleting it before reinstalling.
#[tokio::test]
async fn failed_install_keeps_previous_tool_intact_and_runnable() {
    let temp = tempfile::tempdir().expect("temp directory");
    let tools_dir = temp.path().join("tools");
    let bin_dir = temp.path().join("bin");
    let install_dir = tools_dir.join("cargo").join("fake-tool");
    fs::create_dir_all(install_dir.join("bin")).expect("tool fixture");
    let tool_binary = install_dir.join("bin").join("fake-tool");
    fs::write(&tool_binary, "#!/bin/sh\necho previous-tool-ok\n").expect("tool fixture");
    let manager = temp.path().join("failing-cargo");
    fs::write(
        &manager,
        b"#!/bin/sh\necho controlled Cargo metadata failure >&2\nexit 77\n",
    )
    .expect("controlled failing manager");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tool_binary, fs::Permissions::from_mode(0o755)).expect("tool fixture");
        fs::set_permissions(&manager, fs::Permissions::from_mode(0o755))
            .expect("manager executable");
        prepare_managed_registry_fixture(
            &tools_dir,
            "rust",
            &[("cargo", manager.as_path()), ("rustc", manager.as_path())],
        );
    }

    let error = install_managed(
        "cargo",
        "omg-definitely-not-a-real-crate-000",
        "fake-tool",
        &tools_dir,
        &bin_dir,
    )
    .await
    .expect_err("installing a nonexistent crate must fail");
    let diagnostic = error.to_string();
    let metadata_resolution = diagnostic.contains("Cargo metadata resolution");
    let resolver_stderr = diagnostic.contains("controlled Cargo metadata failure");
    assert!(metadata_resolution && resolver_stderr, "{diagnostic}");

    // The previous install survived the failed update...
    assert!(
        install_dir.is_dir(),
        "previous install must survive a failed update"
    );
    assert!(
        tool_binary.is_file(),
        "previous tool binary must survive a failed update"
    );
    // ...no staging/backup leftovers remain...
    let leftovers: Vec<std::path::PathBuf> = fs::read_dir(tools_dir.join("cargo"))
        .expect("manager dir")
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(".fake-tool."))
        })
        .collect();
    assert!(leftovers.is_empty(), "staging leftovers: {leftovers:?}");
    // ...and the tool is still runnable.
    #[cfg(unix)]
    {
        let output = Command::new(&tool_binary)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run previous tool");
        assert!(output.status.success(), "previous tool must still run");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("previous-tool-ok"),
            "unexpected output: {:?}",
            output.stdout
        );
    }
}

#[serial_test::serial]
#[test]
fn remove_handles_scoped_npm_package_storage_dir() {
    let dir = tempfile::tempdir().expect("temp dir");
    let scoped_dir = dir.path().join("tools/npm/@acme__cli");
    fs::create_dir_all(&scoped_dir).expect("create scoped npm dir");
    let data_dir = dir.path().to_path_buf();
    temp_env::with_vars(
        [
            ("OMG_TEST_MODE", Some(std::ffi::OsStr::new("1"))),
            ("OMG_DATA_DIR", Some(data_dir.as_os_str())),
        ],
        || {
            tokio::runtime::Runtime::new()
                .expect("tokio runtime")
                .block_on(remove("@acme/cli"))
                .expect("scoped npm tool stored as @acme__cli must be removable");
        },
    );
    assert!(
        !scoped_dir.exists(),
        "scoped npm install directory must be deleted"
    );
}
