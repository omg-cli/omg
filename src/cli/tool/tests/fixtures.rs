use super::super::install::install_managed_with_advisories;
#[cfg(unix)]
use super::super::security::{
    ALLOW_CARGO_UNLOCKED_ENV, ALLOW_GO_CGO_ENV, ALLOW_GO_TOOLCHAIN_ENV, ALLOW_HOST_ENV,
    ALLOW_NPM_SCRIPTS_ENV, ALLOW_PIP_SDISTS_ENV, ALLOW_UNVERIFIED_ENV,
};
#[cfg(target_os = "linux")]
use super::super::{
    binaries::{link_binaries, validate_tool_binary_containment},
    relocate_venv_entry_points, write_security_receipt,
};
use anyhow::Result;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::Command;

pub(super) async fn install_managed_fixture(
    manager: &str,
    package: &str,
    name: &str,
    tools: &Path,
    bin: &Path,
) -> Result<()> {
    install_managed_with_advisories(
        manager,
        package,
        name,
        tools,
        bin,
        std::sync::Arc::new(TestNpmAdvisories::default()),
        crate::runtimes::security::RuntimeSecurity::fixture(),
    )
    .await
}

#[cfg(unix)]
pub(in crate::cli::tool) fn prepare_managed_registry_fixture(
    tools: &Path,
    runtime: &str,
    programs: &[(&str, &Path)],
) {
    use std::os::unix::fs::PermissionsExt as _;
    let versions = tools.parent().unwrap().join("versions").join(runtime);
    let version = versions.join("1.78.0");
    fs::create_dir_all(version.join("bin")).expect("managed runtime directory");
    for (name, source) in programs {
        let target = version.join("bin").join(name);
        fs::copy(source, &target).expect("contained synthetic manager implementation");
        fs::set_permissions(target, fs::Permissions::from_mode(0o755))
            .expect("managed command executable");
    }
    crate::runtimes::security::fixture_prepare(runtime, "1.78.0", &version, &version)
        .expect("explicit real fixture admission");
    symlink(&version, versions.join("current")).expect("selected owned fixture runtime");
}

#[cfg(unix)]
pub(super) fn prepare_managed_npm_fixture(tools: &Path, npm: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let versions = tools.parent().unwrap().join("versions/node");
    let version = versions.join("24.22.3");
    fs::create_dir_all(version.join("bin")).unwrap();
    fs::create_dir_all(version.join("lib/node_modules/npm/bin")).unwrap();
    let node = version.join("bin/node");
    let executable = npm.to_string_lossy().replace('\'', "'\\''");
    fs::write(&node, format!("#!/bin/sh\nshift\nwhile [ \"${{1#--}}\" != \"$1\" ]; do shift; done\nexec '{executable}' \"$@\"\n")).unwrap();
    fs::set_permissions(&node, fs::Permissions::from_mode(0o755)).unwrap();
    let cli = version.join("lib/node_modules/npm/bin/npm-cli.js");
    fs::write(
        &cli,
        b"// A fake managed Node dispatches to the owned shell fixture.\n",
    )
    .unwrap();
    fs::set_permissions(&cli, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        version.join("lib/node_modules/npm/package.json"),
        br#"{"version":"11.15.0"}"#,
    )
    .unwrap();
    fs::write(
        version.join("lib/node_modules/npm/imported.js"),
        b"module.exports = 1;\n",
    )
    .unwrap();
    symlink(&cli, version.join("bin/npm")).unwrap();
    symlink(&version, versions.join("current")).unwrap();
    crate::runtimes::security::fixture_install_identity("node", &version).unwrap();
    write_npm_lock_fixture(npm.parent().unwrap());
}

fn write_npm_lock_fixture(directory: &Path) {
    let lock = serde_json::json!({"lockfileVersion":3,"packages":{
        "":{"dependencies":{"fixture-tool":"1.0.0"}},
        "node_modules/fixture-tool":{"version":"1.0.0","resolved":"https://registry.npmjs.org/fixture-tool/-/fixture-tool-1.0.0.tgz","integrity":"sha512-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw=="}
    }});
    fs::write(
        directory.join("lock.fixture.json"),
        serde_json::to_vec(&lock).unwrap(),
    )
    .unwrap();
}

#[derive(Default)]
pub(super) struct TestNpmAdvisories {
    pub(super) findings: Vec<crate::core::security::scan::Vulnerability>,
    pub(super) replacement: Option<Vec<crate::core::security::scan::Vulnerability>>,
    pub(super) calls: std::sync::atomic::AtomicUsize,
}

impl crate::core::security::vulnerability::VulnerabilitySource for TestNpmAdvisories {
    fn assess_packages<'a>(
        &'a self,
        packages: &'a [crate::package_managers::types::SecurityPackage],
        _use_case: crate::core::security::vulnerability::AssessmentUse,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = std::result::Result<
                        Vec<crate::core::security::vulnerability::PackageAssessment>,
                        crate::core::security::vulnerability::VulnerabilityError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let previous = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let findings = if previous > 0 {
                self.replacement.as_ref().unwrap_or(&self.findings)
            } else {
                &self.findings
            };
            Ok(packages
                .iter()
                .map(
                    |package| crate::core::security::vulnerability::PackageAssessment {
                        package: package.clone(),
                        coverage: crate::core::security::vulnerability::PackageCoverage::Assessed {
                            provenance: crate::core::security::scan::AdvisoryProvenance::Osv {
                                ecosystem: "npm".into(),
                            },
                        },
                        findings: findings.clone(),
                    },
                )
                .collect())
        })
    }
}

#[cfg(unix)]
pub(super) fn with_managed_fixture_environment(path: &std::ffi::OsStr, test: impl FnOnce()) {
    temp_env::with_vars(
        [
            ("PATH", Some(path)),
            (ALLOW_NPM_SCRIPTS_ENV, None),
            (ALLOW_PIP_SDISTS_ENV, None),
            (ALLOW_CARGO_UNLOCKED_ENV, None),
            (ALLOW_HOST_ENV, None),
            (ALLOW_UNVERIFIED_ENV, None),
            (ALLOW_GO_CGO_ENV, None),
            (ALLOW_GO_TOOLCHAIN_ENV, None),
        ],
        test,
    );
}

#[cfg(unix)]
pub(super) fn assert_fresh_owned_npm_publication(root: &Path, path: &std::ffi::OsStr) {
    with_managed_fixture_environment(path, || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime");
        let fresh_tools = root.join("fresh-tools");
        let fresh_bin = root.join("fresh-bin");
        let fresh_install = fresh_tools.join("npm/fixture-tool");
        fs::create_dir(&fresh_bin).expect("fresh shared bin directory");
        assert!(
            !fresh_install.exists(),
            "fixture has no previous installation"
        );
        runtime
            .block_on(install_managed_fixture(
                "npm",
                "fixture-tool",
                "fixture-tool",
                &fresh_tools,
                &fresh_bin,
            ))
            .expect("publish and activate a first installation");
        let installed_command = fresh_bin.join("fixture-tool");
        assert_eq!(
            fs::read_link(&installed_command).expect("fresh tool activation"),
            fresh_install.join("node_modules/.bin/fixture-tool")
        );
        assert_eq!(
            fs::read(&installed_command).expect("published fresh tool"),
            b"#!/bin/sh\necho new-version\n"
        );
        assert_eq!(
            fs::read_dir(fresh_tools.join("npm"))
                .expect("fresh manager directory")
                .count(),
            1,
            "successful first installation leaves only the published tool"
        );
    });
}

#[cfg(target_os = "linux")]
pub(super) fn check_real_pip_entry_point_after_promotion(test_name: &str, with_spaces: bool) {
    if crate::core::testing::run_isolated_test(test_name) {
        return;
    }
    let directory = tempfile::Builder::new()
        .prefix("omg-pip-")
        .tempdir_in("/tmp")
        .expect("short private offline pip fixture");
    let root = directory.path().join(if with_spaces {
        "path with spaces and an apostrophe's value"
    } else {
        "plain"
    });
    let managers = root.join("managers");
    let tools = root.join("tools");
    let bin = root.join("bin");
    fs::create_dir_all(&managers).expect("private managers");
    fs::create_dir_all(&bin).expect("shared bin");
    let python = which::which("python3").expect("Python3 prerequisite");
    let wheel = managers.join("black-0.0.1-py3-none-any.whl");
    let wheel_output = Command::new(&python).args(["-c", r#"
import base64, hashlib, sys, zipfile
entries = {
    'worker03_black_fixture.py': b'def main():\n    print("offline-tool-runnable")\n',
    'black-0.0.1.dist-info/METADATA': b'Metadata-Version: 2.1\nName: black\nVersion: 0.0.1\n',
    'black-0.0.1.dist-info/WHEEL': b'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n',
    'black-0.0.1.dist-info/entry_points.txt': b'[console_scripts]\nblack = worker03_black_fixture:main\n',
}
records = []
for name, body in entries.items():
    digest = base64.urlsafe_b64encode(hashlib.sha256(body).digest()).rstrip(b'=').decode()
    records.append(f'{name},sha256={digest},{len(body)}')
records.append('black-0.0.1.dist-info/RECORD,,')
entries['black-0.0.1.dist-info/RECORD'] = ('\n'.join(records) + '\n').encode()
with zipfile.ZipFile(sys.argv[1], 'w') as archive:
    for name, body in entries.items():
        archive.writestr(name, body)
"#]).arg(&wheel).output().expect("build offline wheel with stdlib");
    assert!(
        wheel_output.status.success(),
        "{}",
        String::from_utf8_lossy(&wheel_output.stderr)
    );
    // This fixture exercises genuine pip-generated interpreter headers at
    // the publication boundary; registry admission has separate owner tests.
    let manager = tools.join("pip");
    fs::create_dir_all(&manager).expect("manager directory");
    let staging = manager.join(".black.staging-offline");
    let installed = manager.join("black");
    let created = Command::new(&python)
        .args(["-I", "-B", "-m", "venv", "--copies"])
        .arg(&staging)
        .output()
        .expect("real offline venv");
    let stdout = String::from_utf8_lossy(&created.stdout);
    let stderr = String::from_utf8_lossy(&created.stderr);
    assert!(
        created.status.success(),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    let installed_wheel = Command::new(staging.join("bin/python"))
        .args([
            "-I",
            "-B",
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
        ])
        .arg(&wheel)
        .output()
        .expect("genuine offline wheel installation");
    let stderr = String::from_utf8_lossy(&installed_wheel.stderr);
    assert!(installed_wheel.status.success(), "{stderr}");
    validate_tool_binary_containment(&staging).expect("real pip payload is contained");
    relocate_venv_entry_points(&staging, &installed).expect("production entry point relocation");
    write_security_receipt(&staging, "pip", "black").expect("production executable receipt");
    fs::rename(&staging, &installed).expect("promote genuine installed wheel");
    link_binaries(&installed, &bin, true).expect("production shared-bin activation");
    assert!(
        !staging.exists(),
        "the old staging interpreter path must disappear"
    );
    let entry = fs::read_to_string(bin.join("black")).expect("installed console script");
    assert_eq!(
        entry.starts_with("#!/bin/sh\n'''exec' "),
        with_spaces,
        "exercise a direct interpreter header without spaces and a shell trampoline with spaces"
    );
    let output = Command::new(bin.join("black"))
        .output()
        .expect("promoted pip console entry point must execute after staging disappears");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"offline-tool-runnable\n");
    assert_eq!(
        fs::read_dir(tools.join("pip"))
            .expect("install entries")
            .count(),
        1
    );
}
