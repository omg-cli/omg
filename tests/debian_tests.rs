#![cfg(any(feature = "debian", feature = "debian-pure"))]
#![expect(clippy::unwrap_used, clippy::expect_used, clippy::pedantic)]
//! Debian/Ubuntu CLI integration tests with mixed evidence boundaries.
//!
//! `TestProject` fixtures keep mock package operations in isolated state.
//! Live APT oracles require `debian`; indexing-only variants execute the real
//! CLI on Debian/Ubuntu and verify refusal with unchanged package state.
//! Opt-in system cases belong only in disposable environments. Enable them with:
//! `OMG_RUN_SYSTEM_TESTS=1 OMG_TEST_DISTRO=debian cargo test --locked --no-default-features --features debian --test debian_tests`.
//!
//! Real package-system mutations run in disposable Docker/QEMU owners; see
//! `scripts/debian-smoke-test.sh` and the QEMU inventory.

pub mod common;

#[cfg(all(unix, feature = "debian"))]
#[path = "support/apt_daemon.rs"]
mod apt_daemon;

#[path = "common/runtime_available.rs"]
pub mod runtime_available;

use runtime_available::{expected_node_alias, has_expected_row};
pub mod platform_semantics;

use common::fixtures::*;
use common::*;
use platform_semantics::{assert_no_arch_terms, assert_no_fedora_terms, assert_no_macos_terms};

#[cfg(all(feature = "debian-pure", not(feature = "debian")))]
const INDEXING_ONLY_REFUSAL: &str = "The Debian indexing feature is not a live APT backend. Install the Debian/Ubuntu omg build, or rebuild with --no-default-features --features debian,pgp,license";

#[cfg(all(feature = "debian-pure", not(feature = "debian")))]
fn assert_indexing_only_refusal(args: &[&str]) {
    assert!(
        omg_lib::core::env::distro::is_debian_like(),
        "indexing-only refusal must execute on an actual Debian/Ubuntu host"
    );
    let native_state = || {
        ["/var/lib/dpkg/status", "/var/lib/apt/extended_states"].map(|path| {
            let path = std::path::Path::new(path);
            match std::fs::metadata(path) {
                Ok(metadata) => {
                    assert!(metadata.is_file() && metadata.len() <= 64 * 1024 * 1024);
                    Some(fixture_program_hash(path))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => panic!("cannot inspect native package state: {error}"),
            }
        })
    };
    let before = native_state();
    assert!(before[0].is_some(), "native dpkg status is required");
    let fixture = tempfile::tempdir().expect("indexing-only private state");
    for directory in ["config", "data", "cache"] {
        std::fs::create_dir(fixture.path().join(directory))
            .expect("create private state directory");
        std::fs::write(
            fixture.path().join(directory).join("sentinel"),
            b"retained user state",
        )
        .expect("write state sentinel");
    }
    let executable = assert_cmd::cargo::cargo_bin!("omg");
    if let Some(expected) = std::env::var_os("OMG_CONTRACT_EXPECTED_CLI") {
        assert_eq!(
            std::fs::canonicalize(executable).expect("CLI executable exists"),
            std::fs::canonicalize(expected).expect("receipt subject exists"),
            "indexing-only executable differs from admitted receipt subject"
        );
    }
    let output = std::process::Command::new(executable)
        .args(args)
        .env("OMG_TEST_MODE", "0")
        .env_remove("OMG_TEST_DISTRO")
        .env("OMG_DISABLE_DAEMON", "1")
        .env("OMG_NO_TELEMETRY", "1")
        .env("NO_COLOR", "1")
        .env("HOME", fixture.path())
        .env("OMG_CONFIG_DIR", fixture.path().join("config"))
        .env("OMG_DATA_DIR", fixture.path().join("data"))
        .env("OMG_CACHE_DIR", fixture.path().join("cache"))
        .output()
        .expect("execute actual indexing-only CLI");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stdout.is_empty(),
        "refusal must not emit a success result"
    );
    assert_eq!(
        String::from_utf8(output.stderr)
            .expect("refusal is UTF-8")
            .trim(),
        format!("Error: {INDEXING_ONLY_REFUSAL}")
    );
    assert_eq!(
        before,
        native_state(),
        "refusal changed native package state"
    );
    assert_eq!(
        std::fs::read_dir(fixture.path())
            .expect("private state entries")
            .count(),
        3
    );
    for directory in ["config", "data", "cache"] {
        let path = fixture.path().join(directory);
        assert_eq!(
            std::fs::read_dir(&path)
                .expect("private directory entries")
                .count(),
            1
        );
        assert_eq!(
            std::fs::read(path.join("sentinel")).expect("read sentinel"),
            b"retained user state"
        );
    }
    fixture.close().expect("remove indexing-only fixture");
}

fn assert_debian_platform_purity(result: &CommandResult, context: &str) {
    let output = result.combined_output();
    assert_no_arch_terms(&output, context);
    assert_no_fedora_terms(&output, context);
    assert_no_macos_terms(&output, context);
}

#[cfg(feature = "debian")]
fn run_native_apt_pocket_fixture(scenario: &str) {
    let output = std::process::Command::new("python3")
        .args([
            "scripts/test-debian-apt-candidates.py",
            "--omg-binary",
            assert_cmd::cargo::cargo_bin!("omg")
                .to_str()
                .expect("OMG executable path is UTF-8"),
            "--scenario",
            scenario,
        ])
        .env_remove("OMG_TEST_MODE")
        .env_remove("OMG_TEST_DISTRO")
        .env("OMG_DISABLE_TELEMETRY", "1")
        .env("LC_ALL", "C")
        .output()
        .expect("run isolated native APT pocket fixture");
    assert!(
        output.status.success(),
        "APT {scenario} pocket fixture failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains(&format!("PASS: native APT {scenario} candidate")),
        "APT pocket fixture emitted no success receipt: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

// ═══════════════════════════════════════════════════════════════════════════════
// DOCKER INTEGRATION
// ═══════════════════════════════════════════════════════════════════════════════

mod docker_integration {
    use std::path::Path;

    #[test]
    fn test_docker_smoke_test_script_exists() {
        // This ensures the smoke test script we expect for CI is present
        let script_path = Path::new("scripts/debian-smoke-test.sh");
        assert!(script_path.exists(), "debian-smoke-test.sh missing");

        // Basic check that it's executable (on unix)
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = script_path.metadata().expect("failed to get metadata");
            assert_eq!(meta.mode() & 0o111, 0o111, "Script should be executable");
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// APT INTEGRATION TESTS
// ═══════════════════════════════════════════════════════════════════════════════

mod apt_integration {
    use super::*;

    #[cfg(feature = "debian")]
    fn native_candidate(package: &str) -> String {
        let installed = std::process::Command::new("dpkg-query")
            .args(["-W", package])
            .output()
            .expect("query native dpkg state");
        assert!(
            installed.status.success(),
            "{package} must be installed: {}",
            String::from_utf8_lossy(&installed.stderr)
        );
        let policy = std::process::Command::new("apt-cache")
            .args(["policy", package])
            .env("LC_ALL", "C")
            .output()
            .expect("query native APT policy");
        assert!(
            policy.status.success(),
            "APT policy failed for {package}: {}",
            String::from_utf8_lossy(&policy.stderr)
        );
        String::from_utf8(policy.stdout)
            .expect("APT policy is UTF-8")
            .lines()
            .find_map(|line| line.trim().strip_prefix("Candidate: ").map(str::to_owned))
            .filter(|version| version != "(none)")
            .expect("installed package has an APT candidate")
    }

    #[cfg(feature = "debian")]
    pub(super) fn native_cli() -> &'static std::path::Path {
        let executable = assert_cmd::cargo::cargo_bin!("omg");
        if let Some(expected) = std::env::var_os("OMG_CONTRACT_EXPECTED_CLI") {
            assert_eq!(
                std::fs::canonicalize(executable).expect("CLI executable exists"),
                std::fs::canonicalize(expected).expect("receipt subject exists"),
                "native info executable differs from admitted receipt subject"
            );
        }
        executable
    }

    #[cfg(feature = "debian")]
    pub(super) fn native_info(args: &[&str]) -> std::process::Output {
        let output = std::process::Command::new(native_cli())
            .args(args)
            .env_remove("OMG_TEST_MODE")
            .env_remove("OMG_TEST_DISTRO")
            .env("OMG_DISABLE_DAEMON", "1")
            .env("OMG_NO_UPDATE_CHECK", "1")
            .env("OMG_DISABLE_TELEMETRY", "1")
            .env("NO_COLOR", "1")
            .output()
            .expect("run OMG against native APT state");
        assert!(
            output.status.success(),
            "omg {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    #[cfg(feature = "debian")]
    fn native_status(package: &str) -> String {
        let output = std::process::Command::new("dpkg-query")
            .args(["-s", package])
            .env("LC_ALL", "C")
            .output()
            .expect("query native dpkg status");
        assert!(
            output.status.success(),
            "dpkg status failed for {package}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("dpkg status is UTF-8")
    }

    #[cfg(feature = "debian")]
    pub(super) fn native_depends_on(package: &str, dependency: &str) -> bool {
        native_status(package)
            .lines()
            .filter_map(|line| {
                line.strip_prefix("Depends: ")
                    .or_else(|| line.strip_prefix("Pre-Depends: "))
            })
            .flat_map(|field| field.split(','))
            .any(|entry| entry.split_whitespace().next() == Some(dependency))
    }

    fn search_rows(project: &TestProject, query: &str) -> Vec<serde_json::Value> {
        let result = project.run(&["search", query, "--json"]);
        result.assert_success();
        serde_json::from_str(result.stdout.trim()).unwrap_or_else(|error| {
            panic!(
                "search {query} must return a JSON array, got {}: {error}",
                result.stdout
            )
        })
    }

    fn assert_search_has_package(project: &TestProject, query: &str, package: &str) {
        let rows = search_rows(project, query);
        assert!(
            rows.iter().any(|row| row["name"] == package),
            "search {query} must return the exact package {package}, got {rows:?}"
        );
    }

    #[test]
    fn test_search_main_repo() {
        let project = TestProject::for_distro("debian");
        assert!(search_rows(&project, "bash").is_empty());
        project
            .mock_available("bash", "5.2.15")
            .expect("seed Debian repository package");
        assert_search_has_package(&project, "bash", "bash");
    }

    #[test]
    fn test_search_essential_packages() {
        let project = TestProject::for_distro("debian");
        for pkg in &["apt", "dpkg", "bash", "coreutils"] {
            project
                .mock_available(pkg, "1.2.3")
                .expect("seed essential package");
            assert_search_has_package(&project, pkg, pkg);
        }
    }

    #[test]
    fn test_search_development_packages() {
        let project = TestProject::for_distro("debian");
        for pkg in &["build-essential", "git", "curl", "wget"] {
            project
                .mock_available(pkg, "1.2.3")
                .expect("seed development package");
            assert_search_has_package(&project, pkg, pkg);
        }
    }

    #[test]
    fn test_search_with_architecture() {
        let project = TestProject::for_distro("debian");
        project
            .mock_available("libc6:amd64", "2.36.0")
            .expect("seed architecture-qualified Debian package");
        assert_search_has_package(&project, "libc6", "libc6:amd64");
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_info_installed_package() {
        let candidate = native_candidate("apt");
        let output = native_info(&["--json", "info", "apt"]);
        let row: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("info --json returns a JSON object");
        assert_eq!(row["name"], "apt");
        assert_eq!(row["installed"], true);
        assert_eq!(row["version"], candidate);
        assert!(
            row["description"]
                .as_str()
                .is_some_and(|description| !description.is_empty()),
            "native APT description missing: {row}"
        );
    }

    #[cfg(all(feature = "debian-pure", not(feature = "debian")))]
    #[test]
    fn test_info_installed_package() {
        assert_indexing_only_refusal(&["--json", "info", "apt"]);
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_info_package_details() {
        let candidate = native_candidate("dpkg");
        let output = native_info(&["info", "dpkg"]);
        let stdout = String::from_utf8(output.stdout).expect("info text is UTF-8");
        let rows = stdout
            .lines()
            .filter_map(|line| line.trim().split_once(": "))
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(rows.get("Name"), Some(&"dpkg"), "{stdout}");
        assert_eq!(rows.get("Version"), Some(&candidate.as_str()), "{stdout}");
        assert_eq!(rows.get("Installed"), Some(&"yes"), "{stdout}");
        assert!(
            rows.get("Description")
                .is_some_and(|description| !description.is_empty()),
            "{stdout}"
        );
    }

    #[cfg(all(feature = "debian-pure", not(feature = "debian")))]
    #[test]
    fn test_info_package_details() {
        assert_indexing_only_refusal(&["info", "dpkg"]);
    }

    #[cfg(feature = "debian")]
    pub(super) fn native_apt_selector() -> String {
        let arch = std::process::Command::new("dpkg")
            .arg("--print-architecture")
            .output()
            .expect("query dpkg architecture");
        assert!(arch.status.success());
        format!("apt:{}", String::from_utf8(arch.stdout).unwrap().trim())
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_native_architecture_selectors() {
        let output = native_info(&["search", "apt:absentarch", "--json"]);
        let rows: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
        assert!(rows.is_empty(), "{rows:?}");
        let output = native_info(&["info", &native_apt_selector(), "--json"]);
        let row: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(row["name"], "apt");
        assert_eq!(row["installed"], true);
        assert_eq!(row["version"], native_candidate("apt"));
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_native_search_uses_apt_candidate() {
        let candidate = native_candidate("apt");
        let output = native_info(&["search", "apt", "--json", "--no-aur", "--limit", "3"]);
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&output.stdout).expect("search returns a JSON array");
        let row = rows
            .iter()
            .find(|row| row["name"] == "apt")
            .expect("native search must include the exact apt package");
        assert_eq!(row["version"], candidate, "{rows:?}");
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_native_install_preview_matches_apt_simulation() {
        let native = std::process::Command::new("apt-get")
            .args(["-s", "install", "--", "apt"])
            .env("LC_ALL", "C")
            .output()
            .expect("simulate native APT install");
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        let expected = String::from_utf8(native.stdout).expect("APT simulation is UTF-8");
        assert!(
            !expected.trim().is_empty(),
            "APT simulation produced no plan"
        );

        let output = native_info(&["install", "--dry-run", "apt"]);
        let actual = String::from_utf8(output.stdout).expect("OMG preview is UTF-8");
        assert!(
            actual.contains(expected.trim()),
            "OMG preview disagrees with native APT simulation\nexpected:\n{expected}\nactual:\n{actual}"
        );
        assert!(
            actual.contains("No changes will be made (dry run)"),
            "{actual}"
        );
    }

    #[test]
    fn test_info_nonexistent_package() {
        // Contract (src/cli/packages/info.rs): an unknown package must fail
        // gracefully with an error that echoes the queried name — never a
        // panic and never a silent success.
        let result = run_omg(&["info", "nonexistent-package-xyz-99999"]);
        let combined = result.combined_output();

        assert!(
            !combined.contains("panicked at"),
            "Should not panic on nonexistent package"
        );
        if result.success {
            assert!(
                result.stdout_contains("nonexistent-package-xyz-99999"),
                "successful info must show the package. Got:\n{}",
                result.stdout
            );
        } else {
            assert!(
                combined.contains("not found")
                    && combined.contains("nonexistent-package-xyz-99999"),
                "failure for unknown package must say so and echo the name.\nGot:\n{combined}"
            );
        }
    }

    #[test]
    fn test_explicit_packages() {
        let project = TestProject::for_distro("debian");
        project
            .mock_install("apt", "2.6.1")
            .expect("seed explicit apt package");
        project
            .mock_install("dpkg", "1.21.22")
            .expect("seed explicit dpkg package");
        let result = project.run(&["explicit", "--json"]);
        result.assert_success();
        let output: serde_json::Value = serde_json::from_str(result.stdout.trim())
            .expect("explicit --json must return a JSON object");
        assert_eq!(output["packages"], serde_json::json!(["apt", "dpkg"]));
        assert_eq!(output["count"], 2);
        assert_debian_platform_purity(&result, "Debian explicit list");
    }

    #[test]
    fn test_explicit_packages_count() {
        let project = TestProject::for_distro("debian");
        project
            .mock_install("apt", "2.6.1")
            .expect("seed explicitly installed package");
        let result = project.run(&["explicit", "--count"]);
        result.assert_success();
        assert_debian_platform_purity(&result, "Debian explicit count");
        // Contract (src/cli/packages/explicit.rs print_count): plain-text mode
        // prints exactly one integer line.
        let stdout = result.stdout.trim();
        let count: usize = stdout.parse().unwrap_or_else(|error| {
            panic!("explicit --count must print an integer, got '{stdout}': {error}")
        });
        assert_eq!(count, 1, "only the seeded package may be counted");
    }

    #[test]
    fn test_update_check() {
        let project = TestProject::for_distro("debian");
        project
            .mock_install("apt", "2.6.1")
            .expect("seed installed apt package");
        project
            .mock_available("apt", "2.7.0")
            .expect("seed newer apt package");
        let result = project.run(&["update", "--check"]);
        result.assert_success();
        assert!(
            result.stdout_contains("apt") && result.stdout_contains("2.7.0"),
            "update --check must show the newer seeded apt version, got:\n{}",
            result.stdout
        );
        assert!(!result.stderr_contains("panicked at"), "Should not panic");
        assert_debian_platform_purity(&result, "Debian update check");
    }

    #[test]
    fn test_update_check_with_mock_updates() {
        let project = TestProject::for_distro("debian");

        project
            .mock_install("firefox-esr", "115.6.0")
            .expect("failed to create installed Debian mock fixture");
        project
            .mock_available("firefox-esr", "116.0.0")
            .expect("failed to create available Debian mock fixture");

        let result = project.run(&["update", "--check"]);
        result.assert_success();

        // The mock fixture pins firefox-esr 115.6.0 installed vs 116.0.0
        // available, so the check must surface that exact package as an update.
        assert!(
            result.stdout_contains("firefox-esr"),
            "update --check must list the outdated mock package. Got:\n{}",
            result.stdout
        );
        assert!(!result.stderr_contains("panicked at"), "Should not panic");
        assert_debian_platform_purity(&result, "Debian mock update check");
    }

    #[test]
    fn test_update_check_no_updates_when_current() {
        let project = TestProject::for_distro("debian");

        project
            .mock_install("firefox-esr", "116.0.0")
            .expect("failed to create installed Debian mock fixture");
        project
            .mock_available("firefox-esr", "116.0.0")
            .expect("failed to create available Debian mock fixture");

        let result = project.run(&["update", "--check"]);
        result.assert_success();

        assert!(
            result.stdout_contains("up to date"),
            "Should report up to date"
        );
        assert!(!result.stderr_contains("panicked at"), "Should not panic");
        assert_debian_platform_purity(&result, "Debian mock up-to-date check");
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_clean_orphans() {
        require_debian_like!();

        // Read-only oracle: the dry run must summarize native orphan
        // candidates and must not mutate the package database. The actual
        // removal is owned by the disposable QEMU inventory row
        // `clean-orphans-native`; this test proves the report and the
        // no-mutation contract on the native CI lanes.
        let inventory = || -> String {
            let output = std::process::Command::new("dpkg-query")
                .args(["-W", "-f=${Package} ${Status}\n"])
                .env("LC_ALL", "C")
                .output()
                .expect("query native dpkg inventory");
            assert!(output.status.success(), "dpkg-query failed");
            String::from_utf8(output.stdout).expect("dpkg inventory is UTF-8")
        };
        let before = inventory();

        let output = native_info(&["clean", "--orphans", "--dry-run"]);
        let stdout = String::from_utf8(output.stdout).expect("clean output is UTF-8");

        #[cfg(feature = "debian")]
        {
            // The libapt backend counts autoremovable packages through the
            // native cache; `apt-get -s autoremove` is the same oracle the
            // QEMU inventory uses for its orphan counter, so require exact
            // parity here.
            let simulation = std::process::Command::new("apt-get")
                .args(["-s", "autoremove"])
                .env("LC_ALL", "C")
                .output()
                .expect("simulate native autoremove");
            assert!(
                simulation.status.success(),
                "apt-get -s autoremove failed: {}",
                String::from_utf8_lossy(&simulation.stderr)
            );
            let expected = String::from_utf8_lossy(&simulation.stdout)
                .lines()
                .filter(|line| line.starts_with("Remv "))
                .count();
            if expected == 0 {
                assert!(
                    stdout.contains("No orphan packages found"),
                    "dry run must report an empty native orphan set: {stdout}"
                );
            } else {
                assert!(
                    stdout.contains(&format!("Would remove {expected} orphan")),
                    "dry run must report the native orphan count {expected}: {stdout}"
                );
            }
        }

        #[cfg(all(feature = "debian-pure", not(feature = "debian")))]
        {
            // The pure backend derives candidates from extended_states and a
            // local dependency map without libapt; require a coherent report
            // without claiming exact resolver parity.
            if stdout.contains("Would remove") {
                assert!(
                    stdout.contains("orphan"),
                    "a nonempty pure dry run must name its orphan set: {stdout}"
                );
            } else {
                assert!(
                    stdout.contains("No orphan packages found"),
                    "pure dry run must report its orphan state: {stdout}"
                );
            }
        }

        let after = inventory();
        assert_eq!(
            before, after,
            "clean --orphans --dry-run must not mutate the package database"
        );
    }

    #[cfg(all(feature = "debian-pure", not(feature = "debian")))]
    #[test]
    fn test_clean_orphans() {
        assert_indexing_only_refusal(&["clean", "--orphans", "--dry-run"]);
    }

    #[test]
    fn test_install_remove_cycle() {
        let project = TestProject::for_distro("debian");
        let package = "omg-cycle-fixture";
        let version = "1.2.3";
        project
            .mock_available(package, version)
            .expect("seed isolated Debian package candidate");

        let search = project.run(&["search", package, "--json"]);
        search.assert_success();
        let rows: Vec<serde_json::Value> =
            serde_json::from_str(search.stdout.trim()).expect("search --json returns an array");
        assert!(
            rows.iter()
                .any(|row| row["name"] == package && row["version"] == version),
            "{package} {version} missing from available candidates: {rows:?}"
        );

        let installed = |expected: bool| {
            let explicit = project.run(&["explicit", "--json"]);
            explicit.assert_success();
            let row: serde_json::Value = serde_json::from_str(explicit.stdout.trim())
                .expect("explicit --json returns an object");
            let packages = row["packages"]
                .as_array()
                .expect("explicit --json packages is an array");
            assert_eq!(
                packages.iter().any(|name| name == package),
                expected,
                "{package} installed={expected} differs from explicit inventory: {row}"
            );
            assert_eq!(row["count"], if expected { 1 } else { 0 });
        };

        installed(false);
        project.run(&["install", package, "-y"]).assert_success();
        installed(true);
        project.run(&["remove", package, "-y"]).assert_success();
        installed(false);
        project.close_checked();
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_why_integration() {
        assert!(
            native_depends_on("apt", "libc6"),
            "native apt must depend on libc6"
        );
        let output = native_info(&["why", "apt"]);
        let stdout = String::from_utf8(output.stdout).expect("why text is UTF-8");
        assert!(stdout.contains("Package Analysis"), "{stdout}");
        assert!(
            stdout
                .lines()
                .any(|line| line.split_whitespace().any(|part| part == "libc6")),
            "why apt omitted its native libc6 dependency: {stdout}"
        );
    }

    #[cfg(all(feature = "debian-pure", not(feature = "debian")))]
    #[test]
    fn test_why_integration() {
        assert_indexing_only_refusal(&["why", "apt"]);
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_size_integration() {
        let status = native_status("apt");
        let kib: u64 = status
            .lines()
            .find_map(|line| line.strip_prefix("Installed-Size: "))
            .expect("native apt installed size")
            .parse()
            .expect("native apt size is numeric");
        assert!(kib >= 1024, "native apt fixture must exceed one MiB");
        let expected = format!("{:.1} MB", kib as f64 / 1024.0);
        let output = native_info(&["size", "--tree", "apt"]);
        let stdout = String::from_utf8(output.stdout).expect("size text is UTF-8");
        assert!(stdout.contains("Package Size Tree"), "{stdout}");
        assert!(
            stdout
                .lines()
                .any(|line| line.contains(&format!("apt: {expected}"))),
            "size --tree apt differs from native Installed-Size ({kib} KiB): {stdout}"
        );
        let total = stdout
            .lines()
            .find(|line| line.contains("Combined Total:"))
            .expect("full footprint");
        assert!(
            stdout.matches("├─ ").count() > 1,
            "apt needs multiple dependencies"
        );
        for limit in [0, 1] {
            let limited = native_info(&["size", "--tree", "apt", "--limit", &limit.to_string()]);
            let text = String::from_utf8(limited.stdout).expect("size text is UTF-8");
            assert_eq!(text.matches("├─ ").count(), limit, "{text}");
            assert!(
                text.lines().any(|line| line.trim().trim_matches('│').trim()
                    == total.trim().trim_matches('│').trim()),
                "{text}"
            );
        }
    }

    #[cfg(all(feature = "debian-pure", not(feature = "debian")))]
    #[test]
    fn test_size_integration() {
        assert_indexing_only_refusal(&["size", "--tree", "apt"]);
    }
}

// Helper macro for both Debian and Ubuntu
#[macro_export]
macro_rules! require_debian_like {
    () => {
        let config = $crate::common::TestConfig::default();
        if !config.is_debian() && !config.is_ubuntu() {
            $crate::common::report_skip("requires Debian or Ubuntu");
            return;
        }
    };
}

// ═══════════════════════════════════════════════════════════════════════════════
// UBUNTU-SPECIFIC TESTS
// ═══════════════════════════════════════════════════════════════════════════════

mod ubuntu_specific {
    use super::*;

    #[cfg(feature = "debian")]
    fn native_candidate_in_component(package: &str, component: &str) -> String {
        let output = std::process::Command::new("apt-cache")
            .args(["policy", package])
            .env("LC_ALL", "C")
            .output()
            .expect("query native Ubuntu APT policy");
        assert!(output.status.success(), "apt-cache policy {package} failed");
        let policy = String::from_utf8(output.stdout).expect("APT policy is UTF-8");
        let candidate = policy
            .lines()
            .find_map(|line| line.trim().strip_prefix("Candidate: "))
            .filter(|version| *version != "(none)")
            .expect("Ubuntu package has an APT candidate");
        let mut candidate_entry = false;
        let mut candidate_component = false;
        for line in policy
            .lines()
            .skip_while(|line| !line.contains("Version table:"))
        {
            if line.starts_with("     ") && !line.starts_with("        ") {
                candidate_entry = line
                    .trim()
                    .trim_start_matches("***")
                    .split_whitespace()
                    .next()
                    == Some(candidate);
            } else if candidate_entry
                && line
                    .split_whitespace()
                    .any(|field| field.ends_with(&format!("/{component}")))
            {
                candidate_component = true;
            }
        }
        assert!(
            candidate_component,
            "{package} candidate {candidate} is not supplied by Ubuntu {component}: {policy}"
        );
        candidate.to_owned()
    }

    #[cfg(feature = "debian")]
    fn assert_native_search(package: &str, component: &str) {
        let candidate = native_candidate_in_component(package, component);
        let output = apt_integration::native_info(&["search", package, "--json"]);
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&output.stdout).expect("search --json returns an array");
        assert!(
            rows.iter().any(|row| {
                row["name"] == package && row["version"] == candidate && row["source"] == "Official"
            }),
            "OMG omitted native Ubuntu {component} candidate {package} {candidate}: {rows:?}"
        );
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_ubuntu_main_repo() {
        if !TestConfig::default().is_ubuntu() {
            report_skip("native Ubuntu APT search requires Ubuntu with libapt");
            return;
        }
        assert_native_search("ubuntu-desktop", "main");
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_ubuntu_universe_repo() {
        if !TestConfig::default().is_ubuntu() {
            report_skip("native Ubuntu APT search requires Ubuntu with libapt");
            return;
        }
        assert_native_search("cowsay", "universe");
    }

    #[cfg(all(feature = "debian-pure", not(feature = "debian")))]
    #[test]
    fn test_ubuntu_main_repo() {
        assert_indexing_only_refusal(&["search", "ubuntu-desktop", "--json"]);
    }

    #[cfg(all(feature = "debian-pure", not(feature = "debian")))]
    #[test]
    fn test_ubuntu_universe_repo() {
        assert_indexing_only_refusal(&["search", "cowsay", "--json"]);
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// DEBIAN-SPECIFIC TESTS
// ═══════════════════════════════════════════════════════════════════════════════

mod debian_specific {
    #[cfg(feature = "debian")]
    use super::*;

    #[cfg(feature = "debian")]
    #[test]
    fn test_debian_stable_packages() {
        let config = TestConfig::default();
        assert!(
            config.is_debian() || config.is_ubuntu(),
            "native APT candidate parity requires a Debian or Ubuntu host"
        );

        for pkg in &["apt", "dpkg", "systemd"] {
            let policy = std::process::Command::new("apt-cache")
                .args(["policy", pkg])
                .env("LC_ALL", "C")
                .output()
                .expect("query native APT package candidate");
            assert!(policy.status.success(), "apt-cache policy {pkg} failed");
            let policy = String::from_utf8(policy.stdout).expect("APT policy is UTF-8");
            let candidate = policy
                .lines()
                .find_map(|line| line.trim().strip_prefix("Candidate: "))
                .filter(|version| *version != "(none)")
                .expect("standard APT package has a native candidate");
            let output = apt_integration::native_info(&["search", pkg, "--json"]);
            let rows: Vec<serde_json::Value> =
                serde_json::from_slice(&output.stdout).expect("search --json returns an array");
            assert!(
                rows.iter().any(|row| {
                    row["name"] == *pkg
                        && row["version"] == candidate
                        && row["source"] == "Official"
                }),
                "OMG omitted native APT candidate {pkg} {candidate}: {rows:?}"
            );
        }
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_debian_security_repo() {
        run_native_apt_pocket_fixture("security");
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_debian_backports_awareness() {
        run_native_apt_pocket_fixture("backports");
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// NEW FEATURE TESTS (why, outdated, etc.)
// ═══════════════════════════════════════════════════════════════════════════════

mod new_features {
    use super::*;

    #[cfg(feature = "debian")]
    fn native_sized_package_count() -> usize {
        let output = std::process::Command::new("dpkg-query")
            .args(["-W", "-f=${Status}\t${Installed-Size}\n"])
            .env("LC_ALL", "C")
            .output()
            .expect("query native installed package sizes");
        assert!(
            output.status.success(),
            "dpkg size inventory failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .expect("dpkg size inventory is UTF-8")
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .filter(|(status, size)| {
                *status == "install ok installed" && size.parse::<u64>().is_ok_and(|kib| kib > 0)
            })
            .count()
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_why_command() {
        assert!(apt_integration::native_depends_on("bash", "libc6"));
        let output = apt_integration::native_info(&["why", "bash"]);
        let stdout = String::from_utf8(output.stdout).expect("why text is UTF-8");
        assert!(stdout.contains("Package Analysis"), "{stdout}");
        assert!(
            stdout
                .lines()
                .any(|line| line.split_whitespace().any(|part| part == "libc6")),
            "why bash omitted its native libc6 dependency: {stdout}"
        );
    }

    #[cfg(all(feature = "debian-pure", not(feature = "debian")))]
    #[test]
    fn test_why_command() {
        assert_indexing_only_refusal(&["why", "bash"]);
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_why_reverse_dependencies() {
        assert!(apt_integration::native_depends_on("apt", "libc6"));
        let output = apt_integration::native_info(&["why", "libc6", "--reverse"]);
        let stdout = String::from_utf8(output.stdout).expect("reverse why text is UTF-8");
        assert!(stdout.contains("Reverse Dependencies"), "{stdout}");
        assert!(
            stdout
                .lines()
                .any(|line| line.split_whitespace().any(|part| part == "apt:")),
            "reverse dependencies of libc6 omitted native dependent apt: {stdout}"
        );
    }

    #[cfg(all(feature = "debian-pure", not(feature = "debian")))]
    #[test]
    fn test_why_reverse_dependencies() {
        assert_indexing_only_refusal(&["why", "libc6", "--reverse"]);
    }

    #[test]
    fn test_outdated_command() {
        let project = TestProject::for_distro("debian");
        project
            .mock_install("apt", "1.0")
            .expect("seed installed apt");
        project
            .mock_available("apt", "1.1")
            .expect("seed newer apt candidate");
        let state = project.data_dir.path().join("mock_state_apt.json");
        let before = std::fs::read(&state).expect("read update fixture");

        let result = project.run(&["outdated"]);
        result.assert_success();
        result.assert_stdout_contains("Available Updates");
        result.assert_stdout_contains("apt 1.0 → 1.1");
        assert_eq!(std::fs::read(&state).expect("read update fixture"), before);
        project.close_checked();
    }

    #[test]
    fn test_outdated_json_output() {
        let project = TestProject::for_distro("debian");
        project
            .mock_install("apt", "1.0")
            .expect("seed installed apt");
        project
            .mock_available("apt", "1.1")
            .expect("seed newer apt candidate");
        let result = project.run(&["outdated", "--json"]);
        result.assert_success();
        let parsed: serde_json::Value = serde_json::from_str(result.stdout.trim())
            .expect("outdated --json must print only a JSON document");
        let rows = parsed.as_array().expect("outdated --json prints an array");
        assert_eq!(rows.len(), 1, "unexpected update rows: {parsed}");
        assert_eq!(rows[0]["name"], "apt");
        assert_eq!(rows[0]["current_version"], "1.0");
        assert_eq!(rows[0]["new_version"], "1.1");
        project.close_checked();
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_size_command() {
        let count = native_sized_package_count();
        assert!(
            count > 10,
            "native package inventory is too small for this fixture"
        );
        let output = apt_integration::native_info(&["size"]);
        let stdout = String::from_utf8(output.stdout).expect("size text is UTF-8");
        assert!(stdout.contains("Disk Usage Analysis"), "{stdout}");
        assert!(
            stdout.contains(&format!("Number of Packages: {count}")),
            "size count differs from native dpkg inventory ({count}): {stdout}"
        );
    }

    #[cfg(all(feature = "debian-pure", not(feature = "debian")))]
    #[test]
    fn test_size_command() {
        assert_indexing_only_refusal(&["size"]);
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_size_with_limit() {
        assert!(native_sized_package_count() > 10);
        let output = apt_integration::native_info(&["size", "--limit", "10"]);
        let stdout = String::from_utf8(output.stdout).expect("size limit text is UTF-8");
        assert!(stdout.contains("Top 10 Packages"), "{stdout}");
        let ranks = stdout
            .lines()
            .filter_map(|line| {
                let row = line.trim_start_matches([' ', '│']);
                let (rank, _) = row.split_once(". ")?;
                rank.trim().parse::<usize>().ok()
            })
            .collect::<Vec<_>>();
        assert_eq!(ranks, (1..=10).collect::<Vec<_>>(), "{stdout}");
    }

    #[cfg(all(feature = "debian-pure", not(feature = "debian")))]
    #[test]
    fn test_size_with_limit() {
        assert_indexing_only_refusal(&["size", "--limit", "10"]);
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_blame_command() {
        let native = std::process::Command::new("dpkg-query")
            .args(["-W", "-f=${Version}", "apt"])
            .output()
            .expect("query native apt version");
        assert!(native.status.success(), "native apt is required");
        let version = String::from_utf8(native.stdout).expect("apt version is UTF-8");
        let auto = std::process::Command::new("apt-mark")
            .arg("showauto")
            .output()
            .expect("query native APT install reason");
        assert!(auto.status.success(), "apt-mark showauto failed");
        let is_auto = String::from_utf8(auto.stdout)
            .expect("APT install reasons are UTF-8")
            .lines()
            .any(|package| package == "apt");
        let output = apt_integration::native_info(&["blame", "apt"]);
        let stdout = String::from_utf8(output.stdout).expect("blame text is UTF-8");
        assert!(stdout.contains("Package History"), "{stdout}");
        assert!(stdout.contains(&format!("Version: {version}")), "{stdout}");
        let reason = if is_auto {
            "dependency (auto-installed)"
        } else {
            "explicit (user installed)"
        };
        assert!(
            stdout.contains(&format!("Install Reason: {reason}")),
            "{stdout}"
        );
    }

    #[cfg(all(feature = "debian-pure", not(feature = "debian")))]
    #[test]
    fn test_blame_command() {
        assert_indexing_only_refusal(&["blame", "apt"]);
    }

    #[test]
    fn test_diff_command() {
        let project = TestProject::new();
        let from = omg_lib::core::env::fingerprint::EnvironmentState {
            schema_version: 1,
            runtimes: std::collections::BTreeMap::from([("node".into(), "20".into())]),
            packages: vec!["curl".into(), "git".into()],
            timestamp: 1_700_000_000,
            hash: String::new(),
        };
        let to = omg_lib::core::env::fingerprint::EnvironmentState {
            schema_version: 1,
            runtimes: std::collections::BTreeMap::from([("node".into(), "22".into())]),
            packages: vec!["curl".into(), "wget".into()],
            timestamp: 1_700_000_000,
            hash: String::new(),
        };
        from.save(project.path().join("before.lock"))
            .expect("save source lock");
        to.save(project.path().join("after.lock"))
            .expect("save target lock");
        let before = std::fs::read(project.path().join("before.lock")).expect("read source lock");
        let after = std::fs::read(project.path().join("after.lock")).expect("read target lock");
        let comparison = project.run_with_env(
            &["diff", "--from", "before.lock", "after.lock"],
            &[("NO_COLOR", "1")],
        );
        comparison.assert_success();
        for expected in ["node 20 → 22", "+ wget", "- git", "Packages:  +1 -1"] {
            comparison.assert_stdout_contains(expected);
        }
        assert_eq!(
            std::fs::read(project.path().join("before.lock")).unwrap(),
            before
        );
        assert_eq!(
            std::fs::read(project.path().join("after.lock")).unwrap(),
            after
        );
        project.with_omg_lock(locks::VALID_LOCK);

        let result = project.run(&["diff", "omg.lock"]);
        assert!(!result.stderr_contains("panicked at"), "Should not panic");
        project.close_checked();
    }

    #[test]
    fn test_snapshot_create() {
        let project = TestProject::for_distro("debian");
        project
            .mock_install("git", "2.43.0")
            .expect("seed explicit git");
        let state_path = project.data_dir.path().join("mock_state_apt.json");
        let state_before = std::fs::read(&state_path).expect("read seeded package state");
        let result = project.run_with_env(
            &[
                "snapshot",
                "create",
                "--message",
                "Debian snapshot contract",
            ],
            &[("NO_COLOR", "1")],
        );
        assert!(!result.stderr_contains("panicked at"), "Should not panic");
        result.assert_success();
        result.assert_stdout_contains("Snapshot created!");
        let snapshots = project.data_dir.path().join("snapshots");
        let index: serde_json::Value = serde_json::from_slice(
            &std::fs::read(snapshots.join("index.json")).expect("read snapshot index"),
        )
        .expect("snapshot index JSON");
        let entries = index["snapshots"].as_array().expect("snapshot entries");
        assert_eq!(entries.len(), 1);
        let id = entries[0]["id"].as_str().expect("snapshot ID");
        assert!(!id.is_empty());
        assert_eq!(entries[0]["message"], "Debian snapshot contract");
        let snapshot: serde_json::Value = serde_json::from_slice(
            &std::fs::read(snapshots.join(format!("{id}.json"))).expect("read created snapshot"),
        )
        .expect("snapshot JSON");
        assert_eq!(snapshot["id"], id);
        assert_eq!(snapshot["message"], "Debian snapshot contract");
        assert_eq!(snapshot["state"]["schema_version"], 1);
        assert_eq!(snapshot["state"]["packages"], serde_json::json!(["git"]));
        assert_eq!(snapshot["state"]["hash"], entries[0]["hash"]);
        result.assert_stdout_contains(&format!("ID: {id}"));
        assert_eq!(std::fs::read(&state_path).unwrap(), state_before);
        project.close_checked();
    }

    #[test]
    fn test_snapshot_list() {
        let project = TestProject::for_distro("debian");
        project
            .mock_install("git", "2.43.0")
            .expect("seed explicit git");
        let empty = project.run_with_env(&["snapshot", "list"], &[("NO_COLOR", "1")]);
        empty.assert_success();
        empty.assert_stdout_contains("No snapshots found");
        let created = project.run_with_env(
            &["snapshot", "create", "--message", "Listed Debian snapshot"],
            &[("NO_COLOR", "1")],
        );
        created.assert_success();
        let snapshots = project.data_dir.path().join("snapshots");
        let index_path = snapshots.join("index.json");
        let index_before = std::fs::read(&index_path).expect("read index before listing");
        let index: serde_json::Value = serde_json::from_slice(&index_before).expect("index JSON");
        let entries = index["snapshots"].as_array().expect("snapshot entries");
        assert_eq!(entries.len(), 1);
        let id = entries[0]["id"].as_str().expect("snapshot ID");
        let snapshot_path = snapshots.join(format!("{id}.json"));
        let snapshot_before = std::fs::read(&snapshot_path).expect("read snapshot before listing");
        let result = project.run_with_env(&["snapshot", "list"], &[("NO_COLOR", "1")]);
        result.assert_success();
        result.assert_stdout_contains(id);
        result.assert_stdout_contains("Listed Debian snapshot");
        result.assert_stdout_contains("1 snapshots total");
        assert_eq!(std::fs::read(&index_path).unwrap(), index_before);
        assert_eq!(std::fs::read(&snapshot_path).unwrap(), snapshot_before);
        project.close_checked();
    }

    #[test]
    fn test_ci_init_github() {
        let project = TestProject::for_distro("debian");
        let result = project.run_with_env(&["ci", "init", "github"], &[("NO_COLOR", "1")]);
        assert!(!result.stderr_contains("panicked at"), "Should not panic");
        result.assert_success();
        result.assert_stdout_contains("Created .github/workflows/ci.yml");
        let workflow = project
            .read_file(".github/workflows/ci.yml")
            .expect("generated GitHub workflow");
        for expected in [
            "name: CI",
            "on: [push, pull_request]",
            "contents: read",
            "run: omg run build",
            "run: omg run test",
        ] {
            assert!(
                workflow.contains(expected),
                "missing workflow contract {expected}: {workflow}"
            );
        }
        project.create_file(".github/workflows/ci.yml", "name: Keep authored workflow\n");
        let existing = project.run_with_env(&["ci", "init", "github"], &[("NO_COLOR", "1")]);
        existing.assert_success();
        existing.assert_stdout_contains("already exists - not overwriting");
        assert_eq!(
            project.read_file(".github/workflows/ci.yml").unwrap(),
            "name: Keep authored workflow\n"
        );
        project.close_checked();
    }

    #[test]
    fn test_migrate_export() {
        let project = TestProject::for_distro("debian");
        project
            .mock_install("git", "2.43.0")
            .expect("seed explicit git");
        let state_path = project.data_dir.path().join("mock_state_apt.json");
        let state_before = std::fs::read(&state_path).expect("read seeded state");
        let result = project.run_with_env(
            &["migrate", "export", "--output", "manifest.toml"],
            &[("NO_COLOR", "1")],
        );
        assert!(!result.stderr_contains("panicked at"), "Should not panic");
        result.assert_success();
        result.assert_stdout_contains("Exported to manifest.toml");
        result.assert_stdout_contains("Source distro: debian");
        result.assert_stdout_contains("Packages: 1");
        let manifest: serde_json::Value = serde_json::from_str(
            &project
                .read_file("manifest.toml")
                .expect("exported JSON manifest"),
        )
        .expect("migration export uses JSON even with a .toml filename");
        assert_eq!(manifest["version"], "1.0");
        assert_eq!(manifest["source_distro"], "debian");
        assert!(manifest["created_at"].as_i64().is_some());
        assert_eq!(manifest["runtimes"], serde_json::json!({}));
        assert_eq!(
            manifest["packages"],
            serde_json::json!([{
                "original_name": "git", "category": "application",
                "description": null, "alternatives": ["git"]
            }])
        );
        assert_eq!(std::fs::read(&state_path).unwrap(), state_before);
        project.close_checked();
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// SECURITY TESTS
// ═══════════════════════════════════════════════════════════════════════════════

mod security {
    use super::*;

    #[test]
    fn test_audit_scan_is_not_paywalled() {
        let project = TestProject::for_distro("debian");
        let state = project.data_dir.path().join("mock_state_apt.json");
        std::fs::write(&state, r#"{"installed":{},"available":{}}"#)
            .expect("seed empty Debian package inventory");
        let result = project.run(&["audit", "scan"]);
        result.assert_success();
        assert!(
            result.stdout_contains("No vulnerabilities found in assessed packages."),
            "audit scan did not complete: {}",
            result.combined_output()
        );
        let output = result.combined_output();
        assert!(
            !output.contains("requires Pro tier") && !output.contains("/pricing"),
            "audit scan must not be paywalled, got:\n{output}"
        );
        assert_eq!(
            std::fs::read(&state).expect("read package inventory"),
            br#"{"installed":{},"available":{}}"#
        );
        project.close_checked();
    }

    #[cfg(feature = "debian")]
    #[test]
    fn test_audit_sbom_generation() {
        let native = std::process::Command::new("dpkg-query")
            .args(["-W", "-f=${Version}", "apt"])
            .output()
            .expect("query native apt version");
        assert!(native.status.success(), "native apt is required");
        let version = String::from_utf8(native.stdout).expect("native version is UTF-8");
        let fixture = tempfile::tempdir().expect("create SBOM output fixture");
        let path = fixture.path().join("sbom.json");
        let output = apt_integration::native_info(&[
            "audit",
            "sbom",
            "--inventory-only",
            "--output",
            path.to_str().expect("fixture path is UTF-8"),
        ]);
        let stdout = String::from_utf8(output.stdout).expect("SBOM output is UTF-8");
        assert!(stdout.contains("advisory matching was skipped"), "{stdout}");
        let document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("inventory-only SBOM was written"))
                .expect("SBOM is valid JSON");
        assert_eq!(document["bomFormat"], "CycloneDX");
        assert_eq!(document["specVersion"], "1.5");
        assert!(
            document["components"]
                .as_array()
                .is_some_and(|components| components.iter().any(|component| {
                    component["name"] == "apt"
                        && component["version"] == version
                        && component["purl"]
                            .as_str()
                            .is_some_and(|purl| purl.starts_with("pkg:deb/"))
                })),
            "SBOM omitted native apt identity: {document}"
        );
        assert!(
            document["metadata"]["component"]["properties"]
                .as_array()
                .is_some_and(|properties| properties.iter().any(|property| {
                    property["name"] == "omg:advisory-scan" && property["value"] == "not-performed"
                })),
            "inventory-only SBOM did not disclose skipped advisory matching"
        );
        assert!(
            document["vulnerabilities"].is_null()
                || document["vulnerabilities"] == serde_json::json!([])
        );
        fixture.close().expect("remove SBOM fixture");
    }

    #[cfg(all(feature = "debian-pure", not(feature = "debian")))]
    #[test]
    fn test_audit_sbom_generation() {
        let fixture = tempfile::tempdir().expect("create SBOM output fixture");
        let path = fixture.path().join("sbom.json");
        let output = std::process::Command::new(assert_cmd::cargo::cargo_bin!("omg"))
            .args([
                "audit",
                "sbom",
                "--inventory-only",
                "--output",
                path.to_str().expect("fixture path is UTF-8"),
            ])
            .env_remove("OMG_TEST_MODE")
            .env_remove("OMG_TEST_DISTRO")
            .env("OMG_DISABLE_DAEMON", "1")
            .output()
            .expect("run pure Debian SBOM command");
        assert_eq!(
            output.status.code(),
            Some(1),
            "pure indexing build generated a live SBOM"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(INDEXING_ONLY_REFUSAL),
            "wrong pure-backend refusal: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!path.exists(), "refused SBOM command wrote an output file");
        fixture.close().expect("remove SBOM fixture");
    }

    #[test]
    fn test_audit_secrets_scan() {
        let project = TestProject::for_distro("debian");
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let content = format!("AWS_SECRET_KEY={secret}\n");
        project.create_file("config.txt", &content);
        project.create_file("clean.txt", "no credentials here\n");

        let clean = project.run(&["audit", "secrets", "--path", "clean.txt"]);
        clean.assert_success();
        clean.assert_stdout_contains("No secrets detected.");

        let result = project.run(&["audit", "secrets"]);
        assert!(!result.stderr_contains("panicked at"), "Should not panic");
        result.assert_failure();
        result.assert_stdout_contains("Found 1 potential secrets:");
        result.assert_stdout_contains("AWS Access Key in ./config.txt:1");
        result.assert_stderr_contains("Secret scan failed: 1 critical secret finding(s)");
        assert!(
            !result.combined_output().contains(secret),
            "secret must be redacted"
        );
        assert_eq!(project.read_file("config.txt").unwrap(), content);
        assert_eq!(
            project.read_file("clean.txt").unwrap(),
            "no credentials here\n"
        );
        project.close_checked();
    }

    #[test]
    fn test_injection_prevention_search() {
        let project = TestProject::for_distro("debian");
        project.mock_install("git", "2.43.0").expect("seed git");
        let state_path = project.data_dir.path().join("mock_state_apt.json");
        let before = std::fs::read(&state_path).expect("read package state");
        let valid = project.run(&["search", "git", "--no-aur", "--json"]);
        valid.assert_success();
        let packages: serde_json::Value = serde_json::from_str(&valid.stdout).expect("search JSON");
        assert!(
            packages
                .as_array()
                .unwrap()
                .iter()
                .any(|package| package["name"] == "git")
        );
        for input in [
            ";touch injection-sentinel",
            "$(touch injection-sentinel)",
            "|touch injection-sentinel",
            "&&touch injection-sentinel",
            "'; SELECT literal;--",
            "<script>",
        ] {
            let result = project.run(&["search", input, "--no-aur"]);
            result.assert_failure();
            result.assert_stderr_contains("Invalid search query: shell metacharacters detected");
            assert!(
                !result.stdout_contains("pwned"),
                "Should prevent injection: {input}"
            );
            assert!(
                !result.stdout_contains("/etc/passwd"),
                "Should prevent path traversal"
            );
            assert_debian_platform_purity(&result, "Debian injection prevention search");
            assert!(!project.file_exists("injection-sentinel"));
        }
        let traversal = project.run(&["search", "../outside", "--no-aur"]);
        traversal.assert_failure();
        traversal.assert_stderr_contains("Invalid search query: path traversal detected");
        let encoded = project.run(&["search", "/outside%00.txt", "--no-aur"]);
        encoded.assert_failure();
        encoded.assert_stderr_contains("Invalid search query: path traversal detected");
        let literal = project.run(&["search", "`touch injection-sentinel`", "--no-aur"]);
        literal.assert_success();
        assert!(!project.file_exists("injection-sentinel"));
        assert_eq!(std::fs::read(&state_path).unwrap(), before);
        project.close_checked();
    }

    #[test]
    fn test_injection_prevention_info() {
        let project = TestProject::for_distro("debian");
        project.mock_install("git", "2.43.0").expect("seed git");
        let state_path = project.data_dir.path().join("mock_state_apt.json");
        let before = std::fs::read(&state_path).expect("read package state");
        let valid = project.run(&["info", "git"]);
        valid.assert_success();
        valid.assert_stdout_contains("git");
        for (input, diagnostic) in [
            (";touch injection-sentinel", "Invalid character ';'"),
            ("$(touch injection-sentinel)", "Invalid character '$'"),
            ("`touch injection-sentinel`", "Invalid character '`'"),
            ("|touch injection-sentinel", "Invalid character '|'"),
            ("&&touch injection-sentinel", "Invalid character '&'"),
            ("'; SELECT literal;--", "Invalid character '\\''"),
            ("<script>", "Invalid character '<'"),
            ("../outside", "Package name cannot start with '.'"),
            ("/outside%00.txt", "Invalid character '%'"),
        ] {
            let result = project.run(&["info", input]);
            result.assert_failure();
            result.assert_stderr_contains(diagnostic);
            assert!(!result.stdout_contains("pwned"), "Should prevent injection");
            assert_debian_platform_purity(&result, "Debian injection prevention info");
            assert!(!project.file_exists("injection-sentinel"));
        }
        assert_eq!(std::fs::read(&state_path).unwrap(), before);
        project.close_checked();
    }

    #[test]
    fn test_apt_source_validation() {
        let project = TestProject::for_distro("debian");
        let result = project.run(&["status"]);
        result.assert_success();
        assert_debian_platform_purity(&result, "Debian apt source validation");
        // Parsing a source entry does not authenticate its repository.
        let content = "deb [arch=amd64 signed-by=/fixture-keyring.gpg] https://example.invalid/repo stable main contrib\ndeb [signed-by=/fixture-keyring.gpg https://invalid.example/repo stable main\n";
        let path = project.create_file("sources.list", content);
        let repos =
            omg_lib::package_managers::debian_db::parse_sources_list_content(content, &path)
                .expect("parse local source fixture");
        assert_eq!(repos.len(), 1);
        let repo = &repos[0];
        assert_eq!(
            repo.repo_type,
            omg_lib::package_managers::debian_db::RepoType::Binary
        );
        assert_eq!(repo.uri, "https://example.invalid/repo");
        assert_eq!(repo.suite, "stable");
        assert_eq!(repo.components, ["main", "contrib"]);
        assert_eq!(repo.arch.as_deref(), Some("amd64"));
        assert_eq!(
            repo.signed_by.as_deref(),
            Some(std::path::Path::new("/fixture-keyring.gpg"))
        );
        assert!(repo.enabled);
        assert_eq!(repo.source_file, path);
        assert_eq!(project.read_file("sources.list").unwrap(), content);
        project.close_checked();
    }

    #[test]
    fn test_gpg_verification_awareness() {
        let project = TestProject::for_distro("debian");
        project.with_security_policy(policies::STRICT_POLICY);
        // Root deliberately ignores OMG_CONFIG_DIR. Its XDG fallback still
        // points inside this fixture's isolated HOME.
        let root_policy = project.home_dir.path().join(".config/omg/policy.toml");
        std::fs::create_dir_all(root_policy.parent().expect("policy parent"))
            .expect("create isolated policy directory");
        std::fs::write(&root_policy, policies::STRICT_POLICY)
            .expect("write root-safe policy fixture");
        let result = project.run(&["audit", "policy"]);
        result.assert_success();
        result.assert_stdout_contains("OMG Security Policy Status");
        result.assert_stdout_contains("PGP Required: Yes");
        result.assert_stdout_contains("Minimum Grade: VERIFIED");
        result.assert_stdout_contains("AUR Allowed: No");
        project.close_checked();
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// EDGE CASES
// ═══════════════════════════════════════════════════════════════════════════════

mod edge_cases {
    use super::*;

    #[test]
    fn test_unicode_package_names() {
        for input in validation::UNICODE_INPUTS {
            let result = run_omg(&["search", input]);
            assert!(
                !result.stderr_contains("panicked at"),
                "Should handle unicode: {input}"
            );
        }
    }

    #[test]
    fn test_very_long_query() {
        let project = TestProject::for_distro("debian");
        let allowed = validation::very_long_input(100);
        let result = project.run(&["search", &allowed, "--json", "--no-aur"]);
        common::assertions::assert_process_completed(&result);
        result.assert_success();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&result.stdout).unwrap(),
            serde_json::json!([])
        );
        for length in [101, 10000] {
            let query = validation::very_long_input(length);
            let result = project.run(&["search", &query, "--json", "--no-aur"]);
            common::assertions::assert_process_completed(&result);
            assert_eq!(result.exit_code, 1, "{result:?}");
            assert_eq!(
                result.stderr.trim(),
                "Error: Search query too long (max 100 characters)"
            );
        }
        project.close_checked();
    }

    #[test]
    fn test_empty_inputs() {
        let project = TestProject::for_distro("debian");
        project.mock_available("search-fixture", "1.0").unwrap();
        for input in validation::EMPTY_INPUTS {
            let result = project.run(&["search", input, "--json", "--no-aur"]);
            common::assertions::assert_process_completed(&result);
            if input.chars().any(char::is_control) {
                assert_eq!(result.exit_code, 1, "{input:?}: {result:?}");
                assert_eq!(
                    result.stderr.trim(),
                    "Error: Search query contains invalid characters"
                );
            } else {
                result.assert_success();
                let rows: Vec<serde_json::Value> = serde_json::from_str(&result.stdout).unwrap();
                if input.is_empty() {
                    assert!(
                        rows.iter()
                            .any(|row| row["name"] == "search-fixture" && row["version"] == "1.0"),
                        "{input:?}: {rows:?}"
                    );
                } else {
                    let names: Vec<_> = rows
                        .iter()
                        .map(|row| row["name"].as_str().unwrap())
                        .collect();
                    assert_eq!(names, ["apt", "firefox-esr", "git"]);
                }
            }
        }
        project.close_checked();
    }

    #[test]
    fn test_concurrent_operations() {
        use std::thread;

        let handles: Vec<_> = (0..10)
            .map(|_| thread::spawn(|| run_omg(&["status"])))
            .collect();

        for handle in handles {
            let result = handle.join().unwrap();
            result.assert_success();
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// CROSS-DISTRO MIGRATION TESTS
// ═══════════════════════════════════════════════════════════════════════════════

mod migration {
    use super::*;

    #[test]
    fn test_migrate_export_format() {
        let project = TestProject::for_distro("debian");
        project
            .mock_install("git", "2.43.0")
            .expect("seed installed git");
        let state_path = project.data_dir.path().join("mock_state_apt.json");
        let before = std::fs::read(&state_path).expect("read package state");
        let result = project.run(&["migrate", "export", "--output", "manifest.toml"]);
        result.assert_success();
        let manifest: serde_json::Value = serde_json::from_str(
            &project
                .read_file("manifest.toml")
                .expect("manifest readable"),
        )
        .expect("exported manifest must be JSON");
        assert_eq!(manifest["version"], "1.0");
        assert_eq!(manifest["source_distro"], "debian");
        assert_eq!(
            manifest["packages"],
            serde_json::json!([{
                "original_name": "git", "category": "application",
                "description": null, "alternatives": ["git"]
            }])
        );
        project.create_file("blocker", "keep");
        let failure = project.run(&["migrate", "export", "--output", "blocker/manifest.json"]);
        failure.assert_failure();
        failure.assert_stderr_contains("Failed to create parent directory");
        assert_eq!(project.read_file("blocker").unwrap(), "keep");
        assert_eq!(std::fs::read(&state_path).unwrap(), before);
        project.close_checked();
    }

    #[test]
    fn test_migrate_import_dry_run() {
        let project = TestProject::for_distro("debian");
        project
            .mock_install("git", "2.43.0")
            .expect("seed installed git");
        let state_path = project.data_dir.path().join("mock_state_apt.json");
        let state_before = std::fs::read(&state_path).expect("read seeded state");
        let manifest = r#"{
            "version": "1.0", "source_distro": "arch", "created_at": 1700000000,
            "runtimes": {"node": "20.10.0"},
            "packages": [
                {"original_name": "git", "category": "application", "description": null, "alternatives": ["git"]},
                {"original_name": "curl", "category": "application", "description": null, "alternatives": ["curl"]}
            ]
        }"#;
        let versions = project.data_dir.path().join("versions");
        assert!(!versions.exists());
        project.create_file("manifest.json", manifest);
        let result = project.run_with_env(
            &["migrate", "import", "--dry-run", "manifest.json"],
            &[("NO_COLOR", "1")],
        );
        assert!(!result.stderr_contains("panicked at"), "Should not panic");
        result.assert_success();
        for expected in [
            "Previewing manifest...",
            "Source: arch → Target: debian",
            "Mapped: 0/2 packages (2 unmapped)",
            "- git",
            "- curl",
            "node @ 20.10.0",
            "Mutation summary: 2 package installation(s), 1 runtime installation(s)",
            "No changes made (dry run)",
        ] {
            result.assert_stdout_contains(expected);
        }
        assert_eq!(std::fs::read(&state_path).unwrap(), state_before);
        assert_eq!(project.read_file("manifest.json").unwrap(), manifest);
        assert!(
            !versions.exists(),
            "dry run must not create managed runtime installations"
        );
        project.create_file(
            "manifest.toml",
            r#"
[environment]
distro = "arch"

[packages]
git = "2.43.0"
curl = "8.5.0"
"#,
        );
        let invalid = project.run(&["migrate", "import", "--dry-run", "manifest.toml"]);
        common::assertions::assert_process_completed(&invalid);
        assert!(!invalid.success, "TOML is not a migration JSON manifest");
        assert!(!invalid.stderr.trim().is_empty());
        assert!(!invalid.stderr_contains("panicked at"), "Should not panic");
        assert_eq!(std::fs::read(&state_path).unwrap(), state_before);
        project.close_checked();
    }

    #[test]
    fn test_package_name_mapping() {
        let project = TestProject::for_distro("debian");
        project
            .mock_install("git", "2.43.0")
            .expect("seed installed git");
        let state_path = project.data_dir.path().join("mock_state_apt.json");
        let before = std::fs::read(&state_path).expect("read package state");
        let result = project.run(&["migrate", "export", "--output", "test.toml"]);
        result.assert_success();
        assert!(!result.stderr_contains("panicked at"), "Should not panic");
        project.create_file("mapping.json", r#"{
            "version": "1.0", "source_distro": "arch", "created_at": 1700000000,
            "runtimes": {},
            "packages": [
                {"original_name": "python-pip", "category": "application", "description": null, "alternatives": []},
                {"original_name": "git", "category": "application", "description": null, "alternatives": []}
            ]
        }"#);
        let preview = project.run_with_env(
            &["migrate", "import", "--dry-run", "mapping.json"],
            &[("NO_COLOR", "1")],
        );
        preview.assert_success();
        for expected in [
            "Source: arch → Target: debian",
            "python-pip → python3-pip",
            "Mapped: 1/2 packages (1 unmapped)",
            "- git",
            "No changes made (dry run)",
        ] {
            preview.assert_stdout_contains(expected);
        }
        assert_eq!(std::fs::read(&state_path).unwrap(), before);
        project.close_checked();
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// INTEGRATION SCENARIOS
// ═══════════════════════════════════════════════════════════════════════════════

mod integration_scenarios {
    use super::*;

    #[test]
    fn scenario_full_workflow() {
        let project = TestProject::for_distro("debian");
        project
            .mock_install("git", "2.43.0")
            .expect("seed installed package");
        let package_state = project.data_dir.path().join("mock_state_apt.json");
        let package_state_before = std::fs::read(&package_state).expect("read package state");
        project.with_tool_versions(&[("nodejs", "20.10.0"), ("python", "3.11.0")]);

        // 1. Check status
        let result = project.run(&["status"]);
        result.assert_success();
        let json_status = project.run(&["status", "--json"]);
        json_status.assert_success();
        let status: serde_json::Value =
            serde_json::from_str(&json_status.stdout).expect("status JSON");
        assert_eq!(status["total_packages"], 1);
        assert_eq!(status["explicit_packages"], 1);
        assert_eq!(status["orphan_packages"], 0);
        assert_eq!(status["updates_available"], 0);

        // 2. Capture environment
        let result = project.run(&["env", "capture"]);
        result.assert_success();
        assert!(project.file_exists("omg.lock"), "Should create omg.lock");
        let lock_path = project.path().join("omg.lock");
        let lock_before = std::fs::read(&lock_path).expect("read captured lock");
        let captured = omg_lib::core::env::fingerprint::EnvironmentState::load(&lock_path)
            .expect("captured lock is valid");
        assert_eq!(captured.packages, ["git"]);

        // 3. Check environment
        let result = project.run(&["env", "check"]);
        assert!(!result.stderr_contains("panicked at"));
        result.assert_success();
        result.assert_stdout_contains("Environment is in sync");

        // 4. Create snapshot
        let result = project.run(&["snapshot", "create", "--message", "Initial"]);
        assert!(!result.stderr_contains("panicked at"));
        result.assert_success();
        result.assert_stdout_contains("Snapshot created!");
        let snapshots = project.data_dir.path().join("snapshots");
        let index: serde_json::Value = serde_json::from_slice(
            &std::fs::read(snapshots.join("index.json")).expect("read snapshot index"),
        )
        .expect("snapshot index JSON");
        let entries = index["snapshots"].as_array().expect("snapshot entries");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["message"], "Initial");
        let id = entries[0]["id"].as_str().expect("snapshot ID");
        assert!(
            !id.is_empty()
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
            "invalid snapshot ID: {id}"
        );
        let snapshot: serde_json::Value = serde_json::from_slice(
            &std::fs::read(snapshots.join(format!("{id}.json"))).expect("read snapshot"),
        )
        .expect("snapshot JSON");
        assert_eq!(snapshot["id"], id);
        assert_eq!(snapshot["message"], "Initial");
        assert_eq!(snapshot["state"]["packages"], serde_json::json!(["git"]));
        assert_eq!(snapshot["state"]["hash"], captured.hash);
        assert_eq!(entries[0]["hash"], captured.hash);
        assert_eq!(std::fs::read(&lock_path).unwrap(), lock_before);
        assert_eq!(std::fs::read(&package_state).unwrap(), package_state_before);
        project.close_checked();
    }

    #[test]
    fn scenario_debian_to_ubuntu_migration() {
        let debian_project = TestProject::for_distro("debian");
        let ubuntu_project = TestProject::for_distro("ubuntu");
        debian_project
            .mock_install("git", "2.43.0")
            .expect("seed Debian package");
        ubuntu_project
            .mock_install("curl", "8.5.0")
            .expect("seed Ubuntu package");
        let source_state = debian_project.data_dir.path().join("mock_state_apt.json");
        let target_state = ubuntu_project.data_dir.path().join("mock_state_apt.json");
        let source_before = std::fs::read(&source_state).expect("read Debian packages");
        let target_before = std::fs::read(&target_state).expect("read Ubuntu packages");

        // Simulate Debian environment
        debian_project.with_tool_versions(&[("nodejs", "20.10.0")]);
        let capture = debian_project.run(&["env", "capture"]);
        capture.assert_success();

        // Export manifest; the hand-off artifact MUST exist to migrate at all.
        let exported = debian_project.run(&["migrate", "export", "--output", "manifest.toml"]);
        exported.assert_success();
        let manifest = debian_project
            .read_file("manifest.toml")
            .expect("migrate export must produce manifest.toml");
        assert!(!manifest.trim().is_empty(), "manifest must have content");
        let parsed: serde_json::Value = serde_json::from_str(&manifest).expect("manifest JSON");
        assert_eq!(parsed["source_distro"], "debian");
        assert_eq!(
            parsed["packages"],
            serde_json::json!([{
                "original_name": "git", "category": "application",
                "description": null, "alternatives": ["git"]
            }])
        );

        ubuntu_project.create_file("manifest.toml", &manifest);

        // Dry run import on "Ubuntu"
        let result = ubuntu_project.run_with_env(
            &["migrate", "import", "--dry-run", "manifest.toml"],
            &[("NO_COLOR", "1")],
        );
        assert!(
            !result.combined_output().contains("panicked at"),
            "dry-run import must not panic. Output:\n{}",
            result.combined_output()
        );
        result.assert_success();
        for expected in [
            "Source: debian → Target: ubuntu",
            "Mapped: 0/1 packages (1 unmapped)",
            "- git",
            "No changes made (dry run)",
        ] {
            result.assert_stdout_contains(expected);
        }
        assert_eq!(ubuntu_project.read_file("manifest.toml").unwrap(), manifest);
        assert_eq!(std::fs::read(&source_state).unwrap(), source_before);
        assert_eq!(std::fs::read(&target_state).unwrap(), target_before);
        debian_project.close_checked();
        ubuntu_project.close_checked();
    }

    #[test]
    fn scenario_team_collaboration() {
        let dev1 = TestProject::for_distro("debian");
        let dev2 = TestProject::for_distro("debian");
        dev1.mock_install("git", "2.43.0")
            .expect("seed first developer");
        dev2.mock_install("git", "2.43.0")
            .expect("seed second developer");

        // Dev1 sets up project
        dev1.with_tool_versions(&[("nodejs", "20.10.0")]);
        let capture = dev1.run(&["env", "capture"]);
        capture.assert_success();

        // Copy lock to dev2; the shared-lock workflow depends on it existing.
        let lock = dev1
            .read_file("omg.lock")
            .expect("env capture must produce omg.lock for sharing");
        dev2.create_file("omg.lock", &lock);
        dev2.with_tool_versions(&[("nodejs", "20.10.0")]);

        // Dev2 checks for drift
        let result = dev2.run(&["env", "check"]);
        assert!(
            !result.combined_output().contains("panicked at"),
            "env check with a shared lock must not panic. Output:\n{}",
            result.combined_output()
        );
        result.assert_success();
        result.assert_stdout_contains("Environment is in sync");
        dev2.mock_install("curl", "8.5.0").expect("introduce drift");
        let drift = dev2.run(&["env", "check"]);
        drift.assert_failure();
        drift.assert_stdout_contains("Environment drift detected");
        assert_eq!(dev2.read_file("omg.lock").unwrap(), lock);
        assert_eq!(dev1.read_file("omg.lock").unwrap(), lock);
        dev1.close_checked();
        dev2.close_checked();
    }

    #[test]
    fn scenario_ci_pipeline_simulation() {
        let project = TestProject::for_distro("debian");
        project.with_tool_versions(&[("nodejs", "20.10.0")]);
        let state_path = project.data_dir.path().join("mock_state_apt.json");
        std::fs::write(&state_path, r#"{"installed":{},"available":{}}"#)
            .expect("seed empty package inventory");
        project.run(&["env", "capture"]).assert_success();
        let lock = project.read_file("omg.lock").expect("captured lock");
        let state = std::fs::read(&state_path).expect("read package inventory");

        // CI would run these steps:
        // 1. Validate environment against lock
        let result = project.run(&["ci", "validate"]);
        assert!(!result.stderr_contains("panicked at"));
        result.assert_success();
        result.assert_stdout_contains("Environment matches omg.lock");

        // 2. Check for drift
        let result = project.run(&["env", "check"]);
        assert!(!result.stderr_contains("panicked at"));
        result.assert_success();
        result.assert_stdout_contains("Environment is in sync");

        // 3. Run security audit
        let result = project.run(&["audit"]);
        assert!(!result.stderr_contains("panicked at"));
        result.assert_success();
        result.assert_stdout_contains("No vulnerabilities found in assessed packages.");
        assert_eq!(project.read_file("omg.lock").unwrap(), lock);
        assert_eq!(std::fs::read(&state_path).unwrap(), state);
        project.close_checked();
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// RUNTIME MANAGEMENT ON DEBIAN/UBUNTU
// ═══════════════════════════════════════════════════════════════════════════════

mod runtime_management {
    use super::*;

    #[test]
    fn test_node_version_management() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let project = TestProject::new();
        project.with_node_project();

        let fixture =
            std::path::PathBuf::from(std::env::var_os("OMG_NODE_TEST_FIXTURE").expect(
                "prepare the genuine Node fixture with scripts/prepare-node-test-fixture.py",
            ));
        let metadata = std::fs::symlink_metadata(&fixture).unwrap();
        assert!(
            metadata.is_file(),
            "Node fixture must be a regular executable"
        );
        assert_eq!(metadata.nlink(), 1);
        assert_eq!(metadata.uid(), nix::unistd::geteuid().as_raw());
        let directory = std::fs::symlink_metadata(fixture.parent().unwrap()).unwrap();
        assert!(directory.is_dir(), "shared fixture directory must be real");
        assert_eq!(directory.uid(), nix::unistd::geteuid().as_raw());
        assert_eq!(
            directory.mode() & 0o077,
            0,
            "shared fixture must be private"
        );
        assert_eq!(
            metadata.mode() & 0o222,
            0,
            "shared fixture must be read-only"
        );
        assert_eq!(metadata.len(), 96_227_728);
        let expected = "d9cbc20cbf39eba838b077d3358d3203d549ae1f71e8085c6451d3bd712610ae";
        assert_eq!(fixture_program_hash(&fixture), expected);
        let version_dir = project.data_dir.path().join("versions/node/20.10.0");
        let binary = version_dir.join("bin/node");
        std::fs::create_dir_all(binary.parent().unwrap()).unwrap();
        std::fs::copy(&fixture, &binary).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o555)).unwrap();
        assert_eq!(fixture_program_hash(&binary), expected);
        assert_eq!(fixture_program_hash(&fixture), expected);
        std::fs::write(version_dir.join(".omg-install-complete"), "20.10.0\n").unwrap();
        super::common::seed_runtime_advisory_fixture(&project, "node", "20.10.0").unwrap();
        let before_pin = std::fs::read(project.path().join(".nvmrc")).unwrap();
        let before_package = std::fs::read(project.path().join("package.json")).unwrap();

        let result = project.run(&["use", "node"]);
        result.assert_success();
        assert!(result.stdout_contains("Detected version 20.10.0 from file"));
        let active = project
            .data_dir
            .path()
            .join("versions/node/current/bin/node");
        assert_eq!(
            active.canonicalize().unwrap(),
            binary.canonicalize().unwrap()
        );
        let version = std::process::Command::new(&active)
            .arg("--version")
            .output()
            .unwrap();
        assert!(version.status.success());
        assert_eq!(version.stdout, b"v20.10.0\n");
        assert!(version.stderr.is_empty());
        let arithmetic = std::process::Command::new(&active)
            .args(["-e", "process.stdout.write(String(6 * 7))"])
            .output()
            .unwrap();
        assert!(arithmetic.status.success());
        assert_eq!(arithmetic.stdout, b"42");
        assert!(arithmetic.stderr.is_empty());
        assert_eq!(
            std::fs::read(project.path().join(".nvmrc")).unwrap(),
            before_pin
        );
        assert_eq!(
            std::fs::read(project.path().join("package.json")).unwrap(),
            before_package
        );
        assert_eq!(fixture_program_hash(&binary), expected);
        assert_eq!(fixture_program_hash(&fixture), expected);
        assert!(!version_dir.join(".omg-test-mock").exists());
        assert!(!version_dir.join(".omg-installing").exists());
        project.close_checked();
    }

    #[test]
    fn test_python_version_management() {
        let project = TestProject::new();
        project.with_python_project();

        let result = project.run(&["use", "python"]);
        result.assert_success();
        assert!(
            result.stdout_contains("Detected version 3.11.0 from file"),
            "the project pin must select the requested Python version"
        );
        let mock_runtime = project
            .data_dir
            .path()
            .join("versions/python/3.11.0/.omg-test-mock");
        assert!(
            mock_runtime.is_file(),
            "synthetic Python runtime must remain inside the isolated test data directory"
        );
    }

    #[test]
    fn test_list_available_node() {
        require_network_tests!();

        let expected = format!("v{}", expected_node_alias(false));
        let result = run_omg_with_env(&["list", "node", "--available"], &[("NO_COLOR", "1")]);
        result.assert_success();
        assert!(
            has_expected_row(&result.stdout, &expected),
            "missing independently expected Node row {expected}: {}",
            result.stdout
        );
    }

    #[test]
    fn test_list_available_python() {
        let result = run_omg_with_env(&["list", "python", "--available"], &[("NO_COLOR", "1")]);
        result.assert_success();
        assert!(
            has_expected_row(&result.stdout, "3.12.0"),
            "missing complete Python 3.12.0 row: {}",
            result.stdout
        );
        assert!(
            has_expected_row(&result.stdout, "3.11.0"),
            "missing complete Python 3.11.0 row: {}",
            result.stdout
        );
    }

    #[test]
    fn test_which_node() {
        let project = TestProject::new();
        project.with_tool_versions(&[("node", "20.10.0")]);
        let result = project.run(&["which", "node"]);
        result.assert_success();
        assert_eq!(result.stdout.trim(), "node 20.10.0");
    }

    #[test]
    fn test_which_python() {
        let project = TestProject::new();
        project.with_tool_versions(&[("python", "3.11.0")]);
        let result = project.run(&["which", "python"]);
        result.assert_success();
        assert_eq!(result.stdout.trim(), "python 3.11.0");
    }

    #[test]
    fn test_tool_versions_detection() {
        let project = TestProject::new();
        project.with_tool_versions(&[
            ("nodejs", "20.10.0"),
            ("python", "3.11.0"),
            ("ruby", "3.2.0"),
        ]);

        let result = project.run(&["status"]);
        result.assert_success();
    }
}
